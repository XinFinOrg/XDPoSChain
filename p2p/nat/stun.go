// Copyright 2025 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package nat

import (
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/XinFinOrg/XDPoSChain/log"
	stunV2 "github.com/pion/stun/v2"
)

//go:embed stun-list.txt
var stunDefaultServers string

const (
	requestLimit       = 3
	stunRequestTimeout = 1 * time.Second
)

var errSTUNFailed = errors.New("STUN requests failed")

type stun struct {
	serverList      []string
	network         string
	sourceIP        net.IP
	noAddressFamily bool
}

func newSTUN(serverAddr string) (Interface, error) {
	s := new(stun)
	if serverAddr == "" {
		s.serverList = parseSTUNServers(stunDefaultServers)
	} else {
		addr, err := net.ResolveUDPAddr("udp", stunServerAddr(serverAddr))
		if err != nil {
			return nil, err
		}
		if addr.IP == nil || addr.Port <= 0 {
			return nil, errors.New("invalid STUN server address")
		}
		s.serverList = []string{serverAddr}
	}
	return s, nil
}

func stunServerAddr(server string) string {
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server
	}
	host := server
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	return net.JoinHostPort(host, strconv.Itoa(stunV2.DefaultPort))
}

func parseSTUNServers(list string) []string {
	var servers []string
	for _, line := range strings.Split(list, "\n") {
		if server := strings.TrimSpace(line); server != "" {
			servers = append(servers, server)
		}
	}
	return servers
}

func (s stun) String() string {
	if len(s.serverList) == 1 {
		return fmt.Sprintf("stun:%s", s.serverList[0])
	}
	return "stun"
}

func (s stun) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

func (stun) SupportsMapping() bool {
	return false
}

func (stun) AddMapping(protocol string, extport, intport int, name string, lifetime time.Duration) (uint16, error) {
	if extport == 0 {
		extport = intport
	}
	return uint16(extport), nil
}

func (stun) DeleteMapping(string, int, int) error {
	return nil
}

// STUNSourceBinding picks the UDP source address and allowed address families
// for STUN lookups from the addresses the enabled P2P listeners are bound to.
// It returns nil when every binding allows both families, net.IPv4zero when
// only IPv4 is allowed by wildcard bindings, and the concrete source address
// otherwise. ok is false when no single advertised address can serve all
// bindings.
func STUNSourceBinding(ips []net.IP) (src net.IP, ok bool) {
	allowV4, allowV6 := true, true
	for _, ip := range ips {
		if len(ip) == 0 || (ip.To4() == nil && ip.IsUnspecified()) {
			continue
		}
		if ip.To4() != nil && ip.IsUnspecified() {
			allowV6 = false
			continue
		}
		if !ip.IsGlobalUnicast() {
			return nil, false
		}
		if ip.To4() != nil {
			allowV6 = false
		} else {
			allowV4 = false
		}
		if src != nil && !src.Equal(ip) {
			return nil, false
		}
		src = ip
	}
	if !allowV4 && !allowV6 {
		return nil, false
	}
	if src == nil && allowV4 && !allowV6 {
		return net.IPv4zero, true
	}
	return src, true
}

// SetListenerBinding configures lookups for the P2P listener bindings. src is
// the concrete address every enabled listener is bound to, net.IPv4zero when
// only IPv4 wildcard bindings are enabled, or nil to keep automatic source
// selection for dual-stack wildcard bindings. usable is false when no single
// advertised address can serve all listeners, which disables lookups.
// It must be called before lookups start.
func (s *stun) SetListenerBinding(src net.IP, usable bool) {
	s.sourceIP, s.network, s.noAddressFamily = nil, "udp", !usable
	if !usable || len(src) == 0 {
		return
	}
	if src.IsUnspecified() {
		if src.To4() != nil {
			s.network = "udp4"
		}
		return
	}
	if v4 := src.To4(); v4 != nil {
		s.sourceIP, s.network = v4, "udp4"
		return
	}
	s.sourceIP, s.network = src, "udp6"
}

func (s *stun) ExternalIP() (net.IP, error) {
	if s.noAddressFamily {
		return nil, errSTUNFailed
	}
	for _, server := range s.randomServers(requestLimit) {
		ip, err := s.externalIP(server)
		if err != nil {
			log.Debug("STUN request failed", "server", server, "err", err)
			continue
		}
		if (s.network == "udp4" && ip.To4() == nil) || (s.network == "udp6" && ip.To4() != nil) {
			log.Debug("STUN returned address of an unserved family", "server", server, "ip", ip)
			continue
		}
		return ip, nil
	}
	return nil, errSTUNFailed
}

func (s *stun) serversForNetwork() []string {
	if s.network != "udp4" && s.network != "udp6" {
		return s.serverList
	}
	filtered := make([]string, 0, len(s.serverList))
	for _, server := range s.serverList {
		host := server
		if h, _, err := net.SplitHostPort(server); err == nil {
			host = h
		}
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
			if (s.network == "udp4" && ip.To4() == nil) || (s.network == "udp6" && ip.To4() != nil) {
				continue
			}
		}
		filtered = append(filtered, server)
	}
	return filtered
}

func (s *stun) randomServers(n int) []string {
	servers := s.serversForNetwork()
	n = min(n, len(servers))
	m := make(map[int]struct{}, n)
	list := make([]string, 0, n)
	for i := 0; i < len(servers)*2 && len(list) < n; i++ {
		index := rand.Intn(len(servers))
		if _, alreadyHit := m[index]; alreadyHit {
			continue
		}
		list = append(list, servers[index])
		m[index] = struct{}{}
	}
	return list
}

func (s *stun) externalIP(server string) (net.IP, error) {
	server = stunServerAddr(server)

	log.Trace("Attempting STUN binding request", "server", server)
	network := s.network
	if network == "" {
		network = "udp"
	}
	dialer := net.Dialer{Timeout: stunRequestTimeout}
	if s.sourceIP != nil {
		dialer.LocalAddr = &net.UDPAddr{IP: s.sourceIP}
	}
	conn, err := dialer.Dial(network, server)
	if err != nil {
		return nil, err
	}
	client, err := stunV2.NewClient(conn, stunV2.WithRTO(stunRequestTimeout), stunV2.WithNoRetransmit)
	if err != nil {
		conn.Close()
		return nil, err
	}
	defer client.Close()

	message, err := stunV2.Build(stunV2.TransactionID, stunV2.BindingRequest)
	if err != nil {
		return nil, err
	}

	var responseError error
	var mappedAddr stunV2.XORMappedAddress
	err = client.Do(message, func(event stunV2.Event) {
		if event.Error != nil {
			responseError = event.Error
			return
		}
		mappedAddr, responseError = parseMappedAddress(event.Message)
	})
	if err != nil {
		return nil, err
	}
	if responseError != nil {
		return nil, responseError
	}
	log.Trace("STUN returned IP", "server", server, "ip", mappedAddr.IP)
	return mappedAddr.IP, nil
}

func parseMappedAddress(msg *stunV2.Message) (stunV2.XORMappedAddress, error) {
	if msg.Type != stunV2.BindingSuccess {
		return stunV2.XORMappedAddress{}, fmt.Errorf("unexpected STUN message type %s", msg.Type)
	}
	var addr stunV2.XORMappedAddress
	v, err := msg.Get(stunV2.AttrXORMappedAddress)
	if err != nil {
		return addr, err
	}
	if len(v) <= 4 {
		return addr, io.ErrUnexpectedEOF
	}
	switch binary.BigEndian.Uint16(v[:2]) {
	case 0x0001:
		if len(v) < 4+net.IPv4len {
			return addr, io.ErrUnexpectedEOF
		}
	case 0x0002:
		if len(v) < 4+net.IPv6len {
			return addr, io.ErrUnexpectedEOF
		}
	}
	if err := addr.GetFrom(msg); err != nil {
		return stunV2.XORMappedAddress{}, err
	}
	if !addr.IP.IsGlobalUnicast() {
		return stunV2.XORMappedAddress{}, fmt.Errorf("invalid STUN mapped IP %v", addr.IP)
	}
	return addr, nil
}
