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
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	stunV2 "github.com/pion/stun/v2"
)

func TestUnreachedNatServer(t *testing.T) {
	stun := &stun{
		serverList: []string{"198.51.100.2:1234", "198.51.100.5:3478"},
	}
	_, err := stun.ExternalIP()
	if err != errSTUNFailed {
		t.Fatal("wrong error:", err)
	}
}

func TestSTUNAddMappingDefaultPort(t *testing.T) {
	n := stun{}
	port, err := n.AddMapping("udp", 0, 30303, "test", time.Minute)
	if err != nil {
		t.Fatalf("AddMapping failed: %v", err)
	}
	if port != 30303 {
		t.Fatalf("got port %d, want 30303", port)
	}
	port, err = n.AddMapping("udp", 30304, 30303, "test", time.Minute)
	if err != nil {
		t.Fatalf("AddMapping with explicit port failed: %v", err)
	}
	if port != 30304 {
		t.Fatalf("got port %d, want 30304", port)
	}
}

func TestParseMappedAddressRejectsShortAttribute(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value []byte
	}{
		{"empty", []byte{}},
		{"short IPv4", []byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x00}},
		{"short IPv6", append([]byte{0x00, 0x02, 0x00, 0x00}, make([]byte, 8)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := &stunV2.Message{
				Type: stunV2.BindingSuccess,
				Attributes: stunV2.Attributes{
					{Type: stunV2.AttrXORMappedAddress, Value: tc.value},
				},
			}
			if _, err := parseMappedAddress(msg); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("got error %v, want %v", err, io.ErrUnexpectedEOF)
			}
		})
	}
}

func TestParseMappedAddressRejectsInvalidResponse(t *testing.T) {
	req := stunV2.MustBuild(stunV2.TransactionID, stunV2.BindingRequest)
	mapped := stunV2.XORMappedAddress{IP: net.ParseIP("203.0.113.5"), Port: 3478}
	if _, err := parseMappedAddress(stunV2.MustBuild(req, stunV2.BindingError, mapped)); err == nil {
		t.Fatal("accepted a BindingError response")
	}
	for _, ip := range []net.IP{
		net.IPv4zero,
		net.ParseIP("::"),
		net.IPv4(127, 0, 0, 1),
		net.ParseIP("::1"),
		net.IPv4(169, 254, 1, 1),
		net.IPv4(224, 0, 0, 1),
	} {
		msg := stunV2.MustBuild(req, stunV2.BindingSuccess, stunV2.XORMappedAddress{IP: ip, Port: 3478})
		if _, err := parseMappedAddress(msg); err == nil {
			t.Fatalf("accepted mapped IP %v", ip)
		}
	}
}

func startSTUNServer(t *testing.T, respond func(req *stunV2.Message) *stunV2.Message) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req := new(stunV2.Message)
			if err := stunV2.Decode(append([]byte(nil), buf[:n]...), req); err != nil {
				continue
			}
			resp := respond(req)
			if resp == nil {
				continue
			}
			data, err := resp.MarshalBinary()
			if err != nil {
				continue
			}
			if _, err := conn.WriteToUDP(data, addr); err != nil {
				return
			}
		}
	}()
	return conn.LocalAddr().String()
}

func TestSTUNExternalIPLocal(t *testing.T) {
	tests := []struct {
		name    string
		respond func(req *stunV2.Message) *stunV2.Message
		wantIP  net.IP
	}{
		{
			name: "success",
			respond: func(req *stunV2.Message) *stunV2.Message {
				return stunV2.MustBuild(req, stunV2.BindingSuccess,
					stunV2.XORMappedAddress{IP: net.ParseIP("203.0.113.5"), Port: 3478})
			},
			wantIP: net.ParseIP("203.0.113.5"),
		},
		{
			name: "binding error with mapped address",
			respond: func(req *stunV2.Message) *stunV2.Message {
				return stunV2.MustBuild(req, stunV2.BindingError,
					stunV2.XORMappedAddress{IP: net.ParseIP("203.0.113.5"), Port: 3478})
			},
		},
		{
			name: "loopback mapped address",
			respond: func(req *stunV2.Message) *stunV2.Message {
				return stunV2.MustBuild(req, stunV2.BindingSuccess,
					stunV2.XORMappedAddress{IP: net.IPv4(127, 0, 0, 1), Port: 3478})
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr := startSTUNServer(t, tt.respond)
			s := &stun{serverList: []string{addr}}
			ip, err := s.ExternalIP()
			if tt.wantIP == nil {
				if err != errSTUNFailed {
					t.Fatalf("ExternalIP error = %v, want %v", err, errSTUNFailed)
				}
				return
			}
			if err != nil {
				t.Fatalf("ExternalIP failed: %v", err)
			}
			if !ip.Equal(tt.wantIP) {
				t.Fatalf("ExternalIP = %v, want %v", ip, tt.wantIP)
			}
		})
	}
}

func TestSTUNSetListenerBinding(t *testing.T) {
	for _, tc := range []struct {
		name            string
		src             net.IP
		usable          bool
		wantNetwork     string
		wantSource      net.IP
		wantNoAddressAt bool
	}{
		{"auto", nil, true, "udp", nil, false},
		{"wildcard", net.IPv6unspecified, true, "udp", nil, false},
		{"ipv4 wildcard", net.IPv4zero, true, "udp4", nil, false},
		{"ipv4", net.ParseIP("192.0.2.1"), true, "udp4", net.ParseIP("192.0.2.1"), false},
		{"mapped ipv4", net.ParseIP("::ffff:192.0.2.1"), true, "udp4", net.ParseIP("192.0.2.1"), false},
		{"ipv6", net.ParseIP("2001:db8::1"), true, "udp6", net.ParseIP("2001:db8::1"), false},
		{"disabled", net.ParseIP("192.0.2.1"), false, "udp", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := new(stun)
			s.SetListenerBinding(tc.src, tc.usable)
			if s.network != tc.wantNetwork {
				t.Errorf("network = %q, want %q", s.network, tc.wantNetwork)
			}
			if !s.sourceIP.Equal(tc.wantSource) {
				t.Errorf("sourceIP = %v, want %v", s.sourceIP, tc.wantSource)
			}
			if s.noAddressFamily != tc.wantNoAddressAt {
				t.Errorf("noAddressFamily = %v, want %v", s.noAddressFamily, tc.wantNoAddressAt)
			}
		})
	}
}

func TestSTUNSourceBinding(t *testing.T) {
	ipv4 := net.ParseIP("192.0.2.1")
	ipv4Other := net.ParseIP("192.0.2.2")
	ipv6 := net.ParseIP("2001:db8::1")
	for _, tc := range []struct {
		name       string
		ips        []net.IP
		wantSrc    net.IP
		wantUsable bool
	}{
		{"empty", nil, nil, true},
		{"dual-stack wildcard", []net.IP{nil, net.IPv6unspecified}, nil, true},
		{"ipv4 wildcard", []net.IP{net.IPv4zero}, net.IPv4zero, true},
		{"ipv4 wildcard and dual-stack wildcard", []net.IP{net.IPv4zero, net.IPv6unspecified}, net.IPv4zero, true},
		{"ipv4", []net.IP{ipv4}, ipv4, true},
		{"ipv6", []net.IP{ipv6}, ipv6, true},
		{"duplicate", []net.IP{ipv4, ipv4}, ipv4, true},
		{"concrete and wildcard", []net.IP{net.IPv4zero, ipv4}, ipv4, true},
		{"ipv4 wildcard and ipv6", []net.IP{net.IPv4zero, ipv6}, nil, false},
		{"ipv4 and ipv6", []net.IP{ipv4, ipv6}, nil, false},
		{"two ipv4", []net.IP{ipv4, ipv4Other}, nil, false},
		{"loopback", []net.IP{net.IPv4(127, 0, 0, 1)}, nil, false},
		{"link local ipv4", []net.IP{net.IPv4(169, 254, 1, 1)}, nil, false},
		{"link local ipv6", []net.IP{net.ParseIP("fe80::1")}, nil, false},
		{"multicast", []net.IP{net.ParseIP("ff02::1")}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, usable := STUNSourceBinding(tc.ips)
			if !src.Equal(tc.wantSrc) || usable != tc.wantUsable {
				t.Errorf("STUNSourceBinding(%v) = (%v, %v), want (%v, %v)", tc.ips, src, usable, tc.wantSrc, tc.wantUsable)
			}
		})
	}
}

func TestSTUNUsesListenerBindingAsSource(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	sourceIP := net.IPv4(127, 0, 0, 2)
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: sourceIP})
	if err != nil {
		t.Skipf("cannot bind STUN source %v: %v", sourceIP, err)
	}
	probe.Close()
	remoteAddr := make(chan *net.UDPAddr, 1)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			select {
			case remoteAddr <- addr:
			default:
			}
			req := new(stunV2.Message)
			if err := stunV2.Decode(append([]byte(nil), buf[:n]...), req); err != nil {
				continue
			}
			resp := stunV2.MustBuild(req, stunV2.BindingSuccess,
				stunV2.XORMappedAddress{IP: net.ParseIP("203.0.113.5"), Port: 3478})
			data, err := resp.MarshalBinary()
			if err != nil {
				continue
			}
			if _, err := conn.WriteToUDP(data, addr); err != nil {
				return
			}
		}
	}()
	s := &stun{
		serverList: []string{conn.LocalAddr().String()},
		network:    "udp4",
		sourceIP:   sourceIP,
	}
	ip, err := s.ExternalIP()
	if err != nil {
		t.Fatalf("ExternalIP failed: %v", err)
	}
	if !ip.Equal(net.ParseIP("203.0.113.5")) {
		t.Fatalf("ExternalIP = %v, want 203.0.113.5", ip)
	}
	select {
	case addr := <-remoteAddr:
		if !addr.IP.Equal(sourceIP) {
			t.Fatalf("STUN request source IP = %v, want %v", addr.IP, sourceIP)
		}
		if addr.Port == 0 {
			t.Fatal("STUN request source port is zero")
		}
	case <-time.After(time.Second):
		t.Fatal("STUN server did not receive a request")
	}
}

func TestSTUNServersFilteredByNetwork(t *testing.T) {
	servers := parseSTUNServers(stunDefaultServers)
	counts := make(map[string]int)
	for _, server := range servers {
		host, _, err := net.SplitHostPort(server)
		if err != nil {
			t.Fatalf("invalid STUN server %q: %v", server, err)
		}
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil {
			t.Fatalf("invalid STUN server IP %q", server)
		}
		if ip.To4() != nil {
			counts["udp4"]++
		} else {
			counts["udp6"]++
		}
	}
	if counts["udp4"] == 0 || counts["udp6"] == 0 {
		t.Fatalf("default STUN list needs both families, got %v", counts)
	}
	for _, network := range []string{"udp4", "udp6"} {
		s := &stun{serverList: servers, network: network}
		filtered := s.serversForNetwork()
		if len(filtered) != counts[network] {
			t.Fatalf("%s filtered server count = %d, want %d", network, len(filtered), counts[network])
		}
		for _, server := range s.randomServers(requestLimit) {
			host, _, err := net.SplitHostPort(server)
			if err != nil {
				t.Fatalf("%s random server %q is invalid: %v", network, server, err)
			}
			ip := net.ParseIP(strings.Trim(host, "[]"))
			if ip == nil || (ip.To4() != nil) != (network == "udp4") {
				t.Fatalf("%s random server %q has wrong family", network, server)
			}
		}
	}
}

func TestSTUNAddressFamilyRestriction(t *testing.T) {
	v4Server := startSTUNServer(t, func(req *stunV2.Message) *stunV2.Message {
		return stunV2.MustBuild(req, stunV2.BindingSuccess,
			stunV2.XORMappedAddress{IP: net.ParseIP("203.0.113.5"), Port: 3478})
	})
	v6AnswerServer := startSTUNServer(t, func(req *stunV2.Message) *stunV2.Message {
		return stunV2.MustBuild(req, stunV2.BindingSuccess,
			stunV2.XORMappedAddress{IP: net.ParseIP("2001:db8::5"), Port: 3478})
	})
	tests := []struct {
		name            string
		network         string
		noAddressFamily bool
		server          string
		wantIP          net.IP
	}{
		{"ipv4 listener accepts ipv4 answer", "udp4", false, v4Server, net.ParseIP("203.0.113.5")},
		{"ipv4 listener rejects ipv6 answer", "udp4", false, v6AnswerServer, nil},
		{"unrestricted accepts ipv6 answer", "", false, v6AnswerServer, net.ParseIP("2001:db8::5")},
		{"ipv6 listener rejects ipv4 server", "udp6", false, v4Server, nil},
		{"conflicting listener families reject all", "", true, v4Server, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &stun{serverList: []string{tt.server}, network: tt.network, noAddressFamily: tt.noAddressFamily}
			ip, err := s.ExternalIP()
			if tt.wantIP == nil {
				if err != errSTUNFailed {
					t.Fatalf("ExternalIP error = %v, want %v", err, errSTUNFailed)
				}
				return
			}
			if err != nil {
				t.Fatalf("ExternalIP failed: %v", err)
			}
			if !ip.Equal(tt.wantIP) {
				t.Fatalf("ExternalIP = %v, want %v", ip, tt.wantIP)
			}
		})
	}
}
