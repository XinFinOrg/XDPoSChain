// Copyright 2023 The go-ethereum Authors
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

package p2p

import (
	"net"
	"strconv"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common/mclock"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/p2p/enr"
	"github.com/XinFinOrg/XDPoSChain/p2p/nat"
)

const (
	portMapDuration        = 10 * time.Minute
	portMapRefreshInterval = 8 * time.Minute
	portMapRetryInterval   = 5 * time.Minute
	extipRetryInterval     = 2 * time.Minute
	maxRetries             = 5 // max number of failed attempts to refresh the mapping
)

// portMappingKind identifies the service a port mapping belongs to, so UDP
// mappings for discovery and QUIC update their own ENR entries.
type portMappingKind uint8

const (
	portMappingTCP portMappingKind = iota
	portMappingDiscovery
	portMappingQUIC
)

type portMapping struct {
	protocol string
	name     string
	kind     portMappingKind
	port     int
	retries  int // number of failed attempts to refresh the mapping

	// for use by the portMappingLoop goroutine:
	extPort  int // the mapped port returned by the NAT interface
	leaseEnd mclock.AbsTime
	nextTime mclock.AbsTime
}

// setupPortMapping starts the port mapping loop if necessary.
// Note: this needs to be called after the LocalNode instance has been set on the server.
func (srv *Server) setupPortMapping() {
	// portMappingRegister will receive up to three values: one for the TCP port if
	// listening is enabled, one for the discovery UDP port, and one for the QUIC UDP
	// port. We make it buffered to avoid blocking setup while a mapping request is in
	// progress.
	srv.portMappingRegister = make(chan *portMapping, 3)

	switch srv.NAT.(type) {
	case nil:
		// No NAT interface configured.
		srv.loopWG.Add(1)
		go srv.consumePortMappingRequests()

	case nat.ExtIP:
		// ExtIP doesn't block, set the IP right away.
		ip, _ := srv.NAT.ExternalIP()
		srv.localnode.SetStaticIP(ip)
		srv.loopWG.Add(1)
		go srv.consumePortMappingRequests()

	default:
		srv.loopWG.Add(1)
		go srv.portMappingLoop()
	}
}

func (srv *Server) consumePortMappingRequests() {
	defer srv.loopWG.Done()
	for {
		select {
		case <-srv.quit:
			return
		case <-srv.portMappingRegister:
		}
	}
}

// portMappingLoop manages port mappings for UDP and TCP.
func (srv *Server) portMappingLoop() {
	defer srv.loopWG.Done()

	newLogger := func(p string, e int, i int) log.Logger {
		return log.New("proto", p, "extport", e, "intport", i, "interface", srv.NAT)
	}

	var (
		mappings  = make(map[string]*portMapping, 3)
		refresh   = mclock.NewAlarm(srv.clock)
		extip     = mclock.NewAlarm(srv.clock)
		lastExtIP net.IP
	)
	extip.Schedule(srv.clock.Now())
	defer func() {
		refresh.Stop()
		extip.Stop()
		for _, m := range mappings {
			if m.extPort != 0 {
				log := newLogger(m.protocol, m.extPort, m.port)
				log.Debug("Deleting port mapping")
				srv.NAT.DeleteMapping(m.protocol, m.extPort, m.port)
			}
		}
	}()

	for {
		// Schedule refresh of existing mappings.
		for _, m := range mappings {
			refresh.Schedule(m.nextTime)
		}

		select {
		case <-srv.quit:
			return

		case <-extip.C():
			extip.Schedule(srv.clock.Now().Add(extipRetryInterval))
			ip, err := srv.NAT.ExternalIP()
			if err != nil {
				log.Debug("Couldn't get external IP", "err", err, "interface", srv.NAT)
				continue
			}
			if ip.Equal(lastExtIP) {
				continue
			}
			log.Debug("External IP changed", "ip", ip, "interface", srv.NAT)
			lastExtIP = ip
			srv.localnode.SetStaticIP(ip)
			// Ensure port mappings are refreshed in case we have moved to a new network.
			for _, m := range mappings {
				m.nextTime = srv.clock.Now()
			}

		case m := <-srv.portMappingRegister:
			if m.protocol != "TCP" && m.protocol != "UDP" {
				panic("unknown NAT protocol name: " + m.protocol)
			}
			// Key by service kind and port so multiple UDP mappings (discovery
			// and QUIC) can coexist.
			mappings[strconv.Itoa(int(m.kind))+":"+strconv.Itoa(m.port)] = m
			m.nextTime = srv.clock.Now()

		case <-refresh.C():
			for _, m := range mappings {
				if srv.clock.Now() < m.nextTime {
					continue
				}

				log := newLogger(m.protocol, m.extPort, m.port)
				log.Trace("Attempting port mapping")
				leaseEnd := srv.clock.Now().Add(portMapDuration)
				p, err := srv.NAT.AddMapping(m.protocol, m.extPort, m.port, m.name, portMapDuration)
				if err != nil {
					// Failed to add or refresh port mapping.
					if m.extPort == 0 {
						log.Debug("Couldn't add port mapping", "err", err)
					} else {
						// Failed refresh. Since UPnP implementation are often buggy,
						// and lifetime is larger than the retry interval, this does not
						// mean we lost our existing mapping. We do not reset the external
						// port, as it is still our best chance, but we do retry soon.
						// We could check the error code, but UPnP implementations are buggy.
						log.Debug("Couldn't refresh port mapping", "err", err)
						m.retries++
						if m.retries > maxRetries {
							m.retries = 0
							err := srv.NAT.DeleteMapping(m.protocol, m.extPort, m.port)
							log.Debug("Couldn't refresh port mapping, trying to delete it:", "err", err)
							m.extPort = 0
						}
					}
					now := srv.clock.Now()
					retryAt := now.Add(portMapRetryInterval)
					if m.extPort != 0 && m.leaseEnd > now && m.leaseEnd < retryAt {
						retryAt = m.leaseEnd
					}
					m.nextTime = retryAt
					// Note ENR is not updated here, i.e. we keep the last port.
					continue
				}

				// It was mapped!
				m.retries = 0
				m.leaseEnd = leaseEnd
				log = newLogger(m.protocol, int(p), m.port)
				if int(p) != m.extPort {
					m.extPort = int(p)
					if m.port != m.extPort {
						log.Info("NAT mapped alternative port")
					} else {
						log.Info("NAT mapped port")
					}

					// Update port in local ENR.
					switch m.kind {
					case portMappingTCP:
						srv.localnode.Set(enr.TCP(m.extPort))
					case portMappingDiscovery:
						srv.localnode.SetFallbackUDP(m.extPort)
					case portMappingQUIC:
						srv.localnode.Set(enr.QUIC(m.extPort))
					}
				}
				m.nextTime = srv.clock.Now().Add(portMapRefreshInterval)
			}
		}
	}
}
