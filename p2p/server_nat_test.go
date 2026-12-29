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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common/mclock"
	"github.com/XinFinOrg/XDPoSChain/internal/testlog"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/p2p/enr"
)

func TestServerPortMapping(t *testing.T) {
	clock := new(mclock.Simulated)
	mockNAT := &mockNAT{mappedPort: 30000}
	srv := Server{
		Config: Config{
			PrivateKey: newkey(),
			NoDial:     true,
			ListenAddr: ":0",
			DiscAddr:   ":0",
			NAT:        mockNAT,
			Logger:     testlog.Logger(t, log.LvlTrace),
			clock:      clock,
		},
	}
	err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	// Wait for the port mapping to be registered. Synchronization with the port mapping
	// goroutine works like this: For each iteration, we allow other goroutines to run and
	// also advance the virtual clock by 1 second. Waiting stops when the NAT interface
	// has received some requests and the ENR is updated, or when the clock reaches a timeout.
	deadline := clock.Now().Add(portMapRefreshInterval)
	for clock.Now() < deadline {
		enr := srv.LocalNode().Node()
		if mockNAT.mapRequests.Load() >= 2 && enr.IP().String() == "192.0.2.0" && enr.TCP() == 30000 && enr.UDP() == 30000 {
			break
		}
		time.Sleep(10 * time.Millisecond)
		clock.Run(1 * time.Second)
	}

	if mockNAT.ipRequests.Load() == 0 {
		t.Fatal("external IP was never requested")
	}
	reqCount := mockNAT.mapRequests.Load()
	if reqCount < 2 {
		t.Fatalf("mapping requests = %d, want at least 2", reqCount)
	}
	enr := srv.LocalNode().Node()
	if enr.IP().String() != "192.0.2.0" {
		t.Error("wrong IP in ENR:", enr.IP())
	}
	if enr.TCP() != 30000 {
		t.Error("wrong TCP port in ENR:", enr.TCP())
	}
	if enr.UDP() != 30000 {
		t.Error("wrong UDP port in ENR:", enr.UDP())
	}
	initialPorts := make(map[string]int)
	for _, req := range mockNAT.mappingRequests() {
		if _, ok := initialPorts[req.protocol]; ok {
			continue
		}
		if req.extport != 0 {
			t.Errorf("initial %s mapping requested external port %d, want 0", req.protocol, req.extport)
		}
		if req.intport == 0 {
			t.Errorf("initial %s mapping requested zero internal port", req.protocol)
		}
		initialPorts[req.protocol] = req.intport
	}
	if len(initialPorts) != 2 {
		t.Fatalf("wrong initial mapping request count: got %d, want 2", len(initialPorts))
	}
	for _, protocol := range []string{"TCP", "UDP"} {
		if _, ok := initialPorts[protocol]; !ok {
			t.Errorf("missing initial %s mapping request", protocol)
		}
	}

	// An unchanged external IP must not terminate the mapping loop.
	clock.Run(extipRetryInterval + time.Second)
	for i := 0; i < 100 && mockNAT.ipRequests.Load() < 2; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if mockNAT.ipRequests.Load() < 2 {
		t.Fatal("external IP was never re-requested")
	}
	time.Sleep(50 * time.Millisecond)
	if n := mockNAT.unmapRequests.Load(); n != 0 {
		t.Fatalf("port mapping loop terminated after unchanged external IP: %d delete requests", n)
	}

	// Mappings must keep refreshing after the external IP check.
	baseline := make(map[string]int)
	for _, req := range mockNAT.mappingRequests() {
		baseline[req.protocol]++
	}
	countProtocols := func(reqs []natMappingRequest) map[string]int {
		counts := make(map[string]int)
		for _, req := range reqs {
			counts[req.protocol]++
		}
		return counts
	}
	deadline = clock.Now().Add(portMapRefreshInterval)
	for {
		counts := countProtocols(mockNAT.mappingRequests())
		if counts["TCP"] > baseline["TCP"] && counts["UDP"] > baseline["UDP"] {
			break
		}
		if clock.Now() >= deadline {
			t.Fatalf("port mappings were not refreshed: baseline %v, now %v", baseline, counts)
		}
		time.Sleep(10 * time.Millisecond)
		clock.Run(1 * time.Second)
	}
	refreshes := mockNAT.mappingRequests()
	seen := make(map[string]bool)
	for _, req := range refreshes {
		if !seen[req.protocol] {
			seen[req.protocol] = true
			continue
		}
		if req.extport != int(mockNAT.mappedPort) {
			t.Errorf("refresh %s mapping requested external port %d, want mapped port %d", req.protocol, req.extport, mockNAT.mappedPort)
		}
		if want := initialPorts[req.protocol]; req.intport != want {
			t.Errorf("refresh %s mapping requested internal port %d, want %d", req.protocol, req.intport, want)
		}
	}
}

type natMappingRequest struct {
	protocol string
	extport  int
	intport  int
}

func TestServerQUICPortMapping(t *testing.T) {
	clock := new(mclock.Simulated)
	mockNAT := &mockNAT{
		mappedPort: 30000,
		mappedPorts: map[string]uint16{
			"ethereum peer discovery": 30001,
			"ethereum quic":           30002,
		},
	}
	srv := Server{
		Config: Config{
			PrivateKey:     newkey(),
			NoDial:         true,
			ListenAddr:     ":0",
			ListenQUICAddr: ":0",
			DiscAddr:       ":0",
			NAT:            mockNAT,
			Logger:         testlog.Logger(t, log.LvlTrace),
			clock:          clock,
		},
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	deadline := clock.Now().Add(portMapRefreshInterval)
	for clock.Now() < deadline {
		node := srv.LocalNode().Node()
		var quicPort enr.QUIC
		if mockNAT.mapRequests.Load() >= 3 && node.IP().String() == "192.0.2.0" &&
			node.TCP() == 30000 && node.UDP() == 30001 && node.Load(&quicPort) == nil && quicPort == 30002 {
			break
		}
		time.Sleep(10 * time.Millisecond)
		clock.Run(1 * time.Second)
	}
	if n := mockNAT.mapRequests.Load(); n < 3 {
		t.Fatalf("mapping requests = %d, want at least 3 (TCP, discovery UDP, QUIC UDP)", n)
	}
	node := srv.LocalNode().Node()
	var quicPort enr.QUIC
	if err := node.Load(&quicPort); err != nil || quicPort != 30002 {
		t.Fatalf("ENR quic port = %d, err %v, want 30002", quicPort, err)
	}
	if node.UDP() != 30001 {
		t.Fatalf("ENR UDP port = %d, want 30001", node.UDP())
	}
	if node.TCP() != 30000 {
		t.Fatalf("ENR TCP port = %d, want 30000", node.TCP())
	}
}

func TestServerPortMappingUnsupported(t *testing.T) {
	clock := new(mclock.Simulated)
	mockNAT := &mockNAT{mappedPort: 30000, noMapping: true}
	srv := Server{
		Config: Config{
			PrivateKey: newkey(),
			NoDial:     true,
			ListenAddr: ":0",
			DiscAddr:   ":0",
			NAT:        mockNAT,
			Logger:     testlog.Logger(t, log.LvlTrace),
			clock:      clock,
		},
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	deadline := clock.Now().Add(extipRetryInterval)
	for clock.Now() < deadline {
		if mockNAT.ipRequests.Load() > 0 && srv.LocalNode().Node().IP().String() == "192.0.2.0" {
			break
		}
		time.Sleep(10 * time.Millisecond)
		clock.Run(1 * time.Second)
	}
	if mockNAT.ipRequests.Load() == 0 {
		t.Fatal("external IP was never requested")
	}
	if ip := srv.LocalNode().Node().IP(); ip == nil || ip.String() != "192.0.2.0" {
		t.Fatalf("wrong IP in ENR: %v", ip)
	}
	time.Sleep(50 * time.Millisecond)
	clock.Run(portMapRefreshInterval)
	for i := 0; i < 100 && mockNAT.ipRequests.Load() < 2; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if mockNAT.ipRequests.Load() < 2 {
		t.Fatal("external IP was never re-requested")
	}
	srv.Stop()
	if n := mockNAT.mapRequests.Load(); n != 0 {
		t.Fatalf("AddMapping called %d times for NAT without mapping support", n)
	}
	if n := mockNAT.unmapRequests.Load(); n != 0 {
		t.Fatalf("DeleteMapping called %d times for NAT without mapping support", n)
	}
}

type mockNAT struct {
	mappedPort    uint16
	mappedPorts   map[string]uint16
	noMapping     bool
	mapRequests   atomic.Int32
	unmapRequests atomic.Int32
	ipRequests    atomic.Int32

	mu       sync.Mutex
	mappings []natMappingRequest
}

func (m *mockNAT) SupportsMapping() bool {
	return !m.noMapping
}

func (m *mockNAT) AddMapping(protocol string, extport, intport int, name string, lifetime time.Duration) (uint16, error) {
	m.mu.Lock()
	m.mappings = append(m.mappings, natMappingRequest{protocol: protocol, extport: extport, intport: intport})
	m.mapRequests.Add(1)
	port, ok := m.mappedPorts[name]
	m.mu.Unlock()
	if ok {
		return port, nil
	}
	return m.mappedPort, nil
}

func (m *mockNAT) mappingRequests() []natMappingRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]natMappingRequest(nil), m.mappings...)
}

func (m *mockNAT) DeleteMapping(protocol string, extport, intport int) error {
	m.unmapRequests.Add(1)
	return nil
}

func (m *mockNAT) ExternalIP() (net.IP, error) {
	m.ipRequests.Add(1)
	return net.ParseIP("192.0.2.0"), nil
}

func (m *mockNAT) String() string {
	return "mockNAT"
}

type bindingNAT struct {
	*mockNAT
	mu     sync.Mutex
	called bool
	src    net.IP
	usable bool
}

func (m *bindingNAT) SetListenerBinding(src net.IP, usable bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.called = true
	m.src = src
	m.usable = usable
}

func (m *bindingNAT) binding() (called bool, src net.IP, usable bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.called, m.src, m.usable
}

func TestServerSetListenerBinding(t *testing.T) {
	clock := new(mclock.Simulated)
	binding := &bindingNAT{mockNAT: &mockNAT{mappedPort: 30000}}
	srv := Server{
		Config: Config{
			PrivateKey:  newkey(),
			NoDial:      true,
			ListenAddr:  "127.0.0.1:0",
			NoDiscovery: true,
			NAT:         binding,
			Logger:      testlog.Logger(t, log.LvlTrace),
			clock:       clock,
		},
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	called, src, usable := binding.binding()
	if !called {
		t.Fatal("SetListenerBinding was not called")
	}
	if src != nil || usable {
		t.Fatalf("SetListenerBinding(%v, %v), want (nil, false) for loopback listener", src, usable)
	}
}

func TestNATSTUNBinding(t *testing.T) {
	for _, tc := range []struct {
		listenTCP, listenQUIC, discAddr string
		noDiscovery                     bool
		wantSrc                         string
		wantUsable                      bool
	}{
		{listenTCP: ":30303", wantUsable: true},
		{listenTCP: "0.0.0.0:30303", wantSrc: "0.0.0.0", wantUsable: true},
		{listenTCP: "[::]:30303", wantUsable: true},
		{listenTCP: "192.0.2.1:30303", wantSrc: "192.0.2.1", wantUsable: true},
		{listenTCP: "[2001:db8::1]:30303", wantSrc: "2001:db8::1", wantUsable: true},
		{listenTCP: "127.0.0.1:30303"},
		{listenQUIC: "192.0.2.1:0", wantSrc: "192.0.2.1", wantUsable: true},
		{listenQUIC: "[2001:db8::1]:0", wantSrc: "2001:db8::1", wantUsable: true},
		{wantUsable: true},
		{listenTCP: "0.0.0.0:30303", listenQUIC: "[::]:30304", wantSrc: "0.0.0.0", wantUsable: true},
		{listenTCP: "0.0.0.0:30303", listenQUIC: "[2001:db8::1]:30304"},
		{listenTCP: "[::]:30303", listenQUIC: "192.0.2.1:30304", wantSrc: "192.0.2.1", wantUsable: true},
		{listenTCP: "192.0.2.1:30303", listenQUIC: "192.0.2.1:30304", wantSrc: "192.0.2.1", wantUsable: true},
		{listenTCP: ":30303", listenQUIC: "192.0.2.1:30304", wantSrc: "192.0.2.1", wantUsable: true},
		{listenTCP: "192.0.2.1:30303", listenQUIC: "[2001:db8::1]:30304"},
		{listenTCP: "192.0.2.1:30303", listenQUIC: "192.0.2.2:30304"},
		{listenTCP: ":30303", discAddr: "192.0.2.1:30304", wantSrc: "192.0.2.1", wantUsable: true},
		{listenTCP: ":30303", discAddr: "[2001:db8::1]:30304", wantSrc: "2001:db8::1", wantUsable: true},
		{listenTCP: "192.0.2.1:30303", discAddr: "192.0.2.2:30304"},
		{listenTCP: ":30303", discAddr: "192.0.2.1:30304", noDiscovery: true, wantUsable: true},
	} {
		srv := &Server{Config: Config{
			ListenAddr:     tc.listenTCP,
			ListenQUICAddr: tc.listenQUIC,
			DiscAddr:       tc.discAddr,
			NoDiscovery:    tc.noDiscovery,
		}}
		src, usable := srv.natSTUNBinding()
		gotSrc := ""
		if src != nil {
			gotSrc = src.String()
		}
		if gotSrc != tc.wantSrc || usable != tc.wantUsable {
			t.Errorf("natSTUNBinding(tcp=%q, quic=%q, disc=%q, noDiscovery=%v) = (%q, %v), want (%q, %v)",
				tc.listenTCP, tc.listenQUIC, tc.discAddr, tc.noDiscovery, gotSrc, usable, tc.wantSrc, tc.wantUsable)
		}
	}
}
