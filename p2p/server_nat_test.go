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
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common/mclock"
	"github.com/XinFinOrg/XDPoSChain/internal/testlog"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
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

func TestServerPortMappingRefreshFailure(t *testing.T) {
	clock := &testClock{Simulated: new(mclock.Simulated)}
	nat := newScriptedNAT(30000)
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	srv := &Server{
		Config: Config{
			NAT:    nat,
			Logger: testlog.Logger(t, log.LvlTrace),
			clock:  clock,
		},
		quit:                make(chan struct{}),
		portMappingRegister: make(chan *portMapping, 1),
	}
	srv.localnode = enode.NewLocalNode(db, newkey())
	srv.localnode.SetFallbackIP(net.IP{127, 0, 0, 1})
	srv.loopWG.Add(1)
	go srv.portMappingLoop()
	t.Cleanup(func() {
		close(srv.quit)
		srv.loopWG.Wait()
	})

	// Let the initial external IP lookup finish before registering the mapping, so the
	// t = 0 external IP notification cannot race with the first refresh and reset it.
	waitActiveTimers(t, clock, 1)
	clock.Run(0)
	waitFutureTimers(t, clock, 1)
	deadline := time.Now().Add(5 * time.Second)
	for srv.localnode.Node().IP().String() != "192.0.2.0" && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := srv.localnode.Node().IP().String(); got != "192.0.2.0" {
		t.Fatalf("ENR IP = %s, want 192.0.2.0", got)
	}

	srv.portMappingRegister <- &portMapping{protocol: "TCP", name: "test", port: 30303}
	waitActiveTimers(t, clock, 2)
	clock.Run(0)
	req := waitMappingRequest(t, clock, srv, nat.addCh, 30000)
	if req.extport != 0 || req.intport != 30303 {
		t.Fatalf("initial mapping request = %+v, want extport 0 intport 30303", req)
	}
	if got := srv.localnode.Node().TCP(); got != 30000 {
		t.Fatalf("ENR TCP port = %d, want 30000", got)
	}

	// Failed refreshes keep the mapped port and clamp the retry to the lease end.
	nat.setResult(0, errors.New("refresh failed"))
	clock.Run(8 * time.Minute)
	req = waitMappingRequest(t, clock, srv, nat.addCh, 30000)
	if req.extport != 30000 || req.intport != 30303 {
		t.Fatalf("first failed refresh request = %+v, want extport 30000 intport 30303", req)
	}
	if got := srv.localnode.Node().TCP(); got != 30000 {
		t.Fatalf("ENR TCP port after failed refresh = %d, want 30000", got)
	}

	clock.Run(2 * time.Minute)
	req = waitMappingRequest(t, clock, srv, nat.addCh, 30000)
	if req.extport != 30000 {
		t.Fatalf("lease-end refresh request extport = %d, want 30000", req.extport)
	}

	// The retry after the lease end falls back to portMapRetryInterval.
	clock.Run(4 * time.Minute)
	waitFutureTimers(t, clock, 2)
	select {
	case req = <-nat.addCh:
		t.Fatalf("unexpected mapping request before retry interval: %+v", req)
	default:
	}
	clock.Run(1 * time.Minute)
	req = waitMappingRequest(t, clock, srv, nat.addCh, 30000)
	if req.extport != 30000 {
		t.Fatalf("retry request extport = %d, want 30000", req.extport)
	}

	// A successful refresh resets retries and updates the ENR when the port changes.
	nat.setResult(30001, nil)
	clock.Run(5 * time.Minute)
	req = waitMappingRequest(t, clock, srv, nat.addCh, 30001)
	if req.extport != 30000 {
		t.Fatalf("recovery request extport = %d, want 30000", req.extport)
	}
	if got := srv.localnode.Node().TCP(); got != 30001 {
		t.Fatalf("ENR TCP port after recovery = %d, want 30001", got)
	}

	// Exceeding maxRetries deletes the old mapping and resets the external port.
	nat.setResult(0, errors.New("refresh failed"))
	for _, step := range []time.Duration{
		8 * time.Minute, 2 * time.Minute, 5 * time.Minute,
		5 * time.Minute, 5 * time.Minute,
	} {
		clock.Run(step)
		waitMappingRequest(t, clock, srv, nat.addCh, 30001)
	}
	select {
	case del := <-nat.deleteCh:
		t.Fatalf("unexpected delete before maxRetries: %+v", del)
	default:
	}
	clock.Run(5 * time.Minute)
	waitMappingRequest(t, clock, srv, nat.addCh, 30001)
	del := waitDeleteRequest(t, clock, srv, nat.deleteCh, 30001)
	if del.extport != 30001 || del.intport != 30303 {
		t.Fatalf("delete request = %+v, want extport 30001 intport 30303", del)
	}

	nat.setResult(30002, nil)
	clock.Run(5 * time.Minute)
	req = waitMappingRequest(t, clock, srv, nat.addCh, 30002)
	if req.extport != 0 {
		t.Fatalf("request after delete extport = %d, want 0", req.extport)
	}
	if got := srv.localnode.Node().TCP(); got != 30002 {
		t.Fatalf("ENR TCP port after remap = %d, want 30002", got)
	}
}

type scriptedNAT struct {
	mu       sync.Mutex
	port     uint16
	addErr   error
	addCh    chan natMappingRequest
	deleteCh chan natMappingRequest
}

func newScriptedNAT(port uint16) *scriptedNAT {
	return &scriptedNAT{
		port:     port,
		addCh:    make(chan natMappingRequest, 64),
		deleteCh: make(chan natMappingRequest, 64),
	}
}

func (n *scriptedNAT) setResult(port uint16, err error) {
	n.mu.Lock()
	n.port, n.addErr = port, err
	n.mu.Unlock()
}

func (n *scriptedNAT) AddMapping(protocol string, extport, intport int, _ string, _ time.Duration) (uint16, error) {
	n.mu.Lock()
	port, err := n.port, n.addErr
	n.mu.Unlock()
	n.addCh <- natMappingRequest{protocol: protocol, extport: extport, intport: intport}
	return port, err
}

func (n *scriptedNAT) DeleteMapping(protocol string, extport, intport int) error {
	n.deleteCh <- natMappingRequest{protocol: protocol, extport: extport, intport: intport}
	return nil
}

func (n *scriptedNAT) ExternalIP() (net.IP, error) {
	return net.ParseIP("192.0.2.0"), nil
}

func (n *scriptedNAT) String() string { return "scriptedNAT" }

func waitMappingRequest(t *testing.T, clock *testClock, srv *Server, ch <-chan natMappingRequest, wantPort int) natMappingRequest {
	t.Helper()
	select {
	case req := <-ch:
		waitPortMappingReady(t, clock, srv, wantPort)
		return req
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for port mapping request")
		return natMappingRequest{}
	}
}

func waitDeleteRequest(t *testing.T, clock *testClock, srv *Server, ch <-chan natMappingRequest, wantPort int) natMappingRequest {
	t.Helper()
	select {
	case req := <-ch:
		waitPortMappingReady(t, clock, srv, wantPort)
		return req
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for port mapping delete request")
		return natMappingRequest{}
	}
}

func waitActiveTimers(t *testing.T, clock *testClock, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for clock.ActiveTimers() < want {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d active timers (have %d)", want, clock.ActiveTimers())
		}
		time.Sleep(time.Millisecond)
	}
}

func waitFutureTimers(t *testing.T, clock *testClock, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for clock.FutureTimers() < want {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d future timers (have %d)", want, clock.FutureTimers())
		}
		time.Sleep(time.Millisecond)
	}
}

func waitPortMappingReady(t *testing.T, clock *testClock, srv *Server, wantPort int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		gotPort := srv.localnode.Node().TCP()
		timers := clock.FutureTimers()
		if gotPort == wantPort && timers >= 2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for ENR TCP port %d and next refresh alarm (port %d, future timers %d)", wantPort, gotPort, timers)
		}
		time.Sleep(time.Millisecond)
	}
}

// testClock wraps mclock.Simulated and counts only timers scheduled in the future.
// Stale zero-delay alarms do not count, so tests can wait for a real refresh alarm.
type testClock struct {
	*mclock.Simulated
	futureTimers atomic.Int32
}

func (c *testClock) AfterFunc(d time.Duration, fn func()) mclock.Timer {
	if d <= 0 {
		return c.Simulated.AfterFunc(d, fn)
	}
	// Register the timer before counting it so waiters cannot observe an unregistered timer.
	timer := c.Simulated.AfterFunc(d, func() {
		c.futureTimers.Add(-1)
		fn()
	})
	c.futureTimers.Add(1)
	return &testTimer{Timer: timer, clock: c}
}

func (c *testClock) FutureTimers() int {
	return int(c.futureTimers.Load())
}

type testTimer struct {
	mclock.Timer
	clock *testClock
}

func (t *testTimer) Stop() bool {
	if !t.Timer.Stop() {
		return false
	}
	t.clock.futureTimers.Add(-1)
	return true
}

type mockNAT struct {
	mappedPort    uint16
	mappedPorts   map[string]uint16
	mapRequests   atomic.Int32
	unmapRequests atomic.Int32
	ipRequests    atomic.Int32

	mu       sync.Mutex
	mappings []natMappingRequest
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
