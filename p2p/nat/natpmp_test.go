// Copyright 2026 The go-ethereum Authors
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
	"encoding/binary"
	"net"
	"testing"
	"time"

	natpmp "github.com/jackpal/go-nat-pmp"
)

// fakePMP is a minimal NAT-PMP server answering every mapping request with
// the given external port, recording the requests it receives.
type fakePMP struct {
	conn     *net.UDPConn
	mapped   uint16
	requests chan []byte
}

func newFakePMP(t *testing.T, mapped uint16) *fakePMP {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5351})
	if err != nil {
		t.Skipf("cannot bind the NAT-PMP port: %v", err)
	}
	f := &fakePMP{conn: conn, mapped: mapped, requests: make(chan []byte, 8)}
	go f.serve()
	t.Cleanup(func() { conn.Close() })
	return f
}

func (f *fakePMP) serve() {
	buf := make([]byte, 64)
	for {
		n, addr, err := f.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		req := append([]byte(nil), buf[:n]...)
		f.requests <- req

		resp := make([]byte, 16)
		resp[1] = req[1] | 0x80
		copy(resp[8:10], req[4:6]) // internal port
		binary.BigEndian.PutUint16(resp[10:12], f.mapped)
		binary.BigEndian.PutUint32(resp[12:16], 600)
		f.conn.WriteToUDP(resp, addr)
	}
}

func (f *fakePMP) nextRequest(t *testing.T) []byte {
	t.Helper()
	select {
	case req := <-f.requests:
		return req
	case <-time.After(5 * time.Second):
		t.Fatal("no NAT-PMP request received")
		return nil
	}
}

// TestPMPAddMappingAlternativePort checks that an alternative mapped external
// port is reported as an error and that the unwanted mapping is destroyed.
func TestPMPAddMappingAlternativePort(t *testing.T) {
	f := newFakePMP(t, 40001)
	p := &pmp{gw: net.IPv4(127, 0, 0, 1), c: natpmp.NewClientWithTimeout(net.IPv4(127, 0, 0, 1), 2*time.Second)}

	err := p.AddMapping("tcp", 40000, 40000, "test", 10*time.Minute)
	if err == nil {
		t.Fatal("expected an error when the router maps an alternative external port")
	}
	if want := "port 40000 already mapped to another address (tcp)"; err.Error() != want {
		t.Fatalf("wrong error: got %q, want %q", err, want)
	}
	req := f.nextRequest(t)
	if op, intport, extport := req[1], binary.BigEndian.Uint16(req[4:6]), binary.BigEndian.Uint16(req[6:8]); op != 2 || intport != 40000 || extport != 40000 {
		t.Fatalf("wrong mapping request: opcode %d, internal port %d, external port %d", op, intport, extport)
	}
	// The alternative mapping must be destroyed: external port and lifetime zero.
	req = f.nextRequest(t)
	if intport, extport, lifetime := binary.BigEndian.Uint16(req[4:6]), binary.BigEndian.Uint16(req[6:8]), binary.BigEndian.Uint32(req[8:12]); intport != 40000 || extport != 0 || lifetime != 0 {
		t.Fatalf("wrong deletion request: internal port %d, external port %d, lifetime %d", intport, extport, lifetime)
	}
}

// TestPMPAddMappingSamePort checks that a mapping with the requested external
// port is accepted and nothing is deleted.
func TestPMPAddMappingSamePort(t *testing.T) {
	f := newFakePMP(t, 40000)
	p := &pmp{gw: net.IPv4(127, 0, 0, 1), c: natpmp.NewClientWithTimeout(net.IPv4(127, 0, 0, 1), 2*time.Second)}

	if err := p.AddMapping("tcp", 40000, 40000, "test", 10*time.Minute); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	f.nextRequest(t)
	select {
	case req := <-f.requests:
		t.Fatalf("unexpected extra request: %x", req)
	case <-time.After(100 * time.Millisecond):
	}
}
