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

package discover

import (
	"crypto/ecdsa"
	"net"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/metrics"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
)

func useInactiveTrafficMeters(t *testing.T) func() {
	t.Helper()
	origIngress, origEgress := ingressTrafficMeter, egressTrafficMeter
	ingressTrafficMeter = metrics.NewInactiveMeter()
	egressTrafficMeter = metrics.NewInactiveMeter()
	return func() {
		ingressTrafficMeter = origIngress
		egressTrafficMeter = origEgress
	}
}

type stubUDPConn struct {
	readData []byte
}

func (c *stubUDPConn) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	n := copy(b, c.readData)
	return n, &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 30303}, nil
}

func (c *stubUDPConn) WriteToUDP(b []byte, _ *net.UDPAddr) (int, error) {
	return len(b), nil
}

func (c *stubUDPConn) Close() error { return nil }

func (c *stubUDPConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IP{127, 0, 0, 1}}
}

func TestMeteredConnStandalone(t *testing.T) {
	restore := useInactiveTrafficMeters(t)
	defer restore()

	conn := &stubUDPConn{readData: []byte("hello")}
	metered := newMeteredConn(conn)
	mc, ok := metered.(*meteredUdpConn)
	if !ok {
		t.Fatalf("newMeteredConn returned %T, want *meteredUdpConn", metered)
	}
	if mc.skipRead {
		t.Fatal("standalone connection has skipRead set")
	}

	ingress := ingressTrafficMeter.Snapshot().Count()
	egress := egressTrafficMeter.Snapshot().Count()

	buf := make([]byte, 16)
	n, _, err := metered.ReadFromUDP(buf)
	if err != nil || n != len(conn.readData) {
		t.Fatalf("ReadFromUDP = (%d, %v), want (%d, nil)", n, err, len(conn.readData))
	}
	if got := ingressTrafficMeter.Snapshot().Count() - ingress; got != int64(n) {
		t.Errorf("ingress meter delta = %d, want %d", got, n)
	}

	payload := []byte("world")
	n, err = metered.WriteToUDP(payload, &net.UDPAddr{})
	if err != nil || n != len(payload) {
		t.Fatalf("WriteToUDP = (%d, %v), want (%d, nil)", n, err, len(payload))
	}
	if got := egressTrafficMeter.Snapshot().Count() - egress; got != int64(len(payload)) {
		t.Errorf("egress meter delta = %d, want %d", got, len(payload))
	}
}

func TestMeteredConnSharedSkipsIngress(t *testing.T) {
	restore := useInactiveTrafficMeters(t)
	defer restore()

	unhandled := make(chan ReadPacket, 1)
	unhandled <- ReadPacket{
		Data: []byte("shared"),
		Addr: &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 30303},
	}
	metered := newMeteredConn(&SharedUDPConn{Unhandled: unhandled})
	mc, ok := metered.(*meteredUdpConn)
	if !ok {
		t.Fatalf("newMeteredConn returned %T, want *meteredUdpConn", metered)
	}
	if !mc.skipRead {
		t.Fatal("shared connection does not have skipRead set")
	}

	ingress := ingressTrafficMeter.Snapshot().Count()
	buf := make([]byte, 16)
	n, _, err := metered.ReadFromUDP(buf)
	if err != nil || n != 6 {
		t.Fatalf("ReadFromUDP = (%d, %v), want (6, nil)", n, err)
	}
	if got := ingressTrafficMeter.Snapshot().Count() - ingress; got != 0 {
		t.Errorf("shared ingress meter delta = %d, want 0", got)
	}
}

func TestMeteredConnEgressDiscoveryVersions(t *testing.T) {
	restore := useInactiveTrafficMeters(t)
	defer restore()

	addr := &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 30303}

	makeNode := func(key *ecdsa.PrivateKey) *enode.LocalNode {
		db, err := enode.OpenDB("")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		ln := enode.NewLocalNode(db, key)
		ln.SetStaticIP(net.IP{127, 0, 0, 1})
		ln.SetFallbackUDP(30303)
		return ln
	}
	v4key := newkey()
	v4, err := ListenV4(newpipe(), makeNode(v4key), Config{PrivateKey: v4key, PingInterval: 1000 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer v4.Close()

	v5key := newkey()
	v5, err := ListenV5(newpipe(), makeNode(v5key), Config{PrivateKey: v5key, PingInterval: 1000 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer v5.Close()

	tests := []struct {
		name    string
		conn    UDPConn
		payload []byte
	}{
		{"v4", v4.conn, []byte("v4")},
		{"v5", v5.conn, []byte("v5")},
	}
	for _, tt := range tests {
		mc, ok := tt.conn.(*meteredUdpConn)
		if !ok {
			t.Errorf("%s connection type = %T, want *meteredUdpConn", tt.name, tt.conn)
			continue
		}
		if mc.skipRead {
			t.Errorf("%s standalone connection has skipRead set", tt.name)
		}
		before := egressTrafficMeter.Snapshot().Count()
		n, err := mc.WriteToUDP(tt.payload, addr)
		if err != nil || n != len(tt.payload) {
			t.Fatalf("%s WriteToUDP = (%d, %v), want (%d, nil)", tt.name, n, err, len(tt.payload))
		}
		if got := egressTrafficMeter.Snapshot().Count() - before; got != int64(len(tt.payload)) {
			t.Errorf("%s egress meter delta = %d, want %d", tt.name, got, len(tt.payload))
		}
	}
}
