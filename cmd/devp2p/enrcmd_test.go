// Copyright 2026 The go-ethereum Authors
// This file is part of go-ethereum.
//
// go-ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// go-ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with go-ethereum. If not, see <http://www.gnu.org/licenses/>.

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
)

func TestResolveNodeHostname(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	node := enode.NewV4(&key.PublicKey, nil, 30303, 30303).WithHostname("node.example")
	origLookup := lookupNetIP
	lookupNetIP = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		if network != "ip" || name != "node.example" {
			t.Fatalf("unexpected lookup: %s %s", network, name)
		}
		return []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("::ffff:192.0.2.1")}, nil
	}
	defer func() { lookupNetIP = origLookup }()

	resolved, err := resolveNodeHostname(node)
	if err != nil {
		t.Fatalf("resolveNodeHostname failed: %v", err)
	}
	if resolved.IP().String() != "192.0.2.1" {
		t.Fatalf("resolved IP: have %v, want 192.0.2.1", resolved.IP())
	}
	if resolved.ID() != node.ID() || resolved.Hostname() != node.Hostname() || resolved.TCP() != node.TCP() || resolved.UDP() != node.UDP() {
		t.Fatalf("resolved node changed identity or endpoint: %v", resolved)
	}

	calls := 0
	lookupNetIP = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		calls++
		return nil, errors.New("unexpected lookup")
	}
	ipNode := enode.NewV4(&key.PublicKey, net.IP{127, 0, 0, 1}, 30303, 30303)
	same, err := resolveNodeHostname(ipNode)
	if err != nil {
		t.Fatalf("resolveNodeHostname failed for IP node: %v", err)
	}
	if same != ipNode || calls != 0 {
		t.Fatal("IP node was resolved or modified")
	}
}
