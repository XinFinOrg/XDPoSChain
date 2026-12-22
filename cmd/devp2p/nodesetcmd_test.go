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

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
)

func TestResolveNodesetHostnames(t *testing.T) {
	key1, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	key2, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hostnameNode := enode.NewV4(&key1.PublicKey, nil, 30303, 30303).WithHostname("node.example")
	ipNode := enode.NewV4(&key2.PublicKey, net.IP{192, 0, 2, 2}, 30303, 30303)
	ns := nodeSet{
		hostnameNode.ID(): {N: hostnameNode},
		ipNode.ID():       {N: ipNode},
	}
	origLookup := lookupNetIP
	lookupNetIP = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		if network != "ip" || name != "node.example" {
			t.Fatalf("unexpected lookup: %s %s", network, name)
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	}
	defer func() { lookupNetIP = origLookup }()

	resolved, err := resolveNodesetHostnames(ns)
	if err != nil {
		t.Fatalf("resolveNodesetHostnames failed: %v", err)
	}
	filter, err := ipFilter([]string{"192.0.2.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []enode.ID{hostnameNode.ID(), ipNode.ID()} {
		n, ok := resolved[id]
		if !ok || !filter(n) {
			t.Fatalf("IP filter dropped node %v after hostname resolution", id)
		}
	}
	resolvedNode := resolved[hostnameNode.ID()].N
	if resolvedNode.Hostname() != "" {
		t.Fatalf("hostname was preserved after resolution: %q", resolvedNode.Hostname())
	}
	text, err := resolvedNode.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(text), "192.0.2.1") || strings.Contains(string(text), "node.example") {
		t.Fatalf("resolved node URL %q does not pin the checked address", text)
	}
	reparsed, err := enode.Parse(enode.ValidSchemes, string(text))
	if err != nil {
		t.Fatal(err)
	}
	if reparsed.IPAddr().String() != "192.0.2.1" {
		t.Fatalf("re-parsed node IP: have %v, want 192.0.2.1", reparsed.IPAddr())
	}
}

func TestResolveNodesetHostnamesError(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hostnameNode := enode.NewV4(&key.PublicKey, nil, 30303, 30303).WithHostname("node.example")
	origLookup := lookupNetIP
	lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, errors.New("DNS unavailable")
	}
	defer func() { lookupNetIP = origLookup }()

	ns := nodeSet{hostnameNode.ID(): {N: hostnameNode}}
	if _, err := resolveNodesetHostnames(ns); err == nil {
		t.Fatal("resolveNodesetHostnames succeeded with an unresolvable hostname")
	}
}

func TestResolveNodesetHostnamesMissingRecord(t *testing.T) {
	id := enode.ID{0x01}
	ns := nodeSet{id: {}}
	if _, err := resolveNodesetHostnames(ns); err == nil {
		t.Fatal("resolveNodesetHostnames succeeded with a missing record")
	} else if !strings.Contains(err.Error(), id.String()) {
		t.Fatalf("error does not identify node %v: %v", id, err)
	}
}
