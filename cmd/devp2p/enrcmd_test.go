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
	defer func() { lookupNetIP = origLookup }()

	for _, tc := range []struct {
		name    string
		answers []string
		want    string
		wantErr bool
	}{
		{"ipv6-first", []string{"2001:db8::1", "::ffff:192.0.2.1"}, "2001:db8::1", false},
		{"ipv4-first", []string{"198.51.100.1", "2001:db8::1"}, "198.51.100.1", false},
		{"mapped-ipv4-first", []string{"::ffff:192.0.2.1", "2001:db8::1"}, "192.0.2.1", false},
		{"unspecified-ipv6-skipped", []string{"::", "2001:db8::1"}, "2001:db8::1", false},
		{"unspecified-ipv4-skipped", []string{"0.0.0.0", "198.51.100.1"}, "198.51.100.1", false},
		{"multicast-skipped", []string{"224.0.0.1", "198.51.100.1"}, "198.51.100.1", false},
		{"zoned-skipped", []string{"fe80::1%eth0", "2001:db8::1"}, "2001:db8::1", false},
		{"only-unusable", []string{"::", "0.0.0.0", "224.0.0.1", "fe80::1%eth0"}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookupNetIP = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
				if network != "ip" || name != "node.example" {
					t.Fatalf("unexpected lookup: %s %s", network, name)
				}
				var addrs []netip.Addr
				for _, answer := range tc.answers {
					addrs = append(addrs, netip.MustParseAddr(answer))
				}
				return addrs, nil
			}
			resolved, err := resolveNodeHostname(node)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got node %v", resolved)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveNodeHostname failed: %v", err)
			}
			if resolved.IP().String() != tc.want {
				t.Fatalf("resolved IP: have %v, want %s", resolved.IP(), tc.want)
			}
			if resolved.ID() != node.ID() || resolved.Hostname() != node.Hostname() || resolved.TCP() != node.TCP() || resolved.UDP() != node.UDP() {
				t.Fatalf("resolved node changed identity or endpoint: %v", resolved)
			}
		})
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
