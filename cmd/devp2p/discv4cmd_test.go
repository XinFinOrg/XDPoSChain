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
	"flag"
	"net/netip"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
	"github.com/urfave/cli/v2"
)

func TestParseBootnodesKeepsHostnameUnresolved(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	node := enode.NewV4(&key.PublicKey, nil, 30303, 30304).WithHostname("boot.example")
	origLookup := lookupNetIP
	lookupNetIP = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		t.Fatalf("unexpected lookup during bootnode parsing: %s %s", network, name)
		return nil, errors.New("unexpected lookup")
	}
	defer func() { lookupNetIP = origLookup }()

	set := flag.NewFlagSet("parse-bootnodes", flag.ContinueOnError)
	set.String(bootnodesFlag.Name, "", "")
	if err := set.Set(bootnodesFlag.Name, node.String()); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	nodes, err := parseBootnodes(ctx)
	if err != nil {
		t.Fatalf("parseBootnodes failed: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("parsed %d bootnodes, want 1", len(nodes))
	}
	got := nodes[0]
	if got.ID() != node.ID() || got.Hostname() != "boot.example" || got.IPAddr().IsValid() || got.TCP() != 30303 || got.UDP() != 30304 {
		t.Fatalf("parsed bootnode: id %v hostname %q ip %v tcp %d udp %d", got.ID(), got.Hostname(), got.IPAddr(), got.TCP(), got.UDP())
	}
}

func TestResolveV4TestRemote(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hostnameNode := enode.NewV4(&key.PublicKey, nil, 30303, 30304).WithHostname("node.example")
	remote := hostnameNode.String()

	origLookup := lookupNetIP
	lookupNetIP = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		if network != "ip" || name != "node.example" {
			t.Fatalf("unexpected lookup: %s %s", network, name)
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	}
	defer func() { lookupNetIP = origLookup }()

	resolved, err := resolveV4TestRemote(remote)
	if err != nil {
		t.Fatalf("resolveV4TestRemote failed: %v", err)
	}
	parsed, err := enode.ParseV4(resolved)
	if err != nil {
		t.Fatalf("can't parse resolved remote %q: %v", resolved, err)
	}
	if parsed.IP().String() != "192.0.2.1" || parsed.TCP() != 30303 || parsed.UDP() != 30304 {
		t.Fatalf("resolved remote has IP %v ports %d/%d, want 192.0.2.1 30303/30304", parsed.IP(), parsed.TCP(), parsed.UDP())
	}
	if parsed.Hostname() != "" {
		t.Fatalf("resolved remote still carries hostname %q", parsed.Hostname())
	}
	if parsed.ID() != hostnameNode.ID() {
		t.Fatalf("resolved remote ID mismatch")
	}

	incomplete := enode.NewV4(&key.PublicKey, nil, 0, 0).String()
	out, err := resolveV4TestRemote(incomplete)
	if err != nil {
		t.Fatalf("resolveV4TestRemote failed for incomplete node: %v", err)
	}
	if out != incomplete {
		t.Fatalf("incomplete remote changed: have %q, want %q", out, incomplete)
	}

	const enrRemote = "enr:example-record"
	out, err = resolveV4TestRemote(enrRemote)
	if err != nil {
		t.Fatalf("resolveV4TestRemote failed for enr remote: %v", err)
	}
	if out != enrRemote {
		t.Fatalf("enr remote changed: have %q, want %q", out, enrRemote)
	}

	lookupNetIP = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return nil, errors.New("DNS unavailable")
	}
	if _, err := resolveV4TestRemote(remote); err == nil {
		t.Fatal("resolveV4TestRemote did not fail when DNS lookup failed")
	}
}
