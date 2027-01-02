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
	"net/netip"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
)

type crawlTestResolver struct {
	nodes []*enode.Node
}

func (r *crawlTestResolver) RequestENR(n *enode.Node) (*enode.Node, error) {
	r.nodes = append(r.nodes, n)
	return n, nil
}

func TestCrawlerUnresolvedHostnamePreservesInput(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hostnameNode := enode.NewV4(&key.PublicKey, nil, 30303, 30303).WithHostname("node.example")
	input := nodeSet{
		hostnameNode.ID(): {N: hostnameNode, Seq: hostnameNode.Seq(), Score: 4},
	}
	resolver := new(crawlTestResolver)
	c, err := newCrawler(input, nil, resolver)
	if err != nil {
		t.Fatal(err)
	}

	origLookup := lookupNetIP
	lookupNetIP = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return nil, errors.New("DNS unavailable")
	}
	defer func() { lookupNetIP = origLookup }()

	if status := c.updateNode(hostnameNode); status != nodeSkipIncompat {
		t.Fatalf("updateNode status: have %d, want %d", status, nodeSkipIncompat)
	}
	got, ok := c.output[hostnameNode.ID()]
	if !ok || got.Score != 4 || got.N != hostnameNode {
		t.Fatalf("input record was not preserved: %+v", got)
	}
	if len(resolver.nodes) != 0 {
		t.Fatalf("resolver called %d times for unresolved hostname", len(resolver.nodes))
	}

	lookupNetIP = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	}
	c2, err := newCrawler(nodeSet{
		hostnameNode.ID(): {N: hostnameNode, Seq: hostnameNode.Seq(), Score: 4},
	}, nil, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if status := c2.updateNode(hostnameNode); status != nodeAdded {
		t.Fatalf("updateNode status: have %d, want %d", status, nodeAdded)
	}
	if len(resolver.nodes) != 1 || resolver.nodes[0].IP().String() != "192.0.2.1" {
		t.Fatalf("resolver did not receive resolved node: %v", resolver.nodes)
	}
}
