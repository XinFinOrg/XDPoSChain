// Copyright 2015 The go-ethereum Authors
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
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common/mclock"
	"github.com/XinFinOrg/XDPoSChain/internal/testlog"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
	"github.com/XinFinOrg/XDPoSChain/p2p/enr"
	"github.com/XinFinOrg/XDPoSChain/p2p/netutil"
)

// This test checks that dynamic dials are launched from discovery results.
func TestDialSchedDynDial(t *testing.T) {
	t.Parallel()

	config := dialConfig{
		maxActiveDials: 5,
		maxDialPeers:   4,
	}
	runDialTest(t, config, []dialTestRound{
		// 3 out of 4 peers are connected, leaving 2 dial slots.
		// 9 nodes are discovered, but only 2 are dialed.
		{
			peersAdded: []*conn{
				{flags: staticDialedConn, node: newNode(uintID(0x00), "")},
				{flags: dynDialedConn, node: newNode(uintID(0x01), "")},
				{flags: dynDialedConn, node: newNode(uintID(0x02), "")},
			},
			discovered: []*enode.Node{
				newNode(uintID(0x00), "127.0.0.1:30303"), // not dialed because already connected as static peer
				newNode(uintID(0x02), "127.0.0.1:30303"), // ...
				newNode(uintID(0x03), "127.0.0.1:30303"),
				newNode(uintID(0x04), "127.0.0.1:30303"),
				newNode(uintID(0x05), "127.0.0.1:30303"), // not dialed because there are only two slots
				newNode(uintID(0x06), "127.0.0.1:30303"), // ...
				newNode(uintID(0x07), "127.0.0.1:30303"), // ...
				newNode(uintID(0x08), "127.0.0.1:30303"), // ...
			},
			wantNewDials: []*enode.Node{
				newNode(uintID(0x03), "127.0.0.1:30303"),
				newNode(uintID(0x04), "127.0.0.1:30303"),
			},
		},

		// One dial completes, freeing one dial slot.
		{
			failed: []enode.ID{
				uintID(0x04),
			},
			wantNewDials: []*enode.Node{
				newNode(uintID(0x05), "127.0.0.1:30303"),
			},
		},

		// Dial to 0x03 completes, filling the last remaining peer slot.
		{
			succeeded: []enode.ID{
				uintID(0x03),
			},
			failed: []enode.ID{
				uintID(0x05),
			},
			discovered: []*enode.Node{
				newNode(uintID(0x09), "127.0.0.1:30303"), // not dialed because there are no free slots
			},
		},

		// 3 peers drop off, creating 6 dial slots. Check that 5 of those slots
		// (i.e. up to maxActiveDialTasks) are used.
		{
			peersRemoved: []enode.ID{
				uintID(0x00),
				uintID(0x01),
				uintID(0x02),
			},
			discovered: []*enode.Node{
				newNode(uintID(0x0a), "127.0.0.1:30303"),
				newNode(uintID(0x0b), "127.0.0.1:30303"),
				newNode(uintID(0x0c), "127.0.0.1:30303"),
				newNode(uintID(0x0d), "127.0.0.1:30303"),
				newNode(uintID(0x0f), "127.0.0.1:30303"),
			},
			wantNewDials: []*enode.Node{
				newNode(uintID(0x06), "127.0.0.1:30303"),
				newNode(uintID(0x07), "127.0.0.1:30303"),
				newNode(uintID(0x08), "127.0.0.1:30303"),
				newNode(uintID(0x09), "127.0.0.1:30303"),
				newNode(uintID(0x0a), "127.0.0.1:30303"),
			},
		},
	})
}

// This test checks that candidates that do not match the netrestrict list are not dialed.
func TestDialSchedNetRestrict(t *testing.T) {
	t.Parallel()

	nodes := []*enode.Node{
		newNode(uintID(0x01), "127.0.0.1:30303"),
		newNode(uintID(0x02), "127.0.0.2:30303"),
		newNode(uintID(0x03), "127.0.0.3:30303"),
		newNode(uintID(0x04), "127.0.0.4:30303"),
		newNode(uintID(0x05), "127.0.2.5:30303"),
		newNode(uintID(0x06), "127.0.2.6:30303"),
		newNode(uintID(0x07), "127.0.2.7:30303"),
		newNode(uintID(0x08), "127.0.2.8:30303"),
	}
	config := dialConfig{
		netRestrict:    new(netutil.Netlist),
		maxActiveDials: 10,
		maxDialPeers:   10,
	}
	config.netRestrict.Add("127.0.2.0/24")
	runDialTest(t, config, []dialTestRound{
		{
			discovered:   nodes,
			wantNewDials: nodes[4:8],
		},
		{
			succeeded: []enode.ID{
				nodes[4].ID(),
				nodes[5].ID(),
				nodes[6].ID(),
				nodes[7].ID(),
			},
		},
	})
}

// This test checks that candidates contained in the peer denylist are not dialed.
func TestDialSchedDenylist(t *testing.T) {
	t.Parallel()

	nodes := []*enode.Node{
		newNode(uintID(0x01), "127.0.0.1:30303"),
		newNode(uintID(0x02), "127.0.0.2:30303"),
		newNode(uintID(0x03), "127.0.0.3:30303"),
		newNode(uintID(0x04), "127.0.0.4:30303"),
	}
	config := dialConfig{
		denyPeers: map[enode.ID]struct{}{
			uintID(0x01): {},
			uintID(0x03): {},
		},
		maxActiveDials: 10,
		maxDialPeers:   10,
	}
	runDialTest(t, config, []dialTestRound{
		{
			discovered:   nodes,
			wantNewDials: []*enode.Node{nodes[1], nodes[3]},
		},
		{
			succeeded: []enode.ID{
				nodes[1].ID(),
				nodes[3].ID(),
			},
		},
	})
}

// This test checks that only candidates contained in the peer allowlist are dialed.
func TestDialSchedAllowlist(t *testing.T) {
	t.Parallel()

	nodes := []*enode.Node{
		newNode(uintID(0x01), "127.0.0.1:30303"),
		newNode(uintID(0x02), "127.0.0.2:30303"),
		newNode(uintID(0x03), "127.0.0.3:30303"),
		newNode(uintID(0x04), "127.0.0.4:30303"),
	}
	config := dialConfig{
		allowPeers: map[enode.ID]struct{}{
			uintID(0x02): {},
			uintID(0x04): {},
		},
		maxActiveDials: 10,
		maxDialPeers:   10,
	}
	runDialTest(t, config, []dialTestRound{
		{
			discovered:   nodes,
			wantNewDials: []*enode.Node{nodes[1], nodes[3]},
		},
		{
			succeeded: []enode.ID{
				nodes[1].ID(),
				nodes[3].ID(),
			},
		},
	})
}

// This test checks that static nodes contained in the peer denylist are not dialed.
func TestDialSchedDenylistStatic(t *testing.T) {
	t.Parallel()

	nodes := []*enode.Node{
		newNode(uintID(0x01), "127.0.0.1:30303"),
		newNode(uintID(0x02), "127.0.0.2:30303"),
		newNode(uintID(0x03), "127.0.0.3:30303"),
		newNode(uintID(0x04), "127.0.0.4:30303"),
	}
	config := dialConfig{
		denyPeers: map[enode.ID]struct{}{
			uintID(0x01): {},
			uintID(0x03): {},
		},
		maxActiveDials: 10,
		maxDialPeers:   10,
	}
	runDialTest(t, config, []dialTestRound{
		{
			update: func(d *dialScheduler) {
				for _, node := range nodes {
					d.addStatic(node)
				}
			},
			wantNewDials: []*enode.Node{nodes[1], nodes[3]},
		},
		{
			succeeded: []enode.ID{
				nodes[1].ID(),
				nodes[3].ID(),
			},
		},
	})
}

// This test checks that only static nodes contained in the peer allowlist are dialed.
func TestDialSchedAllowlistStatic(t *testing.T) {
	t.Parallel()

	nodes := []*enode.Node{
		newNode(uintID(0x01), "127.0.0.1:30303"),
		newNode(uintID(0x02), "127.0.0.2:30303"),
		newNode(uintID(0x03), "127.0.0.3:30303"),
		newNode(uintID(0x04), "127.0.0.4:30303"),
	}
	config := dialConfig{
		allowPeers: map[enode.ID]struct{}{
			uintID(0x02): {},
			uintID(0x04): {},
		},
		maxActiveDials: 10,
		maxDialPeers:   10,
	}
	runDialTest(t, config, []dialTestRound{
		{
			update: func(d *dialScheduler) {
				for _, node := range nodes {
					d.addStatic(node)
				}
			},
			wantNewDials: []*enode.Node{nodes[1], nodes[3]},
		},
		{
			succeeded: []enode.ID{
				nodes[1].ID(),
				nodes[3].ID(),
			},
		},
	})
}

// This test checks that static dials work and obey the limits.
func TestDialSchedStaticDial(t *testing.T) {
	t.Parallel()

	config := dialConfig{
		maxActiveDials: 5,
		maxDialPeers:   4,
	}
	runDialTest(t, config, []dialTestRound{
		// Static dials are launched for the nodes that
		// aren't yet connected.
		{
			peersAdded: []*conn{
				{flags: dynDialedConn, node: newNode(uintID(0x01), "127.0.0.1:30303")},
				{flags: dynDialedConn, node: newNode(uintID(0x02), "127.0.0.2:30303")},
			},
			update: func(d *dialScheduler) {
				// These two are not dialed because they're already connected
				// as dynamic peers.
				d.addStatic(newNode(uintID(0x01), "127.0.0.1:30303"))
				d.addStatic(newNode(uintID(0x02), "127.0.0.2:30303"))
				// These nodes will be dialed:
				d.addStatic(newNode(uintID(0x03), "127.0.0.3:30303"))
				d.addStatic(newNode(uintID(0x04), "127.0.0.4:30303"))
				d.addStatic(newNode(uintID(0x05), "127.0.0.5:30303"))
				d.addStatic(newNode(uintID(0x06), "127.0.0.6:30303"))
				d.addStatic(newNode(uintID(0x07), "127.0.0.7:30303"))
				d.addStatic(newNode(uintID(0x08), "127.0.0.8:30303"))
				d.addStatic(newNode(uintID(0x09), "127.0.0.9:30303"))
			},
			wantNewDials: []*enode.Node{
				newNode(uintID(0x03), "127.0.0.3:30303"),
				newNode(uintID(0x04), "127.0.0.4:30303"),
				newNode(uintID(0x05), "127.0.0.5:30303"),
				newNode(uintID(0x06), "127.0.0.6:30303"),
			},
		},
		// Dial to 0x03 completes, filling a peer slot. One slot remains,
		// two dials are launched to attempt to fill it.
		{
			succeeded: []enode.ID{
				uintID(0x03),
			},
			failed: []enode.ID{
				uintID(0x04),
				uintID(0x05),
				uintID(0x06),
			},
			wantResolves: map[enode.ID]*enode.Node{
				uintID(0x04): nil,
				uintID(0x05): nil,
				uintID(0x06): nil,
			},
			wantNewDials: []*enode.Node{
				newNode(uintID(0x08), "127.0.0.8:30303"),
				newNode(uintID(0x09), "127.0.0.9:30303"),
			},
		},
		// Peer 0x01 drops and 0x07 connects as inbound peer.
		// Only 0x01 is dialed.
		{
			peersAdded: []*conn{
				{flags: inboundConn, node: newNode(uintID(0x07), "127.0.0.7:30303")},
			},
			peersRemoved: []enode.ID{
				uintID(0x01),
			},
			wantNewDials: []*enode.Node{
				newNode(uintID(0x01), "127.0.0.1:30303"),
			},
		},
	})
}

// This test checks that removing static nodes stops connecting to them.
func TestDialSchedRemoveStatic(t *testing.T) {
	t.Parallel()

	config := dialConfig{
		maxActiveDials: 1,
		maxDialPeers:   1,
	}
	runDialTest(t, config, []dialTestRound{
		// Add static nodes.
		{
			update: func(d *dialScheduler) {
				d.addStatic(newNode(uintID(0x01), "127.0.0.1:30303"))
				d.addStatic(newNode(uintID(0x02), "127.0.0.2:30303"))
				d.addStatic(newNode(uintID(0x03), "127.0.0.3:30303"))
			},
			wantNewDials: []*enode.Node{
				newNode(uintID(0x01), "127.0.0.1:30303"),
			},
		},
		// Dial to 0x01 fails.
		{
			failed: []enode.ID{
				uintID(0x01),
			},
			wantResolves: map[enode.ID]*enode.Node{
				uintID(0x01): nil,
			},
			wantNewDials: []*enode.Node{
				newNode(uintID(0x02), "127.0.0.2:30303"),
			},
		},
		// All static nodes are removed. 0x01 is in history, 0x02 is being
		// dialed, 0x03 is in staticPool.
		{
			update: func(d *dialScheduler) {
				d.removeStatic(newNode(uintID(0x01), "127.0.0.1:30303"))
				d.removeStatic(newNode(uintID(0x02), "127.0.0.2:30303"))
				d.removeStatic(newNode(uintID(0x03), "127.0.0.3:30303"))
			},
			failed: []enode.ID{
				uintID(0x02),
			},
			wantResolves: map[enode.ID]*enode.Node{
				uintID(0x02): nil,
			},
		},
		// Since all static nodes are removed, they should not be dialed again.
		{}, {}, {},
	})
}

// This test checks that static dials are selected at random.
func TestDialSchedManyStaticNodes(t *testing.T) {
	t.Parallel()

	config := dialConfig{maxDialPeers: 2}
	runDialTest(t, config, []dialTestRound{
		{
			peersAdded: []*conn{
				{flags: dynDialedConn, node: newNode(uintID(0xFFFE), "")},
				{flags: dynDialedConn, node: newNode(uintID(0xFFFF), "")},
			},
			update: func(d *dialScheduler) {
				for id := uint16(0); id < 2000; id++ {
					n := newNode(uintID(id), "127.0.0.1:30303")
					d.addStatic(n)
				}
			},
		},
		{
			peersRemoved: []enode.ID{
				uintID(0xFFFE),
				uintID(0xFFFF),
			},
			wantNewDials: []*enode.Node{
				newNode(uintID(0x0085), "127.0.0.1:30303"),
				newNode(uintID(0x02dc), "127.0.0.1:30303"),
				newNode(uintID(0x0285), "127.0.0.1:30303"),
				newNode(uintID(0x00cb), "127.0.0.1:30303"),
			},
		},
	})
}

// This test checks that past dials are not retried for some time.
func TestDialSchedHistory(t *testing.T) {
	t.Parallel()

	config := dialConfig{
		maxActiveDials: 3,
		maxDialPeers:   3,
	}
	runDialTest(t, config, []dialTestRound{
		{
			update: func(d *dialScheduler) {
				d.addStatic(newNode(uintID(0x01), "127.0.0.1:30303"))
				d.addStatic(newNode(uintID(0x02), "127.0.0.2:30303"))
				d.addStatic(newNode(uintID(0x03), "127.0.0.3:30303"))
			},
			wantNewDials: []*enode.Node{
				newNode(uintID(0x01), "127.0.0.1:30303"),
				newNode(uintID(0x02), "127.0.0.2:30303"),
				newNode(uintID(0x03), "127.0.0.3:30303"),
			},
		},
		// No new tasks are launched in this round because all static
		// nodes are either connected or still being dialed.
		{
			succeeded: []enode.ID{
				uintID(0x01),
				uintID(0x02),
			},
			failed: []enode.ID{
				uintID(0x03),
			},
			wantResolves: map[enode.ID]*enode.Node{
				uintID(0x03): nil,
			},
		},
		// Nothing happens in this round because we're waiting for
		// node 0x3's history entry to expire.
		{},
		// The cache entry for node 0x03 has expired and is retried.
		{
			wantNewDials: []*enode.Node{
				newNode(uintID(0x03), "127.0.0.3:30303"),
			},
		},
	})
}

func TestDialSchedResolve(t *testing.T) {
	t.Parallel()

	config := dialConfig{
		maxActiveDials: 1,
		maxDialPeers:   1,
	}
	node := newNode(uintID(0x01), "")
	resolved := newNode(uintID(0x01), "127.0.0.1:30303")
	resolved2 := newNode(uintID(0x01), "127.0.0.55:30303")
	runDialTest(t, config, []dialTestRound{
		{
			update: func(d *dialScheduler) {
				d.addStatic(node)
			},
			wantResolves: map[enode.ID]*enode.Node{
				uintID(0x01): resolved,
			},
			wantNewDials: []*enode.Node{
				resolved,
			},
		},
		{
			failed: []enode.ID{
				uintID(0x01),
			},
			wantResolves: map[enode.ID]*enode.Node{
				uintID(0x01): resolved2,
			},
			wantNewDials: []*enode.Node{
				resolved2,
			},
		},
	})
}

func TestDialSchedDNSHostname(t *testing.T) {
	t.Parallel()

	config := dialConfig{
		maxActiveDials: 1,
		maxDialPeers:   1,
	}
	node := newNode(uintID(0x01), ":30303").WithHostname("node-hostname")
	resolved := newNode(uintID(0x01), "1.2.3.4:30303").WithHostname("node-hostname")
	runDialTest(t, config, []dialTestRound{
		{
			update: func(d *dialScheduler) {
				d.dnsLookupFunc = func(ctx context.Context, network string, name string) ([]netip.Addr, error) {
					if name != "node-hostname" {
						t.Error("wrong hostname in DNS lookup:", name)
					}
					result := []netip.Addr{netip.MustParseAddr("1.2.3.4")}
					return result, nil
				}
				d.addStatic(node)
			},
			wantNewDials: []*enode.Node{
				resolved,
			},
		},
	})
}

func TestDialSchedDNSHostnameIPv6Preferred(t *testing.T) {
	t.Parallel()

	config := dialConfig{
		maxActiveDials: 1,
		maxDialPeers:   1,
	}
	id := uintID(0x01)
	node := newNode(id, ":30303").WithHostname("node-hostname")
	ip4 := netip.MustParseAddr("192.0.2.1")
	ip6 := netip.MustParseAddr("2001:db8::1")
	var rec enr.Record
	rec.Set(enr.TCP(30303))
	rec.Set(enr.UDP(30303))
	resolved, err := enode.SignNull(&rec, id).WithHostname("node-hostname").WithIPs(ip4, ip6)
	if err != nil {
		t.Fatalf("WithIPs failed: %v", err)
	}
	resolved = resolved.WithPreferredIP(ip6)
	runDialTest(t, config, []dialTestRound{
		{
			update: func(d *dialScheduler) {
				d.dnsLookupFunc = func(ctx context.Context, network string, name string) ([]netip.Addr, error) {
					if name != "node-hostname" {
						t.Error("wrong hostname in DNS lookup:", name)
					}
					return []netip.Addr{ip6, ip4}, nil
				}
				d.addStatic(node)
			},
			wantNewDials: []*enode.Node{
				resolved,
			},
		},
		{
			succeeded: []enode.ID{
				id,
			},
		},
	})
}

func TestDialSchedDNSHostnamePreserveAcrossResolve(t *testing.T) {
	t.Parallel()

	config := dialConfig{
		maxActiveDials: 1,
		maxDialPeers:   1,
	}
	node := newNode(uintID(0x01), ":30303").WithHostname("node-hostname")
	resolved := newNode(uintID(0x01), "127.0.0.1:30303")
	resolved2 := newNode(uintID(0x01), "127.0.0.55:30303")
	runDialTest(t, config, []dialTestRound{
		{
			update: func(d *dialScheduler) {
				d.dnsLookupFunc = func(ctx context.Context, network string, name string) ([]netip.Addr, error) {
					return nil, errors.New("dns lookup failed")
				}
				d.addStatic(node)
			},
			wantResolves: map[enode.ID]*enode.Node{
				uintID(0x01): resolved,
			},
			wantNewDials: []*enode.Node{
				resolved.WithHostname("node-hostname"),
			},
		},
		{
			failed: []enode.ID{
				uintID(0x01),
			},
			wantResolves: map[enode.ID]*enode.Node{
				uintID(0x01): resolved2,
			},
			wantNewDials: []*enode.Node{
				resolved2.WithHostname("node-hostname"),
			},
		},
	})
}

func TestDialSchedDNSHostnameNetRestrict(t *testing.T) {
	t.Parallel()

	var restrict netutil.Netlist
	restrict.Add("127.0.2.0/24")
	config := dialConfig{
		netRestrict:    &restrict,
		maxActiveDials: 2,
		maxDialPeers:   2,
	}
	node := newNode(uintID(0x02), ":30303").WithHostname("node-hostname")
	resolved := newNode(uintID(0x02), "127.0.2.5:30303").WithHostname("node-hostname")
	runDialTest(t, config, []dialTestRound{
		{
			update: func(d *dialScheduler) {
				d.dnsLookupFunc = func(ctx context.Context, network string, name string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr("127.0.2.5")}, nil
				}
				d.addStatic(node)
			},
			wantNewDials: []*enode.Node{
				resolved,
			},
		},
		{
			succeeded: []enode.ID{
				uintID(0x02),
			},
		},
	})
}

func TestDialSchedDNSHostnameNetRestrictDenied(t *testing.T) {
	t.Parallel()

	var restrict netutil.Netlist
	restrict.Add("127.0.2.0/24")
	config := dialConfig{
		netRestrict:    &restrict,
		maxActiveDials: 1,
		maxDialPeers:   1,
	}
	node := newNode(uintID(0x02), ":30303").WithHostname("node-hostname")
	runDialTest(t, config, []dialTestRound{
		{
			update: func(d *dialScheduler) {
				d.dnsLookupFunc = func(ctx context.Context, network string, name string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr("127.0.0.9")}, nil
				}
				d.addStatic(node)
			},
		},
	})
}

func TestDialSchedDNSHostnameNetRestrictDeniedThenAllowed(t *testing.T) {
	t.Parallel()

	var restrict netutil.Netlist
	restrict.Add("127.0.2.0/24")
	node := newNode(uintID(0x02), ":30303").WithHostname("node-hostname")
	resolved := newNode(uintID(0x02), "127.0.2.5:30303").WithHostname("node-hostname")

	var (
		answerMu sync.Mutex
		answer   = netip.MustParseAddr("127.0.0.9")
	)
	dialDone := make(chan enode.ID, 1)
	config := dialConfig{
		netRestrict:    &restrict,
		maxActiveDials: 1,
		maxDialPeers:   1,
		dialDone: func(task *dialTask) {
			select {
			case dialDone <- task.dest().ID():
			default:
			}
		},
	}
	runDialTest(t, config, []dialTestRound{
		{
			update: func(d *dialScheduler) {
				d.dnsLookupFunc = func(ctx context.Context, network string, name string) ([]netip.Addr, error) {
					answerMu.Lock()
					defer answerMu.Unlock()
					return []netip.Addr{answer}, nil
				}
				d.addStatic(node)
			},
			wait: func() {
				select {
				case id := <-dialDone:
					if id != node.ID() {
						t.Fatalf("denied dial completed for unexpected node %v", id)
					}
				case <-time.After(time.Second):
					t.Fatal("timed out waiting for denied dial attempt to complete")
				}
				// Only expose the allowed address after the denied attempt finished.
				answerMu.Lock()
				answer = netip.MustParseAddr("127.0.2.5")
				answerMu.Unlock()
			},
		},
		{},
		{},
		{
			wantNewDials: []*enode.Node{
				resolved,
			},
		},
		{
			succeeded: []enode.ID{
				uintID(0x02),
			},
		},
	})
}

func TestDialSchedDNSHostnameNetRestrictFiltersCandidates(t *testing.T) {
	t.Parallel()

	var restrict netutil.Netlist
	restrict.Add("127.0.2.0/24")
	config := dialConfig{
		netRestrict:    &restrict,
		maxActiveDials: 2,
		maxDialPeers:   2,
	}
	node := newNode(uintID(0x02), ":30303").WithHostname("node-hostname")
	resolved := newNode(uintID(0x02), "127.0.2.5:30303").WithHostname("node-hostname")
	runDialTest(t, config, []dialTestRound{
		{
			update: func(d *dialScheduler) {
				d.dnsLookupFunc = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
					return []netip.Addr{
						netip.MustParseAddr("127.0.0.9"),
						netip.MustParseAddr("127.0.2.5"),
					}, nil
				}
				d.addStatic(node)
			},
			wantNewDials: []*enode.Node{
				resolved,
			},
		},
	})
}

func TestDialTaskNetRestrictSkipsResolveWithoutAddress(t *testing.T) {
	t.Parallel()

	var restrict netutil.Netlist
	restrict.Add("127.0.2.0/24")
	dialer := newDialTestDialer()
	resolver := new(dialTestResolver)
	d := &dialScheduler{
		dialConfig: dialConfig{
			netRestrict: &restrict,
			log:         testlog.Logger(t, log.LvlTrace),
			dialer:      dialer,
			resolver:    resolver,
			clock:       mclock.System{},
		},
		ctx: context.Background(),
		dnsLookupFunc: func(ctx context.Context, network, name string) ([]netip.Addr, error) {
			return nil, errors.New("dns lookup failed")
		},
	}
	task := newDialTask(newNode(uintID(0x01), ":30303").WithHostname("node-hostname"), staticDialedConn)
	task.run(d)

	if len(resolver.calls) != 0 {
		t.Fatalf("unexpected Resolve calls: %v", resolver.calls)
	}
	select {
	case req := <-dialer.init:
		t.Fatalf("unexpected dial to %v", req.n)
	default:
	}
}

func TestDialTaskNetRestrictSkipsDiscoveryRetry(t *testing.T) {
	t.Parallel()

	var restrict netutil.Netlist
	restrict.Add("127.0.2.0/24")
	dialer := &dialRecordDialer{calls: make(chan *enode.Node, 1)}
	resolver := new(dialTestResolver)
	d := &dialScheduler{
		dialConfig: dialConfig{
			netRestrict: &restrict,
			log:         testlog.Logger(t, log.LvlTrace),
			dialer:      dialer,
			resolver:    resolver,
			clock:       mclock.System{},
		},
		ctx: context.Background(),
		dnsLookupFunc: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.2.5")}, nil
		},
	}
	task := newDialTask(newNode(uintID(0x01), ":30303").WithHostname("node-hostname"), staticDialedConn)
	task.run(d)

	select {
	case n := <-dialer.calls:
		if n.IP().String() != "127.0.2.5" {
			t.Fatalf("dialed %v, want 127.0.2.5", n.IP())
		}
	default:
		t.Fatal("dial was not attempted")
	}
	if len(resolver.calls) != 0 {
		t.Fatalf("unexpected Resolve calls: %v", resolver.calls)
	}
}

func TestDialTaskDNSUsesConfiguredEndpoint(t *testing.T) {
	t.Parallel()

	id := uintID(0x01)
	configured := newNode(id, ":30303").WithHostname("node-hostname")
	discovered := newNode(id, "127.0.0.1:30305")
	dialer := newDialTestDialer()
	d := &dialScheduler{
		dialConfig: dialConfig{
			log:    testlog.Logger(t, log.LvlTrace),
			dialer: dialer,
		},
		ctx: context.Background(),
		dnsLookupFunc: func(ctx context.Context, network, name string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("1.2.3.4")}, nil
		},
	}
	task := newDialTask(configured, staticDialedConn)
	task.destPtr.Store(discovered.WithHostname("node-hostname"))
	want := newNode(id, "1.2.3.4:30303").WithHostname("node-hostname")
	done := make(chan struct{})
	go func() {
		defer close(done)
		task.run(d)
	}()
	if err := dialer.waitForDials([]*enode.Node{want}); err != nil {
		t.Fatal(err)
	}
	if err := dialer.completeDials([]enode.ID{id}, errors.New("oops")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("dial task did not finish")
	}
}

func TestDialTaskNetRestrictHostnameDestination(t *testing.T) {
	t.Parallel()

	var restrict netutil.Netlist
	restrict.Add("127.0.2.0/24")
	d := &dialScheduler{
		dialConfig: dialConfig{
			netRestrict: &restrict,
			log:         testlog.Logger(t, log.LvlTrace),
		},
		dialing: make(map[enode.ID]*dialTask),
		peers:   make(map[enode.ID]struct{}),
		static:  make(map[enode.ID]*dialTask),
	}
	// Unresolved static hostname nodes are admitted so DNS resolution can run.
	unresolved := newNode(uintID(0x01), ":30303").WithHostname("node-hostname")
	d.static[unresolved.ID()] = newDialTask(unresolved, staticDialedConn)
	if err := d.checkDial(unresolved); err != nil {
		t.Fatalf("checkDial rejected unresolved static hostname node: %v", err)
	}
	// A resolved static hostname destination is also admitted; its current address
	// is checked immediately before dialing so DNS updates can recover later.
	resolved := newNode(uintID(0x03), "127.0.0.5:30303").WithHostname("node-hostname")
	d.static[resolved.ID()] = newDialTask(resolved, staticDialedConn)
	if err := d.checkDial(resolved); err != nil {
		t.Fatalf("checkDial rejected resolved static hostname node: %v", err)
	}
	// Dynamic hostname candidates are not exempt from netrestrict.
	dynamic := newNode(uintID(0x04), "127.0.0.5:30303").WithHostname("node-hostname")
	if err := d.checkDial(dynamic); !errors.Is(err, errNetRestrict) {
		t.Fatalf("dynamic hostname candidate error: have %v, want %v", err, errNetRestrict)
	}
	// The resolved destination is checked immediately before dialing.
	task := newDialTask(newNode(uintID(0x01), ":30303").WithHostname("node-hostname"), staticDialedConn)
	disallowed := newNode(uintID(0x01), "127.0.0.5:30303").WithHostname("node-hostname")
	if err := task.dial(d, disallowed); !errors.Is(err, errNetRestrict) {
		t.Fatalf("dial error: have %v, want %v", err, errNetRestrict)
	}
}

func TestDialTaskHostnameAllowsUDPOnlyDiscoveryResult(t *testing.T) {
	t.Parallel()

	var rec enr.Record
	rec.Set(enr.IP(net.ParseIP("127.0.0.5")))
	rec.Set(enr.UDP(30303))
	node := enode.SignNull(&rec, uintID(0x01)).WithHostname("node-hostname")

	d := &dialScheduler{
		dialConfig: dialConfig{log: testlog.Logger(t, log.LvlTrace)},
		dialing:    make(map[enode.ID]*dialTask),
		peers:      make(map[enode.ID]struct{}),
		static:     make(map[enode.ID]*dialTask),
	}
	configured := newNode(uintID(0x01), ":30303").WithHostname("node-hostname")
	task := newDialTask(configured, staticDialedConn)
	task.destPtr.Store(node)
	d.static[task.dest().ID()] = task
	if err := d.checkDial(node); err != nil {
		t.Fatalf("checkDial rejected static hostname node without TCP port: %v", err)
	}
	dynamicNode := enode.SignNull(&rec, uintID(0x02)).WithHostname("node-hostname")
	if err := d.checkDial(dynamicNode); !errors.Is(err, errNoPort) {
		t.Fatalf("dynamic hostname candidate error: have %v, want %v", err, errNoPort)
	}
	d.updateStaticPool(task.dest().ID())
	if task.staticPoolIndex < 0 {
		t.Fatal("hostname task with UDP-only discovery result was not returned to static pool")
	}
	if err := task.dial(d, task.dest()); !errors.Is(err, errNoPort) {
		t.Fatalf("dial error: have %v, want %v", err, errNoPort)
	}
}

func TestDialSchedulerCheckDialAllowsWhenNotConnected(t *testing.T) {
	t.Parallel()

	id := uintID(1)
	state := &dialScheduler{
		dialConfig: dialConfig{},
		dialing:    make(map[enode.ID]*dialTask),
		peers:      make(map[enode.ID]struct{}),
	}

	err := state.checkDial(newNode(id, ""))
	if err != nil {
		t.Fatalf("expected dial to be allowed for disconnected peer, got %v", err)
	}
}

func TestDialSchedulerCheckDialRejectsWhenConnected(t *testing.T) {
	t.Parallel()

	id := uintID(1)
	state := &dialScheduler{
		dialConfig: dialConfig{},
		dialing:    make(map[enode.ID]*dialTask),
		peers: map[enode.ID]struct{}{
			id: {},
		},
	}

	err := state.checkDial(newNode(id, ""))
	if err != errAlreadyConnected {
		t.Fatalf("expected connected peer to be rejected, got %v", err)
	}
}

// -------
// Code below here is the framework for the tests above.

type dialTestRound struct {
	peersAdded   []*conn
	peersRemoved []enode.ID
	update       func(*dialScheduler) // called at beginning of round
	discovered   []*enode.Node        // newly discovered nodes
	succeeded    []enode.ID           // dials which succeed this round
	failed       []enode.ID           // dials which fail this round
	wantResolves map[enode.ID]*enode.Node
	wantNewDials []*enode.Node // dials that should be launched in this round
	wait         func()        // called after handling dials, before advancing the clock
}

func runDialTest(t *testing.T, config dialConfig, rounds []dialTestRound) {
	var (
		clock    = new(mclock.Simulated)
		iterator = newDialTestIterator()
		dialer   = newDialTestDialer()
		resolver = new(dialTestResolver)
		peers    = make(map[enode.ID]*conn)
		setupCh  = make(chan *conn)
	)

	// Override config.
	config.clock = clock
	config.dialer = dialer
	config.resolver = resolver
	config.log = testlog.Logger(t, log.LvlTrace)
	config.rand = rand.New(rand.NewSource(0x1111))

	// Set up the dialer. The setup function below runs on the dialTask
	// goroutine and adds the peer.
	var dialsched *dialScheduler
	setup := func(fd net.Conn, f connFlag, node *enode.Node) error {
		conn := &conn{flags: f, node: node}
		dialsched.peerAdded(conn)
		setupCh <- conn
		return nil
	}
	dialsched = newDialScheduler(config, iterator, setup)
	defer dialsched.stop()

	for i, round := range rounds {
		// Apply peer set updates.
		for _, c := range round.peersAdded {
			if peers[c.node.ID()] != nil {
				t.Fatalf("round %d: peer %v already connected", i, c.node.ID())
			}
			dialsched.peerAdded(c)
			peers[c.node.ID()] = c
		}
		for _, id := range round.peersRemoved {
			c := peers[id]
			if c == nil {
				t.Fatalf("round %d: can't remove non-existent peer %v", i, id)
			}
			dialsched.peerRemoved(c)
		}

		// Init round.
		t.Logf("round %d (%d peers)", i, len(peers))
		resolver.setAnswers(round.wantResolves)
		if round.update != nil {
			round.update(dialsched)
		}
		iterator.addNodes(round.discovered)

		// Unblock dialTask goroutines.
		if err := dialer.completeDials(round.succeeded, nil); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
		for range round.succeeded {
			conn := <-setupCh
			peers[conn.node.ID()] = conn
		}
		if err := dialer.completeDials(round.failed, errors.New("oops")); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}

		// Wait for new tasks.
		if err := dialer.waitForDials(round.wantNewDials); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
		if !resolver.checkCalls() {
			t.Fatalf("unexpected calls to Resolve: %v", resolver.calls)
		}
		if round.wait != nil {
			round.wait()
		}

		clock.Run(16 * time.Second)
	}
}

// dialTestIterator is the input iterator for dialer tests. This works a bit like a channel
// with infinite buffer: nodes are added to the buffer with addNodes, which unblocks Next
// and returns them from the iterator.
type dialTestIterator struct {
	cur *enode.Node

	mu     sync.Mutex
	buf    []*enode.Node
	cond   *sync.Cond
	closed bool
}

func newDialTestIterator() *dialTestIterator {
	it := &dialTestIterator{}
	it.cond = sync.NewCond(&it.mu)
	return it
}

// addNodes adds nodes to the iterator buffer and unblocks Next.
func (it *dialTestIterator) addNodes(nodes []*enode.Node) {
	it.mu.Lock()
	defer it.mu.Unlock()

	it.buf = append(it.buf, nodes...)
	it.cond.Signal()
}

// Node returns the current node.
func (it *dialTestIterator) Node() *enode.Node {
	return it.cur
}

// Next moves to the next node.
func (it *dialTestIterator) Next() bool {
	it.mu.Lock()
	defer it.mu.Unlock()

	it.cur = nil
	for len(it.buf) == 0 && !it.closed {
		it.cond.Wait()
	}
	if it.closed {
		return false
	}
	it.cur = it.buf[0]
	copy(it.buf[:], it.buf[1:])
	it.buf = it.buf[:len(it.buf)-1]
	return true
}

// Close ends the iterator, unblocking Next.
func (it *dialTestIterator) Close() {
	it.mu.Lock()
	defer it.mu.Unlock()

	it.closed = true
	it.buf = nil
	it.cond.Signal()
}

// dialTestDialer is the NodeDialer used by runDialTest.
type dialTestDialer struct {
	init    chan *dialTestReq
	blocked map[enode.ID]*dialTestReq
}

type dialTestReq struct {
	n       *enode.Node
	unblock chan error
}

func newDialTestDialer() *dialTestDialer {
	return &dialTestDialer{
		init:    make(chan *dialTestReq),
		blocked: make(map[enode.ID]*dialTestReq),
	}
}

// Dial implements NodeDialer.
func (d *dialTestDialer) Dial(ctx context.Context, n *enode.Node) (net.Conn, error) {
	req := &dialTestReq{n: n, unblock: make(chan error, 1)}
	select {
	case d.init <- req:
		select {
		case err := <-req.unblock:
			pipe, _ := net.Pipe()
			return pipe, err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// waitForDials waits for calls to Dial with the given nodes as argument.
// Those calls will be held blocking until completeDials is called with the same nodes.
func (d *dialTestDialer) waitForDials(nodes []*enode.Node) error {
	waitset := make(map[enode.ID]*enode.Node, len(nodes))
	for _, n := range nodes {
		waitset[n.ID()] = n
	}
	timeout := time.NewTimer(1 * time.Second)
	defer timeout.Stop()

	for len(waitset) > 0 {
		select {
		case req := <-d.init:
			want, ok := waitset[req.n.ID()]
			if !ok {
				return fmt.Errorf("attempt to dial unexpected node %v", req.n.ID())
			}
			if !reflect.DeepEqual(req.n, want) {
				return fmt.Errorf("ENR of dialed node %v does not match test", req.n.ID())
			}
			delete(waitset, req.n.ID())
			d.blocked[req.n.ID()] = req
		case <-timeout.C:
			var waitlist []enode.ID
			for id := range waitset {
				waitlist = append(waitlist, id)
			}
			return fmt.Errorf("timed out waiting for dials to %v", waitlist)
		}
	}

	return d.checkUnexpectedDial()
}

func (d *dialTestDialer) checkUnexpectedDial() error {
	select {
	case req := <-d.init:
		return fmt.Errorf("attempt to dial unexpected node %v", req.n.ID())
	case <-time.After(150 * time.Millisecond):
		return nil
	}
}

// completeDials unblocks calls to Dial for the given nodes.
func (d *dialTestDialer) completeDials(ids []enode.ID, err error) error {
	for _, id := range ids {
		req := d.blocked[id]
		if req == nil {
			return fmt.Errorf("can't complete dial to %v", id)
		}
		req.unblock <- err
	}
	return nil
}

// dialTestResolver tracks calls to resolve.
type dialTestResolver struct {
	mu      sync.Mutex
	calls   []enode.ID
	answers map[enode.ID]*enode.Node
}

func (t *dialTestResolver) setAnswers(m map[enode.ID]*enode.Node) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.answers = m
	t.calls = nil
}

func (t *dialTestResolver) checkCalls() bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	for _, id := range t.calls {
		if _, ok := t.answers[id]; !ok {
			return false
		}
	}
	return true
}

func (t *dialTestResolver) Resolve(n *enode.Node) *enode.Node {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.calls = append(t.calls, n.ID())
	return t.answers[n.ID()]
}

func TestTCPDialerUsesTransportEndpoint(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	var r enr.Record
	r.Set(enr.IPv4Addr(netip.MustParseAddr("127.0.0.1")))
	r.Set(enr.IPv6Addr(netip.MustParseAddr("::1")))
	r.Set(enr.TCP6(port))
	node := enode.SignNull(&r, enode.HexID("00000000000000806ad9b61fa5ae014307ebdc964253adcd9f2c0a392aa11abc"))
	accepted := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			conn.Close()
		}
		accepted <- err
	}()
	d := tcpDialer{&net.Dialer{Timeout: time.Second}}
	conn, err := d.Dial(context.Background(), node)
	if err != nil {
		t.Fatalf("dial via TCP endpoint: %v", err)
	}
	conn.Close()
	select {
	case err := <-accepted:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("listener did not accept the TCP endpoint dial")
	}
}

func TestDialSchedulerCheckDialNetRestrictUsesTCPEndpoint(t *testing.T) {
	t.Parallel()

	restrict := new(netutil.Netlist)
	restrict.Add("127.0.0.0/8")
	state := &dialScheduler{
		dialConfig: dialConfig{
			netRestrict: restrict,
			log:         testlog.Logger(t, log.LvlTrace),
		},
		dialing: make(map[enode.ID]*dialTask),
		peers:   make(map[enode.ID]struct{}),
	}
	var r enr.Record
	r.Set(enr.IPv4Addr(netip.MustParseAddr("127.0.0.1")))
	r.Set(enr.IPv6Addr(netip.MustParseAddr("::1")))
	r.Set(enr.TCP6(30303))
	node := enode.SignNull(&r, enode.HexID("00000000000000806ad9b61fa5ae014307ebdc964253adcd9f2c0a392aa11abc"))
	if err := state.checkDial(node); err != errNetRestrict {
		t.Fatalf("checkDial error = %v, want %v for node whose TCP endpoint is outside netrestrict", err, errNetRestrict)
	}
	if err := newDialTask(node, staticDialedConn).dial(state, node); !errors.Is(err, errNetRestrict) {
		t.Fatalf("dial error = %v, want %v for node whose TCP endpoint is outside netrestrict", err, errNetRestrict)
	}
}

func TestDialTaskDialsEndpointPermittedByNetRestrict(t *testing.T) {
	t.Parallel()

	var restrict netutil.Netlist
	restrict.Add("::1/128")
	dialer := &dialRecordDialer{calls: make(chan *enode.Node, 1)}
	state := &dialScheduler{
		dialConfig: dialConfig{
			netRestrict: &restrict,
			log:         testlog.Logger(t, log.LvlTrace),
			dialer:      dialer,
		},
		ctx:     context.Background(),
		dialing: make(map[enode.ID]*dialTask),
		peers:   make(map[enode.ID]struct{}),
	}
	var r enr.Record
	r.Set(enr.IPv4Addr(netip.MustParseAddr("127.0.0.1")))
	r.Set(enr.IPv6Addr(netip.MustParseAddr("::1")))
	r.Set(enr.TCP6(30303))
	node := enode.SignNull(&r, uintID(0x02))
	if err := state.checkDial(node); err != nil {
		t.Fatalf("checkDial rejected node whose TCP endpoint is inside netrestrict: %v", err)
	}
	task := newDialTask(node, staticDialedConn)
	if err := task.dial(state, node); err == nil {
		t.Fatal("dial succeeded with failing recording dialer")
	}
	select {
	case got := <-dialer.calls:
		if got != node {
			t.Fatalf("dialed %v, want original node %v", got, node)
		}
	default:
		t.Fatal("dial was not attempted for node whose TCP endpoint is inside netrestrict")
	}
}

func TestDialSchedulerCheckDialUsesTCPEndpointForZeroLegacyPort(t *testing.T) {
	t.Parallel()

	dialer := &dialRecordDialer{calls: make(chan *enode.Node, 1)}
	state := &dialScheduler{
		dialConfig: dialConfig{
			log:    testlog.Logger(t, log.LvlTrace),
			dialer: dialer,
		},
		ctx:     context.Background(),
		dialing: make(map[enode.ID]*dialTask),
		peers:   make(map[enode.ID]struct{}),
	}
	var r enr.Record
	r.Set(enr.IPv4Addr(netip.MustParseAddr("127.0.0.1")))
	r.Set(enr.IPv6Addr(netip.MustParseAddr("::1")))
	r.Set(enr.TCP(0))
	r.Set(enr.TCP6(30303))
	node := enode.SignNull(&r, enode.HexID("00000000000000806ad9b61fa5ae014307ebdc964253adcd9f2c0a392aa11abc"))
	if err := state.checkDial(node); err != nil {
		t.Fatalf("checkDial rejected node with valid IPv6 TCP endpoint: %v", err)
	}
	if err := newDialTask(node, staticDialedConn).dial(state, node); err == nil {
		t.Fatal("dial succeeded with failing recording dialer")
	}
	select {
	case got := <-dialer.calls:
		if got != node {
			t.Fatalf("dialed %v, want original node %v", got, node)
		}
	default:
		t.Fatal("dial was not attempted for node with valid IPv6 TCP endpoint")
	}
}

func TestDialTaskUsesTCPEndpointForZeroLegacyPort(t *testing.T) {
	t.Parallel()

	dialer := &dialRecordDialer{calls: make(chan *enode.Node, 1)}
	d := &dialScheduler{
		dialConfig: dialConfig{
			log:    testlog.Logger(t, log.LvlTrace),
			dialer: dialer,
		},
		ctx: context.Background(),
	}
	var r enr.Record
	r.Set(enr.IPv4Addr(netip.MustParseAddr("127.0.0.1")))
	r.Set(enr.IPv6Addr(netip.MustParseAddr("::1")))
	r.Set(enr.TCP(0))
	r.Set(enr.TCP6(30303))
	node := enode.SignNull(&r, uintID(0x01))
	task := newDialTask(node, staticDialedConn)
	task.run(d)

	select {
	case got := <-dialer.calls:
		if got != node {
			t.Fatalf("dialed %v, want original node %v", got, node)
		}
	default:
		t.Fatal("dial was not attempted for node with valid IPv6 TCP endpoint")
	}
}

func TestDialTaskResolvesEndpointWithoutTCPPort(t *testing.T) {
	t.Parallel()

	var rec enr.Record
	rec.Set(enr.IP(net.ParseIP("127.0.0.5")))
	rec.Set(enr.UDP(30303))
	incomplete := enode.SignNull(&rec, uintID(0x01)).WithHostname("node-hostname")

	dialer := &dialRecordDialer{calls: make(chan *enode.Node, 1)}
	resolver := new(dialTestResolver)
	complete := newNode(uintID(0x01), "127.0.0.6:30303")
	resolver.setAnswers(map[enode.ID]*enode.Node{complete.ID(): complete})
	d := &dialScheduler{
		dialConfig: dialConfig{
			log:      testlog.Logger(t, log.LvlTrace),
			dialer:   dialer,
			resolver: resolver,
			clock:    mclock.System{},
		},
		ctx: context.Background(),
		dnsLookupFunc: func(context.Context, string, string) ([]netip.Addr, error) {
			return nil, errors.New("dns lookup failed")
		},
	}
	task := newDialTask(newNode(uintID(0x01), ":30303").WithHostname("node-hostname"), staticDialedConn)
	task.destPtr.Store(incomplete)
	task.run(d)

	if len(resolver.calls) != 1 {
		t.Fatalf("Resolve calls: have %d, want 1", len(resolver.calls))
	}
	select {
	case n := <-dialer.calls:
		if n.IP().String() != "127.0.0.6" || n.TCP() != 30303 || n.Hostname() != "node-hostname" {
			t.Fatalf("dialed %v with TCP %d and hostname %q, want 127.0.0.6:30303 with hostname", n.IP(), n.TCP(), n.Hostname())
		}
	default:
		t.Fatal("dial was not attempted")
	}
}

func TestDialTaskNetRestrictSkipsResolveWithoutTCPPort(t *testing.T) {
	t.Parallel()

	var restrict netutil.Netlist
	restrict.Add("127.0.2.0/24")
	var rec enr.Record
	rec.Set(enr.IP(net.ParseIP("127.0.2.5")))
	rec.Set(enr.UDP(30303))
	incomplete := enode.SignNull(&rec, uintID(0x01)).WithHostname("node-hostname")

	dialer := newDialTestDialer()
	resolver := new(dialTestResolver)
	resolver.setAnswers(map[enode.ID]*enode.Node{
		uintID(0x01): newNode(uintID(0x01), "127.0.2.5:30303"),
	})
	d := &dialScheduler{
		dialConfig: dialConfig{
			netRestrict: &restrict,
			log:         testlog.Logger(t, log.LvlTrace),
			dialer:      dialer,
			resolver:    resolver,
			clock:       mclock.System{},
		},
		ctx: context.Background(),
		dnsLookupFunc: func(context.Context, string, string) ([]netip.Addr, error) {
			return nil, errors.New("dns lookup failed")
		},
	}
	task := newDialTask(newNode(uintID(0x01), ":30303").WithHostname("node-hostname"), staticDialedConn)
	task.destPtr.Store(incomplete)
	task.run(d)

	if len(resolver.calls) != 0 {
		t.Fatalf("unexpected Resolve calls: %v", resolver.calls)
	}
	select {
	case req := <-dialer.init:
		t.Fatalf("unexpected dial to %v", req.n)
	default:
	}
}
