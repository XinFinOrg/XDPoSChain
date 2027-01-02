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

package discover

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"testing/quick"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common/mclock"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/internal/testlog"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
	"github.com/XinFinOrg/XDPoSChain/p2p/enr"
	"github.com/XinFinOrg/XDPoSChain/p2p/netutil"
)

type tableLogRecorder struct {
	records []slog.Record
}

func (h *tableLogRecorder) Enabled(context.Context, slog.Level) bool { return true }
func (h *tableLogRecorder) Handle(_ context.Context, r slog.Record) error {
	h.records = append(h.records, r)
	return nil
}
func (h *tableLogRecorder) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *tableLogRecorder) WithGroup(string) slog.Handler      { return h }

func TestTableSelectBootnodeAddressSizeLimit(t *testing.T) {
	key := newkey()
	newHostnameNode := func(pad int) *enode.Node {
		var rec enr.Record
		rec.Set(enr.WithEntry("pad", make([]byte, pad)))
		rec.Set(enr.TCP(30303))
		rec.Set(enr.UDP(30301))
		rec.Set(enode.Secp256k1(key.PublicKey))
		return enode.SignNull(&rec, enode.ID{1}).WithHostname("bootnode.example")
	}
	ips := []netip.Addr{
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("2001:db8::1"),
	}
	tab := &Table{
		dnsFailed: make(map[string]bool),
		log:       testlog.Logger(t, log.LvlTrace),
	}
	if resolved := tab.selectBootnodeAddress(newHostnameNode(153), ips, nil); resolved != nil {
		t.Fatalf("selectBootnodeAddress returned %v for an oversized record", resolved)
	}
	resolved := tab.selectBootnodeAddress(newHostnameNode(150), ips, nil)
	if resolved == nil {
		t.Fatal("selectBootnodeAddress rejected a record within the size limit")
	}
	if resolved.IPAddr() != ips[0] {
		t.Fatalf("resolved IP: have %v, want %v", resolved.IPAddr(), ips[0])
	}
}

func TestTableSelectBootnodeAddressMixedFamilyUDP(t *testing.T) {
	key := newkey()
	newHostnameNode := func(udp, udp6 uint16) *enode.Node {
		var rec enr.Record
		rec.Set(enr.TCP(30303))
		rec.Set(enr.UDP(udp))
		rec.Set(enr.UDP6(udp6))
		rec.Set(enode.Secp256k1(key.PublicKey))
		return enode.SignNull(&rec, enode.ID{1}).WithHostname("bootnode.example")
	}
	ip4 := netip.MustParseAddr("192.0.2.1")
	ip6 := netip.MustParseAddr("2001:db8::1")
	tests := []struct {
		name    string
		node    *enode.Node
		answers []netip.Addr
		wantIP  netip.Addr
	}{
		{
			name:    "ipv6-first-explicit-zero-udp6",
			node:    newHostnameNode(30303, 0),
			answers: []netip.Addr{ip6, ip4},
			wantIP:  ip4,
		},
		{
			name:    "ipv4-first-explicit-zero-udp",
			node:    newHostnameNode(0, 30303),
			answers: []netip.Addr{ip4, ip6},
			wantIP:  ip6,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tab := &Table{
				dnsFailed: make(map[string]bool),
				log:       testlog.Logger(t, log.LvlTrace),
			}
			resolved := tab.selectBootnodeAddress(tt.node, tt.answers, nil)
			if resolved == nil {
				t.Fatal("selectBootnodeAddress rejected a hostname node with a usable alternate endpoint")
			}
			if resolved.IPAddr() != tt.wantIP {
				t.Fatalf("resolved IP: have %v, want %v", resolved.IPAddr(), tt.wantIP)
			}
			if resolved.UDP() != 30303 {
				t.Fatalf("resolved UDP port: have %d, want 30303", resolved.UDP())
			}
		})
	}
}

func TestTable_pingReplace(t *testing.T) {
	run := func(newNodeResponding, lastInBucketResponding bool) {
		name := fmt.Sprintf("newNodeResponding=%t/lastInBucketResponding=%t", newNodeResponding, lastInBucketResponding)
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testPingReplace(t, newNodeResponding, lastInBucketResponding)
		})
	}

	run(true, true)
	run(false, true)
	run(true, false)
	run(false, false)
}

func testPingReplace(t *testing.T, newNodeIsResponding, lastInBucketIsResponding bool) {
	simclock := new(mclock.Simulated)
	transport := newPingRecorder()
	tab, db := newTestTable(transport, Config{
		Clock: simclock,
		Log:   testlog.Logger(t, log.LevelTrace),
	})
	defer db.Close()
	defer tab.close()

	<-tab.initDone

	// Fill up the sender's bucket.
	replacementNodeKey, _ := crypto.HexToECDSA("45a915e4d060149eb4365960e6a7a45f334393093061116b197e3240065ff2d8")
	replacementNode := wrapNode(enode.NewV4(&replacementNodeKey.PublicKey, net.IP{127, 0, 0, 1}, 99, 99))
	last := fillBucket(tab, replacementNode.ID())
	tab.mutex.Lock()
	nodeEvents := newNodeEventRecorder(128)
	tab.nodeAddedHook = nodeEvents.nodeAdded
	tab.nodeRemovedHook = nodeEvents.nodeRemoved
	tab.mutex.Unlock()

	// The revalidation process should replace
	// this node in the bucket if it is unresponsive.
	transport.dead[last.ID()] = !lastInBucketIsResponding
	transport.dead[replacementNode.ID()] = !newNodeIsResponding

	// Add replacement node to table.
	tab.addFoundNode(replacementNode)

	t.Log("last:", last.ID())
	t.Log("replacement:", replacementNode.ID())

	// Wait until the last node was pinged.
	waitForRevalidationPing(t, transport, tab, last.ID())

	if !lastInBucketIsResponding {
		if !nodeEvents.waitNodeAbsent(last.ID(), 2*time.Second) {
			t.Error("last node was not removed")
		}
		if !nodeEvents.waitNodePresent(replacementNode.ID(), 2*time.Second) {
			t.Error("replacement node was not added")
		}

		// If a replacement is expected, we also need to wait until the replacement node
		// was pinged and added/removed.
		waitForRevalidationPing(t, transport, tab, replacementNode.ID())
		if !newNodeIsResponding {
			if !nodeEvents.waitNodeAbsent(replacementNode.ID(), 2*time.Second) {
				t.Error("replacement node was not removed")
			}
		}
	}

	// Check bucket content.
	tab.mutex.Lock()
	defer tab.mutex.Unlock()
	wantSize := bucketSize
	if !lastInBucketIsResponding && !newNodeIsResponding {
		wantSize--
	}
	bucket := tab.bucket(replacementNode.ID())
	if l := len(bucket.entries); l != wantSize {
		t.Errorf("wrong bucket size after revalidation: got %d, want %d", l, wantSize)
	}
	if ok := contains(bucket.entries, last.ID()); ok != lastInBucketIsResponding {
		t.Errorf("revalidated node found: %t, want: %t", ok, lastInBucketIsResponding)
	}
	wantNewEntry := newNodeIsResponding && !lastInBucketIsResponding
	if ok := contains(bucket.entries, replacementNode.ID()); ok != wantNewEntry {
		t.Errorf("replacement node found: %t, want: %t", ok, wantNewEntry)
	}
}

// waitForRevalidationPing waits until a PING message is sent to a node with the given id.
func waitForRevalidationPing(t *testing.T, transport *pingRecorder, tab *Table, id enode.ID) *enode.Node {
	t.Helper()

	simclock := tab.cfg.Clock.(*mclock.Simulated)
	maxAttempts := tab.len() * 8
	for i := 0; i < maxAttempts; i++ {
		simclock.Run(tab.cfg.PingInterval * slowRevalidationFactor)
		p := transport.waitPing(2 * time.Second)
		if p == nil {
			continue
		}
		if id == (enode.ID{}) || p.ID() == id {
			return p
		}
	}
	t.Fatalf("Table did not ping node %v (%d attempts)", id, maxAttempts)
	return nil
}

// This checks that the table-wide IP limit is applied correctly.
func TestTable_IPLimit(t *testing.T) {
	transport := newPingRecorder()
	tab, db := newTestTable(transport, Config{})
	defer db.Close()
	defer tab.close()

	for i := 0; i < tableIPLimit+1; i++ {
		n := nodeAtDistance(tab.self().ID(), i, net.IP{172, 0, 1, byte(i)})
		tab.addFoundNode(n)
	}
	if tab.len() > tableIPLimit {
		t.Errorf("too many nodes in table")
	}
	checkIPLimitInvariant(t, tab)
}

// This checks that the per-bucket IP limit is applied correctly.
func TestTable_BucketIPLimit(t *testing.T) {
	transport := newPingRecorder()
	tab, db := newTestTable(transport, Config{})
	defer db.Close()
	defer tab.close()

	d := 3
	for i := 0; i < bucketIPLimit+1; i++ {
		n := nodeAtDistance(tab.self().ID(), d, net.IP{172, 0, 1, byte(i)})
		tab.addFoundNode(n)
	}
	if tab.len() > bucketIPLimit {
		t.Errorf("too many nodes in table")
	}
	checkIPLimitInvariant(t, tab)
}

// checkIPLimitInvariant checks that ip limit sets contain an entry for every
// node in the table and no extra entries.
func checkIPLimitInvariant(t *testing.T, tab *Table) {
	t.Helper()

	tab.mutex.Lock()
	defer tab.mutex.Unlock()

	tabset := netutil.DistinctNetSet{Subnet: tableSubnet, Limit: tableIPLimit}
	for _, b := range tab.buckets {
		for _, n := range b.entries {
			if netutil.IsLAN(n.IP()) {
				continue
			}
			tabset.Add(n.IP())
		}
		for _, n := range b.replacements {
			if netutil.IsLAN(n.IP()) {
				continue
			}
			tabset.Add(n.IP())
		}
	}
	if tabset.String() != tab.ips.String() {
		t.Errorf("table IP set is incorrect:\nhave: %v\nwant: %v", tab.ips, tabset)
	}
}

func TestTable_findnodeByID(t *testing.T) {
	t.Parallel()

	test := func(test *closeTest) bool {
		// for any node table, Target and N
		transport := newPingRecorder()
		tab, db := newTestTable(transport, Config{})
		defer db.Close()
		defer tab.close()
		fillTable(tab, test.All, true)

		// check that closest(Target, N) returns nodes
		result := tab.findnodeByID(test.Target, test.N, false).entries
		if hasDuplicates(result) {
			t.Errorf("result contains duplicates")
			return false
		}
		if !sortedByDistanceTo(test.Target, result) {
			t.Errorf("result is not sorted by distance to target")
			return false
		}

		// check that the number of results is min(N, tablen)
		wantN := test.N
		if tlen := tab.len(); tlen < test.N {
			wantN = tlen
		}
		if len(result) != wantN {
			t.Errorf("wrong number of nodes: got %d, want %d", len(result), wantN)
			return false
		} else if len(result) == 0 {
			return true // no need to check distance
		}

		// check that the result nodes have minimum distance to target.
		for _, b := range tab.buckets {
			for _, n := range b.entries {
				if contains(result, n.ID()) {
					continue // don't run the check below for nodes in result
				}
				farthestResult := result[len(result)-1].ID()
				if enode.DistCmp(test.Target, n.ID(), farthestResult) < 0 {
					t.Errorf("table contains node that is closer to target but it's not in result")
					t.Logf("  Target:          %v", test.Target)
					t.Logf("  Farthest Result: %v", farthestResult)
					t.Logf("  ID:              %v", n.ID())
					return false
				}
			}
		}
		return true
	}
	if err := quick.Check(test, quickcfg()); err != nil {
		t.Error(err)
	}
}

type closeTest struct {
	Self   enode.ID
	Target enode.ID
	All    []*node
	N      int
}

func (*closeTest) Generate(rand *rand.Rand, size int) reflect.Value {
	t := &closeTest{
		Self:   gen(enode.ID{}, rand).(enode.ID),
		Target: gen(enode.ID{}, rand).(enode.ID),
		N:      rand.Intn(bucketSize),
	}
	for _, id := range gen([]enode.ID{}, rand).([]enode.ID) {
		r := new(enr.Record)
		r.Set(enr.IP(genIP(rand)))
		n := wrapNode(enode.SignNull(r, id))
		n.livenessChecks = 1
		t.All = append(t.All, n)
	}
	return reflect.ValueOf(t)
}

func TestTable_addInboundNode(t *testing.T) {
	tab, db := newTestTable(newPingRecorder(), Config{})
	<-tab.initDone
	defer db.Close()
	defer tab.close()

	// Insert two nodes.
	n1 := nodeAtDistance(tab.self().ID(), 256, net.IP{88, 77, 66, 1})
	n2 := nodeAtDistance(tab.self().ID(), 256, net.IP{88, 77, 66, 2})
	tab.addFoundNode(n1)
	tab.addFoundNode(n2)
	checkBucketContent(t, tab, []*enode.Node{n1.Node, n2.Node})

	// Add a changed version of n2. The bucket should be updated.
	newrec := n2.Record()
	newrec.Set(enr.IP{99, 99, 99, 99})
	n2v2 := enode.SignNull(newrec, n2.ID())
	tab.addInboundNode(wrapNode(n2v2))
	checkBucketContent(t, tab, []*enode.Node{n1.Node, n2v2})

	// Try updating n2 without sequence number change. The update is accepted
	// because it's inbound.
	newrec = n2.Record()
	newrec.Set(enr.IP{100, 100, 100, 100})
	newrec.SetSeq(n2.Seq())
	n2v3 := enode.SignNull(newrec, n2.ID())
	tab.addInboundNode(wrapNode(n2v3))
	checkBucketContent(t, tab, []*enode.Node{n1.Node, n2v3})
}

func TestTable_addFoundNode(t *testing.T) {
	tab, db := newTestTable(newPingRecorder(), Config{})
	<-tab.initDone
	defer db.Close()
	defer tab.close()

	// Insert two nodes.
	n1 := nodeAtDistance(tab.self().ID(), 256, net.IP{88, 77, 66, 1})
	n2 := nodeAtDistance(tab.self().ID(), 256, net.IP{88, 77, 66, 2})
	tab.addFoundNode(n1)
	tab.addFoundNode(n2)
	checkBucketContent(t, tab, []*enode.Node{n1.Node, n2.Node})

	// Add a changed version of n2. The bucket should be updated.
	newrec := n2.Record()
	newrec.Set(enr.IP{99, 99, 99, 99})
	n2v2 := enode.SignNull(newrec, n2.ID())
	tab.addFoundNode(wrapNode(n2v2))
	checkBucketContent(t, tab, []*enode.Node{n1.Node, n2v2})

	// Try updating n2 without a sequence number change.
	// The update should not be accepted.
	newrec = n2.Record()
	newrec.Set(enr.IP{100, 100, 100, 100})
	newrec.SetSeq(n2.Seq())
	n2v3 := enode.SignNull(newrec, n2.ID())
	tab.addFoundNode(wrapNode(n2v3))
	checkBucketContent(t, tab, []*enode.Node{n1.Node, n2v2})
}

// This test checks that discv4 nodes can update their own endpoint via PING.
func TestTable_addInboundNodeUpdateV4Accept(t *testing.T) {
	tab, db := newTestTable(newPingRecorder(), Config{})
	<-tab.initDone
	defer db.Close()
	defer tab.close()

	// Add a v4 node.
	key, _ := crypto.HexToECDSA("dd3757a8075e88d0f2b1431e7d3c5b1562e1c0aab9643707e8cbfcc8dae5cfe3")
	n1 := enode.NewV4(&key.PublicKey, net.IP{88, 77, 66, 1}, 9000, 9000)
	tab.addInboundNode(wrapNode(n1))
	checkBucketContent(t, tab, []*enode.Node{n1})

	// Add an updated version with changed IP.
	// The update will be accepted because it is inbound.
	n1v2 := enode.NewV4(&key.PublicKey, net.IP{99, 99, 99, 99}, 9000, 9000)
	tab.addInboundNode(wrapNode(n1v2))
	checkBucketContent(t, tab, []*enode.Node{n1v2})
}

// This test checks that discv4 node entries will NOT be updated when a
// changed record is found.
func TestTable_addFoundNodeV4UpdateReject(t *testing.T) {
	tab, db := newTestTable(newPingRecorder(), Config{})
	<-tab.initDone
	defer db.Close()
	defer tab.close()

	// Add a v4 node.
	key, _ := crypto.HexToECDSA("dd3757a8075e88d0f2b1431e7d3c5b1562e1c0aab9643707e8cbfcc8dae5cfe3")
	n1 := enode.NewV4(&key.PublicKey, net.IP{88, 77, 66, 1}, 9000, 9000)
	tab.addFoundNode(wrapNode(n1))
	checkBucketContent(t, tab, []*enode.Node{n1})

	// Add an updated version with changed IP.
	// The update won't be accepted because it isn't inbound.
	n1v2 := enode.NewV4(&key.PublicKey, net.IP{99, 99, 99, 99}, 9000, 9000)
	tab.addFoundNode(wrapNode(n1v2))
	checkBucketContent(t, tab, []*enode.Node{n1})
}

func checkBucketContent(t *testing.T, tab *Table, nodes []*enode.Node) {
	t.Helper()

	func() {
		tab.mutex.Lock()
		defer tab.mutex.Unlock()

		b := tab.bucket(nodes[0].ID())
		if !reflect.DeepEqual(unwrapNodes(b.entries), nodes) {
			t.Log("wrong bucket content. have nodes:")
			for _, n := range b.entries {
				t.Logf("  %v (seq=%v, ip=%v)", n.ID(), n.Seq(), n.IP())
			}
			t.Log("want nodes:")
			for _, n := range nodes {
				t.Logf("  %v (seq=%v, ip=%v)", n.ID(), n.Seq(), n.IP())
			}
			t.FailNow()
		}
	}()

	// Also check IP limits.
	checkIPLimitInvariant(t, tab)
}

// This test checks that refresh seed insertion is routed through the table loop
// while the loop is running.
func TestTable_refreshSeedNodes(t *testing.T) {
	transport := newPingRecorder()
	tab, db := newTestTable(transport, Config{Clock: new(mclock.Simulated)})
	<-tab.initDone
	defer db.Close()
	defer tab.close()

	seed := nodeAtDistance(tab.self().ID(), 255, net.IP{77, 88, 99, 1})
	if err := db.UpdateNode(seed.Node); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateLastPongReceived(seed.ID(), seed.IP(), time.Now()); err != nil {
		t.Fatal(err)
	}

	tab.refreshSeedNodes()

	if tab.getNode(seed.ID()) == nil {
		t.Fatal("seed node not added to table")
	}
	waitForRevalidationPing(t, transport, tab, seed.ID())
}

// This test checks that bootstrap nodes not matching the netrestrict list are
// kept out of the nursery.
func TestTableBootnodesNetRestrict(t *testing.T) {
	restrict, err := netutil.ParseNetlist("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	allowed := enode.NewV4(&newkey().PublicKey, net.IP{10, 1, 2, 3}, 30303, 30303)
	filtered := enode.NewV4(&newkey().PublicKey, net.IP{192, 168, 1, 1}, 30303, 30303)
	tab, err := newTable(newPingRecorder(), db, Config{
		NetRestrict: restrict,
		Bootnodes:   []*enode.Node{allowed, filtered},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(tab.nursery) != 1 || tab.nursery[0].ID() != allowed.ID() {
		t.Fatalf("wrong nursery: have %d nodes, want only %v", len(tab.nursery), allowed.ID())
	}
}

// This test checks that seed queries return fresh wrappers for nursery nodes.
func TestTable_seedNodesNursery(t *testing.T) {
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	boot := enode.NewV4(&newkey().PublicKey, net.IP{10, 1, 2, 3}, 30303, 30303)
	tab, err := newTable(newPingRecorder(), db, Config{Bootnodes: []*enode.Node{boot}})
	if err != nil {
		t.Fatal(err)
	}
	first := tab.seedNodes(false)
	second := tab.seedNodes(false)
	if len(first) != 1 || len(second) != 1 {
		t.Fatalf("wrong seed count: got %d and %d, want 1 and 1", len(first), len(second))
	}
	if first[0].node == second[0].node {
		t.Fatal("nursery node reused across seed queries")
	}
	if first[0].node.ID() != boot.ID() || second[0].node.ID() != boot.ID() {
		t.Fatalf("wrong seed ids: got %v and %v, want %v", first[0].node.ID(), second[0].node.ID(), boot.ID())
	}
}

// This test checks that waitForNodes does not block addFoundNode.
// See https://github.com/ethereum/go-ethereum/issues/34881.
func TestTable_waitForNodesLocking(t *testing.T) {
	transport := newPingRecorder()
	tab, db := newTestTable(transport, Config{})
	defer db.Close()
	defer tab.close()
	<-tab.initDone

	// waitForNodes will never reach this count, so it stays subscribed
	// to nodeFeed and looping for the duration of the test.
	waitCtx, cancelWait := context.WithCancel(context.Background())
	defer cancelWait()
	waitDone := make(chan struct{})
	go func() {
		defer close(waitDone)
		tab.waitForNodes(waitCtx, 1<<20)
	}()

	// Call addFoundNode in loop to send to the feed.
	addDone := make(chan struct{})
	go func() {
		defer close(addDone)
		for i := range 10000 {
			d := 240 + (i % 17)
			n := nodeAtDistance(tab.self().ID(), d, intIP(i))
			tab.addFoundNode(n)
		}
	}()

	select {
	case <-addDone:
		cancelWait()
		<-waitDone
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock detected: add loop did not finish within 10s")
	}
}

// This test checks the return conditions of waitForNodes.
func TestTable_waitForNodes(t *testing.T) {
	t.Run("Populated", func(t *testing.T) {
		tab, db := newTestTable(newPingRecorder(), Config{})
		defer db.Close()
		defer tab.close()
		<-tab.initDone
		tab.addFoundNode(nodeAtDistance(tab.self().ID(), 240, intIP(1)))

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := tab.waitForNodes(ctx, tab.len()); err != nil {
			t.Fatalf("waitForNodes returned error: %v", err)
		}
	})

	t.Run("WaitsForInsertion", func(t *testing.T) {
		tab, db := newTestTable(newPingRecorder(), Config{})
		defer db.Close()
		defer tab.close()
		<-tab.initDone

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		done := make(chan error, 1)
		want := tab.len() + 1
		go func() { done <- tab.waitForNodes(ctx, want) }()
		select {
		case err := <-done:
			t.Fatalf("waitForNodes returned before the table filled: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
		tab.addFoundNode(nodeAtDistance(tab.self().ID(), 240, intIP(1)))
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("waitForNodes returned error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("waitForNodes did not return after the table filled")
		}
	})

	t.Run("Canceled", func(t *testing.T) {
		tab, db := newTestTable(newPingRecorder(), Config{})
		defer db.Close()
		defer tab.close()
		<-tab.initDone

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		launched := make(chan struct{})
		go func() {
			close(launched)
			done <- tab.waitForNodes(ctx, 1<<20)
		}()
		<-launched
		cancel()

		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("waitForNodes returned %v, want %v", err, context.Canceled)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("waitForNodes did not return after cancel")
		}
	})

	t.Run("Closed", func(t *testing.T) {
		tab, db := newTestTable(newPingRecorder(), Config{})
		defer db.Close()
		<-tab.initDone
		tab.close() // closing twice panics, so this subtest has no deferred close

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := tab.waitForNodes(ctx, 1<<20); !errors.Is(err, errClosed) {
			t.Fatalf("waitForNodes returned %v, want %v", err, errClosed)
		}
	})
}

// This test checks that canceling the waitForNodes context while nodes are being added
// does not block addFoundNode.
func TestTable_waitForNodesCancelLocking(t *testing.T) {
	transport := newPingRecorder()
	tab, db := newTestTable(transport, Config{})
	defer func() {
		// tab.close() waits for the table loop, which cannot exit while the
		// deadlock this test looks for is present. Keep the DB open as well so
		// still-running senders are not left writing to a closed database.
		if t.Failed() {
			return
		}
		tab.close()
		db.Close()
	}()
	<-tab.initDone

	// waitForNodes will never reach this count, so it stays subscribed until cancel.
	waitCtx, cancelWait := context.WithCancel(context.Background())
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- tab.waitForNodes(waitCtx, 1<<20)
	}()
	// Give the waiter a chance to subscribe. The subscription cannot be observed
	// from outside; without this hint a cancel landing before it turns the test
	// into a no-op.
	time.Sleep(5 * time.Millisecond)

	// Wait until every sender has completed an add, so the cancel below overlaps
	// with feed traffic instead of racing the goroutine start.
	const senders = 8
	var wg sync.WaitGroup
	started := make(chan struct{}, senders)
	for g := 0; g < senders; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				d := 240 + (i % 17)
				ip := net.IP{10, byte(i >> 8), byte(i), byte(g + 1)}
				n := nodeAtDistance(tab.self().ID(), d, ip)
				tab.addFoundNode(n)
				if i == 0 {
					started <- struct{}{}
				}
				// Fail the find request enough times to remove the node again,
				// keeping add/remove feed traffic flowing like the old delete call.
				for range maxFindnodeFailures {
					tab.trackRequest(n, false, nil)
				}
			}
		}(g)
	}
	for i := 0; i < senders; i++ {
		select {
		case <-started:
		case <-time.After(10 * time.Second):
			t.Fatal("senders did not start within 10s")
		}
	}
	cancelWait()

	addDone := make(chan struct{})
	go func() { wg.Wait(); close(addDone) }()
	select {
	case <-addDone:
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock detected: addFoundNode did not finish after waitForNodes cancel")
	}
	select {
	case err := <-waitDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waitForNodes returned %v, want %v", err, context.Canceled)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock detected: waitForNodes did not return after cancel")
	}
}

// This test checks that ENR updates happen during revalidation. If a node in the table
// announces a new sequence number, the new record should be pulled.
func TestTable_revalidateSyncRecord(t *testing.T) {
	transport := newPingRecorder()
	tab, db := newTestTable(transport, Config{
		Clock: new(mclock.Simulated),
		Log:   testlog.Logger(t, log.LevelTrace),
	})
	<-tab.initDone
	defer db.Close()
	defer tab.close()

	// Insert a node.
	var r enr.Record
	r.Set(enr.IP(net.IP{127, 0, 0, 1}))
	id := enode.ID{1}
	n1 := wrapNode(enode.SignNull(&r, id))
	tab.addFoundNode(n1)

	// Update the node record.
	r.Set(enr.WithEntry("foo", "bar"))
	n2 := enode.SignNull(&r, id)
	transport.updateRecord(n2)

	// Wait for revalidation. We wait for the node to be revalidated two times
	// in order to synchronize with the update in the able.
	waitForRevalidationPing(t, transport, tab, n2.ID())
	waitForRevalidationPing(t, transport, tab, n2.ID())

	intable := tab.getNode(id)
	if !reflect.DeepEqual(intable, n2) {
		t.Fatalf("table contains old record with seq %d, want seq %d", intable.Seq(), n2.Seq())
	}
}

func TestNodesPush(t *testing.T) {
	var target enode.ID
	n1 := nodeAtDistance(target, 255, intIP(1))
	n2 := nodeAtDistance(target, 254, intIP(2))
	n3 := nodeAtDistance(target, 253, intIP(3))
	perm := [][]*node{
		{n3, n2, n1},
		{n3, n1, n2},
		{n2, n3, n1},
		{n2, n1, n3},
		{n1, n3, n2},
		{n1, n2, n3},
	}

	// Insert all permutations into lists with size limit 3.
	for _, nodes := range perm {
		list := nodesByDistance{target: target}
		for _, n := range nodes {
			list.push(n, 3)
		}
		if !slicesEqual(list.entries, perm[0], nodeIDEqual) {
			t.Fatal("not equal")
		}
	}

	// Insert all permutations into lists with size limit 2.
	for _, nodes := range perm {
		list := nodesByDistance{target: target}
		for _, n := range nodes {
			list.push(n, 2)
		}
		if !slicesEqual(list.entries, perm[0][:2], nodeIDEqual) {
			t.Fatal("not equal")
		}
	}
}

func nodeIDEqual(n1, n2 *node) bool {
	return n1.ID() == n2.ID()
}

func slicesEqual[T any](s1, s2 []T, check func(e1, e2 T) bool) bool {
	if len(s1) != len(s2) {
		return false
	}
	for i := range s1 {
		if !check(s1[i], s2[i]) {
			return false
		}
	}
	return true
}

// gen wraps quick.Value so it's easier to use.
// it generates a random value of the given value's type.
func gen(typ interface{}, rand *rand.Rand) interface{} {
	v, ok := quick.Value(reflect.TypeOf(typ), rand)
	if !ok {
		panic(fmt.Sprintf("couldn't generate random value of type %T", typ))
	}
	return v.Interface()
}

func genIP(rand *rand.Rand) net.IP {
	ip := make(net.IP, 4)
	rand.Read(ip)
	return ip
}

func quickcfg() *quick.Config {
	return &quick.Config{
		MaxCount: 5000,
		Rand:     rand.New(rand.NewSource(time.Now().Unix())),
	}
}

func newkey() *ecdsa.PrivateKey {
	key, err := crypto.GenerateKey()
	if err != nil {
		panic("couldn't generate key: " + err.Error())
	}
	return key
}

// This test checks that a stale revalidation result cannot remove or alter
// accounting for an entry whose endpoint changed during the ping.
func TestTableHostnameStaleRevalidation(t *testing.T) {
	for _, didRespond := range []bool{false, true} {
		name := "timeout"
		if didRespond {
			name = "success"
		}
		t.Run(name, func(t *testing.T) {
			bootnode := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
			db, err := enode.OpenDB("")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()

			tab, err := newTable(newPingRecorder(), db, Config{
				Bootnodes: []*enode.Node{bootnode},
			})
			if err != nil {
				t.Fatalf("newTable failed: %v", err)
			}
			defer tab.cancel()

			answer := netip.MustParseAddr("8.8.8.1")
			tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
				return []netip.Addr{answer}, nil
			}
			tab.loadSeedNodes(true)
			tab.mutex.Lock()
			entry := tab.bucket(bootnode.ID()).entries[0]
			entry.livenessChecks = 1
			checked := entry.Node
			checkedGen := entry.endpointGen
			tab.mutex.Unlock()

			// Change the DNS answer while the old endpoint is being pinged.
			answer = netip.MustParseAddr("8.8.4.1")
			tab.loadSeedNodes(true)
			tab.revalidation.handleResponse(tab, revalidationResponse{n: entry, node: checked, endpointGen: checkedGen, didRespond: didRespond})

			tab.mutex.Lock()
			b := tab.bucket(bootnode.ID())
			if len(b.entries) != 1 || b.entries[0].ID() != bootnode.ID() {
				tab.mutex.Unlock()
				t.Fatal("stale revalidation result removed or replaced the refreshed entry")
			}
			if got := b.entries[0].IP(); !got.Equal(answer.AsSlice()) {
				tab.mutex.Unlock()
				t.Fatalf("refreshed entry IP: have %v, want %v", got, answer)
			}
			if b.entries[0].livenessChecks != 0 {
				tab.mutex.Unlock()
				t.Fatalf("stale revalidation changed livenessChecks to %d", b.entries[0].livenessChecks)
			}
			newIP := net.IP(answer.AsSlice())
			oldIP := net.IP{8, 8, 8, 1}
			if !tab.ips.Contains(newIP) || !b.ips.Contains(newIP) {
				t.Error("refreshed IP is not counted in table accounting")
			}
			if tab.ips.Contains(oldIP) || b.ips.Contains(oldIP) {
				t.Error("old IP is still counted in table accounting")
			}
			tab.mutex.Unlock()
			checkIPLimitInvariant(t, tab)
		})
	}
}

// This test checks that a stale revalidation result is ignored when the DNS
// answer changed away from the checked endpoint and back while the probe was
// outstanding.
func TestTableHostnameStaleRevalidationABA(t *testing.T) {
	for _, didRespond := range []bool{false, true} {
		name := "timeout"
		if didRespond {
			name = "success"
		}
		t.Run(name, func(t *testing.T) {
			bootnode := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
			db, err := enode.OpenDB("")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()

			tab, err := newTable(newPingRecorder(), db, Config{
				Bootnodes: []*enode.Node{bootnode},
			})
			if err != nil {
				t.Fatalf("newTable failed: %v", err)
			}
			defer tab.cancel()

			ipA := netip.MustParseAddr("8.8.8.1")
			ipB := netip.MustParseAddr("8.8.4.1")
			answer := ipA
			tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
				return []netip.Addr{answer}, nil
			}
			tab.loadSeedNodes(true)
			tab.mutex.Lock()
			entry := tab.bucket(bootnode.ID()).entries[0]
			entry.livenessChecks = 1
			checked := entry.Node
			checkedGen := entry.endpointGen
			tab.mutex.Unlock()

			answer = ipB
			tab.loadSeedNodes(true)
			answer = ipA
			tab.loadSeedNodes(true)
			tab.revalidation.handleResponse(tab, revalidationResponse{n: entry, node: checked, endpointGen: checkedGen, didRespond: didRespond})

			tab.mutex.Lock()
			b := tab.bucket(bootnode.ID())
			if len(b.entries) != 1 || b.entries[0].ID() != bootnode.ID() {
				tab.mutex.Unlock()
				t.Fatal("stale revalidation result removed or replaced the refreshed entry")
			}
			if b.entries[0].Node == checked {
				tab.mutex.Unlock()
				t.Fatal("DNS refresh did not replace the checked node record")
			}
			if got := b.entries[0].IP(); !got.Equal(ipA.AsSlice()) {
				tab.mutex.Unlock()
				t.Fatalf("refreshed entry IP: have %v, want %v", got, ipA)
			}
			if b.entries[0].livenessChecks != 0 || b.entries[0].isValidatedLive {
				tab.mutex.Unlock()
				t.Fatalf("stale revalidation changed liveness state: checks %d validated %t", b.entries[0].livenessChecks, b.entries[0].isValidatedLive)
			}
			if !tab.revalidation.fast.contains(bootnode.ID()) || tab.revalidation.slow.contains(bootnode.ID()) {
				tab.mutex.Unlock()
				t.Fatal("refreshed entry is not in the fast revalidation list")
			}
			if !tab.ips.Contains(net.IP(ipA.AsSlice())) || tab.ips.Contains(net.IP(ipB.AsSlice())) {
				t.Error("unexpected table IP accounting")
			}
			tab.mutex.Unlock()
			checkIPLimitInvariant(t, tab)
		})
	}
}

// This test checks that hostname-derived null-scheme records are not returned
// in discovery responses while ordinary records remain publishable.
func TestTableAppendLiveNodesSkipsHostnameRecords(t *testing.T) {
	bootnode := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	tab, err := newTable(newPingRecorder(), db, Config{
		Bootnodes: []*enode.Node{bootnode},
	})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	defer tab.cancel()
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.1")}, nil
	}
	tab.loadSeedNodes(true)
	tab.mutex.Lock()
	entry := tab.bucket(bootnode.ID()).entries[0]
	entry.livenessChecks = 1
	entry.isValidatedLive = true
	tab.mutex.Unlock()

	ordinary := nodeAtDistance(tab.self().ID(), 250, net.IP{10, 0, 2, 1})
	ordinary.livenessChecks = 1
	ordinary.isValidatedLive = true
	tab.handleAddNode(addNodeOp{node: ordinary})
	var haveBootnode, haveOrdinary bool
	for dist := uint(0); dist <= 256; dist++ {
		for _, n := range tab.appendLiveNodes(dist, nil) {
			if n.ID() == bootnode.ID() {
				haveBootnode = true
			}
			if n.ID() == ordinary.ID() {
				haveOrdinary = true
			}
		}
	}
	if haveBootnode {
		t.Error("appendLiveNodes returned a hostname-derived null-scheme record")
	}
	if !haveOrdinary {
		t.Error("appendLiveNodes filtered out an ordinary record")
	}
}

func TestTableHostnameStaleLookupCompletion(t *testing.T) {
	bootnode := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	tab, err := newTable(newPingRecorder(), db, Config{
		Bootnodes: []*enode.Node{bootnode},
	})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	defer tab.cancel()

	answer := netip.MustParseAddr("8.8.8.1")
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return []netip.Addr{answer}, nil
	}
	tab.loadSeedNodes(true)

	// Fill the bootnode bucket to the threshold that enables lookup eviction.
	ld := enode.LogDist(tab.self().ID(), bootnode.ID())
	for i := 0; i < bucketSize/2-1; i++ {
		tab.handleAddNode(addNodeOp{node: nodeAtDistance(tab.self().ID(), ld, net.IP{9, 9, byte(i + 1), 1})})
	}
	if got := len(tab.bucket(bootnode.ID()).entries); got != bucketSize/2 {
		t.Fatalf("bootnode bucket length: have %d, want %d", got, bucketSize/2)
	}

	// Query a table-derived copy, as lookups do.
	var oldEntry *node
	oldIP := net.IP{}
	for _, n := range tab.findnodeByID(bootnode.ID(), bucketSize, false).entries {
		if n.ID() == bootnode.ID() {
			oldEntry = n
			oldIP = n.IP()
			break
		}
	}
	if oldEntry == nil {
		t.Fatal("resolved bootnode missing from bucket")
	}
	if err := db.UpdateFindFails(bootnode.ID(), oldIP, maxFindnodeFailures-1); err != nil {
		t.Fatal(err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	it := &lookup{tab: tab, queryfunc: func(*node) ([]*node, error) {
		close(started)
		<-release
		return nil, errTimeout
	}}
	reply := make(chan []*node, 1)
	go it.query(oldEntry, reply)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("lookup query did not start")
	}

	// Move the bootnode while the lookup query against the old address is in flight.
	answer = netip.MustParseAddr("8.8.4.1")
	tab.loadSeedNodes(true)
	handled := make(chan struct{})
	go func() {
		op := <-tab.trackRequestCh
		tab.handleTrackRequest(op)
		close(handled)
	}()
	close(release)
	select {
	case <-reply:
	case <-time.After(time.Second):
		t.Fatal("lookup query did not finish")
	}
	<-handled

	tab.mutex.Lock()
	b := tab.bucket(bootnode.ID())
	var entry *node
	for _, e := range b.entries {
		if e.ID() == bootnode.ID() {
			entry = e
			break
		}
	}
	if entry == nil {
		tab.mutex.Unlock()
		t.Fatal("stale lookup completion removed the refreshed entry")
	}
	if got := entry.IP(); !got.Equal(answer.AsSlice()) {
		tab.mutex.Unlock()
		t.Fatalf("refreshed entry IP: have %v, want %v", got, answer)
	}
	newIP := net.IP(answer.AsSlice())
	if !tab.ips.Contains(newIP) || !b.ips.Contains(newIP) {
		t.Error("refreshed IP is not counted in table accounting")
	}
	if tab.ips.Contains(oldIP) || b.ips.Contains(oldIP) {
		t.Error("old IP is still counted in table accounting")
	}
	tab.mutex.Unlock()
	checkIPLimitInvariant(t, tab)
}

// This test checks that a stale lookup result is ignored when the DNS answer
// moved away and back while the query was outstanding, leaving the current
// incarnation of the bootnode in place.
func TestTableHostnameStaleLookupCompletionABA(t *testing.T) {
	bootnode := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	tab, err := newTable(newPingRecorder(), db, Config{
		Bootnodes: []*enode.Node{bootnode},
	})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	defer tab.cancel()

	ipA := netip.MustParseAddr("8.8.8.1")
	ipB := netip.MustParseAddr("8.8.4.1")
	answer := ipA
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return []netip.Addr{answer}, nil
	}
	tab.loadSeedNodes(true)

	// Fill the bootnode bucket to the threshold that enables lookup eviction.
	ld := enode.LogDist(tab.self().ID(), bootnode.ID())
	for i := 0; i < bucketSize/2-1; i++ {
		tab.handleAddNode(addNodeOp{node: nodeAtDistance(tab.self().ID(), ld, net.IP{9, 9, byte(i + 1), 1})})
	}
	if got := len(tab.bucket(bootnode.ID()).entries); got != bucketSize/2 {
		t.Fatalf("bootnode bucket length: have %d, want %d", got, bucketSize/2)
	}

	// Query a table-derived copy, as lookups do.
	var oldEntry *node
	for _, n := range tab.findnodeByID(bootnode.ID(), bucketSize, false).entries {
		if n.ID() == bootnode.ID() {
			oldEntry = n
			break
		}
	}
	if oldEntry == nil {
		t.Fatal("resolved bootnode missing from bucket")
	}
	if err := db.UpdateFindFails(bootnode.ID(), net.IP(ipA.AsSlice()), maxFindnodeFailures-1); err != nil {
		t.Fatal(err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	it := &lookup{tab: tab, queryfunc: func(*node) ([]*node, error) {
		close(started)
		<-release
		return nil, errTimeout
	}}
	reply := make(chan []*node, 1)
	go it.query(oldEntry, reply)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("lookup query did not start")
	}

	// Rotate the bootnode away and back while the lookup query is in flight.
	answer = ipB
	tab.loadSeedNodes(true)
	answer = ipA
	tab.loadSeedNodes(true)

	handled := make(chan struct{})
	go func() {
		op := <-tab.trackRequestCh
		tab.handleTrackRequest(op)
		close(handled)
	}()
	close(release)
	select {
	case <-reply:
	case <-time.After(time.Second):
		t.Fatal("lookup query did not finish")
	}
	<-handled

	tab.mutex.Lock()
	b := tab.bucket(bootnode.ID())
	var entry *node
	for _, e := range b.entries {
		if e.ID() == bootnode.ID() {
			entry = e
			break
		}
	}
	if entry == nil {
		tab.mutex.Unlock()
		t.Fatal("stale lookup completion removed the refreshed entry")
	}
	if got := entry.IP(); !got.Equal(ipA.AsSlice()) {
		tab.mutex.Unlock()
		t.Fatalf("refreshed entry IP: have %v, want %v", got, ipA)
	}
	tab.mutex.Unlock()
	checkIPLimitInvariant(t, tab)
}

// This test checks that a stale lookup failure cannot evict a hostname bootnode
// that was removed and reinserted with the same endpoint.
func TestTableHostnameStaleLookupCompletionAfterReinsertion(t *testing.T) {
	bootnode := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	tab, err := newTable(newPingRecorder(), db, Config{
		Bootnodes: []*enode.Node{bootnode},
	})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	defer tab.cancel()

	ipA := netip.MustParseAddr("8.8.8.1")
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return []netip.Addr{ipA}, nil
	}
	tab.loadSeedNodes(true)

	ld := enode.LogDist(tab.self().ID(), bootnode.ID())
	for i := 0; i < bucketSize/2-1; i++ {
		tab.handleAddNode(addNodeOp{node: nodeAtDistance(tab.self().ID(), ld, net.IP{9, 9, byte(i + 1), 1})})
	}
	if got := len(tab.bucket(bootnode.ID()).entries); got != bucketSize/2 {
		t.Fatalf("bootnode bucket length: have %d, want %d", got, bucketSize/2)
	}

	var oldEntry *node
	for _, n := range tab.findnodeByID(bootnode.ID(), bucketSize, false).entries {
		if n.ID() == bootnode.ID() {
			oldEntry = n
			break
		}
	}
	if oldEntry == nil {
		t.Fatal("resolved bootnode missing from bucket")
	}
	if err := db.UpdateFindFails(bootnode.ID(), net.IP(ipA.AsSlice()), maxFindnodeFailures-1); err != nil {
		t.Fatal(err)
	}

	tab.mutex.Lock()
	tab.deleteInBucket(tab.bucket(bootnode.ID()), bootnode.ID())
	tab.mutex.Unlock()
	tab.loadSeedNodes(true)

	tab.handleTrackRequest(trackRequestOp{node: oldEntry, success: false})

	tab.mutex.Lock()
	stillThere := contains(tab.bucket(bootnode.ID()).entries, bootnode.ID())
	tab.mutex.Unlock()
	if !stillThere {
		t.Fatal("stale lookup completion removed the reinserted hostname bootnode")
	}
	checkIPLimitInvariant(t, tab)
}

// This test checks that lookup failures reported for a node built from a FINDNODE reply
// still evict the table entry. Such nodes always carry endpointGen == 0, so the
// generation check must not apply to them.
func TestTableLookupEvictsReplyNode(t *testing.T) {
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	tab, err := newTable(newPingRecorder(), db, Config{})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	defer tab.cancel()

	target := nodeAtDistance(tab.self().ID(), 200, net.IP{8, 8, 8, 1})
	tab.handleAddNode(addNodeOp{node: target})
	ld := enode.LogDist(tab.self().ID(), target.ID())
	for i := 0; i < bucketSize/4; i++ {
		tab.handleAddNode(addNodeOp{node: nodeAtDistance(tab.self().ID(), ld, net.IP{9, 9, byte(i + 1), 1})})
	}

	tab.mutex.Lock()
	var entry *node
	for _, n := range tab.bucket(target.ID()).entries {
		if n.ID() == target.ID() {
			entry = n
			break
		}
	}
	if entry == nil {
		tab.mutex.Unlock()
		t.Fatal("target node missing from bucket")
	}
	entry.endpointGen = 1              // as after an earlier nodeEndpointChanged
	replyBuilt := wrapNode(entry.Node) // endpointGen == 0, fromTable == false
	ip := entry.IP()
	tab.mutex.Unlock()

	if err := db.UpdateFindFails(target.ID(), ip, maxFindnodeFailures-1); err != nil {
		t.Fatal(err)
	}
	tab.handleTrackRequest(trackRequestOp{node: replyBuilt, success: false})

	tab.mutex.Lock()
	stillThere := contains(tab.bucket(target.ID()).entries, target.ID())
	tab.mutex.Unlock()
	if stillThere {
		t.Fatal("reply-built lookup failure did not evict the table entry")
	}
	checkIPLimitInvariant(t, tab)
}

func TestTableRevalidationSkipsPersistingHostnameRecords(t *testing.T) {
	bootnode := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	tab, err := newTable(newPingRecorder(), db, Config{
		Bootnodes: []*enode.Node{bootnode},
	})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	defer tab.cancel()
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.1")}, nil
	}
	tab.loadSeedNodes(true)
	ordinary := nodeAtDistance(tab.self().ID(), 250, net.IP{9, 9, 9, 1})
	tab.handleAddNode(addNodeOp{node: ordinary})

	var bootEntry *node
	tab.mutex.Lock()
	for _, b := range &tab.buckets {
		for _, entry := range b.entries {
			entry.livenessChecks = 6
			entry.isValidatedLive = true
			if entry.ID() == bootnode.ID() {
				bootEntry = entry
			}
		}
	}
	var bootGen uint64
	if bootEntry != nil {
		bootGen = bootEntry.endpointGen
	}
	ordinaryGen := ordinary.endpointGen
	tab.mutex.Unlock()
	if bootEntry == nil {
		t.Fatal("resolved bootnode missing from bucket")
	}
	tab.revalidation.handleResponse(tab, revalidationResponse{n: bootEntry, node: bootEntry.Node, endpointGen: bootGen, didRespond: true})
	tab.revalidation.handleResponse(tab, revalidationResponse{n: ordinary, node: ordinary.Node, endpointGen: ordinaryGen, didRespond: true})

	tab.mutex.Lock()
	bootChecks, ordinaryChecks := bootEntry.livenessChecks, ordinary.livenessChecks
	tab.mutex.Unlock()
	if bootChecks != 7 {
		t.Errorf("hostname-derived record liveness checks = %d, want 7", bootChecks)
	}
	if ordinaryChecks != 7 {
		t.Errorf("ordinary live node liveness checks = %d, want 7", ordinaryChecks)
	}

	if stored := db.Node(bootnode.ID()); stored != nil {
		t.Errorf("hostname-derived record was written to the node database: %v", stored)
	}
	if stored := db.Node(ordinary.ID()); stored == nil {
		t.Error("ordinary live node was not written to the node database")
	}
}

// This test checks that hostname bootnodes are accepted without DNS during
// table creation and resolved when the table refreshes.
func TestTableBootnodeHostname(t *testing.T) {
	bootnode := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	answer := netip.MustParseAddr("10.1.2.3")
	var lookupCalls int
	tab, err := newTable(newPingRecorder(), db, Config{
		Bootnodes: []*enode.Node{bootnode},
	})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	defer tab.cancel()
	if len(tab.nursery) != 1 || tab.nursery[0].Hostname() != "bootnode.example" {
		t.Fatalf("wrong nursery: have %d nodes", len(tab.nursery))
	}

	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		lookupCalls++
		if network != "ip" || name != "bootnode.example" {
			t.Errorf("unexpected lookup: %s %s", network, name)
		}
		return []netip.Addr{answer}, nil
	}
	findEntry := func() *node {
		tab.mutex.Lock()
		defer tab.mutex.Unlock()
		for _, b := range &tab.buckets {
			for _, entry := range b.entries {
				if entry.ID() == bootnode.ID() {
					return entry
				}
			}
		}
		return nil
	}
	tab.loadSeedNodes(true)
	if lookupCalls != 1 {
		t.Fatalf("DNS lookup calls: have %d, want 1", lookupCalls)
	}
	entry := findEntry()
	if entry == nil {
		t.Fatal("resolved hostname bootnode was not added to the table")
	}
	if entry.Hostname() != "bootnode.example" || entry.IP().String() != "10.1.2.3" {
		t.Errorf("resolved bootnode has hostname %q and IP %v", entry.Hostname(), entry.IP())
	}

	// Refreshing with a different DNS answer must update the existing entry
	// in place and reset its liveness state until the new endpoint is verified.
	oldAdded := time.Now().Add(-time.Hour)
	tab.mutex.Lock()
	entry.livenessChecks = 5
	entry.addedToTable = oldAdded
	entry.addedToBucket = oldAdded
	tab.mutex.Unlock()
	answer = netip.MustParseAddr("10.1.2.4")
	tab.loadSeedNodes(true)
	if lookupCalls != 2 {
		t.Fatalf("DNS lookup calls: have %d, want 2", lookupCalls)
	}
	entry = findEntry()
	if entry == nil {
		t.Fatal("refreshed hostname bootnode disappeared from the table")
	}
	if entry.IP().String() != "10.1.2.4" || entry.Hostname() != "bootnode.example" {
		t.Errorf("refreshed bootnode has hostname %q and IP %v", entry.Hostname(), entry.IP())
	}
	if entry.livenessChecks != 0 || !entry.addedToTable.Equal(oldAdded) || !entry.addedToBucket.Equal(oldAdded) {
		t.Errorf("refreshed bootnode kept old liveness state: checks %d, addedToTable %v, addedToBucket %v", entry.livenessChecks, entry.addedToTable, entry.addedToBucket)
	}

	// Refreshing with the same DNS answer must keep the entry unchanged.
	tab.mutex.Lock()
	entry.livenessChecks = 2
	tab.mutex.Unlock()
	tab.loadSeedNodes(true)
	if lookupCalls != 3 {
		t.Fatalf("DNS lookup calls: have %d, want 3", lookupCalls)
	}
	entry = findEntry()
	if entry == nil {
		t.Fatal("hostname bootnode disappeared after unchanged DNS answer")
	}
	if entry.livenessChecks != 2 || !entry.addedToTable.Equal(oldAdded) {
		t.Errorf("unchanged DNS answer reset liveness state: checks %d, addedToTable %v", entry.livenessChecks, entry.addedToTable)
	}
	checkIPLimitInvariant(t, tab)
}

func fillBootnodeBucket(t *testing.T, tab *Table, id enode.ID) {
	t.Helper()
	ld := enode.LogDist(tab.self().ID(), id)
	bucketIndex := tab.bucket(id).index
	seen := map[enode.ID]bool{id: true}
	for i := 0; i < bucketSize; {
		nodeID := idAtDistance(tab.self().ID(), ld)
		if seen[nodeID] {
			continue
		}
		seen[nodeID] = true
		var rec enr.Record
		rec.Set(enr.IP(net.IP{10, 0, 0, byte(i + 1)}))
		rec.Set(enr.UDP(30303))
		n := wrapNode(enode.SignNull(&rec, nodeID))
		tab.mutex.Lock()
		added := tab.handleAddNode(addNodeOp{node: n})
		tab.mutex.Unlock()
		if !added {
			t.Fatalf("filler node %d was not added", i)
		}
		if tab.bucket(nodeID).index != bucketIndex {
			t.Fatalf("filler node %d bucket index %d, want %d", i, tab.bucket(nodeID).index, bucketIndex)
		}
		i++
	}
}

// This test checks that a DNS refresh updates a hostname bootnode cached in
// the replacement list instead of keeping the previous endpoint.
func TestTableBootnodeHostnameRefreshUpdatesReplacement(t *testing.T) {
	key := hexEncPrivkey("dd3757a8075e88d0f2b1431e7d3c5b1562e1c0aab9643707e8cbfcc8dae5cfe3")
	bootnode := enode.NewV4(&key.PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	tab, db := newInactiveTestTable(newPingRecorder(), Config{
		Bootnodes: []*enode.Node{bootnode},
		Clock:     new(mclock.Simulated),
	})
	defer db.Close()
	defer tab.cancel()
	answer := netip.MustParseAddr("8.8.8.1")
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return []netip.Addr{answer}, nil
	}
	fillBootnodeBucket(t, tab, bootnode.ID())

	tab.loadSeedNodes(true)
	b := tab.bucket(bootnode.ID())
	tab.mutex.Lock()
	if len(b.entries) != bucketSize || len(b.replacements) != 1 {
		tab.mutex.Unlock()
		t.Fatalf("table content: entries %d replacements %d", len(b.entries), len(b.replacements))
	}
	rep := b.replacements[0]
	if rep.ID() != bootnode.ID() || rep.IPAddr() != netip.MustParseAddr("8.8.8.1") || rep.Hostname() != "bootnode.example" {
		tab.mutex.Unlock()
		t.Fatalf("initial replacement: hostname %q ip %v", rep.Hostname(), rep.IPAddr())
	}
	tab.mutex.Unlock()
	checkIPLimitInvariant(t, tab)

	answer = netip.MustParseAddr("8.8.4.1")
	tab.loadSeedNodes(true)
	tab.mutex.Lock()
	if len(b.replacements) != 1 {
		tab.mutex.Unlock()
		t.Fatalf("replacement count after refresh: %d", len(b.replacements))
	}
	rep = b.replacements[0]
	if rep.ID() != bootnode.ID() || rep.IPAddr() != netip.MustParseAddr("8.8.4.1") || rep.Hostname() != "bootnode.example" {
		tab.mutex.Unlock()
		t.Fatalf("refreshed replacement: hostname %q ip %v", rep.Hostname(), rep.IPAddr())
	}
	tab.mutex.Unlock()
	checkIPLimitInvariant(t, tab)
}

// This test checks that a rejected DNS refresh keeps the previous endpoint of
// a hostname bootnode in the replacement list and restores its IP accounting.
func TestTableBootnodeHostnameRefreshKeepsReplacementEndpointWhenRejected(t *testing.T) {
	key := hexEncPrivkey("dd3757a8075e88d0f2b1431e7d3c5b1562e1c0aab9643707e8cbfcc8dae5cfe3")
	bootnode := enode.NewV4(&key.PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	tab, db := newInactiveTestTable(newPingRecorder(), Config{
		Bootnodes: []*enode.Node{bootnode},
		Clock:     new(mclock.Simulated),
	})
	defer db.Close()
	defer tab.cancel()
	answer := netip.MustParseAddr("8.8.8.1")
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return []netip.Addr{answer}, nil
	}
	fillBootnodeBucket(t, tab, bootnode.ID())
	tab.loadSeedNodes(true)

	// Fill the /24 of the next DNS answer so the refreshed endpoint is rejected.
	ld := enode.LogDist(tab.self().ID(), bootnode.ID())
	seen := map[enode.ID]bool{bootnode.ID(): true}
	for i := 0; i < bucketIPLimit; {
		nodeID := idAtDistance(tab.self().ID(), ld)
		if seen[nodeID] {
			continue
		}
		seen[nodeID] = true
		var rec enr.Record
		rec.Set(enr.IP(net.IP{8, 8, 4, byte(10 + i)}))
		rec.Set(enr.UDP(30303))
		n := wrapNode(enode.SignNull(&rec, nodeID))
		tab.mutex.Lock()
		tab.handleAddNode(addNodeOp{node: n})
		tab.mutex.Unlock()
		i++
	}

	answer = netip.MustParseAddr("8.8.4.3")
	tab.loadSeedNodes(true)
	b := tab.bucket(bootnode.ID())
	tab.mutex.Lock()
	var rep *node
	for _, n := range b.replacements {
		if n.ID() == bootnode.ID() {
			rep = n
			break
		}
	}
	if rep == nil {
		tab.mutex.Unlock()
		t.Fatal("hostname bootnode disappeared from replacement list")
	}
	if rep.IPAddr() != netip.MustParseAddr("8.8.8.1") || rep.Hostname() != "bootnode.example" {
		tab.mutex.Unlock()
		t.Fatalf("rejected refresh changed replacement: hostname %q ip %v", rep.Hostname(), rep.IPAddr())
	}
	if b.ips.Len() != 1+bucketIPLimit || !b.ips.Contains(net.IP{8, 8, 8, 1}) {
		tab.mutex.Unlock()
		t.Fatalf("rejected refresh corrupted bucket IP set: %v", b.ips)
	}
	tab.mutex.Unlock()
	checkIPLimitInvariant(t, tab)
}

// This test checks that a DNS refresh does not overwrite a signed record
// cached in the replacement list.
func TestTableBootnodeHostnameRefreshKeepsSignedReplacement(t *testing.T) {
	key := hexEncPrivkey("dd3757a8075e88d0f2b1431e7d3c5b1562e1c0aab9643707e8cbfcc8dae5cfe3")
	bootnode := enode.NewV4(&key.PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	tab, db := newInactiveTestTable(newPingRecorder(), Config{
		Bootnodes: []*enode.Node{bootnode},
		Clock:     new(mclock.Simulated),
	})
	defer db.Close()
	defer tab.cancel()
	answer := netip.MustParseAddr("8.8.8.1")
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return []netip.Addr{answer}, nil
	}
	fillBootnodeBucket(t, tab, bootnode.ID())

	signed := signedV4BootnodeRecord(t, key, net.IP{8, 8, 4, 4})
	tab.mutex.Lock()
	tab.handleAddNode(addNodeOp{node: wrapNode(signed)})
	tab.mutex.Unlock()

	tab.loadSeedNodes(true)
	b := tab.bucket(bootnode.ID())
	tab.mutex.Lock()
	var rep *node
	for _, n := range b.replacements {
		if n.ID() == bootnode.ID() {
			rep = n
			break
		}
	}
	if rep == nil {
		tab.mutex.Unlock()
		t.Fatal("signed replacement disappeared")
	}
	if rep.Hostname() != "" || rep.IPAddr() != netip.MustParseAddr("8.8.4.4") || rep.Seq() != 1 {
		tab.mutex.Unlock()
		t.Fatalf("DNS refresh replaced signed record: hostname %q ip %v seq %d", rep.Hostname(), rep.IPAddr(), rep.Seq())
	}
	tab.mutex.Unlock()
	checkIPLimitInvariant(t, tab)
}

func signedV4BootnodeRecord(t *testing.T, key *ecdsa.PrivateKey, ip net.IP) *enode.Node {
	t.Helper()
	var rec enr.Record
	rec.Set(enr.IP(ip))
	rec.Set(enr.UDP(30303))
	rec.Set(enr.TCP(30303))
	rec.SetSeq(1)
	if err := enode.SignV4(&rec, key); err != nil {
		t.Fatal(err)
	}
	n, err := enode.New(enode.ValidSchemes, &rec)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// This test checks that a resolved hostname bootnode replaces its stale signed
// database seed after the old endpoint was evicted.
func TestTableBootnodeHostnameRefreshDropsStaleDBSeed(t *testing.T) {
	key := hexEncPrivkey("dd3757a8075e88d0f2b1431e7d3c5b1562e1c0aab9643707e8cbfcc8dae5cfe3")
	bootnode := enode.NewV4(&key.PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	tab, err := newTable(newPingRecorder(), db, Config{
		Bootnodes: []*enode.Node{bootnode},
	})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	defer tab.cancel()
	answer := netip.MustParseAddr("8.8.8.1")
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return []netip.Addr{answer}, nil
	}
	tab.loadSeedNodes(true)

	stale := signedV4BootnodeRecord(t, key, net.IP{8, 8, 8, 1})
	if err := db.UpdateNode(stale); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateLastPongReceived(stale.ID(), stale.IP(), time.Now()); err != nil {
		t.Fatal(err)
	}
	tab.mutex.Lock()
	tab.deleteInBucket(tab.bucket(bootnode.ID()), bootnode.ID())
	tab.mutex.Unlock()

	newIP := netip.MustParseAddr("8.8.4.1")
	answer = newIP
	var bootnodeSeeds int
	for _, seed := range tab.seedNodes(true) {
		if seed.node.ID() != bootnode.ID() {
			continue
		}
		bootnodeSeeds++
		if seed.node.Hostname() != "bootnode.example" || seed.node.IPAddr() != newIP {
			t.Fatalf("bootnode seed: hostname %q ip %v, want %q %v", seed.node.Hostname(), seed.node.IPAddr(), "bootnode.example", newIP)
		}
		if seed.fallback == nil || seed.fallback.IPAddr() != stale.IPAddr() || seed.fallback.Hostname() != "" {
			t.Fatalf("database seed fallback: have %v, want %v", seed.fallback, stale)
		}
	}
	if bootnodeSeeds != 1 {
		t.Fatalf("bootnode seeds: have %d, want 1", bootnodeSeeds)
	}

	tab.loadSeedNodes(true)
	tab.mutex.Lock()
	defer tab.mutex.Unlock()
	for _, b := range &tab.buckets {
		for _, entry := range b.entries {
			if entry.ID() == bootnode.ID() {
				if entry.Hostname() != "bootnode.example" || entry.IPAddr() != newIP {
					t.Fatalf("refreshed entry: hostname %q ip %v, want %q %v", entry.Hostname(), entry.IPAddr(), "bootnode.example", newIP)
				}
				return
			}
		}
	}
	t.Fatal("resolved hostname bootnode was not added to the table")
}

// This test checks that a rejected DNS refresh keeps the signed database seed
// as a fallback.
func TestTableBootnodeHostnameRefreshKeepsDBSeedFallback(t *testing.T) {
	key := hexEncPrivkey("dd3757a8075e88d0f2b1431e7d3c5b1562e1c0aab9643707e8cbfcc8dae5cfe3")
	bootnode := enode.NewV4(&key.PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	tab, err := newTable(newPingRecorder(), db, Config{
		Bootnodes: []*enode.Node{bootnode},
	})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	defer tab.cancel()
	answer := netip.MustParseAddr("8.8.8.1")
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return []netip.Addr{answer}, nil
	}
	tab.loadSeedNodes(true)

	stale := signedV4BootnodeRecord(t, key, net.IP{8, 8, 8, 1})
	if err := db.UpdateNode(stale); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateLastPongReceived(stale.ID(), stale.IP(), time.Now()); err != nil {
		t.Fatal(err)
	}
	tab.mutex.Lock()
	tab.deleteInBucket(tab.bucket(bootnode.ID()), bootnode.ID())
	tab.mutex.Unlock()

	// Fill the bootnode's bucket with addresses in the same /24 as the next DNS answer.
	ld := enode.LogDist(tab.self().ID(), bootnode.ID())
	bootBucket := tab.bucket(bootnode.ID()).index
	baseID := idAtDistance(tab.self().ID(), ld)
	if baseID == bootnode.ID() {
		baseID[len(baseID)-1] ^= 0xff
	}
	for i := 0; i < bucketIPLimit; i++ {
		id := baseID
		id[len(id)-1] ^= byte(i + 1)
		if tab.bucket(id).index != bootBucket {
			t.Fatalf("test node bucket index %d, want %d", tab.bucket(id).index, bootBucket)
		}
		var rec enr.Record
		rec.Set(enr.IP(net.IP{8, 8, 4, byte(10 + i)}))
		rec.Set(enr.UDP(30303))
		n := wrapNode(enode.SignNull(&rec, id))
		tab.mutex.Lock()
		added := tab.handleAddNode(addNodeOp{node: n})
		tab.mutex.Unlock()
		if !added {
			t.Fatalf("filler node %d was not added", i)
		}
	}

	answer = netip.MustParseAddr("8.8.4.3")
	tab.loadSeedNodes(true)

	tab.mutex.Lock()
	var entry *node
	for _, n := range tab.bucket(bootnode.ID()).entries {
		if n.ID() == bootnode.ID() {
			entry = n
			break
		}
	}
	if entry == nil {
		tab.mutex.Unlock()
		t.Fatal("database seed was not retained when DNS replacement was rejected")
	}
	if entry.IPAddr() != stale.IPAddr() || entry.Hostname() != "" {
		tab.mutex.Unlock()
		t.Fatalf("fallback entry: hostname %q ip %v, want signed seed at %v", entry.Hostname(), entry.IPAddr(), stale.IPAddr())
	}
	tab.mutex.Unlock()
	checkIPLimitInvariant(t, tab)
}

// This test checks that a rejected DNS refresh does not replace an existing
// bootnode entry with the older database seed for the same ID.
func TestTableBootnodeHostnameRefreshKeepsExistingEntryOverDBSeed(t *testing.T) {
	key := hexEncPrivkey("dd3757a8075e88d0f2b1431e7d3c5b1562e1c0aab9643707e8cbfcc8dae5cfe3")
	bootnode := enode.NewV4(&key.PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	tab, err := newTable(newPingRecorder(), db, Config{
		Bootnodes: []*enode.Node{bootnode},
	})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	defer tab.cancel()
	answer := netip.MustParseAddr("8.8.8.1")
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return []netip.Addr{answer}, nil
	}
	tab.loadSeedNodes(true)

	stale := signedV4BootnodeRecord(t, key, net.IP{9, 9, 9, 1})
	if err := db.UpdateNode(stale); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateLastPongReceived(stale.ID(), stale.IP(), time.Now()); err != nil {
		t.Fatal(err)
	}

	// Fill the /24 of the next DNS answer so the DNS replacement is rejected.
	ld := enode.LogDist(tab.self().ID(), bootnode.ID())
	bootBucket := tab.bucket(bootnode.ID()).index
	baseID := idAtDistance(tab.self().ID(), ld)
	if baseID == bootnode.ID() {
		baseID[len(baseID)-1] ^= 0xff
	}
	for i := 0; i < bucketIPLimit; i++ {
		id := baseID
		id[len(id)-1] ^= byte(i + 1)
		if tab.bucket(id).index != bootBucket {
			t.Fatalf("test node bucket index %d, want %d", tab.bucket(id).index, bootBucket)
		}
		var rec enr.Record
		rec.Set(enr.IP(net.IP{8, 8, 4, byte(10 + i)}))
		rec.Set(enr.UDP(30303))
		n := wrapNode(enode.SignNull(&rec, id))
		tab.mutex.Lock()
		added := tab.handleAddNode(addNodeOp{node: n})
		tab.mutex.Unlock()
		if !added {
			t.Fatalf("filler node %d was not added", i)
		}
	}

	answer = netip.MustParseAddr("8.8.4.3")
	tab.loadSeedNodes(true)

	tab.mutex.Lock()
	var entry *node
	for _, n := range tab.bucket(bootnode.ID()).entries {
		if n.ID() == bootnode.ID() {
			entry = n
			break
		}
	}
	if entry == nil {
		tab.mutex.Unlock()
		t.Fatal("existing DNS entry was removed when DNS replacement was rejected")
	}
	if entry.IPAddr() != netip.MustParseAddr("8.8.8.1") || entry.Hostname() != "bootnode.example" || entry.Seq() != 0 {
		tab.mutex.Unlock()
		t.Fatalf("entry was replaced by database seed: hostname %q ip %v seq %d", entry.Hostname(), entry.IPAddr(), entry.Seq())
	}
	tab.mutex.Unlock()
	checkIPLimitInvariant(t, tab)
}

// This test checks the refreshSeedNodes fallback path: a rejected DNS bootnode
// admits the database seed only when no entry with the bootnode ID exists.
func TestTableBootnodeHostnameRefreshSeedNodesFallback(t *testing.T) {
	key := hexEncPrivkey("dd3757a8075e88d0f2b1431e7d3c5b1562e1c0aab9643707e8cbfcc8dae5cfe3")
	tests := []struct {
		name             string
		addExistingEntry bool
		wantHostname     string
	}{
		{name: "admit database seed"},
		{name: "keep existing entry", addExistingEntry: true, wantHostname: "bootnode.example"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bootnode := enode.NewV4(&key.PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
			tab, db := newInactiveTestTable(newPingRecorder(), Config{
				Bootnodes: []*enode.Node{bootnode},
				Clock:     new(mclock.Simulated),
			})
			defer db.Close()
			defer tab.cancel()
			answer := netip.MustParseAddr("8.8.8.1")
			tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
				return []netip.Addr{answer}, nil
			}
			if tt.addExistingEntry {
				tab.loadSeedNodes(true)
			}
			stale := signedV4BootnodeRecord(t, key, net.IP{8, 8, 8, 1})
			if err := db.UpdateNode(stale); err != nil {
				t.Fatal(err)
			}
			if err := db.UpdateLastPongReceived(stale.ID(), stale.IP(), time.Now()); err != nil {
				t.Fatal(err)
			}

			// Fill the /24 of the next DNS answer so the DNS replacement is rejected.
			ld := enode.LogDist(tab.self().ID(), bootnode.ID())
			bootBucket := tab.bucket(bootnode.ID()).index
			baseID := idAtDistance(tab.self().ID(), ld)
			if baseID == bootnode.ID() {
				baseID[len(baseID)-1] ^= 0xff
			}
			for i := 0; i < bucketIPLimit; i++ {
				id := baseID
				id[len(id)-1] ^= byte(i + 1)
				if tab.bucket(id).index != bootBucket {
					t.Fatalf("test node bucket index %d, want %d", tab.bucket(id).index, bootBucket)
				}
				var rec enr.Record
				rec.Set(enr.IP(net.IP{8, 8, 4, byte(10 + i)}))
				rec.Set(enr.UDP(30303))
				n := wrapNode(enode.SignNull(&rec, id))
				tab.mutex.Lock()
				added := tab.handleAddNode(addNodeOp{node: n})
				tab.mutex.Unlock()
				if !added {
					t.Fatalf("filler node %d was not added", i)
				}
			}

			answer = netip.MustParseAddr("8.8.4.3")
			go tab.loop()
			defer tab.close()
			<-tab.initDone

			tab.mutex.Lock()
			var entry *node
			for _, n := range tab.bucket(bootnode.ID()).entries {
				if n.ID() == bootnode.ID() {
					entry = n
					break
				}
			}
			if entry == nil {
				tab.mutex.Unlock()
				t.Fatal("bootnode entry was not retained after rejected DNS replacement")
			}
			hostname, ip := entry.Hostname(), entry.IPAddr()
			tab.mutex.Unlock()
			if hostname != tt.wantHostname || ip != netip.MustParseAddr("8.8.8.1") {
				t.Fatalf("bootnode entry: hostname %q ip %v, want %q %v", hostname, ip, tt.wantHostname, netip.MustParseAddr("8.8.8.1"))
			}
			checkIPLimitInvariant(t, tab)
		})
	}
}

// This test checks that a hostname bootnode resolution can replace an unvalidated
// signed seed loaded from the node database at startup.
func TestTableBootnodeHostnameRefreshReplacesStartupDBSeed(t *testing.T) {
	key := hexEncPrivkey("dd3757a8075e88d0f2b1431e7d3c5b1562e1c0aab9643707e8cbfcc8dae5cfe3")
	bootnode := enode.NewV4(&key.PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	stale := signedV4BootnodeRecord(t, key, net.IP{8, 8, 8, 1})
	if err := db.UpdateNode(stale); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateLastPongReceived(stale.ID(), stale.IP(), time.Now()); err != nil {
		t.Fatal(err)
	}
	tab, err := newTable(newPingRecorder(), db, Config{
		Bootnodes: []*enode.Node{bootnode},
	})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	defer tab.cancel()

	tab.mutex.Lock()
	entries := tab.bucket(bootnode.ID()).entries
	if len(entries) != 1 {
		tab.mutex.Unlock()
		t.Fatalf("startup seed entries: have %d, want 1", len(entries))
	}
	entry := entries[0]
	if entry.IPAddr() != netip.MustParseAddr("8.8.8.1") || entry.isValidatedLive || entry.livenessChecks != 0 {
		tab.mutex.Unlock()
		t.Fatalf("startup seed entry: ip %v validated %t checks %d", entry.IPAddr(), entry.isValidatedLive, entry.livenessChecks)
	}
	tab.mutex.Unlock()

	newIP := netip.MustParseAddr("8.8.4.1")
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return []netip.Addr{newIP}, nil
	}
	tab.loadSeedNodes(true)
	tab.mutex.Lock()
	defer tab.mutex.Unlock()
	entries = tab.bucket(bootnode.ID()).entries
	if len(entries) != 1 {
		t.Fatalf("refreshed entries: have %d, want 1", len(entries))
	}
	entry = entries[0]
	if entry.Hostname() != "bootnode.example" || entry.IPAddr() != newIP {
		t.Fatalf("refreshed entry: hostname %q ip %v, want %q %v", entry.Hostname(), entry.IPAddr(), "bootnode.example", newIP)
	}
}

// This test checks that a DNS refresh does not replace a validated table entry
// with a routing copy, so a sequence-zero DNS copy cannot overwrite it.
func TestTableBootnodeHostnameRefreshKeepsValidatedRecord(t *testing.T) {
	bootnode := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	tab, err := newTable(newPingRecorder(), db, Config{
		Bootnodes: []*enode.Node{bootnode},
	})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	defer tab.cancel()
	answer := netip.MustParseAddr("8.8.8.1")
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return []netip.Addr{answer}, nil
	}
	tab.loadSeedNodes(true)

	var rec enr.Record
	rec.Set(enr.IP(net.IP{8, 8, 4, 4}))
	rec.Set(enr.UDP(30303))
	rec.Set(enr.TCP(30303))
	rec.SetSeq(1)
	replacement := enode.SignNull(&rec, bootnode.ID())
	tab.handleAddNode(addNodeOp{node: wrapNode(replacement)})
	tab.mutex.Lock()
	entry := tab.bucket(bootnode.ID()).entries[0]
	if entry.Hostname() != "" || entry.IP().String() != "8.8.4.4" || entry.Seq() != 1 {
		tab.mutex.Unlock()
		t.Fatalf("hostname-less record did not replace entry: hostname %q ip %v seq %d", entry.Hostname(), entry.IP(), entry.Seq())
	}
	entry.livenessChecks = 3
	tab.mutex.Unlock()

	answer = netip.MustParseAddr("8.8.4.1")
	tab.loadSeedNodes(true)
	tab.mutex.Lock()
	defer tab.mutex.Unlock()
	entry = tab.bucket(bootnode.ID()).entries[0]
	if entry.Hostname() != "" || entry.IP().String() != "8.8.4.4" || entry.Seq() != 1 {
		t.Errorf("refreshed record replaced validated entry: hostname %q ip %v seq %d", entry.Hostname(), entry.IP(), entry.Seq())
	}
	if entry.livenessChecks != 3 {
		t.Errorf("refreshed record reset liveness checks: %d", entry.livenessChecks)
	}
}

// This test checks that a DNS refresh can replace an unsigned sequence-zero
// inbound v4 update of a configured hostname bootnode.
func TestTableBootnodeHostnameRefreshAfterUnsignedInboundUpdate(t *testing.T) {
	key := newkey()
	bootnode := enode.NewV4(&key.PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	tab, err := newTable(newPingRecorder(), db, Config{
		Bootnodes: []*enode.Node{bootnode},
	})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	defer tab.cancel()
	answer := netip.MustParseAddr("8.8.8.1")
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return []netip.Addr{answer}, nil
	}
	tab.loadSeedNodes(true)

	inbound := enode.NewV4(&key.PublicKey, net.IP{8, 8, 4, 4}, 30303, 30303)
	tab.mutex.Lock()
	tab.bumpInBucket(tab.bucket(bootnode.ID()), inbound, true)
	entry := tab.bucket(bootnode.ID()).entries[0]
	if entry.Hostname() != "" || entry.IP().String() != "8.8.4.4" || entry.Seq() != 0 {
		tab.mutex.Unlock()
		t.Fatalf("inbound update entry: hostname %q ip %v seq %d", entry.Hostname(), entry.IP(), entry.Seq())
	}
	entry.livenessChecks = 3
	tab.mutex.Unlock()

	answer = netip.MustParseAddr("8.8.4.1")
	tab.loadSeedNodes(true)
	tab.mutex.Lock()
	entry = tab.bucket(bootnode.ID()).entries[0]
	if entry.Hostname() != "bootnode.example" || entry.IP().String() != "8.8.4.1" {
		tab.mutex.Unlock()
		t.Fatalf("refreshed entry: hostname %q ip %v", entry.Hostname(), entry.IP())
	}
	if entry.livenessChecks != 0 {
		tab.mutex.Unlock()
		t.Fatalf("refreshed entry kept liveness checks: %d", entry.livenessChecks)
	}
	tab.mutex.Unlock()
	checkIPLimitInvariant(t, tab)
}

// This test checks that a failing DNS lookup drops the hostname bootnode
// without failing table creation or refresh.
func TestTableBootnodeHostnameLookupError(t *testing.T) {
	node := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var rec tableLogRecorder
	tab, err := newTable(newPingRecorder(), db, Config{
		Bootnodes: []*enode.Node{node},
		Log:       log.NewLogger(&rec),
	})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	defer tab.cancel()
	calls := 0
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		calls++
		return nil, errors.New("DNS unavailable")
	}
	tab.loadSeedNodes(true)
	tab.loadSeedNodes(true)
	if calls != 2 {
		t.Fatalf("DNS lookup calls: have %d, want 2", calls)
	}
	var levels []slog.Level
	for _, r := range rec.records {
		if r.Message == "Bootstrap node DNS lookup failed" {
			levels = append(levels, r.Level)
		}
	}
	if len(levels) != 2 || levels[0] != slog.LevelWarn || levels[1] != slog.LevelDebug {
		t.Fatalf("DNS failure log levels: have %v, want [WARN DEBUG]", levels)
	}
	if tab.len() != 0 {
		t.Fatalf("table has %d nodes after failed DNS lookup, want 0", tab.len())
	}
}

func TestTableBootnodeHostnameSharedDeadline(t *testing.T) {
	node1 := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode1.example")
	node2 := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode2.example")
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	tab, err := newTable(newPingRecorder(), db, Config{
		Bootnodes: []*enode.Node{node1, node2},
	})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	oldCancel := tab.cancel
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	tab.ctx, tab.cancel = ctx, cancel
	defer func() {
		cancel()
		oldCancel()
	}()
	var calls atomic.Int32
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		calls.Add(1)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	start := time.Now()
	tab.loadSeedNodes(true)
	if got := calls.Load(); got != 2 {
		t.Fatalf("DNS lookup calls: have %d, want 2", got)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("bootnode lookups took %v, want bounded by the shared deadline", elapsed)
	}
}

// This test checks that a bootnode whose lookup consumes the shared deadline does
// not prevent later hostname bootnodes from resolving.
func TestTableBootnodeHostnameSlowLookupDoesNotStarveLaterBootnodes(t *testing.T) {
	node1 := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode1.example")
	node2 := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode2.example")
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	tab, err := newTable(newPingRecorder(), db, Config{
		Bootnodes: []*enode.Node{node1, node2},
	})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	oldCancel := tab.cancel
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	tab.ctx, tab.cancel = ctx, cancel
	defer func() {
		cancel()
		oldCancel()
	}()
	answer := netip.MustParseAddr("10.1.2.3")
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		switch name {
		case "bootnode1.example":
			<-ctx.Done()
			return nil, ctx.Err()
		case "bootnode2.example":
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return []netip.Addr{answer}, nil
		default:
			t.Errorf("unexpected DNS lookup %q", name)
			return nil, fmt.Errorf("unexpected DNS lookup %q", name)
		}
	}
	tab.loadSeedNodes(true)
	tab.mutex.Lock()
	defer tab.mutex.Unlock()
	var haveFirst, haveSecond bool
	for _, b := range &tab.buckets {
		for _, entry := range b.entries {
			switch entry.ID() {
			case node1.ID():
				haveFirst = true
			case node2.ID():
				haveSecond = true
				if entry.IP().String() != answer.String() {
					t.Errorf("resolved bootnode2 IP: have %v, want %v", entry.IP(), answer)
				}
			}
		}
	}
	if haveFirst {
		t.Error("timed-out bootnode1 was added to the table")
	}
	if !haveSecond {
		t.Fatal("bootnode2 was not resolved after bootnode1 timed out")
	}
}

// This test checks that hostname bootnodes that resolve outside netrestrict
// are filtered out when the table refreshes.
func TestTableBootnodeHostnameNetRestrict(t *testing.T) {
	node := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	restrict, err := netutil.ParseNetlist("10.2.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	tab, err := newTable(newPingRecorder(), db, Config{
		NetRestrict: restrict,
		Bootnodes:   []*enode.Node{node},
	})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	defer tab.cancel()
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
	}
	tab.loadSeedNodes(true)
	if tab.len() != 0 {
		t.Fatalf("table has %d nodes after filtered DNS lookup, want 0", tab.len())
	}
}

// This test checks that DNS answers are filtered by netrestrict before an
// endpoint is selected, so an allowed IPv4 answer is not discarded because a
// disallowed IPv6 answer would otherwise be preferred.
func TestTableBootnodeHostnameNetRestrictMixedAnswers(t *testing.T) {
	node := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	restrict, err := netutil.ParseNetlist("10.2.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	tab, err := newTable(newPingRecorder(), db, Config{
		NetRestrict: restrict,
		Bootnodes:   []*enode.Node{node},
	})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	defer tab.cancel()
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("::ffff:10.2.1.2"),
			netip.MustParseAddr("2001:db8::1"),
		}, nil
	}
	tab.loadSeedNodes(true)
	tab.mutex.Lock()
	defer tab.mutex.Unlock()
	for _, b := range &tab.buckets {
		for _, entry := range b.entries {
			if entry.ID() == node.ID() {
				wantIP := netip.MustParseAddr("10.2.1.2")
				if entry.IPAddr() != wantIP {
					t.Fatalf("resolved bootnode IP: have %v, want %v", entry.IPAddr(), wantIP)
				}
				return
			}
		}
	}
	t.Fatal("resolved hostname bootnode was not added to the table")
}

// This test checks that unusable DNS answers are skipped before the first
// address of each family is selected.
func TestTableBootnodeHostnameSkipsUnusableAnswers(t *testing.T) {
	tests := []struct {
		name    string
		answers []netip.Addr
		wantIP  netip.Addr
	}{
		{
			name:    "multicast before IPv4",
			answers: []netip.Addr{netip.MustParseAddr("224.0.0.1"), netip.MustParseAddr("8.8.8.1")},
			wantIP:  netip.MustParseAddr("8.8.8.1"),
		},
		{
			name:    "unspecified before IPv4",
			answers: []netip.Addr{netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("8.8.8.1")},
			wantIP:  netip.MustParseAddr("8.8.8.1"),
		},
		{
			name:    "multicast before IPv6",
			answers: []netip.Addr{netip.MustParseAddr("ff02::1"), netip.MustParseAddr("2001:db8::1")},
			wantIP:  netip.MustParseAddr("2001:db8::1"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
			db, err := enode.OpenDB("")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()

			tab, err := newTable(newPingRecorder(), db, Config{
				Bootnodes: []*enode.Node{node},
			})
			if err != nil {
				t.Fatalf("newTable failed: %v", err)
			}
			defer tab.cancel()
			tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
				return tt.answers, nil
			}
			tab.loadSeedNodes(true)
			tab.mutex.Lock()
			defer tab.mutex.Unlock()
			for _, b := range &tab.buckets {
				for _, entry := range b.entries {
					if entry.ID() == node.ID() {
						if entry.IPAddr() != tt.wantIP {
							t.Fatalf("resolved bootnode IP: have %v, want %v", entry.IPAddr(), tt.wantIP)
						}
						return
					}
				}
			}
			t.Fatal("resolved hostname bootnode was not added to the table")
		})
	}
}

// This test checks that the preferred endpoint of a resolved hostname bootnode
// follows resolver order, so a reachable answer listed first is not replaced by
// an answer that wins the locality tie-break.
func TestTableBootnodeHostnamePrefersFirstResolverAnswer(t *testing.T) {
	tests := []struct {
		name    string
		answers []netip.Addr
		wantIP  netip.Addr
	}{
		{
			name:    "IPv6 before IPv4",
			answers: []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("8.8.8.1")},
			wantIP:  netip.MustParseAddr("2001:db8::1"),
		},
		{
			name:    "IPv4 before IPv6",
			answers: []netip.Addr{netip.MustParseAddr("8.8.8.1"), netip.MustParseAddr("2001:db8::1")},
			wantIP:  netip.MustParseAddr("8.8.8.1"),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			node := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
			db, err := enode.OpenDB("")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			tab, err := newTable(newPingRecorder(), db, Config{Bootnodes: []*enode.Node{node}})
			if err != nil {
				t.Fatalf("newTable failed: %v", err)
			}
			defer tab.cancel()
			tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
				return test.answers, nil
			}
			tab.loadSeedNodes(true)
			tab.mutex.Lock()
			defer tab.mutex.Unlock()
			for _, b := range &tab.buckets {
				for _, entry := range b.entries {
					if entry.ID() != node.ID() {
						continue
					}
					if entry.IPAddr() != test.wantIP {
						t.Fatalf("preferred bootnode IP: have %v, want %v", entry.IPAddr(), test.wantIP)
					}
					if entry.UDP() != 30303 {
						t.Fatalf("bootnode UDP port: have %d, want %d", entry.UDP(), 30303)
					}
					return
				}
			}
			t.Fatal("resolved hostname bootnode was not added to the table")
		})
	}
}

// This test checks that closing the table cancels in-progress bootnode DNS
// lookups.
func TestTableBootnodeHostnameShutdown(t *testing.T) {
	node1 := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode1.example")
	node2 := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode2.example")
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	tab, err := newTable(newPingRecorder(), db, Config{
		Bootnodes: []*enode.Node{node1, node2},
	})
	if err != nil {
		t.Fatalf("newTable failed: %v", err)
	}
	var calls atomic.Int32
	allStarted := make(chan struct{})
	tab.dnsLookup = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		if calls.Add(1) == 2 {
			close(allStarted)
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	go tab.loop()

	select {
	case <-allStarted:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for DNS lookups")
	}
	closed := make(chan struct{})
	go func() {
		tab.close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("table close blocked on DNS lookup")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("DNS lookup calls: have %d, want 2", got)
	}
}
