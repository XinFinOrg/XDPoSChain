// Copyright 2019 The go-ethereum Authors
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

package enode

import (
	"context"
	"encoding/binary"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/p2p/enr"
)

func TestReadNodes(t *testing.T) {
	nodes := ReadNodes(new(genIter), 10)
	checkNodes(t, nodes, 10)
}

// This test checks that ReadNodes terminates when reading N nodes from an iterator
// which returns less than N nodes in an endless cycle.
func TestReadNodesCycle(t *testing.T) {
	iter := &callCountIter{
		Iterator: CycleNodes([]*Node{
			testNode(0, 0),
			testNode(1, 0),
			testNode(2, 0),
		}),
	}
	nodes := ReadNodes(iter, 10)
	checkNodes(t, nodes, 3)
	if iter.count != 10 {
		t.Fatalf("%d calls to Next, want %d", iter.count, 100)
	}
}

func TestFilterNodes(t *testing.T) {
	nodes := make([]*Node, 100)
	for i := range nodes {
		nodes[i] = testNode(uint64(i), uint64(i))
	}

	it := Filter(IterNodes(nodes), func(n *Node) bool {
		return n.Seq() >= 50
	})
	for i := 50; i < len(nodes); i++ {
		if !it.Next() {
			t.Fatal("Next returned false")
		}
		if it.Node() != nodes[i] {
			t.Fatalf("iterator returned wrong node %v\nwant %v", it.Node(), nodes[i])
		}
	}
	if it.Next() {
		t.Fatal("Next returned true after underlying iterator has ended")
	}
}

func TestAsyncFilterEnd(t *testing.T) {
	nodes := []*Node{testNode(1, 1), testNode(2, 2)}
	it := AsyncFilter(IterNodes(nodes), func(ctx context.Context, n *Node) *Node {
		return n
	}, 2)
	defer it.Close()

	seen := make(map[ID]bool)
	for range nodes {
		done := make(chan bool, 1)
		go func() { done <- it.Next() }()
		select {
		case ok := <-done:
			if !ok {
				t.Fatal("Next returned false before iterator ended")
			}
		case <-time.After(time.Second):
			t.Fatal("Next blocked")
		}
		seen[it.Node().ID()] = true
	}
	for _, n := range nodes {
		if !seen[n.ID()] {
			t.Fatalf("missing node %v", n)
		}
	}
	done := make(chan bool, 1)
	go func() { done <- it.Next() }()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("Next returned true after upstream iterator ended")
		}
	case <-time.After(time.Second):
		t.Fatal("Next blocked after upstream iterator ended")
	}
}

func TestAsyncFilterNonPositiveWorkers(t *testing.T) {
	for _, workers := range []int{0, -1, -2} {
		nodes := []*Node{testNode(1, 1), testNode(2, 2)}
		it := AsyncFilter(IterNodes(nodes), func(ctx context.Context, n *Node) *Node {
			return n
		}, workers)

		got := make(chan [3]bool, 1)
		go func() {
			var results [3]bool
			for i := range nodes {
				results[i] = it.Next()
			}
			results[len(nodes)] = it.Next()
			got <- results
		}()
		select {
		case results := <-got:
			if results != [3]bool{true, true, false} {
				it.Close()
				t.Fatalf("AsyncFilter with workers=%d returned Next results %v, want [true true false]", workers, results)
			}
		case <-time.After(5 * time.Second):
			it.Close()
			t.Fatalf("AsyncFilter with workers=%d blocked", workers)
		}
		it.Close()
	}
}

func TestAsyncFilterCloseRace(t *testing.T) {
	nodes := []*Node{testNode(1, 1), testNode(2, 2)}
	for i := 0; i < 200; i++ {
		var sawNil atomic.Bool
		it := AsyncFilter(CycleNodes(nodes), func(ctx context.Context, n *Node) *Node {
			if n == nil {
				sawNil.Store(true)
				return nil
			}
			return n
		}, 4)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for it.Next() {
			}
		}()
		it.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("AsyncFilter Next did not end after Close")
		}
		if sawNil.Load() {
			t.Fatal("AsyncFilter invoked check with nil node")
		}
	}
}

func TestBufferIterCloseRace(t *testing.T) {
	nodes := []*Node{testNode(1, 1), testNode(2, 2)}
	for i := 0; i < 200; i++ {
		it := NewBufferIter(CycleNodes(nodes), 2)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for it.Next() {
				if it.Node() == nil {
					panic("BufferIter returned nil node")
				}
			}
		}()
		it.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("BufferIter Next did not end after Close")
		}
	}
}

func checkNodes(t *testing.T, nodes []*Node, wantLen int) {
	if len(nodes) != wantLen {
		t.Errorf("slice has %d nodes, want %d", len(nodes), wantLen)
		return
	}
	seen := make(map[ID]bool, len(nodes))
	for i, e := range nodes {
		if e == nil {
			t.Errorf("nil node at index %d", i)
			return
		}
		if seen[e.ID()] {
			t.Errorf("slice has duplicate node %v", e.ID())
			return
		}
		seen[e.ID()] = true
	}
}

// This test checks fairness of FairMix in the happy case where all sources return nodes
// within the context's deadline.
func TestFairMix(t *testing.T) {
	for i := 0; i < 500; i++ {
		testMixerFairness(t)
	}
}

func testMixerFairness(t *testing.T) {
	mix := NewFairMix(1 * time.Second)
	mix.AddSource(&genIter{index: 1})
	mix.AddSource(&genIter{index: 2})
	mix.AddSource(&genIter{index: 3})
	defer mix.Close()

	nodes := ReadNodes(mix, 500)
	checkNodes(t, nodes, 500)

	// Verify that the nodes slice contains an approximately equal number of nodes
	// from each source.
	d := idPrefixDistribution(nodes)
	for _, count := range d {
		if approxEqual(count, len(nodes)/3, 30) {
			t.Fatalf("ID distribution is unfair: %v", d)
		}
	}
}

// This test checks that FairMix falls back to an alternative source when
// the 'fair' choice doesn't return a node within the timeout.
func TestFairMixNextFromAll(t *testing.T) {
	mix := NewFairMix(1 * time.Millisecond)
	mix.AddSource(&genIter{index: 1})
	mix.AddSource(CycleNodes(nil))
	defer mix.Close()

	nodes := ReadNodes(mix, 500)
	checkNodes(t, nodes, 500)

	d := idPrefixDistribution(nodes)
	if len(d) > 1 || d[1] != len(nodes) {
		t.Fatalf("wrong ID distribution: %v", d)
	}
}

// This test checks that Next waits for the selected source's own timeout
// instead of the configured mixer timeout.
func TestFairMixPerSourceTimeout(t *testing.T) {
	const (
		mixTimeout = 2 * time.Second
		srcTimeout = 2 * time.Millisecond
	)
	mix := NewFairMix(mixTimeout)
	defer mix.Close()
	mix.AddSource(CycleNodes([]*Node{testNode(1, 1)})) // always delivers
	mix.AddSource(make(blockingIter))                  // never delivers

	mix.mu.Lock()
	mix.sources[1].timeout = srcTimeout
	mix.mu.Unlock()

	// pickSource increments m.last (initially zero) before indexing, so the
	// first pick is sources[1], the blocking source.
	start := time.Now()
	if !mix.Next() {
		t.Fatal("Next returned false")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("Next waited %v, want about %v (the per-source timeout)", elapsed, srcTimeout)
	}

	mix.mu.Lock()
	got := mix.sources[1].timeout
	mix.mu.Unlock()
	if got != srcTimeout/2 {
		t.Fatalf("source timeout = %v, want %v", got, srcTimeout/2)
	}
}

// This test ensures FairMix works for Next with no sources.
func TestFairMixEmpty(t *testing.T) {
	var (
		mix   = NewFairMix(1 * time.Second)
		testN = testNode(1, 1)
		ch    = make(chan *Node)
	)
	defer mix.Close()

	go func() {
		mix.Next()
		ch <- mix.Node()
	}()

	mix.AddSource(CycleNodes([]*Node{testN}))
	if n := <-ch; n != testN {
		t.Errorf("got wrong node: %v", n)
	}
}

// This test checks closing a source while Next runs.
func TestFairMixRemoveSource(t *testing.T) {
	mix := NewFairMix(1 * time.Second)
	source := make(blockingIter)
	mix.AddSource(source)

	sig := make(chan *Node)
	go func() {
		<-sig
		mix.Next()
		sig <- mix.Node()
	}()

	sig <- nil
	runtime.Gosched()
	source.Close()

	wantNode := testNode(0, 0)
	mix.AddSource(CycleNodes([]*Node{wantNode}))
	n := <-sig

	// The mixer may have picked the source added above before reaching the closed
	// one, which is only dropped by a later Next call. Two sources rotate in
	// order, so one more call reaches it. Reading the list here is safe: the
	// mixer goroutine already returned from Next and changes happen under lock.
	for i := 0; i < 2 && len(mix.sources) != 1; i++ {
		mix.Next()
	}
	if len(mix.sources) != 1 {
		t.Fatalf("have %d sources, want one", len(mix.sources))
	}
	if n != wantNode {
		t.Fatalf("mixer returned wrong node")
	}
}

// This checks that FairMix correctly returns the name of the source that produced the node.
func TestFairMixSourceName(t *testing.T) {
	nodes := make([]*Node, 6)
	for i := range nodes {
		nodes[i] = testNode(uint64(i), uint64(i))
	}
	mix := NewFairMix(-1)
	defer mix.Close()
	mix.AddSource(WithSourceName("s1", IterNodes(nodes[0:2])))
	mix.AddSource(WithSourceName("s2", IterNodes(nodes[2:4])))
	mix.AddSource(WithSourceName("s3", IterNodes(nodes[4:6])))

	var names []string
	for range nodes {
		mix.Next()
		names = append(names, mix.NodeSource())
	}
	want := []string{"s2", "s3", "s1", "s2", "s3", "s1"}
	if !slices.Equal(names, want) {
		t.Fatalf("wrong names: %v", names)
	}
}

// This checks that FairMix returns the name of the source that produced the node,
// even when FairMix instances are nested.
func TestFairMixNestedSourceName(t *testing.T) {
	nodes := make([]*Node, 6)
	for i := range nodes {
		nodes[i] = testNode(uint64(i), uint64(i))
	}
	mix := NewFairMix(-1)
	defer mix.Close()
	mix.AddSource(WithSourceName("s1", IterNodes(nodes[0:2])))
	submix := NewFairMix(-1)
	submix.AddSource(WithSourceName("s2", IterNodes(nodes[2:4])))
	submix.AddSource(WithSourceName("s3", IterNodes(nodes[4:6])))
	mix.AddSource(submix)

	var names []string
	for range nodes {
		mix.Next()
		names = append(names, mix.NodeSource())
	}
	want := []string{"s3", "s1", "s2", "s1", "s3", "s2"}
	if !slices.Equal(names, want) {
		t.Fatalf("wrong names: %v", names)
	}
}

type blockingIter chan struct{}

func (it blockingIter) Next() bool {
	<-it
	return false
}

func (it blockingIter) Node() *Node {
	return nil
}

func (it blockingIter) Close() {
	close(it)
}

func TestFairMixClose(t *testing.T) {
	for i := 0; i < 20 && !t.Failed(); i++ {
		testMixerClose(t)
	}
}

func testMixerClose(t *testing.T) {
	mix := NewFairMix(-1)
	mix.AddSource(CycleNodes(nil))
	mix.AddSource(CycleNodes(nil))

	done := make(chan struct{})
	go func() {
		defer close(done)
		if mix.Next() {
			t.Error("Next returned true")
		}
	}()
	// This call is supposed to make it more likely that NextNode is
	// actually executing by the time we call Close.
	runtime.Gosched()

	mix.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Next didn't unblock on Close")
	}

	mix.Close() // shouldn't crash
}

func idPrefixDistribution(nodes []*Node) map[uint32]int {
	d := make(map[uint32]int)
	for _, node := range nodes {
		id := node.ID()
		d[binary.BigEndian.Uint32(id[:4])]++
	}
	return d
}

func approxEqual(x, y, ε int) bool {
	if y > x {
		x, y = y, x
	}
	return x-y > ε
}

// genIter creates fake nodes with numbered IDs based on 'index' and 'gen'
type genIter struct {
	node       *Node
	index, gen uint32
}

func (s *genIter) Next() bool {
	index := atomic.LoadUint32(&s.index)
	if index == ^uint32(0) {
		s.node = nil
		return false
	}
	s.node = testNode(uint64(index)<<32|uint64(s.gen), 0)
	s.gen++
	return true
}

func (s *genIter) Node() *Node {
	return s.node
}

func (s *genIter) Close() {
	atomic.StoreUint32(&s.index, ^uint32(0))
}

func testNode(id, seq uint64) *Node {
	var nodeID ID
	binary.BigEndian.PutUint64(nodeID[:], id)
	r := new(enr.Record)
	r.SetSeq(seq)
	return SignNull(r, nodeID)
}

// callCountIter counts calls to NextNode.
type callCountIter struct {
	Iterator
	count int
}

func (it *callCountIter) Next() bool {
	it.count++
	return it.Iterator.Next()
}
