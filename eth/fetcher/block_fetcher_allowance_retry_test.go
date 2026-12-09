// Copyright 2026 The XDPoSChain Authors
// This file is part of the XDPoSChain library.
//
// The XDPoSChain library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The XDPoSChain library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the XDPoSChain library. If not, see <http://www.gnu.org/licenses/>.

package fetcher

import (
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	eth "github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
	"github.com/XinFinOrg/XDPoSChain/trie"
)

// TestAllowanceRefusalRetriesAnnouncement checks that a fetched block refused by
// the peer's delivery allowance is announced again instead of being forgotten.
// The allowance is held full by blocks this node cannot import yet; once it is
// released, the refused block must be fetched and imported.
func TestAllowanceRefusalRetriesAnnouncement(t *testing.T) {
	tester, head := newFutureTestTester(t)

	// A valid, empty block on top of the head. Its body hashes match the empty
	// body, so the fetcher imports it straight from the header.
	block := types.NewBlock(&types.Header{
		ParentHash: head.Hash(),
		Number:     new(big.Int).SetUint64(head.NumberU64() + 1),
		Time:       uint64(time.Now().Unix()),
		Difficulty: big.NewInt(1),
	}, nil, nil, trie.NewStackTrie(nil))

	// Fill the peer's allowance with future blocks and hold them in header
	// verification, so no slot is released before the valid block is refused.
	release := make(chan struct{})
	var blocked atomic.Int32

	tester.fetcher.verifyHeader = func(header *types.Header) error {
		if header.Time > uint64(time.Now().Unix()) {
			blocked.Add(1)
			<-release
			return consensus.ErrFutureBlock
		}
		return nil
	}
	future := uint64(time.Now().Add(365 * 24 * time.Hour).Unix())
	for i := 0; i < blockLimit; i++ {
		tester.fetcher.Enqueue("valid", newFutureTestBlock(head, future+uint64(i)))
	}
	deadline := time.Now().Add(fetchWait)
	for blocked.Load() < blockLimit && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n := blocked.Load(); n != blockLimit {
		t.Fatalf("only %d of %d future blocks reached verification", n, blockLimit)
	}

	imported := make(chan *types.Block, 1)
	budget := tester.watchImports(imported)

	// Announce the valid block from the saturated peer. Its delivery is
	// refused, but the announcement must stay retryable.
	var fetches atomic.Int32
	headers := map[common.Hash]*types.Block{block.Hash(): block}
	fetchHeader := tester.makeHeaderFetcher("valid", headers, 0)
	headerFetcher := func(hash common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		fetches.Add(1)
		return fetchHeader(hash, sink)
	}
	bodyFetcher := tester.makeBodyFetcher("valid", headers, 0)

	if err := tester.fetcher.Notify("valid", block.Hash(), block.NumberU64(), time.Now().Add(-arriveTimeout), headerFetcher, bodyFetcher); err != nil {
		t.Fatalf("notify failed: %v", err)
	}
	waitDrop(t, budget, dropReasonAllowance, "valid")

	// Release the future blocks; the refused announcement must be fetched again
	// once its allowance is free.
	close(release)
	budget.waitImport(t, imported, "refused announcement")

	if tester.getBlock(block.Hash()) == nil {
		t.Fatal("refused block was reported as imported but is not in the chain")
	}
	if n := fetches.Load(); n < 2 {
		t.Fatalf("refused block was fetched %d times, want at least 2", n)
	}
}

// TestAllowanceRefusalNextBlockFreesStuckSlots checks that a refused block which
// is the next one the importer needs makes room for itself when the peer's slots
// are all held by blocks above the gap. The simulated chain never advances on its
// own and no other peer delivers, so only the eviction can free a slot. It also
// pins the queue bound through the eviction, checks the evicted block can be
// delivered again instead of being refused as known, and checks the highest block,
// delivered through the announce pipeline, is the victim and is fetched again.
func TestAllowanceRefusalNextBlockFreesStuckSlots(t *testing.T) {
	tester, head := newFutureTestTester(t)

	// Record insertions without growing the chain: no external import can release
	// the saturated peer's allowance.
	tester.fetcher.insertBlock = func(block *types.Block) error { return nil }
	imported := make(chan *types.Block, blockLimit+4)
	budget := tester.watchImports(imported)
	released := make(chan common.Hash, blockLimit+4)
	budget.watchReleases(tester.fetcher, released)

	// Track the live queue depth through the hook, so a transient overshoot at the
	// eviction is caught and not only the settled value. depth rises and falls with
	// the admitted and removed entries, giving the bound a single source of truth.
	var peak atomic.Int32
	hooked := tester.fetcher.queueChangeHook
	tester.fetcher.queueChangeHook = func(hash common.Hash, added bool) {
		hooked(hash, added)
		depth := atomic.LoadInt32(&budget.enqueued)
		for {
			old := peak.Load()
			if depth <= old || peak.CompareAndSwap(old, depth) {
				break
			}
		}
	}

	// The highest block arrives through the announce pipeline, so the eviction has
	// to pick it by number and re-arm its announce instead of dropping it.
	announcedVictim := types.NewBlock(&types.Header{
		ParentHash: head.Hash(),
		Number:     new(big.Int).SetUint64(head.NumberU64() + maxQueueDist),
		Time:       uint64(time.Now().Unix()),
		Difficulty: big.NewInt(1),
	}, nil, nil, trie.NewStackTrie(nil))
	var victimFetches atomic.Int32
	victimHeaders := map[common.Hash]*types.Block{announcedVictim.Hash(): announcedVictim}
	fetchVictim := tester.makeHeaderFetcher("stuck", victimHeaders, 0)
	headerFetcher := func(hash common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		if hash == announcedVictim.Hash() && victimFetches.Add(1) > 1 {
			// The retried fetch is the evidence; stop it from re-queuing the victim
			// while the test pins the post-eviction depth.
			return nil, nil
		}
		return fetchVictim(hash, sink)
	}
	victimBodyFetcher := tester.makeBodyFetcher("stuck", victimHeaders, 0)
	if err := tester.fetcher.Notify("stuck", announcedVictim.Hash(), announcedVictim.NumberU64(), time.Now().Add(-arriveTimeout), headerFetcher, victimBodyFetcher); err != nil {
		t.Fatalf("notify failed: %v", err)
	}
	waitEnqueued(t, &budget.enqueued, 1)

	// Fill the remaining allowance with blocks above the gap, all below the
	// announced victim. They are plausible at this height, but the importer skips
	// them because the next height is missing.
	for i := 0; i < blockLimit-1; i++ {
		block := types.NewBlockWithHeader(&types.Header{
			ParentHash: head.Hash(),
			Number:     new(big.Int).SetUint64(head.NumberU64() + 2 + uint64(i%(maxQueueDist-2))),
			Time:       uint64(time.Now().Unix()) + 1 + uint64(i),
			Difficulty: big.NewInt(1),
		})
		tester.fetcher.Enqueue("stuck", block)
	}
	waitEnqueued(t, &budget.enqueued, blockLimit)

	// Deliver the missing height from the same saturated peer. Its refusal must
	// evict one stuck block and admit this one, so it reaches insertBlock.
	block := types.NewBlock(&types.Header{
		ParentHash: head.Hash(),
		Number:     new(big.Int).SetUint64(head.NumberU64() + 1),
		Time:       uint64(time.Now().Unix()),
		Difficulty: big.NewInt(1),
	}, nil, nil, trie.NewStackTrie(nil))

	headers := map[common.Hash]*types.Block{block.Hash(): block}
	fetchHeader := tester.makeHeaderFetcher("stuck", headers, 0)
	bodyFetcher := tester.makeBodyFetcher("stuck", headers, 0)
	if err := tester.fetcher.Notify("stuck", block.Hash(), block.NumberU64(), time.Now().Add(-arriveTimeout), fetchHeader, bodyFetcher); err != nil {
		t.Fatalf("notify failed: %v", err)
	}
	// The eviction releases its slot before the missing block is admitted, so the
	// first release names the victim.
	var victim common.Hash
	select {
	case victim = <-released:
	case <-time.After(fetchWait):
		t.Fatalf("no slot was released for the refused next block: %s", budget.state())
	}
	budget.waitImport(t, imported, "refused next block")
	// The admitted block's slot is released by the loop when the insert returns,
	// which trails the import event: wait for it so the re-delivery below finds a
	// free slot instead of tripping the allowance again.
	budget.waitRelease(t, released, block.Hash(), "admitted next block")

	if victim != announcedVictim.Hash() {
		t.Fatalf("evicted %s, want the highest announced block %s", victim.TerminalString(), announcedVictim.Hash().TerminalString())
	}
	// The victim must be gone from the queue, not just from the peer counter: a
	// leftover entry would be inserted later without a slot behind it. The depth
	// dips while the loop pops and re-pushes a block it cannot import yet, so wait
	// for the settled value instead of sampling once.
	settled := time.Now().Add(fetchWait)
	for atomic.LoadInt32(&budget.enqueued) != blockLimit-1 {
		if time.Now().After(settled) {
			t.Fatalf("live queue depth is %d after the eviction, want %d: %s", atomic.LoadInt32(&budget.enqueued), blockLimit-1, budget.state())
		}
		time.Sleep(time.Millisecond)
	}
	// The evicted block came through the announce pipeline, so its retry must be
	// fetched again after the arrive timeout.
	deadline := time.Now().Add(fetchWait)
	for victimFetches.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("evicted announcement was not fetched again: %s", budget.state())
		}
		time.Sleep(time.Millisecond)
	}
	// Re-deliver the evicted block: its known-cache entry must be gone, or the
	// refusal as "known block" would drop it for good.
	tester.fetcher.Enqueue("stuck", announcedVictim)
	waitEnqueued(t, &budget.enqueued, blockLimit)
	if drops, _ := budget.dropSnapshot(); drops[dropReasonKnown] != 0 {
		t.Fatalf("evicted block was refused as known after re-delivery: %s", budget.state())
	}
	// The peer never held more than blockLimit live entries.
	if n := peak.Load(); n > blockLimit {
		t.Fatalf("queue depth peaked at %d, above the %d bound: %s", n, blockLimit, budget.state())
	}
}

// TestMakeRoomForNextSkipsPoppedEntries checks that a block the import loop already
// popped is not chosen as the eviction victim. The pop hands the block to an insert
// goroutine but leaves it in f.queued, and its queue index is -1 because it is no
// longer in the priority queue. Removing it again would panic the fetcher loop. The
// in-flight block carries the highest number, so it is the natural victim.
func TestMakeRoomForNextSkipsPoppedEntries(t *testing.T) {
	tester := newIdleTester()
	f := tester.fetcher

	block := func(number uint64, seed byte) *types.Block {
		return types.NewBlockWithHeader(&types.Header{
			ParentHash: genesis.Hash(),
			Number:     new(big.Int).SetUint64(number),
			Time:       uint64(time.Now().Unix()),
			Coinbase:   common.Address{seed},
			Difficulty: big.NewInt(1),
		})
	}
	// The in-flight block is above the delivery and has already left the queue.
	inflight := &blockInject{origin: "peer", block: block(3, 0x01)}
	f.queued[inflight.block.Hash()] = inflight
	f.queues["peer"] = 1
	f.queue.Push(inflight, -3)
	f.queue.PopItem()

	// A block still in the queue is the only valid victim.
	stuck := &blockInject{origin: "peer", block: block(2, 0x02)}
	f.queued[stuck.block.Hash()] = stuck
	f.queues["peer"]++
	f.queue.Push(stuck, -2)

	// The chain head is genesis, so this delivery is the next height.
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("makeRoomForNext panicked on an entry no longer in the queue: %v", r)
			}
		}()
		if !f.makeRoomForNext("peer", 1) {
			t.Fatal("makeRoomForNext found no victim although a queued block is available")
		}
	}()
	if f.queued[stuck.block.Hash()] != nil {
		t.Fatal("queued block was not evicted")
	}
	if f.queued[inflight.block.Hash()] == nil {
		t.Fatal("in-flight block was evicted from the queue it had already left")
	}
	if n := f.queues["peer"]; n != 1 {
		t.Fatalf("peer allowance is %d after the eviction, want 1", n)
	}
	if n := f.queue.Size(); n != 0 {
		t.Fatalf("import queue holds %d entries after the eviction, want 0", n)
	}
}

// TestRetryAnnounceRearmsCompleting checks that a refused completing delivery is
// put back into the announce pipeline with a fresh time and charged to its peer.
func TestRetryAnnounceRearmsCompleting(t *testing.T) {
	hash := common.HexToHash("0x01")
	f := newIdleTester().fetcher

	announce := &blockAnnounce{hash: hash, number: 1, origin: "peer", time: time.Now().Add(-fetchTimeout)}
	f.completing[hash] = announce
	f.retryAnnounce("peer", hash)

	if f.completing[hash] != nil {
		t.Fatal("completing entry kept after the retry")
	}
	if got := f.announced[hash]; len(got) != 1 || got[0] != announce {
		t.Fatalf("retried announce is %v, want the completing entry", got)
	}
	if announce.retries != 1 {
		t.Fatalf("retry count is %d, want 1", announce.retries)
	}
	if f.announces["peer"] != 1 {
		t.Fatalf("peer announce count is %d, want 1", f.announces["peer"])
	}
	if time.Since(announce.time) > time.Second {
		t.Fatalf("announce time was not refreshed: %v", announce.time)
	}
}

// TestRetryAnnounceGuards checks that a retry cannot bypass the per-peer announce
// limit or the per-announce retry bound, and that another peer's completing entry
// is left alone.
func TestRetryAnnounceGuards(t *testing.T) {
	hash := common.HexToHash("0x01")
	tests := []struct {
		name      string
		origin    string
		announces int
		retries   int
		kept      bool
	}{
		{"another peer", "other", 1, 0, true},
		{"peer at the announce limit", "peer", hashLimit, 0, false},
		{"delivery refused too often", "peer", 0, maxAnnounceRetries, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newIdleTester().fetcher

			f.completing[hash] = &blockAnnounce{hash: hash, number: 1, origin: tt.origin, retries: tt.retries}
			f.announces[tt.origin] = tt.announces
			f.retryAnnounce("peer", hash)

			if len(f.announced[hash]) != 0 {
				t.Fatal("retry was scheduled despite the guard")
			}
			if kept := f.completing[hash] != nil; kept != tt.kept {
				t.Fatalf("completing entry kept=%v, want %v", kept, tt.kept)
			}
			if got := f.announces[tt.origin]; got != tt.announces {
				t.Fatalf("peer announce count changed from %d to %d", tt.announces, got)
			}
		})
	}
}

// TestRetryAnnounceLeavesEarlierStagesAlone checks that the stages which schedule
// their own retrieval are not disturbed: only a completing entry needs the help.
func TestRetryAnnounceLeavesEarlierStagesAlone(t *testing.T) {
	hash := common.HexToHash("0x01")
	newAnnounce := func() *blockAnnounce {
		return &blockAnnounce{hash: hash, number: 1, origin: "peer", time: time.Now()}
	}

	t.Run("announced", func(t *testing.T) {
		f := newIdleTester().fetcher
		announce := newAnnounce()
		f.announced[hash] = []*blockAnnounce{announce}
		f.announces["peer"] = 1
		f.retryAnnounce("peer", hash)

		if len(f.announced[hash]) != 1 || f.announced[hash][0] != announce {
			t.Fatal("retry disturbed an announced block")
		}
		if f.announces["peer"] != 1 {
			t.Fatalf("peer announce count is %d, want 1", f.announces["peer"])
		}
	})
	t.Run("fetching", func(t *testing.T) {
		f := newIdleTester().fetcher
		announce := newAnnounce()
		f.fetching[hash] = announce
		f.retryAnnounce("peer", hash)

		if f.fetching[hash] != announce {
			t.Fatal("retry disturbed a fetching block")
		}
	})
	t.Run("fetched", func(t *testing.T) {
		f := newIdleTester().fetcher
		announce := newAnnounce()
		f.fetched[hash] = []*blockAnnounce{announce}
		f.retryAnnounce("peer", hash)

		if len(f.fetched[hash]) != 1 || f.fetched[hash][0] != announce {
			t.Fatal("retry disturbed a fetched block")
		}
	})
}
