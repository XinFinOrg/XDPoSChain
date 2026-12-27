// Copyright 2025 The go-ethereum Authors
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

package filtermaps

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// reorgTestChain is a minimal blockchain whose canonical chain can be replaced
// after a ChainView is created.
type reorgTestChain struct {
	canonical       map[uint64]common.Hash
	headers         map[common.Hash]*types.Header
	receipts        map[common.Hash]types.Receipts
	canonicalCalls  int
	headerCalls     int
	canonicalHook   func(number uint64, hash common.Hash)
	noSnapshot      bool
	snapshotCalls   int
	snapshotHook    func()
	receiptsHook    func()
	rawReceiptsHook func()
}

func (c *reorgTestChain) GetHeader(hash common.Hash, number uint64) *types.Header {
	c.headerCalls++
	return c.headers[hash]
}

func (c *reorgTestChain) GetCanonicalHash(number uint64) common.Hash {
	c.canonicalCalls++
	hash := c.canonical[number]
	if c.canonicalHook != nil {
		c.canonicalHook(number, hash)
	}
	return hash
}

func (c *reorgTestChain) CanonicalHashSnapshot(numbers []uint64) []common.Hash {
	if c.noSnapshot {
		return []common.Hash{}
	}
	hashes := make([]common.Hash, len(numbers))
	for i, number := range numbers {
		hashes[i] = c.canonical[number]
	}
	c.snapshotCalls++
	if c.snapshotHook != nil {
		c.snapshotHook()
	}
	return hashes
}

func (c *reorgTestChain) GetReceiptsByHash(hash common.Hash) types.Receipts {
	if c.receiptsHook != nil {
		c.receiptsHook()
	}
	return c.receipts[hash]
}

func (c *reorgTestChain) GetRawReceipts(hash common.Hash, number uint64) types.Receipts {
	if c.rawReceiptsHook != nil {
		c.rawReceiptsHook()
	}
	return c.receipts[hash]
}

func testBlockHash(tag byte, number uint64) common.Hash {
	var hash common.Hash
	hash[0] = tag
	binary.BigEndian.PutUint64(hash[24:], number)
	return hash
}

// noSnapshotTestChain exposes only the base blockchain methods so ChainView
// takes its no-snapshot path.
type noSnapshotTestChain struct {
	chain *reorgTestChain
}

func (c *noSnapshotTestChain) GetHeader(hash common.Hash, number uint64) *types.Header {
	return c.chain.GetHeader(hash, number)
}

func (c *noSnapshotTestChain) GetCanonicalHash(number uint64) common.Hash {
	return c.chain.GetCanonicalHash(number)
}

func (c *noSnapshotTestChain) GetReceiptsByHash(hash common.Hash) types.Receipts {
	return c.chain.GetReceiptsByHash(hash)
}

func (c *noSnapshotTestChain) GetRawReceipts(hash common.Hash, number uint64) types.Receipts {
	return c.chain.GetRawReceipts(hash, number)
}

// TestChainViewBlockHashPinnedAncestry checks that a height below the cached
// section resolves to the view's parent ancestry when the cached tail is no
// longer canonical.
func TestChainViewBlockHashPinnedAncestry(t *testing.T) {
	const head = uint64(20)
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
	}
	chainA := make(map[uint64]common.Hash)
	chainC := make(map[uint64]common.Hash)
	for n := uint64(0); n <= head; n++ {
		hashA := testBlockHash(0xa, n)
		var parent common.Hash
		if n > 0 {
			parent = testBlockHash(0xa, n-1)
		}
		chain.headers[hashA] = &types.Header{ParentHash: parent}
		chainA[n] = hashA
		if n >= 5 {
			chainC[n] = testBlockHash(0xc, n)
		} else {
			chainC[n] = hashA
		}
		chain.canonical[n] = hashA
	}
	view := NewChainView(chain, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	for n, hash := range chainC {
		chain.canonical[n] = hash
	}
	chain.canonicalCalls = 0
	if got := view.BlockHash(5); got != chainA[5] {
		t.Fatalf("BlockHash(5) = %x, want pinned %x", got, chainA[5])
	}
	if chain.canonicalCalls == 0 {
		t.Fatal("reorg fallback did not recheck canonical chain")
	}
	if want := int(head - 4 + 1); len(view.hashes) != want {
		t.Fatalf("deep block hash lookup cached %d hashes, want %d", len(view.hashes), want)
	}
}

// TestChainViewBlockHashRetryAfterReorg checks that a deep-fork candidate
// followed by a shallow fork before the tail check still returns the pinned
// hash via the canonical retry instead of the stale initial read.
func TestChainViewBlockHashRetryAfterReorg(t *testing.T) {
	const head = uint64(20)
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
	}
	chainA := make(map[uint64]common.Hash)
	chainDeep := make(map[uint64]common.Hash)
	chainShallow := make(map[uint64]common.Hash)
	for n := uint64(0); n <= head; n++ {
		hashA := testBlockHash(0xa, n)
		var parent common.Hash
		if n > 0 {
			parent = testBlockHash(0xa, n-1)
		}
		chain.headers[hashA] = &types.Header{ParentHash: parent}
		chainA[n] = hashA
		chainDeep[n] = testBlockHash(0xb, n)
		if n <= 15 {
			chainShallow[n] = hashA
		} else {
			chainShallow[n] = testBlockHash(0xc, n)
		}
		chain.canonical[n] = hashA
	}
	view := NewChainView(chain, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	for n, hash := range chainDeep {
		chain.canonical[n] = hash
	}
	switched := false
	chain.canonicalHook = func(number uint64, hash common.Hash) {
		if !switched && number == 5 {
			for n, h := range chainShallow {
				chain.canonical[n] = h
			}
			switched = true
		}
	}
	if got := view.BlockHash(5); got != chainA[5] {
		t.Fatalf("BlockHash(5) = %x, want pinned %x", got, chainA[5])
	}
	if !switched {
		t.Fatal("canonical hook did not switch forks")
	}
}

// TestChainViewBlockHashCanonicalFastPath checks that a stable canonical tail
// resolves deep heights with canonical hash lookups without caching ancestors.
func TestChainViewBlockHashCanonicalFastPath(t *testing.T) {
	const head = uint64(20)
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
	}
	for n := uint64(0); n <= head; n++ {
		hash := testBlockHash(0xa, n)
		var parent common.Hash
		if n > 0 {
			parent = testBlockHash(0xa, n-1)
		}
		chain.headers[hash] = &types.Header{ParentHash: parent}
		chain.canonical[n] = hash
	}
	view := NewChainView(chain, head, chain.canonical[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	chain.canonicalCalls = 0
	if got := view.BlockHash(5); got != chain.canonical[5] {
		t.Fatalf("BlockHash(5) = %x, want %x", got, chain.canonical[5])
	}
	if chain.canonicalCalls != 2 {
		t.Fatalf("deep block hash lookup read %d canonical hashes, want 2", chain.canonicalCalls)
	}
	if len(view.hashes) != 1 {
		t.Fatalf("deep block hash lookup cached %d hashes, want 1", len(view.hashes))
	}
}

// TestChainViewBlockHashInterrupt checks that an interrupted ancestry walk
// keeps its cached progress and can be resumed later.
func TestChainViewBlockHashInterrupt(t *testing.T) {
	const head = uint64(10)
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
	}
	for n := uint64(0); n <= head; n++ {
		hash := testBlockHash(0xa, n)
		var parent common.Hash
		if n > 0 {
			parent = testBlockHash(0xa, n-1)
		}
		chain.headers[hash] = &types.Header{ParentHash: parent}
		chain.canonical[n] = hash
	}
	view := NewChainView(chain, head, chain.canonical[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	for n := uint64(5); n <= head; n++ {
		chain.canonical[n] = testBlockHash(0xc, n)
	}
	calls := 0
	if _, ok := view.blockHashWhile(2, func() bool {
		calls++
		return calls > 3
	}); ok {
		t.Fatal("interrupted walk completed")
	}
	if len(view.hashes) != 3 {
		t.Fatalf("interrupted walk cached %d hashes, want 3", len(view.hashes))
	}
	if got := view.BlockHash(2); got != testBlockHash(0xa, 2) {
		t.Fatalf("resumed BlockHash(2) = %x, want %x", got, testBlockHash(0xa, 2))
	}
}

func TestChainViewSharedRangeWhile(t *testing.T) {
	const head = 10
	makeView := func(sharedUntil uint64, tag byte) *ChainView {
		hashes := make([]common.Hash, head+1)
		for i := range hashes {
			number := uint64(head - i)
			if number <= sharedUntil {
				hashes[i] = testBlockHash(0x11, number)
			} else {
				hashes[i] = testBlockHash(tag, number)
			}
		}
		return &ChainView{headNumber: head, headId: hashes[0], hashes: hashes}
	}
	viewA := makeView(5, 0xa)
	viewB := makeView(5, 0xb)
	if got, want := viewA.SharedRange(viewB), common.NewRange(uint64(0), 6); got != want {
		t.Fatalf("SharedRange = %v, want %v", got, want)
	}
	if got, ok := viewA.SharedRangeWhile(viewB, 4, nil); !ok || got != common.NewRange(uint64(0), 5) {
		t.Fatalf("capped SharedRangeWhile = %v, ok=%v; want %v, true", got, ok, common.NewRange(uint64(0), 5))
	}
	calls := 0
	if _, ok := viewA.SharedRangeWhile(viewB, head, func() bool {
		calls++
		return true
	}); ok {
		t.Fatal("stopped shared range walk reported completion")
	}
	if calls != 1 {
		t.Fatalf("stop callback called %d times, want 1", calls)
	}
}
func TestChainViewBlockIdWhileInterruptsLockWait(t *testing.T) {
	const head = uint64(10)
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
	}
	for n := uint64(0); n <= head; n++ {
		hash := testBlockHash(0xa, n)
		var parent common.Hash
		if n > 0 {
			parent = testBlockHash(0xa, n-1)
		}
		chain.headers[hash] = &types.Header{ParentHash: parent}
		chain.canonical[n] = hash
	}
	view := NewChainView(chain, head, chain.canonical[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	view.lock.Lock()
	defer view.lock.Unlock()
	var checks atomic.Int32
	done := make(chan bool, 1)
	go func() {
		_, ok := view.BlockIdWhile(5, func() bool {
			return checks.Add(1) > 2
		})
		done <- ok
	}()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("BlockIdWhile completed while the view lock was held")
		}
	case <-time.After(time.Second):
		t.Fatal("BlockIdWhile did not stop waiting for the view lock")
	}
}
func TestChainViewReceiptsWhileInterruptsLockWait(t *testing.T) {
	const head = uint64(10)
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
	}
	for n := uint64(0); n <= head; n++ {
		hash := testBlockHash(0xa, n)
		var parent common.Hash
		if n > 0 {
			parent = testBlockHash(0xa, n-1)
		}
		chain.headers[hash] = &types.Header{ParentHash: parent}
		chain.canonical[n] = hash
	}
	view := NewChainView(chain, head, chain.canonical[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	view.lock.Lock()
	defer view.lock.Unlock()
	var checks atomic.Int32
	done := make(chan bool, 1)
	go func() {
		_, ok := view.ReceiptsWhile(5, func() bool {
			return checks.Add(1) > 2
		})
		done <- ok
	}()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("ReceiptsWhile completed while the view lock was held")
		}
	case <-time.After(time.Second):
		t.Fatal("ReceiptsWhile did not stop waiting for the view lock")
	}
}

func TestChainViewRawReceiptsInterruptsLockWait(t *testing.T) {
	const head = uint64(10)
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
	}
	for n := uint64(0); n <= head; n++ {
		hash := testBlockHash(0xa, n)
		var parent common.Hash
		if n > 0 {
			parent = testBlockHash(0xa, n-1)
		}
		chain.headers[hash] = &types.Header{ParentHash: parent}
		chain.canonical[n] = hash
	}
	view := NewChainView(chain, head, chain.canonical[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	view.lock.Lock()
	defer view.lock.Unlock()

	var checks atomic.Int32
	stop := func() bool { return checks.Add(1) > 2 }
	done := make(chan bool, 1)
	go func() {
		_, _, ok, _ := view.RawReceipts(5, stop)
		done <- ok
	}()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("RawReceipts completed while the view lock was held")
		}
	case <-time.After(time.Second):
		t.Fatal("RawReceipts did not stop waiting for the view lock")
	}

	checks.Store(0)
	staleDone := make(chan bool, 1)
	go func() {
		_, ok := view.staleAt(5, stop)
		staleDone <- ok
	}()
	select {
	case ok := <-staleDone:
		if ok {
			t.Fatal("staleAt completed while the view lock was held")
		}
	case <-time.After(time.Second):
		t.Fatal("staleAt did not stop waiting for the view lock")
	}
}

func TestChainViewSharedRangeMissingAncestry(t *testing.T) {
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
	}
	viewA := &ChainView{
		chain:      chain,
		headNumber: 1,
		hashes:     []common.Hash{testBlockHash(0xa, 1)},
	}
	viewB := &ChainView{
		chain:      chain,
		headNumber: 1,
		hashes:     []common.Hash{testBlockHash(0xb, 1)},
	}
	if got := viewA.SharedRange(viewB); !got.IsEmpty() {
		t.Fatalf("SharedRange with missing ancestry = %v, want empty", got)
	}
	if got, ok := viewA.SharedRangeWhile(viewB, 1, nil); !ok || !got.IsEmpty() {
		t.Fatalf("SharedRangeWhile with missing ancestry = %v, ok=%v; want empty, true", got, ok)
	}
}

func TestChainViewSharedRangeRejectsUnprovenAncestry(t *testing.T) {
	chain := &busySnapshotChain{
		reorgTestChain: &reorgTestChain{
			canonical: map[uint64]common.Hash{
				0: testBlockHash(0x1, 0),
				1: testBlockHash(0xb, 1),
				2: testBlockHash(0xa, 2),
			},
		},
		remaining: math.MaxInt,
	}
	viewA := &ChainView{
		chain:      chain,
		headNumber: 2,
		hashes:     []common.Hash{testBlockHash(0xa, 2)},
	}
	viewB := &ChainView{
		chain:      chain,
		headNumber: 1,
		hashes:     []common.Hash{testBlockHash(0xb, 1)},
	}
	if got, ok := viewA.SharedRangeWhile(viewB, 1, nil); !ok || !got.IsEmpty() {
		t.Fatalf("SharedRangeWhile with unproven ancestry = %v, ok=%v; want empty, true", got, ok)
	}
}

// TestChainViewPinnedReceiptsIgnoreCanonicalReplacement checks that receipts
// resolved through a pinned descendant block follow that block's ancestry even
// when the live canonical mapping at the height points at a replacement branch.
func TestChainViewPinnedReceiptsIgnoreCanonicalReplacement(t *testing.T) {
	const head = 10
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
		receipts:  make(map[common.Hash]types.Receipts),
	}
	markerA := common.HexToHash("0xa")
	markerB := common.HexToHash("0xb")
	chainA := make(map[uint64]common.Hash)
	chainB := make(map[uint64]common.Hash)
	for n := uint64(0); n <= head; n++ {
		hashA := testBlockHash(0xa, n)
		var parentA common.Hash
		if n > 0 {
			parentA = testBlockHash(0xa, n-1)
		}
		chain.headers[hashA] = &types.Header{ParentHash: parentA}
		chain.receipts[hashA] = types.Receipts{&types.Receipt{Logs: []*types.Log{{BlockNumber: n, BlockHash: markerA}}}}
		chainA[n] = hashA
		if n >= 4 {
			hashB := testBlockHash(0xb, n)
			var parentB common.Hash
			if n == 4 {
				parentB = chainA[3]
			} else {
				parentB = testBlockHash(0xb, n-1)
			}
			chain.headers[hashB] = &types.Header{ParentHash: parentB}
			chain.receipts[hashB] = types.Receipts{&types.Receipt{Logs: []*types.Log{{BlockNumber: n, BlockHash: markerB}}}}
			chainB[n] = hashB
		}
		chain.canonical[n] = hashA
	}
	view := NewChainView(chain, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	// Partial reorg replaces canonical hashes 4..9 while the anchored head 10
	// still resolves to branch A.
	for n := uint64(4); n <= 9; n++ {
		chain.canonical[n] = chainB[n]
	}
	receipts, ok, err := view.PinnedReceiptsWhile(5, 9, chainA[9], nil)
	if err != nil {
		t.Fatalf("PinnedReceiptsWhile error: %v", err)
	}
	if !ok {
		t.Fatal("PinnedReceiptsWhile stopped unexpectedly")
	}
	if len(receipts) != 1 || receipts[0].Logs[0].BlockHash != markerA {
		t.Fatalf("PinnedReceiptsWhile returned receipts from the wrong branch: %+v", receipts)
	}
	if live := view.Receipts(5); len(live) != 1 || live[0].Logs[0].BlockHash != markerB {
		t.Fatalf("live Receipts(5) did not observe the replacement mapping: %+v", live)
	}
}

// TestChainViewPinnedReceiptsWalkLimit checks that pinned receipt lookups stop
// at the ancestry walk bound instead of reading every parent header up to a
// non-canonical sparse map boundary.
func TestChainViewPinnedReceiptsWalkLimit(t *testing.T) {
	const head = maxPinnedAncestryWalk + 1
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
		receipts:  make(map[common.Hash]types.Receipts),
	}
	for n := uint64(0); n <= head; n++ {
		hash := testBlockHash(0xa, n)
		var parent common.Hash
		if n > 0 {
			parent = testBlockHash(0xa, n-1)
		}
		chain.headers[hash] = &types.Header{ParentHash: parent}
		chain.canonical[n] = hash
	}
	chain.receipts[chain.canonical[0]] = types.Receipts{&types.Receipt{Logs: []*types.Log{{BlockNumber: 0}}}}
	view := NewChainView(chain, head, chain.canonical[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	for n := uint64(1); n <= head; n++ {
		chain.canonical[n] = testBlockHash(0xb, n)
	}
	receipts, ok, err := view.PinnedReceiptsWhile(0, maxPinnedAncestryWalk, testBlockHash(0xa, maxPinnedAncestryWalk), nil)
	if err != nil || !ok || len(receipts) != 1 {
		t.Fatalf("PinnedReceiptsWhile at limit = (%v, %v, %v), want one receipt", receipts, ok, err)
	}
	receipts, ok, err = view.PinnedReceiptsWhile(0, head, testBlockHash(0xa, head), nil)
	if !errors.Is(err, errPinnedAncestryWalkLimit) || receipts != nil || !ok {
		t.Fatalf("PinnedReceiptsWhile beyond limit = (%v, %v, %v), want walk limit error", receipts, ok, err)
	}
}

// TestChainViewPinnedReceiptsCanonicalFastPath checks that a canonical sparse
// map boundary resolves receipts through the canonical mapping without walking
// parent headers.
func TestChainViewPinnedReceiptsCanonicalFastPath(t *testing.T) {
	const head = maxPinnedAncestryWalk + 5
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
		receipts:  make(map[common.Hash]types.Receipts),
	}
	for n := uint64(0); n <= head; n++ {
		hash := testBlockHash(0xa, n)
		var parent common.Hash
		if n > 0 {
			parent = testBlockHash(0xa, n-1)
		}
		chain.headers[hash] = &types.Header{ParentHash: parent}
		chain.canonical[n] = hash
	}
	chain.receipts[chain.canonical[0]] = types.Receipts{&types.Receipt{Logs: []*types.Log{{BlockNumber: 0}}}}
	view := NewChainView(chain, head, chain.canonical[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	chain.headerCalls = 0
	receipts, ok, err := view.PinnedReceiptsWhile(0, head, chain.canonical[head], nil)
	if err != nil || !ok || len(receipts) != 1 {
		t.Fatalf("PinnedReceiptsWhile = (%v, %v, %v), want one receipt", receipts, ok, err)
	}
	if chain.headerCalls != 0 {
		t.Fatalf("canonical pinned lookup walked %d parent headers", chain.headerCalls)
	}
}

// TestChainViewPinnedReceiptsConsistentSnapshot checks that a canonical
// snapshot pins the lookup to the snapshot branch even when a partial reorg
// switches lower canonical hashes right after the snapshot is taken.
func TestChainViewPinnedReceiptsConsistentSnapshot(t *testing.T) {
	const head = 10
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
		receipts:  make(map[common.Hash]types.Receipts),
	}
	for n := uint64(0); n <= head; n++ {
		hashA := testBlockHash(0xa, n)
		var parentA common.Hash
		if n > 0 {
			parentA = testBlockHash(0xa, n-1)
		}
		chain.headers[hashA] = &types.Header{ParentHash: parentA}
		chain.receipts[hashA] = types.Receipts{&types.Receipt{Logs: []*types.Log{{BlockNumber: n, BlockHash: testBlockHash(0xa, n)}}}}
		chain.canonical[n] = hashA
		if n >= 4 {
			hashB := testBlockHash(0xb, n)
			var parentB common.Hash
			if n == 4 {
				parentB = testBlockHash(0xa, 3)
			} else {
				parentB = testBlockHash(0xb, n-1)
			}
			chain.headers[hashB] = &types.Header{ParentHash: parentB}
			chain.receipts[hashB] = types.Receipts{&types.Receipt{Logs: []*types.Log{{BlockNumber: n, BlockHash: testBlockHash(0xb, n)}}}}
		}
	}
	view := NewChainView(chain, head, chain.canonical[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	switched := false
	chain.snapshotHook = func() {
		// A partial reorg replaces the lower canonical hashes while the
		// pinned descendant still resolves to branch A.
		for n := uint64(4); n <= 8; n++ {
			chain.canonical[n] = testBlockHash(0xb, n)
		}
		switched = true
	}
	chain.headerCalls = 0
	receipts, ok, err := view.PinnedReceiptsWhile(5, 9, testBlockHash(0xa, 9), nil)
	if err != nil || !ok {
		t.Fatalf("PinnedReceiptsWhile = (%v, %v, %v)", receipts, ok, err)
	}
	if len(receipts) != 1 || receipts[0].Logs[0].BlockHash != testBlockHash(0xa, 5) {
		t.Fatalf("PinnedReceiptsWhile returned receipts from the replacement branch: %+v", receipts)
	}
	if chain.snapshotCalls != 1 {
		t.Fatalf("CanonicalHashSnapshot called %d times, want 1", chain.snapshotCalls)
	}
	if !switched {
		t.Fatal("snapshot hook did not switch the lower branch")
	}
	if chain.headerCalls != 0 {
		t.Fatalf("canonical snapshot pinned lookup walked %d parent headers", chain.headerCalls)
	}
}

// TestChainViewPinnedReceiptsWalkWithoutSnapshot checks that without a
// consistent snapshot the lookup walks the pinned ancestry instead of reading
// a canonical mapping that a partial reorg already mixed across branches.
func TestChainViewPinnedReceiptsWalkWithoutSnapshot(t *testing.T) {
	const head = 10
	chain := &reorgTestChain{
		canonical:  make(map[uint64]common.Hash),
		headers:    make(map[common.Hash]*types.Header),
		receipts:   make(map[common.Hash]types.Receipts),
		noSnapshot: true,
	}
	for n := uint64(0); n <= head; n++ {
		hashA := testBlockHash(0xa, n)
		var parentA common.Hash
		if n > 0 {
			parentA = testBlockHash(0xa, n-1)
		}
		chain.headers[hashA] = &types.Header{ParentHash: parentA}
		chain.receipts[hashA] = types.Receipts{&types.Receipt{Logs: []*types.Log{{BlockNumber: n, BlockHash: testBlockHash(0xa, n)}}}}
		chain.canonical[n] = hashA
		if n >= 4 {
			hashB := testBlockHash(0xb, n)
			var parentB common.Hash
			if n == 4 {
				parentB = testBlockHash(0xa, 3)
			} else {
				parentB = testBlockHash(0xb, n-1)
			}
			chain.headers[hashB] = &types.Header{ParentHash: parentB}
			chain.receipts[hashB] = types.Receipts{&types.Receipt{Logs: []*types.Log{{BlockNumber: n, BlockHash: testBlockHash(0xb, n)}}}}
		}
	}
	view := NewChainView(chain, head, chain.canonical[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	// Lower canonical hashes switch to the replacement branch before the
	// pinned descendant does, while no snapshot is available.
	for n := uint64(4); n <= 8; n++ {
		chain.canonical[n] = testBlockHash(0xb, n)
	}
	receipts, ok, err := view.PinnedReceiptsWhile(5, 9, testBlockHash(0xa, 9), nil)
	if err != nil || !ok {
		t.Fatalf("PinnedReceiptsWhile = (%v, %v, %v)", receipts, ok, err)
	}
	if len(receipts) != 1 || receipts[0].Logs[0].BlockHash != testBlockHash(0xa, 5) {
		t.Fatalf("PinnedReceiptsWhile returned receipts from the replacement branch: %+v", receipts)
	}
}

// TestChainViewStaleAtMissingCanonicalHash checks that a missing canonical
// hash on a view whose head is still canonical is not reported as stale, so
// the renderer can disable the index instead of retrying forever.
func TestChainViewStaleAtMissingCanonicalHash(t *testing.T) {
	const head = 3
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
	}
	for n := uint64(0); n <= head; n++ {
		hash := testBlockHash(0xa, n)
		var parent common.Hash
		if n > 0 {
			parent = testBlockHash(0xa, n-1)
		}
		chain.headers[hash] = &types.Header{ParentHash: parent}
		chain.canonical[n] = hash
	}
	view := NewChainView(chain, head, chain.canonical[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	chain.canonical[2] = common.Hash{}
	if stale, ok := view.staleAt(2, nil); !ok || stale {
		t.Fatal("staleAt reported a missing canonical hash on a canonical view as stale")
	}
	chain.canonical[2] = testBlockHash(0xa, 2)
	if stale, ok := view.staleAt(2, nil); !ok || stale {
		t.Fatal("staleAt rejected the view's canonical hash")
	}
	chain.canonical[2] = testBlockHash(0xb, 2)
	chain.canonical[3] = testBlockHash(0xb, 3)
	if stale, ok := view.staleAt(2, nil); !ok || !stale {
		t.Fatal("staleAt accepted a replacement canonical hash")
	}
	// A cached height whose canonical mapping is missing is a confirmed gap
	// while the view head is still canonical, but an active rewind is stale.
	chain.canonical[2] = testBlockHash(0xa, 2)
	cachedView := NewChainView(chain, head, testBlockHash(0xa, head))
	if cachedView == nil {
		t.Fatal("failed to create cached chain view")
	}
	chain.canonical[3] = testBlockHash(0xa, head)
	chain.canonical[2] = common.Hash{}
	if stale, ok := cachedView.staleAt(2, nil); !ok || stale {
		t.Fatal("staleAt reported a cached height with missing canonical mapping on a canonical head as stale")
	}
	chain.canonical[3] = testBlockHash(0xb, head)
	if stale, ok := cachedView.staleAt(2, nil); !ok || !stale {
		t.Fatal("staleAt accepted a cached height with missing canonical mapping while rewinding")
	}
}

// TestChainViewPinnedReceiptsStopsAfterRead checks that a cancellation reported
// during the receipt read is honoured instead of returning a successful match.
func TestChainViewPinnedReceiptsStopsAfterRead(t *testing.T) {
	const head = uint64(1)
	hash := testBlockHash(0xa, head)
	var read atomic.Bool
	chain := &reorgTestChain{
		canonical:  map[uint64]common.Hash{0: testBlockHash(0xa, 0), head: hash},
		headers:    make(map[common.Hash]*types.Header),
		receipts:   map[common.Hash]types.Receipts{hash: {{}}},
		noSnapshot: true,
		receiptsHook: func() {
			read.Store(true)
		},
	}
	chain.headers[hash] = &types.Header{ParentHash: chain.canonical[0]}
	view := NewChainView(chain, head, hash)
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	receipts, ok, err := view.PinnedReceiptsWhile(head, head, hash, func() bool { return read.Load() })
	if err != nil {
		t.Fatalf("PinnedReceiptsWhile error: %v", err)
	}
	if ok || receipts != nil {
		t.Fatalf("PinnedReceiptsWhile returned receipts=%v, ok=%v after cancellation during the receipt read", receipts, ok)
	}
}

// TestChainViewRawReceiptsExtendsMovedAnchor checks that a full reorg above
// the fork point extends the cached ancestry and keeps resolving the view's
// branch instead of returning a replacement block hash.
func TestChainViewRawReceiptsExtendsMovedAnchor(t *testing.T) {
	const head = 6
	chain, chainA, chainB := mixedBranchTestChain(head, 2, 1)
	view := NewChainView(chain, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	if len(view.hashes) != 1 {
		t.Fatalf("view walked a non-canonical section before the reorg: %d hashes", len(view.hashes))
	}
	for n := uint64(2); n <= head; n++ {
		chain.canonical[n] = chainB[n]
	}
	receipts, hash, ok, err := view.RawReceipts(2, nil)
	if err != nil || !ok {
		t.Fatalf("RawReceipts(2) = ok %v, err %v", ok, err)
	}
	if hash != chainA[2] {
		t.Fatalf("RawReceipts(2) hash = %x, want view branch %x", hash, chainA[2])
	}
	if receipts == nil {
		t.Fatal("RawReceipts(2) returned nil receipts for the view branch")
	}
	if chain.snapshotCalls == 0 {
		t.Fatal("RawReceipts(2) did not read a canonical hash snapshot")
	}
}

// TestChainViewRawReceiptsWalksAnchorWithoutSnapshot checks that a backend
// without snapshot support follows parents from the pinned anchor instead of
// reading a canonical mapping mixed across branches during a reorg.
func TestChainViewRawReceiptsWalksAnchorWithoutSnapshot(t *testing.T) {
	const head = 10
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
		receipts:  make(map[common.Hash]types.Receipts),
	}
	chainA := make(map[uint64]common.Hash)
	chainB := make(map[uint64]common.Hash)
	for n := uint64(0); n <= head; n++ {
		hashA := testBlockHash(0xa, n)
		var parentA common.Hash
		if n > 0 {
			parentA = testBlockHash(0xa, n-1)
		}
		chain.headers[hashA] = &types.Header{ParentHash: parentA}
		chain.receipts[hashA] = types.Receipts{&types.Receipt{Logs: []*types.Log{{BlockNumber: n, BlockHash: hashA}}}}
		chainA[n] = hashA
		chain.canonical[n] = hashA
		if n >= 4 {
			hashB := testBlockHash(0xb, n)
			var parentB common.Hash
			if n == 4 {
				parentB = chainA[3]
			} else {
				parentB = testBlockHash(0xb, n-1)
			}
			chain.headers[hashB] = &types.Header{ParentHash: parentB}
			chain.receipts[hashB] = types.Receipts{&types.Receipt{Logs: []*types.Log{{BlockNumber: n, BlockHash: hashB}}}}
			chainB[n] = hashB
		}
	}
	view := NewChainView(&noSnapshotTestChain{chain: chain}, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	for n := uint64(4); n <= 8; n++ {
		chain.canonical[n] = chainB[n]
	}
	receipts, hash, ok, err := view.RawReceipts(5, nil)
	if err != nil || !ok {
		t.Fatalf("RawReceipts(5) = ok %v, err %v", ok, err)
	}
	if hash != chainA[5] {
		t.Fatalf("RawReceipts(5) hash = %x, want view branch %x", hash, chainA[5])
	}
	if len(receipts) != 1 || receipts[0].Logs[0].BlockHash != chainA[5] {
		t.Fatalf("RawReceipts(5) returned receipts from the wrong branch: %+v", receipts)
	}
	delete(chain.headers, chainA[8])
	if _, _, ok, err := view.RawReceipts(5, nil); !ok || !errors.Is(err, errUnprovenAncestry) {
		t.Fatalf("RawReceipts(5) with missing ancestor = ok %v, err %v; want true, %v", ok, err, errUnprovenAncestry)
	}
}

// TestChainViewRawReceiptsWalksAnchorBeyondPinnedLimit checks that rendering
// can resolve blocks deeper than the query ancestry bound on a chain without
// canonical hash snapshots.
func TestChainViewRawReceiptsWalksAnchorBeyondPinnedLimit(t *testing.T) {
	const head = uint64(maxPinnedAncestryWalk + 50)
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
		receipts:  make(map[common.Hash]types.Receipts),
	}
	for n := uint64(0); n <= head; n++ {
		hash := testBlockHash(0xa, n)
		var parent common.Hash
		if n > 0 {
			parent = testBlockHash(0xa, n-1)
		}
		chain.headers[hash] = &types.Header{ParentHash: parent}
		chain.receipts[hash] = types.Receipts{&types.Receipt{Logs: []*types.Log{{BlockNumber: n, BlockHash: hash}}}}
		chain.canonical[n] = hash
	}
	view := NewChainView(&noSnapshotTestChain{chain: chain}, head, testBlockHash(0xa, head))
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	receipts, hash, ok, err := view.RawReceipts(5, nil)
	if err != nil || !ok {
		t.Fatalf("RawReceipts(5) = ok %v, err %v", ok, err)
	}
	if hash != testBlockHash(0xa, 5) {
		t.Fatalf("RawReceipts(5) hash = %x, want %x", hash, testBlockHash(0xa, 5))
	}
	if len(receipts) != 1 || receipts[0].Logs[0].BlockNumber != 5 || receipts[0].Logs[0].BlockHash != testBlockHash(0xa, 5) {
		t.Fatalf("RawReceipts(5) returned receipts from the wrong block: %+v", receipts)
	}
	if _, _, ok, _ := view.RawReceipts(5, func() bool { return true }); ok {
		t.Fatal("RawReceipts did not stop during the deep ancestry walk")
	}
}

func TestChainViewReceiptsStopAfterRead(t *testing.T) {
	const head = uint64(1)
	hash := testBlockHash(0xa, head)
	for _, raw := range []bool{false, true} {
		name := "receipts"
		if raw {
			name = "raw receipts"
		}
		t.Run(name, func(t *testing.T) {
			var cancelled atomic.Bool
			chain := &reorgTestChain{
				canonical: map[uint64]common.Hash{0: testBlockHash(0xa, 0), head: hash},
				receipts:  map[common.Hash]types.Receipts{hash: {{}}},
			}
			view := NewChainView(chain, head, hash)
			if view == nil {
				t.Fatal("failed to create chain view")
			}
			stop := func() bool { return cancelled.Load() }
			if raw {
				chain.rawReceiptsHook = func() { cancelled.Store(true) }
				receipts, _, ok, _ := view.RawReceipts(head, stop)
				if ok || receipts != nil {
					t.Fatalf("RawReceipts returned receipts=%v, ok=%v after cancellation during the receipt read", receipts, ok)
				}
				return
			}
			chain.receiptsHook = func() { cancelled.Store(true) }
			receipts, ok := view.ReceiptsWhile(head, stop)
			if ok || receipts != nil {
				t.Fatalf("ReceiptsWhile returned receipts=%v, ok=%v after cancellation during the receipt read", receipts, ok)
			}
		})
	}
}

type busySnapshotChain struct {
	*reorgTestChain
	remaining int
	onBusy    func()
}

func (c *busySnapshotChain) CanonicalHashSnapshot(numbers []uint64) []common.Hash {
	if c.remaining > 0 {
		c.remaining--
		if c.onBusy != nil {
			c.onBusy()
		}
		return nil
	}
	return c.reorgTestChain.CanonicalHashSnapshot(numbers)
}

// TestChainViewRawReceiptsRetriesBusySnapshot checks that a snapshot returning
// nil while the importer holds the lookup lock is retried at the same position
// instead of being treated as unproven ancestry.
func TestChainViewRawReceiptsRetriesBusySnapshot(t *testing.T) {
	const head = 6
	chain, chainA, _ := mixedBranchTestChain(head, 2, 1)
	busy := &busySnapshotChain{reorgTestChain: chain, remaining: 2}
	view := NewChainView(busy, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	receipts, hash, ok, err := view.RawReceipts(1, nil)
	if err != nil || !ok {
		t.Fatalf("RawReceipts(1) = ok %v, err %v", ok, err)
	}
	if hash != chainA[1] {
		t.Fatalf("RawReceipts(1) hash = %x, want %x", hash, chainA[1])
	}
	if receipts == nil {
		t.Fatal("RawReceipts(1) returned nil receipts for the view branch")
	}
	if busy.snapshotCalls != 1 {
		t.Fatalf("CanonicalHashSnapshot succeeded %d times, want 1", busy.snapshotCalls)
	}
}

// TestChainViewRawReceiptsBusySnapshotRetryLimit checks that a snapshot that
// stays unavailable stops retrying and reports a busy snapshot.
func TestChainViewRawReceiptsBusySnapshotRetryLimit(t *testing.T) {
	const head = 6
	chain, chainA, _ := mixedBranchTestChain(head, 2, 1)
	busy := &busySnapshotChain{reorgTestChain: chain, remaining: math.MaxInt}
	view := NewChainView(busy, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	type result struct {
		ok  bool
		err error
	}
	done := make(chan result, 1)
	go func() {
		_, _, ok, err := view.RawReceipts(1, nil)
		done <- result{ok, err}
	}()
	select {
	case res := <-done:
		if !res.ok || !errors.Is(res.err, errSnapshotBusy) {
			t.Fatalf("RawReceipts(1) = ok %v, err %v; want true, %v", res.ok, res.err, errSnapshotBusy)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RawReceipts retried an unavailable snapshot indefinitely")
	}
}

// TestChainViewRawReceiptsBusySnapshotHonorsStop checks that cancellation while
// retrying a busy snapshot returns immediately without declaring the ancestry
// unproven.
func TestChainViewRawReceiptsBusySnapshotHonorsStop(t *testing.T) {
	const head = 6
	chain, chainA, _ := mixedBranchTestChain(head, 2, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	busy := &busySnapshotChain{
		reorgTestChain: chain,
		remaining:      math.MaxInt,
		onBusy:         cancel,
	}
	view := NewChainView(busy, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	done := make(chan struct{})
	var (
		ok  bool
		err error
	)
	go func() {
		_, _, ok, err = view.RawReceipts(1, func() bool { return ctx.Err() != nil })
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RawReceipts waited for a stopped busy snapshot")
	}
	if ok || err != nil {
		t.Fatalf("RawReceipts with stopped busy snapshot = ok %v, err %v; want false, nil", ok, err)
	}
}
