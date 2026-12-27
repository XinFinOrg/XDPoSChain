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
	"errors"
	"sync/atomic"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
)

// TestLastMapBoundaryBeforeRetryProgress checks that retrying from a rejected
// boundary always moves to an earlier map in every rendering branch.
func TestLastMapBoundaryBeforeRetryProgress(t *testing.T) {
	f := &FilterMaps{Params: Params{
		logMapsPerEpoch: 2,
		mapsPerEpoch:    4,
	}}
	f.indexedRange.initialized = true
	// With no partial tail epoch, renderBefore=9 takes the epoch-aligned branch.
	f.indexedRange.maps = common.NewRange(uint32(12), uint32(8))
	for _, renderBefore := range []uint32{9, 13, 14, 21} {
		mapIndex, ok := f.lastMapBoundaryBefore(renderBefore)
		if !ok {
			t.Fatalf("lastMapBoundaryBefore(%d) returned no boundary", renderBefore)
		}
		next, ok := f.lastMapBoundaryBefore(mapIndex + 1)
		if ok && next >= mapIndex {
			t.Fatalf("retry after rejected boundary %d returned %d (renderBefore %d)", mapIndex, next, renderBefore)
		}
	}
}

// TestLastCanonicalMapBoundaryBeforeRetry checks that rejecting a map boundary
// retries the immediately preceding boundary in lastCanonicalMapBoundaryBefore.
func TestLastCanonicalMapBoundaryBeforeRetry(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()

	ts.chain.addBlocks(400, 1, 1, 1, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	fm.Stop()
	ts.fm = nil

	const (
		rejectedMap = uint32(19)
		acceptedMap = rejectedMap - 1
	)
	rejectedBlock, rejectedBlockId, err := fm.getLastBlockOfMap(rejectedMap)
	if err != nil {
		t.Fatalf("failed to retrieve last block of map %d: %v", rejectedMap, err)
	}
	acceptedBlock, acceptedBlockId, err := fm.getLastBlockOfMap(acceptedMap)
	if err != nil {
		t.Fatalf("failed to retrieve last block of map %d: %v", acceptedMap, err)
	}
	if acceptedBlock >= rejectedBlock {
		t.Fatalf("accepted boundary block %d is not before rejected boundary block %d", acceptedBlock, rejectedBlock)
	}
	view := NewChainView(ts.chain, rejectedBlock, ts.chain.GetCanonicalHash(rejectedBlock))
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	fm.indexLock.Lock()
	fm.indexedRange.maps = common.NewRange(uint32(0), rejectedMap+1)
	fm.indexedRange.headIndexed = false
	fm.indexedRange.headDelimiter = 0
	fm.targetView = view
	fm.indexLock.Unlock()

	nextMap, startBlock, lvPtr, startBlockId, err := fm.lastCanonicalMapBoundaryBefore(rejectedMap+2, nil)
	if err != nil {
		t.Fatalf("lastCanonicalMapBoundaryBefore error: %v", err)
	}
	if nextMap != rejectedMap {
		t.Fatalf("nextMap = %d, want %d", nextMap, rejectedMap)
	}
	if startBlock != acceptedBlock {
		t.Fatalf("startBlock = %d, want %d", startBlock, acceptedBlock)
	}
	if startBlockId != acceptedBlockId {
		t.Fatalf("startBlockId = %x, want %x", startBlockId, acceptedBlockId)
	}
	wantLvPtr, err := fm.getBlockLvPointer(acceptedBlock)
	if err != nil {
		t.Fatalf("failed to retrieve pointer of block %d: %v", acceptedBlock, err)
	}
	if lvPtr != wantLvPtr {
		t.Fatalf("startLvPtr = %d, want %d", lvPtr, wantLvPtr)
	}
	if _, _, _, _, err := fm.lastCanonicalMapBoundaryBefore(rejectedMap+2, func() bool { return true }); !errors.Is(err, errIndexerStopped) {
		t.Fatalf("stopped boundary selection error = %v, want %v", err, errIndexerStopped)
	}

	head := rejectedBlock + 1
	headHash := testBlockHash(0xf, head)
	chain := &reorgTestChain{canonical: map[uint64]common.Hash{
		head:          headHash,
		rejectedBlock: testBlockHash(0xe, rejectedBlock),
		acceptedBlock: acceptedBlockId,
	}}
	if chain.canonical[rejectedBlock] == rejectedBlockId {
		t.Fatal("reorg test chain reused rejected boundary id")
	}
	reorgView := NewChainView(chain, head, headHash)
	if reorgView == nil {
		t.Fatal("failed to create reorg chain view")
	}
	fm.indexLock.Lock()
	fm.targetView = reorgView
	fm.indexLock.Unlock()
	nextMap, startBlock, lvPtr, startBlockId, err = fm.lastCanonicalMapBoundaryBefore(rejectedMap+2, nil)
	if err != nil {
		t.Fatalf("lastCanonicalMapBoundaryBefore reorg error: %v", err)
	}
	if nextMap != rejectedMap || startBlock != acceptedBlock || lvPtr != wantLvPtr || startBlockId != acceptedBlockId {
		t.Fatalf("reorg retry = (%d, %d, %d, %x), want (%d, %d, %d, %x)", nextMap, startBlock, lvPtr, startBlockId, rejectedMap, acceptedBlock, wantLvPtr, acceptedBlockId)
	}
}

// TestLogIteratorUpdateChainViewShortened checks that the log iterator rejects
// a target view update that shortens the chain down to the block the iterator
// is currently sitting on. The iterator's delimiter flag means that the next
// step reads block blockNumber+1, which does not exist in such a view, so
// accepting the update would make the renderer ask the view for a block number
// after its head.
func TestLogIteratorUpdateChainViewShortened(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()

	ts.chain.addBlocks(10, 3, 2, 2, false)
	head := ts.chain.CurrentBlock().Number.Uint64()

	longView := NewChainView(ts.chain, head, ts.chain.GetCanonicalHash(head))
	if longView == nil {
		t.Fatal("failed to create chain view at head")
	}
	// shortView is the view produced by a "Shorten chain del=1" reorg; its head
	// is exactly the block the iterator is positioned at.
	shortView := NewChainView(ts.chain, head-1, ts.chain.GetCanonicalHash(head-1))
	if shortView == nil {
		t.Fatal("failed to create shortened chain view")
	}
	// The two views agree on the iterator's position, so matchViews alone does
	// not catch this case; without the explicit delimiter check the update
	// would be accepted.
	if !matchViews(shortView, longView, head-1) {
		t.Fatal("views unexpectedly diverge at the iterator position")
	}
	// Iterator sitting at the block delimiter of the last block before the
	// long view's head, i.e. about to step onto the head block.
	it := &logIterator{
		params:      &ts.params,
		chainView:   longView,
		blockNumber: head - 1,
		blockHash:   ts.chain.GetCanonicalHash(head - 1),
		delimiter:   true,
	}
	if err := it.updateChainView(shortView, nil); err == nil {
		t.Fatalf("updateChainView accepted a view whose head (%d) is the iterator's block", shortView.HeadNumber())
	}
	if it.chainView != longView {
		t.Fatal("chain view replaced even though the update was rejected")
	}
	// A view that still has a block after the iterator's position is fine.
	if err := it.updateChainView(longView, nil); err != nil {
		t.Fatalf("updateChainView rejected a valid view update: %v", err)
	}
	// A finished iterator does not step onto another block, so shortening the
	// view down to its position is harmless and must still be accepted.
	it2 := &logIterator{
		params:      &ts.params,
		chainView:   longView,
		blockNumber: head - 1,
		blockHash:   ts.chain.GetCanonicalHash(head - 1),
		finished:    true,
	}
	if err := it2.updateChainView(shortView, nil); err != nil {
		t.Fatalf("updateChainView rejected a valid update for a finished iterator: %v", err)
	}
}

func TestLastCanonicalMapBoundaryBeforeStopCheck(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()

	ts.chain.addBlocks(400, 1, 1, 1, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	fm.Stop()
	ts.fm = nil

	const rejectedMap = uint32(19)
	view := NewChainView(ts.chain, 0, ts.chain.GetCanonicalHash(0))
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	fm.indexLock.Lock()
	fm.indexedRange.maps = common.NewRange(uint32(0), rejectedMap+1)
	fm.indexedRange.headIndexed = false
	fm.indexedRange.headDelimiter = 0
	fm.targetView = view
	fm.indexLock.Unlock()

	calls := 0
	_, _, _, _, err := fm.lastCanonicalMapBoundaryBefore(rejectedMap+2, func() bool {
		calls++
		return calls > 1
	})
	if !errors.Is(err, errIndexerStopped) {
		t.Fatalf("boundary selection error = %v, want %v", err, errIndexerStopped)
	}
	if calls < 2 {
		t.Fatalf("stop callback called %d times, want at least 2", calls)
	}
}

// TestLogIteratorRejectsMixedBranchReceipts checks that the log iterator stops
// with errChainUpdate when a reorg replaces lower canonical hashes while the
// anchored view head is still canonical, instead of reading receipts from the
// replacement branch and mixing both branches in one map.
func TestLogIteratorRejectsMixedBranchReceipts(t *testing.T) {
	const head = 6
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
		chain.receipts[hashA] = types.Receipts{}
		chainA[n] = hashA
		if n >= 1 {
			hashB := testBlockHash(0xb, n)
			var parentB common.Hash
			if n == 1 {
				parentB = chainA[0]
			} else {
				parentB = testBlockHash(0xb, n-1)
			}
			chain.headers[hashB] = &types.Header{ParentHash: parentB}
			chain.receipts[hashB] = types.Receipts{}
			chainB[n] = hashB
		}
		chain.canonical[n] = hashA
	}
	view := NewChainView(chain, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	// Partial reorg: lower canonical hashes switch to branch B while the
	// anchored head is still canonical on branch A.
	for n := uint64(1); n <= 4; n++ {
		chain.canonical[n] = chainB[n]
	}
	params := testParams
	params.deriveFields()
	it := &logIterator{
		params:      &params,
		chainView:   view,
		blockNumber: 1,
		blockHash:   chainA[1],
		receipts:    types.Receipts{},
		delimiter:   true,
	}
	if err := it.next(); !errors.Is(err, errChainUpdate) {
		t.Fatalf("next() error = %v, want %v", err, errChainUpdate)
	}
}

// TestLogIteratorRejectsUnprovenAncestryAtFork checks that a reorg whose
// first replacement block shares the fork point parent with the old branch is
// rejected when the chain view cannot prove ancestry from one snapshot.
func TestLogIteratorRejectsUnprovenAncestryAtFork(t *testing.T) {
	const head = 6
	chain, chainA, _ := mixedBranchTestChain(head, 2, 4)
	view := NewChainView(chain, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	chain.noSnapshot = true
	params := testParams
	params.deriveFields()
	it := &logIterator{
		params:      &params,
		chainView:   view,
		blockNumber: 1,
		blockHash:   chainA[1],
		receipts:    types.Receipts{},
		delimiter:   true,
	}
	if err := it.next(); !errors.Is(err, errChainUpdate) {
		t.Fatalf("next() error = %v, want %v", err, errChainUpdate)
	}
}

// TestMapBoundaryIteratorRejectsChangedBoundaryHash checks that the initial
// receipt read of a map boundary fails with errChainUpdate when the view now
// resolves the boundary block to a different hash than the previous map.
func TestMapBoundaryIteratorRejectsChangedBoundaryHash(t *testing.T) {
	const head = 4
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
		chain.receipts[hashA] = types.Receipts{}
		chain.canonical[n] = hashA
	}
	view := NewChainView(chain, head, chain.canonical[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	replacement := testBlockHash(0xb, 2)
	chain.headers[replacement] = &types.Header{ParentHash: testBlockHash(0xb, 1)}
	chain.receipts[replacement] = types.Receipts{}
	chain.canonical[2] = replacement

	params := testParams
	params.deriveFields()
	fm := &FilterMaps{
		Params:     params,
		targetView: view,
	}
	fm.indexedRange.initialized = true
	fm.indexedRange.blocks = common.NewRange(uint64(0), head+1)
	boundaryId := testBlockHash(0xa, 2)
	if _, err := fm.newLogIteratorFromMapBoundary(0, 2, 0, boundaryId, nil); !errors.Is(err, errChainUpdate) {
		t.Fatalf("newLogIteratorFromMapBoundary error = %v, want %v", err, errChainUpdate)
	}
}

// TestLastCanonicalSnapshotOfMapSkipsPrunedBlocks checks that a cached snapshot
// outside the retained block range is ignored so rendering restarts from a map
// boundary instead of failing with errUnindexedRange.
func TestLastCanonicalSnapshotOfMapSkipsPrunedBlocks(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(100, 2, 2, 2, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	ts.fm = nil
	fm.Stop()

	const oldBlock = uint64(10)
	cp := &renderedMap{
		mapIndex:    1,
		lastBlock:   oldBlock,
		lastBlockId: ts.chain.GetCanonicalHash(oldBlock),
	}
	fm.renderSnapshots.Purge()
	fm.renderSnapshots.Add(oldBlock, cp)
	firstCovered := oldBlock + 1
	fm.indexedRange.blocks = common.NewRange(firstCovered, fm.indexedRange.blocks.AfterLast()-firstCovered)
	if got, err := fm.lastCanonicalSnapshotOfMap(cp.mapIndex, nil); err != nil || got != nil {
		t.Fatalf("lastCanonicalSnapshotOfMap = %v, %v; want nil, nil", got, err)
	}
}

// TestLoadHeadSnapshotUsesSavedBoundaryHash checks that the head snapshot is
// labeled with the hash saved with the map boundary even when the view's
// canonical lookup at the saved height now resolves to a replacement block.
func TestLoadHeadSnapshotUsesSavedBoundaryHash(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(100, 2, 2, 2, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	ts.fm = nil
	if !fm.indexedRange.hasIndexedBlocks() || !fm.indexedRange.headIndexed {
		t.Fatalf("fixture has no indexed head: %+v", fm.indexedRange)
	}
	lastMap := fm.indexedRange.maps.Last()
	savedBlock, savedId, err := fm.getLastBlockOfMap(lastMap)
	if err != nil {
		t.Fatalf("failed to read map %d boundary: %v", lastMap, err)
	}
	if savedBlock != fm.indexedRange.blocks.Last() {
		t.Fatalf("saved boundary block %d != indexed head %d", savedBlock, fm.indexedRange.blocks.Last())
	}
	fm.Stop()
	fm.closeCh = make(chan struct{})
	fm.renderSnapshots.Purge()

	headNumber := savedBlock + 1
	headHash := testBlockHash(0xe, headNumber)
	replacement := testBlockHash(0xf, savedBlock)
	if replacement == savedId {
		t.Fatal("replacement hash matches saved boundary hash")
	}
	ts.chain.lock.Lock()
	for uint64(len(ts.chain.canonical)) <= headNumber {
		ts.chain.canonical = append(ts.chain.canonical, common.Hash{})
	}
	ts.chain.canonical[savedBlock] = replacement
	ts.chain.canonical[headNumber] = headHash
	ts.chain.lock.Unlock()
	fm.indexLock.Lock()
	fm.indexedView = &ChainView{
		chain:      ts.chain,
		headNumber: headNumber,
		headId:     headHash,
		hashes:     []common.Hash{headHash},
	}
	fm.indexLock.Unlock()
	if err := fm.loadHeadSnapshot(); err != nil {
		t.Fatalf("loadHeadSnapshot error: %v", err)
	}
	cp, ok := fm.renderSnapshots.Get(savedBlock)
	if !ok || cp == nil {
		t.Fatalf("no snapshot stored at block %d", savedBlock)
	}
	if cp.lastBlockId != savedId {
		t.Fatalf("snapshot boundary hash = %x, want saved %x", cp.lastBlockId, savedId)
	}
}

// TestLogIteratorUpdateChainViewRejectsReplacedBlock checks that the iterator
// rejects a target view whose live lookup at the iterator's block resolves to a
// replacement hash instead of the pinned block hash its receipts came from.
func TestLogIteratorUpdateChainViewRejectsReplacedBlock(t *testing.T) {
	const head = 6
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
		chain.receipts[hashA] = types.Receipts{}
		chainA[n] = hashA
		if n >= 1 {
			hashB := testBlockHash(0xb, n)
			var parentB common.Hash
			if n == 1 {
				parentB = chainA[0]
			} else {
				parentB = testBlockHash(0xb, n-1)
			}
			chain.headers[hashB] = &types.Header{ParentHash: parentB}
			chain.receipts[hashB] = types.Receipts{}
			chainB[n] = hashB
		}
		chain.canonical[n] = hashA
	}
	view := NewChainView(chain, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	// Partial reorg replaces block 4 while the anchored head 6 is still
	// canonical on branch A.
	chain.canonical[4] = chainB[4]
	if got := view.BlockHash(4); got != chainB[4] {
		t.Fatalf("view BlockHash(4) = %x, want replacement %x", got, chainB[4])
	}
	it := &logIterator{
		params:      &testParams,
		chainView:   view,
		blockNumber: 4,
		blockHash:   chainA[4],
		receipts:    types.Receipts{},
		finished:    true,
	}
	if err := it.updateChainView(view, nil); err == nil {
		t.Fatal("updateChainView accepted a replacement block hash")
	}
}

// TestLogIteratorUpdateChainViewRejectsUnanchoredReplacement checks that the
// update only trusts hashes proven to belong to the view's anchored branch,
// not a replacement hash read while a reorg is rewriting canonical mappings.
func TestLogIteratorUpdateChainViewRejectsUnanchoredReplacement(t *testing.T) {
	const head = 6
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
		receipts:  make(map[common.Hash]types.Receipts),
	}
	chainA := make(map[uint64]common.Hash)
	for n := uint64(0); n <= head; n++ {
		hashA := testBlockHash(0xa, n)
		var parentA common.Hash
		if n > 0 {
			parentA = testBlockHash(0xa, n-1)
		}
		chain.headers[hashA] = &types.Header{ParentHash: parentA}
		chain.receipts[hashA] = types.Receipts{}
		chainA[n] = hashA
		chain.canonical[n] = hashA
	}
	view := NewChainView(&noSnapshotTestChain{chain: chain}, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	// Partial reorg rewrites block 4 to a replacement hash while the view
	// anchor at head 6 still resolves to the old branch.
	replacement := testBlockHash(0xb, 4)
	chain.headers[replacement] = &types.Header{ParentHash: testBlockHash(0xb, 3)}
	chain.canonical[4] = replacement
	it := &logIterator{
		params:      &testParams,
		chainView:   view,
		blockNumber: 4,
		blockHash:   replacement,
		receipts:    types.Receipts{},
		finished:    true,
	}
	if err := it.updateChainView(view, nil); err == nil {
		t.Fatal("updateChainView accepted a replacement block hash not anchored to the view")
	}
}

type shutdownReadStore struct {
	ethdb.KeyValueStore
	reads  atomic.Int32
	onRead func()
}

func (s *shutdownReadStore) Has(key []byte) (bool, error) {
	if s.reads.Add(1) == 1 {
		s.onRead()
	}
	return s.KeyValueStore.Has(key)
}

func (s *shutdownReadStore) Get(key []byte) ([]byte, error) {
	if s.reads.Add(1) == 1 {
		s.onRead()
	}
	return s.KeyValueStore.Get(key)
}

// TestLoadHeadSnapshotStopsDuringMapRead checks that a shutdown during the
// row-by-row head map read stops loading and surfaces errIndexerStopped.
func TestLoadHeadSnapshotStopsDuringMapRead(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(100, 2, 2, 2, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	ts.fm = nil
	if !fm.indexedRange.hasIndexedBlocks() || !fm.indexedRange.headIndexed {
		t.Fatalf("fixture has no indexed head: %+v", fm.indexedRange)
	}
	fm.Stop()
	fm.closeCh = make(chan struct{})
	fm.filterMapCache.Purge()
	fm.renderSnapshots.Purge()
	// Enlarge the map height so continuing after shutdown would take many row
	// reads and be observable.
	fm.mapHeight = 1024
	store := &shutdownReadStore{
		KeyValueStore: fm.db,
		onRead:        func() { close(fm.closeCh) },
	}
	fm.db = store
	if err := fm.loadHeadSnapshot(); !errors.Is(err, errIndexerStopped) {
		t.Fatalf("loadHeadSnapshot error = %v, want %v", err, errIndexerStopped)
	}
	if got := store.reads.Load(); got > 32 {
		t.Fatalf("head snapshot map read continued after shutdown: %d reads", got)
	}
	if _, ok := fm.renderSnapshots.Get(fm.indexedRange.blocks.Last()); ok {
		t.Fatal("snapshot stored after shutdown during map read")
	}
}

func mixedBranchTestChain(head uint64, fork, replaceUntil uint64) (*reorgTestChain, map[uint64]common.Hash, map[uint64]common.Hash) {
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
		chain.receipts[hashA] = types.Receipts{}
		chainA[n] = hashA
		if n >= fork {
			hashB := testBlockHash(0xb, n)
			var parentB common.Hash
			if n == fork {
				parentB = chainA[fork-1]
			} else {
				parentB = testBlockHash(0xb, n-1)
			}
			chain.headers[hashB] = &types.Header{ParentHash: parentB}
			chainB[n] = hashB
		}
		chain.canonical[n] = hashA
	}
	for n := fork; n <= replaceUntil; n++ {
		chain.canonical[n] = chainB[n]
	}
	return chain, chainA, chainB
}

// TestMapBoundaryIteratorRejectsReplacementBeforeMissingReceipts checks that a
// boundary hash replacement is reported as errChainUpdate even when the
// replacement block has no receipts yet and looks canonical to staleAt.
func TestMapBoundaryIteratorRejectsReplacementBeforeMissingReceipts(t *testing.T) {
	const head = 4
	chain, chainA, chainB := mixedBranchTestChain(head, 2, 2)
	view := NewChainView(chain, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	// canonical[2] is replacement B2 without stored receipts while head 4 is
	// still canonical on branch A.
	if got := view.BlockHash(2); got != chainB[2] {
		t.Fatalf("view BlockHash(2) = %x, want replacement %x", got, chainB[2])
	}
	params := testParams
	params.deriveFields()
	fm := &FilterMaps{
		Params:     params,
		targetView: view,
	}
	fm.indexedRange.initialized = true
	fm.indexedRange.blocks = common.NewRange(uint64(0), head+1)
	if _, err := fm.newLogIteratorFromMapBoundary(0, 2, 0, chainA[2], nil); !errors.Is(err, errChainUpdate) {
		t.Fatalf("newLogIteratorFromMapBoundary error = %v, want %v", err, errChainUpdate)
	}
}

// TestLogIteratorRejectsParentChangeBeforeMissingReceipts checks that a
// header parent mismatch is retryable even when the replacement block has no
// receipts yet and looks canonical to staleAt.
func TestMapBoundaryIteratorStopsOnShutdown(t *testing.T) {
	const head = 4
	chain, chainA, _ := mixedBranchTestChain(head, 2, 2)
	view := NewChainView(chain, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	params := testParams
	params.deriveFields()
	fm := &FilterMaps{
		Params:     params,
		targetView: view,
	}
	fm.indexedRange.initialized = true
	fm.indexedRange.blocks = common.NewRange(uint64(0), head+1)
	stop := func() bool { return true }
	if _, err := fm.newLogIteratorFromMapBoundary(0, 2, 0, chainA[2], stop); !errors.Is(err, errIndexerStopped) {
		t.Fatalf("newLogIteratorFromMapBoundary error = %v, want %v", err, errIndexerStopped)
	}
	if _, err := fm.renderMapsFromMapBoundary(0, 1, 2, 0, chainA[2], stop); !errors.Is(err, errIndexerStopped) {
		t.Fatalf("renderMapsFromMapBoundary error = %v, want %v", err, errIndexerStopped)
	}
	it := &logIterator{
		params:      &params,
		chainView:   view,
		blockNumber: 1,
		blockHash:   chainA[1],
		receipts:    types.Receipts{},
		delimiter:   true,
		stop:        stop,
	}
	if err := it.next(); !errors.Is(err, errIndexerStopped) {
		t.Fatalf("next() error = %v, want %v", err, errIndexerStopped)
	}
}

// TestMapBoundaryIteratorRetriesBusySnapshot checks that a busy canonical
// snapshot is retried while rendering instead of reporting a chain update.
func TestMapBoundaryIteratorRetriesBusySnapshot(t *testing.T) {
	const head = 4
	baseChain, chainA, _ := mixedBranchTestChain(head, 2, 2)
	chain := &busySnapshotChain{
		reorgTestChain: baseChain,
		remaining:      maxSnapshotBusyRetries + 1,
	}
	view := NewChainView(chain, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	params := testParams
	params.deriveFields()
	fm := &FilterMaps{
		Params:     params,
		targetView: view,
	}
	fm.indexedRange.initialized = true
	fm.indexedRange.blocks = common.NewRange(uint64(0), head+1)
	iter, err := fm.newLogIteratorFromMapBoundary(0, 1, 0, chainA[1], nil)
	if err != nil {
		t.Fatalf("newLogIteratorFromMapBoundary error = %v, want nil", err)
	}
	if iter.blockNumber != 1 || iter.blockHash != chainA[1] {
		t.Fatalf("iterator = block %d hash %x, want block 1 hash %x", iter.blockNumber, iter.blockHash, chainA[1])
	}
}

// TestLogIteratorRetriesBusySnapshotOnReadReceipts checks that readReceipts
// retries a busy snapshot before next returns and advances past the block.
func TestLogIteratorRetriesBusySnapshotOnReadReceipts(t *testing.T) {
	const head = 4
	baseChain, chainA, _ := mixedBranchTestChain(head, 2, 2)
	chain := &busySnapshotChain{
		reorgTestChain: baseChain,
		remaining:      maxSnapshotBusyRetries + 1,
	}
	view := NewChainView(chain, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	params := testParams
	params.deriveFields()
	it := &logIterator{
		params:      &params,
		chainView:   view,
		blockNumber: 0,
		blockHash:   chainA[0],
		receipts:    types.Receipts{},
		delimiter:   true,
	}
	if err := it.next(); err != nil {
		t.Fatalf("next() error = %v, want nil", err)
	}
	if it.blockNumber != 1 || it.blockHash != chainA[1] {
		t.Fatalf("iterator = block %d hash %x, want block 1 hash %x", it.blockNumber, it.blockHash, chainA[1])
	}
}

func TestLogIteratorRejectsParentChangeBeforeMissingReceipts(t *testing.T) {
	const head = 4
	chain, chainA, _ := mixedBranchTestChain(head, 1, 2)
	view := NewChainView(chain, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	params := testParams
	params.deriveFields()
	it := &logIterator{
		params:      &params,
		chainView:   view,
		blockNumber: 1,
		blockHash:   chainA[1],
		receipts:    types.Receipts{},
		delimiter:   true,
	}
	if err := it.next(); !errors.Is(err, errChainUpdate) {
		t.Fatalf("next() error = %v, want %v", err, errChainUpdate)
	}
}
