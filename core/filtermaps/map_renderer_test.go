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
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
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

	nextMap, startBlock, lvPtr, err := fm.lastCanonicalMapBoundaryBefore(rejectedMap+2, nil)
	if err != nil {
		t.Fatalf("lastCanonicalMapBoundaryBefore error: %v", err)
	}
	if nextMap != rejectedMap {
		t.Fatalf("nextMap = %d, want %d", nextMap, rejectedMap)
	}
	if startBlock != acceptedBlock {
		t.Fatalf("startBlock = %d, want %d", startBlock, acceptedBlock)
	}
	wantLvPtr, err := fm.getBlockLvPointer(acceptedBlock)
	if err != nil {
		t.Fatalf("failed to retrieve pointer of block %d: %v", acceptedBlock, err)
	}
	if lvPtr != wantLvPtr {
		t.Fatalf("startLvPtr = %d, want %d", lvPtr, wantLvPtr)
	}
	if _, _, _, err := fm.lastCanonicalMapBoundaryBefore(rejectedMap+2, func() bool { return true }); !errors.Is(err, errIndexerStopped) {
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
	nextMap, startBlock, lvPtr, err = fm.lastCanonicalMapBoundaryBefore(rejectedMap+2, nil)
	if err != nil {
		t.Fatalf("lastCanonicalMapBoundaryBefore reorg error: %v", err)
	}
	if nextMap != rejectedMap || startBlock != acceptedBlock || lvPtr != wantLvPtr {
		t.Fatalf("reorg retry = (%d, %d, %d), want (%d, %d, %d)", nextMap, startBlock, lvPtr, rejectedMap, acceptedBlock, wantLvPtr)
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
		delimiter:   true,
	}
	if it.updateChainView(shortView) {
		t.Fatalf("updateChainView accepted a view whose head (%d) is the iterator's block", shortView.HeadNumber())
	}
	if it.chainView != longView {
		t.Fatal("chain view replaced even though the update was rejected")
	}
	// A view that still has a block after the iterator's position is fine.
	if !it.updateChainView(longView) {
		t.Fatal("updateChainView rejected a valid view update")
	}
	// A finished iterator does not step onto another block, so shortening the
	// view down to its position is harmless and must still be accepted.
	it2 := &logIterator{
		params:      &ts.params,
		chainView:   longView,
		blockNumber: head - 1,
		finished:    true,
	}
	if !it2.updateChainView(shortView) {
		t.Fatal("updateChainView rejected a valid update for a finished iterator")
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
	_, _, _, err := fm.lastCanonicalMapBoundaryBefore(rejectedMap+2, func() bool {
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
