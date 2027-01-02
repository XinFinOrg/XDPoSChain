// Copyright 2024 The go-ethereum Authors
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
	crand "crypto/rand"
	"errors"
	"math/rand"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

func TestMatcher(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()

	ts.chain.addBlocks(100, 10, 10, 4, true)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()

	for i := 0; i < 2000; i++ {
		bhash := ts.chain.canonical[rand.Intn(len(ts.chain.canonical))]
		receipts := ts.chain.receipts[bhash]
		if len(receipts) == 0 {
			continue
		}
		receipt := receipts[rand.Intn(len(receipts))]
		if len(receipt.Logs) == 0 {
			continue
		}
		log := receipt.Logs[rand.Intn(len(receipt.Logs))]
		var ok bool
		addresses := make([]common.Address, rand.Intn(3))
		for i := range addresses {
			crand.Read(addresses[i][:])
		}
		if len(addresses) > 0 {
			addresses[rand.Intn(len(addresses))] = log.Address
			ok = true
		}
		topics := make([][]common.Hash, rand.Intn(len(log.Topics)+1))
		for j := range topics {
			topics[j] = make([]common.Hash, rand.Intn(3))
			for i := range topics[j] {
				crand.Read(topics[j][i][:])
			}
			if len(topics[j]) > 0 {
				topics[j][rand.Intn(len(topics[j]))] = log.Topics[j]
				ok = true
			}
		}
		if !ok {
			continue // cannot search for match-all pattern
		}
		mb := ts.fm.NewMatcherBackend()
		logs, err := GetPotentialMatches(context.Background(), mb, 0, 1000, addresses, topics)
		mb.Close()
		if err != nil {
			t.Fatalf("Log search error: %v", err)
		}
		var found bool
		for _, l := range logs {
			if l == log {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("Log search did not return expected log (addresses: %v, topics: %v, expected log: %v)", addresses, topics, *log)
		}
	}
}

// hookBackend forwards every request to the wrapped backend, optionally calling
// a hook first. Once armed, it counts the requests that were served without an
// error.
type hookBackend struct {
	MatcherBackend
	beforeGetFilterMapRows  func()
	beforeGetBlockLvPointer func()
	beforeGetLogByLvIndex   func()

	armed                  atomic.Bool
	servedRows, servedLogs atomic.Int32 // requests started after arming and served successfully
}

func (b *hookBackend) GetFilterMapRows(ctx context.Context, mapIndices []uint32, rowIndex uint32, baseLayerOnly bool) ([]FilterRow, error) {
	if b.beforeGetFilterMapRows != nil {
		b.beforeGetFilterMapRows()
	}
	armed := b.armed.Load()
	rows, err := b.MatcherBackend.GetFilterMapRows(ctx, mapIndices, rowIndex, baseLayerOnly)
	if armed && err == nil {
		b.servedRows.Add(1)
	}
	return rows, err
}

func (b *hookBackend) GetBlockLvPointer(ctx context.Context, blockNumber uint64) (uint64, error) {
	if b.beforeGetBlockLvPointer != nil {
		b.beforeGetBlockLvPointer()
	}
	return b.MatcherBackend.GetBlockLvPointer(ctx, blockNumber)
}

func (b *hookBackend) GetLogByLvIndex(ctx context.Context, lvIndex uint64) (*types.Log, error) {
	if b.beforeGetLogByLvIndex != nil {
		b.beforeGetLogByLvIndex()
	}
	armed := b.armed.Load()
	log, err := b.MatcherBackend.GetLogByLvIndex(ctx, lvIndex)
	if armed && err == nil {
		b.servedLogs.Add(1)
	}
	return log, err
}

// newMatcherTestSetup creates an indexed test chain and returns a matcher backend
// along with an address filter matching at least one of its logs.
func newMatcherTestSetup(t *testing.T) (*testSetup, *FilterMapsMatcherBackend, []common.Address) {
	ts := newTestSetup(t)
	ts.chain.addBlocks(100, 10, 10, 4, true)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()

	for _, bhash := range ts.chain.canonical {
		for _, receipt := range ts.chain.receipts[bhash] {
			if len(receipt.Logs) > 0 {
				return ts, ts.fm.NewMatcherBackend(), []common.Address{receipt.Logs[0].Address}
			}
		}
	}
	ts.close()
	t.Fatal("Test chain has no logs")
	return nil, nil, nil
}

// waitSearch waits for a log search to return its error.
func waitSearch(t *testing.T, errCh chan error) error {
	select {
	case err := <-errCh:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("Log search did not return")
		return nil
	}
}

// TestMatcherResolvesBlockLogsInOneReceiptScan checks that candidates in the
// same block share a single receipt scan.
func TestMatcherResolvesBlockLogsInOneReceiptScan(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(1, 1, 64, 0, false)
	hash := ts.chain.canonical[1]
	addr := common.Address{0x42}
	for _, receipt := range ts.chain.receipts[hash] {
		for _, log := range receipt.Logs {
			log.Address = addr
		}
	}
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	var scans atomic.Int64
	ts.chain.receiptsHook = func() { scans.Add(1) }
	mb := ts.fm.NewMatcherBackend()
	defer mb.Close()
	logs, err := GetPotentialMatches(context.Background(), mb, 1, 1, []common.Address{addr}, nil)
	if err != nil {
		t.Fatalf("GetPotentialMatches error: %v", err)
	}
	if len(logs) != 64 {
		t.Fatalf("GetPotentialMatches returned %d logs, want 64", len(logs))
	}
	if got := scans.Load(); got != 1 {
		t.Fatalf("block receipts scanned %d times, want 1", got)
	}
}

func newManyLogsInOneBlockFixture(t *testing.T, logCount int) (*testSetup, *FilterMaps, common.Address) {
	t.Helper()
	ts := newTestSetup(t)
	ts.chain.addBlocks(1, 1, logCount, 0, false)
	hash := ts.chain.canonical[1]
	addr := common.Address{0x42}
	for _, receipt := range ts.chain.receipts[hash] {
		for _, log := range receipt.Logs {
			log.Address = addr
		}
	}
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	fm.Stop()
	ts.fm = nil
	return ts, fm, addr
}

// TestMatcherResolvesBlockLogsAcrossEpochsInOneReceiptScan checks that a block
// with more candidates than one batch keeps its receipt scan cursor across the
// ordered epoch lookups.
func TestMatcherResolvesBlockLogsAcrossEpochsInOneReceiptScan(t *testing.T) {
	const logCount = 2*candidateBatchSize + 1
	ts, fm, addr := newManyLogsInOneBlockFixture(t, logCount)
	defer ts.close()
	var scans atomic.Int64
	ts.chain.receiptsHook = func() { scans.Add(1) }
	mb := fm.NewMatcherBackend()
	defer mb.Close()
	logs, err := GetPotentialMatches(context.Background(), mb, 1, 1, []common.Address{addr}, nil)
	if err != nil {
		t.Fatalf("GetPotentialMatches error: %v", err)
	}
	if len(logs) != logCount {
		t.Fatalf("GetPotentialMatches returned %d logs, want %d", len(logs), logCount)
	}
	if got := scans.Load(); got != 1 {
		t.Fatalf("block receipts scanned %d times, want 1", got)
	}
}

// TestMatcherResolvesBlockLogsResetsCursorOnViewChange checks that the receipt
// scan cursor is dropped when the indexed view changes between epoch lookups.
func TestMatcherResolvesBlockLogsResetsCursorOnViewChange(t *testing.T) {
	const logCount = 2*candidateBatchSize + 1
	ts, fm, addr := newManyLogsInOneBlockFixture(t, logCount)
	defer ts.close()
	var scans atomic.Int64
	ts.chain.receiptsHook = func() {
		if scans.Add(1) == 1 {
			advanceIndexedView(t, ts, fm)
		}
	}
	mb := fm.NewMatcherBackend()
	defer mb.Close()
	logs, err := GetPotentialMatches(context.Background(), mb, 1, 1, []common.Address{addr}, nil)
	if err != nil {
		t.Fatalf("GetPotentialMatches error: %v", err)
	}
	if len(logs) != logCount {
		t.Fatalf("GetPotentialMatches returned %d logs, want %d", len(logs), logCount)
	}
	if got := scans.Load(); got != 2 {
		t.Fatalf("block receipts scanned %d times, want 2", got)
	}
}

// TestMatcherCancel checks that a cancelled search returns with the context
// error and does not process any further requests.
func TestMatcherCancel(t *testing.T) {
	ts, mb, addresses := newMatcherTestSetup(t)
	defer ts.close()
	defer mb.Close()

	// search with an already cancelled context
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := GetPotentialMatches(ctx, mb, 0, 1000, addresses, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("Search with cancelled context returned error %v, want %v", err, context.Canceled)
	}

	// cancel the search when it first accesses the filter maps
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()

	var (
		backend = &hookBackend{MatcherBackend: mb}
		once    sync.Once
		errCh   = make(chan error, 1)
	)
	backend.beforeGetFilterMapRows = func() {
		once.Do(func() {
			cancel()
			backend.armed.Store(true)
		})
	}
	go func() {
		_, err := GetPotentialMatches(ctx, backend, 0, 1000, addresses, nil)
		errCh <- err
	}()
	if err := waitSearch(t, errCh); !errors.Is(err, context.Canceled) {
		t.Fatalf("Cancelled search returned error %v, want %v", err, context.Canceled)
	}
	if rows, logs := backend.servedRows.Load(), backend.servedLogs.Load(); rows != 0 || logs != 0 {
		t.Fatalf("Cancelled search kept running (rows served: %d, logs served: %d)", rows, logs)
	}
}

// TestMatcherFailsFastOnBusyIndexLockDuringLogLookup checks that a log lookup
// returns an index-unavailable error immediately while the indexer holds the
// index write lock instead of waiting for it.
func TestMatcherFailsFastOnBusyIndexLockDuringLogLookup(t *testing.T) {
	ts, mb, addresses := newMatcherTestSetup(t)
	defer ts.close()
	defer mb.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		backend = &hookBackend{MatcherBackend: mb}
		once    sync.Once
		locked  = make(chan struct{})
		errCh   = make(chan error, 1)
	)
	backend.beforeGetLogByLvIndex = func() {
		once.Do(func() {
			// stand in for the indexer writing a batch of rendered maps
			ts.fm.indexLock.Lock()
			backend.armed.Store(true)
			close(locked)
		})
	}
	go func() {
		_, err := GetPotentialMatches(ctx, backend, 0, 1000, addresses, nil)
		errCh <- err
	}()
	select {
	case <-locked:
	case err := <-errCh:
		t.Fatalf("Search finished without a log lookup (error: %v)", err)
	}
	released := false
	release := func() {
		if !released {
			released = true
			ts.fm.indexLock.Unlock()
		}
	}
	defer release()
	if err := waitSearch(t, errCh); !errors.Is(err, errIndexUnavailable) {
		t.Fatalf("Busy index search returned error %v, want %v", err, errIndexUnavailable)
	}
	release()
	if logs := backend.servedLogs.Load(); logs != 0 {
		t.Fatalf("Busy index search looked up %d logs", logs)
	}
}

func TestMatcherFailsFastOnBusyIndexLockDuringBlockPointer(t *testing.T) {
	ts, mb, addresses := newMatcherTestSetup(t)
	defer ts.close()
	defer mb.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		backend = &hookBackend{MatcherBackend: mb}
		once    sync.Once
		locked  = make(chan struct{})
		errCh   = make(chan error, 1)
	)
	backend.beforeGetBlockLvPointer = func() {
		once.Do(func() {
			// stand in for the indexer writing a batch of rendered maps
			ts.fm.indexLock.Lock()
			backend.armed.Store(true)
			close(locked)
		})
	}
	go func() {
		_, err := GetPotentialMatches(ctx, backend, 0, 1000, addresses, nil)
		errCh <- err
	}()
	select {
	case <-locked:
	case err := <-errCh:
		t.Fatalf("Search finished without a block pointer lookup (error: %v)", err)
	}
	released := false
	release := func() {
		if !released {
			released = true
			ts.fm.indexLock.Unlock()
		}
	}
	defer release()
	if err := waitSearch(t, errCh); !errors.Is(err, errIndexUnavailable) {
		t.Fatalf("Busy index search returned error %v, want %v", err, errIndexUnavailable)
	}
	release()
	if rows, logs := backend.servedRows.Load(), backend.servedLogs.Load(); rows != 0 || logs != 0 {
		t.Fatalf("Busy index search served rows=%d logs=%d", rows, logs)
	}
}

// TestMatcherPartialHeadBoundary pins the partial-head endpoint used by the
// matcher when the index is being rendered and the head is not complete. The
// end pointer of a search must point at the first block after the last fully
// indexed one, not at the last fully indexed block itself.
func TestMatcherPartialHeadBoundary(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()

	ts.chain.addBlocks(100, 5, 2, 4, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	// Stop the indexer before mutating its private range so the white-box
	// fixture does not race with the indexer loop.
	fm := ts.fm
	fm.Stop()
	ts.fm = nil

	const boundaryBlock = uint64(50)
	boundaryPtr, err := fm.getBlockLvPointer(boundaryBlock)
	if err != nil {
		t.Fatalf("boundary block %d pointer was not committed: %v", boundaryBlock, err)
	}
	lastPtr, err := fm.getBlockLvPointer(boundaryBlock - 1)
	if err != nil {
		t.Fatalf("last block %d pointer was not committed: %v", boundaryBlock-1, err)
	}
	if boundaryPtr == lastPtr {
		t.Fatalf("blocks %d and %d have identical pointers %d; clamp bug not observable", boundaryBlock-1, boundaryBlock, boundaryPtr)
	}

	fm.indexLock.Lock()
	fm.indexedRange.blocks = common.NewRange(uint64(0), boundaryBlock)
	fm.indexedRange.headIndexed = false
	fm.indexedRange.headDelimiter = 0
	if fm.indexedRange.maps.IsEmpty() {
		t.Fatal("partial-head fixture has an empty map range")
	}
	fm.indexLock.Unlock()

	mb := fm.NewMatcherBackend()
	defer mb.Close()
	got, err := mb.GetBlockLvPointer(context.Background(), boundaryBlock)
	if err != nil {
		t.Fatalf("GetBlockLvPointer(%d) error: %v", boundaryBlock, err)
	}
	if got != boundaryPtr {
		t.Fatalf("GetBlockLvPointer(%d) returned %d, want pointer %d of blocks.AfterLast() (last pointer is %d)", boundaryBlock, got, boundaryPtr, lastPtr)
	}

	targetLog := ts.chain.receipts[ts.chain.canonical[boundaryBlock-1]][0].Logs[0]
	logs, err := GetPotentialMatches(context.Background(), mb, boundaryBlock-1, boundaryBlock-1, []common.Address{targetLog.Address}, nil)
	if err != nil {
		t.Fatalf("search ending at block %d error: %v", boundaryBlock-1, err)
	}
	for _, log := range logs {
		if log == targetLog {
			return
		}
	}
	t.Fatalf("search ending at block %d omitted its log %v (got %d logs)", boundaryBlock-1, targetLog, len(logs))
}

// TestMatcherPartialHeadBoundaryFallback checks that the partial-head clamp
// falls back to the last fully indexed block when the partially indexed block's
// pointer has not been committed yet.
func TestMatcherPartialHeadBoundaryFallback(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()

	ts.chain.addBlocks(100, 5, 2, 4, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	fm.Stop()
	ts.fm = nil
	// Keep closeCh open so synced can deliver in this stopped fixture.
	fm.closeCh = make(chan struct{})

	const boundaryBlock = uint64(50)
	lastPtr, err := fm.getBlockLvPointer(boundaryBlock - 1)
	if err != nil {
		t.Fatalf("last block %d pointer was not committed: %v", boundaryBlock-1, err)
	}
	batch := fm.db.NewBatch()
	rawdb.DeleteBlockLvPointer(batch, boundaryBlock)
	if err := batch.Write(); err != nil {
		t.Fatalf("failed to delete boundary pointer: %v", err)
	}
	fm.lvPointerCache.Remove(boundaryBlock)

	fm.indexLock.Lock()
	fm.indexedRange.blocks = common.NewRange(uint64(0), boundaryBlock)
	fm.indexedRange.headIndexed = false
	fm.indexedRange.headDelimiter = 0
	fm.indexLock.Unlock()

	mb := fm.NewMatcherBackend()
	defer mb.Close()
	got, err := mb.GetBlockLvPointer(context.Background(), boundaryBlock)
	if err != nil {
		t.Fatalf("GetBlockLvPointer(%d) error: %v", boundaryBlock, err)
	}
	if got != lastPtr {
		t.Fatalf("GetBlockLvPointer(%d) returned %d, want fallback pointer %d", boundaryBlock, got, lastPtr)
	}
	// The fallback clamp treats the last indexed block as uncovered, so a sync
	// response must exclude it from both the indexed and valid ranges.
	req := &matcherSyncRequest{fm: mb, ctx: context.Background(), replyCh: make(chan SyncRange, 1)}
	req.synced()
	sr := <-req.replyCh
	covered := common.NewRange(uint64(0), boundaryBlock-1)
	if sr.IndexedBlocks != covered {
		t.Fatalf("IndexedBlocks = %v, want %v", sr.IndexedBlocks, covered)
	}
	if sr.ValidBlocks != covered {
		t.Fatalf("ValidBlocks = %v, want %v", sr.ValidBlocks, covered)
	}
}

// TestMatcherPartialHeadBoundaryTransientFallback checks that a fallback caused
// by a transient boundary-pointer read failure is recorded in the validity
// baseline even if the pointer is readable again at sync time.
func TestMatcherPartialHeadBoundaryTransientFallback(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()

	ts.chain.addBlocks(100, 5, 2, 4, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	fm.Stop()
	ts.fm = nil
	// Keep closeCh open so synced can deliver in this stopped fixture.
	fm.closeCh = make(chan struct{})

	const boundaryBlock = uint64(50)
	boundaryPtr, err := fm.getBlockLvPointer(boundaryBlock)
	if err != nil {
		t.Fatalf("boundary block %d pointer missing: %v", boundaryBlock, err)
	}
	lastPtr, err := fm.getBlockLvPointer(boundaryBlock - 1)
	if err != nil {
		t.Fatalf("last block %d pointer missing: %v", boundaryBlock-1, err)
	}
	batch := fm.db.NewBatch()
	rawdb.DeleteBlockLvPointer(batch, boundaryBlock)
	if err := batch.Write(); err != nil {
		t.Fatalf("failed to delete boundary pointer: %v", err)
	}
	fm.lvPointerCache.Remove(boundaryBlock)

	fm.indexLock.Lock()
	fm.indexedRange.blocks = common.NewRange(uint64(0), boundaryBlock)
	fm.indexedRange.headIndexed = false
	fm.indexedRange.headDelimiter = 0
	fm.indexLock.Unlock()

	mb := fm.NewMatcherBackend()
	defer mb.Close()
	got, err := mb.GetBlockLvPointer(context.Background(), boundaryBlock)
	if err != nil {
		t.Fatalf("GetBlockLvPointer(%d) error: %v", boundaryBlock, err)
	}
	if got != lastPtr {
		t.Fatalf("GetBlockLvPointer(%d) returned %d, want fallback pointer %d", boundaryBlock, got, lastPtr)
	}
	// The transient read error is gone at sync time.
	batch = fm.db.NewBatch()
	fm.storeBlockLvPointer(batch, boundaryBlock, boundaryPtr)
	if err := batch.Write(); err != nil {
		t.Fatalf("failed to restore boundary pointer: %v", err)
	}
	req := &matcherSyncRequest{fm: mb, ctx: context.Background(), replyCh: make(chan SyncRange, 1)}
	req.synced()
	sr := <-req.replyCh
	covered := common.NewRange(uint64(0), boundaryBlock-1)
	if sr.ValidBlocks != covered {
		t.Fatalf("ValidBlocks = %v, want %v", sr.ValidBlocks, covered)
	}
}

// TestMatcherSyncReplyWaitsForReceiver checks that a sync reply waits for the
// caller to receive it, that the valid baseline is only advanced on actual
// delivery, and that an abandoned request is dropped without advancing it.
func TestMatcherSyncReplyWaitsForReceiver(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(20, 1, 1, 1, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm

	mb := fm.NewMatcherBackend()
	defer mb.Close()

	// Make the baseline smaller than the index range so advancing it is observable.
	fm.matchersLock.Lock()
	mb.validBlocks = common.Range[uint64]{}
	fm.matchersLock.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	req := &matcherSyncRequest{fm: mb, ctx: ctx, replyCh: make(chan SyncRange)}
	doneCh := make(chan struct{})
	go func() {
		req.synced()
		close(doneCh)
	}()
	select {
	case <-doneCh:
		t.Fatal("request finished without a receiver")
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	select {
	case <-doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled request did not finish")
	}
	fm.matchersLock.Lock()
	if !mb.validBlocks.IsEmpty() {
		fm.matchersLock.Unlock()
		t.Fatalf("validBlocks advanced to %v before delivery", mb.validBlocks)
	}
	fm.matchersLock.Unlock()

	replyCh := make(chan SyncRange)
	received := make(chan SyncRange, 1)
	// synced holds matchersLock while sending; this receiver takes no lock.
	go func() { received <- <-replyCh }()
	req = &matcherSyncRequest{fm: mb, ctx: context.Background(), replyCh: replyCh}
	req.synced()
	select {
	case sr := <-received:
		if sr.IndexedBlocks != fm.indexedRange.blocks {
			t.Fatalf("delivered IndexedBlocks = %v, want %v", sr.IndexedBlocks, fm.indexedRange.blocks)
		}
	case <-time.After(time.Second):
		t.Fatal("receiver did not get the sync range")
	}
	fm.matchersLock.Lock()
	gotValid := mb.validBlocks
	fm.matchersLock.Unlock()
	if gotValid != fm.indexedRange.blocks {
		t.Fatalf("validBlocks = %v, want %v after delivery", gotValid, fm.indexedRange.blocks)
	}

	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	canceled := &matcherSyncRequest{fm: mb, ctx: cctx, replyCh: make(chan SyncRange)}
	canceled.synced()
}

// TestMatcherCloseCancelsSync checks that a closed matcher backend rejects
// pending and new sync requests without delivering a reply.
func TestMatcherCloseCancelsSync(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(20, 1, 1, 1, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	mb := fm.NewMatcherBackend()
	fm.matchersLock.Lock()
	baseline := mb.validBlocks
	fm.matchersLock.Unlock()

	mb.Close()
	replyCh := make(chan SyncRange, 1)
	req := &matcherSyncRequest{fm: mb, ctx: context.Background(), replyCh: replyCh}
	req.synced()
	select {
	case <-replyCh:
		t.Fatal("synced delivered a reply after Close")
	default:
	}
	fm.matchersLock.Lock()
	got := mb.validBlocks
	fm.matchersLock.Unlock()
	if got != baseline {
		t.Fatalf("validBlocks = %v, want %v after Close", got, baseline)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := mb.SyncLogIndex(ctx); !errors.Is(err, errMatcherClosed) {
		t.Fatalf("SyncLogIndex after Close error = %v, want %v", err, errMatcherClosed)
	}
}

// TestMatcherCloseCancelsPendingSync checks that Close wakes a SyncLogIndex
// call that has not been received by the indexer yet.
func TestMatcherCloseCancelsPendingSync(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(1, 1, 1, 1, false)
	head := ts.chain.CurrentBlock()
	view := NewChainView(ts.chain, head.Number.Uint64(), ts.chain.GetCanonicalHash(head.Number.Uint64()))
	fm, err := NewFilterMaps(ts.db, view, 0, 0, ts.params, Config{})
	if err != nil {
		t.Fatalf("NewFilterMaps error: %v", err)
	}
	defer fm.Stop()

	mb := fm.NewMatcherBackend()
	done := make(chan error, 1)
	go func() {
		_, err := mb.SyncLogIndex(context.Background())
		done <- err
	}()
	time.Sleep(10 * time.Millisecond)
	mb.Close()
	select {
	case err := <-done:
		if !errors.Is(err, errMatcherClosed) {
			t.Fatalf("SyncLogIndex after Close error = %v, want %v", err, errMatcherClosed)
		}
	case <-time.After(time.Second):
		t.Fatal("SyncLogIndex did not return after Close")
	}
}

func pendingMatcherSyncRequests(f *FilterMaps) []*matcherSyncRequest {
	f.matcherSyncMu.Lock()
	defer f.matcherSyncMu.Unlock()

	var pending []*matcherSyncRequest
	for _, reqs := range f.matcherSyncRequests {
		for req := range reqs {
			pending = append(pending, req)
		}
	}
	return pending
}

// TestMatcherCloseDropsQueuedSync checks that closing a matcher drops its
// admitted sync requests even while the sync gate is closed.
func TestMatcherCloseDropsQueuedSync(t *testing.T) {
	f := &FilterMaps{
		closeCh:    make(chan struct{}),
		disabledCh: make(chan struct{}),
		matchers:   make(map[*FilterMapsMatcherBackend]struct{}),
	}
	mb := &FilterMapsMatcherBackend{f: f, closedCh: make(chan struct{})}
	f.matchers[mb] = struct{}{}
	req := &matcherSyncRequest{
		fm:      mb,
		ctx:     context.Background(),
		replyCh: make(chan SyncRange),
	}
	f.addMatcherSyncRequest(req)
	if pending := pendingMatcherSyncRequests(f); len(pending) != 1 {
		t.Fatalf("pending sync requests = %d, want 1", len(pending))
	}

	mb.Close()
	if pending := pendingMatcherSyncRequests(f); len(pending) != 0 {
		t.Fatalf("closed matcher request remained queued: %d pending", len(pending))
	}
}

// TestMatcherCloseAfterAdmissionDropsSync checks that Close drops a sync
// request admitted after the initial closed check.
func TestMatcherCloseAfterAdmissionDropsSync(t *testing.T) {
	f := &FilterMaps{
		closeCh:           make(chan struct{}),
		disabledCh:        make(chan struct{}),
		waitIdleCh:        make(chan chan bool),
		targetCh:          make(chan targetUpdate, 1),
		blockProcessingCh: make(chan bool, 1),
		matcherSyncCh:     make(chan *matcherSyncRequest),
		matchers:          make(map[*FilterMapsMatcherBackend]struct{}),
	}
	mb := &FilterMapsMatcherBackend{f: f, closedCh: make(chan struct{})}
	f.matchers[mb] = struct{}{}
	done := make(chan error, 1)
	go func() {
		_, err := mb.SyncLogIndex(context.Background())
		done <- err
	}()
	<-f.matcherSyncCh
	mb.Close()
	select {
	case err := <-done:
		if !errors.Is(err, errMatcherClosed) {
			t.Fatalf("SyncLogIndex error = %v, want %v", err, errMatcherClosed)
		}
	case <-time.After(time.Second):
		t.Fatal("SyncLogIndex did not return after Close")
	}
	if pending := pendingMatcherSyncRequests(f); len(pending) != 0 {
		t.Fatalf("closed matcher request remained queued: %d pending", len(pending))
	}
}

// TestMatcherSyncReplyBeforeNotification checks that a ready indexer can take
// a queued sync request and deliver its reply before receiving the notification.
func TestMatcherSyncReplyBeforeNotification(t *testing.T) {
	view := &ChainView{headNumber: 1, headId: common.Hash{0x01}, hashes: []common.Hash{{0x01}}}
	f := &FilterMaps{
		closeCh:       make(chan struct{}),
		disabledCh:    make(chan struct{}),
		matcherSyncCh: make(chan *matcherSyncRequest),
		matchers:      make(map[*FilterMapsMatcherBackend]struct{}),
		indexedView:   view,
		targetView:    view,
		indexedRange: filterMapsRange{
			initialized: true,
			headIndexed: true,
			blocks:      common.NewRange(uint64(0), 2),
		},
	}
	mb := &FilterMapsMatcherBackend{f: f, closedCh: make(chan struct{})}
	f.matchers[mb] = struct{}{}

	done := make(chan error, 1)
	go func() {
		_, err := mb.SyncLogIndex(context.Background())
		done <- err
	}()
	deadline := time.After(time.Second)
	for len(pendingMatcherSyncRequests(f)) == 0 {
		select {
		case <-deadline:
			t.Fatal("sync request was not queued")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	f.processSingleEvent(false)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("SyncLogIndex error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("SyncLogIndex blocked waiting for notification")
	}
}

type matcherSyncResult struct {
	sr  SyncRange
	err error
}

func newConcurrentSyncTestBackend() (*FilterMaps, *FilterMapsMatcherBackend, *ChainView) {
	view := &ChainView{headNumber: 1, headId: common.Hash{0x01}, hashes: []common.Hash{{0x01}}}
	f := &FilterMaps{
		closeCh:       make(chan struct{}),
		disabledCh:    make(chan struct{}),
		matcherSyncCh: make(chan *matcherSyncRequest),
		matchers:      make(map[*FilterMapsMatcherBackend]struct{}),
		indexedView:   view,
		targetView:    view,
		indexedRange: filterMapsRange{
			initialized: true,
			headIndexed: true,
			blocks:      common.NewRange(uint64(0), 2),
		},
	}
	mb := &FilterMapsMatcherBackend{f: f, closedCh: make(chan struct{})}
	f.matchers[mb] = struct{}{}
	return f, mb, view
}

// TestMatcherSyncConcurrentRequests checks that two sync requests queued on
// the same backend both complete with their own replies.
func TestMatcherSyncConcurrentRequests(t *testing.T) {
	f, mb, view := newConcurrentSyncTestBackend()
	results := make(chan matcherSyncResult, 2)
	for i := 0; i < 2; i++ {
		go func() {
			sr, err := mb.SyncLogIndex(context.Background())
			results <- matcherSyncResult{sr: sr, err: err}
		}()
	}
	deadline := time.After(time.Second)
	for len(pendingMatcherSyncRequests(f)) != 2 {
		select {
		case <-deadline:
			t.Fatal("sync requests were not queued")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	f.processSingleEvent(false)
	for i := 0; i < 2; i++ {
		select {
		case res := <-results:
			if res.err != nil {
				t.Fatalf("SyncLogIndex error: %v", res.err)
			}
			if res.sr.IndexedView != view {
				t.Fatalf("IndexedView = %p, want %p", res.sr.IndexedView, view)
			}
		case <-time.After(time.Second):
			t.Fatal("SyncLogIndex did not complete")
		}
	}
	if pending := pendingMatcherSyncRequests(f); len(pending) != 0 {
		t.Fatalf("pending sync requests = %d, want 0", len(pending))
	}
}

// TestMatcherSyncCancelQueuedKeepsReply checks that canceling one queued sync
// request still delivers the reply to the other queued request.
func TestMatcherSyncCancelQueuedKeepsReply(t *testing.T) {
	f, mb, view := newConcurrentSyncTestBackend()
	ctx, cancel := context.WithCancel(context.Background())
	canceledDone := make(chan error, 1)
	go func() {
		_, err := mb.SyncLogIndex(ctx)
		canceledDone <- err
	}()
	keptDone := make(chan matcherSyncResult, 1)
	go func() {
		sr, err := mb.SyncLogIndex(context.Background())
		keptDone <- matcherSyncResult{sr: sr, err: err}
	}()
	deadline := time.After(time.Second)
	for len(pendingMatcherSyncRequests(f)) != 2 {
		select {
		case <-deadline:
			t.Fatal("sync requests were not queued")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	cancel()
	select {
	case err := <-canceledDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled SyncLogIndex error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled SyncLogIndex did not return")
	}
	if pending := pendingMatcherSyncRequests(f); len(pending) != 1 {
		t.Fatalf("pending sync requests = %d, want 1", len(pending))
	}
	f.processSingleEvent(false)
	select {
	case res := <-keptDone:
		if res.err != nil {
			t.Fatalf("SyncLogIndex error: %v", res.err)
		}
		if res.sr.IndexedView != view {
			t.Fatalf("IndexedView = %p, want %p", res.sr.IndexedView, view)
		}
	case <-time.After(time.Second):
		t.Fatal("queued SyncLogIndex did not receive its reply")
	}
	if pending := pendingMatcherSyncRequests(f); len(pending) != 0 {
		t.Fatalf("pending sync requests = %d, want 0", len(pending))
	}
}

// TestMatcherCancelDropsQueuedSync checks that canceling a deferred sync
// request removes it from the queue while the sync gate stays closed.
func TestMatcherCancelDropsQueuedSync(t *testing.T) {
	f := &FilterMaps{
		closeCh:           make(chan struct{}),
		disabledCh:        make(chan struct{}),
		waitIdleCh:        make(chan chan bool),
		targetCh:          make(chan targetUpdate, 1),
		blockProcessingCh: make(chan bool, 1),
		matcherSyncCh:     make(chan *matcherSyncRequest),
	}
	mb := &FilterMapsMatcherBackend{f: f, closedCh: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	syncDone := make(chan error, 1)
	go func() {
		_, err := mb.SyncLogIndex(ctx)
		syncDone <- err
	}()
	<-f.matcherSyncCh
	if pending := pendingMatcherSyncRequests(f); len(pending) != 1 {
		t.Fatalf("pending sync requests = %d, want 1", len(pending))
	}
	cancel()
	select {
	case err := <-syncDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("SyncLogIndex error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("SyncLogIndex did not return after cancel")
	}
	if pending := pendingMatcherSyncRequests(f); len(pending) != 0 {
		t.Fatalf("canceled matcher request remained queued: %d pending", len(pending))
	}
}

// TestMatcherSyncIndexReturnsOnStop checks that Stop wakes a pending
// SyncLogIndex call without relying on context cancellation.
func TestMatcherSyncIndexReturnsOnStop(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(20, 1, 1, 1, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	ts.fm = nil
	fm.Stop()

	mb := fm.NewMatcherBackend()
	defer mb.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := mb.SyncLogIndex(ctx); err != nil {
		t.Fatalf("SyncLogIndex after Stop error: %v", err)
	}
}

// TestMatcherReceiptErrorPropagatesWhenBlockValid checks that a receipts lookup
// error for a candidate block that is still valid under the index state is
// returned rather than being treated as an unverified log.
func TestMatcherReceiptErrorPropagatesWhenBlockValid(t *testing.T) {
	ts, mb, _ := newMatcherTestSetup(t)
	defer ts.close()
	defer mb.Close()

	ctx := context.Background()
	lvIndex, err := mb.GetBlockLvPointer(ctx, 0)
	if err != nil {
		t.Fatalf("GetBlockLvPointer(0) error: %v", err)
	}
	ts.historyCutoff.Store(^uint64(0))
	if _, err := mb.GetLogByLvIndex(ctx, lvIndex); err == nil {
		t.Fatal("GetLogByLvIndex swallowed a receipts error for a still-valid block")
	}
}

// TestMatcherLogLookupDoesNotWaitForViewLock checks that an indexed log lookup
// resolves receipts from pinned ancestry without waiting on the chain-view
// lock.
func TestMatcherLogLookupDoesNotWaitForViewLock(t *testing.T) {
	ts, mb, _ := newMatcherTestSetup(t)
	defer ts.close()
	defer mb.Close()

	ctx := context.Background()
	lvIndex, err := mb.GetBlockLvPointer(ctx, 0)
	if err != nil {
		t.Fatalf("GetBlockLvPointer(0) error: %v", err)
	}
	view := ts.fm.indexedView
	view.lock.Lock()
	defer view.lock.Unlock()

	lookupCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := mb.GetLogByLvIndex(lookupCtx, lvIndex)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("GetLogByLvIndex returned %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("GetLogByLvIndex waited for the chain-view lock")
	}
}

// TestMatcherInvalidatedLookupNarrowsValidBlocks checks that an invalidated log
// candidate is reported as unverified and excludes the affected range from the
// matcher's valid blocks.
func TestMatcherInvalidatedLookupNarrowsValidBlocks(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(100, 2, 2, 2, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	fm.Stop()
	ts.fm = nil

	mb := fm.NewMatcherBackend()
	defer mb.Close()

	oldView := fm.indexedView
	const blockNumber = uint64(60)
	lvIndex, err := fm.getBlockLvPointer(blockNumber)
	if err != nil {
		t.Fatalf("block %d pointer missing: %v", blockNumber, err)
	}
	gotBlock, _, ok, err := fm.getLogBlock(lvIndex)
	if err != nil || !ok || gotBlock != blockNumber {
		t.Fatalf("getLogBlock(%d) = (%d, %v, %v), want block %d", lvIndex, gotBlock, ok, err, blockNumber)
	}
	boundaryNumber, boundaryHash, err := fm.getLastBlockOfMap(uint32(lvIndex >> fm.logValuesPerMap))
	if err != nil {
		t.Fatalf("getLastBlockOfMap error: %v", err)
	}
	shortView := NewChainView(ts.chain, blockNumber-1, ts.chain.GetCanonicalHash(blockNumber-1))
	if shortView == nil {
		t.Fatal("failed to create shortened view")
	}
	fm.indexLock.Lock()
	fm.indexedView = shortView
	fm.indexLock.Unlock()

	before := mb.validBlocks
	unverified, err := mb.logBlockUnverified(context.Background(), oldView, blockNumber, lvIndex, pinnedBoundary{number: boundaryNumber, hash: boundaryHash})
	if err != nil {
		t.Fatalf("logBlockUnverified error: %v", err)
	}
	if !unverified {
		t.Fatal("logBlockUnverified accepted a candidate removed by the rewind")
	}
	want := before.Intersection(common.NewRange(uint64(0), blockNumber))
	if mb.validBlocks != want {
		t.Fatalf("validBlocks = %v, want %v", mb.validBlocks, want)
	}
}

// TestMatcherRemovedBlockLookupNarrowsValidBlocks checks that a candidate block
// deleted from the chain is reported as unverified even when both views still
// resolve its hash.
func TestMatcherRemovedBlockLookupNarrowsValidBlocks(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(100, 2, 2, 2, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	fm.Stop()
	ts.fm = nil

	mb := fm.NewMatcherBackend()
	defer mb.Close()

	const blockNumber = uint64(60)
	lvIndex, err := fm.getBlockLvPointer(blockNumber)
	if err != nil {
		t.Fatalf("block %d pointer missing: %v", blockNumber, err)
	}
	if gotBlock, _, ok, err := fm.getLogBlock(lvIndex); err != nil || !ok || gotBlock != blockNumber {
		t.Fatalf("getLogBlock(%d) = (%d, %v, %v), want block %d", lvIndex, gotBlock, ok, err, blockNumber)
	}
	ts.chain.removeBlock(fm.indexedView.BlockId(blockNumber))

	before := mb.validBlocks
	log, err := mb.GetLogByLvIndex(context.Background(), lvIndex)
	if err != nil {
		t.Fatalf("GetLogByLvIndex returned error %v for a removed block", err)
	}
	if log != nil {
		t.Fatalf("GetLogByLvIndex returned log %v for a removed block", log)
	}
	want := before.Intersection(common.NewRange(uint64(0), blockNumber))
	if mb.validBlocks != want {
		t.Fatalf("validBlocks = %v, want %v", mb.validBlocks, want)
	}
}

// TestMatcherUnverifiedLookupDoesNotWaitForViewLock checks that revalidating a
// failed log candidate resolves pinned ancestry without waiting for the
// chain-view lock.
func TestMatcherUnverifiedLookupDoesNotWaitForViewLock(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(100, 2, 2, 2, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	fm.Stop()
	ts.fm = nil

	mb := fm.NewMatcherBackend()
	defer mb.Close()

	view := fm.indexedView
	const blockNumber = uint64(60)
	lvIndex, err := fm.getBlockLvPointer(blockNumber)
	if err != nil {
		t.Fatalf("block %d pointer missing: %v", blockNumber, err)
	}
	boundaryNumber, boundaryHash, err := fm.getLastBlockOfMap(uint32(lvIndex >> fm.logValuesPerMap))
	if err != nil {
		t.Fatalf("getLastBlockOfMap error: %v", err)
	}
	view.lock.Lock()
	defer view.lock.Unlock()

	before := mb.validBlocks
	done := make(chan error, 1)
	go func() {
		unverified, err := mb.logBlockUnverified(context.Background(), view, blockNumber, lvIndex, pinnedBoundary{number: boundaryNumber, hash: boundaryHash})
		if err != nil {
			done <- err
			return
		}
		if unverified {
			done <- errors.New("logBlockUnverified invalidated a valid candidate")
			return
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("logBlockUnverified: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("logBlockUnverified waited for the chain-view lock")
	}
	if mb.validBlocks != before {
		t.Fatalf("validBlocks = %v, want unchanged %v", mb.validBlocks, before)
	}
}

type rangeMatcherBackend struct {
	params       *Params
	pointers     map[uint64]uint64
	pointerCalls int
	rowCalls     int
	logCalls     int
}

func (b *rangeMatcherBackend) GetParams() *Params { return b.params }

func (b *rangeMatcherBackend) GetBlockLvPointer(_ context.Context, blockNumber uint64) (uint64, error) {
	b.pointerCalls++
	return b.pointers[blockNumber], nil
}

func (b *rangeMatcherBackend) GetFilterMapRows(context.Context, []uint32, uint32, bool) ([]FilterRow, error) {
	b.rowCalls++
	return nil, nil
}

func (b *rangeMatcherBackend) GetLogByLvIndex(context.Context, uint64) (*types.Log, error) {
	b.logCalls++
	return nil, nil
}

func (b *rangeMatcherBackend) SyncLogIndex(context.Context) (SyncRange, error) {
	return SyncRange{}, nil
}

func (b *rangeMatcherBackend) Close() {}

// TestMatcherEmptyAndInvertedRanges checks that equal or inverted pointer
// endpoints return no matches without map or log lookups, and that an inverted
// block range is rejected.
func TestMatcherEmptyAndInvertedRanges(t *testing.T) {
	params := DefaultParams
	if err := params.sanitize(); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		first    uint64
		last     uint64
		pointers map[uint64]uint64
	}{
		{
			name:     "equal zero pointers",
			first:    0,
			last:     5,
			pointers: map[uint64]uint64{0: 0, 6: 0},
		},
		{
			name:     "equal pointers",
			first:    2,
			last:     9,
			pointers: map[uint64]uint64{2: 7, 10: 7},
		},
		{
			name:     "inverted pointers",
			first:    2,
			last:     9,
			pointers: map[uint64]uint64{2: 12, 10: 5},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := &rangeMatcherBackend{params: &params, pointers: tt.pointers}
			logs, err := GetPotentialMatches(context.Background(), backend, tt.first, tt.last, []common.Address{{1}}, nil)
			if err != nil {
				t.Fatalf("GetPotentialMatches error: %v", err)
			}
			if len(logs) != 0 {
				t.Fatalf("GetPotentialMatches returned %d logs, want none", len(logs))
			}
			if backend.pointerCalls != 2 {
				t.Fatalf("GetBlockLvPointer calls = %d, want 2", backend.pointerCalls)
			}
			if backend.rowCalls != 0 || backend.logCalls != 0 {
				t.Fatalf("unexpected lookups: rows=%d logs=%d", backend.rowCalls, backend.logCalls)
			}
		})
	}
	backend := &rangeMatcherBackend{params: &params}
	if _, err := GetPotentialMatches(context.Background(), backend, 5, 4, nil, nil); err == nil {
		t.Fatal("GetPotentialMatches accepted an inverted block range")
	}
	if backend.pointerCalls != 0 {
		t.Fatalf("inverted block range made %d pointer calls, want 0", backend.pointerCalls)
	}
}

// pruningBackend serves an empty base row for one address and full base rows
// for other values so that parent sequence pruning can be observed.
type pruningBackend struct {
	params         *Params
	emptyRow       uint32
	extensionCalls int
}

func (b *pruningBackend) GetParams() *Params { return b.params }

func (b *pruningBackend) GetBlockLvPointer(context.Context, uint64) (uint64, error) {
	return 0, nil
}

func (b *pruningBackend) GetFilterMapRows(_ context.Context, mapIndices []uint32, rowIndex uint32, baseLayerOnly bool) ([]FilterRow, error) {
	rows := make([]FilterRow, len(mapIndices))
	if !baseLayerOnly {
		b.extensionCalls++
		return rows, nil
	}
	if rowIndex != b.emptyRow {
		for i := range rows {
			rows[i] = make(FilterRow, b.params.maxRowLength(0))
		}
	}
	return rows, nil
}

func (b *pruningBackend) GetLogByLvIndex(context.Context, uint64) (*types.Log, error) {
	return nil, nil
}

func (b *pruningBackend) SyncLogIndex(context.Context) (SyncRange, error) {
	return SyncRange{}, nil
}

func (b *pruningBackend) Close() {}

func TestMatchAnyYieldsForParentPruning(t *testing.T) {
	params := DefaultParams
	if err := params.sanitize(); err != nil {
		t.Fatal(err)
	}
	address := common.Address{1}
	backend := &pruningBackend{
		params:   &params,
		emptyRow: params.rowIndex(0, 0, addressValue(address)),
	}
	matcher := newMatchSequence(&params, []matcher{
		matchAny{&singleMatcher{backend: backend, value: addressValue(address)}},
		matchAny{
			&singleMatcher{backend: backend, value: topicValue(common.Hash{2})},
			&singleMatcher{backend: backend, value: topicValue(common.Hash{3})},
		},
	})
	instance := matcher.newInstance([]uint32{0})
	results, err := instance.getMatchesForLayer(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if backend.extensionCalls != 0 {
		t.Fatalf("extension rows were read %d times before parent pruning", backend.extensionCalls)
	}
	if len(results) != 1 || results[0].mapIndex != 0 || len(results[0].matches) != 0 {
		t.Fatalf("unexpected results: %+v", results)
	}
}

type staticMatcher struct {
	matches potentialMatches
	calls   int
}

func (m *staticMatcher) newInstance(mapIndices []uint32) matcherInstance {
	return &staticMatcherInstance{staticMatcher: m, mapIndices: slices.Clone(mapIndices)}
}

type staticMatcherInstance struct {
	*staticMatcher
	mapIndices []uint32
}

func (i *staticMatcherInstance) getMatchesForLayer(context.Context, uint32) ([]matcherResult, error) {
	i.calls++
	results := make([]matcherResult, 0, len(i.mapIndices))
	for _, mapIndex := range i.mapIndices {
		results = append(results, matcherResult{mapIndex: mapIndex, matches: i.matches})
	}
	i.mapIndices = nil
	return results, nil
}

func (i *staticMatcherInstance) dropIndices(dropIndices []uint32) {
	drop := make(map[uint32]struct{}, len(dropIndices))
	for _, mapIndex := range dropIndices {
		drop[mapIndex] = struct{}{}
	}
	j := 0
	for _, mapIndex := range i.mapIndices {
		if _, ok := drop[mapIndex]; !ok {
			i.mapIndices[j] = mapIndex
			j++
		}
	}
	i.mapIndices = i.mapIndices[:j]
}

func TestMatchAnyUnionSemantics(t *testing.T) {
	alts := matchAny{
		&staticMatcher{matches: potentialMatches{3, 7}},
		&staticMatcher{matches: potentialMatches{}},
		&staticMatcher{matches: potentialMatches{1, 7}},
		&staticMatcher{matches: potentialMatches{9}},
		&staticMatcher{matches: potentialMatches{}},
	}
	instance := alts.newInstance([]uint32{0, 1})
	var results []matcherResult
	for range alts {
		var err error
		results, err = instance.getMatchesForLayer(context.Background(), 0)
		if err != nil {
			t.Fatal(err)
		}
	}
	want := potentialMatches{1, 3, 7, 9}
	if len(results) != 2 {
		t.Fatalf("results = %d, want 2", len(results))
	}
	for _, result := range results {
		if result.matches == nil || !slices.Equal(result.matches, want) {
			t.Fatalf("map %d matches = %v, want %v", result.mapIndex, result.matches, want)
		}
	}
}

func TestMatchAnyAllEmptyIsNotWildcard(t *testing.T) {
	alts := matchAny{
		&staticMatcher{matches: potentialMatches{}},
		&staticMatcher{matches: potentialMatches{}},
	}
	instance := alts.newInstance([]uint32{0})
	var results []matcherResult
	for range alts {
		var err error
		results, err = instance.getMatchesForLayer(context.Background(), 0)
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(results) != 1 || results[0].matches == nil || len(results[0].matches) != 0 {
		t.Fatalf("unexpected results: %+v", results)
	}
}

func TestMatchAnyWildcardShortCircuits(t *testing.T) {
	first := &staticMatcher{matches: nil}
	second := &staticMatcher{matches: potentialMatches{1}}
	instance := matchAny{first, second}.newInstance([]uint32{0})
	results, err := instance.getMatchesForLayer(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].matches != nil {
		t.Fatalf("unexpected results: %+v", results)
	}
	if first.calls != 1 || second.calls != 0 {
		t.Fatalf("alternative calls = %d, %d, want 1, 0", first.calls, second.calls)
	}
}

func TestMatchAnyDropDuringAccumulation(t *testing.T) {
	instance := matchAny{
		&staticMatcher{matches: potentialMatches{1}},
		&staticMatcher{matches: potentialMatches{2}},
	}.newInstance([]uint32{0, 1})
	if _, err := instance.getMatchesForLayer(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	instance.dropIndices([]uint32{1})
	results, err := instance.getMatchesForLayer(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].mapIndex != 0 || !slices.Equal(results[0].matches, potentialMatches{1, 2}) {
		t.Fatalf("unexpected results: %+v", results)
	}
}

func TestMatchAnyUnionAllocationBound(t *testing.T) {
	const alternatives = 2000
	alts := make(matchAny, alternatives)
	for i := range alts {
		alts[i] = &staticMatcher{matches: potentialMatches{uint64(i)}}
	}
	instance := alts.newInstance([]uint32{0})

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	var results []matcherResult
	for range alternatives {
		var err error
		if results, err = instance.getMatchesForLayer(context.Background(), 0); err != nil {
			t.Fatal(err)
		}
	}
	runtime.ReadMemStats(&after)

	if len(results) != 1 || len(results[0].matches) != alternatives {
		t.Fatalf("unexpected results: %d", len(results))
	}
	// The union must not be copied per alternative: the quadratic version
	// allocates about alternatives*alternatives/2 slots here.
	if used := after.TotalAlloc - before.TotalAlloc; used > 4<<20 {
		t.Fatalf("union allocated %d bytes, want at most %d", used, 4<<20)
	}
}

func TestMatchAnyEmptyAlternativesRetainSingleSentinel(t *testing.T) {
	const alternatives = 1000
	alts := make(matchAny, alternatives)
	for i := range alts {
		alts[i] = &staticMatcher{matches: potentialMatches{}}
	}
	instance := alts.newInstance([]uint32{0, 1}).(*matchAnyInstance)
	for i := range alternatives {
		results, err := instance.getMatchesForLayer(context.Background(), 0)
		if err != nil {
			t.Fatal(err)
		}
		if i < alternatives-1 {
			for _, mapIndex := range []uint32{0, 1} {
				if got := len(instance.results[mapIndex]); got != 1 {
					t.Fatalf("map %d retained %d alternative results, want 1", mapIndex, got)
				}
			}
			continue
		}
		if len(results) != 2 {
			t.Fatalf("results = %d, want 2", len(results))
		}
		for _, result := range results {
			if result.matches == nil || len(result.matches) != 0 {
				t.Fatalf("map %d matches = %v, want non-nil empty", result.mapIndex, result.matches)
			}
		}
	}
}

func TestTrySyncLogIndex(t *testing.T) {
	viewA := &ChainView{headNumber: 1, headId: common.Hash{0x01}, hashes: []common.Hash{{0x01}}}
	viewB := &ChainView{headNumber: 2, headId: common.Hash{0x02}, hashes: []common.Hash{{0x02}, {0x01}}}
	newFixture := func(targetView *ChainView) (*FilterMapsMatcherBackend, func()) {
		f := &FilterMaps{
			closeCh:           make(chan struct{}),
			disabledCh:        make(chan struct{}),
			waitIdleCh:        make(chan chan bool),
			targetCh:          make(chan targetUpdate, 1),
			blockProcessingCh: make(chan bool, 1),
			matcherSyncCh:     make(chan *matcherSyncRequest),
			matchers:          make(map[*FilterMapsMatcherBackend]struct{}),
			indexedView:       viewA,
			targetView:        targetView,
			indexedRange: filterMapsRange{
				initialized: true,
				headIndexed: true,
				blocks:      common.NewRange(uint64(0), 2),
			},
		}
		mb := &FilterMapsMatcherBackend{f: f, closedCh: make(chan struct{})}
		mb.validBlocks = common.NewRange(uint64(0), 2)
		f.matchers[mb] = struct{}{}
		return mb, func() { close(f.closeCh) }
	}
	type syncResult struct {
		range_ SyncRange
		ready  bool
		err    error
	}
	trySync := func(mb *FilterMapsMatcherBackend, ctx context.Context) (SyncRange, bool, error) {
		t.Helper()
		res := make(chan syncResult, 1)
		go func() {
			sr, ready, err := mb.TrySyncLogIndex(ctx)
			res <- syncResult{range_: sr, ready: ready, err: err}
		}()
		select {
		case r := <-res:
			return r.range_, r.ready, r.err
		case <-time.After(2 * time.Second):
			t.Fatal("TrySyncLogIndex blocked")
			return SyncRange{}, false, nil
		}
	}

	// A target view that has moved ahead still returns the current consistent
	// snapshot instead of forcing a full unindexed fallback.
	mb, stop := newFixture(viewB)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	sr, ready, err := trySync(mb, ctx)
	if err != nil || !ready {
		cancel()
		stop()
		t.Fatalf("TrySyncLogIndex with lagging target = ready %v, err %v; want ready true, nil", ready, err)
	}
	if sr.IndexedView != viewA || sr.IndexedBlocks != common.NewRange(uint64(0), 2) || sr.ValidBlocks != common.NewRange(uint64(0), 2) {
		cancel()
		stop()
		t.Fatalf("unexpected lagging snapshot: %+v", sr)
	}
	cancel()
	stop()

	// A temporary range while new maps are being written still serves the
	// committed coverage instead of falling back for the whole search.
	mb, stop = newFixture(viewA)
	mb.f.hasTempRange = true
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	sr, ready, err = trySync(mb, ctx)
	if err != nil || !ready {
		cancel()
		stop()
		t.Fatalf("TrySyncLogIndex with temp range = ready %v, err %v; want ready true, nil", ready, err)
	}
	if sr.IndexedView != viewA || sr.IndexedBlocks != common.NewRange(uint64(0), 2) {
		cancel()
		stop()
		t.Fatalf("unexpected temp-range snapshot: %+v", sr)
	}
	cancel()
	stop()

	// While the index write lock is held, TrySyncLogIndex reports not ready
	// instead of blocking behind the rewrite.
	mb, stop = newFixture(viewA)
	defer stop()
	func() {
		mb.f.indexLock.Lock()
		defer mb.f.indexLock.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, ready, err := trySync(mb, ctx); err != nil || ready {
			t.Fatalf("TrySyncLogIndex under write lock = ready %v, err %v; want ready false, nil", ready, err)
		}
	}()

	// A busy matchersLock also makes TrySyncLogIndex fall back without waiting.
	func() {
		mb.f.matchersLock.Lock()
		defer mb.f.matchersLock.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, ready, err := trySync(mb, ctx); err != nil || ready {
			t.Fatalf("TrySyncLogIndex under matchersLock = ready %v, err %v; want ready false, nil", ready, err)
		}
	}()

	// Once the views agree and the locks are available, TrySyncLogIndex returns
	// the current snapshot without waiting for a chain view walk holding the
	// view mutex.
	func() {
		viewA.lock.Lock()
		defer viewA.lock.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		sr, ready, err := trySync(mb, ctx)
		if err != nil || !ready {
			t.Fatalf("TrySyncLogIndex after agreement = ready %v, err %v; want ready true, nil", ready, err)
		}
		if sr.IndexedView != viewA || sr.IndexedBlocks != common.NewRange(uint64(0), 2) || sr.ValidBlocks != common.NewRange(uint64(0), 2) {
			t.Fatalf("unexpected snapshot: %+v", sr)
		}
	}()
}

type cancelOnErrCallContext struct {
	context.Context
	calls    atomic.Int32
	cancelAt int32
}

func (c *cancelOnErrCallContext) Err() error {
	if c.calls.Add(1) >= c.cancelAt {
		return context.Canceled
	}
	return nil
}

// TestGetLogsByLvIndicesReleasesReadLockOnCancel checks that a cancelled batch
// log lookup stops resolving candidates under the index read lock and releases
// the lock.
func TestGetLogsByLvIndicesReleasesReadLockOnCancel(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(20, 2, 2, 2, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	mb := ts.fm.NewMatcherBackend()
	defer mb.Close()

	ctx := &cancelOnErrCallContext{Context: context.Background(), cancelAt: 3}
	if _, err := mb.GetLogsByLvIndices(ctx, []uint64{0, 1, 2}); !errors.Is(err, context.Canceled) {
		t.Fatalf("GetLogsByLvIndices error = %v, want %v", err, context.Canceled)
	}
	deadline := time.Now().Add(time.Second)
	for !ts.fm.indexLock.TryLock() {
		if time.Now().After(deadline) {
			t.Fatal("GetLogsByLvIndices kept the index read lock after cancellation")
		}
		time.Sleep(time.Millisecond)
	}
	ts.fm.indexLock.Unlock()
}

type hookContext struct {
	context.Context
	calls atomic.Int32
	hook  func(int32)
}

func (c *hookContext) Err() error {
	call := c.calls.Add(1)
	if c.hook != nil {
		c.hook(call)
	}
	return nil
}

func findBatchLogLvIndex(t *testing.T, fm *FilterMaps, blockNumber uint64) uint64 {
	t.Helper()
	startPtr, err := fm.getBlockLvPointer(blockNumber)
	if err != nil {
		t.Fatalf("block %d pointer missing: %v", blockNumber, err)
	}
	for i := startPtr; i < startPtr+200; i++ {
		log, err := fm.getLogByLvIndex(i)
		if err != nil {
			t.Fatalf("getLogByLvIndex(%d) error: %v", i, err)
		}
		if log != nil && log.BlockNumber == blockNumber {
			return i
		}
	}
	t.Fatalf("fixture has no log value index in block %d", blockNumber)
	return 0
}

func newBatchLogLookupFixture(t *testing.T) (*testSetup, *FilterMaps, *FilterMapsMatcherBackend, uint64) {
	t.Helper()
	ts := newTestSetup(t)
	ts.chain.addBlocks(2, 1, 4, 2, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	fm.Stop()
	ts.fm = nil

	lvIndex := findBatchLogLvIndex(t, fm, 1)
	return ts, fm, fm.NewMatcherBackend(), lvIndex
}

// advanceIndexedView appends a benign head block and replaces the indexed view
// with a new view for that head while preserving the indexed log maps.
func advanceIndexedView(t *testing.T, ts *testSetup, fm *FilterMaps) {
	t.Helper()
	ts.chain.addBlocks(1, 1, 4, 2, false)
	head := ts.chain.CurrentBlock()
	view := NewChainView(ts.chain, head.Number.Uint64(), head.Hash())
	fm.indexLock.Lock()
	fm.indexedView = view
	fm.indexLock.Unlock()
}

// TestGetLogsByLvIndicesBatchesCandidates checks that a batch lookup larger
// than one lock acquisition still scans each block's receipts once.
func TestGetLogsByLvIndicesBatchesCandidates(t *testing.T) {
	ts, _, mb, lvIndex := newBatchLogLookupFixture(t)
	defer ts.close()
	defer mb.Close()

	lvIndices := make([]uint64, 0, candidateBatchSize+1)
	for range cap(lvIndices) {
		lvIndices = append(lvIndices, lvIndex)
	}
	ctx := &hookContext{Context: context.Background()}
	var changed bool
	ctx.hook = func(call int32) {
		if call == int32(2+candidateBatchSize+1) {
			// Change the index state between batches; the resolved mapping is
			// unchanged and the indexed view is still the same.
			mb.f.indexedRange.headDelimiter++
			changed = true
		}
	}
	var scans atomic.Int64
	ts.chain.receiptsHook = func() { scans.Add(1) }
	logs, err := mb.GetLogsByLvIndices(ctx, lvIndices)
	if err != nil {
		t.Fatalf("GetLogsByLvIndices error: %v", err)
	}
	if !changed {
		t.Fatal("index change hook did not fire")
	}
	if len(logs) != len(lvIndices) {
		t.Fatalf("GetLogsByLvIndices returned %d logs, want %d", len(logs), len(lvIndices))
	}
	if got := scans.Load(); got != 1 {
		t.Fatalf("block receipts scanned %d times, want 1", got)
	}
}

// TestGetLogsByLvIndicesDropsActiveOnViewChange checks that a block spanning
// batches is read again through the new view instead of reusing receipts read
// through the previous view.
func TestGetLogsByLvIndicesDropsActiveOnViewChange(t *testing.T) {
	ts, fm, mb, lvIndex := newBatchLogLookupFixture(t)
	defer ts.close()
	defer mb.Close()

	lvIndices := make([]uint64, 0, candidateBatchSize+1)
	for range cap(lvIndices) {
		lvIndices = append(lvIndices, lvIndex)
	}
	var scans atomic.Int64
	ts.chain.receiptsHook = func() {
		if scans.Add(1) == 1 {
			advanceIndexedView(t, ts, fm)
		}
	}
	logs, err := mb.GetLogsByLvIndices(context.Background(), lvIndices)
	if err != nil {
		t.Fatalf("GetLogsByLvIndices error: %v", err)
	}
	if len(logs) != len(lvIndices) {
		t.Fatalf("GetLogsByLvIndices returned %d logs, want %d", len(logs), len(lvIndices))
	}
	if got := scans.Load(); got != 2 {
		t.Fatalf("block receipts scanned %d times, want 2", got)
	}
}

// TestGetLogsByLvIndicesToleratesHeadExtensionBetweenBatches checks that a
// benign head extension during a multi-batch lookup does not abort the lookup
// once more than one earlier batch has been scanned.
func TestGetLogsByLvIndicesToleratesHeadExtensionBetweenBatches(t *testing.T) {
	ts, fm, mb, lv1 := newBatchLogLookupFixture(t)
	defer ts.close()
	defer mb.Close()
	lv2 := findBatchLogLvIndex(t, fm, 2)

	lvIndices := make([]uint64, 0, 2*candidateBatchSize+1)
	for range candidateBatchSize {
		lvIndices = append(lvIndices, lv1)
	}
	for range candidateBatchSize + 1 {
		lvIndices = append(lvIndices, lv2)
	}
	var scans atomic.Int64
	ts.chain.receiptsHook = func() {
		if scans.Add(1) == 2 {
			advanceIndexedView(t, ts, fm)
		}
	}
	logs, err := mb.GetLogsByLvIndices(context.Background(), lvIndices)
	if err != nil {
		t.Fatalf("GetLogsByLvIndices error: %v", err)
	}
	if len(logs) != len(lvIndices) {
		t.Fatalf("GetLogsByLvIndices returned %d logs, want %d", len(logs), len(lvIndices))
	}
	if got := scans.Load(); got != 3 {
		t.Fatalf("block receipts scanned %d times, want 3", got)
	}
}

func newSparsePinnedLookupFixture(t *testing.T) (*testSetup, *FilterMapsMatcherBackend, uint64) {
	t.Helper()
	ts := newTestSetup(t)
	ts.params = testParams
	ts.params.logValuesPerMap = 12
	ts.params.deriveFields()
	ts.chain.addBlocks(1, 1, 4, 2, false)
	ts.chain.addBlocks(int(maxPinnedAncestryWalk)+10, 0, 0, 0, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()

	mb := ts.fm.NewMatcherBackend()
	ctx := context.Background()
	startPtr, err := mb.GetBlockLvPointer(ctx, 1)
	if err != nil {
		mb.Close()
		ts.close()
		t.Fatalf("GetBlockLvPointer(1) error: %v", err)
	}
	for i := startPtr; i < startPtr+100; i++ {
		log, err := mb.GetLogByLvIndex(ctx, i)
		if err != nil {
			mb.Close()
			ts.close()
			t.Fatalf("GetLogByLvIndex(%d) error: %v", i, err)
		}
		if log != nil && log.BlockNumber == 1 {
			return ts, mb, i
		}
	}
	mb.Close()
	ts.close()
	t.Fatal("fixture has no log value index in block 1")
	return nil, nil, 0
}

// TestMatcherPinnedCanonicalSparseMap checks that a canonical sparse map
// resolves pinned logs through the canonical mapping without hitting the
// parent-header walk limit.
func TestMatcherPinnedCanonicalSparseMap(t *testing.T) {
	ts, mb, lvIndex := newSparsePinnedLookupFixture(t)
	defer ts.close()
	defer mb.Close()

	ctx := context.Background()
	logs, err := mb.GetLogsByLvIndices(ctx, []uint64{lvIndex})
	if err != nil {
		t.Fatalf("GetLogsByLvIndices error: %v", err)
	}
	if len(logs) != 1 || logs[0].BlockNumber != 1 {
		t.Fatalf("GetLogsByLvIndices returned %v, want one block 1 log", logs)
	}
	log, err := mb.GetLogByLvIndex(ctx, lvIndex)
	if err != nil || log == nil || log.BlockNumber != 1 {
		t.Fatalf("GetLogByLvIndex = (%v, %v), want one block 1 log", log, err)
	}
}

// TestMatcherPinnedWalkBudget checks that batch and single log lookups fail
// when resolving a candidate below a non-canonical sparse map boundary would
// walk too many parent headers.
func TestMatcherPinnedWalkBudget(t *testing.T) {
	ts, mb, lvIndex := newSparsePinnedLookupFixture(t)
	defer ts.close()
	defer mb.Close()

	boundaryNumber, _, err := ts.fm.getLastBlockOfMap(0)
	if err != nil {
		t.Fatalf("getLastBlockOfMap(0) error: %v", err)
	}
	if boundaryNumber <= 1+maxPinnedAncestryWalk {
		t.Fatalf("fixture map boundary %d is not sparse enough", boundaryNumber)
	}
	ts.chain.lock.Lock()
	ts.chain.canonical[boundaryNumber] = common.HexToHash("0xdead")
	ts.chain.lock.Unlock()

	ctx := context.Background()
	if _, err := mb.GetLogsByLvIndices(ctx, []uint64{lvIndex}); !errors.Is(err, errPinnedAncestryWalkLimit) {
		t.Fatalf("GetLogsByLvIndices error = %v, want %v", err, errPinnedAncestryWalkLimit)
	}
	if _, err := mb.GetLogByLvIndex(ctx, lvIndex); !errors.Is(err, errPinnedAncestryWalkLimit) {
		t.Fatalf("GetLogByLvIndex error = %v, want %v", err, errPinnedAncestryWalkLimit)
	}
}

type epochBatchCounterBackend struct {
	*FilterMapsMatcherBackend
	batches atomic.Int32
}

func (b *epochBatchCounterBackend) GetLogsByLvIndices(ctx context.Context, lvIndices []uint64) ([]*types.Log, error) {
	b.batches.Add(1)
	return b.FilterMapsMatcherBackend.GetLogsByLvIndices(ctx, lvIndices)
}

func (b *epochBatchCounterBackend) getLogsByLvIndices(ctx context.Context, lvIndices []uint64, cursor *batchLogCursor) ([]*types.Log, *batchLogCursor, error) {
	b.batches.Add(1)
	return b.FilterMapsMatcherBackend.getLogsByLvIndices(ctx, lvIndices, cursor)
}

// TestMatcherResolvesEpochLogsIncrementally checks that epoch matches are
// resolved and appended in epoch order instead of one combined lookup.
func TestMatcherResolvesEpochLogsIncrementally(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(100, 1, 4, 2, false)
	addr := common.Address{0x42}
	ts.chain.lock.Lock()
	for _, blockReceipts := range ts.chain.receipts {
		for _, receipt := range blockReceipts {
			for _, log := range receipt.Logs {
				log.Address = addr
			}
		}
	}
	ts.chain.lock.Unlock()
	ts.setHistory(0, false)
	ts.fm.WaitIdle()

	mb := &epochBatchCounterBackend{FilterMapsMatcherBackend: ts.fm.NewMatcherBackend()}
	defer mb.Close()
	logs, err := GetPotentialMatches(context.Background(), mb, 1, 100, []common.Address{addr}, nil)
	if err != nil {
		t.Fatalf("GetPotentialMatches error: %v", err)
	}
	if got := mb.batches.Load(); got < 2 {
		t.Fatalf("GetLogsByLvIndices called %d times, want at least 2 epoch lookups", got)
	}
	if len(logs) != 400 {
		t.Fatalf("GetPotentialMatches returned %d logs, want 400", len(logs))
	}
	counts := make(map[uint64]int)
	for _, log := range logs {
		counts[log.BlockNumber]++
	}
	for block := uint64(1); block <= 100; block++ {
		if counts[block] != 4 {
			t.Fatalf("block %d returned %d logs, want 4", block, counts[block])
		}
	}
}

type cancelMatcher struct {
	matches []potentialMatches
}

func (m cancelMatcher) newInstance([]uint32) matcherInstance {
	return &cancelMatcherInstance{matches: m.matches}
}

type cancelMatcherInstance struct {
	matches  []potentialMatches
	returned bool
}

func (m *cancelMatcherInstance) getMatchesForLayer(ctx context.Context, layer uint32) ([]matcherResult, error) {
	if m.returned {
		return nil, nil
	}
	m.returned = true
	results := make([]matcherResult, len(m.matches))
	for i, matches := range m.matches {
		results[i] = matcherResult{mapIndex: uint32(i), matches: matches}
	}
	return results, nil
}

func (m *cancelMatcherInstance) dropIndices([]uint32) {}

// TestMatcherEpochResolveHonorsCancellation checks that resolving epoch
// matches stops when the request context is canceled, including when every
// candidate is outside the requested index range.
func TestMatcherEpochResolveHonorsCancellation(t *testing.T) {
	params := testParams
	params.deriveFields()
	inRange := make(potentialMatches, 1024)
	for i := range inRange {
		inRange[i] = uint64(i)
	}
	for _, tt := range []struct {
		name                  string
		matches               potentialMatches
		firstIndex, lastIndex uint64
	}{
		{"in range", inRange, 0, 1 << 20},
		{"out of range", potentialMatches{2, 3}, 0, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			env := &matcherEnv{
				ctx:        ctx,
				params:     &params,
				firstIndex: tt.firstIndex,
				lastIndex:  tt.lastIndex,
			}
			if _, err := env.getLogsFromMatches([]potentialMatches{tt.matches}); !errors.Is(err, context.Canceled) {
				t.Fatalf("getLogsFromMatches error = %v, want %v", err, context.Canceled)
			}
		})
	}
}

func TestMatcherProcessMapRangeReturnsPerMapMatches(t *testing.T) {
	params := testParams
	params.deriveFields()
	m1 := potentialMatches{1, 2}
	m2 := potentialMatches{3}
	env := &matcherEnv{
		ctx:        context.Background(),
		params:     &params,
		matcher:    cancelMatcher{matches: []potentialMatches{m1, m2}},
		firstMap:   0,
		lastMap:    1,
		firstIndex: 0,
		lastIndex:  1 << 20,
	}
	fm, lm, err := env.epochMapRange(0)
	if err != nil {
		t.Fatalf("epochMapRange error: %v", err)
	}
	if fm != 0 || lm != 1 {
		t.Fatalf("epochMapRange = (%d, %d), want (0, 1)", fm, lm)
	}
	got, err := env.processMapRange(fm, lm)
	if err != nil {
		t.Fatalf("processMapRange error: %v", err)
	}
	if len(got) != 2 || !slices.Equal(got[0], m1) || !slices.Equal(got[1], m2) {
		t.Fatalf("processMapRange returned %v, want %v", got, []potentialMatches{m1, m2})
	}
}

func TestMatcherProcessMapRangeMatchAll(t *testing.T) {
	params := testParams
	params.deriveFields()
	m1 := potentialMatches{1, 2}
	env := &matcherEnv{
		ctx:        context.Background(),
		params:     &params,
		matcher:    cancelMatcher{matches: []potentialMatches{m1, nil}},
		firstMap:   0,
		lastMap:    1,
		firstIndex: 0,
		lastIndex:  1 << 20,
	}
	fm, lm, err := env.epochMapRange(0)
	if err != nil {
		t.Fatalf("epochMapRange error: %v", err)
	}
	if _, err := env.processMapRange(fm, lm); !errors.Is(err, ErrMatchAll) {
		t.Fatalf("processMapRange error = %v, want %v", err, ErrMatchAll)
	}
}

type batchRecordingBackend struct {
	MatcherBackend
	batches [][]uint64
}

func (b *batchRecordingBackend) GetLogsByLvIndices(_ context.Context, lvIndices []uint64) ([]*types.Log, error) {
	b.batches = append(b.batches, slices.Clone(lvIndices))
	logs := make([]*types.Log, len(lvIndices))
	for i, lvIndex := range lvIndices {
		logs[i] = &types.Log{BlockNumber: lvIndex}
	}
	return logs, nil
}

// TestMatcherResolvesEpochLogsInBoundedBatches checks that per-map matches are
// fed to a batched backend in bounded batches without losing order.
func TestMatcherResolvesEpochLogsInBoundedBatches(t *testing.T) {
	params := testParams
	params.deriveFields()
	total := 2*candidateBatchSize + 3
	big := make(potentialMatches, total)
	for i := range big {
		big[i] = uint64(i)
	}
	backend := new(batchRecordingBackend)
	env := &matcherEnv{
		ctx:        context.Background(),
		backend:    backend,
		params:     &params,
		firstIndex: 0,
		lastIndex:  uint64(total - 1),
	}
	logs, err := env.getLogsFromMatches([]potentialMatches{big[:100], big[100:]})
	if err != nil {
		t.Fatalf("getLogsFromMatches error: %v", err)
	}
	if len(logs) != total {
		t.Fatalf("getLogsFromMatches returned %d logs, want %d", len(logs), total)
	}
	for i, log := range logs {
		if log.BlockNumber != uint64(i) {
			t.Fatalf("log %d has block %d, want %d", i, log.BlockNumber, i)
		}
	}
	wantBatches := []int{candidateBatchSize, candidateBatchSize, 3}
	if len(backend.batches) != len(wantBatches) {
		t.Fatalf("batched backend called %d times, want %d", len(backend.batches), len(wantBatches))
	}
	for i, batch := range backend.batches {
		if len(batch) != wantBatches[i] || len(batch) > candidateBatchSize {
			t.Fatalf("batch %d has %d candidates, want %d", i, len(batch), wantBatches[i])
		}
	}
}

type groupRecordingMatcher struct {
	mu     sync.Mutex
	groups [][]uint32
}

func (m *groupRecordingMatcher) newInstance(mapIndices []uint32) matcherInstance {
	m.mu.Lock()
	m.groups = append(m.groups, slices.Clone(mapIndices))
	m.mu.Unlock()
	return &groupRecordingInstance{mapIndices: mapIndices}
}

type groupRecordingInstance struct {
	mapIndices []uint32
	returned   bool
}

func (m *groupRecordingInstance) getMatchesForLayer(context.Context, uint32) ([]matcherResult, error) {
	if m.returned {
		return nil, nil
	}
	m.returned = true
	results := make([]matcherResult, len(m.mapIndices))
	for i, mapIndex := range m.mapIndices {
		results[i] = matcherResult{mapIndex: mapIndex, matches: potentialMatches{uint64(mapIndex)}}
	}
	return results, nil
}

func (m *groupRecordingInstance) dropIndices([]uint32) {}

func TestMatcherProcessBoundsMapGroups(t *testing.T) {
	params := testParams
	params.logMapsPerEpoch = 7
	params.deriveFields()
	rec := new(groupRecordingMatcher)
	env := &matcherEnv{
		ctx:        context.Background(),
		backend:    new(batchRecordingBackend),
		params:     &params,
		matcher:    rec,
		firstMap:   0,
		lastMap:    2*params.mapsPerEpoch + 5,
		firstIndex: 0,
		lastIndex:  1 << 30,
	}
	logs, err := env.process()
	if err != nil {
		t.Fatalf("process error: %v", err)
	}
	rec.mu.Lock()
	groups := slices.Clone(rec.groups)
	rec.mu.Unlock()
	slices.SortFunc(groups, func(a, b []uint32) int {
		if a[0] < b[0] {
			return -1
		}
		if a[0] > b[0] {
			return 1
		}
		return 0
	})
	if len(groups) != 5 {
		t.Fatalf("matcher created %d instances, want 5 map groups", len(groups))
	}
	next := uint32(0)
	for i, group := range groups {
		if len(group) == 0 || len(group) > maxMapsPerTask {
			t.Fatalf("group %d has %d maps, want 1..%d", i, len(group), maxMapsPerTask)
		}
		if group[0] != next {
			t.Fatalf("group %d starts at map %d, want %d", i, group[0], next)
		}
		for j := 1; j < len(group); j++ {
			if group[j] != group[j-1]+1 {
				t.Fatalf("group %d is not contiguous: %v", i, group)
			}
		}
		if group[0]>>params.logMapsPerEpoch != group[len(group)-1]>>params.logMapsPerEpoch {
			t.Fatalf("group %d spans epochs: %v", i, group)
		}
		next = group[len(group)-1] + 1
	}
	if next != env.lastMap+1 {
		t.Fatalf("groups covered up to map %d, want %d", next-1, env.lastMap)
	}
	for i := 1; i < len(logs); i++ {
		if logs[i].BlockNumber <= logs[i-1].BlockNumber {
			t.Fatalf("log %d has block %d after %d, want ascending order", i, logs[i].BlockNumber, logs[i-1].BlockNumber)
		}
	}
}

type failingBatchBackend struct {
	MatcherBackend
	err error
}

func (b *failingBatchBackend) GetLogsByLvIndices(context.Context, []uint64) ([]*types.Log, error) {
	return nil, b.err
}

type blockingEpochMatcher struct {
	blocked      chan struct{}
	canceled     chan struct{}
	blockedOnce  sync.Once
	canceledOnce sync.Once
}

func (m *blockingEpochMatcher) newInstance(mapIndices []uint32) matcherInstance {
	return &blockingEpochMatcherInstance{matcher: m, mapIndices: mapIndices}
}

type blockingEpochMatcherInstance struct {
	matcher    *blockingEpochMatcher
	mapIndices []uint32
	returned   bool
}

func (m *blockingEpochMatcherInstance) getMatchesForLayer(ctx context.Context, layer uint32) ([]matcherResult, error) {
	if m.returned {
		return nil, nil
	}
	m.returned = true
	for _, mapIndex := range m.mapIndices {
		if mapIndex >= 16 {
			m.matcher.blockedOnce.Do(func() { close(m.matcher.blocked) })
			<-ctx.Done()
			m.matcher.canceledOnce.Do(func() { close(m.matcher.canceled) })
			return nil, ctx.Err()
		}
	}
	<-m.matcher.blocked
	results := make([]matcherResult, len(m.mapIndices))
	for i, mapIndex := range m.mapIndices {
		results[i] = matcherResult{mapIndex: mapIndex, matches: potentialMatches{0}}
	}
	return results, nil
}

func (m *blockingEpochMatcherInstance) dropIndices([]uint32) {}

// TestMatcherCancelsWorkersBeforeJoinOnLookupError checks that prefetched epoch
// workers are canceled before process waits for them after a lookup failure.
func TestMatcherCancelsWorkersBeforeJoinOnLookupError(t *testing.T) {
	params := testParams
	params.deriveFields()
	lookupErr := errors.New("batch lookup failed")
	blocking := &blockingEpochMatcher{
		blocked:  make(chan struct{}),
		canceled: make(chan struct{}),
	}
	env := &matcherEnv{
		ctx:        context.Background(),
		backend:    &failingBatchBackend{err: lookupErr},
		params:     &params,
		matcher:    blocking,
		firstMap:   0,
		lastMap:    16,
		firstIndex: 0,
		lastIndex:  1 << 20,
	}
	done := make(chan error, 1)
	go func() {
		_, err := env.process()
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, lookupErr) {
			t.Fatalf("process error = %v, want %v", err, lookupErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("process waited for a prefetched worker instead of canceling it")
	}
	select {
	case <-blocking.canceled:
	default:
		t.Fatal("prefetched worker did not observe cancellation")
	}
}

// TestMatcherReadsFailFastWhenIndexLockBusy checks that matcher lookups report
// the index as unavailable immediately while the indexer holds the write lock.
func TestMatcherReadsFailFastWhenIndexLockBusy(t *testing.T) {
	ts, mb, _ := newMatcherTestSetup(t)
	defer ts.close()
	defer mb.Close()

	ts.fm.indexLock.Lock()
	defer ts.fm.indexLock.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	if _, err := mb.GetBlockLvPointer(ctx, 0); !errors.Is(err, errIndexUnavailable) {
		t.Fatalf("GetBlockLvPointer error = %v, want %v", err, errIndexUnavailable)
	}
	if _, err := mb.GetLogByLvIndex(ctx, 0); !errors.Is(err, errIndexUnavailable) {
		t.Fatalf("GetLogByLvIndex error = %v, want %v", err, errIndexUnavailable)
	}
	if _, err := mb.GetLogsByLvIndices(ctx, []uint64{0}); !errors.Is(err, errIndexUnavailable) {
		t.Fatalf("GetLogsByLvIndices error = %v, want %v", err, errIndexUnavailable)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("matcher reads waited %v for the busy index lock", elapsed)
	}
}

type cancelAfterFirstCheckContext struct {
	context.Context
	checks int
}

func (c *cancelAfterFirstCheckContext) Err() error {
	c.checks++
	if c.checks > 1 {
		return context.Canceled
	}
	return nil
}

func TestBlockLogLookupChecksContextWhileSkippingReceipts(t *testing.T) {
	l := &blockLogLookup{
		receipts:     types.Receipts{new(types.Receipt), new(types.Receipt), new(types.Receipt)},
		valuesPerMap: 4096,
	}
	log, err := l.lookup(&cancelAfterFirstCheckContext{Context: context.Background()}, 0)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("lookup error = %v, want %v", err, context.Canceled)
	}
	if log != nil {
		t.Fatalf("lookup returned log %v after cancellation", log)
	}
}
