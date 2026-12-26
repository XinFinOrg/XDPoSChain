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

// TestMatcherCancelWhileWaitingForIndexLock checks that log lookups waiting for
// the indexer to release the index lock do not proceed once the lock is
// released if the search has been cancelled in the meantime.
func TestMatcherCancelWhileWaitingForIndexLock(t *testing.T) {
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
	cancel()
	if err := waitSearch(t, errCh); !errors.Is(err, context.Canceled) {
		t.Fatalf("Cancelled search returned error %v, want %v", err, context.Canceled)
	}
	release()
	if logs := backend.servedLogs.Load(); logs != 0 {
		t.Fatalf("Cancelled search looked up %d logs after the index lock was released", logs)
	}
}

func TestMatcherCancelWhileWaitingForBlockPointer(t *testing.T) {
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
	cancel()
	if err := waitSearch(t, errCh); !errors.Is(err, context.Canceled) {
		t.Fatalf("Cancelled search returned error %v, want %v", err, context.Canceled)
	}
	release()
	if rows, logs := backend.servedRows.Load(), backend.servedLogs.Load(); rows != 0 || logs != 0 {
		t.Fatalf("Cancelled search served rows=%d logs=%d after the index lock was released", rows, logs)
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
	view := &ChainView{headNumber: 1, hashes: []common.Hash{{0x01}}}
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
	view := &ChainView{headNumber: 1, hashes: []common.Hash{{0x01}}}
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
	shortView := NewChainView(ts.chain, blockNumber-1, ts.chain.GetCanonicalHash(blockNumber-1))
	if shortView == nil {
		t.Fatal("failed to create shortened view")
	}
	fm.indexLock.Lock()
	fm.indexedView = shortView
	fm.indexLock.Unlock()

	before := mb.validBlocks
	unverified, err := mb.logBlockUnverified(context.Background(), oldView, blockNumber, lvIndex)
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
	viewA := &ChainView{headNumber: 1, hashes: []common.Hash{{0x01}}}
	viewB := &ChainView{headNumber: 1, hashes: []common.Hash{{0x02}}}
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
		f.targetViewSnapshot.Store(targetView)
		mb := &FilterMapsMatcherBackend{f: f, closedCh: make(chan struct{})}
		mb.validBlocks = common.NewRange(uint64(0), 2)
		f.matchers[mb] = struct{}{}
		return mb, func() { close(f.closeCh) }
	}

	// A view mismatch means no consistent snapshot is ready; the request must
	// return without waiting for the indexer to catch up.
	mb, stop := newFixture(viewB)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	if _, ready, err := mb.TrySyncLogIndex(ctx); err != nil || ready {
		cancel()
		stop()
		t.Fatalf("TrySyncLogIndex before agreement = ready %v, err %v; want ready false, nil", ready, err)
	}
	cancel()
	stop()

	// While the index write lock is held, TrySyncLogIndex reports not ready
	// instead of blocking behind the rewrite.
	mb, stop = newFixture(viewA)
	defer stop()
	mb.f.indexLock.Lock()
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	if _, ready, err := mb.TrySyncLogIndex(ctx); err != nil || ready {
		mb.f.indexLock.Unlock()
		cancel()
		t.Fatalf("TrySyncLogIndex under write lock = ready %v, err %v; want ready false, nil", ready, err)
	}
	mb.f.indexLock.Unlock()
	cancel()

	// Once the views agree and the lock is available, TrySyncLogIndex returns
	// the current snapshot.
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	sr, ready, err := mb.TrySyncLogIndex(ctx)
	if err != nil || !ready {
		t.Fatalf("TrySyncLogIndex after agreement = ready %v, err %v; want ready true, nil", ready, err)
	}
	if sr.IndexedView != viewA || sr.IndexedBlocks != common.NewRange(uint64(0), 2) || sr.ValidBlocks != common.NewRange(uint64(0), 2) {
		t.Fatalf("unexpected snapshot: %+v", sr)
	}
}
