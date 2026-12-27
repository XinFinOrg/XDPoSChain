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
	"bytes"
	"context"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

var testParams = Params{
	logMapHeight:       2,
	logMapWidth:        24,
	logMapsPerEpoch:    4,
	logValuesPerMap:    4,
	baseRowGroupSize:   4,
	baseRowLengthRatio: 2,
	logLayerDiff:       2,
}

func TestNewFilterMapsDisabledSkipsSavedRange(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	rawdb.WriteFilterMapsRange(db, rawdb.FilterMapsRange{
		Version:         databaseVersion,
		HeadIndexed:     true,
		HeadDelimiter:   100,
		BlocksAfterLast: 101,
		MapsAfterLast:   2,
	})
	rawdb.WriteFilterMapLastBlock(db, 0, 100, common.HexToHash("0x100"))

	view := &ChainView{headNumber: 101}
	f, err := NewFilterMaps(db, view, 0, 0, testParams, Config{Disabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if f.indexedRange.hasIndexedBlocks() {
		t.Fatal("disabled indexer loaded the saved index range")
	}
	if _, initialized, err := rawdb.ReadFilterMapsRange(db); err != nil || !initialized {
		t.Fatalf("saved range changed before background cleanup: initialized=%v err=%v", initialized, err)
	}
	f.Start()
	f.Stop()
	if _, initialized, err := rawdb.ReadFilterMapsRange(db); err != nil || initialized {
		t.Fatalf("saved range not cleaned up after Start/Stop: initialized=%v err=%v", initialized, err)
	}
}

func TestFilterMapsResumesAfterEnabledRestart(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(100, 2, 1, 1, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	before := ts.fm.indexedRange
	if !before.hasIndexedBlocks() || !before.headIndexed {
		t.Fatalf("initial indexing did not finish: %+v", before)
	}
	ts.fm.Stop()
	dbHash := ts.fmDbHash()
	ts.fm = nil

	head := ts.chain.CurrentBlock()
	view := NewChainView(ts.chain, head.Number.Uint64(), head.Hash())
	fm, err := NewFilterMaps(ts.db, view, 0, 0, ts.params, Config{})
	if err != nil {
		t.Fatal(err)
	}
	ts.fm = fm
	if fm.indexedRange != before {
		t.Fatalf("enabled restart did not load the saved range: got %+v, want %+v", fm.indexedRange, before)
	}
	fm.Start()
	fm.WaitIdle()
	if got := ts.fmDbHash(); got != dbHash {
		t.Fatal("enabled restart rebuilt or modified the saved index")
	}
}

// TestNewMatcherBackendWithContextHonorsCancel checks that a query waiting for
// the index lock can stop when its context expires.
func TestNewMatcherBackendWithContextHonorsCancel(t *testing.T) {
	f := &FilterMaps{matchers: make(map[*FilterMapsMatcherBackend]struct{})}
	f.indexLock.Lock()
	defer f.indexLock.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	errc := make(chan error, 1)
	go func() {
		_, err := f.NewMatcherBackendWithContext(ctx)
		errc <- err
	}()
	select {
	case err := <-errc:
		if err != context.DeadlineExceeded {
			t.Fatalf("NewMatcherBackendWithContext error = %v, want %v", err, context.DeadlineExceeded)
		}
	case <-time.After(time.Second):
		t.Fatal("NewMatcherBackendWithContext did not return after context expiry")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("matcher registration waited %v after context expiry", elapsed)
	}
}

// TestSyncLogIndexAtGenesisAfterResetRestart checks that a query can proceed
// unindexed after a saved index is reset by a rewind to genesis and restart.
func TestSyncLogIndexAtGenesisAfterResetRestart(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(10, 1, 1, 1, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	ts.fm.Stop()
	ts.fm = nil

	ts.chain.setHead(0)
	head := ts.chain.CurrentBlock()
	view := NewChainView(ts.chain, head.Number.Uint64(), head.Hash())
	fm, err := NewFilterMaps(ts.db, view, 0, 0, ts.params, Config{})
	if err != nil {
		t.Fatal(err)
	}
	ts.fm = fm
	if fm.indexedRange.initialized || fm.indexedView != nil {
		t.Fatalf("saved index survived genesis rewind: initialized=%v view=%v", fm.indexedRange.initialized, fm.indexedView)
	}
	fm.Start()

	mb := fm.NewMatcherBackend()
	defer mb.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	syncRange, err := mb.SyncLogIndex(ctx)
	if err != nil {
		t.Fatalf("SyncLogIndex at genesis failed: %v", err)
	}
	if !syncRange.IndexedBlocks.IsEmpty() || syncRange.IndexedView != nil {
		t.Fatalf("uninitialized genesis reported indexed coverage: %+v", syncRange)
	}
}

// TestWaitIdleReplyDuringTailMaintenance checks that WaitIdle does not report
// idle while tail unindexing or indexing is running.
func TestWaitIdleReplyDuringTailMaintenance(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(10, 1, 1, 1, false)
	head := ts.chain.CurrentBlock().Number.Uint64()
	view := NewChainView(ts.chain, head, ts.chain.GetCanonicalHash(head))
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	f := &FilterMaps{
		closeCh:     make(chan struct{}),
		waitIdleCh:  make(chan chan bool),
		targetView:  view,
		indexedView: view,
		indexedRange: filterMapsRange{
			initialized: true,
			headIndexed: true,
			blocks:      common.NewRange(uint64(0), head+1),
		},
		tailMaintenance: true,
	}
	reply := make(chan bool, 1)
	go func() { f.waitIdleCh <- reply }()
	f.processSingleEvent(true)
	if <-reply {
		t.Fatal("WaitIdle reported idle during tail maintenance")
	}

	f.tailMaintenance = false
	go func() { f.waitIdleCh <- reply }()
	f.processSingleEvent(true)
	if !<-reply {
		t.Fatal("WaitIdle did not report idle after tail maintenance")
	}
}

// TestWaitIdleDrainsPendingBlockProcessing checks that a WaitIdle request
// drains a pending block-processing update before reporting idle.
func TestWaitIdleDrainsPendingBlockProcessing(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(10, 1, 1, 1, false)
	head := ts.chain.CurrentBlock().Number.Uint64()
	view := NewChainView(ts.chain, head, ts.chain.GetCanonicalHash(head))
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	f := &FilterMaps{
		blockProcessingCh: make(chan bool, 1),
		targetView:        view,
		indexedView:       view,
		indexedRange: filterMapsRange{
			initialized: true,
			headIndexed: true,
			blocks:      common.NewRange(uint64(0), head+1),
		},
	}
	f.blockProcessingCh <- true
	if f.waitIdleReply() {
		t.Fatal("WaitIdle reported idle with a pending block-processing update")
	}
	if !f.blockProcessing {
		t.Fatal("pending block-processing update was not applied")
	}
}

// TestWaitIdleReturnsOnStop checks that WaitIdle does not stay blocked after
// the indexer shuts down while tail maintenance is still pending.
func TestWaitIdleReturnsOnStop(t *testing.T) {
	f := &FilterMaps{
		closeCh:    make(chan struct{}),
		disabledCh: make(chan struct{}),
		waitIdleCh: make(chan chan bool),
	}
	go func() {
		ch := <-f.waitIdleCh
		ch <- false
		close(f.closeCh)
	}()
	done := make(chan struct{})
	go func() {
		f.WaitIdle()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("WaitIdle remained blocked after Stop")
	}
}

// TestSyncLogIndexWaitsForTargetAgreement checks that deferred sync requests
// are not answered with the old indexed view while the target view differs.
func TestSyncLogIndexWaitsForTargetAgreement(t *testing.T) {
	oldView := &ChainView{headNumber: 1, hashes: []common.Hash{{0x01}}}
	newView := &ChainView{headNumber: 1, hashes: []common.Hash{{0x02}}}
	f := &FilterMaps{
		closeCh:           make(chan struct{}),
		disabledCh:        make(chan struct{}),
		waitIdleCh:        make(chan chan bool),
		targetCh:          make(chan targetUpdate, 1),
		blockProcessingCh: make(chan bool, 1),
		matcherSyncCh:     make(chan *matcherSyncRequest),
		matchers:          make(map[*FilterMapsMatcherBackend]struct{}),
		indexedView:       oldView,
		targetView:        newView,
		indexedRange: filterMapsRange{
			initialized: true,
			headIndexed: true,
			blocks:      common.NewRange(uint64(0), 2),
		},
	}
	mb := &FilterMapsMatcherBackend{f: f, closedCh: make(chan struct{})}
	f.matchers[mb] = struct{}{}
	replyCh := make(chan SyncRange, 1)
	req := &matcherSyncRequest{fm: mb, ctx: context.Background(), replyCh: replyCh}
	f.addMatcherSyncRequest(req)

	f.processSingleEvent(false)
	select {
	case sr := <-replyCh:
		t.Fatalf("SyncLogIndex answered before view agreement: %+v", sr)
	default:
	}
	if pending := pendingMatcherSyncRequests(f); len(pending) != 1 {
		t.Fatalf("pending sync requests = %d, want 1", len(pending))
	}

	f.targetView = oldView
	f.processSingleEvent(false)
	select {
	case sr := <-replyCh:
		if sr.IndexedView != oldView {
			t.Fatalf("IndexedView = %p, want %p", sr.IndexedView, oldView)
		}
	default:
		t.Fatal("SyncLogIndex was not answered after view agreement")
	}
	if pending := pendingMatcherSyncRequests(f); len(pending) != 0 {
		t.Fatalf("pending sync requests = %d, want 0", len(pending))
	}
}

// TestTargetHeadIndexedRequiresTargetHead checks that the indexed block range
// must end at the target head.
func TestTargetHeadIndexedRequiresTargetHead(t *testing.T) {
	view := &ChainView{headNumber: 10, hashes: []common.Hash{{0x01}}}
	f := &FilterMaps{
		targetView:  view,
		indexedView: view,
		indexedRange: filterMapsRange{
			initialized: true,
			headIndexed: true,
			blocks:      common.NewRange(uint64(0), 10),
		},
	}
	if f.targetHeadIndexed() {
		t.Fatal("indexed range ending before target head reported indexed")
	}
	f.indexedRange.blocks = common.NewRange(uint64(0), 11)
	if !f.targetHeadIndexed() {
		t.Fatal("full indexed range not reported indexed")
	}
	f.indexedRange.blocks = common.NewRange(uint64(0), 0)
	if f.targetHeadIndexed() {
		t.Fatal("empty indexed range reported indexed")
	}
}

func TestIndexerRandomRange(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()

	forks := make([][]common.Hash, 10)
	ts.chain.addBlocks(1000, 5, 2, 4, false)
	for i := range forks {
		if i != 0 {
			forkBlock := rand.Intn(1000)
			ts.chain.setHead(forkBlock)
			ts.chain.addBlocks(1000-forkBlock, 5, 2, 4, false)
		}
		forks[i] = ts.chain.getCanonicalChain()
	}
	expspos := func(block uint64) uint64 { // expected position of block start
		if block == 0 {
			return 0
		}
		logCount := (block - 1) * 5 * 2
		mapIndex := logCount / 3
		spos := mapIndex*16 + (logCount%3)*5
		if mapIndex == 0 || logCount%3 != 0 {
			spos++
		}
		return spos
	}
	expdpos := func(block uint64) uint64 { // expected position of delimiter
		if block == 0 {
			return 0
		}
		logCount := block * 5 * 2
		mapIndex := (logCount - 1) / 3
		return mapIndex*16 + (logCount-mapIndex*3)*5
	}
	ts.setHistory(0, false)
	var (
		history       int
		noHistory     bool
		fork, head    = len(forks) - 1, 1000
		checkSnapshot bool
	)
	ts.fm.WaitIdle()
	for i := 0; i < 200; i++ {
		switch rand.Intn(3) {
		case 0:
			// change history settings
			switch rand.Intn(10) {
			case 0:
				history, noHistory = 0, false
			case 1:
				history, noHistory = 0, true
			default:
				history, noHistory = rand.Intn(1000)+1, false
			}
			ts.testDisableSnapshots = rand.Intn(2) == 0
			ts.setHistory(uint64(history), noHistory)
		case 1:
			// change head to random position of random fork. Genesis is left out
			// because a reset index is not initialized until the head moves past
			// it, so WaitIdle would never return.
			fork, head = rand.Intn(len(forks)), rand.Intn(1000)+1
			ts.chain.setCanonicalChain(forks[fork][:head+1])
		case 2:
			checkSnapshot = false
			if head < 1000 {
				checkSnapshot = !noHistory && head != 0 // no snapshot generated for block 0
				// add blocks after the current head
				head += rand.Intn(1000-head) + 1
				ts.fm.testSnapshotUsed = false
				ts.chain.setCanonicalChain(forks[fork][:head+1])
			}
		}
		ts.fm.WaitIdle()
		if checkSnapshot {
			if ts.fm.testSnapshotUsed == ts.fm.testDisableSnapshots {
				ts.t.Fatalf("Invalid snapshot used state after head extension (used: %v, disabled: %v)", ts.fm.testSnapshotUsed, ts.fm.testDisableSnapshots)
			}
			checkSnapshot = false
		}
		if noHistory {
			if ts.fm.indexedRange.initialized {
				t.Fatalf("filterMapsRange initialized while indexing is disabled")
			}
			continue
		}
		if !ts.fm.indexedRange.initialized {
			t.Fatalf("filterMapsRange not initialized while indexing is enabled")
		}
		var tailBlock uint64
		if history > 0 && history <= head {
			tailBlock = uint64(head + 1 - history)
		}
		var tailEpoch uint32
		if tailBlock > 0 {
			tailLvPtr := expspos(tailBlock) - 1
			tailEpoch = uint32(tailLvPtr >> (testParams.logValuesPerMap + testParams.logMapsPerEpoch))
		}
		tailLvPtr := uint64(tailEpoch) << (testParams.logValuesPerMap + testParams.logMapsPerEpoch) // first available lv ptr
		var expTailBlock uint64
		if tailEpoch > 0 {
			for expspos(expTailBlock) <= tailLvPtr {
				expTailBlock++
			}
		}
		if ts.fm.indexedRange.blocks.Last() != uint64(head) {
			ts.t.Fatalf("Invalid index head (expected #%d, got #%d)", head, ts.fm.indexedRange.blocks.Last())
		}
		expHeadDelimiter := expdpos(uint64(head))
		if ts.fm.indexedRange.headDelimiter != expHeadDelimiter {
			ts.t.Fatalf("Invalid index head delimiter pointer (expected %d, got %d)", expHeadDelimiter, ts.fm.indexedRange.headDelimiter)
		}

		if ts.fm.indexedRange.blocks.First() != expTailBlock {
			ts.t.Fatalf("Invalid index tail block (expected #%d, got #%d)", expTailBlock, ts.fm.indexedRange.blocks.First())
		}
	}
}

func TestIndexerMatcherView(t *testing.T) {
	testIndexerMatcherView(t, false)
}

func TestIndexerMatcherViewWithConcurrentRead(t *testing.T) {
	testIndexerMatcherView(t, true)
}

func testIndexerMatcherView(t *testing.T, concurrentRead bool) {
	ts := newTestSetup(t)
	defer ts.close()

	forks := make([][]common.Hash, 20)
	hashes := make([]common.Hash, 20)
	ts.chain.addBlocks(100, 5, 2, 4, true)
	ts.setHistory(0, false)
	for i := range forks {
		if i != 0 {
			ts.chain.setHead(100 - i)
			ts.chain.addBlocks(i, 5, 2, 4, true)
		}
		ts.fm.WaitIdle()
		forks[i] = ts.chain.getCanonicalChain()
		hashes[i] = ts.matcherViewHash(false)
	}
	fork := len(forks) - 1
	for i := 0; i < 5000; i++ {
		oldFork := fork
		fork = rand.Intn(len(forks))
		stopCh := make(chan chan struct{})
		if concurrentRead {
			go func() {
				for {
					ts.matcherViewHash(true)
					select {
					case ch := <-stopCh:
						close(ch)
						return
					default:
					}
				}
			}()
		}
		ts.chain.setCanonicalChain(forks[fork])
		ts.fm.WaitIdle()
		if concurrentRead {
			ch := make(chan struct{})
			stopCh <- ch
			<-ch
		}
		hash := ts.matcherViewHash(false)
		if hash != hashes[fork] {
			t.Fatalf("Matcher view hash mismatch when switching from for %d to %d", oldFork, fork)
		}
	}
}

func TestLogsByIndex(t *testing.T) {
	ts := newTestSetup(t)
	defer func() {
		ts.fm.testProcessEventsHook = nil
		ts.close()
	}()

	ts.chain.addBlocks(1000, 10, 3, 4, true)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	firstLog := make([]uint64, 1001) // first valid log position per block
	lastLog := make([]uint64, 1001)  // last valid log position per block
	hasLog := make([]bool, 1001)     // whether a block has any log
	var logsFound int
	for i := uint64(0); i <= ts.fm.indexedRange.headDelimiter; i++ {
		log, err := ts.fm.getLogByLvIndex(i)
		if err != nil {
			t.Fatalf("Error getting log by index %d: %v", i, err)
		}
		if log != nil {
			logsFound++
			if !hasLog[log.BlockNumber] {
				firstLog[log.BlockNumber] = i
				hasLog[log.BlockNumber] = true
			}
			lastLog[log.BlockNumber] = i
		}
	}
	if logsFound == 0 {
		t.Fatal("No logs found by getLogByLvIndex; the boundary checks would be skipped")
	}
	var failed bool
	ts.fm.testProcessEventsHook = func() {
		if ts.fm.indexedRange.blocks.IsEmpty() {
			return
		}
		if block := ts.fm.indexedRange.blocks.First(); hasLog[block] {
			log, err := ts.fm.getLogByLvIndex(firstLog[block])
			if log == nil || err != nil || log.BlockNumber != block {
				t.Errorf("Error getting first log of indexed block %d: log %v, err %v", block, log, err)
				failed = true
			}
		}
		if block := ts.fm.indexedRange.blocks.Last(); hasLog[block] {
			log, err := ts.fm.getLogByLvIndex(lastLog[block])
			if log == nil || err != nil || log.BlockNumber != block {
				t.Errorf("Error getting last log of indexed block %d: log %v, err %v", block, log, err)
				failed = true
			}
		}
	}
	chain := ts.chain.getCanonicalChain()
	for i := 0; i < 1000 && !failed; i++ {
		head := rand.Intn(len(chain))
		ts.chain.setCanonicalChain(chain[:head+1])
		ts.fm.WaitIdle()
	}
}

func TestIndexerCompareDb(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()

	ts.chain.addBlocks(500, 10, 3, 4, true)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	// revert points are stored after block 500
	ts.chain.addBlocks(500, 10, 3, 4, true)
	ts.fm.WaitIdle()
	chain1 := ts.chain.getCanonicalChain()
	ts.storeDbHash("chain 1 [0, 1000]")

	ts.chain.setHead(600)
	ts.fm.WaitIdle()
	ts.storeDbHash("chain 1/2 [0, 600]")

	ts.chain.addBlocks(600, 10, 3, 4, true)
	ts.fm.WaitIdle()
	chain2 := ts.chain.getCanonicalChain()
	ts.storeDbHash("chain 2 [0, 1200]")

	ts.chain.setHead(600)
	ts.fm.WaitIdle()
	ts.checkDbHash("chain 1/2 [0, 600]")

	ts.setHistory(800, false)
	ts.chain.setCanonicalChain(chain1)
	ts.fm.WaitIdle()
	ts.storeDbHash("chain 1 [201, 1000]")

	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	ts.checkDbHash("chain 1 [0, 1000]")

	ts.setHistory(800, false)
	ts.chain.setCanonicalChain(chain2)
	ts.fm.WaitIdle()
	ts.storeDbHash("chain 2 [401, 1200]")

	ts.setHistory(0, true)
	ts.fm.WaitIdle()
	ts.storeDbHash("no index")

	ts.chain.setCanonicalChain(chain2[:501])
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	ts.chain.setCanonicalChain(chain2)
	ts.fm.WaitIdle()
	ts.checkDbHash("chain 2 [0, 1200]")

	ts.chain.setCanonicalChain(chain1)
	ts.fm.WaitIdle()
	ts.setHistory(800, false)
	ts.fm.WaitIdle()
	ts.checkDbHash("chain 1 [201, 1000]")

	ts.chain.setCanonicalChain(chain2)
	ts.fm.WaitIdle()
	ts.checkDbHash("chain 2 [401, 1200]")

	ts.setHistory(0, true)
	ts.fm.WaitIdle()
	ts.checkDbHash("no index")
}

type blockingDeleteDB struct {
	ethdb.KeyValueStore
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (db *blockingDeleteDB) NewIterator(prefix, start []byte) ethdb.Iterator {
	if bytes.HasPrefix(start, []byte("fm-")) {
		db.once.Do(func() { close(db.started) })
		<-db.release
	}
	return db.KeyValueStore.NewIterator(prefix, start)
}

func TestDisabledIndexDoesNotBlockSearchDuringCleanup(t *testing.T) {
	ts := newTestSetup(t)
	ts.chain.addBlocks(1, 4, 2, 3, false)
	defer ts.close()

	db := &blockingDeleteDB{
		KeyValueStore: ts.db,
		started:       make(chan struct{}),
		release:       make(chan struct{}),
	}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(db.release) }) }

	head := ts.chain.CurrentBlock()
	view := NewChainView(ts.chain, head.Number.Uint64(), head.Hash())
	fm, err := NewFilterMaps(db, view, 0, 0, ts.params, Config{Disabled: true, HashScheme: true})
	if err != nil {
		t.Fatal(err)
	}
	fm.Start()
	defer func() {
		release()
		fm.Stop()
	}()
	select {
	case <-db.started:
	case <-time.After(10 * time.Second):
		t.Fatal("disabled index cleanup did not start")
	}

	mb := fm.NewMatcherBackend()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	syncRange, err := mb.SyncLogIndex(ctx)
	cancel()
	mb.Close()
	if err != nil {
		t.Fatalf("disabled index waited for cleanup: %v", err)
	}
	if !syncRange.IndexedBlocks.IsEmpty() {
		t.Fatalf("disabled index reported indexed blocks: %v", syncRange.IndexedBlocks)
	}
}

type failingDeleteDB struct {
	ethdb.KeyValueStore
}

func (db *failingDeleteDB) Delete([]byte) error {
	return errors.New("delete failed")
}

func TestDisabledIndexPreservesDataWhenRangeDeleteFails(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	rawdb.WriteFilterMapsRange(db, rawdb.FilterMapsRange{
		Version:         databaseVersion,
		HeadIndexed:     true,
		HeadDelimiter:   100,
		BlocksAfterLast: 101,
		MapsAfterLast:   2,
	})
	rawdb.WriteFilterMapLastBlock(db, 0, 100, common.HexToHash("0x100"))

	view := &ChainView{headNumber: 101}
	f, err := NewFilterMaps(&failingDeleteDB{KeyValueStore: db}, view, 0, 0, testParams, Config{Disabled: true})
	if err != nil {
		t.Fatal(err)
	}
	f.Start()
	f.Stop()
	if _, initialized, err := rawdb.ReadFilterMapsRange(db); err != nil || !initialized {
		t.Fatalf("saved range removed after failed delete: initialized=%v err=%v", initialized, err)
	}
	if last, _, err := rawdb.ReadFilterMapLastBlock(db, 0); err != nil || last != 100 {
		t.Fatalf("saved last block = %d, err %v, want 100", last, err)
	}
	mb := f.NewMatcherBackend()
	syncRange, err := mb.SyncLogIndex(context.Background())
	mb.Close()
	if err != nil {
		t.Fatalf("disabled index sync error: %v", err)
	}
	if !syncRange.IndexedBlocks.IsEmpty() {
		t.Fatalf("disabled index reported indexed blocks: %v", syncRange.IndexedBlocks)
	}
}

type testSetup struct {
	t                    *testing.T
	fm                   *FilterMaps
	db                   ethdb.Database
	chain                *testChain
	params               Params
	dbHashes             map[string]common.Hash
	testDisableSnapshots bool
	historyCutoff        atomic.Uint64 // receipts before it are not available
}

func newTestSetup(t *testing.T) *testSetup {
	params := testParams
	params.deriveFields()
	ts := &testSetup{
		t:        t,
		db:       rawdb.NewMemoryDatabase(),
		params:   params,
		dbHashes: make(map[string]common.Hash),
	}
	ts.chain = ts.newTestChain()
	return ts
}

func (ts *testSetup) setHistory(history uint64, noHistory bool) {
	if ts.fm != nil {
		ts.fm.Stop()
	}
	head := ts.chain.CurrentBlock()
	view := NewChainView(ts.chain, head.Number.Uint64(), head.Hash())
	config := Config{
		History:  history,
		Disabled: noHistory,
	}
	ts.fm, _ = NewFilterMaps(ts.db, view, ts.historyCutoff.Load(), 0, ts.params, config)
	ts.fm.testDisableSnapshots = ts.testDisableSnapshots
	ts.fm.Start()
}

func (ts *testSetup) storeDbHash(id string) {
	dbHash := ts.fmDbHash()
	for otherId, otherHash := range ts.dbHashes {
		if otherHash == dbHash {
			ts.t.Fatalf("Unexpected equal database hashes `%s` and `%s`", id, otherId)
		}
	}
	ts.dbHashes[id] = dbHash
}

func (ts *testSetup) checkDbHash(id string) {
	if ts.fmDbHash() != ts.dbHashes[id] {
		ts.t.Fatalf("Database `%s` hash mismatch", id)
	}
}

func (ts *testSetup) fmDbHash() common.Hash {
	hasher := sha256.New()
	it := ts.db.NewIterator(nil, nil)
	for it.Next() {
		hasher.Write(it.Key())
		hasher.Write(it.Value())
	}
	it.Release()
	var result common.Hash
	hasher.Sum(result[:0])
	return result
}

// matcherViewHash hashes the matcher view. A concurrent read may race with the
// indexer writing a batch, so read errors are tolerated and reported as a zero
// hash; settled calls must succeed.
func (ts *testSetup) matcherViewHash(concurrent bool) common.Hash {
	mb := ts.fm.NewMatcherBackend()
	defer mb.Close()

	ctx := context.Background()
	params := mb.GetParams()
	hasher := sha256.New()
	var headPtr uint64
	for b := uint64(0); ; b++ {
		lvptr, err := mb.GetBlockLvPointer(ctx, b)
		if err != nil {
			if concurrent {
				return common.Hash{}
			}
			panic(err)
		}
		if b > 0 && lvptr == headPtr {
			break
		}
		var enc [8]byte
		binary.LittleEndian.PutUint64(enc[:], lvptr)
		hasher.Write(enc[:])
		headPtr = lvptr
	}
	headMap := uint32(headPtr >> params.logValuesPerMap)
	var enc [12]byte
	for r := uint32(0); r < params.mapHeight; r++ {
		binary.LittleEndian.PutUint32(enc[:4], r)
		for m := uint32(0); m <= headMap; m++ {
			binary.LittleEndian.PutUint32(enc[4:8], m)
			rows, err := mb.GetFilterMapRows(ctx, []uint32{m}, r, false)
			if err != nil {
				if concurrent {
					return common.Hash{}
				}
				panic(err)
			}
			for _, row := range rows {
				for _, v := range row {
					binary.LittleEndian.PutUint32(enc[8:], v)
					hasher.Write(enc[:])
				}
			}
		}
	}
	var hash common.Hash
	hasher.Sum(hash[:0])
	for i := 0; i < 50; i++ {
		hasher.Reset()
		hasher.Write(hash[:])
		lvptr := binary.LittleEndian.Uint64(hash[:8]) % headPtr
		log, err := mb.GetLogByLvIndex(ctx, lvptr)
		if err != nil {
			if concurrent {
				return common.Hash{}
			}
			panic(err)
		}
		if log != nil {
			enc, err := rlp.EncodeToBytes(log)
			if err != nil {
				panic(err)
			}
			hasher.Write(enc)
		}
		hasher.Sum(hash[:0])
	}
	return hash
}

func (ts *testSetup) close() {
	if ts.fm != nil {
		ts.fm.Stop()
	}
	ts.db.Close()
	ts.chain.db.Close()
}

type testChain struct {
	ts        *testSetup
	db        ethdb.Database
	lock      sync.RWMutex
	canonical []common.Hash
	blocks    map[common.Hash]*types.Block
	receipts  map[common.Hash]types.Receipts

	receiptsHook func() // called by GetReceiptsByHash if set
}

func (ts *testSetup) newTestChain() *testChain {
	return &testChain{
		ts:       ts,
		blocks:   make(map[common.Hash]*types.Block),
		receipts: make(map[common.Hash]types.Receipts),
	}
}

func (tc *testChain) CurrentBlock() *types.Header {
	tc.lock.RLock()
	defer tc.lock.RUnlock()

	if len(tc.canonical) == 0 {
		return nil
	}
	return tc.blocks[tc.canonical[len(tc.canonical)-1]].Header()
}

func (tc *testChain) GetHeader(hash common.Hash, number uint64) *types.Header {
	tc.lock.RLock()
	defer tc.lock.RUnlock()

	if block := tc.blocks[hash]; block != nil {
		return block.Header()
	}
	return nil
}

func (tc *testChain) GetCanonicalHash(number uint64) common.Hash {
	tc.lock.RLock()
	defer tc.lock.RUnlock()

	if uint64(len(tc.canonical)) <= number {
		return common.Hash{}
	}
	return tc.canonical[number]
}

func (tc *testChain) GetReceiptsByHash(hash common.Hash) types.Receipts {
	tc.lock.RLock()
	hook, block, receipts := tc.receiptsHook, tc.blocks[hash], tc.receipts[hash]
	tc.lock.RUnlock()

	if hook != nil {
		hook()
	}
	if block == nil || block.NumberU64() < tc.ts.historyCutoff.Load() {
		return nil
	}
	return receipts
}

func (tc *testChain) GetRawReceipts(hash common.Hash, number uint64) types.Receipts {
	return tc.GetReceiptsByHash(hash)
}

func (tc *testChain) addBlocks(count, maxTxPerBlock, maxLogsPerReceipt, maxTopicsPerLog int, random bool) {
	tc.lock.Lock()
	blockGen := func(i int, gen *core.BlockGen) {
		var txCount int
		if random {
			txCount = rand.Intn(maxTxPerBlock + 1)
		} else {
			txCount = maxTxPerBlock
		}
		for k := txCount; k > 0; k-- {
			receipt := types.NewReceipt(nil, false, 0)
			var logCount int
			if random {
				logCount = rand.Intn(maxLogsPerReceipt + 1)
			} else {
				logCount = maxLogsPerReceipt
			}
			receipt.Logs = make([]*types.Log, logCount)
			for i := range receipt.Logs {
				log := &types.Log{}
				receipt.Logs[i] = log
				crand.Read(log.Address[:])
				var topicCount int
				if random {
					topicCount = rand.Intn(maxTopicsPerLog + 1)
				} else {
					topicCount = maxTopicsPerLog
				}
				log.Topics = make([]common.Hash, topicCount)
				for j := range log.Topics {
					crand.Read(log.Topics[j][:])
				}
			}
			gen.AddUncheckedReceipt(receipt)
			gen.AddUncheckedTx(types.NewTransaction(999, common.HexToAddress("0x999"), big.NewInt(999), 999, gen.BaseFee(), nil))
		}
	}

	var (
		blocks   []*types.Block
		receipts []types.Receipts
		engine   = ethash.NewFaker()
	)

	if len(tc.canonical) == 0 {
		gspec := &core.Genesis{
			Alloc:   types.GenesisAlloc{},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		tc.db, blocks, receipts = core.GenerateChainWithGenesis(gspec, engine, count, blockGen)
		gblock := gspec.ToBlock()
		ghash := gblock.Hash()
		tc.canonical = []common.Hash{ghash}
		tc.blocks[ghash] = gblock
		tc.receipts[ghash] = types.Receipts{}
	} else {
		blocks, receipts = core.GenerateChain(params.TestChainConfig, tc.blocks[tc.canonical[len(tc.canonical)-1]], engine, tc.db, count, blockGen)
	}

	for i, block := range blocks {
		num, hash := int(block.NumberU64()), block.Hash()
		if len(tc.canonical) != num {
			panic("canonical chain length mismatch")
		}
		tc.canonical = append(tc.canonical, hash)
		tc.blocks[hash] = block
		if receipts[i] != nil {
			tc.receipts[hash] = receipts[i]
		} else {
			tc.receipts[hash] = types.Receipts{}
		}
	}
	tc.lock.Unlock()
	tc.setTargetHead()
}

func (tc *testChain) setHead(headNum int) {
	tc.lock.Lock()
	tc.canonical = tc.canonical[:headNum+1]
	tc.lock.Unlock()
	tc.setTargetHead()
}

// removeBlock deletes the block and its receipts, as a rewind that removes
// block data does.
func (tc *testChain) removeBlock(hash common.Hash) {
	tc.lock.Lock()
	defer tc.lock.Unlock()

	delete(tc.blocks, hash)
	delete(tc.receipts, hash)
}

func (tc *testChain) setTargetHead() {
	head := tc.CurrentBlock()
	if tc.ts.fm != nil {
		// Do not read fm.disabled here: the indexer writes it without
		// synchronization. SetTarget is safe while disabled because the queued
		// target is never consumed.
		tc.ts.fm.SetTarget(NewChainView(tc, head.Number.Uint64(), head.Hash()), tc.ts.historyCutoff.Load(), 0)
	}
}

func (tc *testChain) getCanonicalChain() []common.Hash {
	tc.lock.RLock()
	defer tc.lock.RUnlock()

	cc := make([]common.Hash, len(tc.canonical))
	copy(cc, tc.canonical)
	return cc
}

// restore an earlier state of the chain
func (tc *testChain) setCanonicalChain(cc []common.Hash) {
	tc.lock.Lock()
	tc.canonical = make([]common.Hash, len(cc))
	copy(tc.canonical, cc)
	tc.lock.Unlock()
	tc.setTargetHead()
}

func TestTryUnindexTailSetsMaintenanceFlag(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(400, 5, 2, 4, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	f := ts.fm
	f.Stop()
	ts.fm = nil

	head := ts.chain.CurrentBlock().Number.Uint64()
	f.historyCutoff = head + 1
	var saw bool
	f.testProcessEventsHook = func() {
		if f.tailMaintenance {
			saw = true
		}
	}
	if _, err := f.tryUnindexTail(); err != nil {
		t.Fatal(err)
	}
	if !saw {
		t.Fatal("tail unindexing ran without tailMaintenance set")
	}
	if f.tailMaintenance {
		t.Fatal("tailMaintenance was not restored after tail unindexing")
	}
}

// TestSetTargetMetadataWakesIdleIndexer checks that a metadata-only SetTarget
// update wakes an idle indexer at an unchanged head and completes maintenance
// before WaitIdle returns.
func TestSetTargetMetadataWakesIdleIndexer(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(400, 5, 2, 4, false)
	ts.setHistory(0, false)
	waitIdle := func(step string) {
		done := make(chan struct{})
		go func() {
			ts.fm.WaitIdle()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("WaitIdle did not return after %s", step)
		}
	}
	waitIdle("initial indexing")

	head := ts.chain.CurrentBlock()
	view := NewChainView(ts.chain, head.Number.Uint64(), head.Hash())
	cutoff := head.Number.Uint64()
	ts.historyCutoff.Store(cutoff)
	ts.fm.SetTarget(view, cutoff, 0)
	waitIdle("historyCutoff update")
	if first := ts.fm.indexedRange.blocks.First(); first == 0 || first > cutoff {
		t.Fatalf("tail unindexing did not complete: first indexed block %d, cutoff %d", first, cutoff)
	}
	if last := ts.fm.indexedRange.blocks.Last(); last != head.Number.Uint64() {
		t.Fatalf("indexed head = %d, want %d", last, head.Number.Uint64())
	}

	finalBlock := cutoff - 1
	ts.fm.SetTarget(view, cutoff, finalBlock)
	waitIdle("finalBlock update")
	if ts.fm.lastFinal != finalBlock {
		t.Fatalf("finalBlock maintenance did not run: lastFinal = %d, want %d", ts.fm.lastFinal, finalBlock)
	}
}
