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
	"errors"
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
	"github.com/XinFinOrg/XDPoSChain/core/vm"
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

func TestNewFilterMapsRejectsNilView(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	params := testParams
	params.deriveFields()
	if _, err := NewFilterMaps(db, nil, 0, 0, params, Config{}); err == nil {
		t.Fatal("NewFilterMaps enabled with a nil view succeeded")
	}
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

type noSnapshotTestChainView struct {
	chain *testChain
}

func TestNewFilterMapsResetsInvertedSavedRange(t *testing.T) {
	cases := []struct {
		name string
		rs   rawdb.FilterMapsRange
	}{
		{
			name: "blocks",
			rs: rawdb.FilterMapsRange{
				Version:         databaseVersion,
				BlocksFirst:     10,
				BlocksAfterLast: 9,
				MapsFirst:       1,
				MapsAfterLast:   2,
			},
		},
		{
			name: "maps",
			rs: rawdb.FilterMapsRange{
				Version:         databaseVersion,
				BlocksFirst:     1,
				BlocksAfterLast: 2,
				MapsFirst:       2,
				MapsAfterLast:   1,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := rawdb.NewMemoryDatabase()
			defer db.Close()
			rawdb.WriteFilterMapsRange(db, tc.rs)

			view := &ChainView{headNumber: 100}
			f, err := NewFilterMaps(db, view, 0, 0, testParams, Config{})
			if err != nil {
				t.Fatal(err)
			}
			if f.pendingRange != nil {
				t.Fatalf("malformed saved range was kept: %+v", f.pendingRange)
			}
			if f.indexedView != view {
				t.Fatal("malformed saved range did not reset to a fresh index")
			}
		})
	}
}

func (c *noSnapshotTestChainView) GetHeader(hash common.Hash, number uint64) *types.Header {
	return c.chain.GetHeader(hash, number)
}

func (c *noSnapshotTestChainView) GetCanonicalHash(number uint64) common.Hash {
	return c.chain.GetCanonicalHash(number)
}

func (c *noSnapshotTestChainView) GetReceiptsByHash(hash common.Hash) types.Receipts {
	return c.chain.GetReceiptsByHash(hash)
}

func (c *noSnapshotTestChainView) GetRawReceipts(hash common.Hash, number uint64) types.Receipts {
	return c.chain.GetRawReceipts(hash, number)
}

// TestFilterMapsNoSnapshotChainDeepIndex checks that rendering a chain longer
// than the query ancestry bound finishes on a backend without canonical hash
// snapshots.
func TestFilterMapsNoSnapshotChainDeepIndex(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(int(maxPinnedAncestryWalk)+20, 0, 0, 0, false)
	head := ts.chain.CurrentBlock()
	view := NewChainView(&noSnapshotTestChainView{chain: ts.chain}, head.Number.Uint64(), head.Hash())
	fm, err := NewFilterMaps(ts.db, view, 0, 0, ts.params, Config{})
	if err != nil {
		t.Fatal(err)
	}
	ts.fm = fm
	fm.Start()

	idle := make(chan struct{})
	go func() {
		fm.WaitIdle()
		close(idle)
	}()
	select {
	case <-idle:
	case <-time.After(10 * time.Second):
		t.Fatal("WaitIdle did not return while indexing a deep no-snapshot chain")
	}
	if !fm.indexedRange.headIndexed || fm.indexedRange.blocks.Last() != head.Number.Uint64() {
		t.Fatalf("index range = %+v, want indexed head %d", fm.indexedRange, head.Number.Uint64())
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

	var receiptReads atomic.Int64
	ts.chain.lock.Lock()
	ts.chain.receiptsHook = func() { receiptReads.Add(1) }
	ts.chain.lock.Unlock()

	head := ts.chain.CurrentBlock()
	view := NewChainView(ts.chain, head.Number.Uint64(), head.Hash())
	fm, err := NewFilterMaps(ts.db, view, 0, 0, ts.params, Config{})
	if err != nil {
		t.Fatal(err)
	}
	ts.fm = fm
	if fm.indexedRange.hasIndexedBlocks() {
		t.Fatal("saved index became visible before the indexer validated it")
	}
	if fm.pendingRange == nil {
		t.Fatal("saved index range was not kept for validation")
	}
	fm.Start()
	fm.WaitIdle()
	if fm.indexedRange != before {
		t.Fatalf("enabled restart did not load the saved range: got %+v, want %+v", fm.indexedRange, before)
	}
	if got := ts.fmDbHash(); got != dbHash {
		t.Fatal("enabled restart rebuilt or modified the saved index")
	}
	if got := receiptReads.Load(); got != 0 {
		t.Fatalf("enabled restart read %d receipts, want 0", got)
	}
}

// TestNewMatcherBackendWithContextDoesNotWaitForIndexLock checks that matcher
// registration returns while a writer holds the index lock so a query can fall
// back to an unindexed scan.
func TestNewMatcherBackendWithContextDoesNotWaitForIndexLock(t *testing.T) {
	f := &FilterMaps{matchers: make(map[*FilterMapsMatcherBackend]struct{})}
	f.indexLock.Lock()
	defer f.indexLock.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	type regResult struct {
		mb  *FilterMapsMatcherBackend
		err error
	}
	regCh := make(chan regResult, 1)
	start := time.Now()
	go func() {
		mb, err := f.NewMatcherBackendWithContext(ctx)
		regCh <- regResult{mb: mb, err: err}
	}()
	var mb *FilterMapsMatcherBackend
	select {
	case reg := <-regCh:
		if reg.err != nil {
			t.Fatalf("NewMatcherBackendWithContext error = %v", reg.err)
		}
		mb = reg.mb
	case <-time.After(2 * time.Second):
		t.Fatal("NewMatcherBackendWithContext blocked on the index lock")
	}
	defer mb.Close()
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("matcher registration waited %v for the index lock", elapsed)
	}
	if !mb.validBlocks.IsEmpty() {
		t.Fatalf("matcher registered under the write lock has validBlocks %v, want empty", mb.validBlocks)
	}
	type syncResult struct {
		ready bool
		err   error
	}
	syncCh := make(chan syncResult, 1)
	go func() {
		_, ready, err := mb.TrySyncLogIndex(ctx)
		syncCh <- syncResult{ready: ready, err: err}
	}()
	select {
	case res := <-syncCh:
		if res.err != nil || res.ready {
			t.Fatalf("TrySyncLogIndex under write lock = ready %v, err %v; want ready false, nil", res.ready, res.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TrySyncLogIndex blocked on the index lock")
	}
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := f.NewMatcherBackendWithContext(canceledCtx); err != context.Canceled {
		t.Fatalf("NewMatcherBackendWithContext with canceled context error = %v, want %v", err, context.Canceled)
	}
}

// TestNewMatcherBackendWithContextHonorsMatchersLockCancel checks that matcher
// registration stops waiting for matchersLock when the context expires.
func TestNewMatcherBackendWithContextHonorsMatchersLockCancel(t *testing.T) {
	f := &FilterMaps{matchers: make(map[*FilterMapsMatcherBackend]struct{})}
	f.matchersLock.Lock()
	defer f.matchersLock.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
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
		t.Fatal("NewMatcherBackendWithContext did not honor context while waiting for matchersLock")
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

// TestIndexerBackfillsFromReplacementGenesis checks that resetting the chain
// to a replacement genesis leaves the empty genesis receipts on disk so the
// indexer can backfill the replacement chain from genesis.
func TestIndexerBackfillsFromReplacementGenesis(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		name := "current layout"
		if legacy {
			name = "legacy layout without genesis receipts"
		}
		t.Run(name, func(t *testing.T) {
			testIndexerBackfillsFromReplacementGenesis(t, legacy)
		})
	}
}

func testIndexerBackfillsFromReplacementGenesis(t *testing.T, legacy bool) {
	engine := ethash.NewFaker()
	gspecA := &core.Genesis{
		Alloc:   types.GenesisAlloc{},
		BaseFee: big.NewInt(params.InitialBaseFee),
		Config:  params.TestChainConfig,
	}
	gspecB := &core.Genesis{
		Alloc:     types.GenesisAlloc{},
		BaseFee:   big.NewInt(params.InitialBaseFee),
		Config:    params.TestChainConfig,
		ExtraData: []byte("replacement"),
	}
	chainDB := rawdb.NewMemoryDatabase()
	defer chainDB.Close()
	bc, err := core.NewBlockChain(chainDB, nil, gspecA, engine, vm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Stop()

	genDB := rawdb.NewMemoryDatabase()
	defer genDB.Close()
	gspecB.MustCommit(genDB)
	replacement := gspecB.ToBlock()
	if replacement.Header().ReceiptHash != types.EmptyReceiptsHash {
		t.Fatalf("replacement genesis receipt hash = %x, want %x", replacement.Header().ReceiptHash, types.EmptyReceiptsHash)
	}
	blocks, _ := core.GenerateChain(gspecB.Config, replacement, engine, genDB, 2, nil)
	if err := bc.ResetWithGenesisBlock(replacement); err != nil {
		t.Fatalf("ResetWithGenesisBlock error: %v", err)
	}
	if legacy {
		rawdb.DeleteReceipts(chainDB, replacement.Hash(), 0)
		if receipts := bc.GetRawReceipts(replacement.Hash(), 0); receipts != nil {
			t.Fatalf("legacy layout still has %d genesis receipts records", len(receipts))
		}
	}
	if _, err := bc.InsertChain(blocks); err != nil {
		t.Fatalf("InsertChain after reset error: %v", err)
	}
	head := bc.CurrentBlock()
	headNumber := head.Number.Uint64()
	if headNumber != 2 {
		t.Fatalf("head after replacement chain = %d, want 2", headNumber)
	}
	if !legacy {
		if receipts := bc.GetRawReceipts(replacement.Hash(), 0); receipts == nil {
			t.Fatal("replacement genesis has no receipts record")
		}
	}

	view := NewChainView(bc, headNumber, head.Hash())
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	indexDB := rawdb.NewMemoryDatabase()
	defer indexDB.Close()
	params := testParams
	params.deriveFields()
	fm, err := NewFilterMaps(indexDB, view, 0, 0, params, Config{})
	if err != nil {
		t.Fatal(err)
	}
	fm.Start()
	defer fm.Stop()
	idle := make(chan struct{})
	go func() {
		fm.WaitIdle()
		close(idle)
	}()
	select {
	case <-idle:
	case <-time.After(10 * time.Second):
		t.Fatal("backfill from replacement genesis did not finish")
	}
	select {
	case <-fm.disabledCh:
		t.Fatal("backfill from replacement genesis disabled indexing")
	default:
	}
	if !fm.indexedRange.headIndexed || fm.indexedRange.blocks.Last() != headNumber {
		t.Fatalf("index range = %+v, want indexed head %d", fm.indexedRange, headNumber)
	}
}

type canonicalHashHookChain struct {
	*testChain
	onCanonicalHash         func()
	onCanonicalHashSnapshot func()
}

func (c *canonicalHashHookChain) GetCanonicalHash(number uint64) common.Hash {
	if c.onCanonicalHash != nil {
		c.onCanonicalHash()
	}
	return c.testChain.GetCanonicalHash(number)
}

func (c *canonicalHashHookChain) CanonicalHashSnapshot(numbers []uint64) []common.Hash {
	if c.onCanonicalHashSnapshot != nil {
		c.onCanonicalHashSnapshot()
	}
	return c.testChain.CanonicalHashSnapshot(numbers)
}

type unavailableSnapshotChain struct {
	*testChain
}

func (c *unavailableSnapshotChain) CanonicalHashSnapshot([]uint64) []common.Hash {
	return []common.Hash{}
}

type missingBoundaryHashChain struct {
	*testChain
	missing    uint64
	headNumber uint64
	headHash   common.Hash
}

func (c *missingBoundaryHashChain) GetCanonicalHash(number uint64) common.Hash {
	switch number {
	case c.missing:
		return common.Hash{}
	case c.headNumber:
		return c.headHash
	default:
		return c.testChain.GetCanonicalHash(number)
	}
}

func (c *missingBoundaryHashChain) CanonicalHashSnapshot(numbers []uint64) []common.Hash {
	hashes := make([]common.Hash, len(numbers))
	for i, number := range numbers {
		hashes[i] = c.GetCanonicalHash(number)
	}
	return hashes
}

func TestFilterMapsCheckRevertRangeResetsMissingBoundaryHash(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(100, 2, 2, 2, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	ts.fm = nil
	saved := fm.indexedRange
	if saved.maps.Count() == 0 {
		t.Fatal("fixture has no saved maps")
	}
	lastBlock, _, err := fm.getLastBlockOfMap(saved.maps.Last())
	if err != nil {
		t.Fatalf("failed to read saved boundary: %v", err)
	}
	fm.Stop()
	fm.closeCh = make(chan struct{})
	fm.indexLock.Lock()
	fm.indexedRange = filterMapsRange{}
	fm.indexedView = nil
	fm.indexLock.Unlock()

	headNumber, headHash := lastBlock+1, common.HexToHash("0xfeed")
	view := &ChainView{
		chain:      &missingBoundaryHashChain{testChain: ts.chain, missing: lastBlock, headNumber: headNumber, headHash: headHash},
		headNumber: headNumber,
		headId:     headHash,
		hashes:     []common.Hash{headHash},
	}
	if !fm.checkRevertRange(saved, view) {
		t.Fatal("missing boundary hash did not finish initialization")
	}
	if fm.indexedRange.initialized {
		t.Fatalf("missing boundary hash published a range: %+v", fm.indexedRange)
	}
	if _, initialized, err := rawdb.ReadFilterMapsRange(ts.db); err != nil || initialized {
		t.Fatalf("saved range not reset: initialized=%v err=%v", initialized, err)
	}
}

// TestFilterMapsCheckRevertRangeRetriesUnprovenBoundary checks that startup
// validation retries with a fresh view when the boundary hash cannot be proven
// against the view anchor, leaving the saved range pending.
func TestFilterMapsCheckRevertRangeRetriesUnprovenBoundary(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(100, 2, 2, 2, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	ts.fm = nil
	fm.Stop()
	fm.closeCh = make(chan struct{})
	saved := fm.indexedRange
	if saved.maps.Count() == 0 {
		t.Fatal("fixture has no saved maps")
	}
	fm.indexLock.Lock()
	fm.indexedRange = filterMapsRange{}
	fm.indexedView = nil
	fm.indexLock.Unlock()

	ts.chain.addBlocks(20, 1, 1, 1, false)
	head := ts.chain.CurrentBlock()
	view := NewChainView(&unavailableSnapshotChain{testChain: ts.chain}, head.Number.Uint64(), head.Hash())
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	if fm.checkRevertRange(saved, view) {
		t.Fatal("validation completed without a proven boundary hash")
	}
	if fm.indexedRange.initialized {
		t.Fatalf("unproven boundary published a range: %+v", fm.indexedRange)
	}
	if _, initialized, err := rawdb.ReadFilterMapsRange(ts.db); err != nil || !initialized {
		t.Fatalf("unproven boundary removed the saved range: initialized=%v err=%v", initialized, err)
	}

	fresh := NewChainView(ts.chain, head.Number.Uint64(), head.Hash())
	if fresh == nil {
		t.Fatal("failed to create fresh chain view")
	}
	if !fm.checkRevertRange(saved, fresh) {
		t.Fatal("validation did not complete with a fresh view")
	}
	if !fm.indexedRange.initialized || fm.indexedRange.blocks.Last() > head.Number.Uint64() {
		t.Fatalf("validated range not published correctly: %+v", fm.indexedRange)
	}
}

// TestFilterMapsPublishesTrimmedRangeAfterValidation checks that reverting
// multiple maps on startup does not expose an intermediate range to queries.
func TestFilterMapsPublishesTrimmedRangeAfterValidation(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(100, 2, 2, 2, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	ts.fm = nil
	fm.Stop()
	fm.closeCh = make(chan struct{})
	saved := fm.indexedRange
	if saved.maps.Count() < 2 {
		t.Fatalf("fixture has %d maps, want at least 2", saved.maps.Count())
	}

	// Clear the published state as it is while a startup range is pending.
	fm.indexLock.Lock()
	fm.indexedRange = filterMapsRange{}
	fm.indexedView = nil
	fm.indexLock.Unlock()

	var boundary uint64
	for mapIndex := saved.maps.First(); mapIndex < saved.maps.Last(); mapIndex++ {
		lastBlock, _, err := fm.getLastBlockOfMap(mapIndex)
		if err != nil {
			t.Fatalf("failed to read map %d boundary: %v", mapIndex, err)
		}
		nextBlock, _, err := fm.getLastBlockOfMap(mapIndex + 1)
		if err != nil {
			t.Fatalf("failed to read map %d boundary: %v", mapIndex+1, err)
		}
		if lastBlock > 0 && nextBlock > lastBlock+1 {
			boundary = lastBlock
		}
	}
	if boundary == 0 {
		t.Fatal("saved index has no map boundary gap for validation")
	}
	viewHead := boundary + 1
	chain := &canonicalHashHookChain{testChain: ts.chain}
	view := NewChainView(chain, viewHead, ts.chain.GetCanonicalHash(viewHead))
	if view == nil {
		t.Fatal("failed to create rewound chain view")
	}
	observed := false
	violated := false
	checkPublished := func() {
		observed = true
		fm.indexLock.RLock()
		published := fm.indexedRange.initialized
		fm.indexLock.RUnlock()
		if published {
			violated = true
		}
	}
	chain.onCanonicalHash = checkPublished
	chain.onCanonicalHashSnapshot = checkPublished
	fm.checkRevertRange(saved, view)
	if !observed {
		t.Fatal("validation did not look up a canonical hash")
	}
	if violated {
		t.Fatal("intermediate range was published before a matching boundary was found")
	}
	if !fm.indexedRange.initialized || fm.indexedRange.blocks.Last() > boundary {
		t.Fatalf("validated range not published correctly: %+v", fm.indexedRange)
	}
}

// TestFilterMapsCheckRevertRangeRetriesUnavailableBlockHash checks that a
// view that can no longer resolve a saved map boundary leaves the saved index
// pending instead of resetting it, and that a fresh view can validate it.
func TestFilterMapsCheckRevertRangeRetriesUnavailableBlockHash(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(100, 2, 2, 2, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	ts.fm = nil
	fm.Stop()
	fm.closeCh = make(chan struct{})
	saved := fm.indexedRange
	if saved.maps.Count() < 2 {
		t.Fatalf("fixture has %d maps, want at least 2", saved.maps.Count())
	}
	fm.indexLock.Lock()
	fm.indexedRange = filterMapsRange{}
	fm.indexedView = nil
	fm.indexLock.Unlock()

	ts.chain.addBlocks(20, 1, 1, 1, false)
	head := ts.chain.CurrentBlock()
	staleView := NewChainView(ts.chain, head.Number.Uint64(), head.Hash())
	if staleView == nil {
		t.Fatal("failed to create stale chain view")
	}
	for _, hash := range ts.chain.getCanonicalChain()[21:] {
		ts.chain.removeBlock(hash)
	}
	ts.chain.setHead(20)

	if fm.checkRevertRange(saved, staleView) {
		t.Fatal("validation completed with an unavailable block hash")
	}
	if fm.indexedRange.initialized {
		t.Fatalf("stale validation published a range: %+v", fm.indexedRange)
	}
	if _, initialized, _ := rawdb.ReadFilterMapsRange(ts.db); !initialized {
		t.Fatal("stale validation removed the saved range")
	}

	head = ts.chain.CurrentBlock()
	freshView := NewChainView(ts.chain, head.Number.Uint64(), head.Hash())
	if freshView == nil {
		t.Fatal("failed to create fresh chain view")
	}
	if !fm.checkRevertRange(saved, freshView) {
		t.Fatal("validation did not complete with a fresh view")
	}
	if !fm.indexedRange.initialized || fm.indexedRange.blocks.Last() > 20 {
		t.Fatalf("validated range not published correctly: %+v", fm.indexedRange)
	}
}

// TestFilterMapsCheckRevertRangeStopsOnShutdown checks that startup
// validation returns without publishing coverage when shutdown begins.
func TestFilterMapsCheckRevertRangeStopsOnShutdown(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(100, 2, 2, 2, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	ts.fm = nil
	fm.Stop()
	fm.closeCh = make(chan struct{})
	saved := fm.indexedRange
	if saved.maps.Count() < 2 {
		t.Fatalf("fixture has %d maps, want at least 2", saved.maps.Count())
	}
	fm.indexLock.Lock()
	fm.indexedRange = filterMapsRange{}
	fm.indexedView = nil
	fm.indexLock.Unlock()

	var targetHead uint64
	for mapIndex := saved.maps.Last() - 1; mapIndex >= saved.maps.First(); mapIndex-- {
		lastBlock, _, err := fm.getLastBlockOfMap(mapIndex)
		if err != nil {
			t.Fatalf("failed to read map %d boundary: %v", mapIndex, err)
		}
		if lastBlock > 0 {
			targetHead = lastBlock
			break
		}
	}
	if targetHead == 0 {
		t.Fatal("saved index has no usable map boundary")
	}
	view := NewChainView(ts.chain, targetHead, ts.chain.GetCanonicalHash(targetHead))
	if view == nil {
		t.Fatal("failed to create rewound chain view")
	}
	close(fm.closeCh)
	fm.checkRevertRange(saved, view)
	if fm.indexedRange.initialized {
		t.Fatalf("shutdown published covered range: %+v", fm.indexedRange)
	}
}

// TestFilterMapsCheckRevertRangeKeepsFirstCoveredBlock checks that trimming a
// saved range to a map ending at a block that spans the pruned boundary does not
// move the first covered block backward and mark pruned blocks as indexed.
func TestFilterMapsCheckRevertRangeKeepsFirstCoveredBlock(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(20, 1, 0, 0, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	ts.fm = nil
	fm.Stop()
	fm.closeCh = make(chan struct{})
	fm.indexLock.Lock()
	fm.indexedRange = filterMapsRange{}
	fm.indexedView = nil
	fm.indexLock.Unlock()

	const (
		firstMap        = uint32(1)
		lastMap         = uint32(2)
		prunedLastBlock = uint64(9)
		firstCovered    = uint64(10)
	)
	rawdb.WriteFilterMapLastBlock(ts.db, firstMap, prunedLastBlock, ts.chain.GetCanonicalHash(prunedLastBlock))
	rawdb.WriteFilterMapLastBlock(ts.db, lastMap, 15, ts.chain.GetCanonicalHash(15))
	fm.lastBlockCache.Purge()

	saved := filterMapsRange{
		initialized: true,
		maps:        common.NewRange[uint32](firstMap, 2),
		blocks:      common.NewRange[uint64](firstCovered, 10),
	}
	view := NewChainView(ts.chain, 12, ts.chain.GetCanonicalHash(12))
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	if !fm.checkRevertRange(saved, view) {
		t.Fatal("checkRevertRange failed")
	}
	if got, want := fm.indexedRange.maps, common.NewRange[uint32](firstMap, 1); got != want {
		t.Fatalf("trimmed map range: have %v, want %v", got, want)
	}
	if got, want := fm.indexedRange.blocks, common.NewRange[uint64](firstCovered, 0); got != want {
		t.Fatalf("trimmed block range: have %v, want %v", got, want)
	}
	rs, initialized, err := rawdb.ReadFilterMapsRange(ts.db)
	if err != nil || !initialized {
		t.Fatalf("saved range not persisted: initialized=%v err=%v", initialized, err)
	}
	if rs.BlocksFirst != firstCovered || rs.BlocksAfterLast != firstCovered {
		t.Fatalf("persisted block range: have [%d,%d), want [%d,%d)", rs.BlocksFirst, rs.BlocksAfterLast, firstCovered, firstCovered)
	}
}

func TestFilterMapsRangeSetBlocksEndPreservesFirst(t *testing.T) {
	fmr := filterMapsRange{blocks: common.NewRange[uint64](10, 10)}
	fmr.setBlocksAfterLast(9)
	if got, want := fmr.blocks, common.NewRange[uint64](10, 0); got != want {
		t.Fatalf("setBlocksAfterLast: have %v, want %v", got, want)
	}
	fmr.blocks = common.NewRange[uint64](10, 10)
	fmr.setBlocksLast(8)
	if got, want := fmr.blocks, common.NewRange[uint64](10, 0); got != want {
		t.Fatalf("setBlocksLast: have %v, want %v", got, want)
	}
}

func TestLoadHeadSnapshotStopsOnShutdown(t *testing.T) {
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
	close(fm.closeCh)
	if err := fm.loadHeadSnapshot(); !errors.Is(err, errIndexerStopped) {
		t.Fatalf("loadHeadSnapshot after shutdown returned %v, want errIndexerStopped", err)
	}
}

// TestFilterMapsDefersSavedRangeReset checks that startup returns without
// synchronously resetting a saved index that the current head no longer
// covers, and that queries stay on the unindexed path until the indexer has
// cleaned it up.
func TestFilterMapsDefersSavedRangeReset(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(10, 1, 1, 1, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	ts.fm.Stop()
	ts.fm = nil
	// Seed enough filter-map keys that the cleanup callback checks shutdown.
	for i := 0; i < 10050; i++ {
		var key [len("fm-r") + 8]byte
		copy(key[:], "fm-r")
		binary.BigEndian.PutUint64(key[len("fm-r"):], uint64(100000+i))
		if err := ts.db.Put(key[:], []byte{1}); err != nil {
			t.Fatal(err)
		}
	}

	ts.chain.setHead(0)
	head := ts.chain.CurrentBlock()
	view := NewChainView(ts.chain, head.Number.Uint64(), head.Hash())
	db := &blockingDeleteDB{
		KeyValueStore: ts.db,
		started:       make(chan struct{}),
		release:       make(chan struct{}),
	}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(db.release) }) }
	defer release()

	var (
		fm  *FilterMaps
		err error
	)
	done := make(chan struct{})
	go func() {
		fm, err = NewFilterMaps(db, view, 0, 0, ts.params, Config{})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("NewFilterMaps blocked on saved index recovery")
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, initialized, _ := rawdb.ReadFilterMapsRange(ts.db); !initialized {
		t.Fatal("saved range was removed before the indexer started")
	}
	if fm.indexedRange.hasIndexedBlocks() {
		t.Fatal("saved range became visible before validation")
	}
	fm.Start()
	select {
	case <-db.started:
	case <-time.After(time.Second):
		t.Fatal("indexer did not start saved index recovery")
	}

	mb := fm.NewMatcherBackend()
	syncRange, ready, err := mb.TrySyncLogIndex(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !ready || !syncRange.IndexedBlocks.IsEmpty() || syncRange.IndexedView != nil {
		t.Fatalf("query saw unvalidated index: ready=%v range=%+v", ready, syncRange)
	}

	stopDone := make(chan struct{})
	go func() {
		fm.Stop()
		close(stopDone)
	}()
	select {
	case <-fm.closeCh:
	case <-stopDone:
		t.Fatal("Stop returned while saved index cleanup was blocked")
	case <-time.After(time.Second):
		t.Fatal("Stop did not signal shutdown")
	}
	select {
	case <-stopDone:
		t.Fatal("Stop returned while saved index cleanup was blocked")
	case <-time.After(50 * time.Millisecond):
	}
	release()
	select {
	case <-stopDone:
	case <-time.After(time.Second):
		t.Fatal("Stop did not return after saved index cleanup was interrupted")
	}
	mb.Close()
	if _, initialized, _ := rawdb.ReadFilterMapsRange(ts.db); initialized {
		t.Fatal("saved range survived deferred reset")
	}
	it := ts.db.NewIterator([]byte("fm-r"), nil)
	remaining := 0
	for it.Next() {
		remaining++
	}
	it.Release()
	if err := it.Error(); err != nil {
		t.Fatal(err)
	}
	if remaining == 0 {
		t.Fatal("deferred reset was not interrupted by Stop")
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
	oldView := &ChainView{headNumber: 1, headId: common.Hash{0x01}, hashes: []common.Hash{{0x01}}}
	newView := &ChainView{headNumber: 1, headId: common.Hash{0x02}, hashes: []common.Hash{{0x02}}}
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
	view := &ChainView{headNumber: 10, headId: common.Hash{0x01}, hashes: []common.Hash{{0x01}}}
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

// TestIndexerRetriesStaleReceiptLookupAfterRewind checks that a receipt
// lookup failing on a chain view that a rewind made stale retries on the new
// head instead of disabling the indexer.
func TestIndexerRetriesStaleReceiptLookupAfterRewind(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(60, 1, 1, 1, false)

	rewound := false
	ts.chain.receiptsHook = func() {
		if rewound {
			return
		}
		rewound = true
		chain := ts.chain.getCanonicalChain()
		for _, hash := range chain[51:] {
			ts.chain.removeBlock(hash)
		}
		ts.chain.setHead(50)
	}
	ts.setHistory(0, false)
	ts.fm.WaitIdle()

	select {
	case <-ts.fm.disabledCh:
		t.Fatal("indexer disabled after receipt lookup on a stale view")
	default:
	}
	mb := ts.fm.NewMatcherBackend()
	defer mb.Close()
	syncRange, ready, err := mb.TrySyncLogIndex(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !ready {
		t.Fatal("indexer not available after rewind retry")
	}
	if syncRange.IndexedBlocks.IsEmpty() || syncRange.IndexedBlocks.Last() != 50 {
		t.Fatalf("indexed blocks = %v, want range ending at 50", syncRange.IndexedBlocks)
	}
}

// TestIndexerDoesNotSpinOnStaleTarget checks that a render failing on a stale
// view backs off instead of retrying in a tight loop when no new target arrives.
func TestIndexerDoesNotSpinOnStaleTarget(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(5, 1, 1, 1, false)
	head := ts.chain.CurrentBlock()
	staleView := NewChainView(ts.chain, head.Number.Uint64(), head.Hash())
	for _, hash := range ts.chain.getCanonicalChain()[3:] {
		ts.chain.removeBlock(hash)
	}
	ts.chain.setHead(2)

	fm, err := NewFilterMaps(ts.db, staleView, 0, 0, ts.params, Config{})
	if err != nil {
		t.Fatal(err)
	}
	ts.fm = fm
	var processed atomic.Int64
	fm.testProcessEventsHook = func() { processed.Add(1) }
	fm.Start()
	time.Sleep(3 * chainUpdateRetryDelay)
	fm.Stop()
	ts.fm = nil
	if n := processed.Load(); n > 50 {
		t.Fatalf("indexer processed %d event batches on a stale target, want bounded retries", n)
	}
}

// TestIndexerDisablesOnMissingCanonicalReceipts checks that missing receipts
// for a block that is still canonical remain a hard error.
func TestIndexerDisablesOnMissingCanonicalReceipts(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(10, 1, 1, 1, false)
	ts.chain.lock.Lock()
	delete(ts.chain.receipts, ts.chain.canonical[5])
	ts.chain.lock.Unlock()
	ts.setHistory(0, false)
	ts.fm.WaitIdle()

	select {
	case <-ts.fm.disabledCh:
	default:
		t.Fatal("indexer did not disable on missing canonical receipts")
	}
}

// TestIndexerDisablesOnMissingCanonicalHash checks that a missing canonical
// hash on a canonical view disables indexing instead of retrying forever.
func TestIndexerDisablesOnMissingCanonicalHash(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(10, 1, 1, 1, false)
	ts.chain.lock.Lock()
	ts.chain.canonical[5] = common.Hash{}
	ts.chain.lock.Unlock()
	ts.setHistory(0, false)

	done := make(chan struct{})
	go func() {
		ts.fm.WaitIdle()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("WaitIdle hung on a missing canonical hash")
	}
	select {
	case <-ts.fm.disabledCh:
	default:
		t.Fatal("indexer did not disable on missing canonical hash")
	}
}

// TestFilterMapsStopIsIdempotent checks that repeated Stop calls are safe.
func TestFilterMapsStopIsIdempotent(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()
	ts.chain.addBlocks(10, 1, 1, 1, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()
	fm := ts.fm
	ts.fm = nil
	fm.Stop()
	fm.Stop()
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

func (tc *testChain) CanonicalHashSnapshot(numbers []uint64) []common.Hash {
	tc.lock.RLock()
	defer tc.lock.RUnlock()

	hashes := make([]common.Hash, len(numbers))
	for i, number := range numbers {
		if number < uint64(len(tc.canonical)) {
			hashes[i] = tc.canonical[number]
		}
	}
	return hashes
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
		tc.ts.fm.SetTarget(NewChainView(tc, head.Number.Uint64(), head.Hash()), tc.ts.historyCutoff.Load(), 0, common.Hash{})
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
	ts.fm.SetTarget(view, cutoff, 0, common.Hash{})
	waitIdle("historyCutoff update")
	if first := ts.fm.indexedRange.blocks.First(); first == 0 || first > cutoff {
		t.Fatalf("tail unindexing did not complete: first indexed block %d, cutoff %d", first, cutoff)
	}
	if last := ts.fm.indexedRange.blocks.Last(); last != head.Number.Uint64() {
		t.Fatalf("indexed head = %d, want %d", last, head.Number.Uint64())
	}

	finalBlock := cutoff - 1
	ts.fm.SetTarget(view, cutoff, finalBlock, finalizedHash(view, finalBlock))
	waitIdle("finalBlock update")
	if ts.fm.lastFinal != finalBlock {
		t.Fatalf("finalBlock maintenance did not run: lastFinal = %d, want %d", ts.fm.lastFinal, finalBlock)
	}
}
