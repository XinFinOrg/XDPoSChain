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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/metrics"
)

var (
	errIndexerStopped = errors.New("indexer stopped")
)

var (
	mapCountGauge           = metrics.NewRegisteredGauge("filtermaps/maps/count", nil)          // actual number of rendered maps
	mapLogValueMeter        = metrics.NewRegisteredMeter("filtermaps/maps/logvalues", nil)      // number of log values processed
	mapBlockMeter           = metrics.NewRegisteredMeter("filtermaps/maps/blocks", nil)         // number of block delimiters processed
	mapRenderTimer          = metrics.NewRegisteredTimer("filtermaps/maps/rendertime", nil)     // time elapsed while rendering a single map
	mapWriteTimer           = metrics.NewRegisteredTimer("filtermaps/maps/writetime", nil)      // time elapsed while writing a batch of finished maps to db
	matchRequestTimer       = metrics.NewRegisteredTimer("filtermaps/match/requesttime", nil)   // total processing time of a matching request
	matchTaskTimer          = metrics.NewRegisteredTimer("filtermaps/match/tasktime", nil)      // processing time of a matching task
	matchBaseRowAccessMeter = metrics.NewRegisteredMeter("filtermaps/match/baserowaccess", nil) // number of accessed rows on layer 0
	matchBaseRowSizeMeter   = metrics.NewRegisteredMeter("filtermaps/match/baserowsize", nil)   // size of accessed rows on layer 0
	matchExtRowAccessMeter  = metrics.NewRegisteredMeter("filtermaps/match/extrowaccess", nil)  // number of accessed rows on higher layers
	matchExtRowSizeMeter    = metrics.NewRegisteredMeter("filtermaps/match/extrowsize", nil)    // size of accessed rows on higher layers
	matchLogLookup          = metrics.NewRegisteredMeter("filtermaps/match/loglookup", nil)     // number of log lookups based on potential matches
	matchAllMeter           = metrics.NewRegisteredMeter("filtermaps/match/matchall", nil)      // number of requests returned with ErrMatchAll
)

const (
	databaseVersion       = 2    // reindexed if database version does not match
	cachedLastBlocks      = 1000 // last block of map pointers
	cachedLvPointers      = 1000 // first log value pointer of block pointers
	cachedFilterMaps      = 3    // complete filter maps (cached by map renderer)
	cachedRenderSnapshots = 8    // saved map renderer data at block boundaries
)

// FilterMaps is the in-memory representation of the log index structure that is
// responsible for building and updating the index according to the canonical
// chain.
//
// Note that FilterMaps implements the same data structure as proposed in EIP-7745
// without the tree hashing and consensus changes:
// https://eips.ethereum.org/EIPS/eip-7745
type FilterMaps struct {
	// If disabled is set, log indexing is fully disabled.
	// This is set from Config.Disabled.
	// We chose to implement disabling this way because it requires less special
	// case logic in eth/filters.
	disabled   bool
	disabledCh chan struct{} // closed when indexing is disabled so searches can fall back

	closeCh        chan struct{}
	closeOnce      sync.Once
	closeWg        sync.WaitGroup
	history        uint64
	hashScheme     bool // use hashdb-safe delete range method
	exportFileName string
	Params

	db ethdb.KeyValueStore

	// fields written by the indexer and read by matcher backend. Indexer can
	// read them without a lock and write them under indexLock write lock.
	// Matcher backend can read them under indexLock read lock.
	indexLock    sync.RWMutex
	indexedRange filterMapsRange
	indexedView  *ChainView // always consistent with the log index
	hasTempRange bool

	// pendingRange and pendingView hold the persisted index loaded by
	// NewFilterMaps until the indexer validates it in its own goroutine.
	pendingRange *filterMapsRange
	pendingView  *ChainView

	// cleanedEpochsBefore indicates that all unindexed data before this point
	// has been cleaned.
	//
	// This field is only accessed and modified within tryUnindexTail, so no
	// explicit locking is required.
	cleanedEpochsBefore uint32

	// also accessed by indexer and matcher backend but no locking needed.
	filterMapCache *lru.Cache[uint32, filterMap]
	lastBlockCache *lru.Cache[uint32, lastBlockOfMap]
	lvPointerCache *lru.Cache[uint64, uint64]

	// the matchers set and the fields of FilterMapsMatcherBackend instances are
	// read and written both by exported functions and the indexer.
	// Note that if both indexLock and matchersLock needs to be locked then
	// indexLock should be locked first.
	matchersLock        sync.Mutex
	matchers            map[*FilterMapsMatcherBackend]struct{}
	matcherSyncMu       sync.Mutex
	matcherSyncRequests map[*FilterMapsMatcherBackend]map[*matcherSyncRequest]struct{}

	// fields only accessed by the indexer (no mutex required).
	renderSnapshots                                              *lru.Cache[uint64, *renderedMap]
	startedHeadIndex, startedTailIndex, startedTailUnindex       bool
	startedHeadIndexAt, startedTailIndexAt, startedTailUnindexAt time.Time
	loggedHeadIndex, loggedTailIndex                             bool
	lastLogHeadIndex, lastLogTailIndex                           time.Time
	ptrHeadIndex, ptrTailIndex, ptrTailUnindexBlock              uint64
	ptrTailUnindexMap                                            uint32

	targetView            *ChainView
	historyCutoff         uint64
	finalBlock, lastFinal uint64
	finalHash             common.Hash
	lastFinalHash         common.Hash
	lastFinalEpoch        uint32
	lastExportedBlock     uint64
	lastExportedHash      common.Hash
	lastExported          bool
	targetMetadataChanged bool
	tailMaintenance       bool
	stop                  bool
	targetCh              chan targetUpdate
	blockProcessingCh     chan bool
	blockProcessing       bool
	matcherSyncCh         chan *matcherSyncRequest
	waitIdleCh            chan chan bool
	tailRenderer          *mapRenderer

	// test hooks
	testDisableSnapshots, testSnapshotUsed bool
	testProcessEventsHook                  func()
}

// filterMap is a full or partial in-memory representation of a filter map where
// rows are allowed to have a nil value meaning the row is not stored in the
// structure. Note that therefore a known empty row should be represented with
// a zero-length slice.
// It can be used as a memory cache or an overlay while preparing a batch of
// changes to the structure. In either case a nil value should be interpreted
// as transparent (uncached/unchanged).
type filterMap []FilterRow

// fastCopy returns a copy of the given filter map. Note that the row slices are
// copied but their contents are not. This permits appending to the rows further
// (which happens during map rendering) without affecting the validity of
// copies made for snapshots during rendering.
// Appending to the rows of both the original map and the fast copy, or two fast
// copies of the same map would result in data corruption, therefore a fast copy
// should always be used in a read only way.
func (fm filterMap) fastCopy() filterMap {
	return slices.Clone(fm)
}

// fullCopy returns a copy of the given filter map, also making a copy of each
// individual filter row, ensuring that a modification to either one will never
// affect the other.
func (fm filterMap) fullCopy() filterMap {
	c := make(filterMap, len(fm))
	for i, row := range fm {
		c[i] = slices.Clone(row)
	}
	return c
}

// FilterRow encodes a single row of a filter map as a list of column indices.
// Note that the values are always stored in the same order as they were added
// and if the same column index is added twice, it is also stored twice.
// Order of column indices and potential duplications do not matter when searching
// for a value but leaving the original order makes reverting to a previous state
// simpler.
type FilterRow []uint32

// Equal returns true if the given filter rows are equivalent.
func (a FilterRow) Equal(b FilterRow) bool {
	return slices.Equal(a, b)
}

// filterMapsRange describes the rendered range of filter maps and the range
// of fully rendered blocks.
type filterMapsRange struct {
	initialized   bool
	headIndexed   bool
	headDelimiter uint64 // zero if headIndexed is false

	// if initialized then all maps are rendered in the maps range
	maps common.Range[uint32]

	// if tailPartialEpoch > 0 then maps between firstRenderedMap-mapsPerEpoch and
	// firstRenderedMap-mapsPerEpoch+tailPartialEpoch-1 are rendered
	tailPartialEpoch uint32

	// if initialized then all log values in the blocks range are fully
	// rendered
	// blockLvPointers are available in the blocks range
	blocks common.Range[uint64]
}

// hasIndexedBlocks returns true if the range has at least one fully indexed block.
func (fmr *filterMapsRange) hasIndexedBlocks() bool {
	return fmr.initialized && !fmr.blocks.IsEmpty() && !fmr.maps.IsEmpty()
}

// setBlocksAfterLast updates the end of the covered block range without moving
// its first block backward when the end falls before the current first block.
func (fmr *filterMapsRange) setBlocksAfterLast(afterLast uint64) {
	first := fmr.blocks.First()
	fmr.blocks.SetAfterLast(afterLast)
	if fmr.blocks.First() != first {
		fmr.blocks.SetFirst(first)
	}
}

// setBlocksLast updates the last covered block without moving the first block
// backward when the new last block falls before the current first block.
func (fmr *filterMapsRange) setBlocksLast(last uint64) {
	first := fmr.blocks.First()
	fmr.blocks.SetLast(last)
	if fmr.blocks.First() != first {
		fmr.blocks.SetFirst(first)
	}
}

// lastBlockOfMap is used for caching the (number, id) pairs belonging to the
// last block of each map.
type lastBlockOfMap struct {
	number uint64
	id     common.Hash
}

// Config contains the configuration options for NewFilterMaps.
type Config struct {
	History  uint64 // number of historical blocks to index
	Disabled bool   // disables indexing completely

	// This option enables the checkpoint JSON file generator.
	// If set, the given file will be updated with checkpoint information.
	ExportFileName string

	// expect trie nodes of hash based state scheme in the filtermaps key range;
	// use safe iterator based implementation of DeleteRange that skips them
	HashScheme bool
}

// NewFilterMaps creates a new FilterMaps. Call Start to start the indexer.
func NewFilterMaps(db ethdb.KeyValueStore, initView *ChainView, historyCutoff, finalBlock uint64, params Params, config Config) (*FilterMaps, error) {
	if !config.Disabled && initView == nil {
		return nil, errors.New("filter maps requires a chain view")
	}
	var (
		rs          rawdb.FilterMapsRange
		initialized bool
		err         error
	)
	if !config.Disabled {
		rs, initialized, err = rawdb.ReadFilterMapsRange(db)
		if err != nil || (initialized && rs.Version != databaseVersion) {
			rs, initialized = rawdb.FilterMapsRange{}, false
			log.Warn("Invalid log index database version; resetting log index")
		} else if initialized && (rs.BlocksAfterLast < rs.BlocksFirst || rs.MapsAfterLast < rs.MapsFirst) {
			rs, initialized = rawdb.FilterMapsRange{}, false
			log.Warn("Invalid log index database range; resetting log index")
		}
	}
	if err := params.sanitize(); err != nil {
		return nil, err
	}
	f := &FilterMaps{
		db:                db,
		closeCh:           make(chan struct{}),
		waitIdleCh:        make(chan chan bool),
		targetCh:          make(chan targetUpdate, 1),
		blockProcessingCh: make(chan bool, 1),
		history:           config.History,
		disabled:          config.Disabled,
		hashScheme:        config.HashScheme,
		disabledCh:        make(chan struct{}),
		exportFileName:    config.ExportFileName,
		Params:            params,
		targetView:        initView,
		// deleting last unindexed epoch might have been interrupted by shutdown
		cleanedEpochsBefore: max(rs.MapsFirst>>params.logMapsPerEpoch, 1) - 1,
		historyCutoff:       historyCutoff,
		finalBlock:          finalBlock,
		finalHash:           finalizedHash(initView, finalBlock),
		matcherSyncCh:       make(chan *matcherSyncRequest),
		matchers:            make(map[*FilterMapsMatcherBackend]struct{}),
		filterMapCache:      lru.NewCache[uint32, filterMap](cachedFilterMaps),
		lastBlockCache:      lru.NewCache[uint32, lastBlockOfMap](cachedLastBlocks),
		lvPointerCache:      lru.NewCache[uint64, uint64](cachedLvPointers),
		renderSnapshots:     lru.NewCache[uint64, *renderedMap](cachedRenderSnapshots),
	}
	if initialized {
		saved := filterMapsRange{
			initialized:      true,
			headIndexed:      rs.HeadIndexed,
			headDelimiter:    rs.HeadDelimiter,
			blocks:           common.NewRange(rs.BlocksFirst, rs.BlocksAfterLast-rs.BlocksFirst),
			maps:             common.NewRange(rs.MapsFirst, rs.MapsAfterLast-rs.MapsFirst),
			tailPartialEpoch: rs.TailPartialEpoch,
		}
		f.pendingRange = &saved
		f.pendingView = initView
	} else {
		f.indexedView = initView
	}
	return f, nil
}

// Start starts the indexer.
func (f *FilterMaps) Start() {
	f.closeWg.Add(2)
	go f.removeBloomBits()
	go f.indexerLoop()
}

// Stop ensures that the indexer is fully stopped before returning.
func (f *FilterMaps) Stop() {
	f.closeOnce.Do(func() { close(f.closeCh) })
	f.closeWg.Wait()
}

// checkRevertRange checks whether the given saved index range is consistent
// with view and publishes it, reverting inconsistent maps if necessary. It
// runs on the indexer goroutine so resetting the saved index honors Stop. It
// returns false without publishing anything when view cannot resolve or prove
// the block hash or stopping was requested.
func (f *FilterMaps) checkRevertRange(saved filterMapsRange, view *ChainView) bool {
	if view == nil {
		return false
	}
	if saved.maps.Count() == 0 {
		f.publishRange(saved, view, false)
		return true
	}
	lastMap := saved.maps.Last()
	lastBlockNumber, lastBlockId, err := f.getLastBlockOfMap(lastMap)
	if err != nil {
		log.Error("Error initializing log index database; resetting log index", "error", err)
		f.reset()
		return true
	}
	newRange := saved
	trimmed := false
	for {
		if f.isShuttingDown() {
			return false
		}
		if lastBlockNumber <= view.HeadNumber() {
			blockId, ok, err := view.anchoredBlockHashWhile(lastBlockNumber, f.isShuttingDown)
			if err != nil || !ok {
				return false
			}
			if blockId == (common.Hash{}) {
				if view.chain.GetCanonicalHash(view.headNumber) == view.headId {
					log.Error("Error initializing log index database; missing block hash for saved boundary", "block", lastBlockNumber)
					f.reset()
					return true
				}
				return false
			}
			if blockId == lastBlockId {
				break
			}
		}
		// revert last map
		if newRange.maps.Count() == 1 {
			f.reset() // reset database if no rendered maps remained
			return true
		}
		lastMap--
		newRange.maps.SetLast(lastMap)
		lastBlockNumber, lastBlockId, err = f.getLastBlockOfMap(lastMap)
		if err != nil {
			log.Error("Error initializing log index database; resetting log index", "error", err)
			f.reset()
			return true
		}
		newRange.setBlocksAfterLast(lastBlockNumber) // lastBlockNumber is probably partially indexed
		newRange.headIndexed = false
		newRange.headDelimiter = 0
		// only shorten range and leave map data; next head render will overwrite it
		trimmed = true
	}
	f.publishRange(newRange, view, trimmed)
	return true
}

// publishRange makes the given index range and view visible to queries. If
// persist is set, the range is also written to the database.
func (f *FilterMaps) publishRange(newRange filterMapsRange, view *ChainView, persist bool) {
	f.indexLock.Lock()
	defer f.indexLock.Unlock()
	if persist {
		f.setRange(f.db, view, newRange, false)
		return
	}
	f.indexedView = view
	f.indexedRange = newRange
	f.updateMatchersValidRange()
}

// reset un-initializes the FilterMaps structure and removes all related data from
// the database.
// Note that in case of leveldb database the fallback implementation of DeleteRange
// might take a long time to finish and deleting the entire database may be
// interrupted by a shutdown. Deleting the filterMapsRange entry first does
// guarantee though that the next init() will not return successfully until the
// entire database has been cleaned.
func (f *FilterMaps) reset() {
	f.indexLock.Lock()
	f.indexedRange = filterMapsRange{}
	f.indexedView = nil
	f.filterMapCache.Purge()
	f.renderSnapshots.Purge()
	f.lastBlockCache.Purge()
	f.lvPointerCache.Purge()
	f.indexLock.Unlock()
	// deleting the range first ensures that resetDb will be called again at next
	// startup and any leftover data will be removed even if it cannot finish now.
	if err := rawdb.DeleteFilterMapsRange(f.db); err != nil {
		log.Error("Failed to delete filter maps range; keeping index data for next startup", "error", err)
		return
	}
	f.safeDeleteWithLogs(rawdb.DeleteFilterMapsDb, "Resetting log index database", f.isShuttingDown)
}

// isShuttingDown returns true if FilterMaps is shutting down.
func (f *FilterMaps) isShuttingDown() bool {
	select {
	case <-f.closeCh:
		return true
	default:
		return false
	}
}

// init initializes an empty log index according to the current targetView.
func (f *FilterMaps) init() error {
	// ensure that there is no remaining data in the filter maps key range
	if err := f.safeDeleteWithLogs(rawdb.DeleteFilterMapsDb, "Resetting log index database", f.isShuttingDown); err != nil {
		return err
	}

	var bestIdx, bestLen int
	for idx, checkpointList := range checkpoints {
		// binary search for the last matching epoch head
		min, max := 0, len(checkpointList)
		for min < max {
			mid := (min + max + 1) / 2
			cp := checkpointList[mid-1]
			if cp.BlockNumber <= f.targetView.HeadNumber() {
				blockId, ok := f.targetView.blockHashWhile(cp.BlockNumber, f.isShuttingDown)
				if !ok {
					return errIndexerStopped
				}
				if blockId == cp.BlockId {
					min = mid
					continue
				}
			}
			max = mid - 1
		}
		if max > bestLen {
			bestIdx, bestLen = idx, max
		}
	}
	var initBlockNumber uint64
	if bestLen > 0 {
		initBlockNumber = checkpoints[bestIdx][bestLen-1].BlockNumber
	}
	if initBlockNumber < f.historyCutoff {
		return errors.New("cannot start indexing before history cutoff point")
	}

	f.indexLock.Lock()
	defer f.indexLock.Unlock()

	batch := f.db.NewBatch()
	for epoch := range bestLen {
		cp := checkpoints[bestIdx][epoch]
		f.storeLastBlockOfMap(batch, f.lastEpochMap(uint32(epoch)), cp.BlockNumber, cp.BlockId)
		f.storeBlockLvPointer(batch, cp.BlockNumber, cp.FirstIndex)
	}
	fmr := filterMapsRange{
		initialized: true,
	}
	if bestLen > 0 {
		cp := checkpoints[bestIdx][bestLen-1]
		fmr.blocks = common.NewRange(cp.BlockNumber+1, 0)
		fmr.maps = common.NewRange(f.firstEpochMap(uint32(bestLen)), 0)
	}
	f.setRange(batch, f.targetView, fmr, false)
	return batch.Write()
}

// removeBloomBits removes old bloom bits data from the database.
func (f *FilterMaps) removeBloomBits() {
	f.safeDeleteWithLogs(rawdb.DeleteBloomBitsDb, "Removing old bloom bits database", f.isShuttingDown)
	f.closeWg.Done()
}

// safeDeleteWithLogs is a wrapper for a function that performs a safe range
// delete operation using rawdb.SafeDeleteRange. It emits log messages if the
// process takes long enough to call the stop callback.
func (f *FilterMaps) safeDeleteWithLogs(deleteFn func(db ethdb.KeyValueStore, hashScheme bool, stopCb func(bool) bool) error, action string, stopCb func() bool) error {
	var (
		start          = time.Now()
		logPrinted     bool
		lastLogPrinted = start
	)
	switch err := deleteFn(f.db, f.hashScheme, func(deleted bool) bool {
		if deleted && (!logPrinted || time.Since(lastLogPrinted) > time.Second*10) {
			log.Info(action+" in progress...", "elapsed", common.PrettyDuration(time.Since(start)))
			logPrinted, lastLogPrinted = true, time.Now()
		}
		return stopCb()
	}); {
	case err == nil:
		if logPrinted {
			log.Info(action+" finished", "elapsed", common.PrettyDuration(time.Since(start)))
		}
		return nil
	case errors.Is(err, rawdb.ErrDeleteRangeInterrupted):
		log.Warn(action+" interrupted", "elapsed", common.PrettyDuration(time.Since(start)))
		return err
	default:
		log.Error(action+" failed", "error", err)
		return err
	}
}

// setRange updates the indexed chain view and covered range and also adds the
// changes to the given batch.
//
// Note that this function assumes that the index write lock is being held.
func (f *FilterMaps) setRange(batch ethdb.KeyValueWriter, newView *ChainView, newRange filterMapsRange, isTempRange bool) {
	f.indexedView = newView
	f.indexedRange = newRange
	f.hasTempRange = isTempRange
	f.updateMatchersValidRange()
	if newRange.initialized {
		rs := rawdb.FilterMapsRange{
			Version:          databaseVersion,
			HeadIndexed:      newRange.headIndexed,
			HeadDelimiter:    newRange.headDelimiter,
			BlocksFirst:      newRange.blocks.First(),
			BlocksAfterLast:  newRange.blocks.AfterLast(),
			MapsFirst:        newRange.maps.First(),
			MapsAfterLast:    newRange.maps.AfterLast(),
			TailPartialEpoch: newRange.tailPartialEpoch,
		}
		rawdb.WriteFilterMapsRange(batch, rs)
		if !isTempRange {
			mapCountGauge.Update(int64(newRange.maps.Count() + newRange.tailPartialEpoch))
		}
	} else {
		if err := rawdb.DeleteFilterMapsRange(batch); err != nil {
			log.Error("Failed to delete filter maps range", "error", err)
		}
		mapCountGauge.Update(0)
	}
}

// getLogByLvIndex returns the log at the given log value index. If the index does
// not point to the first log value entry of a log then no log and no error are
// returned as this can happen when the log value index was a false positive.
// Note that this function assumes that the log index structure is consistent
// with the canonical chain at the point where the given log value index points.
// If this is not the case then an invalid result or an error may be returned.
//
// Note that this function assumes that the indexer read lock is being held when
// called from outside the indexerLoop goroutine.
func (f *FilterMaps) getLogByLvIndex(lvIndex uint64) (*types.Log, error) {
	blockNumber, lvPointer, ok, err := f.getLogBlock(lvIndex)
	if !ok || err != nil {
		return nil, err
	}
	boundaryNumber, boundaryHash, err := f.getLastBlockOfMap(uint32(lvIndex >> f.logValuesPerMap))
	if err != nil {
		return nil, err
	}
	return f.getLogInBlock(context.Background(), f.indexedView, blockNumber, lvPointer, lvIndex, boundaryNumber, boundaryHash)
}

// getLogBlock returns the number of the block containing the given log value
// index, along with the log value pointer of the block. If the index is outside
// the indexed range then false is returned.
//
// Note that this function assumes that the indexer read lock is being held when
// called from outside the indexerLoop goroutine.
func (f *FilterMaps) getLogBlock(lvIndex uint64) (uint64, uint64, bool, error) {
	mapIndex := uint32(lvIndex >> f.logValuesPerMap)
	if !f.indexedRange.maps.Includes(mapIndex) {
		return 0, 0, false, nil
	}
	// find possible block range based on map to block pointers
	lastBlockNumber, _, err := f.getLastBlockOfMap(mapIndex)
	if err != nil {
		return 0, 0, false, fmt.Errorf("failed to retrieve last block of map %d containing searched log value index %d: %v", mapIndex, lvIndex, err)
	}
	var firstBlockNumber uint64
	if mapIndex > 0 {
		firstBlockNumber, _, err = f.getLastBlockOfMap(mapIndex - 1)
		if err != nil {
			return 0, 0, false, fmt.Errorf("failed to retrieve last block of map %d before searched log value index %d: %v", mapIndex, lvIndex, err)
		}
	}
	if firstBlockNumber < f.indexedRange.blocks.First() {
		firstBlockNumber = f.indexedRange.blocks.First()
	}
	// find block with binary search based on block to log value index pointers
	for firstBlockNumber < lastBlockNumber {
		midBlockNumber := (firstBlockNumber + lastBlockNumber + 1) / 2
		midLvPointer, err := f.getBlockLvPointer(midBlockNumber)
		if err != nil {
			return 0, 0, false, fmt.Errorf("failed to retrieve log value pointer of block %d while binary searching log value index %d: %v", midBlockNumber, lvIndex, err)
		}
		if lvIndex < midLvPointer {
			lastBlockNumber = midBlockNumber - 1
		} else {
			firstBlockNumber = midBlockNumber
		}
	}
	lvPointer, err := f.getBlockLvPointer(firstBlockNumber)
	if err != nil {
		return 0, 0, false, fmt.Errorf("failed to retrieve log value pointer of block %d containing searched log value index %d: %v", firstBlockNumber, lvIndex, err)
	}
	return firstBlockNumber, lvPointer, true, nil
}

// getLogInBlock returns the log at the given log value index, located in the
// given block of the chain view. The log value pointer of the block should be
// retrieved from the log index consistent with the chain view. If the index
// does not point to the first log value entry of a log then no log and no error
// are returned as this can happen when the log value index was a false positive.
//
// Note that this function does not access the log index, therefore it does not
// require the indexer read lock.
func (f *FilterMaps) getLogInBlock(ctx context.Context, view *ChainView, blockNumber, lvPointer, lvIndex, boundaryNumber uint64, boundaryHash common.Hash) (*types.Log, error) {
	receipts, ok, err := view.PinnedReceiptsWhile(blockNumber, boundaryNumber, boundaryHash, func() bool { return ctx.Err() != nil })
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve receipts for block %d containing searched log value index %d: %w", blockNumber, lvIndex, err)
	}
	if !ok {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, errors.New("receipt lookup interrupted")
	}
	if receipts == nil {
		return nil, fmt.Errorf("failed to retrieve receipts for block %d containing searched log value index %d", blockNumber, lvIndex)
	}
	// iterate through receipts to find the exact log starting at lvIndex
	for _, receipt := range receipts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for _, log := range receipt.Logs {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			l := uint64(len(log.Topics) + 1)
			r := f.valuesPerMap - lvPointer%f.valuesPerMap
			if l > r {
				lvPointer += r // skip to map boundary
			}
			if lvPointer > lvIndex {
				// lvIndex does not point to the first log value (address value)
				// generated by a log as true matches should always do, so it
				// is considered a false positive (no log and no error returned).
				return nil, nil
			}
			if lvPointer == lvIndex {
				return log, nil // potential match
			}
			lvPointer += l
		}
	}
	return nil, nil
}

// getFilterMap fetches an entire filter map from the database.
func (f *FilterMaps) getFilterMap(mapIndex uint32) (filterMap, error) {
	if fm, ok := f.filterMapCache.Get(mapIndex); ok {
		return fm, nil
	}
	fm := make(filterMap, f.mapHeight)
	for rowIndex := range fm {
		if f.isShuttingDown() {
			return nil, errIndexerStopped
		}
		rows, err := f.getFilterMapRows([]uint32{mapIndex}, uint32(rowIndex), false)
		if err != nil {
			return nil, fmt.Errorf("failed to load filter map %d from database: %w", mapIndex, err)
		}
		fm[rowIndex] = rows[0]
	}
	f.filterMapCache.Add(mapIndex, fm)
	return fm, nil
}

// getFilterMapRows fetches a set of filter map rows at the corresponding map
// indices and a shared row index. If baseLayerOnly is true then only the first
// baseRowLength entries are returned.
func (f *FilterMaps) getFilterMapRows(mapIndices []uint32, rowIndex uint32, baseLayerOnly bool) ([]FilterRow, error) {
	rows := make([]FilterRow, len(mapIndices))
	var ptr int
	for len(mapIndices) > ptr {
		var (
			groupIndex  = f.mapGroupIndex(mapIndices[ptr])
			groupLength = 1
		)
		for ptr+groupLength < len(mapIndices) && f.mapGroupIndex(mapIndices[ptr+groupLength]) == groupIndex {
			groupLength++
		}
		if err := f.getFilterMapRowsOfGroup(rows[ptr:ptr+groupLength], mapIndices[ptr:ptr+groupLength], rowIndex, baseLayerOnly); err != nil {
			return nil, err
		}
		ptr += groupLength
	}
	return rows, nil
}

// getFilterMapRowsOfGroup fetches a set of filter map rows at map indices
// belonging to the same base row group.
func (f *FilterMaps) getFilterMapRowsOfGroup(target []FilterRow, mapIndices []uint32, rowIndex uint32, baseLayerOnly bool) error {
	var (
		groupIndex  = f.mapGroupIndex(mapIndices[0])
		mapRowIndex = f.mapRowIndex(groupIndex, rowIndex)
	)
	baseRows, err := rawdb.ReadFilterMapBaseRows(f.db, mapRowIndex, f.baseRowGroupSize, f.logMapWidth)
	if err != nil {
		return fmt.Errorf("failed to retrieve base row group %d of row %d: %v", groupIndex, rowIndex, err)
	}
	for i, mapIndex := range mapIndices {
		if f.mapGroupIndex(mapIndex) != groupIndex {
			return fmt.Errorf("maps are not in the same base row group, index: %d, group: %d", mapIndex, groupIndex)
		}
		row := baseRows[f.mapGroupOffset(mapIndex)]
		if !baseLayerOnly {
			extRow, err := rawdb.ReadFilterMapExtRow(f.db, f.mapRowIndex(mapIndex, rowIndex), f.logMapWidth)
			if err != nil {
				return fmt.Errorf("failed to retrieve filter map %d extended row %d: %v", mapIndex, rowIndex, err)
			}
			row = append(row, extRow...)
		}
		target[i] = row
	}
	return nil
}

// storeFilterMapRows stores a set of filter map rows at the corresponding map
// indices and a shared row index.
func (f *FilterMaps) storeFilterMapRows(batch ethdb.Batch, mapIndices []uint32, rowIndex uint32, rows []FilterRow) error {
	for len(mapIndices) > 0 {
		var (
			pos        = 1
			groupIndex = f.mapGroupIndex(mapIndices[0])
		)
		for pos < len(mapIndices) && f.mapGroupIndex(mapIndices[pos]) == groupIndex {
			pos++
		}
		if err := f.storeFilterMapRowsOfGroup(batch, mapIndices[:pos], rowIndex, rows[:pos]); err != nil {
			return err
		}
		mapIndices, rows = mapIndices[pos:], rows[pos:]
	}
	return nil
}

// storeFilterMapRowsOfGroup stores a set of filter map rows at map indices
// belonging to the same base row group.
func (f *FilterMaps) storeFilterMapRowsOfGroup(batch ethdb.Batch, mapIndices []uint32, rowIndex uint32, rows []FilterRow) error {
	var (
		baseRows    [][]uint32
		groupIndex  = f.mapGroupIndex(mapIndices[0])
		mapRowIndex = f.mapRowIndex(groupIndex, rowIndex)
	)
	if uint32(len(mapIndices)) != f.baseRowGroupSize { // skip base rows read if all rows are replaced
		var err error
		baseRows, err = rawdb.ReadFilterMapBaseRows(f.db, mapRowIndex, f.baseRowGroupSize, f.logMapWidth)
		if err != nil {
			return fmt.Errorf("failed to retrieve filter map %d base rows %d for modification: %v", groupIndex, rowIndex, err)
		}
	} else {
		baseRows = make([][]uint32, f.baseRowGroupSize)
	}
	for i, mapIndex := range mapIndices {
		if f.mapGroupIndex(mapIndex) != groupIndex {
			return fmt.Errorf("maps are not in the same base row group, index: %d, group: %d", mapIndex, groupIndex)
		}
		baseRow := []uint32(rows[i])
		var extRow FilterRow
		if uint32(len(rows[i])) > f.baseRowLength {
			extRow = baseRow[f.baseRowLength:]
			baseRow = baseRow[:f.baseRowLength]
		}
		baseRows[f.mapGroupOffset(mapIndex)] = baseRow
		rawdb.WriteFilterMapExtRow(batch, f.mapRowIndex(mapIndex, rowIndex), extRow, f.logMapWidth)
	}
	rawdb.WriteFilterMapBaseRows(batch, mapRowIndex, baseRows, f.logMapWidth)
	return nil
}

// mapRowIndex calculates the unified storage index where the given row of the
// given map is stored. Note that this indexing scheme is the same as the one
// proposed in EIP-7745 for tree-hashing the filter map structure and for the
// same data proximity reasons it is also suitable for database representation.
// See also:
// https://eips.ethereum.org/EIPS/eip-7745#hash-tree-structure
func (f *FilterMaps) mapRowIndex(mapIndex, rowIndex uint32) uint64 {
	epochIndex, mapSubIndex := mapIndex>>f.logMapsPerEpoch, mapIndex&(f.mapsPerEpoch-1)
	return (uint64(epochIndex)<<f.logMapHeight+uint64(rowIndex))<<f.logMapsPerEpoch + uint64(mapSubIndex)
}

// getBlockLvPointer returns the starting log value index where the log values
// generated by the given block are located.
//
// Note that this function assumes that the indexer read lock is being held when
// called from outside the indexerLoop goroutine.
func (f *FilterMaps) getBlockLvPointer(blockNumber uint64) (uint64, error) {
	if lvPointer, ok := f.lvPointerCache.Get(blockNumber); ok {
		return lvPointer, nil
	}
	lvPointer, err := rawdb.ReadBlockLvPointer(f.db, blockNumber)
	if err != nil {
		return 0, fmt.Errorf("failed to retrieve log value pointer of block %d: %v", blockNumber, err)
	}
	f.lvPointerCache.Add(blockNumber, lvPointer)
	return lvPointer, nil
}

// storeBlockLvPointer stores the starting log value index where the log values
// generated by the given block are located.
func (f *FilterMaps) storeBlockLvPointer(batch ethdb.Batch, blockNumber, lvPointer uint64) {
	f.lvPointerCache.Add(blockNumber, lvPointer)
	rawdb.WriteBlockLvPointer(batch, blockNumber, lvPointer)
}

// deleteBlockLvPointer deletes the starting log value index where the log values
// generated by the given block are located.
func (f *FilterMaps) deleteBlockLvPointer(batch ethdb.Batch, blockNumber uint64) {
	f.lvPointerCache.Remove(blockNumber)
	rawdb.DeleteBlockLvPointer(batch, blockNumber)
}

// getLastBlockOfMap returns the number and id of the block that generated the
// last log value entry of the given map.
func (f *FilterMaps) getLastBlockOfMap(mapIndex uint32) (uint64, common.Hash, error) {
	if lastBlock, ok := f.lastBlockCache.Get(mapIndex); ok {
		return lastBlock.number, lastBlock.id, nil
	}
	number, id, err := rawdb.ReadFilterMapLastBlock(f.db, mapIndex)
	if err != nil {
		return 0, common.Hash{}, fmt.Errorf("failed to retrieve last block of map %d: %v", mapIndex, err)
	}
	f.lastBlockCache.Add(mapIndex, lastBlockOfMap{number: number, id: id})
	return number, id, nil
}

// storeLastBlockOfMap stores the number of the block that generated the last
// log value entry of the given map.
func (f *FilterMaps) storeLastBlockOfMap(batch ethdb.Batch, mapIndex uint32, number uint64, id common.Hash) {
	f.lastBlockCache.Add(mapIndex, lastBlockOfMap{number: number, id: id})
	rawdb.WriteFilterMapLastBlock(batch, mapIndex, number, id)
}

// deleteLastBlockOfMap deletes the number of the block that generated the last
// log value entry of the given map.
func (f *FilterMaps) deleteLastBlockOfMap(batch ethdb.Batch, mapIndex uint32) {
	f.lastBlockCache.Remove(mapIndex)
	rawdb.DeleteFilterMapLastBlock(batch, mapIndex)
}

// deleteTailEpoch deletes index data from the specified epoch. The last block
// pointer for the last map of the epoch and the corresponding block log value
// pointer are retained as these are always assumed to be available for each
// epoch as boundary markers.
// The function returns true if all index data related to the epoch (except for
// the boundary markers) has been fully removed.
func (f *FilterMaps) deleteTailEpoch(epoch uint32) (bool, error) {
	f.indexLock.Lock()
	defer f.indexLock.Unlock()

	// determine epoch boundaries
	lastBlock, _, err := f.getLastBlockOfMap(f.lastEpochMap(epoch))
	if err != nil {
		return false, fmt.Errorf("failed to retrieve last block of deleted epoch %d: %v", epoch, err)
	}
	var firstBlock uint64
	firstMap := f.firstEpochMap(epoch)
	if epoch > 0 {
		firstBlock, _, err = f.getLastBlockOfMap(firstMap - 1)
		if err != nil {
			return false, fmt.Errorf("failed to retrieve last block before deleted epoch %d: %v", epoch, err)
		}
		firstBlock++
	}
	// update rendered range if necessary
	var (
		fmr            = f.indexedRange
		firstEpoch     = f.mapEpoch(f.indexedRange.maps.First())
		afterLastEpoch = f.mapEpoch(f.indexedRange.maps.AfterLast() + f.mapsPerEpoch - 1)
	)
	if f.indexedRange.tailPartialEpoch != 0 && firstEpoch > 0 {
		firstEpoch--
	}
	switch {
	case epoch < firstEpoch:
	// cleanup of already unindexed epoch; range not affected
	case epoch == firstEpoch && epoch+1 < afterLastEpoch:
		// first fully or partially rendered epoch and there is at least one
		// rendered map in the next epoch; remove from indexed range
		fmr.tailPartialEpoch = 0
		fmr.maps.SetFirst(f.firstEpochMap(epoch + 1))
		fmr.blocks.SetFirst(lastBlock + 1)
		f.setRange(f.db, f.indexedView, fmr, false)
	default:
		// cannot be cleaned or unindexed; return with error
		return false, errors.New("invalid tail epoch number")
	}
	// remove index data
	deleteFn := func(db ethdb.KeyValueStore, hashScheme bool, stopCb func(bool) bool) error {
		first := f.mapRowIndex(firstMap, 0)
		count := f.mapRowIndex(firstMap+f.mapsPerEpoch, 0) - first
		if err := rawdb.DeleteFilterMapRows(f.db, common.NewRange(first, count), hashScheme, stopCb); err != nil {
			return err
		}
		for mapIndex := firstMap; mapIndex < firstMap+f.mapsPerEpoch; mapIndex++ {
			f.filterMapCache.Remove(mapIndex)
		}
		delMapRange := common.NewRange(firstMap, f.mapsPerEpoch-1) // keep last entry
		if err := rawdb.DeleteFilterMapLastBlocks(f.db, delMapRange, hashScheme, stopCb); err != nil {
			return err
		}
		for mapIndex := firstMap; mapIndex < firstMap+f.mapsPerEpoch-1; mapIndex++ {
			f.lastBlockCache.Remove(mapIndex)
		}
		delBlockRange := common.NewRange(firstBlock, lastBlock-firstBlock) // keep last entry
		if err := rawdb.DeleteBlockLvPointers(f.db, delBlockRange, hashScheme, stopCb); err != nil {
			return err
		}
		for blockNumber := firstBlock; blockNumber < lastBlock; blockNumber++ {
			f.lvPointerCache.Remove(blockNumber)
		}
		return nil
	}
	action := fmt.Sprintf("Deleting tail epoch #%d", epoch)
	stopFn := func() bool {
		f.processEvents()
		return f.stop || !f.targetHeadIndexed()
	}
	if err := f.safeDeleteWithLogs(deleteFn, action, stopFn); err == nil {
		// everything removed; mark as cleaned and report success
		if f.cleanedEpochsBefore == epoch {
			f.cleanedEpochsBefore = epoch + 1
		}
		return true, nil
	} else {
		// more data left in epoch range; mark as dirty and report unfinished
		if f.cleanedEpochsBefore > epoch {
			f.cleanedEpochsBefore = epoch
		}
		if errors.Is(err, rawdb.ErrDeleteRangeInterrupted) {
			return false, nil
		}
		return false, err
	}
}

// exportPending reports whether a checkpoint export can be attempted now.
// It stays false while tryExportCheckpoints would defer for pending tail
// backfill, so waitForNewHead does not wake for an export that cannot run yet.
func (f *FilterMaps) exportPending() bool {
	if !f.exportDue() {
		return false
	}
	return f.exportFileName == "" || !f.tailBackfillPending()
}

// exportDue reports whether the finalized block target has not been exported
// yet and is covered by the target chain view.
func (f *FilterMaps) exportDue() bool {
	if f.finalBlock == 0 {
		return false
	}
	if f.targetView == nil || f.targetView.HeadNumber() < f.finalBlock {
		return false
	}
	return f.finalBlock != f.lastFinal || f.finalHash != f.lastFinalHash
}

// tailBackfillPending reports whether tryIndexTail still has a tail epoch to
// render.
func (f *FilterMaps) tailBackfillPending() bool {
	firstEpoch := f.mapEpoch(f.indexedRange.maps.First())
	return firstEpoch > 0 && f.needTailEpoch(firstEpoch-1)
}

// tryExportCheckpoints attempts a checkpoint export for the current finalized block.
func (f *FilterMaps) tryExportCheckpoints() {
	if !f.exportPending() {
		if f.exportDue() && f.exportFileName != "" && f.tailBackfillPending() {
			log.Debug("Checkpoint export deferred until tail indexing completes", "finalBlock", f.finalBlock, "firstIndexedBlock", f.indexedRange.blocks.First())
		}
		return
	}
	f.lastFinal = f.finalBlock
	f.lastFinalHash = f.finalHash
	if f.exportFileName != "" {
		f.exportCheckpoints()
	}
}

// exportCheckpoints exports epoch checkpoints in the format used by checkpoints.go.
//
// Note: acquiring the indexLock read lock is unnecessary here, as this function
// is always called within the indexLoop.
func (f *FilterMaps) exportCheckpoints() {
	type checkpoint struct {
		blockNumber uint64
		blockID     common.Hash
		lvPtr       uint64
	}
	var (
		checkpoints  []checkpoint
		completeMaps = !f.indexedRange.maps.IsEmpty()
		lastMap      uint32
	)
	if completeMaps {
		lastMap = f.indexedRange.maps.Last()
		// The last map may be partial while the head is indexed, so it cannot
		// close an epoch yet. A head delimiter at the map end means the map is full.
		if f.indexedRange.headIndexed && f.indexedRange.headDelimiter < uint64(lastMap+1)<<f.logValuesPerMap {
			if lastMap == 0 {
				completeMaps = false
			} else {
				lastMap--
			}
		}
	}
	if completeMaps {
		maxEpoch := f.mapEpoch(lastMap)
		// Check the boundaries around the last exported epoch before loading the
		// whole checkpoint list, so finalized updates inside the next epoch stay
		// cheap. Boundary block numbers never decrease with the epoch (the map
		// renderer rejects non-continuous block numbers), so unchanged exported
		// boundary hash and block number plus these two boundaries decide whether
		// the checkpoint list can have changed. Anything unproven or unreadable
		// falls through to the full walk.
		if f.lastFinalEpoch > 0 {
			prevBoundary := f.lastEpochMap(f.lastFinalEpoch - 1)
			if prevBoundary <= lastMap {
				if lastBlock, lastBlockID, err := f.getLastBlockOfMap(prevBoundary); err == nil &&
					lastBlock == f.lastExportedBlock && lastBlockID == f.lastExportedHash && lastBlock <= f.finalBlock {
					nextBoundary := f.lastEpochMap(f.lastFinalEpoch)
					if nextBoundary > lastMap {
						return
					}
					if nextBlock, _, err := f.getLastBlockOfMap(nextBoundary); err == nil && nextBlock > f.finalBlock {
						return
					}
				}
			}
		}
		// Epoch boundary markers and their log value pointers are retained even
		// after tail pruning, unlike arbitrary block pointers below the retained
		// history. Walk those boundaries to find the epochs fully covered by the
		// finalized block.
		for epoch := uint32(0); epoch <= maxEpoch; epoch++ {
			mapIndex := f.lastEpochMap(epoch)
			if mapIndex > lastMap {
				break
			}
			lastBlock, lastBlockID, err := f.getLastBlockOfMap(mapIndex)
			if err != nil {
				log.Error("Error fetching last block of epoch", "epoch", epoch, "error", err)
				return
			}
			if lastBlock > f.finalBlock {
				break
			}
			lvPtr, err := f.getBlockLvPointer(lastBlock)
			if err != nil {
				log.Error("Error fetching log value pointer of last block", "block", lastBlock, "error", err)
				return
			}
			checkpoints = append(checkpoints, checkpoint{blockNumber: lastBlock, blockID: lastBlockID, lvPtr: lvPtr})
		}
	}
	epochCount := uint32(len(checkpoints))
	if f.lastExported && epochCount == f.lastFinalEpoch && (epochCount == 0 ||
		(checkpoints[epochCount-1].blockNumber == f.lastExportedBlock && checkpoints[epochCount-1].blockID == f.lastExportedHash)) {
		return
	}
	var buf bytes.Buffer
	buf.WriteString("[\n")
	comma := ","
	for i, cp := range checkpoints {
		if i == len(checkpoints)-1 {
			comma = ""
		}
		fmt.Fprintf(&buf, "{\"blockNumber\": %d, \"blockId\": \"0x%064x\", \"firstIndex\": %d}%s\n", cp.blockNumber, cp.blockID, cp.lvPtr, comma)
	}
	buf.WriteString("]\n")

	log.Info("Exporting log index checkpoints", "epochs", epochCount, "file", f.exportFileName)
	if err := writeFileAtomically(f.exportFileName, buf.Bytes()); err != nil {
		log.Error("Error writing checkpoint export file", "name", f.exportFileName, "error", err)
		return
	}
	f.lastFinalEpoch = epochCount
	f.lastExported = true
	if epochCount > 0 {
		last := checkpoints[epochCount-1]
		f.lastExportedBlock = last.blockNumber
		f.lastExportedHash = last.blockID
	}
}

// resolvePath returns the file path refers to after following symlinks,
// including a dangling final link.
func resolvePath(path string) (string, error) {
	// Stat makes the kernel walk path first, so a traversal refusal on a symlink
	// that Lstat and Readlink can still inspect (for example Linux
	// fs.protected_symlinks) is returned instead of bypassed by manual resolution.
	if _, err := os.Stat(path); err != nil && !os.IsNotExist(err) {
		return "", err
	}
	for links := 0; ; links++ {
		if links > 255 {
			return "", errors.New("too many levels of symbolic links")
		}
		dir, base := filepath.Split(path)
		if dir == "" {
			dir = "."
		}
		dir, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return "", err
		}
		path = filepath.Join(dir, base)
		info, err := os.Lstat(path)
		if err != nil {
			if os.IsNotExist(err) {
				return path, nil
			}
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return path, nil
		}
		target, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(target) {
			target = resolveSymlinkTarget(dir, target)
		}
		path = target
	}
}

func resolveSymlinkTarget(dir, target string) string {
	// Windows root-relative targets (such as `\data`) resolve from the link's
	// volume root rather than its directory.
	if target != "" && os.IsPathSeparator(target[0]) && filepath.VolumeName(target) == "" {
		vol := filepath.VolumeName(dir)
		if vol == "" {
			if wd, err := os.Getwd(); err == nil {
				vol = filepath.VolumeName(wd)
			}
		}
		if vol != "" {
			return vol + target
		}
	}
	return dir + string(filepath.Separator) + target
}

type atomicTempFile interface {
	Write([]byte) (int, error)
	Name() string
	Chmod(os.FileMode) error
	Sync() error
	Close() error
}

var atomicFileHooks = struct {
	createTemp func(string, string) (atomicTempFile, error)
	rename     func(string, string) error
}{
	createTemp: func(dir, pattern string) (atomicTempFile, error) {
		return os.CreateTemp(dir, pattern)
	},
	rename: os.Rename,
}

// writeFileAtomically writes data to a temporary file and renames it over path.
// If path is a symlink, the link is kept and its target is replaced.
// An existing destination's mode is preserved; a new file is created with mode 0o600.
// An existing destination that is not a regular file is rejected.
func writeFileAtomically(path string, data []byte) error {
	path, err := resolvePath(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := atomicFileHooks.createTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	preserveMode := false
	var perm os.FileMode
	if info, err := os.Stat(path); err == nil {
		// Renaming over a FIFO, socket or device would replace the endpoint with
		// a regular file, so refuse instead of dropping the destination.
		if !info.Mode().IsRegular() {
			tmp.Close()
			return fmt.Errorf("destination %s is not a regular file (%s)", path, info.Mode())
		}
		perm = info.Mode().Perm()
		preserveMode = true
	} else if !os.IsNotExist(err) {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if preserveMode {
		if err := tmp.Chmod(perm); err != nil {
			tmp.Close()
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := atomicFileHooks.rename(tmpName, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
