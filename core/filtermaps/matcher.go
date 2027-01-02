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
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/mclock"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/log"
)

const doRuntimeStats = false

// ErrMatchAll is returned when the specified filter matches everything.
// Handling this case in filtermaps would require an extra special case and
// would actually be slower than reverting to legacy filter.
var ErrMatchAll = errors.New("match all patterns not supported")

// MatcherBackend defines the functions required for searching in the log index
// data structure. It is currently implemented by FilterMapsMatcherBackend but
// once EIP-7745 is implemented and active, these functions can also be trustlessly
// served by a remote prover.
type MatcherBackend interface {
	GetParams() *Params
	GetBlockLvPointer(ctx context.Context, blockNumber uint64) (uint64, error)
	GetFilterMapRows(ctx context.Context, mapIndices []uint32, rowIndex uint32, baseLayerOnly bool) ([]FilterRow, error)
	GetLogByLvIndex(ctx context.Context, lvIndex uint64) (*types.Log, error)
	SyncLogIndex(ctx context.Context) (SyncRange, error)
	Close()
}

// batchLogMatcherBackend is optionally implemented by MatcherBackend
// implementations that can resolve multiple log value indices in one batch.
type batchLogMatcherBackend interface {
	GetLogsByLvIndices(ctx context.Context, lvIndices []uint64) ([]*types.Log, error)
}

// orderedBatchLogMatcherBackend is optionally implemented by batched backends
// that carry their receipt scan cursor across non-decreasing candidate calls.
type orderedBatchLogMatcherBackend interface {
	getLogsByLvIndices(ctx context.Context, lvIndices []uint64, cursor *batchLogCursor) ([]*types.Log, *batchLogCursor, error)
}

// SyncRange is returned by MatcherBackend.SyncLogIndex. It contains the chain
// view the returned ranges are consistent with, the indexed range that is
// currently consistent with the chain and the valid range that has not been
// changed and has been consistent with all states of the chain since the
// previous SyncLogIndex or the creation of the matcher backend.
type SyncRange struct {
	IndexedView *ChainView
	// block range where the index has not changed since the last matcher sync
	// and therefore the set of matches found in this region is guaranteed to
	// be valid and complete.
	ValidBlocks common.Range[uint64]
	// block range indexed according to the given chain head.
	IndexedBlocks common.Range[uint64]
}

// GetPotentialMatches returns a list of logs that are potential matches for the
// given filter criteria. If parts of the log index in the searched range are
// missing or changed during the search process then the resulting logs belonging
// to that block range might be missing or incorrect.
// Also note that the returned list may contain false positives.
func GetPotentialMatches(ctx context.Context, backend MatcherBackend, firstBlock, lastBlock uint64, addresses []common.Address, topics [][]common.Hash) ([]*types.Log, error) {
	if firstBlock > lastBlock {
		return nil, fmt.Errorf("invalid block range: first block %d after last block %d", firstBlock, lastBlock)
	}
	params := backend.GetParams()
	// find the log value index range to search
	firstIndex, err := backend.GetBlockLvPointer(ctx, firstBlock)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve log value pointer for first block %d: %w", firstBlock, err)
	}
	lastIndex, err := backend.GetBlockLvPointer(ctx, lastBlock+1)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve log value pointer after last block %d: %w", lastBlock, err)
	}
	// Clamping can make both endpoints resolve to the same pointer even for an
	// ordered block range; such a range contains no indexed log values.
	if lastIndex == firstIndex {
		return nil, nil
	}
	if lastIndex < firstIndex {
		// A concurrent rewind between the two pointer lookups can invert the
		// endpoints; return an empty result and let SyncLogIndex validation
		// exclude and re-process the range.
		return nil, nil
	}
	lastIndex--

	// build matcher according to the given filter criteria
	matchers := make([]matcher, len(topics)+1)
	// matchAddress signals a match when there is a match for any of the given
	// addresses.
	// If the list of addresses is empty then it creates a "wild card" matcher
	// that signals every index as a potential match.
	matchAddress := make(matchAny, len(addresses))
	for i, address := range addresses {
		matchAddress[i] = &singleMatcher{backend: backend, value: addressValue(address)}
	}
	matchers[0] = matchAddress
	for i, topicList := range topics {
		// matchTopic signals a match when there is a match for any of the topics
		// specified for the given position (topicList).
		// If topicList is empty then it creates a "wild card" matcher that signals
		// every index as a potential match.
		matchTopic := make(matchAny, len(topicList))
		for j, topic := range topicList {
			matchTopic[j] = &singleMatcher{backend: backend, value: topicValue(topic)}
		}
		matchers[i+1] = matchTopic
	}
	// matcher is the final sequence matcher that signals a match when all underlying
	// matchers signal a match for consecutive log value indices.
	matcher := newMatchSequence(params, matchers)

	firstMap, lastMap := uint32(firstIndex>>params.logValuesPerMap), uint32(lastIndex>>params.logValuesPerMap)
	m := &matcherEnv{
		ctx:        ctx,
		backend:    backend,
		params:     params,
		matcher:    matcher,
		firstIndex: firstIndex,
		lastIndex:  lastIndex,
		firstMap:   firstMap,
		lastMap:    lastMap,
	}

	start := time.Now()
	res, err := m.process()
	matchRequestTimer.Update(time.Since(start))

	if doRuntimeStats {
		log.Info("Log search finished", "elapsed", time.Since(start))
		for i, ma := range matchers {
			for j, m := range ma.(matchAny) {
				log.Info("Single matcher stats", "matchSequence", i, "matchAny", j)
				m.(*singleMatcher).stats.print()
			}
		}
		log.Info("Get log stats")
		m.getLogStats.print()
	}
	return res, err
}

type matcherEnv struct {
	getLogStats           runtimeStats // 64 bit aligned
	ctx                   context.Context
	backend               MatcherBackend
	params                *Params
	matcher               matcher
	firstIndex, lastIndex uint64
	firstMap, lastMap     uint32
	batchCursor           *batchLogCursor
}

// maxMapsPerTask bounds the number of maps whose candidate lists one worker
// task retains while waiting for ordered receipt lookup.
const maxMapsPerTask = 64

func (m *matcherEnv) process() ([]*types.Log, error) {
	type mapGroup struct{ firstMap, lastMap uint32 }
	type task struct {
		firstMap, lastMap uint32
		matches           []potentialMatches
		matchTime         time.Duration
		err               error
		done              chan struct{}
	}

	firstEpoch, lastEpoch := uint64(m.firstMap>>m.params.logMapsPerEpoch), uint64(m.lastMap>>m.params.logMapsPerEpoch)
	epoch := firstEpoch
	var (
		groupFirst   uint64
		groupLast    uint64
		groupLoaded  bool
		noMoreGroups bool
	)
	nextGroup := func() (mapGroup, bool, error) {
		if !groupLoaded {
			if epoch > lastEpoch {
				return mapGroup{}, false, nil
			}
			fm, lm, err := m.epochMapRange(uint32(epoch))
			if err != nil {
				return mapGroup{}, false, err
			}
			groupFirst, groupLast, groupLoaded = uint64(fm), uint64(lm), true
		}
		group := mapGroup{
			firstMap: uint32(groupFirst),
			lastMap:  uint32(min(groupFirst+maxMapsPerTask-1, groupLast)),
		}
		groupFirst = uint64(group.lastMap) + 1
		if groupFirst > groupLast {
			groupLoaded = false
			epoch++
		}
		return group, true, nil
	}

	taskCh := make(chan *task)
	workerCtx, cancel := context.WithCancel(m.ctx)
	workerEnv := *m
	workerEnv.ctx = workerCtx
	var wg sync.WaitGroup
	defer func() {
		cancel()
		close(taskCh)
		wg.Wait()
	}()

	worker := func() {
		for task := range taskCh {
			if task == nil {
				break
			}
			matchStart := time.Now()
			task.matches, task.err = workerEnv.processMapRange(task.firstMap, task.lastMap)
			task.matchTime = time.Since(matchStart)
			close(task.done)
		}
		wg.Done()
	}

	for range 4 {
		wg.Add(1)
		go worker()
	}

	var logs []*types.Log
	// startTask is the next task to send whenever a worker can accept it.
	// waitTask is the next task we are waiting for to finish in order to
	// resolve and append results in the correct order.
	const maxOutstandingTasks = 8
	startTask, waitTask := 0, 0
	tasks := make(map[int]*task)
	for !noMoreGroups || waitTask < startTask {
		if err := m.ctx.Err(); err != nil {
			return nil, err
		}
		var (
			sendCh   chan<- *task
			nextTask *task
		)
		if !noMoreGroups && startTask < waitTask+maxOutstandingTasks {
			if tasks[startTask] == nil {
				group, ok, err := nextGroup()
				if err != nil {
					return nil, err
				}
				if !ok {
					noMoreGroups = true
				} else {
					tasks[startTask] = &task{
						firstMap: group.firstMap,
						lastMap:  group.lastMap,
						done:     make(chan struct{}),
					}
				}
			}
			if !noMoreGroups {
				sendCh, nextTask = taskCh, tasks[startTask]
			}
		}
		var waitDone <-chan struct{}
		if waitTask < startTask {
			waitDone = tasks[waitTask].done
		}
		if sendCh == nil && waitDone == nil {
			break
		}
		select {
		case sendCh <- nextTask:
			startTask++
		case <-waitDone:
			task := tasks[waitTask]
			delete(tasks, waitTask)
			if task.err != nil {
				if task.err == ErrMatchAll {
					matchAllMeter.Mark(1)
					return nil, task.err
				}
				return nil, fmt.Errorf("failed to process log index maps %d-%d: %w", task.firstMap, task.lastMap, task.err)
			}
			lookupStart := time.Now()
			var st int
			m.getLogStats.setState(&st, stGetLog)
			epochLogs, err := m.getLogsFromMatches(task.matches)
			m.getLogStats.setState(&st, stNone)
			if err != nil {
				return nil, err
			}
			m.getLogStats.addAmount(stGetLog, int64(len(epochLogs)))
			matchTaskTimer.Update(task.matchTime + time.Since(lookupStart))
			logs = append(logs, epochLogs...)
			waitTask++
		case <-m.ctx.Done():
			return nil, m.ctx.Err()
		}
	}
	return logs, nil
}

func (m *matcherEnv) epochMapRange(epochIndex uint32) (uint32, uint32, error) {
	fm, lm := epochIndex<<m.params.logMapsPerEpoch, (epochIndex+1)<<m.params.logMapsPerEpoch-1
	if fm < m.firstMap {
		fm = m.firstMap
	}
	if lm > m.lastMap {
		lm = m.lastMap
	}
	if fm > lm {
		return 0, 0, fmt.Errorf("inverted map range %d > %d in epoch %d", fm, lm, epochIndex)
	}
	return fm, lm, nil
}

func (m *matcherEnv) processMapRange(firstMap, lastMap uint32) ([]potentialMatches, error) {
	mapIndices := make([]uint32, lastMap+1-firstMap)
	for i := range mapIndices {
		mapIndices[i] = firstMap + uint32(i)
	}
	matches, err := m.getAllMatches(mapIndices)
	if err != nil {
		return nil, err
	}
	for _, match := range matches {
		if match == nil {
			return nil, ErrMatchAll
		}
	}
	return matches, nil
}

// getLogsFromMatches returns the logs located at the in-range log value indices
// of the given per-map potential matches, in input order. Batched backends
// receive candidates in chunks of at most candidateBatchSize.
func (m *matcherEnv) getLogsFromMatches(matches []potentialMatches) ([]*types.Log, error) {
	batchBackend, batched := m.backend.(batchLogMatcherBackend)
	orderedBackend, ordered := m.backend.(orderedBatchLogMatcherBackend)
	var (
		logs  []*types.Log
		batch []uint64
	)
	flush := func() error {
		var (
			batchLogs []*types.Log
			err       error
		)
		if ordered {
			batchLogs, m.batchCursor, err = orderedBackend.getLogsByLvIndices(m.ctx, batch, m.batchCursor)
		} else {
			batchLogs, err = batchBackend.GetLogsByLvIndices(m.ctx, batch)
		}
		if err != nil {
			return err
		}
		matchLogLookup.Mark(int64(len(batch)))
		logs = append(logs, batchLogs...)
		// The ordered backend consumes lvIndices before returning; other backends get a fresh slice per chunk.
		if ordered {
			batch = batch[:0]
		} else {
			batch = nil
		}
		return nil
	}
	for _, match := range matches {
		for _, lvIndex := range match {
			if err := m.ctx.Err(); err != nil {
				return nil, err
			}
			if lvIndex < m.firstIndex || lvIndex > m.lastIndex {
				continue
			}
			if !batched {
				log, err := m.backend.GetLogByLvIndex(m.ctx, lvIndex)
				if err != nil {
					return logs, fmt.Errorf("failed to retrieve log at index %d: %w", lvIndex, err)
				}
				if log != nil {
					logs = append(logs, log)
				}
				matchLogLookup.Mark(1)
				continue
			}
			batch = append(batch, lvIndex)
			if len(batch) == candidateBatchSize {
				if err := flush(); err != nil {
					return nil, err
				}
			}
		}
	}
	if len(batch) > 0 {
		if err := flush(); err != nil {
			return nil, err
		}
	}
	return logs, nil
}

// getAllMatches creates an instance for a given matcher and set of map indices,
// iterates through mapping layers and collects all results, then returns all
// results in the same order as the map indices were specified.
func (m *matcherEnv) getAllMatches(mapIndices []uint32) ([]potentialMatches, error) {
	instance := m.matcher.newInstance(mapIndices)
	resultsMap := make(map[uint32]potentialMatches)
	for layerIndex := uint32(0); len(resultsMap) < len(mapIndices); layerIndex++ {
		results, err := instance.getMatchesForLayer(m.ctx, layerIndex)
		if err != nil {
			return nil, err
		}
		for _, result := range results {
			resultsMap[result.mapIndex] = result.matches
		}
	}
	matches := make([]potentialMatches, len(mapIndices))
	for i, mapIndex := range mapIndices {
		matches[i] = resultsMap[mapIndex]
	}
	return matches, nil
}

// matcher defines a general abstraction for any matcher configuration that
// can instantiate a matcherInstance.
type matcher interface {
	newInstance(mapIndices []uint32) matcherInstance
}

// matcherInstance defines a general abstraction for a matcher configuration
// working on a specific set of map indices and eventually returning a list of
// potentially matching log value indices.
// Note that processing happens per mapping layer, each call returning a set
// of results for the maps where the processing has been finished at the given
// layer. Map indices can also be dropped before a result is returned for them
// in case the result is no longer interesting. Dropping indices twice or after
// a result has been returned has no effect. Exactly one matcherResult is
// returned per requested map index unless dropped.
type matcherInstance interface {
	getMatchesForLayer(ctx context.Context, layerIndex uint32) ([]matcherResult, error)
	dropIndices(mapIndices []uint32)
}

// matcherResult contains the list of potentially matching log value indices
// for a given map index.
type matcherResult struct {
	mapIndex uint32
	matches  potentialMatches
}

// singleMatcher implements matcher by returning matches for a single log value hash.
type singleMatcher struct {
	backend MatcherBackend
	value   common.Hash
	stats   runtimeStats
}

// singleMatcherInstance is an instance of singleMatcher.
type singleMatcherInstance struct {
	*singleMatcher
	mapIndices []uint32
	filterRows map[uint32][]FilterRow
}

// newInstance creates a new instance of singleMatcher.
func (m *singleMatcher) newInstance(mapIndices []uint32) matcherInstance {
	filterRows := make(map[uint32][]FilterRow)
	for _, idx := range mapIndices {
		filterRows[idx] = []FilterRow{}
	}
	copiedIndices := make([]uint32, len(mapIndices))
	copy(copiedIndices, mapIndices)
	return &singleMatcherInstance{
		singleMatcher: m,
		mapIndices:    copiedIndices,
		filterRows:    filterRows,
	}
}

// getMatchesForLayer implements matcherInstance.
func (m *singleMatcherInstance) getMatchesForLayer(ctx context.Context, layerIndex uint32) (results []matcherResult, err error) {
	var st int
	m.stats.setState(&st, stOther)
	params := m.backend.GetParams()
	var ptr int
	for len(m.mapIndices) > ptr {
		// find next group of map indices mapped onto the same row
		maskedMapIndex := params.maskedMapIndex(m.mapIndices[ptr], layerIndex)
		rowIndex := params.rowIndex(m.mapIndices[ptr], layerIndex, m.value)
		groupLength := 1
		for ptr+groupLength < len(m.mapIndices) && params.maskedMapIndex(m.mapIndices[ptr+groupLength], layerIndex) == maskedMapIndex {
			groupLength++
		}
		if layerIndex == 0 {
			m.stats.setState(&st, stFetchFirst)
		} else {
			m.stats.setState(&st, stFetchMore)
		}
		groupRows, err := m.backend.GetFilterMapRows(ctx, m.mapIndices[ptr:ptr+groupLength], rowIndex, layerIndex == 0)
		if err != nil {
			m.stats.setState(&st, stNone)
			return nil, fmt.Errorf("failed to retrieve filter map %d row %d: %w", m.mapIndices[ptr], rowIndex, err)
		}
		m.stats.setState(&st, stOther)
		for i := range groupLength {
			mapIndex := m.mapIndices[ptr+i]
			filterRow := groupRows[i]
			filterRows, ok := m.filterRows[mapIndex]
			if !ok {
				panic("dropped map in mapIndices")
			}
			if layerIndex == 0 {
				matchBaseRowAccessMeter.Mark(1)
				matchBaseRowSizeMeter.Mark(int64(len(filterRow)))
			} else {
				matchExtRowAccessMeter.Mark(1)
				matchExtRowSizeMeter.Mark(int64(len(filterRow)))
			}
			m.stats.addAmount(st, int64(len(filterRow)))
			filterRows = append(filterRows, filterRow)
			if uint32(len(filterRow)) < params.maxRowLength(layerIndex) {
				m.stats.setState(&st, stProcess)
				matches := params.potentialMatches(filterRows, mapIndex, m.value)
				m.stats.addAmount(st, int64(len(matches)))
				results = append(results, matcherResult{
					mapIndex: mapIndex,
					matches:  matches,
				})
				m.stats.setState(&st, stOther)
				delete(m.filterRows, mapIndex)
			} else {
				m.filterRows[mapIndex] = filterRows
			}
		}
		ptr += groupLength
	}
	m.cleanMapIndices()
	m.stats.setState(&st, stNone)
	return results, nil
}

// dropIndices implements matcherInstance.
func (m *singleMatcherInstance) dropIndices(dropIndices []uint32) {
	for _, mapIndex := range dropIndices {
		delete(m.filterRows, mapIndex)
	}
	m.cleanMapIndices()
}

// cleanMapIndices removes map indices from the list if there is no matching
// filterRows entry because a result has been returned or the index has been
// dropped.
func (m *singleMatcherInstance) cleanMapIndices() {
	var j int
	for i, mapIndex := range m.mapIndices {
		if _, ok := m.filterRows[mapIndex]; ok {
			if i != j {
				m.mapIndices[j] = mapIndex
			}
			j++
		}
	}
	m.mapIndices = m.mapIndices[:j]
}

// matchAny combines a set of matchers and returns a match for every position
// where any of the underlying matchers signaled a match. A zero-length matchAny
// acts as a "wild card" that signals a potential match at every position.
type matchAny []matcher

// matchAnyInstance is an instance of matchAny.
type matchAnyInstance struct {
	matchAny
	mapIndices []uint32
	// results holds the matches of each alternative by reference for every map
	// index; they are merged once in finishAll so that the accumulated union is
	// not copied again for every alternative.
	results map[uint32][]potentialMatches

	active      matcherInstance
	activeMaps  []uint32
	activeLayer uint32
	altIndex    int
}

// newInstance creates a new instance of matchAny.
func (m matchAny) newInstance(mapIndices []uint32) matcherInstance {
	if len(m) == 1 {
		return m[0].newInstance(mapIndices)
	}
	return &matchAnyInstance{
		matchAny:   m,
		mapIndices: slices.Clone(mapIndices),
		results:    make(map[uint32][]potentialMatches, len(mapIndices)),
	}
}

// getMatchesForLayer implements matcherInstance.
func (m *matchAnyInstance) getMatchesForLayer(ctx context.Context, _ uint32) ([]matcherResult, error) {
	if len(m.mapIndices) == 0 {
		return nil, nil
	}
	if len(m.matchAny) == 0 {
		// return "wild card" results (potentialMatches(nil) is interpreted as a
		// potential match at every log value index of the map).
		mergedResults := make([]matcherResult, len(m.mapIndices))
		for i, mapIndex := range m.mapIndices {
			mergedResults[i] = matcherResult{mapIndex: mapIndex, matches: nil}
		}
		m.mapIndices = nil
		return mergedResults, nil
	}
	if m.active == nil {
		if m.altIndex >= len(m.matchAny) {
			return m.finishAll()
		}
		m.active = m.matchAny[m.altIndex].newInstance(m.mapIndices)
		m.activeMaps = slices.Clone(m.mapIndices)
		m.activeLayer = 0
	}
	layer := m.activeLayer
	layerResults, err := m.active.getMatchesForLayer(ctx, layer)
	if err != nil {
		return nil, fmt.Errorf("failed to evaluate child matcher on layer %d: %w", layer, err)
	}
	m.activeLayer++
	var returned []matcherResult
	if len(layerResults) > 0 {
		done := make(map[uint32]struct{}, len(layerResults))
		for _, result := range layerResults {
			done[result.mapIndex] = struct{}{}
			if result.matches == nil {
				// A wild card cannot be narrowed by the remaining alternatives.
				returned = append(returned, matcherResult{mapIndex: result.mapIndex, matches: nil})
				delete(m.results, result.mapIndex)
				continue
			}
			if len(result.matches) == 0 {
				if _, ok := m.results[result.mapIndex]; !ok {
					m.results[result.mapIndex] = []potentialMatches{{}}
				}
				continue
			}
			alternatives := m.results[result.mapIndex]
			if len(alternatives) == 1 && alternatives[0] != nil && len(alternatives[0]) == 0 {
				alternatives = alternatives[:0]
			}
			m.results[result.mapIndex] = append(alternatives, result.matches)
		}
		j := 0
		for _, mapIndex := range m.activeMaps {
			if _, ok := done[mapIndex]; !ok {
				m.activeMaps[j] = mapIndex
				j++
			}
		}
		m.activeMaps = m.activeMaps[:j]
		if len(returned) > 0 {
			m.removeMapIndices(returned)
		}
	}
	if len(m.activeMaps) == 0 {
		m.advanceAlternative()
		if m.altIndex >= len(m.matchAny) {
			finalResults, err := m.finishAll()
			if err != nil {
				return nil, err
			}
			returned = append(returned, finalResults...)
		}
	}
	return returned, nil
}

func (m *matchAnyInstance) advanceAlternative() {
	m.active = nil
	m.activeMaps = nil
	m.activeLayer = 0
	m.altIndex++
}

func (m *matchAnyInstance) removeMapIndices(results []matcherResult) {
	drop := make(map[uint32]struct{}, len(results))
	for _, result := range results {
		drop[result.mapIndex] = struct{}{}
	}
	j := 0
	for _, mapIndex := range m.mapIndices {
		if _, ok := drop[mapIndex]; !ok {
			m.mapIndices[j] = mapIndex
			j++
		}
	}
	m.mapIndices = m.mapIndices[:j]
}

func (m *matchAnyInstance) finishAll() ([]matcherResult, error) {
	results := make([]matcherResult, 0, len(m.mapIndices))
	for _, mapIndex := range m.mapIndices {
		alternatives, ok := m.results[mapIndex]
		if !ok {
			return nil, fmt.Errorf("missing matcher result for map index %d", mapIndex)
		}
		results = append(results, matcherResult{
			mapIndex: mapIndex,
			matches:  mergeResults(alternatives),
		})
		delete(m.results, mapIndex)
	}
	m.mapIndices = nil
	return results, nil
}

// dropIndices implements matcherInstance.
func (m *matchAnyInstance) dropIndices(dropIndices []uint32) {
	if len(m.mapIndices) == 0 || len(dropIndices) == 0 {
		return
	}
	drop := make(map[uint32]struct{}, len(dropIndices))
	for _, mapIndex := range dropIndices {
		drop[mapIndex] = struct{}{}
	}
	j := 0
	for _, mapIndex := range m.mapIndices {
		if _, ok := drop[mapIndex]; ok {
			delete(m.results, mapIndex)
			continue
		}
		m.mapIndices[j] = mapIndex
		j++
	}
	m.mapIndices = m.mapIndices[:j]
	if m.active == nil {
		return
	}
	k := 0
	var activeDrop []uint32
	for _, mapIndex := range m.activeMaps {
		if _, ok := drop[mapIndex]; ok {
			activeDrop = append(activeDrop, mapIndex)
			continue
		}
		m.activeMaps[k] = mapIndex
		k++
	}
	m.activeMaps = m.activeMaps[:k]
	if len(activeDrop) > 0 {
		m.active.dropIndices(activeDrop)
	}
	if len(m.activeMaps) == 0 {
		m.advanceAlternative()
	}
}

// mergeResults merges multiple lists of matches into a single one, preserving
// ascending order and filtering out any duplicates. If only one list is
// non-empty then it is returned as is. The result of an all-empty input is an
// empty, non-nil list; nil is only returned for a wild card input.
func mergeResults(results []potentialMatches) potentialMatches {
	if len(results) == 0 {
		return nil
	}
	var (
		sumLen   int
		nonEmpty potentialMatches
		count    int
	)
	for _, res := range results {
		if res == nil {
			// nil is a wild card; all indices in map range are potential matches
			return nil
		}
		if len(res) == 0 {
			continue
		}
		sumLen += len(res)
		nonEmpty = res
		count++
	}
	switch count {
	case 0:
		return potentialMatches{}
	case 1:
		return nonEmpty
	}
	merged := make(potentialMatches, 0, sumLen)
	for {
		best := -1
		for i, res := range results {
			if len(res) == 0 {
				continue
			}
			if best < 0 || res[0] < results[best][0] {
				best = i
			}
		}
		if best < 0 {
			return merged
		}
		if len(merged) == 0 || results[best][0] > merged[len(merged)-1] {
			merged = append(merged, results[best][0])
		}
		results[best] = results[best][1:]
	}
}

// matchSequence combines two matchers, a "base" and a "next" matcher with a
// positive integer offset so that the resulting matcher signals a match at log
// value index X when the base matcher returns a match at X and the next matcher
// gives a match at X+offset. Note that matchSequence can be used recursively to
// detect any log value sequence.
type matchSequence struct {
	params               *Params
	base, next           matcher
	offset               uint64
	statsLock            sync.Mutex
	baseStats, nextStats matchOrderStats
}

// newInstance creates a new instance of matchSequence.
func (m *matchSequence) newInstance(mapIndices []uint32) matcherInstance {
	// determine set of indices to request from next matcher
	needMatched := make(map[uint32]struct{})
	baseRequested := make(map[uint32]struct{})
	nextRequested := make(map[uint32]struct{})
	for _, mapIndex := range mapIndices {
		needMatched[mapIndex] = struct{}{}
		baseRequested[mapIndex] = struct{}{}
		nextRequested[mapIndex] = struct{}{}
	}
	return &matchSequenceInstance{
		matchSequence: m,
		baseInstance:  m.base.newInstance(mapIndices),
		nextInstance:  m.next.newInstance(mapIndices),
		needMatched:   needMatched,
		baseRequested: baseRequested,
		nextRequested: nextRequested,
		baseResults:   make(map[uint32]potentialMatches),
		nextResults:   make(map[uint32]potentialMatches),
	}
}

// matchOrderStats collects statistics about the evaluating cost and the
// occurrence of empty result sets from both base and next child matchers.
// This allows the optimization of the evaluation order by evaluating the
// child first that is cheaper and/or gives empty results more often and not
// evaluating the other child in most cases.
// Note that matchOrderStats is specific to matchSequence and the results are
// carried over to future instances as the results are mostly useful when
// evaluating layer zero of each instance. For this reason it should be used
// in a thread safe way as is may be accessed from multiple worker goroutines.
type matchOrderStats struct {
	totalCount, nonEmptyCount, totalCost uint64
}

// add collects statistics after a child has been evaluated for a certain layer.
func (ms *matchOrderStats) add(empty bool, layerIndex uint32) {
	if empty && layerIndex != 0 {
		// matchers may be evaluated for higher layers after all results have
		// been returned. Also, empty results are not relevant when previous
		// layers yielded matches already, so these cases can be ignored.
		return
	}
	ms.totalCount++
	if !empty {
		ms.nonEmptyCount++
	}
	ms.totalCost += uint64(layerIndex + 1)
}

// mergeStats merges two sets of matchOrderStats.
func (ms *matchOrderStats) mergeStats(add matchOrderStats) {
	ms.totalCount += add.totalCount
	ms.nonEmptyCount += add.nonEmptyCount
	ms.totalCost += add.totalCost
}

// baseFirst returns true if the base child matcher should be evaluated first.
func (m *matchSequence) baseFirst() bool {
	m.statsLock.Lock()
	bf := float64(m.baseStats.totalCost)*float64(m.nextStats.totalCount)+
		float64(m.baseStats.nonEmptyCount)*float64(m.nextStats.totalCost) <
		float64(m.baseStats.totalCost)*float64(m.nextStats.nonEmptyCount)+
			float64(m.nextStats.totalCost)*float64(m.baseStats.totalCount)
	m.statsLock.Unlock()
	return bf
}

// mergeBaseStats merges a set of matchOrderStats into the base matcher stats.
func (m *matchSequence) mergeBaseStats(stats matchOrderStats) {
	m.statsLock.Lock()
	m.baseStats.mergeStats(stats)
	m.statsLock.Unlock()
}

// mergeNextStats merges a set of matchOrderStats into the next matcher stats.
func (m *matchSequence) mergeNextStats(stats matchOrderStats) {
	m.statsLock.Lock()
	m.nextStats.mergeStats(stats)
	m.statsLock.Unlock()
}

// newMatchSequence creates a recursive sequence matcher from a list of underlying
// matchers. The resulting matcher signals a match at log value index X when each
// underlying matcher matchers[i] returns a match at X+i.
func newMatchSequence(params *Params, matchers []matcher) matcher {
	if len(matchers) == 0 {
		panic("zero length sequence matchers are not allowed")
	}
	if len(matchers) == 1 {
		return matchers[0]
	}
	return &matchSequence{
		params: params,
		base:   newMatchSequence(params, matchers[:len(matchers)-1]),
		next:   matchers[len(matchers)-1],
		offset: uint64(len(matchers) - 1),
	}
}

// matchSequenceInstance is an instance of matchSequence.
type matchSequenceInstance struct {
	*matchSequence
	baseInstance, nextInstance                matcherInstance
	baseRequested, nextRequested, needMatched map[uint32]struct{}
	baseResults, nextResults                  map[uint32]potentialMatches
}

// getMatchesForLayer implements matcherInstance.
func (m *matchSequenceInstance) getMatchesForLayer(ctx context.Context, layerIndex uint32) (matchedResults []matcherResult, err error) {
	// decide whether to evaluate base or next matcher first
	baseFirst := m.baseFirst()
	if baseFirst {
		if err := m.evalBase(ctx, layerIndex); err != nil {
			return nil, err
		}
	}
	if err := m.evalNext(ctx, layerIndex); err != nil {
		return nil, err
	}
	if !baseFirst {
		if err := m.evalBase(ctx, layerIndex); err != nil {
			return nil, err
		}
	}
	// evaluate and return matched results where possible
	for mapIndex := range m.needMatched {
		if _, ok := m.baseRequested[mapIndex]; ok {
			continue
		}
		if _, ok := m.nextRequested[mapIndex]; ok {
			continue
		}
		matchedResults = append(matchedResults, matcherResult{
			mapIndex: mapIndex,
			matches:  m.params.matchResults(mapIndex, m.offset, m.baseResults[mapIndex], m.nextResults[mapIndex]),
		})
		delete(m.needMatched, mapIndex)
	}
	return matchedResults, nil
}

// dropIndices implements matcherInstance.
func (m *matchSequenceInstance) dropIndices(dropIndices []uint32) {
	for _, mapIndex := range dropIndices {
		delete(m.needMatched, mapIndex)
	}
	var dropBase, dropNext []uint32
	for _, mapIndex := range dropIndices {
		if m.dropBase(mapIndex) {
			dropBase = append(dropBase, mapIndex)
		}
	}
	m.baseInstance.dropIndices(dropBase)
	for _, mapIndex := range dropIndices {
		if m.dropNext(mapIndex) {
			dropNext = append(dropNext, mapIndex)
		}
	}
	m.nextInstance.dropIndices(dropNext)
}

// evalBase evaluates the base child matcher and drops map indices from the
// next matcher if possible.
func (m *matchSequenceInstance) evalBase(ctx context.Context, layerIndex uint32) error {
	results, err := m.baseInstance.getMatchesForLayer(ctx, layerIndex)
	if err != nil {
		return fmt.Errorf("failed to evaluate base matcher on layer %d: %w", layerIndex, err)
	}
	var (
		dropIndices []uint32
		stats       matchOrderStats
	)
	for _, r := range results {
		m.baseResults[r.mapIndex] = r.matches
		delete(m.baseRequested, r.mapIndex)
		stats.add(r.matches != nil && len(r.matches) == 0, layerIndex)
	}
	m.mergeBaseStats(stats)
	for _, r := range results {
		if m.dropNext(r.mapIndex) {
			dropIndices = append(dropIndices, r.mapIndex)
		}
	}
	if len(dropIndices) > 0 {
		m.nextInstance.dropIndices(dropIndices)
	}
	return nil
}

// evalNext evaluates the next child matcher and drops map indices from the
// base matcher if possible.
func (m *matchSequenceInstance) evalNext(ctx context.Context, layerIndex uint32) error {
	results, err := m.nextInstance.getMatchesForLayer(ctx, layerIndex)
	if err != nil {
		return fmt.Errorf("failed to evaluate next matcher on layer %d: %w", layerIndex, err)
	}
	var (
		dropIndices []uint32
		stats       matchOrderStats
	)
	for _, r := range results {
		m.nextResults[r.mapIndex] = r.matches
		delete(m.nextRequested, r.mapIndex)
		stats.add(r.matches != nil && len(r.matches) == 0, layerIndex)
	}
	m.mergeNextStats(stats)
	for _, r := range results {
		if m.dropBase(r.mapIndex) {
			dropIndices = append(dropIndices, r.mapIndex)
		}
	}
	if len(dropIndices) > 0 {
		m.baseInstance.dropIndices(dropIndices)
	}
	return nil
}

// dropBase checks whether the given map index can be dropped from the base
// matcher based on the known results from the next matcher and removes it
// from the internal requested set and returns true if possible.
func (m *matchSequenceInstance) dropBase(mapIndex uint32) bool {
	if _, ok := m.baseRequested[mapIndex]; !ok {
		return false
	}
	if _, ok := m.needMatched[mapIndex]; ok {
		if next := m.nextResults[mapIndex]; next == nil || len(next) > 0 {
			return false
		}
	}
	delete(m.baseRequested, mapIndex)
	return true
}

// dropNext checks whether the given map index can be dropped from the next
// matcher based on the known results from the base matcher and removes it
// from the internal requested set and returns true if possible.
func (m *matchSequenceInstance) dropNext(mapIndex uint32) bool {
	if _, ok := m.nextRequested[mapIndex]; !ok {
		return false
	}
	if _, ok := m.needMatched[mapIndex]; ok {
		if base := m.baseResults[mapIndex]; base == nil || len(base) > 0 {
			return false
		}
	}
	delete(m.nextRequested, mapIndex)
	return true
}

// matchResults returns a list of sequence matches for the given mapIndex and
// offset based on the base matcher's results at mapIndex and the next matcher's
// results at mapIndex and mapIndex+1. Note that acquiring nextNextRes may be
// skipped and it can be substituted with an empty list if baseRes has no potential
// matches that could be sequence matched with anything that could be in nextNextRes.
func (p *Params) matchResults(mapIndex uint32, offset uint64, baseRes, nextRes potentialMatches) potentialMatches {
	if nextRes == nil || (baseRes != nil && len(baseRes) == 0) {
		// if nextRes is a wild card or baseRes is empty then the sequence matcher
		// result equals baseRes.
		return baseRes
	}
	if baseRes == nil || len(nextRes) == 0 {
		// if baseRes is a wild card or nextRes is empty then the sequence matcher
		// result is the items of nextRes with a negative offset applied.
		result := make(potentialMatches, 0, len(nextRes))
		min := (uint64(mapIndex) << p.logValuesPerMap) + offset
		for _, v := range nextRes {
			if v >= min {
				result = append(result, v-offset)
			}
		}
		return result
	}
	// iterate through baseRes and nextRes in parallel and collect matching results.
	maxLen := len(baseRes)
	if l := len(nextRes); l < maxLen {
		maxLen = l
	}
	matchedRes := make(potentialMatches, 0, maxLen)
	for len(nextRes) > 0 && len(baseRes) > 0 {
		if nextRes[0] > baseRes[0]+offset {
			baseRes = baseRes[1:]
		} else if nextRes[0] < baseRes[0]+offset {
			nextRes = nextRes[1:]
		} else {
			matchedRes = append(matchedRes, baseRes[0])
			baseRes = baseRes[1:]
			nextRes = nextRes[1:]
		}
	}
	return matchedRes
}

// runtimeStats collects processing time statistics while searching in the log
// index. Used only when the doRuntimeStats global flag is true.
type runtimeStats struct {
	dt, cnt, amount [stCount]int64
}

const (
	stNone = iota
	stFetchFirst
	stFetchMore
	stProcess
	stGetLog
	stOther
	stCount
)

var stNames = []string{"", "fetchFirst", "fetchMore", "process", "getLog", "other"}

// set sets the processing state to one of the pre-defined constants.
// Processing time spent in each state is measured separately.
func (ts *runtimeStats) setState(state *int, newState int) {
	if !doRuntimeStats || newState == *state {
		return
	}
	now := int64(mclock.Now())
	atomic.AddInt64(&ts.dt[*state], now)
	atomic.AddInt64(&ts.dt[newState], -now)
	atomic.AddInt64(&ts.cnt[newState], 1)
	*state = newState
}

func (ts *runtimeStats) addAmount(state int, amount int64) {
	if !doRuntimeStats {
		return
	}
	atomic.AddInt64(&ts.amount[state], amount)
}

// print prints the collected statistics.
func (ts *runtimeStats) print() {
	for i := 1; i < stCount; i++ {
		log.Info("Matcher stats", "name", stNames[i], "dt", time.Duration(ts.dt[i]), "count", ts.cnt[i], "amount", ts.amount[i])
	}
}
