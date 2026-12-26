// Copyright 2014 The go-ethereum Authors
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

package filters

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/big"
	"slices"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/filtermaps"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/rpc"
)

// Filter can be used to retrieve and filter logs.
type Filter struct {
	sys *FilterSystem

	addresses []common.Address
	topics    [][]common.Hash

	block      *common.Hash // Block hash if filtering a single block
	begin, end int64        // Range interval if filtering multiple blocks
	rangeLimit uint64       // Maximum number of blocks a range query may span

	rangeLogsTestHook chan rangeLogsTestEvent
}

// NewRangeFilter creates a new filter which uses a bloom filter on blocks to
// figure out whether a particular block is interesting or not.
func (sys *FilterSystem) NewRangeFilter(begin, end int64, addresses []common.Address, topics [][]common.Hash, rangeLimit uint64) *Filter {
	// Create a generic filter and convert it into a range filter
	filter := newFilter(sys, addresses, topics)
	filter.begin = begin
	filter.end = end
	filter.rangeLimit = rangeLimit

	return filter
}

// NewBlockFilter creates a new filter which directly inspects the contents of
// a block to figure out whether it is interesting or not.
func (sys *FilterSystem) NewBlockFilter(block common.Hash, addresses []common.Address, topics [][]common.Hash) *Filter {
	// Create a generic filter and convert it into a block filter
	filter := newFilter(sys, addresses, topics)
	filter.block = &block
	return filter
}

// newFilter creates a generic filter that can either filter based on a block hash,
// or based on range queries. The search criteria needs to be explicitly set.
func newFilter(sys *FilterSystem, addresses []common.Address, topics [][]common.Hash) *Filter {
	return &Filter{
		sys:       sys,
		addresses: addresses,
		topics:    topics,
	}
}

// latestHeader returns the header of the latest executed block. The header head
// can run ahead of the executed head during fast sync, where receipts are not
// stored yet, so log searches must be bounded by the executed head instead.
func (f *Filter) latestHeader(ctx context.Context) *types.Header {
	hdr, _ := f.sys.backend.HeaderByNumber(ctx, rpc.LatestBlockNumber)
	return hdr
}

// backendChainView adapts the filter backend to the chain view interface used
// by filtermaps for reorg-safe header and receipt access.
type backendChainView struct {
	ctx     context.Context
	backend Backend
}

func (v backendChainView) GetHeader(hash common.Hash, number uint64) *types.Header {
	hdr := v.backend.HeaderByHashAndNumber(hash, number)
	if hdr == nil || hdr.Number == nil || hdr.Number.Uint64() != number {
		return nil
	}
	return hdr
}

func (v backendChainView) GetCanonicalHash(number uint64) common.Hash {
	return rawdb.ReadCanonicalHash(v.backend.ChainDb(), number)
}

func (v backendChainView) GetReceiptsByHash(hash common.Hash) types.Receipts {
	receipts, _ := v.backend.GetReceipts(v.ctx, hash)
	return receipts
}

func (v backendChainView) GetRawReceipts(hash common.Hash, number uint64) types.Receipts {
	return v.GetReceiptsByHash(hash)
}

// newChainView returns a chain view anchored at the given executed head.
func (f *Filter) newChainView(ctx context.Context, head *types.Header) (*filtermaps.ChainView, error) {
	if head == nil {
		return nil, nil
	}
	view, stopped := filtermaps.NewChainViewWithStop(backendChainView{ctx: ctx, backend: f.sys.backend}, head.Number.Uint64(), head.Hash(), func() bool {
		return ctx.Err() != nil
	})
	if stopped {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, errors.New("chain view creation stopped")
	}
	return view, nil
}

// Logs searches the blockchain for matching log entries, returning all from the
// first block that contains matches, updating the start of the filter accordingly.
func (f *Filter) Logs(ctx context.Context) ([]*types.Log, error) {
	// If we're doing singleton block filtering, execute and return
	if f.block != nil {
		header, err := f.sys.backend.HeaderByHash(ctx, *f.block)
		if err != nil {
			return nil, err
		}
		if header == nil {
			return nil, errors.New("unknown block")
		}
		return f.blockLogs(ctx, header)
	}

	// Disallow pending logs.
	if f.begin == rpc.PendingBlockNumber.Int64() || f.end == rpc.PendingBlockNumber.Int64() {
		return nil, errPendingLogsUnsupported
	}

	resolveSpecial := func(number int64) (uint64, error) {
		switch number {
		case rpc.LatestBlockNumber.Int64():
			// when searching from and/or until the current head, we resolve it
			// to MaxUint64 which is translated by rangeLogs to the actual head
			// in each iteration, ensuring that the head block will be searched
			// even if the chain is updated during search.
			return math.MaxUint64, nil
		case rpc.FinalizedBlockNumber.Int64():
			hdr, _ := f.sys.backend.HeaderByNumber(ctx, rpc.FinalizedBlockNumber)
			if hdr == nil {
				return 0, errors.New("finalized header not found")
			}
			return hdr.Number.Uint64(), nil
		}
		if number < 0 {
			return 0, errors.New("negative block number")
		}
		return uint64(number), nil
	}

	// range query need to resolve the special begin/end block number
	begin, err := resolveSpecial(f.begin)
	if err != nil {
		return nil, err
	}
	end, err := resolveSpecial(f.end)
	if err != nil {
		return nil, err
	}
	// Reject ranges that exceed the configured limit. The "latest" sentinel is
	// resolved to the current head for the check so that it cannot be used to
	// bypass the limit; the search itself stays dynamic.
	if f.rangeLimit != 0 {
		checkBegin, checkEnd := begin, end
		if checkBegin == math.MaxUint64 || checkEnd == math.MaxUint64 {
			var head uint64
			if hdr := f.latestHeader(ctx); hdr != nil {
				head = hdr.Number.Uint64()
			}
			if checkBegin == math.MaxUint64 {
				checkBegin = head
			}
			if checkEnd == math.MaxUint64 {
				checkEnd = head
			}
		}
		if checkEnd >= checkBegin && checkEnd-checkBegin > f.rangeLimit {
			return nil, invalidParamsErr("exceed maximum block range %d", f.rangeLimit)
		}
		// A fixed end with a "latest" start must keep the validated start so
		// the range cannot widen when the head moves. A "latest" end stays
		// dynamic so head rewinds are followed; syncMatcher bounds its upward
		// growth by the range limit.
		if begin == math.MaxUint64 && end != math.MaxUint64 {
			begin = checkBegin
		}
	}
	return f.rangeLogs(ctx, begin, end)
}

const (
	rangeLogsTestSync = iota
	rangeLogsTestTrimmed
	rangeLogsTestIndexed
	rangeLogsTestIndexedLookup
	rangeLogsTestUnindexed
	rangeLogsTestDone
)

var (
	errChainReorg       = errors.New("chain reorg during log search")
	errIndexUnavailable = errors.New("log index unavailable")
)

const maxSearchRetries = 3

type rangeLogsTestEvent struct {
	event      int
	begin, end uint64
}

// searchSession represents a single search session.
type searchSession struct {
	ctx                   context.Context
	filter                *Filter
	mb                    filtermaps.MatcherBackend
	syncRange             filtermaps.SyncRange  // latest synchronized state with the matcher
	firstBlock, lastBlock uint64                // specified search range; each can be MaxUint64
	searchRange           common.Range[uint64]  // actual search range; end trimmed to latest head
	matchRange            common.Range[uint64]  // range in which we have results (subset of searchRange)
	matches               []*types.Log          // valid set of matches in matchRange
	forceUnindexed        bool                  // revert to unindexed search
	skipIndexSync         bool                  // index sync was not ready; validate unindexed only
	indexViewStale        bool                  // indexed view is not on the canonical chain
	chainView             *filtermaps.ChainView // canonical view used for unindexed scans
	validRanges           []validatedRange      // ranges whose results are still canonical
	pending               *pendingScan          // most recent scan awaiting validation
}

// validatedRange is a result range together with the canonical hash of its
// last block at validation time. A matching hash proves the whole range is
// still on the canonical chain.
type validatedRange struct {
	blocks    common.Range[uint64]
	startHash common.Hash
	endHash   common.Hash
}

// pendingScan is a scanned range whose results still need to be validated
// against the index or the canonical chain.
type pendingScan struct {
	blocks    common.Range[uint64]
	indexed   bool
	startHash common.Hash
	endHash   common.Hash
}

// tryMatcherSyncBackend is implemented by matcher backends that can report
// whether a consistent snapshot is ready without waiting for the indexer.
type tryMatcherSyncBackend interface {
	TrySyncLogIndex(context.Context) (filtermaps.SyncRange, bool, error)
}

// newSearchSession returns a new searchSession.
func newSearchSession(ctx context.Context, filter *Filter, mb filtermaps.MatcherBackend, firstBlock, lastBlock uint64) (*searchSession, error) {
	s := &searchSession{
		ctx:        ctx,
		filter:     filter,
		mb:         mb,
		firstBlock: firstBlock,
		lastBlock:  lastBlock,
	}
	// enforce a consistent state before starting the search in order to be able
	// to determine valid range later
	if err := s.syncMatcher(); err != nil {
		return nil, err
	}
	return s, nil
}

// syncMatcher performs a synchronization step with the matcher. The resulting
// syncRange structure holds information about the latest range of indexed blocks
// and the guaranteed valid blocks whose log index have not been changed since
// the previous synchronization.
// The function also updates the canonical chain view and trims the match set:
// results are kept only while their last block stays on the canonical chain.
// Indexed results must additionally have been inside ValidBlocks when they were
// read.
func (s *searchSession) syncMatcher() error {
	if s.filter.rangeLogsTestHook != nil && !s.matchRange.IsEmpty() {
		s.filter.rangeLogsTestHook <- rangeLogsTestEvent{event: rangeLogsTestSync, begin: s.matchRange.First(), end: s.matchRange.Last()}
	}
	var err error
	if !s.skipIndexSync {
		if mb, ok := s.mb.(tryMatcherSyncBackend); ok {
			syncRange, ready, err := mb.TrySyncLogIndex(s.ctx)
			if err != nil {
				return err
			}
			if ready {
				s.syncRange = syncRange
			} else {
				// No consistent index snapshot is ready; scan blocks and
				// validate the results against the canonical chain without
				// waiting for the indexer for the rest of this search.
				s.skipIndexSync = true
				s.syncRange = filtermaps.SyncRange{}
				s.forceUnindexed = true
				s.matchRange = common.Range[uint64]{}
				s.matches = nil
				s.validRanges = nil
				s.pending = nil
			}
		} else {
			var err error
			s.syncRange, err = s.mb.SyncLogIndex(s.ctx)
			if err != nil {
				return err
			}
		}
	} else {
		s.forceUnindexed = true
	}
	if err := s.ctx.Err(); err != nil {
		return err
	}
	hdr := s.filter.latestHeader(s.ctx)
	if hdr == nil {
		return errors.New("head block not available")
	}
	for {
		s.chainView, err = s.filter.newChainView(s.ctx, hdr)
		if err != nil {
			return err
		}
		if s.chainView != nil {
			break
		}
		if err := s.ctx.Err(); err != nil {
			return err
		}
		next := s.filter.latestHeader(s.ctx)
		if next == nil || next.Hash() == hdr.Hash() {
			return errors.New("head block not available")
		}
		hdr = next
	}
	// The indexer receives the chain head asynchronously, so a same-height
	// reorg can leave its view on the replaced branch. ValidBlocks cannot
	// detect that case (the index has not changed yet), so verify the view
	// against the canonical chain and stay unindexed while it lags.
	// Indexed results require a head whose publication is proven against the
	// marker. Unindexed results are kept when the marker only trails beyond
	// maxMarkerWalk (a fast sync pivot) and the head is a committed canonical
	// head; they are discarded when the head conflicts with the canonical
	// mappings or marker.
	state := s.headState(hdr)
	if state != headPublished {
		if state == headConflicting || !s.headCommitted(hdr) {
			s.pending = nil
			s.validRanges = nil
		}
		s.indexViewStale = true
		s.forceUnindexed = true
	} else {
		s.indexViewStale = !s.syncRange.IndexedBlocks.IsEmpty() && !s.indexedViewCanonical(hdr)
		if s.indexViewStale {
			s.forceUnindexed = true
		}
	}

	// update actual search range based on current head number
	head := hdr.Number.Uint64()
	first, last := s.firstBlock, s.lastBlock
	if first == math.MaxUint64 {
		// "latest" sentinel: follow the current head.
		first = head
	}
	if last == math.MaxUint64 {
		last = head
		// Keep a "latest" end following the head while bounding upward growth
		// to the configured range limit.
		if limit := s.filter.rangeLimit; limit != 0 && last > first && last-first > limit {
			last = first + limit
		}
	}
	discardResults := func() {
		s.searchRange = common.NewRange(first, 0)
		s.matchRange = s.searchRange
		s.matches = nil
		s.validRanges = nil
		s.pending = nil
	}
	if first > last {
		discardResults()
		return errInvalidBlockRange
	}
	if last > head {
		// The head was rewound below the search range; discard any partial
		// results instead of returning stale logs.
		discardResults()
		return errBlockRangeIntoFuture
	}
	s.searchRange = common.NewRange(first, last+1-first)

	// Validate the pending scan. Indexed results are valid inside ValidBlocks
	// and the canonical prefix of the indexed view; unindexed results are
	// valid while the block at the end of the scanned range stays canonical.
	if pending := s.pending; pending != nil {
		var valid validatedRange
		if pending.indexed {
			if !s.indexViewStale {
				candidates := pending.blocks.Intersection(s.searchRange).Intersection(s.syncRange.ValidBlocks)
				if !candidates.IsEmpty() {
					shared, ok := s.chainView.SharedRangeWhile(s.syncRange.IndexedView, candidates.Last(), func() bool {
						return s.ctx.Err() != nil
					})
					if !ok {
						if err := s.ctx.Err(); err != nil {
							return err
						}
						return errors.New("shared chain view walk stopped")
					}
					valid.blocks = candidates.Intersection(shared)
				}
				if !valid.blocks.IsEmpty() {
					valid.startHash = s.syncRange.IndexedView.BlockId(valid.blocks.First())
					valid.endHash = s.syncRange.IndexedView.BlockId(valid.blocks.Last())
				}
				// The indexed view resolves historical heights through the
				// canonical mappings; if the chain reorged while validating,
				// those hashes can name the replacement branch. Only accept the
				// range while the head that anchored validation is canonical.
				if s.headState(hdr) != headPublished {
					valid = validatedRange{}
					s.indexViewStale = true
					s.forceUnindexed = true
				}
			}
		} else if pending.blocks.First() >= s.searchRange.First() && pending.blocks.AfterLast() <= s.searchRange.AfterLast() {
			if h, _ := s.filter.sys.backend.HeaderByNumber(s.ctx, rpc.BlockNumber(pending.blocks.Last())); h != nil && h.Hash() == pending.endHash {
				valid = validatedRange{blocks: pending.blocks, startHash: pending.startHash, endHash: pending.endHash}
			}
		}
		if !valid.blocks.IsEmpty() {
			s.validRanges = append(s.validRanges, valid)
		}
		s.pending = nil
	}

	kept := s.validRanges[:0]
	for _, r := range s.validRanges {
		if r.blocks.Last() > head {
			continue
		}
		if h, _ := s.filter.sys.backend.HeaderByNumber(s.ctx, rpc.BlockNumber(r.blocks.Last())); h != nil && h.Hash() == r.endHash {
			kept = append(kept, r)
		}
	}
	s.validRanges = kept
	state = s.headState(hdr)
	if state != headPublished {
		if state == headConflicting || !s.headCommitted(hdr) {
			s.validRanges = nil
		}
		s.indexViewStale = true
		s.forceUnindexed = true
	}

	slices.SortFunc(s.validRanges, func(a, b validatedRange) int {
		if a.blocks.First() < b.blocks.First() {
			return -1
		}
		if a.blocks.First() > b.blocks.First() {
			return 1
		}
		return 0
	})
	kept = s.validRanges[:0]
	for _, r := range s.validRanges {
		if len(kept) > 0 && r.blocks.First() == kept[len(kept)-1].blocks.AfterLast() {
			hdr := s.filter.sys.backend.HeaderByHashAndNumber(r.startHash, r.blocks.First())
			if hdr == nil || hdr.Number == nil || hdr.Number.Uint64() != r.blocks.First() || hdr.ParentHash != kept[len(kept)-1].endHash {
				continue
			}
		}
		kept = append(kept, r)
	}
	s.validRanges = kept

	var valid []common.Range[uint64]
	for _, r := range s.validRanges {
		if r := r.blocks.Intersection(s.searchRange); !r.IsEmpty() {
			valid = append(valid, r)
		}
	}
	s.trimMatches(mergeRanges(valid))
	if s.filter.rangeLogsTestHook != nil {
		if !s.matchRange.IsEmpty() {
			s.filter.rangeLogsTestHook <- rangeLogsTestEvent{event: rangeLogsTestTrimmed, begin: s.matchRange.First(), end: s.matchRange.Last()}
		} else {
			s.filter.rangeLogsTestHook <- rangeLogsTestEvent{event: rangeLogsTestTrimmed, begin: 0, end: 0}
		}
	}
	return nil
}

// mergeRanges sorts and merges overlapping or adjacent ranges.
func mergeRanges(ranges []common.Range[uint64]) []common.Range[uint64] {
	if len(ranges) < 2 {
		return ranges
	}
	slices.SortFunc(ranges, func(a, b common.Range[uint64]) int {
		switch {
		case a.First() < b.First():
			return -1
		case a.First() > b.First():
			return 1
		default:
			return 0
		}
	})
	merged := ranges[:1]
	for _, r := range ranges[1:] {
		last := &merged[len(merged)-1]
		if r.First() <= last.AfterLast() {
			if r.AfterLast() > last.AfterLast() {
				last.SetAfterLast(r.AfterLast())
			}
		} else {
			merged = append(merged, r)
		}
	}
	return merged
}

// trimMatches removes any entries from the current set of matches that is
// outside the valid ranges. The match range is narrowed to the lowest valid
// range that overlaps it, so the search loop can rescan any missing part.
func (s *searchSession) trimMatches(valid []common.Range[uint64]) {
	if s.matchRange.IsEmpty() {
		s.matches = nil
		return
	}
	var kept common.Range[uint64]
	for _, r := range valid {
		if r.AfterLast() <= s.matchRange.First() {
			continue
		}
		kept = s.matchRange.Intersection(r)
		if !kept.IsEmpty() {
			break
		}
	}
	s.matchRange = kept
	if kept.IsEmpty() {
		s.matches = nil
		return
	}
	for len(s.matches) > 0 && s.matches[0].BlockNumber < kept.First() {
		s.matches = s.matches[1:]
	}
	for len(s.matches) > 0 && s.matches[len(s.matches)-1].BlockNumber > kept.Last() {
		s.matches = s.matches[:len(s.matches)-1]
	}
}

// searchInRange performs a single range search, either indexed or unindexed.
func (s *searchSession) searchInRange(r common.Range[uint64], indexed bool) ([]*types.Log, error) {
	first, last := r.First(), r.Last()
	if indexed {
		s.pending = &pendingScan{blocks: r, indexed: true}
		if s.filter.rangeLogsTestHook != nil {
			s.filter.rangeLogsTestHook <- rangeLogsTestEvent{rangeLogsTestIndexed, first, last}
		}
		results, err := s.filter.indexedLogs(s.ctx, s.mb, first, last)
		if err != nil && !errors.Is(err, filtermaps.ErrMatchAll) {
			if s.ctx.Err() != nil {
				return results, err
			}
			return results, fmt.Errorf("%w: %w", errIndexUnavailable, err)
		}
		if !errors.Is(err, filtermaps.ErrMatchAll) {
			return results, nil
		}
		// "match all" filters are not supported by filtermaps; fall back to
		// unindexed search which is the most efficient in this case
		s.forceUnindexed = true
		// fall through to unindexed case
	}
	s.pending = &pendingScan{blocks: r, indexed: false}
	if s.filter.rangeLogsTestHook != nil {
		s.filter.rangeLogsTestHook <- rangeLogsTestEvent{rangeLogsTestUnindexed, first, last}
	}
	if s.chainView == nil {
		return nil, errors.New("head block not available")
	}
	results, startHash, endHash, err := s.filter.unindexedLogs(s.ctx, s.chainView, first, last)
	s.pending.startHash = startHash
	s.pending.endHash = endHash
	return results, err
}

// indexedViewCanonical reports whether the matcher's indexed chain view is
// still canonical on the underlying chain. A view anchored above the executed
// head is stale as well: during a reorg the canonical mapping at its anchor can
// still name the old branch after the executed head moved to the new one.
func (s *searchSession) indexedViewCanonical(latest *types.Header) bool {
	view := s.syncRange.IndexedView
	if view == nil || latest == nil {
		return false
	}
	head := view.HeadNumber()
	if head > latest.Number.Uint64() {
		return false
	}
	hdr, _ := s.filter.sys.backend.HeaderByNumber(s.ctx, rpc.BlockNumber(head))
	return hdr != nil && hdr.Hash() == view.BlockId(head)
}

// maxMarkerWalk bounds the parent walk headCanonical uses to prove that the head
// block marker and the executed head are on the same chain. The marker trails
// the executed head by a block or two while writeHeadBlock publishes, but by
// the whole chain between a fast sync pivot commit (which writes no marker) and
// the next published head, and proving that gap per query would read every
// header in between. A longer gap stays unproven, which only costs the indexed
// search.
const maxMarkerWalk = 128

// headState classifies hdr against the canonical mappings and the persisted
// head block marker. writeHeadBlock commits the canonical mappings it rewrites
// together with the marker and only then updates the in-memory head, so a
// marker that is not hdr is accepted only when its chain is a published
// extension of hdr; otherwise the mappings read during validation can mix two
// branches. FastSyncCommitHead advances the in-memory head without rewriting
// the marker, so an older marker on hdr's chain is accepted as a committed
// pivot. A fast sync resumed on a different branch also leaves the marker on
// the replaced branch, which its header-only canonical update superseded once
// FastSyncCommitHead committed the new pivot; that marker is accepted as a
// committed pivot as well, even though LastFast can still name the old fork. A
// marker trailing beyond maxMarkerWalk leaves the head unproven for indexed
// validation instead of conflicting outright.
type headState int

const (
	headPublished   headState = iota // marker == hdr, or proven on hdr's chain
	headUnproven                     // marker trails hdr by more than maxMarkerWalk
	headConflicting                  // hdr is not canonical, or the marker conflicts with it
)

func (s *searchSession) headState(hdr *types.Header) headState {
	if s.ctx.Err() != nil {
		return headConflicting
	}
	latest := s.filter.latestHeader(s.ctx)
	if latest == nil || latest.Number.Uint64() < hdr.Number.Uint64() {
		return headConflicting
	}
	cur, _ := s.filter.sys.backend.HeaderByNumber(s.ctx, rpc.BlockNumber(hdr.Number.Uint64()))
	if cur == nil || cur.Hash() != hdr.Hash() {
		return headConflicting
	}
	marker := rawdb.ReadHeadBlockHash(s.filter.sys.backend.ChainDb())
	if marker == hdr.Hash() {
		return headPublished
	}
	published, _ := s.filter.sys.backend.HeaderByHash(s.ctx, marker)
	if published == nil {
		return headConflicting
	}
	if pivotSource, ok := s.filter.sys.backend.(fastSyncPivotSource); ok {
		if pivot := pivotSource.FastSyncPivot(); pivot != nil && pivot.Hash() == hdr.Hash() &&
			rawdb.ReadCanonicalHash(s.filter.sys.backend.ChainDb(), published.Number.Uint64()) != marker {
			return headUnproven
		}
	}
	if published.Number.Uint64() < hdr.Number.Uint64() {
		if hdr.Number.Uint64()-published.Number.Uint64() > maxMarkerWalk {
			if !s.markerBranchCanonical(published) {
				return headConflicting
			}
			return headUnproven
		}
		h := hdr
		for h != nil && h.Number.Uint64() > published.Number.Uint64() {
			if s.ctx.Err() != nil {
				return headConflicting
			}
			h, _ = s.filter.sys.backend.HeaderByHash(s.ctx, h.ParentHash)
		}
		if h != nil && h.Hash() == published.Hash() {
			return headPublished
		}
		return headConflicting
	}
	if published.Number.Uint64()-hdr.Number.Uint64() > maxMarkerWalk {
		return headConflicting
	}
	for published != nil && published.Number.Uint64() > hdr.Number.Uint64() {
		if s.ctx.Err() != nil {
			return headConflicting
		}
		published, _ = s.filter.sys.backend.HeaderByHash(s.ctx, published.ParentHash)
	}
	if published != nil && published.Hash() == hdr.Hash() {
		return headPublished
	}
	return headConflicting
}

// markerBranchCanonical checks the canonical link above the marker without
// walking back to the executed head. A fast-sync pivot keeps the marker on the
// canonical chain, while a deep reorg can move the marker to another branch
// whose canonical child does not link back to it.
func (s *searchSession) markerBranchCanonical(marker *types.Header) bool {
	if marker == nil || marker.Number == nil {
		return false
	}
	number := marker.Number.Uint64()
	cur, _ := s.filter.sys.backend.HeaderByNumber(s.ctx, rpc.BlockNumber(number))
	if cur == nil || cur.Hash() != marker.Hash() {
		return false
	}
	next, _ := s.filter.sys.backend.HeaderByNumber(s.ctx, rpc.BlockNumber(number+1))
	if next == nil {
		return true
	}
	return next.ParentHash == marker.Hash()
}

// headCommitted reports whether hdr is canonical at the executed head and its
// parent is the canonical block below it. It is only an additional check for
// unindexed results when headState returns headUnproven and must not be used
// to accept indexed validation. A reorg deeper than maxMarkerWalk can still
// leave stale mappings between the marker and hdr during writeHeadBlock
// publication; the O(1) check accepts that narrow window rather than making
// queries wait for every header back to the marker.
func (s *searchSession) headCommitted(hdr *types.Header) bool {
	if s.ctx.Err() != nil {
		return false
	}
	latest := s.filter.latestHeader(s.ctx)
	if latest == nil || latest.Number.Uint64() < hdr.Number.Uint64() {
		return false
	}
	cur, _ := s.filter.sys.backend.HeaderByNumber(s.ctx, rpc.BlockNumber(hdr.Number.Uint64()))
	if cur == nil || cur.Hash() != hdr.Hash() {
		return false
	}
	if hdr.Number.Uint64() == 0 {
		return true
	}
	parent, _ := s.filter.sys.backend.HeaderByNumber(s.ctx, rpc.BlockNumber(hdr.Number.Uint64()-1))
	return parent != nil && parent.Hash() == hdr.ParentHash
}

// doSearchIteration performs a search on a range missing from an incomplete set
// of results, adds the new section and removes invalidated entries. If the scan
// crossed a reorg, the partial results are discarded and the search retries on a
// refreshed chain view.
func (s *searchSession) doSearchIteration() error {
	matchRange, matches := s.matchRange, s.matches
	err := s.searchIteration()
	if !errors.Is(err, errChainReorg) && !errors.Is(err, errIndexUnavailable) {
		return err
	}
	s.pending = nil
	s.matchRange = matchRange
	s.matches = matches
	if errors.Is(err, errIndexUnavailable) {
		s.forceUnindexed = true
	}
	return s.syncMatcher()
}

func (s *searchSession) searchIteration() error {
	switch {
	case s.matchRange.IsEmpty():
		// no results yet; try search in entire range
		indexedSearchRange := s.searchRange.Intersection(s.syncRange.IndexedBlocks)
		var err error
		if s.forceUnindexed || indexedSearchRange.IsEmpty() {
			// indexer is not ready, its view is stale, or the search range has
			// no indexed part; fall back to unindexed search on the whole range
			s.forceUnindexed = true
			s.matchRange = s.searchRange
			s.matches, err = s.searchInRange(s.searchRange, false)
			if err != nil {
				return err
			}
			return s.syncMatcher() // unindexed results stay valid while their blocks are canonical
		} else {
			// indexed search on the intersection of indexed and searched range
			s.matchRange = indexedSearchRange
			s.matches, err = s.searchInRange(indexedSearchRange, true)
			if err != nil {
				return err
			}
			return s.syncMatcher() // validate the indexed results against the matcher state
		}

	case !s.matchRange.IsEmpty() && s.matchRange.First() > s.searchRange.First():
		// we have results but tail section is missing; do unindexed search for
		// the tail part but still allow indexed search for missing head section
		tailRange := common.NewRange(s.searchRange.First(), s.matchRange.First()-s.searchRange.First())
		tailMatches, err := s.searchInRange(tailRange, false)
		if err != nil {
			return err
		}
		s.matches = append(tailMatches, s.matches...)
		s.matchRange = tailRange.Union(s.matchRange)
		return s.syncMatcher() // unindexed results stay valid while their blocks are canonical

	case !s.matchRange.IsEmpty() && s.matchRange.First() == s.searchRange.First() && s.searchRange.AfterLast() > s.matchRange.AfterLast():
		// we have results but head section is missing
		headRange := common.NewRange(s.matchRange.AfterLast(), s.searchRange.AfterLast()-s.matchRange.AfterLast())
		if !s.forceUnindexed {
			indexedHeadRange := headRange.Intersection(s.syncRange.IndexedBlocks)
			if !indexedHeadRange.IsEmpty() && indexedHeadRange.First() == headRange.First() {
				// indexed head range search is possible
				headRange = indexedHeadRange
			} else {
				s.forceUnindexed = true
			}
		}
		headMatches, err := s.searchInRange(headRange, !s.forceUnindexed)
		if err != nil {
			return err
		}
		s.matches = append(s.matches, headMatches...)
		s.matchRange = s.matchRange.Union(headRange)
		return s.syncMatcher()

	default:
		panic("invalid search session state")
	}
}

func (f *Filter) rangeLogs(ctx context.Context, firstBlock, lastBlock uint64) ([]*types.Log, error) {
	if f.rangeLogsTestHook != nil {
		defer func() {
			f.rangeLogsTestHook <- rangeLogsTestEvent{rangeLogsTestDone, 0, 0}
			close(f.rangeLogsTestHook)
		}()
	}

	// Reject inverted ranges. A "latest" end is always at or after the head, so
	// only ranges with a concrete end can be inverted; a "latest" start is
	// resolved to the current head for the check. A concrete end beyond the
	// executed head is rejected here as well so the caller gets its range
	// error without waiting for the log index to catch up.
	if lastBlock != math.MaxUint64 {
		header := f.latestHeader(ctx)
		var head uint64
		if header != nil {
			head = header.Number.Uint64()
		}
		first := firstBlock
		if first == math.MaxUint64 {
			first = head
			firstBlock = first
		}
		if first > lastBlock {
			return nil, errInvalidBlockRange
		}
		if header != nil && lastBlock > head {
			return nil, errBlockRangeIntoFuture
		}
	}
	var mb filtermaps.MatcherBackend
	if cb, ok := f.sys.backend.(contextMatcherBackend); ok {
		var err error
		mb, err = cb.NewMatcherBackendWithContext(ctx)
		if err != nil {
			return nil, err
		}
	} else {
		mb = f.sys.backend.NewMatcherBackend()
	}
	defer mb.Close()

	session, err := newSearchSession(ctx, f, mb, firstBlock, lastBlock)
	if err != nil {
		return nil, err
	}
	var (
		stalledHead, stalledMarker common.Hash
		stalled                    int
	)
	for session.searchRange != session.matchRange {
		beforeMatch := session.matchRange
		if err := session.doSearchIteration(); err != nil {
			return session.matches, err
		}
		if session.searchRange == session.matchRange {
			break
		}
		if session.matchRange != beforeMatch {
			stalled = 0
			continue
		}
		hdr := f.latestHeader(ctx)
		var headHash common.Hash
		if hdr != nil {
			headHash = hdr.Hash()
		}
		marker := rawdb.ReadHeadBlockHash(f.sys.backend.ChainDb())
		if stalled == 0 || headHash != stalledHead || marker != stalledMarker {
			stalledHead, stalledMarker = headHash, marker
			stalled = 1
		} else {
			stalled++
		}
		if stalled >= maxSearchRetries {
			return session.matches, fmt.Errorf("%w: head %x and marker %x unchanged", errChainReorg, headHash, marker)
		}
	}
	return session.matches, nil
}

func (f *Filter) indexedLogs(ctx context.Context, mb filtermaps.MatcherBackend, begin, end uint64) ([]*types.Log, error) {
	start := time.Now()
	potentialMatches, err := filtermaps.GetPotentialMatches(ctx, mb, begin, end, f.addresses, f.topics)
	matches := filterLogs(potentialMatches, nil, nil, f.addresses, f.topics)
	log.Trace("Performed indexed log search", "begin", begin, "end", end, "true matches", len(matches), "false positives", len(potentialMatches)-len(matches), "elapsed", common.PrettyDuration(time.Since(start)))
	return matches, err
}

// unindexedLogs returns the logs matching the filter criteria based on raw block
// iteration and bloom matching.
func (f *Filter) unindexedLogs(ctx context.Context, chainView *filtermaps.ChainView, begin, end uint64) ([]*types.Log, common.Hash, common.Hash, error) {
	start := time.Now()
	log.Debug("Performing unindexed log search", "begin", begin, "end", end)
	var (
		matches   []*types.Log
		firstHash common.Hash
		prevHash  common.Hash
	)
	stop := func() bool { return ctx.Err() != nil }
	for blockNumber := begin; blockNumber <= end; blockNumber++ {
		select {
		case <-ctx.Done():
			return matches, firstHash, prevHash, ctx.Err()
		default:
		}
		if blockNumber > chainView.HeadNumber() {
			return matches, firstHash, prevHash, errInvalidBlockRange
		}
		header, headerHash, ok := chainView.Header(blockNumber, stop)
		if !ok {
			if err := ctx.Err(); err != nil {
				return matches, firstHash, prevHash, err
			}
			return matches, firstHash, prevHash, errors.New("header walk interrupted")
		}
		if header == nil {
			if err := ctx.Err(); err != nil {
				return matches, firstHash, prevHash, err
			}
			anchor := chainView.HeadNumber()
			headHdr, _ := f.sys.backend.HeaderByNumber(ctx, rpc.BlockNumber(anchor))
			if headHdr == nil || headHdr.Hash() != chainView.BlockId(anchor) {
				// The view anchor was removed by a rewind; resync on a fresh view.
				return nil, common.Hash{}, common.Hash{}, errChainReorg
			}
			return matches, firstHash, prevHash, errors.New("header not found")
		}
		if blockNumber > begin && header.ParentHash != prevHash {
			return nil, common.Hash{}, common.Hash{}, errChainReorg
		}
		if blockNumber == begin {
			firstHash = headerHash
		}
		prevHash = headerHash
		found, err := f.blockLogs(ctx, header)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return matches, firstHash, prevHash, ctxErr
			}
			latest := f.latestHeader(ctx)
			if latest == nil || blockNumber > latest.Number.Uint64() {
				return nil, common.Hash{}, common.Hash{}, errChainReorg
			}
			cur, _ := f.sys.backend.HeaderByNumber(ctx, rpc.BlockNumber(blockNumber))
			if cur == nil || cur.Hash() != headerHash {
				return nil, common.Hash{}, common.Hash{}, errChainReorg
			}
			return matches, firstHash, prevHash, err
		}
		matches = append(matches, found...)
	}
	log.Trace("Performed unindexed log search", "begin", begin, "end", end, "matches", len(matches), "elapsed", common.PrettyDuration(time.Since(start)))
	return matches, firstHash, prevHash, nil
}

// blockLogs returns the logs matching the filter criteria within a single block.
func (f *Filter) blockLogs(ctx context.Context, header *types.Header) ([]*types.Log, error) {
	if bloomFilter(header.Bloom, f.addresses, f.topics) {
		return f.checkMatches(ctx, header)
	}
	return nil, nil
}

// checkMatches checks if the receipts belonging to the given header contain any log events that
// match the filter criteria. This function is called when the bloom filter signals a potential match.
// skipFilter signals all logs of the given block are requested.
func (f *Filter) checkMatches(ctx context.Context, header *types.Header) ([]*types.Log, error) {
	hash := header.Hash()
	// Logs in cache are partially filled with context data
	// such as tx index, block hash, etc.
	// Notably tx hash is NOT filled in because it needs
	// access to block body data.
	cached, err := f.sys.cachedLogElem(ctx, hash, header.Number.Uint64())
	if err != nil {
		return nil, err
	}
	logs := filterLogs(cached.logs, nil, nil, f.addresses, f.topics)
	if len(logs) == 0 {
		return nil, nil
	}
	// Most backends will deliver un-derived logs, but check nevertheless.
	if len(logs) > 0 && logs[0].TxHash != (common.Hash{}) {
		return logs, nil
	}

	body, err := f.sys.cachedGetBody(ctx, cached, hash, header.Number.Uint64())
	if err != nil {
		return nil, err
	}
	for i, log := range logs {
		// Copy log not to modify cache elements
		logcopy := *log
		logcopy.TxHash = body.Transactions[logcopy.TxIndex].Hash()
		logs[i] = &logcopy
	}
	return logs, nil
}

// filterLogs creates a slice of logs matching the given criteria.
func filterLogs(logs []*types.Log, fromBlock, toBlock *big.Int, addresses []common.Address, topics [][]common.Hash) []*types.Log {
	var check = func(log *types.Log) bool {
		if fromBlock != nil && fromBlock.Int64() >= 0 && fromBlock.Uint64() > log.BlockNumber {
			return false
		}
		if toBlock != nil && toBlock.Int64() >= 0 && toBlock.Uint64() < log.BlockNumber {
			return false
		}
		if len(addresses) > 0 && !slices.Contains(addresses, log.Address) {
			return false
		}
		// If the to filtered topics is greater than the amount of topics in logs, skip.
		if len(topics) > len(log.Topics) {
			return false
		}
		for i, sub := range topics {
			if len(sub) == 0 {
				continue // empty rule set == wildcard
			}
			if !slices.Contains(sub, log.Topics[i]) {
				return false
			}
		}
		return true
	}
	var ret []*types.Log
	for _, log := range logs {
		if check(log) {
			ret = append(ret, log)
		}
	}
	return ret
}

func bloomFilter(bloom types.Bloom, addresses []common.Address, topics [][]common.Hash) bool {
	if len(addresses) > 0 {
		var included bool
		for _, addr := range addresses {
			if types.BloomLookup(bloom, addr) {
				included = true
				break
			}
		}
		if !included {
			return false
		}
	}

	for _, sub := range topics {
		included := len(sub) == 0 // empty rule set == wildcard
		for _, topic := range sub {
			if types.BloomLookup(bloom, topic) {
				included = true
				break
			}
		}
		if !included {
			return false
		}
	}
	return true
}
