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
	mathbits "math/bits"
	"slices"
	"sync"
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
	bloomOnce sync.Once
	bloom     bloomMatcher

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
	addresses = slices.Clone(addresses)
	topics = slices.Clone(topics)
	for i := range topics {
		topics[i] = slices.Clone(topics[i])
	}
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

// snapshotBackendChainView only implements canonicalHashSnapshotter when the
// wrapped backend supports consistent snapshots. Map rendering treats a
// missing snapshot differently from a temporarily unavailable one.
type snapshotBackendChainView struct {
	backendChainView
	source canonicalHashSnapshotSource
}

func (v snapshotBackendChainView) CanonicalHashSnapshot(numbers []uint64) []common.Hash {
	return v.source.CanonicalHashSnapshot(numbers)
}

type chainViewBackend interface {
	GetHeader(hash common.Hash, number uint64) *types.Header
	GetCanonicalHash(number uint64) common.Hash
	GetReceiptsByHash(hash common.Hash) types.Receipts
	GetRawReceipts(hash common.Hash, number uint64) types.Receipts
}

func newBackendChainView(ctx context.Context, backend Backend) chainViewBackend {
	base := backendChainView{ctx: ctx, backend: backend}
	if source, ok := backend.(canonicalHashSnapshotSource); ok {
		return snapshotBackendChainView{backendChainView: base, source: source}
	}
	return base
}

// newChainView returns a chain view anchored at the given executed head.
func (f *Filter) newChainView(ctx context.Context, head *types.Header) (*filtermaps.ChainView, error) {
	if head == nil {
		return nil, nil
	}
	view, stopped := filtermaps.NewChainViewWithStop(newBackendChainView(ctx, f.sys.backend), head.Number.Uint64(), head.Hash(), func() bool {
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

// Logs searches the blockchain for matching log entries within the configured
// range. Each call starts from the beginning of the range, so repeated calls
// can return the same logs.
func (f *Filter) Logs(ctx context.Context) ([]*types.Log, error) {
	// If we're doing singleton block filtering, execute and return
	if f.block != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		header, err := f.sys.backend.HeaderByHash(ctx, *f.block)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if header == nil {
			return nil, errors.New("unknown block")
		}
		logs, err := f.blockLogs(ctx, header, *f.block)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return logs, nil
	}

	// Disallow pending logs.
	if f.begin == rpc.PendingBlockNumber.Int64() || f.end == rpc.PendingBlockNumber.Int64() {
		return nil, errPendingLogsUnsupported
	}

	type resolvedSpecial struct {
		number uint64
		hash   common.Hash
		pinned bool
		err    error
	}
	resolved := make(map[int64]resolvedSpecial)
	resolveSpecial := func(number int64) (uint64, common.Hash, bool, error) {
		if bound, ok := resolved[number]; ok {
			return bound.number, bound.hash, bound.pinned, bound.err
		}
		var bound resolvedSpecial
		switch number {
		case rpc.LatestBlockNumber.Int64():
			// When searching from and/or until the current head, resolve it to
			// MaxUint64 which rangeLogs translates to the actual head. A
			// concrete end keeps following new heads, while both bounds at
			// latest stay anchored to the block that was latest when the
			// search started as long as that block remains canonical.
			bound.number = math.MaxUint64
		case rpc.FinalizedBlockNumber.Int64():
			hdr, err := f.sys.backend.HeaderByNumber(ctx, rpc.FinalizedBlockNumber)
			switch {
			case err != nil:
				bound.err = err
			case hdr == nil:
				bound.err = errors.New("finalized header not found")
			default:
				bound.number, bound.hash, bound.pinned = hdr.Number.Uint64(), hdr.Hash(), true
			}
		default:
			if number < 0 {
				bound.err = errInvalidBlockRange
			} else {
				bound.number = uint64(number)
			}
		}
		resolved[number] = bound
		return bound.number, bound.hash, bound.pinned, bound.err
	}

	// range query need to resolve the special begin/end block number
	begin, beginHash, beginPinned, err := resolveSpecial(f.begin)
	if err != nil {
		return nil, err
	}
	end, endHash, endPinned, err := resolveSpecial(f.end)
	if err != nil {
		return nil, err
	}
	var pinnedBlocks []pinnedBlock
	if beginPinned {
		pinnedBlocks = append(pinnedBlocks, pinnedBlock{number: begin, hash: beginHash})
	}
	if endPinned {
		pinnedBlocks = append(pinnedBlocks, pinnedBlock{number: end, hash: endHash})
	}
	// Reject ranges that exceed the configured limit. The "latest" sentinel is
	// resolved to the current head for the check so that it cannot be used to
	// bypass the limit; rangeLogs resolves the actual start and validates a
	// fixed end against the same executed head.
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
	}
	return f.rangeLogs(ctx, begin, end, pinnedBlocks)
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

// searchSyncRetryDelay is the delay between retries when initial matcher
// synchronization races a chain reorg.
const searchSyncRetryDelay = 20 * time.Millisecond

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
	singleLatest          bool                  // both bounds are latest
	latestResolved        bool                  // latestBlock and latestHash are valid
	latestBlock           uint64                // block pinned for both-latest searches
	latestHash            common.Hash           // canonical hash of latestBlock
	pinnedBlocks          []pinnedBlock         // named-tag blocks that must stay on chain
	headBlocked           bool                  // head is not published enough to scan
}

// pinnedBlock is a block resolved from a named tag whose hash must remain on
// the anchored chain throughout the search.
type pinnedBlock struct {
	number uint64
	hash   common.Hash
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
func newSearchSession(ctx context.Context, filter *Filter, mb filtermaps.MatcherBackend, firstBlock, lastBlock uint64, pinnedBlocks []pinnedBlock) (*searchSession, error) {
	s := &searchSession{
		ctx:          ctx,
		filter:       filter,
		mb:           mb,
		firstBlock:   firstBlock,
		lastBlock:    lastBlock,
		singleLatest: firstBlock == math.MaxUint64 && lastBlock == math.MaxUint64,
		pinnedBlocks: pinnedBlocks,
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
				// The index is busy or unavailable; keep previously validated
				// results and finish this search with unindexed scans. A
				// pending indexed scan cannot be validated without matcher
				// synchronization, while an unindexed scan still can.
				s.skipIndexSync = true
				s.syncRange = filtermaps.SyncRange{}
				s.forceUnindexed = true
				if s.pending != nil && s.pending.indexed {
					s.pending = nil
				}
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
		if err := s.ctx.Err(); err != nil {
			return err
		}
		return errors.New("head block not available")
	}
	canonical := backendChainView{ctx: s.ctx, backend: s.filter.sys.backend}
	headerReorg := false
	for {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		if canonical.GetCanonicalHash(hdr.Number.Uint64()) != hdr.Hash() {
			next := s.filter.latestHeader(s.ctx)
			if next == nil {
				return errChainReorg
			}
			if next.Hash() != hdr.Hash() {
				hdr = next
				continue
			}
			// WriteHeader commits the canonical mappings before it updates the
			// in-memory header head, so a header-only reorg can leave the
			// executed head on the replaced branch while the header chain is
			// already canonical. Only a fully concrete range below the executed
			// head can be served then, by scanning the canonical header chain
			// once both chains are proven to share it. Building a chain view
			// from the non-canonical executed head would walk every header back
			// to the fork on every synchronization step.
			if s.firstBlock == math.MaxUint64 || s.lastBlock == math.MaxUint64 || s.lastBlock >= hdr.Number.Uint64() {
				return errChainReorg
			}
			var enabled bool
			enabled, err = s.enableHeaderReorgUnindexed(hdr)
			if err != nil {
				return err
			}
			if !enabled {
				return errChainReorg
			}
			headerReorg = true
			break
		}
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
	for _, pinned := range s.pinnedBlocks {
		if pinned.number > s.chainView.HeadNumber() {
			return errBlockRangeIntoFuture
		}
		blockId, ok := s.chainView.BlockIdWhile(pinned.number, func() bool { return s.ctx.Err() != nil })
		if !ok {
			if err := s.ctx.Err(); err != nil {
				return err
			}
			return errors.New("pinned block lookup stopped")
		}
		if blockId != pinned.hash {
			return fmt.Errorf("block %d is not on the anchored chain", pinned.number)
		}
	}
	// update actual search range based on current head number
	head := hdr.Number.Uint64()
	first, last := s.firstBlock, s.lastBlock
	var rangeLimitErr error
	if s.singleLatest {
		if !s.latestResolved || s.latestBlock > head {
			s.latestBlock, s.latestHash, s.latestResolved = head, hdr.Hash(), true
		} else {
			blockId, ok := s.chainView.BlockIdWhile(s.latestBlock, func() bool { return s.ctx.Err() != nil })
			if !ok {
				if err := s.ctx.Err(); err != nil {
					return err
				}
				return errors.New("block id lookup stopped")
			}
			if blockId != s.latestHash {
				s.latestBlock, s.latestHash = head, hdr.Hash()
			}
		}
		first, last = s.latestBlock, s.latestBlock
	} else {
		if first == math.MaxUint64 {
			// "latest" sentinel: follow the current head.
			first = head
		}
		if last == math.MaxUint64 {
			last = head
			if limit := s.filter.rangeLimit; limit != 0 && last > first && last-first > limit {
				rangeLimitErr = invalidParamsErr("exceed maximum block range %d", limit)
			}
		}
	}
	discardResults := func() {
		s.searchRange = common.NewRange(first, 0)
		s.matchRange = s.searchRange
		s.matches = nil
		s.validRanges = nil
		s.pending = nil
	}
	if rangeLimitErr != nil {
		discardResults()
		return rangeLimitErr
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

	// The indexer receives the chain head asynchronously, so a same-height
	// reorg can leave its view on the replaced branch. ValidBlocks cannot
	// detect that case (the index has not changed yet), so verify the view
	// against the canonical chain and stay unindexed while it lags.
	// Indexed results require a head whose publication is proven against the
	// marker. Unindexed results are kept when the marker only trails beyond
	// maxMarkerWalk (a fast sync pivot) and the head is a committed canonical
	// head; they are discarded when the head conflicts with the canonical
	// mappings or marker. A header-only reorg range proven to lie on the
	// common ancestry of the executed and header chains is scanned unindexed.
	if headerReorg {
		s.headBlocked = false
		s.indexViewStale = true
		s.forceUnindexed = true
	} else {
		state := s.headState(hdr)
		s.headBlocked = state != headPublished && (state == headConflicting || !s.headCommitted(hdr))
		if state != headPublished {
			if s.headBlocked {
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
	}

	// Validate the pending scan. Indexed results are valid inside ValidBlocks
	// and the canonical prefix of the indexed view; unindexed results are
	// valid while the block at the end of the scanned range stays canonical.
	if pending := s.pending; pending != nil {
		var valid validatedRange
		unvalidatedCandidates := false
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
					unvalidatedCandidates = valid.blocks.IsEmpty()
				}
				if !valid.blocks.IsEmpty() {
					stop := func() bool { return s.ctx.Err() != nil }
					var ok bool
					valid.startHash, ok = s.syncRange.IndexedView.BlockIdWhile(valid.blocks.First(), stop)
					if !ok {
						if err := s.ctx.Err(); err != nil {
							return err
						}
						return errors.New("block id lookup stopped")
					}
					valid.endHash, ok = s.syncRange.IndexedView.BlockIdWhile(valid.blocks.Last(), stop)
					if !ok {
						if err := s.ctx.Err(); err != nil {
							return err
						}
						return errors.New("block id lookup stopped")
					}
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
		} else if unvalidatedCandidates {
			// Rescanning the same indexed range cannot make progress when its
			// validation fails (for example while the canonical snapshot is
			// busy), so finish the search with an unindexed scan.
			s.forceUnindexed = true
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
	if headerReorg {
		if !s.headerReorgViewCanonical() {
			s.pending = nil
			s.validRanges = nil
			if err := s.ctx.Err(); err != nil {
				return err
			}
			return errChainReorg
		}
		s.headBlocked = false
		s.indexViewStale = true
		s.forceUnindexed = true
	} else {
		state := s.headState(hdr)
		s.headBlocked = state != headPublished && (state == headConflicting || !s.headCommitted(hdr))
		if state != headPublished {
			if s.headBlocked {
				s.validRanges = nil
			}
			s.indexViewStale = true
			s.forceUnindexed = true
		}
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
	validMerged := mergeRanges(valid)
	hadMatches := !s.matchRange.IsEmpty()
	s.trimMatches(validMerged)
	if hadMatches {
		// Validation records outside the kept range no longer have matching
		// scan results, so they must not validate a later rescan of those blocks.
		kept = s.validRanges[:0]
		for _, r := range s.validRanges {
			if !s.matchRange.IsEmpty() &&
				r.blocks.First() >= s.matchRange.First() && r.blocks.AfterLast() <= s.matchRange.AfterLast() {
				kept = append(kept, r)
			}
		}
		s.validRanges = kept
	}
	if s.filter.rangeLogsTestHook != nil {
		if !s.matchRange.IsEmpty() {
			s.filter.rangeLogsTestHook <- rangeLogsTestEvent{event: rangeLogsTestTrimmed, begin: s.matchRange.First(), end: s.matchRange.Last()}
		} else {
			s.filter.rangeLogsTestHook <- rangeLogsTestEvent{event: rangeLogsTestTrimmed, begin: 0, end: 0}
		}
	}
	if err := s.ctx.Err(); err != nil {
		return err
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
	return hdr != nil && hdr.Hash() == view.HeadId()
}

// maxMarkerWalk bounds the parent walk headCanonical uses to prove that the head
// block marker and the executed head are on the same chain. The marker trails
// the executed head by a block or two while writeHeadBlock publishes, but by
// the whole chain between a fast sync pivot commit (which writes no marker) and
// the next published head, and proving that gap per query would read every
// header in between. A longer gap stays unproven, which only costs the indexed
// search.
const maxMarkerWalk = 128

// maxHeaderReorgWalk bounds the parent walk from a non-canonical executed head
// down to the end of the search range. A header-only reorg can leave the
// executed head on the replaced branch for a long time during fast sync, and an
// unbounded walk would read every header back to the fork on every
// synchronization step.
const maxHeaderReorgWalk = 1024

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
// validation instead of conflicting outright. A startup repair can lower the
// executed head without rewriting the marker; the repaired head is accepted as
// unproven only while both the head and marker still match the recorded pair.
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
		if s.headRepaired(hdr, marker) {
			return headUnproven
		}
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

func (s *searchSession) headRepaired(hdr *types.Header, marker common.Hash) bool {
	src, ok := s.filter.sys.backend.(repairedHeadSource)
	if !ok {
		return false
	}
	head, from := src.RepairedHead()
	return head != nil && head.Hash() == hdr.Hash() && from == marker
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

// enableHeaderReorgUnindexed allows an unindexed scan during a fast sync
// header-only reorg when the requested range is proven to lie on the common
// ancestry of the executed and header chains. On success the chain view is
// replaced with the canonical header chain view used for the unindexed scan.
func (s *searchSession) enableHeaderReorgUnindexed(hdr *types.Header) (bool, error) {
	if hdr == nil || hdr.Number == nil {
		return false, nil
	}
	header := s.filter.sys.backend.CurrentHeader()
	if header == nil || header.Number == nil || header.Hash() == hdr.Hash() {
		return false, nil
	}
	canonical := backendChainView{ctx: s.ctx, backend: s.filter.sys.backend}
	// WriteHeader commits the canonical mappings before it updates the in-memory
	// header head, so a header head that is not canonical yet can still pair a
	// replacement block with an anchor from the replaced branch.
	if canonical.GetCanonicalHash(header.Number.Uint64()) != header.Hash() {
		return false, nil
	}
	last := s.lastBlock
	if last >= hdr.Number.Uint64() {
		return false, nil
	}
	headerView, err := s.filter.newChainView(s.ctx, header)
	if err != nil {
		return false, err
	}
	if headerView == nil || last > headerView.HeadNumber() {
		return false, nil
	}
	stop := func() bool { return s.ctx.Err() != nil }
	executedHash, ok := s.executedAncestorHash(hdr, last, stop)
	if !ok {
		if err := s.ctx.Err(); err != nil {
			return false, err
		}
		return false, nil
	}
	headerHash, ok := headerView.BlockIdWhile(last, stop)
	if !ok {
		if err := s.ctx.Err(); err != nil {
			return false, err
		}
		return false, nil
	}
	if executedHash == (common.Hash{}) || executedHash != headerHash {
		return false, nil
	}
	// Both chains agree at last; the scanned range is only safe when that block
	// is also the canonical one right now.
	if canonical.GetCanonicalHash(last) != executedHash {
		return false, nil
	}
	s.chainView = headerView
	return true, nil
}

// executedAncestorHash returns the block id at number on hdr's chain.
func (s *searchSession) executedAncestorHash(hdr *types.Header, number uint64, stop func() bool) (common.Hash, bool) {
	if hdr == nil || hdr.Number == nil || number > hdr.Number.Uint64() {
		return common.Hash{}, false
	}
	h := hdr
	for steps := 0; h.Number.Uint64() > number; steps++ {
		if stop != nil && stop() {
			return common.Hash{}, false
		}
		if steps >= maxHeaderReorgWalk {
			return s.canonicalAncestorHash(h, number, stop)
		}
		parent := s.filter.sys.backend.HeaderByHashAndNumber(h.ParentHash, h.Number.Uint64()-1)
		if parent == nil || parent.Number == nil || parent.Number.Uint64() != h.Number.Uint64()-1 {
			return common.Hash{}, false
		}
		h = parent
	}
	return h.Hash(), true
}

// canonicalAncestorHash resolves number through one canonical snapshot that
// also contains the walked ancestor h, proving that the older endpoint lies on
// the same canonical chain once the bounded parent walk reaches that ancestor.
func (s *searchSession) canonicalAncestorHash(h *types.Header, number uint64, stop func() bool) (common.Hash, bool) {
	if h == nil || h.Number == nil || (stop != nil && stop()) {
		return common.Hash{}, false
	}
	source, ok := s.filter.sys.backend.(canonicalHashSnapshotSource)
	if !ok {
		return common.Hash{}, false
	}
	hashes := source.CanonicalHashSnapshot([]uint64{h.Number.Uint64(), number})
	if len(hashes) != 2 || hashes[0] != h.Hash() || hashes[1] == (common.Hash{}) {
		return common.Hash{}, false
	}
	return hashes[1], true
}

// headerReorgViewCanonical reports whether the header chain view used for a
// header-only reorg scan still resolves the search range on the canonical chain.
func (s *searchSession) headerReorgViewCanonical() bool {
	if s.chainView == nil || s.searchRange.IsEmpty() {
		return false
	}
	canonical := backendChainView{ctx: s.ctx, backend: s.filter.sys.backend}
	if canonical.GetCanonicalHash(s.chainView.HeadNumber()) != s.chainView.HeadId() {
		return false
	}
	last := s.searchRange.Last()
	hash, ok := s.chainView.BlockIdWhile(last, func() bool { return s.ctx.Err() != nil })
	if !ok || hash == (common.Hash{}) {
		return false
	}
	return canonical.GetCanonicalHash(last) == hash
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
	return retryOnChainReorg(s.ctx, maxSearchRetries, s.syncMatcher)
}

func (s *searchSession) searchIteration() error {
	if s.headBlocked {
		if err := waitSearchSyncRetry(s.ctx); err != nil {
			return err
		}
		return s.syncMatcher()
	}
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

func waitSearchSyncRetry(ctx context.Context) error {
	timer := time.NewTimer(searchSyncRetryDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// retryOnChainReorg runs fn with a bounded, context-aware retry when it returns
// errChainReorg, allowing a transient reorg to finish between attempts.
func retryOnChainReorg(ctx context.Context, maxRetries int, fn func() error) error {
	for attempt := 0; ; attempt++ {
		err := fn()
		if err == nil {
			return nil
		}
		if !errors.Is(err, errChainReorg) || attempt >= maxRetries {
			return err
		}
		if err := waitSearchSyncRetry(ctx); err != nil {
			return err
		}
	}
}

func (f *Filter) rangeLogs(ctx context.Context, firstBlock, lastBlock uint64, pinnedBlocks []pinnedBlock) ([]*types.Log, error) {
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

	var session *searchSession
	if err := retryOnChainReorg(ctx, maxSearchRetries, func() error {
		var err error
		session, err = newSearchSession(ctx, f, mb, firstBlock, lastBlock, pinnedBlocks)
		return err
	}); err != nil {
		return nil, err
	}
	stalled := 0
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
		stalled++
		if stalled >= maxSearchRetries {
			hdr := f.latestHeader(ctx)
			var headHash common.Hash
			if hdr != nil {
				headHash = hdr.Hash()
			}
			marker := rawdb.ReadHeadBlockHash(f.sys.backend.ChainDb())
			return session.matches, fmt.Errorf("%w: matched range unchanged (head %x, marker %x)", errChainReorg, headHash, marker)
		}
	}
	return session.matches, nil
}

func (f *Filter) indexedLogs(ctx context.Context, mb filtermaps.MatcherBackend, begin, end uint64) ([]*types.Log, error) {
	start := time.Now()
	potentialMatches, err := filtermaps.GetPotentialMatches(ctx, mb, begin, end, f.addresses, f.topics)
	if err != nil {
		return nil, err
	}
	matches, err := filterLogs(ctx, potentialMatches, nil, nil, f.addresses, f.topics)
	if err != nil {
		return nil, err
	}
	log.Trace("Performed indexed log search", "begin", begin, "end", end, "true matches", len(matches), "false positives", len(potentialMatches)-len(matches), "elapsed", common.PrettyDuration(time.Since(start)))
	return matches, nil
}

// unindexedLogs returns the logs matching the filter criteria based on raw block
// iteration and bloom matching. Headers are read from the canonical chain by
// number; parent links catch a branch switch during the scan and the scanned
// range is validated once at the end.
func (f *Filter) unindexedLogs(ctx context.Context, chainView *filtermaps.ChainView, begin, end uint64) ([]*types.Log, common.Hash, common.Hash, error) {
	start := time.Now()
	log.Debug("Performing unindexed log search", "begin", begin, "end", end)
	var (
		matches   []*types.Log
		firstHash common.Hash
		prevHash  common.Hash
	)
	anchor := chainView.HeadNumber()
	anchorPublished := func() bool {
		headHdr, headHash, _ := f.sys.backend.HeaderByNumberWithHash(ctx, rpc.BlockNumber(anchor))
		return headHdr != nil && headHash == chainView.HeadId()
	}
	for blockNumber := begin; blockNumber <= end; blockNumber++ {
		select {
		case <-ctx.Done():
			return matches, firstHash, prevHash, ctx.Err()
		default:
		}
		if blockNumber > anchor {
			return matches, firstHash, prevHash, errInvalidBlockRange
		}
		header, headerHash, err := f.sys.backend.HeaderByNumberWithHash(ctx, rpc.BlockNumber(blockNumber))
		if header == nil || err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return matches, firstHash, prevHash, ctxErr
			}
			if !anchorPublished() {
				// The view anchor was removed by a rewind; resync on a fresh view.
				return nil, common.Hash{}, common.Hash{}, errChainReorg
			}
			if err != nil {
				return matches, firstHash, prevHash, err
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
		found, err := f.blockLogs(ctx, header, headerHash)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return matches, firstHash, prevHash, ctxErr
			}
			if !anchorPublished() {
				return nil, common.Hash{}, common.Hash{}, errChainReorg
			}
			latest := f.latestHeader(ctx)
			if latest == nil || blockNumber > latest.Number.Uint64() {
				return nil, common.Hash{}, common.Hash{}, errChainReorg
			}
			cur, curHash, _ := f.sys.backend.HeaderByNumberWithHash(ctx, rpc.BlockNumber(blockNumber))
			if cur == nil || curHash != headerHash {
				return nil, common.Hash{}, common.Hash{}, errChainReorg
			}
			return matches, firstHash, prevHash, err
		}
		matches = append(matches, found...)
	}
	if err := ctx.Err(); err != nil {
		return matches, firstHash, prevHash, err
	}
	endHdr, endHash, _ := f.sys.backend.HeaderByNumberWithHash(ctx, rpc.BlockNumber(end))
	if endHdr == nil || endHash != prevHash || !anchorPublished() {
		return nil, common.Hash{}, common.Hash{}, errChainReorg
	}
	log.Trace("Performed unindexed log search", "begin", begin, "end", end, "matches", len(matches), "elapsed", common.PrettyDuration(time.Since(start)))
	return matches, firstHash, prevHash, nil
}

// blockLogs returns the logs matching the filter criteria within a single block.
func (f *Filter) blockLogs(ctx context.Context, header *types.Header, hash common.Hash) ([]*types.Log, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.bloomMatches(&header.Bloom) {
		return f.checkMatches(ctx, header, hash)
	}
	return nil, nil
}

func (f *Filter) bloomMatches(bloom *types.Bloom) bool {
	f.bloomOnce.Do(func() {
		f.bloom = newBloomMatcher(f.addresses, f.topics)
	})
	return f.bloom.matches(bloom)
}

// checkMatches checks if the receipts belonging to the given header contain any log events that
// match the filter criteria. This function is called when the bloom filter signals a potential match.
// skipFilter signals all logs of the given block are requested.
func (f *Filter) checkMatches(ctx context.Context, header *types.Header, hash common.Hash) ([]*types.Log, error) {
	// Logs in cache are partially filled with context data
	// such as tx index, block hash, etc.
	// Notably tx hash is NOT filled in because it needs
	// access to block body data.
	cached, err := f.sys.cachedLogElem(ctx, hash, header.Number.Uint64())
	if err != nil {
		return nil, err
	}
	logs, err := filterLogs(ctx, cached.logs, nil, nil, f.addresses, f.topics)
	if err != nil {
		return nil, err
	}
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
func filterLogs(ctx context.Context, logs []*types.Log, fromBlock, toBlock *big.Int, addresses []common.Address, topics [][]common.Hash) ([]*types.Log, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var check = func(log *types.Log) bool {
		if fromBlock != nil && fromBlock.Sign() >= 0 && (!fromBlock.IsUint64() || fromBlock.Uint64() > log.BlockNumber) {
			return false
		}
		if toBlock != nil && toBlock.Sign() >= 0 && toBlock.IsUint64() && toBlock.Uint64() < log.BlockNumber {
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
	for i, log := range logs {
		if i&0xff == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		if check(log) {
			ret = append(ret, log)
		}
	}
	return ret, nil
}

type bloomMask struct {
	bits  [3]uint16
	count int
}

func newBloomMask(data []byte) bloomMask {
	mask := types.Bloom9(data)
	var m bloomMask
	for i, word := range mask.Bits() {
		for word != 0 && m.count < len(m.bits) {
			bit := i*mathbits.UintSize + mathbits.TrailingZeros(uint(word))
			if bit >= types.BloomBitLength {
				return m
			}
			m.bits[m.count] = uint16(bit)
			m.count++
			word &= word - 1
		}
	}
	return m
}

func (m bloomMask) matches(bloom *types.Bloom) bool {
	for i := 0; i < m.count; i++ {
		bit := int(m.bits[i])
		if bloom[types.BloomByteLength-1-bit/8]&(1<<(bit%8)) == 0 {
			return false
		}
	}
	return true
}

type bloomMatcher struct {
	addresses []bloomMask
	topics    [][]bloomMask
}

func newBloomMatcher(addresses []common.Address, topics [][]common.Hash) bloomMatcher {
	m := bloomMatcher{
		addresses: make([]bloomMask, len(addresses)),
		topics:    make([][]bloomMask, len(topics)),
	}
	for i, addr := range addresses {
		m.addresses[i] = newBloomMask(addr.Bytes())
	}
	for i, sub := range topics {
		m.topics[i] = make([]bloomMask, len(sub))
		for j, topic := range sub {
			m.topics[i][j] = newBloomMask(topic.Bytes())
		}
	}
	return m
}

func (m bloomMatcher) matches(bloom *types.Bloom) bool {
	if len(m.addresses) > 0 {
		var included bool
		for _, mask := range m.addresses {
			if mask.matches(bloom) {
				included = true
				break
			}
		}
		if !included {
			return false
		}
	}
	for _, sub := range m.topics {
		included := len(sub) == 0
		for _, mask := range sub {
			if mask.matches(bloom) {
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
