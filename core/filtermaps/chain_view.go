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
	"sync"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/log"
)

// maxPinnedAncestryWalk bounds the parent header lookups made while resolving
// pinned ancestry. Sparse filter maps can place a block far below the map
// boundary; beyond this bound the lookup fails so log searches fall back to
// an unindexed scan instead of walking the chain.
const maxPinnedAncestryWalk = 1024

// maxWalkedAncestry bounds the below-anchor hashes proven by parent-hash walks
// that are cached for sequential rendering on chains without snapshots.
const maxWalkedAncestry = 1 << 16

// pinnedSnapshotBatchSize bounds the number of block numbers requested from
// CanonicalHashSnapshot at once so cancellation is checked between bounded
// batches instead of reading a whole query range under one chain lock.
const pinnedSnapshotBatchSize = 256

var (
	errPinnedAncestryWalkLimit = errors.New("pinned ancestry walk exceeds limit")
	errUnprovenAncestry        = errors.New("chain view ancestry not proven")
	errSnapshotBusy            = errors.New("canonical hash snapshot busy")
)

// snapshotRetryDelay is the delay between busy canonical hash snapshot retries
// while the chain importer holds the lookup lock.
const snapshotRetryDelay = time.Millisecond

// maxSnapshotBusyRetries bounds in-place busy-snapshot retries in ChainView so
// a long lock hold returns errSnapshotBusy instead of spinning the indexer.
const maxSnapshotBusyRetries = 2

// blockchain represents the underlying blockchain of ChainView.
type blockchain interface {
	GetHeader(hash common.Hash, number uint64) *types.Header
	GetCanonicalHash(number uint64) common.Hash
	GetReceiptsByHash(hash common.Hash) types.Receipts
	GetRawReceipts(hash common.Hash, number uint64) types.Receipts
}

// canonicalHashSnapshotter is implemented by blockchains that can return the
// canonical hashes of several block numbers from one chain state. The returned
// slice matches the requested numbers and is nil if no snapshot is available.
type canonicalHashSnapshotter interface {
	CanonicalHashSnapshot(numbers []uint64) []common.Hash
}

// ChainView represents an immutable view of a chain with a block id and a set
// of receipts associated to each block number and a block hash associated with
// all block numbers except the head block. This is because in the future
// ChainView might represent a view where the head block is currently being
// created. Block id is a unique identifier that can also be calculated for the
// head block.
// Note that the view's head does not have to be the current canonical head
// of the underlying blockchain, it should only possess the block headers
// and receipts up until the expected chain view head.
type ChainView struct {
	lock       sync.Mutex
	chain      blockchain
	headNumber uint64
	headId     common.Hash            // immutable block id of the view head
	hashes     []common.Hash          // block hashes cached backwards from headNumber to a canonical anchor
	walked     map[uint64]common.Hash // proven view ancestors below the cached anchor, guarded by lock
}

// NewChainView creates a new ChainView.
func NewChainView(chain blockchain, number uint64, hash common.Hash) *ChainView {
	cv, _ := NewChainViewWithStop(chain, number, hash, nil)
	return cv
}

// NewChainViewWithStop creates a new ChainView, stopping the initial walk when
// stop reports true. The second return value reports whether the walk stopped.
func NewChainViewWithStop(chain blockchain, number uint64, hash common.Hash, stop func() bool) (*ChainView, bool) {
	cv := &ChainView{
		chain:      chain,
		headNumber: number,
		headId:     hash,
		hashes:     []common.Hash{hash},
	}
	ok, stopped := cv.extendNonCanonical(stop)
	if stopped || !ok {
		return nil, stopped
	}
	return cv, false
}

// HeadNumber returns the head block number of the chain view.
func (cv *ChainView) HeadNumber() uint64 {
	return cv.headNumber
}

// HeadId returns the immutable block id of the chain view head.
func (cv *ChainView) HeadId() common.Hash {
	return cv.headId
}

// CanonicalHashSnapshot returns the canonical hashes of the given block
// numbers from one chain snapshot. The second return value reports whether the
// underlying chain supports consistent snapshots.
func (cv *ChainView) CanonicalHashSnapshot(numbers []uint64) ([]common.Hash, bool) {
	snapshotter, ok := cv.chain.(canonicalHashSnapshotter)
	if !ok {
		return nil, false
	}
	return snapshotter.CanonicalHashSnapshot(numbers), true
}

// BlockHash returns the block hash belonging to the given block number.
// Note that the hash of the head block is not returned because ChainView might
// represent a view where the head block is currently being created.
func (cv *ChainView) BlockHash(number uint64) common.Hash {
	if number > cv.headNumber {
		panic("invalid block number")
	}
	return cv.blockHash(number)
}

// BlockId returns the unique block id belonging to the given block number.
// Note that it is currently equal to the block hash. In the future it might
// be a different id for future blocks if the log index root becomes part of
// consensus and therefore rendering the index with the new head will happen
// before the hash of that new head is available.
func (cv *ChainView) BlockId(number uint64) common.Hash {
	if number > cv.headNumber {
		panic("invalid block number")
	}
	return cv.blockHash(number)
}

// BlockIdWhile returns the unique block id belonging to the given block
// number, or false if stop reported true before the lookup completed.
func (cv *ChainView) BlockIdWhile(number uint64, stop func() bool) (common.Hash, bool) {
	if number > cv.headNumber {
		panic("invalid block number")
	}
	return cv.blockHashWhile(number, stop)
}

// Header returns the block header at the given block number.
func (cv *ChainView) Header(number uint64) *types.Header {
	return cv.chain.GetHeader(cv.BlockHash(number), number)
}

// Receipts returns the set of receipts belonging to the block at the given
// block number.
func (cv *ChainView) Receipts(number uint64) types.Receipts {
	receipts, _ := cv.ReceiptsWhile(number, nil)
	return receipts
}

// ReceiptsWhile returns the set of receipts belonging to the block at the given
// block number. The second return value is false if stop reported true before
// the lookup completed.
func (cv *ChainView) ReceiptsWhile(number uint64, stop func() bool) (types.Receipts, bool) {
	if number > cv.headNumber {
		panic("invalid block number")
	}
	blockHash, ok := cv.blockHashWhile(number, stop)
	if !ok {
		return nil, false
	}
	if blockHash == (common.Hash{}) {
		log.Error("Chain view: block hash unavailable", "number", number, "head", cv.headNumber)
		return nil, true
	}
	receipts := cv.chain.GetReceiptsByHash(blockHash)
	if stop != nil && stop() {
		return nil, false
	}
	return receipts, true
}

// RawReceipts returns the set of receipts belonging to the block at the given
// block number, along with the block hash resolved by the view. Does not derive
// the fields of the receipts, should only be used during creation of the filter
// maps, please use cv.Receipts during querying. The third return value is false
// if stop reported true before the lookup completed. The fourth return value is
// errUnprovenAncestry when the block hash cannot be proven to belong to the
// view from a single chain snapshot that also contains the view anchor, and
// errSnapshotBusy when a consistent snapshot is temporarily unavailable.
func (cv *ChainView) RawReceipts(number uint64, stop func() bool) (types.Receipts, common.Hash, bool, error) {
	if number > cv.headNumber {
		panic("invalid block number")
	}
	blockHash, ok, err := cv.anchoredBlockHashWhile(number, stop)
	if !ok {
		return nil, common.Hash{}, false, nil
	}
	if err != nil {
		return nil, common.Hash{}, true, err
	}
	if blockHash == (common.Hash{}) {
		log.Error("Chain view: block hash unavailable", "number", number, "head", cv.headNumber)
		return nil, common.Hash{}, true, nil
	}
	receipts := cv.chain.GetRawReceipts(blockHash, number)
	if receipts == nil && number == 0 {
		if header := cv.chain.GetHeader(blockHash, 0); header != nil && header.ReceiptHash == types.EmptyReceiptsHash {
			receipts = types.Receipts{}
		}
	}
	if stop != nil && stop() {
		return nil, common.Hash{}, false, nil
	}
	return receipts, blockHash, true, nil
}

// anchoredBlockHashWhile resolves the block hash of number. Hashes inside the
// cached section are already proven by the parent-hash walk. Hashes below it
// must come from one CanonicalHashSnapshot that also contains the view anchor:
// a reorg rewrites canonical mappings bottom-up, so two separate canonical
// reads could pair a replacement hash with an anchor that still looks
// canonical. Chains without snapshot support follow parent headers from the
// cached anchor and report errUnprovenAncestry when that walk cannot prove it.
func (cv *ChainView) anchoredBlockHashWhile(number uint64, stop func() bool) (common.Hash, bool, error) {
	busyRetries := 0
	for {
		if stop != nil && stop() {
			return common.Hash{}, false, nil
		}
		if !cv.lockWhile(stop) {
			return common.Hash{}, false, nil
		}
		if number+uint64(len(cv.hashes)) > cv.headNumber {
			hash := cv.hashes[cv.headNumber-number]
			cv.lock.Unlock()
			return hash, true, nil
		}
		lastNumber, lastHash := cv.headNumber-uint64(len(cv.hashes)-1), cv.hashes[len(cv.hashes)-1]
		cv.lock.Unlock()

		hashes, supported := cv.CanonicalHashSnapshot([]uint64{number, lastNumber})
		if !supported {
			hash, ok, err := cv.walkAncestryWhile(number, lastNumber, lastHash, stop)
			if !ok {
				return common.Hash{}, false, nil
			}
			if err != nil || hash == (common.Hash{}) {
				return common.Hash{}, true, errUnprovenAncestry
			}
			return hash, true, nil
		}
		if hashes == nil {
			if stop != nil && stop() {
				return common.Hash{}, false, nil
			}
			if busyRetries >= maxSnapshotBusyRetries {
				return common.Hash{}, true, errSnapshotBusy
			}
			busyRetries++
			time.Sleep(snapshotRetryDelay)
			if stop != nil && stop() {
				return common.Hash{}, false, nil
			}
			continue
		}
		switch {
		case len(hashes) != 2:
			return common.Hash{}, true, errUnprovenAncestry
		case hashes[1] == lastHash:
			return hashes[0], true, nil
		}
		if !cv.lockWhile(stop) {
			return common.Hash{}, false, nil
		}
		ok, stopped := cv.extendNonCanonical(stop)
		cv.lock.Unlock()
		if !ok {
			if stopped {
				return common.Hash{}, false, nil
			}
			return common.Hash{}, true, nil
		}
	}
}

// walkAncestryWhile resolves number by walking parent headers down from the
// proven ancestor (ancestorNumber, ancestorHash) belonging to this view. Every
// step is verified by the parent hash of the header fetched by its own hash, so
// concurrent reorgs cannot change the result. The walk is not depth bounded
// because rendering must prove blocks far below the cached anchor on chains
// without canonical snapshots. Proven intermediate hashes are cached up to
// maxWalkedAncestry entries for sequential rendering lookups. The second return
// value is false when stop reported true before the walk completed.
func (cv *ChainView) walkAncestryWhile(number, ancestorNumber uint64, ancestorHash common.Hash, stop func() bool) (common.Hash, bool, error) {
	if ancestorHash == (common.Hash{}) || number > ancestorNumber {
		return common.Hash{}, true, errUnprovenAncestry
	}
	if !cv.lockWhile(stop) {
		return common.Hash{}, false, nil
	}
	if cached := cv.walked[number]; cached != (common.Hash{}) {
		cv.lock.Unlock()
		return cached, true, nil
	}
	cv.lock.Unlock()

	highestCached := ancestorNumber
	if ancestorNumber-number >= maxWalkedAncestry {
		highestCached = number + maxWalkedAncestry - 1
	}
	walked := make(map[uint64]common.Hash, highestCached-number)
	hash := ancestorHash
	for n := ancestorNumber; n > number; n-- {
		if stop != nil && stop() {
			return common.Hash{}, false, nil
		}
		header := cv.chain.GetHeader(hash, n)
		if header == nil {
			log.Debug("Chain view: header not found during ancestry walk", "number", n, "hash", hash)
			return common.Hash{}, true, errUnprovenAncestry
		}
		hash = header.ParentHash
		if hash == (common.Hash{}) {
			return common.Hash{}, true, errUnprovenAncestry
		}
		// Cache intermediate ancestors only; the requested hash is resolved on
		// every call so a missing header still reports unproven ancestry.
		if n-1 <= highestCached && n-1 > number {
			walked[n-1] = hash
		}
	}
	if stop != nil && stop() {
		return common.Hash{}, false, nil
	}
	if len(walked) != 0 {
		if !cv.lockWhile(stop) {
			return common.Hash{}, false, nil
		}
		if cv.walked == nil || len(cv.walked)+len(walked) > maxWalkedAncestry {
			cv.walked = make(map[uint64]common.Hash, len(walked))
		}
		for n, h := range walked {
			cv.walked[n] = h
		}
		cv.lock.Unlock()
	}
	return hash, true, nil
}

// PinnedReceiptsWhile returns the receipts of the block at number resolved by
// walking parent headers down from a pinned descendant block. descendantNumber
// must be at least number and descendantHash must belong to the same indexed
// chain, such as a block hash stored with a filter map boundary. The second
// return value is false if stop reported true before the walk completed. When
// the chain provides a consistent canonical hash snapshot in which the pinned
// descendant is still canonical, the snapshot resolves the block hash directly;
// otherwise a walk longer than maxPinnedAncestryWalk returns
// errPinnedAncestryWalkLimit.
func (cv *ChainView) PinnedReceiptsWhile(number, descendantNumber uint64, descendantHash common.Hash, stop func() bool) (types.Receipts, bool, error) {
	if descendantHash == (common.Hash{}) || number > descendantNumber {
		log.Error("Chain view: invalid pinned ancestry range", "number", number, "descendant", descendantNumber)
		return nil, true, nil
	}
	hashes, ok, err := cv.pinnedHashesWhile([]uint64{number}, descendantNumber, descendantHash, stop)
	if err != nil || !ok {
		return nil, ok, err
	}
	hash := hashes[number]
	if hash == (common.Hash{}) {
		log.Error("Chain view: block hash unavailable", "number", number, "head", cv.headNumber)
		return nil, true, nil
	}
	if stop != nil && stop() {
		return nil, false, nil
	}
	receipts := cv.chain.GetReceiptsByHash(hash)
	if stop != nil && stop() {
		return nil, false, nil
	}
	return receipts, true, nil
}

// pinnedHashesWhile resolves the hashes of the given block numbers on the
// ancestry of the pinned descendant block. The canonical mapping is only used
// through one consistent chain snapshot in which the descendant is still
// canonical; otherwise the hashes are resolved by walking parent headers down
// from the descendant, bounded by maxPinnedAncestryWalk. Unresolvable numbers
// are omitted from the returned map, which is false in the second return value
// when stop reported true before resolution completed.
func (cv *ChainView) pinnedHashesWhile(numbers []uint64, descendantNumber uint64, descendantHash common.Hash, stop func() bool) (map[uint64]common.Hash, bool, error) {
	requested := make([]uint64, 0, len(numbers))
	seen := make(map[uint64]struct{}, len(numbers))
	var lowest uint64
	for _, number := range numbers {
		if number > descendantNumber {
			continue
		}
		if _, ok := seen[number]; ok {
			continue
		}
		seen[number] = struct{}{}
		requested = append(requested, number)
		if number < lowest || len(requested) == 1 {
			lowest = number
		}
	}
	hashes := make(map[uint64]common.Hash, len(requested))
	if len(requested) == 0 || descendantHash == (common.Hash{}) {
		return hashes, true, nil
	}
	if stop != nil && stop() {
		return nil, false, nil
	}
	if snapshotter, ok := cv.chain.(canonicalHashSnapshotter); ok {
		complete := true
		for start := 0; start < len(requested) && complete; start += pinnedSnapshotBatchSize {
			if stop != nil && stop() {
				return nil, false, nil
			}
			end := min(start+pinnedSnapshotBatchSize, len(requested))
			batch := requested[start:end]
			snapshotRequest := make([]uint64, 0, len(batch)+1)
			snapshotRequest = append(snapshotRequest, batch...)
			descendantIndex := -1
			for i, number := range snapshotRequest {
				if number == descendantNumber {
					descendantIndex = i
					break
				}
			}
			if descendantIndex < 0 {
				descendantIndex = len(snapshotRequest)
				snapshotRequest = append(snapshotRequest, descendantNumber)
			}
			snapshot := snapshotter.CanonicalHashSnapshot(snapshotRequest)
			if len(snapshot) != len(snapshotRequest) || snapshot[descendantIndex] != descendantHash {
				complete = false
				break
			}
			for i, number := range batch {
				if snapshot[i] == (common.Hash{}) {
					complete = false
					break
				}
				hashes[number] = snapshot[i]
			}
		}
		if complete {
			if stop != nil && stop() {
				return nil, false, nil
			}
			return hashes, true, nil
		}
		hashes = make(map[uint64]common.Hash, len(requested))
	}
	if descendantNumber-lowest > maxPinnedAncestryWalk {
		log.Debug("Chain view: pinned ancestry walk exceeds limit", "number", lowest, "descendant", descendantNumber)
		return nil, true, errPinnedAncestryWalkLimit
	}
	hash := descendantHash
	remaining := len(requested)
	for n := descendantNumber; ; n-- {
		if stop != nil && stop() {
			return nil, false, nil
		}
		if _, ok := seen[n]; ok {
			if hash != (common.Hash{}) {
				hashes[n] = hash
			}
			remaining--
			if remaining == 0 {
				break
			}
		}
		if n == lowest {
			break
		}
		header := cv.chain.GetHeader(hash, n)
		if header == nil {
			log.Debug("Chain view: header not found during pinned ancestry walk", "number", n, "hash", hash)
			break
		}
		hash = header.ParentHash
	}
	if stop != nil && stop() {
		return nil, false, nil
	}
	return hashes, true, nil
}

// staleAt reports whether the block at number in this view is no longer the
// canonical block on the underlying chain. The second return value is false if
// stop reported true before the lookup completed.
func (cv *ChainView) staleAt(number uint64, stop func() bool) (bool, bool) {
	if number > cv.headNumber {
		return true, true
	}
	blockHash, ok := cv.blockHashWhile(number, stop)
	if !ok {
		return false, false
	}
	var canonical, headCanonical common.Hash
	if snapshotter, supported := cv.chain.(canonicalHashSnapshotter); supported {
		if stop != nil && stop() {
			return false, false
		}
		hashes := snapshotter.CanonicalHashSnapshot([]uint64{number, cv.headNumber})
		if stop != nil && stop() {
			return false, false
		}
		if len(hashes) != 2 {
			return true, true
		}
		canonical, headCanonical = hashes[0], hashes[1]
	} else {
		canonical = cv.chain.GetCanonicalHash(number)
		headCanonical = cv.chain.GetCanonicalHash(cv.headNumber)
		if stop != nil && stop() {
			return false, false
		}
	}
	if blockHash == (common.Hash{}) || canonical == (common.Hash{}) {
		return headCanonical != cv.headId, true
	}
	return canonical != blockHash, true
}

// SharedRange returns the block range shared by two chain views.
func (cv *ChainView) SharedRange(cv2 *ChainView) common.Range[uint64] {
	shared, _ := cv.sharedRangeWhile(cv2, ^uint64(0), nil)
	return shared
}

// SharedRangeWhile returns the block range shared by two chain views, comparing
// heights only up to maxNumber and stopping the walk if stop reports true. The
// second return value is false if the walk was stopped. An empty range is
// returned when either view's ancestry at a compared height cannot be proven.
func (cv *ChainView) SharedRangeWhile(cv2 *ChainView, maxNumber uint64, stop func() bool) (common.Range[uint64], bool) {
	return cv.sharedRangeWhile(cv2, maxNumber, stop)
}

func (cv *ChainView) sharedRangeWhile(cv2 *ChainView, maxNumber uint64, stop func() bool) (common.Range[uint64], bool) {
	if cv == nil || cv2 == nil {
		return common.Range[uint64]{}, true
	}
	head := min(cv.headNumber, cv2.headNumber)
	if maxNumber < head {
		head = maxNumber
	}
	sharedLen := head + 1
	for sharedLen > 0 {
		if stop != nil && stop() {
			return common.Range[uint64]{}, false
		}
		h1, ok, err := cv.anchoredBlockHashWhile(sharedLen-1, stop)
		if !ok {
			return common.Range[uint64]{}, false
		}
		if err != nil {
			return common.Range[uint64]{}, true
		}
		h2, ok, err := cv2.anchoredBlockHashWhile(sharedLen-1, stop)
		if !ok {
			return common.Range[uint64]{}, false
		}
		if err != nil || h1 == (common.Hash{}) || h2 == (common.Hash{}) {
			return common.Range[uint64]{}, true
		}
		if h1 == h2 {
			break
		}
		sharedLen--
	}
	return common.NewRange(0, sharedLen), true
}

// equalViews returns true if the two chain views are equivalent. It compares
// the immutable head IDs so it does not wait for a chain view walk holding
// the view mutex.
func equalViews(cv1, cv2 *ChainView) bool {
	if cv1 == nil || cv2 == nil {
		return false
	}
	return cv1.headNumber == cv2.headNumber && cv1.headId == cv2.headId
}

// matchViews returns true if the two chain views are equivalent up until the
// specified block number. If the specified number is higher than one of the
// heads then false is returned.
func matchViews(cv1, cv2 *ChainView, number uint64) bool {
	if cv1 == nil || cv2 == nil {
		return false
	}
	if cv1.headNumber < number || cv2.headNumber < number {
		return false
	}
	var h1, h2 common.Hash
	if number == cv1.headNumber || number == cv2.headNumber {
		h1, h2 = cv1.BlockId(number), cv2.BlockId(number)
	} else {
		h1, h2 = cv1.BlockHash(number), cv2.BlockHash(number)
	}
	return h1 == h2 && h1 != common.Hash{}
}

// extendNonCanonical checks whether the previously known reverse list of head
// hashes still ends with one that is canonical on the underlying blockchain.
// If necessary then it traverses further back on the header chain and adds
// more hashes to the list.
func (cv *ChainView) extendNonCanonical(stop func() bool) (ok, stopped bool) {
	for {
		hash, number := cv.hashes[len(cv.hashes)-1], cv.headNumber-uint64(len(cv.hashes)-1)
		if cv.chain.GetCanonicalHash(number) == hash {
			return true, false
		}
		if stop != nil && stop() {
			return false, true
		}
		if number == 0 {
			log.Error("Unknown genesis block hash found")
			return false, false
		}
		header := cv.chain.GetHeader(hash, number)
		if header == nil {
			// Header not found - this can happen after debug_setHead operations
			// where blocks have been deleted. Return false to indicate the chain view
			// is no longer valid rather than logging repeated errors.
			log.Debug("Header not found during chain view extension", "number", number, "hash", hash)
			return false, false
		}
		cv.hashes = append(cv.hashes, header.ParentHash)
	}
}

// blockHash returns the given block hash without doing the head number check.
func (cv *ChainView) blockHash(number uint64) common.Hash {
	hash, _ := cv.blockHashWhile(number, nil)
	return hash
}

// blockHashWhile returns the given block hash without doing the head number
// check. It returns false without completing the walk if stop reports true.
func (cv *ChainView) blockHashWhile(number uint64, stop func() bool) (common.Hash, bool) {
	for {
		if stop != nil && stop() {
			return common.Hash{}, false
		}
		if !cv.lockWhile(stop) {
			return common.Hash{}, false
		}
		if number+uint64(len(cv.hashes)) > cv.headNumber {
			hash := cv.hashes[cv.headNumber-number]
			cv.lock.Unlock()
			return hash, true
		}
		lastNumber, lastHash := cv.headNumber-uint64(len(cv.hashes)-1), cv.hashes[len(cv.hashes)-1]
		cv.lock.Unlock()

		// The block is before the known non-canonical section, so the canonical
		// hash is valid if the last hash of the section is still canonical.
		hash := cv.chain.GetCanonicalHash(number)
		if cv.chain.GetCanonicalHash(lastNumber) == lastHash {
			return hash, true
		}
		if !cv.lockWhile(stop) {
			return common.Hash{}, false
		}
		ok, stopped := cv.extendNonCanonical(stop)
		cv.lock.Unlock()
		if !ok {
			if stopped {
				return common.Hash{}, false
			}
			return common.Hash{}, true
		}
	}
}

// lockWhile acquires the view lock unless stop reports true while waiting.
// sync.Mutex has no cancelable Lock, so poll TryLock to observe stop while
// another lookup may hold the lock for a long ancestry walk.
func (cv *ChainView) lockWhile(stop func() bool) bool {
	if stop == nil {
		cv.lock.Lock()
		return true
	}
	if cv.lock.TryLock() {
		return true
	}
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if stop() {
			return false
		}
		<-ticker.C
		if cv.lock.TryLock() {
			return true
		}
	}
}
