// Copyright 2015 The go-ethereum Authors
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

package core

import (
	crand "crypto/rand"
	"errors"
	"fmt"
	"math"
	"math/big"
	mrand "math/rand"
	"sync"
	"sync/atomic"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
)

const (
	headerCacheLimit = 512
	tdCacheLimit     = 1024
	numberCacheLimit = 2048

	// rewindSampleInterval is the height multiple at which a chain rewind
	// reports progress. The trigger is keyed off the absolute block number
	// rather than off how many blocks this rewind has already deleted, so a
	// sample always lands on a round height (e.g. ...570,000) no matter where
	// the rewind started. It is combined with rewindReportInterval as a "height
	// OR elapsed time" trigger; insertStats.report uses the same shape, but
	// fires at the end of an import batch instead of on a height.
	rewindSampleInterval = 10_000

	// rewindReportInterval bounds how long a rewind may stay silent. The bulk
	// of the progress comes from the per-sample lines; this covers the stretches
	// where a single sample takes longer than the interval, and any rewound
	// segment that contains no multiple of rewindSampleInterval at all (a large
	// rewind can run for hours). Deliberately not reusing statsReportLimit,
	// which is tuned for the import/export cadence.
	// Kept in sync with rawdb.sweepReportInterval, which cannot import core.
	rewindReportInterval = 30 * time.Second
)

// HeaderChain implements the basic block header chain logic that is shared by
// core.BlockChain and light.LightChain. It is not usable in itself, only as
// a part of either structure.
//
// HeaderChain is responsible for maintaining the header chain including the
// header query and updating.
//
// The components maintained by headerchain includes: (1) total difficult
// (2) header (3) block hash -> number mapping (4) canonical number -> hash mapping
// and (5) head header flag.
//
// It is not thread safe either, the encapsulating chain structures should do
// the necessary mutex locking/unlocking.
type HeaderChain struct {
	config *params.ChainConfig

	chainDb       ethdb.Database
	genesisHeader *types.Header

	currentHeader     atomic.Value // Current head of the header chain (may be above the block chain!)
	currentHeaderHash common.Hash  // Hash of the current head of the header chain (prevent recomputing all the time)

	// sweptTo is the highest canonical assignment the startup sweep removed, or 0
	// when it removed none. Only heights up to it can need a restore: above it no
	// assignment was dropped, and a known header there is just a side header.
	sweptTo uint64

	headerCache *lru.Cache[common.Hash, *types.Header]
	tdCache     *lru.Cache[common.Hash, *big.Int] // most recent total difficulties
	numberCache *lru.Cache[common.Hash, uint64]   // most recent block numbers

	procInterrupt func() bool

	// Loaded from the database in NewHeaderChain, so a rejection outlives a restart.
	rejectedEpochSwitches map[common.Hash]uint64
	rejectedLock          sync.RWMutex

	rand   *mrand.Rand
	engine consensus.Engine
}

// NewHeaderChain creates a new HeaderChain structure. ProcInterrupt points
// to the parent's interrupt semaphore.
func NewHeaderChain(chainDb ethdb.Database, config *params.ChainConfig, engine consensus.Engine, procInterrupt func() bool) (*HeaderChain, error) {
	// Seed a fast but crypto originating random generator
	seed, err := crand.Int(crand.Reader, big.NewInt(math.MaxInt64))
	if err != nil {
		return nil, err
	}

	hc := &HeaderChain{
		config:        config,
		chainDb:       chainDb,
		headerCache:   lru.NewCache[common.Hash, *types.Header](headerCacheLimit),
		tdCache:       lru.NewCache[common.Hash, *big.Int](tdCacheLimit),
		numberCache:   lru.NewCache[common.Hash, uint64](numberCacheLimit),
		procInterrupt: procInterrupt,
		rand:          mrand.New(mrand.NewSource(seed.Int64())),
		engine:        engine,
	}

	hc.genesisHeader = hc.GetHeaderByNumber(0)
	if hc.genesisHeader == nil {
		return nil, ErrNoGenesis
	}
	if hc.rejectedEpochSwitches, err = rawdb.ReadRejectedEpochSwitches(chainDb); err != nil {
		return nil, fmt.Errorf("failed to read the rejected epoch switches: %w", err)
	}

	hc.currentHeader.Store(hc.genesisHeader)
	if head := rawdb.ReadHeadBlockHash(chainDb); head != (common.Hash{}) {
		if chead := hc.GetHeaderByHash(head); chead != nil {
			hc.currentHeader.Store(chead)
		}
	}
	hc.currentHeaderHash = hc.CurrentHeader().Hash()
	headHeaderGauge.Update(hc.CurrentHeader().Number.Int64())

	return hc, nil
}

// GetBlockNumber retrieves the block number belonging to the given hash
// from the cache or database
func (hc *HeaderChain) GetBlockNumber(hash common.Hash) *uint64 {
	if cached, ok := hc.numberCache.Get(hash); ok {
		number := cached
		return &number
	}
	number := rawdb.ReadHeaderNumber(hc.chainDb, hash)
	if number != nil {
		hc.numberCache.Add(hash, *number)
	}
	return number
}

// WriteHeader writes a header into the local chain, given that its parent is
// already known. If the total difficulty of the newly inserted header becomes
// greater than the current known TD, the canonical chain is re-routed. A header
// that would enter the canonical chain is written only once its ancestry has
// been walked successfully, so an error means nothing was written.
//
// Note: This method is not concurrent-safe with inserting blocks simultaneously
// into the chain, as side effects caused by reorganisations cannot be emulated
// without the real blocks. Hence, writing headers directly should only be done
// in two scenarios: pure-header mode of operation (light clients), or properly
// separated header/block phases (non-archive clients).
func (hc *HeaderChain) WriteHeader(header *types.Header) (status WriteStatus, err error) {
	// Cache some values to prevent constant recalculation
	var (
		hash   = header.Hash()
		number = header.Number.Uint64()
	)
	// Calculate the total difficulty of the header
	ptd := hc.GetTd(header.ParentHash, number-1)
	if ptd == nil {
		return NonStatTy, consensus.ErrUnknownAncestor
	}
	localTd := hc.GetTd(hc.currentHeaderHash, hc.CurrentHeader().Number.Uint64())
	externTd := new(big.Int).Add(header.Difficulty, ptd)

	// If the total difficulty is higher than our known, add it to the canonical chain
	// Second clause in the if statement reduces the vulnerability to selfish mining.
	// Please refer to http://www.cs.cornell.edu/~ie53/publications/btcProcFC.pdf
	canonical := externTd.Cmp(localTd) > 0 || (externTd.Cmp(localTd) == 0 && mrand.Float64() < 0.5)

	// The canonical branch below walks the ancestry, and the walk can stop at a
	// gap an interrupted sweep or rewind left behind. It has to run before the
	// header is committed: a header stored by a failed insertion is known to
	// InsertHeaderChain, which skips known headers, so a replay after the gap is
	// repaired would report success without ever redoing the insertion. Side
	// headers take no walk and are written either way.
	var markerBatch ethdb.Batch
	if canonical {
		// If the header can be added into canonical chain, adjust the
		// header chain markers(canonical indexes and head header flag).
		//
		// Note all markers should be written atomically.

		// Delete any canonical number assignments above the new head
		markerBatch = hc.chainDb.NewBatch()
		for i := number + 1; ; i++ {
			hash := rawdb.ReadCanonicalHash(hc.chainDb, i)
			if hash == (common.Hash{}) {
				break
			}
			rawdb.DeleteCanonicalHash(markerBatch, i)
		}

		// Overwrite any stale canonical number assignments
		var (
			headHash   = header.ParentHash
			headNumber = header.Number.Uint64() - 1
			headHeader = hc.GetHeader(headHash, headNumber)
		)
		for rawdb.ReadCanonicalHash(hc.chainDb, headNumber) != headHash {
			rawdb.WriteCanonicalHash(markerBatch, headHash, headNumber)
			if headNumber == 0 {
				break // unreachable: the genesis assignment is always in place
			}
			// The walk reads one header per step and links through its parent. A
			// gap in the ancestry (an interrupted sweep or rewind) is this node's
			// condition and leaves nothing to link through, so it must not become
			// a nil dereference.
			if headHeader == nil {
				return NonStatTy, localConditionf("no header for ancestor #%d (%v) of header #%d (%v)", headNumber, headHash, number, hash)
			}
			headHash = headHeader.ParentHash
			headNumber = headHeader.Number.Uint64() - 1
			headHeader = hc.GetHeader(headHash, headNumber)
		}
		// Extend the canonical chain with the new header
		rawdb.WriteCanonicalHash(markerBatch, hash, number)
		rawdb.WriteHeadHeaderHash(markerBatch, hash)
	}
	// Irrelevant of the canonical status, write the td and header to the database
	//
	// Note all the components of header(td, hash->number index and header) should
	// be written atomically.
	headerBatch := hc.chainDb.NewBatch()
	rawdb.WriteTd(headerBatch, hash, number, externTd)
	rawdb.WriteHeader(headerBatch, header)
	if err := headerBatch.Write(); err != nil {
		log.Crit("Failed to write header into disk", "err", err)
	}
	if canonical {
		if err := markerBatch.Write(); err != nil {
			log.Crit("Failed to write header markers into disk", "err", err)
		}
		// Last step update all in-memory head header markers
		hc.currentHeaderHash = hash
		hc.currentHeader.Store(types.CopyHeader(header))
		headHeaderGauge.Update(header.Number.Int64())

		status = CanonStatTy
	} else {
		status = SideStatTy
	}
	hc.tdCache.Add(hash, externTd)
	hc.headerCache.Add(hash, header)
	hc.numberCache.Add(hash, number)
	return
}

// WhCallback is a callback function for inserting individual headers.
// A callback is used for two reasons: first, in a LightChain, status should be
// processed and light chain events sent, while in a BlockChain this is not
// necessary since chain events are sent after inserting blocks. Second, the
// header writes should be protected by the parent chain mutex individually.
type WhCallback func(*types.Header) error

// setSweptBound points header imports at the canonical assignments the startup
// sweep dropped. A zero bound clears the restore state.
func (hc *HeaderChain) setSweptBound(bound uint64) {
	hc.sweptTo = bound
}

// clearSweptBound drops the restore state once the head has passed every
// assignment the startup sweep removed.
func (hc *HeaderChain) clearSweptBound() {
	hc.sweptTo = 0
}

func (hc *HeaderChain) ValidateHeaderChain(chain []*types.Header, checkFreq int) (int, error) {
	// Do a sanity check that the provided chain is actually ordered and linked
	for i := 1; i < len(chain); i++ {
		if chain[i].Number.Uint64() != chain[i-1].Number.Uint64()+1 || chain[i].ParentHash != chain[i-1].Hash() {
			// Chain broke ancestry, log a messge (programming error) and skip insertion
			log.Error("Non contiguous header insert", "number", chain[i].Number, "hash", chain[i].Hash(),
				"parent", chain[i].ParentHash, "prevnumber", chain[i-1].Number, "prevhash", chain[i-1].Hash())

			return 0, fmt.Errorf("non contiguous insert: item %d is #%d [%x..], item %d is #%d [%x..] (parent [%x..])", i-1, chain[i-1].Number,
				chain[i-1].Hash().Bytes()[:4], i, chain[i].Number, chain[i].Hash().Bytes()[:4], chain[i].ParentHash[:4])
		}
	}

	// Generate the list of seal verification requests, and start the parallel verifier
	seals := make([]bool, len(chain))
	if checkFreq != 0 {
		// In case of checkFreq == 0 all seals are left false.
		for i := 0; i < len(seals)/checkFreq; i++ {
			index := i*checkFreq + hc.rand.Intn(checkFreq)
			if index >= len(seals) {
				index = len(seals) - 1
			}
			seals[index] = true
		}
		// Last should always be verified to avoid junk
		seals[len(seals)-1] = true
	}

	verifier := consensus.ChainReader(hc)
	if _, ok := hc.engine.(*XDPoS.XDPoS); ok {
		verifier = XDPoS.NewVerifyHeadersChainReader(hc, chain, nil)
	}
	abort, results := hc.engine.VerifyHeaders(verifier, chain, seals)
	defer close(abort)

	// Iterate over the headers and ensure they all check out
	for i, header := range chain {
		// If the chain is terminating, stop processing blocks
		if hc.procInterrupt() {
			log.Debug("Premature abort during headers verification")
			return 0, errors.New("aborted")
		}
		// If the header is a banned one, straight out abort
		if BadHashes[header.Hash()] {
			return i, ErrDenylistedHash
		}
		if hc.isRejectedEpochSwitch(header) {
			return i, fmt.Errorf("%w: epoch switch %d rejected by an earlier fast sync", ErrDenylistedHash, header.Number)
		}
		// Otherwise wait for headers checks and ensure they pass
		if err := <-results; err != nil {
			return i, err
		}
	}

	return 0, nil
}

// InsertHeaderChain attempts to insert the given header chain in to the local
// chain, possibly creating a reorg. If an error is returned, it will return the
// index number of the failing header as well an error describing what went wrong.
//
// The verify parameter can be used to fine tune whether nonce verification
// should be done or not. The reason behind the optional check is because some
// of the header retrieval mechanisms already need to verfy nonces, as well as
// because nonces can be verified sparsely, not needing to check each.
func (hc *HeaderChain) InsertHeaderChain(chain []*types.Header, writeHeader WhCallback, start time.Time) (int, error) {
	// Collect some import statistics to report on
	stats := struct{ processed, ignored int }{}
	// A known header above the current head is not fully known: its canonical
	// assignment may have been dropped by the startup sweep, and the skip in the
	// loop below never runs WriteHeader's ancestor walk-back. The restore point
	// has to be chosen before the loop: a header the loop stores is above the
	// head as well, and writing it a second time would only repeat its
	// fork-choice draw. Only heights the sweep dropped can be missing, and the
	// sweep records every dropped assignment at its height: a known header is
	// restored only when the record names it, so a known side header above the
	// rewound head, which may beat it in total difficulty although it lost the
	// fork-choice before the rewind, is left alone.
	var (
		restore      *types.Header
		restoreIndex int
	)
	if hc.sweptTo != 0 {
		head := hc.CurrentHeader()
		for i := len(chain) - 1; i >= 0; i-- {
			number := chain[i].Number.Uint64()
			if number <= head.Number.Uint64() {
				break
			}
			if number > hc.sweptTo || !hc.HasHeader(chain[i].Hash(), number) {
				continue
			}
			dropped, ok, err := rawdb.ReadSweptCanonicalHash(hc.chainDb, number)
			if err != nil {
				return i, localConditionf("failed to read the canonical assignment dropped at #%d: %v", number, err)
			}
			if !ok || dropped != chain[i].Hash() {
				continue
			}
			restore, restoreIndex = chain[i], i
			break
		}
	}
	// All headers passed verification, import them into the database
	for i, header := range chain {
		// Short circuit insertion if shutting down
		if hc.procInterrupt() {
			log.Debug("Premature abort during headers import")
			return i, errors.New("aborted")
		}
		// If the header's already known, skip it, otherwise store
		if hc.HasHeader(header.Hash(), header.Number.Uint64()) {
			stats.ignored++
			continue
		}
		if err := writeHeader(header); err != nil {
			return i, err
		}
		stats.processed++
	}
	// Write the highest known header the sweep dropped back so the range below
	// it is restored and the head advances over it. The record proves the header
	// was the canonical assignment the sweep dropped, and its total difficulty
	// exceeds the rewound head's; the ancestor walk-back of WriteHeader writes
	// the rest of the dropped range.
	if restore != nil {
		head := hc.CurrentHeader()
		if restore.Number.Uint64() > head.Number.Uint64() {
			// WriteHeader compares the restored header's total difficulty against the
			// current head's and links through the parent, so both records have to be
			// readable. A missing one is this node's condition, not a verdict on the
			// peer that replayed a header this node already holds, so it is reported as
			// one instead of being left to the nil dereference or ErrUnknownAncestor.
			if hc.GetTd(hc.currentHeaderHash, head.Number.Uint64()) == nil {
				return restoreIndex, localConditionf("no total difficulty for the current head header #%d (%v)", head.Number, hc.currentHeaderHash)
			}
			if hc.GetTd(restore.ParentHash, restore.Number.Uint64()-1) == nil {
				return restoreIndex, localConditionf("no total difficulty for the parent of the known header #%d (%v)", restore.Number, restore.ParentHash)
			}
			if err := writeHeader(restore); err != nil {
				return restoreIndex, err
			}
			log.Debug("Restored canonical headers above the head", "number", restore.Number, "hash", restore.Hash())
			// The ancestor walk-back rewrote every assignment below the restored
			// header, so their records are spent and the next restart should not
			// walk them again.
			if err := rawdb.PruneSweptCanonicalHashes(hc.chainDb, hc.CurrentHeader().Number.Uint64()); err != nil {
				log.Warn("Failed to prune the spent swept canonical records", "err", err)
			}
		}
	}
	// Once the header head has passed every assignment the startup sweep
	// removed, the restore point is spent: drop the records and the bound so a
	// later restart does not search for it again.
	if hc.sweptTo != 0 && hc.CurrentHeader().Number.Uint64() >= hc.sweptTo {
		if err := rawdb.DeleteSweptCanonicalHashes(hc.chainDb); err != nil {
			log.Warn("Failed to clear the swept canonical records", "err", err)
		} else {
			hc.clearSweptBound()
		}
	}
	// Report some public statistics so the user has a clue what's going on
	last := chain[len(chain)-1]
	context := []interface{}{
		"count", stats.processed, "elapsed", common.PrettyDuration(time.Since(start)),
		"number", last.Number, "hash", last.Hash(),
	}
	if timestamp := time.Unix(int64(last.Time), 0); time.Since(timestamp) > time.Minute {
		context = append(context, []interface{}{"age", common.PrettyAge(timestamp)}...)
	}
	if stats.ignored > 0 {
		context = append(context, []interface{}{"ignored", stats.ignored}...)
	}
	log.Info("Imported new block headers", context...)

	return 0, nil
}

// RejectEpochSwitch records header, an epoch switch the full check rejected during fast sync.
// ValidateHeaderChain refuses it from then on, until SetHead rewinds below it or the config
// moves TIPValidatorOrder above it. The record is kept in memory first, so this process
// refuses the header even when the returned error says the database did not store it; only a
// stored record outlives a restart.
func (hc *HeaderChain) RejectEpochSwitch(header *types.Header) error {
	number, hash := header.Number.Uint64(), header.Hash()
	// Held across the write: a rewind in between would find nothing to delete on disk and drop
	// the hash from memory, which leaves a stored record that no later rewind clears.
	hc.rejectedLock.Lock()
	defer hc.rejectedLock.Unlock()
	hc.rejectedEpochSwitches[hash] = number
	return rawdb.WriteRejectedEpochSwitch(hc.chainDb, number, hash)
}

func (hc *HeaderChain) isRejectedEpochSwitch(header *types.Header) bool {
	if !hc.config.IsTIPValidatorOrder(header.Number) {
		return false
	}
	hc.rejectedLock.RLock()
	defer hc.rejectedLock.RUnlock()
	_, ok := hc.rejectedEpochSwitches[header.Hash()]
	return ok
}

func (hc *HeaderChain) forgetRejectedEpochSwitchesAbove(head uint64) {
	hc.rejectedLock.Lock()
	defer hc.rejectedLock.Unlock()
	for hash, number := range hc.rejectedEpochSwitches {
		if number > head {
			rawdb.DeleteRejectedEpochSwitch(hc.chainDb, number, hash)
			delete(hc.rejectedEpochSwitches, hash)
		}
	}
}

// RejectedEpochSwitchAncestor returns an epoch switch RejectEpochSwitch recorded that header
// is or descends from, or nil if there is none.
func (hc *HeaderChain) RejectedEpochSwitchAncestor(header *types.Header) *types.Header {
	hc.rejectedLock.RLock()
	rejected := make(map[common.Hash]uint64, len(hc.rejectedEpochSwitches))
	for hash, number := range hc.rejectedEpochSwitches {
		rejected[hash] = number
	}
	hc.rejectedLock.RUnlock()

	number := header.Number.Uint64()
	for hash, rejectedNumber := range rejected {
		if rejectedNumber > number || !hc.config.IsTIPValidatorOrder(new(big.Int).SetUint64(rejectedNumber)) {
			continue
		}
		maxNonCanonical := number - rejectedNumber
		if ancestor, _ := hc.GetAncestor(header.Hash(), number, number-rejectedNumber, &maxNonCanonical); ancestor == hash {
			return hc.GetHeader(hash, rejectedNumber)
		}
	}
	return nil
}

// GetAncestor retrieves the Nth ancestor of a given block. It assumes that
// either the given block or a close ancestor of it is canonical.
//
// maxNonCanonical is a budget rather than a plain argument, and it must be
// non-nil: it goes in as the number of headers the lookup may inspect one by
// one on its way back to the canonical chain, and comes out as the part of it
// that was left unused, so a caller can carry the remainder across several
// queries. A canonical block is answered from the canonical hash index without
// walking and without spending any of the budget; the ancestor == 1 shortcut
// reads the origin header itself instead, still without spending any of the
// budget. Only headers off the canonical chain cost one unit each.
//
// The zero value is returned for an ancestor beyond genesis (ancestor > number),
// for an exhausted budget and, whenever answering needs to read the database,
// for a hash it does not know. ancestor == number asks for genesis itself and
// answers with its hash; ancestor == 0 hands its arguments back untouched
// without reading anything, so it does not check that the block exists.
//
// Note: ancestor == 0 returns the same block, 1 returns its parent and so on.
func (hc *HeaderChain) GetAncestor(hash common.Hash, number, ancestor uint64, maxNonCanonical *uint64) (common.Hash, uint64) {
	if ancestor > number {
		return common.Hash{}, 0
	}
	if ancestor == 1 {
		// In this case it is cheaper to just read the header.
		if header := hc.GetHeader(hash, number); header != nil {
			return header.ParentHash, number - 1
		}
		return common.Hash{}, 0
	}
	for ancestor != 0 {
		if hc.GetCanonicalHash(number) == hash {
			// Read the ancestor before re-checking the origin: a reorganisation
			// that rewrites the origin's own mapping between the two reads
			// fails the re-check, and the walk below takes over instead of
			// returning a hash that is not an ancestor of it. A reorganisation
			// publishes its canonical mappings from low to high, so this check
			// does not cover the window in which a lower mapping has already
			// been replaced while the origin's has not: go-ethereum publishes
			// the same way and is exposed to it the same way, and this function
			// does not fix it. The interleaving is concurrent by nature and no
			// test can pin it, so the two reads have to stay two.
			ancestorHash := hc.GetCanonicalHash(number - ancestor)
			if hc.GetCanonicalHash(number) == hash {
				number -= ancestor
				return ancestorHash, number
			}
		}
		if *maxNonCanonical == 0 {
			return common.Hash{}, 0
		}
		*maxNonCanonical--
		ancestor--
		header := hc.GetHeader(hash, number)
		if header == nil {
			return common.Hash{}, 0
		}
		hash = header.ParentHash
		number--
	}
	return hash, number
}

// GetTd retrieves a block's total difficulty in the canonical chain from the
// database by hash and number, caching it if found.
func (hc *HeaderChain) GetTd(hash common.Hash, number uint64) *big.Int {
	// Short circuit if the td's already in the cache, retrieve otherwise
	if cached, ok := hc.tdCache.Get(hash); ok {
		return cached
	}
	td := rawdb.ReadTd(hc.chainDb, hash, number)
	if td == nil {
		return nil
	}
	// Cache the found body for next time and return
	hc.tdCache.Add(hash, td)
	return td
}

// GetTdByHash retrieves a block's total difficulty in the canonical chain from the
// database by hash, caching it if found.
func (hc *HeaderChain) GetTdByHash(hash common.Hash) *big.Int {
	number := hc.GetBlockNumber(hash)
	if number == nil {
		return nil
	}
	return hc.GetTd(hash, *number)
}

// GetHeader retrieves a block header from the database by hash and number,
// caching it if found.
func (hc *HeaderChain) GetHeader(hash common.Hash, number uint64) *types.Header {
	// Short circuit if the header's already in the cache, retrieve otherwise
	if header, ok := hc.headerCache.Get(hash); ok {
		return header
	}
	header := rawdb.ReadHeader(hc.chainDb, hash, number)
	if header == nil {
		return nil
	}
	// Cache the found header for next time and return
	hc.headerCache.Add(hash, header)
	return header
}

// GetHeaderByHash retrieves a block header from the database by hash, caching it if
// found.
func (hc *HeaderChain) GetHeaderByHash(hash common.Hash) *types.Header {
	number := hc.GetBlockNumber(hash)
	if number == nil {
		return nil
	}
	return hc.GetHeader(hash, *number)
}

// HasHeader checks if a block header is present in the database or not.
// In theory, if header is present in the database, all relative components
// like td and hash->number should be present too.
func (hc *HeaderChain) HasHeader(hash common.Hash, number uint64) bool {
	if hc.numberCache.Contains(hash) || hc.headerCache.Contains(hash) {
		return true
	}
	return rawdb.HasHeader(hc.chainDb, hash, number)
}

// GetHeaderByNumber retrieves a block header from the database by number,
// caching it (associated with its hash) if found.
func (hc *HeaderChain) GetHeaderByNumber(number uint64) *types.Header {
	hash := rawdb.ReadCanonicalHash(hc.chainDb, number)
	if hash == (common.Hash{}) {
		return nil
	}
	return hc.GetHeader(hash, number)
}

func (hc *HeaderChain) GetCanonicalHash(number uint64) common.Hash {
	return rawdb.ReadCanonicalHash(hc.chainDb, number)
}

// CurrentHeader retrieves the current head header of the canonical chain. The
// header is retrieved from the HeaderChain's internal cache.
func (hc *HeaderChain) CurrentHeader() *types.Header {
	return hc.currentHeader.Load().(*types.Header)
}

// SetCurrentHeader sets the in-memory head header marker of the canonical chan
// as the given header.
func (hc *HeaderChain) SetCurrentHeader(head *types.Header) {
	hc.currentHeader.Store(head)
	hc.currentHeaderHash = head.Hash()
	headHeaderGauge.Update(head.Number.Int64())
}

type (
	// UpdateHeadBlocksCallback is a callback function that is called by SetHead
	// before head header is updated.
	UpdateHeadBlocksCallback func(ethdb.KeyValueWriter, *types.Header)

	// DeleteBlockContentCallback is a callback function that is called by SetHead
	// before each header is deleted.
	DeleteBlockContentCallback func(ethdb.KeyValueWriter, common.Hash, uint64)
)

// SetHead rewinds the local chain to a new head. In the case of headers, everything
// above the new head will be deleted and the new one set. In the case of blocks
// though, the head may be further rewound if block bodies are missing (non-archive
// nodes after a fast sync).
func (hc *HeaderChain) SetHead(head uint64, updateFn UpdateHeadBlocksCallback, delFn DeleteBlockContentCallback) {
	var (
		parentHash common.Hash
		batch      = hc.chainDb.NewBatch()
		reached    = head // below head once a missing parent sends the rewind back to genesis

		start    = time.Now()
		reported = time.Now()
		deleted  uint64
		total    uint64

		// lastDeleted is the deleted counter as of the previous progress line,
		// used to derive the rate over the reporting interval.
		lastDeleted uint64
	)
	if current := hc.CurrentHeader(); current != nil && current.Number.Uint64() > head {
		total = current.Number.Uint64() - head
	}
	for hdr := hc.CurrentHeader(); hdr != nil && hdr.Number.Uint64() > head; hdr = hc.CurrentHeader() {
		num := hdr.Number.Uint64()

		// Rewind block chain to new head.
		parent := hc.GetHeader(hdr.ParentHash, num-1)
		if parent == nil {
			parent = hc.genesisHeader
			reached = parent.Number.Uint64()
		}
		parentHash = hdr.ParentHash
		// Notably, since geth has the possibility for setting the head to a low
		// height which is even lower than ancient head.
		// In order to ensure that the head is always no higher than the data in
		// the database(ancient store or active store), we need to update head
		// first then remove the relative data from the database.
		//
		// Update head first(head fast block, head full block) before deleting the data.
		markerBatch := hc.chainDb.NewBatch()
		if updateFn != nil {
			updateFn(markerBatch, parent)
		}
		// Update head header then.
		rawdb.WriteHeadHeaderHash(markerBatch, parentHash)
		if err := markerBatch.Write(); err != nil {
			log.Crit("Failed to update chain markers", "error", err)
		}
		hc.currentHeader.Store(parent)
		hc.currentHeaderHash = parentHash
		headHeaderGauge.Update(parent.Number.Int64())

		// Remove all block data at this height (canonical block plus any side
		// forks) so nothing dangling is left behind on the rewound segment.
		hashes := rawdb.ReadAllHashes(hc.chainDb, num)
		if len(hashes) == 0 {
			// As a fallback, use the rewound header hash directly.
			hashes = append(hashes, hdr.Hash())
		}
		for _, hash := range hashes {
			if delFn != nil {
				delFn(batch, hash, num)
			}
			rawdb.DeleteHeader(batch, hash, num)
			rawdb.DeleteTd(batch, hash, num)
		}
		rawdb.DeleteCanonicalHash(batch, num)

		// Report progress when the height being deleted is a multiple of
		// rewindSampleInterval, as well as on a time bound, so a long rewind
		// never goes silent for long stretches. num is the absolute height, so
		// samples land on round heights rather than one every 10,000 blocks
		// counted from the start of the rewind; deleted only feeds the log
		// fields below. The two triggers are independent: a round height is
		// reported whenever it is reached, however close to the preceding
		// line it falls. The one distortion this admits is a rewind that
		// starts on a multiple of rewindSampleInterval, where the first
		// iteration reports a single block over a few microseconds and so
		// prints a meaningless blk/s and eta; that costs one line at the very
		// start of such a rewind.
		deleted++
		sinceReport := time.Since(reported)
		if num%rewindSampleInterval == 0 || sinceReport >= rewindReportInterval {
			elapsed := time.Since(start)
			// remaining is the number of loop iterations still to come, i.e. the
			// heights strictly between num and head. num-head would count the
			// block just deleted as well, so derive it from total/deleted to stay
			// consistent with percent and eta.
			percent, remaining, eta := float64(0), uint64(0), time.Duration(0)
			if total > 0 {
				// Left unrounded; the log line rounds it to two decimals.
				percent = float64(deleted) * 100 / float64(total)
			}
			if deleted > 0 && total > deleted {
				remaining = total - deleted
				eta = time.Duration(float64(elapsed) * float64(remaining) / float64(deleted))
			}
			// Two rates, both as whole blocks/s: since the rewind started, and
			// since the previous line. eta above is derived from the same average
			// counter before truncation, so it is not exactly remaining/blk/s(avg);
			// blk/s(now) is the one that shows IO contention.
			var avgRate, curRate int64
			if elapsed > 0 {
				avgRate = int64(float64(deleted) / elapsed.Seconds())
			}
			if sinceReport > 0 {
				curRate = int64(float64(deleted-lastDeleted) / sinceReport.Seconds())
			}
			// percent is passed as a formatted string rather than as a float64
			// because the terminal handler renders every float64 field with three
			// decimals; %.2f is what rounds it to the two decimals reported here.
			// elapsed is rounded to whole seconds so that it reads like eta.
			log.Info("Rewinding chain", "target", head, "number", num, "deleted", deleted,
				"remaining", remaining, "percent", fmt.Sprintf("%.2f", percent),
				"elapsed", common.PrettyDuration(elapsed.Round(time.Second)),
				"eta", common.PrettyDuration(eta.Round(time.Second)),
				"blk/s(avg)", avgRate, "blk/s(now)", curRate)
			reported = time.Now()
			lastDeleted = deleted
		}

		// Flush the batch once it grows past the ideal size to bound memory
		// during very large rewinds (e.g. rolling back tens of thousands of
		// heights). Note: upstream geth's setHead keeps a single batch for the
		// whole rewind segment; this periodic flush is an intentional local
		// enhancement. It is safe because the head marker is already lowered to
		// `parent` before any data at `num` is deleted, so head never points
		// above still-present data, and the post-loop flush commits the rest.
		if batch.ValueSize() >= ethdb.IdealBatchSize {
			if err := batch.Write(); err != nil {
				log.Crit("Failed to rewind block", "error", err)
			}
			batch.Reset()
		}
	}

	// Flush the rewind deletions before scanning for dangling data. Otherwise
	// the dangling sweep would still observe the just-rewound segment
	// (head+1..old head) that is only marked for deletion in the batch but not
	// yet committed, causing duplicate deletes and redundant delFn calls (and
	// extra ancient-truncation work) over the same heights during large rewinds.
	if err := batch.Write(); err != nil {
		log.Crit("Failed to rewind block", "error", err)
	}
	deleteElapsed := time.Since(start)
	// Only report a delete stage that deleted something. A target at or above
	// the current header head deletes nothing, and a "Rewound chain" line
	// reading deleted=0 reads like a rewind happened rather than like a no-op;
	// the sweep boundaries and the overall completion line below still report
	// the operation.
	if deleted > 0 {
		var avgRate int64
		if deleteElapsed > 0 {
			avgRate = int64(float64(deleted) / deleteElapsed.Seconds())
		}
		log.Info("Rewound chain", "target", head,
			"deleted", deleted, "elapsed", common.PrettyDuration(deleteElapsed.Round(time.Second)), "blk/s(avg)", avgRate)
	}
	// Wipe any dangling/orphaned data left ABOVE the new head. An aborted sync
	// can leave non-contiguous side-fork blocks (with their canonical markers
	// and, in archive mode, their state) at heights well above the head. If
	// left in place, the downloader's ancestor search can latch onto them via
	// HasBlock and skip re-syncing the intermediate range, jumping straight to
	// a stale/bad block. The sweep iterates the header keyspace directly so gaps
	// between orphaned segments are handled correctly, streaming deletions into
	// batches that are flushed at ethdb.IdealBatchSize to bound memory.
	sweepStart := time.Now()
	// Named apart from the periodic "Cleaning dangling data" line that
	// rawdb.DeleteDanglingHashes emits while it walks: the two carry different
	// field sets, and sharing a message name mixes them under a grep or a
	// per-message aggregation. The delete stage above is split the same way
	// ("Rewinding chain" while it runs, "Rewound chain" once it is done).
	log.Info("Sweeping dangling data", "target", head)
	if err := rawdb.DeleteDanglingHashes(hc.chainDb, head, delFn); err != nil {
		log.Crit("Failed to rewind block", "error", err)
	}
	log.Info("Cleaned dangling data", "target", head, "elapsed", common.PrettyDuration(time.Since(sweepStart).Round(time.Second)))
	// Clean up bad block records for blocks above the new head. Bad blocks at or
	// below the new head are kept for debugging and operator review.
	rawdb.DeleteBadBlocksAbove(hc.chainDb, head)
	hc.forgetRejectedEpochSwitchesAbove(reached)
	// Clear out any stale content from the caches
	hc.headerCache.Purge()
	hc.tdCache.Purge()
	hc.numberCache.Purge()
}

// SetGenesis sets a new genesis block header for the chain
func (hc *HeaderChain) SetGenesis(head *types.Header) {
	hc.genesisHeader = head
}

// Config retrieves the header chain's chain configuration.
func (hc *HeaderChain) Config() *params.ChainConfig { return hc.config }

// Engine retrieves the header chain's consensus engine.
func (hc *HeaderChain) Engine() consensus.Engine { return hc.engine }

// GetBlock implements consensus.ChainReader, and returns nil for every input as
// a header chain does not have blocks available for retrieval. The chain
// deliberately does not implement consensus.BlockStorer either, so the
// proposed-block judgment fails as SkipUnjudgeable rather than "not stored".
func (hc *HeaderChain) GetBlock(hash common.Hash, number uint64) *types.Block {
	return nil
}
