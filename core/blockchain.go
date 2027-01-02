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

// Package core implements the Ethereum consensus protocol.
package core

import (
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/XinFinOrg/XDPoSChain/XDCx/tradingstate"
	"github.com/XinFinOrg/XDPoSChain/XDCxlending/lendingstate"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/common/mclock"
	"github.com/XinFinOrg/XDPoSChain/common/prque"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/engines/engine_v2"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/internal/syncx"
	internalversion "github.com/XinFinOrg/XDPoSChain/internal/version"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/metrics"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
	"github.com/XinFinOrg/XDPoSChain/trie"
)

var (
	headBlockGauge     = metrics.NewRegisteredGauge("chain/head/block", nil)
	headHeaderGauge    = metrics.NewRegisteredGauge("chain/head/header", nil)
	headFastBlockGauge = metrics.NewRegisteredGauge("chain/head/receipt", nil)

	chainInfoGauge = metrics.NewRegisteredGaugeInfo("chain/info", nil)

	accountReadTimer   = metrics.NewRegisteredResettingTimer("chain/account/reads", nil)
	accountHashTimer   = metrics.NewRegisteredResettingTimer("chain/account/hashes", nil)
	accountUpdateTimer = metrics.NewRegisteredResettingTimer("chain/account/updates", nil)
	accountCommitTimer = metrics.NewRegisteredResettingTimer("chain/account/commits", nil)

	storageReadTimer   = metrics.NewRegisteredResettingTimer("chain/storage/reads", nil)
	storageHashTimer   = metrics.NewRegisteredResettingTimer("chain/storage/hashes", nil)
	storageUpdateTimer = metrics.NewRegisteredResettingTimer("chain/storage/updates", nil)
	storageCommitTimer = metrics.NewRegisteredResettingTimer("chain/storage/commits", nil)

	triedbCommitTimer = metrics.NewRegisteredTimer("chain/triedb/commits", nil)

	blockInsertTimer     = metrics.NewRegisteredResettingTimer("chain/inserts", nil)
	blockValidationTimer = metrics.NewRegisteredResettingTimer("chain/validation", nil)
	blockExecutionTimer  = metrics.NewRegisteredResettingTimer("chain/execution", nil)
	blockWriteTimer      = metrics.NewRegisteredResettingTimer("chain/write", nil)

	blockReorgMeter     = metrics.NewRegisteredMeter("chain/reorg/executes", nil)
	blockReorgAddMeter  = metrics.NewRegisteredMeter("chain/reorg/add", nil)
	blockReorgDropMeter = metrics.NewRegisteredMeter("chain/reorg/drop", nil)

	// Reorgs that put the XDPoS committed block on the canonical chain.
	blockReorgCommittedMeter = metrics.NewRegisteredMeter("chain/reorg/committed", nil)

	// Blocks a futureBlocksLoop pass took out of the queue for good: the queue is the only
	// place a parked block lives, so this counts the blocks that have to be delivered again.
	blockFutureEvictMeter = metrics.NewRegisteredMeter("chain/futureblocks/evictions", nil)

	blockPrefetchExecuteTimer   = metrics.NewRegisteredTimer("chain/prefetch/executes", nil)
	blockPrefetchInterruptMeter = metrics.NewRegisteredMeter("chain/prefetch/interrupts", nil)

	// Known blocks above the head that were not adopted because they do not beat it: the
	// batch reports success without importing anything, so this is the only count of it (see
	// writeKnownBlock and the prefix adoption of insertSideChain).
	blockKnownNotAdoptedMeter = metrics.NewRegisteredMeter("chain/knownblocks/notadopted", nil)

	// ErrInsertionInterrupted is returned when the chain is terminating or an import was cut
	// short by InterruptInsert. Local - see IsLocalInsertError.
	ErrInsertionInterrupted = errors.New("insertion is interrupted")

	// ErrChainStopped is returned once the chain has been stopped. chainmu is a ClosableMutex,
	// so TryLock waits for another insertion and reports the stopped chain only after Stop
	// closed it. Local - see IsLocalInsertError.
	ErrChainStopped = errors.New("blockchain is stopped")

	// ErrLocalInsertCondition keeps the local conditions with no sentinel of their own and that
	// a retry cannot repair: a receipt batch the database refused to write, a state or trie
	// commit this node refused, a parent state it can no longer open, a stored block whose total
	// difficulty it no longer holds. Local - see IsLocalInsertError.
	ErrLocalInsertCondition = errors.New("local insert condition")

	// ErrLocalInsertAheadOfClock is the local condition that heals on its own: the block is
	// dated further ahead of the clock than the future queue may hold, so the queueing fails
	// rather than the block, and a retry once the clock catches up succeeds. Retryable, unlike
	// ErrLocalInsertCondition, so a parked block that failed for this stays parked instead of
	// being evicted on the first tick. insertSideChain wraps consensus.ErrFutureBlock in it.
	ErrLocalInsertAheadOfClock = errors.New("local insert condition: block ahead of this node's clock")

	// ErrLocalInsertRefused is the local condition that cannot heal: this node refused a reorg
	// while adopting a stored block, and refuses it again each time, since the head does not
	// move and the block keeps winning fork choice. Kept apart from ErrLocalInsertCondition
	// because a refusal is a verdict this node reached, not a record it is missing.
	ErrLocalInsertRefused = errors.New("local insert refused")

	// errInvalidOldChain and errInvalidNewChain are raised by reorg when it reads a record of
	// the chain - a block, or a header it just wrote a marker for - and does not find it: the
	// chain disagreeing with itself, not the blocks. Local and not retryable, since the same
	// read sees the same records.
	errInvalidOldChain = errors.New("invalid old chain")
	errInvalidNewChain = errors.New("invalid new chain")

	// errCommittedReorg is raised by reorg when the chain it would produce does not carry the
	// XDPoS committed block at its height. It is a verdict this node reached on its own commit,
	// not on the blocks, so every adoption path hands it out wrapped in ErrLocalInsertRefused.
	errCommittedReorg = errors.New("stop reorg, blockchain is under forking attack")

	// errBlockStoredDuringTracing reports that a committed single-block insertion found the
	// block executed and on disk after it had acquired traceMu, i.e. a concurrent import
	// stored it between the look at the top of insertBlock and the tracer lifecycle. The
	// stored copy has already run its own lifecycle, so insertBlock adopts it instead of
	// running a second one. Not an import failure in itself.
	errBlockStoredDuringTracing = errors.New("block stored by a concurrent import during tracing")

	// ErrResetRequired reports a head marker that names no stored block. Only
	// the chain opener may reset it, outside chainmu: Reset re-enters SetHead.
	ErrResetRequired = errors.New("head marker unusable, reset required")

	// errSideChainBelowFinality is reported for a side block at or below the XDPoS v2
	// committed block: reorg refuses to cross that block, so the side block can never become
	// canonical and storing it would only consume disk.
	errSideChainBelowFinality = errors.New("side block at or below the committed block")

	// CheckpointCh carries the "an epoch switch block reached the head" signal to the staking
	// loop in cmd/XDC. Every sender goes through SignalCheckpoint, which never waits: the
	// buffer absorbs one pending signal, and a second arriving before it drains is dropped,
	// because the pending one re-reads the head when it is handled and nothing is lost.
	//
	// Sending directly would block the caller, which none of these senders can afford: the
	// import paths and reorg run with the chain mutex held.
	CheckpointCh = make(chan int, 1)
)

const (
	bodyCacheLimit      = 256
	blockCacheLimit     = 256
	receiptsCacheLimit  = 32
	maxFutureBlocks     = 256
	maxTimeFutureBlocks = 30
	TriesInMemory       = 1024

	// prunedAncestorsImportChunk is how many blocks reimportPrunedAncestors hands to
	// insertChain at a time.
	prunedAncestorsImportChunk = 2048
	// downloadingBlockLimit must hold every batch insertChain can have marked at the same
	// time: the one it is handed, and the one reimport chunk it imports for that batch
	// without releasing the chain mutex. Two chunks cover the downloader, which hands over
	// at most maxResultsProcess (2048, eth/downloader). A batch larger than that loses the
	// marks of its earliest blocks once it also triggers a rebuild - the admin and CLI
	// importers both hand over 2500 (importBatchSize in cmd/utils, a literal in
	// eth/api_admin) - which costs an execution but never a second write: the fetcher's
	// write needs the chain mutex the batch holds.
	// TestInsertBlockSkipsABlockWhileTheReimportChunkRuns pins the two-chunk case.
	downloadingBlockLimit = 2 * prunedAncestorsImportChunk
	// committedAncestryCacheLimit covers the same two batches as downloadingBlockLimit, so each
	// block of a replayed batch finds its parent's answer still cached.
	committedAncestryCacheLimit = 2 * prunedAncestorsImportChunk

	// BlockChainVersion ensures that an incompatible database forces a resync from scratch.
	//
	// Changelog:
	//
	// - Version 4
	//   The following incompatible database changes were added:
	//   * the `BlockNumber`, `TxHash`, `TxIndex`, `BlockHash` and `Index` fields of log are deleted
	//   * the `Bloom` field of receipt is deleted
	//   * the `BlockIndex` and `TxIndex` fields of txlookup are deleted
	// - Version 5
	//  The following incompatible database changes were added:
	//    * the `TxHash`, `GasCost`, and `ContractAddress` fields are no longer stored for a receipt
	//    * the `TxHash`, `GasCost`, and `ContractAddress` fields are computed by looking up the
	//      receipts' corresponding block
	// - Version 6
	//  The following incompatible database changes were added:
	//    * Transaction lookup information stores the corresponding block number instead of block hash
	// - Version 7
	//  The following incompatible database changes were added:
	//    * New scheme for contract code in order to separate the codes and trie nodes
	BlockChainVersion uint64 = 7

	// Maximum length of chain to cache by block's number
	blocksHashCacheLimit = 900
)

// CacheConfig contains the configuration values for the trie database
// that's resident in a blockchain.
type CacheConfig struct {
	TrieCleanLimit    int           // Memory allowance (MB) to use for caching trie nodes in memory
	TrieCleanPrefetch bool          // Whether to enable heuristic state prefetching for followup blocks
	TrieDirtyLimit    int           // Memory limit (MB) at which to start flushing dirty trie nodes to disk
	TrieDirtyDisabled bool          // Whether to disable trie write caching and GC altogether (archive node)
	TrieTimeLimit     time.Duration // Time limit after which to flush the current in-memory trie to disk
	Preimages         bool          // Whether to store preimage of trie key to the disk
}

type ResultProcessBlock struct {
	logs         []*types.Log
	receipts     []*types.Receipt
	state        *state.StateDB
	tradingState *tradingstate.TradingStateDB
	lendingState *lendingstate.LendingStateDB
	proctime     time.Duration
	usedGas      uint64
}

// trieGcEntry is one entry of the trie garbage collector's queue: the state root to dereference
// once the head has passed its height, and the block whose execution left that root behind. The
// block hash travels with the root because the executed marker is keyed by it, and this entry is
// the last place the two are still known together. See writeBlockWithState.
type trieGcEntry struct {
	root common.Hash // State root to dereference
	hash common.Hash // Block whose execution wrote it
}

// BlockChain represents the canonical chain given a database with a genesis
// block. The Blockchain manages chain imports, reverts, chain reorganisations.
//
// Importing blocks in to the block chain happens according to the set of rules
// defined by the two stage Validator. Processing of blocks is done using the
// Processor which processes the included transaction. The validation of the state
// is done in the second part of the Validator. Failing results in aborting of
// the import.
//
// The BlockChain also helps in returning blocks from **any** chain included
// in the database as well as blocks that represents the canonical chain. It's
// important to note that GetBlock can return any block and does not need to be
// included in the canonical one where as GetBlockByNumber always represents the
// canonical chain.
type BlockChain struct {
	chainConfig *params.ChainConfig // Chain & network configuration
	cacheConfig *CacheConfig        // Cache configuration for pruning

	db         ethdb.Database                   // Low level persistent database to store final content in
	triegc     *prque.Prque[int64, trieGcEntry] // Priority queue mapping block numbers to tries to gc
	gcproc     time.Duration                    // Accumulates canonical block processing for trie dumping
	lastWrite  uint64                           // Last block when the state was flushed
	triedb     *trie.Database                   // The database handler for maintaining trie nodes.
	stateCache state.Database                   // State database to reuse between imports (contains state cache)

	hc            *HeaderChain
	rmLogsFeed    event.Feed
	chainFeed     event.Feed
	chainSideFeed event.Feed
	chainHeadFeed event.Feed
	logsFeed      event.Feed
	scope         event.SubscriptionScope
	genesisBlock  *types.Block

	// This mutex synchronizes chain write operations.
	// Readers don't need to take it, they can just read the database.
	chainmu *syncx.ClosableMutex

	currentBlock     atomic.Pointer[types.Header] // Current head of the chain
	currentSnapBlock atomic.Pointer[types.Header] // Current head of snap-sync

	bodyCache     *lru.Cache[common.Hash, *types.Body]         // Cache for the most recent block bodies
	bodyRLPCache  *lru.Cache[common.Hash, rlp.RawValue]        // Cache for the most recent block bodies in RLP encoded format
	receiptsCache *lru.Cache[common.Hash, types.Receipts]      // Cache for the most recent block receipts
	blockCache    *lru.Cache[common.Hash, *types.Block]        // Cache for the most recent entire blocks
	resultProcess *lru.Cache[common.Hash, *ResultProcessBlock] // Cache for processed blocks

	// txLookupLock blocks transaction lookups while a reorg rewrites the indexes they
	// read, so a lookup cannot observe the chain half way through the rewrite.
	txLookupLock sync.RWMutex

	// traceMu serializes the live-tracer lifecycles. The batch import holds chainmu
	// when processBlock takes traceMu, while the single-block insertion path traces
	// before it takes chainmu and releases traceMu first, so wherever both locks are
	// held the order is chainmu then traceMu. Without the serialization their
	// OnBlockStart/OnBlockEnd pairs would interleave on the shared hooks and mix the
	// state of two blocks; the order must not be reversed.
	traceMu sync.Mutex

	// traceGate admits the lifecycles that traceMu serializes and drains them when Stop
	// closes admission, before OnClose releases the tracer. A single-block insertion
	// traces before it joins bc.wg, so without the gate Stop could close the tracer
	// while that insertion is still delivering callbacks.
	traceGate tracerGate

	calculatingBlock *lru.Cache[common.Hash, *CalculatedBlock] // Cache for processing blocks
	downloadingBlock *lru.Cache[common.Hash, struct{}]         // Cache for downloading blocks (avoid duplication from fetcher)

	// testHookBeforeCalculationRetire lets a test hold the handoff open before the
	// calculation entry retires; nil in production.
	testHookBeforeCalculationRetire func()

	// future blocks are blocks added for later processing
	futureBlocks *lru.Cache[common.Hash, *types.Block]

	// procFutureMu serialises the passes of the future-block queue. A pass decides whether a
	// queued block is an orphan of its own evictions, and that set is per-pass state: two
	// overlapping passes would each read the other's eviction as a parent that was never
	// parked, and record the descendant of a valid block as a bad one.
	procFutureMu sync.Mutex

	wg            sync.WaitGroup
	quit          chan struct{} // shutdown signal, closed in Stop.
	stopping      atomic.Bool   // false if chain is running, true when stopped
	procInterrupt atomic.Bool   // interrupt signaler for block processing

	engine     consensus.Engine
	validator  Validator  // Block and state validator interface
	prefetcher Prefetcher // Block state prefetcher interface
	processor  Processor  // Block transaction processor interface
	vmConfig   vm.Config
	logger     *tracing.Hooks

	// Blocks hash array by block number
	// cache field for tracking finality purpose, can't use for tracking block vs block relationship
	blocksHashCache *lru.Cache[uint64, []common.Hash]

	committedAncestry *lru.Cache[committedAncestryKey, bool]
}

// The full chain must answer both halves of the proposed-block judgment; this
// check keeps the storage half from silently dropping off the type.
var _ interface {
	consensus.CanonicalChain
	consensus.BlockStorer
} = (*BlockChain)(nil)

// tracerGate admits live-tracer lifecycles and drains them before the tracer is closed.
// Admission has to be taken before waiting on traceMu, not after: a caller queued for the
// mutex has not fired a callback yet, but it is about to, and Stop must wait for it too.
// Once admission is closed no new lifecycle starts, so the hooks are never called after
// OnClose.
//
// Admission is keyed by block hash. The two import paths can race on the same block - the
// single-block path traces before it takes chainmu, while the batch path traces with chainmu
// held - and each has already passed its own known-block look when the other starts. The
// second caller is admitted untraced instead of firing a second lifecycle for one block;
// its execution still runs and the stored copy is adopted afterwards.
//
// The single-block path also has to cover the gap between the end of its lifecycle and the
// write: it releases traceMu when getResultBlockWithTracing returns, but only takes chainmu
// afterwards, so a batch that already holds chainmu can reach admission in that gap. The
// lifecycle is therefore entered with a claim that outlives it, and insertBlock releases the
// claim once the block is written or adopted.
type tracerGate struct {
	mu       sync.Mutex
	closed   bool
	active   int
	inflight map[common.Hash]struct{}      // lifecycles currently running, by block hash
	claimed  map[common.Hash]struct{}      // single-block imports whose write has not finished
	waits    map[common.Hash]chan struct{} // closed when the block stops being inflight or claimed
	idle     chan struct{}                 // closed by leave when closed and the last admitted lifecycle ends
}

// enter admits one batch lifecycle for block and reports whether it may run. A refused
// lifecycle must not touch the tracer. The refusal covers shutdown, another lifecycle
// already running for the same block, and a single-block import that traced the block but
// has not written it yet.
func (g *tracerGate) enter(block common.Hash) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	if _, ok := g.inflight[block]; ok {
		return false
	}
	if _, ok := g.claimed[block]; ok {
		return false
	}
	if g.inflight == nil {
		g.inflight = make(map[common.Hash]struct{})
	}
	g.inflight[block] = struct{}{}
	g.active++
	return true
}

// cancel stops calc unless it already owns the live-tracer lifecycle. A committed
// single-block insertion must not be canceled after it claimed the block: the import that
// canceled it may be refused tracing (the claim keeps it out), and then the stored block
// would have no lifecycle at all.
func (g *tracerGate) cancel(block common.Hash, calc *CalculatedBlock) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if calc.tracing.Load() {
		return
	}
	calc.stop.Store(true)
}

// enterClaimed admits the single-block lifecycle for block and claims the block until
// unclaim. It waits while another import owns the block instead of running untraced: a
// single-block import is the path that must trace the stored block when the import it waited
// for aborted. stored is called once the claim is taken, under the gate lock, and reports
// whether the block was already on disk before the claim; that copy was written by a traced
// import, so adopt is true and no lifecycle is needed. A block that appears after the claim
// was taken was written by an import this claim kept untraced, so the caller must trace it.
// canceled reports that the calculation was stopped before it could commit; the caller must
// not start a lifecycle.
func (g *tracerGate) enterClaimed(block common.Hash, calc *CalculatedBlock, stored func() bool) (admitted, adopt, canceled bool) {
	for {
		g.mu.Lock()
		if g.closed {
			g.mu.Unlock()
			return false, false, false
		}
		if calc.stop.Load() {
			g.mu.Unlock()
			return false, false, true
		}
		if _, ok := g.inflight[block]; ok {
			ch := g.waitLocked(block)
			g.mu.Unlock()
			<-ch
			continue
		}
		if _, ok := g.claimed[block]; ok {
			ch := g.waitLocked(block)
			g.mu.Unlock()
			<-ch
			continue
		}
		if g.inflight == nil {
			g.inflight = make(map[common.Hash]struct{})
		}
		if g.claimed == nil {
			g.claimed = make(map[common.Hash]struct{})
		}
		g.inflight[block] = struct{}{}
		g.claimed[block] = struct{}{}
		g.active++
		// Committed from here on: cancel skips a calculation with tracing set, and it is
		// set under the same mutex cancel takes.
		calc.tracing.Store(true)
		adopt = stored()
		g.mu.Unlock()
		return true, adopt, false
	}
}

// waitLocked returns the channel a waiter sleeps on for block, creating it if needed. The
// caller must hold g.mu.
func (g *tracerGate) waitLocked(block common.Hash) chan struct{} {
	if g.waits == nil {
		g.waits = make(map[common.Hash]chan struct{})
	}
	ch := g.waits[block]
	if ch == nil {
		ch = make(chan struct{})
		g.waits[block] = ch
	}
	return ch
}

// wakeLocked releases every waiter on block. The caller must hold g.mu.
func (g *tracerGate) wakeLocked(block common.Hash) {
	if ch := g.waits[block]; ch != nil {
		close(ch)
		delete(g.waits, block)
	}
}

// leave releases the lifecycle enter admitted for block. A claim taken by enterClaimed
// survives.
func (g *tracerGate) leave(block common.Hash) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.inflight, block)
	g.wakeLocked(block)
	g.active--
	if g.closed && g.active == 0 && g.idle != nil {
		close(g.idle)
		g.idle = nil
	}
}

// unclaim releases the claim enterClaimed took for block.
func (g *tracerGate) unclaim(block common.Hash) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.claimed, block)
	g.wakeLocked(block)
}

// closeAdmission stops admitting lifecycles and wakes every queued single-block import, so
// they observe the closure instead of waiting for a claim that may never be released. The
// lifecycles admitted before the call keep running.
func (g *tracerGate) closeAdmission() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	for block, ch := range g.waits {
		close(ch)
		delete(g.waits, block)
	}
}

// waitChan registers the drain wait and returns the channel that is closed once every
// admitted lifecycle has left. The channel is already closed when none is active.
func (g *tracerGate) waitChan() <-chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active == 0 {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	if g.idle == nil {
		g.idle = make(chan struct{})
	}
	return g.idle
}

type blockchainOpenConfig struct {
	readOnly        bool
	chainConfig     *params.ChainConfig
	genesisHash     common.Hash
	compatErr       *params.ConfigCompatError
	compatPolicy    ChainConfigMismatchPolicy
	recoveryGenesis *Genesis
}

// recoveryGenesisConfigMismatch reports whether recovery genesis carries a
// different config than the resolved startup config that will be used instead.
func recoveryGenesisConfigMismatch(genesis *Genesis, chainConfig *params.ChainConfig) (bool, error) {
	return recoveryGenesisConfigMismatchWith(genesis, chainConfig, chainConfigJSONEqual)
}

func recoveryGenesisConfigMismatchWith(genesis *Genesis, chainConfig *params.ChainConfig, compare func(a, b *params.ChainConfig) (bool, error)) (bool, error) {
	if genesis == nil || genesis.Config == nil || chainConfig == nil {
		return false, nil
	}
	equal, err := compare(genesis.Config, chainConfig)
	if err != nil {
		return false, fmt.Errorf("failed to compare RecoveryGenesis config with resolved chain config: %w", err)
	}
	return !equal, nil
}

// normalizedRecoveryGenesis clones genesis and replaces its config with the
// resolved chainConfig.
func normalizedRecoveryGenesis(genesis *Genesis, chainConfig *params.ChainConfig) (*Genesis, error) {
	return normalizedRecoveryGenesisWith(genesis, chainConfig, chainConfigJSONEqual)
}

func normalizedRecoveryGenesisWith(genesis *Genesis, chainConfig *params.ChainConfig, compare func(a, b *params.ChainConfig) (bool, error)) (*Genesis, error) {
	if genesis == nil {
		return nil, nil
	}
	mismatch, err := recoveryGenesisConfigMismatchWith(genesis, chainConfig, compare)
	if err != nil {
		return nil, err
	}
	if mismatch {
		log.Warn("Ignoring RecoveryGenesis config in favor of resolved chain config")
	}
	normalized := genesis.copy()
	if chainConfig != nil {
		normalized.Config = chainConfig.Clone()
	}
	return normalized, nil
}

var (
	// ErrReadOnlyGenesisStateRecovery reports that opening the chain in readonly
	// mode would require mutating the database to restore missing genesis state.
	// This includes custom chains whose genesis alloc can only be recovered from
	// a caller-provided matching genesis during writable startup.
	ErrReadOnlyGenesisStateRecovery     = errors.New("readonly blockchain open requires genesis state recovery")
	ErrReadOnlyHeadStateRepair          = errors.New("readonly blockchain open requires head state repair")
	ErrReadOnlyBadHashRewind            = errors.New("readonly blockchain open requires bad-hash rewind")
	ErrReadOnlyConfigRewind             = errors.New("readonly blockchain open requires config rewind")
	ErrReadOnlyConfigUpdate             = errors.New("readonly blockchain open requires config update")
	ErrConfigMismatchPolicyExit         = errors.New("chain config mismatch policy is exit")
	errBlockChainOpenMissingGenesisHash = errors.New("blockchain open options require genesis hash when chain config is provided")
)

// NewBlockChain returns a fully initialised writable block chain using startup
// metadata resolved from the database via SetupGenesisBlock.
func NewBlockChain(db ethdb.Database, cacheConfig *CacheConfig, genesis *Genesis, engine consensus.Engine, vmConfig vm.Config) (*BlockChain, error) {
	resolvedCfg, err := resolveBlockChainOpenConfig(db, genesis, false, DefaultChainConfigMismatchPolicy)
	if err != nil {
		return nil, err
	}
	return newBlockChain(db, cacheConfig, engine, vmConfig, resolvedCfg)
}

// NewBlockChainReadOnly returns a fully initialised readonly block chain using
// startup metadata resolved from the database via LoadChainConfigWithCompat.
func NewBlockChainReadOnly(db ethdb.Database, cacheConfig *CacheConfig, genesis *Genesis, engine consensus.Engine, vmConfig vm.Config) (*BlockChain, error) {
	resolvedCfg, err := resolveBlockChainOpenConfig(db, genesis, true, DefaultChainConfigMismatchPolicy)
	if err != nil {
		return nil, err
	}
	return newBlockChain(db, cacheConfig, engine, vmConfig, resolvedCfg)
}

// NewBlockChainResolved opens a writable block chain from caller-supplied
// startup metadata.
func NewBlockChainResolved(db ethdb.Database, cacheConfig *CacheConfig, recoveryGenesis *Genesis, engine consensus.Engine, vmConfig vm.Config, chainConfig *params.ChainConfig, genesisHash common.Hash, compatErr *params.ConfigCompatError, compatPolicy ChainConfigMismatchPolicy) (*BlockChain, error) {
	resolvedCfg, err := newResolvedBlockChainOpenConfig(false, recoveryGenesis, chainConfig, genesisHash, compatErr, compatPolicy)
	if err != nil {
		return nil, err
	}
	return newBlockChain(db, cacheConfig, engine, vmConfig, resolvedCfg)
}

// NewBlockChainReadOnlyResolved opens a readonly block chain from caller-
// supplied startup metadata.
func NewBlockChainReadOnlyResolved(db ethdb.Database, cacheConfig *CacheConfig, recoveryGenesis *Genesis, engine consensus.Engine, vmConfig vm.Config, chainConfig *params.ChainConfig, genesisHash common.Hash, compatErr *params.ConfigCompatError, compatPolicy ChainConfigMismatchPolicy) (*BlockChain, error) {
	resolvedCfg, err := newResolvedBlockChainOpenConfig(true, recoveryGenesis, chainConfig, genesisHash, compatErr, compatPolicy)
	if err != nil {
		return nil, err
	}
	return newBlockChain(db, cacheConfig, engine, vmConfig, resolvedCfg)
}

// resolveBlockChainOpenConfig resolves startup metadata and normalizes
// recovery inputs for writable or readonly opens.
func resolveBlockChainOpenConfig(db ethdb.Database, genesis *Genesis, readOnly bool, compatPolicy ChainConfigMismatchPolicy) (blockchainOpenConfig, error) {
	resolveStartup := SetupGenesisBlock
	if readOnly {
		resolveStartup = LoadChainConfigWithCompat
	}
	chainConfig, genesisHash, compatErr, err := resolveStartup(db, genesis)
	if err != nil {
		return blockchainOpenConfig{}, err
	}
	normalizedCompatPolicy, err := ValidateAndNormalizeCompatPolicy(compatPolicy)
	if err != nil {
		return blockchainOpenConfig{}, err
	}
	if compatErr != nil && normalizedCompatPolicy == MismatchExit {
		return blockchainOpenConfig{}, fmt.Errorf("%w: %v", ErrConfigMismatchPolicyExit, compatErr)
	}
	resolved := blockchainOpenConfig{
		readOnly:        readOnly,
		chainConfig:     chainConfig,
		genesisHash:     genesisHash,
		compatErr:       compatErr,
		compatPolicy:    normalizedCompatPolicy,
		recoveryGenesis: genesis,
	}
	resolved.recoveryGenesis, err = normalizedRecoveryGenesis(resolved.recoveryGenesis, chainConfig)
	if err != nil {
		return blockchainOpenConfig{}, err
	}
	return resolved, nil
}

func newResolvedBlockChainOpenConfig(readOnly bool, recoveryGenesis *Genesis, chainConfig *params.ChainConfig, genesisHash common.Hash, compatErr *params.ConfigCompatError, compatPolicy ChainConfigMismatchPolicy) (blockchainOpenConfig, error) {
	if genesisHash == (common.Hash{}) {
		return blockchainOpenConfig{}, errBlockChainOpenMissingGenesisHash
	}
	normalizedCompatPolicy, err := ValidateAndNormalizeCompatPolicy(compatPolicy)
	if err != nil {
		return blockchainOpenConfig{}, err
	}
	if compatErr != nil && normalizedCompatPolicy == MismatchExit {
		return blockchainOpenConfig{}, fmt.Errorf("%w: %v", ErrConfigMismatchPolicyExit, compatErr)
	}
	normalizedGenesis, err := normalizedRecoveryGenesis(recoveryGenesis, chainConfig)
	if err != nil {
		return blockchainOpenConfig{}, err
	}
	return blockchainOpenConfig{
		readOnly:        readOnly,
		chainConfig:     chainConfig,
		genesisHash:     genesisHash,
		compatErr:       compatErr,
		compatPolicy:    normalizedCompatPolicy,
		recoveryGenesis: normalizedGenesis,
	}, nil
}

// newBlockChain opens a blockchain from already resolved startup metadata,
// optionally applying startup repairs or compatibility rewind work based on cfg.
func newBlockChain(db ethdb.Database, cacheConfig *CacheConfig, engine consensus.Engine, vmConfig vm.Config, cfg blockchainOpenConfig) (*BlockChain, error) {
	var err error
	chainConfig := cfg.chainConfig
	if chainConfig == nil {
		return nil, errors.New("nil chain config returned from SetupGenesisBlock")
	}
	// This gate cannot see a missing epoch on node startup: XDPoS.New rewrites
	// Epoch == 0 to 900 in place before the chain is opened, so that case is
	// rejected by Genesis.commit and the chain config resolvers instead. A
	// caller-supplied config that skips them is still checked here, including
	// a Gap outside the bound, which no engine rewrites.
	if err := checkXDPoSSchedule(chainConfig); err != nil {
		return nil, err
	}
	genesisHash := cfg.genesisHash
	compatErr := cfg.compatErr
	compatPolicy := cfg.compatPolicy
	log.Info(strings.Repeat("-", 153))
	for line := range strings.SplitSeq(chainConfig.Description(), "\n") {
		log.Info(line)
	}
	log.Info(strings.Repeat("-", 153))

	if cacheConfig == nil {
		cacheConfig = &CacheConfig{
			TrieCleanLimit: 256,
			TrieDirtyLimit: 256,
			TrieTimeLimit:  5 * time.Minute,
		}
	}

	// Open trie database with provided config
	triedb := trie.NewDatabaseWithConfig(db, &trie.Config{
		Cache:     cacheConfig.TrieCleanLimit,
		Preimages: cacheConfig.Preimages,
	})
	bc := &BlockChain{
		chainConfig: chainConfig,
		cacheConfig: cacheConfig,
		db:          db,
		triedb:      triedb,
		triegc:      prque.New[int64, trieGcEntry](nil),
		stateCache: state.NewDatabaseWithConfig(db, &trie.Config{
			Cache:     cacheConfig.TrieCleanLimit,
			Preimages: cacheConfig.Preimages,
		}),
		quit:             make(chan struct{}),
		chainmu:          syncx.NewClosableMutex(),
		bodyCache:        lru.NewCache[common.Hash, *types.Body](bodyCacheLimit),
		bodyRLPCache:     lru.NewCache[common.Hash, rlp.RawValue](bodyCacheLimit),
		receiptsCache:    lru.NewCache[common.Hash, types.Receipts](receiptsCacheLimit),
		blockCache:       lru.NewCache[common.Hash, *types.Block](blockCacheLimit),
		futureBlocks:     lru.NewCache[common.Hash, *types.Block](maxFutureBlocks),
		resultProcess:    lru.NewCache[common.Hash, *ResultProcessBlock](blockCacheLimit),
		calculatingBlock: lru.NewCache[common.Hash, *CalculatedBlock](blockCacheLimit),
		downloadingBlock: lru.NewCache[common.Hash, struct{}](downloadingBlockLimit),
		engine:           engine,
		vmConfig:         vmConfig,
		logger:           vmConfig.Tracer,
		blocksHashCache:  lru.NewCache[uint64, []common.Hash](blocksHashCacheLimit),

		committedAncestry: lru.NewCache[committedAncestryKey, bool](committedAncestryCacheLimit),
	}
	bc.stateCache = state.NewDatabaseWithNodeDB(bc.db, bc.triedb)
	bc.validator = NewBlockValidator(chainConfig, bc, engine)
	bc.prefetcher = newStatePrefetcher(chainConfig, bc, engine)
	bc.processor = NewStateProcessor(chainConfig, bc, engine)

	bc.hc, err = NewHeaderChain(db, chainConfig, engine, bc.insertStopped)
	if err != nil {
		return nil, err
	}
	bc.genesisBlock = bc.GetBlockByNumber(0)
	if bc.genesisBlock == nil {
		return nil, ErrNoGenesis
	}

	bc.currentBlock.Store(nil)
	bc.currentSnapBlock.Store(nil)

	// Update chain info data metrics
	chainInfoGauge.Update(metrics.GaugeInfoValue{"chain_id": bc.chainConfig.ChainID.String()})

	// Load blockchain state from disk.
	if err := bc.loadLastState(); err != nil {
		if !errors.Is(err, ErrResetRequired) {
			return nil, err
		}
		// Reset has to run here, with chainmu not yet held: it rewinds through SetHead
		if cfg.readOnly {
			return nil, fmt.Errorf("%w: unusable head marker", ErrReadOnlyHeadStateRepair)
		}
		if err := bc.Reset(); err != nil {
			return nil, err
		}
	}
	// Make sure the state associated with the block is available.
	head := bc.CurrentBlock()
	if head == nil {
		return nil, errors.New("current block not set after loading chain state")
	}
	if !bc.HasState(head.Root) {
		headBlock := bc.GetBlock(head.Hash(), head.Number.Uint64())
		if headBlock == nil {
			return nil, fmt.Errorf("current block missing: #%d [%x..]", head.Number.Uint64(), head.Hash().Bytes()[:4])
		}
		if head.Number.Uint64() == 0 {
			// Unlike geth, XDPoSChain persists the genesis alloc and can rebuild
			// the genesis state locally instead of waiting for an external sync.
			if cfg.readOnly {
				return nil, fmt.Errorf("%w: hash %s", ErrReadOnlyGenesisStateRecovery, head.Hash())
			}
			log.Info("Genesis state is missing, restoring from stored alloc", "hash", head.Hash())
			if err := restoreGenesisState(bc.db, headBlock, cfg.recoveryGenesis); err != nil {
				return nil, err
			}
			if !bc.HasState(head.Root) {
				return nil, fmt.Errorf("genesis state recovery did not restore root %s", head.Root.Hex())
			}
		} else {
			if cfg.readOnly {
				return nil, fmt.Errorf("%w: number %d hash %s", ErrReadOnlyHeadStateRepair, head.Number.Uint64(), head.Hash())
			}
			log.Warn("Head state missing, repairing", "number", head.Number, "hash", head.Hash())
			if err := bc.repair(&headBlock); err != nil {
				return nil, err
			}
			rawdb.WriteHeadHeaderHash(bc.db, headBlock.Hash())
			bc.hc.SetCurrentHeader(headBlock.Header())
			rawdb.WriteHeadFastBlockHash(bc.db, headBlock.Hash())
			bc.currentSnapBlock.Store(headBlock.Header())
			headFastBlockGauge.Update(int64(headBlock.NumberU64()))
			rawdb.WriteHeadBlockHash(bc.db, headBlock.Hash())
			bc.currentBlock.Store(headBlock.Header())
			headBlockGauge.Update(int64(headBlock.NumberU64()))
		}
	}

	// Check the current state of the block hashes and make sure that we do not have any of the bad blocks in our chain
	for hash := range BadHashes {
		if header := bc.GetHeaderByHash(hash); header != nil {
			// get the canonical block corresponding to the offending header's number
			headerByNumber := bc.GetHeaderByNumber(header.Number.Uint64())
			// make sure the headerByNumber (if present) is in our current canonical chain
			if headerByNumber != nil && headerByNumber.Hash() == header.Hash() {
				if cfg.readOnly {
					return nil, fmt.Errorf("%w: number %d hash %s", ErrReadOnlyBadHashRewind, header.Number.Uint64(), header.Hash())
				}
				log.Error("Found bad hash, rewinding chain", "number", header.Number, "hash", header.ParentHash)
				bc.SetHead(header.Number.Uint64() - 1)
				log.Error("Chain rewind was successful, resuming normal operation")
			}
		}
	}

	if bc.logger != nil && bc.logger.OnBlockchainInit != nil {
		bc.logger.OnBlockchainInit(chainConfig)
	}

	if bc.logger != nil && bc.logger.OnGenesisBlock != nil {
		block := bc.CurrentBlock()
		if block == nil {
			return nil, errors.New("live blockchain tracer requires current block to be set")
		}
		if block.Number != nil && block.Number.Sign() == 0 {
			alloc, err := getGenesisState(bc.db, block.Hash(), cfg.recoveryGenesis, recoveryDisabled)
			if err != nil {
				if errors.Is(err, ErrGenesisAllocUnavailable) {
					return nil, wrapGenesisAllocUnavailable("live blockchain tracer requires genesis alloc to be set", block.Hash())
				}
				return nil, fmt.Errorf("live blockchain tracer requires genesis alloc to be set: %w", err)
			}
			bc.logger.OnGenesisBlock(bc.genesisBlock, alloc)
		}
	}

	// Rewind the chain in case of an incompatible config upgrade.
	// NOTE: MismatchExit is handled in resolveBlockChainOpenConfig /
	// newResolvedBlockChainOpenConfig before any chain state is touched,
	// so it never reaches here.
	if compatErr != nil {
		log.Warn("Mismatched chain config", "err", compatErr)
		switch compatPolicy {
		case MismatchRewindAndUpdate:
			if cfg.readOnly {
				return nil, fmt.Errorf("%w: %v", ErrReadOnlyConfigRewind, compatErr)
			}
			log.Warn("Applying chain config mismatch policy", "policy", compatPolicy, "rewind_to", compatErr.RewindTo, "update_config", true)
			if err := bc.SetHead(compatErr.RewindTo); err != nil {
				return nil, fmt.Errorf("failed to rewind chain: %w", err)
			}
			rawdb.WriteChainConfig(db, genesisHash, chainConfig)
		case MismatchUpdateConfigOnly:
			if cfg.readOnly {
				return nil, fmt.Errorf("%w: %v", ErrReadOnlyConfigUpdate, compatErr)
			}
			log.Warn("Applying chain config mismatch policy", "policy", compatPolicy, "rewind", false, "update_config", true)
			rawdb.WriteChainConfig(db, genesisHash, chainConfig)
		case MismatchIgnoreMismatch:
			log.Warn("Applying chain config mismatch policy", "policy", compatPolicy, "rewind", false, "update_config", false)
		default:
			return nil, fmt.Errorf("invalid chain config mismatch policy %q", compatPolicy)
		}
	}

	// A rewind commits the lowered head markers before deleting the blocks they
	// orphan, and the repair above lowers the markers on its own; a crash in
	// either window leaves canonical assignments of abandoned blocks behind,
	// which RPC answers by number from. A reorg has the same shape: it moves the
	// head block by block and deletes the abandoned tail in a batch afterwards.
	// Drop them before the node serves, up to the header head: the assignments
	// between the block head and the header head belong to a node that executes
	// behind the headers it already stored.
	//
	// The transaction lookups of the dropped blocks stay: they are resolved
	// through the assignment at their height, so they answer nil while it is
	// gone, and a range that is re-imported later finds them in place.
	if !cfg.readOnly {
		if head := bc.CurrentHeader(); head != nil {
			// A sweep that committed but stopped before any header replay left its
			// records on disk: heights the head has already passed are spent, and
			// the bound says whether anything above it is still pending.
			bound, err := rawdb.ReadSweptCanonicalBound(db)
			if err != nil {
				return nil, fmt.Errorf("failed to read the swept canonical bound: %w", err)
			}
			if bound != 0 {
				if err := rawdb.PruneSweptCanonicalHashes(db, head.Number.Uint64()); err != nil {
					return nil, fmt.Errorf("failed to prune the spent swept canonical records: %w", err)
				}
				if bound <= head.Number.Uint64() {
					// The head already passed every dropped assignment, so the
					// records are spent and the import has nothing left to restore.
					if err := rawdb.DeleteSweptCanonicalHashes(db); err != nil {
						return nil, fmt.Errorf("failed to clear the spent swept canonical records: %w", err)
					}
					bound = 0
				}
			}
			bc.hc.setSweptBound(bound)

			// The sweep records every dropped assignment in the same batch as its
			// deletion and keeps the higher of the bound and the pending one: a
			// sweep that finds fewer assignments than an earlier one dropped must
			// not shrink the bound below records that are still pending.
			removed, rest, err := rawdb.DeleteCanonicalHashesAbove(db, head.Number.Uint64(), bound)
			if err != nil {
				return nil, fmt.Errorf("failed to drop canonical assignments above the head: %w", err)
			}
			if removed > 0 {
				// Only a dropped assignment can need a restore; with nothing dropped
				// the header import keeps skipping known headers.
				bc.hc.setSweptBound(rest)
				log.Warn("Dropped canonical assignments above the head", "head", head.Number, "removed", removed)
			}
		}
	}

	// Start future block processor.
	bc.wg.Go(bc.futureBlocksLoop)

	return bc, nil
}

// loadLastState loads the last known chain state from the database. It may run
// with or without chainmu held and never takes the lock, so an unusable head
// marker is reported as ErrResetRequired instead of being reset here: Reset
// re-enters SetHead, which needs the lock free.
func (bc *BlockChain) loadLastState() error {
	// Restore the last known head block
	head := rawdb.ReadHeadBlockHash(bc.db)
	if head == (common.Hash{}) {
		// Corrupt or empty database, init from scratch
		log.Warn("Empty database, reset required")
		return ErrResetRequired
	}
	// Make sure the entire head block is available
	headBlock := bc.GetBlockByHash(head)
	if headBlock == nil {
		// Corrupt or empty database, init from scratch
		log.Warn("Head block missing, reset required", "hash", head)
		return ErrResetRequired
	}
	// Make sure the auxiliary state associated with the block is available.
	repair := false
	if bc.HasState(headBlock.Root()) {
		engine, ok := bc.Engine().(*XDPoS.XDPoS)
		if ok {
			tradingService := engine.GetXDCXService()
			lendingService := engine.GetLendingService()
			if bc.Config().IsTIPXDCX(headBlock.Number()) && bc.chainConfig.XDPoS != nil && headBlock.NumberU64() > bc.chainConfig.XDPoS.Epoch && tradingService != nil && lendingService != nil {
				author, _ := bc.Engine().Author(headBlock.Header())
				tradingRoot, err := tradingService.GetTradingStateRoot(headBlock, author)
				if err != nil {
					repair = true
				} else {
					if tradingService.GetStateCache() != nil {
						_, err = tradingstate.New(tradingRoot, tradingService.GetStateCache())
						if err != nil {
							repair = true
						}
					}
				}

				if !repair {
					lendingRoot, err := lendingService.GetLendingStateRoot(headBlock, author)
					if err != nil {
						repair = true
					} else {
						if lendingService.GetStateCache() != nil {
							_, err = lendingstate.New(lendingRoot, lendingService.GetStateCache())
							if err != nil {
								repair = true
							}
						}
					}
				}
			}
		}
	}
	if repair {
		// Dangling block without a state associated, init from scratch
		log.Warn("Head state missing, repairing chain", "number", headBlock.Number(), "hash", headBlock.Hash())
		if err := bc.repair(&headBlock); err != nil {
			return err
		}
	}
	// Everything seems to be fine, set as the head block
	bc.currentBlock.Store(headBlock.Header())
	headBlockGauge.Update(int64(headBlock.NumberU64()))

	// Restore the last known head header
	headHeader := headBlock.Header()
	if head := rawdb.ReadHeadHeaderHash(bc.db); head != (common.Hash{}) {
		if header := bc.GetHeaderByHash(head); header != nil {
			headHeader = header
		}
	}
	bc.hc.SetCurrentHeader(headHeader)

	// Restore the last known head fast block
	bc.currentSnapBlock.Store(headBlock.Header())
	headFastBlockGauge.Update(int64(headBlock.NumberU64()))

	if head := rawdb.ReadHeadFastBlockHash(bc.db); head != (common.Hash{}) {
		if block := bc.GetBlockByHash(head); block != nil {
			bc.currentSnapBlock.Store(block.Header())
			headFastBlockGauge.Update(int64(block.NumberU64()))
		}
	}

	// Issue a status log for the user
	var (
		currentSnapBlock = bc.CurrentSnapBlock()

		headerTd = bc.GetTd(headHeader.Hash(), headHeader.Number.Uint64())
		blockTd  = bc.GetTd(headBlock.Hash(), headBlock.NumberU64())
	)
	if headHeader.Hash() != headBlock.Hash() {
		log.Info("Loaded most recent local header", "number", headHeader.Number, "hash", headHeader.Hash(), "td", headerTd, "age", common.PrettyAge(time.Unix(int64(headHeader.Time), 0)))
	}
	log.Info("Loaded most recent local block", "number", headBlock.Number(), "hash", headBlock.Hash(), "td", blockTd, "age", common.PrettyAge(time.Unix(int64(headBlock.Time()), 0)))
	if headBlock.Hash() != currentSnapBlock.Hash() {
		fastTd := bc.GetTd(currentSnapBlock.Hash(), currentSnapBlock.Number.Uint64())
		log.Info("Loaded most recent local snap block", "number", currentSnapBlock.Number, "hash", currentSnapBlock.Hash(), "td", fastTd, "age", common.PrettyAge(time.Unix(int64(currentSnapBlock.Time), 0)))
	}

	return nil
}

// SetHead rewinds the local chain to a new head. Depending on whether the node
// was fast synced or full synced and in which state, the method will try to
// delete minimal data from disk whilst retaining chain consistency. An unusable
// head marker is reported as ErrResetRequired rather than reset from here.
//
// On XDPoS a rewind below the committed block drops it, and the engine
// recovers the commit from the new head (see XDPoS_v2.RewindCommittedBlock).
func (bc *BlockChain) SetHead(head uint64) error {
	if err := bc.setHeadBeyondRoot(head); err != nil {
		return err
	}
	// Send chain head event to update the transaction pool
	header := bc.CurrentBlock()
	block := bc.GetBlock(header.Hash(), header.Number.Uint64())
	if block == nil {
		// This should never happen. In practice, previously currentBlock
		// contained the entire block whereas now only a "marker", so there
		// is an ever so slight chance for a race we should handle.
		log.Error("Current block not found in database", "block", header.Number, "hash", header.Hash())
		return fmt.Errorf("current block missing: #%d [%x..]", header.Number, header.Hash().Bytes()[:4])
	}
	bc.chainHeadFeed.Send(ChainHeadEvent{Block: block})
	return nil
}

// setHeadBeyondRoot rewinds the local chain to a new head with the extra condition
// that the rewind must pass the specified state root. This method is meant to be
// used when rewinding with snapshots enabled to ensure that we go back further than
// persistent disk layer. Depending on whether the node was fast synced or full, and
// in which state, the method will try to delete minimal data from disk whilst
// retaining chain consistency.
func (bc *BlockChain) setHeadBeyondRoot(head uint64) error {
	if !bc.chainmu.TryLock() {
		return ErrChainStopped
	}
	defer bc.chainmu.Unlock()

	// delFn below reuses isGapBlockNumber to pick the snapshots a rewind deletes. The
	// predicate matches nothing for an unset epoch, a zero gap, a gap at or above the epoch
	// (Gap == Epoch included, which used to match every epoch switch); all four shapes are
	// refused at startup, so only a config installed after startup reaches here. Leftovers
	// stay keyed by hash: leaked, not wrong.
	if xdpos := bc.chainConfig.XDPoS; xdpos != nil {
		if _, ok := xdpos.GapTrigger(); !ok {
			log.Warn("Rewinding with no gap snapshot to delete: the gap predicate cannot match this configuration",
				"epoch", xdpos.Epoch, "gap", xdpos.Gap)
		}
	}

	// Report the header head, not the block head: HeaderChain.SetHead below
	// walks hc.CurrentHeader down to the target, so the header head is the
	// height this rewind starts deleting from. During header-first/snap sync
	// the header head can be ahead of the block head (loadLastState restores
	// the two markers separately), in which case the block head would
	// understate the rewound segment -- and can even sit below the target.
	// rewindFrom carries that height into the completion line below, where it
	// yields the average rate of the whole rewind.
	var rewindFrom uint64
	if current := bc.CurrentHeader(); current != nil {
		rewindFrom = current.Number.Uint64()
	}
	// Announce only a rewind that actually rewinds. SetHead is reached with a
	// target at or above the current header head on ordinary no-op calls (e.g.
	// debug.setHead to the current height), and a Warn there reads like a real
	// rewind took place; the completion line below still reports the
	// operation, with from == the unchanged head.
	if rewindFrom > head {
		log.Warn("Rewinding chain to target", "target", head, "current", rewindFrom)
	}
	start := time.Now()

	updateFn := func(db ethdb.KeyValueWriter, header *types.Header) {
		// Rewind the block chain, ensuring we don't end up with a stateless head block
		if currentBlock := bc.CurrentBlock(); currentBlock != nil && header.Number.Uint64() < currentBlock.Number.Uint64() {
			newHeadBlock := bc.GetBlock(header.Hash(), header.Number.Uint64())
			if newHeadBlock == nil {
				newHeadBlock = bc.genesisBlock
			} else {
				if !bc.HasState(newHeadBlock.Root()) {
					// Rewound state missing, rolled back to before pivot, reset to genesis
					newHeadBlock = bc.genesisBlock
				}
			}
			rawdb.WriteHeadBlockHash(db, newHeadBlock.Hash())

			// Degrade the chain markers if they are explicitly reverted.
			// In theory we should update all in-memory markers in the
			// last step, however the direction of SetHead is from high
			// to low, so it's safe the update in-memory markers directly.
			bc.currentBlock.Store(newHeadBlock.Header())
			headBlockGauge.Update(int64(newHeadBlock.NumberU64()))
		}

		// Rewind the fast block in a simpleton way to the target head
		if currentSnapBlock := bc.CurrentSnapBlock(); currentSnapBlock != nil && header.Number.Uint64() < currentSnapBlock.Number.Uint64() {
			newHeadSnapBlock := bc.GetBlock(header.Hash(), header.Number.Uint64())
			// If either blocks reached nil, reset to the genesis state
			if newHeadSnapBlock == nil {
				newHeadSnapBlock = bc.genesisBlock
			}
			rawdb.WriteHeadFastBlockHash(db, newHeadSnapBlock.Hash())

			// Degrade the chain markers if they are explicitly reverted.
			// In theory we should update all in-memory markers in the
			// last step, however the direction of SetHead is from high
			// to low, so it's safe the update in-memory markers directly.
			bc.currentSnapBlock.Store(newHeadSnapBlock.Header())
			headFastBlockGauge.Update(int64(newHeadSnapBlock.NumberU64()))
		}
	}

	// Rewind the header chain, deleting all block bodies until then
	delFn := func(db ethdb.KeyValueWriter, hash common.Hash, num uint64) {
		// Ignore the error here since light client won't hit this path
		frozen, _ := bc.db.Ancients()
		if num+1 <= frozen {
			// Truncate all relative data(header, total difficulty, body, receipt
			// and canonical hash) from ancient store.
			if err := bc.db.TruncateAncients(num + 1); err != nil {
				log.Crit("Failed to truncate ancient data", "number", num, "err", err)
			}

			// Remove the hash <-> number mapping from the active store.
			rawdb.DeleteHeaderNumber(db, hash)
			// The receipts move to the ancient store when the block freezes, but the executed
			// marker stays active, so TruncateAncients above does not take it away: drop it
			// here as well.
			if err := rawdb.DeleteExecutedMarker(db, hash, num); err != nil {
				log.Crit("Failed to delete the executed-block marker", "number", num, "hash", hash, "err", err)
			}
		} else {
			// Remove relative body and receipts from the active store.
			// The header, total difficulty and canonical hash will be
			// removed in the hc.SetHead function.
			rawdb.DeleteBody(db, hash, num)
			rawdb.DeleteReceipts(db, hash, num)
		}
		if bc.isGapBlockNumber(num) {
			rawdb.DeleteXdposSnapshot(db, hash)
		}
		// Todo(rjl493456442) txlookup, bloombits, etc
	}
	// A receipt batch decides whether a lookup names a canonical height under
	// txLookupLock. Hold it across the rewind as well, so the canonical markers
	// this call deletes cannot vanish between that decision and the lookup write.
	// Every writer takes chainmu first, so the order stays chainmu then lookup lock.
	bc.txLookupLock.Lock()
	bc.hc.SetHead(head, updateFn, delFn)
	bc.txLookupLock.Unlock()

	// Clear out any stale content from the caches
	bc.bodyCache.Purge()
	bc.bodyRLPCache.Purge()
	bc.receiptsCache.Purge()
	bc.blockCache.Purge()
	bc.futureBlocks.Purge()
	bc.blocksHashCache.Purge()

	if err := bc.loadLastState(); err != nil {
		return err
	}
	// Under chainmu, so no block is imported against a committed block this rewind removed.
	// The engine initialises from the header head at startup as well.
	if xdpos, ok := bc.Engine().(*XDPoS.XDPoS); ok && xdpos.EngineV2 != nil {
		xdpos.EngineV2.RewindCommittedBlock(bc, bc.CurrentHeader())
	}
	elapsed := time.Since(start)
	// Average rate over the whole rewind, i.e. the starting height down to the
	// target. Note that elapsed also covers the dangling sweep, so this sits
	// below the delete-only rate printed by "Rewound chain" whenever the sweep
	// takes a while.
	var avgRate int64
	if elapsed > 0 && rewindFrom > head {
		avgRate = int64(float64(rewindFrom-head) / elapsed.Seconds())
	}
	log.Info("Chain rewind completed", "target", head, "from", rewindFrom,
		"elapsed", common.PrettyDuration(elapsed.Round(time.Second)), "blk/s(avg)", avgRate)
	return nil
}

// FastSyncCommitHead sets the current head block to the one defined by the hash
// irrelevant what the chain contents were prior.
func (bc *BlockChain) FastSyncCommitHead(hash common.Hash) error {
	// Make sure that both the block as well at its state trie exists
	block := bc.GetBlockByHash(hash)
	if block == nil {
		return fmt.Errorf("non existent block [%x..]", hash[:4])
	}
	root := block.Root()
	if !bc.HasState(root) {
		return fmt.Errorf("non existent state [%x..]", root[:4])
	}
	// If all checks out, manually set the head block.
	if !bc.chainmu.TryLock() {
		return ErrChainStopped
	}
	bc.currentBlock.Store(block.Header())
	headBlockGauge.Update(int64(block.NumberU64()))
	bc.chainmu.Unlock()

	log.Info("Committed new head block", "number", block.Number(), "hash", hash)
	return nil
}

// BuildPivotGapSnapshot derives the V2 gap snapshot of a fast-sync pivot block
// from its synced state and the locally stored ancestors below the pivot. On a
// subnet, computing penalties from the pinned history 1..P-1 avoids trusting an
// unpinned P+1 header above the pivot.
func (bc *BlockChain) BuildPivotGapSnapshot(statedb *state.StateDB, header *types.Header) (*engine_v2.SnapshotV2, error) {
	if statedb == nil || header == nil || header.Number == nil {
		return nil, fmt.Errorf("cannot build pivot gap snapshot: missing state or header")
	}
	engine, ok := bc.engine.(*XDPoS.XDPoS)
	if !ok || engine.EngineV2 == nil {
		return nil, fmt.Errorf("cannot build pivot gap snapshot: consensus engine is not XDPoS v2")
	}
	return engine.EngineV2.BuildGapSnapshot(newAncestryReader(bc, header), statedb, header)
}

// TrustFastSyncPivot records a pivot whose hash the downloader has checked
// against the operator-supplied value. Epoch-switch headers at or below it
// are authenticated by that hash chain.
func (bc *BlockChain) TrustFastSyncPivot(header *types.Header) error {
	engine, ok := bc.engine.(*XDPoS.XDPoS)
	if !ok || engine.EngineV2 == nil {
		return nil
	}
	// The pivot hash already matched the operator's pin.
	if err := engine.EngineV2.TrustFastSyncPivot(header); err != nil {
		return wrapLocalCondition(err)
	}
	return nil
}

// guardUnanchoredEpochSwitches refuses to execute an epoch switch whose
// validator list was neither derived from the gap snapshot nor bound to a
// pinned fast-sync pivot. Rebuilding pruned state verifies seals only after
// the gap block in the same batch has been executed, so this check runs first.
//
// The engine finds the gap snapshot by canonical number. The guard walks the
// switch's own parents to its gap block. When that block is not the canonical
// one (the branch diverges at or below the gap height, including a fork of the
// gap block itself), the switch would be checked against another branch's
// snapshot, so the batch is refused: this node has no snapshot for that gap
// block. A branch that diverges above the gap block shares the canonical
// snapshot and is checked against it. Finality keeps an honest reorg from
// reaching the gap block.
//
// On a subnet the engine finds the snapshot by hash along the switch's own
// parents, so that check does not apply.
func (bc *BlockChain) guardUnanchoredEpochSwitches(blocks types.Blocks) error {
	engine, ok := bc.engine.(*XDPoS.XDPoS)
	if !ok || engine.EngineV2 == nil || bc.chainConfig.XDPoS == nil || bc.chainConfig.XDPoS.V2 == nil || bc.chainConfig.XDPoS.V2.SwitchBlock == nil {
		return nil
	}
	switchBlock := bc.chainConfig.XDPoS.V2.SwitchBlock
	var batch map[common.Hash]*types.Header
	for _, block := range blocks {
		header := block.Header()
		if header.Number == nil || header.Number.Cmp(switchBlock) <= 0 {
			continue
		}
		isSwitch, _, err := engine.EngineV2.IsEpochSwitch(header)
		if err != nil {
			return err
		}
		if !isSwitch {
			continue
		}
		if !bc.chainConfig.IsSubnet() {
			if batch == nil {
				batch = make(map[common.Hash]*types.Header, len(blocks))
				for _, b := range blocks {
					batch[b.Hash()] = b.Header()
				}
			}
			if gapNumber, ok := bc.chainConfig.XDPoS.GapBlockNumber(header.Number.Uint64()); ok {
				offCanonical, err := bc.gapOffCanonical(header, gapNumber, batch)
				if err != nil {
					return fmt.Errorf("epoch switch #%d: %w", header.Number.Uint64(), err)
				}
				if offCanonical {
					return fmt.Errorf("epoch switch #%d: %w: its gap block %d is not canonical", header.Number.Uint64(), consensus.ErrGapSnapshotUnavailable, gapNumber)
				}
			}
		}
		if err := engine.EngineV2.CheckEpochSwitchMasternodes(bc, header); err != nil {
			return fmt.Errorf("epoch switch #%d: %w", header.Number.Uint64(), err)
		}
	}
	return nil
}

// gapOffCanonical reports whether the gap block on header's own ancestry
// differs from the canonical block at gapNumber. Ancestors come from the batch
// first, then from the database. Once the walk reaches a canonical header, its
// ancestors are canonical too, so the gap block is.
func (bc *BlockChain) gapOffCanonical(header *types.Header, gapNumber uint64, batch map[common.Hash]*types.Header) (bool, error) {
	h := header
	for h.Number.Uint64() > gapNumber {
		number := h.Number.Uint64()
		if rawdb.ReadCanonicalHash(bc.db, number) == h.Hash() {
			return false, nil
		}
		parent := batch[h.ParentHash]
		if parent == nil {
			parent = bc.GetHeader(h.ParentHash, number-1)
		}
		if parent == nil {
			return false, fmt.Errorf("%w: parent %x of block %d", consensus.ErrUnknownAncestor, h.ParentHash, number)
		}
		h = parent
	}
	return rawdb.ReadCanonicalHash(bc.db, gapNumber) != h.Hash(), nil
}

// VerifyFastSyncEpochSwitch runs the full consensus check on header when it is an XDPoS
// epoch switch, and reports whether it was one. Fast sync imports the headers below its
// pivot without that check, which is the one that compares an epoch-switch header's
// validator list with the list this node derives, so the downloader asks for it on the
// epoch switches whose gap snapshot it has before it commits the pivot. Headers of
// other engines, and headers that are not epoch switches, are left alone.
//
// Only a verdict on the header blames the peer that served it: the header already passed the
// reduced check on import, so what the full check adds is the derived list and what is
// compared against it (fastSyncEpochSwitchVerdicts). Every other failure - the header's own
// ancestry or epoch lookup, a snapshot or penalty input this node cannot read, a timestamp
// ahead of this node's clock - is reported as a local condition, see IsLocalInsertError.
func (bc *BlockChain) VerifyFastSyncEpochSwitch(header *types.Header) (bool, error) {
	engine, ok := bc.engine.(*XDPoS.XDPoS)
	if !ok {
		return false, nil
	}
	isEpochSwitch, _, err := engine.IsEpochSwitch(header)
	if err != nil {
		return false, wrapLocalCondition(err)
	}
	if !isEpochSwitch {
		return false, nil
	}
	if err := bc.checkFastSyncPenaltyBodies(header); err != nil {
		return true, err
	}
	if err := engine.VerifyHeader(newAncestryReader(bc, header), header, true); err != nil {
		return true, classifyFastSyncEpochSwitchErr(err)
	}
	return true, nil
}

// RejectEpochSwitch: see HeaderChain.RejectEpochSwitch.
func (bc *BlockChain) RejectEpochSwitch(header *types.Header) error {
	return bc.hc.RejectEpochSwitch(header)
}

// RejectedEpochSwitchAncestor: see HeaderChain.RejectedEpochSwitchAncestor.
func (bc *BlockChain) RejectedEpochSwitchAncestor(header *types.Header) *types.Header {
	return bc.hc.RejectedEpochSwitchAncestor(header)
}

var fastSyncEpochSwitchVerdicts = []error{
	utils.ErrValidatorsNotLegit,
	utils.ErrPenaltiesNotLegit,
	utils.ErrValidatorNotWithinMasternodes,
	utils.ErrNotItsTurn,
	utils.ErrCoinbaseAndValidatorMismatch,
}

func classifyFastSyncEpochSwitchErr(err error) error {
	for _, verdict := range fastSyncEpochSwitchVerdicts {
		if errors.Is(err, verdict) {
			return err
		}
	}
	if errors.Is(err, consensus.ErrFutureBlock) {
		// The wall-clock check means nothing for a header below the pivot: the clock of
		// this node is behind, and a later cycle can succeed.
		return fmt.Errorf("%w: %w", ErrLocalInsertAheadOfClock, err)
	}
	if IsLocalInsertError(err) {
		return err
	}
	return wrapLocalCondition(err)
}

// checkFastSyncPenaltyBodies reports, as a local condition, a block body that the penalty hook
// will read for header and that this node does not store. The hook counts the signing
// transactions of up to an epoch of blocks before an epoch switch and treats a missing body as
// a block with none, which would change the derived penalty list and reject an honest header.
// Fast sync stores the bodies below its pivot before it checks the epoch switches there, so
// this fails only if that ordering breaks.
func (bc *BlockChain) checkFastSyncPenaltyBodies(header *types.Header) error {
	if bc.chainConfig.XDPoS == nil {
		return nil
	}
	ancestor := header
	for i := uint64(0); i < bc.chainConfig.XDPoS.Epoch && ancestor.Number.Sign() > 0; i++ {
		number := ancestor.Number.Uint64() - 1
		parent := bc.GetHeader(ancestor.ParentHash, number)
		if parent == nil {
			return localConditionf("header %d below fast sync epoch switch %d not found", number, header.Number)
		}
		if !rawdb.HasBody(bc.db, parent.Hash(), number) {
			return localConditionf("body of block %d, read by the penalty check of epoch switch %d, not stored", number, header.Number)
		}
		ancestor = parent
	}
	return nil
}

// OrderStateAt returns a new mutable state based on a particular point in time.
func (bc *BlockChain) OrderStateAt(block *types.Block) (*tradingstate.TradingStateDB, error) {
	engine, ok := bc.Engine().(*XDPoS.XDPoS)
	if ok {
		XDCXService := engine.GetXDCXService()
		if bc.Config().IsTIPXDCX(block.Number()) && bc.chainConfig.XDPoS != nil && block.NumberU64() > bc.chainConfig.XDPoS.Epoch && XDCXService != nil {
			author, _ := bc.Engine().Author(block.Header())
			log.Debug("OrderStateAt", "blocknumber", block.Header().Number)
			XDCxState, err := XDCXService.GetTradingState(block, author)
			if err == nil {
				return XDCxState, nil
			} else {
				return nil, err
			}
		} else {
			XDCxState, err := XDCXService.GetEmptyTradingState()
			if err == nil {
				return XDCxState, nil
			} else {
				return nil, err
			}
		}
	}
	return nil, errors.New("fail to get trading state")
}

// LendingStateAt returns a new mutable state based on a particular point in time.
func (bc *BlockChain) LendingStateAt(block *types.Block) (*lendingstate.LendingStateDB, error) {
	engine, ok := bc.Engine().(*XDPoS.XDPoS)
	if ok {
		lendingService := engine.GetLendingService()
		if bc.Config().IsTIPXDCX(block.Number()) && bc.chainConfig.XDPoS != nil && block.NumberU64() > bc.chainConfig.XDPoS.Epoch && lendingService != nil {
			author, _ := bc.Engine().Author(block.Header())
			log.Debug("LendingStateAt", "blocknumber", block.Header().Number)
			lendingState, err := lendingService.GetLendingState(block, author)
			if err == nil {
				return lendingState, nil
			}
			return nil, err
		}
	}
	return nil, errors.New("fail to et lending state")
}

// Reset purges the entire blockchain, restoring it to its genesis state.
func (bc *BlockChain) Reset() error {
	return bc.ResetWithGenesisBlock(bc.genesisBlock)
}

// ResetWithGenesisBlock purges the entire blockchain, restoring it to the
// specified genesis state.
func (bc *BlockChain) ResetWithGenesisBlock(genesis *types.Block) error {
	// Dump the entire block chain and purge the caches. An unusable head marker
	// is what this reset repairs, so the rewind reporting it is expected.
	if err := bc.SetHead(0); err != nil && !errors.Is(err, ErrResetRequired) {
		return err
	}
	if !bc.chainmu.TryLock() {
		return ErrChainStopped
	}
	defer bc.chainmu.Unlock()

	// The rewind only visits assignments through their header keys, so one at a
	// height whose header is gone survives it. Genesis is the only one to keep.
	if err := rawdb.PurgeCanonicalHashesAbove(bc.db, 0); err != nil {
		return err
	}
	// The purge also drops the restore records of any earlier sweep; one left
	// behind would point header imports at a range that no longer exists.
	if err := rawdb.DeleteSweptCanonicalHashes(bc.db); err != nil {
		return err
	}
	bc.hc.clearSweptBound()

	// Prepare the genesis block and reinitialise the chain
	batch := bc.db.NewBatch()
	rawdb.WriteTd(batch, genesis.Hash(), genesis.NumberU64(), genesis.Difficulty())
	rawdb.WriteBlock(batch, genesis)
	if err := batch.Write(); err != nil {
		log.Crit("Failed to write genesis block", "err", err)
	}
	bc.writeHeadBlock(genesis, nil)

	// Last update all in-memory chain markers
	bc.genesisBlock = genesis
	bc.currentBlock.Store(bc.genesisBlock.Header())
	headBlockGauge.Update(int64(bc.genesisBlock.NumberU64()))
	bc.hc.SetGenesis(bc.genesisBlock.Header())
	bc.hc.SetCurrentHeader(bc.genesisBlock.Header())
	bc.currentSnapBlock.Store(bc.genesisBlock.Header())
	headFastBlockGauge.Update(int64(bc.genesisBlock.NumberU64()))
	return nil
}

// repair tries to repair the current blockchain by rolling back the current block
// until one with associated state is found. This is needed to fix incomplete db
// writes caused either by crashes/power outages, or simply non-committed tries.
//
// This method only rolls back the current block. The current header and current
// fast block are left intact.
func (bc *BlockChain) repair(head **types.Block) error {
	const unrecoverableChain = "the local chain cannot be repaired, restore the database from a backup or resync it"
	for {
		// Abort if we've rewound to a head block that does have associated state.
		// RollbackNumber already holds an absolute target by the time repair runs:
		// eth.New resolves a negative --set-head before it opens the chain, so a
		// negative value never reaches this point. A target of 0 (the genesis
		// block, from "--set-head=-<current height>") leaves the repair unbounded
		// in effect, since it cannot rewind past 0 either way. The <= 0 test is
		// kept as a guard: a negative value reaching here would wrap around in the
		// uint64 conversion below and leave the rewind unbounded.
		if (common.RollbackNumber <= 0) || ((*head).Number().Uint64() <= uint64(common.RollbackNumber)) {
			if bc.HasState((*head).Root()) {
				log.Info("Rewound blockchain to past state", "number", (*head).Number(), "hash", (*head).Hash())
				engine, ok := bc.Engine().(*XDPoS.XDPoS)
				if ok {
					tradingService := engine.GetXDCXService()
					lendingService := engine.GetLendingService()
					if bc.Config().IsTIPXDCXReceiver((*head).Number()) && bc.chainConfig.XDPoS != nil && (*head).NumberU64() > bc.chainConfig.XDPoS.Epoch && tradingService != nil && lendingService != nil {
						author, _ := bc.Engine().Author((*head).Header())
						tradingRoot, err := tradingService.GetTradingStateRoot(*head, author)
						if err == nil {
							_, err = tradingstate.New(tradingRoot, tradingService.GetStateCache())
						}
						if err == nil {
							lendingRoot, err := lendingService.GetLendingStateRoot(*head, author)
							if err == nil {
								_, err = lendingstate.New(lendingRoot, lendingService.GetStateCache())
								if err == nil {
									return nil
								}
							}
						}
					} else {
						return nil
					}
				} else {
					return nil
				}
			}
		} else {
			log.Info("Rewound blockchain to past state", "number", (*head).Number(), "hash", (*head).Hash())
		}
		// Otherwise rewind one block and recheck state availability there
		if (*head).NumberU64() == 0 {
			return fmt.Errorf("repair failed: genesis state missing for hash %s; %s", (*head).Hash(), unrecoverableChain)
		}
		block := bc.GetBlock((*head).ParentHash(), (*head).NumberU64()-1)
		if block == nil {
			return fmt.Errorf("repair failed: missing ancestor block #%d [%x..]; %s", (*head).NumberU64()-1, (*head).ParentHash().Bytes()[:4], unrecoverableChain)
		}
		(*head) = block
	}
}

// Export writes the active chain to the given writer.
func (bc *BlockChain) Export(w io.Writer) error {
	return bc.ExportN(w, uint64(0), bc.CurrentBlock().Number.Uint64())
}

// ExportN writes a subset of the active chain to the given writer.
func (bc *BlockChain) ExportN(w io.Writer, first uint64, last uint64) error {
	if !bc.chainmu.TryLock() {
		return ErrChainStopped
	}
	defer bc.chainmu.Unlock()

	if first > last {
		return fmt.Errorf("export failed: first (%d) is greater than last (%d)", first, last)
	}
	log.Info("Exporting batch of blocks", "count", last-first+1)

	start, reported := time.Now(), time.Now()
	for nr := first; nr <= last; nr++ {
		block := bc.GetBlockByNumber(nr)
		if block == nil {
			return fmt.Errorf("export failed on #%d: not found", nr)
		}
		if err := block.EncodeRLP(w); err != nil {
			return err
		}
		if time.Since(reported) >= statsReportLimit {
			log.Info("Exporting blocks", "exported", block.NumberU64()-first, "elapsed", common.PrettyDuration(time.Since(start)))
			reported = time.Now()
		}
	}

	return nil
}

// writeHeadBlock injects a new head block into the current block chain. This method
// assumes that the block is indeed a true head. It will also reset the head
// header and the head fast sync block to this very same block if they are older
// or if they are on a different side chain.
//
// The block and its receipts must already be persisted by the caller; only the
// chain markers are written here. The receipts are read back below to fill the
// XDPoS signing transaction cache, which silently drops the signing
// transactions it cannot find a receipt for.
//
// A non-nil snap is the masternode snapshot of the next epoch for this block and
// is written in the same batch as the markers: a gap block must never become
// canonical without the snapshot its epoch switch reads.
//
// Note, this function assumes that the `mu` mutex is held!
func (bc *BlockChain) writeHeadBlock(block *types.Block, snap *engine_v2.SnapshotV2) {
	blockHash := block.Hash()
	blockNumberU64 := block.NumberU64()

	// Add the block to the canonical chain number scheme and mark as the head
	batch := bc.db.NewBatch()
	rawdb.WriteHeadHeaderHash(batch, blockHash)
	rawdb.WriteHeadFastBlockHash(batch, blockHash)
	rawdb.WriteCanonicalHash(batch, blockHash, blockNumberU64)
	rawdb.WriteTxLookupEntriesByBlock(batch, block)
	rawdb.WriteHeadBlockHash(batch, blockHash)
	if snap != nil {
		blob, err := engine_v2.EncodeSnapshot(snap)
		if err != nil {
			log.Crit("Failed to encode the next-epoch masternode snapshot", "number", blockNumberU64, "hash", blockHash.Hex(), "err", err)
		}
		rawdb.WriteXdposV2Snapshot(batch, snap.Hash, blob)
	}

	// Flush the whole batch into the disk, exit the node if failed
	if err := batch.Write(); err != nil {
		log.Crit("Failed to update chain indexes and markers", "err", err)
	}

	// Update all in-memory chain markers in the last step
	bc.hc.SetCurrentHeader(block.Header())

	bc.currentSnapBlock.Store(block.Header())
	headFastBlockGauge.Update(int64(blockNumberU64))

	bc.currentBlock.Store(block.Header())
	headBlockGauge.Update(int64(block.NumberU64()))

	// Publish the snapshot only now that the batch is on disk: an engine serving
	// a snapshot whose write never landed would mask the very hole this batch
	// closes. The ready line belongs to the same point: it says the set is
	// durable, not merely derived.
	if snap != nil {
		log.Info("Masternodes are ready for the next epoch", "number", blockNumberU64, "hash", blockHash.Hex())
		if engine, ok := bc.Engine().(*XDPoS.XDPoS); ok {
			engine.EngineV2.CacheSnapshot(snap)
		}
	}

	// save cache BlockSigners
	if bc.chainConfig.XDPoS != nil && !bc.chainConfig.IsTIPSigning(block.Number()) {
		engine, ok := bc.Engine().(*XDPoS.XDPoS)
		if ok {
			engine.CacheNoneTIPSigningTxs(block.Header(), block.Transactions(), bc.GetReceiptsByHash(blockHash))
		}
	}
}

// HasFullState checks if state trie is fully present in the database or not.
func (bc *BlockChain) HasFullState(block *types.Block) bool {
	_, err := bc.stateCache.OpenTrie(block.Root())
	if err != nil {
		return false
	}
	engine, _ := bc.Engine().(*XDPoS.XDPoS)
	if bc.Config().IsTIPXDCX(block.Number()) && bc.chainConfig.XDPoS != nil && engine != nil && block.NumberU64() > bc.chainConfig.XDPoS.Epoch {
		tradingService := engine.GetXDCXService()
		lendingService := engine.GetLendingService()
		author, _ := bc.Engine().Author(block.Header())
		if tradingService != nil && !tradingService.HasTradingState(block, author) {
			return false
		}
		if lendingService != nil && !lendingService.HasLendingState(block, author) {
			return false
		}
	}
	return true
}

// HasBlockAndFullState checks if a block and associated state trie is fully present
// in the database or not, caching it if present.
func (bc *BlockChain) HasBlockAndFullState(hash common.Hash, number uint64) bool {
	// Check first that the block itself is known
	block := bc.GetBlock(hash, number)
	if block == nil {
		return false
	}
	return bc.HasFullState(block)
}

// HasExecutedBlock answers whether this node executed the block itself: the marker its
// execution leaves behind, and the state the header names.
//
// HasBlockAndFullState does not answer that weaker question: it only asks whether the root
// named by the header resolves in the trie database, and that answer is keyed by the root,
// not by the block. writeBlockWithoutState stores a sidechain block without state or
// receipts, so a block naming a root that happens to exist is taken for one that was
// executed - and trie.New resolves no node for types.EmptyRootHash, so an empty root is
// enough. The receipts do not answer it either: InsertReceiptChain writes receipts for a
// fast sync range this node never ran (the body and receipts go to disk, the state does
// not), and a re-delivery would then adopt such a block without running Process or
// ValidateState over it. TestKnownBlockNeverExecutedIsNotReportedAsKnown drives three such
// roots.
//
// The marker is asked first because it decides the answer and is the cheaper lookup.
func (bc *BlockChain) HasExecutedBlock(hash common.Hash, number uint64) bool {
	if !rawdb.HasExecutedMarker(bc.db, hash, number) {
		return false
	}
	return bc.HasBlockAndFullState(hash, number)
}

// HasBlockAndExecutedState checks that the block is known and its state trie
// opens. Unlike HasBlockAndFullState it leaves out the XDCX trading and lending
// halves: a missing auxiliary state piece must not become a permanent voting
// halt. Unlike HasExecutedBlock it does not ask for the execution marker, so a
// state this node synced rather than ran still passes.
func (bc *BlockChain) HasBlockAndExecutedState(hash common.Hash, number uint64) bool {
	block := bc.GetBlock(hash, number)
	if block == nil {
		return false
	}
	_, err := bc.stateCache.OpenTrie(block.Root())
	return err == nil
}

// AreTwoBlockSamePath check if two blocks are same path
// Assume block 1 is ahead block 2 so we need to check parentHash
func (bc *BlockChain) AreTwoBlockSamePath(bh1 common.Hash, bh2 common.Hash) bool {
	bl1 := bc.GetBlockByHash(bh1)
	bl2 := bc.GetBlockByHash(bh2)
	if bl1 == nil || bl2 == nil {
		return false
	}

	toBlockLevel := bl2.Number().Uint64()
	for bl1.Number().Uint64() > toBlockLevel {
		bl1 = bc.GetBlockByHash(bl1.ParentHash())
		if bl1 == nil {
			return false
		}
	}

	return (bl1.Hash() == bl2.Hash())
}

func (bc *BlockChain) saveData() {
	// Ensure the state of a recent block is also stored to disk before exiting.
	// We're writing three different states to catch different restart scenarios:
	//  - HEAD:     So we don't need to reprocess any blocks in the general case
	//  - HEAD-1:   So we don't do large reorgs if our HEAD becomes an uncle
	//  - HEAD-127: So we have a hard limit on the number of blocks reexecuted
	if !bc.cacheConfig.TrieDirtyDisabled {
		var tradingTriedb *trie.Database
		var lendingTriedb *trie.Database
		var tradingService utils.TradingService
		var lendingService utils.LendingService
		triedb := bc.triedb
		engine, _ := bc.Engine().(*XDPoS.XDPoS)
		if bc.Config().IsTIPXDCX(bc.CurrentBlock().Number) && bc.chainConfig.XDPoS != nil && bc.CurrentBlock().Number.Uint64() > bc.chainConfig.XDPoS.Epoch && engine != nil {
			tradingService = engine.GetXDCXService()
			if tradingService != nil && tradingService.GetStateCache() != nil {
				tradingTriedb = tradingService.GetStateCache().TrieDB()
			}
			lendingService = engine.GetLendingService()
			if lendingService != nil && lendingService.GetStateCache() != nil {
				lendingTriedb = lendingService.GetStateCache().TrieDB()
			}
		}
		for _, offset := range []uint64{0, 1, TriesInMemory - 1} {
			if number := bc.CurrentBlock().Number.Uint64(); number > offset {
				recent := bc.GetBlockByNumber(number - offset)

				log.Info("Writing cached state to disk", "block", recent.Number(), "hash", recent.Hash(), "root", recent.Root())
				if err := triedb.Commit(recent.Root(), true); err != nil {
					log.Error("Failed to commit recent state trie", "err", err)
				}
				if bc.Config().IsTIPXDCXReceiver(recent.Number()) && bc.chainConfig.XDPoS != nil && recent.NumberU64() > bc.chainConfig.XDPoS.Epoch && engine != nil {
					author, _ := bc.Engine().Author(recent.Header())
					if tradingService != nil {
						tradingRoot, _ := tradingService.GetTradingStateRoot(recent, author)
						if !tradingRoot.IsZero() && tradingTriedb != nil {
							if err := tradingTriedb.Commit(tradingRoot, true); err != nil {
								log.Error("Failed to commit trading state recent state trie", "err", err)
							}
						}
					}
					if lendingService != nil {
						lendingRoot, _ := lendingService.GetLendingStateRoot(recent, author)
						if !lendingRoot.IsZero() && lendingTriedb != nil {
							if err := lendingTriedb.Commit(lendingRoot, true); err != nil {
								log.Error("Failed to commit lending state recent state trie", "err", err)
							}
						}
					}
				}
			}
		}
		// The queue is drained here and its roots are dereferenced, but the markers of the
		// heights it still holds are left alone while the head sits at the last block the write
		// path executed: what is left at shutdown is then the state window itself, and there the
		// marker still decides over a state committed just above, so taking those markers would
		// turn "this node ran the block" into an execution for every height whose state outlives
		// the restart - the direction the write path avoids. Above TriesInMemory the write path
		// leaves no entry at or below this line, so the delete is a guard; a head adopted past
		// the last written block reaches it, and there it cuts by the cursor, deliberately.
		chosen := uint64(0)
		if head := bc.CurrentBlock().Number.Uint64(); head > TriesInMemory {
			chosen = head - TriesInMemory
		}
		for !bc.triegc.Empty() {
			entry, number := bc.triegc.Pop()
			height := uint64(-number)
			if height <= chosen {
				if err := rawdb.DeleteExecutedMarker(bc.db, entry.hash, height); err != nil {
					log.Error("Failed to delete the executed-block marker", "number", height, "err", err)
				}
			}
			triedb.Dereference(entry.root)
		}
		if tradingTriedb != nil && lendingTriedb != nil {
			if tradingService.GetTriegc() != nil {
				for !tradingService.GetTriegc().Empty() {
					tradingTriedb.Dereference(tradingService.GetTriegc().PopItem())
				}
			}
			if lendingService.GetTriegc() != nil {
				for !lendingService.GetTriegc().Empty() {
					lendingTriedb.Dereference(lendingService.GetTriegc().PopItem())
				}
			}
		}
		if size, _ := triedb.Size(); size != 0 {
			log.Error("Dangling trie nodes after full cleanup")
		}
	}
}

// Stop stops the blockchain service. If any imports are currently in progress
// it will abort them using the procInterrupt.
func (bc *BlockChain) Stop() {
	if !bc.stopping.CompareAndSwap(false, true) {
		return
	}

	// Unsubscribe all subscriptions registered from blockchain.
	bc.scope.Close()

	// Signal shutdown to all goroutines.
	close(bc.quit)
	bc.InterruptInsert(true)

	// Now wait for all chain modifications to end and persistent goroutines to exit.
	//
	// Note: Close waits for the mutex to become available, i.e. any running chain
	// modification will have exited when Close returns. Since we also called StopInsert,
	// the mutex should become available quickly. It cannot be taken again after Close has
	// returned.
	bc.chainmu.Close()
	bc.wg.Wait()
	bc.saveData()
	// Stop admitting tracer lifecycles and wait for the admitted ones. A single-block
	// insertion traces before it joins bc.wg, so waiting on the chain mutex and the
	// group is not enough: it can still be queued on traceMu here, and its OnBlockEnd
	// must not run after OnClose released the tracer.
	bc.traceGate.closeAdmission()
	// The drain wait is registered before the hook runs, so a test that holds a lifecycle
	// open knows Stop is waiting on it, not merely about to.
	idle := bc.traceGate.waitChan()
	if hook := testHookBeforeTracerDrain.Load(); hook != nil {
		(*hook)(bc)
	}
	<-idle
	if hook := testHookAfterTracerDrain.Load(); hook != nil {
		(*hook)(bc)
	}
	// Allow tracers to clean-up and release resources.
	if bc.logger != nil && bc.logger.OnClose != nil {
		bc.logger.OnClose()
	}
	// Flush the collected preimages to disk
	if err := bc.stateCache.TrieDB().Close(); err != nil {
		log.Error("Failed to close trie db", "err", err)
	}
	log.Info("Blockchain manager stopped")
}

// InterruptInsert interrupts all insertion methods, causing them to return
// ErrInsertionInterrupted as soon as possible, or resume the chain insertion
// if required.
func (bc *BlockChain) InterruptInsert(on bool) {
	if on {
		bc.procInterrupt.Store(true)
	} else {
		bc.procInterrupt.Store(false)
	}
}

// insertStopped returns true after StopInsert has been called.
func (bc *BlockChain) insertStopped() bool {
	return bc.procInterrupt.Load()
}

func (bc *BlockChain) procFutureBlocks() {
	// The dropped set below is per-pass state, so two passes must never overlap: one running
	// into another would read its evictions as a parent that was never parked. See procFutureMu.
	bc.procFutureMu.Lock()
	defer bc.procFutureMu.Unlock()

	capacity := bc.futureBlocks.Len()
	if capacity == 0 {
		return
	}
	blocks := make([]*types.Block, 0, capacity)
	for _, hash := range bc.futureBlocks.Keys() {
		if block, exist := bc.futureBlocks.Peek(hash); exist {
			blocks = append(blocks, block)
		}
	}
	if len(blocks) > 0 {
		types.BlockBy(types.Number).Sort(blocks)

		// Insert one by one as chain insertion needs contiguous ancestry between blocks
		var lastCanon *types.Block
		// The blocks this pass proved unimportable and dropped. Their queued children are
		// orphans from then on, so a retry could only answer ErrUnknownAncestor, which
		// insertChain records as a bad block; dropping them here keeps a valid block out of
		// the bad block database.
		//
		// The guard covers one pass deliberately: an orphan whose parent an earlier pass
		// dropped still reaches insertChain on its own delivery, and widening the guard to
		// everything the queue ever dropped would also evict blocks a peer delivers ahead of
		// their parent.
		dropped := make(map[common.Hash]bool)
		for i := range blocks {
			// The parent was dropped earlier in this same pass, so this block is an orphan of
			// our own eviction: insertChain would only answer ErrUnknownAncestor for it.
			if dropped[blocks[i].ParentHash()] {
				log.Debug("[procFutureBlocks] dropping the orphaned parked block",
					"number", blocks[i].Number(), "hash", blocks[i].Hash(), "parent", blocks[i].ParentHash())
				blockFutureEvictMeter.Mark(1)
				bc.futureBlocks.Remove(blocks[i].Hash())
				dropped[blocks[i].Hash()] = true
				continue
			}
			// The head this attempt starts from. InsertChain reports an error for a batch it
			// stopped in the middle of too, and a pruned sidechain rebuild may have moved the
			// head by then, so the failure path below asks where the head is.
			before := bc.CurrentBlock()
			if _, err := bc.InsertChain(blocks[i : i+1]); err != nil {
				// A failure that moved the head is not only a failure to report: the rebuild
				// promoted stored ancestors on the way here, and the engine hook below advances
				// the consensus state with the new head. The hash comparison further down only
				// recognises a head this loop's own block reached, so the engine would never hear
				// about one the rebuild moved. handoffProposedBlock asks the same question.
				if head := bc.CurrentBlock(); head != nil && (before == nil || head.Hash() != before.Hash()) {
					if moved := bc.GetBlock(head.Hash(), head.Number.Uint64()); moved != nil {
						lastCanon = moved
					}
				}
				// Retryable failures keep the block parked: still in the future
				// (ErrFutureBlock), parent itself parked (ErrUnknownAncestor), the attempt never
				// looked at the block (ErrInsertionInterrupted, ErrChainStopped), or the one
				// local condition that heals stopped it (ErrLocalInsertAheadOfClock). Anything
				// else is evicted for good rather than re-verified every futureBlocksLoop tick.
				// A new retryable error must be registered in classifyInsertErr, which selects
				// this branch, or its blocks are dropped for good.
				//
				// Blocks are sorted by number, so evicting a failed parent makes the Contains
				// check of its queued children fail in the same pass and drains the chain. The
				// parked parent is chain state, so that second test stays here rather than
				// moving into the table the retryable flag comes from.
				class := classifyInsertErr(err)
				if class.retryable ||
					(errors.Is(err, consensus.ErrUnknownAncestor) && bc.futureBlocks.Contains(blocks[i].ParentHash())) {
					log.Debug("[procFutureBlocks] keeping the parked block for a later retry",
						"number", blocks[i].Number(), "hash", blocks[i].Hash(), "err", err)
					continue
				}
				// The only place that can explain why a parked block disappeared, and the metric
				// below is the only count of it. The Warn is deliberately unconditional:
				// insertChain also returns unclassified errors from paths that never ask the
				// table (the state read of its main loop), so for those a Warn is the only trace
				// the eviction leaves, while errors the table does not blame the block for get no
				// report at all.
				//
				// The orphans dropped at the top of the loop are the one eviction that leaves no
				// line here: the Warn their parent left explains them all.
				//
				// Evicting a local and non-retryable sentinel - a refused reorg, an ancestor
				// whose state is gone - is permanent, so a new one has to be weighed here as
				// well, not only in the table it is registered in.
				log.Warn("[procFutureBlocks] dropping the parked block",
					"number", blocks[i].Number(), "hash", blocks[i].Hash(), "err", err)
				blockFutureEvictMeter.Mark(1)
				bc.futureBlocks.Remove(blocks[i].Hash())
				dropped[blocks[i].Hash()] = true
				continue
			}
			// Only a write that advanced the canonical head qualifies for the engine hook
			// below: skipped known blocks return nil without importing, and side-chain writes
			// must not be taken for the head. Comparing hashes also stops a same-height fork
			// from being mistaken for it.
			if head := bc.CurrentBlock(); head != nil && head.Hash() == blocks[i].Hash() {
				lastCanon = blocks[i]
			}
		}
		// Let the consensus engine handle the highest imported canonical block (e.g. for
		// voting). The queue tail cannot be the target: it may have failed to import or sit
		// on a side branch.
		if lastCanon != nil {
			if engine, ok := bc.Engine().(*XDPoS.XDPoS); ok {
				header := lastCanon.Header()
				if err := engine.HandleProposedBlock(bc, header); err != nil {
					log.Info("[procFutureBlocks] handle proposed block has error", "err", err, "block hash", header.Hash(), "number", header.Number)
				}
			}
		}
	}
}

// WriteStatus status of write
type WriteStatus byte

const (
	NonStatTy WriteStatus = iota
	CanonStatTy
	SideStatTy
)

// Rollback is designed to remove a chain of links from the database that aren't
// certain enough to be valid. When a parent is missing or a marker sits on the
// genesis block, it moves no head marker and reports why in the log.
func (bc *BlockChain) Rollback(chain []common.Hash) {
	if !bc.chainmu.TryLock() {
		return
	}
	defer bc.chainmu.Unlock()

	// Resolve every marker before changing any of them: one missing parent aborts
	// the whole rollback
	var (
		header      = bc.hc.CurrentHeader()
		snap        = bc.CurrentSnapBlock()
		block       = bc.CurrentBlock()
		headerMoved bool
		snapMoved   bool
		blockMoved  bool
	)
	for i := len(chain) - 1; i >= 0; i-- {
		hash := chain[i]

		if header != nil && header.Hash() == hash {
			if header.Number.Uint64() == 0 {
				log.Error("Rollback failed: genesis has no parent, no marker was moved", "marker", "header", "hash", hash)
				return
			}
			parent := bc.GetHeader(header.ParentHash, header.Number.Uint64()-1)
			if parent == nil {
				log.Error("Rollback failed: parent missing, no marker was moved", "marker", "header", "number", header.Number.Uint64()-1, "hash", header.ParentHash.Hex())
				return
			}
			header, headerMoved = parent, true
		}
		if snap != nil && snap.Hash() == hash {
			if snap.Number.Uint64() == 0 {
				log.Error("Rollback failed: genesis has no parent, no marker was moved", "marker", "snap", "hash", hash)
				return
			}
			parent := bc.GetBlock(snap.ParentHash, snap.Number.Uint64()-1)
			if parent == nil {
				log.Error("Rollback failed: parent missing, no marker was moved", "marker", "snap", "number", snap.Number.Uint64()-1, "hash", snap.ParentHash.Hex())
				return
			}
			snap, snapMoved = parent.Header(), true
		}
		if block != nil && block.Hash() == hash {
			if block.Number.Uint64() == 0 {
				log.Error("Rollback failed: genesis has no parent, no marker was moved", "marker", "block", "hash", hash)
				return
			}
			parent := bc.GetBlock(block.ParentHash, block.Number.Uint64()-1)
			if parent == nil {
				log.Error("Rollback failed: parent missing, no marker was moved", "marker", "block", "number", block.Number.Uint64()-1, "hash", block.ParentHash.Hex())
				return
			}
			block, blockMoved = parent.Header(), true
		}
	}
	if !headerMoved && !snapMoved && !blockMoved {
		return
	}
	batch := bc.db.NewBatch()
	if headerMoved {
		rawdb.WriteHeadHeaderHash(batch, header.Hash())
	}
	if snapMoved {
		rawdb.WriteHeadFastBlockHash(batch, snap.Hash())
	}
	if blockMoved {
		rawdb.WriteHeadBlockHash(batch, block.Hash())
	}
	if err := batch.Write(); err != nil {
		log.Crit("Failed to rollback chain markers", "err", err)
	}
	// Publish the markers only after the batch is on disk
	if headerMoved {
		bc.hc.SetCurrentHeader(header)
	}
	if snapMoved {
		bc.currentSnapBlock.Store(snap)
		headFastBlockGauge.Update(snap.Number.Int64())
	}
	if blockMoved {
		bc.currentBlock.Store(block)
		headBlockGauge.Update(block.Number.Int64())
	}
	// TODO: Truncate ancient data which exceeds the current header.
}

// receiptLookup is the set of transaction lookups of a block carried by a
// receipt batch, whether the batch completes the block or finds it complete on
// disk. Both the canonicality decision and the writes are deferred to the batch
// commit, under txLookupLock, so a reorg or canonical head write that lands
// while the batch is being built is observed instead of overwritten.
type receiptLookup struct {
	hash     common.Hash // block hash
	number   uint64      // block number
	txs      []common.Hash
	complete bool // body and receipts were already on disk
	stored   bool // body was already on disk; complete implies stored
}

// receiptLookupBatchSize bounds how many transaction lookups one commit resolves under
// txLookupLock. A redelivery of complete blocks writes no batch data, so the size check
// alone would let its staged lookups grow the lock hold without bound. It is a variable so
// a test can lower it without building thousands of blocks.
var receiptLookupBatchSize = 1024

// InsertReceiptChain attempts to complete an already existing header chain with
// transaction and receipt data.
//
// The returned index says where the import stopped: a block this node cannot finish (unknown
// header, receipts that do not derive) reports its own index; an interruption reports the
// first block the database does not hold, i.e. the first of the current batch rather than the
// one the loop was on; a write the database refused reports 0, since that batch cannot be
// split and under-reporting cannot make a caller think a block was written.
func (bc *BlockChain) InsertReceiptChain(blockChain types.Blocks, receiptChain []types.Receipts) (int, error) {
	// We don't require the chainMu here since we want to maximize the
	// concurrency of header insertion and receipt insertion.
	bc.wg.Add(1)
	defer bc.wg.Done()

	// Do a sanity check that the provided chain is actually ordered and linked
	for i, block := range blockChain {
		if i != 0 {
			prev := blockChain[i-1]
			if block.NumberU64() != prev.NumberU64()+1 || block.ParentHash() != prev.Hash() {
				log.Error("Non contiguous receipt insert",
					"number", block.Number(), "hash", block.Hash(), "parent", block.ParentHash(),
					"prevnumber", prev.Number(), "prevhash", prev.Hash())
				return 0, fmt.Errorf("non contiguous insert: item %d is #%d [%x..], item %d is #%d [%x..] (parent [%x..])",
					i-1, prev.NumberU64(), prev.Hash().Bytes()[:4],
					i, block.NumberU64(), block.Hash().Bytes()[:4], blockChain[i].ParentHash().Bytes()[:4])
			}
		}
	}

	var (
		stats = struct{ processed, ignored int32 }{}
		start = time.Now()
		bytes = 0
		batch = bc.db.NewBatch()
		// The first block the database does not hold. Everything below it is on disk;
		// every block walked since is pending in the batch or not walked yet.
		firstPending = 0
		// Lookups waiting for the next batch commit, where they are resolved
		// under txLookupLock.
		lookups       []receiptLookup
		stagedLookups int
	)
	// flush commits the batch and the lookups it carries. upTo is the last block
	// whose components are in the batch, so an interruption reports it as written
	// only when it really is.
	flush := func(upTo int) error {
		if hook := testHookBeforeReceiptBatch.Load(); hook != nil {
			(*hook)()
		}
		if err := bc.commitReceiptBatch(batch, lookups); err != nil {
			// A write the database refused is this node's condition, not the peer's:
			// it must not become the errInvalidChain the downloader drops the peer with.
			return wrapLocalCondition(err)
		}
		bytes += batch.ValueSize()
		batch.Reset()
		lookups = lookups[:0]
		stagedLookups = 0
		firstPending = upTo + 1
		return nil
	}
	for i, block := range blockChain {
		receipts := receiptChain[i]
		// Short circuit insertion if shutting down or processing failed.
		//
		// The index is firstPending, not the cursor: the blocks the batch holds were never
		// written, so reporting the cursor would claim a half-written batch as complete. The
		// sentinel is local, so the downloader reports it as errLocalInsertFailure rather
		// than as errCancelContentProcessing and does not blame the peer.
		if bc.insertStopped() {
			return firstPending, ErrInsertionInterrupted
		}
		blockHash, blockNumber := block.Hash(), block.NumberU64()
		// Short circuit if the owner header is unknown
		if !bc.HasHeader(blockHash, blockNumber) {
			return i, fmt.Errorf("containing header #%d [%x..] unknown", blockNumber, blockHash.Bytes()[:4])
		}
		// Skip only if the body and the receipts are both on disk. A body on its
		// own is not enough: writeBlockWithoutState leaves side-chain blocks
		// without receipts, and an Amsterdam epoch switch needs the receipts of
		// every block it rewards to compute the burnt base fee.
		complete := bc.HasFastBlock(blockHash, blockNumber)
		// A stored body means the block was on disk before this import, which only
		// adds its receipts. Its lookups are handled like a completed block's: a
		// side block among them is not repointed. The base revision skipped these
		// blocks entirely, and the lookup a stored side block would replace may be
		// the inert one a later header-only reorg promotes.
		stored := complete || bc.HasBlock(blockHash, blockNumber)
		// Defer the lookups to the commit: a reorg or canonical head write can
		// land while the batch is being built, so canonicality has to be decided
		// with txLookupLock held. A complete block still contributes them: a
		// header-only reorg rewrites canonical mappings without touching lookups,
		// so a lookup this block wrote when it was completed can be stale by the
		// time the block is delivered again, and the commit is the only receipt
		// import that can put it back.
		if txs := block.Transactions(); len(txs) > 0 {
			entry := receiptLookup{hash: blockHash, number: blockNumber, txs: make([]common.Hash, len(txs)), complete: complete, stored: stored}
			for i, tx := range txs {
				entry.txs[i] = tx.Hash()
			}
			// A complete block only repairs lookups: its body and receipts are
			// already on disk, so its lookups can be committed in chunks that fit
			// the lock bound. A block whose body or receipts this batch writes
			// keeps them together as the documented block-sized exception.
			for {
				chunk := entry
				if complete && len(entry.txs) > receiptLookupBatchSize {
					chunk.txs = entry.txs[:receiptLookupBatchSize]
				}
				if stagedLookups > 0 && stagedLookups+len(chunk.txs) > receiptLookupBatchSize {
					if err := flush(i - 1); err != nil {
						return 0, err
					}
				}
				lookups = append(lookups, chunk)
				stagedLookups += len(chunk.txs)
				if !complete || len(entry.txs) <= receiptLookupBatchSize {
					break
				}
				entry.txs = entry.txs[len(chunk.txs):]
				if stagedLookups >= receiptLookupBatchSize {
					if err := flush(i); err != nil {
						return 0, err
					}
				}
			}
		}
		if complete {
			// The block is on disk, so it belongs to the prefix firstPending describes - but
			// only while nothing is pending: a batch already holding writes would reach the
			// database after this block, and counting this one would claim that batch too.
			// firstPending == i says exactly that.
			if firstPending == i {
				firstPending = i + 1
			}
			stats.ignored++
		} else {
			// Compute all the non-consensus fields of the receipts
			if err := receipts.DeriveFields(bc.chainConfig, blockHash, blockNumber, block.BaseFee(), block.Transactions()); err != nil {
				return i, fmt.Errorf("failed to derive receipts data: %v", err)
			}
			// Write all the data out into the database
			rawdb.WriteBody(batch, blockHash, blockNumber, block.Body())
			rawdb.WriteReceipts(batch, blockHash, blockNumber, receipts)
			stats.processed++
		}
		// Write everything belongs to the blocks into the database. So that
		// we can ensure all components of body is completed(body, receipts,
		// tx indexes). The lookup count bounds a redelivery of complete blocks,
		// which adds no batch bytes but still resolves every lookup under
		// txLookupLock.
		if batch.ValueSize() >= ethdb.IdealBatchSize || stagedLookups >= receiptLookupBatchSize {
			if err := flush(i); err != nil {
				return 0, err
			}
		}
	}
	// Write everything belongs to the blocks into the database. So that
	// we can ensure all components of body is completed(body, receipts,
	// tx indexes). The lookups are committed even when every block was
	// skipped: that is where a completed block repairs a lookup a header-only
	// reorg invalidated.
	if batch.ValueSize() > 0 || len(lookups) > 0 {
		if err := flush(len(blockChain) - 1); err != nil {
			return 0, err
		}
	}

	// Update the head fast sync block if better
	if !bc.chainmu.TryLock() {
		return 0, ErrChainStopped
	}
	head := blockChain[len(blockChain)-1]
	if td := bc.GetTd(head.Hash(), head.NumberU64()); td != nil { // Rewind may have occurred, skip in that case
		currentSnapBlock := bc.CurrentSnapBlock()
		// The fast sync head is compared by the total difficulty this node stored for it. A
		// database that lost that record has nothing to compare - nil would panic - and a
		// missing record is this node's condition, so it is reported as one and the fast sync
		// head is left where it is.
		var snapTd *big.Int
		if currentSnapBlock != nil {
			snapTd = bc.GetTd(currentSnapBlock.Hash(), currentSnapBlock.Number.Uint64())
		}
		if snapTd == nil {
			bc.chainmu.Unlock()
			return 0, localConditionf("no total difficulty for the fast sync head, the receipts up to block %d are written", head.NumberU64())
		}
		if snapTd.Cmp(td) < 0 {
			rawdb.WriteHeadFastBlockHash(bc.db, head.Hash())
			bc.currentSnapBlock.Store(head.Header())
			headFastBlockGauge.Update(int64(head.NumberU64()))
		}
	}
	bc.chainmu.Unlock()

	context := []interface{}{
		"count", stats.processed, "elapsed", common.PrettyDuration(time.Since(start)),
		"number", head.Number(), "hash", head.Hash(), "age", common.PrettyAge(time.Unix(int64(head.Time()), 0)),
		"size", common.StorageSize(bytes),
	}
	if stats.ignored > 0 {
		context = append(context, []interface{}{"ignored", stats.ignored}...)
	}
	log.Info("Imported new block receipts", context...)

	return 0, nil
}

// commitReceiptBatch writes a receipt batch together with the transaction
// lookups of the blocks it carries. Canonicality is decided here, not while the
// batch is built, and txLookupLock is held across the decision and the write:
// a reorg or canonical head write (writeHeadBlock, and through it InsertChain)
// that landed in the meantime is seen and wins, instead of being overwritten by
// a stale lookup naming a height whose canonical block does not contain the
// transaction.
func (bc *BlockChain) commitReceiptBatch(batch ethdb.Batch, lookups []receiptLookup) error {
	bc.txLookupLock.Lock()
	defer bc.txLookupLock.Unlock()

	// A lookup a stored canonical block or a side block wants to verify names a
	// height in bc.db; the transaction is only there if the canonical block at
	// that height carries it. Resolving the referenced heights in one pass keeps
	// only the candidate hashes instead of the transaction set of every
	// referenced canonical block: a batch of side blocks can otherwise retain
	// millions of hashes while txLookupLock is held.
	//
	// canonical records the canonicality decided under the lock, so the write
	// pass below resolves the same chain state the candidate pass saw.
	canonical := make([]bool, len(lookups))
	// batchReceipts holds the hashes whose receipts this batch writes. A lookup at
	// one of them can serve a receipt before the batch is on disk; a complete entry
	// already has its receipts there. The hash, not the height, is what identifies
	// the block whose receipts the batch writes: a side block at the same height
	// must not make the canonical block receipt-capable.
	batchReceipts := make(map[common.Hash]struct{})
	for _, block := range lookups {
		if !block.complete {
			batchReceipts[block.hash] = struct{}{}
		}
	}
	type lookupKey struct {
		number uint64
		hash   common.Hash
	}
	// resolves holds the lookups whose transaction is in the canonical block at
	// the named height, and receiptHeights those of them that can also serve a
	// receipt: on disk already, or written by this batch.
	resolves := make(map[lookupKey]struct{})
	receiptHeights := make(map[uint64]struct{})
	referenced := make(map[uint64]map[common.Hash]struct{})
	for i, block := range lookups {
		canonical[i] = rawdb.ReadCanonicalHash(bc.db, block.number) == block.hash
		// A fresh canonical block supersedes the current entry, and a stored
		// side block writes nothing; only a fresh side block and a stored
		// canonical block need the entry resolved.
		if !block.stored && canonical[i] || block.stored && !canonical[i] {
			continue
		}
		for _, hash := range block.txs {
			number := rawdb.ReadTxLookupEntry(bc.db, hash)
			if number == nil {
				continue
			}
			// A stored canonical lookup that names its own height is resolved by the
			// staged block itself: no body read is needed, and the block has its
			// receipts on disk or in this batch.
			if block.stored && canonical[i] && *number == block.number {
				resolves[lookupKey{number: *number, hash: hash}] = struct{}{}
				receiptHeights[*number] = struct{}{}
				continue
			}
			set := referenced[*number]
			if set == nil {
				set = make(map[common.Hash]struct{})
				referenced[*number] = set
			}
			set[hash] = struct{}{}
		}
	}
	for number, candidates := range referenced {
		block := bc.GetBlockByNumber(number)
		if block == nil {
			continue
		}
		if _, ok := batchReceipts[block.Hash()]; ok || rawdb.HasReceipts(bc.db, block.Hash(), number) {
			receiptHeights[number] = struct{}{}
		}
		for _, tx := range block.Transactions() {
			hash := tx.Hash()
			if _, ok := candidates[hash]; ok {
				resolves[lookupKey{number: number, hash: hash}] = struct{}{}
			}
		}
	}

	// stagedCanonical holds the lookups this batch already wrote for canonical
	// blocks, with the height they name. bc.db does not show them until
	// batch.Write, so without the set a later stored block or side block sharing
	// a transaction would overwrite one of them. An ancestor and a descendant of
	// one chain cannot repeat an ordinary transaction, but the empty-route
	// system transactions do not take a nonce.
	stagedCanonical := make(map[common.Hash]uint64)
	// stagedInert holds the lookups this batch wrote only as inert side-block
	// repairs. A later stored side block must not repoint one of them: neither
	// height is canonical yet, and the earlier one may be the branch a
	// header-only reorg promotes.
	stagedInert := make(map[common.Hash]struct{})
	for i, block := range lookups {
		if block.stored {
			// The body was already on disk and this batch only adds its receipts.
			// A header-only reorg can promote a side block without touching the
			// lookups, so a completed side block with no lookup at all gets an
			// inert one at its own height; the promotion then resolves it. An
			// existing lookup - canonical or inert - is preserved: a different
			// height alone does not make it stale.
			if !canonical[i] {
				for _, hash := range block.txs {
					if _, ok := stagedCanonical[hash]; ok {
						continue
					}
					if _, ok := stagedInert[hash]; ok {
						continue
					}
					if rawdb.ReadTxLookupEntry(bc.db, hash) != nil {
						continue
					}
					rawdb.WriteTxLookupEntry(batch, hash, block.number)
					stagedInert[hash] = struct{}{}
				}
				continue
			}
			for _, hash := range block.txs {
				// The effective lookup is the one already staged in this batch,
				// and it names a canonical block that carries the transaction.
				if _, ok := stagedCanonical[hash]; ok {
					continue
				}
				// Repair only a lookup that no longer resolves on the canonical
				// chain. Completing an earlier block must not repoint a transaction
				// the canonical chain still serves at another height: empty-route
				// system transactions can repeat within one canonical chain. The
				// other occurrence also has to serve a receipt, or the repointed
				// lookup would keep eth_getTransactionReceipt returning nil.
				if number := rawdb.ReadTxLookupEntry(bc.db, hash); number != nil {
					if *number == block.number {
						continue
					}
					if _, ok := resolves[lookupKey{number: *number, hash: hash}]; ok {
						if _, ok := receiptHeights[*number]; ok {
							continue
						}
					}
				}
				rawdb.WriteTxLookupEntry(batch, hash, block.number)
				stagedCanonical[hash] = block.number
			}
			continue
		}
		for _, hash := range block.txs {
			if canonical[i] {
				// The block is canonical at its height, so it is the canonical
				// location of every transaction it carries.
				rawdb.WriteTxLookupEntry(batch, hash, block.number)
				stagedCanonical[hash] = block.number
				continue
			}
			// A side block must not repoint a lookup this batch wrote for a
			// canonical block: the entry is not visible in bc.db yet.
			if _, ok := stagedCanonical[hash]; ok {
				continue
			}
			// Nor one this batch already wrote as an inert side-block repair;
			// neither height is canonical, and the first may be the promoted one.
			if _, ok := stagedInert[hash]; ok {
				continue
			}
			// A side block must not repoint a transaction the canonical chain
			// still serves.
			if number := rawdb.ReadTxLookupEntry(bc.db, hash); number != nil {
				if _, ok := resolves[lookupKey{number: *number, hash: hash}]; ok {
					continue
				}
			}
			rawdb.WriteTxLookupEntry(batch, hash, block.number)
			stagedInert[hash] = struct{}{}
		}
	}
	// A redelivery of complete blocks whose lookups all resolve stages no write.
	// Skipping the empty batch keeps it from failing on a database that refuses
	// writes while it has nothing to write.
	if batch.ValueSize() == 0 {
		return nil
	}
	return batch.Write()
}

// writeBlockWithoutState writes only the block and its metadata to the database,
// but does not write any state. This is used to construct competing side forks
// up to the point where they exceed the canonical total difficulty.
func (bc *BlockChain) writeBlockWithoutState(block *types.Block, td *big.Int) (err error) {
	if bc.insertStopped() {
		return ErrInsertionInterrupted
	}

	batch := bc.db.NewBatch()
	rawdb.WriteTd(batch, block.Hash(), block.NumberU64(), td)
	rawdb.WriteBlock(batch, block)
	if err := batch.Write(); err != nil {
		log.Crit("Failed to write block into disk", "err", err)
	}
	return nil
}

// WriteBlockWithState writes the block and all associated state to the database.
func (bc *BlockChain) WriteBlockWithState(block *types.Block, receipts []*types.Receipt, state *state.StateDB, tradingState *tradingstate.TradingStateDB, lendingState *lendingstate.LendingStateDB) (status WriteStatus, err error) {
	// A closed chain mutex is the local condition InsertChain reports as ErrChainStopped.
	if !bc.chainmu.TryLock() {
		return NonStatTy, ErrChainStopped
	}
	defer bc.chainmu.Unlock()
	return bc.writeBlockWithState(block, receipts, state, tradingState, lendingState)
}

// isGapBlockNumber reports whether num is the gap block of its epoch, at which the masternode
// set for the next epoch is refreshed. It asks exactly what engine_v2.UpdateMasternodes asks
// (params.XDPoSConfig.IsGapBlock), because the three UpdateM1 call sites - writeBlockWithState,
// writeKnownBlock and reorg - turn a rejection from that engine into a log.Crit: a block this
// predicate accepts and the engine refuses halts the node.
//
// The schedule bound `0 < Gap < Epoch` is a startup invariant - params.CheckSchedule runs from
// CheckConfigForkOrder - and IsGapBlock folds every out-of-bound shape into "no gap block". A
// config installed after startup therefore answers false here.
//
// setHeadBeyondRoot asks this predicate to pick the snapshots a rewind deletes; engine_v1 keys
// them by block hash, so a rewound block's snapshot is never loaded again even when it is left
// behind: leaked, not wrong.
func (bc *BlockChain) isGapBlockNumber(num uint64) bool {
	return bc.chainConfig.XDPoS.IsGapBlock(num)
}

// isGapBlock reports whether block is the gap block of its epoch.
func (bc *BlockChain) isGapBlock(block *types.Block) bool {
	return bc.isGapBlockNumber(block.NumberU64())
}

// forkChoiceBeatsHead is the fork-choice rule, in the one place it is written. On XDPoS a block
// that extends the committed block beats a head that does not, whatever their total
// difficulties: v2 blocks all have difficulty 1, so total difficulty alone is chain length, and
// a branch without the committed block can never be final. Otherwise the block beats the head
// with a higher total difficulty than the head's, or an equal one with a higher number. The
// second clause is also the reduction of the selfish-mining vulnerability
// (http://www.cs.cornell.edu/~ie53/publications/btcProcFC.pdf).
//
// writeBlockWithState must ask this function rather than spell the comparison out, or a known
// block could move the head onto a chain an executed block would never be allowed to adopt.
//
// Upstream go-ethereum has no counterpart: its skipBlock decides whether a known block may be
// skipped from the availability of the snapshot state, not from fork choice.
//
// A nil total difficulty on either side is unknown, cannot be compared and is therefore not
// beating the head, on the committed branch or not; block number 0 is the same case.
func (bc *BlockChain) forkChoiceBeatsHead(header *types.Header, td, headTd *big.Int, head *types.Header) bool {
	if header == nil || head == nil || td == nil || headTd == nil || header.Number.Sign() == 0 {
		return false
	}
	if bc.committedBranchBeatsHead(header, head) {
		return true
	}
	if cmp := td.Cmp(headTd); cmp != 0 {
		return cmp > 0
	}
	return header.Number.Uint64() > head.Number.Uint64()
}

// committedBranchBeatsHead reports whether header extends the XDPoS committed block, the block
// itself included, while the canonical head does not. It is false when the engine knows no
// committed block.
//
// Both ancestries are walked by parent links, never read from the canonical index: the index
// does not reliably describe the full-block head's chain, even under the chain mutex. A
// header-only reorg (InsertHeaderChain, which fast sync runs ahead of the blocks it imports)
// rewrites the index without moving the head, and a block that then extends the head writes
// only its own height (writeHeadBlock): the index maps the head's height to the head while the
// heights below it still name the header-only branch. Reading the committed height there would
// roll back a head that carries the commit, or keep a head that does not. header may also be a
// block not yet stored, whose parent is.
//
// The reorg this causes can lower the head as far as the committed block, and has no depth bound:
// past one, the node would stay off its own committed block until that branch became the heavier
// one. It never drops an earlier commit the head's branch carries, because the engine refuses a
// QC that conflicts with its commit; a node that restored no commit at startup has no such floor.
func (bc *BlockChain) committedBranchBeatsHead(header, head *types.Header) bool {
	if header == nil || head == nil {
		return false
	}
	committed := bc.latestCommittedBlock()
	if committed == nil {
		return false
	}
	if header.Number.Uint64() < committed.Number.Uint64() {
		return false
	}
	if head.Number.Uint64() >= committed.Number.Uint64() {
		// A head whose ancestry cannot be walked is not known to be off the branch.
		if onBranch, ok := bc.onCommittedBranch(head, committed); onBranch || !ok {
			return false
		}
	}
	onBranch, _ := bc.onCommittedBranch(header, committed)
	return onBranch
}

// prunedSegmentCanTakeHead reports whether a segment whose ancestors are stored without state
// is worth rebuilding: whether, once executed, it could take the head. tip is the segment's
// last block and td its total difficulty, headTd the head's. That is a segment at least as
// heavy as the head, or one on the committed branch while the head is off it (see
// forkChoiceBeatsHead), however light. A nil total difficulty is unknown: nothing says the
// segment could take the head, so it is not rebuilt.
//
// insertSideChain, the rebuild before verification in insertChain and the single-block path in
// getResultBlockWithTracing all decide with it, so that none of them rebuilds a segment fork
// choice would refuse, or refuses one it would adopt.
func (bc *BlockChain) prunedSegmentCanTakeHead(tip *types.Header, td, headTd *big.Int, head *types.Header) bool {
	if td == nil || headTd == nil {
		return false
	}
	return td.Cmp(headTd) >= 0 || bc.committedBranchBeatsHead(tip, head)
}

// committedAncestryKey keys on hashes only, so a cached answer never goes stale: a new commit
// is asked under a new key.
type committedAncestryKey struct {
	block     common.Hash
	committed common.Hash
}

// onCommittedBranch reports whether header is the committed block or descends from it, walking
// parent links down to the committed height. ok is false when a header on the way is missing,
// and the answer is then unknown rather than "off the branch".
//
// Every header the walk passes shares the answer, since they all have the same ancestor at the
// committed height, so each is cached under its own hash once the walk reaches that height, and
// a walk stops at the first header it finds cached. Without that, a batch of known blocks from a
// third fork - neither the head's branch nor the committed one - walks every block down to the
// committed height in insertChain's skip loop, quadratic in the batch with the chain mutex held.
// A walk that stops at a missing header caches nothing: the header may arrive later.
func (bc *BlockChain) onCommittedBranch(header *types.Header, committed *types.BlockInfo) (onBranch, ok bool) {
	number := committed.Number.Uint64()
	if header.Number.Uint64() < number {
		return false, true
	}
	var (
		hash   = header.Hash()
		walked []common.Hash
		cached bool
	)
	for header.Number.Uint64() > number {
		if onBranch, cached = bc.committedAncestry.Get(committedAncestryKey{hash, committed.Hash}); cached {
			break
		}
		walked = append(walked, hash)
		hash = header.ParentHash
		if header = bc.GetHeader(hash, header.Number.Uint64()-1); header == nil {
			return false, false
		}
	}
	if !cached {
		onBranch = hash == committed.Hash
	}
	// Lowest first: a walk longer than the cache then evicts its lowest headers and keeps the
	// one asked about, which the next block of a batch stops at.
	for i := len(walked) - 1; i >= 0; i-- {
		bc.committedAncestry.Add(committedAncestryKey{walked[i], committed.Hash}, onBranch)
	}
	return onBranch, true
}

// blockTd returns the total difficulty this node stored for block: the one it wrote when it
// executed that block, or nil when it holds no such record.
//
// Both callers pass a block this node already has on disk, so the record they want is the
// block's own, written atomically with its body and receipts (see HasExecutedBlock).
// Recomputing it from the parent's record would read a record this node may have lost, and its
// nil says "cannot be compared" - which forkChoiceBeatsHead cannot tell apart from a block that
// lost fork choice, leaving the head where it is with no trace.
func (bc *BlockChain) blockTd(block *types.Block) *big.Int {
	if block.NumberU64() == 0 {
		return nil
	}
	return bc.GetTd(block.Hash(), block.NumberU64())
}

// isEpochSwitchBlock reports whether block is the epoch switch block of its epoch. A chain
// without XDPoS, and an engine that is not XDPoS, have no epoch switch, which is not an
// error; a failure to decode the header is left to the caller to log.
func (bc *BlockChain) isEpochSwitchBlock(block *types.Block) (bool, error) {
	if bc.chainConfig.XDPoS == nil {
		return false, nil
	}
	engine, ok := bc.Engine().(*XDPoS.XDPoS)
	if !ok {
		return false, nil
	}
	isEpochSwitch, _, err := engine.IsEpochSwitch(block.Header())
	return isEpochSwitch, err
}

// notifyEpochSwitchBlock sends a checkpoint notification when block switches the epoch, so
// that the consensus parameters and the masternode set are refreshed. It is a no-op for
// non-XDPoS chains and for engines that are not XDPoS.
//
// An epoch switch this node cannot read is only logged, never reported as a bad block: no
// block this node stored can fail the read (engine_v2 decodes the same extra fields in
// verifyHeader, outside its fullVerify gate, and engine_v1 never fails it), so reportBlock
// would write a block this node already accepted into the bad-block table.
func (bc *BlockChain) notifyEpochSwitchBlock(block *types.Block) {
	isEpochSwitch, err := bc.isEpochSwitchBlock(block)
	if err != nil {
		log.Error("[notifyEpochSwitchBlock] Error while checking if the incoming block is epoch switch block", "Hash", block.Hash(), "Number", block.Number())
		return
	}
	if isEpochSwitch {
		SignalCheckpoint()
	}
}

// SignalCheckpoint wakes the staking loop without ever blocking the caller. The signal is a
// coalescing wake-up, not a queue: the receiver re-reads the chain head when it runs, so a
// signal already pending covers this epoch switch and dropping this one loses nothing. Every
// sender goes through it - the import paths and reorg hold the chain mutex - so a slow
// receiver must never be able to stall them. See CheckpointCh.
func SignalCheckpoint() {
	select {
	case CheckpointCh <- 1:
	default:
	}
}

// cacheSigningTxs caches the signing transactions of a block that is being
// adopted, so that later epoch lookups do not have to rescan the whole block.
// It is a no-op for non-XDPoS chains and for blocks that do not use TIP signing.
func (bc *BlockChain) cacheSigningTxs(block *types.Block) {
	if bc.chainConfig.XDPoS == nil || !bc.chainConfig.IsTIPSigning(block.Number()) {
		return
	}
	engine, ok := bc.Engine().(*XDPoS.XDPoS)
	if !ok {
		return
	}
	engine.CacheSigningTxs(block.Header().Hash(), block.Transactions())
}

// testHookAfterReorg runs between a successful reorg and the head write that restores the
// canonical marker the reorg deleted. Tests use it to observe that window; it is nil in
// production. The pointer is atomic so a test clearing the hook cannot race with an import
// reading it.
var testHookAfterReorg atomic.Pointer[func()]

// testHookBeforeReceiptBatch runs before a receipt batch and the transaction lookups it
// carries are committed. Tests use it to drive a canonical import into the window between
// the batch being built and its write; it is nil in production.
var testHookBeforeReceiptBatch atomic.Pointer[func()]

// testHookVerifyHeaders stands in for a failure of the engine's batch header verification. A
// non-nil error it returns fails the batch's first header, both in the probe insertChain runs
// before deciding on a rebuild and in the verification that follows. Tests use it to fail a
// batch the way XDPoS does on an epoch switch over a gap block it cannot resolve, which the
// XDPoS faker never does. The argument is the chain verifying, so a parallel test's chain is
// not affected. It is nil in production.
var testHookVerifyHeaders atomic.Pointer[func(bc *BlockChain, headers []*types.Header) error]

// testHookBeforeTracerDrain runs in Stop after tracer admission is closed and the drain
// wait is registered, just before Stop blocks on it. Tests use it to hold a lifecycle open
// and know that Stop has reached the drain. The argument is the chain being stopped, so a
// parallel test's Stop is a no-op for a test that installed the hook. It is nil in
// production.
var testHookBeforeTracerDrain atomic.Pointer[func(*BlockChain)]

// testHookAfterTracerDrain runs in Stop after the drain wait returned and before OnClose.
// Tests use it to tell that Stop really blocked on the admitted lifecycle instead of
// skipping the receive. The argument is the chain being stopped, so a parallel test's Stop
// is a no-op for a test that installed the hook. It is nil in production.
var testHookAfterTracerDrain atomic.Pointer[func(*BlockChain)]

// testHookBeforeSingleBlockTracing runs in the committed single-block insertion path just
// before it enters tracer admission. Tests use it to put a batch import of the same block
// in flight while the single-block call is already past ValidateBody. The argument is the
// chain running the insertion, so a parallel test's import is a no-op for a test that
// installed the hook. It is nil in production.
var testHookBeforeSingleBlockTracing atomic.Pointer[func(*BlockChain)]

// testHookBeforeBatchTracing runs in the batch import path just before it enters tracer
// admission, with chainmu held. Tests use it to hold a batch behind a single-block
// lifecycle tracing the same block. The argument is the chain running the import, so a
// parallel test's import is a no-op for a test that installed the hook. It is nil in
// production.
var testHookBeforeBatchTracing atomic.Pointer[func(*BlockChain)]

// testHookAfterBatchAdmission runs in the batch import path after tracer admission was
// decided and before it waits on traceMu. The traced argument reports whether the lifecycle
// was admitted; a refused admission still fires the hook. Tests use it to observe the
// decision itself instead of the pre-admission window. The argument is the chain running the
// import, so a parallel test's import is a no-op for a test that installed the hook. It is
// nil in production.
var testHookAfterBatchAdmission atomic.Pointer[func(*BlockChain, bool)]

// testHookBeforeSingleBlockMutex runs in the committed single-block insertion path after the
// pre-lifecycle interruption and stored-copy checks and just before it waits on traceMu.
// Tests use it to interrupt a lifecycle that is already queued. The argument is the chain
// running the insertion, so a parallel test's insertion is a no-op for a test that installed
// the hook. It is nil in production.
var testHookBeforeSingleBlockMutex atomic.Pointer[func(*BlockChain)]

// testHookAfterSingleBlockAdmission runs after a committed single-block insertion claimed
// its block and before it waits on traceMu. Tests use it to hold the claim while a batch
// imports the same block. The argument is the chain running the insertion, so a parallel
// test's insertion is a no-op for a test that installed the hook. It is nil in production.
var testHookAfterSingleBlockAdmission atomic.Pointer[func(*BlockChain)]

// testHookAfterSingleBlockTrace runs in insertBlock after the traced execution returned and
// before the block is written or adopted, while the tracer claim on the block is still held.
// Tests use it to hold the single-block import in the lifecycle-to-write gap. The argument
// is the chain running the insertion, so a parallel test's insertion is a no-op for a test
// that installed the hook. It is nil in production.
var testHookAfterSingleBlockTrace atomic.Pointer[func(*BlockChain)]

// adoptHead writes block as the canonical head, reorganising the chain first when block does
// not sit directly on top of current. reorg deliberately leaves the new head to its caller, so
// this is the single place that writes the head after a reorg.
//
// The error is returned unwrapped so each caller can classify it: writeBlockWithState wraps
// errCommittedReorg in ErrLocalInsertRefused; writeKnownBlock passes the two
// chain-inconsistency sentinels up untouched and wraps any other error in
// ErrLocalInsertRefused. Both keep the wrapped error matchable with errors.Is.
//
// critMsg is the caller's own text for the log.Crit below, kept verbatim so the message a
// halted node prints still says which adoption path reached the gap block.
func (bc *BlockChain) adoptHead(block *types.Block, current *types.Header, snap *engine_v2.SnapshotV2, critMsg string) error {
	// A block adopted from disk arrives without a set: the write that stored it wrote the set
	// with its markers, but a rewind can take the snapshot with the head, and this adoption is
	// then the only thing that puts it back. Derive it from the block's own state before the
	// head moves, so a failed derivation still leaves the chain where it was.
	if snap == nil && bc.needsNextEpochSnapshot(block.Number()) {
		statedb, err := bc.StateAt(block.Root())
		if err != nil {
			return fmt.Errorf("failed to open the state of gap block %d (%s) for the masternode update: %w",
				block.NumberU64(), block.Hash().Hex(), err)
		}
		derived, err := bc.nextEpochSnapshotOf(statedb, block.Header())
		if err != nil {
			return err
		}
		snap = derived
	}
	var removed, reborn []*types.Block
	if block.ParentHash() != current.Hash() {
		// The reorg deletes the canonical marker of the head it is about to install, and only
		// the head write below puts it back. Hold the lookup lock across both: a reader
		// admitted in between resolves a retained lookup against the missing marker and reads
		// nil for a transaction the node still serves as canonical.
		bc.txLookupLock.Lock()
		// Hold the committed block from the reorg check to the head write, so no commit is
		// published while this reorg acts on the one it checked: otherwise a block could be
		// committed while canonical and then dropped by this reorg, and neither the check nor
		// processQC would see it. A commit chosen meanwhile is published after the head write,
		// as chosen, even when it is on the dropped branch: the head then stays where this
		// reorg put it until the next block on the committed branch arrives, which
		// forkChoiceBeatsHead adopts. The engine publishes a commit under its own lock, so
		// nothing up to release may call into the engine's lock (see HoldCommittedBlock).
		committed, release := bc.holdCommittedBlock()
		var err error
		removed, reborn, err = bc.reorgLocked(current, block.Header(), committed)
		if err != nil {
			release()
			bc.txLookupLock.Unlock()
			return err
		}
		if hook := testHookAfterReorg.Load(); hook != nil {
			(*hook)()
		}
		bc.writeHeadBlock(block, snap)
		release()
		bc.txLookupLock.Unlock()
	} else {
		// The head write carries the lookups of the new head's transactions. Take
		// the same lock the reorg path takes: a receipt import resolving a
		// side-block lookup must not interleave between this block's lookup write
		// and the canonical markers it belongs to.
		bc.txLookupLock.Lock()
		// The head can trail the committed block, after a repair to the last block with state,
		// and then reaches the committed height by extension rather than by reorg, so the
		// committed block is held and checked here as well.
		committed, release := bc.holdCommittedBlock()
		if committed != nil && committed.Number != nil && current.Number.Cmp(committed.Number) < 0 {
			if err := refuseCommittedReorg(current, nil, []*types.Header{block.Header()}, committed); err != nil {
				release()
				bc.txLookupLock.Unlock()
				return err
			}
		}
		bc.writeHeadBlock(block, snap)
		release()
		bc.txLookupLock.Unlock()
	}
	// The events announce the rewrite, so they go out only once the head they describe is
	// the one the node serves: a subscriber that queries on the event must not read the
	// chain the event just removed. The lock is released above: a subscriber's lookup would
	// otherwise wait on the writer blocked in Feed.Send.
	bc.publishReorgLogs(removed, reborn)
	// A gap block reaching the head still refreshes the masternode set here unless the batch
	// written just above carried it, which is what needsNextEpochSnapshot reports: the v1 set
	// lives in the checkpoint header extra data, and a v2 set just stored must not be read back
	// out of the head state instead.
	//
	// The head is already persisted, so a failure here cannot be rolled back and must halt the
	// node: the next epoch validates against the masternode set, and a missing snapshot is
	// only repaired by Initial -> RepairGapSnapshots on the next start. Retrying is not an
	// option either, the gap block being the head and no longer winning fork choice.
	//
	// The one exception is the engine the set would have to come from: a chain that names
	// XDPoS while running another engine has no set and no epoch to validate one, which is
	// what refreshMasternodesForGapBlock skips rather than halts on.
	bc.refreshMasternodesForGapBlock(block, critMsg)
	return nil
}

// writeKnownBlock adopts an already stored and executed block as the chain head,
// reorganising the chain if it does not sit on top of the current head. It is meant for
// batches the import loop stopped on because they were already known: those blocks are on
// disk with their state, so adopting one is a marker update, not a re-import.
//
// The check at the top repeats what "known" has to mean as a defensive assertion, every
// caller reaching here from a classification that already asked HasExecutedBlock under the
// same chain mutex. It is kept because adopting a block this node never executed would move
// the head without Process and ValidateState running on it; a block that fails it is left
// where it is.
//
// The decision asks forkChoiceBeatsHead, the same rule writeBlockWithState applies to
// executed blocks, so a known block can never be adopted under a rule an executed one would
// have lost. A block that loses fork choice is simply not adopted and not an error. A head
// this node holds no record for is different: the comparison cannot be made at all, so it is
// reported as the local condition headTd raises instead of leaving the head behind.
//
// Upstream go-ethereum has a helper of the same name but writes the head unconditionally:
// here the block must first win fork choice, because a batch can be re-delivered on a branch
// that must not become canonical.
//
// promoted reports whether this adoption put the block on the canonical chain for the first
// time, which decides whether its logs still have to be delivered: a block that was canonical
// before (a rollback re-import) already had them sent, one that was not (a promoted fork)
// never did. adopted is the stored block that became the head, or nil when the chain does not
// adopt this batch: a block hash covers only its header, so a batch can carry any body under
// the header of a stored block, and callers must announce the block this node holds.
func (bc *BlockChain) writeKnownBlock(block *types.Block) (adopted *types.Block, promoted bool, err error) {
	// The batch, single-block and executed paths all answer this before reaching here; the one
	// caller that does not is insertSideChain's adoption of a stored prefix, which is why the
	// check sits here as well: an interrupted chain must not move the head.
	if bc.insertStopped() {
		return nil, false, ErrInsertionInterrupted
	}

	// Assertion, not a decision: both call sites already asked HasExecutedBlock under this
	// chain mutex, so this can only fire if a third caller is added without that step. The
	// shape it keeps out - a block adopted with Process and ValidateState never running on it
	// - is what #2534 was about.
	if !bc.HasExecutedBlock(block.Hash(), block.NumberU64()) {
		// Warn rather than Debug: keeping the head here looks exactly like the stall this
		// adoption path was added to end.
		log.Warn("[writeKnownBlock] refusing to adopt a block this node holds no execution artifacts for",
			"number", block.NumberU64(), "hash", block.Hash(), "root", block.Root())
		return nil, false, nil
	}
	// Adopt the copy this node executed, not the one the batch carried: ValidateBody answers
	// ErrKnownBlock before it compares the body, so the caller's block may carry any body
	// under a stored header, and everything below has to describe the chain this node holds.
	stored := bc.GetBlock(block.Hash(), block.NumberU64())
	if stored == nil {
		// HasExecutedBlock just checked that the block, its state and its receipts are on
		// disk, so this is a pruned or corrupt database rather than a wrong batch.
		log.Warn("[writeKnownBlock] refusing to adopt a block whose body is not on disk",
			"number", block.NumberU64(), "hash", block.Hash())
		return nil, false, nil
	}
	block = stored
	// The marker has to be read before the head moves: reorg rewrites it.
	promoted = bc.GetCanonicalHash(block.NumberU64()) != block.Hash()
	current := bc.CurrentBlock()
	// The total difficulty stored for this very block is read once and reused by the comparison
	// below. It was written with the receipts HasExecutedBlock just checked, so its absence is
	// this node's condition: read as a block that lost fork choice it would leave the head
	// where it is, silently - the stall this adoption path exists to end.
	td := bc.blockTd(block)
	if td == nil {
		return nil, false, storedBlockMissingTdError(block)
	}
	headTd, err := bc.headTd(current)
	if err != nil {
		// The head's record is missing, so the comparison cannot be made at all: reporting it
		// keeps the same missing record from leaving the head behind silently, as it did on
		// the executed path. insertSideChain adopts a stored prefix through this function.
		return nil, false, err
	}
	if !bc.forkChoiceBeatsHead(block.Header(), td, headTd, current) {
		return nil, false, nil
	}
	if err := bc.adoptHead(block, current, nil, "Fail to update masternodes during writeKnownBlock"); err != nil {
		// The two chain-inconsistency sentinels pass through as they are: reorg raises them for
		// a record of this node's own chain that it could not read, and wrapped below they would
		// match ErrLocalInsertRefused first. DescribeLocalInsertFailure answers "the local chain
		// is inconsistent" for these and "cannot be imported" for a refusal, and an operator has
		// to see which of the two this node is in.
		if errors.Is(err, errInvalidOldChain) || errors.Is(err, errInvalidNewChain) {
			return nil, false, err
		}
		// The blocks are already on disk and were executed before; a reorg this node refuses
		// says nothing about the peer that served them.
		return nil, false, fmt.Errorf("%w: %w", ErrLocalInsertRefused, err)
	}
	// Mirror the head side effects of the canonical import path.
	bc.UpdateBlocksHashCache(block)
	bc.cacheSigningTxs(block)
	bc.notifyEpochSwitchBlock(block)
	bc.futureBlocks.Remove(block.Hash())
	return block, promoted, nil
}

// announceKnownBlock returns the events and logs an adopted known block raises: a ChainEvent
// always, because the head moved, and the block's logs only when it is promoted to the
// canonical chain for the first time (a rollback re-import already delivered them).
//
// Subscribers should therefore treat the two as different: the ChainEvent may repeat, the
// logs never do.
func (bc *BlockChain) announceKnownBlock(block *types.Block, promoted bool) ([]interface{}, []*types.Log) {
	var logs []*types.Log
	if promoted {
		logs = bc.collectLogs(block, false)
	}
	return []interface{}{ChainEvent{block, block.Hash(), logs}}, logs
}

// withChainHeadEvent appends the head event of block, unless the events already carry one: a
// batch raises a single head event, for the highest block that moved the head.
//
// The adoption shape that needs it is the segment with blocks left above it: insertSideChain
// adopts the stored prefix and then imports the rest, and that second import raises its own
// head event for a higher block, which would otherwise move the head twice within one batch.
func withChainHeadEvent(events []interface{}, block *types.Block) []interface{} {
	if block == nil {
		return events
	}
	for _, event := range events {
		if _, ok := event.(ChainHeadEvent); ok {
			return events
		}
	}
	return append(events, ChainHeadEvent{block})
}

// headEventSince returns events with the head event of the block this node has moved to since
// before, if it moved at all. A path that moves the head owes subscribers the event even when
// it then fails: the head is where the path left it, not where it started, and a return with
// no event would leave the tx pool and the miner following a head this node has already left.
//
// The callers are the paths that move the head without a batch of their own to announce it
// from: insertSideChain, whose rebuild imports chunks the events of which are dropped, and the
// rebuild insertChain runs before verifying a batch.
func (bc *BlockChain) headEventSince(events []interface{}, before *types.Header) []interface{} {
	head := bc.CurrentBlock()
	if before == nil || head == nil || head.Hash() == before.Hash() {
		return events
	}
	// The head is a marker holding a header, and the event carries the block.
	if moved := bc.GetBlock(head.Hash(), head.Number.Uint64()); moved != nil {
		return withChainHeadEvent(events, moved)
	}
	return events
}

// verifyHeaders runs the engine's batch header verification for insertChain, or the failure
// testHookVerifyHeaders stands in for.
func (bc *BlockChain) verifyHeaders(verifier consensus.ChainReader, headers []*types.Header, seals []bool) (chan<- struct{}, <-chan error) {
	if hook := testHookVerifyHeaders.Load(); hook != nil {
		if err := (*hook)(bc, headers); err != nil {
			results := make(chan error, len(headers))
			results <- err
			for range headers[1:] {
				results <- nil
			}
			return make(chan struct{}), results
		}
	}
	return bc.engine.VerifyHeaders(verifier, headers, seals)
}

// verifyAgainstCanonicalChain runs the header verification the batch would go through anyway,
// ahead of the rebuild decision, and reports whether every header passed. It uses the same
// reader the import hands the engine, so the probe and the verification it precedes resolve
// every lookup the same way - batch blocks included - and it is that verification run early,
// not a weaker stand-in. The caller reuses the pass, nothing being written between the two
// runs, so the same headers are not put through the engine twice.
func (bc *BlockChain) verifyAgainstCanonicalChain(verifier consensus.ChainReader, headers []*types.Header, seals []bool) error {
	abort, results := bc.verifyHeaders(verifier, headers, seals)
	defer close(abort)

	for range headers {
		if err := <-results; err != nil {
			return err
		}
	}
	return nil
}

// writeBlockWithState writes the block and all associated state to the database,
// but is expects the chain mutex to be held.
func (bc *BlockChain) writeBlockWithState(block *types.Block, receipts []*types.Receipt, state *state.StateDB, tradingState *tradingstate.TradingStateDB, lendingState *lendingstate.LendingStateDB) (status WriteStatus, err error) {
	if bc.insertStopped() {
		return NonStatTy, ErrInsertionInterrupted
	}

	// Calculate the total difficulty of the block
	ptd := bc.GetTd(block.ParentHash(), block.NumberU64()-1)
	if ptd == nil {
		// The parent's header is what the verifiers ask for, and a parent this node does not
		// hold is answered with ErrUnknownAncestor before this point - XDPoS does it in its
		// own header verification. A parent that is there while its total difficulty is not
		// is therefore the same read insertSideChain classifies for the same block: a record
		// this node has lost, which is a condition of its database and not of the blocks.
		// Answering ErrUnknownAncestor instead hands the downloader a failure it turns into
		// errInvalidChain, and drops the peer that served a batch this node cannot import -
		// the same peer the missing record would be blamed on with every other peer too.
		if !bc.HasHeader(block.ParentHash(), block.NumberU64()-1) {
			return NonStatTy, consensus.ErrUnknownAncestor
		}
		return NonStatTy, parentMissingTdError(block)
	}
	// Make sure no inconsistent state is leaked during insertion
	externTd := new(big.Int).Add(block.Difficulty(), ptd)

	// The head's total difficulty is read, not assumed away: a record this node is missing
	// is a local condition, not a comparison this block lost. It is read here, before
	// anything is written, for the same reason the parent's total difficulty is asked for
	// above: a missing record must fail the import before the block, its receipts and its
	// state are on disk rather than after.
	currentBlock := bc.CurrentBlock()
	headTd, err := bc.headTd(currentBlock)
	if err != nil {
		return NonStatTy, err
	}

	// Decide whether this block will replace the head before anything is
	// written, because the next-epoch snapshot below must fail before the block
	// reaches the database: a stored block whose head was never advanced is read
	// back as already known by the insertion paths and would not be applied
	// again.
	//
	// The rule itself lives in forkChoiceBeatsHead so that the known-block path adopts a
	// chain exactly when an executed block would, including the same-difficulty split by
	// block number that reduces the vulnerability to selfish mining.
	// Please refer to http://www.cs.cornell.edu/~ie53/publications/btcProcFC.pdf
	canonical := bc.forkChoiceBeatsHead(block.Header(), externTd, headTd, currentBlock)

	// Derive the next-epoch snapshot of a v2 gap block from the state that was
	// just executed, still before the block batch is built: a failed derivation
	// returns here with nothing flushed, so the chain is left exactly where it
	// was instead of pointing at a gap block without a snapshot.
	//
	// The state passed in can no longer serve reads once it is committed below,
	// which is why the derivation happens now rather than after the commit.
	var snap *engine_v2.SnapshotV2
	if canonical && bc.needsNextEpochSnapshot(block.Number()) {
		derived, err := bc.nextEpochSnapshotOf(state, block.Header())
		if err != nil {
			return NonStatTy, err
		}
		snap = derived
	}

	// Irrelevant of the canonical status, write the block itself to the database.
	//
	// Note all the components of block(td, hash->number map, header, body, receipts)
	// should be written atomically. BlockBatch is used for containing all components.
	blockBatch := bc.db.NewBatch()
	rawdb.WriteTd(blockBatch, block.Hash(), block.NumberU64(), externTd)
	rawdb.WriteBlock(blockBatch, block)
	rawdb.WriteReceipts(blockBatch, block.Hash(), block.NumberU64(), receipts)
	rawdb.WritePreimages(blockBatch, state.Preimages())
	// Keep this commit before bc.reorg below and before writeHeadBlock: the head
	// must never point at a block whose body is not on disk yet.
	if err := blockBatch.Write(); err != nil {
		log.Crit("Failed to write block into disk", "err", err)
	}
	// Commit all cached state changes into underlying memory database.
	//
	// A commit this node's own trie database refuses is a condition of this node and not of the
	// blocks: the block has been executed and validated by the time the write is asked for.
	// Reported as it comes out of the commit it is classified as the block's fault, and the
	// downloader drops the peer that served the batch for it - see classifyInsertErr. The cause
	// is kept by wrapping, the shape a refused receipt write of InsertReceiptChain reports, and
	// the trading and lending state commits below say the same thing for the same reason.
	root, err := state.Commit(block.NumberU64(), bc.chainConfig.IsEIP158(block.Number()))
	if err != nil {
		return NonStatTy, wrapLocalCondition(err)
	}

	tradingRoot := common.Hash{}
	if tradingState != nil {
		tradingRoot, err = tradingState.Commit()
		if err != nil {
			return NonStatTy, wrapLocalCondition(err)
		}
	}
	lendingRoot := common.Hash{}
	if lendingState != nil {
		lendingRoot, err = lendingState.Commit()
		if err != nil {
			return NonStatTy, wrapLocalCondition(err)
		}
	}

	engine, _ := bc.Engine().(*XDPoS.XDPoS)
	var tradingTrieDb *trie.Database
	var tradingService utils.TradingService
	var lendingTrieDb *trie.Database
	var lendingService utils.LendingService
	if bc.Config().IsTIPXDCXReceiver(block.Number()) && bc.chainConfig.XDPoS != nil && block.NumberU64() > bc.chainConfig.XDPoS.Epoch && engine != nil {
		tradingService = engine.GetXDCXService()
		if tradingService != nil {
			tradingTrieDb = tradingService.GetStateCache().TrieDB()
		}
		lendingService = engine.GetLendingService()
		if lendingService != nil {
			lendingTrieDb = lendingService.GetStateCache().TrieDB()
		}
	}

	// If we're running an archive node, always flush
	// The trie databases below are this node's as well, so a flush they refuse is reported the
	// same way the commits above are.
	if bc.cacheConfig.TrieDirtyDisabled {
		if err := bc.triedb.Commit(root, false); err != nil {
			return NonStatTy, wrapLocalCondition(err)
		}
		if tradingTrieDb != nil {
			if err := tradingTrieDb.Commit(tradingRoot, false); err != nil {
				return NonStatTy, wrapLocalCondition(err)
			}
		}
		if lendingTrieDb != nil {
			if err := lendingTrieDb.Commit(lendingRoot, false); err != nil {
				return NonStatTy, wrapLocalCondition(err)
			}
		}
	} else {
		// Full but not archive node, do proper garbage collection
		bc.triedb.Reference(root, common.Hash{}) // metadata reference to keep trie alive
		bc.triegc.Push(trieGcEntry{root: root, hash: block.Hash()}, -int64(block.NumberU64()))
		if tradingTrieDb != nil {
			tradingTrieDb.Reference(tradingRoot, common.Hash{})
		}
		if tradingService != nil {
			tradingService.GetTriegc().Push(tradingRoot, -int64(block.NumberU64()))
		}
		if lendingTrieDb != nil {
			lendingTrieDb.Reference(lendingRoot, common.Hash{})
		}
		if lendingService != nil {
			lendingService.GetTriegc().Push(lendingRoot, -int64(block.NumberU64()))
		}
		if current := block.NumberU64(); current > TriesInMemory {
			// Find the next state trie we need to commit
			chosen := current - TriesInMemory
			// Only write to disk if we exceeded our memory allowance *and* also have at
			// least a given number of tries gapped.
			//
			//if tradingTrieDb != nil {
			//	size = size + tradingTrieDb.Size()
			//}
			//if lendingTrieDb != nil {
			//	size = size + lendingTrieDb.Size()
			//}
			var (
				nodes, imgs = bc.triedb.Size()
				limit       = common.StorageSize(bc.cacheConfig.TrieDirtyLimit) * 1024 * 1024
			)
			if nodes > limit || imgs > 4*1024*1024 {
				bc.triedb.Cap(limit - ethdb.IdealBatchSize)
			}
			if bc.gcproc > bc.cacheConfig.TrieTimeLimit || chosen > bc.lastWrite+TriesInMemory {
				// If the header is missing (canonical chain behind), we're reorging a low
				// diff sidechain. Suspend committing until this operation is completed.
				header := bc.GetHeaderByNumber(chosen)
				if header == nil {
					log.Warn("Reorg in progress, trie commit postponed", "number", chosen)
				} else {
					// If we're exceeding limits but haven't reached a large enough memory gap,
					// warn the user that the system is becoming unstable.
					if chosen < bc.lastWrite+TriesInMemory && bc.gcproc >= 2*bc.cacheConfig.TrieTimeLimit {
						log.Info("State in memory for too long, committing", "time", bc.gcproc, "allowance", bc.cacheConfig.TrieTimeLimit, "optimum", float64(chosen-bc.lastWrite)/TriesInMemory)
					}
					// Flush an entire trie and restart the counters. A refusal is logged
					// rather than returned: the block is already on disk, and what is
					// collected here is an older trie rather than its state, which the
					// chain's forward path never asks for again once lastWrite passes it.
					if err := bc.triedb.Commit(header.Root, true); err != nil {
						log.Error("Failed to flush the trie being collected", "number", chosen, "root", header.Root, "err", err)
					}
					bc.lastWrite = chosen
					bc.gcproc = 0
					if tradingTrieDb != nil && lendingTrieDb != nil {
						b := bc.GetBlock(header.Hash(), current-TriesInMemory)
						author, _ := bc.Engine().Author(b.Header())
						oldTradingRoot, _ := tradingService.GetTradingStateRoot(b, author)
						oldLendingRoot, _ := lendingService.GetLendingStateRoot(b, author)
						if err := tradingTrieDb.Commit(oldTradingRoot, true); err != nil {
							log.Error("Failed to flush the trading state trie", "number", chosen, "root", oldTradingRoot, "err", err)
						}
						if err := lendingTrieDb.Commit(oldLendingRoot, true); err != nil {
							log.Error("Failed to flush the lending state trie", "number", chosen, "root", oldLendingRoot, "err", err)
						}
					}
				}
			}
			// Garbage collect anything below our required write retention. The executed marker of
			// a block goes with the state that is dereferenced here: below head-TriesInMemory a
			// marker cannot change any answer on a node that prunes, because HasExecutedBlock asks
			// for the state as well - on the heights whose state the write path dropped, which is
			// what the probe below asks. An archive node never reaches this loop and keeps every marker.
			//
			// Whether the state is gone is asked of the trie database rather than assumed from the
			// height, and the dereference comes first: a root the flush above committed - or an
			// earlier flush, or Cap - stays readable on disk, and a root another queued height
			// still references stays readable in memory, so on those heights the state half of
			// HasExecutedBlock rests on the same read the probe makes, apart from the TIPXDCX conjuncts, and
			// the marker is the half that decides. Under a height-only rule nothing but one height per call
			// would have its state gone, and the markers of the rest would be taken with a state that was still
			// there. Probing makes the two lifetimes the same one on every height. See DeleteExecutedMarker.
			for !bc.triegc.Empty() {
				entry, number := bc.triegc.Pop()
				// The queue is ordered by the negated height, so the height is recovered once for
				// the bound and the report below.
				height := uint64(-number)
				if height > chosen {
					bc.triegc.Push(entry, number)
					break
				}
				bc.triedb.Dereference(entry.root)
				// A refusal is reported and skipped rather than fatal: this height is behind the
				// cursor and will not be asked about again, so the cost is one stale marker and
				// not the block. The commits above are the ones that cannot be skipped.
				if !bc.HasState(entry.root) {
					if err := rawdb.DeleteExecutedMarker(bc.db, entry.hash, height); err != nil {
						log.Error("Failed to delete the executed-block marker", "number", height, "err", err)
					}
				}
			}
			if tradingService != nil {
				for !tradingService.GetTriegc().Empty() {
					tradingRoot, number := tradingService.GetTriegc().Pop()
					if uint64(-number) > chosen {
						tradingService.GetTriegc().Push(tradingRoot, number)
						break
					}
					tradingTrieDb.Dereference(tradingRoot)
				}
			}
			if lendingService != nil {
				for !lendingService.GetTriegc().Empty() {
					lendingRoot, number := lendingService.GetTriegc().Pop()
					if uint64(-number) > chosen {
						lendingService.GetTriegc().Push(lendingRoot, number)
						break
					}
					lendingTrieDb.Dereference(lendingRoot)
				}
			}
		}
	}

	// The marker of this block's execution is written last, once every commit above has
	// succeeded: it is the record HasExecutedBlock answers "this node ran the block" from.
	//
	// Written with the block, its receipts and its total difficulty instead - as it was - it
	// outlived a state, trading, lending or trie commit this node refused. The block then stayed
	// on disk carrying the marker while the state it names never reached the database, and the
	// next delivery of it was answered as known: writeKnownBlock adopted it and moved the head
	// onto a state that is not there, with nothing left that would write it. Written here, a
	// refused commit leaves the block without the marker instead, which is the answer this
	// revision gives a database that predates the marker as well: the block is executed again
	// rather than trusted, and running it is what writes the marker.
	//
	// A crash between the two leaves the same shape, which is why the order is the fail-closed
	// one rather than the reverse. The marker needs its own batch because a database that
	// refuses it must be reported like the commits above: the accessor makes a failed put fatal
	// (log.Crit), and so is the batch that carries the block.
	markerBatch := bc.db.NewBatch()
	rawdb.WriteExecutedMarker(markerBatch, block.Hash(), block.NumberU64())
	if err := markerBatch.Write(); err != nil {
		return NonStatTy, wrapLocalCondition(err)
	}

	// externTd is the block's own total difficulty, accumulated above to be written with the
	// block, and headTd the head's, read before anything was written: asking through
	// blockBeatsHead would look the parent's up a second time for a value this function
	// already holds, and the head's for the one it already read.
	//
	// Reading the head as "does not beat the head" when its record is missing would write
	// the block as a side chain and leave the head where it is, with no error and no log,
	// and every following block would repeat the same silent stall. headTd reports that
	// record being missing instead, and it does so before the write above for the same
	// reason the parent's total difficulty is asked for before it.
	if !canonical {
		status = SideStatTy
	} else {
		status = CanonStatTy
		// adoptHead reorganises the chain and writes the new head together: reorg leaves the
		// head to its caller, so the two must not be split. The next-epoch set derived above
		// travels with the head write inside adoptHead, so a gap block becomes canonical
		// together with the set its epoch switch reads.
		if err := bc.adoptHead(block, currentBlock, snap, "Fail to update masternodes during writeBlockWithState"); err != nil {
			// A reorg refused over the committed block judges this node's commit, not the
			// block: classify it as writeKnownBlock does, so the downloader does not turn it
			// into errInvalidChain and drop the peer, and the block is not recorded as bad.
			if errors.Is(err, errCommittedReorg) {
				return NonStatTy, fmt.Errorf("%w: %w", ErrLocalInsertRefused, err)
			}
			return NonStatTy, err
		}
	}
	// save cache BlockSigners
	bc.cacheSigningTxs(block)
	bc.futureBlocks.Remove(block.Hash())
	return status, nil
}

// addFutureBlock checks if the block is within the max allowed window to get
// accepted for future processing, and returns an error if the block is too far
// ahead and was not added.
func (bc *BlockChain) addFutureBlock(block *types.Block) error {
	max := uint64(time.Now().Unix()) + maxTimeFutureBlocks
	if block.Time() > max {
		// Nothing is wrong with the block, it is this node's clock that cannot place it yet,
		// so the failure must not become an errInvalidChain that drops the peer that served
		// it. The clock is the one local condition a retry repairs, so the sentinel is the
		// retryable one and procFutureBlocks has to keep the block parked.
		return fmt.Errorf("%w: block time %v is more than %ds ahead of the local clock",
			ErrLocalInsertAheadOfClock, block.Time(), maxTimeFutureBlocks)
	}
	bc.futureBlocks.Add(block.Hash(), block)
	return nil
}

// isQueueableImportErr reports whether a batch tail block should be parked in the
// future queue instead of failing the import.
func isQueueableImportErr(err error) bool {
	return errors.Is(err, consensus.ErrUnknownAncestor) || errors.Is(err, consensus.ErrFutureBlock)
}

// queueFutureTail parks the batch tail in the future queue, starting at the given block whose
// verification error err is queueable, and stops at the first block that fails verification
// with a non-queueable error or at the end of the batch. XDPoS v1/v2 (under full verification)
// check the timestamp before the parent lookup, so children of a future block surface as
// ErrFutureBlock; engines that resolve the parent first, or XDPoS without fullVerify, answer
// ErrUnknownAncestor instead, and the loop accepts both.
//
// It returns the block and error that stopped the queueing (stopped/stopErr) and a non-nil
// abortErr when addFutureBlock rejected the enqueue and the import must fail whole. A non-nil
// stopped always comes with a non-nil stopErr: a block left unqueued has passed verification,
// which needs a stored parent - exactly what the block that stopped the queueing cannot have.
//
// Inside insertChain every future block is consumed here, so the sentinel never reaches a
// caller that has to classify it - IsLocalInsertError states the same from the other side.
func (bc *BlockChain) queueFutureTail(it *insertIterator, block *types.Block, err error) (stopped *types.Block, stopErr, abortErr error) {
	for block != nil && isQueueableImportErr(err) {
		if aerr := bc.addFutureBlock(block); aerr != nil {
			return block, err, aerr
		}
		block, err = it.next()
	}
	return block, err, nil
}

// InsertChain attempts to insert the given batch of blocks in to the canonical
// chain or, otherwise, create a fork. If an error is returned it will return
// the index number of the failing block as well an error describing what went
// wrong.
//
// A nil error does not imply every block was written: a tail failing with
// ErrFutureBlock/ErrUnknownAncestor is parked in the future queue and processed later.
//
// A non-nil error does not imply that nothing was written either. The index returned is the
// first block of the batch that did not make it, and the blocks below it have been dealt with
// (imported, skipped as already known, or written as a side entry), their events and logs
// fired with this call. A caller that has to tell a failed batch from one stopped for this
// node's own condition therefore also asks IsLocalInsertError.
//
// After insertion is done, all accumulated events will be fired.
func (bc *BlockChain) InsertChain(chain types.Blocks) (int, error) {
	// Sanity check that we have something meaningful to import
	if len(chain) == 0 {
		return 0, nil
	}

	// Do a sanity check that the provided chain is actually ordered and linked
	for i := 1; i < len(chain); i++ {
		block, prev := chain[i], chain[i-1]
		if block.NumberU64() != prev.NumberU64()+1 || block.ParentHash() != prev.Hash() {
			// Chain broke ancestry, log a messge (programming error) and skip insertion
			log.Error("Non contiguous block insert",
				"number", block.Number(),
				"hash", block.Hash(),
				"parent", block.ParentHash(),
				"prevnumber", prev.Number(),
				"prevhash", prev.Hash())

			return 0, fmt.Errorf("non contiguous insert: item %d is #%d [%x..], item %d is #%d [%x..] (parent [%x..])", i-1, prev.NumberU64(),
				prev.Hash().Bytes()[:4], i, block.NumberU64(), block.Hash().Bytes()[:4], block.ParentHash().Bytes()[:4])
		}
	}

	// Pre-check passed, start the full block imports.
	if !bc.chainmu.TryLock() {
		return 0, ErrChainStopped
	}
	defer bc.chainmu.Unlock()
	n, events, logs, err := bc.insertChain(chain, true)
	bc.PostChainEvents(events, logs)
	return n, err
}

// insertChain is the internal implementation of InsertChain, which assumes that
// 1) chains are contiguous, and 2) The chain mutex is held.
//
// This method is split out so that import batches that require re-injecting
// historical blocks can do so without releasing the lock, which could lead to
// racey behaviour. If a sidechain import is in progress, and the historic state
// is imported, but then new canon-head is added before the actual sidechain
// completes, then the historic state could be pruned again
func (bc *BlockChain) insertChain(chain types.Blocks, verifySeals bool) (n int, events []interface{}, logs []*types.Log, err error) {
	// If the chain is terminating, don't even bother starting up.
	if bc.insertStopped() {
		// Report the interruption rather than a success: nothing was imported, and the
		// downloader recognises this sentinel and does not blame the peer.
		return 0, nil, nil, ErrInsertionInterrupted
	}

	// Start a parallel signature recovery (signer will fluke on fork transition, minimal perf loss)
	SenderCacher().RecoverFromBlocks(types.MakeSigner(bc.chainConfig, chain[0].Number()), chain)

	// A queued approach to delivering events. This is generally
	// faster than direct delivery and requires much less mutex
	// acquiring.
	var (
		stats         = insertStats{startTime: mclock.Now()}
		lastCanon     *types.Block
		coalescedLogs []*types.Log
	)
	events = make([]interface{}, 0, len(chain))
	// Fire a single chain head event if we've progressed the chain. It is deferred because a
	// batch can fail after it has moved the head - a block that fails execution, or a state
	// this node cannot open - while the prefix that made it in was already announced through
	// its ChainEvents, so subscribers would hear about the prefix and never about the head.
	// Ported from go-ethereum #19396, which fires from a defer for the same reason; here it is
	// queued into the events the caller posts, since this fork uses PostChainEvents.
	//
	// The results are named for this reason: a return hands the caller the slice header it
	// evaluated, so appending from the defer would not reach the caller.
	defer func() {
		if lastCanon != nil && bc.CurrentBlock().Hash() == lastCanon.Hash() {
			log.Debug("New ChainHeadEvent ", "number", lastCanon.NumberU64(), "hash", lastCanon.Hash())
			events = withChainHeadEvent(events, lastCanon)
		}
	}()
	// Start the parallel header verifier
	headers := make([]*types.Header, len(chain))
	seals := make([]bool, len(chain))

	for i, block := range chain {
		headers[i] = block.Header()
		seals[i] = verifySeals
		bc.downloadingBlock.Add(block.Hash(), struct{}{})
	}
	// The marks only keep the fetcher off the blocks this call is importing, so they cover
	// this call and nothing else: a block that left insertChain, imported or not, is not
	// being downloaded any more. Clearing them on the way out is what stops a later
	// delivery of the same block from being answered by the mark alone - insertBlock reads
	// it before anything else and reports success without touching the head, which a block
	// that left this call has no reason to get, and which is enough to keep a head that
	// sits below an already executed block from advancing.
	defer func() {
		for _, block := range chain {
			bc.downloadingBlock.Remove(block.Hash())
		}
	}()
	// The ancestors this batch is verified against can be stored without state: the downloader
	// resumes above the highest stored block, which insertSideChain may have written without
	// state. XDPoS resolves an ancestor by canonical number while verifying an epoch switch -
	// the gap block, through the snapshot walk - so such a batch fails verification on a header
	// this node cannot resolve, before ValidateBody can report ErrPrunedAncestor and hand the
	// batch to insertSideChain. That failure names no block of the batch, so it used to be
	// recorded as one and to drop the peer.
	//
	// The rebuild only pays off when the verification depends on those ancestors, so the batch
	// is probed once with the real verification's reader, and the ancestors are rebuilt only
	// when that fails: a batch that verifies there is left to the paths below, insertSideChain
	// included, whose two-phase order (write the segment, rebuild after a clean scan) must stay.
	// The probe reuses that reader so that a batch it passed needs no second run - see
	// verifyAgainstCanonicalChain.
	verifier := consensus.ChainReader(bc)
	if _, ok := bc.engine.(*XDPoS.XDPoS); ok {
		verifier = XDPoS.NewVerifyHeadersChainReader(bc, headers, chain)
	}
	// verificationDone is set when the probe below ran the whole batch through the engine and
	// every header passed: those are this import's results, and running again would repeat it.
	verificationDone := false
	if num := chain[0].NumberU64(); num > 0 {
		if parent := bc.GetHeader(chain[0].ParentHash(), num-1); bc.ancestorNeedsRebuild(parent) {
			if probeErr := bc.verifyAgainstCanonicalChain(verifier, headers, seals); probeErr != nil {
				before := bc.CurrentBlock()
				var shouldRebuild bool
				if bc.chainConfig.IsSubnet() {
					// On a subnet the rebuild is not gated on this batch outweighing the head
					// when the probe failed for want of a gap snapshot:
					// the block after a gap block verifies its NextValidators against the
					// snapshot built from that gap block's state, and full sync cuts a fork
					// right after every gap block and right before every epoch switch
					// (splitBlocksForVerification). The segment right above a stateless gap
					// block can therefore be lighter than the head while the heavier tip sits
					// in a later segment, which is only fetched once this one is imported;
					// gating here would fail the same segment on every retry. The ancestors are
					// imported through insertChain, which keeps them as a side chain unless they
					// outweigh the head, so fork choice is unchanged. Any other probe failure,
					// such as a bad seal, is left to the verification below, so a junk block
					// on a stateless side block cannot make this node re-execute its
					// ancestors. A parent without a total difficulty record is left there too:
					// the verification reports the missing record the way every other read of
					// it does. A parent below the canonical committed block is skipped as well,
					// canonical or not, and so is a sibling of that block: a new child of either
					// forks below finality and can never be adopted. The seal check does not
					// cover an epoch switch here, because it is verified against the
					// validators the header lists itself.
					if parentNum := parent.Number.Uint64(); errors.Is(probeErr, consensus.ErrGapSnapshotUnavailable) && bc.GetTd(parent.Hash(), parentNum) != nil {
						committed, ok := bc.canonicalCommittedNumber()
						shouldRebuild = !ok || parentNum > committed || (parentNum == committed && bc.GetCanonicalHash(parentNum) == parent.Hash())
					}
				} else {
					headTd, tdErr := bc.headTd(before)
					if tdErr != nil {
						return 0, nil, nil, tdErr
					}
					// Ancestors that could not take the head are left alone: rebuilt, they would only
					// be a side chain, and the batch goes on to the verification below, which reports
					// what it fails on.
					shouldRebuild = bc.prunedSegmentCanTakeHead(parent, bc.GetTd(parent.Hash(), parent.Number.Uint64()), headTd, before)
				}
				if shouldRebuild {
					rebuiltEvents, rebuiltLogs, rebuildErr := bc.reimportPrunedAncestors(parent)
					// The rebuild imports the ancestors through the normal path, so it can move the
					// head before this batch is verified. Its head event is left to the deferred
					// announcement below; whatever else it reported travels with this batch's events.
					for _, event := range rebuiltEvents {
						if ev, ok := event.(ChainHeadEvent); ok {
							lastCanon = ev.Block
							continue
						}
						events = append(events, event)
					}
					// The rebuilt logs join the ones this batch collects: every return below hands back
					// coalescedLogs, so a local result would drop them on the way out.
					coalescedLogs = append(coalescedLogs, rebuiltLogs...)
					if rebuildErr != nil {
						// The rebuild can stop half way - a stored ancestor that fails verification,
						// a chain shutting down - and the head it moved to is still the head. The
						// deferred announcement only covers returns past this point, so the event is
						// appended here, from the block the rebuild left behind.
						return 0, bc.headEventSince(events, before), coalescedLogs, rebuildErr
					}
				}
			} else {
				// Every header passed against this node's chain as it stands, so no rebuild is
				// needed and this run has already done the import's verification.
				verificationDone = true
			}
		}
	}
	var results <-chan error
	if verificationDone {
		// Hand the iterator the same all-clear the engine would have produced rather than run
		// the batch again: XDPoS header verification carries signature recovery and snapshot
		// resolution, and a batch can hold maxResultsProcess (2048) blocks. Nothing was written
		// between the probe and here, so the two verdicts cannot differ.
		reused := make(chan error, len(headers))
		for range headers {
			reused <- nil
		}
		close(reused)
		results = reused
	} else {
		abort, verifyResults := bc.verifyHeaders(verifier, headers, seals)
		defer close(abort)
		results = verifyResults
	}
	// Peek the error for the first block to decide the directing import logic
	it := newInsertIterator(chain, results, bc.validator)

	block, err := it.next()
	switch {
	// First block is pruned, insert as sidechain and reorg only if TD grows enough
	case errors.Is(err, consensus.ErrPrunedAncestor):
		return bc.insertSideChain(block, it, verifySeals)

	// First block is future, shove it (and all children) to the future queue (unknown ancestor)
	case errors.Is(err, consensus.ErrFutureBlock) || (errors.Is(err, consensus.ErrUnknownAncestor) && bc.futureBlocks.Contains(it.first().ParentHash())):
		stopped, stopErr, abortErr := bc.queueFutureTail(it, block, err)
		if abortErr != nil {
			return it.index, events, coalescedLogs, abortErr
		}
		// The queueing stopped at a block that failed verification with a non-queueable
		// error. Record the reject like the tail path below: classifyInsertErr is what says
		// the local conditions and a future timestamp are legitimate states.
		bc.reportBlockIfFault(stopped, stopErr)
		return it.index, events, coalescedLogs, stopErr

	// First block (and state) is known
	//   1. We did a roll-back, and should now do a re-import
	//   2. The block is stored as a sidechain, and is lying about it's stateroot, and passes a stateroot
	// 	    from the canonical chain, which has not been verified.
	case errors.Is(err, ErrKnownBlock):
		// Skip all known blocks that the chain would not adopt anyway, comparing each against
		// the current head. Nothing in the loop moves the head, so the head and its total
		// difficulty are read once for the whole run, and a block's own record once for the
		// two questions asked about it: re-delivering thousands of known blocks would
		// otherwise pay two lookups per block.
		// A head this node holds no record for cannot be compared against, and reading that
		// as "does not beat the head" would silently report every known block as one it would
		// not adopt. The missing record is this node's condition, so it is reported as one.
		head := bc.CurrentBlock()
		headTd, headErr := bc.headTd(head)
		if headErr != nil {
			return it.index, events, coalescedLogs, headErr
		}
		for block != nil && errors.Is(err, ErrKnownBlock) {
			// The block's total difficulty is read once for both questions below: whether it
			// can be compared at all, and whether it wins fork choice.
			td := bc.blockTd(block)
			// blockTd answers nil for two different things: a block this node holds no record
			// for, and the genesis block. The rule below folds both into "does not beat the
			// head", but only the first is this node's condition - report it, and leave the
			// genesis block to the skip the rule gives it.
			if block.NumberU64() != 0 && td == nil {
				return it.index, events, coalescedLogs, storedBlockMissingTdError(block)
			}
			// A block that wins fork choice stops the skip here: the import loop below adopts
			// it with writeKnownBlock and carries on with the rest of the batch.
			if bc.forkChoiceBeatsHead(block.Header(), td, headTd, head) {
				break
			}
			// A known block that loses fork choice is dropped rather than left parked, where
			// procFutureBlocks would re-verify it on every tick. The verdict can still change
			// (the commit can move onto the block's branch), but a tick does not change it: a
			// later delivery does. ErrKnownBlock means the block and its state are on disk, so
			// a batch carrying it again adopts it on this very path, and a descendant that wins
			// fork choice takes it in through its reorg.
			//
			// Counted above the head only, as in the import loop below: a known block below
			// it is the routine skip of an already canonical block. The meter is what makes a
			// stalled sync visible, so it must not be paid for by every re-delivered range.
			bc.futureBlocks.Remove(block.Hash())
			if block.NumberU64() > head.Number.Uint64() {
				blockKnownNotAdoptedMeter.Mark(1)
			}
			stats.ignored++
			block, err = it.next()
		}
		// A stop of this loop is left to the tail of the import loop below, which reports the
		// block it ended on through the same table; reporting it here as well would write the
		// same bad block twice, since reportBlock overwrites the entry and increments again.
		// A known block that wins fork choice is not skipped: it falls through to the import
		// loop below, which adopts it with writeKnownBlock and carries on with the batch.

	// Some other error occurred, abort
	case err != nil:
		// The table decides whether the block is at fault, as it does for the two queue-stop
		// paths. That keeps the "is this a bad block" answer in one place now that a local
		// sentinel - consensus.ErrMissingPenaltyBlock - is reachable from verification.
		bc.reportBlockIfFault(block, err)
		return it.index, events, coalescedLogs, err
	}

	// Whether this batch has already logged a block it refuses to adopt: the meter counts them,
	// the log names one per batch. See the adoption branch of the import loop.
	notAdoptedWarned := false

	// No validation errors for the first block (or chain prefix skipped)
	for ; block != nil && (err == nil || errors.Is(err, ErrKnownBlock)); block, err = it.next() {
		// If the chain is terminating, stop processing blocks
		if bc.insertStopped() {
			log.Debug("Premature abort during blocks processing")
			// Report the interruption instead of leaving err nil: InterruptInsert documents
			// that insertion methods return ErrInsertionInterrupted, and the caller would
			// otherwise believe the remaining blocks were imported.
			err = ErrInsertionInterrupted
			break
		}
		// If the header is a banned one, straight out abort
		if BadHashes[block.Hash()] {
			bc.reportBlock(block, nil, ErrDenylistedHash)
			return it.index, events, coalescedLogs, ErrDenylistedHash
		}
		// The block and its state are already stored, so re-executing would only reproduce
		// what is on disk. It still has to become the head, but only if it wins the same fork
		// choice an executed block would.
		if errors.Is(err, ErrKnownBlock) {
			log.Debug("Writing previously known block", "number", block.Number(), "hash", block.Hash())
			adoptedBlock, promoted, adoptErr := bc.writeKnownBlock(block)
			if adoptErr != nil {
				return it.index, events, coalescedLogs, adoptErr
			}
			if adoptedBlock == nil {
				// The block is executed and on disk, this node simply does not adopt this
				// branch. The batch still reports success, so the count is the only trace of a
				// sync that keeps delivering ranges without the head moving.
				//
				// Counted above the head only, like the skip loop above: a known block below it
				// is the routine skip of an already canonical block.
				//
				// Drop it from the future queue for the reason the skip loop above gives.
				bc.futureBlocks.Remove(block.Hash())
				// The head is read once for the fork-choice meter and the log below: the two
				// cannot disagree about which head the batch failed to beat. It is nil only
				// before the genesis block this node stores at construction is in place, when
				// no import path can run; the check is what keeps the log from dereferencing
				// it there.
				if head := bc.CurrentBlock(); head != nil {
					if block.NumberU64() > head.Number.Uint64() {
						blockKnownNotAdoptedMeter.Mark(1)
					}
					// The log tells once per batch what the meter counts per block: a
					// re-delivered range takes this path for every block above the head.
					if !notAdoptedWarned {
						log.Warn("Batch is already imported but does not beat the head",
							"head", head.Number, "batch", block.Number())
						notAdoptedWarned = true
					}
				}
				stats.ignored++
				continue
			}
			// The head has advanced, so consumers of chain events must be notified
			// even for an adopted known block - and with the stored block, not with the
			// one the batch handed in. See writeKnownBlock.
			blockEvents, blockLogs := bc.announceKnownBlock(adoptedBlock, promoted)
			events = append(events, blockEvents...)
			coalescedLogs = append(coalescedLogs, blockLogs...)
			stats.processed++
			lastCanon = adoptedBlock
			continue
		}
		// Retrieve the parent block and it's state to execute on top
		start := time.Now()
		parent := it.previous()
		if parent == nil {
			parent = bc.GetHeader(block.ParentHash(), block.NumberU64()-1)
		}
		// Create a new statedb using the parent block and report an error if it fails.
		//
		// stateErr rather than err: err is the loop's own - the loop condition and the post
		// statement carry it, and the ErrInsertionInterrupted assignment above writes it.
		// The two are different values and have to keep different names.
		statedb, stateErr := state.NewWithChainConfig(parent.Root, bc.stateCache, bc.chainConfig)
		if stateErr != nil {
			// Opening the state is answered by this node's own trie database, and the
			// parent is one this node has just validated - ValidateBody asks for its state
			// before the loop gets here - so a parent state that no longer opens is a
			// missing or corrupt trie node, or a prune that got in between the two reads.
			// Reported as it comes out of state.NewWithChainConfig it is classified as the
			// batch's fault, and the downloader drops the peer that served it.
			return it.index, events, coalescedLogs, wrapLocalCondition(stateErr)
		}

		// If we have a followup block, run that against the current state to pre-cache
		// transactions and probabilistically some of the account/storage trie nodes.
		var followupInterrupt atomic.Bool
		if bc.cacheConfig.TrieCleanPrefetch {
			if followup, err := it.peek(); followup != nil && err == nil {
				// Prefetching is best effort: when the throwaway state cannot
				// be opened the block is imported without it, so only start
				// the prefetch on success.
				if throwaway, prefetchErr := state.NewWithChainConfig(parent.Root, bc.stateCache, bc.chainConfig); prefetchErr == nil {
					go func(start time.Time, followup *types.Block, throwaway *state.StateDB, interrupt *atomic.Bool) {
						// Disable tracing for prefetcher executions.
						vmCfg := bc.vmConfig
						vmCfg.Tracer = nil
						bc.prefetcher.Prefetch(followup, throwaway, vmCfg, interrupt)

						blockPrefetchExecuteTimer.Update(time.Since(start))
						if interrupt.Load() {
							blockPrefetchInterruptMeter.Mark(1)
						}
					}(time.Now(), followup, throwaway, &followupInterrupt)
				}
			}
		}

		// The traced section of block import.
		res, err := bc.processBlock(block, parent, statedb)
		followupInterrupt.Store(true)
		if err != nil {
			return it.index, events, coalescedLogs, err
		}
		// Report the import stats before returning the various results
		stats.processed++
		stats.usedGas += res.usedGas

		switch res.status {
		case CanonStatTy:
			log.Debug("Inserted new block from downloader", "number", block.Number(), "hash", block.Hash(), "uncles", len(block.Uncles()),
				"txs", len(block.Transactions()), "gas", block.GasUsed(), "elapsed", common.PrettyDuration(time.Since(start)))

			coalescedLogs = append(coalescedLogs, res.logs...)
			events = append(events, ChainEvent{block, block.Hash(), res.logs})
			lastCanon = block

			// Only count canonical blocks for GC processing time
			bc.gcproc += res.procTime
			bc.UpdateBlocksHashCache(block)
		case SideStatTy:
			log.Debug("Inserted forked block from downloader", "number", block.Number(), "hash", block.Hash(), "diff", block.Difficulty(), "elapsed",
				common.PrettyDuration(time.Since(start)), "txs", len(block.Transactions()), "gas", block.GasUsed(), "uncles", len(block.Uncles()))
			events = append(events, ChainSideEvent{block})
			bc.UpdateBlocksHashCache(block)
		}

		dirty, _ := bc.triedb.Size()
		stats.report(chain, it.index, dirty)
		bc.notifyEpochSwitchBlock(block)
	}

	// The loop can also end on a block of its own: the post statement advanced onto the next
	// block of the batch and that block failed header verification or body validation. The loop
	// body only ever sees blocks that passed, so nothing has recorded this one yet. The caller
	// blames the peer for the error the loop ended on, and the block it is blamed for belongs in
	// the bad-block database, not only in what the caller is told about the failure.
	//
	// The guard is what says "the loop ended on a block, on an error": a drained batch ends with
	// a nil block and a nil error, and classifyInsertErr answers no for a known block and for
	// every local sentinel the loop can break on, so those are no-ops here.
	if err != nil && block != nil {
		bc.reportBlockIfFault(block, err)
	}

	// Any blocks remaining here? The only ones we care about are the future ones.
	//
	// Only a future block is parked here, unlike the first-block case of the switch above,
	// which also accepts ErrUnknownAncestor when the parent is itself parked. This gate does
	// not need that case: a batch is contiguous, so chain[i]'s parent is the chain[i-1] that
	// was imported just before it, and the parent lookup cannot fail in the middle of it. A
	// block that cannot be linked here therefore is not a future block, and reporting it is
	// what lets the downloader hold the peer to it.
	if block != nil && errors.Is(err, consensus.ErrFutureBlock) {
		var abortErr error
		block, err, abortErr = bc.queueFutureTail(it, block, err)
		if abortErr != nil {
			return it.index, events, coalescedLogs, abortErr
		}
		// The queueing stopped at a block that failed verification with a non-queueable
		// error. Record the reject like the first-block failure path: classifyInsertErr is
		// what says the local conditions and a future timestamp are legitimate states.
		bc.reportBlockIfFault(block, err)
		// A stop on ErrKnownBlock is reported instead of adopted here, and this tail is the
		// only place the sentinel can leave insertChain: the loop above consumes every known
		// block it meets. That block is on disk with its state and the head sits below it, so
		// the next batch picks it up, takes the ErrKnownBlock case above and adopts it. Adding
		// a second adoption site would buy nothing for a shape the downloader does not produce
		// (its batches are contiguous and split at gap blocks), and the sentinel is local, so
		// the downloader ends the cycle instead of blaming the peer.
		//
		// Reaching this tail takes a block dated ahead of this node's clock, which is what
		// parked the queueing: the file importers replay historical blocks and never meet the
		// shape.
	}

	// The head event is raised by the defer above, on the way out, for the reason stated
	// there: it has to reach subscribers even when the batch failed after moving the head.
	//
	// Surface what stopped the batch before the caller turns it into a peer drop: the
	// downloader only logs this at debug level, which used to leave no usable trace.
	//
	// Only a failure the caller will blame on the peer is worth a warning. A local condition
	// says nothing about the blocks, and the downloader ends the cycle for it
	// instead of dropping the peer - the same predicate as the reportBlock exclusion above.
	if err != nil && block != nil && !IsLocalInsertError(err) {
		log.Warn("Blockchain import aborted", "number", block.Number(), "hash", block.Hash(),
			"index", it.index, "batch", len(chain), "err", err)
	}
	return it.index, events, coalescedLogs, err
}

// blockProcessingResult is a summary of block processing
// used for updating the stats.
type blockProcessingResult struct {
	usedGas  uint64
	procTime time.Duration
	status   WriteStatus
	logs     []*types.Log
}

// blockEndError reports err as the live-tracer outcome of block. An error that
// left the block executed on disk (a commit after the block was written refused)
// still leaves a complete per-block trace, so the lifecycle must publish it
// instead of discarding the record as a partial execution.
func (bc *BlockChain) blockEndError(block *types.Block, err error) error {
	if err != nil && bc.HasExecutedBlock(block.Hash(), block.NumberU64()) {
		return nil
	}
	return err
}

// processBlock executes and validates the given block. If there was no error
// it writes the block and associated state to database.
func (bc *BlockChain) processBlock(block *types.Block, parent *types.Header, statedb *state.StateDB) (_ *blockProcessingResult, blockEndErr error) {
	var (
		err       error
		startTime = time.Now()
	)
	// The live tracer is shared by every import path. The batch import holds chainmu
	// here, while the single-block insertion path traces before it takes chainmu and
	// releases traceMu first; one lifecycle at a time keeps that path out of this
	// block's callbacks, and the lock order is chainmu then traceMu. Admission comes
	// first so Stop waits for a lifecycle that is still queued on traceMu.
	vmCfg := bc.vmConfig
	traced := false
	if bc.logger != nil {
		if hook := testHookBeforeBatchTracing.Load(); hook != nil {
			(*hook)(bc)
		}
		traced = bc.traceGate.enter(block.Hash())
		if hook := testHookAfterBatchAdmission.Load(); hook != nil {
			(*hook)(bc, traced)
		}
		if traced {
			defer bc.traceGate.leave(block.Hash())
			bc.traceMu.Lock()
			defer bc.traceMu.Unlock()
			// A stop can land while this lifecycle waits for the mutex. Starting
			// callbacks and executing now would only be refused at the write, and
			// shutdown would wait for that execution, so answer the interruption
			// before the lifecycle starts.
			if bc.insertStopped() {
				return nil, ErrInsertionInterrupted
			}
		} else {
			// Shutdown closed admission: run the block without the live tracer rather
			// than deliver callbacks after OnClose.
			vmCfg.Tracer = nil
		}
	}
	// TODO(daniel): implement CurrentFinalBlock() and CurrentSafeBlock(), ref PR #29189
	if traced && bc.logger.OnBlockStart != nil {
		td := bc.GetTd(block.ParentHash(), block.NumberU64()-1)
		bc.logger.OnBlockStart(tracing.BlockEvent{
			Block: block,
			TD:    td,
			// Finalized: bc.CurrentFinalBlock(),
			// Safe:      bc.CurrentSafeBlock(),
		})
	}
	if traced && bc.logger.OnBlockCommitted != nil {
		// Registered before OnBlockEnd so the deferred order delivers the execution
		// end first and the commit outcome second, still under traceMu.
		defer func() {
			bc.logger.OnBlockCommitted(block.Hash(), bc.blockEndError(block, blockEndErr))
		}()
	}
	if traced && bc.logger.OnBlockEnd != nil {
		defer func() {
			bc.logger.OnBlockEnd(bc.blockEndError(block, blockEndErr))
		}()
	}

	// Process block using the parent state as reference point.
	pstart := time.Now()
	isTIPXDCXReceiver := bc.Config().IsTIPXDCXReceiver(block.Number())
	tradingState, lendingState, err := bc.processTradingAndLendingStates(isTIPXDCXReceiver, block, parent, statedb)
	if err != nil {
		bc.reportBlock(block, nil, err)
		return nil, err
	}
	feeCapacity := statedb.GetTRC21FeeCapacityFromStateWithCache(parent.Root)
	receipts, logs, usedGas, err := bc.processor.Process(block, statedb, tradingState, vmCfg, feeCapacity)
	if err != nil {
		if classifyInsertErr(err).badBlock {
			bc.reportBlock(block, receipts, err)
		}
		return nil, err
	}
	ptime := time.Since(pstart)

	vstart := time.Now()
	// Validate the state using the default validator
	err = bc.validator.ValidateState(block, statedb, receipts, usedGas)
	if err != nil {
		bc.reportBlock(block, receipts, err)
		return nil, err
	}
	vtime := time.Since(vstart)
	proctime := time.Since(startTime) // processing + validation

	// Update the metrics touched during block processing and validation
	accountReadTimer.Update(statedb.AccountReads)                                     // Account reads are complete(in processing)
	storageReadTimer.Update(statedb.StorageReads)                                     // Storage reads are complete(in processing)
	accountUpdateTimer.Update(statedb.AccountUpdates)                                 // Account updates are complete(in validation)
	storageUpdateTimer.Update(statedb.StorageUpdates)                                 // Storage updates are complete(in validation)
	accountHashTimer.Update(statedb.AccountHashes)                                    // Account hashes are complete(in validation)
	storageHashTimer.Update(statedb.StorageHashes)                                    // Storage hashes are complete(in validation)
	triedbCommitTimer.Update(statedb.TrieDBCommits)                                   // Triedb commits are complete, we can mark them
	triehash := statedb.AccountHashes + statedb.StorageHashes                         // The time spent on tries hashing
	trieUpdate := statedb.AccountUpdates + statedb.StorageUpdates                     // The time spent on tries update
	blockExecutionTimer.Update(ptime - (statedb.AccountReads + statedb.StorageReads)) // The time spent on EVM processing
	blockValidationTimer.Update(vtime - (triehash + trieUpdate))                      // The time spent on block validation

	// Write the block to the chain and get the status.
	var (
		wstart = time.Now()
		status WriteStatus
	)
	status, err = bc.writeBlockWithState(block, receipts, statedb, tradingState, lendingState)
	if err != nil {
		return nil, err
	}
	// Update the metrics touched during block commit
	accountCommitTimer.Update(statedb.AccountCommits) // Account commits are complete, we can mark them
	storageCommitTimer.Update(statedb.StorageCommits) // Storage commits are complete, we can mark them

	blockWriteTimer.Update(time.Since(wstart) - statedb.AccountCommits - statedb.StorageCommits)
	elapsed := time.Since(startTime) + 1 // prevent zero division
	blockInsertTimer.Update(elapsed)

	return &blockProcessingResult{usedGas: usedGas, procTime: proctime, status: status, logs: logs}, nil
}

// headTd reads the total difficulty of head. A head this node holds no record for is reported as a
// local condition instead of dereferenced - big.Int panics on a nil receiver, and a missing record
// for our own head is this node's condition, not the blocks' - which keeps it out of the
// peer-blame and bad-block paths of the classification.
func (bc *BlockChain) headTd(head *types.Header) (*big.Int, error) {
	if head == nil {
		return nil, localConditionf("no head block")
	}
	td := bc.GetTd(head.Hash(), head.Number.Uint64())
	if td == nil {
		return nil, localConditionf("no total difficulty for head %d (%v)", head.Number.Uint64(), head.Hash())
	}
	return td, nil
}

// canonicalCommittedNumber returns the height of the XDPoS v2 committed block when that block is
// on the canonical chain, or false when the engine is not XDPoS v2, has not committed a block yet
// (startup, v1 range), or committed a block off the canonical chain.
//
// The last case matters: processQC looks a certified header up by hash, so a QC for another fork
// commits a block of that fork. reorg refuses only to remove the committed block from the
// canonical chain, and with that block off it, it still lets this node move over to its fork.
// Gating on height alone would then refuse the very reorg that brings the node back.
func (bc *BlockChain) canonicalCommittedNumber() (uint64, bool) {
	info := bc.latestCommittedBlock()
	if info == nil {
		return 0, false
	}
	number := info.Number.Uint64()
	if bc.GetCanonicalHash(number) != info.Hash {
		return 0, false
	}
	return number, true
}

// insertSideChain is called when an import batch hits upon a pruned ancestor
// error, which happens when a sidechain with a sufficiently old fork-block is
// found.
//
// The method writes all (header-and-body-valid) blocks to disk, then tries to
// switch over to the new chain if the TD exceeded the current chain.
//
// verifySeals is the level the batch was verified at. The blocks the scan never reaches are
// remote data this node holds no verification result for, so they are verified at that same
// level when imported below; only the blocks read back out of the local database are
// re-imported with it off. Every index it returns is relative to the batch the caller handed
// in, never to a segment rebuilt from stored ancestors.
//
// The head this call moves is announced on the way out, whatever the call returns: the rebuilt
// segment is imported in chunks and every chunk but the last drops its events, so a rebuild
// that moved the head and then stopped would leave subscribers on a head this node has already
// left. A return that already carries events wins, since a batch raises one head event.
func (bc *BlockChain) insertSideChain(block *types.Block, it *insertIterator, verifySeals bool) (n int, events []interface{}, logs []*types.Log, err error) {
	// The head this call started from. InsertChain holds the chain mutex across the whole
	// call, so nothing else can move the head between the two reads.
	//
	// Every head this call reports or compares against comes from here - the fork-choice
	// meter and the two warnings below, and current. It cannot be nil on an import path:
	// the genesis block is stored before one can run. That is why only some of those sites
	// check it; the checks are defensive, not a licence for the others to assume nil.
	before := bc.CurrentBlock()
	defer func() {
		events = bc.headEventSince(events, before)
	}()
	var (
		externTd *big.Int
		current  = before.Number.Uint64()
	)
	// The first sidechain block error is already verified to be ErrPrunedAncestor.
	// Since we don't import them here, we expect ErrUnknownAncestor for the remaining
	// ones. Any other errors means that the block is invalid, and should not be written
	// to disk.
	err = consensus.ErrPrunedAncestor
	for ; block != nil && (errors.Is(err, consensus.ErrPrunedAncestor)); block, err = it.next() {
		// Check the canonical state root for that number
		if number := block.NumberU64(); current >= number {
			canonical := bc.GetBlockByNumber(number)
			if canonical != nil && canonical.Hash() == block.Hash() {
				// Not a sidechain block: this is a re-import of a canonical block whose state is
				// pruned. Carry its total difficulty over, as the baseline the sidechain blocks
				// above it accumulate onto - a batch made only of such blocks would otherwise
				// leave externTd nil. The value has to follow the last one seen: keeping the
				// first would underestimate the segment.
				//
				// A record this node cannot read is not carried over either: keeping the previous
				// value would weigh the segment from an earlier canonical block. Clearing it hands
				// the case to the guards around this value, and a later readable record restores
				// the baseline, so a hole only weighs in at the fork point.
				externTd = bc.GetTd(block.Hash(), number)
				continue
			}
			if canonical != nil && canonical.Root() == block.Root() {
				// This is most likely a shadow-state attack. When a fork is imported into the
				// database, and it eventually reaches a block height which is not pruned, we
				// just found that the state already exist! This means that the sidechain block
				// refers to a state which already exists in our canon chain.
				//
				// If left unchecked, we would now proceed importing the blocks, without actually
				// having verified the state of the previous blocks.
				log.Warn("Sidechain ghost-state attack detected", "number", block.NumberU64(), "sideroot", block.Root(), "canonroot", canonical.Root())

				// If someone legitimately side-mines blocks, they would still be imported as usual. However,
				// we cannot risk writing unverified blocks to disk when they obviously target the pruning
				// mechanism.
				return it.index, nil, nil, errors.New("sidechain ghost-state attack")
			}
		}
		// A side block at or below a canonical committed block forks off below it, and reorg
		// refuses to remove that block from the canonical chain, so the side block can never be
		// adopted: refuse it before it reaches the disk. The verdict comes from this node's own
		// finality, so it is reported as a local refusal and does not drop the peer: an honest
		// peer may still relay a stale fork.
		//
		// A canonical block is no fork, so it is exempt at any height. The re-import check above
		// only covers blocks up to the full head, and after a rewind the canonical chain can
		// reach above it: such a block has to reach the ancestor reimport below.
		if committed, ok := bc.canonicalCommittedNumber(); ok && block.NumberU64() <= committed &&
			bc.GetCanonicalHash(block.NumberU64()) != block.Hash() {
			log.Debug("Refused side block below finality", "number", block.NumberU64(),
				"hash", block.Hash(), "committed", committed)
			return it.index, nil, nil, fmt.Errorf("%w: %w", ErrLocalInsertRefused, errSideChainBelowFinality)
		}
		if externTd == nil {
			// big.Int.Add dereferences its operands, so the read is checked before the
			// accumulation below uses it. A parent this node holds no record for is its
			// database's condition, not the block's, so it is reported as a local condition.
			parentTd := bc.GetTd(block.ParentHash(), block.NumberU64()-1)
			if parentTd == nil {
				return it.index, nil, nil, parentMissingTdError(block)
			}
			externTd = parentTd
		}
		externTd = new(big.Int).Add(externTd, block.Difficulty())

		if !bc.HasBlock(block.Hash(), block.NumberU64()) {
			start := time.Now()
			if err := bc.writeBlockWithoutState(block, externTd); err != nil {
				return it.index, nil, nil, err
			}
			log.Debug("Inserted sidechain block", "number", block.Number(), "hash", block.Hash(),
				"diff", block.Difficulty(), "elapsed", common.PrettyDuration(time.Since(start)),
				"txs", len(block.Transactions()), "gas", block.GasUsed(), "uncles", len(block.Uncles()),
				"root", block.Root())
		}
	}
	// At this point, we've written all sidechain blocks to database. Loop ended
	// either on some other error or all were processed.
	//
	// A block that failed verification or body validation is not one of those: report it
	// right away, because rebuilding the prefix below would report a partial import as a
	// success. ErrUnknownAncestor is how a pruned segment ends normally, so it falls through
	// to the reimport below.
	//
	// The scan can also stop on a block this node can execute: the state of its parent is on
	// disk, which is what body validation reports as no error. Nothing above that stop was
	// looked at, and returning here would report the batch as a success while its tail was
	// never received - the outcome both other ends of this scan are written to prevent. The
	// rest of the batch is handed to insertChain from the stop, the way the adoption below
	// hands over the tail of a stored prefix. A database written before the execution marker
	// existed is where the stop happens: its blocks carry a state root that resolves without
	// the marker an execution leaves behind, so a stored block is measured as executable
	// rather than as known.
	if err == nil && it.index < len(it.chain) {
		n, moreEvents, moreLogs, err := bc.insertChain(it.chain[it.index:], verifySeals)
		if err != nil {
			// The sub-batch counts from it.chain[it.index:]; map the failing index back to
			// the batch the caller handed in.
			return it.index + n, moreEvents, moreLogs, err
		}
		// The whole batch was consumed: the scan stopped on a block the import above ran.
		return len(it.chain), moreEvents, moreLogs, nil
	}
	if err != nil && !errors.Is(err, consensus.ErrUnknownAncestor) && !errors.Is(err, ErrKnownBlock) {
		// ErrFutureBlock reaches this branch only for a block dated ahead of this node's clock:
		// both engines compare the timestamp before they look up the parent, so the parent is
		// never consulted. It is not queued either - a side entry is not the future chain - and
		// the clock is this node's, not the peer's. The wrap is ErrLocalInsertAheadOfClock
		// rather than ErrLocalInsertCondition because the clock catches up, so a parked block
		// has to wait rather than be evicted on the first tick.
		//
		// The reject is recorded through the same table as the stops of insertChain: this is the
		// one place a batch ends without asking it, and asking before the wrap is safe.
		bc.reportBlockIfFault(block, err)
		if errors.Is(err, consensus.ErrFutureBlock) {
			return it.index, nil, nil, fmt.Errorf("%w: %w", ErrLocalInsertAheadOfClock, err)
		}
		return it.index, nil, nil, err
	}
	// The scan stopped on a block already on disk with its state. Nothing after it was
	// looked at, so the reimport below would report a partial import as a success: it only
	// rebuilds it.previous() and its ancestors.
	//
	// Adopt the longest prefix of the tail that this node executed as well (it was imported,
	// only the head did not follow) and import the rest on top of it. The prefix cannot come
	// out empty: ErrKnownBlock is what ValidateBody reports for an executed block.
	if errors.Is(err, ErrKnownBlock) {
		stored := it.index
		for stored < len(it.chain) && bc.HasExecutedBlock(it.chain[stored].Hash(), it.chain[stored].NumberU64()) {
			stored++
		}
		if stored == it.index {
			// The scan stopped on a block this node did not execute, so there is no stored prefix
			// to adopt: the block is either not on disk at all, or on disk with the receipts a
			// fast sync wrote and without the execution marker. A database written before the
			// marker existed answers the same for blocks it executed itself, so such a range is
			// run again rather than adopted, and running it writes the marker. Bailing out keeps
			// the head in place: adopting it.chain[stored-1] would move it below the block that
			// stopped the scan. The stop says nothing about the blocks, so it must not become an
			// errInvalidChain that drops the peer.
			// The head this warning reports is read with the same guard the fork-choice meter
			// of the adoption below uses: a head this node does not have yet must not turn
			// the warning into a panic.
			var headNumber *big.Int
			if head := bc.CurrentBlock(); head != nil {
				headNumber = head.Number
			}
			log.Warn("Sidechain segment holds no executed prefix to adopt",
				"number", it.chain[it.index].NumberU64(), "hash", it.chain[it.index].Hash(),
				"index", it.index, "head", headNumber)
			return it.index, nil, nil, localConditionf("sidechain segment holds no executed prefix to adopt")
		}
		// Adopting the last stored block also moves the head over the blocks reorg rewrites
		// in between, whose logs go out through its rebirth logs.
		adoptedBlock, promoted, adoptErr := bc.writeKnownBlock(it.chain[stored-1])
		if adoptErr != nil {
			return it.index, nil, nil, adoptErr
		}
		var (
			events []interface{}
			logs   []*types.Log
		)
		// The block that moved the head. Its head event is announced once the batch is done:
		// the import below can move the head further, and a batch raises a single head event
		// for the highest block that moved it. See withChainHeadEvent.
		var adoptedHead *types.Block
		if adoptedBlock != nil {
			adoptedHead = adoptedBlock
			log.Debug("Adopted an already imported batch", "number", adoptedHead.NumberU64(), "hash", adoptedHead.Hash())
			// The adopted block moves the head, so it is announced like an adopted known block
			// of the canonical import path; the blocks reorg rewrote are announced by its
			// rebirth logs.
			events, logs = bc.announceKnownBlock(adoptedHead, promoted)
		} else {
			// Not an error: the blocks are on disk and this node simply does not adopt this
			// branch. The batch still reports success and the head stays where it is, so the
			// count has to be visible - above the head only, like the skip loop of the
			// canonical import path.
			if before != nil && it.chain[stored-1].NumberU64() > before.Number.Uint64() {
				blockKnownNotAdoptedMeter.Mark(1)
			}
			log.Warn("Batch is already imported but does not beat the head",
				"head", before.Number, "batch", it.chain[stored-1].Number())
		}
		if stored < len(it.chain) {
			// Nothing above the stored prefix was looked at yet, and the block the scan stopped
			// on has its state, so the rest executes on top of it like any other batch. These
			// blocks come from the batch the caller handed in and the scan pulled no verification
			// result for them, so they are verified at that batch's level: importing them with it
			// off would let a block through the engine knows to reject.
			n, moreEvents, moreLogs, err := bc.insertChain(it.chain[stored:], verifySeals)
			events = append(events, moreEvents...)
			logs = append(logs, moreLogs...)
			if err != nil {
				// The sub-batch counts from it.chain[stored:]; map the failing index back to the
				// batch the caller handed in.
				return stored + n, withChainHeadEvent(events, adoptedHead), logs, err
			}
		}
		// The whole batch was consumed: the stored prefix ended in the adopted block and the
		// rest was imported on top of it, so the index is the batch length.
		return len(it.chain), withChainHeadEvent(events, adoptedHead), logs, nil
	}
	// A batch without a single sidechain block carries no total difficulty to compare, and
	// added nothing to the chain either: every block was already stored and canonical. The
	// scan error says nothing about the peer, this node's missing numbers being what stopped
	// the segment, so it is reported as a local condition.
	if externTd == nil {
		log.Debug("Sidechain segment holds no sidechain block", "start", it.first().NumberU64(), "index", it.index)
		return it.index, nil, nil, localConditionf("sidechain segment holds no sidechain block")
	}
	// If the externTd was larger than our local TD, we now need to reimport the previous
	// blocks to regenerate the required state
	head := bc.CurrentBlock()
	localTd, localErr := bc.headTd(head)
	if localErr != nil {
		return it.index, nil, nil, localErr
	}
	// A segment on the committed branch is rebuilt even when it is lighter than a head that is
	// off that branch: importing it is what lets forkChoiceBeatsHead move the head onto it.
	if !bc.prunedSegmentCanTakeHead(it.previous(), externTd, localTd, head) {
		log.Info("Sidechain written to disk", "start", it.first().NumberU64(), "end", it.previous().Number, "sidetd", externTd, "localtd", localTd)
		// The segment linked and was written to disk; this node simply does not switch to it,
		// because its total difficulty stays below the head. That verdict was made here, on
		// totals this node holds, so it must not reach the downloader as an unclassified error
		// that would drop the peer. The err the scan stopped on is the reason, kept by
		// wrapping.
		//
		// ErrLocalInsertRefused rather than ErrLocalInsertCondition: the head does not move,
		// so the same segment loses the same comparison on every retry.
		//
		// A nil error is the segment that was fully delivered and stays a success.
		if err != nil {
			return it.index, nil, nil, fmt.Errorf("%w: %v", ErrLocalInsertRefused, err)
		}
		return it.index, nil, nil, nil
	}
	// Rebuild the ancestors this segment sits on, so that the state to import it becomes
	// available. The events and logs of the last rebuilt batch come back with it: importing
	// it is what makes the segment canonical.
	events, logs, rebuiltErr := bc.reimportPrunedAncestors(it.previous())
	if rebuiltErr != nil {
		// The index handed back is the batch's, not the re-imported segment's: it has no offset
		// into the batch. it.index is the first block this batch has not consumed.
		return it.index, nil, nil, rebuiltErr
	}
	return it.index, events, logs, nil
}

// ancestorNeedsRebuild reports whether a stored ancestor header lacks execution
// artifacts required to verify a descendant: normally its state trie root, plus
// stored receipts for unexecuted non-canonical sidechain blocks on pre-TIPSigning
// subnets (whose comeback check validates receipt status even if the state root
// happens to resolve through a canonical block at a different height).
func (bc *BlockChain) ancestorNeedsRebuild(h *types.Header) bool {
	if h == nil {
		return false
	}
	if !bc.HasState(h.Root) {
		return true
	}
	return bc.chainConfig.IsSubnet() &&
		!bc.chainConfig.IsTIPSigning(h.Number) &&
		h.Number.Sign() > 0 &&
		!bc.HasExecutedBlock(h.Hash(), h.Number.Uint64()) &&
		bc.GetCanonicalHash(h.Number.Uint64()) != h.Hash()
}

// reimportPrunedAncestors re-executes from and the stored ancestors behind it that carry no
// state, so that a block on top of the rebuilt range has a state to be verified and executed
// against.
//
// from is where the walk starts and may itself be one of the ancestors without state. A nil
// from is the caller asking for the ancestors of a block it does not hold: a record of this
// node rather than anything about the blocks, reported as a local condition.
//
// The caller decides whether the range is worth rebuilding, with prunedSegmentCanTakeHead
// (or, on a subnet, the ErrGapSnapshotUnavailable finality gate in insertChain): a range that
// could not take the head would only be taken as a side chain.
//
// insertChain calls this before verifying a batch, when verifying that batch against the chain
// as it stands failed and the reason can be the stored ancestors it sits on: XDPoS reads
// ancestors by canonical number (the gap block of an epoch switch, through the snapshot walk),
// so a batch sitting on stored ancestors without state fails there before insertSideChain - the
// path that rebuilds them after a scan - is ever reached. insertSideChain calls it once its
// scan is done, which is where the rebuild used to live.
//
// Only headers are kept while the range is gathered - a full block per ancestor would be
// memory heavy - and the blocks are read back in batches, exactly as the sidechain import
// does; the events and logs of the last batch are returned, the earlier ones dropped for the
// same memory reason as in the loop that imports them.
func (bc *BlockChain) reimportPrunedAncestors(from *types.Header) (events []interface{}, logs []*types.Log, err error) {
	if from == nil {
		return nil, nil, localConditionf("segment has no stored ancestor")
	}
	if !bc.ancestorNeedsRebuild(from) {
		return nil, nil, nil
	}
	// Gather all the pruned hashes (full blocks may be memory heavy)
	var (
		hashes  []common.Hash
		numbers []uint64
	)
	parent := from
	for parent != nil && bc.ancestorNeedsRebuild(parent) {
		hashes = append(hashes, parent.Hash())
		numbers = append(numbers, parent.Number.Uint64())

		parent = bc.GetHeader(parent.ParentHash, parent.Number.Uint64()-1)
	}
	if parent == nil {
		// The numbers this node is missing, not the blocks, are what stopped the walk, so the
		// failure is local for the same reason an empty segment is.
		return nil, nil, localConditionf("segment has no stored ancestor")
	}
	// Import all the pruned blocks to make the state available
	var (
		blocks []*types.Block
		memory uint64
	)
	for i := len(hashes) - 1; i >= 0; i-- {
		// Append the next block to our batch
		block := bc.GetBlock(hashes[i], numbers[i])
		if block == nil {
			// The walk has just read this block's header, and a header is written together
			// with the body it belongs to, so this is a pruned or corrupt database rather
			// than a block that is wrong.
			return nil, nil, localConditionf("pruned ancestor %d (%v) has no stored body", numbers[i], hashes[i])
		}
		blocks = append(blocks, block)
		memory += block.Size()

		// If memory use grew too large, import and continue. Sadly we need to discard
		// all raised events and logs from notifications since we're too heavy on the
		// memory here.
		if len(blocks) >= prunedAncestorsImportChunk || memory > 64*1024*1024 {
			log.Info("Importing heavy sidechain segment", "blocks", len(blocks), "start", blocks[0].NumberU64(), "end", block.NumberU64())
			// insertChain also reports a block that fails verification or body
			// validation in the middle of the segment: abort the sidechain import
			// instead of continuing with a state that can only be rebuilt partially.
			if _, _, err := bc.insertPrunedSegment(blocks); err != nil {
				return nil, nil, err
			}
			blocks, memory = blocks[:0], 0

			// If the chain is terminating, stop processing blocks
			if bc.insertStopped() {
				log.Debug("Abort during blocks processing")
				// Report the interruption instead of a success, see the entry guard of
				// insertChain: the rest of the segment was not imported.
				return nil, nil, ErrInsertionInterrupted
			}
		}
	}
	if len(blocks) == 0 {
		return nil, nil, nil
	}
	log.Info("Importing sidechain segment", "start", blocks[0].NumberU64(), "end", blocks[len(blocks)-1].NumberU64())
	// The error of a partially imported segment is propagated as well, see the comment on the
	// heavy segment import above. Unlike those chunks, the last segment keeps its events and
	// logs: it is the end of this rebuild, not a chunk dropped to stay within the memory
	// allowance.
	events, logs, err = bc.insertPrunedSegment(blocks)
	if err != nil {
		return nil, nil, err
	}
	return events, logs, nil
}

// insertPrunedSegment executes stored blocks that carry no state. Their seals
// stay unchecked, because VerifyHeaders would run before the segment executes
// the gap block that stores the snapshot, so epoch switches whose validator list
// cannot be checked are refused first. The caller holds chainmu. Events and logs
// of the blocks imported before a failure are returned with the error.
//
// A subnet derives the snapshot of a gap block off the canonical chain from that
// block's state, so there the segment is cut after every gap block: an epoch
// switch in the same segment could not be checked before its gap block ran.
func (bc *BlockChain) insertPrunedSegment(blocks types.Blocks) (events []interface{}, logs []*types.Log, err error) {
	for len(blocks) > 0 {
		end := len(blocks)
		if bc.chainConfig.IsSubnet() {
			if i := slices.IndexFunc(blocks, bc.isGapBlock); i >= 0 {
				end = i + 1
			}
		}
		if err := bc.guardUnanchoredEpochSwitches(blocks[:end]); err != nil {
			return events, logs, err
		}
		_, partEvents, partLogs, err := bc.insertChain(blocks[:end], false)
		// One import raises a single head event, for the highest block: see withChainHeadEvent.
		if slices.ContainsFunc(partEvents, isChainHeadEvent) {
			events = slices.DeleteFunc(events, isChainHeadEvent)
		}
		events, logs = append(events, partEvents...), append(logs, partLogs...)
		if err != nil {
			return events, logs, err
		}
		blocks = blocks[end:]
	}
	return events, logs, nil
}

func isChainHeadEvent(event interface{}) bool {
	_, ok := event.(ChainHeadEvent)
	return ok
}

func (bc *BlockChain) InsertBlock(block *types.Block) error {
	events, logs, err := bc.insertBlock(block)
	bc.PostChainEvents(events, logs)
	return err
}

func (bc *BlockChain) PrepareBlock(block *types.Block) (err error) {
	defer log.Debug("Done prepare block ", "number", block.NumberU64(), "hash", block.Hash(), "validator", block.Header().Validator, "err", err)
	// The caches are keyed by HashNoValidator, not by Hash: the result of preparing a block
	// depends on its header alone, and XDPoS signs the header with a validator signature
	// that getResultBlock and insertBlock both take off before they look a result up. Asking
	// by Hash here would miss every entry those two write.
	if _, ok := bc.resultProcess.Get(block.HashNoValidator()); ok {
		log.Debug("Stop prepare a block because the result cached", "number", block.NumberU64(), "hash", block.Hash(), "validator", block.Header().Validator)
		return nil
	}
	if calculatedBlock, ok := bc.calculatingBlock.Get(block.HashNoValidator()); ok && !calculatedBlock.done.Load() {
		log.Debug("Stop prepare a block because inserting", "number", block.NumberU64(), "hash", block.Hash(), "validator", block.Header().Validator)
		return nil
	}
	err = bc.engine.VerifyHeader(bc, block.Header(), false)
	if err != nil {
		return err
	}
	// The events of the pruned ancestors this call had to re-import belong to this call as
	// well: the segment can promote one of those stored ancestors to the head before a later
	// block of it fails, and a caller that only returned the error would leave subscribers
	// following the head on a head the chain has already left. Same contract as the insertion
	// paths, and empty for every other path, the rebuild being the only source of them.
	_, prepareEvents, prepareLogs, err := bc.getResultBlock(block, false, true)
	bc.PostChainEvents(prepareEvents, prepareLogs)
	switch err {
	case nil:
		return nil
	case ErrKnownBlock:
		// Benign: the block (and its state) is already on disk, so there is nothing to
		// prepare. getResultBlock answers the same when the head already sits at or above
		// this block (see its ErrKnownBlock case), which is the same "nothing to prepare"
		// answer; insertBlock does not swallow it.
		return nil
	case ErrStopPreparingBlock:
		log.Debug("Stop prepare a block because calculating", "number", block.NumberU64(), "hash", block.Hash(), "validator", block.Header().Validator)
		return nil
	default:
		return err
	}
}

// stampedResultWithBlock returns a copy of a result whose receipts and logs are stamped
// with the hash of the block it is reused for. A result is prepared from the block as it
// was propagated, before XDPoS adds the validator signature - which is why the caches are
// keyed by HashNoValidator - and the signature is part of the hash the block is inserted
// under. Reusing a result as it was computed would hence publish the pre-signature hash to
// every subscriber of its logs, and that block is never written anywhere. The cached result
// is shared with every insert that reuses it, so it is copied instead of being stamped: the
// hash it is inserted under is the only thing two blocks sharing the key differ in, and
// stamping the entry in place would let a second insertion overwrite the hash the first one
// publishes - and restamp the logs a subscriber already holds.
func stampedResultWithBlock(result *ResultProcessBlock, block *types.Block) *ResultProcessBlock {
	hash := block.Hash()
	stamped := *result
	stamped.receipts = make(types.Receipts, len(result.receipts))
	// The logs a result publishes are the very objects held by its receipts, which
	// ProcessBlockNoValidator fills as receipt.Logs. Rebuilding the slice out of the copied
	// receipts keeps that aliasing, so one pass over the receipts covers the logs as well.
	stamped.logs = make([]*types.Log, 0, len(result.logs))
	for i, receipt := range result.receipts {
		copied := *receipt
		copied.BlockHash = hash
		copied.Logs = make([]*types.Log, len(receipt.Logs))
		for j, receiptLog := range receipt.Logs {
			copiedLog := *receiptLog
			copiedLog.BlockHash = hash
			copied.Logs[j] = &copiedLog
			stamped.logs = append(stamped.logs, &copiedLog)
		}
		stamped.receipts[i] = &copied
	}
	return &stamped
}

// getResultBlock computes a block and records the calculation in calculatingBlock while it
// runs. publishResult caches a successful result in resultProcess before that entry retires,
// so a preparation racing the handoff finds one of the two. Only PrepareBlock passes true:
// an insertion drops the cached result and must not hand its state to a second insertion.
func (bc *BlockChain) getResultBlock(block *types.Block, verifiedM2 bool, publishResult bool) (*ResultProcessBlock, []interface{}, []*types.Log, error) {
	result, events, logs, _, err := bc.getResultBlockWithTracing(block, verifiedM2, publishResult, false)
	return result, events, logs, err
}

// getResultBlockWithTracing is getResultBlock with the live tracer decision left to the
// caller. PrepareBlock computes speculatively and passes false: its transactions must not
// reach the tracer, whose OnTxEnd/OnBalanceChange would then accumulate into the block
// another goroutine is tracing. InsertBlock commits the result and passes true, so the
// tracer sees the block through the same OnBlockStart/OnBlockEnd lifecycle processBlock
// gives the batch import path. claimed reports that this call admitted the lifecycle and
// kept the gate claim on the block: insertBlock must release it with unclaim once the block
// has been written or adopted, which is where the lifecycle-to-write gap ends.
func (bc *BlockChain) getResultBlockWithTracing(block *types.Block, verifiedM2 bool, publishResult bool, trace bool) (_ *ResultProcessBlock, _ []interface{}, _ []*types.Log, claimed bool, blockEndErr error) {
	// The events and logs of the pruned ancestors this call had to re-import to make the
	// block calculable. They are handed back to the caller rather than dropped: the
	// segment can promote one of those stored ancestors to the head before a later block
	// of it fails, and the head event of that movement has to reach the subscribers even
	// though this call fails. geth discards them here - only the outermost InsertChain
	// posts events - which loses the head as well.
	var nestedEvents []interface{}
	var nestedLogs []*types.Log
	var calculatedBlock *CalculatedBlock
	if verifiedM2 {
		// A cached result was computed by PrepareBlock without the live tracer. Reusing
		// it for the committed insertion would leave the tracer without callbacks for
		// this block, so with a tracer configured the block is executed again here.
		// Without one, the prepared result stays the fast path.
		if !trace || bc.logger == nil {
			if result, ok := bc.resultProcess.Get(block.HashNoValidator()); ok {
				log.Debug("Get result block from cache ", "number", block.NumberU64(), "hash", block.Hash(), "hash no validator", block.HashNoValidator())
				return stampedResultWithBlock(result, block), nil, nil, false, nil
			}
			log.Debug("Not found cache prepare block ", "number", block.NumberU64(), "hash", block.Hash(), "validator", block.HashNoValidator())
		}
		if calculatedBlock, _ := bc.calculatingBlock.Get(block.HashNoValidator()); calculatedBlock != nil {
			bc.traceGate.cancel(block.Hash(), calculatedBlock)
		}
	}
	calculatedBlock = &CalculatedBlock{block: block}
	key := block.HashNoValidator()
	bc.calculatingBlock.Add(key, calculatedBlock)
	// The entry belongs to this calculation: a newer calculation may have replaced it under
	// the same key, and that one is not this call's to drop. The mark goes first, so a reader
	// racing the removal cannot take the entry for a calculation still in flight.
	defer func() {
		if bc.testHookBeforeCalculationRetire != nil {
			bc.testHookBeforeCalculationRetire()
		}
		calculatedBlock.done.Store(true)
		bc.calculatingBlock.RemoveIf(key, func(entry *CalculatedBlock) bool {
			return entry == calculatedBlock
		})
	}()
	// Start the parallel header verifier
	// If the chain is terminating, stop processing blocks
	if bc.insertStopped() {
		log.Debug("Premature abort during blocks processing")
		return nil, nil, nil, false, ErrInsertionInterrupted
	}
	// If the header is a banned one, straight out abort
	if BadHashes[block.Hash()] {
		bc.reportBlock(block, nil, ErrDenylistedHash)
		return nil, nil, nil, false, ErrDenylistedHash
	}
	// Wait for the block's verification to complete
	bstart := time.Now()
	err := bc.validator.ValidateBody(block)
	switch {
	case errors.Is(err, ErrKnownBlock):
		// Block and state both already known. However if the current block is below
		// this number we did a rollback and we should reimport it nonetheless.
		if bc.CurrentBlock().Number.Uint64() >= block.NumberU64() {
			return nil, nil, nil, false, ErrKnownBlock
		}
	case errors.Is(err, consensus.ErrPrunedAncestor):
		// Block competing with the canonical chain, store in the db, but don't process
		// until the competitor TD goes above the canonical TD. The competitor's total
		// difficulty is read first: it is the number this comparison is about.
		parentTd := bc.GetTd(block.ParentHash(), block.NumberU64()-1)
		if parentTd == nil {
			// big.Int.Add dereferences its operands, so a parent whose total difficulty
			// is not stored used to panic here instead of failing the call. The record
			// lives in this node rather than in the block, so the failure is reported as
			// a local condition: a bare error would have the classification blame the
			// blocks for it and hold the peer to it.
			return nil, nil, nil, false, parentMissingTdError(block)
		}
		externTd := new(big.Int).Add(parentTd, block.Difficulty())

		head := bc.CurrentBlock()
		localTd, localErr := bc.headTd(head)
		if localErr != nil {
			return nil, nil, nil, false, localErr
		}
		// A lighter block on the committed branch still has its ancestors rebuilt when the head
		// is off that branch, as in insertSideChain: it is what lets forkChoiceBeatsHead move the
		// head onto it. The check walks parent headers only and needs no chain mutex.
		if !bc.prunedSegmentCanTakeHead(block.Header(), externTd, localTd, head) {
			return nil, nil, nil, false, err
		}
		// Competitor chain beat canonical, gather all blocks from the common ancestor
		var winner []*types.Block

		parent := bc.GetBlock(block.ParentHash(), block.NumberU64()-1)
		if parent == nil {
			return nil, nil, nil, false, localConditionf("parent %d (%v) has no stored body", block.NumberU64()-1, block.ParentHash())
		}
		for !bc.HasFullState(parent) {
			winner = append(winner, parent)
			if parent.NumberU64() == 0 {
				// Genesis without state: there is nothing left to replay from.
				return nil, nil, nil, false, localConditionf("pruned ancestry reaches genesis without state")
			}
			next := bc.GetBlock(parent.ParentHash(), parent.NumberU64()-1)
			if next == nil {
				// The walk has just read this block, whose parent is referenced by hash, so a
				// missing parent is a pruned or corrupt database rather than a wrong block.
				return nil, nil, nil, false, localConditionf("pruned ancestor %d (%v) has no stored body",
					parent.NumberU64()-1, parent.ParentHash())
			}
			parent = next
		}
		// fix issue #1765, return at once if winner is empty
		if len(winner) == 0 {
			return nil, nil, nil, false, errors.New("winner is empty")
		}
		for j := 0; j < len(winner)/2; j++ {
			winner[j], winner[len(winner)-1-j] = winner[len(winner)-1-j], winner[j]
		}
		log.Debug("Number block need calculated again", "number", block.NumberU64(), "hash", block.Hash().Hex(), "winners", len(winner))
		// Import all the pruned blocks to make the state available. This writes the chain -
		// the segment is executed and the head it produces is adopted - so it takes the same
		// mutex the import entry points take: neither caller of getResultBlock holds it yet,
		// PrepareBlock never taking it and insertBlock taking it only afterwards.
		// insertPrunedSegment reports blocks failing in the middle of the segment as well, and
		// the block cannot be calculated on a torn state, so the error is propagated.
		// It is returned unwrapped so that the callers see the original sentinel.
		// Its events and logs are kept out of the local scope on purpose: the segment can
		// move the head, and the caller has to be able to post them whether or not this
		// call gets past the error below.
		// The mutex also covers the epoch-switch guard in there: it reads the canonical
		// chain and the gap snapshots, and a concurrent import could reorg them between
		// the check and the seal-free execution it authorises.
		if !bc.chainmu.TryLock() {
			return nil, nil, nil, false, ErrChainStopped
		}
		nestedEvents, nestedLogs, err = bc.insertPrunedSegment(winner)
		bc.chainmu.Unlock()
		if err != nil {
			return nil, nestedEvents, nestedLogs, false, err
		}
	case err != nil:
		// The table decides whether the block is at fault, as it does at every other stop of
		// the insertion paths: a ValidateBody failure is the block's, so it is reported.
		bc.reportBlockIfFault(block, err)
		return nil, nil, nil, false, err
	}
	var parent = bc.GetHeader(block.ParentHash(), block.NumberU64()-1)
	// Create a new statedb using the parent block and report an error if it fails.
	statedb, err := state.NewWithChainConfig(parent.Root, bc.stateCache, bc.chainConfig)
	if err != nil {
		return nil, nestedEvents, nestedLogs, false, err
	}
	// Process block using the parent state as reference point.
	isTIPXDCX := bc.Config().IsTIPXDCX(block.Number())
	tradingState, lendingState, err := bc.processTradingAndLendingStates(isTIPXDCX, block, parent, statedb)
	if err != nil {
		bc.reportBlock(block, nil, err)
		return nil, nestedEvents, nestedLogs, false, err
	}
	feeCapacity := statedb.GetTRC21FeeCapacityFromStateWithCache(parent.Root)
	// ProcessBlockNoValidator does not run the OnBlockStart/OnBlockEnd lifecycle that
	// processBlock wraps Process in. The speculative PrepareBlock path stays untraced for
	// that reason; the committed single-block insertion path drives the tracer through
	// its own lifecycle here instead. It executes before insertBlock takes chainmu, so
	// traceMu keeps the lifecycle out of a concurrent batch import's, and the admission
	// gate lets Stop wait for a lifecycle that is only queued on the mutex.
	vmCfg := bc.vmConfig
	var admitted, adopt, handoff, canceled bool
	if trace {
		if hook := testHookBeforeSingleBlockTracing.Load(); hook != nil {
			(*hook)(bc)
		}
		if bc.logger != nil {
			admitted, adopt, canceled = bc.traceGate.enterClaimed(block.Hash(), calculatedBlock, func() bool {
				return bc.blockAlreadyImported(block)
			})
		}
		if canceled {
			return nil, nestedEvents, nestedLogs, false, ErrStopPreparingBlock
		}
		if admitted {
			defer func() {
				// A call that does not hand the claim to insertBlock releases it and
				// its admission itself; every early return below takes this path. A
				// handed-off lifecycle keeps its admission until insertBlock has
				// delivered the commit outcome, so Stop cannot close the tracer first.
				if !handoff {
					bc.traceGate.leave(block.Hash())
					bc.traceGate.unclaim(block.Hash())
				}
			}()
			if hook := testHookAfterSingleBlockAdmission.Load(); hook != nil {
				(*hook)(bc)
			}
			// A stop that lands before the lifecycle starts must not fire callbacks,
			// unless a batch this claim kept untraced stored the block in the
			// meantime: that batch ran without a lifecycle, so this one has to run
			// even though the chain is stopping.
			if bc.insertStopped() && !bc.blockAlreadyImported(block) {
				return nil, nestedEvents, nestedLogs, false, ErrInsertionInterrupted
			}
			// The block was on disk before this call claimed it, so the import that wrote
			// it ran the lifecycle. Adopt the stored copy without tracing it again.
			if adopt {
				return nil, nestedEvents, nestedLogs, false, errBlockStoredDuringTracing
			}
			if hook := testHookBeforeSingleBlockMutex.Load(); hook != nil {
				(*hook)(bc)
			}
			bc.traceMu.Lock()
			defer bc.traceMu.Unlock()
			// A stop can land while this lifecycle waits for the mutex. The block may
			// also have been stored by the batch this claim kept untraced; that copy
			// still needs this lifecycle, so the stored check matches the pre-lock one.
			if bc.insertStopped() && !bc.blockAlreadyImported(block) {
				return nil, nestedEvents, nestedLogs, false, ErrInsertionInterrupted
			}
			if bc.logger.OnBlockStart != nil {
				bc.logger.OnBlockStart(tracing.BlockEvent{
					Block: block,
					TD:    bc.GetTd(block.ParentHash(), block.NumberU64()-1),
				})
			}
			if bc.logger.OnBlockEnd != nil {
				defer func() {
					bc.logger.OnBlockEnd(bc.blockEndError(block, blockEndErr))
				}()
			}
		} else {
			// No tracer configured, or shutdown closed admission: the execution must not
			// fire callbacks without a lifecycle around them.
			vmCfg.Tracer = nil
		}
	} else {
		vmCfg.Tracer = nil
	}
	receipts, logs, usedGas, err := bc.processor.ProcessBlockNoValidator(calculatedBlock, statedb, tradingState, vmCfg, feeCapacity)
	process := time.Since(bstart)
	if err != nil {
		if !errors.Is(err, ErrStopPreparingBlock) && classifyInsertErr(err).badBlock {
			bc.reportBlock(block, receipts, err)
		}
		return nil, nestedEvents, nestedLogs, false, err
	}
	// Validate the state using the default validator
	err = bc.Validator().ValidateState(block, statedb, receipts, usedGas)
	if err != nil {
		bc.reportBlock(block, receipts, err)
		return nil, nestedEvents, nestedLogs, false, err
	}
	// A stop after the execution must reach the tracer as an error, so an aborted attempt
	// does not publish a successful record for a block this call will not store. A block a
	// batch already stored under this claim is the exception: the execution is complete and
	// the block is on disk, so the lifecycle ends with a successful record while insertBlock
	// reports the interrupted write.
	if admitted && bc.insertStopped() && !bc.blockAlreadyImported(block) {
		return nil, nestedEvents, nestedLogs, false, ErrInsertionInterrupted
	}
	proctime := time.Since(bstart)
	log.Debug("Calculate new block", "number", block.Number(), "hash", block.Hash(), "uncles", len(block.Uncles()),
		"txs", len(block.Transactions()), "gas", block.GasUsed(), "elapsed", common.PrettyDuration(time.Since(bstart)), "process", process)
	result := &ResultProcessBlock{receipts: receipts, logs: logs, state: statedb, tradingState: tradingState, lendingState: lendingState, proctime: proctime, usedGas: usedGas}
	if publishResult {
		bc.resultProcess.Add(key, result)
	}
	// The claim survives this return: insertBlock releases it once the block has been
	// written or adopted, which is where the lifecycle-to-write gap ends.
	if admitted {
		handoff = true
	}
	return result, nestedEvents, nestedLogs, admitted, nil
}

// UpdateBlocksHashCache update BlocksHashCache by block number
func (bc *BlockChain) UpdateBlocksHashCache(block *types.Block) []common.Hash {
	blockNumber := block.Number().Uint64()
	cached, ok := bc.blocksHashCache.Get(blockNumber)

	if ok {
		if slices.Contains(cached, block.Hash()) {
			return cached
		}
		hashArr := cached
		hashArr = append(hashArr, block.Hash())
		bc.blocksHashCache.Remove(blockNumber)
		bc.blocksHashCache.Add(blockNumber, hashArr)
		return hashArr
	}

	hashArr := []common.Hash{
		block.Hash(),
	}
	bc.blocksHashCache.Add(blockNumber, hashArr)
	return hashArr
}

// genesisBlockOnDisk answers whether this node holds the genesis block: the one block the
// executed marker never applies to, because core/genesis.go writes it with its state and its
// block but without a marker, and SetupGenesisBlock does not rewrite the genesis of a database
// that already holds one. Its own hash on disk is what says this node holds it, and both callers
// answer block 0 on this test alone - ValidateBody, which answers it as known, and
// FirstMissingImportedBlock, which answers it as imported. A block 0 of another chain does not
// pass it and is still reported as one this node does not hold.
func (bc *BlockChain) genesisBlockOnDisk(block *types.Block) bool {
	return block.NumberU64() == 0 && bc.HasBlockAndFullState(block.Hash(), 0)
}

// blockAlreadyImported reports whether the import can be skipped for the block: this node
// executed it, so the block is on disk together with the state and the marker its execution
// leaves behind. HasBlockAndFullState does not answer that - a side entry stored by
// writeBlockWithoutState has a body, and a state root that may well resolve, but no marker -
// which is why the callers that read "known" as "this node already did the work" ask here.
func (bc *BlockChain) blockAlreadyImported(block *types.Block) bool {
	return bc.HasExecutedBlock(block.Hash(), block.NumberU64())
}

// FirstMissingImportedBlock returns the index of the first block of the batch this node has not
// imported yet, or -1 when it has imported all of them. That is the line the two importers draw
// to decide what of a batch still has to be run: below the head the state is available at that
// head, so a body on disk is what says the block was imported, while at or above it the block
// has to have been executed by this node (see HasExecutedBlock). Answering on bodies alone would
// report blocks this node only wrote as side entries - stored without their receipts and state
// by writeBlockWithoutState - as an import that needs no running, and the batch would be skipped
// with the head left where it was.
//
// eth/api_admin.missingBlocks and cmd/utils.missingBlocks used to spell this rule out twice, each
// with a comment that a change to one has to be made to the other as well. They ask here
// instead, so the rule and its reasons live in one place; both take the suffix of the batch that
// still has to be run, and each adds only its own reporting around it.
//
// The genesis block is answered by genesisBlockOnDisk rather than by the marker, and reading it
// as "not imported" would send the block a node's own export starts from back through the
// insertion paths. There a batch verifier that resolves the parent of block 0 - ethash's does,
// XDPoS's does not - rejects it before ValidateBody can answer it, and the rejection is recorded
// as a bad block. It is the test ValidateBody answers block 0 by; a block 0 of another chain does
// not pass it and is still reported as one this node has not imported. Both importers drop block 0
// as they decode the file, so this is the line's own answer for a batch that still carries one.
//
// A chain that reports no head has imported nothing, so index 0 is returned rather than a
// comparison against a head that is not there.
func (bc *BlockChain) FirstMissingImportedBlock(blocks []*types.Block) int {
	head := bc.CurrentBlock()
	if head == nil {
		return 0
	}
	for i, block := range blocks {
		// The genesis block is answered by genesisBlockOnDisk; the branches below would
		// answer it by the marker and report it as one the import still has to run.
		if block.NumberU64() == 0 {
			if !bc.genesisBlockOnDisk(block) {
				return i
			}
			continue
		}
		// Below the head the state is available at that head, so a body on disk is what says
		// the block was imported.
		if head.Number.Uint64() > block.NumberU64() {
			if !bc.HasBlock(block.Hash(), block.NumberU64()) {
				return i
			}
			continue
		}
		// At or above the head, having executed the block is a must: one that is on disk
		// without the marker its execution leaves behind was never executed by this node, so
		// the import has to start there and run it. See HasExecutedBlock.
		if !bc.HasExecutedBlock(block.Hash(), block.NumberU64()) {
			return i
		}
	}
	return -1
}

// insertChain will execute the actual chain insertion and event aggregation. The
// only reason this method exists as a separate one is to make locking cleaner
// with deferred statements.
func (bc *BlockChain) insertBlock(block *types.Block) (events []interface{}, coalescedLogs []*types.Log, err error) {
	var stats = insertStats{startTime: mclock.Now()}
	events = make([]interface{}, 0, 1)

	if _, ok := bc.downloadingBlock.Get(block.Hash()); ok {
		log.Debug("Stop fetcher a block because downloading", "number", block.NumberU64(), "hash", block.Hash())
		return events, coalescedLogs, nil
	}
	// adoptExecuted answers the already-executed path, shared by the look taken before
	// execution and the one taken under traceMu inside getResultBlockWithTracing: both
	// adopt the stored copy and post the same events.
	adoptExecuted := func() (bool, error) {
		adopted, promoted, hit, err := bc.adoptExecutedBlock(block)
		if err != nil || !hit {
			return hit, err
		}
		if adopted == nil {
			// The block is executed and on disk, this node simply does not adopt this
			// branch - the same answer writeKnownBlock gives the batch path.
			return true, nil
		}
		blockEvents, blockLogs := bc.announceKnownBlock(adopted, promoted)
		events = append(events, blockEvents...)
		// The batch path raises a single head event, for the highest block that moved
		// the head; on the single-block path the adopted block is that block.
		events = append(events, ChainHeadEvent{adopted})
		coalescedLogs = append(coalescedLogs, blockLogs...)
		return true, nil
	}
	// A block this node already executed has nothing left to compute: getResultBlock would
	// run it in full only for the adoption below to throw the result away. The look is taken
	// without the chain mutex, and adoptExecutedBlock asks again under it; a block that turns
	// out not to be executed falls through to the regular path below.
	if bc.blockAlreadyImported(block) {
		hit, adoptErr := adoptExecuted()
		if adoptErr != nil {
			return events, coalescedLogs, adoptErr
		}
		if hit {
			return events, coalescedLogs, nil
		}
	}
	// The lifecycle and admission getResultBlockWithTracing handed off end only after
	// insertBlock has written or adopted the block and delivered the commit outcome.
	// The claim keeps a batch from tracing or storing the block; the admission keeps
	// Stop in the tracer drain until the commit callback has run.
	var claimed bool
	defer func() {
		if claimed {
			bc.traceGate.leave(block.Hash())
			bc.traceGate.unclaim(block.Hash())
		}
	}()

	for {
		var (
			result      *ResultProcessBlock
			blockEvents []interface{}
			blockLogs   []*types.Log
		)
		result, blockEvents, blockLogs, claimed, err = bc.getResultBlockWithTracing(block, true, false, true)
		if hook := testHookAfterSingleBlockTrace.Load(); hook != nil {
			(*hook)(bc)
		}
		// The events of the pruned ancestors that had to be re-imported belong to this call
		// too, and are posted on the failing path as well: a segment that promoted a stored
		// ancestor to the head before failing has moved the head.
		events = append(events, blockEvents...)
		coalescedLogs = append(coalescedLogs, blockLogs...)
		if err != nil {
			if !errors.Is(err, errBlockStoredDuringTracing) {
				return events, coalescedLogs, err
			}
			// The traced execution found the block stored by a concurrent import after the
			// look above. That copy already ran its own tracer lifecycle, so this call
			// adopts it instead of running a second one.
			hit, adoptErr := adoptExecuted()
			if adoptErr != nil {
				return events, coalescedLogs, adoptErr
			}
			if hit {
				return events, coalescedLogs, nil
			}
			// The stored copy was removed again before adoption - a rewind raced the
			// claim - so the block has to be recomputed from the parent state the chain
			// serves now instead of handing the internal sentinel to the fetcher.
			continue
		}
		defer bc.resultProcess.Remove(block.HashNoValidator())
		bc.wg.Add(1)
		defer bc.wg.Done()
		if claimed && bc.logger != nil && bc.logger.OnBlockCommitted != nil {
			// Runs before the wait group releases. traceMu
			// serializes the callback with the other lifecycle callbacks; by this
			// point chainmu has been released, so waiting for traceMu here cannot
			// invert the chainmu -> traceMu order.
			defer func() {
				bc.traceMu.Lock()
				defer bc.traceMu.Unlock()
				bc.logger.OnBlockCommitted(block.Hash(), bc.blockEndError(block, err))
			}()
		}
		// Write the block to the chain and get the status.
		if !bc.chainmu.TryLock() {
			// A closed mutex means Stop, and the rebuild above may have moved the head: the
			// events go back like they do on the interrupted branch below.
			return events, coalescedLogs, ErrChainStopped
		}
		defer bc.chainmu.Unlock()
		// An interrupted chain does not adopt either: without this the window between
		// getResultBlock's own insertStopped check and the lock would write a head the batch
		// path refuses to write.
		if bc.insertStopped() {
			return events, coalescedLogs, ErrInsertionInterrupted
		}
		// There is still a head to move: this entry point is the one the fetcher uses for a
		// propagated block and it never goes through insertChain, so the adoption that path
		// performs for a known block is repeated here.
		//
		// The look above answers the rollback or the crash that left the block and its state
		// on disk with the head still below them. This second one covers a writer that does
		// not go through the import paths either: the miner commits its block with
		// WriteBlockWithState, which takes the same chain mutex but not this call's place in
		// it, so it can write this very block while this call is inside getResultBlock.
		// Adopting it here is what keeps that block from being run again and written below.
		if bc.blockAlreadyImported(block) {
			adopted, promoted, adoptErr := bc.writeKnownBlock(block)
			if adoptErr != nil {
				return events, coalescedLogs, adoptErr
			}
			if adopted == nil {
				// The block is executed and on disk, this node simply does not adopt this
				// branch - the same answer writeKnownBlock gives the batch path.
				return events, coalescedLogs, nil
			}
			blockEvents, blockLogs := bc.announceKnownBlock(adopted, promoted)
			events = append(events, blockEvents...)
			// The batch path raises the head event once for the highest block that moved
			// the head; here the adopted block is that block.
			events = append(events, ChainHeadEvent{adopted})
			coalescedLogs = append(coalescedLogs, blockLogs...)
			return events, coalescedLogs, nil
		}
		status, writeErr := bc.writeBlockWithState(block, result.receipts, result.state, result.tradingState, result.lendingState)
		if writeErr != nil {
			return events, coalescedLogs, writeErr
		}
		switch status {
		case CanonStatTy:
			log.Debug("Inserted new block from fetcher", "number", block.Number(), "hash", block.Hash(), "uncles", len(block.Uncles()),
				"txs", len(block.Transactions()), "gas", block.GasUsed(), "elapsed", common.PrettyDuration(time.Since(block.ReceivedAt)))
			coalescedLogs = append(coalescedLogs, result.logs...)
			events = append(events, ChainEvent{block, block.Hash(), result.logs})
			// Only count canonical blocks for GC processing time
			bc.gcproc += result.proctime
			bc.UpdateBlocksHashCache(block)
		case SideStatTy:
			log.Debug("Inserted forked block from fetcher", "number", block.Number(), "hash", block.Hash(), "diff", block.Difficulty(), "elapsed",
				common.PrettyDuration(time.Since(block.ReceivedAt)), "txs", len(block.Transactions()), "gas", block.GasUsed(), "uncles", len(block.Uncles()))
			blockInsertTimer.Update(result.proctime)
			events = append(events, ChainSideEvent{block})
			bc.UpdateBlocksHashCache(block)
		}
		stats.processed++
		stats.usedGas += result.usedGas
		dirty, _ := bc.triedb.Size()
		stats.report(types.Blocks{block}, 0, dirty)
		bc.notifyEpochSwitchBlock(block)
		// Append a single chain head event if we've progressed the chain
		if status == CanonStatTy && bc.CurrentBlock().Hash() == block.Hash() {
			events = append(events, ChainHeadEvent{block})
			log.Debug("New ChainHeadEvent from fetcher ", "number", block.NumberU64(), "hash", block.Hash())
		}
		return events, coalescedLogs, nil
	}
}

// adoptExecutedBlock adopts block as the chain head when this node already executed it, and
// reports through hit whether it did. It is what insertBlock answers an already executed block
// with instead of calling getResultBlock on it, which would run the block in full and then
// throw the result away.
//
// The caller looks HasExecutedBlock up without the chain mutex first, so the execution stays
// out of the lock; this asks again under the mutex, which is the answer the adoption acts on -
// hence hit is a separate return. hit is false when the block is not executed, which includes a
// rewind having dropped its receipts between the two looks; the caller then runs the block like
// any other, and neither shape is an error.
//
// The second look of insertBlock - the one after getResultBlock - only sees a block this call
// did not adopt: what is left is a block executed while getResultBlock ran, which is a
// concurrency window rather than a shape a single-threaded caller can produce.
func (bc *BlockChain) adoptExecutedBlock(block *types.Block) (adopted *types.Block, promoted, hit bool, err error) {
	// Registered like the rest of the single-block import: this writes the chain, and Stop
	// waits for it.
	bc.wg.Add(1)
	defer bc.wg.Done()

	if !bc.chainmu.TryLock() {
		return nil, false, false, ErrChainStopped
	}
	defer bc.chainmu.Unlock()

	// A chain that is being interrupted must not move its head either: the batch entry point
	// answers the same interruption in insertChain, and this single-block entry point no
	// longer reaches getResultBlock's insertStopped check. See ErrInsertionInterrupted.
	if bc.insertStopped() {
		return nil, false, false, ErrInsertionInterrupted
	}

	if !bc.blockAlreadyImported(block) {
		return nil, false, false, nil
	}
	adopted, promoted, err = bc.writeKnownBlock(block)
	return adopted, promoted, true, err
}

// collectLogs collects the logs that were generated or removed during
// the processing of a block. These logs are later announced as deleted or reborn.
func (bc *BlockChain) collectLogs(b *types.Block, removed bool) []*types.Log {
	receipts := rawdb.ReadRawReceipts(bc.db, b.Hash(), b.NumberU64())
	if err := receipts.DeriveFields(bc.chainConfig, b.Hash(), b.NumberU64(), b.BaseFee(), b.Transactions()); err != nil {
		log.Error("Failed to derive block receipts fields", "hash", b.Hash(), "number", b.NumberU64(), "err", err)
	}

	var logs []*types.Log
	for _, receipt := range receipts {
		for _, log := range receipt.Logs {
			if removed {
				log.Removed = true
			}
			logs = append(logs, log)
		}
	}
	return logs
}

// holdCommittedBlock returns the XDPoS committed block and keeps the engine from publishing a
// new one until release is called (see XDPoS_v2.HoldCommittedBlock). Any other engine has no
// committed block, and its release does nothing.
func (bc *BlockChain) holdCommittedBlock() (*types.BlockInfo, func()) {
	if engine := bc.engineV2(); engine != nil {
		return engine.HoldCommittedBlock()
	}
	return nil, func() {}
}

// engineV2 returns the XDPoS v2 engine, or nil when the chain runs another engine.
func (bc *BlockChain) engineV2() *engine_v2.XDPoS_v2 {
	if xdpos, ok := bc.Engine().(*XDPoS.XDPoS); ok {
		return xdpos.EngineV2
	}
	return nil
}

// latestCommittedBlock returns the block the XDPoS v2 engine last committed, or nil when the
// chain runs another engine or the engine has not committed a block yet (startup, v1 range).
// It does not hold the commit: see holdCommittedBlock for that.
func (bc *BlockChain) latestCommittedBlock() *types.BlockInfo {
	engine := bc.engineV2()
	if engine == nil {
		return nil
	}
	info := engine.GetLatestCommittedBlockInfo()
	if info == nil || info.Number == nil {
		return nil
	}
	return info
}

// refuseCommittedReorg reports a reorg that would leave the canonical chain
// without the XDPoS committed block at its height. It judges the chain the
// reorg produces, not only the one it replaces:
//   - A fork above the commit keeps the block at the committed height.
//   - A fork at the committed height is allowed only when the common ancestor
//     is the committed block.
//   - A fork below it is allowed when the new chain carries the committed
//     block at that height: the engine commits from QCs on any stored branch,
//     so this is the reorg that moves the node onto the committed branch. It is
//     refused when the new chain carries another block there, or when the old
//     chain has a block there that the new chain does not replace.
func refuseCommittedReorg(commonBlock *types.Header, oldChain, newChain []*types.Header, committed *types.BlockInfo) error {
	if committed == nil || committed.Number == nil {
		return nil
	}
	switch commonBlock.Number.Cmp(committed.Number) {
	case 1:
		return nil
	case 0:
		if commonBlock.Hash() == committed.Hash {
			return nil
		}
		log.Error("Impossible reorg, please file an issue", "OldNum", commonBlock.Number.Uint64(), "OldHash", commonBlock.Hash().Hex(), "LatestCommittedHash", committed.Hash.Hex())
		return fmt.Errorf("%w. OldCommitted num %d, hash %s, committed hash %s", errCommittedReorg, commonBlock.Number, commonBlock.Hash().Hex(), committed.Hash.Hex())
	}
	newBlock := headerAtNumber(newChain, committed.Number)
	oldBlock := headerAtNumber(oldChain, committed.Number)
	if newBlock != nil && newBlock.Hash() == committed.Hash {
		if oldBlock != nil {
			log.Warn("Reorg onto the committed block", "number", committed.Number, "oldHash", oldBlock.Hash().Hex(), "committedHash", committed.Hash.Hex())
		}
		return nil
	}
	switch {
	case newBlock != nil:
		log.Error("Refusing reorg to a block that conflicts with the committed block", "number", committed.Number, "newHash", newBlock.Hash().Hex(), "committedHash", committed.Hash.Hex())
		return fmt.Errorf("%w. New num %d, hash %s, committed hash %s", errCommittedReorg, newBlock.Number, newBlock.Hash().Hex(), committed.Hash.Hex())
	case oldBlock == nil:
		// Neither chain reaches the committed height.
		return nil
	case oldBlock.Hash() == committed.Hash:
		log.Warn("Stop reorg, blockchain is under forking attack", "OldCommittedNum", oldBlock.Number, "OldCommittedHash", oldBlock.Hash().Hex())
		return fmt.Errorf("%w. OldCommitted num %d, hash %s", errCommittedReorg, oldBlock.Number, oldBlock.Hash().Hex())
	default:
		// The canonical block at the committed height is not the commit, and
		// the new chain is too short to put the commit there.
		log.Error("Impossible reorg, please file an issue", "OldNum", oldBlock.Number, "OldHash", oldBlock.Hash().Hex(), "LatestCommittedHash", committed.Hash.Hex())
		return fmt.Errorf("%w. OldCommitted num %d, hash %s, committed hash %s", errCommittedReorg, oldBlock.Number, oldBlock.Hash().Hex(), committed.Hash.Hex())
	}
}

// headerAtNumber returns the header in headers at number, or nil.
func headerAtNumber(headers []*types.Header, number *big.Int) *types.Header {
	idx := slices.IndexFunc(headers, func(header *types.Header) bool {
		return header.Number.Cmp(number) == 0
	})
	if idx < 0 {
		return nil
	}
	return headers[idx]
}

// reorgLocked takes two blocks, an old chain and a new chain and will reconstruct the
// blocks and inserts them to be part of the new canonical chain and accumulates
// potential missing transactions and returns the blocks of the rewrite instead of posting their
// logs: the caller decodes the receipts and publishes them once the head it writes is the one
// the node serves, so the walk itself never holds more than the blocks it already reads.
//
// The new head block is deliberately not processed here: the caller has to write it with
// writeHeadBlock once reorg returns successfully, and must not write it a second time.
// adoptHead is the single caller that does so today, and it calls reorgLocked: the lock has to
// stay held until that head write restores the canonical marker this reorg deletes.
//
// A failed reorg writes nothing: before the forward loop writes the first head it reads every
// body the loop will walk, so a record this node cannot read (errInvalidOldChain,
// errInvalidNewChain) fails the reorganisation with the head, the canonical markers and the
// transaction index still the old chain's. The loop itself cannot fail after that pass: it
// applies the bodies the pass retained, and writes the head of every block it walks past.
//
// reorgLocked is the reorg body with bc.txLookupLock already held for writing. The caller must
// keep it until the head write that restores the canonical marker this reorg deletes.
//
// committed is the XDPoS committed block the reorg is checked against, nil when there is none.
// The caller holds it with holdCommittedBlock until that same head write, so no commit is
// published between the check and the last canonical write, and the check cannot act on a
// commit that has moved. A commit chosen meanwhile is published after the head write, as
// chosen, even when it is on the branch this reorg dropped: the head stays off that branch
// until the next block on it arrives, which forkChoiceBeatsHead adopts.
//
// The two returned slices are the blocks whose receipts hold the removed and the reborn logs,
// in the order the logs were delivered before: removals ascend from the fork point to the old
// head (the forward order the legacy comment below keeps for compatibility), reborns ascend
// through the new chain. The blocks are the ones this function already read, so handing them
// over adds no failure point to the publication.
func (bc *BlockChain) reorgLocked(oldHead, newHead *types.Header, committed *types.BlockInfo) ([]*types.Block, []*types.Block, error) {
	log.Warn("Reorg", "OldHash", oldHead.Hash().Hex(), "OldNum", oldHead.Number, "NewHash", newHead.Hash().Hex(), "NewNum", newHead.Number)

	var (
		newChain    []*types.Header
		oldChain    []*types.Header
		commonBlock *types.Header
	)

	// Reduce the longer chain to the same number as the shorter one
	if oldHead.Number.Uint64() > newHead.Number.Uint64() {
		// Old chain is longer, gather all transactions and logs as deleted ones
		for ; oldHead != nil && oldHead.Number.Uint64() != newHead.Number.Uint64(); oldHead = bc.GetHeader(oldHead.ParentHash, oldHead.Number.Uint64()-1) {
			oldChain = append(oldChain, oldHead)
		}
	} else {
		// New chain is longer, stash all blocks away for subsequent insertion
		for ; newHead != nil && newHead.Number.Uint64() != oldHead.Number.Uint64(); newHead = bc.GetHeader(newHead.ParentHash, newHead.Number.Uint64()-1) {
			newChain = append(newChain, newHead)
		}
	}
	if oldHead == nil {
		return nil, nil, errInvalidOldChain
	}
	if newHead == nil {
		return nil, nil, errInvalidNewChain
	}

	// Both sides of the reorg are at the same number, reduce both until the common
	// ancestor is found
	for {
		// If the common ancestor was found, bail out
		if oldHead.Hash() == newHead.Hash() {
			commonBlock = oldHead
			break
		}
		// Remove an old block as well as stash away a new block
		oldChain = append(oldChain, oldHead)
		newChain = append(newChain, newHead)

		// Step back with both chains
		oldHead = bc.GetHeader(oldHead.ParentHash, oldHead.Number.Uint64()-1)
		if oldHead == nil {
			return nil, nil, errInvalidOldChain
		}
		newHead = bc.GetHeader(newHead.ParentHash, newHead.Number.Uint64()-1)
		if newHead == nil {
			return nil, nil, errInvalidNewChain
		}
	}

	// A reorg may not take the canonical chain off the XDPoS committed block.
	// go-ethereum enforces the same rule in forkchoiceUpdated: a finalized hash
	// that is not canonical is rejected. XDPoS chooses its own head, so the
	// check is here, before this reorg writes. The caller holds committed until
	// the new head is written, so the check cannot go stale while the reorg
	// writes.
	if err := refuseCommittedReorg(commonBlock, oldChain, newChain, committed); err != nil {
		return nil, nil, err
	}

	// Derive the next-epoch masternode set of every v2 gap block of the new
	// chain before any side effect: the head is not advanced, no event is
	// emitted, and the reorg-detected log entries and their meters below have
	// not run yet, so a failed derivation leaves the chain exactly where it was
	// and the cleanup below is never skipped. The "Reorg" warning at the top of
	// this function is logged before this loop and announces the attempt, not
	// its outcome. Handing the sets to the apply loop keeps each of them in the
	// same batch as the chain markers of its block, which is what makes a gap
	// block canonical together with the snapshot its epoch switch reads.
	//
	// The derivation is anchored at each block's own committed state and never
	// reads the head, so deriving in this order is safe. There is no second
	// source for a block whose state cannot be read, so that block fails the
	// reorg instead of leaving the chain with a set that belongs to another
	// block.
	//
	// The v1 sets are not derived here: they are read back from the checkpoint
	// header extra data and stay on their own path in the apply loop below.
	snapshots := make(map[common.Hash]*engine_v2.SnapshotV2, len(newChain))
	for i := len(newChain) - 1; i >= 1; i-- {
		header := newChain[i]
		if !bc.needsNextEpochSnapshot(header.Number) {
			continue
		}
		if _, ok := snapshots[header.Hash()]; ok {
			continue
		}
		// A set the database already holds does not have to be derived again:
		// the derivation is deterministic, so a stored set that can be served is
		// the one this loop would produce. Skipping it also keeps the loop from
		// failing the reorg over a state that is no longer readable, which is the
		// common case for a gap block that was canonical before the rollback.
		// A record that cannot be served spares nothing - it would reject the
		// epoch it backs - so it is rebuilt here like a missing one.
		//
		// A read that cannot complete is not a missing set, and is not read as
		// one: the same failure would let this loop derive over a set it cannot
		// see, or fail the reorg on the state below when the stored set was the
		// very thing that should have spared it. Both the presence check and the
		// load fail here, before any side effect, the way the startup repair
		// leaves a set it cannot probe alone.
		has, err := rawdb.HasXdposV2Snapshot(bc.db, header.Hash())
		if err != nil {
			// A presence check this node's own database refused says nothing about the blocks of
			// the new chain: a condition of this node, not of the blocks.
			return nil, nil, localConditionf("failed to read the stored next-epoch snapshot of gap block %d (%s): %w", header.Number.Uint64(), header.Hash().Hex(), err)
		}
		if has {
			switch _, lerr := engine_v2.LoadSnapshot(bc.db, header.Hash()); {
			case lerr == nil:
				continue
			case engine_v2.IsUnusableSnapshot(lerr):
				// Rebuilt below, like a missing record.
			default:
				// A load this node's own database refused says nothing about the blocks of the
				// new chain either: a condition of this node, not of the blocks. Failing here
				// keeps the markers below from moving over a record the epoch cannot serve.
				return nil, nil, localConditionf("failed to read the stored next-epoch snapshot of gap block %d (%s): %w", header.Number.Uint64(), header.Hash().Hex(), lerr)
			}
		}
		statedb, err := bc.StateAt(header.Root)
		if err != nil {
			// State this node committed itself and can no longer open is a condition of
			// this node, not of the blocks.
			return nil, nil, localConditionf("failed to open state of gap block %d (%s) for the masternode update: %w", header.Number.Uint64(), header.Hash().Hex(), err)
		}
		snap, err := bc.nextEpochSnapshotOf(statedb, header)
		if err != nil {
			return nil, nil, err
		}
		snapshots[header.Hash()] = snap
	}

	// Ensure the user sees large reorgs
	if len(oldChain) > 0 && len(newChain) > 0 {
		logFn := log.Info
		msg := "Chain reorg detected"
		if len(oldChain) > 63 {
			msg = "Large chain reorg detected"
			logFn = log.Warn
		}
		logFn(msg, "number", commonBlock.Number, "hash", commonBlock.Hash().Hex(),
			"drop", len(oldChain), "dropfrom", oldChain[0].Hash().Hex(), "add", len(newChain), "addfrom", newChain[0].Hash().Hex())
		blockReorgAddMeter.Mark(int64(len(newChain)))
		blockReorgDropMeter.Mark(int64(len(oldChain)))
		blockReorgMeter.Mark(1)
		// refuseCommittedReorg passed, so a block the new chain has at the committed height is the
		// committed block.
		if committed != nil && committed.Number != nil && headerAtNumber(newChain, committed.Number) != nil {
			blockReorgCommittedMeter.Mark(1)
		}
	} else if len(newChain) > 0 {
		// Special case happens in the post merge stage that current head is
		// the ancestor of new head while these two blocks are not consecutive
		log.Info("Extend chain", "add", len(newChain), "number", newChain[0].Number, "hash", newChain[0].Hash())
		blockReorgAddMeter.Mark(int64(len(newChain)))
	} else {
		// len(newChain) == 0 && len(oldChain) > 0
		// rewind the canonical chain to a lower point.
		log.Error("Impossible reorg, please file an issue", "oldnum", oldHead.Number, "oldhash", oldHead.Hash(), "oldblocks", len(oldChain), "newnum", newHead.Number, "newhash", newHead.Hash(), "newblocks", len(newChain))
	}

	// The tx lookup lock is already held by the caller: the lookups below are rewritten as
	// one unit, and readers stay out until this function and, on the adoptHead path, the
	// head write that follows it are done.
	// Reorg can be executed, start reducing the chain's old blocks and appending
	// the new blocks
	var (
		deletedTxs []common.Hash
		rebirthTxs []common.Hash

		removedBlocks []*types.Block
		rebornBlocks  []*types.Block
	)

	// Deleted log emission on the API uses forward order, which is borked, but
	// we'll leave it in for legacy reasons.
	//
	// TODO(karalabe): This should be nuked out, no idea how, deprecate some APIs?
	//
	// The blocks of the removals are retained here and their receipts decoded by adoptHead
	// once the new head is on disk: sending from this function let a subscriber read the
	// chain this reorg is replacing (XDC-26), and decoding here kept every log of the reorg
	// in memory until then. Removed still goes out before reborn, as it did.
	for i := len(oldChain) - 1; i >= 0; i-- {
		block := bc.GetBlock(oldChain[i].Hash(), oldChain[i].Number.Uint64())
		if block == nil {
			return nil, nil, errInvalidOldChain // Corrupt database, mostly here to avoid weird panics
		}
		removedBlocks = append(removedBlocks, block)
		// TODO(daniel): remove chainSideFeed, reference PR #30601
		// Also send event for blocks removed from the canon chain.
		// bc.chainSideFeed.Send(ChainSideEvent{Block: block})
	}

	// Undo old blocks in reverse order
	for i := 0; i < len(oldChain); i++ {
		// Collect all the deleted transactions
		block := bc.GetBlock(oldChain[i].Hash(), oldChain[i].Number.Uint64())
		if block == nil {
			return nil, nil, errInvalidOldChain // Corrupt database, mostly here to avoid weird panics
		}
		for _, tx := range block.Transactions() {
			deletedTxs = append(deletedTxs, tx.Hash())
		}
		// Collect deleted logs and emit them for new integrations
		// if logs := bc.collectLogs(block, true); len(logs) > 0 {
		// 	slices.Reverse(logs) // Emit revertals latest first, older then
		// }
	}

	// The new head (newChain[0]) is not applied by this function - the caller writes it once
	// the reorg is done - but its transactions still belong to the rebirth set: the difference
	// below drops the transactions of the rewound blocks from the lookup table, and leaving
	// the head's out would delete entries the caller is about to write back. Collect them
	// before the loop, whose bounds skip the head.
	if len(newChain) > 0 {
		head := bc.GetBlock(newChain[0].Hash(), newChain[0].Number.Uint64())
		if head == nil {
			return nil, nil, errInvalidNewChain // Corrupt database, mostly here to avoid weird panics
		}
		for _, tx := range head.Transactions() {
			rebirthTxs = append(rebirthTxs, tx.Hash())
		}
	}
	// Read every block the loop below will walk before it writes its first head, and keep
	// them for that loop. The loop advances the head as it goes, so a block whose body this
	// node does not hold has to fail the reorg while the head, the canonical markers and the
	// index are still the old chain's: returned from inside the loop, errInvalidNewChain
	// would leave the head on a promoted block and adoptHead would drop the removals it
	// collected. The head itself was read above, and the loop stops at index 1.
	newBlocks := make([]*types.Block, len(newChain))
	for i := len(newChain) - 1; i >= 1; i-- {
		block := bc.GetBlock(newChain[i].Hash(), newChain[i].Number.Uint64())
		if block == nil {
			return nil, nil, errInvalidNewChain // Corrupt database, mostly here to avoid weird panics
		}
		newBlocks[i] = block
	}
	// Apply the rest of the new blocks in forward order. The loop stops at index 1, the
	// upstream bound: this function does not handle the new chain head, so neither its markers
	// nor, for a gap block, its UpdateM1 are written here. The loop walks the blocks the
	// preflight retained, so it cannot fail: it only writes.
	for i := len(newChain) - 1; i >= 1; i-- {
		// Collect all the included transactions
		block := newBlocks[i]
		for _, tx := range block.Transactions() {
			rebirthTxs = append(rebirthTxs, tx.Hash())
		}
		// Retain the inserted block for the publication, but only for blocks promoted to the
		// canonical chain for the first time. A rollback only rewinds the head markers and
		// leaves the canonical mappings in place, so re-importing a known block across them
		// lands here with those retained blocks as intermediates; their logs were already
		// delivered. The canonicality check has to run inside the rewrite: the head write that
		// follows makes every block this loop walked canonical, so asking then would drop them
		// all.
		if bc.GetCanonicalHash(block.NumberU64()) != block.Hash() {
			rebornBlocks = append(rebornBlocks, block)
		}
		// Update the head block. The body is on disk already: the ancestors were
		// persisted by the writeBlockWithState call that imported them, and the
		// head by the block batch committed before reorg was entered. The
		// preflight above only guards a corrupt database, it is not what writes
		// the body. Keep that order, or the markers written here can outlive the
		// block they point at.
		//
		// The next-epoch masternode set of this block was derived before any side
		// effect, so advancing the head here can no longer fail: the set travels
		// in the same batch as the chain markers. A set taken from the database
		// instead travels with the block that is already stored with it.
		bc.writeHeadBlock(block, snapshots[block.Hash()])
		// prepare set of masternodes for the next epoch
		// Only the v1 era refreshes here: the head walk behind this loop is not
		// evidence about the missing set, since a stored one is skipped above.
		// Asking for a v2 refresh would store that same set straight to the
		// database again, outside the batch just written, and cache it there.
		// The refresh stays behind the head write because the head is what it
		// refreshes.
		bc.refreshMasternodesForGapBlock(block, "Fail to update masternodes during reorg")
		// An epoch switch block reaches the canonical chain here whenever this reorg rewrites
		// one: the staking loop in cmd/XDC has to revalidate the consensus parameters and the
		// masternode duty for the new epoch. The import paths signal only for the block they
		// process, so a head that jumps over the epoch boundary would leave the staking loop on
		// the previous epoch's parameters until the next epoch switch block arrived. The signal
		// coalesces - see SignalCheckpoint - so a second one from a rollback re-import costs
		// nothing.
		//
		// A header the engine cannot decode is only logged here, as notifyEpochSwitchBlock
		// does - see its doc for why neither reports a block this node already has.
		if isEpochSwitch, err := bc.isEpochSwitchBlock(block); err != nil {
			log.Error("[reorg] Error while checking if a promoted block is an epoch switch block", "Hash", block.Hash(), "Number", block.Number())
		} else if isEpochSwitch {
			SignalCheckpoint()
		}
	}

	// Delete useless indexes right now which includes the non-canonical
	// transaction indexes, canonical chain indexes which above the head.
	batch := bc.db.NewBatch()
	for _, tx := range types.HashDifference(deletedTxs, rebirthTxs) {
		rawdb.DeleteTxLookupEntry(batch, tx)
	}
	// Delete all hash markers that are not part of the new canonical chain.
	// reorg deliberately does not write the new chain head - its callers do - so the new
	// head's own marker is the first one that may go. This matches upstream go-ethereum
	// (core/blockchain.go, reorg); keep the two in sync when backporting. Three shapes:
	// len(newChain) == 0 is a pure rewind, len(newChain) == 1 means newChain[0] sits directly
	// above commonBlock, and len(newChain) > 1 means newChain[1] is the head minus one.
	number := commonBlock.Number
	if len(newChain) > 1 {
		number = newChain[1].Number
	}
	for i := number.Uint64() + 1; ; i++ {
		hash := rawdb.ReadCanonicalHash(bc.db, i)
		if hash == (common.Hash{}) {
			break
		}
		rawdb.DeleteCanonicalHash(batch, i)
	}
	if err := batch.Write(); err != nil {
		log.Crit("Failed to delete useless indexes", "err", err)
	}

	return removedBlocks, rebornBlocks, nil
}

// publishReorgLogs delivers the logs a reorg rewrote, once the head it wrote is the one the
// node serves. The reorg hands over blocks, not logs: decoding their receipts during the walk
// held every log of the rewrite until the head write, and only the rollback side of a reorg is
// bounded by the engine's committed-block guard - the new chain segment is not. Decoding one
// block at a time here keeps the publication's footprint at that block's logs plus the batch
// below, and the blocks themselves were read by the reorg already.
//
// Removals go out before any reborn log, as they always did. The publication fills batches with
// at most 512 logs, and each batch is sent with its capacity capped at its length, so a
// subscriber appending to a batch allocates instead of overwriting the first log of the next one.
func (bc *BlockChain) publishReorgLogs(removed, reborn []*types.Block) {
	bc.publishBlockLogs(removed, true)
	bc.publishBlockLogs(reborn, false)
}

// publishBlockLogs sends the logs of blocks in order, filling batches of up to 512 logs across
// block boundaries so the batch shape does not depend on how the logs are distributed.
func (bc *BlockChain) publishBlockLogs(blocks []*types.Block, removed bool) {
	var batch []*types.Log
	flush := func() {
		if len(batch) > 0 {
			bc.flushReorgLogs(batch, removed)
			batch = nil
		}
	}
	for _, block := range blocks {
		logs := bc.collectLogs(block, removed)
		for len(logs) > 0 {
			n := min(len(logs), 512-len(batch))
			batch = append(batch, logs[:n]...)
			logs = logs[n:]
			if len(batch) == 512 {
				flush()
			}
		}
	}
	flush()
}

// flushReorgLogs sends one batch of the publication. The three-index slice caps the batch at its
// length, so a subscriber appending to it allocates instead of overwriting the first log of the
// next batch.
func (bc *BlockChain) flushReorgLogs(batch []*types.Log, removed bool) {
	batch = batch[:len(batch):len(batch)]
	if removed {
		bc.rmLogsFeed.Send(RemovedLogsEvent{batch})
		return
	}
	bc.logsFeed.Send(batch)
}

// PostChainEvents iterates over the events generated by a chain insertion and
// posts them into the event feed.
// TODO: Should not expose PostChainEvents. The chain events should be posted in WriteBlock.
func (bc *BlockChain) PostChainEvents(events []interface{}, logs []*types.Log) {
	// post event logs for further processing
	if logs != nil {
		bc.logsFeed.Send(logs)
	}
	for _, event := range events {
		switch ev := event.(type) {
		case ChainEvent:
			bc.chainFeed.Send(ev)

		case ChainHeadEvent:
			bc.chainHeadFeed.Send(ev)

		case ChainSideEvent:
			bc.chainSideFeed.Send(ev)
		}
	}
}

// futureBlocksLoop processes the 'future block' queue.
func (bc *BlockChain) futureBlocksLoop() {
	futureTimer := time.NewTicker(100 * time.Millisecond)
	defer futureTimer.Stop()

	for {
		select {
		case <-futureTimer.C:
			bc.procFutureBlocks()
		case <-bc.quit:
			return
		}
	}
}

// reportBlockIfFault records block as a bad block when err is a failure the classification
// blames on the block, and does nothing for the local conditions and for a nil error. The
// insertion paths without receipts ask here; the processor paths test badBlock themselves so
// their report keeps the receipts. Either way a sentinel registered in classifyInsertErr is
// answered the same way wherever it stops a batch.
func (bc *BlockChain) reportBlockIfFault(block *types.Block, err error) {
	if block == nil || err == nil || !classifyInsertErr(err).badBlock {
		return
	}
	bc.reportBlock(block, nil, err)
}

// reportBlock logs a bad block error.
func (bc *BlockChain) reportBlock(block *types.Block, receipts types.Receipts, err error) {
	rawdb.WriteBadBlock(bc.db, block)

	commit := "unknown"
	if vcs, ok := internalversion.VCS(); ok && vcs.Commit != "" {
		commit = vcs.Commit
	}

	var roundNumber = types.Round(0)
	engine, ok := bc.Engine().(*XDPoS.XDPoS)
	if ok {
		var err error
		roundNumber, err = engine.EngineV2.GetRoundNumber(block.Header())
		if err != nil {
			log.Error("reportBlock", "GetRoundNumber", err)
		}
	}

	var receiptString string
	for i, receipt := range receipts {
		receiptString += fmt.Sprintf("\n  %d: cumulative: %v gas: %v contract: %v status: %v tx: %v logs: %v bloom: %x state: %x",
			i, receipt.CumulativeGasUsed, receipt.GasUsed, receipt.ContractAddress.Hex(),
			receipt.Status, receipt.TxHash.Hex(), receipt.Logs, receipt.Bloom, receipt.PostState)
	}
	log.Error(fmt.Sprintf(`
########## BAD BLOCK #########
Version: %v
Commit: %v
Number: %v
Hash: %#x
Round: %v
Error: %v
%s
Receipts: %v
##############################
`, internalversion.WithMeta, commit, block.Number(), block.Hash(), roundNumber, err, bc.chainConfig.Description(), receiptString))
}

// InsertHeaderChain attempts to insert the given header chain in to the local
// chain, possibly creating a reorg. If an error is returned, it will return the
// index number of the failing header as well an error describing what went wrong.
//
// The verify parameter can be used to fine tune whether nonce verification
// should be done or not. The reason behind the optional check is because some
// of the header retrieval mechanisms already need to verify nonces, as well as
// because nonces can be verified sparsely, not needing to check each.
func (bc *BlockChain) InsertHeaderChain(chain []*types.Header, checkFreq int) (int, error) {
	start := time.Now()
	if i, err := bc.hc.ValidateHeaderChain(chain, checkFreq); err != nil {
		return i, err
	}

	if !bc.chainmu.TryLock() {
		return 0, ErrChainStopped
	}
	defer bc.chainmu.Unlock()

	whFunc := func(header *types.Header) error {
		// The canonical mapping decides which height a receipt batch may point a
		// lookup at, and commitReceiptBatch holds txLookupLock across that
		// decision and its write. Take it for the header write too, so a
		// header-only reorg cannot land in between.
		bc.txLookupLock.Lock()
		defer bc.txLookupLock.Unlock()
		_, err := bc.hc.WriteHeader(header)
		return err
	}

	return bc.hc.InsertHeaderChain(chain, whFunc, start)
}

// SetChainConfig replaces the chain config without rejecting it: it exists for tests and
// config overrides. An XDPoS schedule outside the CheckSchedule bound is logged, because the
// gap predicates answer false for it and the consensus paths would skip that work without a
// trace. Production paths reach the chain through CheckConfigForkOrder, which refuses such a
// config. The predicates stay total over whatever config is installed here: a schedule with
// Epoch 0 makes them report no gap block rather than divide by zero.
func (bc *BlockChain) SetChainConfig(config *params.ChainConfig) {
	if config != nil {
		if err := config.XDPoS.CheckSchedule(); err != nil {
			log.Error("Chain config has an invalid XDPoS schedule", "err", err)
		}
	}
	bc.chainConfig = config
}

// needsNextEpochSnapshot reports whether the block at number owes the v2
// masternode snapshot of the next epoch. The snapshot travels in the same batch
// as the chain markers of that block, so only the v2 era asks for one: the v1
// set is read back from the checkpoint header extra data and is refreshed
// through UpdateM1At instead.
func (bc *BlockChain) needsNextEpochSnapshot(number *big.Int) bool {
	return bc.isGapBlockNumber(number.Uint64()) &&
		bc.chainConfig.XDPoS.BlockConsensusVersion(number) == params.ConsensusEngineVersion2
}

// nextEpochSnapshotOf derives the masternode snapshot of the next epoch from a
// state committed at the given block. It writes nothing: the caller either hands
// the result to writeHeadBlock or keeps it for the reorg it is about to apply,
// and either way it lands in the same batch as the chain markers of that block,
// so that a gap block can never become canonical without the snapshot its epoch
// switch reads.
//
// The state always has to be the one committed at this very block, and it is
// passed in rather than re-opened here: the extension path still holds the state
// it has just executed, while the reorg path re-opens it from the block root.
// There is no second source anchored at the block, so a state that cannot be
// read fails the derivation instead of producing a set that belongs to another
// block. The ready line is not logged here: deriving is not yet storing, and it
// is writeHeadBlock that reports the set once its batch is on disk.
//
// A subnet also computes the penalties of the next epoch here, from the blocks
// before the gap block, which the engine reaches through the header: they are
// published with the candidates in the block after the gap block.
func (bc *BlockChain) nextEpochSnapshotOf(statedb *state.StateDB, header *types.Header) (*engine_v2.SnapshotV2, error) {
	number, hash := header.Number.Uint64(), header.Hash()
	var (
		snap *engine_v2.SnapshotV2
		err  error
	)
	if engine, ok := bc.engine.(*XDPoS.XDPoS); ok && engine.EngineV2 != nil {
		snap, err = engine.EngineV2.BuildGapSnapshot(bc, statedb, header)
	} else {
		snap, err = engine_v2.BuildSnapshotFromState(statedb, number, hash)
	}
	if err != nil {
		// The set is read off state this node committed itself, so the failure is a condition
		// of this node rather than a fault of the blocks: reported as local so the downloader
		// ends the cycle instead of dropping the peer.
		return nil, localConditionf("failed to derive the next-epoch masternodes of gap block %d (%s): %w", number, hash.Hex(), err)
	}
	log.Info("Updating the next-epoch masternodes", "number", number, "hash", hash.Hex(), "candidates", len(snap.NextEpochCandidates))
	return snap, nil
}

// UpdateM1At refreshes the masternode set of the next epoch for the given
// header. The header is passed in instead of being read from the chain head, so
// that both refresh paths name the block they refresh rather than looking the
// head up a second time.
//
// The refresh itself is the v1 one and is unchanged: the candidates and their
// stakes are read off the state committed at that header, and the result is
// handed to the engine, which keys the v1 set by that very block and keeps it in
// memory. The header therefore has to be the block whose set this refreshes:
// candidates read from anywhere else would be stored as the set of a block they
// did not come from. There is nothing to persist: the v1 set is read back from
// the checkpoint header extra data. Callers therefore keep their position behind
// the head write and pass the header of the block they just made canonical.
func (bc *BlockChain) UpdateM1At(header *types.Header) error {
	engine, ok := bc.Engine().(*XDPoS.XDPoS)
	if bc.Config().XDPoS == nil || !ok {
		return ErrNotXDPoS
	}
	if header == nil {
		return errors.New("nil header in UpdateM1At")
	}
	log.Info("It's time to update new set of masternodes for the next epoch...")
	// Read the candidates and their stakes off the state committed at this
	// header, which is the block this refresh is for. The stakes used to come
	// back from the voting contract over this node's own IPC endpoint: that cost
	// an eth_call per candidate while the chain write lock was held, and it is
	// also what made the refresh depend on an IPC endpoint at all (a node
	// started with --ipcdisable fails the refresh, and the callers turn that
	// failure into log.Crit).
	stateDB, err := bc.StateAt(header.Root)
	if err != nil {
		return fmt.Errorf("failed to open the state of the block for the masternode update: %w", err)
	}

	var ms []utils.Masternode
	// GetCandidates skips the zero entries of the candidates array itself, so
	// there is nothing to filter out here.
	for _, candidate := range stateDB.GetCandidates() {
		ms = append(ms, utils.Masternode{Address: candidate, Stake: stateDB.GetCandidateCap(candidate)})
	}
	// GetCandidates and GetCandidateCap return zero values when the voting
	// contract storage cannot be read, memoizing the failure in StateDB.Error().
	// A set derived from such reads would be empty or partial, so surface the
	// read error instead: there is no IPC fallback for the candidates any more,
	// and the call sites stop the node on any error returned here.
	if err := stateDB.Error(); err != nil {
		return fmt.Errorf("reading the masternodes of the block from state: %w", err)
	}
	if len(ms) == 0 {
		log.Error("No masternode found. Stopping node")
		return errors.New("no masternode found")
	} else {
		utils.SortMasternodesByStakeDesc(ms)
		log.Info("Updating new set of masternodes")
		// The candidates above came from the state committed at this header, so
		// the set the engine stores for that block is derived from that block's
		// own state rather than from wherever the head points.
		err = engine.UpdateMasternodes(bc, header, ms)
		if err != nil {
			return err
		}
		log.Info("Masternodes are ready for the next epoch", "number", header.Number.Uint64(), "hash", header.Hash().Hex())
	}
	return nil
}

// refreshMasternodesForGapBlock refreshes the v1 masternode set of the block when it is the gap
// block of its epoch and the write that stored it did not already carry the set. A chain that
// names XDPoS while running another engine has no set to refresh, so the ErrNotXDPoS UpdateM1At
// reports for it is skipped with a warning; every other failure halts the node, logging critMsg.
func (bc *BlockChain) refreshMasternodesForGapBlock(block *types.Block, critMsg string) {
	if !bc.isGapBlock(block) || bc.needsNextEpochSnapshot(block.Number()) {
		return
	}
	if err := bc.UpdateM1At(block.Header()); err != nil {
		if errors.Is(err, ErrNotXDPoS) {
			log.Warn("Skipping the masternode refresh, the engine is not XDPoS", "number", block.Number(), "hash", block.Hash().Hex())
			return
		}
		log.Crit(critMsg, "number", block.Number(), "hash", block.Hash().Hex(), "err", err)
	}
}

// processTradingAndLendingStates processes the trading and lending states for a given block in the blockchain.
//
// Parameters:
//   - isValidBlockNumber: A boolean indicating whether the block number is valid for processing trading and lending states.
//   - block: The current block being processed.
//   - parent: The parent block of the current block.
//   - statedb: The current state database for the blockchain.
//
// Returns:
//   - *tradingstate.TradingStateDB: The updated trading state database, if applicable.
//   - *lendingstate.LendingStateDB: The updated lending state database, if applicable.
//   - error: An error if any issues occur during processing.
//
// The function performs the following operations:
//  1. Validates if the block number is eligible for trading and lending state processing based on the blockchain configuration.
//  2. Retrieves the block author and validates the block header.
//  3. Fetches the trading and lending services from the consensus engine.
//  4. Retrieves the trading and lending states of the parent block.
//  5. Handles epoch switch logic, including updating medium prices for trading services if the block is an epoch switch block.
//  6. Validates trading and lending orders using the block's transactions and state.
//  7. Processes liquidation data for lending trades if the block is a liquidation block.
//  8. Verifies the integrity of the trading and lending state roots by comparing the computed roots with the expected roots.
func (bc *BlockChain) processTradingAndLendingStates(isValidBlockNumber bool, block *types.Block, parent *types.Header, statedb *state.StateDB) (*tradingstate.TradingStateDB, *lendingstate.LendingStateDB, error) {
	if !isValidBlockNumber || bc.chainConfig.XDPoS == nil || block.NumberU64() <= bc.chainConfig.XDPoS.Epoch {
		return nil, nil, nil
	}

	engine, _ := bc.Engine().(*XDPoS.XDPoS)
	if engine == nil {
		return nil, nil, nil
	}

	author, err := bc.Engine().Author(block.Header()) // Ignore error, we're past header validation
	if err != nil {
		return nil, nil, err
	}

	tradingService := engine.GetXDCXService()
	lendingService := engine.GetLendingService()
	if tradingService == nil || lendingService == nil {
		return nil, nil, nil
	}

	parentAuthor, _ := bc.Engine().Author(parent)
	parentBlock := bc.GetBlock(parent.Hash(), parent.Number.Uint64())
	tradingState, err := tradingService.GetTradingState(parentBlock, parentAuthor)
	if err != nil {
		return nil, nil, err
	}
	lendingState, err := lendingService.GetLendingState(parentBlock, parentAuthor)
	if err != nil {
		return nil, nil, err
	}

	isEpochSwithBlock, epochNumber, err := engine.IsEpochSwitch(block.Header())
	if err != nil {
		log.Error("[insertChain] Error while checking if the incoming block is epoch switch block", "Hash", block.Hash(), "Number", block.Number())
		return tradingState, lendingState, err
	}

	if isEpochSwithBlock {
		if err := tradingService.UpdateMediumPriceBeforeEpoch(epochNumber, tradingState, statedb); err != nil {
			return tradingState, lendingState, err
		}
	} else {
		txMatchBatchData, err := ExtractTradingTransactions(block.Transactions())
		if err != nil {
			return tradingState, lendingState, err
		}
		for _, txMatchBatch := range txMatchBatchData {
			log.Debug("Verify matching transaction", "txHash", txMatchBatch.TxHash.Hex())
			err := bc.validator.ValidateTradingOrder(statedb, tradingState, txMatchBatch, author, block.Header())
			if err != nil {
				return tradingState, lendingState, err
			}
		}
		batches, err := ExtractLendingTransactions(block.Transactions())
		if err != nil {
			return tradingState, lendingState, err
		}
		for _, batch := range batches {
			log.Debug("Verify matching transaction", "txHash", batch.TxHash.Hex())
			err := bc.validator.ValidateLendingOrder(statedb, lendingState, tradingState, batch, author, block.Header())
			if err != nil {
				return tradingState, lendingState, err
			}
		}
		// liquidate / finalize open lendingTrades
		if bc.chainConfig.XDPoS.IsLendingLiquidationBlock(block.Number().Uint64()) {
			_, _, _, _, _, err := lendingService.ProcessLiquidationData(block.Header(), bc, statedb, tradingState, lendingState)
			if err != nil {
				return tradingState, lendingState, fmt.Errorf("failed to ProcessLiquidationData. Err: %v", err)
			}
		}
	}

	if tradingState != nil {
		gotRoot := tradingState.IntermediateRoot()
		expectRoot, _ := tradingService.GetTradingStateRoot(block, author)
		parentRoot, _ := tradingService.GetTradingStateRoot(parentBlock, parentAuthor)
		if gotRoot != expectRoot {
			err = fmt.Errorf("invalid XDCx trading state merke trie got : %s , expect : %s ,parent : %s", gotRoot.Hex(), expectRoot.Hex(), parentRoot.Hex())
			return tradingState, lendingState, err
		}
		log.Debug("XDCX Trading State Root", "number", block.NumberU64(), "parent", parentRoot.Hex(), "nextRoot", expectRoot.Hex())
	}

	if lendingState != nil && tradingState != nil {
		gotRoot := lendingState.IntermediateRoot()
		expectRoot, _ := lendingService.GetLendingStateRoot(block, author)
		parentRoot, _ := lendingService.GetLendingStateRoot(parentBlock, parentAuthor)
		if gotRoot != expectRoot {
			err = fmt.Errorf("invalid lending state merke trie got: %s, expect: %s, parent: %s", gotRoot.Hex(), expectRoot.Hex(), parentRoot.Hex())
			return tradingState, lendingState, err
		}
		log.Debug("XDCX Lending State Root", "number", block.NumberU64(), "parent", parentRoot.Hex(), "nextRoot", expectRoot.Hex())
	}

	return tradingState, lendingState, nil
}
