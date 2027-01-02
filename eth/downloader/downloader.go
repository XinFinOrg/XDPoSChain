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

// Package downloader contains the manual full chain synchronisation.
package downloader

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/XinFinOrg/XDPoSChain"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/engines/engine_v2"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/metrics"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/trie"
)

// proposeBlockHandlerFn is a callback type to handle a block by the consensus
type proposeBlockHandlerFn func(header *types.Header) error

var (
	MaxHashFetch    = 512 // Amount of hashes to be fetched per retrieval request
	MaxBlockFetch   = 128 // Amount of blocks to be fetched per retrieval request
	MaxHeaderFetch  = 192 // Amount of block headers to be fetched per retrieval request
	MaxSkeletonSize = 128 // Number of header fetches to need for a skeleton assembly
	MaxBodyFetch    = 128 // Amount of block bodies to be fetched per retrieval request
	MaxReceiptFetch = 256 // Amount of transaction receipts to allow fetching per request
	MaxStateFetch   = 384 // Amount of node state values to allow fetching per request

	MaxForkAncestry  = 3 * params.EpochDuration // Maximum chain reorganisation
	rttMinEstimate   = 2 * time.Second          // Minimum round-trip time to target for download requests
	rttMaxEstimate   = 20 * time.Second         // Maximum round-trip time to target for download requests
	rttMinConfidence = 0.1                      // Worse confidence factor in our estimated RTT value
	ttlScaling       = 3                        // Constant scaling factor for RTT -> TTL conversion
	ttlLimit         = time.Minute              // Maximum TTL allowance to prevent reaching crazy timeouts

	qosConfidenceCap = 10   // Number of peers above which not to modify RTT confidence
	qosTuningImpact  = 0.25 // Impact that a new tuning target has on the previous value

	maxQueuedHeaders  = 32 * 1024 // [eth/62] Maximum number of headers to queue for import (DOS protection)
	maxHeadersProcess = 2048      // Number of header download results to import at once into the chain
	maxResultsProcess = 2048      // Number of content download results to import at once into the chain

	reorgProtThreshold   = 48 // Threshold number of recent blocks to disable mini reorg protection
	reorgProtHeaderDelay = 2  // Number of headers to delay delivering to cover mini reorgs

	// Pre-pivot headers skip seal checks. Epoch-switch validator lists are bound
	// to a trusted pivot hash before commit; later blocks are fully verified.
	fsHeaderCheckFrequency = 0               // Verification frequency of the downloaded headers during fast sync
	fsHeaderSafetyNet      = 2048            // Number of headers to discard in case a chain violation is detected
	fsHeaderContCheck      = 3 * time.Second // Time interval to check for header continuations during state download
	fsMinFullBlocks        = 64              // Number of blocks to retrieve fully even in fast sync
)

var (
	errBusy                    = errors.New("busy")
	errUnknownPeer             = errors.New("peer is unknown or unhealthy")
	errBadPeer                 = errors.New("action from bad peer ignored")
	errStallingPeer            = errors.New("peer is stalling")
	errNoPeers                 = errors.New("no peers to keep download active")
	errTimeout                 = errors.New("timeout")
	errEmptyHeaderSet          = errors.New("empty header set by peer")
	errPeersUnavailable        = errors.New("no peers available or all tried for download")
	errInvalidAncestor         = errors.New("retrieved ancestor is invalid")
	errInvalidChain            = errors.New("retrieved hash chain is invalid")
	errInvalidBody             = errors.New("retrieved block body is invalid")
	errInvalidReceipt          = errors.New("retrieved receipt is invalid")
	errCancelStateFetch        = errors.New("state data download canceled (requested)")
	errCancelContentProcessing = errors.New("content processing canceled (requested)")
	// errLocalInsertFailure wraps an insertion that failed for a local condition of this node -
	// the chain is stopping, the import was cut short by InterruptInsert, a reorg it refuses, or
	// a batch that ran into a block already stored with its state. It must not be reported as
	// errCancelContentProcessing, which would present a condition the operator has to act on as
	// a cancellation somebody requested; the cause is kept by wrapping, and Synchronise does not
	// drop the peer for it.
	//
	// Returning it ends the sync cycle instead of skipping the offending segment, and that is
	// the intent: a batch is contiguous and splitBlocksForVerification only ever cuts it between
	// a block and its child, so a segment that failed leaves the next one unable to link.
	// Synchronise re-selects a peer once the cycle has ended.
	errLocalInsertFailure = errors.New("local insert failure")
	errCanceled           = errors.New("syncing canceled (requested)")
	errNoSyncActive       = errors.New("no sync active")
	errTooOld             = fmt.Errorf("peer doesn't speak recent enough protocol version (need version >= %d)", minProtocolVer)
	errEnoughBlock        = errors.New("downloader download enough block")
	// ErrFastSyncUntrustedEpochSwitch is returned when a fast sync would commit
	// an XDPoS chain whose checkpoint and epoch-switch validator lists were taken
	// from the sync peer. The pivot hash is what binds those headers. It is a
	// condition of this node's configuration, so every peer gets the same answer.
	ErrFastSyncUntrustedEpochSwitch = errors.New("XDPoS fast sync requires --fastsyncpivotnumber, --fastsyncpivothash and --fastsyncpivotroot")
	// errStoredPivotUnreadable is returned when the local chain holds the
	// configured pivot but this node cannot read it back to check it. The peer
	// did nothing wrong.
	errStoredPivotUnreadable = errors.New("stored pivot block unreadable")
)

type Downloader struct {
	mode uint32         // Synchronisation mode defining the strategy used (per sync cycle)
	mux  *event.TypeMux // Event multiplexer to announce sync operation events

	queue   *queue   // Scheduler for selecting the hashes to download
	peers   *peerSet // Set of active peers from which download can proceed
	stateDB ethdb.Database

	rttEstimate   uint64 // Round trip time to target for download requests
	rttConfidence uint64 // Confidence in the estimated RTT (unit: millionths to allow atomic ops)

	// Statistics
	syncStatsChainOrigin uint64 // Origin block number where syncing started at
	syncStatsChainHeight uint64 // Highest block number known when syncing started
	syncStatsState       stateSyncStats
	syncStatsLock        sync.RWMutex // Lock protecting the sync stats fields

	lightchain LightChain
	blockchain BlockChain

	// Callbacks
	dropPeer            peerDropFn            // Drops a peer for misbehaving
	handleProposedBlock proposeBlockHandlerFn // Consensus v2 specific: Hanle new proposed block

	// Status
	synchroniseMock func(id string, hash common.Hash) error // Replacement for synchronise during testing
	synchronising   int32
	notified        int32
	committed       int32

	// Pivot block configuration (set before sync starts)
	pivotNumber uint64      // Fixed pivot block number (0 = use default calculation)
	pivotHash   common.Hash // Expected pivot block hash for verification
	pivotRoot   common.Hash // State root of pivot block for state sync

	// Gap pivots (calculated from primary pivot at Epoch-block intervals)
	pivotGapNumbers []uint64     // List of gap pivot numbers to sync before primary
	pivotGapLock    sync.RWMutex // Protects pivotGapNumbers

	// Channels
	headerCh      chan dataPack    // Channel receiving inbound block headers
	bodyCh        chan dataPack    // Channel receiving inbound block bodies
	receiptCh     chan dataPack    // Channel receiving inbound receipts
	bodyWakeCh    chan bool        // Channel to signal the block body fetcher of new tasks
	receiptWakeCh chan bool        // Channel to signal the receipt fetcher of new tasks
	headerProcCh  chan *headerTask // Channel to feed the header processor new tasks

	// for stateFetcher
	stateSyncStart chan *stateSync
	trackStateReq  chan *stateReq
	stateCh        chan dataPack // Channel receiving inbound node state data

	// Cancellation and termination
	cancelPeer  string         // Identifier of the peer currently being used as the master (cancel on drop)
	cancelCh    chan struct{}  // Channel to cancel mid-flight syncs
	cancelLock  sync.RWMutex   // Lock to protect the cancel channel and peer in delivers
	cancelWg    sync.WaitGroup // Make sure all fetcher goroutines have exited.
	cancelGate  sync.Mutex     // Serialises cancelWg.Add against cancelWg.Wait; never acquire it while holding cancelLock
	deliverGate sync.RWMutex   // Orders in-flight deliveries against Cancel returning, see deliverWithCancel

	quitCh   chan struct{} // Quit channel to signal termination
	quitLock sync.Mutex    // Lock to prevent double closes

	// Testing hooks
	syncInitHook     func(uint64, uint64)  // Method to call upon initiating a new sync run
	bodyFetchHook    func([]*types.Header) // Method to call upon starting a block body fetch
	receiptFetchHook func([]*types.Header) // Method to call upon starting a receipt fetch
	chainInsertHook  func([]*fetchResult)  // Method to call upon inserting a chain of blocks (possibly in multiple invocations)
}

// LightChain encapsulates functions required to synchronise a light chain.
type LightChain interface {
	// HasHeader verifies a header's presence in the local chain.
	HasHeader(common.Hash, uint64) bool

	// GetHeaderByHash retrieves a header from the local chain.
	GetHeaderByHash(common.Hash) *types.Header

	// CurrentHeader retrieves the head header from the local chain.
	CurrentHeader() *types.Header

	// GetTd returns the total difficulty of a local block.
	GetTd(common.Hash, uint64) *big.Int

	// InsertHeaderChain inserts a batch of headers into the local chain.
	InsertHeaderChain([]*types.Header, int) (int, error)

	// Rollback removes a few recently added elements from the local chain.
	Rollback([]common.Hash)
}

// BlockChain encapsulates functions required to sync a (full or fast) blockchain.
type BlockChain interface {
	Config() *params.ChainConfig
	LightChain

	// HasBlock verifies a block's presence in the local chain.
	HasBlock(common.Hash, uint64) bool

	// HasFastBlock verifies a fast block's presence in the local chain.
	HasFastBlock(common.Hash, uint64) bool

	// GetBlockByHash retrieves a block from the local chain.
	GetBlockByHash(common.Hash) *types.Block

	// CurrentBlock retrieves the header of the head block from the local chain.
	CurrentBlock() *types.Header

	// CurrentSnapBlock retrieves the header of the head snap block from the local chain.
	CurrentSnapBlock() *types.Header

	// FastSyncCommitHead directly commits the head block to a certain entity.
	FastSyncCommitHead(common.Hash) error

	// InsertChain inserts a batch of blocks into the local chain.
	InsertChain(types.Blocks) (int, error)

	// InterruptInsert disables or enables chain insertion.
	InterruptInsert(on bool)

	// InsertReceiptChain inserts a batch of receipts into the local chain.
	InsertReceiptChain(types.Blocks, []types.Receipts) (int, error)

	// IsLocalInsertError reports whether an InsertChain, InsertReceiptChain or
	// InsertHeaderChain failure describes a local condition of this node rather than a fault
	// of the blocks. The chain owns the classification; the downloader needs the verdict to
	// decide whether the peer may be blamed.
	IsLocalInsertError(err error) bool

	// VerifyFastSyncEpochSwitch runs the full consensus check on header when it is an epoch
	// switch, and reports whether it was one. See verifyPivotEpochSwitches.
	VerifyFastSyncEpochSwitch(header *types.Header) (bool, error)

	// RejectEpochSwitch records an epoch switch VerifyFastSyncEpochSwitch rejected, so that no
	// later import accepts it; an error means the record holds only until a restart.
	RejectEpochSwitch(header *types.Header) error

	// RejectedEpochSwitchAncestor returns an epoch switch RejectEpochSwitch recorded that header
	// is or descends from, or nil if there is none.
	RejectedEpochSwitchAncestor(header *types.Header) *types.Header

	// TrieDB retrieves the low level trie database used for interacting
	// with trie nodes.
	TrieDB() *trie.Database
}

// fastSyncPivotTrust is implemented by a chain that records a fast-sync pivot
// whose hash the operator pinned. Ancestors of that pivot keep the validator
// list carried in their headers: the hash chain is what authenticates it.
type fastSyncPivotTrust interface {
	TrustFastSyncPivot(header *types.Header) error
}

// subnetPivotGapSnapshotBuilder is implemented by a chain that derives the V2
// gap snapshot of a subnet fast-sync pivot directly from its synced state and
// the locally committed history 1..P-1, avoiding unpinned P+1 headers.
type subnetPivotGapSnapshotBuilder interface {
	BuildPivotGapSnapshot(statedb *state.StateDB, header *types.Header) (*engine_v2.SnapshotV2, error)
}

// New creates a new downloader to fetch hashes and blocks from remote peers.
func New(stateDb ethdb.Database, mux *event.TypeMux, chain BlockChain, lightchain LightChain, dropPeer peerDropFn, handleProposedBlock proposeBlockHandlerFn) *Downloader {
	if lightchain == nil {
		lightchain = chain
	}

	dl := &Downloader{
		stateDB:             stateDb,
		mux:                 mux,
		queue:               newQueue(blockCacheMaxItems, blockCacheInitialItems),
		peers:               newPeerSet(),
		rttEstimate:         uint64(rttMaxEstimate),
		rttConfidence:       uint64(1000000),
		blockchain:          chain,
		lightchain:          lightchain,
		dropPeer:            dropPeer,
		handleProposedBlock: handleProposedBlock,
		headerCh:            make(chan dataPack, 1),
		bodyCh:              make(chan dataPack, 1),
		receiptCh:           make(chan dataPack, 1),
		bodyWakeCh:          make(chan bool, 1),
		receiptWakeCh:       make(chan bool, 1),
		headerProcCh:        make(chan *headerTask, 1),
		quitCh:              make(chan struct{}),
		stateCh:             make(chan dataPack),
		stateSyncStart:      make(chan *stateSync),
		syncStatsState: stateSyncStats{
			processed: rawdb.ReadFastTrieProgress(stateDb),
		},
		trackStateReq: make(chan *stateReq),
	}
	go dl.qosTuner()
	go dl.stateFetcher()
	return dl
}

// SetPivotBlock sets the fixed pivot block number, hash and state root for fast sync.
// If set, the downloader will use this pivot instead of calculating one,
// and will verify the pivot block's hash after state sync completes.
// It also calculates gap pivots at some intervals that need state sync.
func (d *Downloader) SetPivotBlock(number uint64, hash common.Hash, root common.Hash) {
	// Gap pivots are an XDPoS concept; skip the calculation when XDPoS is not configured.
	if d.blockchain.Config().XDPoS == nil {
		return
	}
	d.pivotNumber = number
	d.pivotHash = hash
	d.pivotRoot = root

	gaps := d.gapPivotNumbers(number)
	d.pivotGapLock.Lock()
	d.pivotGapNumbers = gaps
	if len(d.pivotGapNumbers) > 0 {
		log.Info("SetPivotBlock calculated gap pivots", "primary", number, "gapCount", len(d.pivotGapNumbers), "gaps", d.pivotGapNumbers)
	}
	d.pivotGapLock.Unlock()
}

// gapWindowBase anchors the gap blocks fast sync syncs below a pivot at number: they start
// one gap before it.
func gapWindowBase(epoch, number uint64) uint64 {
	base := number - number%epoch
	return base - min(base, 2*epoch)
}

// gapPivotNumbers returns the gap blocks below a fast sync pivot whose snapshots the
// blocks after the pivot read: (N - N%Epoch - 2*Epoch) - Gap and every later gap block
// below N. Blocks below the pivot are never executed, so these snapshots have to be
// built from state synced for them. It returns nil when XDPoS is not configured or
// the schedule designates no gap block.
//
// The list starts two epochs before the pivot's epoch, not at it. An epoch switch only
// reads the snapshot of the gap block just before it, but the reward checkpoint pays
// the epoch two switches back and, from TIPTieredReward, reads that epoch's standby
// pool from its own gap snapshot. For the first checkpoint after the pivot that epoch
// switch lies below the pivot, and a v2 epoch spans at most Epoch blocks (a round per
// block at least), so it is less than 2*Epoch blocks below N.
func (d *Downloader) gapPivotNumbers(number uint64) []uint64 {
	cfg := d.blockchain.Config().XDPoS
	if cfg == nil {
		return nil
	}
	trigger, ok := cfg.GapTrigger()
	if !ok {
		return nil
	}
	epoch, gap := cfg.Epoch, cfg.Gap
	epochBase := gapWindowBase(epoch, number)
	// That epoch start anchors the list, unless it sits within the first gap of the
	// chain: the trigger itself is then the smallest gap height. This is deliberately
	// not GapBlockNumber's answer, which reports 0 for that shape; SetPivotBlock walks
	// the list to sync the snapshots those heights carry, and 0 carries none.
	baseGap := trigger
	if epochBase >= gap {
		baseGap = epochBase - gap
	}
	var gaps []uint64
	for i := uint64(0); ; i++ {
		gapNumber := baseGap + epoch*i
		if gapNumber >= number {
			break
		}
		gaps = append(gaps, gapNumber)
	}
	return gaps
}

// fastSyncPivotUnanchored reports whether committing this pivot would store
// XDPoS validator lists that were not bound to a trusted pivot hash.
//
// Headers below the pivot are imported without full verification
// (fsHeaderCheckFrequency is 0), wherever the pivot sits relative to the v2
// switch block. A reduced v1 check does not compare checkpoint signer lists, and
// a reduced v2 check has no gap snapshot to judge an epoch-switch list against.
// Every list a block after the pivot is verified against descends from those
// headers, including the list the first v2 epoch is bootstrapped from at the
// switch block, so a pivot below the switch is no safer than one above it. Only
// the pinned pivot hash binds them.
//
// A zero pivot is the exception: the downloader then imports every block in
// full, and the genesis hash binds the start of the chain. A chain without
// XDPoS has no validator lists to trust.
func fastSyncPivotUnanchored(cfg *params.ChainConfig, pivot uint64, trusted bool) bool {
	return pivot != 0 && !trusted && cfg != nil && cfg.XDPoS != nil
}

// AnyFastSyncPivot stands for a pivot that is not known yet. The handler passes
// it to RefuseUnanchoredFastSync before it picks fast sync, when any pivot above
// the genesis is possible.
const AnyFastSyncPivot = math.MaxUint64

// RefuseUnanchoredFastSync returns ErrFastSyncUntrustedEpochSwitch when a fast
// sync to pivot would keep validator lists the sync peer supplied, and nil
// otherwise.
//
// A refused node falls back to a full sync from genesis. Headers, snap-synced
// blocks and receipts stored above an executed genesis head are dropped first:
// a later rebuild would execute the peer's validator lists from them, and the
// snap head would keep steering the sync mode toward fast sync. A chain that
// already has an executed block head is left in place.
//
// It must not run while a cycle's fetchers do: they could store headers above
// the rewound head. syncWithPeer calls it before it starts them. The handler
// calls it with AnyFastSyncPivot before it picks fast sync, from the syncer that
// runs one cycle at a time. That call is needed because two checks read the snap
// head before syncWithPeer runs: the total-difficulty check in the handler and
// the ancestor search. A heavier stale snap branch makes the handler skip every
// peer, and a fork deeper than MaxForkAncestry fails the ancestor search with
// every peer, so the refusal in syncWithPeer would never run.
//
// The handler's call runs before synchronise, so it does not hold the
// downloader's busy lock. When only a stale snap head selects fast sync, the
// fetcher does not drop propagated blocks, and one can be imported between the
// check for an executed block head and the rewind. SetHead takes the chain lock,
// so the import and the rewind do not overlap. The rewind drops that block, and
// the full sync fetches it again.
func (d *Downloader) RefuseUnanchoredFastSync(pivot uint64) error {
	if !fastSyncPivotUnanchored(d.blockchain.Config(), pivot, d.pivotHash != (common.Hash{})) {
		return nil
	}
	if pivot != AnyFastSyncPivot {
		log.Error("Refusing fast sync with an untrusted validator list", "pivot", pivot)
	}
	if err := d.rewindUnanchoredSnapState(); err != nil {
		return errors.Join(ErrFastSyncUntrustedEpochSwitch, err)
	}
	return ErrFastSyncUntrustedEpochSwitch
}

// canonicalHashReader reads the local canonical chain by number.
type canonicalHashReader interface {
	GetCanonicalHash(number uint64) common.Hash
}

// pivotHashMismatch reports a block at the pinned height that contradicts the
// pin. The error is charged to the peer: it serves that block too, also when the
// block was already stored, because the common ancestor is then at or above the
// pivot. Sparing the peer would let the sync pick the heaviest forged branch
// again on every cycle. With a wrong pin every peer fails here, which only the
// operator can fix, hence the error log.
func (d *Downloader) pivotHashMismatch(number uint64, have common.Hash) error {
	log.Error("Fast sync pivot does not match the pinned hash. If this repeats with every peer, check --fastsyncpivotnumber and --fastsyncpivothash, or resync with an empty data directory",
		"number", number, "have", have, "want", d.pivotHash)
	return fmt.Errorf("pivot block hash mismatch: have %x, want %x", have, d.pivotHash)
}

// verifyStoredPivot checks the configured pivot when the local chain already
// holds it, as happens when a fast sync resumes at or above it. The stored
// block must have the pinned hash. It is then recorded as the anchor, as
// processFastSyncContent does for a pivot it downloads.
func (d *Downloader) verifyStoredPivot(number uint64) error {
	reader, ok := d.blockchain.(canonicalHashReader)
	if !ok {
		return fmt.Errorf("%w: block %d: the chain does not expose canonical hashes", errStoredPivotUnreadable, number)
	}
	hash := reader.GetCanonicalHash(number)
	if hash != d.pivotHash {
		return d.pivotHashMismatch(number, hash)
	}
	header := d.lightchain.GetHeaderByHash(hash)
	if header == nil {
		return fmt.Errorf("%w: block %d (%x) has no header", errStoredPivotUnreadable, number, hash)
	}
	log.Info("Stored pivot block hash verified", "number", number, "hash", hash)
	if anchor, ok := d.blockchain.(fastSyncPivotTrust); ok {
		return anchor.TrustFastSyncPivot(header)
	}
	return nil
}

// rewindUnanchoredSnapState rewinds the chain to genesis when its executed head
// is the genesis but headers or snap blocks are stored above it.
func (d *Downloader) rewindUnanchoredSnapState() error {
	rewinder, ok := d.blockchain.(interface {
		SetHead(uint64) error
	})
	if !ok {
		return nil
	}
	if head := d.blockchain.CurrentBlock(); head != nil && head.Number != nil && head.Number.Sign() != 0 {
		return nil
	}
	number := func(h *types.Header) uint64 {
		if h == nil || h.Number == nil {
			return 0
		}
		return h.Number.Uint64()
	}
	snapHead, headerHead := number(d.blockchain.CurrentSnapBlock()), number(d.lightchain.CurrentHeader())
	if snapHead == 0 && headerHead == 0 {
		return nil
	}
	log.Warn("Dropping snap-synced data above genesis after refusing an unpinned fast sync", "snapHead", snapHead, "header", headerHead)
	return rewinder.SetHead(0)
}

// Progress retrieves the synchronisation boundaries, specifically the origin
// block where synchronisation started at (may have failed/suspended); the block
// or header sync is currently at; and the latest known block which the sync targets.
//
// In addition, during the state download phase of fast synchronisation the number
// of processed and the total number of known states are also returned. Otherwise
// these are zero.
func (d *Downloader) Progress() XDPoSChain.SyncProgress {
	// Lock the current stats and return the progress
	d.syncStatsLock.RLock()
	defer d.syncStatsLock.RUnlock()

	current := uint64(0)
	mode := d.getMode()
	switch {
	case d.blockchain != nil && mode == FullSync:
		current = d.blockchain.CurrentBlock().Number.Uint64()
	case d.blockchain != nil && mode == FastSync:
		current = d.blockchain.CurrentSnapBlock().Number.Uint64()
	case d.lightchain != nil:
		current = d.lightchain.CurrentHeader().Number.Uint64()
	default:
		log.Error("Unknown downloader chain/mode combo", "light", d.lightchain != nil, "full", d.blockchain != nil, "mode", mode)
	}
	return XDPoSChain.SyncProgress{
		StartingBlock: d.syncStatsChainOrigin,
		CurrentBlock:  current,
		HighestBlock:  d.syncStatsChainHeight,
		PulledStates:  d.syncStatsState.processed,
		KnownStates:   d.syncStatsState.processed + d.syncStatsState.pending,
	}
}

// Synchronising returns whether the downloader is currently retrieving blocks.
func (d *Downloader) Synchronising() bool {
	return atomic.LoadInt32(&d.synchronising) > 0
}

// RegisterPeer injects a new download peer into the set of block source to be
// used for fetching hashes and blocks from.
func (d *Downloader) RegisterPeer(id string, version uint, peer Peer) error {
	logger := log.New("peer", shortPeerID(id))
	logger.Trace("Registering sync peer")
	if err := d.peers.Register(newPeerConnection(id, version, peer, logger, d.deliverPack, d.cancelSignal)); err != nil {
		logger.Error("Failed to register sync peer", "err", err)
		return err
	}
	d.qosReduceConfidence()

	return nil
}

// deliverPack routes a xdc/166 response packet back into the same channel the
// node layer uses for legacy replies, preserving the delivery meters and the
// cancellation/backpressure behaviour of Downloader.deliver. The cancel channel
// is the one captured when the request was issued, so a reply cannot leak into
// a later sync's shared delivery channel.
func (d *Downloader) deliverPack(packet dataPack, cancel <-chan struct{}) error {
	switch pack := packet.(type) {
	case *headerPack:
		return d.deliverWithCancel(pack.peerId, d.headerCh, pack, headerInMeter, headerDropMeter, cancel)
	case *bodyPack:
		return d.deliverWithCancel(pack.peerId, d.bodyCh, pack, bodyInMeter, bodyDropMeter, cancel)
	case *receiptPack:
		return d.deliverWithCancel(pack.peerId, d.receiptCh, pack, receiptInMeter, receiptDropMeter, cancel)
	case *statePack:
		return d.deliverWithCancel(pack.peerId, d.stateCh, pack, stateInMeter, stateDropMeter, cancel)
	default:
		return fmt.Errorf("unknown data pack %T", packet)
	}
}

// wakeContentFetchers wakes throttled body and receipt fetchers after the
// result cache drains; the header processor may already be done.
func (d *Downloader) wakeContentFetchers() {
	for _, ch := range []chan bool{d.bodyWakeCh, d.receiptWakeCh} {
		select {
		case ch <- true:
		default:
		}
	}
}

// cancelSignal exposes the current sync cancellation channel to request
// consumers. It can be nil between syncs, which disables the select case.
func (d *Downloader) cancelSignal() <-chan struct{} {
	d.cancelLock.RLock()
	defer d.cancelLock.RUnlock()

	return d.cancelCh
}

// RegisterLightPeer injects a light client peer, wrapping it so it appears as a regular peer.
func (d *Downloader) RegisterLightPeer(id string, version uint, peer LightPeer) error {
	return d.RegisterPeer(id, version, &lightPeerWrapper{peer})
}

// UnregisterPeer removes a peer from the known list, preventing any action from
// the specified peer. An effort is also made to return any pending fetches into
// the queue.
//
// Unregistering a peer that is not (or no longer) registered returns
// errNotRegistered without side effects, so repeated or racing calls are safe:
// the cleanup (queue revocation and peer drop event) runs at most once.
func (d *Downloader) UnregisterPeer(id string) error {
	// Unregister the peer from the active peer set and revoke any fetch tasks
	logger := log.New("peer", shortPeerID(id))
	logger.Trace("Unregistering sync peer")
	if err := d.peers.Unregister(id); err != nil {
		if errors.Is(err, errNotRegistered) {
			// Expected: never registered, or removal raced ahead of registration.
			logger.Debug("Sync peer was never registered")
		} else {
			logger.Warn("Failed to unregister sync peer", "err", err)
		}
		return err
	}
	d.queue.Revoke(id)

	return nil
}

// Synchronise tries to sync up our local block chain with a remote peer, both
// adding various sanity checks as well as wrapping it with various log entries.
func (d *Downloader) Synchronise(id string, head common.Hash, td *big.Int, mode SyncMode) error {
	peer, err := d.synchronise(id, head, td, mode)

	switch err {
	case nil, errBusy, errCanceled:
		return err
	}

	if errors.Is(err, errInvalidChain) || errors.Is(err, errBadPeer) || errors.Is(err, errTimeout) ||
		errors.Is(err, errStallingPeer) || errors.Is(err, errEmptyHeaderSet) ||
		errors.Is(err, errPeersUnavailable) || errors.Is(err, errTooOld) || errors.Is(err, errInvalidAncestor) {
		logger := log.New("peer", shortPeerID(id))
		logger.Warn("Synchronisation failed, dropping peer", "err", err)
		if d.dropPeer == nil {
			// The dropPeer method is nil when `--copydb` is used for a local copy.
			// Timeouts can occur if e.g. compaction hits at the wrong time, and can be ignored
			logger.Warn("Downloader wants to drop peer, but peerdrop-function is not set")
		} else if peer != nil && d.peers.Peer(id) == peer {
			// Only drop the connection the sync selected. The id may have been
			// reused by a reconnect while the sync was running.
			d.dropPeer(id, peer.peer)
		}
		return err
	}
	log.Warn("Synchronisation failed, retrying", "err", err)
	return err
}

// synchronise will select the peer and use it for synchronising. If an empty string is given
// it will use the best peer possible and synchronize if its TD is higher than our own. If any of the
// checks fail an error will be returned. This method is synchronous
//
// It also returns the selected connection, which a reconnect may have replaced
// by the time the sync returns.
func (d *Downloader) synchronise(id string, hash common.Hash, td *big.Int, mode SyncMode) (*peerConnection, error) {
	// Mock out the synchronisation if testing
	if d.synchroniseMock != nil {
		return d.peers.Peer(id), d.synchroniseMock(id, hash)
	}
	// Make sure only one goroutine is ever allowed past this point at once
	if !atomic.CompareAndSwapInt32(&d.synchronising, 0, 1) {
		return nil, errBusy
	}
	defer atomic.StoreInt32(&d.synchronising, 0)

	// Post a user notification of the sync (only once per session)
	if atomic.CompareAndSwapInt32(&d.notified, 0, 1) {
		log.Info("Block synchronisation started")
	}
	// Reset the queue, peer set and wake channels to clean any internal leftover state
	d.queue.Reset(blockCacheMaxItems, blockCacheInitialItems)
	d.peers.Reset()

	for _, ch := range []chan bool{d.bodyWakeCh, d.receiptWakeCh} {
		select {
		case <-ch:
		default:
		}
	}
	for _, ch := range []chan dataPack{d.headerCh, d.bodyCh, d.receiptCh} {
		for empty := false; !empty; {
			select {
			case <-ch:
			default:
				empty = true
			}
		}
	}
	for empty := false; !empty; {
		select {
		case <-d.headerProcCh:
		default:
			empty = true
		}
	}
	// Create cancel channel for aborting mid-flight and mark the master peer
	cancelCh := make(chan struct{})
	d.cancelLock.Lock()
	d.cancelCh = cancelCh
	d.cancelPeer = id
	d.cancelLock.Unlock()

	defer d.Cancel() // No matter what, we can't leave the cancel channel open

	// Atomically set the requested sync mode
	atomic.StoreUint32(&d.mode, uint32(mode))

	// Retrieve the origin peer and initiate the downloading process
	p := d.peers.Peer(id)
	if p == nil {
		return nil, errUnknownPeer
	}
	return p, d.syncWithPeer(p, hash, td, cancelCh)
}

func (d *Downloader) getMode() SyncMode {
	return SyncMode(atomic.LoadUint32(&d.mode))
}

// syncWithPeer starts a block synchronization based on the hash chain from the
// specified peer and head hash.
func (d *Downloader) syncWithPeer(p *peerConnection, hash common.Hash, td *big.Int, cancelCh chan struct{}) (err error) {
	d.mux.Post(StartEvent{})
	defer func() {
		// reset on error
		if err != nil {
			d.mux.Post(FailedEvent{err})
		} else {
			d.mux.Post(DoneEvent{})
		}
	}()
	if p.version < minProtocolVer {
		return errTooOld
	}
	mode := d.getMode()

	log.Debug("Synchronising with the network", "peer", shortPeerID(p.id), "eth", p.version, "head", hash, "td", td, "mode", mode)
	defer func(start time.Time) {
		log.Debug("Synchronisation terminated", "elapsed", time.Since(start))
	}(time.Now())

	// Look up the sync boundaries: the common ancestor and the target block
	latest, err := d.fetchHeight(p, hash)
	if err != nil {
		return err
	}
	height := latest.Number.Uint64()

	origin, err := d.findAncestor(p, latest)
	if err != nil {
		return err
	}
	d.syncStatsLock.Lock()
	if d.syncStatsChainHeight <= origin || d.syncStatsChainOrigin > origin {
		d.syncStatsChainOrigin = origin
	}
	d.syncStatsChainHeight = height
	d.syncStatsLock.Unlock()

	// Ensure our origin point is below any fast sync pivot point
	pivot := uint64(0)
	if mode == FastSync {
		if d.pivotNumber != 0 {
			// Use configured pivot block
			log.Info("Using configured pivot block", "number", d.pivotNumber, "origin", origin)
			pivot = d.pivotNumber
		} else if height <= uint64(fsMinFullBlocks) {
			origin = 0
		} else {
			pivot = height - uint64(fsMinFullBlocks)
			if pivot <= origin {
				origin = pivot - 1
			}
			log.Info("[syncWithPeer] Activating fast sync with an automatic pivot", "pivot", pivot, "origin", origin, "height", height)
		}
		// One check covers the whole cycle: the pin is fixed at startup, and a
		// pivot of zero never moves.
		if err := d.RefuseUnanchoredFastSync(pivot); err != nil {
			return err
		}
	}
	d.committed = 1
	if mode == FastSync && pivot != 0 {
		d.committed = 0
	}
	if mode == FastSync && d.pivotNumber != 0 && pivot <= origin {
		// The retrieval starts above the pivot, so processFastSyncContent
		// never compares it with the pinned hash or records it as the anchor.
		// Do both for the stored block.
		if err := d.verifyStoredPivot(pivot); err != nil {
			return err
		}
		d.committed = 1
	}
	// Initiate the sync using a concurrent header and content retrieval algorithm
	d.queue.Prepare(origin+1, mode)
	if d.syncInitHook != nil {
		d.syncInitHook(origin, height)
	}

	// Older protocols have no request ids and keep the sequential path.
	concurrent := p.version >= eth.XDC166

	// With a 166 origin the whole sync uses the request-sink fetchers, which
	// only reserve 166 peers. A legacy peer that holds an outstanding body or
	// receipt is not tried in this sync; if the 166 set cannot serve it, the
	// fetcher returns errPeersUnavailable and the origin is dropped. Falling
	// back would require running the legacy delivery path alongside the
	// request-sink fetchers.

	fetchers := []func() error{
		func() error {
			if concurrent {
				return d.fetchHeaders166(p, origin+1, pivot, height, latest.Hash())
			}
			return d.fetchHeaders(p, origin+1, pivot)
		},
		func() error {
			if concurrent {
				return d.fetchBodies166(origin + 1)
			}
			return d.fetchBodies(origin + 1)
		},
		func() error {
			if concurrent {
				return d.fetchReceipts166(origin + 1)
			}
			return d.fetchReceipts(origin + 1)
		},
		func() error { return d.processHeaders(origin+1, pivot, td) },
	}
	var rejected *rejectedEpochSwitchError
	if mode == FastSync {
		fetchers = append(fetchers, func() error {
			err := d.processFastSyncContent(latest)
			errors.As(err, &rejected)
			return err
		})
	} else if mode == FullSync {
		fetchers = append(fetchers, func() error { return d.processFullSyncContent(height) })
	}
	err = d.spawnSync(fetchers, cancelCh)
	// spawnSync returns once every fetcher has stopped. A header worker still running would
	// import headers on top of the rejected one and move the head back above it.
	if rejected != nil {
		d.rollbackRejectedEpochSwitch(rejected.header)
	}
	return err
}

// spawnSync runs d.process and all given fetcher functions to completion in
// separate goroutines, returning the first error that appears.
func (d *Downloader) spawnSync(fetchers []func() error, cancelCh chan struct{}) error {
	errc := make(chan error, len(fetchers))

	// Register under cancelGate so a concurrent Cancel either waits for these
	// fetchers or observes the sync as already cancelled: WaitGroup forbids Add
	// from a zero counter racing Wait, and a sync cancelled before it could
	// register must not start fetchers after Cancel returns.
	d.cancelGate.Lock()
	if syncCancelled(cancelCh) {
		// The sync was cancelled after it installed its cancel channel but
		// before any fetcher was registered. Nothing is in flight, so report
		// the cancellation and leave the fetchers unstarted. Close the queue
		// before releasing the gate so this sync stops touching it before a
		// concurrent Cancel returns.
		d.queue.Close()
		d.cancelGate.Unlock()
		return errCanceled
	}
	d.cancelWg.Add(len(fetchers))
	d.cancelGate.Unlock()

	for _, fn := range fetchers {
		go func() { defer d.cancelWg.Done(); errc <- fn() }()
	}
	// Wait for the first error, then terminate the others.
	var err error
	for i := 0; i < len(fetchers); i++ {
		if i == len(fetchers)-1 {
			// Close the queue when all fetchers have exited.
			// This will cause the block processor to end when
			// it has processed the queue.
			d.queue.Close()
		}
		if err = <-errc; err != nil && err != errCanceled {
			break
		}
	}
	d.queue.Close()
	d.Cancel()
	if err == errEnoughBlock {
		return nil
	}
	return err
}

// cancel aborts all of the operations and resets the queue. However, cancel does
// not wait for the running download goroutines to finish. This method should be
// used when cancelling the downloads from inside the downloader.
func (d *Downloader) cancel() {
	// Close the current cancel channel
	d.cancelLock.Lock()
	defer d.cancelLock.Unlock()

	if d.cancelCh != nil {
		select {
		case <-d.cancelCh:
			// Channel was already closed
		default:
			close(d.cancelCh)
		}
	}
}

// syncCancelled reports whether the cancel channel of a starting sync was
// closed before it could register its fetchers. The caller must hold
// cancelGate: Cancel closes the channel before it takes the gate, so the spawn
// either observes the close here or registers before Cancel waits.
//
// The channel is passed in instead of read from d.cancelCh, so the check cannot
// observe a channel installed by another sync. spawnSync called directly by
// tests passes nil and every registration proceeds.
func syncCancelled(cancelCh chan struct{}) bool {
	if cancelCh == nil {
		return false
	}
	select {
	case <-cancelCh:
		return true
	default:
		return false
	}
}

// Cancel aborts all of the operations and waits for the fetchers that the sync
// it cancelled had registered. A sync that installed its cancel channel but has
// not registered its fetchers yet never starts them: spawnSync observes the
// closed channel and returns errCanceled, so Cancel does not have to wait for a
// registration that may sit behind unrelated work. A sync that starts after
// this call has returned is not cancelled by it.
func (d *Downloader) Cancel() {
	d.blockchain.InterruptInsert(true)
	d.cancel()
	// Wait for deliveries that already passed the cancellation precheck. A
	// reply admitted after this barrier could land in a channel the next sync
	// has already drained, and the channel a delivery carries is either the one
	// just closed here or an older, already closed one, so its send cannot
	// block behind an open channel.
	d.deliverGate.Lock()
	d.deliverGate.Unlock()
	d.cancelGate.Lock()
	d.cancelWg.Wait()
	d.cancelGate.Unlock()
	d.blockchain.InterruptInsert(false)
}

// Terminate interrupts the downloader, canceling all pending operations.
// The downloader cannot be reused after calling Terminate.
func (d *Downloader) Terminate() {
	// Close the termination channel (make sure double close is allowed)
	d.quitLock.Lock()
	select {
	case <-d.quitCh:
	default:
		close(d.quitCh)
	}
	d.quitLock.Unlock()

	// Cancel any pending download requests
	d.Cancel()
}

// fetchHeight retrieves the head header of the remote peer to aid in estimating
// the total time a pending synchronisation would take.
func (d *Downloader) fetchHeight(p *peerConnection, hash common.Hash) (*types.Header, error) {
	// xdc/166 answers through the per-request sink, so fetch the head directly.
	if p.version >= eth.XDC166 {
		headers, _, err := d.fetchHeadersByHash(p, hash, 1, 0, false)
		if err != nil {
			return nil, err
		}
		if len(headers) != 1 {
			p.log.Warn("Multiple headers for single request", "headers", len(headers))
			return nil, fmt.Errorf("%w: multiple headers (%d) for single request", errBadPeer, len(headers))
		}
		head := headers[0]
		p.log.Debug("Remote head header identified", "number", head.Number, "hash", head.Hash())
		return head, nil
	}
	// Request the advertised remote head block and wait for the response
	p.requestHeadersByHash(hash, 1, 0, false)

	ttl := d.requestTTL()
	timeout := time.After(ttl)
	for {
		select {
		case <-d.cancelCh:
			return nil, errCanceled

		case packet := <-d.headerCh:
			// Discard anything not from the origin peer
			if packet.PeerId() != p.id {
				log.Debug("Received headers from incorrect peer", "peer", shortPeerID(packet.PeerId()))
				break
			}
			// Make sure the peer actually gave something valid
			headers := packet.(*headerPack).headers
			if len(headers) != 1 {
				p.log.Warn("Multiple headers for single request", "headers", len(headers))
				return nil, fmt.Errorf("%w: multiple headers (%d) for single request", errBadPeer, len(headers))
			}
			head := headers[0]
			p.log.Debug("Remote head header identified", "number", head.Number, "hash", head.Hash())
			return head, nil

		case <-timeout:
			p.log.Debug("Waiting for head header timed out", "elapsed", ttl)
			return nil, errTimeout

		case <-d.bodyCh:
		case <-d.receiptCh:
			// Out of bounds delivery, ignore
		}
	}
}

// Sampling parameters of the fixed ancestor span request: two samples spaced
// one skipped header apart, spanning three consecutive blocks and sampling
// only its two ends.
const (
	spanSampleCount = 2 // samples per span request
	spanSampleSkip  = 1 // headers skipped between two samples
)

// calculateRequestSpan calculates what headers to request from a peer when trying to determine the
// common ancestor.
// The request shape is fixed at spanSampleCount samples spaced spanSampleSkip
// skipped headers apart; the function returns the parameters to be used for
// peer.RequestHeadersByNumber:
//
//	from - starting block number
//	max - the highest block the search should consider from the response,
//	i.e. the top of the acceptance window; it can top out past the peer's
//	head when 'from' is clamped up to zero (see the clamp below)
//
// The sampling top is the highest block below the remote head, capped at
// the local head, because usableAsAncestor rejects every candidate above it and
// samples there are wasted round trips. The window spans three
// consecutive blocks and samples only its two ends, so a common ancestor at
// the top sample, at the lower one, or on the skipped middle between them
// all yields a hit in the first round trip. A hit at the top sample is
// returned as is, while a hit at the lower one leaves the true ancestor
// somewhere in the two-block gap under the top sample, and a single
// binary-search probe at the skipped middle resolves it whichever block
// it is. When the capped top sits below 2, the raw start would be negative,
// so 'from' is clamped up to zero and the fixed two-sample window is left
// as is, topping it out past the sampling top; candidates above the local
// head are rejected by usableAsAncestor's head guard.
func calculateRequestSpan(remoteHeight, localHeight uint64) (int64, uint64) {
	// The remote head itself was already fetched to learn the remote height,
	// so the sampling top starts at the highest block below it. The local
	// head cap on it is described in the doc comment. max(remoteHeight, 1)-1
	// saturates the decrement at zero, avoiding the uint64 underflow a raw
	// remoteHeight-1 would hit at genesis.
	spanTop := min(max(remoteHeight, 1)-1, localHeight)
	// The capped top and the block two below it. The skipped middle block is
	// deliberate; see the doc comment for the geometry, the clamp, and the
	// refinement trade-off.
	width := (spanSampleCount - 1) * (spanSampleSkip + 1)
	from := max(int(spanTop)-width, 0)
	return int64(from), uint64(from + width)
}

// usableAsAncestor reports whether a remote block may be used as the common ancestor.
// Blocks above the local head are rejected even when their body is on disk:
// side chain blocks written ahead of the head are known by hash, and accepting
// one as the ancestor skips the range the chain still has to import. The span
// search's acceptance window follows the raw request, so it can top out above
// the head when 'from' is clamped up to zero; this guard is what keeps those
// above-head candidates out of the ancestor search.
func (d *Downloader) usableAsAncestor(mode SyncMode, hash common.Hash, number, localHeight uint64) bool {
	if number > localHeight {
		return false
	}
	switch mode {
	case FullSync:
		return d.blockchain.HasBlock(hash, number)
	case FastSync:
		return d.blockchain.HasFastBlock(hash, number)
	default:
		return d.lightchain.HasHeader(hash, number)
	}
}

// findAncestor tries to locate the common ancestor link of the local chain and
// a remote peers blockchain. In the general case when our node was in sync and
// on the correct chain, checking the top N links should already get us a match.
// In the rare scenario when we ended up on a long reorganisation (i.e. none of
// the head links match), we do a binary search to find the common ancestor.
func (d *Downloader) findAncestor(p *peerConnection, remoteHeader *types.Header) (uint64, error) {
	// Figure out the valid ancestor range to prevent rewrite attacks
	var (
		floor        = int64(-1)
		localHeight  uint64
		remoteHeight = remoteHeader.Number.Uint64()
	)
	mode := d.getMode()
	switch mode {
	case FullSync:
		localHeight = d.blockchain.CurrentBlock().Number.Uint64()
	case FastSync:
		localHeight = d.blockchain.CurrentSnapBlock().Number.Uint64()
	default:
		localHeight = d.lightchain.CurrentHeader().Number.Uint64()
	}
	p.log.Debug("Looking for common ancestor", "local", localHeight, "remote", remoteHeight)

	if localHeight >= MaxForkAncestry {
		floor = int64(localHeight - MaxForkAncestry)
	}
	// The common ancestor can never sit above the local head, and
	// usableAsAncestor rejects every candidate above it, so cap both the span
	// search and the binary search there. Otherwise a head far below the
	// remote, or stale side chain segments stored above it, burn the whole
	// search on candidates that cannot be accepted instead of anchoring in
	// one round trip.
	ancestorLimitExclusive := localHeight + 1

	from, spanMax := calculateRequestSpan(remoteHeight, localHeight)

	p.log.Trace("Span searching for common ancestor", "count", spanSampleCount, "from", from, "skip", spanSampleSkip)
	p.requestHeadersByNumber(uint64(from), spanSampleCount, spanSampleSkip, false)

	// Wait for the remote response to the head fetch
	number, hash := uint64(0), common.Hash{}

	ttl := d.requestTTL()
	timeout := time.After(ttl)

	for finished := false; !finished; {
		select {
		case <-d.cancelCh:
			return 0, errCanceled

		case packet := <-d.headerCh:
			// Discard anything not from the origin peer
			if packet.PeerId() != p.id {
				log.Debug("Received headers from incorrect peer", "peer", shortPeerID(packet.PeerId()))
				break
			}
			// Make sure the peer actually gave something valid
			headers := packet.(*headerPack).headers
			if len(headers) == 0 {
				p.log.Warn("Empty head header set")
				return 0, errEmptyHeaderSet
			}
			// Make sure the peer's reply conforms to the request
			for i, header := range headers {
				expectNumber := from + int64(i)*int64(spanSampleSkip+1)
				if number := header.Number.Int64(); number != expectNumber {
					p.log.Warn("Head headers broke chain ordering", "index", i, "requested", expectNumber, "received", number)
					return 0, fmt.Errorf("%w: %v", errInvalidChain, errors.New("head headers broke chain ordering"))
				}
			}
			// Check if a common ancestor was found
			finished = true
			for i := len(headers) - 1; i >= 0; i-- {
				// Skip any headers that underflow/overflow our requested set
				if headers[i].Number.Int64() < from || headers[i].Number.Uint64() > spanMax {
					continue
				}
				// Otherwise check if we already know the header or not
				h := headers[i].Hash()
				n := headers[i].Number.Uint64()

				if d.usableAsAncestor(mode, h, n, localHeight) {
					number, hash = n, h
					break
				}
			}

		case <-timeout:
			p.log.Debug("Waiting for head header timed out", "elapsed", ttl)
			return 0, errTimeout

		case <-d.bodyCh:
		case <-d.receiptCh:
			// Out of bounds delivery, ignore
		}
	}
	// A span hit is only the highest SAMPLED common block: the search steps
	// over skip headers, so the true fork can sit in the unsampled gap below
	// the next sample (e.g. at localHeight-1 when the head-capped window is
	// {head-2, head}, or at the head itself when the clamped window missed it
	// and the hit fell back to genesis). A hit at the local head or at the
	// top of the window leaves no gap to close and is returned as is; any
	// other hit seeds the binary search below with the gap bounds, the hit
	// being the known-common lower bound and the next sample the
	// known-rejected upper one.
	// floor starts at -1 and stays there while the local chain is shorter
	// than MaxForkAncestry, so it must be clamped to zero before the
	// unsigned conversion: uint64(-1) would silently become MaxUint64 and
	// leave the binary search correct only through unsigned wraparound.
	start, end := uint64(0), min(remoteHeight, ancestorLimitExclusive)
	if floor > 0 {
		start = uint64(floor)
	}
	if !hash.IsZero() {
		if int64(number) <= floor {
			p.log.Warn("Ancestor below allowance", "number", number, "hash", hash, "allowance", floor)
			return 0, errInvalidAncestor
		}
		if gap := number + spanSampleSkip + 1; number < localHeight && gap <= spanMax {
			// The next sample is the known-rejected upper bound of the
			// refinement. The clamped window keeps its count, so it can top
			// out past the local head and past the peer's; probe neither:
			// usableAsAncestor rejects the former, and the latter comes back
			// empty and fails the sync. The local-head clamp is explicit so
			// the not-above-the-head invariant does not hinge on the branch
			// guard plus the fixed skip arithmetic.
			// The remote-head bound is exclusive, so the peer's head itself stays
			// probeable; compare before incrementing, because a head advertised at
			// MaxUint64 would wrap remoteHeight+1 to zero and silently collapse
			// the refinement interval to an empty range.
			start, end = number, min(gap, ancestorLimitExclusive)
			if remoteHeight < end {
				end = remoteHeight + 1
			}
		} else {
			p.log.Debug("Found common ancestor", "number", number, "hash", hash)
			return number, nil
		}
	}
	p.log.Trace("Binary searching for common ancestor", "start", start, "end", end)

	for start+1 < end {
		// Split our chain interval in two, and request the hash to cross check
		check := (start + end) / 2

		ttl := d.requestTTL()
		timeout := time.After(ttl)

		p.requestHeadersByNumber(check, 1, 0, false)

		// Wait until a reply arrives to this request
		for arrived := false; !arrived; {
			select {
			case <-d.cancelCh:
				return 0, errCanceled

			case packer := <-d.headerCh:
				// Discard anything not from the origin peer
				if packer.PeerId() != p.id {
					log.Debug("Received headers from incorrect peer", "peer", shortPeerID(packer.PeerId()))
					break
				}
				// Make sure the peer actually gave something valid
				headers := packer.(*headerPack).headers
				if len(headers) != 1 {
					p.log.Warn("Multiple headers for single request", "headers", len(headers))
					return 0, fmt.Errorf("%w: multiple headers (%d) for single request", errBadPeer, len(headers))
				}
				arrived = true

				// Modify the search interval based on the response
				h := headers[0].Hash()
				n := headers[0].Number.Uint64()

				// The search is capped at the local head, so an honest peer
				// can never offer a probe above it; any probe that is not a
				// known block narrows the search below it.
				if !d.usableAsAncestor(mode, h, n, localHeight) {
					end = check
					break
				}
				header := d.lightchain.GetHeaderByHash(h) // Independent of sync mode, header surely exists
				if header.Number.Uint64() != check {
					p.log.Warn("Received non requested header", "number", header.Number, "hash", header.Hash(), "request", check)
					return 0, fmt.Errorf("%w: non-requested header (%d)", errBadPeer, header.Number)
				}
				start = check
				hash = h

			case <-timeout:
				p.log.Debug("Waiting for search header timed out", "elapsed", ttl)
				return 0, errTimeout

			case <-d.bodyCh:
			case <-d.receiptCh:
				// Out of bounds delivery, ignore
			}
		}
	}
	// Ensure valid ancestry and return
	if int64(start) <= floor {
		p.log.Warn("Ancestor below allowance", "number", start, "hash", hash, "allowance", floor)
		return 0, errInvalidAncestor
	}
	p.log.Debug("Found common ancestor", "number", start, "hash", hash)
	return start, nil
}

// delayReorgProtectedHeaders withholds the trailing reorg-protection delay
// from a batch, or returns it whole when withholding every header would stall
// the fetch loop.
func delayReorgProtectedHeaders(logger log.Logger, tag string, head uint64, headers []*types.Header) []*types.Header {
	if len(headers) == 0 || head+uint64(reorgProtThreshold) >= headers[len(headers)-1].Number.Uint64() {
		return headers
	}
	n := len(headers)
	if n <= reorgProtHeaderDelay {
		logger.Debug(tag+" reorg protection skipped: would remove all headers", "localHead", head, "lastHeaderNum", headers[n-1].Number.Uint64(), "threshold", reorgProtThreshold, "totalReceived", n)
		return headers
	}
	logger.Debug(tag+" reorg protection delaying headers", "localHead", head, "lastHeaderNum", headers[n-1].Number.Uint64(), "threshold", reorgProtThreshold, "totalReceived", n, "delaying", reorgProtHeaderDelay, "remaining", n-reorgProtHeaderDelay)
	return headers[:n-reorgProtHeaderDelay]
}

// fetchHeaders keeps retrieving headers concurrently from the number
// requested, until no more are returned, potentially throttling on the way. To
// facilitate concurrency but still protect against malicious nodes sending bad
// headers, we construct a header chain skeleton using the "origin" peer we are
// syncing with, and fill in the missing headers using anyone else. Headers from
// other peers are only accepted if they map cleanly to the skeleton. If no one
// can fill in the skeleton - not even the origin peer - it's assumed invalid and
// the origin is dropped.
func (d *Downloader) fetchHeaders(p *peerConnection, from uint64, pivot uint64) error {
	p.log.Debug("Directing header downloads", "origin", from)
	defer p.log.Debug("Header download terminated")

	// Create a timeout timer, and the associated header fetcher
	skeleton := true            // Skeleton assembly phase or finishing up
	request := time.Now()       // time of the last skeleton fetch request
	timeout := time.NewTimer(0) // timer to dump a non-responsive active peer
	<-timeout.C                 // timeout channel should be initially empty
	defer timeout.Stop()

	var ttl time.Duration
	getHeaders := func(from uint64) {
		request = time.Now()

		ttl = d.requestTTL()
		timeout.Reset(ttl)

		if skeleton {
			p.log.Trace("Fetching skeleton headers", "count", MaxHeaderFetch, "from", from)
			p.requestHeadersByNumber(from+uint64(MaxHeaderFetch)-1, MaxSkeletonSize, MaxHeaderFetch-1, false)
		} else {
			p.log.Trace("Fetching full headers", "count", MaxHeaderFetch, "from", from)
			p.requestHeadersByNumber(from, MaxHeaderFetch, 0, false)
		}
	}
	// Start pulling the header chain skeleton until all is done
	getHeaders(from)

	mode := d.getMode()
	for {
		select {
		case <-d.cancelCh:
			return errCanceled

		case packet := <-d.headerCh:
			// Make sure the active peer is giving us the skeleton headers
			if packet.PeerId() != p.id {
				log.Debug("Received skeleton from incorrect peer", "peer", shortPeerID(packet.PeerId()))
				break
			}
			headerReqTimer.UpdateSince(request)
			timeout.Stop()

			// If the skeleton's finished, pull any remaining head headers directly from the origin
			if packet.Items() == 0 && skeleton {
				skeleton = false
				getHeaders(from)
				continue
			}
			// If no more headers are inbound, notify the content fetchers and return
			if packet.Items() == 0 {
				// Don't abort header fetches while the pivot is downloading
				if atomic.LoadInt32(&d.committed) == 0 && pivot <= from {
					p.log.Debug("No headers, waiting for pivot commit")
					select {
					case <-time.After(fsHeaderContCheck):
						getHeaders(from)
						continue
					case <-d.cancelCh:
						return errCanceled
					}
				}
				// Pivot done (or not in fast sync) and no more headers, terminate the process
				p.log.Debug("No more headers available")
				select {
				case d.headerProcCh <- nil:
					return nil
				case <-d.cancelCh:
					return errCanceled
				}
			}
			headers := packet.(*headerPack).headers
			hashes := packet.(*headerPack).hashes

			// If we received a skeleton batch, resolve internals concurrently
			if skeleton {
				filled, hashset, proced, err := d.fillHeaderSkeleton(p, from, headers)
				if err != nil {
					p.log.Debug("Skeleton chain invalid", "err", err)
					return fmt.Errorf("%w: %v", errInvalidChain, err)
				}
				headers = filled[proced:]
				hashes = hashset[proced:]
				from += uint64(proced)
			} else {
				// If we're closing in on the chain head, but haven't yet reached it, delay
				// the last few headers so mini reorgs on the head don't cause invalid hash
				// chain errors.
				if len(headers) > 0 {
					// Retrieve the current head we're at
					head := uint64(0)
					if mode == LightSync {
						head = d.lightchain.CurrentHeader().Number.Uint64()
					} else {
						head = d.blockchain.CurrentSnapBlock().Number.Uint64()
						if full := d.blockchain.CurrentBlock().Number.Uint64(); head < full {
							head = full
						}
					}
					headers = delayReorgProtectedHeaders(p.log, "[fetchHeaders]", head, headers)
					hashes = hashes[:len(headers)]
				}
			}
			// Insert all the new headers and fetch the next batch
			if len(headers) > 0 {
				p.log.Trace("Scheduling new headers", "count", len(headers), "from", from)
				select {
				case d.headerProcCh <- &headerTask{
					headers: headers,
					hashes:  hashes,
				}:
				case <-d.cancelCh:
					return errCanceled
				}
				from += uint64(len(headers))
				getHeaders(from)
			} else {
				// No headers delivered, or all of them being delayed, sleep a bit and retry
				p.log.Trace("All headers delayed, waiting")
				select {
				case <-time.After(fsHeaderContCheck):
					getHeaders(from)
					continue
				case <-d.cancelCh:
					return errCanceled
				}
			}

		case <-timeout.C:
			if d.dropPeer == nil {
				// The dropPeer method is nil when `--copydb` is used for a local copy.
				// Timeouts can occur if e.g. compaction hits at the wrong time, and can be ignored
				p.log.Warn("Downloader wants to drop peer, but peerdrop-function is not set", "peer", shortPeerID(p.id))
				break
			}
			// Header retrieval timed out, consider the peer bad and drop
			p.log.Debug("Header request timed out", "elapsed", ttl)
			headerTimeoutMeter.Mark(1)
			d.dropPeer(p.id, p.peer)

			// Finish the sync gracefully instead of dumping the gathered data though
			for _, ch := range []chan bool{d.bodyWakeCh, d.receiptWakeCh} {
				select {
				case ch <- false:
				case <-d.cancelCh:
				}
			}
			select {
			case d.headerProcCh <- nil:
			case <-d.cancelCh:
			}
			return fmt.Errorf("%w: header request timed out", errBadPeer)
		}
	}
}

// fetchHeaders166 is the xdc/166 counterpart of fetchHeaders. Requests block
// until reply, cancellation, teardown or timeout, and never use the legacy
// delivery channel. headHash is the head fetched at sync start, used to tell
// withholding from a head change on a short or empty header reply.
func (d *Downloader) fetchHeaders166(p *peerConnection, from uint64, pivot uint64, head uint64, headHash common.Hash) error {
	p.log.Debug("Directing header downloads", "origin", from)
	defer p.log.Debug("Header download terminated")

	skeleton := true
	mode := d.getMode()
	sameHead := func() bool {
		hash, _ := p.peer.Head()
		return hash == headHash
	}

	getHeaders := func(from uint64) ([]*types.Header, []common.Hash, error) {
		if skeleton {
			p.log.Trace("Fetching skeleton headers", "count", MaxHeaderFetch, "from", from)
			return d.fetchHeadersByNumber(p, from+uint64(MaxHeaderFetch)-1, MaxSkeletonSize, MaxHeaderFetch-1, false)
		}
		p.log.Trace("Fetching full headers", "count", MaxHeaderFetch, "from", from)
		return d.fetchHeadersByNumber(p, from, MaxHeaderFetch, 0, false)
	}
	for {
		headers, hashes, err := getHeaders(from)
		switch err {
		case nil:
		case errCanceled:
			return err

		default:
			// Treat any retrieval failure as the master peer's fault.
			if d.dropPeer == nil {
				// dropPeer is nil with --copydb, where timeouts can be ignored.
				p.log.Warn("Downloader wants to drop peer, but peerdrop-function is not set", "peer", shortPeerID(p.id))
			} else {
				d.dropPeer(p.id, p.peer)
			}
			for _, ch := range []chan bool{d.bodyWakeCh, d.receiptWakeCh} {
				select {
				case ch <- false:
				case <-d.cancelCh:
				}
			}
			select {
			case d.headerProcCh <- nil:
			case <-d.cancelCh:
			}
			return fmt.Errorf("%w: header request failed: %v", errBadPeer, err)
		}
		if skeleton && len(headers) == 0 {
			// A malicious peer may withhold advertised headers indefinitely. If
			// the advertised head changed, the short skeleton may be a reorg
			// instead, so fall back to direct requests without dropping.
			if from+uint64(MaxHeaderFetch)-1 <= head && sameHead() {
				p.log.Warn("Peer withheld skeleton headers", "advertised", head, "withheld", from+uint64(MaxHeaderFetch)-1)
				return fmt.Errorf("%w: withheld skeleton headers: advertised %d, withheld #%d", errStallingPeer, head, from+uint64(MaxHeaderFetch)-1)
			}
			p.log.Debug("No skeleton, fetching headers directly")
			skeleton = false
			continue
		}
		if len(headers) == 0 {
			// A direct request below the advertised head must return at least
			// one header. If the peer still advertises the head we fetched at
			// sync start, an empty reply is withholding, not the end of sync.
			// A changed head may mean the canonical chain moved below the old
			// target, so don't drop an honest peer for the short reply.
			if !skeleton && from <= head {
				if sameHead() {
					p.log.Warn("Peer withheld direct headers", "advertised", head, "from", from)
					return fmt.Errorf("%w: withheld direct headers: advertised %d, from %d", errStallingPeer, head, from)
				}
				p.log.Debug("Peer head changed during sync, accepting short reply", "advertised", head, "from", from)
			}
			if atomic.LoadInt32(&d.committed) == 0 && pivot <= from {
				p.log.Debug("No headers, waiting for pivot commit")
				select {
				case <-time.After(fsHeaderContCheck):
					continue
				case <-d.cancelCh:
					return errCanceled
				}
			}
			p.log.Debug("No more headers available")
			select {
			case d.headerProcCh <- nil:
				return nil
			case <-d.cancelCh:
				return errCanceled
			}
		}
		if skeleton {
			filled, hashset, proced, err := d.fillHeaderSkeleton(p, from, headers)
			if err != nil {
				p.log.Debug("Skeleton chain invalid", "err", err)
				return fmt.Errorf("%w: %v", errInvalidChain, err)
			}
			headers = filled[proced:]
			hashes = hashset[proced:]
			from += uint64(proced)
		} else {
			// A malicious peer may withhold advertised headers indefinitely. A
			// short reply is only withholding while the peer still advertises
			// the head fetched at sync start; a changed head may be a reorg.
			if n := len(headers); n < MaxHeaderFetch && headers[n-1].Number.Uint64() < head && sameHead() {
				p.log.Warn("Peer withheld headers", "advertised", head, "delivered", headers[n-1].Number.Uint64())
				return fmt.Errorf("%w: withheld headers: advertised %d, delivered %d", errStallingPeer, head, headers[n-1].Number.Uint64())
			}
			// Delay the last headers near the head so mini reorgs do not break
			// hash continuity.
			if len(headers) > 0 {
				head := uint64(0)
				if mode == LightSync {
					head = d.lightchain.CurrentHeader().Number.Uint64()
				} else {
					head = d.blockchain.CurrentSnapBlock().Number.Uint64()
					if full := d.blockchain.CurrentBlock().Number.Uint64(); head < full {
						head = full
					}
				}
				headers = delayReorgProtectedHeaders(p.log, "[fetchHeaders166]", head, headers)
				hashes = hashes[:len(headers)]
			}
		}
		if len(headers) > 0 {
			p.log.Trace("Scheduling new headers", "count", len(headers), "from", from)
			select {
			case d.headerProcCh <- &headerTask{
				headers: headers,
				hashes:  hashes,
			}:
			case <-d.cancelCh:
				return errCanceled
			}
			from += uint64(len(headers))
		} else {
			p.log.Trace("All headers delayed, waiting")
			select {
			case <-time.After(fsHeaderContCheck):
				continue
			case <-d.cancelCh:
				return errCanceled
			}
		}
	}
}

// fillHeaderSkeleton concurrently retrieves headers from all our available peers
// and maps them to the provided skeleton header chain.
//
// Any partial results from the beginning of the skeleton is (if possible) forwarded
// immediately to the header processor to keep the rest of the pipeline full even
// in the case of header stalls.
//
// The method returs the entire filled skeleton and also the number of headers
// already forwarded for processing.
func (d *Downloader) fillHeaderSkeleton(p *peerConnection, from uint64, skeleton []*types.Header) ([]*types.Header, []common.Hash, int, error) {
	log.Debug("Filling up skeleton", "from", from)
	d.queue.ScheduleSkeleton(from, skeleton)

	var err error
	if p.version >= eth.XDC166 {
		// xdc/166 peers fill the skeleton through their per-request sinks.
		err = d.concurrentFetch((*headerQueue)(d))
		if err != nil {
			log.Debug("Skeleton fill failed", "err", err)
		}
	} else {
		var (
			deliver = func(packet dataPack) (int, error) {
				pack := packet.(*headerPack)
				return d.queue.DeliverHeaders(pack.peerId, pack.headers, pack.hashes, d.headerProcCh)
			}
			expire  = func() map[string]int { return d.queue.ExpireHeaders(d.requestTTL()) }
			reserve = func(p *peerConnection, count int) (*fetchRequest, bool, bool) {
				return d.queue.ReserveHeaders(p, count), false, false
			}
			fetch    = func(p *peerConnection, req *fetchRequest) error { return p.FetchHeaders(req.From, MaxHeaderFetch) }
			capacity = func(p *peerConnection) int { return p.HeaderCapacity(d.requestRTT()) }
			setIdle  = func(p *peerConnection, accepted int, deliveryTime time.Time) {
				p.SetHeadersIdle(accepted, deliveryTime)
			}
		)
		err = d.fetchParts(d.headerCh, deliver, d.queue.headerContCh, expire,
			d.queue.PendingHeaders, d.queue.InFlightHeaders, reserve,
			nil, fetch, d.queue.CancelHeaders, capacity, d.peers.HeaderIdlePeers, setIdle, "headers")
	}
	log.Debug("Skeleton fill terminated", "err", err)

	filled, hashes, proced := d.queue.RetrieveHeaders()
	return filled, hashes, proced, err
}

// fetchBodies iteratively downloads the scheduled block bodies, taking any
// available peers, reserving a chunk of blocks for each, waiting for delivery
// and also periodically checking for timeouts.
func (d *Downloader) fetchBodies(from uint64) error {
	log.Debug("Downloading block bodies", "origin", from)

	var (
		deliver = func(packet dataPack) (int, error) {
			pack := packet.(*bodyPack)
			return d.queue.DeliverBodies(pack.peerId, pack.transactions, pack.txHashes, pack.uncles, pack.uncleHashes)
		}
		expire   = func() map[string]int { return d.queue.ExpireBodies(d.requestTTL()) }
		fetch    = func(p *peerConnection, req *fetchRequest) error { return p.FetchBodies(req) }
		capacity = func(p *peerConnection) int { return p.BlockCapacity(d.requestRTT()) }
		setIdle  = func(p *peerConnection, accepted int, deliveryTime time.Time) { p.SetBodiesIdle(accepted, deliveryTime) }
	)
	err := d.fetchParts(d.bodyCh, deliver, d.bodyWakeCh, expire,
		d.queue.PendingBlocks, d.queue.InFlightBlocks, d.queue.ReserveBodies,
		d.bodyFetchHook, fetch, d.queue.CancelBodies, capacity, d.peers.BodyIdlePeers, setIdle, "bodies")

	log.Debug("Block body download terminated", "err", err)
	return err
}

// fetchReceipts iteratively downloads the scheduled block receipts, taking any
// available peers, reserving a chunk of receipts for each, waiting for delivery
// and also periodically checking for timeouts.
func (d *Downloader) fetchReceipts(from uint64) error {
	log.Debug("Downloading transaction receipts", "origin", from)

	var (
		deliver = func(packet dataPack) (int, error) {
			pack := packet.(*receiptPack)
			return d.queue.DeliverReceipts(pack.peerId, pack.receipts, pack.hashes)
		}
		expire   = func() map[string]int { return d.queue.ExpireReceipts(d.requestTTL()) }
		fetch    = func(p *peerConnection, req *fetchRequest) error { return p.FetchReceipts(req) }
		capacity = func(p *peerConnection) int { return p.ReceiptCapacity(d.requestRTT()) }
		setIdle  = func(p *peerConnection, accepted int, deliveryTime time.Time) {
			p.SetReceiptsIdle(accepted, deliveryTime)
		}
	)
	err := d.fetchParts(d.receiptCh, deliver, d.receiptWakeCh, expire,
		d.queue.PendingReceipts, d.queue.InFlightReceipts, d.queue.ReserveReceipts,
		d.receiptFetchHook, fetch, d.queue.CancelReceipts, capacity, d.peers.ReceiptIdlePeers, setIdle, "receipts")

	log.Debug("Transaction receipt download terminated", "err", err)
	return err
}

func (d *Downloader) fetchBodies166(from uint64) error {
	log.Debug("Downloading block bodies", "origin", from)
	err := d.concurrentFetch((*bodyQueue)(d))

	log.Debug("Block body download terminated", "err", err)
	return err
}

func (d *Downloader) fetchReceipts166(from uint64) error {
	log.Debug("Downloading receipts", "origin", from)
	err := d.concurrentFetch((*receiptQueue)(d))

	log.Debug("Receipt download terminated", "err", err)
	return err
}

// fetchParts iteratively downloads scheduled block parts, taking any available
// peers, reserving a chunk of fetch requests for each, waiting for delivery and
// also periodically checking for timeouts.
//
// As the scheduling/timeout logic mostly is the same for all downloaded data
// types, this method is used by each for data gathering and is instrumented with
// various callbacks to handle the slight differences between processing them.
//
// The instrumentation parameters:
//   - errCancel:   error type to return if the fetch operation is cancelled (mostly makes logging nicer)
//   - deliveryCh:  channel from which to retrieve downloaded data packets (merged from all concurrent peers)
//   - deliver:     processing callback to deliver data packets into type specific download queues (usually within `queue`)
//   - wakeCh:      notification channel for waking the fetcher when new tasks are available (or sync completed)
//   - expire:      task callback method to abort requests that took too long and return the faulty peers (traffic shaping)
//   - pending:     task callback for the number of requests still needing download (detect completion/non-completability)
//   - inFlight:    task callback for the number of in-progress requests (wait for all active downloads to finish)
//   - throttle:    task callback to check if the processing queue is full and activate throttling (bound memory use)
//   - reserve:     task callback to reserve new download tasks to a particular peer (also signals partial completions)
//   - fetchHook:   tester callback to notify of new tasks being initiated (allows testing the scheduling logic)
//   - fetch:       network callback to actually send a particular download request to a physical remote peer
//   - cancel:      task callback to abort an in-flight download request and allow rescheduling it (in case of lost peer)
//   - capacity:    network callback to retrieve the estimated type-specific bandwidth capacity of a peer (traffic shaping)
//   - idle:        network callback to retrieve the currently (type specific) idle peers that can be assigned tasks
//   - setIdle:     network callback to set a peer back to idle and update its estimated capacity (traffic shaping)
//   - kind:        textual label of the type being downloaded to display in log mesages
func (d *Downloader) fetchParts(deliveryCh chan dataPack, deliver func(dataPack) (int, error), wakeCh chan bool,
	expire func() map[string]int, pending func() int, inFlight func() bool, reserve func(*peerConnection, int) (*fetchRequest, bool, bool),
	fetchHook func([]*types.Header), fetch func(*peerConnection, *fetchRequest) error, cancel func(*fetchRequest), capacity func(*peerConnection) int,
	idle func() ([]*peerConnection, int), setIdle func(*peerConnection, int, time.Time), kind string) error {
	// Create a ticker to detect expired retrieval tasks
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	update := make(chan struct{}, 1)

	// Prepare the queue and fetch block parts until the block header fetcher's done
	finished := false
	for {
		select {
		case <-d.cancelCh:
			return errCanceled

		case packet := <-deliveryCh:
			deliveryTime := time.Now()
			// If the peer was previously banned and failed to deliver its pack
			// in a reasonable time frame, ignore its message.
			if peer := d.peers.Peer(packet.PeerId()); peer != nil {
				// Deliver the received chunk of data and check chain validity
				accepted, err := deliver(packet)
				if errors.Is(err, errInvalidChain) {
					return err
				}
				// Unless a peer delivered something completely else than requested (usually
				// caused by a timed out request which came through in the end), set it to
				// idle. If the delivery's stale, the peer should have already been idled.
				if !errors.Is(err, errStaleDelivery) {
					setIdle(peer, accepted, deliveryTime)
				}
				// Issue a log to the user to see what's going on
				switch {
				case err == nil && packet.Items() == 0:
					peer.log.Trace("Requested data not delivered", "type", kind)
				case err == nil:
					peer.log.Trace("Delivered new batch of data", "type", kind, "count", packet.Stats())
				default:
					peer.log.Debug("Failed to deliver retrieved data", "type", kind, "err", err)
				}
			}
			// Blocks assembled, try to update the progress
			select {
			case update <- struct{}{}:
			default:
			}

		case cont := <-wakeCh:
			// The header fetcher sent a continuation flag, check if it's done
			if !cont {
				finished = true
			}
			// Headers arrive, try to update the progress
			select {
			case update <- struct{}{}:
			default:
			}

		case <-ticker.C:
			// Sanity check update the progress
			select {
			case update <- struct{}{}:
			default:
			}

		case <-update:
			// Short circuit if we lost all our peers
			if d.peers.Len() == 0 {
				return errNoPeers
			}
			// Check for fetch request timeouts and demote the responsible peers
			for pid, fails := range expire() {
				if peer := d.peers.Peer(pid); peer != nil {
					// If a lot of retrieval elements expired, we might have overestimated the remote peer or perhaps
					// ourselves. Only reset to minimal throughput but don't drop just yet. If even the minimal times
					// out that sync wise we need to get rid of the peer.
					//
					// The reason the minimum threshold is 2 is because the downloader tries to estimate the bandwidth
					// and latency of a peer separately, which requires pushing the measures capacity a bit and seeing
					// how response times reacts, to it always requests one more than the minimum (i.e. min 2).
					if fails > 2 {
						peer.log.Trace("Data delivery timed out", "type", kind)
						setIdle(peer, 0, time.Now())
					} else {
						peer.log.Debug("Stalling delivery, dropping", "type", kind)

						if d.dropPeer == nil {
							// The dropPeer method is nil when `--copydb` is used for a local copy.
							// Timeouts can occur if e.g. compaction hits at the wrong time, and can be ignored
							peer.log.Warn("Downloader wants to drop peer, but peerdrop-function is not set", "peer", shortPeerID(pid))
						} else {
							d.dropPeer(pid, peer.peer)

							// If this peer was the master peer, abort sync immediately
							d.cancelLock.RLock()
							master := pid == d.cancelPeer
							d.cancelLock.RUnlock()

							if master {
								d.cancel()
								return errTimeout
							}
						}
					}
				}
			}
			// If there's nothing more to fetch, wait or terminate
			if pending() == 0 {
				if !inFlight() && finished {
					log.Debug("Data fetching completed", "type", kind)
					return nil
				}
				break
			}
			// Send a download request to all idle peers, until throttled
			progressed, throttled, running := false, false, inFlight()
			idles, total := idle()
			pendCount := pending()
			for _, peer := range idles {
				// Short circuit if throttling activated
				if throttled {
					break
				}
				// Short circuit if there is no more available task.
				if pendCount = pending(); pendCount == 0 {
					break
				}
				// Reserve a chunk of fetches for a peer. A nil can mean either that
				// no more headers are available, or that the peer is known not to
				// have them.
				request, progress, throttle := reserve(peer, capacity(peer))
				if progress {
					progressed = true
				}
				if throttle {
					throttled = true
					throttleCounter.Inc(1)
				}
				if request == nil {
					continue
				}
				if request.From > 0 {
					peer.log.Trace("Requesting new batch of data", "type", kind, "from", request.From)
				} else {
					peer.log.Trace("Requesting new batch of data", "type", kind, "count", len(request.Headers), "from", request.Headers[0].Number)
				}
				// Fetch the chunk and make sure any errors return the hashes to the queue
				if fetchHook != nil {
					fetchHook(request.Headers)
				}
				if err := fetch(peer, request); err != nil {
					// Although we could try and make an attempt to fix this, this error really
					// means that we've double allocated a fetch task to a peer. If that is the
					// case, the internal state of the downloader and the queue is very wrong so
					// better hard crash and note the error instead of silently accumulating into
					// a much bigger issue.
					panic(fmt.Sprintf("%v: %s fetch assignment failed", peer, kind))
				}
				running = true
			}
			// Make sure that we have peers available for fetching. If all peers have been tried
			// and all failed throw an error
			if !progressed && !throttled && !running && len(idles) == total && pendCount > 0 {
				return errPeersUnavailable
			}
		}
	}
}

// processHeaders takes batches of retrieved headers from an input channel and
// keeps processing and scheduling them into the header chain and downloader's
// queue until the stream ends or a failure occurs.
func (d *Downloader) processHeaders(origin uint64, pivot uint64, td *big.Int) error {
	// Keep a count of uncertain headers to roll back
	var (
		rollback    []*types.Header
		rollbackErr error
		mode        = d.getMode()
		// Highest header written to the light chain this cycle. Block imports
		// move the header head back to the inserted block, so CurrentHeader
		// can trail the headers the peer already delivered. A bailing peer
		// never advances it, keeping the stalling-peer detection intact.
		lastInserted *types.Header
		timer        = time.NewTimer(time.Second)
	)
	defer timer.Stop()
	defer func() {
		if len(rollback) > 0 {
			// Flatten the headers and roll them back
			hashes := make([]common.Hash, len(rollback))
			for i, header := range rollback {
				hashes[i] = header.Hash()
			}
			lastHeader, lastFastBlock, lastBlock := d.lightchain.CurrentHeader().Number, common.Big0, common.Big0
			if mode != LightSync {
				lastFastBlock = d.blockchain.CurrentSnapBlock().Number
				lastBlock = d.blockchain.CurrentBlock().Number
			}
			d.lightchain.Rollback(hashes)
			curFastBlock, curBlock := common.Big0, common.Big0
			if mode != LightSync {
				curFastBlock = d.blockchain.CurrentSnapBlock().Number
				curBlock = d.blockchain.CurrentBlock().Number
			}
			log.Warn("Rolled back headers", "count", len(hashes),
				"header", fmt.Sprintf("%d->%d", lastHeader, d.lightchain.CurrentHeader().Number),
				"fast", fmt.Sprintf("%d->%d", lastFastBlock, curFastBlock),
				"block", fmt.Sprintf("%d->%d", lastBlock, curBlock), "reason", rollbackErr)
		}
	}()

	// Wait for batches of headers to process
	gotHeaders := false

	for {
		select {
		case <-d.cancelCh:
			rollbackErr = errCanceled
			return errCanceled

		case task := <-d.headerProcCh:
			// Terminate header processing if we synced up
			if task == nil || len(task.headers) == 0 {
				// Notify everyone that headers are fully processed
				for _, ch := range []chan bool{d.bodyWakeCh, d.receiptWakeCh} {
					select {
					case ch <- false:
					case <-d.cancelCh:
					}
				}
				// If no headers were retrieved at all, the peer violated its TD promise that it had a
				// better chain compared to ours. The only exception is if its promised blocks were
				// already imported by other means (e.g. fetcher):
				//
				// R <remote peer>, L <local node>: Both at block 10
				// R: Mine block 11, and propagate it to L
				// L: Queue block 11 for import
				// L: Notice that R's head and TD increased compared to ours, start sync
				// L: Import of block 11 finishes
				// L: Sync begins, and finds common ancestor at 11
				// L: Request new headers up from 11 (R's TD was higher, it must have something)
				// R: Nothing to give
				if mode != LightSync {
					head := d.blockchain.CurrentBlock()
					if !gotHeaders && td.Cmp(d.blockchain.GetTd(head.Hash(), head.Number.Uint64())) > 0 {
						return errStallingPeer
					}
				}
				// If fast or light syncing, ensure promised headers are indeed delivered. This is
				// needed to detect scenarios where an attacker feeds a bad pivot and then bails out
				// of delivering the post-pivot blocks that would flag the invalid content.
				//
				// This check cannot be executed "as is" for full imports, since blocks may still be
				// queued for processing when the header download completes. However, as long as the
				// peer gave us something useful, we're already happy/progressed (above check).
				if mode == FastSync || mode == LightSync {
					head := d.lightchain.CurrentHeader()
					if lastInserted != nil && lastInserted.Number.Uint64() > head.Number.Uint64() {
						head = lastInserted
					}
					if td.Cmp(d.lightchain.GetTd(head.Hash(), head.Number.Uint64())) > 0 {
						return errStallingPeer
					}
				}
				// Disable any rollback and return
				rollback = nil
				return nil
			}
			// Otherwise split the chunk of headers into batches and process them
			headers, hashes := task.headers, task.hashes

			gotHeaders = true
			for len(headers) > 0 {
				// Terminate if something failed in between processing chunks
				select {
				case <-d.cancelCh:
					rollbackErr = errCanceled
					return errCanceled
				default:
				}
				// Select the next chunk of headers to import
				limit := maxHeadersProcess
				if limit > len(headers) {
					limit = len(headers)
				}
				chunkHeaders := headers[:limit]
				chunkHashes := hashes[:limit]
				// In case of header only syncing, validate the chunk immediately
				if mode == FastSync || mode == LightSync {
					// Collect the yet unknown headers to mark them as uncertain
					unknown := make([]*types.Header, 0, len(headers))
					for i, header := range chunkHeaders {
						if !d.lightchain.HasHeader(chunkHashes[i], header.Number.Uint64()) {
							unknown = append(unknown, header)
						}
					}
					// Headers before the pivot are not seal-checked. Epoch-switch
					// validator lists in that range are bound to a trusted pivot
					// hash before commit; blocks after the pivot are fully verified
					// when InsertChain imports them.
					frequency := fsHeaderCheckFrequency
					if n, err := d.lightchain.InsertHeaderChain(chunkHeaders, frequency); err != nil {
						rollbackErr = err
						// If some headers were inserted, add them too to the rollback list
						if n > 0 {
							rollback = append(rollback, chunkHeaders[:n]...)
						}
						// A local condition says nothing about the peer that served the headers, so
						// it must not become the errInvalidChain that drops it. See localInsertFailure.
						if d.blockchain.IsLocalInsertError(err) {
							return d.localInsertFailure(localInsertStop{where: whereHeaders, from: chunkHeaders[0].Number, index: n}, err)
						}
						log.Debug("Invalid header encountered", "number", chunkHeaders[n].Number, "hash", chunkHashes[n], "parent", chunkHeaders[n].ParentHash, "err", err)
						return fmt.Errorf("%w: %w", errInvalidChain, err)
					}
					// All verifications passed, store newly found uncertain headers
					rollback = append(rollback, unknown...)
					if len(rollback) > fsHeaderSafetyNet {
						rollback = append(rollback[:0], rollback[len(rollback)-fsHeaderSafetyNet:]...)
					}
					lastInserted = chunkHeaders[len(chunkHeaders)-1]
				}
				// Unless we're doing light chains, schedule the headers for associated content retrieval
				if mode == FullSync || mode == FastSync {
					// If we've reached the allowed number of pending headers, stall a bit
					for d.queue.PendingBlocks() >= maxQueuedHeaders || d.queue.PendingReceipts() >= maxQueuedHeaders {
						if !timer.Stop() {
							select {
							case <-timer.C:
							default:
							}
						}
						timer.Reset(time.Second)
						select {
						case <-d.cancelCh:
							rollbackErr = errCanceled
							return errCanceled
						case <-timer.C:
						}
					}
					// Otherwise insert the headers for content retrieval
					inserts := d.queue.Schedule(chunkHeaders, chunkHashes, origin)
					if len(inserts) != len(chunkHeaders) {
						rollbackErr = fmt.Errorf("stale headers: len inserts %v len(chunk) %v", len(inserts), len(chunkHeaders))
						return fmt.Errorf("%w: stale headers", errBadPeer)
					}
				}
				headers = headers[limit:]
				hashes = hashes[limit:]
				origin += uint64(limit)
			}

			// Update the highest block number we know if a higher one is found.
			d.syncStatsLock.Lock()
			if d.syncStatsChainHeight < origin {
				d.syncStatsChainHeight = origin - 1
			}
			d.syncStatsLock.Unlock()

			// Signal the content downloaders of the availability of new tasks
			for _, ch := range []chan bool{d.bodyWakeCh, d.receiptWakeCh} {
				select {
				case ch <- true:
				default:
				}
			}
		}
	}
}

// flushAtBoundary reports whether the block sitting at residue number inside its
// epoch ends an import boundary for full sync. The epoch boundaries are always a
// boundary; the gap boundary is added only when the schedule designates one
// (hasGap), so a schedule without a gap block keeps the epoch flushes and never
// matches a residue the trigger does not select.
func flushAtBoundary(number, epoch, trigger uint64, hasGap bool) bool {
	if number == 0 || number == epoch-1 {
		return true
	}
	return hasGap && number == trigger
}

// processFullSyncContent takes fetch results from the queue and imports them into the chain.
func (d *Downloader) processFullSyncContent(height uint64) error {
	for {
		results := d.queue.Results(true)
		d.wakeContentFetchers()
		if len(results) == 0 {
			return nil
		}
		cfg := d.blockchain.Config()
		// An unset epoch has no boundary inside the batch to cut at, so it shares the
		// single-batch path of a chain without XDPoS instead of dividing by zero. An
		// epoch that is set keeps its epoch boundaries whether or not the schedule
		// designates a gap block: core's block import depends on the switch block
		// being the first of its segment.
		if cfg != nil && cfg.XDPoS != nil && cfg.XDPoS.Epoch != 0 {
			epoch := cfg.XDPoS.Epoch
			trigger, hasGap := cfg.XDPoS.GapTrigger()
			inserts := []*fetchResult{}
			for i := 0; i < len(results); i++ {
				number := results[i].Header.Number.Uint64() % epoch
				if flushAtBoundary(number, epoch, trigger, hasGap) {
					inserts = append(inserts, results[i])
					if d.chainInsertHook != nil {
						d.chainInsertHook(inserts)
					}
					if err := d.importBlockResults(inserts); err != nil {
						return err
					}
					inserts = []*fetchResult{}
				} else {
					inserts = append(inserts, results[i])
				}
			}
			if len(inserts) > 0 {
				if d.chainInsertHook != nil {
					d.chainInsertHook(inserts)
				}
				if err := d.importBlockResults(inserts); err != nil {
					return err
				}
			}
		} else {
			if d.chainInsertHook != nil {
				d.chainInsertHook(results)
			}
			if err := d.importBlockResults(results); err != nil {
				return err
			}
		}
		latest := results[len(results)-1]
		if latest.Header != nil && latest.Header.Number.Uint64() > height {
			log.Debug("Force stop because downloading enough block", "height", height, "latest", latest.Header.Number.Uint64())
			return errEnoughBlock
		}
	}
}

// headNumber returns the current head number, or 0 when there is none yet. A local insertion
// failure leaves the head where it is, so logging it makes a repeating cancel visible.
func (d *Downloader) headNumber() uint64 {
	if head := d.blockchain.CurrentBlock(); head != nil {
		return head.Number.Uint64()
	}
	return 0
}

// localInsertWhere names the batch an insert stopped on: header-only batches, block segments,
// receipt batches, or the fast sync pivot.
type localInsertWhere string

const (
	whereHeaders  localInsertWhere = "headers"
	whereBlocks   localInsertWhere = "blocks"
	whereReceipts localInsertWhere = "receipts"
	wherePivot    localInsertWhere = "pivot"
)

// localInsertStop names where a local insert condition stopped the downloader: the batch, its
// first block and the failing index within it. pivot is the block a pivot fetch failed on, the
// one call site that names its block by hash; it is nil for every other batch.
type localInsertStop struct {
	where localInsertWhere
	from  *big.Int
	index int
	pivot *common.Hash
}

// localInsertFailure reports an insertion that failed for a local condition of this node. It
// lands on errLocalInsertFailure rather than errCancelContentProcessing (which says the content
// processing was asked to stop) or errInvalidChain (the branch that drops the peer): the cause is
// kept by wrapping, and Synchronise re-selects a peer once the cycle has ended.
//
// Giving up the whole cycle instead of skipping the offending segment is the intent: a batch is
// contiguous and splitBlocksForVerification only ever cuts it between a block and its child, so a
// segment that failed leaves the next one unable to link.
//
// where, from and index name the batch and the failing block; they travel together on every call
// site, which is why they are one localInsertStop rather than three arguments.
func (d *Downloader) localInsertFailure(stop localInsertStop, cause error) error {
	fields := []interface{}{"where", string(stop.where), "from", stop.from, "index", stop.index, "head", d.headNumber()}
	if stop.pivot != nil {
		fields = append(fields, "hash", *stop.pivot)
	}
	fields = append(fields, "err", cause)
	// Info rather than Debug: the head stays where it is, so this is what a stalled sync looks
	// like, and the cause must be visible at the default log level.
	log.Info("Downloaded item processing stopped by a local condition", fields...)
	return fmt.Errorf("%w: %w", errLocalInsertFailure, cause)
}

// BackoffOnError reports whether a sync cycle that ended with err may be recorded against the
// peer that served it. errBusy and errCanceled are cycles this node ended itself; the two
// errCancel* sentinels are the halves of a cancel it asked for; and a local condition of the
// chain (see BlockChain.IsLocalInsertError) is not the peer's doing either. Synchronise returns
// all of them without blaming the peer, so this backoff has to agree with that verdict.
// Everything else stays the peer's to answer for.
func (d *Downloader) BackoffOnError(err error) bool {
	switch err {
	case nil, errBusy, errCanceled, errCancelStateFetch, errCancelContentProcessing:
		return false
	}
	// A missing pinned pivot is this node's configuration, not the peer's doing,
	// and a stored pivot this node cannot read back is its own database's.
	if errors.Is(err, ErrFastSyncUntrustedEpochSwitch) || errors.Is(err, errStoredPivotUnreadable) {
		return false
	}
	return !d.blockchain.IsLocalInsertError(err)
}

func (d *Downloader) importBlockResults(results []*fetchResult) error {
	// Check for any early termination requests
	if len(results) == 0 {
		return nil
	}
	select {
	case <-d.quitCh:
		return errCancelContentProcessing
	default:
	}
	// Retrieve the a batch of results to import
	first, last := results[0].Header, results[len(results)-1].Header
	log.Debug("Inserting downloaded chain", "items", len(results),
		"firstnum", first.Number, "firsthash", first.Hash(),
		"lastnum", last.Number, "lasthash", last.Hash(),
	)
	blocks := make([]*types.Block, len(results))
	for i, result := range results {
		blocks[i] = types.NewBlockWithHeader(result.Header).WithBody(result.body())
	}
	// Whether this batch moved the head is the second half of the handoff decision below, so
	// the head has to be read before the segments are inserted. See handoffProposedBlock.
	before := d.blockchain.CurrentBlock()
	// For XDPoS, the header verification of an epoch-switch block reads the
	// snapshot stored at its gap block, and that snapshot is only written while
	// the gap block itself is being executed: for v2 it travels in the batch
	// that carries the chain markers of that block, for v1 the masternode
	// refresh (UpdateMasternodes) stores it right after the head is written.
	// The v1 validators check reads the state of the block before the epoch
	// switch as well, and a block's state exists only once it has been executed.
	// VerifyHeaders verifies the whole batch up-front (its results channel is
	// fully buffered), so it would race ahead and try to verify the epoch-switch
	// block before the gap block - or the block before it - in the same batch has
	// been executed, failing to find the snapshot or the state. Split the batch
	// so both are executed and written before the following blocks are verified.
	//
	// "Up-front" is XDPoS.VerifyHeaders: it buffers the results channel for the
	// whole batch and the engine feeds every header into it before InsertChain
	// has executed the first block of that batch. Only batches that come through
	// here are split, so a batch handed to InsertChain from anywhere else - the
	// admin import, XDC import-chain - can still hold a checkpoint and its
	// parent, and a checkpoint on a fork keeps its parent's state out of reach
	// however the batch is split.
	for _, segment := range d.splitBlocksForVerification(blocks) {
		if index, err := d.blockchain.InsertChain(segment); err != nil {
			// A local condition says nothing about the peer that served the blocks, so it must
			// not become the errInvalidChain that drops it. See localInsertFailure.
			if d.blockchain.IsLocalInsertError(err) {
				// The blocks below the one that failed have been dealt with, so the batch can have
				// moved the head before it stopped; the consensus state has to follow it here too.
				// The next cycle re-delivers the same range, which no longer moves the head and
				// therefore hands nothing over.
				d.handoffProposedBlock(before)
				return d.localInsertFailure(localInsertStop{where: whereBlocks, from: segment[0].Number(), index: index}, err)
			}
			// The failing block is nameable while the index is inside the batch, which it always
			// is today: insertSideChain reports the batch's own index, where it used to report an
			// offset into a rebuilt segment that could point past the batch. The bound stays as a
			// guard so a regression cannot turn this log line into a panic.
			if index < len(segment) {
				log.Debug("Downloaded item processing failed", "number", segment[index].Number(), "hash", segment[index].Hash(), "err", err)
			} else {
				log.Debug("Downloaded item processing failed", "index", index, "batch", len(segment), "err", err)
			}
			// The prefix this segment did import is on the chain, so the head it left behind is
			// the one the consensus state has to advance to, for the reason the local branch
			// above gives.
			d.handoffProposedBlock(before)
			return fmt.Errorf("%w: %v", errInvalidChain, err)
		}
	}
	d.handoffProposedBlock(before)
	return nil
}

// handoffProposedBlock advances the consensus state - QC and vote - to the head this batch left
// behind, which is the block the engine has to be handed rather than the batch's own tail: a
// fork batch is stored as side entries and a tail dated ahead of this node's clock is only
// parked in the future queue, so either tail is a block that is not in the chain, and handing
// one over would advance QC and vote for it. procFutureBlocks answers for the parked tail
// itself.
//
// What decides is whether the head moved at all, so the batch's last block is not read here: a
// batch whose own tail became the head is covered, and one that left the head where it is is
// not one to advance the consensus state with.
//
// before and head are two unlocked reads, so they do not bracket the insertion: a batch is
// inserted one segment at a time and the chain lock is released between them, and the block
// fetcher keeps importing announced blocks alongside the downloader. A head that moved for one
// of those rather than for this batch is handed over too, repeating a call the other importer
// already made. That is a redundant advance, not a wrong one - the engine answers a second call
// for the same block by round - and an advance cannot be missed, because the head never returns
// to the hash it held before the batch.
func (d *Downloader) handoffProposedBlock(before *types.Header) {
	if d.handleProposedBlock == nil {
		return
	}
	head := d.blockchain.CurrentBlock()
	switch {
	case head == nil:
		log.Debug("[downloader] skip the proposed block handler, this node reports no head")
		return
	case before != nil && head.Hash() == before.Hash():
		// A batch re-delivered for a range this node already holds can end on the current head,
		// so the head is where it was: handing it to the engine again would reprocess that
		// block's QC and ask whether it may vote for it a second time.
		log.Debug("[downloader] skip the proposed block handler, the batch did not move the head",
			"block hash", head.Hash(), "number", head.Number)
		return
	}
	if err := d.handleProposedBlock(head); err != nil {
		log.Info("[downloader] handle proposed block has error", "err", err, "block hash", head.Hash(), "number", head.Number)
	}
}

// splitBlocksForVerification splits a contiguous batch of blocks into segments
// that never leave a block of the segment depending on another block of the same
// segment having been executed.
//
// A gap block (a block at offset Epoch-Gap within its epoch) writes the snapshot
// the epoch-switch block's verification reads, and the v1 validators check of an
// epoch-switch block reads the state of the block before it, which is written
// when that block is executed. Inserting one segment at a time therefore
// guarantees both are in place before the next segment's headers are verified.
// The batch is cut right after every gap block and right before every
// epoch-switch block; the latter applies to any schedule, since the v1
// validators check runs on the epoch switches whatever the gap offset is. It is
// not narrowed to the blocks below V2.SwitchBlock: doing so would only save one
// InsertChain per epoch on the v2 side, where the header check reads the snapshot
// of the gap block and not the state of the block before it, and that is not worth
// a version test in a splitter whose other cut is version-blind as well.
// For non-XDPoS chains (or when there is nothing to split) the whole batch is
// returned as a single segment.
func (d *Downloader) splitBlocksForVerification(blocks []*types.Block) [][]*types.Block {
	cfg := d.blockchain.Config()
	if cfg == nil || cfg.XDPoS == nil || len(blocks) <= 1 {
		return [][]*types.Block{blocks}
	}
	epoch := cfg.XDPoS.Epoch
	if epoch == 0 {
		return [][]*types.Block{blocks}
	}
	trigger, hasGap := cfg.XDPoS.GapTrigger()

	var segments [][]*types.Block
	start := 0
	for i, block := range blocks {
		number := block.NumberU64()
		// Cut right after each gap block, but never after the very last block
		// (that would just create an empty trailing segment). GapTrigger answers
		// false for every schedule the startup gate refuses, so those have no gap
		// cut to make: Gap == Epoch used to cut after the switch rather than before
		// it, and Gap > Epoch wrapped the offset.
		if hasGap && number%epoch == trigger && i < len(blocks)-1 {
			segments = append(segments, blocks[start:i+1])
			start = i + 1
			continue
		}
		// Cut right before each epoch-switch block, so the block before it - the
		// state the v1 validators check reads - is executed before its header is
		// verified. This one cuts before the last block as well: its parent is in
		// the same batch.
		if i > start && number%epoch == 0 {
			segments = append(segments, blocks[start:i])
			start = i
		}
	}
	return append(segments, blocks[start:])
}

// processFastSyncContent takes fetch results from the queue and writes them to the
// database. It also controls the synchronisation of state nodes of the pivot block.
func (d *Downloader) processFastSyncContent(latest *types.Header) error {
	// Gap pivot tracking - only used when gap pivots are configured
	var (
		syncedGaps       = make(map[uint64]bool)        // Track which gap pivots are synced
		pendingGapRoots  = make(map[uint64]common.Hash) // Gap pivot roots found but not yet synced
		pendingGapHashes = make(map[uint64]common.Hash) // Gap pivot block hashes found but not yet synced
	)
	d.pivotGapLock.RLock()
	if len(d.pivotGapNumbers) > 0 {
		log.Info("Configured gap pivot state syncs", "count", len(d.pivotGapNumbers), "gaps", d.pivotGapNumbers)
	}
	d.pivotGapLock.RUnlock()

	// Start syncing state of the reported head block. This should get us most of
	// the state of the pivot block.
	root := latest.Root
	if (d.pivotRoot != common.Hash{}) {
		root = d.pivotRoot
	}
	log.Info("syncState", "number", d.pivotNumber, "root", root)
	sync := d.syncState(root)
	defer func() {
		// The `sync` object is replaced every time the pivot moves. We need to
		// defer close the very last active one, hence the lazy evaluation vs.
		// calling defer sync.Cancel() !!!
		sync.Cancel()
	}()

	closeOnErr := func(s *stateSync) {
		if err := s.Wait(); err != nil && err != errCancelStateFetch && err != errCanceled {
			d.queue.Close() // wake up Results
		}
	}
	go closeOnErr(sync)
	// Figure out the ideal pivot block. Note, that this goalpost may move if the
	// sync takes long enough for the chain head to move significantly.
	var pivot uint64
	if height := latest.Number.Uint64(); height > uint64(fsMinFullBlocks) {
		pivot = height - uint64(fsMinFullBlocks)
	}
	if d.pivotNumber != 0 {
		pivot = d.pivotNumber
	}
	// To cater for moving pivot points, track the pivot block and subsequently
	// accumulated download results separatey.
	var (
		oldPivot *fetchResult   // Locked in pivot block, might change eventually
		oldTail  []*fetchResult // Downloaded content after the pivot
		timer    = time.NewTimer(time.Second)
	)
	defer timer.Stop()
	for {
		// Wait for the next batch of downloaded data to be available, and if the pivot
		// block became stale, move the goalpost
		results := d.queue.Results(oldPivot == nil) // Block if we're not monitoring pivot staleness
		d.wakeContentFetchers()
		if len(results) == 0 {
			// If pivot sync is done, stop
			if oldPivot == nil {
				err := sync.Cancel()
				if err != errCancelStateFetch || atomic.LoadInt32(&d.committed) == 0 {
					return err
				}
				// A sync that starts with no pivot to commit executes every
				// block, so the state this cancels was not needed.
				select {
				case <-d.cancelCh:
					return errCanceled
				default:
					return nil
				}
			}
			// If sync failed, stop
			select {
			case <-d.cancelCh:
				sync.Cancel()
				return errCanceled
			default:
			}
		}
		if d.chainInsertHook != nil {
			d.chainInsertHook(results)
		}

		// Collect gap pivot roots as blocks arrive
		d.pivotGapLock.RLock()
		if len(d.pivotGapNumbers) > 0 {
			for _, result := range results {
				num := result.Header.Number.Uint64()
				for _, gapNum := range d.pivotGapNumbers {
					if num == gapNum && !syncedGaps[gapNum] {
						pendingGapRoots[gapNum] = result.Header.Root
						pendingGapHashes[gapNum] = result.Header.Hash()
						break
					}
				}
			}
		}
		d.pivotGapLock.RUnlock()

		if oldPivot != nil {
			results = append(append([]*fetchResult{oldPivot}, oldTail...), results...)
		}
		// Split around the pivot block and process the two sides via fast/full sync
		if atomic.LoadInt32(&d.committed) == 0 {
			latest = results[len(results)-1].Header
			// Only allow pivot movement if not configured with fixed pivot
			if d.pivotNumber == 0 {
				if height := latest.Number.Uint64(); height > pivot+2*uint64(fsMinFullBlocks) {
					log.Warn("Pivot became stale, moving", "old", pivot, "new", height-uint64(fsMinFullBlocks))
					pivot = height - uint64(fsMinFullBlocks)
				}
			}
		}
		P, beforeP, afterP := splitAroundPivot(pivot, results)
		if err := d.commitFastSyncData(beforeP, sync); err != nil {
			return err
		}
		if P != nil {
			// If new pivot block found, cancel old state retrieval and restart
			if oldPivot != P {
				sync.Cancel()
				log.Info("restart syncState", "number", P.Header.Number, "root", P.Header.Root)
				sync = d.syncState(P.Header.Root)

				go closeOnErr(sync)
				oldPivot = P
			}
			// Wait for completion, occasionally checking for pivot staleness
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(time.Second)
			select {
			case <-sync.done:
				if sync.err != nil {
					return sync.err
				}
				// If pivot hash is configured, verify the downloaded pivot block
				if d.pivotHash != (common.Hash{}) {
					if P.Header.Hash() != d.pivotHash {
						return d.pivotHashMismatch(P.Header.Number.Uint64(), P.Header.Hash())
					}
					log.Info("Pivot block hash verified", "number", P.Header.Number, "hash", P.Header.Hash())
				}
				// Log state root for configured pivot
				if d.pivotNumber != 0 {
					log.Info("Pivot block state sync complete", "number", P.Header.Number, "hash", P.Header.Hash(), "root", P.Header.Root)
					// Sync gap pivots after primary pivot state sync completes
					d.pivotGapLock.RLock()
					gapNumbers := make([]uint64, len(d.pivotGapNumbers))
					copy(gapNumbers, d.pivotGapNumbers)
					d.pivotGapLock.RUnlock()
					if len(gapNumbers) > 0 {
						if err := d.syncGapPivots(P, gapNumbers, pendingGapRoots, pendingGapHashes, syncedGaps); err != nil {
							return err
						}
						d.pivotGapLock.Lock()
						d.pivotGapNumbers = nil // Clear to avoid reprocessing
						d.pivotGapLock.Unlock()
					}
				} else if gapNumbers := d.gapPivotNumbers(P.Header.Number.Uint64()); len(gapNumbers) > 0 {
					// An automatically chosen pivot needs the same gap snapshots as a configured
					// one: the blocks below it are never executed, so nothing else derives them
					// and the first epoch switch after the pivot would stop on a missing one. The
					// pivot may have moved since the results were collected, so the gap blocks
					// are read back from the local chain below the pivot.
					log.Info("[processFastSyncContent] Syncing gap block states below the automatic pivot", "pivot", P.Header.Number, "count", len(gapNumbers), "gaps", gapNumbers)
					if err := d.syncGapPivots(P, gapNumbers, pendingGapRoots, pendingGapHashes, syncedGaps); err != nil {
						return err
					}
				}
				if err := d.generatePivotGapSnapshot(P.Header); err != nil {
					return err
				}
				// The anchor is written after the gap snapshots, so a cycle that
				// fails on one records no pivot. It comes before the epoch-switch
				// check, which accepts a switch whose gap snapshot is missing only
				// when the anchor covers it.
				if d.pivotHash != (common.Hash{}) {
					if anchor, ok := d.blockchain.(fastSyncPivotTrust); ok {
						if err := anchor.TrustFastSyncPivot(P.Header); err != nil {
							return err
						}
					}
				}
				if err := d.verifyPivotEpochSwitches(P.Header); err != nil {
					return err
				}
				if err := d.commitPivotBlock(P); err != nil {
					return err
				}
				oldPivot = nil

			case <-timer.C:
				oldTail = afterP
				continue
			}
		}
		// Fast sync done, pivot commit done, full import
		if err := d.importBlockResults(afterP); err != nil {
			return err
		}
	}
}

// syncGapPivots syncs the state of each gap block below the pivot P and derives its
// snapshot from it. Gap blocks that came in with this cycle's results carry their root
// and hash in pendingGapRoots and pendingGapHashes; the others are read back from the
// local chain below P. syncedGaps records the gap blocks done in this cycle.
func (d *Downloader) syncGapPivots(P *fetchResult, gapNumbers []uint64, pendingGapRoots, pendingGapHashes map[uint64]common.Hash, syncedGaps map[uint64]bool) error {
	for _, gapNum := range gapNumbers {
		root, ok := pendingGapRoots[gapNum]
		if !ok {
			// A cycle resuming after an interrupted one starts above the
			// blocks already committed, so gap pivots stored locally never
			// show up in its results. Read them back from the local chain.
			header := d.localAncestor(P.Header, gapNum)
			if header == nil {
				return fmt.Errorf("gap pivot block %d not found in downloaded results", gapNum)
			}
			root = header.Root
			pendingGapRoots[gapNum] = root
			pendingGapHashes[gapNum] = header.Hash()
		}
		if syncedGaps[gapNum] {
			continue
		}
		log.Info("syncState for gap pivot", "number", gapNum, "root", root)
		gapSync := d.syncState(root)
		if err := gapSync.Wait(); err != nil {
			return err
		}
		log.Info("Gap pivot state sync complete", "number", gapNum, "root", root)
		// Generate snapshot for this gap pivot
		gapHash, ok := pendingGapHashes[gapNum]
		if !ok {
			return fmt.Errorf("gap pivot block hash %d not found", gapNum)
		}
		if err := d.storeGapSnapshot(gapNum, gapHash, root, P.Header); err != nil {
			return err
		}
		syncedGaps[gapNum] = true
	}
	log.Info("All gap pivot state syncs complete", "count", len(gapNumbers))
	return nil
}

// generatePivotGapSnapshot persists the V2 masternode snapshot of the fast-sync
// pivot itself when it lands directly on a V2 gap block. gapPivotNumbers only
// lists gap blocks strictly below the pivot, and commitPivotBlock does not
// execute the pivot block, so without this step the pivot's already-synced
// state would never yield a snapshot before full sync begins at P+1.
//
// On a subnet, P+1 lies above the pinned pivot and is not authenticated by
// d.pivotHash; penalties are computed from the committed local history 1..P-1
// via BuildPivotGapSnapshot instead of reading an unpinned P+1 header.
func (d *Downloader) generatePivotGapSnapshot(header *types.Header) error {
	chainCfg := d.blockchain.Config()
	if chainCfg == nil || chainCfg.XDPoS == nil {
		return nil
	}
	cfg := chainCfg.XDPoS
	if !cfg.IsGapBlock(header.Number.Uint64()) || cfg.BlockConsensusVersion(header.Number) != params.ConsensusEngineVersion2 {
		return nil
	}
	if chainCfg.IsSubnet() {
		builder, ok := d.blockchain.(subnetPivotGapSnapshotBuilder)
		if !ok {
			return fmt.Errorf("subnet gap pivot %d (%s): chain cannot derive snapshot from local history", header.Number, header.Hash().Hex())
		}
		statedb, err := state.NewWithChainConfig(header.Root, state.NewDatabase(d.stateDB), chainCfg)
		if err != nil {
			log.Error("Failed to create state for gap pivot snapshot", "number", header.Number, "root", header.Root, "err", err)
			return err
		}
		snap, err := builder.BuildPivotGapSnapshot(statedb, header)
		if err != nil {
			log.Error("Failed to generate snapshot for subnet gap pivot", "number", header.Number, "hash", header.Hash().Hex(), "err", err)
			return err
		}
		if err := engine_v2.StoreSnapshot(snap, d.stateDB); err != nil {
			return err
		}
		log.Info("Gap pivot snapshot generated", "number", header.Number, "hash", header.Hash().Hex(), "candidates", len(snap.NextEpochCandidates))
		return nil
	}
	return d.storeGapSnapshot(header.Number.Uint64(), header.Hash(), header.Root, header)
}

// verifyPivotEpochSwitches runs the full consensus check on the epoch-switch headers at or
// below the pivot that TIPValidatorOrder covers, before the pivot is committed. Headers
// below the pivot are imported with fsHeaderCheckFrequency = 0, which skips the comparison
// of an epoch-switch header's validator list with the derived list, while the blocks after
// the pivot take their leaders from the last epoch switch at or below it without deriving
// the list again. A peer could therefore hand a fast-syncing node a permuted order that
// full verification rejects.
//
// Deriving the list reads the snapshot of the epoch switch's gap block. Fast sync syncs the
// state behind the gap blocks gapPivotNumbers lists, and the engine builds the bootstrap
// snapshot from the V2 switch header, so the check covers the epoch switches from the start of
// that window (gapWindowBase) whose gap block is one of those. That window always holds the
// epoch switch that leads the pivot's epoch.
//
// Older epoch switches keep the trust fast sync places in history below its pivot: the
// reduced check still verifies their proposer signatures and quorum certificates against
// the list each header carries, so a reordered list there needs a chain that a supermajority
// of that list signed. The window check does not prove the validator set either: a forged
// chain that starts below the window also supplies the gap block state inside it.
//
// A rejection is recorded, so header import refuses the rejected switch from then on, and a
// later pivot that descends from it is refused here whatever window that cycle checks. It is
// returned as a rejectedEpochSwitchError, for syncWithPeer to roll the chain back.
func (d *Downloader) verifyPivotEpochSwitches(pivot *types.Header) error {
	chainCfg := d.blockchain.Config()
	if chainCfg == nil || chainCfg.XDPoS == nil || chainCfg.TIPValidatorOrderBlock == nil {
		return nil
	}
	cfg := chainCfg.XDPoS
	if cfg.V2 == nil || cfg.V2.SwitchBlock == nil || cfg.Epoch == 0 {
		return nil
	}
	if rejected := d.blockchain.RejectedEpochSwitchAncestor(pivot); rejected != nil {
		log.Warn("Fast sync pivot descends from an epoch switch rejected earlier", "number", rejected.Number, "hash", rejected.Hash(), "pivot", pivot.Number)
		return &rejectedEpochSwitchError{rejected, fmt.Errorf("%w: pivot %d descends from epoch switch %d rejected earlier", errInvalidChain, pivot.Number, rejected.Number)}
	}
	pivotNumber := pivot.Number.Uint64()
	switchBlock := cfg.V2.SwitchBlock.Uint64()
	synced := make(map[uint64]bool)
	for _, gap := range d.gapPivotNumbers(pivotNumber) {
		synced[gap] = true
	}
	// gapPivotNumbers never lists gap block 0, the bootstrap gap of a chain whose V2 starts at
	// genesis. The engine checks a bootstrap snapshot against the V2 switch header and rebuilds
	// it when they differ, so one derived from the state of a V1 gap block does no harm.
	if bootstrap, ok := cfg.GapBlockNumber(switchBlock); ok {
		synced[bootstrap] = true
	}
	if len(synced) == 0 {
		return nil
	}
	// Nothing below the window start has a synced gap block, and nothing at or below the
	// switch block is a V2 header. Starting at the window keeps the walk to about two epochs.
	from := max(gapWindowBase(cfg.Epoch, pivotNumber), chainCfg.TIPValidatorOrderBlock.Uint64(), switchBlock+1)
	for header := pivot; header.Number.Uint64() >= from; {
		number := header.Number
		if gap, ok := cfg.GapBlockNumber(number.Uint64()); ok && synced[gap] {
			isEpochSwitch, err := d.blockchain.VerifyFastSyncEpochSwitch(header)
			if err != nil {
				hash := header.Hash()
				if d.blockchain.IsLocalInsertError(err) {
					return d.localInsertFailure(localInsertStop{where: wherePivot, from: number, pivot: &hash}, err)
				}
				log.Warn("Fast sync epoch switch below the pivot failed verification", "number", number, "hash", hash, "pivot", pivot.Number, "err", err)
				if rerr := d.blockchain.RejectEpochSwitch(header); rerr != nil {
					log.Warn("Failed to record a rejected fast sync epoch switch", "number", number, "hash", hash, "err", rerr)
				}
				return &rejectedEpochSwitchError{header, fmt.Errorf("%w: epoch switch %d below pivot %d: %w", errInvalidChain, number, pivot.Number, err)}
			}
			if isEpochSwitch {
				log.Debug("Verified fast sync epoch switch below the pivot", "number", number, "hash", header.Hash(), "pivot", pivot.Number)
			}
		}
		if number.Uint64() <= from {
			break
		}
		parent := d.blockchain.GetHeaderByHash(header.ParentHash)
		if parent == nil {
			// Returned plain rather than through localInsertFailure, which is for the errors the
			// chain classifies as local: the chain does not recognise this one, so BackoffOnError
			// still records the cycle against the peer, though Synchronise keeps it.
			log.Warn("Fast sync epoch-switch check stopped by a local condition: header below the pivot not stored", "number", number.Uint64()-1, "pivot", pivot.Number)
			return fmt.Errorf("header %d below fast sync pivot %d not found locally", number.Uint64()-1, pivot.Number)
		}
		header = parent
	}
	return nil
}

type rejectedEpochSwitchError struct {
	header *types.Header
	err    error
}

func (e *rejectedEpochSwitchError) Error() string { return e.err.Error() }
func (e *rejectedEpochSwitchError) Unwrap() error { return e.err }

// rollbackRejectedEpochSwitch rolls the header head and the snap head back to the parent of
// rejected, an epoch switch the full check rejected, so the next cycle starts below it and
// downloads it again, where header import refuses it. Each head is walked on its own: the snap
// head can descend from rejected while the header head sits on a heavier branch. A head that
// does not descend from rejected stays, and nothing moves once the chain has stopped; the
// pivot check in verifyPivotEpochSwitches covers a head left above it.
func (d *Downloader) rollbackRejectedEpochSwitch(rejected *types.Header) {
	for _, current := range []func() *types.Header{d.lightchain.CurrentHeader, d.blockchain.CurrentSnapBlock} {
		if hashes := d.branchFrom(rejected, current()); len(hashes) > 0 {
			d.lightchain.Rollback(hashes)
			log.Warn("Rolled back the chain below a rejected fast sync epoch switch", "number", rejected.Number, "hash", rejected.Hash(), "count", len(hashes),
				"header", d.lightchain.CurrentHeader().Number, "snap", d.blockchain.CurrentSnapBlock().Number)
		}
	}
}

// branchFrom returns the hashes from base up to head, oldest first as Rollback takes them, or
// nil when head does not descend from base.
func (d *Downloader) branchFrom(base, head *types.Header) []common.Hash {
	var hashes []common.Hash
	for header := head; header != nil && header.Number.Cmp(base.Number) >= 0; header = d.lightchain.GetHeaderByHash(header.ParentHash) {
		hashes = append(hashes, header.Hash())
		if header.Hash() == base.Hash() {
			slices.Reverse(hashes)
			return hashes
		}
	}
	return nil
}

// storeGapSnapshot opens the already-synced state trie at root and persists
// the derived V2 masternode snapshot for the gap block.
func (d *Downloader) storeGapSnapshot(number uint64, hash, root common.Hash, pivot *types.Header) error {
	statedb, err := state.NewWithChainConfig(root, state.NewDatabase(d.stateDB), d.blockchain.Config())
	if err != nil {
		log.Error("Failed to create state for gap pivot snapshot", "number", number, "root", root, "err", err)
		return err
	}
	snap, err := d.generateSnapshot(statedb, number, hash, pivot)
	if err != nil {
		// Abort fast sync instead of persisting an empty or partial
		// snapshot that would permanently mask the gap. A normal chain
		// always has masternode candidates at a gap block, so this
		// failure means the gap block state itself is abnormal: retrying
		// fast sync hits the same block again. The operator must resync
		// with a clean data directory or restore valid gap block state
		// before fast sync can complete.
		log.Error("Failed to generate snapshot for gap pivot", "number", number, "hash", hash, "err", err)
		return err
	}
	log.Info("Gap pivot snapshot generated", "number", number, "hash", hash.Hex(), "candidates", len(snap.NextEpochCandidates))
	return nil
}

// localAncestor walks the parent hashes of head back through the local chain to
// the header at number, so the result is an ancestor of head rather than whatever
// the canonical index holds. It returns nil if the walk hits a missing header first.
func (d *Downloader) localAncestor(head *types.Header, number uint64) *types.Header {
	for header := head; header != nil; header = d.blockchain.GetHeaderByHash(header.ParentHash) {
		if n := header.Number.Uint64(); n <= number {
			if n == number {
				return header
			}
			return nil
		}
	}
	return nil
}

func splitAroundPivot(pivot uint64, results []*fetchResult) (p *fetchResult, before, after []*fetchResult) {
	if len(results) == 0 {
		return nil, nil, nil
	}
	if lastNum := results[len(results)-1].Header.Number.Uint64(); lastNum < pivot {
		// the pivot is somewhere in the future
		return nil, results, nil
	}
	// This can also be optimized, but only happens very seldom
	for _, result := range results {
		num := result.Header.Number.Uint64()
		switch {
		case num < pivot:
			before = append(before, result)
		case num == pivot:
			p = result
		default:
			after = append(after, result)
		}
	}
	return p, before, after
}

func (d *Downloader) commitFastSyncData(results []*fetchResult, stateSync *stateSync) error {
	// Check for any early termination requests
	if len(results) == 0 {
		return nil
	}
	select {
	case <-d.quitCh:
		return errCancelContentProcessing
	case <-stateSync.done:
		if err := stateSync.Wait(); err != nil {
			return err
		}
	default:
	}
	// Retrieve the a batch of results to import
	first, last := results[0].Header, results[len(results)-1].Header
	log.Debug("Inserting fast-sync blocks", "items", len(results),
		"firstnum", first.Number, "firsthash", first.Hash(),
		"lastnumn", last.Number, "lasthash", last.Hash(),
	)
	blocks := make([]*types.Block, len(results))
	receipts := make([]types.Receipts, len(results))
	for i, result := range results {
		blocks[i] = types.NewBlockWithHeader(result.Header).WithBody(result.body())
		receipts[i] = result.Receipts
	}
	if index, err := d.blockchain.InsertReceiptChain(blocks, receipts); err != nil {
		// A local failure says nothing about the peer that served the batch. See
		// localInsertFailure.
		if d.blockchain.IsLocalInsertError(err) {
			return d.localInsertFailure(localInsertStop{where: whereReceipts, from: results[0].Header.Number, index: index}, err)
		}
		log.Debug("Downloaded item processing failed", "number", results[index].Header.Number, "hash", results[index].Header.Hash(), "err", err)
		return fmt.Errorf("%w: %v", errInvalidChain, err)
	}
	return nil
}

func (d *Downloader) commitPivotBlock(result *fetchResult) error {
	block := types.NewBlockWithHeader(result.Header).WithBody(result.body())
	log.Debug("Committing fast sync pivot as new head", "number", block.Number(), "hash", block.Hash())
	if index, err := d.blockchain.InsertReceiptChain([]*types.Block{block}, []types.Receipts{result.Receipts}); err != nil {
		// A local failure says nothing about the pivot the peer served: it ends the cycle
		// instead of dropping the peer. See localInsertFailure.
		if d.blockchain.IsLocalInsertError(err) {
			hash := block.Hash()
			return d.localInsertFailure(localInsertStop{where: wherePivot, from: block.Number(), index: index, pivot: &hash}, err)
		}
		return err
	}
	if err := d.blockchain.FastSyncCommitHead(block.Hash()); err != nil {
		return err
	}
	atomic.StoreInt32(&d.committed, 1)
	return nil
}

// DeliverHeaders injects a new batch of block headers received from a remote
// node into the download schedule.
func (d *Downloader) DeliverHeaders(id string, headers []*types.Header) (err error) {
	// Header replies are not always queue-scheduled: the sync origin answers the
	// skeleton and head probes through this path. Keep the frame intact for the
	// delivery meters and the queue's length check, and hash every header since
	// one Keccak is cheap even beyond MaxHeaderFetch.
	packet := &headerPack{peerId: id, headers: headers}
	cancel, err := d.deliveryCancel(packet, headerInMeter, headerDropMeter)
	if err != nil {
		return err
	}
	packet.hashes = make([]common.Hash, len(headers))
	for i, header := range headers {
		packet.hashes[i] = header.Hash()
	}
	return d.deliverWithCancel(id, d.headerCh, packet, headerInMeter, headerDropMeter, cancel)
}

// DeliverBodies injects a new batch of block bodies received from a remote node.
func (d *Downloader) DeliverBodies(id string, transactions [][]*types.Transaction, uncles [][]*types.Header) (err error) {
	packet := &bodyPack{peerId: id, transactions: transactions, uncles: uncles}
	cancel, err := d.deliveryCancel(packet, bodyInMeter, bodyDropMeter)
	if err != nil {
		return err
	}
	// Hash only the prefix the pending request can validate: an overlong reply
	// must not force trie work on data the queue discards.
	limit, err := d.deliveryRequestLimit(packet, bodyType, bodyInMeter, bodyDropMeter)
	if err != nil {
		return err
	}
	packet.txHashes = make([]common.Hash, limit)
	packet.uncleHashes = make([]common.Hash, limit)
	hasher := trie.NewStackTrie(nil)
	for i := 0; i < limit; i++ {
		packet.txHashes[i] = types.DeriveSha(types.Transactions(transactions[i]), hasher)
		packet.uncleHashes[i] = types.CalcUncleHash(uncles[i])
	}
	return d.deliverWithCancel(id, d.bodyCh, packet, bodyInMeter, bodyDropMeter, cancel)
}

// DeliverReceipts injects a new batch of receipts received from a remote node.
func (d *Downloader) DeliverReceipts(id string, receipts [][]*types.Receipt) (err error) {
	packet := &receiptPack{peerId: id, receipts: receipts}
	cancel, err := d.deliveryCancel(packet, receiptInMeter, receiptDropMeter)
	if err != nil {
		return err
	}
	// See DeliverBodies: cap hashing at the requested prefix
	limit, err := d.deliveryRequestLimit(packet, receiptType, receiptInMeter, receiptDropMeter)
	if err != nil {
		return err
	}
	packet.hashes = make([]common.Hash, limit)
	hasher := trie.NewStackTrie(nil)
	for i := 0; i < limit; i++ {
		packet.hashes[i] = types.DeriveSha(types.Receipts(receipts[i]), hasher)
	}
	return d.deliverWithCancel(id, d.receiptCh, packet, receiptInMeter, receiptDropMeter, cancel)
}

// DeliverNodeData injects a new batch of node state data received from a remote node.
func (d *Downloader) DeliverNodeData(id string, data [][]byte) (err error) {
	return d.deliver(id, d.stateCh, &statePack{id, data}, stateInMeter, stateDropMeter)
}

// deliveryRequestLimit returns how many packet items the pending queue request
// can validate, or errNoFetchesPending when there is none. The rejection marks
// the meters like deliverWithCancel so it is counted once.
func (d *Downloader) deliveryRequestLimit(packet dataPack, kind uint, inMeter, dropMeter *metrics.Meter) (int, error) {
	limit := d.queue.PendingRequest(packet.PeerId(), kind)
	if limit < 0 {
		inMeter.Mark(int64(packet.Items()))
		dropMeter.Mark(int64(packet.Items()))
		return 0, errNoFetchesPending
	}
	if items := packet.Items(); items < limit {
		limit = items
	}
	return limit, nil
}

// deliveryCancel returns the active sync's cancellation channel for a packet
// that still needs local preprocessing, or errNoSyncActive when none is active.
// The rejection marks the meters like deliverWithCancel so it is counted once.
func (d *Downloader) deliveryCancel(packet dataPack, inMeter, dropMeter *metrics.Meter) (<-chan struct{}, error) {
	cancel := d.cancelSignal()
	if cancel != nil {
		select {
		case <-cancel:
		default:
			return cancel, nil
		}
	}
	inMeter.Mark(int64(packet.Items()))
	dropMeter.Mark(int64(packet.Items()))
	return nil, errNoSyncActive
}

// deliver injects a new batch of data received from a remote node.
func (d *Downloader) deliver(id string, destCh chan dataPack, packet dataPack, inMeter, dropMeter *metrics.Meter) (err error) {
	d.cancelLock.RLock()
	cancel := d.cancelCh
	d.cancelLock.RUnlock()

	return d.deliverWithCancel(id, destCh, packet, inMeter, dropMeter, cancel)
}

// deliverWithCancel injects a packet into destCh, aborting if the sync that
// issued the request was cancelled while queuing. The cancel channel is passed
// in so a xdc/166 reply is judged against the sync that issued it, not against
// whatever sync happens to be running when the reply arrives.
func (d *Downloader) deliverWithCancel(id string, destCh chan dataPack, packet dataPack, inMeter, dropMeter *metrics.Meter, cancel <-chan struct{}) (err error) {
	// Update the delivery metrics for both good and failed deliveries
	inMeter.Mark(int64(packet.Items()))
	defer func() {
		if err != nil {
			dropMeter.Mark(int64(packet.Items()))
		}
	}()
	// Deliver or abort if the sync is canceled while queuing. Check the
	// cancellation first: a closed channel and a free slot are both ready for
	// select, so a reply from an already cancelled sync must be rejected before
	// the send is attempted. A cancellation landing between the check and the
	// send is caught by the delivery gate: Cancel takes it exclusively and
	// therefore cannot return while this reply is still being admitted.
	if cancel == nil {
		return errNoSyncActive
	}
	d.deliverGate.RLock()
	defer d.deliverGate.RUnlock()

	select {
	case <-cancel:
		return errNoSyncActive
	default:
	}
	select {
	case destCh <- packet:
		return nil
	case <-cancel:
		return errNoSyncActive
	}
}

// qosTuner is the quality of service tuning loop that occasionally gathers the
// peer latency statistics and updates the estimated request round trip time.
func (d *Downloader) qosTuner() {
	for {
		// Retrieve the current median RTT and integrate into the previoust target RTT
		rtt := time.Duration((1-qosTuningImpact)*float64(atomic.LoadUint64(&d.rttEstimate)) + qosTuningImpact*float64(d.peers.medianRTT()))
		atomic.StoreUint64(&d.rttEstimate, uint64(rtt))

		// A new RTT cycle passed, increase our confidence in the estimated RTT
		conf := atomic.LoadUint64(&d.rttConfidence)
		conf = conf + (1000000-conf)/2
		atomic.StoreUint64(&d.rttConfidence, conf)

		// Log the new QoS values and sleep until the next RTT
		log.Debug("Recalculated downloader QoS values", "rtt", rtt, "confidence", float64(conf)/1000000.0, "ttl", d.requestTTL())
		select {
		case <-d.quitCh:
			return
		case <-time.After(rtt):
		}
	}
}

// qosReduceConfidence is meant to be called when a new peer joins the downloader's
// peer set, needing to reduce the confidence we have in out QoS estimates.
func (d *Downloader) qosReduceConfidence() {
	// If we have a single peer, confidence is always 1
	peers := uint64(d.peers.Len())
	if peers == 0 {
		// Ensure peer connectivity races don't catch us off guard
		return
	}
	if peers == 1 {
		atomic.StoreUint64(&d.rttConfidence, 1000000)
		return
	}
	// If we have a ton of peers, don't drop confidence)
	if peers >= uint64(qosConfidenceCap) {
		return
	}
	// Otherwise drop the confidence factor
	conf := atomic.LoadUint64(&d.rttConfidence) * (peers - 1) / peers
	if float64(conf)/1000000 < rttMinConfidence {
		conf = uint64(rttMinConfidence * 1000000)
	}
	atomic.StoreUint64(&d.rttConfidence, conf)

	rtt := time.Duration(atomic.LoadUint64(&d.rttEstimate))
	log.Debug("Relaxed downloader QoS values", "rtt", rtt, "confidence", float64(conf)/1000000.0, "ttl", d.requestTTL())
}

// requestRTT returns the current target round trip time for a download request
// to complete in.
//
// Note, the returned RTT is .9 of the actually estimated RTT. The reason is that
// the downloader tries to adapt queries to the RTT, so multiple RTT values can
// be adapted to, but smaller ones are preffered (stabler download stream).
func (d *Downloader) requestRTT() time.Duration {
	return time.Duration(atomic.LoadUint64(&d.rttEstimate)) * 9 / 10
}

// requestTTL returns the current timeout allowance for a single download request
// to finish under.
func (d *Downloader) requestTTL() time.Duration {
	var (
		rtt  = time.Duration(atomic.LoadUint64(&d.rttEstimate))
		conf = float64(atomic.LoadUint64(&d.rttConfidence)) / 1000000.0
	)
	ttl := time.Duration(ttlScaling) * time.Duration(float64(rtt)/conf)
	if ttl > ttlLimit {
		ttl = ttlLimit
	}
	return ttl
}

// generateSnapshot derives the masternode snapshot of a gap block from the
// given state, stores it and returns it. pivot is the sync pivot the gap block
// is strictly below (so number+1 <= pivot.Number).
//
// For a subnet gap block strictly below the pivot, number+1 is hash-bound to
// pivot and its published Penalties field supplies the snapshot's next-epoch
// penalties without re-walking older bodies; when the pivot itself is a gap
// block, generatePivotGapSnapshot computes penalties from 1..P-1 instead.
func (d *Downloader) generateSnapshot(statedb *state.StateDB, number uint64, hash common.Hash, pivot *types.Header) (*engine_v2.SnapshotV2, error) {
	var (
		snap *engine_v2.SnapshotV2
		err  error
	)
	if d.blockchain != nil && d.blockchain.Config().IsSubnet() {
		next := d.localAncestor(pivot, number+1)
		if next == nil || next.ParentHash != hash {
			return nil, fmt.Errorf("subnet gap pivot %d (%s): the next block, which publishes the penalties, is not available locally", number, hash.Hex())
		}
		snap, err = engine_v2.BuildSubnetSnapshotFromState(statedb, number, hash, common.ExtractAddressFromBytes(next.Penalties))
	} else {
		snap, err = engine_v2.BuildSnapshotFromState(statedb, number, hash)
	}
	if err != nil {
		return nil, err
	}
	if err := engine_v2.StoreSnapshot(snap, d.stateDB); err != nil {
		return nil, err
	}
	return snap, nil
}
