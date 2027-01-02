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

package eth

import (
	"errors"
	"math"
	"math/big"
	"sync"
	"sync/atomic"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/forkid"
	"github.com/XinFinOrg/XDPoSChain/core/txpool"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/eth/bft"
	"github.com/XinFinOrg/XDPoSChain/eth/downloader"
	"github.com/XinFinOrg/XDPoSChain/eth/fetcher"
	ethproto "github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/metrics"
	"github.com/XinFinOrg/XDPoSChain/p2p"
	"github.com/XinFinOrg/XDPoSChain/params"
)

const (
	// txChanSize is the size of channel listening to NewTxsEvent.
	// The number is referenced from the size of tx pool.
	txChanSize = 4096

	// minimim number of peers to broadcast entire blocks and transactions to.
	minBroadcastPeers = 4
)

// skippedProposedBlockState counts fetcher-gate skips on unexecuted state; the
// gate ignores XDCX trading/lending completeness, so growth means a stall.
var skippedProposedBlockState = metrics.NewRegisteredCounter("eth/skipped-proposed-block-state", nil)

// txPool defines the methods needed from a transaction pool implementation to
// support all the operations needed by the Ethereum protocol.
type txPool interface {
	// Has returns an indicator whether txpool has a transaction
	// cached with the given hash.
	Has(hash common.Hash) bool

	// Get retrieves the transaction from local txpool with given
	// tx hash.
	Get(hash common.Hash) *types.Transaction

	// Add should add the given transactions to the pool.
	Add(txs []*types.Transaction, sync bool) []error

	// Pending should return pending transactions.
	// The slice should be modifiable by the caller.
	Pending(filter txpool.PendingFilter) map[common.Address][]*txpool.LazyTransaction

	// SubscribeTransactions subscribes to new transaction events. The subscriber
	// can decide whether to receive notifications only for newly seen transactions
	// or also for reorged out ones.
	SubscribeTransactions(ch chan<- core.NewTxsEvent, reorgs bool) event.Subscription
}

// orderPool defines the methods needed from an order pool implementation to
// support all the operations needed by the Ethereum protocol.
type orderPool interface {
	// AddRemotes should add the given transactions to the pool.
	AddRemotes([]*types.OrderTransaction) []error

	// Pending should return pending transactions.
	// The slice should be modifiable by the caller.
	Pending() (map[common.Address]types.OrderTransactions, error)

	// SubscribeTxPreEvent should return an event subscription of
	// TxPreEvent and send events to the given channel.
	SubscribeTxPreEvent(chan<- core.OrderTxPreEvent) event.Subscription
}

// lendingPool defines the methods needed from a lending pool implementation to
// support all the operations needed by the Ethereum protocol.
type lendingPool interface {
	// AddRemotes should add the given transactions to the pool.
	AddRemotes([]*types.LendingTransaction) []error

	// Pending should return pending transactions.
	// The slice should be modifiable by the caller.
	Pending() (map[common.Address]types.LendingTransactions, error)

	// SubscribeTxPreEvent should return an event subscription of
	// TxPreEvent and send events to the given channel.
	SubscribeTxPreEvent(chan<- core.LendingTxPreEvent) event.Subscription
}

type handler struct {
	networkID  uint64
	forkFilter forkid.Filter // Fork ID filter, constant across the lifetime of the node

	snapSync  uint32 // Flag whether snap sync is enabled (gets disabled if we already have blocks)
	acceptTxs uint32 // Flag whether we're considered synchronised (enables transaction processing)

	fastSyncRefused atomic.Bool // Unpinned XDPoS fast sync was refused; snap-head recovery must not undo it

	txpool      txPool
	orderpool   orderPool
	lendingpool lendingPool
	chain       *core.BlockChain
	maxPeers    int

	downloader   *downloader.Downloader
	blockFetcher *fetcher.BlockFetcher
	txFetcher    *fetcher.TxFetcher
	peers        *peerSet
	bft          *bft.Bfter

	// fetcherHandleProposedBlock is the gated callback the fetcher runs; tests
	// call it directly to verify the gate without driving the fetcher loops.
	fetcherHandleProposedBlock func(header *types.Header) error

	eventMux      *event.TypeMux
	txsCh         chan core.NewTxsEvent
	orderTxCh     chan core.OrderTxPreEvent
	lendingTxCh   chan core.LendingTxPreEvent
	txsSub        event.Subscription
	orderTxSub    event.Subscription
	lendingTxSub  event.Subscription
	minedBlockSub *event.TypeMuxSubscription

	// channels for fetcher, syncer, txsyncLoop
	newPeerCh   chan *peer
	syncReqCh   chan *peer // Peers announcing a chain heavier than ours
	txsyncCh    chan *txsync
	quitSync    chan struct{}
	noMorePeers chan struct{}

	// wait group is used for graceful shutdowns during downloading
	// and processing
	wg sync.WaitGroup

	// Test fields or hooks
	broadcastTxAnnouncesOnly bool // Testing field, disable transaction propagation

	knownTxs       *lru.Cache[common.Hash, struct{}]
	knowOrderTxs   *lru.Cache[common.Hash, struct{}]
	knowLendingTxs *lru.Cache[common.Hash, struct{}]

	// V2 messages
	knownVotes     *lru.Cache[common.Hash, struct{}]
	knownSyncInfos *lru.Cache[common.Hash, struct{}]
	knownTimeouts  *lru.Cache[common.Hash, struct{}]
	bftQueue       *bftQueue      // BFT messages received while synchronising
	bftDispatch    *bftDispatcher // runs inbound BFT messages on bounded workers
}

// handlerConfig configures a chain handler. It is a named struct rather than a
// parameter list because the dependencies come from two sources: the ones
// upstream has, and the ones only this tree has (the chain configuration, the
// order pool, the lending pool and the consensus engine).
type handlerConfig struct {
	Database    ethdb.Database      // Database for direct sync insertions
	Chain       *core.BlockChain    // Blockchain to serve data from
	TxPool      txPool              // Transaction pool to propagate from
	Network     uint64              // Network identifier to advertise
	Sync        downloader.SyncMode // Whether to fast or full sync
	EventMux    *event.TypeMux      // Legacy event mux, deprecate for `feed`
	ChainConfig *params.ChainConfig // Chain configuration, for the XDPoS fork schedule
	OrderPool   orderPool           // Order transaction pool to propagate from
	LendingPool lendingPool         // Lending transaction pool to propagate from
	Engine      consensus.Engine    // Consensus engine, for proposed-block handling
}

// newHandler returns a handler for all Ethereum chain management protocol.
func newHandler(config *handlerConfig) (*handler, error) {
	// Create the handler with the base fields
	manager := &handler{
		networkID:      config.Network,
		forkFilter:     forkid.NewFilter(config.Chain),
		eventMux:       config.EventMux,
		txpool:         config.TxPool,
		orderpool:      config.OrderPool,
		lendingpool:    config.LendingPool,
		chain:          config.Chain,
		peers:          newPeerSet(),
		newPeerCh:      make(chan *peer),
		syncReqCh:      make(chan *peer, 1),
		noMorePeers:    make(chan struct{}),
		txsyncCh:       make(chan *txsync),
		quitSync:       make(chan struct{}),
		knownTxs:       lru.NewCache[common.Hash, struct{}](ethproto.MaxKnownTxs),
		knowOrderTxs:   lru.NewCache[common.Hash, struct{}](ethproto.MaxKnownOrderTxs),
		knowLendingTxs: lru.NewCache[common.Hash, struct{}](ethproto.MaxKnownLendingTxs),
		knownVotes:     lru.NewCache[common.Hash, struct{}](ethproto.MaxKnownVote),
		knownSyncInfos: lru.NewCache[common.Hash, struct{}](ethproto.MaxKnownSyncInfo),
		knownTimeouts:  lru.NewCache[common.Hash, struct{}](ethproto.MaxKnownTimeout),
		bftQueue:       newBFTQueue(),
	}
	manager.bftDispatch = newBFTDispatcher(bftVoteLaneConfig, bftSyncInfoLaneConfig, maxQueuedBFTMsgs, func(id string, conn uint64) {
		manager.removePeerIfCurrent(id, func(p *peer) bool { return p.ConnID() == conn })
	})
	// Figure out whether to allow fast sync or not
	mode := config.Sync
	if mode == downloader.FastSync && config.Chain.CurrentBlock().Number.Sign() > 0 {
		log.Warn("Blockchain not empty, fast sync disabled")
		mode = downloader.FullSync
	}
	if mode == downloader.FastSync {
		manager.snapSync = uint32(1)
	}

	var handleProposedBlock func(header *types.Header) error

	// The fetcher must not reach the consensus handler during fast sync: that
	// path discards propagated blocks without executing them. The flag alone
	// reads too late, but the executed-state check below is false for any
	// discarded block. The downloader keeps the ungated closure, because its
	// fast-sync calls run after the pivot commit.
	if config.ChainConfig.XDPoS != nil {
		handleProposedBlock = func(header *types.Header) error {
			return config.Engine.(*XDPoS.XDPoS).HandleProposedBlock(config.Chain, header)
		}
		manager.fetcherHandleProposedBlock = newFetcherProposedBlockHandler(manager, handleProposedBlock)
	} else {
		// Without a consensus engine every handler and gate is a no-op: wire an
		// explicit no-op instead of the gated closure (and nil to the downloader,
		// which guards on nil), so non-XDPoS chains pay no gate cost per block:
		// the closure body is empty — no snapSync load, state reads, or counter.
		manager.fetcherHandleProposedBlock = func(*types.Header) error { return nil }
	}

	// Construct the different synchronisation mechanisms
	dropPeer := func(id string, expected downloader.Peer) {
		manager.removePeerIfCurrent(id, func(p *peer) bool { return expected != nil && downloader.Peer(p) == expected })
	}
	manager.downloader = downloader.New(config.Database, manager.eventMux, config.Chain, nil, dropPeer, handleProposedBlock)

	validator := func(header *types.Header) error {
		return config.Engine.VerifyHeader(config.Chain, header, true)
	}

	heighter := func() uint64 {
		return config.Chain.CurrentBlock().Number.Uint64()
	}

	inserter := func(block *types.Block) error {
		// If fast sync is running, deny importing weird blocks
		if atomic.LoadUint32(&manager.snapSync) == 1 {
			log.Warn("Discarded bad propagated block", "number", block.Number(), "hash", block.Hash())
			return nil
		}
		atomic.StoreUint32(&manager.acceptTxs, 1) // Mark initial sync done on any fetcher import
		return manager.chain.InsertBlock(block)
	}

	prepare := func(block *types.Block) error {
		// If fast sync is running, deny importing weird blocks
		if atomic.LoadUint32(&manager.snapSync) == 1 {
			log.Warn("Discarded bad propagated block", "number", block.Number(), "hash", block.Hash())
			return nil
		}
		atomic.StoreUint32(&manager.acceptTxs, 1) // Mark initial sync done on any fetcher import
		return manager.chain.PrepareBlock(block)
	}
	// The sign gates are constructor arguments, so they cannot be forgotten. The
	// callback is the gated closure above: swapping it back for the bare
	// handleProposedBlock would drop the snapSync and executed-state halves.
	manager.blockFetcher = fetcher.NewBlockFetcher(config.Chain.GetBlockByHash, validator, manager.fetcherHandleProposedBlock, manager.BroadcastBlock, heighter, inserter, prepare, manager.removePeer, config.Chain.GetCanonicalHash, func() bool { return atomic.LoadUint32(&manager.snapSync) == 1 })

	fetchTx := func(peer string, hashes []common.Hash) error {
		p := manager.peers.Peer(peer)
		if p == nil {
			return errors.New("unknown peer")
		}
		return p.RequestTxs(hashes)
	}
	addTxs := func(txs []*types.Transaction) []error {
		return manager.txpool.Add(txs, false)
	}
	manager.txFetcher = fetcher.NewTxFetcher(config.TxPool.Has, addTxs, fetchTx)

	//Define bft function
	broadcasts := bft.BroadcastFns{
		Vote:     manager.BroadcastVote,
		Timeout:  manager.BroadcastTimeout,
		SyncInfo: manager.BroadcastSyncInfo,
	}
	manager.bft = bft.New(broadcasts, config.Chain, heighter)
	if config.Chain.Config().XDPoS != nil {
		manager.bft.InitEpochNumber()
		manager.bft.SetConsensusFuns(config.Engine)
	}

	return manager, nil
}

// proposedBlockStateReady is the state half of the proposed-block gate. The
// fetcher's consensus callback and the sign hook both ask it: a block whose
// state this node cannot open is neither signed nor voted for.
func (pm *handler) proposedBlockStateReady(header *types.Header) bool {
	if header == nil || header.Number == nil {
		return false
	}
	return pm.chain.HasBlockAndExecutedState(header.Hash(), header.Number.Uint64())
}

// newFetcherProposedBlockHandler builds the callback the fetcher runs: fast
// sync discards propagated blocks before executing them, so both the snapSync
// flag and the executed-state check gate the consensus handler.
func newFetcherProposedBlockHandler(pm *handler, handleProposedBlock func(*types.Header) error) func(*types.Header) error {
	return func(header *types.Header) error {
		// Same nil guard as ShouldHandleProposedBlock.
		if header == nil || header.Number == nil {
			consensus.SkipLogLevel(consensus.SkipNilHeader)("[fetcher] skipped proposed block handler: nil header")
			return nil
		}
		if atomic.LoadUint32(&pm.snapSync) == 1 {
			// The expected snap-sync skip: Debug and deliberately not counted,
			// so the alert counter below tracks the state half only.
			log.Debug("[fetcher] skipped proposed block handler during fast sync", "hash", header.Hash(), "number", header.Number)
			return nil
		}
		// A skip halts QC processing and voting, so it is Warn and counted.
		// Deliberately not HasBlockAndFullState: a missing XDCX trading or
		// lending state piece must not halt voting on an executed block.
		//
		// No retry is deliberate too: every insertBlock path stores the state
		// root, so a false answer means a damaged database or a block delivered
		// from before the pruning point, which this node should not vote for
		// anyway. A node that skips here recovers in the next round, and the
		// counter is the only signal.
		if !pm.proposedBlockStateReady(header) {
			skippedProposedBlockState.Inc(1)
			log.Warn("[fetcher] skipped proposed block handler: state not executed", "hash", header.Hash(), "number", header.Number)
			return nil
		}
		return handleProposedBlock(header)
	}
}

// claimConn reports whether this caller won the exclusive right to remove p. It
// fails when p is no longer the connection registered under its ID or another
// caller already claimed it. A broadcast snapshot can outlive its connection, so
// a new one may already be registered once the server has freed the node ID;
// handle's defer runs inside the old protocol goroutine and still sees p or an
// empty entry.
func (pm *handler) claimConn(p *peer) bool {
	// Claim the removal exactly once; concurrent callers become no-ops.
	return pm.peers.Peer(p.ID()) == p && p.markRemoved()
}

// doUnregister removes p from the downloader, block fetcher, tx fetcher and
// peer set. The caller must have claimed the removal with claimConn.
func (pm *handler) doUnregister(p *peer) {
	id := p.ID()
	log.Debug("Removing Ethereum peer", "peer", id)

	// A connection leaves the peer set only through a removal that wins
	// markRemoved, and the caller just won it for p. So p still holds its ID in
	// the set, no other connection can register under that ID until p is
	// unregistered below, and the ID-keyed cleanups here can only reach p. Keep
	// them ahead of the peer set unregister.
	pm.downloader.UnregisterPeer(id)
	pm.blockFetcher.Drop(id)
	pm.txFetcher.Drop(id)

	// Unregister cannot fail by the same argument; it removes only p.
	if err := pm.peers.UnregisterConn(p); err != nil {
		log.Debug("Peer removal failed", "peer", id, "err", err)
	}
}

// unregisterConn removes p without disconnecting it. The handler calls it on
// exit; the p2p layer closes the connection once the protocol handler returns,
// whether the return value is nil or an error.
func (pm *handler) unregisterConn(p *peer) {
	if pm.claimConn(p) {
		pm.doUnregister(p)
	}
}

// unregisterPeer removes whichever connection is currently registered under id,
// without disconnecting it.
func (pm *handler) unregisterPeer(id string) {
	if peer := pm.peers.Peer(id); peer != nil {
		pm.unregisterConn(peer)
	}
}

// removeConn disconnects p and unregisters it. geth's removePeer only requests
// disconnection; here the BFT broadcast paths need the peer gone from the set
// immediately, so both happen in one call.
func (pm *handler) removeConn(p *peer) {
	if !pm.claimConn(p) {
		return
	}
	pm.doUnregister(p)
	// Hard disconnect at the networking layer
	p.Peer.Disconnect(p2p.DiscUselessPeer)
}

// removePeer disconnects and unregisters whichever connection is currently
// registered under id. Callers that hold a specific connection use removeConn
// instead.
func (pm *handler) removePeer(id string) {
	if peer := pm.peers.Peer(id); peer != nil {
		pm.removeConn(peer)
	}
}

// removePeerIfCurrent claims removal only if the peer registered under id is
// still the connection a verdict was about, as current reports; a reconnect
// may have reused the id. It then unregisters and disconnects the peer.
func (pm *handler) removePeerIfCurrent(id string, current func(*peer) bool) {
	p := pm.peers.Peer(id)
	if p == nil || !current(p) {
		return
	}
	pm.removeConn(p)
}

// registerDownloaderPeer registers the peer with the downloader, undoing the
// registration if the peer's removal was claimed in the meantime; otherwise a
// stale entry would block a reconnect of the same node id. Returns
// DiscUselessPeer to abort the handshake, matching removePeer's disconnect
// reason.
func (pm *handler) registerDownloaderPeer(p *peer) error {
	if err := pm.downloader.RegisterPeer(p.ID(), p.Version(), p); err != nil {
		return err
	}
	if p.removed.Load() {
		// Undo the registration; UnregisterPeer is a no-op if already removed.
		pm.downloader.UnregisterPeer(p.ID())
		return p2p.DiscUselessPeer
	}
	return nil
}

func (pm *handler) Start(maxPeers int) {
	pm.maxPeers = maxPeers

	// broadcast and announce transactions (only new ones, not resurrected ones)
	pm.txsCh = make(chan core.NewTxsEvent, txChanSize)
	pm.txsSub = pm.txpool.SubscribeTransactions(pm.txsCh, false)
	pm.orderTxCh = make(chan core.OrderTxPreEvent, txChanSize)
	if pm.orderpool != nil {
		pm.orderTxSub = pm.orderpool.SubscribeTxPreEvent(pm.orderTxCh)
	}
	pm.lendingTxCh = make(chan core.LendingTxPreEvent, txChanSize)
	if pm.lendingpool != nil {
		pm.lendingTxSub = pm.lendingpool.SubscribeTxPreEvent(pm.lendingTxCh)
	}
	go pm.txBroadcastLoop()
	go pm.orderTxBroadcastLoop()
	go pm.lendingTxBroadcastLoop()
	// broadcast mined blocks
	pm.minedBlockSub = pm.eventMux.Subscribe(core.NewMinedBlockEvent{})
	go pm.minedBroadcastLoop()

	// verify and handle inbound votes, timeouts and syncInfos
	pm.bftDispatch.start(pm.quitSync)

	// start sync handlers
	pm.wg.Add(1)
	go func() {
		defer pm.wg.Done()
		pm.syncer()
	}()

	go pm.syncStatusLogger()
	go pm.txsyncLoop64() // TODO(karalabe): Legacy initial tx echange, drop with eth/64.
}

func (pm *handler) Stop() {
	log.Info("Stopping Ethereum protocol")

	pm.txsSub.Unsubscribe() // quits txBroadcastLoop
	if pm.orderTxSub != nil {
		pm.orderTxSub.Unsubscribe()
	}
	if pm.lendingTxSub != nil {
		pm.lendingTxSub.Unsubscribe()
	}
	pm.minedBlockSub.Unsubscribe() // quits blockBroadcastLoop

	// Quit the sync loop.
	// After this send has completed, no new peers will be accepted.
	pm.noMorePeers <- struct{}{}

	// Quit fetcher, txsyncLoop.
	close(pm.quitSync)

	// Disconnect existing sessions.
	// This also closes the gate for any new registrations on the peer set.
	// sessions which are already established but not added to pm.peers yet
	// will exit when they try to register.
	pm.peers.Close()

	// Wait for all peer handler goroutines and the loops to come down.
	pm.wg.Wait()

	// Wait for the BFT workers too: a job still verifying a message uses the
	// engine and the chain database, which the caller closes once Stop
	// returns. The caller stops the blockchain before calling Stop, so a job
	// may still be running while that stop is in progress.
	pm.bftDispatch.wait()

	log.Info("Ethereum protocol stopped")
}

// RunPeer implements ethproto.Backend: it performs the node layer's side of the peer
// life cycle (the handshake, the bookkeeping and the sync kick-off) and then
// hands the peer over to the wire layer's inbound message loop.
func (pm *handler) RunPeer(p *ethproto.Peer, handler ethproto.Handler) error {
	peer := &peer{Peer: p}
	select {
	case pm.newPeerCh <- peer:
		pm.wg.Add(1)
		defer pm.wg.Done()

		return pm.handle(peer, handler)
	case <-pm.quitSync:
		return p2p.DiscQuitting
	}
}

// handle is the callback invoked to manage the life cycle of an eth peer. When
// it terminates, the peer is removed from the downloader, fetcher and peer set;
// the p2p layer then closes the connection.
func (pm *handler) handle(p *peer, handler ethproto.Handler) error {
	// Ignore maxPeers if this is a trusted peer
	if pm.peers.Len() >= pm.maxPeers && !p.Peer.Info().Network.Trusted {
		return p2p.DiscTooManyPeers
	}
	p.Log().Debug("Ethereum peer connected", "name", p.Name())

	// Execute the Ethereum handshake
	var (
		genesis = pm.chain.Genesis()
		head    = pm.chain.CurrentHeader()
		hash    = head.Hash()
		number  = head.Number.Uint64()
		td      = pm.chain.GetTd(hash, number)
	)
	if err := p.Handshake(pm.networkID, td, hash, genesis.Hash(), forkid.NewID(pm.chain.Config(), genesis, number), pm.forkFilter); err != nil {
		p.Log().Debug("Ethereum handshake failed", "err", err)
		return err
	}
	// Register the peer locally
	if err := pm.peers.Register(p); err != nil {
		p.Log().Error("Ethereum peer registration failed", "err", err)
		return err
	}
	// Unregister this connection only: the p2p layer disconnects once handle
	// returns, and a newer connection under the same ID must stay registered.
	defer pm.unregisterConn(p)

	// Register the peer in the downloader. If the downloader considers it banned, we disconnect
	if err := pm.registerDownloaderPeer(p); err != nil {
		return err
	}
	p.Log().Info("Register peer", "nodeid", p.Peer.Peer.ID().String(), "version", p.Version(), "addr", p.RemoteAddr())
	// Propagate existing transactions. new transactions appearing
	// after this will be sent via broadcasts.
	pm.syncTransactions(p)

	// Hand the peer over to the wire layer's inbound message loop
	return handler(p.Peer)
}

// BroadcastBlock will either propagate a block to a subset of it's peers, or
// will only announce it's availability (depending what's requested).
func (pm *handler) BroadcastBlock(block *types.Block, propagate bool) {
	hash := block.Hash()
	peers := pm.peers.PeersWithoutBlock(hash)

	// If propagation is requested, send to a subset of the peer
	if propagate {
		// Calculate the TD of the block (it's not imported yet, so block.Td is not valid)
		var td *big.Int
		if parent := pm.chain.GetBlock(block.ParentHash(), block.NumberU64()-1); parent != nil {
			td = new(big.Int).Add(block.Difficulty(), pm.chain.GetTd(block.ParentHash(), block.NumberU64()-1))
		} else {
			log.Error("Propagating dangling block", "number", block.Number(), "hash", hash)
			return
		}
		// Queue the block on each peer. The per-peer writer performs the send, so
		// one peer that stops reading cannot delay the rest.
		for _, peer := range peers {
			peer.AsyncSendNewBlock(block, td)
		}
		log.Trace("Propagated block", "hash", hash, "recipients", len(peers), "duration", common.PrettyDuration(time.Since(block.ReceivedAt)))
		return
	}
	// Otherwise if the block is indeed in out own chain, announce it
	if pm.chain.HasBlock(hash, block.NumberU64()) {
		for _, peer := range peers {
			peer.AsyncSendNewBlockHash(block)
		}
		log.Trace("Announced block", "hash", hash, "recipients", len(peers), "duration", common.PrettyDuration(time.Since(block.ReceivedAt)))
	}
}

// BroadcastTransactions will propagate a batch of transactions to all peers which are not known to
// already have the given transaction.
func (pm *handler) BroadcastTransactions(txs types.Transactions, propagate bool) {
	var (
		txset = make(map[*peer][]common.Hash)
		annos = make(map[*peer][]common.Hash)
	)
	// Broadcast transactions to a batch of peers not knowing about it
	if propagate {
		for _, tx := range txs {
			peers := pm.peers.PeersWithoutTx(tx.Hash())

			// Send the block to a subset of our peers
			transferLen := int(math.Sqrt(float64(len(peers))))
			if transferLen < minBroadcastPeers {
				transferLen = minBroadcastPeers
			}
			if transferLen > len(peers) {
				transferLen = len(peers)
			}
			transfer := peers[:transferLen]
			for _, peer := range transfer {
				txset[peer] = append(txset[peer], tx.Hash())
			}
			log.Trace("Broadcast transaction", "hash", tx.Hash(), "recipients", len(peers))
		}
		for peer, hashes := range txset {
			peer.AsyncSendTransactions(hashes)
		}
		return
	}
	// Otherwise only broadcast the announcement to peers
	for _, tx := range txs {
		peers := pm.peers.PeersWithoutTx(tx.Hash())
		for _, peer := range peers {
			annos[peer] = append(annos[peer], tx.Hash())
		}
	}
	for peer, hashes := range annos {
		if peer.Version() >= ethproto.XDC165 {
			peer.AsyncSendPooledTransactionHashes(hashes)
		} else {
			peer.AsyncSendTransactions(hashes)
		}
	}
}

// BroadcastVote will propagate a Vote to all peers which are not known to
// already have the given vote.
func (pm *handler) BroadcastVote(vote *types.Vote) {
	hash := vote.Hash()
	peers := pm.peers.PeersWithoutVote(hash)
	if len(peers) > 0 {
		for _, peer := range peers {
			if peer.AsyncSendVote(vote) {
				continue
			}
			// The queue is full or the peer is shutting down: it is not reading
			// as fast as consensus produces messages, so drop it.
			log.Debug("[BroadcastVote] peer fell behind, dropping", "peerId", peer.ID(), "version", peer.Version(), "blockNum", vote.ProposedBlockInfo.Number)
			pm.removeConn(peer)
		}
		log.Trace("Propagated Vote", "vote hash", vote.Hash(), "voted block hash", vote.ProposedBlockInfo.Hash.Hex(), "number", vote.ProposedBlockInfo.Number, "round", vote.ProposedBlockInfo.Round, "recipients", len(peers))
	}
}

// BroadcastTimeout will propagate a Timeout to all peers which are not known to
// already have the given timeout.
func (pm *handler) BroadcastTimeout(timeout *types.Timeout) {
	hash := timeout.Hash()
	peers := pm.peers.PeersWithoutTimeout(hash)
	if len(peers) > 0 {
		for _, peer := range peers {
			if peer.AsyncSendTimeout(timeout) {
				continue
			}
			log.Debug("[BroadcastTimeout] peer fell behind, dropping", "peerId", peer.ID(), "version", peer.Version(), "round", timeout.Round)
			pm.removeConn(peer)
		}
		log.Trace("Propagated Timeout", "hash", hash, "recipients", len(peers))
	}
}

// BroadcastSyncInfo will propagate a SyncInfo to all peers which are not known to
// already have the given SyncInfo.
func (pm *handler) BroadcastSyncInfo(syncInfo *types.SyncInfo) {
	hash := syncInfo.Hash()
	peers := pm.peers.PeersWithoutSyncInfo(hash)
	if len(peers) > 0 {
		for _, peer := range peers {
			if peer.AsyncSendSyncInfo(syncInfo) {
				continue
			}
			log.Debug("[BroadcastSyncInfo] peer fell behind, dropping", "peerId", peer.ID(), "version", peer.Version())
			pm.removeConn(peer)
		}
		log.Trace("Propagated SyncInfo", "hash", hash, "recipients", len(peers))
	}
}

// OrderBroadcastTx will propagate a transaction to all peers which are not known to
// already have the given transaction.
func (pm *handler) OrderBroadcastTx(hash common.Hash, tx *types.OrderTransaction) {
	// Broadcast transaction to a batch of peers not knowing about it
	peers := pm.peers.OrderPeersWithoutTx(hash)
	//FIXME include this again: peers = peers[:int(math.Sqrt(float64(len(peers))))]
	for _, peer := range peers {
		peer.SendOrderTransactions(types.OrderTransactions{tx})
	}
	log.Trace("Broadcast order transaction", "hash", hash, "recipients", len(peers))
}

// LendingBroadcastTx will propagate a transaction to all peers which are not known to
// already have the given transaction.
func (pm *handler) LendingBroadcastTx(hash common.Hash, tx *types.LendingTransaction) {
	// Broadcast transaction to a batch of peers not knowing about it
	peers := pm.peers.LendingPeersWithoutTx(hash)
	//FIXME include this again: peers = peers[:int(math.Sqrt(float64(len(peers))))]
	for _, peer := range peers {
		peer.SendLendingTransactions(types.LendingTransactions{tx})
	}
	log.Trace("Broadcast lending transaction", "hash", hash, "recipients", len(peers))
}

// minedBroadcastLoop broadcast loop
func (pm *handler) minedBroadcastLoop() {
	// automatically stops if unsubscribe
	for obj := range pm.minedBlockSub.Chan() {
		switch ev := obj.Data.(type) {
		case core.NewMinedBlockEvent:
			pm.BroadcastBlock(ev.Block, true) // First propagate block to peers
			//self.BroadcastBlock(ev.Block, false) // Only then announce to the rest
		}
	}
}

func (pm *handler) txBroadcastLoop() {
	for {
		select {
		case event := <-pm.txsCh:
			// For testing purpose only, disable propagation
			if pm.broadcastTxAnnouncesOnly {
				pm.BroadcastTransactions(event.Txs, false)
				continue
			}
			pm.BroadcastTransactions(event.Txs, true)  // First propagate transactions to peers
			pm.BroadcastTransactions(event.Txs, false) // Only then announce to the rest

		// Err() channel will be closed when unsubscribing.
		case <-pm.txsSub.Err():
			return
		}
	}
}

// orderTxBroadcastLoop broadcast order
func (pm *handler) orderTxBroadcastLoop() {
	if pm.orderTxSub == nil {
		return
	}
	for {
		select {
		case event := <-pm.orderTxCh:
			pm.OrderBroadcastTx(event.Tx.Hash(), event.Tx)

			// Err() channel will be closed when unsubscribing.
		case <-pm.orderTxSub.Err():
			return
		}
	}
}

// lendingTxBroadcastLoop broadcast order
func (pm *handler) lendingTxBroadcastLoop() {
	if pm.lendingTxSub == nil {
		return
	}
	for {
		select {
		case event := <-pm.lendingTxCh:
			pm.LendingBroadcastTx(event.Tx.Hash(), event.Tx)

			// Err() channel will be closed when unsubscribing.
		case <-pm.lendingTxSub.Err():
			return
		}
	}
}

// NodeInfo represents a short summary of the Ethereum sub-protocol metadata
// known about the host peer.
type NodeInfo struct {
	Network    uint64              `json:"network"`    // XDC network ID (50=xinfin, 51=apothem, 551=devnet)
	Difficulty *big.Int            `json:"difficulty"` // Total difficulty of the host's blockchain
	Genesis    common.Hash         `json:"genesis"`    // SHA3 hash of the host's genesis block
	Config     *params.ChainConfig `json:"config"`     // Chain configuration for the fork rules
	Head       common.Hash         `json:"head"`       // SHA3 hash of the host's best owned block
}

// NodeInfo retrieves some protocol metadata about the running host node.
func (pm *handler) NodeInfo() *NodeInfo {
	currentBlock := pm.chain.CurrentBlock()
	config := pm.chain.Config()
	if config != nil {
		config = config.CloneForJSON()
	}
	return &NodeInfo{
		Network:    pm.networkID,
		Difficulty: pm.chain.GetTd(currentBlock.Hash(), currentBlock.Number.Uint64()),
		Genesis:    pm.chain.Genesis().Hash(),
		Config:     config,
		Head:       currentBlock.Hash(),
	}
}
