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
	"fmt"
	"math/big"
	"sync/atomic"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/eth/fetcher"
	ethproto "github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
)

// ethHandler adapts the handler to the wire layer's Backend interface,
// erasing the concrete type of the metadata the handler exposes.
type ethHandler struct{ *handler }

// NodeInfo implements ethproto.Backend, returning the node metadata the p2p layer
// reports for this capability.
func (h ethHandler) NodeInfo() interface{} { return h.handler.NodeInfo() }

// Chain implements ethproto.Backend.
func (pm *handler) Chain() *core.BlockChain { return pm.chain }

// TxPool implements ethproto.Backend.
func (pm *handler) TxPool() ethproto.TxPool { return pm.txpool }

// AcceptTxs implements ethproto.Backend. The node ignores inbound transaction
// traffic until it has caught up with the chain.
func (pm *handler) AcceptTxs() bool { return atomic.LoadUint32(&pm.acceptTxs) != 0 }

// PeerInfo implements ethproto.Backend, returning the metadata the p2p layer reports
// for a connected peer.
func (pm *handler) PeerInfo(id enode.ID) interface{} {
	if p := pm.peers.Peer(fmt.Sprintf("%x", id[:8])); p != nil {
		return p.Info()
	}
	return nil
}

// Handle implements ethproto.Backend. It is invoked for every inbound message the
// wire layer decoded but does not act on itself: the data-retrieval queries are
// served by the wire layer, everything here is a reaction to peer activity.
//
// Everything the common path needs lives on the wire peer: its id, the marks and
// the head bookkeeping. The node-layer peer is looked up only in the branch that
// needs node state (the syncer hand-off), and a miss there skips that reaction
// instead of failing the message loop: a miss means the peer is already being
// removed, which is idempotent elsewhere. Upstream returns "unregistered during
// callback" there instead; skipping is deliberate, and costs at most one missed
// sync kick-off on the syncer hand-off, which syncer()'s BestPeer loop retries.
func (pm *handler) Handle(p *ethproto.Peer, packet ethproto.Packet, size uint32) error {
	switch packet := packet.(type) {
	case *ethproto.BlockHeadersPacket:
		headers := []*types.Header(*packet)
		if err := types.SanityCheckHeaders(headers); err != nil {
			return err
		}
		// Filter out any explicitly requested headers, deliver the rest to the downloader
		filter := len(headers) == 1
		if filter {
			// Send the header to the fetcher just in case
			headers = pm.blockFetcher.FilterHeaders(p.ID(), headers, time.Now())
		}
		if len(headers) > 0 || !filter {
			if err := pm.downloader.DeliverHeaders(p.ID(), headers); err != nil {
				log.Debug("Failed to deliver headers", "err", err)
			}
		}

	case *ethproto.BlockBodiesPacket:
		request := *packet
		// Deliver them all to the downloader for queuing
		transactions := make([][]*types.Transaction, len(request))
		uncles := make([][]*types.Header, len(request))

		for i, body := range request {
			transactions[i] = body.Transactions
			uncles[i] = body.Uncles
		}
		// Filter out any explicitly requested bodies, deliver the rest to the downloader
		filter := len(transactions) > 0 || len(uncles) > 0
		if filter {
			transactions, uncles = pm.blockFetcher.FilterBodies(p.ID(), transactions, uncles, time.Now())
		}
		if len(transactions) > 0 || len(uncles) > 0 || !filter {
			if err := pm.downloader.DeliverBodies(p.ID(), transactions, uncles); err != nil {
				log.Debug("Failed to deliver bodies", "err", err)
			}
		}

	case *ethproto.NodeDataPacket:
		// A batch of node state data arrived to one of our previous requests:
		// deliver all to the downloader
		if err := pm.downloader.DeliverNodeData(p.ID(), *packet); err != nil {
			log.Debug("Failed to deliver node state data", "err", err)
		}

	case *ethproto.ReceiptsPacket:
		// A batch of receipts arrived to one of our previous requests: deliver
		// all to the downloader
		if err := pm.downloader.DeliverReceipts(p.ID(), [][]*types.Receipt(*packet)); err != nil {
			log.Debug("Failed to deliver receipts", "err", err)
		}

	case *ethproto.NewBlockHashesPacket:
		announces := *packet

		// Mark the hashes as present at the remote node and track the highest
		// plausible announced block as the peer's live tip.
		height := pm.chain.CurrentBlock().Number.Uint64()
		var tip uint64
		for _, block := range announces {
			p.MarkBlock(block.Hash)
			if fetcher.IsPlausibleAnnouncement(block.Number, height) {
				tip = max(tip, block.Number)
			}
		}
		if tip > 0 {
			p.SetTipNumber(tip)
		}
		// Schedule all the unknown hashes for retrieval
		unknown := make(ethproto.NewBlockHashesPacket, 0, len(announces))
		for _, block := range announces {
			if !pm.chain.HasBlock(block.Hash, block.Number) {
				unknown = append(unknown, block)
			}
		}
		for _, block := range unknown {
			pm.blockFetcher.Notify(p.ID(), block.Hash, block.Number, time.Now(), p.RequestOneHeader, p.RequestBodies)
		}

	case *ethproto.NewBlockPacket:
		request := packet
		// Track the peer's tip (only when the block number is within the
		// fetcher's plausibility window) and schedule the block for import
		if fetcher.IsPlausibleAnnouncement(request.Block.NumberU64(), pm.chain.CurrentBlock().Number.Uint64()) {
			p.SetTipNumber(request.Block.NumberU64())
		}
		pm.blockFetcher.Enqueue(p.ID(), request.Block)

		// Assuming the block is importable by the peer, but possibly not yet done so,
		// calculate the head hash and TD that the peer truly must have.
		var (
			trueHead = request.Block.ParentHash()
			trueTD   = new(big.Int).Sub(request.TD, request.Block.Difficulty())
		)
		// Update the peers total difficulty if better than the previous
		if _, td := p.Head(); trueTD.Cmp(td) > 0 {
			p.SetHead(trueHead, trueTD)

			// Schedule a sync if above ours. Note, this will not fire a sync for a gap of
			// a singe block (as the true TD is below the propagated block), however this
			// scenario should easily be covered by the fetcher.
			currentBlock := pm.chain.CurrentBlock()
			if trueTD.Cmp(pm.chain.GetTd(currentBlock.Hash(), currentBlock.Number.Uint64())) > 0 {
				// The syncer is handed the node-layer peer; one that is already
				// gone has nobody to sync from.
				if peer := pm.peers.Peer(p.ID()); peer != nil {
					pm.requestSync(peer)
				}
			}
		}

	case *ethproto.NewPooledTransactionHashesPacket:
		// New transaction announcement arrived: mark them and schedule retrieval
		hashes := []common.Hash(*packet)
		for _, hash := range hashes {
			p.MarkTransaction(hash)
		}
		pm.txFetcher.Notify(p.ID(), hashes)

	case *ethproto.TransactionsPacket:
		pm.handleTransactions(p, []*types.Transaction(*packet), false)

	case *ethproto.PooledTransactionsPacket:
		pm.handleTransactions(p, []*types.Transaction(*packet), true)

	case *ethproto.OrderTransactionsPacket:
		txs := []*types.OrderTransaction(*packet)

		for _, tx := range txs {
			p.MarkOrderTransaction(tx.Hash())
			if pm.knowOrderTxs.Contains(tx.Hash()) {
				log.Trace("Discard known tx", "hash", tx.Hash(), "nonce", tx.Nonce())
			} else {
				pm.knowOrderTxs.Add(tx.Hash(), struct{}{})
			}
		}

		if pm.orderpool != nil {
			pm.orderpool.AddRemotes(txs)
		}

	case *ethproto.LendingTransactionsPacket:
		txs := []*types.LendingTransaction(*packet)

		for _, tx := range txs {
			p.MarkLendingTransaction(tx.Hash())
			if pm.knowLendingTxs.Contains(tx.Hash()) {
				log.Trace("Discard known tx", "hash", tx.Hash(), "nonce", tx.Nonce())
			} else {
				pm.knowLendingTxs.Add(tx.Hash(), struct{}{})
			}
		}

		if pm.lendingpool != nil {
			pm.lendingpool.AddRemotes(txs)
		}

	case *ethproto.VotePacket:
		vote := (*types.Vote)(packet)
		hash := vote.Hash()
		p.MarkVote(hash)

		// The sender never resends a message it marked as known to us, so queue
		// it while synchronising instead of dropping it.
		if pm.bftQueue.enqueueIf(pm.downloader.Synchronising, bftConn{p.ID(), p}, hash, size, vote) {
			break
		}
		pm.handleVote(bftConn{p.ID(), p}, vote, hash, size, false)

	case *ethproto.TimeoutPacket:
		timeout := (*types.Timeout)(packet)
		p.MarkTimeout(timeout.Hash())

		if pm.bftQueue.enqueueIf(pm.downloader.Synchronising, bftConn{p.ID(), p}, timeout.Hash(), size, timeout) {
			break
		}
		pm.handleTimeout(bftConn{p.ID(), p}, timeout, size, false)

	case *ethproto.SyncInfoPacket:
		syncInfo := (*types.SyncInfo)(packet)
		p.MarkSyncInfo(syncInfo.Hash())

		if pm.bftQueue.enqueueIf(pm.downloader.Synchronising, bftConn{p.ID(), p}, syncInfo.Hash(), size, syncInfo) {
			break
		}
		pm.handleSyncInfo(bftConn{p.ID(), p}, syncInfo, size, false)
	}
	return nil
}

// handleTransactions reacts to an inbound batch of transactions: it marks them
// as known to the peer and hands them to the transaction fetcher.
func (pm *handler) handleTransactions(peer *ethproto.Peer, txs []*types.Transaction, direct bool) {
	for _, tx := range txs {
		// Mark the remote transaction as known
		peer.MarkTransaction(tx.Hash())
		if pm.knownTxs.Contains(tx.Hash()) {
			log.Trace("Discard known tx", "hash", tx.Hash(), "nonce", tx.Nonce(), "to", tx.To())
		} else {
			pm.knownTxs.Add(tx.Hash(), struct{}{})
		}
	}
	pm.txFetcher.Enqueue(peer.ID(), txs, direct)
}

// handleVote passes a vote of size bytes on the wire from conn to the BFT
// handler unless it is already known. replay marks a vote queued during a
// sync; see dispatchBFT.
func (pm *handler) handleVote(from bftConn, vote *types.Vote, hash common.Hash, size uint32, replay bool) {
	// The wire decoder rejects a vote without ProposedBlockInfo, so this only guards internal callers
	if vote == nil || vote.ProposedBlockInfo == nil || vote.ProposedBlockInfo.Number == nil {
		return
	}
	pm.dispatchBFT(from, bftVoteLane, "vote", hash, size, replay, pm.knownVotes, func() error { return pm.bft.Vote(from.peer, vote) })
}

// handleTimeout passes a timeout to the BFT handler unless it is already known.
// size and replay are as for handleVote.
func (pm *handler) handleTimeout(from bftConn, timeout *types.Timeout, size uint32, replay bool) {
	pm.dispatchBFT(from, bftVoteLane, "timeout", timeout.Hash(), size, replay, pm.knownTimeouts, func() error { return pm.bft.Timeout(from.peer, timeout) })
}

// handleSyncInfo passes a syncInfo to the BFT handler unless it is already known.
// size and replay are as for handleVote.
func (pm *handler) handleSyncInfo(from bftConn, syncInfo *types.SyncInfo, size uint32, replay bool) {
	pm.dispatchBFT(from, bftSyncInfoLane, "syncInfo", syncInfo.Hash(), size, replay, pm.knownSyncInfos, func() error { return pm.bft.SyncInfo(from.peer, syncInfo) })
}

// dispatchBFT queues run on the BFT workers of lane, unless hash is known.
//
// A live message marks hash known only once it is admitted, and a refused one
// never does, so a copy relayed by another peer, or replayed, is skipped only
// when a copy was admitted. Copies from two peers that pass the known check
// at once may both be admitted. For a vote or timeout that costs a second
// verification and nothing else: the vote pool and relay keep one vote per
// signer and round, and the timeout pool and relay one timeout per signer,
// round and gap. A second syncInfo is broadcast only to peers that have not
// seen it, but processQC and processTC run again on its certificates: they
// leave the highest QC or TC alone when it is not newer, yet processQC still
// updates the lock QC and commits blocks, and either calls setNewRound if the
// certificate's round is at least the current round. A
// live message is dropped if the lane is full, or the peer is at
// maxPendingBFTMsgsPerPeer or maxPendingBFTBytesPerPeer.
//
// A replayed message, one queued during a sync, waits for room instead and
// ignores the live bounds: its sender marked it known and will not send it
// again, and copies from other peers were deduplicated in the sync queue, so
// dropping it would lose it. It is marked known before the wait, so live
// copies meanwhile are skipped, and dropped only on shutdown.
func (pm *handler) dispatchBFT(from bftConn, lane bftLaneKind, kind string, hash common.Hash, size uint32, replay bool, known *lru.Cache[common.Hash, struct{}], run func() error) {
	if known.Contains(hash) {
		log.Trace("Discarded known BFT message", "peer", from.peer, "kind", kind, "hash", hash)
		return
	}
	if replay {
		known.Add(hash, struct{}{})
		if pm.bftDispatch.submitWait(lane, from, size, run, pm.quitSync) {
			return
		}
	} else if pm.bftDispatch.submit(lane, from, size, run) {
		known.Add(hash, struct{}{})
		return
	}
	bftDroppedMeter.Mark(1)
	log.Debug("Dropped BFT message, no room to queue it", "peer", from.peer, "kind", kind, "hash", hash, "replay", replay)
}

// drainBFTQueue processes the BFT messages queued during a sync. It does
// nothing if another sync is already running; that sync drains the queue when
// it finishes.
func (pm *handler) drainBFTQueue() {
	msgs := pm.bftQueue.takeUnless(pm.downloader.Synchronising)
	if len(msgs) == 0 {
		return
	}
	log.Debug("Processing BFT messages queued during sync", "count", len(msgs))
	for _, m := range msgs {
		switch v := m.msg.(type) {
		case *types.Vote:
			pm.handleVote(m.from, v, m.hash, m.size, true)
		case *types.Timeout:
			pm.handleTimeout(m.from, v, m.size, true)
		case *types.SyncInfo:
			pm.handleSyncInfo(m.from, v, m.size, true)
		}
	}
}
