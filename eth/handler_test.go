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
	"math/rand"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/eth/downloader"
	"github.com/XinFinOrg/XDPoSChain/eth/ethconfig"
	ethproto "github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/p2p"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
	"github.com/XinFinOrg/XDPoSChain/params"
)

func TestBroadcastBlock(t *testing.T) {
	var tests = []struct {
		totalPeers        int
		broadcastExpected int
	}{
		{1, 1},
		{2, 2},
		{3, 3},
		{4, 4},
		{5, 5},
		{9, 9},
		{12, 12},
		{16, 16},
		{26, 26},
		{100, 100},
	}
	for _, test := range tests {
		testBroadcastBlock(t, test.totalPeers, test.broadcastExpected)
	}
}

func testBroadcastBlock(t *testing.T, totalPeers, broadcastExpected int) {
	var (
		evmux   = new(event.TypeMux)
		pow     = ethash.NewFaker()
		db      = rawdb.NewMemoryDatabase()
		config  = params.TestChainConfig.Clone()
		gspec   = &core.Genesis{Config: config}
		genesis = gspec.MustCommit(db)
	)
	blockchain, err := core.NewBlockChain(db, nil, gspec, pow, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create new blockchain: %v", err)
	}
	pm, err := newHandler(&handlerConfig{
		Database:    db,
		Chain:       blockchain,
		TxPool:      &testTxPool{pool: make(map[common.Hash]*types.Transaction)},
		Network:     ethconfig.Defaults.NetworkId,
		Sync:        downloader.FullSync,
		EventMux:    evmux,
		ChainConfig: config,
		Engine:      pow,
	})
	if err != nil {
		t.Fatalf("failed to start test handler: %v", err)
	}
	pm.Start(1000)
	defer pm.Stop()
	var peers []*testPeer
	for i := range totalPeers {
		peer, _ := newTestPeer(fmt.Sprintf("peer %d", i), int(ethproto.XDC100), pm, true)
		defer peer.close()
		peers = append(peers, peer)
	}
	// Peers are registered asynchronously once the handshake completes on the
	// handler side, wait for the peer set to catch up before broadcasting.
	for deadline := time.Now().Add(10 * time.Second); pm.peers.Len() < totalPeers; {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for peer registration: have %d, want %d", pm.peers.Len(), totalPeers)
		}
		time.Sleep(10 * time.Millisecond)
	}
	chain, _ := core.GenerateChain(gspec.Config, genesis, ethash.NewFaker(), db, 1, func(i int, gen *core.BlockGen) {})
	expectedTD := new(big.Int).Add(chain[0].Difficulty(), pm.chain.GetTd(chain[0].ParentHash(), chain[0].NumberU64()-1))

	errCh := make(chan error, totalPeers)
	doneCh := make(chan struct{}, totalPeers)
	for _, peer := range peers {
		go func(p *testPeer) {
			deadline := time.After(2 * time.Second)
			for {
				select {
				case <-deadline:
					errCh <- fmt.Errorf("timeout waiting for ethproto.NewBlockMsg")
					return
				default:
				}

				msg, err := p.app.ReadMsg()
				if err != nil {
					errCh <- err
					return
				}
				if msg.Code != ethproto.NewBlockMsg {
					_ = msg.Discard()
					continue
				}

				var got ethproto.NewBlockPacket
				if err := msg.Decode(&got); err != nil {
					errCh <- err
					return
				}
				if got.Block == nil {
					errCh <- fmt.Errorf("unexpected nil block in ethproto.NewBlockMsg")
					return
				}
				if got.Block.Hash() != chain[0].Hash() {
					errCh <- fmt.Errorf("unexpected block hash: have %v, want %v", got.Block.Hash(), chain[0].Hash())
					return
				}
				if got.TD == nil || got.TD.Cmp(expectedTD) != 0 {
					errCh <- fmt.Errorf("unexpected td: have %v, want %v", got.TD, expectedTD)
					return
				}
				doneCh <- struct{}{}
				return
			}
		}(peer)
	}
	pm.BroadcastBlock(chain[0], true /*propagate*/)
	timeout := time.After(2 * time.Second)
	var receivedCount int
outer:
	for {
		select {
		case err = <-errCh:
			break outer
		case <-doneCh:
			receivedCount++
			if receivedCount == totalPeers {
				break outer
			}
		case <-timeout:
			break outer
		}
	}
	for _, peer := range peers {
		peer.app.Close()
	}
	if err != nil {
		t.Errorf("error matching block by peer: %v", err)
	}
	if receivedCount != broadcastExpected {
		t.Errorf("block broadcast to %d peers, expected %d", receivedCount, broadcastExpected)
	}
}

// TestBroadcastVoteDoesNotWaitOnSlowPeer checks that a peer which stops reading
// cannot hold a vote broadcast. The call has to return while that peer's write
// is still blocked, and a peer that does read still receives the vote.
func TestBroadcastVoteDoesNotWaitOnSlowPeer(t *testing.T) {
	var (
		evmux  = new(event.TypeMux)
		pow    = ethash.NewFaker()
		db     = rawdb.NewMemoryDatabase()
		config = params.TestChainConfig.Clone()
		gspec  = &core.Genesis{Config: config}
	)
	gspec.MustCommit(db)
	blockchain, err := core.NewBlockChain(db, nil, gspec, pow, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create new blockchain: %v", err)
	}
	defer blockchain.Stop()
	pm, err := newHandler(&handlerConfig{
		Database:    db,
		Chain:       blockchain,
		TxPool:      &testTxPool{pool: make(map[common.Hash]*types.Transaction)},
		Network:     ethconfig.Defaults.NetworkId,
		Sync:        downloader.FullSync,
		EventMux:    evmux,
		ChainConfig: config,
		Engine:      pow,
	})
	if err != nil {
		t.Fatalf("failed to start test handler: %v", err)
	}
	pm.Start(1000)
	defer pm.Stop()

	const slowPeers = 4
	peers := make([]*testPeer, 0, slowPeers+1)
	for i := range slowPeers + 1 {
		peer, _ := newTestPeer(fmt.Sprintf("peer %d", i), int(ethproto.XDC100), pm, true)
		defer peer.close()
		peers = append(peers, peer)
	}
	reader := peers[len(peers)-1]
	for deadline := time.Now().Add(10 * time.Second); pm.peers.Len() < len(peers); {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for peer registration: have %d, want %d", pm.peers.Len(), len(peers))
		}
		time.Sleep(10 * time.Millisecond)
	}

	vote := &types.Vote{
		ProposedBlockInfo: &types.BlockInfo{Hash: common.Hash{0x11}, Round: 1, Number: big.NewInt(2)},
		Signature:         types.Signature{0x22},
		GapNumber:         3,
	}
	got := make(chan error, 1)
	go func() {
		deadline := time.After(2 * time.Second)
		for {
			select {
			case <-deadline:
				got <- fmt.Errorf("timed out waiting for the vote")
				return
			default:
			}
			msg, err := reader.app.ReadMsg()
			if err != nil {
				got <- err
				return
			}
			if msg.Code != ethproto.VoteMsg {
				_ = msg.Discard()
				continue
			}
			got <- nil
			return
		}
	}()

	returned := make(chan struct{})
	go func() {
		pm.BroadcastVote(vote)
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("BroadcastVote blocked on a peer that is not reading")
	}
	// ReadMsg blocks until a message arrives or the pipe closes, so the reader's
	// own deadline cannot fire on its own. Bound the wait here; failing lets the
	// deferred peer cleanup close the pipe and release the reader.
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reader peer never received the vote")
	}
}

// Tests that a propagated malformed block (uncles or transactions don't match
// with the hashes in the header) gets discarded and not broadcast forward.
func TestBroadcastMalformedBlock164(t *testing.T) {
	testBroadcastMalformedBlock(t, int(ethproto.XDC164))
}
func TestBroadcastMalformedBlock165(t *testing.T) {
	testBroadcastMalformedBlock(t, int(ethproto.XDC165))
}

func testBroadcastMalformedBlock(t *testing.T, protocol int) {
	t.Parallel()

	// Create a live node to test propagation with
	var (
		engine  = ethash.NewFaker()
		db      = rawdb.NewMemoryDatabase()
		config  = params.TestChainConfig.Clone()
		gspec   = &core.Genesis{Config: config}
		genesis = gspec.MustCommit(db)
	)
	blockchain, err := core.NewBlockChain(db, nil, gspec, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create new blockchain: %v", err)
	}
	pm, err := newHandler(&handlerConfig{
		Database:    db,
		Chain:       blockchain,
		TxPool:      new(testTxPool),
		Network:     ethconfig.Defaults.NetworkId,
		Sync:        downloader.FullSync,
		EventMux:    new(event.TypeMux),
		ChainConfig: config,
		Engine:      engine,
	})
	if err != nil {
		t.Fatalf("failed to start test handler: %v", err)
	}
	pm.Start(2)
	defer pm.Stop()

	// Create two peers, one to send the malformed block with and one to check
	// propagation
	source, _ := newTestPeer("source", protocol, pm, true)
	defer source.close()

	sink, _ := newTestPeer("sink", protocol, pm, true)
	defer sink.close()

	// Create various combinations of malformed blocks
	chain, _ := core.GenerateChain(gspec.Config, genesis, ethash.NewFaker(), db, 1, func(i int, gen *core.BlockGen) {})

	malformedUncles := chain[0].Header()
	malformedUncles.UncleHash[0]++
	malformedTransactions := chain[0].Header()
	malformedTransactions.TxHash[0]++
	malformedEverything := chain[0].Header()
	malformedEverything.UncleHash[0]++
	malformedEverything.TxHash[0]++

	// Keep listening and notify only if block propagation messages arrive.
	notify := make(chan uint64, 1)
	go func() {
		for {
			msg, err := sink.app.ReadMsg()
			if err != nil {
				return
			}
			if msg.Code == ethproto.NewBlockMsg || msg.Code == ethproto.NewBlockHashesMsg {
				select {
				case notify <- msg.Code:
				default:
				}
			}
		}
	}()
	// Try to broadcast all malformations and ensure they all get discarded
	for _, header := range []*types.Header{malformedUncles, malformedTransactions, malformedEverything} {
		block := types.NewBlockWithHeader(header).WithBody(types.Body{Transactions: chain[0].Transactions(), Uncles: chain[0].Uncles()})
		if err := p2p.Send(source.app, ethproto.NewBlockMsg, []any{block, big.NewInt(131136)}); err != nil {
			t.Fatalf("failed to broadcast block: %v", err)
		}
		select {
		case code := <-notify:
			t.Fatalf("malformed block forwarded, msg code=%#x", code)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// Tests that a propagated block is still queued into the block fetcher by the
// node layer: the fetcher imports it, so the local chain advances onto it.
func TestPropagatedBlockQueuedIntoFetcher(t *testing.T) {
	pm, db := newTestHandlerMust(t, downloader.FullSync, 8, nil, nil)
	defer pm.Stop()

	tp, _ := newTestPeer("propagate", int(ethproto.XDC165), pm, true)
	defer tp.close()

	// Build a block on top of our head that we do not have ourselves yet.
	head := pm.chain.CurrentBlock()
	chain, _ := core.GenerateChain(pm.chain.Config(), pm.chain.GetBlockByHash(head.Hash()), ethash.NewFaker(), db, 1, nil)
	block := chain[0]

	if err := p2p.Send(tp.app, ethproto.NewBlockMsg, []any{block, big.NewInt(131136)}); err != nil {
		t.Fatalf("failed to send ethproto.NewBlockMsg: %v", err)
	}
	deadline := time.After(5 * time.Second)
	for pm.chain.CurrentBlock().Number.Cmp(head.Number) <= 0 {
		select {
		case <-deadline:
			t.Fatalf("propagated block was not queued into the fetcher, head still at %d", pm.chain.CurrentBlock().Number.Uint64())
		case <-time.After(10 * time.Millisecond):
		}
	}
	if got := pm.chain.CurrentBlock().Hash(); got != block.Hash() {
		t.Errorf("chain advanced to the wrong block: have %v, want %v", got, block.Hash())
	}
}

// waitForPeerRegistration blocks until the peer with the given id has been
// registered by the handler's handle goroutine.
func waitForPeerRegistration(t *testing.T, pm *handler, id string) {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for pm.peers.Peer(id) == nil {
		select {
		case <-deadline:
			t.Fatalf("test peer %s was not registered in time", id)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// TestHandlerRemovePeerIdempotent verifies that removing an already
// removed peer is a silent no-op.
func TestHandlerRemovePeerIdempotent(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()

	// Register a peer through the normal protocol handshake path.
	tp, errc := newTestPeer("test-peer", int(ethproto.XDC165), pm, true)
	// Ensure broadcaster goroutines stop if the test exits before removePeer
	// reaches peerSet.Unregister.
	defer tp.peer.Close()
	defer tp.close()
	defer tp.app.Close()
	defer func() {
		select {
		case <-errc:
		default:
		}
	}()
	waitForPeerRegistration(t, pm, tp.ID())

	if pm.peers.Len() != 1 {
		t.Fatalf("peer set size mismatch: got %d want 1", pm.peers.Len())
	}
	// The first removal performs the full unregister sequence.
	pm.removePeer(tp.ID())
	if pm.peers.Peer(tp.ID()) != nil {
		t.Fatal("peer still registered after first removePeer")
	}
	if pm.peers.Len() != 0 {
		t.Fatalf("peer set size mismatch after removal: got %d want 0", pm.peers.Len())
	}
	// A duplicate removal must be a silent no-op. Note it is short-circuited by
	// the peer == nil lookup above, so markRemoved's atomic branch is covered
	// by TestPeerMarkRemovedOnce and TestHandlerRemovePeerConcurrent.
	pm.removePeer(tp.ID())
	if pm.peers.Len() != 0 {
		t.Fatalf("peer set size mismatch after second removePeer: got %d want 0", pm.peers.Len())
	}
}

// TestHandlerRemovePeerConcurrent verifies that concurrent removePeer
// calls for the same peer remove it exactly once, without panicking or racing
// on the removal flag.
func TestHandlerRemovePeerConcurrent(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()

	// Register a peer through the normal protocol handshake path.
	tp, errc := newTestPeer("test-peer", int(ethproto.XDC165), pm, true)
	// Stop the broadcast goroutines NewPeer started and tear down the pipe. This
	// test drives pm.handle directly instead of going through MakeProtocols.Run,
	// so the production defer peer.Close() never runs and tp.close() has to do
	// both jobs.
	defer tp.close()
	defer func() {
		select {
		case <-errc:
		default:
		}
	}()
	waitForPeerRegistration(t, pm, tp.ID())

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pm.removePeer(tp.ID())
		}()
	}
	wg.Wait()

	if pm.peers.Peer(tp.ID()) != nil {
		t.Fatal("peer still registered after concurrent removePeer calls")
	}
	if pm.peers.Len() != 0 {
		t.Fatalf("peer set size mismatch after concurrent removal: got %d want 0", pm.peers.Len())
	}
	// The downloader must not retain a stale entry that blocks re-registration.
	// Poll briefly in case handle() is still undoing its registration.
	deadline := time.After(2 * time.Second)
	for {
		if err := pm.downloader.RegisterPeer(tp.ID(), tp.Version(), tp); err == nil {
			break
		}
		select {
		case <-deadline:
			t.Fatal("stale downloader entry blocks re-registration")
		case <-time.After(10 * time.Millisecond):
		}
	}
	// Undo the test's own registration.
	pm.downloader.UnregisterPeer(tp.ID())
}

// TestRemoveConnSkipsReplacedConnection checks that removing a stale connection,
// as a broadcast's failed send (removeConn) or handle()'s deferred cleanup
// (unregisterConn) does, leaves the newer connection registered under the same
// node ID in the peer set and the downloader, and that the registered
// connection itself is still removed.
func TestRemoveConnSkipsReplacedConnection(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.chain.Stop() // runs after pm.Stop
	defer pm.Stop()

	var id enode.ID
	rand.Read(id[:])
	newConn := func(name string) *peer {
		app, net := p2p.MsgPipe()
		t.Cleanup(func() { app.Close() })
		p := &peer{
			Peer: ethproto.NewPeer(ethproto.XDC165, p2p.NewPeer(id, name, nil), net, pm.txpool.Get),
		}
		t.Cleanup(p.Close)
		return p
	}
	stale, current := newConn("stale"), newConn("current")
	if err := pm.peers.Register(current); err != nil {
		t.Fatalf("failed to register current connection: %v", err)
	}
	if err := pm.registerDownloaderPeer(current); err != nil {
		t.Fatalf("failed to register current connection with the downloader: %v", err)
	}

	for name, remove := range map[string]func(*peer){
		"removeConn":     pm.removeConn,
		"unregisterConn": pm.unregisterConn,
	} {
		remove(stale)
		if pm.peers.Peer(current.ID()) != current {
			t.Fatalf("%s of a stale connection dropped the registered one", name)
		}
		if current.removed.Load() {
			t.Fatalf("%s of a stale connection claimed the registered one's removal", name)
		}
		if err := pm.downloader.RegisterPeer(current.ID(), current.Version(), current); err == nil {
			t.Fatalf("%s of a stale connection unregistered the current one from the downloader", name)
		}
	}

	pm.removeConn(current)
	if pm.peers.Peer(current.ID()) != nil {
		t.Fatal("registered connection survived its own removal")
	}
	// The downloader entry went with it, so the node ID can register again.
	if err := pm.downloader.RegisterPeer(current.ID(), current.Version(), current); err != nil {
		t.Fatalf("downloader kept the removed connection: %v", err)
	}
	pm.downloader.UnregisterPeer(current.ID())
}

// TestHandlerUnregisterPeerCleanup verifies that unregisterPeer removes the peer
// from every set and is idempotent.
func TestHandlerUnregisterPeerCleanup(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()

	tp, errc := newTestPeer("test-peer", int(ethproto.XDC165), pm, true)
	defer tp.peer.Close()
	defer tp.close()
	defer tp.app.Close()
	defer func() {
		select {
		case <-errc:
		default:
		}
	}()
	waitForPeerRegistration(t, pm, tp.ID())

	pm.unregisterPeer(tp.ID())
	if pm.peers.Peer(tp.ID()) != nil {
		t.Fatal("peer still registered after unregisterPeer")
	}
	if pm.peers.Len() != 0 {
		t.Fatalf("peer set size mismatch: got %d want 0", pm.peers.Len())
	}
	// Re-registering the same id succeeds only when the downloader kept no
	// stale entry for it. Retry until the deadline: waitForPeerRegistration
	// only waits for the peer set, so unregisterPeer can land between the
	// handler's peers.Register and its downloader registration, and
	// registerDownloaderPeer undoes that registration a moment later.
	deadline := time.After(2 * time.Second)
	for {
		err := pm.downloader.RegisterPeer(tp.ID(), tp.Version(), tp)
		if err == nil {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("stale downloader entry: %v", err)
		case <-time.After(5 * time.Millisecond):
		}
	}
	pm.downloader.UnregisterPeer(tp.ID())

	// A second call must be harmless: no panic, and the set stays empty.
	// Repeated cleanup itself is not observable here, because UnregisterPeer
	// and peers.Unregister are no-ops for an unregistered id.
	pm.unregisterPeer(tp.ID())
	if pm.peers.Len() != 0 {
		t.Fatalf("peer set size mismatch after second unregisterPeer: got %d want 0", pm.peers.Len())
	}
}

// TestHandlerUnregisterAfterRemoveIsNoop verifies that a late unregisterPeer
// after removePeer claimed the removal is harmless: it must not panic and must
// leave the peer set empty. Repeated cleanup itself is not observable here, for
// the same reason as in TestHandlerUnregisterPeerCleanup.
func TestHandlerUnregisterAfterRemoveIsNoop(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()

	tp, errc := newTestPeer("test-peer", int(ethproto.XDC165), pm, true)
	defer tp.peer.Close()
	defer tp.close()
	defer tp.app.Close()
	defer func() {
		select {
		case <-errc:
		default:
		}
	}()
	waitForPeerRegistration(t, pm, tp.ID())

	pm.removePeer(tp.ID())
	if pm.peers.Peer(tp.ID()) != nil {
		t.Fatal("peer still registered after removePeer")
	}
	pm.unregisterPeer(tp.ID())
	if pm.peers.Len() != 0 {
		t.Fatalf("peer set size mismatch after unregisterPeer: got %d want 0", pm.peers.Len())
	}
}

// TestHandlerDeferOnlyUnregisters verifies that the handler exit path cleans up
// the peer without disconnecting it. The p2p layer closes the connection when
// the handler returns, so an extra Disconnect would be redundant.
func TestHandlerDeferOnlyUnregisters(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()

	tp, errc := newTestPeerPipe("test-peer", int(ethproto.XDC165), pm, true)
	defer tp.close()
	waitForPeerRegistration(t, pm, tp.ID())

	// An unknown message code makes the wire handler return an error, so the
	// handler exits through its defer without anything closing the pipe first.
	if err := p2p.Send(tp.app, 0xffff, "invalid"); err != nil {
		t.Fatalf("send invalid message: %v", err)
	}
	select {
	case <-errc:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not exit")
	}

	// The defer must leave the pipe open. If it disconnected the peer, the
	// attached test pipe would be closed and ReadMsg would return immediately.
	readErr := make(chan error, 1)
	go func() {
		_, err := tp.app.ReadMsg()
		readErr <- err
	}()
	select {
	case err := <-readErr:
		if err == p2p.ErrPipeClosed {
			t.Fatal("handler exit disconnected the peer")
		}
		t.Fatalf("unexpected read error: %v", err)
	case <-time.After(200 * time.Millisecond):
		// Pipe still open, as expected.
	}
}

// TestHandlerRemovePeerDisconnects verifies that removePeer still disconnects
// the peer: the BFT broadcast paths need a failed peer gone from the set and
// the connection at once, unlike the handler exit path.
func TestHandlerRemovePeerDisconnects(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()

	tp, _ := newTestPeerPipe("test-peer", int(ethproto.XDC165), pm, true)
	defer tp.close()
	waitForPeerRegistration(t, pm, tp.ID())

	pm.removePeer(tp.ID())
	if pm.peers.Peer(tp.ID()) != nil {
		t.Fatal("peer still registered after removePeer")
	}
	// Disconnect closes the attached test pipe, so ReadMsg returns ErrPipeClosed.
	readErr := make(chan error, 1)
	go func() {
		_, err := tp.app.ReadMsg()
		readErr <- err
	}()
	select {
	case err := <-readErr:
		if err != p2p.ErrPipeClosed {
			t.Fatalf("unexpected read error: %v", err)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("removePeer did not disconnect the peer")
	}
}

// TestBroadcastVoteRemovesPeerWithFullQueue checks that BroadcastVote drops a
// peer whose vote queue is full: the peer leaves the peer set and is
// disconnected, since it is not reading as fast as consensus produces votes.
func TestBroadcastVoteRemovesPeerWithFullQueue(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.chain.Stop() // runs after pm.Stop
	defer pm.Stop()

	tp, _ := newTestPeerPipe("slow-peer", int(ethproto.XDC165), pm, true)
	defer tp.close()
	waitForPeerRegistration(t, pm, tp.ID())

	// Hand the writer one vote and receive it on the app side without reading
	// the payload. MsgPipe then keeps the writer blocked in WriteMsg, so it
	// cannot dequeue again and free a slot after the queue-full check below.
	if !tp.peer.AsyncSendVote(&types.Vote{
		ProposedBlockInfo: &types.BlockInfo{Hash: common.Hash{0x03}, Round: 1 << 21, Number: big.NewInt(1 << 21)},
		GapNumber:         1 << 21,
	}) {
		t.Fatal("initial vote was not queued")
	}
	writeBlocked := make(chan error, 1)
	go func() {
		for {
			msg, err := tp.app.ReadMsg()
			if err != nil {
				writeBlocked <- err
				return
			}
			if msg.Code == ethproto.VoteMsg {
				writeBlocked <- nil // leave the payload unread
				return
			}
			if err := msg.Discard(); err != nil {
				writeBlocked <- err
				return
			}
		}
	}()
	select {
	case err := <-writeBlocked:
		if err != nil {
			t.Fatalf("waiting for initial vote write: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("initial vote write did not start")
	}

	// The writer cannot drain another vote. Stop at the first rejection; the
	// bound keeps a broken queue cap from looping forever.
	full := false
	for i := range 1 << 16 {
		vote := &types.Vote{
			ProposedBlockInfo: &types.BlockInfo{Hash: common.Hash{0x01}, Round: types.Round(i), Number: big.NewInt(int64(i))},
			GapNumber:         uint64(i),
		}
		if !tp.peer.AsyncSendVote(vote) {
			full = true
			break
		}
	}
	if !full {
		t.Fatal("vote queue never filled")
	}
	if pm.peers.Peer(tp.ID()) != tp.peer {
		t.Fatal("filling the queue removed the peer before the broadcast")
	}

	// A vote the peer has not seen, so PeersWithoutVote selects it.
	pm.BroadcastVote(&types.Vote{
		ProposedBlockInfo: &types.BlockInfo{Hash: common.Hash{0x02}, Round: 1 << 20, Number: big.NewInt(1 << 20)},
		Signature:         types.Signature{0x02},
	})
	if pm.peers.Peer(tp.ID()) != nil {
		t.Fatal("peer with a full vote queue is still registered after BroadcastVote")
	}
	// Disconnect closes the attached test pipe, so ReadMsg returns ErrPipeClosed
	// once the message the blocked broadcast loop is writing has been drained.
	readErr := make(chan error, 1)
	go func() {
		for {
			msg, err := tp.app.ReadMsg()
			if err != nil {
				readErr <- err
				return
			}
			_ = msg.Discard()
		}
	}()
	select {
	case err := <-readErr:
		if err != p2p.ErrPipeClosed {
			t.Fatalf("unexpected read error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("BroadcastVote did not disconnect the peer with a full queue")
	}
}

// TestRegisterDownloaderPeerUndoesRacedRemoval reproduces the window in handle()
// between pm.peers.Register and the downloader registration, where a BFT
// broadcaster can remove the peer. Without the recheck in
// registerDownloaderPeer, the downloader would keep a stale entry that blocks
// a reconnect of the same node id.
func TestRegisterDownloaderPeerUndoesRacedRemoval(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()

	// Register the peer in pm.peers only — the state handle() is in mid-window.
	app, net := p2p.MsgPipe()
	defer app.Close()
	var id enode.ID
	rand.Read(id[:])
	p := &peer{
		Peer: ethproto.NewPeer(ethproto.XDC165, p2p.NewPeer(id, "race-peer", nil), net, pm.txpool.Get),
	}
	// NewPeer has already started the peer's broadcast goroutines; close the
	// term channel so they terminate when the test ends.
	defer p.Close()
	if err := pm.peers.Register(p); err != nil {
		t.Fatalf("failed to register test peer: %v", err)
	}
	if pm.peers.Len() != 1 {
		t.Fatalf("peer set size mismatch: got %d want 1", pm.peers.Len())
	}
	// A BFT broadcaster's failing send removes the peer inside the window.
	pm.removePeer(p.ID())
	if pm.peers.Peer(p.ID()) != nil {
		t.Fatal("peer still present after removePeer")
	}
	// The recheck must undo the registration and abort the handshake.
	if err := pm.registerDownloaderPeer(p); err != p2p.DiscUselessPeer {
		t.Fatalf("registerDownloaderPeer should abort with DiscUselessPeer a handshake whose removal was already claimed, got: %v", err)
	}
	// A reconnect of the same node id must not be blocked by a stale entry.
	if err := pm.downloader.RegisterPeer(p.ID(), p.Version(), p); err != nil {
		t.Fatalf("reconnect blocked by stale downloader entry: %v", err)
	}
	pm.downloader.UnregisterPeer(p.ID())
}

// newTestProposedBlockHandler builds an ethash handler, whose chain has no
// consensus engine, so newHandler wires the no-op callback.
func newTestProposedBlockHandler(t *testing.T, mode downloader.SyncMode) (*handler, ethdb.Database) {
	t.Helper()
	var (
		evmux  = new(event.TypeMux)
		pow    = ethash.NewFaker()
		db     = rawdb.NewMemoryDatabase()
		config = params.TestChainConfig.Clone()
		gspec  = &core.Genesis{Config: config}
	)
	gspec.MustCommit(db)
	blockchain, err := core.NewBlockChain(db, nil, gspec, pow, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create new blockchain: %v", err)
	}
	pm, err := newHandler(&handlerConfig{
		Database:    db,
		Chain:       blockchain,
		TxPool:      &testTxPool{pool: make(map[common.Hash]*types.Transaction)},
		Network:     ethconfig.Defaults.NetworkId,
		Sync:        mode,
		EventMux:    evmux,
		ChainConfig: config,
		Engine:      pow,
	})
	if err != nil {
		t.Fatalf("failed to start test handler: %v", err)
	}
	pm.Start(1000)
	return pm, db
}

// TestFetcherWiresNoopHandlerWithoutConsensus pins the non-XDPoS wiring: no
// consensus engine means an explicit no-op, silent in either sync mode.
func TestFetcherWiresNoopHandlerWithoutConsensus(t *testing.T) {
	logBuf := new(lockedBuffer)
	prevLog := log.Root()
	glog := log.NewGlogHandler(log.NewTerminalHandlerWithLevel(logBuf, log.LevelDebug, false))
	glog.Verbosity(log.LevelDebug)
	log.SetDefault(log.NewLogger(glog))
	defer log.SetDefault(prevLog)

	for _, mode := range []downloader.SyncMode{downloader.FastSync, downloader.FullSync} {
		pm, _ := newTestProposedBlockHandler(t, mode)
		defer pm.Stop()
		if pm.fetcherHandleProposedBlock == nil {
			t.Fatal("fetcher must be wired with a proposed-block handler")
		}
		if err := pm.fetcherHandleProposedBlock(pm.chain.CurrentBlock()); err != nil {
			t.Fatalf("no-op fetcher handler returned error: %v", err)
		}
		if strings.Contains(logBuf.String(), "skipped proposed block handler") {
			t.Fatalf("non-XDPoS manager must wire a no-op without gate logs, have %q", logBuf.String())
		}
		logBuf.Reset()
	}
}

// TestFetcherProposedBlockHandlerGates exercises the closure directly: fast
// sync skips, full sync passes an executed block through, unexecuted state is
// skipped with a Warn and counted independent of the flag, and a nil header
// fails the SkipNilHeader guard without panicking.
func TestFetcherProposedBlockHandlerGates(t *testing.T) {
	logBuf := new(lockedBuffer)
	prevLog := log.Root()
	glog := log.NewGlogHandler(log.NewTerminalHandlerWithLevel(logBuf, log.LevelDebug, false))
	glog.Verbosity(log.LevelDebug)
	log.SetDefault(log.NewLogger(glog))
	defer log.SetDefault(prevLog)

	pm, db := newTestProposedBlockHandler(t, downloader.FullSync)
	defer pm.Stop()
	called := false
	gated := newFetcherProposedBlockHandler(pm, func(*types.Header) error {
		called = true
		return nil
	})

	// During fast sync the closure must skip before reaching the handler.
	atomic.StoreUint32(&pm.snapSync, 1)
	if err := gated(pm.chain.CurrentBlock()); err != nil {
		t.Fatalf("gated handler returned error in fast sync: %v", err)
	}
	if called {
		t.Fatal("fast sync call must not reach the consensus handler")
	}
	if !strings.Contains(logBuf.String(), "skipped proposed block handler during fast sync") {
		t.Fatalf("fast sync skip not logged, have %q", logBuf.String())
	}
	logBuf.Reset()

	// With fast sync off, the same call reaches the handler.
	atomic.StoreUint32(&pm.snapSync, 0)
	if err := gated(pm.chain.CurrentBlock()); err != nil {
		t.Fatalf("gated handler returned error in full sync: %v", err)
	}
	if !called {
		t.Fatal("full sync call must reach the consensus handler")
	}
	if strings.Contains(logBuf.String(), "skipped proposed block handler") {
		t.Fatalf("executed genesis block must pass both gates, have %q", logBuf.String())
	}
	logBuf.Reset()

	// The flag alone is read too late: Synchronise can clear it between the
	// insert and this callback. Forge a block whose header and body are stored
	// (so GetBlock finds it) but whose root exists nowhere in the state database,
	// so the OpenTrie half is what fails — mutating the current header's root
	// would change its hash and fail at GetBlock instead.
	current := pm.chain.CurrentBlock()
	unexecuted := types.CopyHeader(current)
	unexecuted.Root = common.HexToHash("0xdeadbeef")
	unexecuted.Number = new(big.Int).Add(current.Number, big.NewInt(1))
	rawdb.WriteBlock(db, types.NewBlockWithHeader(unexecuted))
	called = false
	before := skippedProposedBlockState.Snapshot().Count()
	if err := gated(unexecuted); err != nil {
		t.Fatalf("gated handler returned error for unexecuted state: %v", err)
	}
	if called {
		t.Fatal("unexecuted-state call must not reach the consensus handler")
	}
	if !strings.Contains(logBuf.String(), "state not executed") {
		t.Fatalf("state guard skip not logged, have %q", logBuf.String())
	}
	if got := skippedProposedBlockState.Snapshot().Count(); got != before+1 {
		t.Fatalf("state guard skip not counted, before = %d, after = %d", before, got)
	}
	if strings.Contains(logBuf.String(), "skipped proposed block handler during fast sync") {
		t.Fatalf("state guard must be independent of the snapSync flag, have %q", logBuf.String())
	}
	logBuf.Reset()
	called = false

	// A nil header or nil number fails the SkipNilHeader guard instead of
	// panicking, without reaching the handler or moving the counter.
	skippedBefore := skippedProposedBlockState.Snapshot().Count()
	for _, nilCase := range []*types.Header{nil, {}} {
		if err := gated(nilCase); err != nil {
			t.Fatalf("gated handler returned error for nil header: %v", err)
		}
	}
	if called {
		t.Fatal("nil header must not reach the consensus handler")
	}
	if !strings.Contains(logBuf.String(), "nil header") {
		t.Fatalf("nil header skip not logged, have %q", logBuf.String())
	}
	if got := skippedProposedBlockState.Snapshot().Count(); got != skippedBefore {
		t.Fatalf("nil header must not move the state counter, before = %d, after = %d", skippedBefore, got)
	}
}

// TestProposedBlockStateReady pins the state predicate the fetcher gate and the
// sign hook share: a block this node cannot open the state for is neither voted
// for nor signed, so both callers must get the same answer.
func TestProposedBlockStateReady(t *testing.T) {
	pm, db := newTestProposedBlockHandler(t, downloader.FullSync)
	defer pm.Stop()

	if !pm.proposedBlockStateReady(pm.chain.CurrentBlock()) {
		t.Fatal("an executed head must be ready")
	}
	// Same forge as the gate test above: the block is stored with a body, so the
	// block half passes and only the state half can refuse it.
	current := pm.chain.CurrentBlock()
	unexecuted := types.CopyHeader(current)
	unexecuted.Root = common.HexToHash("0xdeadbeef")
	unexecuted.Number = new(big.Int).Add(current.Number, big.NewInt(1))
	rawdb.WriteBlock(db, types.NewBlockWithHeader(unexecuted))
	if pm.proposedBlockStateReady(unexecuted) {
		t.Fatal("a block whose state root does not open must not be ready")
	}
	// The sign hook passes block.Header(), but neither nil shape may panic.
	if pm.proposedBlockStateReady(nil) || pm.proposedBlockStateReady(&types.Header{}) {
		t.Fatal("a nil header or a header without a number must not be ready")
	}
}

// Direct calls with an incomplete vote must not crash the known-vote log line
func TestHandleVoteToleratesIncompleteVote(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()

	incomplete := &types.Vote{Signature: make([]byte, 65)}
	known := incomplete.Hash()
	pm.knownVotes.Add(known, struct{}{}) // take the only dereference: the log line

	for _, tc := range []struct {
		name string
		vote *types.Vote
		hash common.Hash
	}{
		{"nil vote", nil, common.Hash{}},
		{"missing proposed block info", incomplete, known},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pm.handleVote(from("peer"), tc.vote, tc.hash, 0, false)
		})
	}
}

func newIdentityPeer(t *testing.T, id enode.ID) *peer {
	t.Helper()
	wire := p2p.NewPeer(id, "identity-test", nil)
	return &peer{Peer: ethproto.NewPeer(uint(ethproto.XDC166), wire, nil, nil)}
}

func TestRemovePeerIfCurrentIgnoresReconnect(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()

	var id enode.ID
	rand.Read(id[:])

	oldPeer := newIdentityPeer(t, id)
	newPeer := newIdentityPeer(t, id)
	defer newPeer.Close()

	if err := pm.peers.Register(oldPeer); err != nil {
		t.Fatalf("failed to register old peer: %v", err)
	}
	if err := pm.peers.Unregister(oldPeer.ID()); err != nil {
		t.Fatalf("failed to unregister old peer: %v", err)
	}
	if err := pm.peers.Register(newPeer); err != nil {
		t.Fatalf("failed to register reconnect: %v", err)
	}
	expected := downloader.Peer(oldPeer)
	pm.removePeerIfCurrent(newPeer.ID(), func(p *peer) bool { return downloader.Peer(p) == expected })

	if got := pm.peers.Peer(newPeer.ID()); got != newPeer {
		t.Fatalf("old verdict removed the reconnected peer")
	}
}

func TestHandlerUnregisterDropsBlockFetcherAnnounces(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.chain.Stop()
	defer pm.Stop()

	var id enode.ID
	rand.Read(id[:])
	newConn := func(name string) *peer {
		app, net := p2p.MsgPipe()
		t.Cleanup(func() { app.Close() })
		p := &peer{
			Peer: ethproto.NewPeer(ethproto.XDC166, p2p.NewPeer(id, name, nil), net, pm.txpool.Get),
		}
		t.Cleanup(p.Close)
		return p
	}

	oldConn := newConn("old")
	if err := pm.peers.Register(oldConn); err != nil {
		t.Fatalf("failed to register old connection: %v", err)
	}

	var oldCalls atomic.Int32
	oldHeader := func(hash common.Hash, sink chan *ethproto.Response) (*ethproto.Request, error) {
		oldCalls.Add(1)
		return nil, nil
	}
	oldBody := func(hashes []common.Hash, sink chan *ethproto.Response) (*ethproto.Request, error) {
		oldCalls.Add(1)
		return nil, nil
	}

	// Queue an announcement from oldConn, then disconnect it before the fetch timer fires.
	h1 := common.HexToHash("0x1111")
	h2 := common.HexToHash("0x2222")
	if err := pm.blockFetcher.Notify(oldConn.ID(), h1, 1, time.Now(), oldHeader, oldBody); err != nil {
		t.Fatalf("Notify old: %v", err)
	}
	pm.removeConn(oldConn)

	// Reconnect under the same peer ID and announce h2 with a live requester.
	newConnPeer := newConn("new")
	if err := pm.peers.Register(newConnPeer); err != nil {
		t.Fatalf("failed to register reconnected peer: %v", err)
	}
	defer pm.removeConn(newConnPeer)

	liveCh := make(chan common.Hash, 2)
	liveHeader := func(hash common.Hash, sink chan *ethproto.Response) (*ethproto.Request, error) {
		liveCh <- hash
		return nil, nil
	}
	liveBody := func(hashes []common.Hash, sink chan *ethproto.Response) (*ethproto.Request, error) {
		return nil, nil
	}
	if err := pm.blockFetcher.Notify(newConnPeer.ID(), h2, 1, time.Now(), liveHeader, liveBody); err != nil {
		t.Fatalf("Notify new: %v", err)
	}

	select {
	case got := <-liveCh:
		if got != h2 {
			t.Fatalf("live requester fetched %v, want %v", got, h2)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for live connection header fetch")
	}
	if got := oldCalls.Load(); got != 0 {
		t.Fatalf("disconnected connection requester called %d times, want 0", got)
	}
}
