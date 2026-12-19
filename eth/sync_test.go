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
	"bytes"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/eth/downloader"
	"github.com/XinFinOrg/XDPoSChain/eth/ethconfig"
	ethproto "github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/p2p"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// lockedBuffer is a concurrency-safe log capture buffer. The handler
// under test starts background goroutines (syncer, sync status logger, tx
// broadcast loops) and, in some tests, peer handler goroutines that keep
// emitting trace/debug logs while the test reads and resets the captured output,
// so a plain bytes.Buffer would race under -race and could corrupt the output.
// All access (write/read/reset) is serialized through a mutex.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *lockedBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

// stalledDownloaderPeer is a downloader.Peer stub that answers the height probe
// and the common-ancestor search, then blocks all subsequent requests until
// released. It lets a test hold the downloader in a deterministic
// "synchronising with a discovered target" state without depending on a real
// sync still being in flight.
type stalledDownloaderPeer struct {
	id       string
	download *downloader.Downloader
	genesis  *types.Header

	releaseCh   chan struct{}
	releaseOnce sync.Once

	mu             sync.Mutex
	answeredNumber bool // Whether the ancestor-search header request was answered
}

func newStalledDownloaderPeer(dl *downloader.Downloader, id string, genesis *types.Header) *stalledDownloaderPeer {
	return &stalledDownloaderPeer{
		id:        id,
		download:  dl,
		genesis:   genesis,
		releaseCh: make(chan struct{}),
	}
}

// release unblocks all pending requests so the stalled sync can wind down.
func (p *stalledDownloaderPeer) release() {
	p.releaseOnce.Do(func() { close(p.releaseCh) })
}

// Head is unused by the downloader sync path (the head hash/TD are passed into
// Synchronise directly) but must exist to satisfy the downloader.Peer interface.
func (p *stalledDownloaderPeer) Head() (common.Hash, *big.Int) {
	return p.genesis.Hash(), big.NewInt(1)
}

// claimedHead is the header the stub advertises as the remote head, two blocks
// above the local genesis so the ancestor search converges on the genesis.
func (p *stalledDownloaderPeer) claimedHead() *types.Header {
	return &types.Header{
		ParentHash: p.genesis.Hash(),
		Number:     new(big.Int).SetUint64(2),
		Difficulty: big.NewInt(1),
	}
}

// RequestHeadersByHash answers the height probe with the claimed head header.
func (p *stalledDownloaderPeer) RequestHeadersByHash(h common.Hash, amount int, skip int, reverse bool, sink chan *ethproto.Response) (*ethproto.Request, error) {
	if err := p.download.DeliverHeaders(p.id, []*types.Header{p.claimedHead()}); err != nil {
		return nil, err
	}
	return nil, ethproto.ErrLegacyRequest
}

// RequestHeadersByNumber answers the ancestor search (the first call) with the
// genesis and the claimed head so the search converges, then blocks all
// subsequent bulk-download requests until released.
func (p *stalledDownloaderPeer) RequestHeadersByNumber(from uint64, amount int, skip int, reverse bool, sink chan *ethproto.Response) (*ethproto.Request, error) {
	p.mu.Lock()
	answer := !p.answeredNumber
	p.answeredNumber = true
	p.mu.Unlock()
	if !answer {
		<-p.releaseCh
		return nil, ethproto.ErrLegacyRequest
	}
	// Reply with the genesis at number 0 plus synthetic headers matching the
	// span request, so the downloader finds the genesis as the common ancestor.
	step := uint64(skip + 1)
	headers := make([]*types.Header, 0, amount)
	for i := 0; i < amount; i++ {
		n := from + uint64(i)*step
		switch {
		case n == 0:
			headers = append(headers, p.genesis)
		case n == 2:
			headers = append(headers, p.claimedHead())
		default:
			headers = append(headers, &types.Header{Number: new(big.Int).SetUint64(n)})
		}
	}
	if err := p.download.DeliverHeaders(p.id, headers); err != nil {
		return nil, err
	}
	return nil, ethproto.ErrLegacyRequest
}

// RequestBodies blocks until released (the sync is paused during body download).
func (p *stalledDownloaderPeer) RequestBodies([]common.Hash, chan *ethproto.Response) (*ethproto.Request, error) {
	<-p.releaseCh
	return nil, ethproto.ErrLegacyRequest
}

// RequestReceipts blocks until released.
func (p *stalledDownloaderPeer) RequestReceipts([]common.Hash, chan *ethproto.Response) (*ethproto.Request, error) {
	<-p.releaseCh
	return nil, ethproto.ErrLegacyRequest
}

// RequestNodeData blocks until released.
func (p *stalledDownloaderPeer) RequestNodeData([]common.Hash, chan *ethproto.Response) (*ethproto.Request, error) {
	<-p.releaseCh
	return nil, ethproto.ErrLegacyRequest
}

// Tests that fast sync is disabled after a successful sync cycle.
func TestFastSyncDisabling100(t *testing.T) { testFastSyncDisabling(t, ethproto.XDC100) }
func TestFastSyncDisabling164(t *testing.T) { testFastSyncDisabling(t, ethproto.XDC164) }
func TestFastSyncDisabling165(t *testing.T) { testFastSyncDisabling(t, ethproto.XDC165) }

// Tests that the periodic sync status logger emits a status line on every cycle,
// reporting the live network high-water mark from the peers' announced tips,
// regardless of whether the node is catching up or already in sync.
func TestSyncStatusLogger(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()

	// Capture the warn-level logs emitted by the sync status logger.
	logBuf := new(lockedBuffer)
	prevLog := log.Root()
	glog := log.NewGlogHandler(log.NewTerminalHandlerWithLevel(logBuf, log.LevelTrace, false))
	glog.Verbosity(log.LevelTrace)
	log.SetDefault(log.NewLogger(glog))
	defer log.SetDefault(prevLog)

	// Register a peer and give it a tip above our chain head.
	app, net := p2p.MsgPipe()
	defer app.Close()
	peer := &peer{Peer: ethproto.NewPeer(ethproto.XDC100, p2p.NewPeer(enode.ID{1}, "sync-status-peer", nil), net, pm.txpool.Get)}
	if err := pm.peers.Register(peer); err != nil {
		t.Fatalf("failed to register peer: %v", err)
	}
	defer pm.peers.Unregister(peer.ID())

	current := pm.chain.CurrentBlock().Number.Uint64()

	// A peer ahead of us must surface the gap...
	peer.SetTipNumber(current + 5)
	pm.reportSyncStatus()
	got := logBuf.String()
	if count := strings.Count(got, "Block synchronisation status"); count != 1 {
		t.Fatalf("expected exactly one sync status log, got %d, log: %q", count, got)
	}
	if !strings.Contains(got, fmt.Sprintf("highest=%d", current+5)) ||
		!strings.Contains(got, fmt.Sprintf("behind=%d", 5)) || !strings.Contains(got, "peers=1") {
		t.Fatalf("expected live high-water mark and gap, got %q", got)
	}
	// ...and once no peer advertises a higher tip, no gap is reported.
	logBuf.Reset()
	if err := pm.peers.Unregister(peer.ID()); err != nil {
		t.Fatalf("failed to unregister peer: %v", err)
	}
	pm.reportSyncStatus()
	got = logBuf.String()
	if !strings.Contains(got, "behind=0") {
		t.Fatalf("expected no gap when at the peer's head, got %q", got)
	}
}

// Tests that a real ethproto.NewBlockHashesMsg announcement updates the peer's tip, which
// the sync status heartbeat then surfaces as the network high-water mark.
func TestAnnouncementUpdatesPeerTip(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 8, nil, nil)
	defer pm.Stop()

	// Create a connected peer and deliver a real block-hash announcement for a
	// block the peer is known to have.
	tp, _ := newTestPeer("announce", int(ethproto.XDC165), pm, true)
	defer tp.close()

	block := pm.chain.GetBlockByNumber(5)
	if block == nil {
		t.Fatalf("block #5 not found")
	}
	if err := p2p.Send(tp.app, ethproto.NewBlockHashesMsg, ethproto.NewBlockHashesPacket{{Hash: block.Hash(), Number: block.NumberU64()}}); err != nil {
		t.Fatalf("failed to send block announcement: %v", err)
	}
	// Wait for the handler to record the announced tip.
	deadline := time.After(5 * time.Second)
	for tp.peer.TipNumber() != block.NumberU64() {
		select {
		case <-deadline:
			t.Fatalf("peer tip not updated by ethproto.NewBlockHashesMsg, have %d", tp.peer.TipNumber())
		case <-time.After(10 * time.Millisecond):
		}
	}
	// The heartbeat must reflect the announced tip.
	if highest := pm.peers.HighestTipNumber(); highest != block.NumberU64() {
		t.Fatalf("expected highest tip %d, got %d", block.NumberU64(), highest)
	}
}

// Tests that a far-future block announcement (which the fetcher would discard)
// does not inflate the peer's recorded tip.
func TestAnnouncementRejectsFarFutureTip(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 8, nil, nil)
	defer pm.Stop()

	tp, _ := newTestPeer("announce", int(ethproto.XDC165), pm, true)
	defer tp.close()

	// A plausible announcement within the fetcher's window is recorded as the
	// peer's tip.
	block := pm.chain.GetBlockByNumber(5)
	if err := p2p.Send(tp.app, ethproto.NewBlockHashesMsg, ethproto.NewBlockHashesPacket{{Hash: block.Hash(), Number: block.NumberU64()}}); err != nil {
		t.Fatalf("failed to send block announcement: %v", err)
	}
	deadline := time.After(5 * time.Second)
	for tp.peer.TipNumber() != block.NumberU64() {
		select {
		case <-deadline:
			t.Fatalf("peer tip not updated by plausible announcement, have %d", tp.peer.TipNumber())
		case <-time.After(10 * time.Millisecond):
		}
	}
	// A far-future announcement must be discarded and must not move the tip.
	if err := p2p.Send(tp.app, ethproto.NewBlockHashesMsg, ethproto.NewBlockHashesPacket{{Hash: common.Hash{0x01}, Number: ^uint64(0)}}); err != nil {
		t.Fatalf("failed to send far-future announcement: %v", err)
	}
	// Observe the tip for a while to ensure the rejected announcement left it
	// unchanged.
	deadline = time.After(500 * time.Millisecond)
	for {
		if got := tp.peer.TipNumber(); got != block.NumberU64() {
			t.Fatalf("far-future announcement moved the peer tip to %d, want %d", got, block.NumberU64())
		}
		select {
		case <-deadline:
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// Tests that the ethproto.NewBlockMsg handler records the peer's tip only for blocks
// within the fetcher's plausibility window, and ignores far-future blocks.
func TestNewBlockMsgUpdatesTip(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 8, nil, nil)
	defer pm.Stop()

	tp, _ := newTestPeer("propagate", int(ethproto.XDC165), pm, true)
	defer tp.close()

	// A plausible propagated block records its number as the peer's tip.
	plausible := pm.chain.GetBlockByNumber(5)
	if plausible == nil {
		t.Fatalf("block #5 not found")
	}
	if err := p2p.Send(tp.app, ethproto.NewBlockMsg, []any{plausible, big.NewInt(131136)}); err != nil {
		t.Fatalf("failed to send plausible ethproto.NewBlockMsg: %v", err)
	}
	deadline := time.After(5 * time.Second)
	for tp.peer.TipNumber() != plausible.NumberU64() {
		select {
		case <-deadline:
			t.Fatalf("peer tip not updated by plausible ethproto.NewBlockMsg, have %d", tp.peer.TipNumber())
		case <-time.After(10 * time.Millisecond):
		}
	}
	// A far-future block (structurally valid but outside the plausibility
	// window) must be ignored and must not move the tip.
	future := types.NewBlockWithHeader(&types.Header{
		Number:     new(big.Int).SetUint64(^uint64(0)),
		Difficulty: big.NewInt(1),
		UncleHash:  types.EmptyUncleHash,
		TxHash:     types.EmptyRootHash,
	}).WithBody(types.Body{})
	if err := p2p.Send(tp.app, ethproto.NewBlockMsg, []any{future, big.NewInt(131136)}); err != nil {
		t.Fatalf("failed to send far-future ethproto.NewBlockMsg: %v", err)
	}
	// Observe the tip for a while to ensure the rejected block left it
	// unchanged.
	deadline = time.After(500 * time.Millisecond)
	for {
		if got := tp.peer.TipNumber(); got != plausible.NumberU64() {
			t.Fatalf("far-future ethproto.NewBlockMsg moved the peer tip to %d, want %d", got, plausible.NumberU64())
		}
		select {
		case <-deadline:
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// Tests that the sync status heartbeat merges the downloader's discovered
// target with the live announced-tip high-water mark and computes the gap.
func TestComputeSyncStatus(t *testing.T) {
	tests := []struct {
		current, highest, announcedTip uint64
		wantHighest, wantBehind        uint64
	}{
		// An active bulk sync target is reported even without announced tips.
		{current: 0, highest: 100, announcedTip: 0, wantHighest: 100, wantBehind: 100},
		// The announced tip keeps the high-water mark live outside bulk syncs.
		{current: 100, highest: 0, announcedTip: 150, wantHighest: 150, wantBehind: 50},
		// The higher of the two sources wins.
		{current: 100, highest: 120, announcedTip: 130, wantHighest: 130, wantBehind: 30},
		// Fully in sync reports no gap.
		{current: 120, highest: 120, announcedTip: 100, wantHighest: 120, wantBehind: 0},
	}
	for i, tt := range tests {
		got := computeSyncStatus(tt.current, tt.highest, tt.announcedTip)
		if got.current != tt.current || got.highest != tt.wantHighest || got.behind != tt.wantBehind {
			t.Fatalf("case %d: got %+v, want current=%d highest=%d behind=%d", i, got, tt.current, tt.wantHighest, tt.wantBehind)
		}
	}
}

// Tests that the sync status heartbeat reports the downloader's discovered
// target while a bulk sync is actively running, instead of the announced-tip
// high-water mark (which peers may not populate during a bulk sync). The sync
// is paused deterministically at the downloader's bulk-download phase by a stub
// peer, so the test never relies on a real sync still being in flight.
func TestSyncStatusDuringSync(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()

	// Capture the warn-level logs emitted by the sync status logger.
	logBuf := new(lockedBuffer)
	prevLog := log.Root()
	glog := log.NewGlogHandler(log.NewTerminalHandlerWithLevel(logBuf, log.LevelTrace, false))
	glog.Verbosity(log.LevelTrace)
	log.SetDefault(log.NewLogger(glog))
	defer log.SetDefault(prevLog)

	// Register a protocol peer so synchronise() has a best peer to pick, and
	// advertise a head ahead of our own.
	app, net := p2p.MsgPipe()
	defer app.Close()
	peer := &peer{Peer: ethproto.NewPeer(ethproto.XDC100, p2p.NewPeer(enode.ID{1}, "sync-status-peer", nil), net, pm.txpool.Get)}
	if err := pm.peers.Register(peer); err != nil {
		t.Fatalf("failed to register peer: %v", err)
	}
	defer pm.peers.Unregister(peer.ID())

	current := pm.chain.CurrentBlock()
	localTD := pm.chain.GetTd(current.Hash(), current.Number.Uint64())
	peer.SetHead(current.Hash(), new(big.Int).Add(localTD, big.NewInt(100)))

	// Register a stub downloader peer under the same id. It answers the height
	// probe and the ancestor search, then blocks the bulk download, holding the
	// downloader in a deterministic synchronising state with a known target.
	stub := newStalledDownloaderPeer(pm.downloader, peer.ID(), pm.chain.Genesis().Header())
	if err := pm.downloader.RegisterPeer(peer.ID(), ethproto.XDC100, stub); err != nil {
		t.Fatalf("failed to register downloader peer: %v", err)
	}
	defer pm.downloader.UnregisterPeer(peer.ID())
	defer stub.release()

	// Kick off a sync in the background; the stub keeps it synchronising.
	go pm.synchronise(pm.peers.BestPeer())

	// Wait until the downloader is actively synchronising with a discovered
	// target (the stub answers the height probe and the ancestor search, so the
	// target is set while the bulk download is paused).
	deadline := time.After(30 * time.Second)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if pm.downloader.Synchronising() && pm.downloader.Progress().HighestBlock > 0 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("downloader never reached an active sync with a discovered target")
		case <-ticker.C:
		}
	}
	// The sync is now deterministically paused with a known target: the
	// heartbeat must report it rather than the (empty) announced-tip high-water
	// mark.
	target := pm.downloader.Progress().HighestBlock
	logBuf.Reset()
	pm.reportSyncStatus()
	got := logBuf.String()
	if !strings.Contains(got, fmt.Sprintf("highest=%d", target)) {
		t.Fatalf("expected heartbeat to report downloader target %d during an active sync, got %q", target, got)
	}
}

// Tests that fast sync gets disabled as soon as a real block is successfully
// imported into the blockchain.
func testFastSyncDisabling(t *testing.T, protocol int) {
	t.Parallel()

	// Create a pristine handler, check that fast sync is left enabled
	pmEmpty, _ := newTestHandlerMust(t, downloader.FastSync, 0, nil, nil)
	defer pmEmpty.Stop()
	if atomic.LoadUint32(&pmEmpty.snapSync) == 0 {
		t.Fatalf("snap sync disabled on pristine blockchain")
	}
	// Create a full handler, check that snap sync gets disabled
	pmFull, _ := newTestHandlerMust(t, downloader.FastSync, 1024, nil, nil)
	defer pmFull.Stop()
	if atomic.LoadUint32(&pmFull.snapSync) == 1 {
		t.Fatalf("snap sync not disabled on non-empty blockchain")
	}
	// Sync up the two peers
	io1, io2 := p2p.MsgPipe()

	go pmFull.handle(newTestRawPeer(uint(protocol), enode.ID{}, io2, pmFull.txpool.Get), testHandler(pmFull))
	go pmEmpty.handle(newTestRawPeer(uint(protocol), enode.ID{}, io1, pmEmpty.txpool.Get), testHandler(pmEmpty))

	deadline := time.After(15 * time.Second)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		if atomic.LoadUint32(&pmEmpty.snapSync) == 0 {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("snap sync not disabled after successful synchronisation")
		case <-ticker.C:
			pmEmpty.synchronise(pmEmpty.peers.BestPeer())
		}
	}
}

// Tests that a fast sync refused for lack of a pinned pivot switches the node to
// full sync instead of retrying the same refusal with every peer, and that any
// other failure leaves fast sync on.
func TestStopUntrustedFastSync(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FastSync, 0, nil, nil)
	defer pm.Stop()

	pm.stopUntrustedFastSync(fmt.Errorf("sync failed: %w", downloader.ErrFastSyncUntrustedEpochSwitch))
	if atomic.LoadUint32(&pm.snapSync) != 0 {
		t.Fatalf("fast sync still enabled after a refusal for an unpinned pivot")
	}

	other, _ := newTestHandlerMust(t, downloader.FastSync, 0, nil, nil)
	defer other.Stop()
	other.stopUntrustedFastSync(fmt.Errorf("sync failed: %w", core.ErrInsertionInterrupted))
	if atomic.LoadUint32(&other.snapSync) != 1 {
		t.Fatalf("an unrelated sync failure disabled fast sync")
	}
}

// Tests syncMode with a genesis header while the chain's snap head is ahead.
// The handler is a full sync of 8 blocks, so its executed head is block 8; the
// zero header stands in for the genesis head an interrupted fast sync keeps
// until the pivot commits. That pair selects fast sync. A recorded refusal
// stays on full sync, including when snapSync is set again afterwards. An
// unrelated failure still recovers.
func TestSyncModeAfterUntrustedFastSyncRefusal(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 8, nil, nil)
	defer pm.Stop()
	genesis := &types.Header{Number: new(big.Int)}

	if mode := pm.syncMode(genesis); mode != downloader.FastSync {
		t.Fatalf("snap-head recovery mode = %v, want fast sync", mode)
	}
	if atomic.LoadUint32(&pm.snapSync) != 1 {
		t.Fatalf("snap-head recovery left fast sync disabled")
	}

	pm.stopUntrustedFastSync(fmt.Errorf("sync failed: %w", downloader.ErrFastSyncUntrustedEpochSwitch))
	if mode := pm.syncMode(genesis); mode != downloader.FullSync {
		t.Fatalf("mode after an unpinned-pivot refusal = %v, want full sync", mode)
	}
	if atomic.LoadUint32(&pm.snapSync) != 0 {
		t.Fatalf("fast sync re-enabled after an unpinned-pivot refusal")
	}

	atomic.StoreUint32(&pm.snapSync, 1)
	if mode := pm.syncMode(genesis); mode != downloader.FullSync {
		t.Fatalf("mode after snapSync was set again = %v, want full sync", mode)
	}
	if atomic.LoadUint32(&pm.snapSync) != 0 {
		t.Fatalf("recorded refusal left snapSync set")
	}

	unrelated, _ := newTestHandlerMust(t, downloader.FullSync, 8, nil, nil)
	defer unrelated.Stop()
	unrelated.stopUntrustedFastSync(fmt.Errorf("sync failed: %w", core.ErrInsertionInterrupted))
	if mode := unrelated.syncMode(genesis); mode != downloader.FastSync {
		t.Fatalf("mode after an unrelated failure = %v, want fast sync", mode)
	}
}

// Tests that a finished sync cycle is charged to the peer that served it only when
// the downloader says the failure is the peer's to answer for: a cycle this node
// ended itself - here an interrupted import - leaves the peer's backoff alone,
// while a batch the peer cannot link to our chain is recorded against it.
func TestHandleSyncResult(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()

	const id = "sync-result-peer"

	// A local condition of the chain reaches the syncer wrapped, the shape the
	// downloader hands over: the peer must not be charged for it.
	backoff := newSyncBackoff()
	local := fmt.Errorf("local insert failure: %w", core.ErrInsertionInterrupted)
	pm.handleSyncResult(syncResult{peer: id, err: local}, backoff)
	if backoff.blocked(id, time.Now()) || backoff.peers[id] != nil {
		t.Fatalf("a local condition backed the peer off: %+v", backoff.peers[id])
	}
	// A failure the peer can be held to is recorded...
	pm.handleSyncResult(syncResult{peer: id, err: consensus.ErrUnknownAncestor}, backoff)
	if !backoff.blocked(id, time.Now()) {
		t.Fatalf("a peer failure did not back the peer off")
	}
	if s := backoff.peers[id]; s == nil || s.failures != 1 {
		t.Fatalf("peer failure record = %+v, want one failure", s)
	}
	// ...and a further local condition leaves that record where it is: the cycle is
	// no evidence either way about the peer, so the backoff neither charges it again
	// nor clears what it has already earned.
	pm.handleSyncResult(syncResult{peer: id, err: local}, backoff)
	if !backoff.blocked(id, time.Now()) {
		t.Fatalf("a local condition cleared the peer's backoff: %+v", backoff.peers[id])
	}
	if s := backoff.peers[id]; s == nil || s.failures != 1 {
		t.Fatalf("a local condition changed the peer's record: %+v", s)
	}
	// ...and a later successful cycle clears it.
	pm.handleSyncResult(syncResult{peer: id}, backoff)
	if backoff.blocked(id, time.Now()) || backoff.peers[id] != nil {
		t.Fatalf("a successful cycle did not clear the peer's backoff")
	}
}

// newSnapAheadHandler returns a handler for a chain whose executed head is the
// genesis while snapBlocks blocks are stored above it without state, as an
// interrupted fast sync leaves them. With xdpos set, the blockchain's config
// runs XDPoS, which is the config the downloader's refusal reads. The chain
// still makes and verifies blocks with ethash. The handler gets an XDPoS faker
// only for its BFT wiring.
func newSnapAheadHandler(t *testing.T, xdpos bool, snapBlocks int) *handler {
	t.Helper()
	config := params.TestChainConfig
	if xdpos {
		config = params.TestXDPoSMockChainConfig
	}
	var (
		db     = rawdb.NewMemoryDatabase()
		engine = ethash.NewFaker()
		gspec  = &core.Genesis{Config: config, Alloc: types.GenesisAlloc{testBank: {Balance: big.NewInt(1000000000)}}}
	)
	if xdpos {
		// An XDPoS genesis names its signers: vanity, one address, empty seal.
		gspec.ExtraData = append(append(make([]byte, 32), testBank.Bytes()...), make([]byte, 65)...)
	}
	genesis := gspec.MustCommit(db)
	blockchain, err := core.NewBlockChain(db, nil, gspec, engine, vm.Config{})
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	// The blocks are generated against a separate copy of the genesis state, so
	// none of their state reaches this node's database.
	genDb := rawdb.NewMemoryDatabase()
	gspec.MustCommit(genDb)
	blocks, receipts := core.GenerateChain(config, genesis, engine, genDb, snapBlocks, nil)
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}
	if _, err := blockchain.InsertHeaderChain(headers, 1); err != nil {
		t.Fatalf("InsertHeaderChain: %v", err)
	}
	if _, err := blockchain.InsertReceiptChain(blocks, receipts); err != nil {
		t.Fatalf("InsertReceiptChain: %v", err)
	}
	var handlerEngine consensus.Engine = engine
	if xdpos {
		faker := XDPoS.NewFaker(db, config)
		t.Cleanup(func() { faker.Close() })
		handlerEngine = faker
	}
	pm, err := newHandler(&handlerConfig{
		Database:    db,
		Chain:       blockchain,
		TxPool:      &testTxPool{pool: make(map[common.Hash]*types.Transaction)},
		Network:     ethconfig.Defaults.NetworkId,
		Sync:        downloader.FastSync,
		EventMux:    new(event.TypeMux),
		ChainConfig: config,
		Engine:      handlerEngine,
	})
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	pm.Start(1000)
	t.Cleanup(pm.Stop)
	if head := blockchain.CurrentBlock().Number.Uint64(); head != 0 {
		t.Fatalf("executed head = %d, want the genesis", head)
	}
	if snap := blockchain.CurrentSnapBlock().Number.Uint64(); snap != uint64(snapBlocks) {
		t.Fatalf("snap head = %d, want %d", snap, snapBlocks)
	}
	return pm
}

// TestSyncModeRefusesUnpinnedXDPoSBeforeSnapGates covers stale snap data left by an
// interrupted unpinned fast sync on XDPoS. The refusal and cleanup must happen
// when the mode is chosen. Otherwise a snap branch heavier than every peer
// makes synchronise skip the sync, and the downloader never refuses or rewinds.
// That holds whether fast sync was configured or would only be resumed from the
// snap head, as after a restart with full sync configured.
func TestSyncModeRefusesUnpinnedXDPoSBeforeSnapGates(t *testing.T) {
	for _, configured := range []bool{true, false} {
		t.Run(fmt.Sprintf("snapSync=%v", configured), func(t *testing.T) {
			pm := newSnapAheadHandler(t, true, 20)
			if !configured {
				atomic.StoreUint32(&pm.snapSync, 0)
			}
			if mode := pm.syncMode(pm.chain.CurrentBlock()); mode != downloader.FullSync {
				t.Fatalf("mode = %v, want full sync", mode)
			}
			if !pm.fastSyncRefused.Load() || atomic.LoadUint32(&pm.snapSync) != 0 {
				t.Fatalf("refusal not recorded: refused %v, snapSync %d", pm.fastSyncRefused.Load(), atomic.LoadUint32(&pm.snapSync))
			}
			if snap := pm.chain.CurrentSnapBlock().Number.Uint64(); snap != 0 {
				t.Fatalf("snap head = %d after the refusal, want the genesis", snap)
			}
			// With the snap data gone, a peer just above the genesis is heavier
			// than this node again, and synchronise reaches the downloader.
			if mode := pm.syncMode(pm.chain.CurrentBlock()); mode != downloader.FullSync {
				t.Fatalf("mode on the next cycle = %v, want full sync", mode)
			}
		})
	}
}

// TestSyncModeKeepsPinnedOrNonXDPoSFastSync checks that the early refusal leaves
// fast sync alone where it is allowed: on XDPoS with a pinned pivot hash, and on
// a chain without XDPoS. Both resume from the snap head as before.
func TestSyncModeKeepsPinnedOrNonXDPoSFastSync(t *testing.T) {
	pinned := newSnapAheadHandler(t, true, 20)
	pivot := pinned.chain.GetHeaderByNumber(10)
	pinned.downloader.SetPivotBlock(10, pivot.Hash(), pivot.Root)

	plain := newSnapAheadHandler(t, false, 20)

	for name, pm := range map[string]*handler{"pinned XDPoS": pinned, "no XDPoS": plain} {
		atomic.StoreUint32(&pm.snapSync, 0)
		if mode := pm.syncMode(pm.chain.CurrentBlock()); mode != downloader.FastSync {
			t.Fatalf("%s: mode = %v, want the snap-head fast sync", name, mode)
		}
		if pm.fastSyncRefused.Load() {
			t.Fatalf("%s: fast sync refused", name)
		}
		if snap := pm.chain.CurrentSnapBlock().Number.Uint64(); snap != 20 {
			t.Fatalf("%s: snap head = %d, want 20 kept", name, snap)
		}
	}
}
