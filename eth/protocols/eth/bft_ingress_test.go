package eth

import (
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/p2p"
)

func TestInboundBudget(t *testing.T) {
	var b inboundBudget
	const rate, burst = 100, 4
	for i := 0; i < burst; i++ {
		if !b.spend(rate, burst) {
			t.Fatalf("fresh budget refused message %d of the burst", i)
		}
	}
	if b.spend(rate, burst) {
		t.Fatal("empty budget paid another message")
	}
	b.refill = b.refill.Add(-20 * time.Millisecond) // two tokens at 100/s
	if !b.spend(rate, burst) || !b.spend(rate, burst) {
		t.Fatal("refill did not pay for two messages")
	}
	if b.spend(rate, burst) {
		t.Fatal("budget paid beyond the refill")
	}
	b.refill = b.refill.Add(-time.Hour)
	for i := 0; i < burst; i++ {
		if !b.spend(rate, burst) {
			t.Fatalf("a long refill did not reach the burst at message %d", i)
		}
	}
	if b.spend(rate, burst) {
		t.Fatal("budget exceeded the burst after a long refill")
	}
}

func testVote(n int64) *types.Vote {
	return &types.Vote{
		ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(n), Round: types.Round(n)},
		Signature:         make([]byte, 65),
	}
}

func testSyncInfo(sigs int) *types.SyncInfo {
	signatures := make([]types.Signature, sigs)
	for i := range signatures {
		signatures[i] = make(types.Signature, 65)
	}
	return &types.SyncInfo{
		HighestQuorumCert: &types.QuorumCert{
			ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(1), Round: 1},
			Signatures:        signatures,
		},
		HighestTimeoutCert: &types.TimeoutCert{},
	}
}

// bftIngressPeer returns a peer whose backend reports each handled vote and
// syncInfo on the returned channels.
func bftIngressPeer(t *testing.T) (*testPeer, chan *types.Vote, chan *types.SyncInfo) {
	t.Helper()
	backend := newTestBackend(t, 1, nil)
	votes, syncInfos := make(chan *types.Vote, 16), make(chan *types.SyncInfo, 16)
	backend.handler = func(_ *Peer, packet Packet, _ uint32) error {
		switch p := packet.(type) {
		case *VotePacket:
			votes <- (*types.Vote)(p)
		case *SyncInfoPacket:
			syncInfos <- (*types.SyncInfo)(p)
		}
		return nil
	}
	return newTestPeer(t, "peer", XDC165, backend), votes, syncInfos
}

func expectHandled[T any](t *testing.T, peer *testPeer, ch chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case err := <-peer.errc:
		t.Fatalf("%s: peer dropped: %v", what, err)
	case <-time.After(2 * time.Second):
		t.Fatalf("%s: not handled within 2 seconds", what)
	}
	var zero T
	return zero
}

// TestBFTMsgRateBudget checks that a peer over its vote and timeout budget has
// its messages dropped before decoding, without being disconnected, and that
// syncInfos have a budget of their own.
func TestBFTMsgRateBudget(t *testing.T) {
	peer, votes, syncInfos := bftIngressPeer(t)
	base := bftInRateLimitedMeter.Snapshot().Count()

	go p2p.Send(peer.app, VoteMsg, testVote(1))
	expectHandled(t, peer, votes, "first vote")

	// Sink the bucket so refill cannot pay for the next vote however long the
	// test stalls. The message loop is idle until the next send.
	peer.Peer.bftBudget.tokens = -maxBFTMsgRate * 3600

	go func() {
		p2p.Send(peer.app, VoteMsg, testVote(2))
		// The loop handles messages in order: once this syncInfo is handled,
		// the vote before it has been dropped or handled.
		p2p.Send(peer.app, SyncInfoMsg, testSyncInfo(1))
	}()
	expectHandled(t, peer, syncInfos, "syncInfo after the over-budget vote")
	select {
	case v := <-votes:
		t.Fatalf("over-budget vote %v reached the backend", v.ProposedBlockInfo.Number)
	default:
	}
	if got := bftInRateLimitedMeter.Snapshot().Count() - base; got != 1 {
		t.Errorf("rate-limited meter = %d, want 1", got)
	}
}

// TestBFTMsgRateBurst checks the budget end to end: a burst of votes larger
// than maxBFTMsgBurst gets about maxBFTMsgBurst through.
func TestBFTMsgRateBurst(t *testing.T) {
	backend := newTestBackend(t, 1, nil)
	var handled atomic.Int64
	done := make(chan struct{})
	backend.handler = func(_ *Peer, packet Packet, _ uint32) error {
		switch packet.(type) {
		case *VotePacket:
			handled.Add(1)
		case *SyncInfoPacket:
			close(done)
		}
		return nil
	}
	peer := newTestPeer(t, "peer", XDC165, backend)

	const sent = 4 * maxBFTMsgBurst
	start := time.Now()
	go func() {
		for i := 0; i < sent; i++ {
			p2p.Send(peer.app, VoteMsg, testVote(int64(i+1)))
		}
		p2p.Send(peer.app, SyncInfoMsg, testSyncInfo(1))
	}()
	select {
	case <-done:
	case err := <-peer.errc:
		t.Fatalf("peer dropped: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("burst not handled within 10 seconds")
	}
	// The bucket refills while the votes are sent, so allow for that.
	refill := int64(time.Since(start).Seconds()*maxBFTMsgRate) + 1
	got := handled.Load()
	if got < maxBFTMsgBurst || got > maxBFTMsgBurst+refill {
		t.Fatalf("handled %d of %d votes, want %d plus at most %d refilled", got, sent, maxBFTMsgBurst, refill)
	}
}

// TestBFTMsgFrameLimit checks that an oversized vote or syncInfo is dropped
// before decoding, without a disconnect, and the next message still handled.
func TestBFTMsgFrameLimit(t *testing.T) {
	peer, votes, syncInfos := bftIngressPeer(t)
	base := bftInOversizedMeter.Snapshot().Count()

	oversized := testVote(1)
	oversized.Signature = make([]byte, maxBFTMsgFrameSize)
	// 4,000 signatures of 65 bytes are over the syncInfo frame limit.
	bigSyncInfo := testSyncInfo(0)
	for i := 0; i < 4000; i++ {
		bigSyncInfo.HighestQuorumCert.Signatures = append(bigSyncInfo.HighestQuorumCert.Signatures, make(types.Signature, 65))
	}
	go func() {
		p2p.Send(peer.app, VoteMsg, oversized)
		p2p.Send(peer.app, SyncInfoMsg, bigSyncInfo)
		p2p.Send(peer.app, VoteMsg, testVote(2))
		p2p.Send(peer.app, SyncInfoMsg, testSyncInfo(1))
	}()
	if v := expectHandled(t, peer, votes, "vote after the oversized one"); v.ProposedBlockInfo.Number.Int64() != 2 {
		t.Fatalf("handled vote %v, want the in-limit vote 2", v.ProposedBlockInfo.Number)
	}
	if s := expectHandled(t, peer, syncInfos, "syncInfo after the oversized one"); len(s.HighestQuorumCert.Signatures) != 1 {
		t.Fatalf("handled a syncInfo with %d signatures, want the in-limit one", len(s.HighestQuorumCert.Signatures))
	}
	if got := bftInOversizedMeter.Snapshot().Count() - base; got != 2 {
		t.Errorf("oversized meter = %d, want 2", got)
	}
}

// TestSyncInfoMalformedSignature checks that a syncInfo carrying a
// certificate signature that is not 65 bytes, such as a frame of empty
// signatures that decodes to far more memory than its wire size, is dropped
// before the backend, without a disconnect, and the next syncInfo handled.
func TestSyncInfoMalformedSignature(t *testing.T) {
	peer, _, syncInfos := bftIngressPeer(t)
	base := bftInMalformedMeter.Snapshot().Count()

	empties := testSyncInfo(0)
	empties.HighestQuorumCert.Signatures = make([]types.Signature, 1000) // one byte each on the wire
	shortTC := testSyncInfo(1)
	shortTC.HighestTimeoutCert.Signatures = []types.Signature{make(types.Signature, 64)}
	go func() {
		p2p.Send(peer.app, SyncInfoMsg, empties)
		p2p.Send(peer.app, SyncInfoMsg, shortTC)
		p2p.Send(peer.app, SyncInfoMsg, testSyncInfo(2))
	}()
	if s := expectHandled(t, peer, syncInfos, "syncInfo after the malformed ones"); len(s.HighestQuorumCert.Signatures) != 2 {
		t.Fatalf("handled a syncInfo with %d QC signatures, want the well-formed one", len(s.HighestQuorumCert.Signatures))
	}
	if got := bftInMalformedMeter.Snapshot().Count() - base; got != 2 {
		t.Errorf("malformed meter = %d, want 2", got)
	}
}
