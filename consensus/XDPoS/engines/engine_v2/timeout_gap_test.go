package engine_v2

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

// headReader supplies the head MockChainReader lacks and counts header reads,
// so a test can tell whether the gate ran before getSnapshot.
type headReader struct {
	*MockChainReader
	head        *types.Header
	headerReads int
}

func (r *headReader) CurrentHeader() *types.Header { return r.head }

func (r *headReader) GetHeaderByNumber(number uint64) *types.Header {
	r.headerReads++
	return r.MockChainReader.GetHeaderByNumber(number)
}

// TestVerifyTCRejectsGapNumberBeforeSnapshot pins the DB-free gate: a non-gap
// height or a gap above the head is rejected before getSnapshot reads a header.
func TestVerifyTCRejectsGapNumberBeforeSnapshot(t *testing.T) {
	for _, test := range []struct {
		name string
		head int64
		gap  uint64
	}{
		{name: "not a gap block", head: 100000, gap: 451},
		{name: "gap block above the head", head: 1400, gap: 2250},
	} {
		t.Run(test.name, func(t *testing.T) {
			chain := &headReader{MockChainReader: NewMockChainReader(), head: &types.Header{Number: big.NewInt(test.head)}}
			engine := &XDPoS_v2{config: &params.XDPoSConfig{Epoch: 900, Gap: 450}}
			tc := &types.TimeoutCert{Round: 1, Signatures: []types.Signature{{1}}, GapNumber: test.gap}

			err := engine.verifyTC(chain, tc)

			assert.True(t, errors.Is(err, errGapNumberOutOfWindow))
			assert.Zero(t, chain.headerReads, "the gate must run before getSnapshot reads a header")
		})
	}
}

func TestTCGapNumberInWindow(t *testing.T) {
	engine := &XDPoS_v2{config: &params.XDPoSConfig{Epoch: 900, Gap: 450}}
	noSchedule := &XDPoS_v2{config: &params.XDPoSConfig{Epoch: 900, Gap: 0}}
	// Consecutive gap blocks of the 900 schedule. At head 100000, 96750 is
	// 3250 behind, outside the 2700 window; heads 102150 and 102151 put 99450
	// at and just past the behind boundary, and head 99450 is the distance-0 case.
	bigHead := &headReader{MockChainReader: NewMockChainReader(), head: &types.Header{Number: big.NewInt(100000)}}
	smallHead := &headReader{MockChainReader: NewMockChainReader(), head: &types.Header{Number: big.NewInt(100)}}
	headAtGap := &headReader{MockChainReader: NewMockChainReader(), head: &types.Header{Number: big.NewInt(99450)}}
	headOneAboveGap := &headReader{MockChainReader: NewMockChainReader(), head: &types.Header{Number: big.NewInt(99449)}}
	headAtBehindBoundary := &headReader{MockChainReader: NewMockChainReader(), head: &types.Header{Number: big.NewInt(102150)}}
	headPastBehindBoundary := &headReader{MockChainReader: NewMockChainReader(), head: &types.Header{Number: big.NewInt(102151)}}
	noHead := NewMockChainReader()

	for _, test := range []struct {
		name   string
		engine *XDPoS_v2
		chain  consensus.ChainReader
		gap    uint64
		want   bool
	}{
		{name: "chain start fallback below the window", engine: engine, chain: smallHead, gap: 0, want: true},
		{name: "chain start fallback outside the window", engine: engine, chain: bigHead, gap: 0},
		{name: "gap block near the head", engine: engine, chain: bigHead, gap: 99450, want: true},
		{name: "gap block one epoch earlier", engine: engine, chain: bigHead, gap: 98550, want: true},
		{name: "gap block outside the window", engine: engine, chain: bigHead, gap: 96750},
		{name: "gap block at the head", engine: engine, chain: headAtGap, gap: 99450, want: true},
		{name: "gap block one block above the head", engine: engine, chain: headOneAboveGap, gap: 99450},
		{name: "gap block above the head inside the window", engine: engine, chain: smallHead, gap: 450},
		{name: "gap block above the head outside the window", engine: engine, chain: smallHead, gap: 4050},
		{name: "gap block at the behind window boundary", engine: engine, chain: headAtBehindBoundary, gap: 99450, want: true},
		{name: "gap block just outside the behind boundary", engine: engine, chain: headPastBehindBoundary, gap: 99450},
		{name: "non gap height inside the window", engine: engine, chain: bigHead, gap: 99451},
		{name: "reader without a head falls back to the schedule", engine: engine, chain: noHead, gap: 450, want: true},
		{name: "reader without a head still rejects a non gap height", engine: engine, chain: noHead, gap: 451},
		{name: "schedule without a gap block admits everything", engine: noSchedule, chain: bigHead, gap: 12345, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, test.engine.gapNumberInWindow(test.chain, test.gap))
		})
	}
}

// TestIsLocalTCFailure pins the classification the certificate drop depends on,
// including the %s case: a textual wrapper would cost the QC in the same message.
func TestIsLocalTCFailure(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "wrapped missing gap header", err: fmt.Errorf("verifyTC: %w", consensus.ErrMissingCanonicalGapHeader), want: true},
		{name: "wrapped gap snapshot unavailable", err: fmt.Errorf("verifyTC: %w", consensus.ErrGapSnapshotUnavailable), want: true},
		{name: "sentinel formatted with %s", err: fmt.Errorf("verifyTC: %s", consensus.ErrGapSnapshotUnavailable)},
		{name: "signature threshold", err: utils.ErrInvalidTCSignatures},
		{name: "signature mismatch", err: errors.New("fail to verify TC due to signature mis-match")},
		{name: "nil"},
	} {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, isLocalTCFailure(test.err))
		})
	}
}

// TestVerifyTCRejectsFarPastRoundBeforeEpochWalk checks that a TC whose round
// is far behind the node's current round is rejected before getSnapshot or
// getTCEpochInfo touches the chain.
func TestVerifyTCRejectsFarPastRoundBeforeEpochWalk(t *testing.T) {
	cfg := params.TestXDPoSMockChainConfig.Clone()
	// Epoch=900, Gap=450, SwitchBlock=900. Put head at 10805 (round 9905, 12 epochs in).
	headExtra, err := (&types.ExtraFields_v2{
		Round: 9905,
		QuorumCert: &types.QuorumCert{
			ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(10804), Round: 9904},
			GapNumber:         10350,
		},
	}).EncodeToBytes()
	assert.NoError(t, err)
	head := &types.Header{Number: big.NewInt(10805), Extra: headExtra}
	chain := &headReader{MockChainReader: NewMockChainReader(), head: head}

	db := rawdb.NewMemoryDatabase()
	engine := &XDPoS_v2{
		config:        cfg.XDPoS,
		db:            db,
		snapshots:     lru.NewCache[common.Hash, *SnapshotV2](utils.InMemorySnapshots),
		epochSwitches: lru.NewCache[common.Hash, *types.EpochSwitchInfo](int(utils.InMemoryEpochs)),
	}
	engine.relayRound.Store(9905)

	k, err := crypto.GenerateKey()
	assert.NoError(t, err)
	sig := signMsg(t, k, types.TimeoutSigHash(&types.TimeoutForSign{Round: 1, GapNumber: 10350}))
	tc := &types.TimeoutCert{Round: 1, GapNumber: 10350, Signatures: []types.Signature{sig}}

	err = engine.verifyTC(chain, tc)
	assert.ErrorIs(t, err, errTCRoundOutOfWindow)
	assert.Zero(t, chain.headerReads, "far-past TC round must be rejected before getSnapshot/getTCEpochInfo reads headers")
}

func TestTCRoundInWindow(t *testing.T) {
	cfg := params.TestXDPoSMockChainConfig.XDPoS.Clone() // Epoch=900, window=2700
	headExtra, err := (&types.ExtraFields_v2{
		Round: 9905,
		QuorumCert: &types.QuorumCert{
			ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(10804), Round: 9904},
		},
	}).EncodeToBytes()
	assert.NoError(t, err)
	headAt9905 := &headReader{MockChainReader: NewMockChainReader(), head: &types.Header{Number: big.NewInt(10805), Extra: headExtra}}
	noHead := NewMockChainReader()

	engineWithRelay := func(relay uint64) *XDPoS_v2 {
		e := &XDPoS_v2{config: cfg}
		e.relayRound.Store(relay)
		return e
	}

	for _, test := range []struct {
		name   string
		engine *XDPoS_v2
		chain  consensus.ChainReader
		round  types.Round
		want   bool
	}{
		{name: "at behind boundary via relayRound", engine: engineWithRelay(9905), chain: noHead, round: 7205, want: true},
		{name: "one round past behind boundary", engine: engineWithRelay(9905), chain: noHead, round: 7204, want: false},
		{name: "far past round 1", engine: engineWithRelay(9905), chain: noHead, round: 1, want: false},
		{name: "previous epoch within window", engine: engineWithRelay(9905), chain: noHead, round: 8999, want: true},
		{name: "current round", engine: engineWithRelay(9905), chain: noHead, round: 9905, want: true},
		{name: "future round during stall", engine: engineWithRelay(9905), chain: noHead, round: 10050, want: true},
		{name: "uses head round when relayRound lags", engine: engineWithRelay(0), chain: headAt9905, round: 1, want: false},
		{name: "uses head round boundary", engine: engineWithRelay(0), chain: headAt9905, round: 7205, want: true},
		{name: "uses relayRound when relayRound leads headRound", engine: engineWithRelay(12000), chain: headAt9905, round: 9299, want: false},
		{name: "uses relayRound boundary over headRound", engine: engineWithRelay(12000), chain: headAt9905, round: 9300, want: true},
		{name: "early chain within 3 epochs", engine: engineWithRelay(2700), chain: noHead, round: 1, want: true},
		{name: "zero epoch admits all", engine: &XDPoS_v2{config: &params.XDPoSConfig{Epoch: 0}}, chain: noHead, round: 1, want: true},
		{name: "overflowing epoch*3 admits all", engine: func() *XDPoS_v2 {
			e := &XDPoS_v2{config: &params.XDPoSConfig{Epoch: math.MaxUint64/3 + 1}}
			e.relayRound.Store(9905)
			return e
		}(), chain: noHead, round: 1, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, test.engine.tcRoundInWindow(test.chain, test.round))
		})
	}
}

func TestIsTCOutOfWindow(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "gap out of window", err: errGapNumberOutOfWindow, want: true},
		{name: "wrapped gap out of window", err: fmt.Errorf("verifyTC: %w", errGapNumberOutOfWindow), want: true},
		{name: "round out of window", err: errTCRoundOutOfWindow, want: true},
		{name: "wrapped round out of window", err: fmt.Errorf("verifyTC: %w", errTCRoundOutOfWindow), want: true},
		{name: "signature threshold", err: utils.ErrInvalidTCSignatures},
		{name: "nil"},
	} {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, isTCOutOfWindow(test.err))
		})
	}
}

type syncInfoRoundWindowChain struct {
	config      *params.ChainConfig
	byHash      map[common.Hash]*types.Header
	head        *types.Header
	numberReads int
}

func (c *syncInfoRoundWindowChain) Config() *params.ChainConfig  { return c.config }
func (c *syncInfoRoundWindowChain) CurrentHeader() *types.Header { return c.head }
func (c *syncInfoRoundWindowChain) GetHeader(hash common.Hash, number uint64) *types.Header {
	if h := c.byHash[hash]; h != nil && h.Number.Uint64() == number {
		return h
	}
	return nil
}
func (c *syncInfoRoundWindowChain) GetHeaderByNumber(uint64) *types.Header {
	c.numberReads++
	return nil
}
func (c *syncInfoRoundWindowChain) GetHeaderByHash(hash common.Hash) *types.Header {
	return c.byHash[hash]
}
func (c *syncInfoRoundWindowChain) GetBlock(common.Hash, uint64) *types.Block { return nil }

// TestVerifySyncInfoDropsFarPastTCRoundWithoutEpochWalk checks that a relayed
// SyncInfo with a valid recent QC and a far-past TC round never triggers
// getTCEpochInfo / GetBlockByEpochNumber: stale-QC messages are dropped, while
// fresh-QC messages drop only the ancient TC and keep the QC.
func TestVerifySyncInfoDropsFarPastTCRoundWithoutEpochWalk(t *testing.T) {
	cfg := params.TestXDPoSMockChainConfig.Clone()
	db := rawdb.NewMemoryDatabase()
	x, err := New(cfg, db, make(chan int), make(chan types.Round, 1))
	assert.NoError(t, err)
	t.Cleanup(func() { _ = x.Close() })
	x.isInitilised = true

	privs := make([]common.Address, 3)
	k0, err := crypto.GenerateKey()
	assert.NoError(t, err)
	k1, err := crypto.GenerateKey()
	assert.NoError(t, err)
	k2, err := crypto.GenerateKey()
	assert.NoError(t, err)
	privs[0], privs[1], privs[2] = addrOf(k0), addrOf(k1), addrOf(k2)

	// Epoch 12 switch block at 10800 (round 9900), head at 10805 (round 9905), gap 10350.
	gpExtra, err := (&types.ExtraFields_v2{
		Round: 9903,
		QuorumCert: &types.QuorumCert{
			ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(10802), Round: 9902},
			GapNumber:         10350,
		},
	}).EncodeToBytes()
	assert.NoError(t, err)
	grandparent := &types.Header{Number: big.NewInt(10803), Extra: gpExtra}

	parentExtra, err := (&types.ExtraFields_v2{
		Round: 9904,
		QuorumCert: &types.QuorumCert{
			ProposedBlockInfo: &types.BlockInfo{Hash: grandparent.Hash(), Number: big.NewInt(10803), Round: 9903},
			GapNumber:         10350,
		},
	}).EncodeToBytes()
	assert.NoError(t, err)
	parent := &types.Header{Number: big.NewInt(10804), ParentHash: grandparent.Hash(), Extra: parentExtra}

	headExtra, err := (&types.ExtraFields_v2{
		Round: 9905,
		QuorumCert: &types.QuorumCert{
			ProposedBlockInfo: &types.BlockInfo{Hash: parent.Hash(), Number: big.NewInt(10804), Round: 9904},
			GapNumber:         10350,
		},
	}).EncodeToBytes()
	assert.NoError(t, err)
	head := &types.Header{Number: big.NewInt(10805), ParentHash: parent.Hash(), Extra: headExtra}
	x.epochSwitches.Add(head.Hash(), &types.EpochSwitchInfo{
		Masternodes:    privs,
		MasternodesLen: len(privs),
		EpochSwitchBlockInfo: &types.BlockInfo{
			Hash:   common.HexToHash("0x10800"),
			Number: big.NewInt(10800),
			Round:  9900,
		},
	})
	x.relayRound.Store(9905)

	chain := &syncInfoRoundWindowChain{
		config: cfg,
		byHash: map[common.Hash]*types.Header{
			grandparent.Hash(): grandparent,
			parent.Hash():      parent,
			head.Hash():        head,
		},
		head: head,
	}

	proposed := &types.BlockInfo{Hash: head.Hash(), Number: new(big.Int).Set(head.Number), Round: 9905}
	voteHash := types.VoteSigHash(&types.VoteForSign{ProposedBlockInfo: proposed, GapNumber: 10350})
	qc := &types.QuorumCert{
		ProposedBlockInfo: proposed,
		Signatures:        []types.Signature{signMsg(t, k0, voteHash), signMsg(t, k1, voteHash), signMsg(t, k2, voteHash)},
		GapNumber:         10350,
	}
	tcSig := signMsg(t, k0, types.TimeoutSigHash(&types.TimeoutForSign{Round: 1, GapNumber: 10350}))

	// Case 1: QC is already known (highestQC round == 9905), peer sends ancient TC round 1.
	x.SetPropertiesFaker(qc, &types.TimeoutCert{})
	staleQCSyncInfo := &types.SyncInfo{
		HighestQuorumCert:  qc,
		HighestTimeoutCert: &types.TimeoutCert{Round: 1, GapNumber: 10350, Signatures: []types.Signature{tcSig}},
	}
	verified, err := x.VerifySyncInfoMessage(chain, staleQCSyncInfo)
	assert.NoError(t, err)
	assert.False(t, verified, "stale QC + out-of-window TC must not qualify for relay")
	assert.Zero(t, staleQCSyncInfo.HighestTimeoutCert.Round)
	assert.Zero(t, chain.numberReads, "must not call GetBlockByEpochNumber/GetHeaderByNumber")

	// Case 2: QC is fresh (highestQC round == 9904 < 9905), peer sends ancient TC round 1.
	x.SetPropertiesFaker(&types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{Round: 9904, Number: big.NewInt(10804)}}, &types.TimeoutCert{})
	freshQCSyncInfo := &types.SyncInfo{
		HighestQuorumCert:  qc,
		HighestTimeoutCert: &types.TimeoutCert{Round: 1, GapNumber: 10350, Signatures: []types.Signature{tcSig}},
	}
	verified, err = x.VerifySyncInfoMessage(chain, freshQCSyncInfo)
	assert.NoError(t, err)
	assert.True(t, verified, "fresh QC must still qualify after dropping out-of-window TC")
	assert.Equal(t, types.Round(0), freshQCSyncInfo.HighestTimeoutCert.Round)
	assert.Empty(t, freshQCSyncInfo.HighestTimeoutCert.Signatures)
	assert.Zero(t, chain.numberReads, "must not call GetBlockByEpochNumber/GetHeaderByNumber")

	// Case 3: SyncInfoHandler called directly with an unstripped out-of-window TC round
	// still processes the QC and skips adopting the ancient TC without walking epochs.
	x.SetPropertiesFaker(&types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{Round: 9904, Number: big.NewInt(10804)}}, &types.TimeoutCert{})
	unstripped := &types.SyncInfo{
		HighestQuorumCert:  qc,
		HighestTimeoutCert: &types.TimeoutCert{Round: 1, GapNumber: 10350, Signatures: []types.Signature{tcSig}},
	}
	err = x.SyncInfoHandler(chain, unstripped)
	assert.NoError(t, err)
	_, _, gotQC, gotTC, _, _ := x.GetPropertiesFaker()
	assert.Equal(t, types.Round(9905), gotQC.ProposedBlockInfo.Round, "QC must still be processed")
	assert.Zero(t, gotTC.Round, "out-of-window TC must not be adopted")
	assert.Zero(t, chain.numberReads, "SyncInfoHandler must not call GetBlockByEpochNumber/GetHeaderByNumber")
}
