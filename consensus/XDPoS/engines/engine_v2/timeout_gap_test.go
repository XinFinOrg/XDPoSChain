package engine_v2

import (
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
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
			assert.Equal(t, test.want, test.engine.tcGapNumberInWindow(test.chain, test.gap))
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
