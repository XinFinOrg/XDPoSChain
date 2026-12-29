package engine_v2

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

func encodeV2ExtraForTest(t *testing.T, round, parentRound types.Round, parentNumber uint64) []byte {
	t.Helper()
	extra, err := (&types.ExtraFields_v2{
		Round: round,
		QuorumCert: &types.QuorumCert{
			ProposedBlockInfo: &types.BlockInfo{
				Number: new(big.Int).SetUint64(parentNumber),
				Round:  parentRound,
			},
		},
	}).EncodeToBytes()
	if err != nil {
		t.Fatalf("encode extra: %v", err)
	}
	return extra
}

func TestIsV2EpochSwitchExtraParity(t *testing.T) {
	t.Parallel()

	cfg := params.TestXDPoSMockChainConfig.XDPoS.Clone()
	// Epoch=900, SwitchBlock=900.
	engine := &XDPoS_v2{
		config:               cfg,
		round2epochBlockInfo: lru.NewCache[types.Round, *types.BlockInfo](int(utils.InMemoryRound2Epochs)),
	}

	cases := []struct {
		name         string
		number       uint64
		round        types.Round
		parentRound  types.Round
		parentNumber uint64
		want         bool
	}{
		{name: "first V2 block after SwitchBlock", number: 901, round: 1, parentRound: 0, parentNumber: 900, want: true},
		{name: "same epoch mid-epoch", number: 902, round: 2, parentRound: 1, parentNumber: 901, want: false},
		{name: "exact epoch boundary crossing", number: 1800, round: 900, parentRound: 899, parentNumber: 1799, want: true},
		{name: "exact epoch boundary already inside epoch", number: 1801, round: 901, parentRound: 900, parentNumber: 1800, want: false},
		{name: "round-shifted epoch switch after timeouts", number: 1792, round: 905, parentRound: 899, parentNumber: 1791, want: true},
		{name: "after round-shifted epoch switch", number: 1793, round: 906, parentRound: 905, parentNumber: 1792, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			extra := encodeV2ExtraForTest(t, tc.round, tc.parentRound, tc.parentNumber)
			h := &types.Header{
				Number: new(big.Int).SetUint64(tc.number),
				Extra:  extra,
			}
			got := IsV2EpochSwitchExtra(cfg, tc.number, extra)
			if got != tc.want {
				t.Fatalf("IsV2EpochSwitchExtra = %v, want %v", got, tc.want)
			}
			engineGot, epochNum, err := engine.IsEpochSwitch(h)
			if err != nil {
				t.Fatalf("engine.IsEpochSwitch err = %v", err)
			}
			if got != engineGot {
				t.Fatalf("parity mismatch: IsV2EpochSwitchExtra=%v, engine.IsEpochSwitch=%v", got, engineGot)
			}
			wantEpochNum := cfg.V2.SwitchEpoch + uint64(tc.round)/cfg.Epoch
			if epochNum != wantEpochNum {
				t.Fatalf("engine.IsEpochSwitch epochNum=%d, want %d", epochNum, wantEpochNum)
			}
			info, cached := engine.round2epochBlockInfo.Get(tc.round)
			wantCached := tc.want && tc.parentNumber != cfg.V2.SwitchBlock.Uint64()
			if cached != wantCached {
				t.Fatalf("round2epochBlockInfo cached=%v, want %v", cached, wantCached)
			}
			if wantCached && (info == nil || info.Number.Uint64() != tc.number || info.Round != tc.round) {
				t.Fatalf("round2epochBlockInfo entry=%+v, want number=%d round=%d", info, tc.number, tc.round)
			}
		})
	}
}

func TestIsV2EpochSwitchExtraDefensiveGuards(t *testing.T) {
	t.Parallel()

	cfg := params.TestXDPoSMockChainConfig.XDPoS.Clone()
	validExtra := encodeV2ExtraForTest(t, 905, 899, 1791)

	nilV2Cfg := cfg.Clone()
	nilV2Cfg.V2 = nil

	nilSwitchCfg := cfg.Clone()
	nilSwitchCfg.V2.SwitchBlock = nil

	hugeSwitchCfg := cfg.Clone()
	hugeSwitchCfg.V2.SwitchBlock = new(big.Int).Lsh(big.NewInt(1), 65)

	zeroEpochCfg := cfg.Clone()
	zeroEpochCfg.Epoch = 0

	nilQCExtra, err := (&types.ExtraFields_v2{Round: 905}).EncodeToBytes()
	if err != nil {
		t.Fatalf("encode nil QC extra: %v", err)
	}
	nilBlockInfoExtra, err := (&types.ExtraFields_v2{Round: 905, QuorumCert: &types.QuorumCert{}}).EncodeToBytes()
	if err != nil {
		t.Fatalf("encode nil BlockInfo extra: %v", err)
	}

	cases := []struct {
		name   string
		cfg    *params.XDPoSConfig
		number uint64
		extra  []byte
	}{
		{name: "nil config", cfg: nil, number: 1792, extra: validExtra},
		{name: "zero epoch", cfg: zeroEpochCfg, number: 1792, extra: validExtra},
		{name: "nil V2 config", cfg: nilV2Cfg, number: 1792, extra: validExtra},
		{name: "nil SwitchBlock", cfg: nilSwitchCfg, number: 1792, extra: validExtra},
		{name: "SwitchBlock above uint64", cfg: hugeSwitchCfg, number: 1792, extra: validExtra},
		{name: "V1 height below SwitchBlock", cfg: cfg, number: 899, extra: validExtra},
		{name: "SwitchBlock itself", cfg: cfg, number: 900, extra: validExtra},
		{name: "empty extra", cfg: cfg, number: 1792, extra: nil},
		{name: "V1 extra byte on V2 height", cfg: cfg, number: 1792, extra: []byte{1, 0xc0}},
		{name: "malformed V2 RLP", cfg: cfg, number: 1792, extra: []byte{2, 0xff}},
		{name: "nil QuorumCert", cfg: cfg, number: 1792, extra: nilQCExtra},
		{name: "nil ProposedBlockInfo", cfg: cfg, number: 1792, extra: nilBlockInfoExtra},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if IsV2EpochSwitchExtra(tc.cfg, tc.number, tc.extra) {
				t.Fatalf("IsV2EpochSwitchExtra(%s) = true, want false", tc.name)
			}
		})
	}

	t.Run("negative SwitchBlock activates V2 for all uint64 heights", func(t *testing.T) {
		negSwitchCfg := cfg.Clone()
		negSwitchCfg.V2.SwitchBlock = big.NewInt(-1)
		if !IsV2EpochSwitchExtra(negSwitchCfg, 1, validExtra) {
			t.Fatal("IsV2EpochSwitchExtra(negative SwitchBlock) = false, want true")
		}
	})

	t.Run("isV2EpochSwitch direct nil guards", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			cfg  *params.XDPoSConfig
			qc   *types.QuorumCert
		}{
			{name: "nil config", cfg: nil, qc: &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(900)}}},
			{name: "zero epoch", cfg: zeroEpochCfg, qc: &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(900)}}},
			{name: "nil V2", cfg: nilV2Cfg, qc: &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(900)}}},
			{name: "nil SwitchBlock", cfg: nilSwitchCfg, qc: &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(900)}}},
			{name: "nil QuorumCert", cfg: cfg, qc: nil},
			{name: "nil ProposedBlockInfo", cfg: cfg, qc: &types.QuorumCert{}},
			{name: "nil ProposedBlockInfo.Number", cfg: cfg, qc: &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{Round: 899}}},
		} {
			if isSwitch, parentIsSwitch := isV2EpochSwitch(tc.cfg, 905, tc.qc); isSwitch || parentIsSwitch {
				t.Fatalf("isV2EpochSwitch(%s) = (%v, %v), want (false, false)", tc.name, isSwitch, parentIsSwitch)
			}
		}
	})
}
