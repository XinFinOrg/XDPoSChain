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

func TestIsV2EpochSwitchHeaderParity(t *testing.T) {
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
			h := &types.Header{
				Number: new(big.Int).SetUint64(tc.number),
				Extra:  encodeV2ExtraForTest(t, tc.round, tc.parentRound, tc.parentNumber),
			}
			got := IsV2EpochSwitchHeader(cfg, h)
			if got != tc.want {
				t.Fatalf("IsV2EpochSwitchHeader = %v, want %v", got, tc.want)
			}
			engineGot, _, err := engine.IsEpochSwitch(h)
			if err != nil {
				t.Fatalf("engine.IsEpochSwitch err = %v", err)
			}
			if got != engineGot {
				t.Fatalf("parity mismatch: IsV2EpochSwitchHeader=%v, engine.IsEpochSwitch=%v", got, engineGot)
			}
		})
	}
}

func TestIsV2EpochSwitchHeaderDefensiveGuards(t *testing.T) {
	t.Parallel()

	cfg := params.TestXDPoSMockChainConfig.XDPoS.Clone()
	validExtra := encodeV2ExtraForTest(t, 905, 899, 1791)
	validHeader := &types.Header{Number: big.NewInt(1792), Extra: validExtra}

	nilV2Cfg := cfg.Clone()
	nilV2Cfg.V2 = nil

	nilSwitchCfg := cfg.Clone()
	nilSwitchCfg.V2.SwitchBlock = nil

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
		header *types.Header
	}{
		{name: "nil config", cfg: nil, header: validHeader},
		{name: "zero epoch", cfg: zeroEpochCfg, header: validHeader},
		{name: "nil V2 config", cfg: nilV2Cfg, header: validHeader},
		{name: "nil SwitchBlock", cfg: nilSwitchCfg, header: validHeader},
		{name: "nil header", cfg: cfg, header: nil},
		{name: "nil header number", cfg: cfg, header: &types.Header{Extra: validExtra}},
		{name: "V1 header below SwitchBlock", cfg: cfg, header: &types.Header{Number: big.NewInt(899), Extra: validExtra}},
		{name: "SwitchBlock itself", cfg: cfg, header: &types.Header{Number: big.NewInt(900), Extra: validExtra}},
		{name: "empty extra", cfg: cfg, header: &types.Header{Number: big.NewInt(1792)}},
		{name: "V1 extra byte on V2 height", cfg: cfg, header: &types.Header{Number: big.NewInt(1792), Extra: []byte{1, 0xc0}}},
		{name: "malformed V2 RLP", cfg: cfg, header: &types.Header{Number: big.NewInt(1792), Extra: []byte{2, 0xff}}},
		{name: "nil QuorumCert", cfg: cfg, header: &types.Header{Number: big.NewInt(1792), Extra: nilQCExtra}},
		{name: "nil ProposedBlockInfo", cfg: cfg, header: &types.Header{Number: big.NewInt(1792), Extra: nilBlockInfoExtra}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if IsV2EpochSwitchHeader(tc.cfg, tc.header) {
				t.Fatalf("IsV2EpochSwitchHeader(%s) = true, want false", tc.name)
			}
		})
	}
}
