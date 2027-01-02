package params

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/params/forks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTIPRandomizeDisableActivation(t *testing.T) {
	cfg := XDCMainnetChainConfig.Clone()
	cfg.TIPRandomizeDisableBlock = big.NewInt(900_000)

	assert.False(t, cfg.IsTIPRandomizeDisable(nil))
	assert.False(t, cfg.IsTIPRandomizeDisable(big.NewInt(899_999)))
	assert.True(t, cfg.IsTIPRandomizeDisable(big.NewInt(900_000)))
	assert.True(t, cfg.IsTIPRandomizeDisable(big.NewInt(900_001)))
	assert.Contains(t, cfg.ActiveForks(big.NewInt(900_000)), "TIPRandomizeDisable")
	assert.NotContains(t, cfg.ActiveForks(big.NewInt(899_999)), "TIPRandomizeDisable")
	assert.False(t, XDCMainnetChainConfig.IsTIPRandomizeDisable(big.NewInt(1<<62)))
	assert.NotContains(t, XDCMainnetChainConfig.ActiveForks(big.NewInt(1<<62)), "TIPRandomizeDisable")
	assert.Equal(t, "TIPRandomizeDisable", forks.TIPRandomizeDisable.String())
}

func TestBuiltInNetworksLeaveTIPRandomizeDisableUnset(t *testing.T) {
	for name, cfg := range map[string]*ChainConfig{
		"mainnet":  XDCMainnetChainConfig,
		"testnet":  TestnetChainConfig,
		"devnet":   DevnetChainConfig,
		"localnet": LocalnetChainConfig,
	} {
		assert.Nil(t, cfg.TIPRandomizeDisableBlock, "%s: schedule TIPRandomizeDisable deliberately, not by default", name)
	}
}

// TestTIPRandomizeDisableIsOutsideTheForkOrder checks that the fork is not
// ordered against unrelated forks such as Prague, Osaka, and Amsterdam, while
// remaining valid after XDPoS.V2.SwitchBlock (or from block 0 when SwitchBlock
// is 0 or XDPoS is unset).
func TestTIPRandomizeDisableIsOutsideTheForkOrder(t *testing.T) {
	mainnetSwitch := XDCMainnetChainConfig.XDPoS.V2.SwitchBlock.Int64()
	for _, block := range []int64{mainnetSwitch + 1, 1 << 40} {
		cfg := XDCMainnetChainConfig.Clone()
		cfg.TIPRandomizeDisableBlock = big.NewInt(block)
		require.NoError(t, cfg.CheckConfigForkOrder(), "mainnet block %d", block)
	}
	for _, block := range []int64{0, 1, 1 << 40} {
		cfg := LocalnetChainConfig.Clone()
		cfg.TIPRandomizeDisableBlock = big.NewInt(block)
		require.NoError(t, cfg.CheckConfigForkOrder(), "localnet (SwitchBlock=0) block %d", block)
	}
	// Verify unordered placement before, between, and after Prague/Osaka/Amsterdam
	// both without XDPoS and on an XDPoS chain once past V2.SwitchBlock.
	base := TestChainConfig.Clone()
	base.PragueBlock = big.NewInt(1_000)
	base.OsakaBlock = big.NewInt(2_000)
	base.AmsterdamBlock = big.NewInt(3_000)
	for _, block := range []int64{500, 1_000, 1_500, 2_000, 2_500, 3_000, 4_000} {
		cfg := base.Clone()
		cfg.TIPRandomizeDisableBlock = big.NewInt(block)
		require.NoError(t, cfg.CheckConfigForkOrder(), "with Prague/Osaka/Amsterdam at block %d", block)
	}
	xdposBase := XDCMainnetChainConfig.Clone()
	const forkAnchor = int64(200_000_000)
	xdposBase.PragueBlock = big.NewInt(forkAnchor)
	xdposBase.OsakaBlock = big.NewInt(forkAnchor + 1_000)
	xdposBase.AmsterdamBlock = big.NewInt(forkAnchor + 2_000)
	for _, block := range []int64{mainnetSwitch + 1, forkAnchor - 500, forkAnchor, forkAnchor + 500, forkAnchor + 1_000, forkAnchor + 1_500, forkAnchor + 2_000, forkAnchor + 3_000} {
		cfg := xdposBase.Clone()
		cfg.TIPRandomizeDisableBlock = big.NewInt(block)
		require.NoError(t, cfg.CheckConfigForkOrder(), "xdpos with Prague/Osaka/Amsterdam at block %d", block)
	}
	ForEachChainConfigForkOrderBlock(XDCMainnetChainConfig, func(name string, _ *big.Int, _ bool) {
		assert.NotEqual(t, "TIPRandomizeDisableBlock", name)
	})
}

func TestTIPRandomizeDisableRequiresAfterV2SwitchBlock(t *testing.T) {
	for name, base := range map[string]*ChainConfig{
		"mainnet": XDCMainnetChainConfig,
		"testnet": TestnetChainConfig,
		"devnet":  DevnetChainConfig,
	} {
		switchBlock := base.XDPoS.V2.SwitchBlock.Int64()
		for _, block := range []int64{-1, 0, 1, switchBlock - 1, switchBlock} {
			cfg := base.Clone()
			cfg.TIPRandomizeDisableBlock = big.NewInt(block)
			err := cfg.CheckConfigForkOrder()
			require.ErrorIs(t, err, ErrWrongForkSwitchOrder, "%s block %d (SwitchBlock=%d)", name, block, switchBlock)
			assert.Contains(t, err.Error(), `set "tipRandomizeDisableBlock" to null`)
		}
		okCfg := base.Clone()
		okCfg.TIPRandomizeDisableBlock = big.NewInt(switchBlock + 1)
		require.NoError(t, okCfg.CheckConfigForkOrder(), "%s SwitchBlock+1", name)
	}

	// Localnet starts on v2 from genesis (SwitchBlock == 0): block 0 is valid,
	// only negative heights are rejected.
	negLocal := LocalnetChainConfig.Clone()
	negLocal.TIPRandomizeDisableBlock = big.NewInt(-1)
	require.ErrorIs(t, negLocal.CheckConfigForkOrder(), ErrWrongForkSwitchOrder)
}

func TestTIPRandomizeDisableCompatibility(t *testing.T) {
	stored := XDCMainnetChainConfig.Clone()

	// Scheduling the fork ahead of the head is a plain upgrade.
	scheduled := stored.Clone()
	scheduled.TIPRandomizeDisableBlock = big.NewInt(2_000)
	assert.Nil(t, stored.CheckCompatible(scheduled, 1_999))
	// Scheduling it at or below the head changes the rule for blocks already accepted.
	err := stored.CheckCompatible(scheduled, 2_000)
	require.NotNil(t, err)
	assert.Equal(t, uint64(1_999), err.RewindTo)

	// Moving an active fork block is rejected as well.
	moved := scheduled.Clone()
	moved.TIPRandomizeDisableBlock = big.NewInt(2_900)
	assert.Nil(t, scheduled.CheckCompatible(moved, 1_999))
	err = scheduled.CheckCompatible(moved, 2_000)
	require.NotNil(t, err)
	assert.Equal(t, uint64(1_999), err.RewindTo)

	// Unscheduling an already-active fork is also rejected.
	err = scheduled.CheckCompatible(stored, 2_000)
	require.NotNil(t, err)
	assert.Equal(t, uint64(1_999), err.RewindTo)
}

func TestTIPRandomizeDisableCloneAndFormatting(t *testing.T) {
	orig := XDCMainnetChainConfig.Clone()
	orig.TIPRandomizeDisableBlock = big.NewInt(123_456)

	cloned := orig.Clone()
	require.NotNil(t, cloned.TIPRandomizeDisableBlock)
	assert.Equal(t, 0, orig.TIPRandomizeDisableBlock.Cmp(cloned.TIPRandomizeDisableBlock))
	assert.NotSame(t, orig.TIPRandomizeDisableBlock, cloned.TIPRandomizeDisableBlock)

	// Mutating the clone must not affect the original.
	cloned.TIPRandomizeDisableBlock.SetInt64(999_999)
	assert.Equal(t, int64(123_456), orig.TIPRandomizeDisableBlock.Int64())

	// Nil stays nil on Clone.
	unsetClone := XDCMainnetChainConfig.Clone()
	assert.Nil(t, unsetClone.TIPRandomizeDisableBlock)

	// String and Description must report TIPRandomizeDisable with its block number.
	assert.Contains(t, orig.String(), "TIPRandomizeDisable: 123456")
	assert.Contains(t, orig.Description(), "TIPRandomizeDisable:")
	assert.Contains(t, orig.Description(), "123456")
}
