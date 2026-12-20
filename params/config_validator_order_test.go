package params

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTIPValidatorOrderActivation(t *testing.T) {
	cfg := XDCMainnetChainConfig.Clone()
	cfg.TIPValidatorOrderBlock = big.NewInt(900_000)

	assert.False(t, cfg.IsTIPValidatorOrder(big.NewInt(899_999)))
	assert.True(t, cfg.IsTIPValidatorOrder(big.NewInt(900_000)))
	assert.Contains(t, cfg.ActiveForks(big.NewInt(900_000)), "TIPValidatorOrder")
	assert.NotContains(t, cfg.ActiveForks(big.NewInt(899_999)), "TIPValidatorOrder")
	assert.False(t, XDCMainnetChainConfig.IsTIPValidatorOrder(big.NewInt(1<<62)))
}

func TestBuiltInNetworksTIPValidatorOrderSchedule(t *testing.T) {
	for name, cfg := range map[string]*ChainConfig{
		"mainnet":  XDCMainnetChainConfig,
		"testnet":  TestnetChainConfig,
		"localnet": LocalnetChainConfig,
	} {
		assert.Nil(t, cfg.TIPValidatorOrderBlock, "%s: schedule the strict validator order deliberately, not by default", name)
	}
	assert.Equal(t, big.NewInt(2178900), DevnetChainConfig.TIPValidatorOrderBlock, "devnet schedules the strict validator order at 2178900")
}

// TestTIPValidatorOrderIsOutsideTheForkOrder checks that the fork is accepted at
// any height: a linear position would order it against unrelated forks.
func TestTIPValidatorOrderIsOutsideTheForkOrder(t *testing.T) {
	for _, block := range []int64{1, 1 << 40} {
		cfg := XDCMainnetChainConfig.Clone()
		cfg.TIPValidatorOrderBlock = big.NewInt(block)
		require.NoError(t, cfg.CheckConfigForkOrder(), "block %d", block)
	}
	ForEachChainConfigForkOrderBlock(XDCMainnetChainConfig, func(name string, _ *big.Int, _ bool) {
		assert.NotEqual(t, "TIPValidatorOrderBlock", name)
	})
}

func TestTIPValidatorOrderCompatibility(t *testing.T) {
	stored := XDCMainnetChainConfig.Clone()

	// Scheduling the fork ahead of the head is a plain upgrade.
	scheduled := stored.Clone()
	scheduled.TIPValidatorOrderBlock = big.NewInt(2_000)
	assert.Nil(t, stored.CheckCompatible(scheduled, 1_999))
	// Scheduling it at or below the head changes the rule for headers already accepted.
	err := stored.CheckCompatible(scheduled, 2_000)
	require.NotNil(t, err)
	assert.Equal(t, uint64(1_999), err.RewindTo)

	// Moving an active fork block is rejected as well.
	moved := scheduled.Clone()
	moved.TIPValidatorOrderBlock = big.NewInt(2_900)
	assert.Nil(t, scheduled.CheckCompatible(moved, 1_999))
	err = scheduled.CheckCompatible(moved, 2_000)
	require.NotNil(t, err)
	assert.Equal(t, uint64(1_999), err.RewindTo)
}
