// Copyright 2026 The XDPoSChain Authors
// This file is part of the XDPoSChain library.
//
// The XDPoSChain library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The XDPoSChain library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the XDPoSChain library. If not, see <http://www.gnu.org/licenses/>.

package params

import (
	"math/big"
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/params/forks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTIPSignTxRulesActivation(t *testing.T) {
	t.Parallel()

	cfg := XDCMainnetChainConfig.Clone()
	cfg.TIPRandomizeDisableBlock = big.NewInt(900_000)
	cfg.TIPSignTxRulesBlock = big.NewInt(900_000)
	cfg.TIPSigningBlock = big.NewInt(900_000)

	assert.False(t, cfg.IsTIPSignTxRules(nil))
	assert.False(t, cfg.IsTIPSignTxRules(big.NewInt(899_999)))
	assert.True(t, cfg.IsTIPSignTxRules(big.NewInt(900_000)))
	assert.True(t, cfg.IsTIPSignTxRules(big.NewInt(900_001)))

	activeAtFork := cfg.ActiveForks(big.NewInt(900_000))
	assert.Contains(t, activeAtFork, "TIPSignTxRules")
	assert.True(t, slices.IsSorted(activeAtFork), "ActiveForks must remain sorted: %v", activeAtFork)
	idxRand := slices.Index(activeAtFork, "TIPRandomizeDisable")
	idxSignRules := slices.Index(activeAtFork, "TIPSignTxRules")
	idxSigning := slices.Index(activeAtFork, "TIPSigning")
	assert.Greater(t, idxSignRules, idxRand)
	assert.Less(t, idxSignRules, idxSigning)

	assert.NotContains(t, cfg.ActiveForks(big.NewInt(899_999)), "TIPSignTxRules")
	assert.False(t, XDCMainnetChainConfig.IsTIPSignTxRules(big.NewInt(1<<62)))
	assert.NotContains(t, XDCMainnetChainConfig.ActiveForks(big.NewInt(1<<62)), "TIPSignTxRules")
	assert.Equal(t, "TIPSignTxRules", forks.TIPSignTxRules.String())
}

func TestBuiltInNetworksLeaveTIPSignTxRulesUnset(t *testing.T) {
	t.Parallel()

	for name, cfg := range map[string]*ChainConfig{
		"xdc-mainnet":           XDCMainnetChainConfig,
		"eth-mainnet":           MainnetChainConfig,
		"testnet":               TestnetChainConfig,
		"devnet":                DevnetChainConfig,
		"localnet":              LocalnetChainConfig,
		"all-ethash-protocol":   AllEthashProtocolChanges,
		"all-devchain-protocol": AllDevChainProtocolChanges,
		"all-clique-protocol":   AllCliqueProtocolChanges,
		"test-xdpos-mock":       TestXDPoSMockChainConfig,
		"test-chain":            TestChainConfig,
		"merged-test-chain":     MergedTestChainConfig,
	} {
		assert.Nil(t, cfg.TIPSignTxRulesBlock, "%s: schedule TIPSignTxRules deliberately, not by default", name)
		assert.False(t, cfg.IsTIPSignTxRules(big.NewInt(1<<62)), "%s: unset TIPSignTxRules must never activate", name)
	}
}

// TestTIPSignTxRulesIsOutsideTheForkOrder checks that the fork is accepted at
// any height, including alongside independently scheduled Prague, Osaka,
// Amsterdam, TIPRandomizeDisable, and TIPEpochHalving forks.
func TestTIPSignTxRulesIsOutsideTheForkOrder(t *testing.T) {
	t.Parallel()

	for _, block := range []int64{0, 1, 1 << 40} {
		cfg := XDCMainnetChainConfig.Clone()
		cfg.TIPSignTxRulesBlock = big.NewInt(block)
		require.NoError(t, cfg.CheckConfigForkOrder(), "mainnet block %d", block)
	}

	base := TestChainConfig.Clone()
	base.PragueBlock = big.NewInt(1_000)
	base.OsakaBlock = big.NewInt(2_000)
	base.AmsterdamBlock = big.NewInt(3_000)
	base.TIPRandomizeDisableBlock = big.NewInt(1_500)
	base.TIPEpochHalvingBlock = big.NewInt(3_500)
	for _, block := range []int64{500, 1_000, 1_500, 2_000, 2_500, 3_000, 3_500, 4_000} {
		cfg := base.Clone()
		cfg.TIPSignTxRulesBlock = big.NewInt(block)
		require.NoError(t, cfg.CheckConfigForkOrder(), "with Prague/Osaka/Amsterdam at block %d", block)
	}

	ForEachChainConfigForkOrderBlock(XDCMainnetChainConfig, func(name string, _ *big.Int, _ bool) {
		assert.NotEqual(t, "TIPSignTxRulesBlock", name)
	})
}

func TestTIPSignTxRulesCompatibility(t *testing.T) {
	t.Parallel()

	stored := XDCMainnetChainConfig.Clone()

	// Scheduling ahead of head is a plain upgrade.
	scheduled := stored.Clone()
	scheduled.TIPSignTxRulesBlock = big.NewInt(2_000)
	assert.Nil(t, stored.CheckCompatible(scheduled, 1_999))

	// Scheduling at or below head changes consensus rules for already-accepted blocks.
	err := stored.CheckCompatible(scheduled, 2_000)
	require.NotNil(t, err)
	assert.Equal(t, uint64(1_999), err.RewindTo)

	// Moving an active fork block is rejected at or past the earlier fork height.
	moved := scheduled.Clone()
	moved.TIPSignTxRulesBlock = big.NewInt(2_900)
	assert.Nil(t, scheduled.CheckCompatible(moved, 1_999))
	err = scheduled.CheckCompatible(moved, 2_000)
	require.NotNil(t, err)
	assert.Equal(t, uint64(1_999), err.RewindTo)

	// Unscheduling an already-active fork is also rejected.
	err = scheduled.CheckCompatible(stored, 2_000)
	require.NotNil(t, err)
	assert.Equal(t, uint64(1_999), err.RewindTo)
}

func TestTIPSignTxRulesCloneAndFormatting(t *testing.T) {
	t.Parallel()

	orig := XDCMainnetChainConfig.Clone()
	orig.TIPSignTxRulesBlock = big.NewInt(123_456)

	cloned := orig.Clone()
	require.NotNil(t, cloned.TIPSignTxRulesBlock)
	assert.Equal(t, 0, orig.TIPSignTxRulesBlock.Cmp(cloned.TIPSignTxRulesBlock))
	assert.NotSame(t, orig.TIPSignTxRulesBlock, cloned.TIPSignTxRulesBlock)

	// Mutating the clone must not affect the original.
	cloned.TIPSignTxRulesBlock.SetInt64(999_999)
	assert.Equal(t, int64(123_456), orig.TIPSignTxRulesBlock.Int64())

	// Nil stays nil on Clone.
	unsetClone := XDCMainnetChainConfig.Clone()
	assert.Nil(t, unsetClone.TIPSignTxRulesBlock)

	// String and Description must report TIPSignTxRules with its block number.
	assert.Contains(t, orig.String(), "TIPSignTxRules: 123456")
	assert.Contains(t, orig.Description(), "TIPSignTxRules:")
	assert.Contains(t, orig.Description(), "123456")
}
