// Copyright 2017 The go-ethereum Authors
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

package params

import (
	"math"
	"math/big"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestForkActivationIgnoresCommonFallbacks(t *testing.T) {
	const zeroAddress0x = "0x0000000000000000000000000000000000000000"
	config := &ChainConfig{}
	block := big.NewInt(1)

	assert.False(t, config.IsTIP2019(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsTIPSigning(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsTIPRandomize(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsTIPIncreaseMasternodes(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsDenylist(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsTIPNoHalvingMNReward(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsTIPXDCX(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsTIPXDCXLending(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsTIPXDCXCancellationFee(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsBerlin(block))
	assert.False(t, config.IsLondon(block))
	assert.False(t, config.IsMerge(block))
	assert.False(t, config.IsShanghai(block))
	assert.False(t, config.IsTIPXDCXMiner(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsTIPXDCXReceiver(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsXDCxDisable(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsCancun(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsPrague(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsOsaka(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsAmsterdam(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsTIPBaseFeeBurn(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsDynamicGasLimit(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsTIPFixedReward(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsTIPUpgradePenalty(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsTIPEpochHalving(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsTIPProportionalReward(big.NewInt(math.MaxInt64)))
	assert.False(t, config.IsTIPTieredReward(big.NewInt(math.MaxInt64)))

	description := config.Description()
	assertDescriptionLineValue := func(t *testing.T, label, value string) {
		t.Helper()
		for _, line := range strings.Split(description, "\n") {
			if strings.Contains(line, label) {
				assert.Contains(t, line, value, "description line for %s should contain %s", label, value)
				return
			}
		}
		assert.Failf(t, "missing description line", "description must contain a line for %s", label)
	}

	assertDescriptionLineValue(t, "TIP2019:", "<nil>")
	assertDescriptionLineValue(t, "TIPSigning:", "<nil>")
	assertDescriptionLineValue(t, "TIPRandomize:", "<nil>")
	assertDescriptionLineValue(t, "TIPIncreaseMasternodes:", "<nil>")
	assertDescriptionLineValue(t, "Denylist:", "<nil>")
	assertDescriptionLineValue(t, "TIPNoHalvingMNReward:", "<nil>")
	assertDescriptionLineValue(t, "TIPXDCX:", "<nil>")
	assertDescriptionLineValue(t, "TIPXDCXLending:", "<nil>")
	assertDescriptionLineValue(t, "TIPXDCXCancellationFee:", "<nil>")
	assertDescriptionLineValue(t, "TIPTRC21Fee:", "<nil>")
	assertDescriptionLineValue(t, "Berlin:", "<nil>")
	assertDescriptionLineValue(t, "London:", "<nil>")
	assertDescriptionLineValue(t, "Merge:", "<nil>")
	assertDescriptionLineValue(t, "Shanghai:", "<nil>")
	assertDescriptionLineValue(t, "TIPXDCXMinerDisable:", "<nil>")
	assertDescriptionLineValue(t, "TIPXDCXReceiverDisable:", "<nil>")
	assertDescriptionLineValue(t, "Cancun:", "<nil>")
	assertDescriptionLineValue(t, "Prague:", "<nil>")
	assertDescriptionLineValue(t, "Osaka:", "<nil>")
	assertDescriptionLineValue(t, "Amsterdam:", "<nil>")
	assertDescriptionLineValue(t, "TIPBaseFeeBurn:", "<nil>")
	assertDescriptionLineValue(t, "DynamicGasLimit:", "<nil>")
	assertDescriptionLineValue(t, "TIPFixedReward:", "<nil>")
	assertDescriptionLineValue(t, "TIPUpgradePenalty:", "<nil>")
	assertDescriptionLineValue(t, "TIPEpochHalving:", "<nil>")
	assertDescriptionLineValue(t, "TIPProportionalReward:", "<nil>")
	assertDescriptionLineValue(t, "TRC21IssuerSMC:", zeroAddress0x)
	assertDescriptionLineValue(t, "XDCXListingSMC:", zeroAddress0x)
	assertDescriptionLineValue(t, "RelayerRegistrationSMC:", zeroAddress0x)
	assertDescriptionLineValue(t, "LendingRegistrationSMC:", zeroAddress0x)
}

func TestBaseFeeBurnForkActivation(t *testing.T) {
	cfg := &ChainConfig{TIPBaseFeeBurnBlock: big.NewInt(10)}
	assert.False(t, cfg.IsTIPBaseFeeBurn(big.NewInt(9)))
	assert.True(t, cfg.IsTIPBaseFeeBurn(big.NewInt(10)))
	assert.True(t, cfg.IsTIPBaseFeeBurn(big.NewInt(11)))
	assert.True(t, cfg.Rules(big.NewInt(10)).IsTIPBaseFeeBurn)
	assert.False(t, cfg.Rules(big.NewInt(9)).IsTIPBaseFeeBurn)
}

// TestTIPRewardForksAreIndependent checks that the fixed and proportional reward
// forks activate on their own, and that either one turns the tiered reward model on.
func TestTIPRewardForksAreIndependent(t *testing.T) {
	tests := []struct {
		name                string
		fixed, proportional *big.Int
		wantFixed, wantProp bool
		wantTiered          bool
	}{
		{name: "neither", wantFixed: false, wantProp: false, wantTiered: false},
		{name: "fixed only", fixed: big.NewInt(10), wantFixed: true, wantProp: false, wantTiered: true},
		{name: "proportional only", proportional: big.NewInt(10), wantFixed: false, wantProp: true, wantTiered: true},
		{name: "both", fixed: big.NewInt(5), proportional: big.NewInt(10), wantFixed: true, wantProp: true, wantTiered: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := &ChainConfig{TIPFixedRewardBlock: test.fixed, TIPProportionalRewardBlock: test.proportional}
			block := big.NewInt(10)
			assert.Equal(t, test.wantFixed, config.IsTIPFixedReward(block))
			assert.Equal(t, test.wantProp, config.IsTIPProportionalReward(block))
			assert.Equal(t, test.wantTiered, config.IsTIPTieredReward(block))
			assert.False(t, config.IsTIPProportionalReward(big.NewInt(9)) && test.proportional != nil)
		})
	}
}
