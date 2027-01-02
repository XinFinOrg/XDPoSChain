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
	"encoding/json"
	"errors"
	"math/big"
	"testing"
)

func validModernSubnetConfig() *ChainConfig {
	cfg := LocalnetChainConfig.Clone()
	cfg.EIP1559Block = big.NewInt(0)
	cfg.TIPBaseFeeBurnBlock = big.NewInt(0)
	cfg.Gas2500xBlock = big.NewInt(0)
	cfg.CancunBlock = big.NewInt(0)
	cfg.PragueBlock = big.NewInt(0)
	cfg.OsakaBlock = big.NewInt(0)
	cfg.AmsterdamBlock = big.NewInt(0)
	cfg.TIPFixedRewardBlock = nil
	cfg.TIPProportionalRewardBlock = nil
	cfg.TIPEpochHalvingBlock = nil
	cfg.TIPNoHalvingMNRewardBlock = big.NewInt(0)
	cfg.TIPSigningBlock = big.NewInt(0)
	cfg.TIPValidatorOrderBlock = big.NewInt(0)
	cfg.XDPoS.IsSubnet = true
	cfg.XDPoS.NetworkName = "test-subnet"
	cfg.XDPoS.Denom = "SUB"
	return cfg
}

func validSubnetConfig() *ChainConfig {
	cfg := validModernSubnetConfig()
	cfg.EIP1559Block = nil
	cfg.TIPBaseFeeBurnBlock = nil
	cfg.Gas2500xBlock = nil
	cfg.CancunBlock = nil
	cfg.PragueBlock = nil
	cfg.OsakaBlock = nil
	cfg.AmsterdamBlock = nil
	return cfg
}

func TestSubnetConfigValidation(t *testing.T) {
	if err := validSubnetConfig().CheckConfigForkOrder(); err != nil {
		t.Fatalf("valid Shanghai subnet config rejected: %v", err)
	}
	if err := validModernSubnetConfig().CheckConfigForkOrder(); err != nil {
		t.Fatalf("valid modern EVM subnet config rejected: %v", err)
	}
	// Gap == 1 is valid when Epoch - Gap >= 2 (e.g. Epoch=3, Gap=1).
	small := validModernSubnetConfig()
	small.XDPoS.Epoch = 3
	small.XDPoS.Gap = 1
	if err := small.CheckConfigForkOrder(); err != nil {
		t.Fatalf("Epoch=3 Gap=1 subnet config rejected: %v", err)
	}

	cases := []struct {
		name    string
		mutate  func(*ChainConfig)
		wantErr error
	}{
		{"switchBlock nonzero", func(c *ChainConfig) { c.XDPoS.V2.SwitchBlock = big.NewInt(900) }, ErrInvalidSubnetConfig},
		{"switchEpoch nonzero", func(c *ChainConfig) { c.XDPoS.V2.SwitchEpoch = 1 }, ErrInvalidSubnetConfig},
		{"gap zero", func(c *ChainConfig) { c.XDPoS.Gap = 0 }, ErrInvalidEpochGap},
		{"epoch minus gap is 1", func(c *ChainConfig) { c.XDPoS.Epoch, c.XDPoS.Gap = 3, 2 }, ErrInvalidSubnetConfig},
		{"tip signing nil", func(c *ChainConfig) { c.TIPSigningBlock = nil }, ErrInvalidSubnetConfig},
		{"validator order nil", func(c *ChainConfig) { c.TIPValidatorOrderBlock = nil }, ErrInvalidSubnetConfig},
		{"validator order past genesis", func(c *ChainConfig) { c.TIPValidatorOrderBlock = big.NewInt(1) }, ErrInvalidSubnetConfig},
		{"no halving nil", func(c *ChainConfig) { c.TIPNoHalvingMNRewardBlock = nil }, ErrInvalidSubnetConfig},
		{"no halving nonzero", func(c *ChainConfig) {
			c.TIPNoHalvingMNRewardBlock = big.NewInt(1)
			c.TIPXDCXBlock = big.NewInt(1)
			c.TIPXDCXLendingBlock = big.NewInt(1)
			c.TIPXDCXCancellationFeeBlock = big.NewInt(1)
			c.TIPTRC21FeeBlock = big.NewInt(1)
			c.Gas50xBlock = big.NewInt(1)
			c.BerlinBlock = big.NewInt(1)
			c.LondonBlock = big.NewInt(1)
			c.MergeBlock = big.NewInt(1)
			c.ShanghaiBlock = big.NewInt(1)
			c.TIPXDCXMinerDisableBlock = big.NewInt(1)
			c.TIPXDCXReceiverDisableBlock = big.NewInt(1)
			c.DynamicGasLimitBlock = big.NewInt(1)
			c.TIPUpgradePenaltyBlock = big.NewInt(1)
		}, ErrInvalidSubnetConfig},
		{"fixed reward set", func(c *ChainConfig) { c.TIPFixedRewardBlock = big.NewInt(0) }, ErrInvalidSubnetConfig},
		{"proportional reward set", func(c *ChainConfig) { c.TIPProportionalRewardBlock = big.NewInt(0) }, ErrInvalidSubnetConfig},
		{"epoch halving set", func(c *ChainConfig) { c.TIPEpochHalvingBlock = big.NewInt(0) }, ErrInvalidSubnetConfig},
		{"maxMasternodes zero", func(c *ChainConfig) {
			c.XDPoS.V2.CurrentConfig.MaxMasternodes = 0
			c.XDPoS.V2.AllConfigs[0].MaxMasternodes = 0
		}, ErrInvalidSubnetConfig},
		{"cancun without eip1559", func(c *ChainConfig) { c.CancunBlock = big.NewInt(0) }, ErrWrongForkSwitchOrder},
		{"base fee burn without eip1559", func(c *ChainConfig) { c.TIPBaseFeeBurnBlock = big.NewInt(0) }, ErrWrongForkSwitchOrder},
		{"amsterdam without osaka", func(c *ChainConfig) {
			c.EIP1559Block = big.NewInt(0)
			c.CancunBlock = big.NewInt(0)
			c.PragueBlock = big.NewInt(0)
			c.AmsterdamBlock = big.NewInt(0)
		}, ErrWrongForkSwitchOrder},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validSubnetConfig()
			tc.mutate(cfg)
			err := cfg.CheckConfigForkOrder()
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("want %v, got %v", tc.wantErr, err)
			}
		})
	}
}

// TestSubnetConfigRequiresTIPSigningAtGenesis checks the subnet rule itself for
// a TIPSigning block past genesis, which the fork order check alone does not
// reject once every later fork is moved past it too.
func TestSubnetConfigRequiresTIPSigningAtGenesis(t *testing.T) {
	cfg := validSubnetConfig()
	cfg.TIPSigningBlock = big.NewInt(100)
	if err := cfg.checkSubnetConfig(); !errors.Is(err, ErrInvalidSubnetConfig) {
		t.Fatalf("TIPSigningBlock 100: want %v, got %v", ErrInvalidSubnetConfig, err)
	}
	cfg.TIPSigningBlock = big.NewInt(0)
	if err := cfg.checkSubnetConfig(); err != nil {
		t.Fatalf("TIPSigningBlock 0: unexpected error %v", err)
	}
}

func TestSubnetBlockConsensusVersion(t *testing.T) {
	cfg := validModernSubnetConfig()
	for _, n := range []int64{0, 1, 450, 900} {
		if got := cfg.XDPoS.BlockConsensusVersion(big.NewInt(n)); got != ConsensusEngineVersion2 {
			t.Fatalf("block %d: got %q, want %q", n, got, ConsensusEngineVersion2)
		}
	}
}

func TestSubnetConfigJSON(t *testing.T) {
	cfg := validModernSubnetConfig()
	blob, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ChainConfig
	if err := json.Unmarshal(blob, &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.IsSubnet() || decoded.XDPoS.NetworkName != "test-subnet" || decoded.XDPoS.Denom != "SUB" {
		t.Fatalf("subnet fields lost in JSON round-trip: %+v", decoded.XDPoS)
	}

	// Non-subnet configs must not emit the subnet-only JSON keys.
	nonSubnet := LocalnetChainConfig.Clone()
	blob, err = json.Marshal(nonSubnet)
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		XDPoS map[string]json.RawMessage `json:"XDPoS"`
	}
	if err := json.Unmarshal(blob, &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"isSubnet", "networkName", "denom"} {
		if _, ok := raw.XDPoS[key]; ok {
			t.Fatalf("non-subnet config marshals %q", key)
		}
	}
	if (*ChainConfig)(nil).IsSubnet() || LocalnetChainConfig.IsSubnet() {
		t.Fatal("IsSubnet true outside a subnet")
	}
}

func TestSubnetConfigCompatibility(t *testing.T) {
	stored := validModernSubnetConfig()
	updated := validModernSubnetConfig()
	updated.XDPoS.IsSubnet = false
	if err := stored.CheckCompatible(updated, 0); err == nil {
		t.Fatal("dropping the subnet flag is accepted")
	}
	if stored.Equal(updated) {
		t.Fatal("configs differing in the subnet flag compare equal")
	}
}
