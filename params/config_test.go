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
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/stretchr/testify/assert"
)

func TestCheckConfigForkOrderBaseFeeBurnPrerequisites(t *testing.T) {
	valid := func() *ChainConfig {
		cfg := XDCMainnetChainConfig.Clone()
		cfg.TIPBaseFeeBurnBlock = big.NewInt(100_000_000)
		return cfg
	}
	t.Run("valid", func(t *testing.T) {
		assert.NoError(t, valid().CheckConfigForkOrder())
	})
	t.Run("missing EIP1559", func(t *testing.T) {
		cfg := valid()
		cfg.EIP1559Block = nil
		err := cfg.CheckConfigForkOrder()
		assert.ErrorIs(t, err, ErrWrongForkSwitchOrder)
		assert.ErrorContains(t, err, "EIP1559Block is unset, but TIPBaseFeeBurnBlock 100000000 is scheduled")
	})
	t.Run("before EIP1559", func(t *testing.T) {
		cfg := valid()
		cfg.TIPBaseFeeBurnBlock = big.NewInt(1)
		err := cfg.CheckConfigForkOrder()
		assert.ErrorIs(t, err, ErrWrongForkSwitchOrder)
		assert.ErrorContains(t, err, "EIP1559Block 98800200 > TIPBaseFeeBurnBlock 1")
	})
	// A burn height below Gas50x leaves a sponsored transaction priced by the
	// legacy TRC21 schedule, so the reported baseFee × gasUsed overstates the burn.
	// The XDCX disable slots are cleared because their own ordering rules pin
	// Gas50x below EIP1559, which would mask this comparison.
	t.Run("before Gas50x", func(t *testing.T) {
		cfg := valid()
		cfg.TIPXDCXMinerDisableBlock = nil
		cfg.TIPXDCXReceiverDisableBlock = nil
		cfg.Gas50xBlock = big.NewInt(99_500_000)
		cfg.TIPBaseFeeBurnBlock = big.NewInt(99_000_000)
		err := cfg.CheckConfigForkOrder()
		assert.ErrorIs(t, err, ErrWrongForkSwitchOrder)
		assert.ErrorContains(t, err, "Gas50xBlock 99500000 > TIPBaseFeeBurnBlock 99000000")
	})
}

// TestCheckBaseFeeBurnConfigDeclarationSkipsLocalnetShape pins the Localnet
// exception: that chain ID takes the built-in defaults, which already carry the
// full XDC fork shape; custom networks keep the declaration requirement.
func TestCheckBaseFeeBurnConfigDeclarationSkipsLocalnetShape(t *testing.T) {
	decode := func(t *testing.T, doc string) *ChainConfig {
		t.Helper()
		var cfg ChainConfig
		if err := json.Unmarshal([]byte(doc), &cfg); err != nil {
			t.Fatalf("failed to decode config: %v", err)
		}
		return &cfg
	}
	const doc = `{"chainId":%s,"tipBaseFeeBurnBlock":100000}`
	t.Run("localnet chain id", func(t *testing.T) {
		assert.NoError(t, decode(t, fmt.Sprintf(doc, "5151")).CheckBaseFeeBurnConfigDeclaration())
	})
	t.Run("custom chain id", func(t *testing.T) {
		err := decode(t, fmt.Sprintf(doc, "9999")).CheckBaseFeeBurnConfigDeclaration()
		assert.ErrorIs(t, err, ErrMissingForkSwitch)
		assert.ErrorContains(t, err, "tipTRC21FeeBlock must be declared explicitly")
	})
}

// TestCheckBaseFeeBurnConfigDeclarationFoldsKeySpelling pins the declaration check
// to the keys encoding/json accepts: a differently spelled key still declares the
// field, so such a config must not be rejected as missing.
func TestCheckBaseFeeBurnConfigDeclarationFoldsKeySpelling(t *testing.T) {
	decode := func(t *testing.T, doc string) *ChainConfig {
		t.Helper()
		var cfg ChainConfig
		if err := json.Unmarshal([]byte(doc), &cfg); err != nil {
			t.Fatalf("failed to decode config: %v", err)
		}
		return &cfg
	}
	const prefix = `"chainId":9999,"TIPBaseFeeBurnBlock":100000,"TIPTRC21FeeBlock":1000,`
	const contracts = `"TRC21IssuerSMC":"0x0000000000000000000000000000000000000001",` +
		`"XDCXListingSMC":"0x0000000000000000000000000000000000000002",` +
		`"RelayerRegistrationSMC":"0x0000000000000000000000000000000000000003",` +
		`"LendingRegistrationSMC":"0x0000000000000000000000000000000000000004"`
	t.Run("declared under another spelling", func(t *testing.T) {
		cfg := decode(t, "{"+prefix+`"Gas50xBlock":2000,`+contracts+"}")
		// The values arrive normally, which is what makes a "missing" verdict wrong
		assert.Equal(t, big.NewInt(1000), cfg.TIPTRC21FeeBlock)
		assert.Equal(t, big.NewInt(2000), cfg.Gas50xBlock)
		assert.NoError(t, cfg.CheckBaseFeeBurnConfigDeclaration())
	})
	t.Run("genuinely absent key still reported", func(t *testing.T) {
		// Gas50xBlock is the only key left out, so folding must not hide it
		err := decode(t, "{"+prefix+contracts+"}").CheckBaseFeeBurnConfigDeclaration()
		assert.ErrorIs(t, err, ErrMissingForkSwitch)
		assert.ErrorContains(t, err, "gas50xBlock must be declared explicitly")
	})
}

// TestChainConfigMarshalPreservesNullDeclaredUnderAnotherSpelling pins the round
// trip the declaration check depends on: an explicit null declared under another
// spelling must reach the stored config, or Localnet hydration refills the field.
func TestChainConfigMarshalPreservesNullDeclaredUnderAnotherSpelling(t *testing.T) {
	hydrate := func(c *ChainConfig) *ChainConfig {
		return c.CloneForBackfill().BackfillMissingFieldsFrom(LocalnetChainConfig)
	}
	const doc = `{"chainId":5151,"tipBaseFeeBurnBlock":100000,"Gas2500xBlock":null}`
	var cfg ChainConfig
	if err := json.Unmarshal([]byte(doc), &cfg); err != nil {
		t.Fatalf("failed to decode config: %v", err)
	}
	if cfg.Gas2500xBlock != nil {
		t.Fatalf("decoding must keep the explicit null, got %v", cfg.Gas2500xBlock)
	}
	hydrated := hydrate(&cfg)
	if hydrated.Gas2500xBlock != nil {
		t.Fatalf("hydration must keep the declared null, got %v", hydrated.Gas2500xBlock)
	}
	// Serialize the hydrated clone, not the decoded original: a node writes the
	// resolved config, and only that path catches a null marshaling would drop.
	encoded, err := json.Marshal(hydrated)
	if err != nil {
		t.Fatalf("failed to marshal config: %v", err)
	}
	if !strings.Contains(string(encoded), `"gas2500xBlock":null`) {
		t.Fatalf("the explicit null must be written under the canonical key, got %s", encoded)
	}
	var reloaded ChainConfig
	if err := json.Unmarshal(encoded, &reloaded); err != nil {
		t.Fatalf("failed to decode the written config: %v", err)
	}
	if got := hydrate(&reloaded).Gas2500xBlock; got != nil {
		t.Fatalf("the null must survive the round trip, got %v", got)
	}
}

// declareStandardForkPrefix declares, at block 0, the standard forks these
// fixtures schedule past: Homestead through Byzantium plus Petersburg and
// Istanbul. Constantinople is deliberately left out: it is a trigger-only slot,
// and its one consumer tolerates its absence.
// The required slots past that prefix (EIP1559 through Amsterdam) are not
// declared here; the fixtures that go further declare those slots themselves.
func declareStandardForkPrefix(cfg *ChainConfig) {
	cfg.HomesteadBlock = big.NewInt(0)
	cfg.EIP150Block = big.NewInt(0)
	cfg.EIP155Block = big.NewInt(0)
	cfg.EIP158Block = big.NewInt(0)
	cfg.ByzantiumBlock = big.NewInt(0)
	cfg.PetersburgBlock = big.NewInt(0)
	cfg.IstanbulBlock = big.NewInt(0)
}

func TestChainConfigValidateForStartup(t *testing.T) {
	t.Run("missing field", func(t *testing.T) {
		cfg := &ChainConfig{}
		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrMissingForkSwitch) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrMissingForkSwitch)
		}
		if err == nil || err.Error() != "invalid chain config: missing fork switch: ChainID" {
			t.Fatalf("unexpected error string: %v", err)
		}
	})

	t.Run("engine-less mainnet chain id fails", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas50xBlock:            big.NewInt(0),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
		}
		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrMissingForkSwitch) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrMissingForkSwitch)
		}
		if err == nil || err.Error() != "invalid chain config: missing fork switch: XDPoS" {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("engine-less testnet chain id fails", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                new(big.Int).Set(TestnetChainConfig.ChainID),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas50xBlock:            big.NewInt(0),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
		}
		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrMissingForkSwitch) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrMissingForkSwitch)
		}
		if err == nil || err.Error() != "invalid chain config: missing fork switch: XDPoS" {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("engine-less 1337 remains valid", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1337),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas50xBlock:            big.NewInt(0),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
		}
		if err := cfg.CheckConfigForkOrder(); err != nil {
			t.Fatalf("ValidateForStartup failed: %v", err)
		}
	})
	t.Run("custom ethash chain without XDC forks remains valid", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:        big.NewInt(1234),
			HomesteadBlock: big.NewInt(0),
			Ethash:         new(EthashConfig),
		}
		if err := cfg.CheckConfigForkOrder(); err != nil {
			t.Fatalf("ValidateForStartup failed for plain custom ethash config: %v", err)
		}
	})
	t.Run("standard fork sequence rejects a skipped fork", func(t *testing.T) {
		shanghaiPrefix := &ChainConfig{ChainID: big.NewInt(1234), Ethash: new(EthashConfig)}
		declareStandardForkPrefix(shanghaiPrefix)
		shanghaiPrefix.BerlinBlock = big.NewInt(0)
		shanghaiPrefix.LondonBlock = big.NewInt(0)
		shanghaiPrefix.MergeBlock = big.NewInt(0)
		shanghaiPrefix.ShanghaiBlock = big.NewInt(0)
		shanghaiPrefix.OsakaBlock = big.NewInt(0)

		tests := []struct {
			name string
			cfg  *ChainConfig
			want string
		}{
			{
				name: "osaka without prague",
				cfg:  &ChainConfig{ChainID: big.NewInt(1234), OsakaBlock: big.NewInt(0), Ethash: new(EthashConfig)},
				want: "invalid chain config: wrong fork switch order: PragueBlock is unset, but OsakaBlock 0 is scheduled",
			},
			{
				name: "cancun without eip1559",
				cfg:  &ChainConfig{ChainID: big.NewInt(1234), CancunBlock: big.NewInt(0), Ethash: new(EthashConfig)},
				want: "invalid chain config: wrong fork switch order: EIP1559Block is unset, but CancunBlock 0 is scheduled",
			},
			{
				name: "prague without eip1559",
				cfg:  &ChainConfig{ChainID: big.NewInt(1234), PragueBlock: big.NewInt(0), Ethash: new(EthashConfig)},
				want: "invalid chain config: wrong fork switch order: EIP1559Block is unset, but PragueBlock 0 is scheduled",
			},
			{
				name: "eip1559 without istanbul",
				cfg:  &ChainConfig{ChainID: big.NewInt(1234), EIP1559Block: big.NewInt(0), Ethash: new(EthashConfig)},
				want: "invalid chain config: wrong fork switch order: IstanbulBlock is unset, but EIP1559Block 0 is scheduled",
			},
			{
				name: "berlin without istanbul",
				cfg:  &ChainConfig{ChainID: big.NewInt(1234), BerlinBlock: big.NewInt(0), Ethash: new(EthashConfig)},
				want: "invalid chain config: wrong fork switch order: IstanbulBlock is unset, but BerlinBlock 0 is scheduled",
			},
			{
				// The remaining trigger-only slots, covered so that each one is
				// pinned as a rejection source rather than only as a slot the
				// scan walks past.
				name: "constantinople without byzantium",
				cfg: &ChainConfig{
					ChainID:             big.NewInt(1234),
					HomesteadBlock:      big.NewInt(0),
					EIP150Block:         big.NewInt(0),
					EIP155Block:         big.NewInt(0),
					EIP158Block:         big.NewInt(0),
					ConstantinopleBlock: big.NewInt(0),
					PetersburgBlock:     big.NewInt(0),
					Ethash:              new(EthashConfig),
				},
				want: "invalid chain config: wrong fork switch order: ByzantiumBlock is unset, but ConstantinopleBlock 0 is scheduled",
			},
			{
				name: "london without istanbul",
				cfg: &ChainConfig{
					ChainID:        big.NewInt(1234),
					HomesteadBlock: big.NewInt(0),
					EIP150Block:    big.NewInt(0),
					EIP155Block:    big.NewInt(0),
					EIP158Block:    big.NewInt(0),
					ByzantiumBlock: big.NewInt(0),
					LondonBlock:    big.NewInt(0),
					Ethash:         new(EthashConfig),
				},
				want: "invalid chain config: wrong fork switch order: IstanbulBlock is unset, but LondonBlock 0 is scheduled",
			},
			{
				name: "merge without istanbul",
				cfg: &ChainConfig{
					ChainID:        big.NewInt(1234),
					HomesteadBlock: big.NewInt(0),
					EIP150Block:    big.NewInt(0),
					EIP155Block:    big.NewInt(0),
					EIP158Block:    big.NewInt(0),
					ByzantiumBlock: big.NewInt(0),
					MergeBlock:     big.NewInt(0),
					Ethash:         new(EthashConfig),
				},
				want: "invalid chain config: wrong fork switch order: IstanbulBlock is unset, but MergeBlock 0 is scheduled",
			},
			{
				name: "shanghai without istanbul",
				cfg: &ChainConfig{
					ChainID:        big.NewInt(1234),
					HomesteadBlock: big.NewInt(0),
					EIP150Block:    big.NewInt(0),
					EIP155Block:    big.NewInt(0),
					EIP158Block:    big.NewInt(0),
					ByzantiumBlock: big.NewInt(0),
					ShanghaiBlock:  big.NewInt(0),
					Ethash:         new(EthashConfig),
				},
				want: "invalid chain config: wrong fork switch order: IstanbulBlock is unset, but ShanghaiBlock 0 is scheduled",
			},
			{
				name: "issue 2771 reproduction",
				cfg:  shanghaiPrefix,
				want: "invalid chain config: wrong fork switch order: PragueBlock is unset, but OsakaBlock 0 is scheduled",
			},
			{
				// The shape upstream rejects too: Istanbul is scheduled while
				// Petersburg is unset, and neither ConstantinopleBlock nor the
				// cancellation-fee fallback is declared.
				name: "petersburg absent without constantinople",
				cfg: &ChainConfig{
					ChainID:        big.NewInt(1234),
					HomesteadBlock: big.NewInt(0),
					EIP150Block:    big.NewInt(0),
					EIP155Block:    big.NewInt(0),
					EIP158Block:    big.NewInt(0),
					ByzantiumBlock: big.NewInt(0),
					IstanbulBlock:  big.NewInt(0),
					BerlinBlock:    big.NewInt(10),
					Ethash:         new(EthashConfig),
				},
				want: "invalid chain config: wrong fork switch order: PetersburgBlock is unset, but IstanbulBlock 0 is scheduled",
			},
			{
				// Petersburg must be declared before Istanbul is scheduled.
				name: "petersburg skipped while constantinople is declared",
				cfg: &ChainConfig{
					ChainID:             big.NewInt(1234),
					HomesteadBlock:      big.NewInt(0),
					EIP150Block:         big.NewInt(0),
					EIP155Block:         big.NewInt(0),
					EIP158Block:         big.NewInt(0),
					ByzantiumBlock:      big.NewInt(0),
					ConstantinopleBlock: big.NewInt(0),
					IstanbulBlock:       big.NewInt(0),
					Ethash:              new(EthashConfig),
				},
				want: "invalid chain config: wrong fork switch order: PetersburgBlock is unset, but IstanbulBlock 0 is scheduled",
			},
			{
				// The pair check needs no later fork: IsConstantinople is true from
				// block 0 on, so the net-metered SSTORE rule runs although no fork
				// declares it.
				name: "petersburg skipped with nothing later scheduled",
				cfg: &ChainConfig{
					ChainID:             big.NewInt(1234),
					HomesteadBlock:      big.NewInt(0),
					EIP150Block:         big.NewInt(0),
					EIP155Block:         big.NewInt(0),
					EIP158Block:         big.NewInt(0),
					ByzantiumBlock:      big.NewInt(0),
					ConstantinopleBlock: big.NewInt(0),
					Ethash:              new(EthashConfig),
				},
				want: "invalid chain config: wrong fork switch order: PetersburgBlock is unset, but ConstantinopleBlock 0 is scheduled",
			},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				err := test.cfg.CheckConfigForkOrder()
				if !errors.Is(err, ErrWrongForkSwitchOrder) {
					t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
				}
				if err == nil || err.Error() != test.want {
					t.Fatalf("unexpected error string:\nhave %v\nwant %v", err, test.want)
				}
			})
		}
	})
	t.Run("standard fork sequence accepts a declared prefix", func(t *testing.T) {
		cancunGap := &ChainConfig{ChainID: big.NewInt(1234), Ethash: new(EthashConfig)}
		declareStandardForkPrefix(cancunGap)
		cancunGap.BerlinBlock = big.NewInt(10)
		cancunGap.LondonBlock = big.NewInt(10)
		cancunGap.MergeBlock = big.NewInt(10)
		cancunGap.ShanghaiBlock = big.NewInt(10)
		cancunGap.EIP1559Block = big.NewInt(10)
		cancunGap.PragueBlock = big.NewInt(20)
		cancunGap.OsakaBlock = big.NewInt(20)

		// Petersburg scheduled after Constantinople is valid, and its
		// IsPetersburg is false before PetersburgBlock just like this
		// repository's, so the window between the two is not a divergence.
		petersburgDeclaredAfterConstantinople := &ChainConfig{ChainID: big.NewInt(1234), Ethash: new(EthashConfig)}
		declareStandardForkPrefix(petersburgDeclaredAfterConstantinople)
		petersburgDeclaredAfterConstantinople.ConstantinopleBlock = big.NewInt(0)
		petersburgDeclaredAfterConstantinople.PetersburgBlock = big.NewInt(10)
		petersburgDeclaredAfterConstantinople.IstanbulBlock = big.NewInt(10)

		// The same holds when the migrated cancellation-fee fork supplies the
		// effective Petersburg activation; the XDC fields come along because
		// setting one triggers requiresXDCForkConfig().
		petersburgViaCancellationFee := &ChainConfig{
			ChainID:                     big.NewInt(1234),
			HomesteadBlock:              big.NewInt(0),
			EIP150Block:                 big.NewInt(0),
			EIP155Block:                 big.NewInt(0),
			EIP158Block:                 big.NewInt(0),
			ByzantiumBlock:              big.NewInt(0),
			ConstantinopleBlock:         big.NewInt(0),
			TIPXDCXCancellationFeeBlock: big.NewInt(0),
			TIPTRC21FeeBlock:            big.NewInt(0),
			Gas50xBlock:                 big.NewInt(0),
			TRC21IssuerSMC:              TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:              TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC:      TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC:      TestnetChainConfig.LendingRegistrationSMC,
			Ethash:                      new(EthashConfig),
		}

		istanbulViaCancellationFee := &ChainConfig{
			ChainID:                     big.NewInt(1234),
			HomesteadBlock:              big.NewInt(0),
			EIP150Block:                 big.NewInt(0),
			EIP155Block:                 big.NewInt(0),
			EIP158Block:                 big.NewInt(0),
			ByzantiumBlock:              big.NewInt(0),
			BerlinBlock:                 big.NewInt(10),
			TIPXDCXCancellationFeeBlock: big.NewInt(0),
			TIPTRC21FeeBlock:            big.NewInt(0),
			Gas50xBlock:                 big.NewInt(0),
			TRC21IssuerSMC:              TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:              TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC:      TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC:      TestnetChainConfig.LendingRegistrationSMC,
			Ethash:                      new(EthashConfig),
		}

		for _, test := range []struct {
			name string
			cfg  *ChainConfig
		}{
			{name: "cancun skipped between eip1559 and prague", cfg: cancunGap},
			{name: "petersburg declared after constantinople", cfg: petersburgDeclaredAfterConstantinople},
			{name: "petersburg activated through the cancellation fee fork", cfg: petersburgViaCancellationFee},
			{name: "istanbul activated through the cancellation fee fork", cfg: istanbulViaCancellationFee},
		} {
			t.Run(test.name, func(t *testing.T) {
				if err := test.cfg.CheckConfigForkOrder(); err != nil {
					t.Fatalf("CheckConfigForkOrder rejected a declared standard prefix: %v", err)
				}
			})
		}
	})
	t.Run("miner disable does not substitute for istanbul", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                  big.NewInt(1234),
			HomesteadBlock:           big.NewInt(0),
			EIP150Block:              big.NewInt(0),
			EIP155Block:              big.NewInt(0),
			EIP158Block:              big.NewInt(0),
			ByzantiumBlock:           big.NewInt(0),
			BerlinBlock:              big.NewInt(10),
			TIPXDCXMinerDisableBlock: big.NewInt(20),
			TIPTRC21FeeBlock:         big.NewInt(0),
			Gas50xBlock:              big.NewInt(0),
			TRC21IssuerSMC:           TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:           TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC:   TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC:   TestnetChainConfig.LendingRegistrationSMC,
			Ethash:                   new(EthashConfig),
		}
		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrWrongForkSwitchOrder) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
		}
		if err == nil || err.Error() != "invalid chain config: wrong fork switch order: IstanbulBlock is unset, but BerlinBlock 10 is scheduled" {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("miner disable without a later standard fork stays accepted", func(t *testing.T) {
		// The sequence scan is one-way: with no standard fork scheduled after
		// the missing Istanbul slot it stays silent by design, even though
		// IsIstanbul is false. Scheduling Berlin here would make the case above.
		cfg := &ChainConfig{
			ChainID:                  big.NewInt(1234),
			TIPXDCXMinerDisableBlock: big.NewInt(20),
			TIPTRC21FeeBlock:         big.NewInt(0),
			Gas50xBlock:              big.NewInt(0),
			TRC21IssuerSMC:           TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:           TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC:   TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC:   TestnetChainConfig.LendingRegistrationSMC,
			Ethash:                   new(EthashConfig),
		}
		if err := cfg.CheckConfigForkOrder(); err != nil {
			t.Fatalf("CheckConfigForkOrder rejected a config with no scheduled standard fork: %v", err)
		}
		if cfg.IsIstanbul(big.NewInt(20)) {
			t.Fatal("fixture is supposed to leave Istanbul inactive")
		}
	})
	t.Run("linear comparison keeps reporting a real inversion first", func(t *testing.T) {
		// The sequence scan runs after the linear comparison, so a config that
		// both inverts a pair and skips a required fork keeps the inversion's
		// error. Moving the sequence scan earlier changes this string.
		cfg := &ChainConfig{
			ChainID:                  big.NewInt(1234),
			EIP158Block:              big.NewInt(100),
			TIPTRC21FeeBlock:         big.NewInt(0),
			Gas50xBlock:              big.NewInt(0),
			TRC21IssuerSMC:           TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:           TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC:   TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC:   TestnetChainConfig.LendingRegistrationSMC,
			TIPXDCXMinerDisableBlock: big.NewInt(50),
			Ethash:                   new(EthashConfig),
		}
		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrWrongForkSwitchOrder) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
		}
		if err == nil || err.Error() != "invalid chain config: wrong fork switch order: EIP158Block 100 > TIPTRC21FeeBlock 0: declare TIPTRC21FeeBlock at or after EIP158Block" {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("effective petersburg activation names the field it came from", func(t *testing.T) {
		// A config whose Petersburg is activated by the migrated cancellation-fee
		// fork instead of PetersburgBlock must name that field: the operator has
		// no PetersburgBlock to look at. Istanbul shares the same fallback, but its
		// slot follows Petersburg, so this rejection is only ever reported for
		// Petersburg; the accepted-prefix group above covers Istanbul.
		cfg := &ChainConfig{
			ChainID:                     big.NewInt(1234),
			TIPTRC21FeeBlock:            big.NewInt(0),
			Gas50xBlock:                 big.NewInt(0),
			TRC21IssuerSMC:              TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:              TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC:      TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC:      TestnetChainConfig.LendingRegistrationSMC,
			TIPXDCXCancellationFeeBlock: big.NewInt(0),
			Ethash:                      new(EthashConfig),
		}
		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrWrongForkSwitchOrder) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
		}
		if err == nil || err.Error() != "invalid chain config: wrong fork switch order: ByzantiumBlock is unset, but TIPXDCXCancellationFeeBlock 0 is scheduled" {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("gas50x block requires tiptrc21 fee block", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:     big.NewInt(1234),
			Gas50xBlock: big.NewInt(100),
			Ethash:      new(EthashConfig),
		}
		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrMissingForkSwitch) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrMissingForkSwitch)
		}
		if err == nil || err.Error() != "invalid chain config: missing fork switch: TIPTRC21FeeBlock" {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("gas50x block must not precede tiptrc21 fee block", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1234),
			TIPTRC21FeeBlock:       big.NewInt(20),
			Gas50xBlock:            big.NewInt(10),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
			Ethash:                 new(EthashConfig),
		}

		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrWrongForkSwitchOrder) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
		}
		if err == nil || err.Error() != "invalid chain config: wrong fork switch order: TIPTRC21FeeBlock 20 > Gas50xBlock 10: declare Gas50xBlock at or after TIPTRC21FeeBlock" {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("gas50x block must not follow miner disable block", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                  big.NewInt(1234),
			TIPTRC21FeeBlock:         big.NewInt(0),
			Gas50xBlock:              big.NewInt(20),
			TIPXDCXMinerDisableBlock: big.NewInt(10),
			TRC21IssuerSMC:           TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:           TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC:   TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC:   TestnetChainConfig.LendingRegistrationSMC,
			Ethash:                   new(EthashConfig),
		}

		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrWrongForkSwitchOrder) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
		}
		if err == nil || err.Error() != "invalid chain config: wrong fork switch order: Gas50xBlock 20 > TIPXDCXMinerDisableBlock 10: declare TIPXDCXMinerDisableBlock at or after Gas50xBlock, or set \"tipXDCXMinerDisableBlock\" to null in the chain config" {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("gas2500x block must not precede gas50x block", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1234),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas50xBlock:            big.NewInt(20),
			Gas2500xBlock:          big.NewInt(10),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
			Ethash:                 new(EthashConfig),
		}

		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrWrongForkSwitchOrder) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
		}
		if err == nil || err.Error() != "invalid chain config: wrong fork switch order: Gas50xBlock 20 > Gas2500xBlock 10: declare Gas2500xBlock at or after Gas50xBlock, or set \"gas2500xBlock\" to null in the chain config" {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("fork order hint survives an invalid schedule", func(t *testing.T) {
		// Both errors are present. The hint belongs to the fork-order error, so
		// the schedule - which no fork slot can repair - must not remove it.
		cfg := &ChainConfig{
			ChainID:                  big.NewInt(1234),
			TIPTRC21FeeBlock:         big.NewInt(0),
			Gas50xBlock:              big.NewInt(20),
			TIPXDCXMinerDisableBlock: big.NewInt(10),
			TRC21IssuerSMC:           TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:           TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC:   TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC:   TestnetChainConfig.LendingRegistrationSMC,
			XDPoS:                    TestXDPoSMockChainConfig.XDPoS.Clone(),
		}
		cfg.XDPoS.Gap = 0

		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrWrongForkSwitchOrder) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
		}
		if err == nil || !strings.Contains(err.Error(), `, or set "tipXDCXMinerDisableBlock" to null in the chain config`) {
			t.Fatalf("fork-order hint missing: %v", err)
		}
	})
	t.Run("gas2500x block requires gas50x block", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1234),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas2500xBlock:          big.NewInt(10),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
			Ethash:                 new(EthashConfig),
		}

		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrMissingForkSwitch) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrMissingForkSwitch)
		}
		if err == nil || err.Error() != "invalid chain config: missing fork switch: Gas50xBlock" {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("nil gas2500x block is accepted", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1234),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas50xBlock:            big.NewInt(20),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
			Ethash:                 new(EthashConfig),
		}

		if err := cfg.CheckConfigForkOrder(); err != nil {
			t.Fatalf("CheckConfigForkOrder rejected nil Gas2500xBlock: %v", err)
		}
	})
	t.Run("gas2500x block following eip1559 block is accepted", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1234),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas50xBlock:            big.NewInt(10),
			LondonBlock:            big.NewInt(10),
			EIP1559Block:           big.NewInt(20),
			Gas2500xBlock:          big.NewInt(30),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
			Ethash:                 new(EthashConfig),
		}
		declareStandardForkPrefix(cfg)

		if err := cfg.CheckConfigForkOrder(); err != nil {
			t.Fatalf("CheckConfigForkOrder rejected gas2500x after eip1559: %v", err)
		}
	})
	t.Run("gas2500x block must not take effect inside the basefee opcode window", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1234),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas50xBlock:            big.NewInt(10),
			LondonBlock:            big.NewInt(10),
			Gas2500xBlock:          big.NewInt(20),
			EIP1559Block:           big.NewInt(30),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
			Ethash:                 new(EthashConfig),
		}
		declareStandardForkPrefix(cfg)

		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrWrongForkSwitchOrder) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
		}
		if err == nil || err.Error() != "invalid chain config: wrong fork switch order: Gas2500xBlock 20 takes effect before EIP1559Block 30 fills the header base fee" {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("gas2500x block below london block is rejected when eip1559 is later", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1234),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas50xBlock:            big.NewInt(0),
			Gas2500xBlock:          big.NewInt(0),
			LondonBlock:            big.NewInt(10),
			EIP1559Block:           big.NewInt(20),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
			Ethash:                 new(EthashConfig),
		}
		declareStandardForkPrefix(cfg)

		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrWrongForkSwitchOrder) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
		}
		if err == nil || err.Error() != "invalid chain config: wrong fork switch order: Gas2500xBlock 0 takes effect before EIP1559Block 20 fills the header base fee" {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("gas2500x block is accepted when the basefee opcode window is empty", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1234),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas50xBlock:            big.NewInt(0),
			Gas2500xBlock:          big.NewInt(0),
			LondonBlock:            big.NewInt(10),
			EIP1559Block:           big.NewInt(10),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
			Ethash:                 new(EthashConfig),
		}
		declareStandardForkPrefix(cfg)

		if err := cfg.CheckConfigForkOrder(); err != nil {
			t.Fatalf("CheckConfigForkOrder rejected an empty basefee opcode window: %v", err)
		}
	})
	t.Run("gas2500x block without eip1559 block is rejected", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1234),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas50xBlock:            big.NewInt(10),
			LondonBlock:            big.NewInt(10),
			Gas2500xBlock:          big.NewInt(20),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
			Ethash:                 new(EthashConfig),
		}
		declareStandardForkPrefix(cfg)

		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrWrongForkSwitchOrder) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
		}
		if err == nil || err.Error() != "invalid chain config: wrong fork switch order: Gas2500xBlock 20 takes effect before EIP1559Block <nil> fills the header base fee" {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("gas2500x block without london block is accepted", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1234),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas50xBlock:            big.NewInt(10),
			Gas2500xBlock:          big.NewInt(20),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
			Ethash:                 new(EthashConfig),
		}

		if err := cfg.CheckConfigForkOrder(); err != nil {
			t.Fatalf("CheckConfigForkOrder rejected gas2500x without london: %v", err)
		}
	})
	t.Run("tiptrc21 fee block requires system contract addresses", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:          big.NewInt(1234),
			TIPTRC21FeeBlock: big.NewInt(0),
			Gas50xBlock:      big.NewInt(0),
			Ethash:           new(EthashConfig),
		}
		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrMissingForkSwitch) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrMissingForkSwitch)
		}
		if err == nil || !strings.Contains(err.Error(), "TRC21IssuerSMC") {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("built-in config", func(t *testing.T) {
		cfg := TestnetChainConfig.Clone()
		if err := cfg.CheckConfigForkOrder(); err != nil {
			t.Fatalf("ValidateForStartup failed for built-in config: %v", err)
		}
	})
	t.Run("xdpos v2 missing fails", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1234),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas50xBlock:            big.NewInt(0),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
			XDPoS: &XDPoSConfig{
				Epoch:                900,
				FoundationWalletAddr: TestnetChainConfig.XDPoS.FoundationWalletAddr,
				MaxMasternodesV2:     108,
			},
		}
		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrMissingForkSwitch) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrMissingForkSwitch)
		}
		if err == nil || !strings.Contains(err.Error(), "XDPoS.V2") {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("xdpos v2 current config missing fails", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1234),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas50xBlock:            big.NewInt(0),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
			XDPoS: &XDPoSConfig{
				Epoch:                900,
				FoundationWalletAddr: TestnetChainConfig.XDPoS.FoundationWalletAddr,
				MaxMasternodesV2:     108,
				V2: &V2{
					SwitchEpoch: 1,
					SwitchBlock: big.NewInt(900),
					AllConfigs: map[uint64]*V2Config{
						0: {SwitchRound: 0, MinePeriod: 2, TimeoutPeriod: 10},
					},
				},
			},
		}
		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrMissingForkSwitch) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrMissingForkSwitch)
		}
		if err == nil || !strings.Contains(err.Error(), "XDPoS.V2.CurrentConfig") {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("xdpos v2 all configs requires round zero entry", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1234),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas50xBlock:            big.NewInt(0),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
			XDPoS: &XDPoSConfig{
				Epoch:                900,
				FoundationWalletAddr: TestnetChainConfig.XDPoS.FoundationWalletAddr,
				MaxMasternodesV2:     108,
				V2: &V2{
					SwitchEpoch:   1,
					SwitchBlock:   big.NewInt(900),
					CurrentConfig: &V2Config{SwitchRound: 9, MinePeriod: 2, TimeoutPeriod: 10},
					AllConfigs: map[uint64]*V2Config{
						9: {SwitchRound: 9, MinePeriod: 2, TimeoutPeriod: 10},
					},
				},
			},
		}
		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrMissingForkSwitch) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrMissingForkSwitch)
		}
		if err == nil || !strings.Contains(err.Error(), "XDPoS.V2.AllConfigs[0]") {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("xdpos v2 all configs requires matching switch round", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1234),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas50xBlock:            big.NewInt(0),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
			XDPoS: &XDPoSConfig{
				Epoch:                900,
				FoundationWalletAddr: TestnetChainConfig.XDPoS.FoundationWalletAddr,
				MaxMasternodesV2:     108,
				V2: &V2{
					SwitchEpoch:   1,
					SwitchBlock:   big.NewInt(900),
					CurrentConfig: &V2Config{SwitchRound: 0, MinePeriod: 2, TimeoutPeriod: 10},
					AllConfigs: map[uint64]*V2Config{
						0:  {SwitchRound: 0, MinePeriod: 2, TimeoutPeriod: 10},
						10: {SwitchRound: 9, MinePeriod: 2, TimeoutPeriod: 10},
					},
				},
			},
		}
		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrWrongForkSwitchOrder) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
		}
		if err == nil || !strings.Contains(err.Error(), "XDPoS.V2.AllConfigs[10].SwitchRound") {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("xdpos v2 current config must match scheduled entry", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1234),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas50xBlock:            big.NewInt(0),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
			XDPoS: &XDPoSConfig{
				Epoch:                900,
				FoundationWalletAddr: TestnetChainConfig.XDPoS.FoundationWalletAddr,
				MaxMasternodesV2:     108,
				V2: &V2{
					SwitchEpoch:   1,
					SwitchBlock:   big.NewInt(900),
					CurrentConfig: &V2Config{SwitchRound: 0, MinePeriod: 3, TimeoutPeriod: 10, ExpTimeoutConfig: ExpTimeoutConfig{Base: 1}},
					AllConfigs: map[uint64]*V2Config{
						0: {SwitchRound: 0, MinePeriod: 2, TimeoutPeriod: 10, ExpTimeoutConfig: ExpTimeoutConfig{Base: 1}},
					},
				},
			},
		}
		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrWrongForkSwitchOrder) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
		}
		if err == nil || !strings.Contains(err.Error(), "XDPoS.V2.CurrentConfig") {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("xdpos v2 switch block must align with epoch", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1234),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas50xBlock:            big.NewInt(0),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
			XDPoS: &XDPoSConfig{
				Epoch:                900,
				Gap:                  450,
				FoundationWalletAddr: TestnetChainConfig.XDPoS.FoundationWalletAddr,
				MaxMasternodesV2:     108,
				V2: &V2{
					SwitchEpoch:   1,
					SwitchBlock:   big.NewInt(901),
					CurrentConfig: &V2Config{SwitchRound: 0, MinePeriod: 2, TimeoutPeriod: 10, ExpTimeoutConfig: ExpTimeoutConfig{Base: 1}},
					AllConfigs: map[uint64]*V2Config{
						0: {SwitchRound: 0, MinePeriod: 2, TimeoutPeriod: 10, ExpTimeoutConfig: ExpTimeoutConfig{Base: 1}},
					},
				},
			},
		}
		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrWrongForkSwitchOrder) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
		}
		if err == nil || !strings.Contains(err.Error(), "XDPoS.V2.SwitchBlock") {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("xdpos v2 exp timeout config must be sane", func(t *testing.T) {
		cfg := &ChainConfig{
			ChainID:                big.NewInt(1234),
			TIPTRC21FeeBlock:       big.NewInt(0),
			Gas50xBlock:            big.NewInt(0),
			TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
			XDPoS: &XDPoSConfig{
				Epoch:                900,
				FoundationWalletAddr: TestnetChainConfig.XDPoS.FoundationWalletAddr,
				MaxMasternodesV2:     108,
				V2: &V2{
					SwitchEpoch: 1,
					SwitchBlock: big.NewInt(900),
					CurrentConfig: &V2Config{
						SwitchRound:   0,
						MinePeriod:    2,
						TimeoutPeriod: 10,
						ExpTimeoutConfig: ExpTimeoutConfig{
							Base:        2,
							MaxExponent: 32,
						},
					},
					AllConfigs: map[uint64]*V2Config{
						0: {
							SwitchRound:   0,
							MinePeriod:    2,
							TimeoutPeriod: 10,
							ExpTimeoutConfig: ExpTimeoutConfig{
								Base:        2,
								MaxExponent: 32,
							},
						},
					},
				},
			},
		}
		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrWrongForkSwitchOrder) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
		}
		if err == nil || !strings.Contains(err.Error(), "XDPoS.V2.CurrentConfig.ExpTimeoutConfig") {
			t.Fatalf("unexpected error string: %v", err)
		}
	})
	t.Run("missing system contract addresses fail", func(t *testing.T) {
		tests := []struct {
			name      string
			mutate    func(*ChainConfig)
			wantField string
		}{
			{
				name: "missing trc21 issuer",
				mutate: func(cfg *ChainConfig) {
					cfg.TRC21IssuerSMC = common.Address{}
				},
				wantField: "TRC21IssuerSMC",
			},
			{
				name: "missing xdcx listing",
				mutate: func(cfg *ChainConfig) {
					cfg.XDCXListingSMC = common.Address{}
				},
				wantField: "XDCXListingSMC",
			},
			{
				name: "missing relayer registration",
				mutate: func(cfg *ChainConfig) {
					cfg.RelayerRegistrationSMC = common.Address{}
				},
				wantField: "RelayerRegistrationSMC",
			},
			{
				name: "missing lending registration",
				mutate: func(cfg *ChainConfig) {
					cfg.LendingRegistrationSMC = common.Address{}
				},
				wantField: "LendingRegistrationSMC",
			},
		}

		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				cfg := TestnetChainConfig.Clone()
				test.mutate(cfg)

				err := cfg.CheckConfigForkOrder()
				if !errors.Is(err, ErrMissingForkSwitch) {
					t.Fatalf("unexpected error: have %v want %v", err, ErrMissingForkSwitch)
				}
				if err == nil || !strings.Contains(err.Error(), test.wantField) {
					t.Fatalf("unexpected error string: %v", err)
				}
			})
		}
	})
	t.Run("missing foundation wallet fails", func(t *testing.T) {
		cfg := TestnetChainConfig.Clone()
		cfg.XDPoS.FoundationWalletAddr = common.Address{}

		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrMissingForkSwitch) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrMissingForkSwitch)
		}
		if err == nil || !strings.Contains(err.Error(), "XDPoS.FoundationWalletAddr") {
			t.Fatalf("unexpected error string: %v", err)
		}
	})

	tests := []struct {
		name      string
		mutate    func(*ChainConfig)
		wantField string
	}{
		{
			name: "eip150 before tip2019",
			mutate: func(cfg *ChainConfig) {
				cfg.EIP150Block = big.NewInt(cfg.TIP2019Block.Int64() - 1)
			},
			wantField: "TIP2019Block",
		},
		{
			name: "eip155 before eip150",
			mutate: func(cfg *ChainConfig) {
				cfg.EIP155Block = big.NewInt(cfg.EIP150Block.Int64() - 1)
			},
			wantField: "EIP150Block",
		},
		{
			name: "byzantium before eip158",
			mutate: func(cfg *ChainConfig) {
				cfg.ByzantiumBlock = big.NewInt(cfg.EIP158Block.Int64() - 1)
			},
			wantField: "EIP158Block",
		},
		{
			name: "tip signing before byzantium",
			mutate: func(cfg *ChainConfig) {
				cfg.TIPSigningBlock = big.NewInt(cfg.ByzantiumBlock.Int64() - 1)
			},
			wantField: "ByzantiumBlock",
		},
		{
			name: "tip randomize before tip signing",
			mutate: func(cfg *ChainConfig) {
				cfg.TIPRandomizeBlock = big.NewInt(cfg.TIPSigningBlock.Int64() - 1)
			},
			wantField: "TIPSigningBlock",
		},
		{
			name: "tip increase masternodes before tip randomize",
			mutate: func(cfg *ChainConfig) {
				cfg.TIPIncreaseMasternodesBlock = big.NewInt(cfg.TIPRandomizeBlock.Int64() - 1)
			},
			wantField: "TIPRandomizeBlock",
		},
		{
			name: "miner disable before gas50x",
			mutate: func(cfg *ChainConfig) {
				cfg.BerlinBlock = nil
				cfg.LondonBlock = nil
				cfg.MergeBlock = nil
				cfg.ShanghaiBlock = nil
				cfg.TIPXDCXMinerDisableBlock = big.NewInt(cfg.Gas50xBlock.Int64() - 1)
			},
			wantField: "Gas50xBlock",
		},
		{
			name: "receiver disable before miner disable",
			mutate: func(cfg *ChainConfig) {
				cfg.TIPXDCXReceiverDisableBlock = big.NewInt(cfg.TIPXDCXMinerDisableBlock.Int64() - 1)
			},
			wantField: "TIPXDCXMinerDisableBlock",
		},
		{
			name: "berlin before trc21",
			mutate: func(cfg *ChainConfig) {
				cfg.BerlinBlock = big.NewInt(cfg.TIPTRC21FeeBlock.Int64() - 1)
			},
			wantField: "TIPTRC21FeeBlock",
		},
		{
			name: "london before berlin",
			mutate: func(cfg *ChainConfig) {
				cfg.LondonBlock = big.NewInt(cfg.BerlinBlock.Int64() - 1)
			},
			wantField: "BerlinBlock",
		},
		{
			name: "merge before london",
			mutate: func(cfg *ChainConfig) {
				cfg.MergeBlock = big.NewInt(cfg.LondonBlock.Int64() - 1)
			},
			wantField: "LondonBlock",
		},
		{
			name: "shanghai before merge",
			mutate: func(cfg *ChainConfig) {
				cfg.ShanghaiBlock = big.NewInt(cfg.MergeBlock.Int64() - 1)
			},
			wantField: "MergeBlock",
		},
		{
			name: "eip1559 before shanghai",
			mutate: func(cfg *ChainConfig) {
				cfg.TIPXDCXMinerDisableBlock = nil
				cfg.TIPXDCXReceiverDisableBlock = nil
				cfg.EIP1559Block = big.NewInt(cfg.ShanghaiBlock.Int64() - 1)
			},
			wantField: "ShanghaiBlock",
		},
		{
			name: "cancun before eip1559",
			mutate: func(cfg *ChainConfig) {
				cfg.CancunBlock = big.NewInt(cfg.EIP1559Block.Int64() - 1)
			},
			wantField: "EIP1559Block",
		},
		{
			name: "dynamic gas limit before cancun",
			mutate: func(cfg *ChainConfig) {
				cfg.DynamicGasLimitBlock = big.NewInt(cfg.CancunBlock.Int64() - 1)
			},
			wantField: "CancunBlock",
		},
		{
			name: "upgrade reward before dynamic gas limit",
			mutate: func(cfg *ChainConfig) {
				cfg.TIPFixedRewardBlock = big.NewInt(cfg.DynamicGasLimitBlock.Int64() - 1)
			},
			wantField: "DynamicGasLimitBlock",
		},
		{
			name: "upgrade penalty before upgrade reward",
			mutate: func(cfg *ChainConfig) {
				cfg.TIPUpgradePenaltyBlock = big.NewInt(cfg.TIPFixedRewardBlock.Int64() - 1)
			},
			wantField: "TIPFixedRewardBlock",
		},
		{
			name: "prague before upgrade penalty",
			mutate: func(cfg *ChainConfig) {
				cfg.PragueBlock = big.NewInt(cfg.TIPUpgradePenaltyBlock.Int64() - 1)
			},
			wantField: "TIPUpgradePenaltyBlock",
		},
		{
			name: "osaka before prague",
			mutate: func(cfg *ChainConfig) {
				cfg.OsakaBlock = big.NewInt(cfg.PragueBlock.Int64() - 1)
			},
			wantField: "PragueBlock",
		},
		{
			name: "amsterdam before osaka",
			mutate: func(cfg *ChainConfig) {
				cfg.OsakaBlock = big.NewInt(cfg.PragueBlock.Int64())
				cfg.AmsterdamBlock = big.NewInt(cfg.OsakaBlock.Int64() - 1)
			},
			wantField: "OsakaBlock",
		},
		{
			name: "amsterdam without osaka",
			mutate: func(cfg *ChainConfig) {
				cfg.AmsterdamBlock = big.NewInt(cfg.PragueBlock.Int64())
			},
			wantField: "OsakaBlock",
		},
		{
			name: "epoch halving before osaka",
			mutate: func(cfg *ChainConfig) {
				cfg.OsakaBlock = big.NewInt(cfg.PragueBlock.Int64())
				cfg.TIPEpochHalvingBlock = big.NewInt(cfg.OsakaBlock.Int64() - 1)
			},
			wantField: "OsakaBlock",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := TestnetChainConfig.Clone()
			test.mutate(cfg)

			err := cfg.CheckConfigForkOrder()
			if !errors.Is(err, ErrWrongForkSwitchOrder) {
				t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
			}
			if err == nil || !strings.Contains(err.Error(), test.wantField) {
				t.Fatalf("unexpected error string: %v", err)
			}
		})
	}
}

func TestChainConfigCloneDeepCopiesNestedConfig(t *testing.T) {
	original := &ChainConfig{
		ChainID:                     big.NewInt(50),
		TIP2019Block:                big.NewInt(10),
		Gas50xBlock:                 big.NewInt(15),
		TIPXDCXMinerDisableBlock:    big.NewInt(20),
		TIPXDCXReceiverDisableBlock: big.NewInt(25),
		OsakaBlock:                  big.NewInt(30),
		Ethash:                      new(EthashConfig),
		XDPoS: &XDPoSConfig{
			V2: &V2{
				SwitchEpoch: 12,
				SwitchBlock: big.NewInt(99),
				CurrentConfig: &V2Config{
					SwitchRound: 1,
				},
				AllConfigs: map[uint64]*V2Config{
					1: {SwitchRound: 1},
				},
			},
		},
	}
	original.XDPoS.V2.BuildConfigIndex()

	clone := original.Clone()
	if assert.NotNil(t, clone) {
		assert.NotSame(t, original, clone)
		assert.NotSame(t, original.ChainID, clone.ChainID)
		assert.NotSame(t, original.TIP2019Block, clone.TIP2019Block)
		assert.NotSame(t, original.Gas50xBlock, clone.Gas50xBlock)
		assert.NotSame(t, original.TIPXDCXMinerDisableBlock, clone.TIPXDCXMinerDisableBlock)
		assert.NotSame(t, original.TIPXDCXReceiverDisableBlock, clone.TIPXDCXReceiverDisableBlock)
		assert.NotSame(t, original.OsakaBlock, clone.OsakaBlock)
		assert.NotSame(t, original.XDPoS, clone.XDPoS)
		assert.NotSame(t, original.XDPoS.V2, clone.XDPoS.V2)
		assert.NotSame(t, original.XDPoS.V2.SwitchBlock, clone.XDPoS.V2.SwitchBlock)
		assert.NotSame(t, original.XDPoS.V2.CurrentConfig, clone.XDPoS.V2.CurrentConfig)
		assert.NotSame(t, original.XDPoS.V2.AllConfigs[1], clone.XDPoS.V2.AllConfigs[1])

		clone.ChainID.SetInt64(999)
		clone.Gas50xBlock.SetInt64(1)
		clone.XDPoS.V2.SwitchBlock.SetInt64(123)
		clone.XDPoS.V2.CurrentConfig.SwitchRound = 7
		cloneIndex := clone.XDPoS.V2.ConfigIndex()
		cloneIndex[0] = 77

		assert.Equal(t, int64(50), original.ChainID.Int64())
		assert.Equal(t, int64(15), original.Gas50xBlock.Int64())
		assert.Equal(t, int64(99), original.XDPoS.V2.SwitchBlock.Int64())
		assert.Equal(t, uint64(1), original.XDPoS.V2.CurrentConfig.SwitchRound)
		assert.Equal(t, []uint64{1}, original.XDPoS.V2.ConfigIndex())
	}
}

func TestChainConfigClonePreservesNilBigIntFields(t *testing.T) {
	original := &ChainConfig{}

	clone := original.Clone()
	if clone == nil {
		t.Fatal("expected clone for non-nil config")
	}
	if clone == original {
		t.Fatal("expected distinct config clone")
	}
	if clone.ChainID != nil {
		t.Fatalf("expected nil ChainID, got %v", clone.ChainID)
	}
	if clone.OsakaBlock != nil {
		t.Fatalf("expected nil OsakaBlock, got %v", clone.OsakaBlock)
	}
	if clone.TIP2019Block != nil {
		t.Fatalf("expected nil TIP2019Block, got %v", clone.TIP2019Block)
	}
}

func TestChainConfigSemanticEqualIgnoresJSONPresence(t *testing.T) {
	left := XDCMainnetChainConfig.CloneForBackfill()
	right := XDCMainnetChainConfig.Clone()

	if !left.Equal(right) {
		t.Fatalf("expected semantic equality to ignore JSON presence: left=%v right=%v", left, right)
	}
}

func TestChainConfigMarshalJSONOmitsInferredZeroValueFields(t *testing.T) {
	cfg := (&ChainConfig{
		ChainID:        big.NewInt(51),
		DAOForkBlock:   big.NewInt(0),
		DAOForkSupport: false,
		Ethash:         new(EthashConfig),
	}).CloneForBackfill()

	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("failed to marshal inferred config: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &raw); err != nil {
		t.Fatalf("failed to inspect marshaled config: %v", err)
	}
	if _, ok := raw["daoForkSupport"]; ok {
		t.Fatalf("expected inferred false daoForkSupport to remain omitted, have %s", encoded)
	}
	if _, ok := raw["daoForkBlock"]; !ok {
		t.Fatalf("expected declared daoForkBlock to remain present, have %s", encoded)
	}
}

func TestChainConfigCloneForJSONOmitsRuntimeOnlyJSONPresence(t *testing.T) {
	cfg := (&ChainConfig{
		ChainID:        big.NewInt(51),
		DAOForkBlock:   big.NewInt(0),
		DAOForkSupport: false,
		Ethash:         new(EthashConfig),
	}).CloneForBackfill().CloneForJSON()

	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("failed to marshal plain config: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &raw); err != nil {
		t.Fatalf("failed to inspect marshaled config: %v", err)
	}
	if _, ok := raw["daoForkSupport"]; ok {
		t.Fatalf("expected runtime-only JSON presence to be stripped, have %s", encoded)
	}
	if _, ok := raw["daoForkBlock"]; !ok {
		t.Fatalf("expected declared daoForkBlock to remain present, have %s", encoded)
	}
}

func TestChainConfigUnmarshalJSONResetsRuntimeOnlyMetadata(t *testing.T) {
	cfg := &ChainConfig{}
	cfg.SetBuiltInGenesisOverride(true)
	cfg.runtime.json.startInferredTracking()
	cfg.runtime.json.mark("homesteadBlock")

	raw := []byte(`{"chainId":51,"daoForkSupport":false,"ethash":{}}`)
	if err := json.Unmarshal(raw, cfg); err != nil {
		t.Fatalf("failed to unmarshal chain config: %v", err)
	}
	if cfg.hasBuiltInGenesisOverride() {
		t.Fatal("expected unmarshal to clear built-in genesis override marker")
	}
	if !cfg.runtime.json.tracked || !cfg.runtime.json.preserve {
		t.Fatalf("expected unmarshal to recapture JSON field presence, have %+v", cfg.runtime.json)
	}
	if cfg.runtime.json.isMissing("chainId", true) {
		t.Fatal("expected chainId presence to be captured from JSON")
	}
	if !cfg.runtime.json.isMissing("homesteadBlock", false) {
		t.Fatal("expected stale pre-unmarshal presence state to be discarded")
	}
}

func TestGatherForksIncludesXDPoSV2SwitchBlock(t *testing.T) {
	config := &ChainConfig{
		HomesteadBlock: big.NewInt(0),
		BerlinBlock:    big.NewInt(1000),
		EIP1559Block:   big.NewInt(1000),
		XDPoS: &XDPoSConfig{V2: &V2{
			SwitchBlock: big.NewInt(1500),
		}},
	}
	// BerlinBlock and EIP1559Block are distinct fork fields that intentionally
	// share the same height here; GatherForks must collapse that cross-field
	// duplicate into a single block entry before appending the nested XDPoS V2 switch.
	assert.Equal(t, []uint64{1000, 1500}, config.GatherForks())
}

// TestXDCNetworkConfigsGatherForks pins GatherForks for the three built-in
// XDC networks whose Constantinople/Petersburg/Istanbul slots are declared
// by this change; LocalnetChainConfig keeps the trio nil and is pinned by
// TestXDCChainConfigsDeclareForkBlocks instead.
func TestXDCNetworkConfigsGatherForks(t *testing.T) {
	// ConstantinopleBlock, PetersburgBlock and IstanbulBlock now declare
	// the same height as TIPXDCXCancellationFeeBlock. Petersburg and
	// Istanbul were already aliased to that height at runtime, while
	// Constantinople never had one. GatherForks collapses the duplicate
	// heights, so the list - and therefore the fork id and the handshake
	// filter - must stay byte-identical to the pre-declaration config.
	tests := []struct {
		name   string
		config *ChainConfig
		want   []uint64
	}{
		{
			name:   "XDCMainnetChainConfig",
			config: XDCMainnetChainConfig,
			want:   []uint64{1, 2, 3, 4, 3000000, 3464000, 5000000, 38383838, 76321000, 80370000, 80370900, 98800200, 98802000},
		},
		{
			name:   "TestnetChainConfig",
			config: TestnetChainConfig,
			want:   []uint64{1, 2, 3, 4, 3000000, 3464000, 5000000, 23779191, 56828700, 61290000, 66825000, 71550000, 71551800, 83600000, 84333000, 84733000, 87065000},
		},
		{
			name:   "DevnetChainConfig",
			config: DevnetChainConfig,
			want:   []uint64{2700, 25000, 50000, 1218600, 1782900, 2178900},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, test.config.GatherForks())
		})
	}
}

// TestActiveForksReturnsAscendingASCIIOrder pins the production ordering: the
// names come out in ascending ASCII order, the order the mirror sorts into and
// the order the docs for the RPC field promise.
func TestActiveForksReturnsAscendingASCIIOrder(t *testing.T) {
	config := &ChainConfig{
		HomesteadBlock:           big.NewInt(1),
		ByzantiumBlock:           big.NewInt(1),
		BerlinBlock:              big.NewInt(1),
		EIP150Block:              big.NewInt(1),
		EIP1559Block:             big.NewInt(1),
		Gas2500xBlock:            big.NewInt(1),
		TIP2019Block:             big.NewInt(1),
		TIPEpochHalvingBlock:     big.NewInt(1),
		TIPTRC21FeeBlock:         big.NewInt(1),
		TIPXDCXBlock:             big.NewInt(1),
		TIPXDCXMinerDisableBlock: big.NewInt(1),
		DynamicGasLimitBlock:     big.NewInt(1),
		AmsterdamBlock:           big.NewInt(1),
		XDPoS: &XDPoSConfig{V2: &V2{
			SwitchBlock: big.NewInt(1),
		}},
	}

	assert.Equal(t, []string{
		"Amsterdam",
		"Berlin",
		"Byzantium",
		"DynamicGasLimit",
		"EIP1559",
		"Gas2500x",
		"Homestead",
		"TIP2019",
		"TIPEpochHalving",
		"TIPTRC21Fee",
		"TIPXDCX",
		"TIPXDCXReceiver",
		"TangerineWhistle",
		"XDCxDisable",
		"XDPoSV2",
	}, config.ActiveForks(big.NewInt(1)))
}

func BenchmarkGatherForks(b *testing.B) {
	config := &ChainConfig{
		HomesteadBlock:              big.NewInt(0),
		DAOForkBlock:                big.NewInt(1),
		EIP150Block:                 big.NewInt(2),
		EIP155Block:                 big.NewInt(3),
		EIP158Block:                 big.NewInt(4),
		ByzantiumBlock:              big.NewInt(5),
		ConstantinopleBlock:         big.NewInt(6),
		PetersburgBlock:             big.NewInt(7),
		IstanbulBlock:               big.NewInt(8),
		TIP2019Block:                big.NewInt(9),
		TIPSigningBlock:             big.NewInt(10),
		TIPRandomizeBlock:           big.NewInt(11),
		TIPIncreaseMasternodesBlock: big.NewInt(12),
		DenylistBlock:               big.NewInt(13),
		TIPNoHalvingMNRewardBlock:   big.NewInt(14),
		TIPXDCXBlock:                big.NewInt(15),
		TIPXDCXLendingBlock:         big.NewInt(16),
		TIPXDCXCancellationFeeBlock: big.NewInt(17),
		TIPTRC21FeeBlock:            big.NewInt(18),
		Gas50xBlock:                 big.NewInt(19),
		BerlinBlock:                 big.NewInt(20),
		LondonBlock:                 big.NewInt(21),
		MergeBlock:                  big.NewInt(22),
		ShanghaiBlock:               big.NewInt(23),
		TIPXDCXMinerDisableBlock:    big.NewInt(24),
		TIPXDCXReceiverDisableBlock: big.NewInt(25),
		EIP1559Block:                big.NewInt(26),
		CancunBlock:                 big.NewInt(27),
		PragueBlock:                 big.NewInt(28),
		OsakaBlock:                  big.NewInt(29),
		DynamicGasLimitBlock:        big.NewInt(30),
		TIPFixedRewardBlock:         big.NewInt(31),
		TIPUpgradePenaltyBlock:      big.NewInt(32),
		TIPEpochHalvingBlock:        big.NewInt(33),
		XDPoS: &XDPoSConfig{V2: &V2{
			SwitchBlock: big.NewInt(34),
		}},
	}

	b.Run("current", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = config.GatherForks()
		}
	})
	b.Run("legacy_reflection", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = gatherForksLegacyReflection(config)
		}
	})
}

func BenchmarkActiveForks(b *testing.B) {
	config := &ChainConfig{
		HomesteadBlock:              big.NewInt(0),
		DAOForkBlock:                big.NewInt(1),
		EIP150Block:                 big.NewInt(2),
		EIP155Block:                 big.NewInt(3),
		EIP158Block:                 big.NewInt(4),
		ByzantiumBlock:              big.NewInt(5),
		ConstantinopleBlock:         big.NewInt(6),
		PetersburgBlock:             big.NewInt(7),
		IstanbulBlock:               big.NewInt(8),
		TIP2019Block:                big.NewInt(9),
		TIPSigningBlock:             big.NewInt(10),
		TIPRandomizeBlock:           big.NewInt(11),
		TIPIncreaseMasternodesBlock: big.NewInt(12),
		DenylistBlock:               big.NewInt(13),
		TIPNoHalvingMNRewardBlock:   big.NewInt(14),
		TIPXDCXBlock:                big.NewInt(15),
		TIPXDCXLendingBlock:         big.NewInt(16),
		TIPXDCXCancellationFeeBlock: big.NewInt(17),
		TIPTRC21FeeBlock:            big.NewInt(18),
		Gas50xBlock:                 big.NewInt(19),
		Gas2500xBlock:               big.NewInt(19),
		BerlinBlock:                 big.NewInt(20),
		LondonBlock:                 big.NewInt(21),
		MergeBlock:                  big.NewInt(22),
		ShanghaiBlock:               big.NewInt(23),
		TIPXDCXMinerDisableBlock:    big.NewInt(24),
		TIPXDCXReceiverDisableBlock: big.NewInt(40),
		EIP1559Block:                big.NewInt(26),
		CancunBlock:                 big.NewInt(27),
		PragueBlock:                 big.NewInt(28),
		OsakaBlock:                  big.NewInt(29),
		DynamicGasLimitBlock:        big.NewInt(30),
		TIPFixedRewardBlock:         big.NewInt(31),
		TIPUpgradePenaltyBlock:      big.NewInt(32),
		TIPEpochHalvingBlock:        big.NewInt(33),
		XDPoS: &XDPoSConfig{V2: &V2{
			SwitchBlock: big.NewInt(34),
		}},
	}
	block := big.NewInt(35)

	b.Run("current", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = config.ActiveForks(block)
		}
	})
	b.Run("legacy_map_sort", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = activeForksLegacyMapSort(config, block)
		}
	})
}

func gatherForksLegacyReflection(c *ChainConfig) []uint64 {
	kind := reflect.TypeFor[ChainConfig]()
	conf := reflect.ValueOf(c).Elem()
	forksByBlock := make([]uint64, 0)
	for i := 0; i < kind.NumField(); i++ {
		field := kind.Field(i)
		if !strings.HasSuffix(field.Name, "Block") {
			continue
		}
		if field.Type == reflect.TypeFor[*big.Int]() {
			if rule := conf.Field(i).Interface().(*big.Int); rule != nil {
				forksByBlock = append(forksByBlock, rule.Uint64())
			}
		}
	}
	if c.XDPoS != nil && c.XDPoS.V2 != nil && c.XDPoS.V2.SwitchBlock != nil {
		forksByBlock = append(forksByBlock, c.XDPoS.V2.SwitchBlock.Uint64())
	}
	slices.Sort(forksByBlock)
	forksByBlock = slices.Compact(forksByBlock)
	if len(forksByBlock) > 0 && forksByBlock[0] == 0 {
		forksByBlock = forksByBlock[1:]
	}
	return forksByBlock
}

func activeForksLegacyMapSort(c *ChainConfig, block *big.Int) []string {
	features := map[string]bool{
		"Homestead":              c.IsHomestead(block),
		"DAO":                    c.IsDAOFork(block),
		"TIP2019":                c.IsTIP2019(block),
		"TangerineWhistle":       c.IsEIP150(block),
		"SpuriousDragon":         c.IsEIP155(block),
		"EIP158":                 c.IsEIP158(block),
		"Byzantium":              c.IsByzantium(block),
		"Constantinople":         c.IsConstantinople(block),
		"Petersburg":             c.IsPetersburg(block),
		"Istanbul":               c.IsIstanbul(block),
		"TIPSigning":             c.IsTIPSigning(block),
		"TIPRandomize":           c.IsTIPRandomize(block),
		"TIPIncreaseMasternodes": c.IsTIPIncreaseMasternodes(block),
		"Denylist":               c.IsDenylist(block),
		"TIPNoHalvingMNReward":   c.IsTIPNoHalvingMNReward(block),
		"TIPXDCX":                c.IsTIPXDCX(block),
		"TIPXDCXLending":         c.IsTIPXDCXLending(block),
		"TIPXDCXCancellationFee": c.IsTIPXDCXCancellationFee(block),
		"TIPTRC21Fee":            c.IsTIPTRC21Fee(block),
		"Berlin":                 c.IsBerlin(block),
		"London":                 c.IsLondon(block),
		"Merge":                  c.IsMerge(block),
		"Shanghai":               c.IsShanghai(block),
		"Gas2500x":               c.IsGas2500x(block),
		"Gas50x":                 c.IsGas50x(block),
		"XDPoSV2":                c.IsXDPoSV2(block),
		"TIPXDCXMiner":           c.IsTIPXDCXMiner(block),
		"TIPXDCXReceiver":        c.IsTIPXDCXReceiver(block),
		"XDCxDisable":            c.IsXDCxDisable(block),
		"EIP1559":                c.IsEIP1559(block),
		"TIPBaseFeeBurn":         c.IsTIPBaseFeeBurn(block),
		"Cancun":                 c.IsCancun(block),
		"DynamicGasLimit":        c.IsDynamicGasLimit(block),
		"TIPFixedReward":         c.IsTIPFixedReward(block),
		"TIPUpgradePenalty":      c.IsTIPUpgradePenalty(block),
		"TIPEpochHalving":        c.IsTIPEpochHalving(block),
		"TIPProportionalReward":  c.IsTIPProportionalReward(block),
		"TIPFoundationWallet":    c.IsTIPFoundationWallet(block),
		"TIPValidatorOrder":      c.IsTIPValidatorOrder(block),
		"TIPRandomizeDisable":    c.IsTIPRandomizeDisable(block),
		"TIPSignTxRules":         c.IsTIPSignTxRules(block),
		"Prague":                 c.IsPrague(block),
		"Osaka":                  c.IsOsaka(block),
		"Amsterdam":              c.IsAmsterdam(block),
	}
	activeForks := make([]string, 0)
	for fork, active := range features {
		if active {
			activeForks = append(activeForks, fork)
		}
	}
	slices.Sort(activeForks)
	return activeForks
}

// TestActiveForksLegacyMirrorMatchesActiveForks pins the benchmark-only mirror
// to the production list, so the benchmark keeps comparing implementations that
// enumerate the same forks in the same order.
func TestActiveForksLegacyMirrorMatchesActiveForks(t *testing.T) {
	newConfig := func() *ChainConfig {
		config := TestChainConfig.Clone()
		for _, field := range chainConfigForkBlockFields {
			field.set(config, big.NewInt(0))
		}
		config.XDPoS = &XDPoSConfig{V2: &V2{SwitchBlock: big.NewInt(0)}}
		return config
	}
	block := big.NewInt(1)

	// Scheduling the two Disable fork blocks turns TIPXDCXMiner and
	// TIPXDCXReceiver off and XDCxDisable on, so one config cannot activate every
	// name; the two runs below cover all of them between them.
	config := newConfig()
	first := config.ActiveForks(block)
	assert.Equal(t, first, activeForksLegacyMapSort(config, block))
	assert.Less(t, slices.Index(first, "TIP2019"), slices.Index(first, "TIPBaseFeeBurn"))
	assert.Less(t, slices.Index(first, "TIPBaseFeeBurn"), slices.Index(first, "TIPEpochHalving"))
	assert.Contains(t, first, "XDCxDisable")
	assert.NotContains(t, first, "TIPXDCXMiner")
	assert.NotContains(t, first, "TIPXDCXReceiver")

	config = newConfig()
	config.TIPXDCXMinerDisableBlock = nil
	config.TIPXDCXReceiverDisableBlock = nil
	second := config.ActiveForks(block)
	assert.Equal(t, second, activeForksLegacyMapSort(config, block))
	assert.Contains(t, second, "TIPXDCXMiner")
	assert.Contains(t, second, "TIPXDCXReceiver")
	assert.NotContains(t, second, "XDCxDisable")

	covered := make(map[string]struct{}, len(first)+len(second))
	firstSet := make(map[string]struct{}, len(first))
	for _, name := range first {
		covered[name] = struct{}{}
		firstSet[name] = struct{}{}
	}
	secondSet := make(map[string]struct{}, len(second))
	for _, name := range second {
		covered[name] = struct{}{}
		secondSet[name] = struct{}{}
	}
	// Every top-level fork field contributes one name, except that TIPXDCXBlock
	// contributes three (TIPXDCX, TIPXDCXMiner, TIPXDCXReceiver) and
	// TIPXDCXReceiverDisableBlock only gates TIPXDCXReceiver without
	// contributing one; that nets +1. XDPoSV2 is driven by XDPoS.V2 rather than
	// a top-level field, making the total len(chainConfigForkBlockFields) + 2.
	wantNames := len(chainConfigForkBlockFields) + 2
	assert.Len(t, covered, wantNames, "the two runs must cover every fork name")

	// Pinning the symmetric difference pins which names each run contributes:
	// every name outside this pair is active in both runs, so a name that moves
	// from one run to the other cannot slip past the union length above.
	onlyFirst := make(map[string]struct{}, len(first))
	for _, name := range first {
		if _, ok := secondSet[name]; !ok {
			onlyFirst[name] = struct{}{}
		}
	}
	onlySecond := make(map[string]struct{}, len(second))
	for _, name := range second {
		if _, ok := firstSet[name]; !ok {
			onlySecond[name] = struct{}{}
		}
	}
	assert.Equal(t, map[string]struct{}{"XDCxDisable": {}}, onlyFirst, "only XDCxDisable belongs to run 1 alone")
	assert.Equal(t, map[string]struct{}{"TIPXDCXMiner": {}, "TIPXDCXReceiver": {}}, onlySecond, "only the two TIPXDCX names belong to run 2 alone")
}

func TestChainConfigStringIncludesAllFields(t *testing.T) {
	config := &ChainConfig{
		ChainID:                     big.NewInt(1),
		HomesteadBlock:              big.NewInt(2),
		DAOForkBlock:                big.NewInt(3),
		DAOForkSupport:              true,
		EIP150Block:                 big.NewInt(4),
		EIP155Block:                 big.NewInt(5),
		EIP158Block:                 big.NewInt(6),
		ByzantiumBlock:              big.NewInt(7),
		ConstantinopleBlock:         big.NewInt(8),
		PetersburgBlock:             big.NewInt(9),
		IstanbulBlock:               big.NewInt(10),
		BerlinBlock:                 big.NewInt(11),
		LondonBlock:                 big.NewInt(12),
		MergeBlock:                  big.NewInt(13),
		ShanghaiBlock:               big.NewInt(14),
		EIP1559Block:                big.NewInt(15),
		CancunBlock:                 big.NewInt(16),
		PragueBlock:                 big.NewInt(17),
		OsakaBlock:                  big.NewInt(18),
		TIP2019Block:                big.NewInt(19),
		TIPSigningBlock:             big.NewInt(20),
		TIPRandomizeBlock:           big.NewInt(21),
		TIPIncreaseMasternodesBlock: big.NewInt(22),
		DenylistBlock:               big.NewInt(23),
		TIPNoHalvingMNRewardBlock:   big.NewInt(24),
		TIPXDCXBlock:                big.NewInt(25),
		TIPXDCXLendingBlock:         big.NewInt(26),
		TIPXDCXCancellationFeeBlock: big.NewInt(27),
		TIPTRC21FeeBlock:            big.NewInt(28),
		TIPXDCXMinerDisableBlock:    big.NewInt(29),
		TIPXDCXReceiverDisableBlock: big.NewInt(30),
		DynamicGasLimitBlock:        big.NewInt(31),
		TIPFixedRewardBlock:         big.NewInt(32),
		TIPUpgradePenaltyBlock:      big.NewInt(33),
		TIPEpochHalvingBlock:        big.NewInt(34),
		AmsterdamBlock:              big.NewInt(35),
		TIPProportionalRewardBlock:  big.NewInt(36),
		TRC21IssuerSMC:              common.HexToAddress("0x8c0faeb5C6bEd2129b8674F262Fd45c4e9468bee"),
		XDCXListingSMC:              common.HexToAddress("0xDE34dD0f536170993E8CFF639DdFfCF1A85D3E53"),
		RelayerRegistrationSMC:      common.HexToAddress("0x16c63b79f9C8784168103C0b74E6A59EC2de4a02"),
		LendingRegistrationSMC:      common.HexToAddress("0x7d761afd7ff65a79e4173897594a194e3c506e57"),
		Ethash:                      new(EthashConfig),
		Clique:                      &CliqueConfig{Period: 1, Epoch: 2},
		XDPoS: &XDPoSConfig{
			Period:               2,
			Epoch:                900,
			Reward:               5000,
			RewardCheckpoint:     900,
			Gap:                  450,
			FoundationWalletAddr: common.HexToAddress("0x0000000000000000000000000000000000000068"),
			V2: &V2{
				SwitchEpoch: 1,
				SwitchBlock: big.NewInt(900),
				CurrentConfig: &V2Config{
					MaxMasternodes: 18,
				},
			},
		},
	}

	got := config.String()
	assert.NotContains(t, got, "SchemaVersion:")

	encoded, err := json.Marshal(config)
	assert.NoError(t, err)
	assert.NotContains(t, string(encoded), "schemaVersion")

	for _, label := range []string{
		"ChainID:",
		"Homestead:",
		"DAOFork:",
		"DAOForkSupport:",
		"TIP2019:",
		"EIP150:",
		"EIP155:",
		"EIP158:",
		"Byzantium:",
		"Constantinople:",
		"Petersburg:",
		"Istanbul:",
		"TIPSigning:",
		"TIPRandomize:",
		"TIPIncreaseMasternodes:",
		"Denylist:",
		"TIPNoHalvingMNReward:",
		"TIPXDCX:",
		"TIPXDCXLending:",
		"TIPXDCXCancellationFee:",
		"TIPTRC21Fee:",
		"Berlin:",
		"London:",
		"Merge:",
		"Shanghai:",
		"TIPXDCXMinerDisable:",
		"TIPXDCXReceiverDisable:",
		"EIP1559:",
		"Cancun:",
		"DynamicGasLimit:",
		"TIPFixedReward:",
		"TIPUpgradePenalty:",
		"Prague:",
		"Osaka:",
		"Amsterdam:",
		"TIPEpochHalving:",
		"TIPProportionalReward:",
		"TRC21IssuerSMC:",
		"XDCXListingSMC:",
		"RelayerRegistrationSMC:",
		"LendingRegistrationSMC:",
		"Ethash:",
		"Clique:",
		"XDPoS:",
	} {
		assert.Contains(t, got, label)
	}
}

// TestChainConfigRenderingFollowsForkOrder pins the fork fields whose fork
// order entry and rendering order had diverged - the six that #2811 renumbered,
// plus TIP2019 and DAOFork - along with the Constantinople/Petersburg/Istanbul
// trio that #2777 moved after TIPXDCXCancellationFee, that anchor slot (without
// which the trio's position relative to it is not pinned), the TIPTRC21Fee slot
// that follows the trio, and TIPEpochHalving, the last pinned field in fork
// order. TIPProportionalRewardBlock is not pinned: it sits outside the linear
// order, so no fork position constrains where it renders. The expected order is
// read off chainConfigForkOrderFields, so a later renumbering carries the
// expectation with it instead of leaving the renderings behind.
func TestChainConfigRenderingFollowsForkOrder(t *testing.T) {
	pinned := map[string]struct{}{
		"TIP2019Block":                {},
		"DAOForkBlock":                {},
		"TIPXDCXCancellationFeeBlock": {},
		"ConstantinopleBlock":         {},
		"PetersburgBlock":             {},
		"IstanbulBlock":               {},
		"TIPTRC21FeeBlock":            {},
		"DynamicGasLimitBlock":        {},
		"TIPFixedRewardBlock":         {},
		"TIPUpgradePenaltyBlock":      {},
		"PragueBlock":                 {},
		"OsakaBlock":                  {},
		"AmsterdamBlock":              {},
		"TIPEpochHalvingBlock":        {},
	}
	var want []string
	for _, field := range chainConfigForkOrderFields {
		if _, ok := pinned[field.field.name]; ok {
			want = append(want, strings.TrimSuffix(field.field.name, "Block"))
		}
	}
	assert.Len(t, want, len(pinned), "the fork order must still cover every pinned fork")

	config := &ChainConfig{
		ChainID:                     big.NewInt(1),
		TIP2019Block:                big.NewInt(1),
		DAOForkBlock:                big.NewInt(2),
		TIPXDCXCancellationFeeBlock: big.NewInt(13),
		ConstantinopleBlock:         big.NewInt(10),
		PetersburgBlock:             big.NewInt(11),
		IstanbulBlock:               big.NewInt(12),
		TIPTRC21FeeBlock:            big.NewInt(14),
		DynamicGasLimitBlock:        big.NewInt(3),
		TIPFixedRewardBlock:         big.NewInt(4),
		TIPUpgradePenaltyBlock:      big.NewInt(5),
		PragueBlock:                 big.NewInt(6),
		OsakaBlock:                  big.NewInt(7),
		AmsterdamBlock:              big.NewInt(8),
		TIPEpochHalvingBlock:        big.NewInt(9),
		TIPProportionalRewardBlock:  big.NewInt(15),
	}
	for _, rendering := range []struct {
		name   string
		prefix string
		text   string
		label  func(string) string
	}{
		{name: "String", prefix: ", ", text: config.String(), label: func(name string) string { return name }},
		{name: "Description", prefix: "  - ", text: config.Description(), label: func(name string) string {
			if name == "DAOFork" {
				return "DAO Fork"
			}
			return name
		}},
	} {
		t.Run(rendering.name, func(t *testing.T) {
			previous := -1
			for _, field := range want {
				label := rendering.label(field)
				index := strings.Index(rendering.text, rendering.prefix+label+":")
				if index < 0 {
					t.Fatalf("%s does not list %s: %q", rendering.name, label, rendering.text)
				}
				if index < previous {
					t.Fatalf("%s lists %s out of fork order: %q", rendering.name, label, rendering.text)
				}
				previous = index
			}
		})
	}
}

func TestActiveSystemContractsTracksXDCActivationBlocks(t *testing.T) {
	config := &ChainConfig{
		TIPSigningBlock:             big.NewInt(10),
		TIPRandomizeBlock:           big.NewInt(20),
		TIPXDCXBlock:                big.NewInt(30),
		TIPXDCXLendingBlock:         big.NewInt(40),
		TIPTRC21FeeBlock:            big.NewInt(50),
		TIPXDCXMinerDisableBlock:    big.NewInt(55),
		TIPXDCXReceiverDisableBlock: big.NewInt(56),
		PragueBlock:                 big.NewInt(60),
		TRC21IssuerSMC:              common.HexToAddress("0x0000000000000000000000000000000000000101"),
		XDCXListingSMC:              common.HexToAddress("0x0000000000000000000000000000000000000102"),
		RelayerRegistrationSMC:      common.HexToAddress("0x0000000000000000000000000000000000000103"),
		LendingRegistrationSMC:      common.HexToAddress("0x0000000000000000000000000000000000000104"),
		XDPoS:                       &XDPoSConfig{},
	}

	tests := []struct {
		name  string
		block uint64
		want  map[string]common.Address
	}{
		{
			name:  "genesis only validator contract",
			block: 0,
			want: map[string]common.Address{
				"MASTERNODE_VOTING_SMC": common.MasternodeVotingSMCBinary,
				"BLOCK_SIGNERS":         common.BlockSignersBinary,
			},
		},
		{
			name:  "pre signing exposes legacy block signer contract",
			block: 9,
			want: map[string]common.Address{
				"MASTERNODE_VOTING_SMC": common.MasternodeVotingSMCBinary,
				"BLOCK_SIGNERS":         common.BlockSignersBinary,
			},
		},
		{
			name:  "signing fork removes legacy block signer contract",
			block: 10,
			want: map[string]common.Address{
				"MASTERNODE_VOTING_SMC": common.MasternodeVotingSMCBinary,
			},
		},
		{
			name:  "randomize fork adds randomize contract",
			block: 20,
			want: map[string]common.Address{
				"MASTERNODE_VOTING_SMC": common.MasternodeVotingSMCBinary,
				"RANDOMIZE_SMC":         common.RandomizeSMCBinary,
			},
		},
		{
			name:  "xdcx fork adds receiver-routed exchange contracts",
			block: 30,
			want: map[string]common.Address{
				"MASTERNODE_VOTING_SMC":                common.MasternodeVotingSMCBinary,
				"RANDOMIZE_SMC":                        common.RandomizeSMCBinary,
				"XDCX_LISTING_SMC":                     config.XDCXListingSMC,
				"RELAYER_REGISTRATION_SMC":             config.RelayerRegistrationSMC,
				"XDCX_ADDRESS":                         common.XDCXAddrBinary,
				"TRADING_STATE_ADDRESS":                common.TradingStateAddrBinary,
				"XDCX_LENDING_ADDRESS":                 common.XDCXLendingAddressBinary,
				"XDCX_LENDING_FINALIZED_TRADE_ADDRESS": common.XDCXLendingFinalizedTradeAddressBinary,
			},
		},
		{
			name:  "receiver routing exposes lending endpoints before lending fork",
			block: 39,
			want: map[string]common.Address{
				"MASTERNODE_VOTING_SMC":                common.MasternodeVotingSMCBinary,
				"RANDOMIZE_SMC":                        common.RandomizeSMCBinary,
				"XDCX_LISTING_SMC":                     config.XDCXListingSMC,
				"RELAYER_REGISTRATION_SMC":             config.RelayerRegistrationSMC,
				"XDCX_ADDRESS":                         common.XDCXAddrBinary,
				"TRADING_STATE_ADDRESS":                common.TradingStateAddrBinary,
				"XDCX_LENDING_ADDRESS":                 common.XDCXLendingAddressBinary,
				"XDCX_LENDING_FINALIZED_TRADE_ADDRESS": common.XDCXLendingFinalizedTradeAddressBinary,
			},
		},
		{
			name:  "lending fork adds lending contracts",
			block: 40,
			want: map[string]common.Address{
				"MASTERNODE_VOTING_SMC":                common.MasternodeVotingSMCBinary,
				"RANDOMIZE_SMC":                        common.RandomizeSMCBinary,
				"XDCX_LISTING_SMC":                     config.XDCXListingSMC,
				"RELAYER_REGISTRATION_SMC":             config.RelayerRegistrationSMC,
				"XDCX_ADDRESS":                         common.XDCXAddrBinary,
				"TRADING_STATE_ADDRESS":                common.TradingStateAddrBinary,
				"LENDING_REGISTRATION_SMC":             config.LendingRegistrationSMC,
				"XDCX_LENDING_ADDRESS":                 common.XDCXLendingAddressBinary,
				"XDCX_LENDING_FINALIZED_TRADE_ADDRESS": common.XDCXLendingFinalizedTradeAddressBinary,
			},
		},
		{
			name:  "trc21 fork adds issuer contract",
			block: 50,
			want: map[string]common.Address{
				"MASTERNODE_VOTING_SMC":                common.MasternodeVotingSMCBinary,
				"RANDOMIZE_SMC":                        common.RandomizeSMCBinary,
				"TRC21_ISSUER_SMC":                     config.TRC21IssuerSMC,
				"XDCX_LISTING_SMC":                     config.XDCXListingSMC,
				"RELAYER_REGISTRATION_SMC":             config.RelayerRegistrationSMC,
				"XDCX_ADDRESS":                         common.XDCXAddrBinary,
				"TRADING_STATE_ADDRESS":                common.TradingStateAddrBinary,
				"LENDING_REGISTRATION_SMC":             config.LendingRegistrationSMC,
				"XDCX_LENDING_ADDRESS":                 common.XDCXLendingAddressBinary,
				"XDCX_LENDING_FINALIZED_TRADE_ADDRESS": common.XDCXLendingFinalizedTradeAddressBinary,
			},
		},
		{
			name:  "prague adds history storage",
			block: 60,
			want: map[string]common.Address{
				"MASTERNODE_VOTING_SMC":    common.MasternodeVotingSMCBinary,
				"RANDOMIZE_SMC":            common.RandomizeSMCBinary,
				"TRC21_ISSUER_SMC":         config.TRC21IssuerSMC,
				"XDCX_LISTING_SMC":         config.XDCXListingSMC,
				"RELAYER_REGISTRATION_SMC": config.RelayerRegistrationSMC,
				"LENDING_REGISTRATION_SMC": config.LendingRegistrationSMC,
				"HISTORY_STORAGE_ADDRESS":  HistoryStorageAddress,
			},
		},
		{
			name:  "miner disable keeps receiver endpoints until receiver disable",
			block: 55,
			want: map[string]common.Address{
				"MASTERNODE_VOTING_SMC":                common.MasternodeVotingSMCBinary,
				"RANDOMIZE_SMC":                        common.RandomizeSMCBinary,
				"TRC21_ISSUER_SMC":                     config.TRC21IssuerSMC,
				"XDCX_LISTING_SMC":                     config.XDCXListingSMC,
				"RELAYER_REGISTRATION_SMC":             config.RelayerRegistrationSMC,
				"XDCX_ADDRESS":                         common.XDCXAddrBinary,
				"TRADING_STATE_ADDRESS":                common.TradingStateAddrBinary,
				"LENDING_REGISTRATION_SMC":             config.LendingRegistrationSMC,
				"XDCX_LENDING_ADDRESS":                 common.XDCXLendingAddressBinary,
				"XDCX_LENDING_FINALIZED_TRADE_ADDRESS": common.XDCXLendingFinalizedTradeAddressBinary,
			},
		},
		{
			name:  "receiver disable removes xdcx receiver endpoints",
			block: 56,
			want: map[string]common.Address{
				"MASTERNODE_VOTING_SMC":    common.MasternodeVotingSMCBinary,
				"RANDOMIZE_SMC":            common.RandomizeSMCBinary,
				"TRC21_ISSUER_SMC":         config.TRC21IssuerSMC,
				"XDCX_LISTING_SMC":         config.XDCXListingSMC,
				"RELAYER_REGISTRATION_SMC": config.RelayerRegistrationSMC,
				"LENDING_REGISTRATION_SMC": config.LendingRegistrationSMC,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, config.ActiveSystemContracts(test.block))
		})
	}
}

// expTimeoutTestChainConfig builds an XDC chain config that satisfies every
// CheckConfigForkOrder requirement except the exponential timeout bounds under
// test, so the validation reaches the checks this test targets.
func expTimeoutTestChainConfig(timeoutPeriod int, base float64, maxExponent uint8) *ChainConfig {
	newV2Config := func() *V2Config {
		return &V2Config{
			SwitchRound:   0,
			MinePeriod:    2,
			TimeoutPeriod: timeoutPeriod,
			ExpTimeoutConfig: ExpTimeoutConfig{
				Base:        base,
				MaxExponent: maxExponent,
			},
		}
	}
	return &ChainConfig{
		ChainID:                big.NewInt(1234),
		TIPTRC21FeeBlock:       big.NewInt(0),
		Gas50xBlock:            big.NewInt(0),
		TRC21IssuerSMC:         TestnetChainConfig.TRC21IssuerSMC,
		XDCXListingSMC:         TestnetChainConfig.XDCXListingSMC,
		RelayerRegistrationSMC: TestnetChainConfig.RelayerRegistrationSMC,
		LendingRegistrationSMC: TestnetChainConfig.LendingRegistrationSMC,
		XDPoS: &XDPoSConfig{
			Epoch:                900,
			Gap:                  450,
			FoundationWalletAddr: TestnetChainConfig.XDPoS.FoundationWalletAddr,
			MaxMasternodesV2:     108,
			V2: &V2{
				SwitchEpoch:   1,
				SwitchBlock:   big.NewInt(900),
				CurrentConfig: newV2Config(),
				AllConfigs: map[uint64]*V2Config{
					0: newV2Config(),
				},
			},
		},
	}
}

// TestValidateV2ExpTimeoutConfigDurationRange checks the bounds of the
// exponential timeout: a product outside time.Duration is rejected because the
// countdown would otherwise saturate at math.MaxInt64 and never fire, and a
// non-positive period or a shrinking base is rejected because the timer would
// otherwise fire immediately and retrigger itself.
func TestValidateV2ExpTimeoutConfigDurationRange(t *testing.T) {
	const (
		v2ConfigPath   = "XDPoS.V2.CurrentConfig"
		expTimeoutPath = v2ConfigPath + ".ExpTimeoutConfig"
	)
	tests := []struct {
		name        string
		timeout     int64
		base        float64
		maxExponent uint8
		wantErr     bool
		wantErrMsg  string
		wantPath    string
	}{
		{name: "built-in network shape", timeout: 30, base: 1, maxExponent: 0},
		{name: "base above one at zero exponent", timeout: 30, base: 1.5, maxExponent: 0},
		// A base below one never reaches the multiplier while maxExponent is
		// zero, so legacy custom configs that omit expTimeoutConfig keep
		// validating.
		{name: "zero base at zero exponent", timeout: 30, base: 0, maxExponent: 0},
		{name: "fractional base at zero exponent", timeout: 30, base: 0.5, maxExponent: 0},
		{name: "largest timeout still fits", timeout: 59, base: 2, maxExponent: 27},
		// At the exact product boundary the timeout is representable and must
		// be accepted: 3e9 ns * 3074457345 == 9223372035000000000 <= MaxInt64.
		{name: "largest product fits at the exact boundary", timeout: 3, base: 3074457345, maxExponent: 1},
		{name: "largest timeout overflows", timeout: 59, base: 2, maxExponent: 28, wantErr: true, wantErrMsg: "time.Duration range", wantPath: expTimeoutPath},
		{name: "long period with large exponent", timeout: 30, base: 2, maxExponent: 30, wantErr: true, wantErrMsg: "time.Duration range", wantPath: expTimeoutPath},
		// A non-positive period makes the timer fire immediately; a base below
		// one truncates the multiplier to zero once an exponent can occur.
		// Either way the timer retriggers itself after every timeout.
		{name: "zero timeout period", timeout: 0, base: 1, maxExponent: 0, wantErr: true, wantErrMsg: "must be positive", wantPath: v2ConfigPath},
		{name: "negative timeout period", timeout: -5, base: 1, maxExponent: 0, wantErr: true, wantErrMsg: "must be positive", wantPath: v2ConfigPath},
		{name: "zero base", timeout: 30, base: 0, maxExponent: 1, wantErr: true, wantErrMsg: "must be at least 1 when max_exponent is", wantPath: expTimeoutPath},
		{name: "fractional base", timeout: 30, base: 0.5, maxExponent: 3, wantErr: true, wantErrMsg: "must be at least 1 when max_exponent is", wantPath: expTimeoutPath},
		{name: "negative base", timeout: 30, base: -2, maxExponent: 1, wantErr: true, wantErrMsg: "must be at least 1 when max_exponent is", wantPath: expTimeoutPath},
		// The engine converts the period to nanoseconds before applying
		// base^exp, so the conversion can overflow on its own.
		{name: "period conversion overflows", timeout: 18_000_000_000, base: 1, maxExponent: 0, wantErr: true, wantErrMsg: "time.Duration range", wantPath: v2ConfigPath},
		{name: "period conversion boundary still fits", timeout: 9_223_372_036, base: 1, maxExponent: 0},
		{name: "period conversion boundary overflows", timeout: 9_223_372_037, base: 1, maxExponent: 0, wantErr: true, wantErrMsg: "time.Duration range", wantPath: v2ConfigPath},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.timeout > math.MaxInt32 && strconv.IntSize == 32 {
				t.Skip("timeout_period exceeds the 32-bit int range")
			}
			cfg := expTimeoutTestChainConfig(int(test.timeout), test.base, test.maxExponent)
			err := cfg.CheckConfigForkOrder()
			if !test.wantErr {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrWrongForkSwitchOrder) {
				t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
			}
			if test.wantErrMsg == "" {
				t.Fatalf("case %q sets wantErr without wantErrMsg", test.name)
			}
			if !strings.Contains(err.Error(), test.wantPath) {
				t.Fatalf("error does not name the field: %v", err)
			}
			// v2ConfigPath is a prefix of expTimeoutPath, so a period-only
			// error must also be checked against the longer path.
			if test.wantPath == v2ConfigPath && strings.Contains(err.Error(), expTimeoutPath) {
				t.Fatalf("period-only error names the timeout object: %v", err)
			}
			if !strings.Contains(err.Error(), test.wantErrMsg) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
	t.Run("all configs entry is validated", func(t *testing.T) {
		cfg := expTimeoutTestChainConfig(30, 1, 0)
		cfg.XDPoS.V2.AllConfigs[10] = &V2Config{
			SwitchRound:   10,
			MinePeriod:    2,
			TimeoutPeriod: 59,
			ExpTimeoutConfig: ExpTimeoutConfig{
				Base:        2,
				MaxExponent: 28,
			},
		}
		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrWrongForkSwitchOrder) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
		}
		if !strings.Contains(err.Error(), "XDPoS.V2.AllConfigs[10].ExpTimeoutConfig") {
			t.Fatalf("error does not name the all-configs entry: %v", err)
		}
		if !strings.Contains(err.Error(), "time.Duration range") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	t.Run("all configs entry rejects non-positive timeout", func(t *testing.T) {
		cfg := expTimeoutTestChainConfig(30, 1, 0)
		cfg.XDPoS.V2.AllConfigs[10] = &V2Config{
			SwitchRound:   10,
			MinePeriod:    2,
			TimeoutPeriod: -5,
			ExpTimeoutConfig: ExpTimeoutConfig{
				Base: 1,
			},
		}
		err := cfg.CheckConfigForkOrder()
		if !errors.Is(err, ErrWrongForkSwitchOrder) {
			t.Fatalf("unexpected error: have %v want %v", err, ErrWrongForkSwitchOrder)
		}
		if !strings.Contains(err.Error(), "XDPoS.V2.AllConfigs[10]: timeout_period") {
			t.Fatalf("error does not name the all-configs entry: %v", err)
		}
		if !strings.Contains(err.Error(), "must be positive") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}
