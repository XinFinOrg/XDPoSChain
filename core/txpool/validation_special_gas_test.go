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

package txpool

import (
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// TestValidateSpecialTxGasCap checks that a special tx the EVM runs is capped at
// common.SpecialTxGasLimit, since its gas is free, while the sign route, which
// runs no EVM and uses no block gas, and regular non-special transactions are not.
func TestValidateSpecialTxGasCap(t *testing.T) {
	t.Parallel()

	if common.SpecialTxGasLimit != 1_000_000 {
		t.Fatalf("common.SpecialTxGasLimit = %d, want 1000000", common.SpecialTxGasLimit)
	}

	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	// All cases validate against head.Number = 1 (pending block 2).
	signing := params.TestChainConfig.Clone()
	signing.TIPSigningBlock = big.NewInt(0) // BlockSigners takes the sign route
	atSigning := signing.Clone()
	atSigning.TIPSigningBlock = big.NewInt(2) // sign route activates at pending block 2
	preSigning := signing.Clone()
	preSigning.TIPSigningBlock = nil // BlockSigners still runs through the EVM
	futureSigning := signing.Clone()
	futureSigning.TIPSigningBlock = big.NewInt(3) // pending block 2 is one block before TIPSigning (EVM route)

	randomizeAddr := common.RandomizeSMCBinary
	blockSignersAddr := common.BlockSignersBinary
	regularAddr := common.HexToAddress("0x0000000000000000000000000000000000001234")

	for _, tt := range []struct {
		name       string
		config     *params.ChainConfig
		to         *common.Address
		gas        uint64
		gasPrice   int64
		minTip     int64
		wantErr    error
		wantSubstr string
	}{
		{
			name:    "randomize tx at the cap",
			config:  signing,
			to:      &randomizeAddr,
			gas:     common.SpecialTxGasLimit,
			wantErr: nil,
		},
		{
			name:       "randomize tx above the cap",
			config:     signing,
			to:         &randomizeAddr,
			gas:        common.SpecialTxGasLimit + 1,
			wantErr:    ErrSpecialTxGasLimit,
			wantSubstr: "gas 1000001, cap 1000000",
		},
		{
			name:    "randomize tx at the cap, before TIPSigning",
			config:  preSigning,
			to:      &randomizeAddr,
			gas:     common.SpecialTxGasLimit,
			wantErr: nil,
		},
		{
			name:       "randomize tx above the cap, before TIPSigning",
			config:     preSigning,
			to:         &randomizeAddr,
			gas:        common.SpecialTxGasLimit + 1,
			wantErr:    ErrSpecialTxGasLimit,
			wantSubstr: "gas 1000001, cap 1000000",
		},
		{
			name:    "sign tx at the cap, before TIPSigning",
			config:  preSigning,
			to:      &blockSignersAddr,
			gas:     common.SpecialTxGasLimit,
			wantErr: nil,
		},
		{
			name:       "sign tx above the cap, before TIPSigning",
			config:     preSigning,
			to:         &blockSignersAddr,
			gas:        common.SpecialTxGasLimit + 1,
			wantErr:    ErrSpecialTxGasLimit,
			wantSubstr: "gas 1000001, cap 1000000",
		},
		{
			name:       "sign tx above the cap, before future TIPSigning",
			config:     futureSigning,
			to:         &blockSignersAddr,
			gas:        common.SpecialTxGasLimit + 1,
			wantErr:    ErrSpecialTxGasLimit,
			wantSubstr: "gas 1000001, cap 1000000",
		},
		{
			name:    "sign tx above the cap, sign route",
			config:  signing,
			to:      &blockSignersAddr,
			gas:     2 * common.SpecialTxGasLimit,
			wantErr: nil,
		},
		{
			name:    "sign tx above the cap, at TIPSigning",
			config:  atSigning,
			to:      &blockSignersAddr,
			gas:     2 * common.SpecialTxGasLimit,
			wantErr: nil,
		},
		{
			name:     "regular tx above the cap",
			config:   signing,
			to:       &regularAddr,
			gas:      2 * common.SpecialTxGasLimit,
			gasPrice: 1,
			minTip:   1,
			wantErr:  nil,
		},
		{
			name:     "regular tx above the cap, before TIPSigning",
			config:   preSigning,
			to:       &regularAddr,
			gas:      2 * common.SpecialTxGasLimit,
			gasPrice: 1,
			minTip:   1,
			wantErr:  nil,
		},
		{
			name:     "contract creation tx above the cap",
			config:   signing,
			to:       nil,
			gas:      2 * common.SpecialTxGasLimit,
			gasPrice: 1,
			minTip:   1,
			wantErr:  nil,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			signer := types.LatestSigner(tt.config)
			var unsigned *types.Transaction
			if tt.to == nil {
				unsigned = types.NewContractCreation(0, big.NewInt(0), tt.gas, big.NewInt(tt.gasPrice), nil)
			} else {
				unsigned = types.NewTransaction(0, *tt.to, big.NewInt(0), tt.gas, big.NewInt(tt.gasPrice), nil)
			}
			tx, err := types.SignTx(unsigned, signer, key)
			if err != nil {
				t.Fatalf("failed to sign tx: %v", err)
			}
			head := &types.Header{Number: big.NewInt(1), GasLimit: 8_000_000}
			err = ValidateTransaction(tx, head, signer, &ValidationOptions{
				Config:    tt.config,
				Accept:    1 << types.LegacyTxType,
				MaxSize:   tx.Size(),
				MinTip:    big.NewInt(tt.minTip),
				NotSigner: func(common.Address) bool { return false },
			})
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
			if tt.wantSubstr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantSubstr)) {
				t.Fatalf("error string = %q, want substring %q", err, tt.wantSubstr)
			}
		})
	}
}

func TestCheckSpecialTxGasLimit(t *testing.T) {
	t.Parallel()

	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	atSigning := params.TestChainConfig.Clone()
	atSigning.TIPSigningBlock = big.NewInt(2)
	beforeSigning := params.TestChainConfig.Clone()
	beforeSigning.TIPSigningBlock = big.NewInt(3)
	signer := types.LatestSigner(atSigning)

	signTx := func(to common.Address, gas uint64) *types.Transaction {
		tx, err := types.SignTx(types.NewTransaction(0, to, big.NewInt(0), gas, big.NewInt(0), nil), signer, key)
		if err != nil {
			t.Fatalf("failed to sign tx: %v", err)
		}
		return tx
	}

	regularAddr := common.HexToAddress("0x0000000000000000000000000000000000001234")
	pendingBlock2 := big.NewInt(2)

	for _, tt := range []struct {
		name       string
		cfg        *params.ChainConfig
		pendingNum *big.Int
		tx         *types.Transaction
		wantErr    error
		wantSubstr string
	}{
		{
			name:       "nil config fails closed on over-cap randomize tx",
			cfg:        nil,
			pendingNum: pendingBlock2,
			tx:         signTx(common.RandomizeSMCBinary, common.SpecialTxGasLimit+1),
			wantErr:    ErrSpecialTxGasLimit,
			wantSubstr: "gas 1000001, cap 1000000",
		},
		{
			name:       "nil config fails closed on over-cap block signers tx",
			cfg:        nil,
			pendingNum: pendingBlock2,
			tx:         signTx(common.BlockSignersBinary, 2*common.SpecialTxGasLimit),
			wantErr:    ErrSpecialTxGasLimit,
			wantSubstr: "gas 2000000, cap 1000000",
		},
		{
			name:       "block signers at exact TIPSigning boundary accepted",
			cfg:        atSigning,
			pendingNum: pendingBlock2,
			tx:         signTx(common.BlockSignersBinary, 2*common.SpecialTxGasLimit),
			wantErr:    nil,
		},
		{
			name:       "block signers one block before TIPSigning rejected",
			cfg:        beforeSigning,
			pendingNum: pendingBlock2,
			tx:         signTx(common.BlockSignersBinary, common.SpecialTxGasLimit+1),
			wantErr:    ErrSpecialTxGasLimit,
			wantSubstr: "gas 1000001, cap 1000000",
		},
		{
			name:       "block signers at cap one block before TIPSigning accepted",
			cfg:        beforeSigning,
			pendingNum: pendingBlock2,
			tx:         signTx(common.BlockSignersBinary, common.SpecialTxGasLimit),
			wantErr:    nil,
		},
		{
			name:       "regular tx above cap accepted",
			cfg:        beforeSigning,
			pendingNum: pendingBlock2,
			tx:         signTx(regularAddr, 2*common.SpecialTxGasLimit),
			wantErr:    nil,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckSpecialTxGasLimit(tt.cfg, tt.pendingNum, tt.tx)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("CheckSpecialTxGasLimit() error = %v, want %v", err, tt.wantErr)
			}
			if tt.wantSubstr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantSubstr)) {
				t.Fatalf("CheckSpecialTxGasLimit() error string = %q, want substring %q", err, tt.wantSubstr)
			}
		})
	}
}
