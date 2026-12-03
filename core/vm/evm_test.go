// Copyright 2026 The go-ethereum Authors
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

package vm

import (
	"errors"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

// TestCreateRevertsAccountOnCreationChargeFailure checks that a CREATE whose
// account-creation state charge cannot be paid leaves no destination account
// behind. The creator nonce increment and the address warming happen before
// the snapshot and must survive.
func TestCreateRevertsAccountOnCreationChargeFailure(t *testing.T) {
	var (
		caller = common.HexToAddress("0x1111111111111111111111111111111111111111")
		addr   = common.HexToAddress("0x2222222222222222222222222222222222222222")
	)
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	evm := NewEVM(BlockContext{
		BlockNumber:      big.NewInt(1),
		CanTransfer:      func(StateDB, common.Address, *uint256.Int) bool { return true },
		Transfer:         func(StateDB, common.Address, common.Address, *uint256.Int, *params.Rules) {},
		CostPerStateByte: params.CostPerStateByte,
	}, statedb, nil, params.TestChainConfig, Config{})
	evm.chainRules = params.Rules{IsAmsterdam: true, IsEIP158: true}
	evm.depth = 1

	// 100,000 regular gas cannot cover the 183,600 state-gas creation charge.
	_, _, _, err = evm.create(caller, []byte{byte(STOP)}, NewGasBudget(100_000, 0), new(uint256.Int), addr, CREATE)
	if !errors.Is(err, ErrOutOfGas) {
		t.Fatalf("error = %v, want %v", err, ErrOutOfGas)
	}
	if statedb.Exist(addr) {
		t.Fatal("failed creation left the destination account behind")
	}
	if have := statedb.GetNonce(caller); have != 1 {
		t.Fatalf("creator nonce = %d, want 1", have)
	}
}
