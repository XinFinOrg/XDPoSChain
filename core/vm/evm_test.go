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
	"math"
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

// TestCallRevertKeepsUncappedStateReservoir is the nested-REVERT regression for
// an uncapped eth_call: the child reverts with a state reservoir above MaxInt64,
// and the caller must get that reservoir back instead of zero.
func TestCallRevertKeepsUncappedStateReservoir(t *testing.T) {
	config := params.AllEthashProtocolChanges.Clone()
	config.AmsterdamBlock = big.NewInt(0)

	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	var (
		caller = common.HexToAddress("0x1111111111111111111111111111111111111111")
		target = common.HexToAddress("0x2222222222222222222222222222222222222222")
	)
	statedb.CreateAccount(target)
	// PUSH1 0; PUSH1 0; REVERT
	statedb.SetCode(target, []byte{byte(PUSH1), 0, byte(PUSH1), 0, byte(REVERT)})
	evm := NewEVM(BlockContext{
		BlockNumber:      big.NewInt(1),
		CanTransfer:      func(StateDB, common.Address, *uint256.Int) bool { return true },
		Transfer:         func(StateDB, common.Address, common.Address, *uint256.Int, *params.Rules) {},
		CostPerStateByte: params.CostPerStateByte,
	}, statedb, nil, config, Config{})

	_, result, err := evm.Call(caller, target, nil, NewGasBudget(100_000, math.MaxUint64), new(uint256.Int))
	if !errors.Is(err, ErrExecutionReverted) {
		t.Fatalf("call error = %v, want %v", err, ErrExecutionReverted)
	}
	if result.StateGas != math.MaxUint64 {
		t.Fatalf("reverted call state reservoir = %d, want %d", result.StateGas, uint64(math.MaxUint64))
	}
}

// TestCreate2ChargesTouchedEmptyAccount is the STATICCALL-then-CREATE2
// regression: the cancellation-fee fork touches the predicted destination with
// a zero-value balance change, so it exists but is still empty. The later
// CREATE2 has to pay the account-creation state gas instead of skipping it
// because Exist is true.
func TestCreate2ChargesTouchedEmptyAccount(t *testing.T) {
	config := params.AllEthashProtocolChanges.Clone()
	config.AmsterdamBlock = big.NewInt(0)
	config.TIPXDCXCancellationFeeBlock = big.NewInt(0)

	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	var (
		caller = common.HexToAddress("0x1111111111111111111111111111111111111111")
		target = common.HexToAddress("0x2222222222222222222222222222222222222222")
	)
	evm := NewEVM(BlockContext{
		BlockNumber:      big.NewInt(1),
		CanTransfer:      func(StateDB, common.Address, *uint256.Int) bool { return true },
		Transfer:         func(StateDB, common.Address, common.Address, *uint256.Int, *params.Rules) {},
		CostPerStateByte: params.CostPerStateByte,
	}, statedb, nil, config, Config{})

	if _, _, err := evm.StaticCall(caller, target, nil, NewGasBudget(100_000, 0)); err != nil {
		t.Fatalf("STATICCALL failed: %v", err)
	}
	if !statedb.Exist(target) || !statedb.Empty(target) {
		t.Fatalf("precondition: touched destination exist=%v empty=%v", statedb.Exist(target), statedb.Empty(target))
	}

	evm.depth = 1
	_, _, _, err = evm.create(caller, []byte{byte(STOP)}, NewGasBudget(100_000, 0), new(uint256.Int), target, CREATE2)
	if !errors.Is(err, ErrOutOfGas) {
		t.Fatalf("CREATE2 error = %v, want %v (the touched empty account still owes the creation charge)", err, ErrOutOfGas)
	}
	if !statedb.Empty(target) {
		t.Fatal("failed CREATE2 left contract state behind")
	}
}
