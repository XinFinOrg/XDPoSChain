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

// Transaction-level tests for the EIP-8037 account-creation prepayment on
// CREATE transactions. Opcode-level coverage lives in core/vm/eip8037_test.go.

package core

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

var (
	eip8037Deploy3 = []byte{0x60, 0x03, 0x60, 0x00, 0xf3} // return 3 bytes of code
	eip8037Revert  = []byte{0x60, 0x00, 0x60, 0x00, 0xfd} // REVERT
)

// eip8037CreateConfig clones the test config with Amsterdam active at block 1.
func eip8037CreateConfig() *params.ChainConfig {
	config := params.TestChainConfig.Clone()
	config.AmsterdamBlock = big.NewInt(0)
	return config
}

// applyEIP8037Create applies a contract-creation message and returns the
// execution result, the 2D gas pool and the post-state.
func applyEIP8037Create(t *testing.T, setup func(*state.StateDB), gas uint64, initCode []byte) (*ExecutionResult, *GasPool, *state.StateDB) {
	t.Helper()

	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("failed to open state: %v", err)
	}
	statedb.SetBalance(testSender, big.NewInt(1_000_000_000), 0)
	if setup != nil {
		setup(statedb)
	}
	config := eip8037CreateConfig()
	header := &types.Header{
		Number:     common.Big1,
		Difficulty: new(big.Int),
		GasLimit:   30_000_000,
		BaseFee:    new(big.Int),
	}
	author := common.Address{}
	evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), statedb, nil, config, vm.Config{NoBaseFee: true})

	msg := newTestMessage()
	msg.To = nil
	msg.Data = initCode
	msg.GasLimit = gas
	gp := NewGasPool(header.GasLimit)
	res, err := ApplyMessage(evm, msg, gp, common.Address{})
	if err != nil {
		t.Fatalf("ApplyMessage failed: %v", err)
	}
	return res, gp, statedb
}

// A creation transaction's intrinsic gas pre-charges one account creation as
// state gas.
func TestCreateTxIntrinsicChargesAccountUnconditionally(t *testing.T) {
	cost, err := IntrinsicGas(nil, nil, nil, testSender, nil, new(uint256.Int), eip8037CreateConfig().Rules(common.Big1), params.CostPerStateByte)
	if err != nil {
		t.Fatal(err)
	}
	want := uint64(params.AccountCreationSize * params.CostPerStateByte)
	if cost.StateGas != want {
		t.Fatalf("intrinsic state gas = %d, want %d", cost.StateGas, want)
	}
}

// Creating onto a pre-existing (balance-only) address refills the account
// portion; only the code deposit is charged as state gas.
func TestCreateTxPreexistingDestRefill(t *testing.T) {
	derived := crypto.CreateAddress(testSender, 0)
	res, gp, _ := applyEIP8037Create(t, func(db *state.StateDB) {
		db.SetBalance(derived, big.NewInt(1), 0)
	}, 1_000_000, eip8037Deploy3)
	if res.Err != nil {
		t.Fatalf("creation failed: %v", res.Err)
	}
	if want := uint64(3 * params.CostPerStateByte); gp.cumulativeState != want {
		t.Fatalf("state gas = %d, want %d", gp.cumulativeState, want)
	}
}

// A creation transaction that reverts refills the account-creation charge.
func TestCreateTxRevertRefill(t *testing.T) {
	res, gp, _ := applyEIP8037Create(t, nil, 1_000_000, eip8037Revert)
	if !res.Failed() {
		t.Fatal("expected failed creation")
	}
	if gp.cumulativeState != 0 {
		t.Fatalf("state gas = %d, want 0 (refilled)", gp.cumulativeState)
	}
}

// A successful creation keeps the account-creation charge and adds the code
// deposit on top of it.
func TestCreateTxSuccessChargesAccountCreation(t *testing.T) {
	res, gp, _ := applyEIP8037Create(t, nil, 1_000_000, eip8037Deploy3)
	if res.Err != nil {
		t.Fatalf("creation failed: %v", res.Err)
	}
	want := uint64(params.AccountCreationSize*params.CostPerStateByte) + 3*params.CostPerStateByte
	if gp.cumulativeState != want {
		t.Fatalf("state gas = %d, want %d", gp.cumulativeState, want)
	}
}

// An address collision burns the forwarded gas left while refilling the
// account charge. The regular gas consumed is exactly tx.gas - the refilled
// account-creation charge.
func TestCreateTxCollisionConsumesGasLeft(t *testing.T) {
	const gas = 1_000_000
	derived := crypto.CreateAddress(testSender, 0)
	res, gp, _ := applyEIP8037Create(t, func(db *state.StateDB) {
		db.SetNonce(derived, 1, 0)
	}, gas, eip8037Deploy3)
	if !res.Failed() {
		t.Fatal("expected collision failure")
	}
	if gp.cumulativeState != 0 {
		t.Fatalf("state gas = %d, want 0 (refilled)", gp.cumulativeState)
	}
	newAccountState := uint64(params.AccountCreationSize * params.CostPerStateByte)
	if want := uint64(gas) - newAccountState; gp.cumulativeRegular != want {
		t.Fatalf("regular gas = %d, want %d", gp.cumulativeRegular, want)
	}
}
