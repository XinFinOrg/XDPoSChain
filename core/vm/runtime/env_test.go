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

package runtime

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

// TestInvocationStateDBRefundIgnoresCallbackWrite pins that an embedder
// callback writing cfg.State directly does not turn a later SSTORE into a
// state-gas refund the invocation never paid.
func TestInvocationStateDBRefundIgnoresCallbackWrite(t *testing.T) {
	contract := common.BytesToAddress([]byte("contract"))
	slot := common.Hash{}
	// First SSTORE is a no-op on the empty slot; the callback writes the slot
	// through cfg.State before the second SSTORE clears it again.
	code := []byte{
		byte(vm.PUSH1), 0x00,
		byte(vm.PUSH1), 0x00,
		byte(vm.SSTORE),
		byte(vm.PUSH1), 0xAA,
		byte(vm.POP),
		byte(vm.PUSH1), 0x00,
		byte(vm.PUSH1), 0x00,
		byte(vm.SSTORE),
		byte(vm.STOP),
	}
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	statedb.SetCode(contract, code)
	const gasLimit = 300_000
	var gasUsed uint64
	cfg := &Config{
		ChainConfig: params.TestChainConfig,
		BlockNumber: big.NewInt(1),
		GasLimit:    gasLimit,
		State:       statedb,
		EVMConfig: vm.Config{Tracer: &tracing.Hooks{
			OnOpcode: func(pc uint64, op byte, _ uint64, _ uint64, _ tracing.OpContext, _ []byte, depth int, _ error) {
				if depth == 0 && pc == 5 && op == byte(vm.PUSH1) {
					statedb.SetState(contract, slot, common.HexToHash("01"))
				}
			},
			OnTxEnd: func(receipt *types.Receipt, err error) {
				if receipt != nil {
					gasUsed = receipt.GasUsed
				}
			},
		}},
	}
	_, gasLeft, err := Call(contract, nil, cfg)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if gasLeft > gasLimit {
		t.Fatalf("gas left = %d, exceeds entry budget %d (phantom state-gas refund)", gasLeft, gasLimit)
	}
	if want := uint64(gasLimit) - gasLeft; gasUsed != want {
		t.Errorf("receipt gas = %d, want %d", gasUsed, want)
	}
	if value := statedb.GetState(contract, slot); value != (common.Hash{}) {
		t.Errorf("slot = %x, want cleared", value)
	}
}

// TestInvocationStateDBResetsOnSetTxContext pins that a direct NewEnv consumer
// gets fresh storage originals for each transaction context instead of
// carrying a previous transaction's pinned original across Finalise.
func TestInvocationStateDBResetsOnSetTxContext(t *testing.T) {
	contract := common.BytesToAddress([]byte("contract"))
	origin := common.BytesToAddress([]byte("origin"))
	slot := common.Hash{}
	clearCode := []byte{
		byte(vm.PUSH1), 0x00,
		byte(vm.PUSH1), 0x00,
		byte(vm.SSTORE),
		byte(vm.STOP),
	}
	writeCode := []byte{
		byte(vm.PUSH1), 0x02,
		byte(vm.PUSH1), 0x00,
		byte(vm.SSTORE),
		byte(vm.STOP),
	}
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	statedb.SetCode(contract, clearCode)
	statedb.SetState(contract, slot, common.HexToHash("01"))
	statedb.Finalise(true)
	statedb.IntermediateRoot(true)

	const gasLimit = 300_000
	cfg := &Config{
		ChainConfig: params.TestChainConfig,
		BlockNumber: big.NewInt(1),
		GasLimit:    gasLimit,
		State:       statedb,
	}
	setDefaults(cfg)
	rules := cfg.ChainConfig.Rules(cfg.BlockNumber)
	vmenv := NewEnv(cfg)
	call := func() error {
		vmenv.SetTxContext(vm.TxContext{Origin: origin, GasPrice: new(big.Int)})
		statedb.Prepare(rules, origin, common.Address{}, &contract, vm.ActivePrecompiles(rules), nil)
		_, _, err := vmenv.Call(origin, contract, nil, vm.NewTxGasBudget(gasLimit, true), uint256.NewInt(0))
		return err
	}
	if err := call(); err != nil {
		t.Fatalf("first Call: %v", err)
	}
	if value := statedb.GetState(contract, slot); value != (common.Hash{}) {
		t.Fatalf("slot after first transaction = %x, want cleared", value)
	}
	statedb.Finalise(true)
	statedb.IntermediateRoot(true)

	statedb.SetCode(contract, writeCode)
	if err := call(); err != nil {
		t.Fatalf("second Call: %v", err)
	}
	if value := statedb.GetState(contract, slot); value != common.HexToHash("02") {
		t.Errorf("slot after second transaction = %x, want 02", value)
	}
}
