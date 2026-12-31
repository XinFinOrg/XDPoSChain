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

// TestTracerViewSuppressesAccessListThroughInvocationStateDB pins that the
// runtime state adapter exposes its underlying StateDB so tracer reads do not
// extend the block access list.
func TestTracerViewSuppressesAccessListThroughInvocationStateDB(t *testing.T) {
	config := params.TestChainConfig.Clone()
	config.AmsterdamBlock = big.NewInt(0)
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	evm := NewEnv(&Config{ChainConfig: config, BlockNumber: big.NewInt(1), State: statedb})
	rules := config.Rules(big.NewInt(1))
	statedb.Prepare(rules, common.Address{}, common.Address{}, nil, nil, nil)
	view := evm.GetVMContext().StateDB
	view.GetBalance(common.HexToAddress("0x00000000000000000000000000000000000000aa"))
	list := statedb.Finalise(true)
	if list == nil {
		t.Fatal("access list missing after Amsterdam Prepare")
	}
	if len(list.Accounts) != 0 {
		t.Fatalf("tracer read recorded %d accounts in access list", len(list.Accounts))
	}
}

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
	var (
		gasUsed  uint64
		wroteSet bool
	)
	cfg := &Config{
		ChainConfig: params.TestChainConfig,
		BlockNumber: big.NewInt(1),
		GasLimit:    gasLimit,
		State:       statedb,
		EVMConfig: vm.Config{Tracer: &tracing.Hooks{
			OnOpcode: func(pc uint64, op byte, _ uint64, _ uint64, _ tracing.OpContext, _ []byte, depth int, _ error) {
				if depth == 1 && pc == 5 && op == byte(vm.PUSH1) {
					wroteSet = true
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
	if !wroteSet {
		t.Fatal("callback write did not run")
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

// TestInvocationStateDBSetStatePinsWrittenValue pins that an unmetered write
// through the wrapper replaces the value pinned by an earlier read, so a
// later metered clear cannot refund creation state gas the invocation never
// charged.
func TestInvocationStateDBSetStatePinsWrittenValue(t *testing.T) {
	contract := common.BytesToAddress([]byte("contract"))
	slot := common.Hash{}
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	statedb.SetState(contract, slot, common.HexToHash("01"))
	statedb.Finalise(true)
	statedb.SetState(contract, slot, common.Hash{})

	db := newInvocationStateDB(statedb)
	if current, original := db.GetStateAndCommittedState(contract, slot); current != (common.Hash{}) || original != (common.Hash{}) {
		t.Fatalf("pinned slot = %x/%x, want zero/zero", current, original)
	}
	db.SetState(contract, slot, common.HexToHash("01"))
	current, original := db.GetStateAndCommittedState(contract, slot)
	if current != common.HexToHash("01") || original != common.HexToHash("01") {
		t.Errorf("slot = %x/%x, want 01/01", current, original)
	}
}

// TestInvocationStateDBKeepsPricedBaseline pins that a callback write in the
// SSTORE pricing window does not replace the baseline the metered write was
// priced against.
func TestInvocationStateDBKeepsPricedBaseline(t *testing.T) {
	contract := common.BytesToAddress([]byte("contract"))
	slot := common.Hash{}
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	statedb.CreateAccount(contract)
	statedb.SetCode(contract, []byte{byte(vm.STOP)})
	statedb.SetState(contract, slot, common.HexToHash("01"))
	statedb.Finalise(true)
	statedb.IntermediateRoot(true)

	db := newInvocationStateDB(statedb)
	if current, original := db.GetStateAndCommittedState(contract, slot); current != common.HexToHash("01") || original != common.HexToHash("01") {
		t.Fatalf("pinned slot = %x/%x, want 01/01", current, original)
	}
	db.SetState(contract, slot, common.Hash{})
	db.SetStateMetered(contract, slot, common.HexToHash("01"))
	if current, original := db.GetStateAndCommittedState(contract, slot); current != common.HexToHash("01") || original != common.HexToHash("01") {
		t.Errorf("slot = %x/%x, want 01/01", current, original)
	}
}

// TestInvocationStateDBSstoreKeepsPricedBaseline pins that clearing a slot
// after an OnOpcode write in the SSTORE pricing window does not refund
// creation state gas the invocation never paid, even when the callback also
// reads the committed value.
func TestInvocationStateDBSstoreKeepsPricedBaseline(t *testing.T) {
	for _, tt := range []struct {
		name           string
		readAfterWrite bool
	}{
		{"write", false},
		{"write_and_read", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			contract := common.BytesToAddress([]byte("contract"))
			origin := common.BytesToAddress([]byte("origin"))
			slot := common.Hash{}
			code := []byte{
				byte(vm.PUSH1), 0x01,
				byte(vm.PUSH1), 0x00,
				byte(vm.SSTORE),
				byte(vm.PUSH1), 0x00,
				byte(vm.PUSH1), 0x00,
				byte(vm.SSTORE),
				byte(vm.STOP),
			}
			statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
			if err != nil {
				t.Fatalf("failed to create state: %v", err)
			}
			statedb.CreateAccount(contract)
			statedb.SetCode(contract, code)
			statedb.SetState(contract, slot, common.HexToHash("01"))
			statedb.Finalise(true)
			statedb.IntermediateRoot(true)

			const gasLimit = 300_000
			var (
				vmenv  *vm.EVM
				hooked bool
			)
			cfg := &Config{
				ChainConfig: params.AllDevChainProtocolChanges.Clone(),
				BlockNumber: big.NewInt(1),
				GasLimit:    gasLimit,
				State:       statedb,
				EVMConfig: vm.Config{Tracer: &tracing.Hooks{
					OnOpcode: func(pc uint64, op byte, _ uint64, _ uint64, _ tracing.OpContext, _ []byte, depth int, _ error) {
						if depth == 1 && op == byte(vm.SSTORE) && !hooked {
							hooked = true
							vmenv.StateDB.SetState(contract, slot, common.Hash{})
							if tt.readAfterWrite {
								vmenv.StateDB.GetStateAndCommittedState(contract, slot)
							}
						}
					},
				}},
			}
			vmenv = NewEnv(cfg)
			rules := cfg.ChainConfig.Rules(cfg.BlockNumber)
			statedb.Prepare(rules, origin, common.Address{}, &contract, vm.ActivePrecompiles(rules), nil)
			initial := vm.NewTxGasBudget(gasLimit, true)
			_, left, err := vmenv.Call(origin, contract, nil, initial.ForwardAll(), uint256.NewInt(0))
			if err != nil {
				t.Fatalf("Call: %v", err)
			}
			if !hooked {
				t.Fatal("callback write did not run")
			}
			if left.ExecutionGas+left.StateGas > gasLimit {
				t.Fatalf("gas left = %d, exceeds entry budget %d (phantom state-gas refund)", left.ExecutionGas+left.StateGas, gasLimit)
			}
			if value := statedb.GetState(contract, slot); value != (common.Hash{}) {
				t.Errorf("slot = %x, want cleared", value)
			}
		})
	}
}

// TestInvocationStateDBRefundIgnoresWrapperWrite pins that an unmetered setup
// write through the exposed EVM StateDB cannot turn a later SSTORE clear into
// a creation state-gas refund the invocation never paid.
func TestInvocationStateDBRefundIgnoresWrapperWrite(t *testing.T) {
	contract := common.BytesToAddress([]byte("contract"))
	origin := common.BytesToAddress([]byte("origin"))
	slot := common.Hash{}
	// The first no-op SSTORE pins the slot to zero, the opcode callback writes
	// it through the wrapper between opcodes, and the second SSTORE clears it.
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
	statedb.CreateAccount(contract)
	statedb.SetCode(contract, code)
	statedb.SetState(contract, slot, common.HexToHash("01"))
	statedb.Finalise(true)
	statedb.SetState(contract, slot, common.Hash{})

	const gasLimit = 300_000
	var (
		vmenv *vm.EVM
		wrote bool
	)
	cfg := &Config{
		ChainConfig: params.AllDevChainProtocolChanges.Clone(),
		BlockNumber: big.NewInt(1),
		GasLimit:    gasLimit,
		State:       statedb,
		EVMConfig: vm.Config{Tracer: &tracing.Hooks{
			OnOpcode: func(pc uint64, op byte, _ uint64, _ uint64, _ tracing.OpContext, _ []byte, depth int, _ error) {
				if depth == 1 && pc == 5 && op == byte(vm.PUSH1) {
					wrote = true
					vmenv.StateDB.SetState(contract, slot, common.HexToHash("01"))
				}
			},
		}},
	}
	vmenv = NewEnv(cfg)
	rules := cfg.ChainConfig.Rules(cfg.BlockNumber)
	statedb.Prepare(rules, origin, common.Address{}, &contract, vm.ActivePrecompiles(rules), nil)
	initial := vm.NewTxGasBudget(gasLimit, true)
	_, left, err := vmenv.Call(origin, contract, nil, initial.ForwardAll(), uint256.NewInt(0))
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if !wrote {
		t.Fatal("callback write did not run")
	}
	if left.ExecutionGas+left.StateGas > gasLimit {
		t.Fatalf("gas left = %d, exceeds entry budget %d", left.ExecutionGas+left.StateGas, gasLimit)
	}
	if value := statedb.GetState(contract, slot); value != (common.Hash{}) {
		t.Errorf("slot = %x, want cleared", value)
	}
}

// TestInvocationStateDBRollbackRestoresSlots pins that reverting a snapshot
// restores the adapter's storage bookkeeping along with the underlying state.
func TestInvocationStateDBRollbackRestoresSlots(t *testing.T) {
	contract := common.BytesToAddress([]byte("contract"))
	slot := common.Hash{}
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	db := newInvocationStateDB(statedb)
	if current, original := db.GetStateAndCommittedState(contract, slot); current != (common.Hash{}) || original != (common.Hash{}) {
		t.Fatalf("initial slot = %x/%x, want zero/zero", current, original)
	}
	db.SetStateMetered(contract, slot, common.HexToHash("01"))
	snapshot := db.Snapshot()
	db.SetStateMetered(contract, slot, common.HexToHash("02"))
	db.RevertToSnapshot(snapshot)

	current, original := db.GetStateAndCommittedState(contract, slot)
	if current != common.HexToHash("01") {
		t.Errorf("current slot = %x, want 01", current)
	}
	if original != (common.Hash{}) {
		t.Errorf("original slot = %x, want zero", original)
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

func TestInvocationStateDBMeteredWritePinsPreviousOriginal(t *testing.T) {
	contract := common.BytesToAddress([]byte("contract"))
	slot := common.Hash{}
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	db := newInvocationStateDB(statedb)
	db.SetStateMetered(contract, slot, common.HexToHash("01"))
	current, original := db.GetStateAndCommittedState(contract, slot)
	if current != common.HexToHash("01") || original != (common.Hash{}) {
		t.Errorf("slot = %x/%x, want 01/00", current, original)
	}
}
