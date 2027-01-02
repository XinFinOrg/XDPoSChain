// Copyright 2016 The go-ethereum Authors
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

package logger

import (
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/core/vm/runtime"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

type dummyStatedb struct {
	state.StateDB
}

func (*dummyStatedb) GetRefund() uint64                                    { return 1337 }
func (*dummyStatedb) GetState(_ common.Address, _ common.Hash) common.Hash { return common.Hash{} }
func (*dummyStatedb) SetState(_ common.Address, _ common.Hash, _ common.Hash) common.Hash {
	return common.Hash{}
}

func (*dummyStatedb) GetStateAndCommittedState(common.Address, common.Hash) (common.Hash, common.Hash) {
	return common.Hash{}, common.Hash{}
}

type dummyOpContext struct{}

func (dummyOpContext) MemoryData() []byte       { return nil }
func (dummyOpContext) StackData() []uint256.Int { return nil }
func (dummyOpContext) Caller() common.Address   { return common.Address{} }
func (dummyOpContext) Address() common.Address  { return common.Address{} }
func (dummyOpContext) CallValue() *uint256.Int  { return new(uint256.Int) }
func (dummyOpContext) CallInput() []byte        { return nil }
func (dummyOpContext) ContractCode() []byte     { return nil }

func TestStoreCapture(t *testing.T) {
	var (
		logger   = NewStructLogger(nil)
		evm      = vm.NewEVM(vm.BlockContext{}, &dummyStatedb{}, nil, params.TestChainConfig, vm.Config{Tracer: logger.Hooks()})
		contract = vm.NewContract(common.Address{}, common.Address{}, new(uint256.Int), vm.NewGasBudget(100000, 0), nil)
	)
	contract.Code = []byte{byte(vm.PUSH1), 0x1, byte(vm.PUSH1), 0x0, byte(vm.SSTORE)}
	var index common.Hash
	logger.OnTxStart(evm.GetVMContext(), nil, common.Address{})
	_, err := evm.Run(contract, []byte{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(logger.storage[contract.Address()]) == 0 {
		t.Fatalf("expected exactly 1 changed value on address %x, got %d", contract.Address(), len(logger.storage[contract.Address()]))
	}
	exp := common.BigToHash(big.NewInt(1))
	if logger.storage[contract.Address()][index] != exp {
		t.Errorf("expected %x, got %x", exp, logger.storage[contract.Address()][index])
	}
}

// Tests that blank fields don't appear in logs when JSON marshalled, to reduce
// logs bloat and confusion. See https://github.com/ethereum/go-ethereum/issues/24487
func TestStructLogMarshalingOmitEmpty(t *testing.T) {
	tests := []struct {
		name string
		log  *StructLog
		want string
	}{
		{"empty err and no fields", &StructLog{},
			`{"pc":0,"op":0,"gas":"0x0","gasCost":"0x0","memSize":0,"stack":null,"depth":0,"refund":0,"opName":"STOP"}`},
		{"with err", &StructLog{Err: errors.New("this failed")},
			`{"pc":0,"op":0,"gas":"0x0","gasCost":"0x0","memSize":0,"stack":null,"depth":0,"refund":0,"opName":"STOP","error":"this failed"}`},
		{"with mem", &StructLog{Memory: make([]byte, 2), MemorySize: 2},
			`{"pc":0,"op":0,"gas":"0x0","gasCost":"0x0","memory":"0x0000","memSize":2,"stack":null,"depth":0,"refund":0,"opName":"STOP"}`},
		{"with 0-size mem", &StructLog{Memory: make([]byte, 0)},
			`{"pc":0,"op":0,"gas":"0x0","gasCost":"0x0","memSize":0,"stack":null,"depth":0,"refund":0,"opName":"STOP"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blob, err := json.Marshal(tt.log)
			if err != nil {
				t.Fatal(err)
			}
			if have, want := string(blob), tt.want; have != want {
				t.Fatalf("mismatched results\n\thave: %v\n\twant: %v", have, want)
			}
		})
	}
}

func TestStructLoggerLimitRejectsOversizedEntry(t *testing.T) {
	entry := (&StructLog{Op: vm.STOP, RefundCounter: 1337}).toLegacyJSON()
	logger := NewStructLogger(&Config{Limit: len(entry) - 1})
	logger.env = &tracing.VMContext{StateDB: &dummyStatedb{}}

	logger.OnOpcode(0, byte(vm.STOP), tracing.Gas{}, tracing.OpCost{}, dummyOpContext{}, nil, 0, nil)

	if len(logger.logs) != 0 {
		t.Fatalf("expected oversized entry to be skipped, got %d logs", len(logger.logs))
	}
	if logger.resultSize != 0 {
		t.Fatalf("expected result size to remain zero, got %d", logger.resultSize)
	}
}

func TestStructLoggerLimitAllowsEntryUpToBoundary(t *testing.T) {
	entry := (&StructLog{Op: vm.STOP, RefundCounter: 1337}).toLegacyJSON()
	logger := NewStructLogger(&Config{Limit: len(entry)})
	logger.env = &tracing.VMContext{StateDB: &dummyStatedb{}}

	logger.OnOpcode(0, byte(vm.STOP), tracing.Gas{}, tracing.OpCost{}, dummyOpContext{}, nil, 0, nil)
	logger.OnOpcode(0, byte(vm.STOP), tracing.Gas{}, tracing.OpCost{}, dummyOpContext{}, nil, 0, nil)

	if len(logger.logs) != 1 {
		t.Fatalf("expected exactly one log at the size boundary, got %d", len(logger.logs))
	}
	if logger.resultSize != len(entry) {
		t.Fatalf("expected result size %d, got %d", len(entry), logger.resultSize)
	}
}

// Tests that after Amsterdam the struct logger reports the EIP-8037 state gas
// charged or refilled by an opcode and the reservoir it draws from, and omits
// both fields when they are zero.
func TestStateGasCapture(t *testing.T) {
	var (
		logger = NewStructLogger(nil)
		addr   = common.HexToAddress("0xc0de")
		config = *params.MergedTestChainConfig
		// Create slot 0, then clear it again: the second SSTORE refills the
		// creation charge of the first.
		code = []byte{
			byte(vm.PUSH1), 0x1, byte(vm.PUSH1), 0x0, byte(vm.SSTORE),
			byte(vm.PUSH1), 0x0, byte(vm.PUSH1), 0x0, byte(vm.SSTORE),
			byte(vm.STOP),
		}
		gas     = params.MaxTxGas + 200_000 // reservoir covering the SSTORE state cost
		statedb = state.NewDatabaseForTesting()
	)
	config.AmsterdamBlock = big.NewInt(0)
	st, _ := state.New(types.EmptyRootHash, statedb)
	st.SetCode(addr, code)
	if _, _, err := runtime.Call(addr, nil, &runtime.Config{
		ChainConfig: &config,
		State:       st,
		GasLimit:    gas,
		EVMConfig:   vm.Config{Tracer: logger.Hooks()},
	}); err != nil {
		t.Fatal(err)
	}
	var (
		reservoir = gas - params.MaxTxGas
		stateCost = int64(params.StorageCreationSize * params.CostPerStateByte)
		want      = []struct {
			cost      int64
			reservoir uint64
		}{
			{0, reservoir},                              // PUSH1
			{0, reservoir},                              // PUSH1
			{stateCost, reservoir},                      // SSTORE, creates the slot
			{0, reservoir - uint64(stateCost)},          // PUSH1
			{0, reservoir - uint64(stateCost)},          // PUSH1
			{-stateCost, reservoir - uint64(stateCost)}, // SSTORE, clears it again
			{0, reservoir},                              // STOP
		}
	)
	if len(logger.logs) != len(want) {
		t.Fatalf("wrong number of steps: have %d, want %d", len(logger.logs), len(want))
	}
	for i, entry := range logger.logs {
		var step struct {
			StateGasCost      *int64  `json:"stateGasCost"`
			StateGasReservoir *uint64 `json:"stateGasReservoir"`
		}
		if err := json.Unmarshal(entry, &step); err != nil {
			t.Fatal(err)
		}
		if have := step.StateGasCost; (have == nil) != (want[i].cost == 0) || (have != nil && *have != want[i].cost) {
			t.Errorf("step %d: stateGasCost mismatch, want %d: %s", i, want[i].cost, entry)
		}
		if have := step.StateGasReservoir; have == nil || *have != want[i].reservoir {
			t.Errorf("step %d: stateGasReservoir mismatch, want %d: %s", i, want[i].reservoir, entry)
		}
	}
}

// Tests that after Amsterdam the struct logger reports the account creation a
// CREATE pre-charges in the dynamic gas meter on the CREATE step itself.
func TestCreateStateGasCapture(t *testing.T) {
	var (
		logger  = NewStructLogger(nil)
		addr    = common.HexToAddress("0xc0de")
		config  = *params.MergedTestChainConfig
		code    = []byte{byte(vm.PUSH1), 0x0, byte(vm.PUSH1), 0x0, byte(vm.PUSH1), 0x0, byte(vm.CREATE), byte(vm.STOP)}
		gas     = params.MaxTxGas + 400_000 // reservoir covering the account creation
		statedb = state.NewDatabaseForTesting()
	)
	config.AmsterdamBlock = big.NewInt(0)
	st, _ := state.New(types.EmptyRootHash, statedb)
	st.SetCode(addr, code)
	st.SetBalance(addr, big.NewInt(1), tracing.BalanceChangeUnspecified)
	if _, _, err := runtime.Call(addr, nil, &runtime.Config{
		ChainConfig: &config,
		State:       st,
		GasLimit:    gas,
		EVMConfig:   vm.Config{Tracer: logger.Hooks()},
	}); err != nil {
		t.Fatal(err)
	}
	var (
		reservoir = gas - params.MaxTxGas
		stateCost = int64(params.AccountCreationSize * params.CostPerStateByte)
		want      = []struct {
			cost      int64
			reservoir uint64
		}{
			{0, reservoir},                     // PUSH1
			{0, reservoir},                     // PUSH1
			{0, reservoir},                     // PUSH1
			{stateCost, reservoir},             // CREATE, charges the account creation
			{0, reservoir - uint64(stateCost)}, // STOP
		}
	)
	if len(logger.logs) != len(want) {
		t.Fatalf("wrong number of steps: have %d, want %d: %s", len(logger.logs), len(want), logger.logs)
	}
	for i, entry := range logger.logs {
		var step struct {
			StateGasCost      *int64  `json:"stateGasCost"`
			StateGasReservoir *uint64 `json:"stateGasReservoir"`
		}
		if err := json.Unmarshal(entry, &step); err != nil {
			t.Fatal(err)
		}
		if have := step.StateGasCost; (have == nil) != (want[i].cost == 0) || (have != nil && *have != want[i].cost) {
			t.Errorf("step %d: stateGasCost mismatch, want %d: %s", i, want[i].cost, entry)
		}
		if have := step.StateGasReservoir; have == nil || *have != want[i].reservoir {
			t.Errorf("step %d: stateGasReservoir mismatch, want %d: %s", i, want[i].reservoir, entry)
		}
	}
}
