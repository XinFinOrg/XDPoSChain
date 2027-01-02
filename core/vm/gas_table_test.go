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

package vm

import (
	"bytes"
	"errors"
	"math"
	"math/big"
	"sort"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

// TestMemoryGasCost tests memory gas cost.
func TestMemoryGasCost(t *testing.T) {
	tests := []struct {
		size     uint64
		cost     uint64
		overflow bool
	}{
		{0x1fffffffe0, 36028809887088637, false},
		{0x1fffffffe1, 0, true},
	}
	for i, tt := range tests {
		v, err := memoryGasCost(&Memory{}, tt.size)
		if (err == ErrGasUintOverflow) != tt.overflow {
			t.Errorf("test %d: overflow mismatch: have %v, want %v", i, err == ErrGasUintOverflow, tt.overflow)
		}
		if v != tt.cost {
			t.Errorf("test %d: gas cost mismatch: have %v, want %v", i, v, tt.cost)
		}
	}
}

var eip2200Tests = []struct {
	original byte
	gaspool  uint64
	input    string
	used     uint64
	refund   uint64
	failure  error
}{
	{0, math.MaxUint64, "0x60006000556000600055", 1612, 0, nil},                // 0 -> 0 -> 0
	{0, math.MaxUint64, "0x60006000556001600055", 20812, 0, nil},               // 0 -> 0 -> 1
	{0, math.MaxUint64, "0x60016000556000600055", 20812, 19200, nil},           // 0 -> 1 -> 0
	{0, math.MaxUint64, "0x60016000556002600055", 20812, 0, nil},               // 0 -> 1 -> 2
	{0, math.MaxUint64, "0x60016000556001600055", 20812, 0, nil},               // 0 -> 1 -> 1
	{1, math.MaxUint64, "0x60006000556000600055", 5812, 15000, nil},            // 1 -> 0 -> 0
	{1, math.MaxUint64, "0x60006000556001600055", 5812, 4200, nil},             // 1 -> 0 -> 1
	{1, math.MaxUint64, "0x60006000556002600055", 5812, 0, nil},                // 1 -> 0 -> 2
	{1, math.MaxUint64, "0x60026000556000600055", 5812, 15000, nil},            // 1 -> 2 -> 0
	{1, math.MaxUint64, "0x60026000556003600055", 5812, 0, nil},                // 1 -> 2 -> 3
	{1, math.MaxUint64, "0x60026000556001600055", 5812, 4200, nil},             // 1 -> 2 -> 1
	{1, math.MaxUint64, "0x60026000556002600055", 5812, 0, nil},                // 1 -> 2 -> 2
	{1, math.MaxUint64, "0x60016000556000600055", 5812, 15000, nil},            // 1 -> 1 -> 0
	{1, math.MaxUint64, "0x60016000556002600055", 5812, 0, nil},                // 1 -> 1 -> 2
	{1, math.MaxUint64, "0x60016000556001600055", 1612, 0, nil},                // 1 -> 1 -> 1
	{0, math.MaxUint64, "0x600160005560006000556001600055", 40818, 19200, nil}, // 0 -> 1 -> 0 -> 1
	{1, math.MaxUint64, "0x600060005560016000556000600055", 10818, 19200, nil}, // 1 -> 0 -> 1 -> 0
	{1, 2306, "0x6001600055", 2306, 0, ErrOutOfGas},                            // 1 -> 1 (2300 sentry + 2xPUSH)
	{1, 2307, "0x6001600055", 806, 0, nil},                                     // 1 -> 1 (2301 sentry + 2xPUSH)
}

// TestEIP2200 tests eip 2200.
func TestEIP2200(t *testing.T) {
	for i, tt := range eip2200Tests {
		address := common.BytesToAddress([]byte("contract"))
		db := rawdb.NewMemoryDatabase()
		statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(db))
		statedb.CreateAccount(address)
		statedb.SetCode(address, hexutil.MustDecode(tt.input))
		statedb.SetState(address, common.Hash{}, common.BytesToHash([]byte{tt.original}))
		statedb.Finalise(true) // Push the state into the "original" slot

		vmctx := BlockContext{
			CanTransfer: func(StateDB, common.Address, *uint256.Int) bool { return true },
			Transfer:    func(StateDB, common.Address, common.Address, *uint256.Int, *params.Rules) {},
		}
		evm := NewEVM(vmctx, statedb, nil, params.AllEthashProtocolChanges, Config{ExtraEips: []int{2200}})

		initialGas := NewGasBudget(tt.gaspool, 0)
		_, leftOver, err := evm.Call(common.Address{}, address, nil, initialGas, new(uint256.Int))
		if !errors.Is(err, tt.failure) {
			t.Errorf("test %d: failure mismatch: have %v, want %v", i, err, tt.failure)
		}
		if used := leftOver.Used(initialGas); used != tt.used {
			t.Errorf("test %d: gas used mismatch: have %v, want %v", i, used, tt.used)
		}
		if refund := evm.StateDB.GetRefund(); refund != tt.refund {
			t.Errorf("test %d: gas refund mismatch: have %v, want %v", i, refund, tt.refund)
		}
	}
}

type countingStateDB struct {
	*state.StateDB
	getStateCalls          int
	getCommittedStateCalls int
	getCombinedStateCalls  int
}

func (s *countingStateDB) GetState(addr common.Address, key common.Hash) common.Hash {
	s.getStateCalls++
	return s.StateDB.GetState(addr, key)
}

func (s *countingStateDB) GetCommittedState(addr common.Address, key common.Hash) common.Hash {
	s.getCommittedStateCalls++
	return s.StateDB.GetCommittedState(addr, key)
}

func (s *countingStateDB) GetStateAndCommittedState(addr common.Address, key common.Hash) (common.Hash, common.Hash) {
	s.getCombinedStateCalls++
	return s.StateDB.GetStateAndCommittedState(addr, key)
}

// TestEIP2200UsesCombinedStateGetter tests eip 2200 uses combined state getter.
func TestEIP2200UsesCombinedStateGetter(t *testing.T) {
	address := common.BytesToAddress([]byte("contract"))
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	statedb.CreateAccount(address)
	statedb.SetCode(address, hexutil.MustDecode("0x6002600055"))
	statedb.SetState(address, common.Hash{}, common.BytesToHash([]byte{1}))
	statedb.Finalise(true)

	countingDB := &countingStateDB{StateDB: statedb}
	vmctx := BlockContext{
		CanTransfer: func(StateDB, common.Address, *uint256.Int) bool { return true },
		Transfer:    func(StateDB, common.Address, common.Address, *uint256.Int, *params.Rules) {},
	}
	evm := NewEVM(vmctx, countingDB, nil, params.AllEthashProtocolChanges, Config{ExtraEips: []int{2200}})

	_, _, err := evm.Call(common.Address{}, address, nil, NewGasBudget(math.MaxUint64, 0), new(uint256.Int))
	if err != nil {
		t.Fatalf("call failed: %v", err)
	}
	if countingDB.getCombinedStateCalls == 0 {
		t.Fatalf("expected GetStateAndCommittedState to be used")
	}
	if countingDB.getStateCalls != 0 {
		t.Fatalf("expected GetState to be bypassed, got %d calls", countingDB.getStateCalls)
	}
	if countingDB.getCommittedStateCalls != 0 {
		t.Fatalf("expected GetCommittedState to be bypassed, got %d calls", countingDB.getCommittedStateCalls)
	}
}

// createGasSearchCeiling bounds the gas search in TestCreateGas. A case rejected
// by a size check fails at every gas amount, so the search returns the ceiling.
// The ceiling must therefore exceed what the creation itself costs, otherwise a
// creation that runs out of gas is indistinguishable from one rejected by the
// size check, and the case stops pinning the check.
const createGasSearchCeiling = 1_000_000

var createGasTests = []struct {
	code       string
	eip3860    bool
	gasUsed    uint64
	minimumGas uint64
}{
	// legacy create(0, 0, 0xc000) without 3860 used
	{"0x61C00060006000f0" + "600052" + "60206000F3", false, 41237, 41237},
	// legacy create(0, 0, 0xc000) _with_ 3860
	{"0x61C00060006000f0" + "600052" + "60206000F3", true, 204909, 204909},
	// create2(0, 0, 0xc001, 0) without 3860
	{"0x600061C00160006000f5" + "600052" + "60206000F3", false, 50471, 50471},
	// create2(0, 0, 0x20001, 0) (too large), with 3860
	{"0x60006202000160006000f5" + "600052" + "60206000F3", true, 32012, createGasSearchCeiling},
	// create2(0, 0, 0xc000, 0)
	// This case is trying to deploy code at (within) the Osaka limit
	{"0x600061C00060006000f5" + "600052" + "60206000F3", true, 214128, 214128},
	// create2(0, 0, 0x10001, 0)
	// This case exceeds the Osaka initcode limit but stays within the Amsterdam one
	{"0x60006201000160006000f5" + "600052" + "60206000F3", true, 223363, 223363},
	// create2(0, 0, 0x20001, 0)
	// This case is trying to deploy code exceeding the Amsterdam limit
	{"0x60006202000160006000f5" + "600052" + "60206000F3", true, 32024, createGasSearchCeiling}}

// TestCreateGas tests create gas.
func TestCreateGas(t *testing.T) {
	for i, tt := range createGasTests {
		var gasUsed = uint64(0)
		doCheck := func(testGas int) bool {
			address := common.BytesToAddress([]byte("contract"))
			statedb, _ := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
			statedb.CreateAccount(address)
			statedb.SetCode(address, hexutil.MustDecode(tt.code))
			statedb.Finalise(true)
			vmctx := BlockContext{
				CanTransfer:      func(StateDB, common.Address, *uint256.Int) bool { return true },
				Transfer:         func(StateDB, common.Address, common.Address, *uint256.Int, *params.Rules) {},
				BlockNumber:      big.NewInt(0),
				CostPerStateByte: params.CostPerStateByte,
			}
			config := Config{}
			legacyConfig := *params.AllEthashProtocolChanges
			legacyConfig.EIP1559Block = nil
			legacyConfig.CancunBlock = nil
			legacyConfig.PragueBlock = nil
			legacyConfig.OsakaBlock = nil
			legacyConfig.AmsterdamBlock = nil
			chainConfig := &legacyConfig
			if tt.eip3860 {
				// ExtraEips re-enables EIP-3860; the Amsterdam guard in
				// gasCreateEip3860 keeps gasCreateEip8037 in place.
				config.ExtraEips = []int{3860}
				chainConfig = params.MergedTestChainConfig
			}

			evm := NewEVM(vmctx, statedb, nil, chainConfig, config)
			initialGas := NewGasBudget(uint64(testGas), 0)
			ret, leftOver, err := evm.Call(common.Address{}, address, nil, initialGas, new(uint256.Int))
			if err != nil {
				return false
			}
			gasUsed = leftOver.Used(initialGas)
			if len(ret) != 32 {
				t.Fatalf("test %d: expected 32 bytes returned, have %d", i, len(ret))
			}
			if bytes.Equal(ret, make([]byte, 32)) {
				// Failure
				return false
			}
			return true
		}
		minGas := sort.Search(createGasSearchCeiling, doCheck)
		if uint64(minGas) != tt.minimumGas {
			t.Fatalf("test %d: min gas error, want %d, have %d", i, tt.minimumGas, minGas)
		}
		// If the deployment succeeded, we also check the gas used. The search
		// records it from the last probe it ran, which can be the failing limit
		// just below minGas, so rerun the successful execution.
		if minGas < createGasSearchCeiling {
			if !doCheck(minGas) {
				t.Fatalf("test %d: creation failed at the reported minimum gas %d", i, minGas)
			}
			if gasUsed != tt.gasUsed {
				t.Errorf("test %d: gas used mismatch: have %v, want %v", i, gasUsed, tt.gasUsed)
			}
		}
	}
}

func newCallGasTestEVM(t *testing.T, statedb StateDB, rules params.Rules) *EVM {
	t.Helper()
	evm := NewEVM(BlockContext{
		BlockNumber: big.NewInt(0),
		CanTransfer: func(StateDB, common.Address, *uint256.Int) bool { return true },
		Transfer:    func(StateDB, common.Address, common.Address, *uint256.Int, *params.Rules) {},
	}, statedb, nil, params.TestChainConfig, Config{})
	evm.chainRules = rules
	return evm
}

func newCallGasTestStateDB(t *testing.T) *state.StateDB {
	t.Helper()
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	return statedb
}

// callGasTestStack pushes gas, target and value so Back(0..2) match the CALL layout
func callGasTestStack(gas uint64, target common.Address, value *uint256.Int) *Stack {
	st := newstack()
	st.push(new(uint256.Int))            // retSize
	st.push(new(uint256.Int))            // retOffset
	st.push(new(uint256.Int))            // argsSize
	st.push(new(uint256.Int))            // argsOffset
	st.push(new(uint256.Int).Set(value)) // value
	st.push(new(uint256.Int).SetBytes(target.Bytes()))
	st.push(uint256.NewInt(gas))
	return st
}

// callGasCountingStateDB counts account reads so tests can assert an early out precedes them
type callGasCountingStateDB struct {
	StateDB
	emptyReads int
	codeReads  int
	firstRead  string
}

func (s *callGasCountingStateDB) Empty(addr common.Address) bool {
	s.emptyReads++
	if s.firstRead == "" {
		s.firstRead = "empty"
	}
	return s.StateDB.Empty(addr)
}

func (s *callGasCountingStateDB) GetCode(addr common.Address) []byte {
	s.codeReads++
	if s.firstRead == "" {
		s.firstRead = "code"
	}
	return s.StateDB.GetCode(addr)
}

// TestCallVariantIntrinsicGas pins the stateless and stateful halves of the four variants
func TestCallVariantIntrinsicGas(t *testing.T) {
	var (
		emptyAddr    = common.HexToAddress("0xaa")
		fundedAddr   = common.HexToAddress("0xbb")
		noValue      = new(uint256.Int)
		oneWei       = uint256.NewInt(1)
		eip150And158 = params.Rules{IsEIP150: true, IsEIP158: true}
		eip150Only   = params.Rules{IsEIP150: true}
	)
	tests := []struct {
		name        string
		gasFunc     intrinsicGasFunc
		rules       params.Rules
		value       *uint256.Int
		target      common.Address
		memSize     uint64
		readOnly    bool
		contractGas uint64
		want        uint64
		wantErr     error
	}{
		{"call, no value", gasCallIntrinsic, eip150And158, noValue, emptyAddr, 0, false, 100000, 0, nil},
		{"call, value to empty account", gasCallIntrinsic, eip150And158, oneWei, emptyAddr, 0, false, 100000, params.CallValueTransferGas + params.CallNewAccountGas, nil},
		{"call, value to funded account", gasCallIntrinsic, eip150And158, oneWei, fundedAddr, 0, false, 100000, params.CallValueTransferGas, nil},
		{"call, memory expansion", gasCallIntrinsic, eip150And158, noValue, fundedAddr, 32, false, 100000, 3, nil},
		{"call, value and memory expansion", gasCallIntrinsic, eip150And158, oneWei, emptyAddr, 32, false, 100000, params.CallValueTransferGas + params.CallNewAccountGas + 3, nil},
		{"call, pre-EIP-158 nonexistent account", gasCallIntrinsic, eip150Only, noValue, emptyAddr, 0, false, 100000, params.CallNewAccountGas, nil},
		{"call, pre-EIP-158 value to nonexistent account", gasCallIntrinsic, eip150Only, oneWei, emptyAddr, 0, false, 100000, params.CallNewAccountGas + params.CallValueTransferGas, nil},
		{"call, write protection", gasCallIntrinsic, eip150And158, oneWei, fundedAddr, 0, true, 100000, 0, ErrWriteProtection},
		{"call code, value", gasCallCodeIntrinsic, eip150And158, oneWei, fundedAddr, 0, false, 100000, params.CallValueTransferGas, nil},
		{"call code, no value", gasCallCodeIntrinsic, eip150And158, noValue, fundedAddr, 0, false, 100000, 0, nil},
		{"call code, memory expansion", gasCallCodeIntrinsic, eip150And158, noValue, fundedAddr, 32, false, 100000, 3, nil},
		{"delegate call", gasDelegateCallIntrinsic, eip150And158, noValue, fundedAddr, 0, false, 100000, 0, nil},
		{"delegate call, memory expansion", gasDelegateCallIntrinsic, eip150And158, noValue, fundedAddr, 32, false, 100000, 3, nil},
		{"static call", gasStaticCallIntrinsic, eip150And158, noValue, fundedAddr, 0, false, 100000, 0, nil},
		{"static call, memory expansion", gasStaticCallIntrinsic, eip150And158, noValue, fundedAddr, 32, false, 100000, 3, nil},
		{"call, memory overflow", gasCallIntrinsic, eip150And158, noValue, fundedAddr, 0x1fffffffe1, false, math.MaxUint64, 0, ErrGasUintOverflow},
		{"call code, memory overflow", gasCallCodeIntrinsic, eip150And158, noValue, fundedAddr, 0x1fffffffe1, false, math.MaxUint64, 0, ErrGasUintOverflow},
		{"delegate call, memory overflow", gasDelegateCallIntrinsic, eip150And158, noValue, fundedAddr, 0x1fffffffe1, false, math.MaxUint64, 0, ErrGasUintOverflow},
		{"static call, memory overflow", gasStaticCallIntrinsic, eip150And158, noValue, fundedAddr, 0x1fffffffe1, false, math.MaxUint64, 0, ErrGasUintOverflow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			statedb := newCallGasTestStateDB(t)
			statedb.SetCode(fundedAddr, []byte{byte(STOP)})
			evm := newCallGasTestEVM(t, statedb, tt.rules)
			evm.readOnly = tt.readOnly

			contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int), NewGasBudget(tt.contractGas, 0), nil)
			stack := callGasTestStack(0, tt.target, tt.value)
			defer returnStack(stack)

			got, err := tt.gasFunc(evm, contract, stack, NewMemory(), tt.memSize)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error mismatch: have %v, want %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("gas mismatch: have %v, want %v", got, tt.want)
			}
		})
	}
}

// TestCallVariantGasBinding pins which intrinsic each variant runs at the plain,
// EIP-2929 and EIP-7702 layers. Requested gas is zero, so a wrong binding moves
// the result by the value transfer or new-account charge; the delegate and
// static rows also run read-only.
func TestCallVariantGasBinding(t *testing.T) {
	var (
		emptyAddr = common.HexToAddress("0xaa")
		oneWei    = uint256.NewInt(1)
		rules     = params.Rules{IsEIP150: true, IsEIP158: true}
		coldCost  = params.ColdAccountAccessCostEIP2929 - params.WarmStorageReadCostEIP2929
	)
	tests := []struct {
		name     string
		gasFunc  gasFunc
		readOnly bool
		want     uint64
	}{
		{"call, plain", gasCall, false, params.CallValueTransferGas + params.CallNewAccountGas},
		{"call code, plain", gasCallCode, false, params.CallValueTransferGas},
		{"delegate call, plain", gasDelegateCall, false, 0},
		{"static call, plain", gasStaticCall, false, 0},
		{"call, eip-2929", gasCallEIP2929, false, coldCost + params.CallValueTransferGas + params.CallNewAccountGas},
		{"call code, eip-2929", gasCallCodeEIP2929, false, coldCost + params.CallValueTransferGas},
		{"delegate call, eip-2929", gasDelegateCallEIP2929, false, coldCost},
		{"static call, eip-2929", gasStaticCallEIP2929, false, coldCost},
		{"call, eip-7702", gasCallEIP7702, false, coldCost + params.CallValueTransferGas + params.CallNewAccountGas},
		{"call code, eip-7702", gasCallCodeEIP7702, false, coldCost + params.CallValueTransferGas},
		{"delegate call, eip-7702", gasDelegateCallEIP7702, false, coldCost},
		{"static call, eip-7702", gasStaticCallEIP7702, false, coldCost},
		{"delegate call, static context", gasDelegateCallEIP2929, true, coldCost},
		{"static call, static context", gasStaticCallEIP2929, true, coldCost},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			statedb := newCallGasTestStateDB(t)
			evm := newCallGasTestEVM(t, statedb, rules)
			evm.readOnly = tt.readOnly

			contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int), NewGasBudget(100000, 0), nil)
			stack := callGasTestStack(0, emptyAddr, oneWei)
			defer returnStack(stack)

			got, err := tt.gasFunc(evm, contract, stack, NewMemory(), 0)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if want := (GasCosts{ExecutionGas: tt.want}); got != want {
				t.Errorf("gas mismatch: have %v, want %v", got, want)
			}
		})
	}
}

// TestCallVariantGasCost pins the intrinsic plus the 63/64 nested budget of each calculator
func TestCallVariantGasCost(t *testing.T) {
	var (
		fundedAddr   = common.HexToAddress("0xbb")
		noValue      = new(uint256.Int)
		oneWei       = uint256.NewInt(1)
		eip150And158 = params.Rules{IsEIP150: true, IsEIP158: true}
		eip158Only   = params.Rules{IsEIP158: true}
		// Far above any budget below, so the 63/64 rule decides the nested gas.
		huge = uint64(1) << 40
	)
	tests := []struct {
		name        string
		gasFunc     gasFunc
		rules       params.Rules
		value       *uint256.Int
		memSize     uint64
		contractGas uint64
		requested   uint64
		want        uint64
		wantCallGas uint64
	}{
		// 6400 - 6400/64 = 6300 granted to the callee.
		{"call, 63/64 cap", gasCall, eip150And158, noValue, 0, 6400, huge, 6300, 6300},
		// The value case excludes the stipend: opCall grants it to the callee.
		{"call, value transfer under the cap", gasCall, eip150And158, oneWei, 0, 15400, huge, params.CallValueTransferGas + 6300, 6300},
		{"call, request below the cap", gasCall, eip150And158, noValue, 0, 6400, 100, 100, 100},
		{"call, no EIP-150", gasCall, eip158Only, noValue, 0, 6400, huge, huge, huge},
		{"delegate call, memory expansion", gasDelegateCall, eip150And158, noValue, 32, 6403, huge, 3 + 6300, 6300},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			statedb := newCallGasTestStateDB(t)
			statedb.SetCode(fundedAddr, []byte{byte(STOP)})
			evm := newCallGasTestEVM(t, statedb, tt.rules)

			contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int), NewGasBudget(tt.contractGas, 0), nil)
			stack := callGasTestStack(tt.requested, fundedAddr, tt.value)
			defer returnStack(stack)

			got, err := tt.gasFunc(evm, contract, stack, NewMemory(), tt.memSize)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if want := (GasCosts{ExecutionGas: tt.want}); got != want {
				t.Errorf("gas mismatch: have %v, want %v", got, want)
			}
			if evm.callGasTemp != tt.wantCallGas {
				t.Errorf("callGasTemp mismatch: have %d, want %d", evm.callGasTemp, tt.wantCallGas)
			}
		})
	}
}

// TestCallVariantGasEIP7702 pins the EIP-7702 wrapper charges, aggregation and refund
func TestCallVariantGasEIP7702(t *testing.T) {
	var (
		delegated    = common.HexToAddress("0xdead")
		plainAddr    = common.HexToAddress("0xbb")
		target       = common.HexToAddress("0xaa")
		noValue      = new(uint256.Int)
		oneWei       = uint256.NewInt(1)
		eip150And158 = params.Rules{IsEIP150: true, IsEIP158: true}
		huge         = uint64(1) << 40
	)
	tests := []struct {
		name        string
		gasFunc     gasFunc
		account     common.Address
		value       *uint256.Int
		warmAccount bool
		warmTarget  bool
		contractGas uint64
		want        uint64
		wantCallGas uint64
	}{
		// Cold account 2500, cold delegated target 2600, then 63/64 of the rest.
		{"call, cold delegation", gasCallEIP7702, delegated, noValue, false, false, 100000, 2500 + 2600 + 93418, 93418},
		{"call, warm delegation", gasCallEIP7702, delegated, noValue, true, true, 100000, 100 + 98340, 98340},
		{"call, warm account and cold target", gasCallEIP7702, delegated, noValue, true, false, 100000, 2600 + 95879, 95879},
		{"call, no delegation", gasCallEIP7702, plainAddr, noValue, false, false, 100000, 2500 + 95977, 95977},
		{"call code, value", gasCallCodeEIP7702, plainAddr, oneWei, false, false, 17900, 2500 + params.CallValueTransferGas + 6300, 6300},
		// The delegated-call intrinsic is charged before the delegation lookup,
		// so the cold account charge, the value transfer and the cold delegation
		// charge all have to fit: an exact fit leaves nothing for the nested call.
		{"call code, value, cold delegation", gasCallCodeEIP7702, delegated, oneWei, false, false, 2500 + params.CallValueTransferGas + 2600, 2500 + params.CallValueTransferGas + 2600, 0},
		{"delegate call", gasDelegateCallEIP7702, plainAddr, noValue, false, false, 8900, 2500 + 6300, 6300},
		{"static call", gasStaticCallEIP7702, plainAddr, noValue, false, false, 8900, 2500 + 6300, 6300},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			statedb := newCallGasTestStateDB(t)
			statedb.SetCode(delegated, types.AddressToDelegation(target))
			statedb.SetCode(plainAddr, []byte{byte(STOP)})
			if tt.warmAccount {
				statedb.AddAddressToAccessList(tt.account)
			}
			if tt.warmTarget {
				statedb.AddAddressToAccessList(target)
			}
			evm := newCallGasTestEVM(t, statedb, eip150And158)

			contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int), NewGasBudget(tt.contractGas, 0), nil)
			stack := callGasTestStack(huge, tt.account, tt.value)
			defer returnStack(stack)

			got, err := tt.gasFunc(evm, contract, stack, NewMemory(), 0)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if want := (GasCosts{ExecutionGas: tt.want}); got != want {
				t.Errorf("gas mismatch: have %v, want %v", got, want)
			}
			if evm.callGasTemp != tt.wantCallGas {
				t.Errorf("callGasTemp mismatch: have %d, want %d", evm.callGasTemp, tt.wantCallGas)
			}
			if contract.Gas.ExecutionGas != tt.contractGas {
				t.Errorf("contract gas not restored: have %d, want %d", contract.Gas.ExecutionGas, tt.contractGas)
			}
			if contract.Gas.UsedExecutionGas != 0 {
				t.Errorf("contract usage not restored: have %d, want 0", contract.Gas.UsedExecutionGas)
			}
		})
	}
}

// TestCallVariantGasEIP8037 pins the Amsterdam wrapper's temporary charges and
// the state-gas cost returned to the interpreter.
func TestCallVariantGasEIP8037(t *testing.T) {
	var (
		emptyAddr = common.HexToAddress("0xaa")
		oneWei    = uint256.NewInt(1)
		coldCost  = params.ColdAccountAccessCostEIP2929 - params.WarmStorageReadCostEIP2929
		stateGas  = uint64(params.AccountCreationSize * params.CostPerStateByte)
		rules     = params.Rules{IsEIP150: true, IsEIP158: true, IsAmsterdam: true}
		huge      = uint64(1) << 40
	)
	for _, tt := range []struct {
		name        string
		reservoir   uint64
		requested   uint64
		wantCallGas uint64
	}{
		{"no reservoir", 0, 0, 0},
		// 63/64 of the 404900 execution gas left after the 83600 state-gas spill.
		{"partial reservoir", 100_000, huge, 398574},
		{"covered reservoir", 200_000, 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			statedb := newCallGasTestStateDB(t)
			evm := newCallGasTestEVM(t, statedb, rules)
			evm.Context.CostPerStateByte = params.CostPerStateByte

			initial := NewGasBudget(500_000, tt.reservoir)
			contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int), initial, nil)
			stack := callGasTestStack(tt.requested, emptyAddr, oneWei)
			defer returnStack(stack)

			got, err := gasCallEIP8037(evm, contract, stack, NewMemory(), 0)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			wantCost := GasCosts{
				ExecutionGas: coldCost + params.CallValueTransferGas + tt.wantCallGas,
				StateGas:     stateGas,
			}
			if got != wantCost {
				t.Errorf("gas mismatch: have %v, want %v", got, wantCost)
			}
			if evm.callGasTemp != tt.wantCallGas {
				t.Errorf("callGasTemp mismatch: have %d, want %d", evm.callGasTemp, tt.wantCallGas)
			}
			if contract.Gas != initial {
				t.Errorf("contract gas not restored: have %v, want %v", contract.Gas, initial)
			}
			if _, ok := contract.Gas.Charge(got); !ok {
				t.Fatalf("interpreter charge rejected: got %v from %v", got, initial)
			}
			spill := stateGas - min(stateGas, tt.reservoir)
			wantBudget := GasBudget{
				ExecutionGas:     initial.ExecutionGas - coldCost - params.CallValueTransferGas - spill - tt.wantCallGas,
				StateGas:         initial.StateGas - (stateGas - spill),
				UsedExecutionGas: coldCost + params.CallValueTransferGas + tt.wantCallGas,
				UsedStateGas:     int64(stateGas),
				Spilled:          spill,
			}
			if contract.Gas != wantBudget {
				t.Errorf("budget mismatch: have %v, want %v", contract.Gas, wantBudget)
			}
		})
	}
	t.Run("temporary charge failure restores gas", func(t *testing.T) {
		statedb := newCallGasTestStateDB(t)
		evm := newCallGasTestEVM(t, statedb, rules)

		// One unit short of the value-transfer charge after the cold access debit.
		initial := NewGasBudget(coldCost+params.CallValueTransferGas-1, 0)
		contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int), initial, nil)
		stack := callGasTestStack(0, emptyAddr, oneWei)
		defer returnStack(stack)

		if _, err := gasCallEIP8037(evm, contract, stack, NewMemory(), 0); !errors.Is(err, ErrOutOfGas) {
			t.Fatalf("error mismatch: have %v, want %v", err, ErrOutOfGas)
		}
		if contract.Gas != initial {
			t.Errorf("contract gas not restored: have %v, want %v", contract.Gas, initial)
		}
	})
}

// TestCallVariantGasEarlyOut covers the guards of all three layers: the plain
// calculator rejects before the account read, the EIP-2929 wrapper propagates
// it, and the EIP-7702 wrapper rejects before the delegation lookup, and before
// the access-list write on a static-context value transfer. The stateless-half
// guards are strict inequalities, so an exactly covered call is accepted.
func TestCallVariantGasEarlyOut(t *testing.T) {
	var (
		emptyAddr   = common.HexToAddress("0xaa")
		fundedAddr  = common.HexToAddress("0xbb")
		delegated   = common.HexToAddress("0xcc")
		oneWei      = uint256.NewInt(1)
		coldCost    = params.ColdAccountAccessCostEIP2929 - params.WarmStorageReadCostEIP2929
		rules       = params.Rules{IsEIP150: true, IsEIP158: true}
		berlinRules = params.Rules{IsEIP150: true, IsEIP158: true, IsBerlin: true}
	)
	t.Run("call before the account is inspected", func(t *testing.T) {
		statedb := &callGasCountingStateDB{StateDB: newCallGasTestStateDB(t)}
		evm := newCallGasTestEVM(t, statedb, rules)

		// One unit short of the value transfer charge
		contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int), NewGasBudget(params.CallValueTransferGas-1, 0), nil)
		stack := callGasTestStack(0, emptyAddr, oneWei)
		defer returnStack(stack)

		if _, err := gasCallIntrinsic(evm, contract, stack, NewMemory(), 0); !errors.Is(err, ErrOutOfGas) {
			t.Fatalf("error mismatch: have %v, want %v", err, ErrOutOfGas)
		}
		if statedb.emptyReads != 0 {
			t.Errorf("target account inspected before the stateless half was covered: %d reads", statedb.emptyReads)
		}
	})
	t.Run("the account is inspected when the intrinsic is covered", func(t *testing.T) {
		statedb := &callGasCountingStateDB{StateDB: newCallGasTestStateDB(t)}
		evm := newCallGasTestEVM(t, statedb, rules)

		contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int), NewGasBudget(100000, 0), nil)
		stack := callGasTestStack(0, emptyAddr, oneWei)
		defer returnStack(stack)

		if _, err := gasCallIntrinsic(evm, contract, stack, NewMemory(), 0); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if statedb.emptyReads == 0 {
			t.Errorf("the counting StateDB did not observe the account read")
		}
	})
	t.Run("7702 before the target code is read", func(t *testing.T) {
		statedb := &callGasCountingStateDB{StateDB: newCallGasTestStateDB(t)}
		evm := newCallGasTestEVM(t, statedb, rules)

		// Enough for the cold charge and the stateless half, but not for the
		// new-account charge on an empty target
		contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int), NewGasBudget(36000, 0), nil)
		stack := callGasTestStack(0, emptyAddr, oneWei)
		defer returnStack(stack)

		if _, err := gasCallEIP7702(evm, contract, stack, NewMemory(), 0); !errors.Is(err, ErrOutOfGas) {
			t.Fatalf("error mismatch: have %v, want %v", err, ErrOutOfGas)
		}
		if statedb.codeReads != 0 {
			t.Errorf("target code read before the intrinsic cost was covered: %d reads", statedb.codeReads)
		}
		if contract.Gas.ExecutionGas != 36000-coldCost || contract.Gas.UsedExecutionGas != coldCost {
			t.Errorf("contract gas mismatch: have %d/%d, want %d/%d", contract.Gas.ExecutionGas, contract.Gas.UsedExecutionGas, 36000-coldCost, coldCost)
		}
	})
	t.Run("7702 charges the intrinsic before the delegation lookup", func(t *testing.T) {
		statedb := &callGasCountingStateDB{StateDB: newCallGasTestStateDB(t)}
		statedb.SetCode(delegated, types.AddressToDelegation(fundedAddr))
		evm := newCallGasTestEVM(t, statedb, rules)

		// The intrinsic is deducted before the lookup, so the lookup's charge is
		// rejected against the reduced balance.
		initial := coldCost + params.CallValueTransferGas + params.ColdAccountAccessCostEIP2929 - 1
		contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int),
			NewGasBudget(initial, 0), nil)
		stack := callGasTestStack(0, delegated, oneWei)
		defer returnStack(stack)

		if _, err := gasCallEIP7702(evm, contract, stack, NewMemory(), 0); !errors.Is(err, ErrOutOfGas) {
			t.Fatalf("error mismatch: have %v, want %v", err, ErrOutOfGas)
		}
		// The intrinsic reads the recipient before the delegation lookup reads
		// the authority's code.
		if statedb.firstRead != "empty" {
			t.Errorf("first state read = %q, want the intrinsic's account check", statedb.firstRead)
		}
		// The provisional cold and intrinsic charges stay on the error path.
		if wantExecution, wantUsed := initial-coldCost-params.CallValueTransferGas, coldCost+params.CallValueTransferGas; contract.Gas.ExecutionGas != wantExecution || contract.Gas.UsedExecutionGas != wantUsed {
			t.Errorf("contract gas mismatch: have %d/%d, want %d/%d", contract.Gas.ExecutionGas, contract.Gas.UsedExecutionGas, wantExecution, wantUsed)
		}
	})
	t.Run("7702 keeps provisional debits without an opcode event on error", func(t *testing.T) {
		statedb := newCallGasTestStateDB(t)
		statedb.SetCode(delegated, types.AddressToDelegation(fundedAddr))
		statedb.AddAddressToAccessList(delegated)
		statedb.AddAddressToAccessList(fundedAddr)
		evm := newCallGasTestEVM(t, statedb, rules)
		var events []tracing.GasChangeReason
		evm.Config.Tracer = &tracing.Hooks{
			OnGasChangeV2: func(old, next tracing.Gas, reason tracing.GasChangeReason) {
				events = append(events, reason)
			},
		}
		contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int),
			NewGasBudget(params.CallValueTransferGas+99, 0), nil)
		stack := callGasTestStack(0, delegated, oneWei)
		defer returnStack(stack)

		if _, err := gasCallCodeEIP7702(evm, contract, stack, NewMemory(), 0); !errors.Is(err, ErrOutOfGas) {
			t.Fatalf("error mismatch: have %v, want %v", err, ErrOutOfGas)
		}
		if len(events) != 0 {
			t.Fatalf("gas events = %+v, want none", events)
		}
		if wantExecution, wantUsed := uint64(99), params.CallValueTransferGas; contract.Gas.ExecutionGas != wantExecution || contract.Gas.UsedExecutionGas != wantUsed {
			t.Errorf("contract gas mismatch: have %d/%d, want %d/%d", contract.Gas.ExecutionGas, contract.Gas.UsedExecutionGas, wantExecution, wantUsed)
		}
	})
	t.Run("7702 write protection before the access list", func(t *testing.T) {
		statedb := newCallGasTestStateDB(t)
		evm := newCallGasTestEVM(t, statedb, rules)
		evm.readOnly = true

		// Rejected before the access-list write and cold charge; the intrinsic
		// check would fire only after both
		contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int), NewGasBudget(100000, 0), nil)
		stack := callGasTestStack(0, emptyAddr, oneWei)
		defer returnStack(stack)

		if _, err := gasCallEIP7702(evm, contract, stack, NewMemory(), 0); !errors.Is(err, ErrWriteProtection) {
			t.Fatalf("error mismatch: have %v, want %v", err, ErrWriteProtection)
		}
		if statedb.AddressInAccessList(emptyAddr) {
			t.Errorf("target joined the access list before the write protection check")
		}
		if contract.Gas.ExecutionGas != 100000 {
			t.Errorf("contract gas changed: have %d, want %d", contract.Gas.ExecutionGas, 100000)
		}
	})
	t.Run("2929 wrapper propagates the early out", func(t *testing.T) {
		statedb := &callGasCountingStateDB{StateDB: newCallGasTestStateDB(t)}
		evm := newCallGasTestEVM(t, statedb, berlinRules)

		// After the cold charge, one unit short of the value transfer charge, so
		// the stateless half is uncovered and the target must stay unread
		contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int),
			NewGasBudget(params.ColdAccountAccessCostEIP2929-params.WarmStorageReadCostEIP2929+params.CallValueTransferGas-1, 0), nil)
		stack := callGasTestStack(0, emptyAddr, oneWei)
		defer returnStack(stack)

		if _, err := gasCallEIP2929(evm, contract, stack, NewMemory(), 0); !errors.Is(err, ErrOutOfGas) {
			t.Fatalf("error mismatch: have %v, want %v", err, ErrOutOfGas)
		}
		if statedb.emptyReads != 0 {
			t.Errorf("target account inspected before the stateless half was covered: %d reads", statedb.emptyReads)
		}
	})
	t.Run("call accepts an exactly covered intrinsic", func(t *testing.T) {
		statedb := newCallGasTestStateDB(t)
		statedb.SetCode(fundedAddr, []byte{byte(STOP)})
		evm := newCallGasTestEVM(t, statedb, rules)

		// An existing account with value costs exactly the transfer charge, and
		// an exact fit is accepted; only a shortfall is rejected
		contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int), NewGasBudget(params.CallValueTransferGas, 0), nil)
		stack := callGasTestStack(0, fundedAddr, oneWei)
		defer returnStack(stack)

		gas, err := gasCall(evm, contract, stack, NewMemory(), 0)
		if err != nil {
			t.Fatalf("exactly covered intrinsic rejected: %v", err)
		}
		if want := (GasCosts{ExecutionGas: params.CallValueTransferGas}); gas != want {
			t.Errorf("gas mismatch: have %v, want %v", gas, want)
		}
	})
	t.Run("7702 accepts an exactly covered intrinsic", func(t *testing.T) {
		statedb := newCallGasTestStateDB(t)
		statedb.SetCode(fundedAddr, []byte{byte(STOP)})
		evm := newCallGasTestEVM(t, statedb, rules)

		// After the cold charge, what is left covers the intrinsic exactly
		coldCost := params.ColdAccountAccessCostEIP2929 - params.WarmStorageReadCostEIP2929
		contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int),
			NewGasBudget(coldCost+params.CallValueTransferGas, 0), nil)
		stack := callGasTestStack(0, fundedAddr, oneWei)
		defer returnStack(stack)

		gas, err := gasCallEIP7702(evm, contract, stack, NewMemory(), 0)
		if err != nil {
			t.Fatalf("exactly covered intrinsic rejected: %v", err)
		}
		if want := (GasCosts{ExecutionGas: coldCost + params.CallValueTransferGas}); gas != want {
			t.Errorf("gas mismatch: have %v, want %v", gas, want)
		}
	})
}

// TestCallVariantGasOpcodeCost runs the four variants through the jump table,
// covering the wiring and the constant and dynamic gas end to end.
func TestCallVariantGasOpcodeCost(t *testing.T) {
	var (
		caller     = common.HexToAddress("0xc0de")
		emptyAddr  = common.HexToAddress("0xaa")
		fundedAddr = common.HexToAddress("0xbb")
	)
	// Osaka and Amsterdam only add opcodes, so disable them to keep costs stable
	chainConfig := *params.TestChainConfig
	chainConfig.OsakaBlock = nil
	chainConfig.AmsterdamBlock = nil

	makeCode := func(op OpCode, target common.Address, value byte) []byte {
		code := []byte{byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00}
		if op == CALL || op == CALLCODE {
			code = append(code, byte(PUSH1), value)
		}
		code = append(code, byte(PUSH20))
		code = append(code, target.Bytes()...)
		return append(code, byte(PUSH1), 0xff, byte(op), byte(POP), byte(STOP))
	}

	tests := []struct {
		name   string
		op     OpCode
		target common.Address
		value  byte
		// 100 warm + 2500 cold + intrinsic + the 255 requested; a value transfer
		// also grants the stipend to the callee outside this cost
		want uint64
	}{
		{"call to an empty account with value", CALL, emptyAddr, 1, 100 + 2500 + params.CallValueTransferGas + params.CallNewAccountGas + 255},
		{"call to a funded account with value", CALL, fundedAddr, 1, 100 + 2500 + params.CallValueTransferGas + 255},
		{"call without value", CALL, fundedAddr, 0, 100 + 2500 + 255},
		{"call code with value", CALLCODE, fundedAddr, 1, 100 + 2500 + params.CallValueTransferGas + 255},
		{"delegate call", DELEGATECALL, fundedAddr, 0, 100 + 2500 + 255},
		{"static call", STATICCALL, fundedAddr, 0, 100 + 2500 + 255},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			statedb := newCallGasTestStateDB(t)
			statedb.SetCode(fundedAddr, []byte{byte(STOP)})
			statedb.SetCode(caller, makeCode(tt.op, tt.target, tt.value))

			var (
				got    uint64
				traced bool
			)
			evm := NewEVM(BlockContext{
				BlockNumber: big.NewInt(0),
				CanTransfer: func(StateDB, common.Address, *uint256.Int) bool { return true },
				Transfer:    func(StateDB, common.Address, common.Address, *uint256.Int, *params.Rules) {},
			}, statedb, nil, &chainConfig, Config{Tracer: &tracing.Hooks{
				OnOpcode: func(pc uint64, op byte, gas, cost uint64, scope tracing.OpContext, rData []byte, depth int, err error) {
					if OpCode(op) == tt.op && !traced {
						got, traced = cost, true
					}
				},
			}})
			if _, _, err := evm.Call(common.Address{}, caller, nil, NewGasBudget(1000000, 0), new(uint256.Int)); err != nil {
				t.Fatalf("call failed: %v", err)
			}
			if !traced {
				t.Fatalf("%v was not executed", tt.op)
			}
			if got != tt.want {
				t.Errorf("opcode cost mismatch: have %d, want %d", got, tt.want)
			}
		})
	}
}

// TestCallVariantGasColdAccessTracerReason pins that the cold-access charge is
// reported once, by the interpreter's opcode event rather than the wrapper
func TestCallVariantGasColdAccessTracerReason(t *testing.T) {
	t.Run("EIP-2929 wrapper", func(t *testing.T) {
		var reasons []tracing.GasChangeReason
		evm := newCallGasTestEVM(t, newCallGasTestStateDB(t), params.Rules{IsEIP150: true, IsEIP158: true, IsBerlin: true})
		evm.Config.Tracer = &tracing.Hooks{OnGasChange: func(_, _ uint64, reason tracing.GasChangeReason) {
			reasons = append(reasons, reason)
		}}
		contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int), NewGasBudget(100000, 0), nil)
		stack := callGasTestStack(0, common.HexToAddress("0xaa"), new(uint256.Int))
		defer returnStack(stack)

		if _, err := gasCallEIP2929(evm, contract, stack, NewMemory(), 0); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(reasons) != 0 {
			t.Errorf("cold access reported to the tracer: %v", reasons)
		}
		// The cold charge is part of the returned cost, so the temporary
		// direct charge must not stay in the usage accumulator.
		if contract.Gas.UsedExecutionGas != 0 {
			t.Errorf("cold charge counted twice: used execution %d, want 0", contract.Gas.UsedExecutionGas)
		}
	})
	t.Run("EIP-7702 wrapper", func(t *testing.T) {
		var reasons []tracing.GasChangeReason
		statedb := newCallGasTestStateDB(t)
		target := common.HexToAddress("0xdead")
		statedb.SetCode(target, types.AddressToDelegation(common.HexToAddress("0xbbb")))
		evm := newCallGasTestEVM(t, statedb, params.Rules{IsEIP150: true, IsEIP158: true, IsPrague: true})
		evm.Config.Tracer = &tracing.Hooks{OnGasChange: func(_, _ uint64, reason tracing.GasChangeReason) {
			reasons = append(reasons, reason)
		}}
		contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int), NewGasBudget(100000, 0), nil)
		stack := callGasTestStack(0, target, new(uint256.Int))
		defer returnStack(stack)

		if _, err := gasCallEIP7702(evm, contract, stack, NewMemory(), 0); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(reasons) != 0 {
			t.Errorf("cold access reported to the tracer: %v", reasons)
		}
		// The direct charges are undone and re-charged through the returned cost.
		if contract.Gas.UsedExecutionGas != 0 {
			t.Errorf("direct charge counted twice: used execution %d, want 0", contract.Gas.UsedExecutionGas)
		}
	})
	t.Run("interpreter reports the whole budget once", func(t *testing.T) {
		for _, tt := range []struct {
			name     string
			config   func(*params.ChainConfig)
			delegate bool
			wantCost uint64
		}{
			// Cancun is the newest fork the mainnet schedules and runs the
			// EIP-2929 wrapper; apothem schedules Prague at 84333000 and the
			// devnet at 50000, where the EIP-7702 wrapper takes over.
			{"Cancun (EIP-2929 wrapper)", func(c *params.ChainConfig) {
				c.PragueBlock = nil
				c.OsakaBlock = nil
				c.AmsterdamBlock = nil
			}, false, 2855},
			// Prague wires the EIP-7702 wrapper; the mainnet schedules none
			{"Prague (EIP-7702 wrapper)", func(c *params.ChainConfig) {
				c.OsakaBlock = nil
				c.AmsterdamBlock = nil
			}, true, 5455},
		} {
			t.Run(tt.name, func(t *testing.T) {
				var (
					caller       = common.HexToAddress("0xc0de")
					target       = common.HexToAddress("0xaa")
					coldReported int
					opcodeDeltas []uint64
				)
				statedb := newCallGasTestStateDB(t)
				code := []byte{byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00}
				code = append(code, byte(PUSH20))
				code = append(code, target.Bytes()...)
				code = append(code, byte(PUSH1), 0xff, byte(CALL), byte(POP), byte(STOP))
				statedb.SetCode(caller, code)
				if tt.delegate {
					statedb.SetCode(target, types.AddressToDelegation(common.HexToAddress("0xbbb")))
				}

				chainConfig := *params.TestChainConfig
				tt.config(&chainConfig)

				evm := NewEVM(BlockContext{
					BlockNumber: big.NewInt(0),
					CanTransfer: func(StateDB, common.Address, *uint256.Int) bool { return true },
					Transfer:    func(StateDB, common.Address, common.Address, *uint256.Int, *params.Rules) {},
				}, statedb, nil, &chainConfig, Config{Tracer: &tracing.Hooks{
					OnGasChange: func(old, new uint64, reason tracing.GasChangeReason) {
						switch reason {
						case tracing.GasChangeCallStorageColdAccess:
							coldReported++
						case tracing.GasChangeCallOpCode:
							if old > new {
								opcodeDeltas = append(opcodeDeltas, old-new)
							}
						}
					},
				}})
				const startGas = uint64(1000000)
				if _, _, err := evm.Call(common.Address{}, caller, nil, NewGasBudget(startGas, 0), new(uint256.Int)); err != nil {
					t.Fatalf("call failed: %v", err)
				}
				if coldReported != 0 {
					t.Errorf("cold access reported as its own gas event %d times", coldReported)
				}
				// The whole CALL budget: 100 + 2500 + the 255 requested, plus 2600
				// cold delegation on Prague; it must appear exactly once
				callCost := tt.wantCost
				var reported int
				for _, delta := range opcodeDeltas {
					if delta == callCost {
						reported++
					}
				}
				if reported != 1 {
					t.Errorf("CALL budget reported %d times, want 1 (deltas: %v)", reported, opcodeDeltas)
				}
			})
		}
	})
}

// TestCallVariantGasEIP2929BindingPosition pins the stack position each wrapper
// reads the target from (a wrong position charges the cold access twice) and
// that the cold charge is handed back to the caller.
func TestCallVariantGasEIP2929BindingPosition(t *testing.T) {
	target := common.HexToAddress("0xaa")
	noValue := new(uint256.Int)
	coldCost := params.ColdAccountAccessCostEIP2929 - params.WarmStorageReadCostEIP2929
	tests := []struct {
		name    string
		gasFunc gasFunc
	}{
		{"call", gasCallEIP2929},
		{"call code", gasCallCodeEIP2929},
		{"delegate call", gasDelegateCallEIP2929},
		{"static call", gasStaticCallEIP2929},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			statedb := newCallGasTestStateDB(t)
			statedb.SetCode(target, []byte{byte(STOP)})
			evm := newCallGasTestEVM(t, statedb, params.Rules{IsEIP150: true, IsEIP158: true, IsBerlin: true})
			const startGas = uint64(100000)
			contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int), NewGasBudget(startGas, 0), nil)

			var got [2]GasCosts
			for i, requested := range []uint64{0, 1} {
				stack := callGasTestStack(requested, target, noValue)
				gas, err := tt.gasFunc(evm, contract, stack, NewMemory(), 0)
				returnStack(stack)
				if err != nil {
					t.Fatalf("call %d: unexpected error: %v", i, err)
				}
				if contract.Gas.ExecutionGas != startGas {
					t.Errorf("call %d: contract gas not restored: have %d, want %d", i, contract.Gas.ExecutionGas, startGas)
				}
				got[i] = gas
			}
			if !statedb.AddressInAccessList(target) {
				t.Errorf("call target was not added to the access list")
			}
			if want := (GasCosts{ExecutionGas: coldCost}); got[0] != want {
				t.Errorf("first call: have %v, want %v", got[0], want)
			}
			if want := (GasCosts{ExecutionGas: 1}); got[1] != want {
				t.Errorf("second call to the same address is not warm: have %v, want %v", got[1], want)
			}
		})
	}
}

func TestCallVariantGasEIP2929RestoresGasOnError(t *testing.T) {
	coldCost := params.ColdAccountAccessCostEIP2929 - params.WarmStorageReadCostEIP2929
	target := common.HexToAddress("0xaa")
	zero := new(uint256.Int)
	one := uint256.NewInt(1)

	tests := []struct {
		name       string
		gasFunc    gasFunc
		startGas   uint64
		value      *uint256.Int
		memorySize uint64
		readOnly   bool
		wantErr    error
	}{
		{
			name:     "call ErrOutOfGas on value transfer",
			gasFunc:  gasCallEIP2929,
			startGas: coldCost + params.CallValueTransferGas - 1,
			value:    one,
			wantErr:  ErrOutOfGas,
		},
		{
			name:     "call ErrWriteProtection",
			gasFunc:  gasCallEIP2929,
			startGas: 100_000,
			value:    one,
			readOnly: true,
			wantErr:  ErrWriteProtection,
		},
		{
			name:       "call ErrGasUintOverflow",
			gasFunc:    gasCallEIP2929,
			startGas:   100_000,
			value:      zero,
			memorySize: 0x1fffffffe1,
			wantErr:    ErrGasUintOverflow,
		},
		{
			name:     "call ErrOutOfGas on coldCost",
			gasFunc:  gasCallEIP2929,
			startGas: coldCost - 1,
			value:    zero,
			wantErr:  ErrOutOfGas,
		},
		{
			name:     "callcode ErrOutOfGas on coldCost",
			gasFunc:  gasCallCodeEIP2929,
			startGas: coldCost - 1,
			value:    zero,
			wantErr:  ErrOutOfGas,
		},
		{
			name:       "callcode ErrGasUintOverflow",
			gasFunc:    gasCallCodeEIP2929,
			startGas:   100_000,
			value:      zero,
			memorySize: 0x1fffffffe1,
			wantErr:    ErrGasUintOverflow,
		},
		{
			name:     "delegatecall ErrOutOfGas on coldCost",
			gasFunc:  gasDelegateCallEIP2929,
			startGas: coldCost - 1,
			value:    zero,
			wantErr:  ErrOutOfGas,
		},
		{
			name:       "delegatecall ErrGasUintOverflow",
			gasFunc:    gasDelegateCallEIP2929,
			startGas:   100_000,
			value:      zero,
			memorySize: 0x1fffffffe1,
			wantErr:    ErrGasUintOverflow,
		},
		{
			name:     "staticcall ErrOutOfGas on coldCost",
			gasFunc:  gasStaticCallEIP2929,
			startGas: coldCost - 1,
			value:    zero,
			wantErr:  ErrOutOfGas,
		},
		{
			name:       "staticcall ErrGasUintOverflow",
			gasFunc:    gasStaticCallEIP2929,
			startGas:   100_000,
			value:      zero,
			memorySize: 0x1fffffffe1,
			wantErr:    ErrGasUintOverflow,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			statedb := newCallGasTestStateDB(t)
			statedb.SetCode(target, []byte{byte(STOP)})
			evm := newCallGasTestEVM(t, statedb, params.Rules{IsEIP150: true, IsEIP158: true, IsBerlin: true})
			evm.readOnly = tt.readOnly

			wantGas := NewGasBudget(tt.startGas, 0)
			contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int), wantGas, nil)
			stack := callGasTestStack(1000, target, tt.value)
			defer returnStack(stack)

			_, err := tt.gasFunc(evm, contract, stack, NewMemory(), tt.memorySize)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
			if contract.Gas != wantGas {
				t.Fatalf("contract.Gas = %+v, want %+v", contract.Gas, wantGas)
			}
		})
	}
}

func TestCallVariantGasEIP2929FailedExecutionTracerNoGap(t *testing.T) {
	caller := common.HexToAddress("0xc0de")
	target := common.HexToAddress("0xaa")
	// CALL(gas=0, addr=target, value=1, inOffset=0, inSize=0, outOffset=0, outSize=0)
	code := []byte{
		byte(PUSH1), 0x00,
		byte(PUSH1), 0x00,
		byte(PUSH1), 0x00,
		byte(PUSH1), 0x00,
		byte(PUSH1), 0x01,
		byte(PUSH20),
	}
	code = append(code, target.Bytes()...)
	code = append(code, byte(PUSH1), 0x00, byte(CALL), byte(STOP))

	tests := []struct {
		name          string
		startGas      uint64
		static        bool
		wantErr       error
		wantFailedOld uint64
	}{
		{
			name:          "ErrOutOfGas",
			startGas:      11_620, // 7xPUSH (21) + constant CALL (100) = 121 -> 11499 remaining before dynamicGas
			wantErr:       ErrOutOfGas,
			wantFailedOld: 11_499,
		},
		{
			name:          "ErrWriteProtection",
			startGas:      100_000, // 7xPUSH (21) + constant CALL (100) = 121 -> 99879 remaining before dynamicGas
			static:        true,
			wantErr:       ErrOutOfGas, // interpreter maps CALL dynamicGas ErrWriteProtection under ErrOutOfGas
			wantFailedOld: 99_879,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			statedb := newCallGasTestStateDB(t)
			statedb.SetCode(caller, code)
			statedb.SetCode(target, []byte{byte(STOP)})
			statedb.AddBalance(caller, big.NewInt(10), tracing.BalanceChangeUnspecified)

			chainConfig := *params.TestChainConfig
			chainConfig.PragueBlock = nil
			chainConfig.OsakaBlock = nil
			chainConfig.AmsterdamBlock = nil

			var events []gasEvent
			evm := NewEVM(BlockContext{
				BlockNumber: big.NewInt(0),
				CanTransfer: func(StateDB, common.Address, *uint256.Int) bool { return true },
				Transfer:    func(StateDB, common.Address, common.Address, *uint256.Int, *params.Rules) {},
			}, statedb, nil, &chainConfig, Config{Tracer: &tracing.Hooks{
				OnGasChange: func(old, new uint64, reason tracing.GasChangeReason) {
					events = append(events, ev(old, new, reason))
				},
			}})

			var err error
			if tt.static {
				_, _, err = evm.StaticCall(common.Address{}, caller, nil, NewGasBudget(tt.startGas, 0))
			} else {
				_, _, err = evm.Call(common.Address{}, caller, nil, NewGasBudget(tt.startGas, 0), new(uint256.Int))
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}

			var failed *gasEvent
			for i := range events {
				if events[i].reason == tracing.GasChangeCallFailedExecution {
					failed = &events[i]
					break
				}
			}
			if failed == nil {
				t.Fatalf("expected GasChangeCallFailedExecution event in %+v", events)
			}
			if failed.old != tt.wantFailedOld || failed.new != 0 {
				t.Fatalf("GasChangeCallFailedExecution = (%d -> %d), want (%d -> 0)", failed.old, failed.new, tt.wantFailedOld)
			}
		})
	}
}
