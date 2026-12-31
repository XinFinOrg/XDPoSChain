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

// Opcode-level tests for EIP-8037 (multidimensional state-gas metering).
// They drive a single frame via evm.Call and assert the state-gas accounting
// exposed by the returned GasBudget (UsedStateGas / StateGas / Spilled).

package vm

import (
	"errors"
	"math"
	"math/big"
	"math/rand"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

// state-gas charges in units (CPSB applied).
var (
	stateGasNewAccount = int64(params.AccountCreationSize * params.CostPerStateByte) // 183,600
	stateGasNewSlot    = int64(params.StorageCreationSize * params.CostPerStateByte) // 97,920
)

// amsterdam8037Config clones MergedTestChainConfig with Amsterdam (EIP-8037) live.
func amsterdam8037Config() *params.ChainConfig {
	cfg := params.MergedTestChainConfig.Clone()
	cfg.AmsterdamBlock = big.NewInt(0)
	return cfg
}

// amsterdam8037EVM builds an EVM with real value transfers and CPSB wired in.
func amsterdam8037EVM(statedb StateDB) *EVM {
	return amsterdam8037EVMWithConfig(statedb, Config{})
}

// amsterdam8037EVMWithConfig builds the same EVM with an explicit vm.Config, so
// tests can exercise ExtraEips against the Amsterdam table.
func amsterdam8037EVMWithConfig(statedb StateDB, config Config) *EVM {
	ctx := BlockContext{
		CanTransfer: func(db StateDB, addr common.Address, amount *uint256.Int) bool {
			return db.GetBalance(addr).Cmp(amount.ToBig()) >= 0
		},
		Transfer: func(db StateDB, sender, recipient common.Address, amount *uint256.Int, _ *params.Rules) {
			db.SubBalance(sender, amount.ToBig(), tracing.BalanceChangeTransfer)
			db.AddBalance(recipient, amount.ToBig(), tracing.BalanceChangeTransfer)
		},
		BlockNumber:      big.NewInt(0),
		Random:           &common.Hash{},
		CostPerStateByte: params.CostPerStateByte,
	}
	return NewEVM(ctx, statedb, nil, amsterdam8037Config(), config)
}

// run8037 executes code at a contract address and returns the call's return
// data and the resulting budget. setup mutates the pre-state (before Finalise)
// and may fund the contract.
func run8037(t *testing.T, code []byte, gas GasBudget, value *uint256.Int, setup func(db *state.StateDB, self common.Address)) ([]byte, GasBudget, error) {
	return run8037WithConfig(t, Config{}, code, gas, value, setup)
}

// run8037WithConfig is run8037 with an explicit vm.Config.
func run8037WithConfig(t *testing.T, config Config, code []byte, gas GasBudget, value *uint256.Int, setup func(db *state.StateDB, self common.Address)) ([]byte, GasBudget, error) {
	t.Helper()
	self := common.BytesToAddress([]byte("self"))
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	statedb.CreateAccount(self)
	statedb.SetCode(self, code)
	if setup != nil {
		setup(statedb, self)
	}
	statedb.Finalise(true)
	ret, result, err := amsterdam8037EVMWithConfig(statedb, config).Call(common.Address{}, self, nil, gas, value)
	assertBudgetSane(t, gas, result)
	return ret, result, err
}

// assertBudgetSane verifies the GasBudget conservation identities that must hold
// for any frame exit (success, revert or halt), validating the whole vector.
//
//	execution: ExecutionGas + UsedExecutionGas + Spilled == initial.ExecutionGas
//	state:   StateGas + UsedStateGas               == initial.StateGas + Spilled
//	scalar:  Used(initial)                         == UsedExecutionGas + UsedStateGas
func assertBudgetSane(t *testing.T, initial, got GasBudget) {
	t.Helper()
	if got.ExecutionGas+got.UsedExecutionGas+got.Spilled != initial.ExecutionGas {
		t.Fatalf("execution not conserved: R=%d usedR=%d spilled=%d, want sum %d",
			got.ExecutionGas, got.UsedExecutionGas, got.Spilled, initial.ExecutionGas)
	}
	if int64(got.StateGas)+got.UsedStateGas != int64(initial.StateGas)+int64(got.Spilled) {
		t.Fatalf("state not conserved: S=%d usedS=%d spilled=%d, want %d+spilled",
			got.StateGas, got.UsedStateGas, got.Spilled, initial.StateGas)
	}
	if int64(got.Used(initial)) != int64(got.UsedExecutionGas)+got.UsedStateGas {
		t.Fatalf("scalar mismatch: used=%d, usedR=%d usedS=%d",
			got.Used(initial), got.UsedExecutionGas, got.UsedStateGas)
	}
}

// hugeBudget is a budget that never runs out, with a separate state reservoir.
func hugeBudget() GasBudget { return NewGasBudget(math.MaxUint64/2, math.MaxUint64/2) }

// sstore returns "PUSH val; PUSH slot; SSTORE" bytecode.
func sstore(slot, val byte) []byte { return []byte{0x60, val, 0x60, slot, 0x55} }

// setSlot commits an original (pre-tx) value into a storage slot.
func setSlot(slot, val byte) func(*state.StateDB, common.Address) {
	return func(db *state.StateDB, self common.Address) {
		db.SetState(self, common.BytesToHash([]byte{slot}), common.BytesToHash([]byte{val}))
	}
}

// ============================ SSTORE state-gas =============================

// 0 -> 0 -> x: brand-new slot is charged one storage-creation.
func TestSStoreNewSlot(t *testing.T) {
	_, res, err := run8037(t, sstore(0, 1), hugeBudget(), new(uint256.Int), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != stateGasNewSlot {
		t.Fatalf("state gas = %d, want %d", res.UsedStateGas, stateGasNewSlot)
	}
}

// 0 -> x -> 0: slot created then cleared in-tx, net charge refilled to zero.
func TestSStoreClearZeroAtStart(t *testing.T) {
	code := append(sstore(0, 1), sstore(0, 0)...)
	_, res, err := run8037(t, code, hugeBudget(), new(uint256.Int), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != 0 {
		t.Fatalf("state gas = %d, want 0 (refilled)", res.UsedStateGas)
	}
}

func TestSStoreRefillCost(t *testing.T) {
	for _, tc := range []struct {
		name     string
		original byte
		current  byte
		value    byte
		execGas  uint64
		spilled  uint64
		refill   uint64
		wantErr  bool
	}{
		{name: "reservoir", current: 1, execGas: 3000, refill: uint64(stateGasNewSlot)},
		{name: "spill", current: 1, execGas: 3000, spilled: uint64(stateGasNewSlot), refill: uint64(stateGasNewSlot)},
		{name: "partial spill", current: 1, execGas: 3000, spilled: uint64(stateGasNewSlot) / 2, refill: uint64(stateGasNewSlot)},
		{name: "preexisting slot", original: 1, current: 2, value: 1, execGas: 3000},
		{name: "dirty update", current: 1, value: 2, execGas: 3000},
		{name: "noop", execGas: 3000},
		{name: "sentry before refill", current: 1, execGas: params.SstoreSentryGasEIP2200, spilled: uint64(stateGasNewSlot), refill: uint64(stateGasNewSlot), wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			self := common.BytesToAddress([]byte("self"))
			statedb, _ := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
			statedb.CreateAccount(self)
			statedb.SetCode(self, []byte{byte(STOP)})
			statedb.SetState(self, common.Hash{}, common.BytesToHash([]byte{tc.original}))
			statedb.Finalise(true)
			statedb.SetState(self, common.Hash{}, common.BytesToHash([]byte{tc.current}))
			statedb.AddSlotToAccessList(self, common.Hash{})

			evm := amsterdam8037EVM(statedb)
			gas := NewGasBudget(tc.execGas, 0)
			gas.UsedStateGas = int64(tc.refill)
			gas.Spilled = tc.spilled
			contract := NewContract(common.Address{}, self, new(uint256.Int), gas, nil)

			stack := newstack()
			defer returnStack(stack)
			stack.push(uint256.NewInt(uint64(tc.value))) // value
			stack.push(new(uint256.Int))                 // slot

			mem := NewMemory()
			defer mem.Free()

			cost, err := gasSStore8037(evm, contract, stack, mem, 0)
			wantCost := GasCosts{
				ExecutionGas:   params.WarmStorageReadCostEIP2929,
				StateGasRefill: tc.refill,
			}
			if !tc.wantErr {
				if err != nil {
					t.Fatal(err)
				}
				if cost != wantCost {
					t.Errorf("calculated cost = %v, want %v", cost, wantCost)
				}
			} else if err == nil {
				t.Fatal("expected gas calculation to fail before refilling")
			}
			if contract.Gas != gas {
				t.Fatalf("calculator changed budget: have %v, want %v", contract.Gas, gas)
			}
			if tc.wantErr {
				return
			}
			// The metering layer applies the returned refill exactly once,
			// after the execution-gas charge succeeds.
			if err := contract.chargeDynamicGas(cost); err != nil {
				t.Fatal(err)
			}
			want := gas
			if !want.chargeExecutionOnly(cost.ExecutionGas) {
				t.Fatal("insufficient execution gas in test")
			}
			want.RefundState(tc.refill)
			if contract.Gas != want {
				t.Errorf("metered budget = %v, want %v", contract.Gas, want)
			}
		})
	}
}

// A failed dynamic charge must report ErrOutOfGas without applying the cost's
// state-gas refill or changing any field of the budget, including an existing
// spill that the refill would otherwise repay.
func TestChargeDynamicGasRefillOnOutOfGas(t *testing.T) {
	for _, tc := range []struct {
		name   string
		budget GasBudget
		cost   GasCosts
	}{
		{
			name:   "execution shortfall",
			budget: GasBudget{ExecutionGas: 10, StateGas: 100, Spilled: 50},
			cost:   GasCosts{ExecutionGas: 11, StateGasRefill: 100},
		},
		{
			name:   "state shortfall",
			budget: GasBudget{ExecutionGas: 10, StateGas: 100, Spilled: 50},
			cost:   GasCosts{ExecutionGas: 5, StateGas: 111, StateGasRefill: 100},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int), tc.budget, nil)
			if err := contract.chargeDynamicGas(tc.cost); !errors.Is(err, ErrOutOfGas) {
				t.Fatalf("err = %v, want %v", err, ErrOutOfGas)
			}
			if contract.Gas != tc.budget {
				t.Fatalf("budget changed: have %v, want %v", contract.Gas, tc.budget)
			}
		})
	}
}

// x -> x -> 0: clearing a slot non-zero at tx start makes no state adjustment.
func TestSStoreClearOriginalNonzero(t *testing.T) {
	_, res, err := run8037(t, sstore(0, 0), hugeBudget(), new(uint256.Int), setSlot(0, 1))
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != 0 {
		t.Fatalf("state gas = %d, want 0", res.UsedStateGas)
	}
}

// x -> 0 -> x: clearing then restoring the original value makes no adjustment.
func TestSStoreRestoreOriginal(t *testing.T) {
	code := append(sstore(0, 0), sstore(0, 1)...)
	_, res, err := run8037(t, code, hugeBudget(), new(uint256.Int), setSlot(0, 1))
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != 0 {
		t.Fatalf("state gas = %d, want 0", res.UsedStateGas)
	}
}

// x -> y: overwriting an existing slot with another value makes no adjustment.
func TestSStoreOtherWrite(t *testing.T) {
	_, res, err := run8037(t, sstore(0, 2), hugeBudget(), new(uint256.Int), setSlot(0, 1))
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != 0 {
		t.Fatalf("state gas = %d, want 0", res.UsedStateGas)
	}
}

// New-slot charge is metered at the opcode: with a reservoir smaller than the
// charge it spills into execution gas exactly at the SSTORE.
func TestSStoreChargedAtOpcodeEnd(t *testing.T) {
	_, res, err := run8037(t, sstore(0, 1), NewGasBudget(1_000_000, 100), new(uint256.Int), nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := uint64(stateGasNewSlot) - 100; res.Spilled != want {
		t.Fatalf("spilled = %d, want %d", res.Spilled, want)
	}
}

// The SSTORE reentrancy sentry checks gas_left only; the reservoir is excluded.
// Uses a noop write (1->1->1) so the sentry is the sole gate.
func TestSStoreStipendExcludesReservoir(t *testing.T) {
	// execution at the sentry, huge reservoir: must still fail.
	if _, _, err := run8037(t, sstore(0, 1), NewGasBudget(2306, math.MaxUint64/2), new(uint256.Int), setSlot(0, 1)); err == nil {
		t.Fatal("expected sentry failure with execution gas at the limit")
	}
	// one more execution gas clears the sentry.
	if _, _, err := run8037(t, sstore(0, 1), NewGasBudget(2307, math.MaxUint64/2), new(uint256.Int), setSlot(0, 1)); err != nil {
		t.Fatalf("unexpected failure above sentry: %v", err)
	}
}

// ---- CALL / CREATE bytecode helpers ----

var (
	freshAddr     = common.BytesToAddress([]byte("fresh-target"))
	existAddr     = common.BytesToAddress([]byte("exist-target"))
	balanceAddr   = common.BytesToAddress([]byte("balance-only"))
	childAddr     = common.BytesToAddress([]byte("child-frame"))
	ecrecoverAddr = common.BytesToAddress([]byte{1})     // 3,000 gas, more than the CALL stipend
	revertInit    = []byte{0x60, 0x00, 0x60, 0x00, 0xfd} // PUSH1 0; PUSH1 0; REVERT
	invalidInit   = []byte{0xfe}                         // INVALID
	deploy3Init   = []byte{0x60, 0x03, 0x60, 0x00, 0xf3} // return 3 bytes of code
	deploy0Init   = []byte{0x60, 0x00, 0x60, 0x00, 0xf3} // return 0 bytes of code
	stop          = []byte{0x00}
	revertTail    = []byte{0x60, 0x00, 0x60, 0x00, 0xfd}
	invalidTail   = []byte{0xfe}
	returnTop     = []byte{0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3} // MSTORE(0); RETURN(0, 32)
	stateDeposit  = int64(3 * params.CostPerStateByte)                     // 3-byte code deposit (4,590)
)

// callCode builds bytecode that CALLs `to` forwarding `value` wei and all gas,
// followed by `tail`.
func callCode(to common.Address, value byte, tail []byte) []byte {
	return callCodeWithGasPush(to, []byte{0x5a}, value, tail) // GAS
}

// callCodeGas builds bytecode that CALLs `to` forwarding `gas` (before the
// stipend) and `value` wei, followed by `tail`.
func callCodeGas(to common.Address, gas, value byte, tail []byte) []byte {
	return callCodeWithGasPush(to, []byte{0x60, gas}, value, tail) // PUSH1 gas
}

func callCodeWithGasPush(to common.Address, gasPush []byte, value byte, tail []byte) []byte {
	b := []byte{0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, value, 0x73}
	b = append(b, to.Bytes()...)
	b = append(b, gasPush...)
	b = append(b, 0xf1) // CALL
	return append(b, tail...)
}

// delegateCallCode builds bytecode that DELEGATECALLs `to` forwarding all gas,
// followed by `tail`.
func delegateCallCode(to common.Address, tail []byte) []byte {
	b := []byte{0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73}
	b = append(b, to.Bytes()...)
	b = append(b, 0x5a, 0xf4) // GAS; DELEGATECALL
	return append(b, tail...)
}

// deployCode builds bytecode that MSTOREs init and runs CREATE/CREATE2 with value.
func deployCode(init []byte, create2 bool, value byte) []byte {
	word := make([]byte, 32)
	copy(word[32-len(init):], init)
	off, sz := byte(32-len(init)), byte(len(init))
	b := append([]byte{0x7f}, word...) // PUSH32 init-word
	b = append(b, 0x60, 0x00, 0x52)    // PUSH1 0; MSTORE
	if create2 {
		b = append(b, 0x60, 0x00, 0x60, sz, 0x60, off, 0x60, value, 0xf5) // salt,size,off,value; CREATE2
	} else {
		b = append(b, 0x60, sz, 0x60, off, 0x60, value, 0xf0) // size,off,value; CREATE
	}
	return append(b, 0x00) // STOP
}

func fund(addr common.Address, wei int64) func(*state.StateDB, common.Address) {
	return func(db *state.StateDB, _ common.Address) {
		db.AddBalance(addr, big.NewInt(wei), tracing.BalanceChangeUnspecified)
	}
}

// ====================== CALL* new-account state-gas =======================

func TestCallDynamicStateGasCost(t *testing.T) {
	for _, tc := range []struct {
		name       string
		gas        GasBudget
		badCallGas bool
		wantErr    error
	}{
		{name: "reservoir", gas: NewGasBudget(500_000, 200_000)},
		{name: "spill", gas: NewGasBudget(500_000, 0)},
		{name: "partial reservoir", gas: NewGasBudget(500_000, 50_000)},
		{name: "existing usage", gas: GasBudget{ExecutionGas: 500_000, UsedExecutionGas: 1000, UsedStateGas: 500, Spilled: 500}},
		{name: "cold access out of gas", gas: NewGasBudget(1_000, 200_000), wantErr: ErrOutOfGas},
		{name: "value transfer out of gas", gas: NewGasBudget(5_000, 200_000), wantErr: ErrOutOfGas},
		{name: "state charge out of gas", gas: NewGasBudget(100_000, 0), wantErr: ErrOutOfGas},
		{name: "call gas overflow", gas: NewGasBudget(500_000, 0), badCallGas: true, wantErr: ErrGasUintOverflow},
	} {
		for _, phase := range []struct {
			name  string
			meter bool
		}{{name: "calculate"}, {name: "meter", meter: true}} {
			t.Run(tc.name+"/"+phase.name, func(t *testing.T) {
				statedb, _ := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
				evm := amsterdam8037EVM(statedb)
				contract := NewContract(common.Address{}, common.BytesToAddress([]byte("self")), new(uint256.Int), tc.gas, nil)
				stack := newstack()
				defer returnStack(stack)
				for i := 0; i < 4; i++ {
					stack.push(new(uint256.Int)) // output size/offset, input size/offset
				}
				stack.push(uint256.NewInt(1))
				stack.push(new(uint256.Int).SetBytes(freshAddr.Bytes()))
				requested := uint256.NewInt(math.MaxUint64)
				if tc.badCallGas {
					evm.chainRules.IsEIP150 = false
					requested.Lsh(uint256.NewInt(1), 64)
				}
				stack.push(requested)
				mem := NewMemory()
				defer mem.Free()

				cost, err := gasCallEIP8037(evm, contract, stack, mem, 0)
				if phase.meter && err == nil {
					err = contract.chargeDynamicGas(cost)
				}
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("error = %v, want %v", err, tc.wantErr)
				}

				intrinsic := params.ColdAccountAccessCostEIP2929 - params.WarmStorageReadCostEIP2929 + params.CallValueTransferGas
				want := tc.gas
				if tc.wantErr == nil {
					spill := uint64(stateGasNewAccount) - min(uint64(stateGasNewAccount), tc.gas.StateGas)
					available := tc.gas.ExecutionGas - intrinsic - spill
					forward := available - available/64
					wantCost := GasCosts{ExecutionGas: intrinsic + forward, StateGas: uint64(stateGasNewAccount)}
					if cost != wantCost {
						t.Errorf("cost = %v, want %v", cost, wantCost)
					}
					if evm.callGasTemp != forward {
						t.Errorf("forwarded gas = %d, want %d", evm.callGasTemp, forward)
					}
					if phase.meter {
						want.ExecutionGas = available / 64
						want.StateGas -= uint64(stateGasNewAccount) - spill
						want.UsedExecutionGas += intrinsic + forward
						want.UsedStateGas += stateGasNewAccount
						want.Spilled += spill
					}
				}
				if contract.Gas != want {
					t.Errorf("budget = %v, want %v", contract.Gas, want)
				}
			})
		}
	}
}

func TestTracedCallStateGasCost(t *testing.T) {
	for _, tc := range []struct {
		name                string
		value               byte
		existing            bool
		insufficientBalance bool
		gas                 GasBudget
		wantState           int64
		wantErr             error
	}{
		{name: "new account", value: 1, gas: NewGasBudget(1_000_000, 200_000), wantState: stateGasNewAccount},
		{name: "new account spill", value: 1, gas: NewGasBudget(1_000_000, 0), wantState: stateGasNewAccount},
		{name: "existing account", value: 1, existing: true, gas: hugeBudget()},
		{name: "zero value", gas: hugeBudget()},
		{name: "insufficient balance refill", value: 1, insufficientBalance: true, gas: hugeBudget(), wantState: stateGasNewAccount},
		// Error events omit cost, regardless of which charge failed.
		{name: "cold access out of gas", value: 1, gas: NewGasBudget(1_000, 0), wantErr: ErrOutOfGas},
		{name: "value transfer out of gas", value: 1, gas: NewGasBudget(5_000, 0), wantErr: ErrOutOfGas},
		{name: "state charge out of gas", value: 1, gas: NewGasBudget(100_000, 0), wantErr: ErrOutOfGas},
	} {
		t.Run(tc.name, func(t *testing.T) {
			self := common.BytesToAddress([]byte("self"))
			statedb, _ := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
			statedb.CreateAccount(self)
			statedb.SetCode(self, callCode(freshAddr, tc.value, stop))
			if !tc.insufficientBalance {
				statedb.AddBalance(self, big.NewInt(10), tracing.BalanceChangeUnspecified)
			}
			if tc.existing {
				statedb.AddBalance(freshAddr, big.NewInt(1), tracing.BalanceChangeUnspecified)
			}
			statedb.Finalise(true)
			evm := amsterdam8037EVM(statedb)
			calls := 0
			evm.Config.Tracer = &tracing.Hooks{
				OnOpcodeV2: func(pc uint64, op byte, gas tracing.Gas, cost tracing.OpCost, scope tracing.OpContext, rData []byte, depth int, err error) {
					if OpCode(op) != CALL {
						return
					}
					calls++
					if cost.State != tc.wantState {
						t.Errorf("traced state cost = %d, want %d", cost.State, tc.wantState)
					}
					if err != nil && cost != (tracing.OpCost{}) {
						t.Errorf("error event cost = %v, want zero", cost)
					}
					if !errors.Is(err, tc.wantErr) {
						t.Errorf("traced error = %v, want %v", err, tc.wantErr)
					}
				},
			}
			_, result, err := evm.Call(common.Address{}, self, nil, tc.gas, new(uint256.Int))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
			if calls != 1 {
				t.Errorf("CALL events = %d, want 1", calls)
			}
			wantUsed := tc.wantState
			if tc.wantErr != nil || tc.insufficientBalance {
				wantUsed = 0
			}
			if result.UsedStateGas != wantUsed {
				t.Errorf("used state gas = %d, want %d", result.UsedStateGas, wantUsed)
			}
			assertBudgetSane(t, tc.gas, result)
		})
	}
}

// CALL with value to a non-existent account charges one account creation.
func TestCallValueToNewAccount(t *testing.T) {
	_, res, err := run8037(t, callCode(freshAddr, 1, stop), hugeBudget(), new(uint256.Int), fund(common.BytesToAddress([]byte("self")), 10))
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != stateGasNewAccount {
		t.Fatalf("state gas = %d, want %d", res.UsedStateGas, stateGasNewAccount)
	}
}

// A stipend-only CALL to a new account is funded from the caller's execution
// gas: the child receives just the 2,300 stipend, which cannot cover the
// account-creation precharge. CALL must still succeed and deliver the value.
func TestCallStipendOnlyToNewAccount(t *testing.T) {
	self := common.BytesToAddress([]byte("self"))
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	statedb.CreateAccount(self)
	statedb.SetCode(self, callCodeGas(freshAddr, 0, 1, returnTop))
	statedb.AddBalance(self, big.NewInt(10), tracing.BalanceChangeUnspecified)
	statedb.Finalise(true)

	initial := NewGasBudget(300_000, 0)
	ret, res, err := amsterdam8037EVM(statedb).Call(common.Address{}, self, nil, initial, new(uint256.Int))
	assertBudgetSane(t, initial, res)
	if err != nil {
		t.Fatal(err)
	}
	if len(ret) != 32 || new(uint256.Int).SetBytes(ret).Cmp(uint256.NewInt(1)) != 0 {
		t.Fatalf("CALL status = %x, want 1", ret)
	}
	if got := statedb.GetBalance(freshAddr); got.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("recipient balance = %v, want 1", got)
	}
	if res.UsedStateGas != stateGasNewAccount {
		t.Fatalf("state gas = %d, want %d", res.UsedStateGas, stateGasNewAccount)
	}
}

// CALL with value to an existing (code-bearing) account is not charged.
func TestCallValueToExistingAccount(t *testing.T) {
	setup := func(db *state.StateDB, self common.Address) {
		db.CreateAccount(existAddr)
		db.SetCode(existAddr, stop)
		db.AddBalance(self, big.NewInt(10), tracing.BalanceChangeUnspecified)
	}
	_, res, err := run8037(t, callCode(existAddr, 1, stop), hugeBudget(), new(uint256.Int), setup)
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != 0 {
		t.Fatalf("state gas = %d, want 0", res.UsedStateGas)
	}
}

// CALL with zero value creates no account, so nothing is charged.
func TestCallZeroValueToNewAccount(t *testing.T) {
	_, res, err := run8037(t, callCode(freshAddr, 0, stop), hugeBudget(), new(uint256.Int), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != 0 {
		t.Fatalf("state gas = %d, want 0", res.UsedStateGas)
	}
}

// CALL that fails before the child frame (insufficient balance) refills the charge.
func TestCallInsufficientBalanceRefill(t *testing.T) {
	// self has no balance, so the value transfer fails the CanTransfer check.
	_, res, err := run8037(t, callCode(freshAddr, 1, stop), hugeBudget(), new(uint256.Int), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != 0 {
		t.Fatalf("state gas = %d, want 0 (refilled)", res.UsedStateGas)
	}
}

// The CALL succeeds and the caller reverts afterwards; the caller's own
// rollback clears the state-gas usage. This pins the frame rollback, not the
// opCall refill: an empty-code destination cannot fail after account creation.
func TestCallCallerRevertRefill(t *testing.T) {
	code := callCode(freshAddr, 1, revertTail)
	_, res, err := run8037(t, code, hugeBudget(), new(uint256.Int), fund(common.BytesToAddress([]byte("self")), 10))
	if err != ErrExecutionReverted {
		t.Fatalf("err = %v, want revert", err)
	}
	if res.UsedStateGas != 0 {
		t.Fatalf("state gas = %d, want 0 (refilled)", res.UsedStateGas)
	}
}

// As above, but the caller halts after the successful CALL.
func TestCallCallerExceptionalHaltRefill(t *testing.T) {
	code := callCode(freshAddr, 1, invalidTail)
	_, res, err := run8037(t, code, hugeBudget(), new(uint256.Int), fund(common.BytesToAddress([]byte("self")), 10))
	if err == nil || err == ErrExecutionReverted {
		t.Fatalf("err = %v, want exceptional halt", err)
	}
	if res.UsedStateGas != 0 {
		t.Fatalf("state gas = %d, want 0 (refilled)", res.UsedStateGas)
	}
}

// The child halts after account creation while the caller continues normally.
// An initially absent precompile with value receives only the 2,300 stipend,
// which cannot pay ecrecover's 3,000 gas, so CALL fails after the child entry
// and its account-creation precharge must be refunded before the caller exits.
func TestCallChildExceptionalHaltRefill(t *testing.T) {
	code := callCodeGas(ecrecoverAddr, 0, 1, returnTop)
	ret, res, err := run8037(t, code, NewGasBudget(1_000_000, 0), new(uint256.Int), fund(common.BytesToAddress([]byte("self")), 10))
	if err != nil {
		t.Fatal(err)
	}
	if len(ret) != 32 || new(uint256.Int).SetBytes(ret).Sign() != 0 {
		t.Fatalf("CALL status = %x, want 0", ret)
	}
	if res.UsedStateGas != 0 {
		t.Fatalf("state gas = %d, want 0 (refilled)", res.UsedStateGas)
	}
}

// An account with balance but no code/nonce is existent: no account charge.
func TestCallBalanceOnlyAccountIsExistent(t *testing.T) {
	setup := func(db *state.StateDB, self common.Address) {
		db.AddBalance(balanceAddr, big.NewInt(1), tracing.BalanceChangeUnspecified)
		db.AddBalance(self, big.NewInt(10), tracing.BalanceChangeUnspecified)
	}
	_, res, err := run8037(t, callCode(balanceAddr, 1, stop), hugeBudget(), new(uint256.Int), setup)
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != 0 {
		t.Fatalf("state gas = %d, want 0", res.UsedStateGas)
	}
}

// ===================== CREATE / CREATE2 state-gas =========================

// CREATE to a fresh address charges account creation plus code deposit.
func TestCreateNewAccount(t *testing.T) {
	_, res, err := run8037(t, deployCode(deploy3Init, false, 0), hugeBudget(), new(uint256.Int), nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := stateGasNewAccount + stateDeposit; res.UsedStateGas != want {
		t.Fatalf("state gas = %d, want %d", res.UsedStateGas, want)
	}
}

// CREATE onto a pre-existing (balance-only) leaf refills the account portion;
// only the code deposit is charged.
func TestCreatePreexistingTarget(t *testing.T) {
	setup := func(db *state.StateDB, self common.Address) {
		derived := crypto.CreateAddress(self, db.GetNonce(self))
		db.AddBalance(derived, big.NewInt(1), tracing.BalanceChangeUnspecified)
	}
	_, res, err := run8037(t, deployCode(deploy3Init, false, 0), hugeBudget(), new(uint256.Int), setup)
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != stateDeposit {
		t.Fatalf("state gas = %d, want %d", res.UsedStateGas, stateDeposit)
	}
}

// CREATE whose init code reverts refills the account charge and deposits nothing.
func TestCreateInitRevertRefill(t *testing.T) {
	_, res, err := run8037(t, deployCode(revertInit, false, 0), hugeBudget(), new(uint256.Int), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != 0 {
		t.Fatalf("state gas = %d, want 0 (refilled)", res.UsedStateGas)
	}
}

// CREATE whose init code halts exceptionally refills the account charge.
func TestCreateInitOOGRefill(t *testing.T) {
	_, res, err := run8037(t, deployCode(invalidInit, false, 0), hugeBudget(), new(uint256.Int), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != 0 {
		t.Fatalf("state gas = %d, want 0 (refilled)", res.UsedStateGas)
	}
}

// CREATE onto an address collision (existing nonce) refills the account charge.
func TestCreateAddressCollisionRefill(t *testing.T) {
	setup := func(db *state.StateDB, self common.Address) {
		derived := crypto.CreateAddress(self, db.GetNonce(self))
		db.SetNonce(derived, 1, tracing.NonceChangeUnspecified)
	}
	_, res, err := run8037(t, deployCode(deploy3Init, false, 0), hugeBudget(), new(uint256.Int), setup)
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != 0 {
		t.Fatalf("state gas = %d, want 0 (refilled)", res.UsedStateGas)
	}
}

// CREATE with value exceeding balance fails before the frame and is refilled.
func TestCreateInsufficientBalanceRefill(t *testing.T) {
	// self has no balance; CREATE forwards value 1.
	_, res, err := run8037(t, deployCode(deploy3Init, false, 1), hugeBudget(), new(uint256.Int), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != 0 {
		t.Fatalf("state gas = %d, want 0 (refilled)", res.UsedStateGas)
	}
}

// CREATE2 charges account creation plus code deposit identically to CREATE.
func TestCreate2SameSemantics(t *testing.T) {
	_, res, err := run8037(t, deployCode(deploy3Init, true, 0), hugeBudget(), new(uint256.Int), nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := stateGasNewAccount + stateDeposit; res.UsedStateGas != want {
		t.Fatalf("state gas = %d, want %d", res.UsedStateGas, want)
	}
}

// The code-deposit portion is charged per byte independently of the account
// charge: the delta between a 3-byte and 0-byte deploy is exactly 3 x CPSB.
func TestCreateCodeDepositChargedSeparately(t *testing.T) {
	_, big3, err := run8037(t, deployCode(deploy3Init, false, 0), hugeBudget(), new(uint256.Int), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, big0, err := run8037(t, deployCode(deploy0Init, false, 0), hugeBudget(), new(uint256.Int), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := big3.UsedStateGas - big0.UsedStateGas; got != stateDeposit {
		t.Fatalf("deposit delta = %d, want %d", got, stateDeposit)
	}
}

// ========================= SELFDESTRUCT state-gas =========================

// selfdestruct sending balance to a non-existent beneficiary creates it.
func TestSelfdestructCreatesNewAccount(t *testing.T) {
	code := append([]byte{0x73}, freshAddr.Bytes()...) // PUSH20 beneficiary
	code = append(code, 0xff)                          // SELFDESTRUCT
	_, res, err := run8037(t, code, hugeBudget(), new(uint256.Int), fund(common.BytesToAddress([]byte("self")), 10))
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != stateGasNewAccount {
		t.Fatalf("state gas = %d, want %d", res.UsedStateGas, stateGasNewAccount)
	}
}

// selfdestruct to an existing beneficiary creates no account.
func TestSelfdestructToExistingAccount(t *testing.T) {
	setup := func(db *state.StateDB, self common.Address) {
		db.AddBalance(existAddr, big.NewInt(1), tracing.BalanceChangeUnspecified)
		db.AddBalance(self, big.NewInt(10), tracing.BalanceChangeUnspecified)
	}
	code := append([]byte{0x73}, existAddr.Bytes()...)
	code = append(code, 0xff)
	_, res, err := run8037(t, code, hugeBudget(), new(uint256.Int), setup)
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != 0 {
		t.Fatalf("state gas = %d, want 0", res.UsedStateGas)
	}
}

// A contract created and self-destructed in the same tx gets no refill: the
// account-creation charge stands.
func TestSelfdestructSameTxAccountNoRefill(t *testing.T) {
	// init code selfdestructs to self (existing), so only the create charges.
	self := common.BytesToAddress([]byte("self"))
	init := append([]byte{0x73}, self.Bytes()...)
	init = append(init, 0xff)
	_, res, err := run8037(t, deployCode(init, false, 0), hugeBudget(), new(uint256.Int), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != stateGasNewAccount {
		t.Fatalf("state gas = %d, want %d (no refill)", res.UsedStateGas, stateGasNewAccount)
	}
}

// selfdestruct of a pre-existing account refills nothing (EIP-6780: not removed).
func TestSelfdestructPreexistingNoRefill(t *testing.T) {
	setup := func(db *state.StateDB, self common.Address) {
		db.AddBalance(existAddr, big.NewInt(1), tracing.BalanceChangeUnspecified)
	}
	code := append([]byte{0x73}, existAddr.Bytes()...)
	code = append(code, 0xff)
	_, res, err := run8037(t, code, hugeBudget(), new(uint256.Int), setup)
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != 0 {
		t.Fatalf("state gas = %d, want 0", res.UsedStateGas)
	}
}

// ===================== Reservoir / gas_left mechanics =====================

// State-gas is drawn from the reservoir first: a charge within reservoir size
// does not spill into execution gas.
func TestReservoirDrawnFirst(t *testing.T) {
	_, res, err := run8037(t, sstore(0, 1), NewGasBudget(1_000_000, 200_000), new(uint256.Int), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Spilled != 0 {
		t.Fatalf("spilled = %d, want 0", res.Spilled)
	}
	if want := uint64(200_000 - stateGasNewSlot); res.StateGas != want {
		t.Fatalf("reservoir left = %d, want %d", res.StateGas, want)
	}
}

// The GAS opcode returns gas_left only, excluding the reservoir.
func TestGasOpcodeExcludesReservoir(t *testing.T) {
	code := []byte{0x5a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3} // GAS; MSTORE; RETURN(32)
	ret, _, err := run8037(t, code, NewGasBudget(1_000_000, 500_000), new(uint256.Int), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := new(uint256.Int).SetBytes(ret).Uint64(); got != 1_000_000-GasQuickStep {
		t.Fatalf("GAS = %d, want %d (reservoir excluded)", got, 1_000_000-GasQuickStep)
	}
}

// Refills are LIFO: borrowed execution gas is repaid before the reservoir. With a
// zero reservoir, a 0->x->0 SSTORE repays the spill and leaves the reservoir at 0.
func TestLIFORefillOrder(t *testing.T) {
	code := append(sstore(0, 1), sstore(0, 0)...)
	_, res, err := run8037(t, code, NewGasBudget(1_000_000, 0), new(uint256.Int), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Spilled != 0 || res.StateGas != 0 || res.UsedStateGas != 0 {
		t.Fatalf("after LIFO refill: spilled=%d reservoir=%d used=%d, want 0/0/0", res.Spilled, res.StateGas, res.UsedStateGas)
	}
}

// State-gas charged inside a child frame is refilled at the frame boundary when
// the child reverts or halts.
func TestStateGasMeteredAtFrameBoundary(t *testing.T) {
	for _, tt := range []struct {
		name string
		tail []byte
	}{
		{"revert", revertTail},
		{"halt", invalidTail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			childCode := append(sstore(0, 1), tt.tail...)
			setup := func(db *state.StateDB, self common.Address) {
				db.CreateAccount(childAddr)
				db.SetCode(childAddr, childCode)
			}
			_, res, err := run8037(t, callCode(childAddr, 0, stop), hugeBudget(), new(uint256.Int), setup)
			if err != nil {
				t.Fatal(err)
			}
			if res.UsedStateGas != 0 {
				t.Fatalf("state gas = %d, want 0 (refilled at boundary)", res.UsedStateGas)
			}
		})
	}
}

// A state refund routed through a successful child repays the caller's borrowed
// execution gas before it tops up the reservoir, exactly like an inline refund.
func TestDelegateCallStateRefundRepaysSpill(t *testing.T) {
	code := append(sstore(0, 1), delegateCallCode(childAddr, stop)...)
	setup := func(db *state.StateDB, _ common.Address) {
		db.CreateAccount(childAddr)
		db.SetCode(childAddr, sstore(0, 0))
	}
	_, res, err := run8037(t, code, NewGasBudget(1_000_000, 0), new(uint256.Int), setup)
	if err != nil {
		t.Fatal(err)
	}
	if res.Spilled != 0 || res.StateGas != 0 || res.UsedStateGas != 0 {
		t.Fatalf("after delegated clear: spilled=%d reservoir=%d used=%d, want 0/0/0",
			res.Spilled, res.StateGas, res.UsedStateGas)
	}
}

// Re-enabling EIP-3860 on Amsterdam must keep the EIP-8037 CREATE meters: a
// balance-check failure has to refund only the state gas that was charged, not
// turn the frame's usage negative.
func TestExtraEIP3860KeepsAmsterdamCreateMetering(t *testing.T) {
	_, res, err := run8037WithConfig(t, Config{ExtraEips: []int{3860}}, deployCode(deploy3Init, false, 1), NewGasBudget(1_000_000, 0), new(uint256.Int), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedStateGas != 0 || res.Spilled != 0 || res.StateGas != 0 {
		t.Fatalf("after failed CREATE: used=%d spilled=%d reservoir=%d, want 0/0/0",
			res.UsedStateGas, res.Spilled, res.StateGas)
	}
}

// ExtraEips installs a pre-Amsterdam activator on top of the Amsterdam table.
// Several of them replace gas tables owned by EIP-8037 (EIP-2929/3529/7702 the
// CALL and SSTORE meters), so NewEVM must put the EIP-8037 tables back
// afterwards. Otherwise a failed value CALL refunds account-creation state gas
// that was never charged, and a new SSTORE slot is not charged at all.
func TestExtraEIPsKeepAmsterdamStateGasTables(t *testing.T) {
	for _, tt := range []struct {
		name string
		eip  int
	}{
		{"2929", 2929},
		{"3529", 3529},
		{"3860", 3860},
		{"7702", 7702},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// The value transfer fails the balance check before the frame, so
			// the account-creation charge and refund must net out to zero.
			_, res, err := run8037WithConfig(t, Config{ExtraEips: []int{tt.eip}}, callCode(freshAddr, 1, stop), NewGasBudget(1_000_000, 0), new(uint256.Int), nil)
			if err != nil {
				t.Fatal(err)
			}
			if res.UsedStateGas != 0 || res.Spilled != 0 || res.StateGas != 0 {
				t.Fatalf("after failed CALL: used=%d spilled=%d reservoir=%d, want 0/0/0",
					res.UsedStateGas, res.Spilled, res.StateGas)
			}
			// A brand-new slot is still charged as state gas.
			_, res, err = run8037WithConfig(t, Config{ExtraEips: []int{tt.eip}}, sstore(0, 1), NewGasBudget(1_000_000, 0), new(uint256.Int), nil)
			if err != nil {
				t.Fatal(err)
			}
			if res.UsedStateGas != stateGasNewSlot || res.Spilled != uint64(stateGasNewSlot) {
				t.Fatalf("after SSTORE: used=%d spilled=%d, want %d/%d",
					res.UsedStateGas, res.Spilled, stateGasNewSlot, stateGasNewSlot)
			}
		})
	}
}

// EIP-8037's charge and refund paths are gated on the Amsterdam rules, so a
// standalone ExtraEips activation would pre-charge account creation without
// ever refunding it. It must be rejected outside Amsterdam.
func TestExtraEIP8037RequiresAmsterdam(t *testing.T) {
	config := params.MergedTestChainConfig.Clone()
	config.AmsterdamBlock = nil
	evm := NewEVM(BlockContext{BlockNumber: big.NewInt(0)}, nil, nil, config, Config{ExtraEips: []int{8037}})
	if len(evm.Config.ExtraEips) != 0 {
		t.Fatalf("ExtraEips = %v, want EIP-8037 rejected", evm.Config.ExtraEips)
	}
	// It stays a no-op when Amsterdam is already active.
	evm = NewEVM(BlockContext{BlockNumber: big.NewInt(0)}, nil, nil, amsterdam8037Config(), Config{ExtraEips: []int{8037}})
	if len(evm.Config.ExtraEips) != 1 {
		t.Fatalf("ExtraEips = %v, want EIP-8037 accepted on Amsterdam", evm.Config.ExtraEips)
	}
}

// ===================== LIFO refill vector invariant =========================

// Charge A then B (both spilling into execution because the reservoir is too
// small), then refill only A. The refill must repay the borrowed execution gas
// first (Spilled -> 0) before crediting the reservoir, leaving B outstanding.
func TestLIFORefillRepaysExecutionBeforeReservoir(t *testing.T) {
	initial := NewGasBudget(1000, 100) // reservoir covers only 100 of state gas
	b := initial

	b.ChargeState(150) // A: 100 from reservoir, 50 spills into execution
	b.ChargeState(30)  // B: reservoir empty, all 30 spills
	if b.Spilled != 80 || b.StateGas != 0 {
		t.Fatalf("after A+B: spilled=%d reservoir=%d, want 80/0", b.Spilled, b.StateGas)
	}

	b.RefundState(150) // refill A: repay 80 to execution first, 70 tops reservoir
	if b.Spilled != 0 {
		t.Fatalf("spilled=%d, want 0 (execution repaid before reservoir)", b.Spilled)
	}
	if b.StateGas != 70 {
		t.Fatalf("reservoir=%d, want 70 (remainder after repaying execution)", b.StateGas)
	}
	assertBudgetSane(t, initial, b)
}

// Fuzz arbitrary sequences of state/execution charges and LIFO refills around the
// reservoir/spill boundary: the GasBudget vector must stay self-consistent after
// every op and across all three frame-exit forms, and refilling every charge
// must restore the state side exactly (reservoir to initial, nothing borrowed).
func TestLIFOVectorInvariantUnderRandomOps(t *testing.T) {
	rng := rand.New(rand.NewSource(8037))
	for trial := 0; trial < 2000; trial++ {
		initial := NewGasBudget(1_000_000, uint64(rng.Intn(1000)))
		b := initial
		outstanding := int64(0) // state-gas charged but not yet refilled
		for step := 0; step < 40; step++ {
			switch rng.Intn(3) {
			case 0: // state charge (may spill into execution)
				if s := uint64(rng.Intn(400)); b.CanAfford(GasCosts{StateGas: s}) {
					b.ChargeState(s)
					outstanding += int64(s)
				}
			case 1: // execution charge
				if r := uint64(rng.Intn(400)); b.CanAfford(GasCosts{ExecutionGas: r}) {
					b.ChargeExecution(r)
				}
			case 2: // LIFO refill of part of the outstanding state gas
				if outstanding > 0 {
					s := uint64(rng.Int63n(outstanding) + 1)
					b.RefundState(s)
					outstanding -= int64(s)
				}
			}
			assertBudgetSane(t, initial, b)
			assertBudgetSane(t, initial, b.ExitSuccess())
			assertBudgetSane(t, initial, b.ExitRevert())
			assertBudgetSane(t, initial, b.ExitHalt())
		}
		if outstanding > 0 {
			b.RefundState(uint64(outstanding))
		}
		if b.Spilled != 0 || b.StateGas != initial.StateGas || b.UsedStateGas != 0 {
			t.Fatalf("trial %d: after full refill spilled=%d reservoir=%d used=%d, want 0/%d/0",
				trial, b.Spilled, b.StateGas, b.UsedStateGas, initial.StateGas)
		}
	}
}

// ================== Halting frame terminal state (nested) ===================

func concat(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

// assertHalted checks the predictable terminal budget of an exceptionally
// halted frame: execution gas fully consumed, state restored to the frame's
// initial reservoir, and no net state-gas used.
func assertHalted(t *testing.T, initial, got GasBudget) {
	t.Helper()
	if got.ExecutionGas != 0 {
		t.Fatalf("ExecutionGas = %d, want 0 (gas_left consumed on halt)", got.ExecutionGas)
	}
	if got.StateGas != initial.StateGas {
		t.Fatalf("StateGas = %d, want %d (reservoir restored)", got.StateGas, initial.StateGas)
	}
	if got.UsedStateGas != 0 {
		t.Fatalf("UsedStateGas = %d, want 0 (all refilled)", got.UsedStateGas)
	}
}

var (
	haltGrandchild = common.BytesToAddress([]byte("grandchild"))
	haltOKChild    = common.BytesToAddress([]byte("child-ok"))   // succeeds, calls grandchild
	haltBadChild   = common.BytesToAddress([]byte("child-halt")) // SSTOREs then INVALID
)

// haltFrameChildren is a run8037 setup that funds self and deploys a 3-level
// child set: a success child that itself calls a grandchild, and a halting child.
func haltFrameChildren(db *state.StateDB, self common.Address) {
	db.AddBalance(self, big.NewInt(1000), tracing.BalanceChangeUnspecified)
	db.CreateAccount(haltGrandchild)
	db.SetCode(haltGrandchild, concat(sstore(5, 5), []byte{0x00})) // new slot; STOP
	db.CreateAccount(haltOKChild)
	db.SetCode(haltOKChild, concat(sstore(1, 1), callCode(haltGrandchild, 0, nil), []byte{0x00}))
	db.CreateAccount(haltBadChild)
	db.SetCode(haltBadChild, concat(sstore(3, 3), []byte{0xfe})) // new slot; INVALID
}

// A frame that charges state, drives a successful child (with a grandchild), a
// halting child and a new-account call, then halts, returns the predictable
// terminal budget regardless of all the descendant activity.
func TestHaltFrameTerminalState(t *testing.T) {
	top := concat(
		sstore(0, 1),                   // self: new slot
		callCode(haltOKChild, 0, nil),  // child + grandchild succeed
		callCode(haltBadChild, 0, nil), // descendant halts (contained)
		callCode(freshAddr, 1, nil),    // new-account charge
		[]byte{0xfe},                   // this frame halts
	)
	type frameExit struct {
		depth    int
		invalid  bool
		reverted bool
	}
	var exits []frameExit
	config := Config{Tracer: &tracing.Hooks{
		OnExit: func(depth int, _ []byte, _ uint64, err error, reverted bool) {
			var invalid *ErrInvalidOpCode
			exits = append(exits, frameExit{depth: depth, invalid: errors.As(err, &invalid), reverted: reverted})
		},
	}}
	// The halting child burns the GAS-forwarded budget, so the top frame needs
	// enough gas left after it to pay the new-account charge and reach INVALID.
	initial := NewGasBudget(50_000_000, 300_000)
	_, res, err := run8037WithConfig(t, config, top, initial, new(uint256.Int), haltFrameChildren)
	var invalid *ErrInvalidOpCode
	if !errors.As(err, &invalid) {
		t.Fatalf("err = %v, want an invalid opcode", err)
	}
	// grandchild, success child, halting child, new-account call, top frame.
	want := []frameExit{
		{depth: 2},
		{depth: 1},
		{depth: 1, invalid: true, reverted: true},
		{depth: 1},
		{depth: 0, invalid: true, reverted: true},
	}
	if len(exits) != len(want) {
		t.Fatalf("exits = %v, want %v", exits, want)
	}
	for i := range exits {
		if exits[i] != want[i] {
			t.Errorf("exit %d = %v, want %v", i, exits[i], want[i])
		}
	}
	assertHalted(t, initial, res)
}

// Fuzz: arbitrary sequences of state writes, child calls (success / halting) and
// new-account calls, always terminated by INVALID. However the descendants
// behave, a halted frame's terminal budget is always (0, initial reservoir, 0).
func TestHaltFrameTerminalStateFuzz(t *testing.T) {
	rng := rand.New(rand.NewSource(80371))
	for trial := 0; trial < 400; trial++ {
		steps := [][]byte{
			sstore(byte(1+rng.Intn(20)), 1),
			callCode(haltOKChild, 0, nil),
			// Bound the halting child's gas so repeated descendants cannot drain
			// the top frame's budget before its own terminating INVALID.
			// PUSH3 0x020000: enough for the sentry, the SSTORE and a full
			// state spill, so the child reaches its own INVALID.
			callCodeWithGasPush(haltBadChild, []byte{0x62, 0x02, 0x00, 0x00}, 0, nil),
			callCode(freshAddr, 1, nil),
		}
		var code []byte
		for n := 1 + rng.Intn(8); n > 0; n-- {
			code = append(code, steps[rng.Intn(len(steps))]...)
		}
		code = append(code, 0xfe) // halt
		initial := NewGasBudget(3_000_000, uint64(rng.Intn(400_000)))
		_, res, err := run8037(t, code, initial, new(uint256.Int), haltFrameChildren)
		var invalid *ErrInvalidOpCode
		if !errors.As(err, &invalid) {
			t.Fatalf("trial %d: err = %v, want an invalid opcode", trial, err)
		}
		assertHalted(t, initial, res)
	}
}
