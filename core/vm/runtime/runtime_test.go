// Copyright 2015 The go-ethereum Authors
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
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/accounts/abi"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/core/vm/program"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/eth/tracers"
	"github.com/XinFinOrg/XDPoSChain/eth/tracers/logger"
	"github.com/XinFinOrg/XDPoSChain/params"

	// force-load js tracers to trigger registration
	_ "github.com/XinFinOrg/XDPoSChain/eth/tracers/js"
)

// TestSlotNumBlockContext pins EIP-7843's runtime path: the slot number the
// block context carries is the runtime block number, and a config without one
// leaves it at zero (docs/adr/0006-define-slot-number-as-block-number.md).
func TestSlotNumBlockContext(t *testing.T) {
	evm := NewEnv(&Config{ChainConfig: params.TestChainConfig, BlockNumber: big.NewInt(42)})
	if got := evm.Context.SlotNum; got != 42 {
		t.Errorf("SlotNum = %d, want 42", got)
	}
	evm = NewEnv(&Config{ChainConfig: params.TestChainConfig})
	if got := evm.Context.SlotNum; got != 0 {
		t.Errorf("SlotNum = %d without a block number, want 0", got)
	}
}

// TestAmsterdamRuntimeGasIncludesStateReservoir pins that the runtime helpers
// fold the leftover state-gas reservoir into the receipt and the returned gas.
// A 0->x->0 SSTORE refunds its state charge into the reservoir, so the state
// dimension nets to zero and the scalar result is only the regular cost.
func TestAmsterdamRuntimeGasIncludesStateReservoir(t *testing.T) {
	const gasLimit = 1_000_000
	// 4 PUSH1 (3 gas each) + cold slot creation (SSTORE_RESET_GAS) + warm
	// restore (WARM_STORAGE_READ_COST). The state charge nets to zero.
	wantUsed := uint64(4*3) + params.SstoreResetGasEIP2200 + params.WarmStorageReadCostEIP2929
	wantLeft := gasLimit - wantUsed

	code := []byte{
		byte(vm.PUSH1), 0x01, byte(vm.PUSH1), 0x00, byte(vm.SSTORE),
		byte(vm.PUSH1), 0x00, byte(vm.PUSH1), 0x00, byte(vm.SSTORE),
	}
	address := common.BytesToAddress([]byte("contract"))

	newConfig := func() (*Config, *uint64) {
		cfg := &Config{
			ChainConfig: params.AllDevChainProtocolChanges.Clone(),
			BlockNumber: big.NewInt(1),
			GasLimit:    gasLimit,
		}
		var err error
		cfg.State, err = state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		if err != nil {
			t.Fatalf("failed to create state: %v", err)
		}
		gasUsed := new(uint64)
		cfg.EVMConfig.Tracer = &tracing.Hooks{
			OnTxEnd: func(receipt *types.Receipt, err error) {
				if receipt != nil {
					*gasUsed = receipt.GasUsed
				}
			},
		}
		return cfg, gasUsed
	}
	cfg, gasUsed := newConfig()
	cfg.State.CreateAccount(address)
	cfg.State.SetCode(address, code)
	if _, gasLeft, err := Call(address, nil, cfg); err != nil {
		t.Fatalf("Call: %v", err)
	} else if gasLeft != wantLeft {
		t.Errorf("Call gas left = %d, want %d", gasLeft, wantLeft)
	}
	if *gasUsed != wantUsed {
		t.Errorf("Call receipt gas = %d, want %d", *gasUsed, wantUsed)
	}

	creation := uint64(params.AccountCreationSize * params.CostPerStateByte)
	cfg, gasUsed = newConfig()
	if _, _, gasLeft, err := Create(code, cfg); err != nil {
		t.Fatalf("Create: %v", err)
	} else if want := wantLeft - creation; gasLeft != want {
		t.Errorf("Create gas left = %d, want %d", gasLeft, want)
	}
	if want := wantUsed + creation; *gasUsed != want {
		t.Errorf("Create receipt gas = %d, want %d", *gasUsed, want)
	}

	cfg, gasUsed = newConfig()
	if _, _, err := Execute(code, nil, cfg); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if *gasUsed != wantUsed {
		t.Errorf("Execute receipt gas = %d, want %d", *gasUsed, wantUsed)
	}
}

// TestAmsterdamRuntimeReusedStateGasIsPerInvocation pins that a state-gas
// refund only credits storage created in the same runtime invocation. Reusing
// the StateDB without finalising the previous call must not let the second call
// refund the first call's creation charge and exceed its entry budget.
func TestAmsterdamRuntimeReusedStateGasIsPerInvocation(t *testing.T) {
	const gasLimit = 1_000_000
	var (
		address = common.BytesToAddress([]byte("contract"))
		write   = func(value byte) []byte {
			return []byte{
				byte(vm.PUSH1), value,
				byte(vm.PUSH1), 0x00,
				byte(vm.SSTORE),
				byte(vm.STOP),
			}
		}
	)
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	var gasUsed uint64
	cfg := &Config{
		ChainConfig: params.TestChainConfig,
		BlockNumber: big.NewInt(1),
		GasLimit:    gasLimit,
		State:       statedb,
		EVMConfig: vm.Config{Tracer: &tracing.Hooks{
			OnTxEnd: func(receipt *types.Receipt, err error) {
				if receipt != nil {
					gasUsed = receipt.GasUsed
				}
			},
		}},
	}
	statedb.CreateAccount(address)
	statedb.SetCode(address, write(1))
	if _, _, err := Call(address, nil, cfg); err != nil {
		t.Fatalf("first Call: %v", err)
	}
	statedb.SetCode(address, write(0))
	gasUsed = 0
	if _, gasLeft, err := Call(address, nil, cfg); err != nil {
		t.Fatalf("second Call: %v", err)
	} else {
		if gasLeft > gasLimit {
			t.Errorf("second Call gas left = %d, exceeds entry budget %d", gasLeft, gasLimit)
		}
		if uint64(gasLimit)-gasLeft != gasUsed {
			t.Errorf("second Call receipt gas = %d, want %d", gasUsed, uint64(gasLimit)-gasLeft)
		}
	}
	if slot := statedb.GetState(address, common.Hash{}); slot != (common.Hash{}) {
		t.Errorf("slot 0 = %x, want it cleared", slot)
	}
}

// TestRuntimePreAmsterdamKeepsLegacySstoreOriginal pins that the invocation
// StateDB wrapper is Amsterdam-only, so reused-state SSTORE pricing before
// Amsterdam keeps the legacy committed original.
func TestRuntimePreAmsterdamKeepsLegacySstoreOriginal(t *testing.T) {
	config := params.TestChainConfig.Clone()
	config.AmsterdamBlock = nil
	config.OsakaBlock = nil
	config.PragueBlock = nil
	config.CancunBlock = nil
	config.ShanghaiBlock = nil
	config.LondonBlock = nil
	config.BerlinBlock = nil
	config.EIP1559Block = nil
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	address := common.BytesToAddress([]byte("contract"))
	write := func(value byte) []byte {
		return []byte{
			byte(vm.PUSH1), value,
			byte(vm.PUSH1), 0x00,
			byte(vm.SSTORE),
			byte(vm.STOP),
		}
	}
	statedb.CreateAccount(address)
	statedb.SetCode(address, write(1))
	cfg := &Config{
		ChainConfig: config,
		BlockNumber: big.NewInt(1),
		GasLimit:    100_000,
		State:       statedb,
	}
	if _, _, err := Call(address, nil, cfg); err != nil {
		t.Fatalf("first Call: %v", err)
	}
	statedb.SetCode(address, write(0))
	cfg.GasLimit = 4_000
	if _, _, err := Call(address, nil, cfg); err != nil {
		t.Fatalf("second Call: %v", err)
	}
	if slot := statedb.GetState(address, common.Hash{}); slot != (common.Hash{}) {
		t.Errorf("slot 0 = %x, want it cleared", slot)
	}
}

// TestAmsterdamRuntimeCapsRegularGas pins that the runtime helpers cap the
// execution-gas budget at MaxTxGas under Amsterdam and move the excess into
// the state reservoir, mirroring the transaction-level split.
func TestAmsterdamRuntimeCapsRegularGas(t *testing.T) {
	const gasLimit = params.MaxTxGas + 1_000_000
	// GAS; MSTORE(0, gas); RETURN(0, 32)
	code := []byte{
		byte(vm.GAS),
		byte(vm.PUSH1), 0x00, byte(vm.MSTORE),
		byte(vm.PUSH1), 0x20, byte(vm.PUSH1), 0x00, byte(vm.RETURN),
	}
	// GAS deducts its own cost before pushing the remaining regular gas.
	wantGas := params.MaxTxGas - vm.GasQuickStep
	// GAS + 3 PUSH1 + MSTORE (base gas and one word of memory).
	execUsed := vm.GasQuickStep + 3*vm.GasFastestStep + vm.GasFastestStep + params.MemoryGas

	newConfig := func(t *testing.T) (*Config, *uint64) {
		t.Helper()
		statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		if err != nil {
			t.Fatalf("failed to create state: %v", err)
		}
		gasUsed := new(uint64)
		return &Config{
			ChainConfig: params.TestChainConfig,
			BlockNumber: big.NewInt(1),
			GasLimit:    gasLimit,
			State:       statedb,
			EVMConfig: vm.Config{Tracer: &tracing.Hooks{
				OnTxEnd: func(receipt *types.Receipt, err error) {
					if receipt != nil {
						*gasUsed = receipt.GasUsed
					}
				},
			}},
		}, gasUsed
	}
	check := func(t *testing.T, ret []byte) {
		t.Helper()
		if have := new(big.Int).SetBytes(ret).Uint64(); have != wantGas {
			t.Fatalf("GAS = %d, want %d", have, wantGas)
		}
	}
	t.Run("execute", func(t *testing.T) {
		cfg, gasUsed := newConfig(t)
		var initial []tracing.Gas
		cfg.EVMConfig.Tracer.OnGasChangeV2 = func(_, next tracing.Gas, reason tracing.GasChangeReason) {
			if reason == tracing.GasChangeCallInitialBalance {
				initial = append(initial, next)
			}
		}
		ret, _, err := Execute(code, nil, cfg)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		check(t, ret)
		if len(initial) != 1 {
			t.Fatalf("initial balance events = %d, want 1", len(initial))
		}
		if want := gasLimit - params.MaxTxGas; initial[0].State != want {
			t.Errorf("initial state reservoir = %d, want %d", initial[0].State, want)
		}
		if *gasUsed != execUsed {
			t.Fatalf("Execute receipt gas = %d, want %d", *gasUsed, execUsed)
		}
	})
	t.Run("call", func(t *testing.T) {
		cfg, gasUsed := newConfig(t)
		address := common.BytesToAddress([]byte("contract"))
		cfg.State.CreateAccount(address)
		cfg.State.SetCode(address, code)
		ret, gasLeft, err := Call(address, nil, cfg)
		if err != nil {
			t.Fatalf("Call: %v", err)
		}
		check(t, ret)
		// The excess above MaxTxGas lives in the state reservoir, so the
		// helper must hand it back on top of the regular leftover.
		if *gasUsed != execUsed {
			t.Errorf("Call receipt gas = %d, want %d", *gasUsed, execUsed)
		}
		if want := gasLimit - execUsed; gasLeft != want {
			t.Errorf("Call gas left = %d, want %d", gasLeft, want)
		}
	})
	t.Run("create", func(t *testing.T) {
		cfg, gasUsed := newConfig(t)
		ret, _, gasLeft, err := Create(code, cfg)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		check(t, ret)
		// The receipt also carries the creation charge and code deposit: the
		// initcode returns 32 bytes, charged one hash word in regular gas and
		// the code bytes in state gas.
		creation := uint64(params.AccountCreationSize * params.CostPerStateByte)
		deposit := uint64(len(ret))*params.CostPerStateByte + uint64((len(ret)+31)/32)*params.Keccak256WordGas
		if want := execUsed + creation + deposit; *gasUsed != want {
			t.Errorf("Create receipt gas = %d, want %d", *gasUsed, want)
		}
		if want := gasLimit - execUsed - creation - deposit; gasLeft != want {
			t.Errorf("Create gas left = %d, want %d", gasLeft, want)
		}
	})
}

// TestAmsterdamRuntimeCreateSettledFailure pins that runtime.Create reports a
// settled Amsterdam frame failure to OnTxEnd with a nil error, matching Call
// and Execute, while pre-execution rejections stay transaction-level errors.
func TestAmsterdamRuntimeCreateSettledFailure(t *testing.T) {
	type txEndCapture struct {
		receipt *types.Receipt
		err     error
	}
	newConfig := func(t *testing.T, gasLimit uint64) (*Config, *txEndCapture) {
		t.Helper()
		statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		if err != nil {
			t.Fatalf("failed to create state: %v", err)
		}
		hook := new(txEndCapture)
		cfg := &Config{
			ChainConfig: params.TestChainConfig,
			BlockNumber: big.NewInt(1),
			GasLimit:    gasLimit,
			State:       statedb,
			EVMConfig: vm.Config{Tracer: &tracing.Hooks{
				OnTxEnd: func(r *types.Receipt, err error) {
					hook.receipt = r
					hook.err = err
				},
			}},
		}
		return cfg, hook
	}
	t.Run("creation charge not covered", func(t *testing.T) {
		const gasLimit = 100_000
		cfg, hook := newConfig(t, gasLimit)
		if _, _, _, err := Create([]byte{byte(vm.STOP)}, cfg); !errors.Is(err, vm.ErrOutOfGas) {
			t.Fatalf("Create error = %v, want %v", err, vm.ErrOutOfGas)
		}
		if hook.err != nil {
			t.Errorf("OnTxEnd error = %v, want nil for a settled frame halt", hook.err)
		}
		if hook.receipt == nil {
			t.Fatal("OnTxEnd received no receipt")
		}
		if hook.receipt.Status != types.ReceiptStatusFailed {
			t.Errorf("receipt status = %d, want %d", hook.receipt.Status, types.ReceiptStatusFailed)
		}
	})
	t.Run("success", func(t *testing.T) {
		const gasLimit = 300_000
		cfg, hook := newConfig(t, gasLimit)
		if _, _, _, err := Create([]byte{byte(vm.STOP)}, cfg); err != nil {
			t.Fatalf("Create: %v", err)
		}
		if hook.err != nil {
			t.Errorf("OnTxEnd error = %v, want nil", hook.err)
		}
		if hook.receipt == nil {
			t.Fatal("OnTxEnd received no receipt")
		}
		if hook.receipt.Status != types.ReceiptStatusSuccessful {
			t.Errorf("receipt status = %d, want %d", hook.receipt.Status, types.ReceiptStatusSuccessful)
		}
	})
	t.Run("invalid initcode", func(t *testing.T) {
		const gasLimit = params.MaxTxGas + 1_000_000
		cfg, hook := newConfig(t, gasLimit)
		_, _, gasLeft, err := Create([]byte{byte(vm.INVALID)}, cfg)
		var invalid *vm.ErrInvalidOpCode
		if !errors.As(err, &invalid) {
			t.Fatalf("Create error = %v, want an invalid-opcode halt", err)
		}
		if hook.err != nil {
			t.Errorf("OnTxEnd error = %v, want nil for a settled frame failure", hook.err)
		}
		if hook.receipt == nil {
			t.Fatal("OnTxEnd received no receipt")
		}
		if hook.receipt.Status != types.ReceiptStatusFailed {
			t.Errorf("receipt status = %d, want %d", hook.receipt.Status, types.ReceiptStatusFailed)
		}
		if gasLeft != 1_000_000 {
			t.Errorf("gas left = %d, want 1_000_000 (the state reservoir survives the halt)", gasLeft)
		}
		if hook.receipt.GasUsed != params.MaxTxGas {
			t.Errorf("receipt gas = %d, want %d", hook.receipt.GasUsed, params.MaxTxGas)
		}
	})
	t.Run("insufficient balance", func(t *testing.T) {
		const gasLimit = 300_000
		cfg, hook := newConfig(t, gasLimit)
		cfg.Value = big.NewInt(1)
		_, _, gasLeft, err := Create([]byte{byte(vm.STOP)}, cfg)
		if !errors.Is(err, vm.ErrInsufficientBalance) {
			t.Fatalf("Create error = %v, want %v", err, vm.ErrInsufficientBalance)
		}
		if !errors.Is(hook.err, vm.ErrInsufficientBalance) {
			t.Errorf("OnTxEnd error = %v, want %v", hook.err, vm.ErrInsufficientBalance)
		}
		if hook.receipt == nil {
			t.Fatal("OnTxEnd received no receipt")
		}
		if hook.receipt.GasUsed != 0 || gasLeft != gasLimit {
			t.Errorf("receipt gas = %d, gas left = %d; want 0 and %d", hook.receipt.GasUsed, gasLeft, gasLimit)
		}
	})
	t.Run("nonce overflow", func(t *testing.T) {
		const gasLimit = 300_000
		cfg, hook := newConfig(t, gasLimit)
		cfg.State.SetNonce(cfg.Origin, math.MaxUint64, 0)
		_, _, gasLeft, err := Create([]byte{byte(vm.STOP)}, cfg)
		if !errors.Is(err, vm.ErrNonceUintOverflow) {
			t.Fatalf("Create error = %v, want %v", err, vm.ErrNonceUintOverflow)
		}
		if !errors.Is(hook.err, vm.ErrNonceUintOverflow) {
			t.Errorf("OnTxEnd error = %v, want %v", hook.err, vm.ErrNonceUintOverflow)
		}
		if hook.receipt == nil {
			t.Fatal("OnTxEnd received no receipt")
		}
		if hook.receipt.Status != types.ReceiptStatusFailed {
			t.Errorf("receipt status = %d, want %d", hook.receipt.Status, types.ReceiptStatusFailed)
		}
		if hook.receipt.GasUsed != 0 || gasLeft != gasLimit {
			t.Errorf("receipt gas = %d, gas left = %d; want 0 and %d", hook.receipt.GasUsed, gasLeft, gasLimit)
		}
	})
	t.Run("nonce overflow with uncovered creation charge", func(t *testing.T) {
		const gasLimit = 100_000
		cfg, hook := newConfig(t, gasLimit)
		cfg.State.SetNonce(cfg.Origin, math.MaxUint64, 0)
		_, _, gasLeft, err := Create([]byte{byte(vm.STOP)}, cfg)
		if !errors.Is(err, vm.ErrNonceUintOverflow) {
			t.Fatalf("Create error = %v, want %v", err, vm.ErrNonceUintOverflow)
		}
		if !errors.Is(hook.err, vm.ErrNonceUintOverflow) {
			t.Errorf("OnTxEnd error = %v, want %v", hook.err, vm.ErrNonceUintOverflow)
		}
		if hook.receipt == nil {
			t.Fatal("OnTxEnd received no receipt")
		}
		if hook.receipt.Status != types.ReceiptStatusFailed {
			t.Errorf("receipt status = %d, want %d", hook.receipt.Status, types.ReceiptStatusFailed)
		}
		if hook.receipt.GasUsed != 0 || gasLeft != gasLimit {
			t.Errorf("receipt gas = %d, gas left = %d; want 0 and %d", hook.receipt.GasUsed, gasLeft, gasLimit)
		}
	})
	t.Run("unfunded creator with uncovered creation charge", func(t *testing.T) {
		const gasLimit = 100_000
		cfg, hook := newConfig(t, gasLimit)
		cfg.Value = big.NewInt(1)
		_, _, gasLeft, err := Create([]byte{byte(vm.STOP)}, cfg)
		if !errors.Is(err, vm.ErrInsufficientBalance) {
			t.Fatalf("Create error = %v, want %v", err, vm.ErrInsufficientBalance)
		}
		if !errors.Is(hook.err, vm.ErrInsufficientBalance) {
			t.Errorf("OnTxEnd error = %v, want %v", hook.err, vm.ErrInsufficientBalance)
		}
		if hook.receipt == nil {
			t.Fatal("OnTxEnd received no receipt")
		}
		if hook.receipt.Status != types.ReceiptStatusFailed {
			t.Errorf("receipt status = %d, want %d", hook.receipt.Status, types.ReceiptStatusFailed)
		}
		if hook.receipt.GasUsed != 0 || gasLeft != gasLimit {
			t.Errorf("receipt gas = %d, gas left = %d; want 0 and %d", hook.receipt.GasUsed, gasLeft, gasLimit)
		}
	})
}

// TestRuntimeTxEndReceiptStatus pins that OnTxEnd keeps the legacy
// pre-Amsterdam receipt (GasUsed set, Status zero) and only sets Status under
// Amsterdam, where a settled frame failure arrives with a nil hook error.
func TestRuntimeTxEndReceiptStatus(t *testing.T) {
	type txEndCapture struct {
		receipt types.Receipt
		hookErr error
		got     bool
	}
	newConfig := func(t *testing.T, config *params.ChainConfig, gasLimit uint64) (*Config, *txEndCapture) {
		t.Helper()
		statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		if err != nil {
			t.Fatalf("failed to create state: %v", err)
		}
		hook := new(txEndCapture)
		return &Config{
			ChainConfig: config,
			BlockNumber: big.NewInt(1),
			GasLimit:    gasLimit,
			State:       statedb,
			EVMConfig: vm.Config{Tracer: &tracing.Hooks{
				OnTxEnd: func(r *types.Receipt, err error) {
					if r != nil {
						hook.receipt = *r
						hook.got = true
					}
					hook.hookErr = err
				},
			}},
		}, hook
	}
	preAmsterdam := params.TestChainConfig.Clone()
	preAmsterdam.AmsterdamBlock = nil

	t.Run("pre-Amsterdam success", func(t *testing.T) {
		cfg, hook := newConfig(t, preAmsterdam, 100_000)
		if _, _, err := Execute([]byte{byte(vm.PUSH1), 0x01}, nil, cfg); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if !hook.got {
			t.Fatal("OnTxEnd received no receipt")
		}
		if hook.hookErr != nil {
			t.Errorf("OnTxEnd error = %v, want nil", hook.hookErr)
		}
		if hook.receipt.Status != 0 {
			t.Errorf("receipt status = %d, want the legacy zero status", hook.receipt.Status)
		}
		if hook.receipt.GasUsed == 0 {
			t.Errorf("receipt gas = 0, want the execution gas")
		}
	})
	t.Run("pre-Amsterdam failure", func(t *testing.T) {
		cfg, hook := newConfig(t, preAmsterdam, 100_000)
		if _, _, _, err := Create([]byte{byte(vm.INVALID)}, cfg); err == nil {
			t.Fatal("Create: want an invalid-opcode halt")
		}
		if !hook.got {
			t.Fatal("OnTxEnd received no receipt")
		}
		var invalid *vm.ErrInvalidOpCode
		if !errors.As(hook.hookErr, &invalid) {
			t.Errorf("OnTxEnd error = %v, want an invalid-opcode halt", hook.hookErr)
		}
		if hook.receipt.Status != 0 {
			t.Errorf("receipt status = %d, want the legacy zero status", hook.receipt.Status)
		}
		if hook.receipt.GasUsed == 0 {
			t.Errorf("receipt gas = 0, want the burnt frame gas")
		}
	})
	t.Run("Amsterdam success", func(t *testing.T) {
		cfg, hook := newConfig(t, params.TestChainConfig, 100_000)
		if _, _, err := Execute([]byte{byte(vm.PUSH1), 0x01}, nil, cfg); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if !hook.got {
			t.Fatal("OnTxEnd received no receipt")
		}
		if hook.hookErr != nil {
			t.Errorf("OnTxEnd error = %v, want nil", hook.hookErr)
		}
		if hook.receipt.Status != types.ReceiptStatusSuccessful {
			t.Errorf("receipt status = %d, want %d", hook.receipt.Status, types.ReceiptStatusSuccessful)
		}
	})
	t.Run("Amsterdam failure", func(t *testing.T) {
		cfg, hook := newConfig(t, params.TestChainConfig, 100_000)
		if _, _, err := Execute([]byte{byte(vm.INVALID)}, nil, cfg); err == nil {
			t.Fatal("Execute: want an invalid-opcode halt")
		}
		if !hook.got {
			t.Fatal("OnTxEnd received no receipt")
		}
		if hook.hookErr != nil {
			t.Errorf("OnTxEnd error = %v, want nil for a settled frame failure", hook.hookErr)
		}
		if hook.receipt.Status != types.ReceiptStatusFailed {
			t.Errorf("receipt status = %d, want %d", hook.receipt.Status, types.ReceiptStatusFailed)
		}
	})
}

// TestAmsterdamRuntimeCallChargesRecipient pins that runtime.Call charges the
// EIP-2780 account-creation state gas for a top-level value transfer to an
// empty recipient, matching the transaction boundary, and halts out of gas
// when the configured limit cannot cover it.
func TestAmsterdamRuntimeCallChargesRecipient(t *testing.T) {
	const creation = params.AccountCreationSize * params.CostPerStateByte
	var (
		empty    = common.BytesToAddress([]byte("empty"))
		existing = common.BytesToAddress([]byte("existing"))
	)
	newConfig := func(t *testing.T, gas uint64) (*Config, *uint64) {
		t.Helper()
		statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		if err != nil {
			t.Fatalf("failed to create state: %v", err)
		}
		cfg := &Config{
			ChainConfig: params.TestChainConfig,
			BlockNumber: big.NewInt(1),
			Origin:      common.BytesToAddress([]byte("origin")),
			GasLimit:    gas,
			Value:       big.NewInt(1),
			State:       statedb,
		}
		statedb.SetBalance(cfg.Origin, big.NewInt(1), 0)
		gasUsed := new(uint64)
		cfg.EVMConfig.Tracer = &tracing.Hooks{
			OnTxEnd: func(receipt *types.Receipt, err error) {
				if receipt != nil {
					*gasUsed = receipt.GasUsed
				}
			},
		}
		return cfg, gasUsed
	}
	t.Run("unaffordable", func(t *testing.T) {
		cfg, _ := newConfig(t, 100_000)
		var (
			enters, exits int
			hookReceipt   *types.Receipt
			hookErr       error
		)
		cfg.EVMConfig.Tracer.OnEnter = func(int, byte, common.Address, common.Address, []byte, uint64, *big.Int) { enters++ }
		cfg.EVMConfig.Tracer.OnExit = func(int, []byte, uint64, error, bool) { exits++ }
		cfg.EVMConfig.Tracer.OnTxEnd = func(receipt *types.Receipt, err error) {
			hookReceipt = receipt
			hookErr = err
		}
		if _, gasLeft, err := Call(empty, nil, cfg); !errors.Is(err, vm.ErrOutOfGas) {
			t.Fatalf("Call error = %v, want %v", err, vm.ErrOutOfGas)
		} else if gasLeft != 0 {
			t.Errorf("gas left = %d, want 0 (the halt burns the regular dimension)", gasLeft)
		}
		if enters != 1 || exits != 1 {
			t.Errorf("trace frames: %d enter, %d exit; want one balanced top-level frame", enters, exits)
		}
		if hookReceipt == nil {
			t.Fatal("OnTxEnd received no receipt")
		}
		if hookReceipt.Status != types.ReceiptStatusFailed {
			t.Errorf("receipt status = %d, want %d", hookReceipt.Status, types.ReceiptStatusFailed)
		}
		if hookReceipt.GasUsed != 100_000 {
			t.Errorf("receipt gas = %d, want 100_000", hookReceipt.GasUsed)
		}
		if hookErr != nil {
			t.Errorf("OnTxEnd error = %v, want nil for a settled frame halt", hookErr)
		}
		if cfg.State.Exist(empty) {
			t.Errorf("recipient exists after the unaffordable charge")
		}
	})
	t.Run("insufficient balance returns the gas", func(t *testing.T) {
		cfg, gasUsed := newConfig(t, 300_000)
		cfg.State.SetBalance(cfg.Origin, new(big.Int), 0)
		if _, gasLeft, err := Call(empty, nil, cfg); !errors.Is(err, vm.ErrInsufficientBalance) {
			t.Fatalf("Call error = %v, want %v", err, vm.ErrInsufficientBalance)
		} else if gasLeft != 300_000 {
			t.Errorf("gas left = %d, want 300_000", gasLeft)
		}
		if *gasUsed != 0 {
			t.Errorf("receipt gas = %d, want 0", *gasUsed)
		}
		if cfg.State.Exist(empty) {
			t.Errorf("recipient exists after the rejected transfer")
		}
	})
	t.Run("unfunded with unaffordable charge", func(t *testing.T) {
		cfg, _ := newConfig(t, 100_000)
		cfg.State.SetBalance(cfg.Origin, new(big.Int), 0)
		var (
			enters, exits int
			hookReceipt   *types.Receipt
			hookErr       error
		)
		cfg.EVMConfig.Tracer.OnEnter = func(int, byte, common.Address, common.Address, []byte, uint64, *big.Int) { enters++ }
		cfg.EVMConfig.Tracer.OnExit = func(int, []byte, uint64, error, bool) { exits++ }
		cfg.EVMConfig.Tracer.OnTxEnd = func(receipt *types.Receipt, err error) {
			hookReceipt = receipt
			hookErr = err
		}
		if _, gasLeft, err := Call(empty, nil, cfg); !errors.Is(err, vm.ErrInsufficientBalance) {
			t.Fatalf("Call error = %v, want %v", err, vm.ErrInsufficientBalance)
		} else if gasLeft != 100_000 {
			t.Errorf("gas left = %d, want 100_000", gasLeft)
		}
		if enters != 1 || exits != 1 {
			t.Errorf("trace frames: %d enter, %d exit; want one balanced top-level frame", enters, exits)
		}
		if hookReceipt == nil {
			t.Fatal("OnTxEnd received no receipt")
		}
		if hookReceipt.Status != types.ReceiptStatusFailed {
			t.Errorf("receipt status = %d, want %d", hookReceipt.Status, types.ReceiptStatusFailed)
		}
		if hookReceipt.GasUsed != 0 {
			t.Errorf("receipt gas = %d, want 0", hookReceipt.GasUsed)
		}
		if !errors.Is(hookErr, vm.ErrInsufficientBalance) {
			t.Errorf("OnTxEnd error = %v, want %v", hookErr, vm.ErrInsufficientBalance)
		}
		if cfg.State.Exist(empty) {
			t.Errorf("recipient exists after the rejected transfer")
		}
	})
	t.Run("OnEnter balance rejection preserves gas", func(t *testing.T) {
		cfg, _ := newConfig(t, 300_000)
		var (
			enters, exits int
			hookReceipt   *types.Receipt
			hookErr       error
		)
		cfg.EVMConfig.Tracer.OnEnter = func(int, byte, common.Address, common.Address, []byte, uint64, *big.Int) {
			enters++
			cfg.State.SetBalance(cfg.Origin, new(big.Int), 0)
		}
		cfg.EVMConfig.Tracer.OnExit = func(int, []byte, uint64, error, bool) { exits++ }
		cfg.EVMConfig.Tracer.OnTxEnd = func(receipt *types.Receipt, err error) {
			hookReceipt = receipt
			hookErr = err
		}
		if _, gasLeft, err := Call(empty, nil, cfg); !errors.Is(err, vm.ErrInsufficientBalance) {
			t.Fatalf("Call error = %v, want %v", err, vm.ErrInsufficientBalance)
		} else if gasLeft != 300_000 {
			t.Errorf("gas left = %d, want 300_000 (rejection must undo the recipient debit)", gasLeft)
		}
		if enters != 1 || exits != 1 {
			t.Errorf("trace frames: %d enter, %d exit; want one balanced top-level frame", enters, exits)
		}
		if hookReceipt == nil {
			t.Fatal("OnTxEnd received no receipt")
		}
		if hookReceipt.Status != types.ReceiptStatusFailed {
			t.Errorf("receipt status = %d, want %d", hookReceipt.Status, types.ReceiptStatusFailed)
		}
		if hookReceipt.GasUsed != 0 {
			t.Errorf("receipt gas = %d, want 0", hookReceipt.GasUsed)
		}
		if !errors.Is(hookErr, vm.ErrInsufficientBalance) {
			t.Errorf("OnTxEnd error = %v, want %v", hookErr, vm.ErrInsufficientBalance)
		}
		if cfg.State.Exist(empty) {
			t.Errorf("recipient exists after the rejected transfer")
		}
	})
	t.Run("OnEnter balance rejection undoes delegation warm", func(t *testing.T) {
		cfg, _ := newConfig(t, 300_000)
		coldTarget := common.BytesToAddress([]byte("cold-target"))
		cfg.State.SetCode(empty, types.AddressToDelegation(coldTarget))
		cfg.EVMConfig.Tracer.OnEnter = func(int, byte, common.Address, common.Address, []byte, uint64, *big.Int) {
			cfg.State.SetBalance(cfg.Origin, new(big.Int), 0)
		}
		if _, _, err := Call(empty, nil, cfg); !errors.Is(err, vm.ErrInsufficientBalance) {
			t.Fatalf("Call error = %v, want %v", err, vm.ErrInsufficientBalance)
		}
		if cfg.State.AddressInAccessList(coldTarget) {
			t.Errorf("delegation target remained warm after the rejected transfer")
		}
	})
	t.Run("charged", func(t *testing.T) {
		cfg, gasUsed := newConfig(t, 300_000)
		if _, gasLeft, err := Call(empty, nil, cfg); err != nil {
			t.Fatalf("Call: %v", err)
		} else if want := uint64(300_000) - creation; gasLeft != want {
			t.Errorf("gas left = %d, want %d", gasLeft, want)
		}
		if *gasUsed != creation {
			t.Errorf("receipt gas = %d, want %d", *gasUsed, creation)
		}
		if balance := cfg.State.GetBalance(empty); balance.Cmp(big.NewInt(1)) != 0 {
			t.Errorf("recipient balance = %v, want 1", balance)
		}
	})
	t.Run("existing account", func(t *testing.T) {
		cfg, gasUsed := newConfig(t, 300_000)
		cfg.State.SetBalance(existing, big.NewInt(1), 0)
		if _, gasLeft, err := Call(existing, nil, cfg); err != nil {
			t.Fatalf("Call: %v", err)
		} else if gasLeft != 300_000 {
			t.Errorf("gas left = %d, want 300_000", gasLeft)
		}
		if *gasUsed != 0 {
			t.Errorf("receipt gas = %d, want 0", *gasUsed)
		}
	})
	t.Run("settled failure keeps the receipt", func(t *testing.T) {
		const gas = params.AccountCreationSize*params.CostPerStateByte + 100
		cfg, _ := newConfig(t, gas)
		ecrecover := common.BytesToAddress([]byte{1})
		var (
			gasUsed uint64
			hookErr error
		)
		cfg.EVMConfig.Tracer.OnTxEnd = func(receipt *types.Receipt, err error) {
			gasUsed = receipt.GasUsed
			hookErr = err
		}
		if _, _, err := Call(ecrecover, nil, cfg); !errors.Is(err, vm.ErrOutOfGas) {
			t.Fatalf("Call error = %v, want %v", err, vm.ErrOutOfGas)
		}
		if hookErr != nil {
			t.Errorf("OnTxEnd error = %v, want nil for a settled frame failure", hookErr)
		}
		if gasUsed != gas {
			t.Errorf("receipt gas = %d, want %d", gasUsed, gas)
		}
	})
	t.Run("delegated recipient pays the target access", func(t *testing.T) {
		cfg, gasUsed := newConfig(t, 300_000)
		target := common.BytesToAddress([]byte("target"))
		cfg.State.SetCode(target, []byte{byte(vm.STOP)})
		cfg.State.SetCode(empty, types.AddressToDelegation(target))
		if _, gasLeft, err := Call(empty, nil, cfg); err != nil {
			t.Fatalf("Call: %v", err)
		} else if want := 300_000 - params.ColdAccountAccessAmsterdam; gasLeft != want {
			t.Errorf("gas left = %d, want %d", gasLeft, want)
		}
		if *gasUsed != params.ColdAccountAccessAmsterdam {
			t.Errorf("receipt gas = %d, want %d", *gasUsed, params.ColdAccountAccessAmsterdam)
		}
		if !cfg.State.AddressInAccessList(target) {
			t.Errorf("delegation target was not warmed")
		}
	})
	t.Run("precompile bypasses the delegation charge", func(t *testing.T) {
		cfg, gasUsed := newConfig(t, 300_000)
		var (
			ecrecover = common.BytesToAddress([]byte{1})
			target    = common.BytesToAddress([]byte("target"))
		)
		cfg.State.SetCode(target, []byte{byte(vm.STOP)})
		cfg.State.SetCode(ecrecover, types.AddressToDelegation(target))
		if _, gasLeft, err := Call(ecrecover, nil, cfg); err != nil {
			t.Fatalf("Call: %v", err)
		} else if want := 300_000 - params.EcrecoverGas; gasLeft != want {
			t.Errorf("gas left = %d, want %d", gasLeft, want)
		}
		// The precompile runs, so the delegation target is never resolved or
		// charged.
		if *gasUsed != params.EcrecoverGas {
			t.Errorf("receipt gas = %d, want %d", *gasUsed, params.EcrecoverGas)
		}
		if cfg.State.AddressInAccessList(target) {
			t.Errorf("delegation target was warmed for a precompile call")
		}
	})
	t.Run("unaffordable delegation halts before dispatch", func(t *testing.T) {
		cfg, gasUsed := newConfig(t, 1_000)
		target := common.BytesToAddress([]byte("target"))
		cfg.State.SetCode(target, []byte{byte(vm.STOP)})
		cfg.State.SetCode(empty, types.AddressToDelegation(target))
		if _, gasLeft, err := Call(empty, nil, cfg); !errors.Is(err, vm.ErrOutOfGas) {
			t.Fatalf("Call error = %v, want %v", err, vm.ErrOutOfGas)
		} else if gasLeft != 0 {
			t.Errorf("gas left = %d, want 0", gasLeft)
		}
		if *gasUsed != 1_000 {
			t.Errorf("receipt gas = %d, want 1_000", *gasUsed)
		}
		if cfg.State.AddressInAccessList(target) {
			t.Errorf("delegation target was warmed despite the unpaid charge")
		}
	})
}

// codeReadCountingDB counts contract-code reads made through the state database.
type codeReadCountingDB struct {
	state.Database
	reads int
}

func (db *codeReadCountingDB) ContractCode(address common.Address, codeHash common.Hash) ([]byte, error) {
	db.reads++
	return db.Database.ContractCode(address, codeHash)
}

// TestAmsterdamRuntimeCallSkipsCodeReadBeforePrague pins that Call does not
// read non-precompile recipient code for pricing before Prague, even when the
// blob is missing.
func TestAmsterdamRuntimeCallSkipsCodeReadBeforePrague(t *testing.T) {
	config := params.TestChainConfig.Clone()
	config.PragueBlock = nil
	recipient := common.BytesToAddress([]byte("recipient"))
	origin := common.BytesToAddress([]byte("origin"))
	code := []byte{byte(vm.STOP)}
	disk := rawdb.NewMemoryDatabase()
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(disk))
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	statedb.SetCode(recipient, code)
	root, err := statedb.Commit(0, false)
	if err != nil {
		t.Fatalf("failed to commit state: %v", err)
	}
	if err := statedb.Database().TrieDB().Commit(root, false); err != nil {
		t.Fatalf("failed to flush trie: %v", err)
	}
	rawdb.DeleteCode(disk, crypto.Keccak256Hash(code))
	counting := &codeReadCountingDB{Database: state.NewDatabase(disk)}
	reopened, err := state.New(root, counting)
	if err != nil {
		t.Fatalf("failed to reopen state: %v", err)
	}
	reopened.SetBalance(origin, big.NewInt(1), 0)
	cfg := &Config{
		ChainConfig: config,
		BlockNumber: big.NewInt(1),
		Origin:      origin,
		GasLimit:    100_000,
		Value:       big.NewInt(1),
		State:       reopened,
		EVMConfig: vm.Config{Tracer: &tracing.Hooks{
			OnEnter: func(int, byte, common.Address, common.Address, []byte, uint64, *big.Int) {
				reopened.SetBalance(origin, new(big.Int), 0)
			},
		}},
	}
	vmenv := NewEnv(cfg)
	if rules := config.Rules(vmenv.Context.BlockNumber); !rules.IsAmsterdam || rules.IsPrague {
		t.Fatal("test config must activate Amsterdam without Prague")
	}
	if _, gasLeft, err := Call(recipient, nil, cfg); !errors.Is(err, vm.ErrInsufficientBalance) {
		t.Fatalf("Call error = %v, want %v", err, vm.ErrInsufficientBalance)
	} else if gasLeft != 100_000 {
		t.Errorf("gas left = %d, want 100_000", gasLeft)
	}
	if counting.reads != 0 {
		t.Errorf("recipient code reads = %d, want 0 (code must not be read before Prague)", counting.reads)
	}
}

// TestAmsterdamRuntimeRejectedCallLeavesNoStateError pins that the Prague
// recipient-code pricing read does not latch a missing-code state error when
// EVM.Call rejects the transfer after OnEnter.
func TestAmsterdamRuntimeRejectedCallLeavesNoStateError(t *testing.T) {
	recipient := common.BytesToAddress([]byte("recipient"))
	origin := common.BytesToAddress([]byte("origin"))
	code := []byte{byte(vm.STOP)}
	disk := rawdb.NewMemoryDatabase()
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(disk))
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	statedb.SetCode(recipient, code)
	root, err := statedb.Commit(0, false)
	if err != nil {
		t.Fatalf("failed to commit state: %v", err)
	}
	if err := statedb.Database().TrieDB().Commit(root, false); err != nil {
		t.Fatalf("failed to flush trie: %v", err)
	}
	rawdb.DeleteCode(disk, crypto.Keccak256Hash(code))
	reopened, err := state.New(root, state.NewDatabase(disk))
	if err != nil {
		t.Fatalf("failed to reopen state: %v", err)
	}
	reopened.SetBalance(origin, big.NewInt(1), 0)
	cfg := &Config{
		ChainConfig: params.TestChainConfig,
		BlockNumber: big.NewInt(1),
		Origin:      origin,
		GasLimit:    300_000,
		Value:       big.NewInt(1),
		State:       reopened,
	}
	tracer := &tracing.Hooks{
		OnEnter: func(int, byte, common.Address, common.Address, []byte, uint64, *big.Int) {
			reopened.SetBalance(origin, new(big.Int), 0)
		},
	}
	cfg.EVMConfig.Tracer = tracer
	if _, gasLeft, err := Call(recipient, nil, cfg); !errors.Is(err, vm.ErrInsufficientBalance) {
		t.Fatalf("Call error = %v, want %v", err, vm.ErrInsufficientBalance)
	} else if gasLeft != 300_000 {
		t.Errorf("gas left = %d, want 300_000", gasLeft)
	}
	if err := reopened.Error(); err != nil {
		t.Fatalf("state error = %v, want nil after the rejected call", err)
	}
	cfg.EVMConfig.Tracer = nil
	if _, _, err := Execute([]byte{byte(vm.STOP)}, nil, cfg); err != nil {
		t.Fatalf("later Execute: %v", err)
	}
}

// TestAmsterdamRuntimeCallMissingRecipientCodeFailsDispatch pins that a Prague
// call whose recipient code blob cannot be read does not report success once
// dispatch proceeds, while leaving the shared StateDB error unlatched.
func TestAmsterdamRuntimeCallMissingRecipientCodeFailsDispatch(t *testing.T) {
	recipient := common.BytesToAddress([]byte("recipient"))
	origin := common.BytesToAddress([]byte("origin"))
	code := []byte{byte(vm.STOP)}
	disk := rawdb.NewMemoryDatabase()
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(disk))
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	statedb.SetCode(recipient, code)
	root, err := statedb.Commit(0, false)
	if err != nil {
		t.Fatalf("failed to commit state: %v", err)
	}
	if err := statedb.Database().TrieDB().Commit(root, false); err != nil {
		t.Fatalf("failed to flush trie: %v", err)
	}
	rawdb.DeleteCode(disk, crypto.Keccak256Hash(code))
	reopened, err := state.New(root, state.NewDatabase(disk))
	if err != nil {
		t.Fatalf("failed to reopen state: %v", err)
	}
	reopened.SetBalance(origin, big.NewInt(1), 0)
	cfg := &Config{
		ChainConfig: params.TestChainConfig,
		BlockNumber: big.NewInt(1),
		Origin:      origin,
		GasLimit:    300_000,
		Value:       big.NewInt(1),
		State:       reopened,
	}
	var failedEvents int
	cfg.EVMConfig.Tracer = &tracing.Hooks{
		OnGasChangeV2: func(_, _ tracing.Gas, reason tracing.GasChangeReason) {
			if reason == tracing.GasChangeCallFailedExecution {
				failedEvents++
			}
		},
	}
	if _, _, err := Call(recipient, nil, cfg); err == nil {
		t.Fatal("Call succeeded with a missing recipient code blob")
	}
	if failedEvents != 1 {
		t.Errorf("GasChangeCallFailedExecution events = %d, want 1", failedEvents)
	}
	if err := reopened.Error(); err != nil {
		t.Errorf("state error = %v, want nil after the failed code read", err)
	}
	if balance := reopened.GetBalance(origin); balance.Cmp(big.NewInt(1)) != 0 {
		t.Errorf("origin balance = %v, want 1 (the transfer must not run)", balance)
	}
}

func newStateWithMissingCode(t *testing.T, address common.Address, code []byte) *state.StateDB {
	t.Helper()
	disk := rawdb.NewMemoryDatabase()
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(disk))
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	statedb.SetCode(address, code)
	root, err := statedb.Commit(0, false)
	if err != nil {
		t.Fatalf("failed to commit state: %v", err)
	}
	if err := statedb.Database().TrieDB().Commit(root, false); err != nil {
		t.Fatalf("failed to flush trie: %v", err)
	}
	rawdb.DeleteCode(disk, crypto.Keccak256Hash(code))
	reopened, err := state.New(root, state.NewDatabase(disk))
	if err != nil {
		t.Fatalf("failed to reopen state: %v", err)
	}
	return reopened
}

// TestAmsterdamRuntimeFailedDispatchCodeRead pins that a code-read failure at
// dispatch fails the frame and receipt without reverting genuinely code-free
// success.
func TestAmsterdamRuntimeFailedDispatchCodeRead(t *testing.T) {
	type txEndCapture struct {
		receipt *types.Receipt
		err     error
	}
	newConfig := func(t *testing.T, config *params.ChainConfig, statedb *state.StateDB, origin common.Address, value int64, txEnd *txEndCapture) *Config {
		t.Helper()
		return &Config{
			ChainConfig: config,
			BlockNumber: big.NewInt(1),
			Origin:      origin,
			GasLimit:    300_000,
			Value:       big.NewInt(value),
			State:       statedb,
			EVMConfig: vm.Config{Tracer: &tracing.Hooks{
				OnTxEnd: func(receipt *types.Receipt, err error) {
					txEnd.receipt = receipt
					txEnd.err = err
				},
			}},
		}
	}
	t.Run("pre-Prague call", func(t *testing.T) {
		config := params.TestChainConfig.Clone()
		config.PragueBlock = nil
		recipient := common.BytesToAddress([]byte("recipient"))
		origin := common.BytesToAddress([]byte("origin"))
		statedb := newStateWithMissingCode(t, recipient, []byte{byte(vm.STOP)})
		statedb.SetBalance(origin, big.NewInt(1), 0)
		txEnd := new(txEndCapture)
		cfg := newConfig(t, config, statedb, origin, 1, txEnd)
		if _, _, err := Call(recipient, nil, cfg); err == nil {
			t.Fatal("Call succeeded with a missing recipient code blob")
		}
		if txEnd.receipt == nil || txEnd.receipt.Status != types.ReceiptStatusFailed {
			t.Fatalf("receipt = %+v, want failed receipt", txEnd.receipt)
		}
		if balance := statedb.GetBalance(origin); balance.Cmp(big.NewInt(1)) != 0 {
			t.Errorf("origin balance = %v, want 1 (the transfer must revert)", balance)
		}
	})
	t.Run("Prague call missing delegation target code", func(t *testing.T) {
		recipient := common.BytesToAddress([]byte("recipient"))
		target := common.BytesToAddress([]byte("target"))
		origin := common.BytesToAddress([]byte("origin"))
		statedb := newStateWithMissingCode(t, target, []byte{byte(vm.STOP)})
		statedb.SetCode(recipient, types.AddressToDelegation(target))
		statedb.SetBalance(origin, big.NewInt(1), 0)
		txEnd := new(txEndCapture)
		cfg := newConfig(t, params.TestChainConfig, statedb, origin, 1, txEnd)
		if _, _, err := Call(recipient, nil, cfg); err == nil {
			t.Fatal("Call succeeded with a missing delegation target code blob")
		}
		if txEnd.receipt == nil || txEnd.receipt.Status != types.ReceiptStatusFailed {
			t.Fatalf("receipt = %+v, want failed receipt", txEnd.receipt)
		}
		if balance := statedb.GetBalance(origin); balance.Cmp(big.NewInt(1)) != 0 {
			t.Errorf("origin balance = %v, want 1 (the transfer must revert)", balance)
		}
	})
	t.Run("Prague execute missing delegation target code", func(t *testing.T) {
		target := common.BytesToAddress([]byte("target"))
		origin := common.BytesToAddress([]byte("origin"))
		statedb := newStateWithMissingCode(t, target, []byte{byte(vm.STOP)})
		txEnd := new(txEndCapture)
		cfg := newConfig(t, params.TestChainConfig, statedb, origin, 0, txEnd)
		if _, _, err := Execute(types.AddressToDelegation(target), nil, cfg); err == nil {
			t.Fatal("Execute succeeded with a missing delegation target code blob")
		}
		if txEnd.receipt == nil || txEnd.receipt.Status != types.ReceiptStatusFailed {
			t.Fatalf("receipt = %+v, want failed receipt", txEnd.receipt)
		}
	})
	t.Run("pre-Amsterdam keeps legacy code read", func(t *testing.T) {
		config := params.TestChainConfig.Clone()
		config.AmsterdamBlock = nil
		config.PragueBlock = nil
		recipient := common.BytesToAddress([]byte("recipient"))
		origin := common.BytesToAddress([]byte("origin"))
		statedb := newStateWithMissingCode(t, recipient, []byte{byte(vm.STOP)})
		statedb.SetBalance(origin, big.NewInt(1), 0)
		txEnd := new(txEndCapture)
		cfg := newConfig(t, config, statedb, origin, 1, txEnd)
		if _, _, err := Call(recipient, nil, cfg); err != nil {
			t.Fatalf("Call: %v", err)
		}
		if txEnd.receipt == nil || txEnd.receipt.Status != 0 {
			t.Fatalf("receipt = %+v, want legacy zero status", txEnd.receipt)
		}
		if statedb.Error() == nil {
			t.Error("state error = nil, want the legacy latched code read error")
		}
	})
	t.Run("code-free account succeeds", func(t *testing.T) {
		recipient := common.BytesToAddress([]byte("recipient"))
		origin := common.BytesToAddress([]byte("origin"))
		txEnd := new(txEndCapture)
		statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		if err != nil {
			t.Fatalf("failed to create state: %v", err)
		}
		cfg := newConfig(t, params.TestChainConfig, statedb, origin, 0, txEnd)
		if _, _, err := Call(recipient, nil, cfg); err != nil {
			t.Fatalf("Call: %v", err)
		}
		if txEnd.receipt == nil || txEnd.receipt.Status != types.ReceiptStatusSuccessful {
			t.Fatalf("receipt = %+v, want successful receipt", txEnd.receipt)
		}
	})
}

// TestAmsterdamRuntimeRejectedCallReportsRecipientRefund pins that a rejected
// runtime transfer labels the restored recipient charge with the dedicated
// recipient-refund reason.
func TestAmsterdamRuntimeRejectedCallReportsRecipientRefund(t *testing.T) {
	const gasLimit = 300_000
	creation := uint64(params.AccountCreationSize * params.CostPerStateByte)
	recipient := common.BytesToAddress([]byte("empty"))
	origin := common.BytesToAddress([]byte("origin"))
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	statedb.SetBalance(origin, big.NewInt(1), 0)
	var refunds []struct{ prior, next tracing.Gas }
	cfg := &Config{
		ChainConfig: params.TestChainConfig,
		BlockNumber: big.NewInt(1),
		Origin:      origin,
		GasLimit:    gasLimit,
		Value:       big.NewInt(1),
		State:       statedb,
		EVMConfig: vm.Config{Tracer: &tracing.Hooks{
			OnEnter: func(int, byte, common.Address, common.Address, []byte, uint64, *big.Int) {
				statedb.SetBalance(origin, new(big.Int), 0)
			},
			OnGasChangeV2: func(prior, next tracing.Gas, reason tracing.GasChangeReason) {
				if reason == tracing.GasChangeTxRecipientRefund {
					refunds = append(refunds, struct{ prior, next tracing.Gas }{prior, next})
				}
			},
		}},
	}
	if _, gasLeft, err := Call(recipient, nil, cfg); !errors.Is(err, vm.ErrInsufficientBalance) {
		t.Fatalf("Call error = %v, want %v", err, vm.ErrInsufficientBalance)
	} else if gasLeft != gasLimit {
		t.Errorf("gas left = %d, want %d", gasLeft, gasLimit)
	}
	want := struct{ prior, next tracing.Gas }{
		prior: tracing.Gas{Regular: gasLimit - creation},
		next:  tracing.Gas{Regular: gasLimit},
	}
	if len(refunds) != 1 || refunds[0] != want {
		t.Errorf("recipient refund events = %v, want [%v]", refunds, want)
	}
}

// TestAmsterdamRuntimeCreateLateRejectionRestoresEntryGas pins that a late
// balance rejection in Create restores the entry gas split instead of
// crediting the spilled creation charge to the state reservoir.
func TestAmsterdamRuntimeCreateLateRejectionRestoresEntryGas(t *testing.T) {
	const gasLimit = 300_000
	creation := uint64(params.AccountCreationSize * params.CostPerStateByte)
	origin := common.BytesToAddress([]byte("origin"))
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	statedb.SetBalance(origin, big.NewInt(1), 0)
	var (
		refunds     []struct{ prior, next tracing.Gas }
		hookReceipt *types.Receipt
		hookErr     error
	)
	cfg := &Config{
		ChainConfig: params.TestChainConfig,
		BlockNumber: big.NewInt(1),
		Origin:      origin,
		GasLimit:    gasLimit,
		Value:       big.NewInt(1),
		State:       statedb,
		EVMConfig: vm.Config{Tracer: &tracing.Hooks{
			OnGasChangeV2: func(prior, next tracing.Gas, reason tracing.GasChangeReason) {
				switch reason {
				case tracing.GasChangeTxRuntimeGas:
					statedb.SetBalance(origin, new(big.Int), 0)
				case tracing.GasChangeTxRefundAccountCreation:
					refunds = append(refunds, struct{ prior, next tracing.Gas }{prior, next})
				}
			},
			OnTxEnd: func(receipt *types.Receipt, err error) {
				hookReceipt = receipt
				hookErr = err
			},
		}},
	}
	_, _, gasLeft, err := Create([]byte{byte(vm.STOP)}, cfg)
	if !errors.Is(err, vm.ErrInsufficientBalance) {
		t.Fatalf("Create error = %v, want %v", err, vm.ErrInsufficientBalance)
	}
	if gasLeft != gasLimit {
		t.Errorf("gas left = %d, want %d", gasLeft, gasLimit)
	}
	if hookReceipt == nil || hookReceipt.Status != types.ReceiptStatusFailed || hookReceipt.GasUsed != 0 {
		t.Errorf("receipt = %+v, want failed receipt with zero gas", hookReceipt)
	}
	if !errors.Is(hookErr, vm.ErrInsufficientBalance) {
		t.Errorf("OnTxEnd error = %v, want %v", hookErr, vm.ErrInsufficientBalance)
	}
	want := struct{ prior, next tracing.Gas }{
		prior: tracing.Gas{Regular: gasLimit - creation},
		next:  tracing.Gas{Regular: gasLimit},
	}
	if len(refunds) != 1 || refunds[0] != want {
		t.Errorf("creation refund events = %v, want [%v]", refunds, want)
	}
}

// TestAmsterdamRuntimeCallPrecompileSkipsCode pins that a call to an active
// precompile does not read the recipient code: a missing blob must not poison
// the state error, because the precompile runs instead of its code.
func TestAmsterdamRuntimeCallPrecompileSkipsCode(t *testing.T) {
	disk := rawdb.NewMemoryDatabase()
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(disk))
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	var (
		precompile = common.BytesToAddress([]byte{1})
		code       = []byte{byte(vm.STOP)}
	)
	statedb.SetCode(precompile, code)
	root, err := statedb.Commit(0, false)
	if err != nil {
		t.Fatalf("failed to commit state: %v", err)
	}
	if err := statedb.Database().TrieDB().Commit(root, false); err != nil {
		t.Fatalf("failed to flush trie: %v", err)
	}
	rawdb.DeleteCode(disk, crypto.Keccak256Hash(code))
	reopened, err := state.New(root, state.NewDatabase(disk))
	if err != nil {
		t.Fatalf("failed to reopen state: %v", err)
	}
	cfg := &Config{
		ChainConfig: params.TestChainConfig,
		BlockNumber: big.NewInt(1),
		GasLimit:    100_000,
		State:       reopened,
	}
	if _, _, err := Call(precompile, nil, cfg); err != nil {
		t.Fatalf("Call: %v", err)
	}
	if err := reopened.Error(); err != nil {
		t.Errorf("state error = %v, want nil (precompile code must not be read)", err)
	}
}

// TestAmsterdamRuntimeExecutePrecompileSkipsDelegationCharge pins that a
// precompile recipient is never priced as a delegation target, even when the
// caller is installing code on it. Execute installs code but uses a fixed
// non-precompile address, so no public helper reaches this combination today;
// the test drives callTopFrame directly so the guard is not dropped as dead
// code when the runtime helpers are reworked.
func TestAmsterdamRuntimeExecutePrecompileSkipsDelegationCharge(t *testing.T) {
	var (
		precompile = common.BytesToAddress([]byte{4}) // identity, 15 gas on empty input
		target     = common.BytesToAddress([]byte("target"))
	)
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	cfg := &Config{
		ChainConfig: params.TestChainConfig,
		BlockNumber: big.NewInt(1),
		Origin:      common.BytesToAddress([]byte("origin")),
		GasLimit:    100_000,
		State:       statedb,
	}
	setDefaults(cfg)
	vmenv := NewEnv(cfg)
	rules := cfg.ChainConfig.Rules(vmenv.Context.BlockNumber)
	if !rules.IsAmsterdam || !rules.IsPrague {
		t.Fatal("test config must activate Amsterdam and Prague")
	}
	_, gasLeft, err := callTopFrame(cfg, vmenv, rules, precompile, types.AddressToDelegation(target), nil, true)
	if err != nil {
		t.Fatalf("callTopFrame: %v", err)
	}
	if used := cfg.GasLimit - (gasLeft.RegularGas + gasLeft.StateGas); used != params.IdentityBaseGas {
		t.Errorf("gas used = %d, want %d (the precompile cost only)", used, params.IdentityBaseGas)
	}
	if statedb.AddressInAccessList(target) {
		t.Errorf("delegation target warmed through a precompile recipient")
	}
}

// TestAmsterdamRuntimeDelegationNeedsPrague pins that runtime.Call prices and
// warms a delegation target only when EVM.resolveCode would follow it.
func TestAmsterdamRuntimeDelegationNeedsPrague(t *testing.T) {
	config := params.TestChainConfig.Clone()
	config.PragueBlock = nil
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	var (
		recipient = common.BytesToAddress([]byte("recipient"))
		target    = common.BytesToAddress([]byte("target"))
	)
	statedb.SetCode(target, []byte{byte(vm.STOP)})
	statedb.SetCode(recipient, types.AddressToDelegation(target))
	cfg := &Config{
		ChainConfig: config,
		BlockNumber: big.NewInt(1),
		GasLimit:    1_000,
		State:       statedb,
	}
	var invalid *vm.ErrInvalidOpCode
	if _, _, err := Call(recipient, nil, cfg); !errors.As(err, &invalid) {
		t.Fatalf("Call error = %v, want the designator bytes to execute as code", err)
	}
	if statedb.AddressInAccessList(target) {
		t.Errorf("delegation target warmed with Prague disabled")
	}
	execState, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	execCfg := &Config{
		ChainConfig: config,
		BlockNumber: big.NewInt(1),
		GasLimit:    1_000,
		State:       execState,
	}
	invalid = nil
	if _, _, err := Execute(types.AddressToDelegation(target), nil, execCfg); !errors.As(err, &invalid) {
		t.Fatalf("Execute error = %v, want the designator bytes to execute as code", err)
	}
	if execState.AddressInAccessList(target) {
		t.Errorf("delegation target warmed for Execute with Prague disabled")
	}
}

// TestAmsterdamRuntimePinsPricedDelegationCode pins that OnEnter cannot change
// the delegation target between recipient pricing and EVM dispatch.
func TestAmsterdamRuntimePinsPricedDelegationCode(t *testing.T) {
	var (
		warmTarget = common.BytesToAddress([]byte("warm"))
		coldTarget = common.BytesToAddress([]byte("cold"))
		recipient  = common.BytesToAddress([]byte("recipient"))
		synthetic  = common.BytesToAddress([]byte("contract"))
	)
	newState := func(t *testing.T) *state.StateDB {
		t.Helper()
		statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		if err != nil {
			t.Fatalf("failed to create state: %v", err)
		}
		statedb.SetCode(warmTarget, []byte{byte(vm.STOP)})
		statedb.SetCode(coldTarget, []byte{byte(vm.INVALID)})
		return statedb
	}
	t.Run("call", func(t *testing.T) {
		statedb := newState(t)
		statedb.SetCode(recipient, types.AddressToDelegation(warmTarget))
		cfg := &Config{
			ChainConfig: params.TestChainConfig,
			BlockNumber: big.NewInt(1),
			Coinbase:    warmTarget,
			GasLimit:    10_000,
			State:       statedb,
		}
		cfg.EVMConfig.Tracer = &tracing.Hooks{
			OnEnter: func(_ int, _ byte, _, to common.Address, _ []byte, _ uint64, _ *big.Int) {
				if to == recipient {
					statedb.SetCode(recipient, types.AddressToDelegation(coldTarget))
				}
			},
		}
		if _, _, err := Call(recipient, nil, cfg); err != nil {
			t.Fatalf("Call: %v", err)
		}
	})
	t.Run("call in-place mutation", func(t *testing.T) {
		statedb := newState(t)
		statedb.SetCode(recipient, types.AddressToDelegation(warmTarget))
		cfg := &Config{
			ChainConfig: params.TestChainConfig,
			BlockNumber: big.NewInt(1),
			Coinbase:    warmTarget,
			GasLimit:    10_000,
			State:       statedb,
		}
		cfg.EVMConfig.Tracer = &tracing.Hooks{
			OnEnter: func(_ int, _ byte, _, to common.Address, _ []byte, _ uint64, _ *big.Int) {
				if to == recipient {
					code, err := statedb.PeekCode(recipient)
					if err == nil {
						copy(code[len(types.DelegationPrefix):], coldTarget.Bytes())
					}
				}
			},
		}
		if _, _, err := Call(recipient, nil, cfg); err != nil {
			t.Fatalf("Call: %v", err)
		}
	})
	t.Run("execute", func(t *testing.T) {
		statedb := newState(t)
		cfg := &Config{
			ChainConfig: params.TestChainConfig,
			BlockNumber: big.NewInt(1),
			Coinbase:    warmTarget,
			GasLimit:    10_000,
			State:       statedb,
		}
		cfg.EVMConfig.Tracer = &tracing.Hooks{
			OnEnter: func(_ int, _ byte, _, to common.Address, _ []byte, _ uint64, _ *big.Int) {
				if to == synthetic {
					statedb.SetCode(synthetic, types.AddressToDelegation(coldTarget))
				}
			},
		}
		if _, _, err := Execute(types.AddressToDelegation(warmTarget), nil, cfg); err != nil {
			t.Fatalf("Execute: %v", err)
		}
	})
	t.Run("execute in-place mutation", func(t *testing.T) {
		statedb := newState(t)
		code := types.AddressToDelegation(warmTarget)
		cfg := &Config{
			ChainConfig: params.TestChainConfig,
			BlockNumber: big.NewInt(1),
			Coinbase:    warmTarget,
			GasLimit:    10_000,
			State:       statedb,
		}
		cfg.EVMConfig.Tracer = &tracing.Hooks{
			OnEnter: func(_ int, _ byte, _, to common.Address, _ []byte, _ uint64, _ *big.Int) {
				if to == synthetic {
					copy(code[len(types.DelegationPrefix):], coldTarget.Bytes())
				}
			},
		}
		if _, _, err := Execute(code, nil, cfg); err != nil {
			t.Fatalf("Execute: %v", err)
		}
	})
}

// TestAmsterdamRuntimePinnedCodeScopesStateReads pins that pinning the priced
// top-frame selection does not replace the recipient code visible to opcodes:
// the frame runs the priced target while EXTCODECOPY reads the post-OnEnter
// state code.
func TestAmsterdamRuntimePinnedCodeScopesStateReads(t *testing.T) {
	var (
		warmTarget  = common.BytesToAddress([]byte("warm"))
		coldTarget  = common.BytesToAddress([]byte("cold"))
		recipient   = common.BytesToAddress([]byte("recipient"))
		synthetic   = common.BytesToAddress([]byte("contract"))
		replacement = types.AddressToDelegation(coldTarget)
	)
	inspect := func(addr common.Address) []byte {
		return []byte{
			byte(vm.PUSH1), 0x20,
			byte(vm.PUSH1), 0x00,
			byte(vm.PUSH1), 0x00,
			byte(vm.PUSH20), addr[0], addr[1], addr[2], addr[3], addr[4], addr[5], addr[6], addr[7], addr[8], addr[9],
			addr[10], addr[11], addr[12], addr[13], addr[14], addr[15], addr[16], addr[17], addr[18], addr[19],
			byte(vm.EXTCODECOPY),
			byte(vm.PUSH1), 0x20,
			byte(vm.PUSH1), 0x00,
			byte(vm.RETURN),
		}
	}
	newState := func(t *testing.T) *state.StateDB {
		t.Helper()
		statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		if err != nil {
			t.Fatalf("failed to create state: %v", err)
		}
		statedb.SetCode(warmTarget, inspect(recipient))
		statedb.SetCode(recipient, types.AddressToDelegation(warmTarget))
		return statedb
	}
	check := func(t *testing.T, ret []byte) {
		t.Helper()
		if len(ret) < len(replacement) || !bytes.Equal(ret[:len(replacement)], replacement) {
			t.Fatalf("EXTCODECOPY = %x, want prefix %x", ret, replacement)
		}
	}
	t.Run("call", func(t *testing.T) {
		statedb := newState(t)
		cfg := &Config{
			ChainConfig: params.TestChainConfig,
			BlockNumber: big.NewInt(1),
			Coinbase:    warmTarget,
			GasLimit:    100_000,
			State:       statedb,
		}
		cfg.EVMConfig.Tracer = &tracing.Hooks{
			OnEnter: func(_ int, _ byte, _, to common.Address, _ []byte, _ uint64, _ *big.Int) {
				if to == recipient {
					statedb.SetCode(recipient, replacement)
				}
			},
		}
		ret, _, err := Call(recipient, nil, cfg)
		if err != nil {
			t.Fatalf("Call: %v", err)
		}
		check(t, ret)
	})
	t.Run("execute", func(t *testing.T) {
		statedb := newState(t)
		statedb.SetCode(warmTarget, inspect(synthetic))
		cfg := &Config{
			ChainConfig: params.TestChainConfig,
			BlockNumber: big.NewInt(1),
			Coinbase:    warmTarget,
			GasLimit:    100_000,
			State:       statedb,
		}
		cfg.EVMConfig.Tracer = &tracing.Hooks{
			OnEnter: func(_ int, _ byte, _, to common.Address, _ []byte, _ uint64, _ *big.Int) {
				if to == synthetic {
					statedb.SetCode(synthetic, replacement)
				}
			},
		}
		ret, _, err := Execute(types.AddressToDelegation(warmTarget), nil, cfg)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		check(t, ret)
	})
}

// TestAmsterdamRuntimeCallResetsAccessList pins that a reused StateDB starts
// each runtime invocation with fresh access-list warmth, even when EIP-1559 is
// not scheduled: the delegation target warmed by a first call must not make a
// second call's recipient charge cheaper than on fresh state.
func TestAmsterdamRuntimeCallResetsAccessList(t *testing.T) {
	config := params.TestChainConfig.Clone()
	config.EIP1559Block = nil

	var (
		recipient = common.BytesToAddress([]byte("recipient"))
		target    = common.BytesToAddress([]byte("target"))
	)
	newConfig := func(t *testing.T) *Config {
		t.Helper()
		statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		if err != nil {
			t.Fatalf("failed to create state: %v", err)
		}
		statedb.SetCode(target, []byte{byte(vm.STOP)})
		statedb.SetCode(recipient, types.AddressToDelegation(target))
		return &Config{
			ChainConfig: config,
			BlockNumber: big.NewInt(1),
			GasLimit:    300_000,
			State:       statedb,
		}
	}
	cfg := newConfig(t)
	if _, _, err := Call(recipient, nil, cfg); err != nil {
		t.Fatalf("first Call: %v", err)
	}
	if !cfg.State.AddressInAccessList(target) {
		t.Fatal("first Call did not warm the delegation target")
	}
	// The first call paid the cold target access and warmed it. The second call
	// must price the target as cold again, exactly like fresh state.
	cfg.GasLimit = 1_000
	if _, _, err := Call(recipient, nil, cfg); !errors.Is(err, vm.ErrOutOfGas) {
		t.Fatalf("second Call error = %v, want %v", err, vm.ErrOutOfGas)
	}
	fresh := newConfig(t)
	fresh.GasLimit = 1_000
	if _, _, err := Call(recipient, nil, fresh); !errors.Is(err, vm.ErrOutOfGas) {
		t.Fatalf("fresh Call error = %v, want %v", err, vm.ErrOutOfGas)
	}
}

// TestAmsterdamRuntimeCallReportsCreationRefund pins that a failed top-level
// call reports the account-creation refund: the pairing precompile rejects the
// input, the frame halts, and the refund refills the reservoir that the failed
// account creation was charged from.
func TestAmsterdamRuntimeCallReportsCreationRefund(t *testing.T) {
	const creation = params.AccountCreationSize * params.CostPerStateByte
	var (
		pairing = common.BytesToAddress([]byte{8})
		origin  = common.BytesToAddress([]byte("origin"))
	)
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	statedb.SetBalance(origin, big.NewInt(1), 0)
	var refunds []struct{ old, next tracing.Gas }
	cfg := &Config{
		ChainConfig: params.TestChainConfig,
		BlockNumber: big.NewInt(1),
		Origin:      origin,
		GasLimit:    params.MaxTxGas + creation,
		Value:       big.NewInt(1),
		State:       statedb,
		EVMConfig: vm.Config{Tracer: &tracing.Hooks{
			OnGasChangeV2: func(prior, next tracing.Gas, reason tracing.GasChangeReason) {
				if reason == tracing.GasChangeTxRefundAccountCreation {
					refunds = append(refunds, struct{ old, next tracing.Gas }{prior, next})
				}
			},
		}},
	}
	_, gasLeft, err := Call(pairing, []byte{0x00}, cfg)
	if err == nil || err.Error() != "bad elliptic curve pairing size" {
		t.Fatalf("Call error = %v, want the pairing precompile rejection", err)
	}
	if gasLeft != creation {
		t.Errorf("gas left = %d, want %d (the halt returns the state reservoir)", gasLeft, creation)
	}
	if len(refunds) != 1 {
		t.Fatalf("account-creation refund events = %d, want 1", len(refunds))
	}
	want := struct{ old, next tracing.Gas }{
		old:  tracing.Gas{},
		next: tracing.Gas{State: creation},
	}
	if refunds[0] != want {
		t.Errorf("refund event = %+v, want %+v", refunds[0], want)
	}
}

// TestAmsterdamRuntimeCreateReportsCreationRefund pins that a failed runtime
// creation reports the account-creation state-gas refund to gas hooks, while a
// successful fresh creation keeps the charge.
func TestAmsterdamRuntimeCreateReportsCreationRefund(t *testing.T) {
	const creation = params.AccountCreationSize * params.CostPerStateByte
	type gasDelta struct{ prior, next tracing.Gas }
	newConfig := func(t *testing.T, gasLimit uint64) (*Config, *[]gasDelta) {
		t.Helper()
		statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		if err != nil {
			t.Fatalf("failed to create state: %v", err)
		}
		refunds := new([]gasDelta)
		cfg := &Config{
			ChainConfig: params.TestChainConfig,
			BlockNumber: big.NewInt(1),
			GasLimit:    gasLimit,
			State:       statedb,
			EVMConfig: vm.Config{Tracer: &tracing.Hooks{
				OnGasChangeV2: func(prior, next tracing.Gas, reason tracing.GasChangeReason) {
					if reason == tracing.GasChangeTxRefundAccountCreation {
						*refunds = append(*refunds, gasDelta{prior, next})
					}
				},
			}},
		}
		return cfg, refunds
	}
	t.Run("failed creation", func(t *testing.T) {
		const gasLimit = params.MaxTxGas + 1_000_000
		cfg, refunds := newConfig(t, gasLimit)
		_, _, gasLeft, err := Create([]byte{byte(vm.INVALID)}, cfg)
		var invalid *vm.ErrInvalidOpCode
		if !errors.As(err, &invalid) {
			t.Fatalf("Create error = %v, want an invalid-opcode halt", err)
		}
		if gasLeft != 1_000_000 {
			t.Errorf("gas left = %d, want 1_000_000", gasLeft)
		}
		want := []gasDelta{{
			prior: tracing.Gas{State: 1_000_000 - creation},
			next:  tracing.Gas{State: 1_000_000},
		}}
		if !slices.Equal(*refunds, want) {
			t.Errorf("creation refund events = %v, want %v", *refunds, want)
		}
	})
	t.Run("successful creation", func(t *testing.T) {
		const gasLimit = 300_000
		cfg, refunds := newConfig(t, gasLimit)
		if _, _, _, err := Create([]byte{byte(vm.STOP)}, cfg); err != nil {
			t.Fatalf("Create: %v", err)
		}
		if len(*refunds) != 0 {
			t.Errorf("creation refund events = %v, want none", *refunds)
		}
	})
}

// TestAmsterdamRuntimeExecuteChargesRecipient pins that runtime.Execute applies
// the EIP-2780 account-creation state gas to its synthetic recipient: an
// empty-code recipient is charged, a nonempty-code recipient is exempt, and an
// unaffordable charge halts before dispatch with a balanced top-level frame.
func TestAmsterdamRuntimeExecuteChargesRecipient(t *testing.T) {
	const creation = params.AccountCreationSize * params.CostPerStateByte
	recipient := common.BytesToAddress([]byte("contract"))
	newConfig := func(t *testing.T, gas uint64, tracer *tracing.Hooks) (*Config, *uint64) {
		t.Helper()
		statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		if err != nil {
			t.Fatalf("failed to create state: %v", err)
		}
		cfg := &Config{
			ChainConfig: params.TestChainConfig,
			BlockNumber: big.NewInt(1),
			Origin:      common.BytesToAddress([]byte("origin")),
			GasLimit:    gas,
			Value:       big.NewInt(1),
			State:       statedb,
		}
		statedb.SetBalance(cfg.Origin, big.NewInt(1), 0)
		gasUsed := new(uint64)
		if tracer == nil {
			tracer = &tracing.Hooks{}
		}
		tracer.OnTxEnd = func(receipt *types.Receipt, err error) {
			if receipt != nil {
				*gasUsed = receipt.GasUsed
			}
		}
		cfg.EVMConfig.Tracer = tracer
		return cfg, gasUsed
	}
	t.Run("unaffordable", func(t *testing.T) {
		var (
			enters, exits int
			hookErr       error
		)
		tracer := &tracing.Hooks{
			OnEnter: func(int, byte, common.Address, common.Address, []byte, uint64, *big.Int) { enters++ },
			OnExit:  func(int, []byte, uint64, error, bool) { exits++ },
		}
		cfg, gasUsed := newConfig(t, 100_000, tracer)
		cfg.EVMConfig.Tracer.OnTxEnd = func(receipt *types.Receipt, err error) {
			*gasUsed = receipt.GasUsed
			hookErr = err
		}
		if _, _, err := Execute(nil, nil, cfg); !errors.Is(err, vm.ErrOutOfGas) {
			t.Fatalf("Execute error = %v, want %v", err, vm.ErrOutOfGas)
		}
		if enters != 1 || exits != 1 {
			t.Errorf("trace frames: %d enter, %d exit; want one balanced top-level frame", enters, exits)
		}
		if *gasUsed != 100_000 {
			t.Errorf("receipt gas = %d, want 100_000", *gasUsed)
		}
		if hookErr != nil {
			t.Errorf("OnTxEnd error = %v, want nil for a settled frame halt", hookErr)
		}
		if cfg.State.Exist(recipient) {
			t.Errorf("recipient account exists after the halted transfer")
		}
	})
	t.Run("unfunded with unaffordable charge", func(t *testing.T) {
		var enters, exits int
		tracer := &tracing.Hooks{
			OnEnter: func(int, byte, common.Address, common.Address, []byte, uint64, *big.Int) { enters++ },
			OnExit:  func(int, []byte, uint64, error, bool) { exits++ },
		}
		cfg, gasUsed := newConfig(t, 100_000, tracer)
		cfg.State.SetBalance(cfg.Origin, new(big.Int), 0)
		if _, _, err := Execute(nil, nil, cfg); !errors.Is(err, vm.ErrInsufficientBalance) {
			t.Fatalf("Execute error = %v, want %v", err, vm.ErrInsufficientBalance)
		}
		if enters != 1 || exits != 1 {
			t.Errorf("trace frames: %d enter, %d exit; want one balanced top-level frame", enters, exits)
		}
		if *gasUsed != 0 {
			t.Errorf("receipt gas = %d, want 0", *gasUsed)
		}
		if cfg.State.Exist(recipient) {
			t.Errorf("recipient account exists after the rejected transfer")
		}
	})
	t.Run("OnEnter balance rejection preserves gas", func(t *testing.T) {
		var (
			enters, exits int
			hookReceipt   *types.Receipt
			hookErr       error
		)
		tracer := &tracing.Hooks{}
		cfg, _ := newConfig(t, 300_000, tracer)
		cfg.EVMConfig.Tracer.OnEnter = func(int, byte, common.Address, common.Address, []byte, uint64, *big.Int) {
			enters++
			cfg.State.SetBalance(cfg.Origin, new(big.Int), 0)
		}
		cfg.EVMConfig.Tracer.OnExit = func(int, []byte, uint64, error, bool) { exits++ }
		cfg.EVMConfig.Tracer.OnTxEnd = func(receipt *types.Receipt, err error) {
			hookReceipt = receipt
			hookErr = err
		}
		if _, _, err := Execute([]byte{byte(vm.STOP)}, nil, cfg); !errors.Is(err, vm.ErrInsufficientBalance) {
			t.Fatalf("Execute error = %v, want %v", err, vm.ErrInsufficientBalance)
		}
		if enters != 1 || exits != 1 {
			t.Errorf("trace frames: %d enter, %d exit; want one balanced top-level frame", enters, exits)
		}
		if hookReceipt == nil {
			t.Fatal("OnTxEnd received no receipt")
		}
		if hookReceipt.Status != types.ReceiptStatusFailed {
			t.Errorf("receipt status = %d, want %d", hookReceipt.Status, types.ReceiptStatusFailed)
		}
		if hookReceipt.GasUsed != 0 {
			t.Errorf("receipt gas = %d, want 0", hookReceipt.GasUsed)
		}
		if !errors.Is(hookErr, vm.ErrInsufficientBalance) {
			t.Errorf("OnTxEnd error = %v, want %v", hookErr, vm.ErrInsufficientBalance)
		}
		if cfg.State.Exist(recipient) {
			t.Errorf("recipient account remained installed after the rejected transfer")
		}
	})
	t.Run("existing account is preserved", func(t *testing.T) {
		cfg, gasUsed := newConfig(t, 100_000, nil)
		cfg.State.SetBalance(recipient, big.NewInt(7), 0)
		if _, _, err := Execute(nil, nil, cfg); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if *gasUsed != 0 {
			t.Errorf("receipt gas = %d, want 0 (an existing recipient pays no creation charge)", *gasUsed)
		}
		if balance := cfg.State.GetBalance(recipient); balance.Cmp(big.NewInt(8)) != 0 {
			t.Errorf("recipient balance = %v, want 8 (7 preserved, 1 transferred)", balance)
		}
	})
	t.Run("charged", func(t *testing.T) {
		cfg, gasUsed := newConfig(t, 300_000, nil)
		if _, _, err := Execute(nil, nil, cfg); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if *gasUsed != creation {
			t.Errorf("receipt gas = %d, want %d", *gasUsed, creation)
		}
		if balance := cfg.State.GetBalance(recipient); balance.Cmp(big.NewInt(1)) != 0 {
			t.Errorf("recipient balance = %v, want 1", balance)
		}
	})
	t.Run("nonempty code is exempt", func(t *testing.T) {
		cfg, gasUsed := newConfig(t, 100_000, nil)
		if _, _, err := Execute([]byte{byte(vm.STOP)}, nil, cfg); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if *gasUsed != 0 {
			t.Errorf("receipt gas = %d, want 0", *gasUsed)
		}
	})
	t.Run("delegation designator pays the target access", func(t *testing.T) {
		cfg, gasUsed := newConfig(t, 300_000, nil)
		target := common.BytesToAddress([]byte("target"))
		cfg.State.SetCode(target, []byte{byte(vm.STOP)})
		if _, _, err := Execute(types.AddressToDelegation(target), nil, cfg); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if *gasUsed != params.ColdAccountAccessAmsterdam {
			t.Errorf("receipt gas = %d, want %d", *gasUsed, params.ColdAccountAccessAmsterdam)
		}
		if !cfg.State.AddressInAccessList(target) {
			t.Errorf("delegation target was not warmed")
		}
	})
	t.Run("replacement code is priced after install", func(t *testing.T) {
		cfg, gasUsed := newConfig(t, 300_000, nil)
		cfg.State.SetCode(recipient, []byte{byte(vm.STOP)})
		if _, _, err := Execute(nil, nil, cfg); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		// The old code is cleared before dispatch, so the recipient is empty
		// at frame entry and the creation charge applies.
		if *gasUsed != creation {
			t.Errorf("receipt gas = %d, want %d", *gasUsed, creation)
		}
		if code := cfg.State.GetCode(recipient); len(code) != 0 {
			t.Errorf("recipient code = %x, want it cleared", code)
		}
		if balance := cfg.State.GetBalance(recipient); balance.Cmp(big.NewInt(1)) != 0 {
			t.Errorf("recipient balance = %v, want 1", balance)
		}
	})
	t.Run("unaffordable replacement keeps the old code", func(t *testing.T) {
		cfg, _ := newConfig(t, 100_000, nil)
		old := []byte{byte(vm.STOP)}
		cfg.State.SetCode(recipient, old)
		if _, _, err := Execute(nil, nil, cfg); !errors.Is(err, vm.ErrOutOfGas) {
			t.Fatalf("Execute error = %v, want %v", err, vm.ErrOutOfGas)
		}
		if code := cfg.State.GetCode(recipient); !bytes.Equal(code, old) {
			t.Errorf("recipient code = %x, want the supplied code %x preserved", code, old)
		}
	})
}

// TestAmsterdamRuntimeExecuteRollbackKeepsCode pins that reverting a snapshot
// around Execute restores a recipient whose committed code was not cached
// before the replacement was installed.
func TestAmsterdamRuntimeExecuteRollbackKeepsCode(t *testing.T) {
	recipient := common.BytesToAddress([]byte("contract"))
	old := []byte{byte(vm.PUSH1), 0x00, byte(vm.STOP)}
	db := state.NewDatabaseForTesting()
	statedb, err := state.New(types.EmptyRootHash, db)
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	statedb.SetCode(recipient, old)
	root, err := statedb.Commit(1, false)
	if err != nil {
		t.Fatalf("failed to commit state: %v", err)
	}
	statedb, err = state.New(root, db)
	if err != nil {
		t.Fatalf("failed to reopen state: %v", err)
	}
	cfg := &Config{
		ChainConfig: params.TestChainConfig,
		BlockNumber: big.NewInt(1),
		GasLimit:    100_000,
		State:       statedb,
	}
	replacement := []byte{byte(vm.STOP)}
	snapshot := statedb.Snapshot()
	if _, _, err := Execute(replacement, nil, cfg); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if code := statedb.GetCode(recipient); !bytes.Equal(code, replacement) {
		t.Errorf("recipient code after Execute = %x, want %x", code, replacement)
	}
	statedb.RevertToSnapshot(snapshot)
	if code := statedb.GetCode(recipient); !bytes.Equal(code, old) {
		t.Errorf("recipient code after revert = %x, want %x", code, old)
	}
}

type recordingJumpDestCache struct {
	stored map[common.Hash]bool
}

func (c *recordingJumpDestCache) Load(common.Hash) (vm.BitVec, bool) { return nil, false }

func (c *recordingJumpDestCache) Store(hash common.Hash, _ vm.BitVec) {
	c.stored[hash] = true
}

// TestAmsterdamRuntimePinnedCodeHashMatchesBytes pins that the jumpdest cache
// for the top frame is keyed by the hash of the pinned code bytes, even when
// OnEnter replaces the recipient code through SetCode.
func TestAmsterdamRuntimePinnedCodeHashMatchesBytes(t *testing.T) {
	recipient := common.BytesToAddress([]byte("contract"))
	oldCode := []byte{
		byte(vm.PUSH1), 0x03,
		byte(vm.JUMP),
		byte(vm.JUMPDEST),
		byte(vm.STOP),
	}
	replacement := []byte{byte(vm.STOP)}
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	cfg := &Config{
		ChainConfig: params.TestChainConfig,
		BlockNumber: big.NewInt(1),
		GasLimit:    100_000,
		State:       statedb,
	}
	cfg.EVMConfig.Tracer = &tracing.Hooks{
		OnEnter: func(_ int, _ byte, _, to common.Address, _ []byte, _ uint64, _ *big.Int) {
			if to == recipient {
				statedb.SetCode(recipient, replacement)
			}
		},
	}
	setDefaults(cfg)
	vmenv := NewEnv(cfg)
	cache := &recordingJumpDestCache{stored: make(map[common.Hash]bool)}
	vmenv.SetJumpDestCache(cache)
	rules := cfg.ChainConfig.Rules(vmenv.Context.BlockNumber)
	if _, _, err := callTopFrame(cfg, vmenv, rules, recipient, oldCode, nil, true); err != nil {
		t.Fatalf("callTopFrame: %v", err)
	}
	want := crypto.Keccak256Hash(oldCode)
	if !cache.stored[want] {
		t.Errorf("jumpdest cache stored = %v, want key %x for the pinned code", cache.stored, want)
	}
	if cache.stored[crypto.Keccak256Hash(replacement)] {
		t.Errorf("jumpdest cache stored analysis under the replacement code hash")
	}
}

// TestAmsterdamRuntimeExecuteMissingOldCodeRuns pins that Execute installs and
// runs caller-supplied replacement code even when the replaced account's old
// code blob cannot be loaded, and that a snapshot revert restores its committed
// code hash.
func TestAmsterdamRuntimeExecuteMissingOldCodeRuns(t *testing.T) {
	recipient := common.BytesToAddress([]byte("contract"))
	old := []byte{byte(vm.STOP)}
	disk := rawdb.NewMemoryDatabase()
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(disk))
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	statedb.SetCode(recipient, old)
	root, err := statedb.Commit(1, false)
	if err != nil {
		t.Fatalf("failed to commit state: %v", err)
	}
	if err := statedb.Database().TrieDB().Commit(root, false); err != nil {
		t.Fatalf("failed to flush trie: %v", err)
	}
	rawdb.DeleteCode(disk, crypto.Keccak256Hash(old))
	statedb, err = state.New(root, state.NewDatabase(disk))
	if err != nil {
		t.Fatalf("failed to reopen state: %v", err)
	}
	cfg := &Config{
		ChainConfig: params.TestChainConfig,
		BlockNumber: big.NewInt(1),
		GasLimit:    300_000,
		State:       statedb,
	}
	var (
		enters      int
		hookReceipt *types.Receipt
		hookErr     error
	)
	cfg.EVMConfig.Tracer = &tracing.Hooks{
		OnEnter: func(int, byte, common.Address, common.Address, []byte, uint64, *big.Int) { enters++ },
		OnTxEnd: func(receipt *types.Receipt, err error) {
			hookReceipt = receipt
			hookErr = err
		},
	}
	snapshot := statedb.Snapshot()
	replacement := []byte{
		byte(vm.PUSH1), 0x2a,
		byte(vm.PUSH1), 0x00,
		byte(vm.MSTORE),
		byte(vm.PUSH1), 0x20,
		byte(vm.PUSH1), 0x00,
		byte(vm.RETURN),
	}
	ret, _, err := Execute(replacement, nil, cfg)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	wantRet := make([]byte, 32)
	wantRet[31] = 0x2a
	if !bytes.Equal(ret, wantRet) {
		t.Errorf("Execute return = %x, want %x", ret, wantRet)
	}
	if enters != 1 {
		t.Errorf("trace frames entered = %d, want 1", enters)
	}
	if hookReceipt == nil {
		t.Fatal("OnTxEnd received no receipt")
	}
	if hookErr != nil {
		t.Errorf("OnTxEnd error = %v, want nil", hookErr)
	}
	if hookReceipt.Status != types.ReceiptStatusSuccessful {
		t.Errorf("receipt status = %d, want %d", hookReceipt.Status, types.ReceiptStatusSuccessful)
	}
	if code := statedb.GetCode(recipient); !bytes.Equal(code, replacement) {
		t.Errorf("recipient code = %x, want %x", code, replacement)
	}
	if statedb.Error() != nil {
		t.Errorf("state error = %v, want nil", statedb.Error())
	}
	statedb.RevertToSnapshot(snapshot)
	if hash := statedb.GetCodeHash(recipient); hash != crypto.Keccak256Hash(old) {
		t.Errorf("recipient code hash after revert = %x, want %x", hash, crypto.Keccak256Hash(old))
	}
}

// TestRuntimeExecuteLegacySetup pins the pre-Amsterdam Execute setup: the
// synthetic account is replaced, so a reused StateDB does not carry storage
// between executions, and a balance rejection still leaves the supplied code
// installed, as the merge-base helper did.
func TestRuntimeExecuteLegacySetup(t *testing.T) {
	recipient := common.BytesToAddress([]byte("contract"))
	newConfig := func(t *testing.T) *Config {
		t.Helper()
		statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		if err != nil {
			t.Fatalf("failed to create state: %v", err)
		}
		return &Config{
			BlockNumber: big.NewInt(1),
			GasLimit:    300_000,
			State:       statedb,
		}
	}
	t.Run("storage does not leak between executions", func(t *testing.T) {
		cfg := newConfig(t)
		store := []byte{
			byte(vm.PUSH1), 0x01, byte(vm.PUSH1), 0x00, byte(vm.SSTORE),
			byte(vm.STOP),
		}
		if _, _, err := Execute(store, nil, cfg); err != nil {
			t.Fatalf("Execute(store): %v", err)
		}
		load := []byte{
			byte(vm.PUSH1), 0x00, byte(vm.SLOAD),
			byte(vm.PUSH1), 0x00, byte(vm.MSTORE),
			byte(vm.PUSH1), 0x20, byte(vm.PUSH1), 0x00, byte(vm.RETURN),
		}
		ret, _, err := Execute(load, nil, cfg)
		if err != nil {
			t.Fatalf("Execute(load): %v", err)
		}
		if slot := new(big.Int).SetBytes(ret); slot.Sign() != 0 {
			t.Errorf("slot 0 = %v, want 0 after the account replacement", slot)
		}
	})
	t.Run("rejected transfer keeps the installed code", func(t *testing.T) {
		cfg := newConfig(t)
		cfg.Value = big.NewInt(1)
		code := []byte{byte(vm.STOP)}
		if _, _, err := Execute(code, nil, cfg); !errors.Is(err, vm.ErrInsufficientBalance) {
			t.Fatalf("Execute error = %v, want %v", err, vm.ErrInsufficientBalance)
		}
		if have := cfg.State.GetCode(recipient); !bytes.Equal(have, code) {
			t.Errorf("recipient code = %x, want %x", have, code)
		}
	})
}

// TestAmsterdamRuntimeExecuteReuseKeepsStorage pins that reusing one StateDB
// across Amsterdam Execute calls keeps the synthetic account's storage: only
// its code is replaced.
func TestAmsterdamRuntimeExecuteReuseKeepsStorage(t *testing.T) {
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}
	cfg := &Config{
		ChainConfig: params.TestChainConfig,
		BlockNumber: big.NewInt(1),
		GasLimit:    300_000,
		State:       statedb,
	}
	increment := []byte{
		byte(vm.PUSH1), 0x00, byte(vm.SLOAD),
		byte(vm.PUSH1), 0x01, byte(vm.ADD),
		byte(vm.DUP1),
		byte(vm.PUSH1), 0x00, byte(vm.SSTORE),
		byte(vm.PUSH1), 0x00, byte(vm.MSTORE),
		byte(vm.PUSH1), 0x20, byte(vm.PUSH1), 0x00, byte(vm.RETURN),
	}
	for i, want := range []int64{1, 2} {
		ret, _, err := Execute(increment, nil, cfg)
		if err != nil {
			t.Fatalf("Execute #%d: %v", i+1, err)
		}
		if got := new(big.Int).SetBytes(ret); got.Cmp(big.NewInt(want)) != 0 {
			t.Errorf("Execute #%d return = %v, want %d", i+1, got, want)
		}
	}
}

// TestRuntimeHaltTracerValueSnapshot pins that the synthetic halt hands the
// tracer a detached frame-entry value: reusing cfg.Value for the next call must
// not rewrite the value already reported for the halt.
func TestRuntimeHaltTracerValueSnapshot(t *testing.T) {
	tests := []struct {
		name   string
		funded bool
	}{
		{"charge halt", true},
		{"balance rejection", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
			if err != nil {
				t.Fatalf("failed to create state: %v", err)
			}
			cfg := &Config{
				ChainConfig: params.TestChainConfig,
				BlockNumber: big.NewInt(1),
				GasLimit:    100_000,
				Value:       big.NewInt(1),
				State:       statedb,
			}
			if tt.funded {
				statedb.SetBalance(cfg.Origin, big.NewInt(1), 0)
			}
			var traced *big.Int
			cfg.EVMConfig.Tracer = &tracing.Hooks{
				OnEnter: func(_ int, _ byte, _, _ common.Address, _ []byte, _ uint64, value *big.Int) {
					traced = value
				},
			}
			if _, _, err := Execute(nil, nil, cfg); err == nil {
				t.Fatal("Execute: want a halt")
			}
			if traced == nil {
				t.Fatal("OnEnter received no call value")
			}
			cfg.Value.SetInt64(2)
			if traced.Cmp(big.NewInt(1)) != 0 {
				t.Errorf("traced value = %v, want 1 (detached from cfg.Value)", traced)
			}
		})
	}
}

func TestDefaults(t *testing.T) {
	cfg := new(Config)
	setDefaults(cfg)

	if cfg.Difficulty == nil {
		t.Error("expected difficulty to be non nil")
	}

	if cfg.GasLimit == 0 {
		t.Error("didn't expect gaslimit to be zero")
	}
	if cfg.GasPrice == nil {
		t.Error("expected time to be non nil")
	}
	if cfg.Value == nil {
		t.Error("expected time to be non nil")
	}
	if cfg.GetHashFn == nil {
		t.Error("expected time to be non nil")
	}
	if cfg.BlockNumber == nil {
		t.Error("expected block number to be non nil")
	}
}

func TestEVM(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("crashed with: %v", r)
		}
	}()

	Execute([]byte{
		byte(vm.DIFFICULTY),
		byte(vm.TIMESTAMP),
		byte(vm.GASLIMIT),
		byte(vm.PUSH1),
		byte(vm.ORIGIN),
		byte(vm.BLOCKHASH),
		byte(vm.COINBASE),
	}, nil, nil)
}

func TestExecute(t *testing.T) {
	ret, _, err := Execute([]byte{
		byte(vm.PUSH1), 10,
		byte(vm.PUSH1), 0,
		byte(vm.MSTORE),
		byte(vm.PUSH1), 32,
		byte(vm.PUSH1), 0,
		byte(vm.RETURN),
	}, nil, nil)
	if err != nil {
		t.Fatal("didn't expect error", err)
	}

	num := new(big.Int).SetBytes(ret)
	if num.Cmp(big.NewInt(10)) != 0 {
		t.Error("Expected 10, got", num)
	}
}

func TestCall(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	state, _ := state.New(types.EmptyRootHash, state.NewDatabase(db))
	address := common.HexToAddress("0x0a")
	state.SetCode(address, []byte{
		byte(vm.PUSH1), 10,
		byte(vm.PUSH1), 0,
		byte(vm.MSTORE),
		byte(vm.PUSH1), 32,
		byte(vm.PUSH1), 0,
		byte(vm.RETURN),
	})

	ret, _, err := Call(address, nil, &Config{State: state})
	if err != nil {
		t.Fatal("didn't expect error", err)
	}

	num := new(big.Int).SetBytes(ret)
	if num.Cmp(big.NewInt(10)) != 0 {
		t.Error("Expected 10, got", num)
	}
}

func BenchmarkCall(b *testing.B) {
	var definition = `[{"constant":true,"inputs":[],"name":"seller","outputs":[{"name":"","type":"address"}],"type":"function"},{"constant":false,"inputs":[],"name":"abort","outputs":[],"type":"function"},{"constant":true,"inputs":[],"name":"value","outputs":[{"name":"","type":"uint256"}],"type":"function"},{"constant":false,"inputs":[],"name":"refund","outputs":[],"type":"function"},{"constant":true,"inputs":[],"name":"buyer","outputs":[{"name":"","type":"address"}],"type":"function"},{"constant":false,"inputs":[],"name":"confirmReceived","outputs":[],"type":"function"},{"constant":true,"inputs":[],"name":"state","outputs":[{"name":"","type":"uint8"}],"type":"function"},{"constant":false,"inputs":[],"name":"confirmPurchase","outputs":[],"type":"function"},{"inputs":[],"type":"constructor"},{"anonymous":false,"inputs":[],"name":"Aborted","type":"event"},{"anonymous":false,"inputs":[],"name":"PurchaseConfirmed","type":"event"},{"anonymous":false,"inputs":[],"name":"ItemReceived","type":"event"},{"anonymous":false,"inputs":[],"name":"Refunded","type":"event"}]`

	var code = common.Hex2Bytes("6060604052361561006c5760e060020a600035046308551a53811461007457806335a063b4146100865780633fa4f245146100a6578063590e1ae3146100af5780637150d8ae146100cf57806373fac6f0146100e1578063c19d93fb146100fe578063d696069714610112575b610131610002565b610133600154600160a060020a031681565b610131600154600160a060020a0390811633919091161461015057610002565b61014660005481565b610131600154600160a060020a039081163391909116146102d557610002565b610133600254600160a060020a031681565b610131600254600160a060020a0333811691161461023757610002565b61014660025460ff60a060020a9091041681565b61013160025460009060ff60a060020a9091041681146101cc57610002565b005b600160a060020a03166060908152602090f35b6060908152602090f35b60025460009060a060020a900460ff16811461016b57610002565b600154600160a060020a03908116908290301631606082818181858883f150506002805460a060020a60ff02191660a160020a179055506040517f72c874aeff0b183a56e2b79c71b46e1aed4dee5e09862134b8821ba2fddbf8bf9250a150565b80546002023414806101dd57610002565b6002805460a060020a60ff021973ffffffffffffffffffffffffffffffffffffffff1990911633171660a060020a1790557fd5d55c8a68912e9a110618df8d5e2e83b8d83211c57a8ddd1203df92885dc881826060a15050565b60025460019060a060020a900460ff16811461025257610002565b60025460008054600160a060020a0390921691606082818181858883f150508354604051600160a060020a0391821694503090911631915082818181858883f150506002805460a060020a60ff02191660a160020a179055506040517fe89152acd703c9d8c7d28829d443260b411454d45394e7995815140c8cbcbcf79250a150565b60025460019060a060020a900460ff1681146102f057610002565b6002805460008054600160a060020a0390921692909102606082818181858883f150508354604051600160a060020a0391821694503090911631915082818181858883f150506002805460a060020a60ff02191660a160020a179055506040517f8616bbbbad963e4e65b1366f1d75dfb63f9e9704bbbf91fb01bec70849906cf79250a15056")

	abi, err := abi.JSON(strings.NewReader(definition))
	if err != nil {
		b.Fatal(err)
	}

	cpurchase, err := abi.Pack("confirmPurchase")
	if err != nil {
		b.Fatal(err)
	}
	creceived, err := abi.Pack("confirmReceived")
	if err != nil {
		b.Fatal(err)
	}
	refund, err := abi.Pack("refund")
	if err != nil {
		b.Fatal(err)
	}

	for b.Loop() {
		for j := 0; j < 400; j++ {
			Execute(code, cpurchase, nil)
			Execute(code, creceived, nil)
			Execute(code, refund, nil)
		}
	}
}
func benchmarkEVM_Create(bench *testing.B, code string) {
	var (
		db         = rawdb.NewMemoryDatabase()
		statedb, _ = state.New(types.EmptyRootHash, state.NewDatabase(db))
		sender     = common.BytesToAddress([]byte("sender"))
		receiver   = common.BytesToAddress([]byte("receiver"))
	)

	statedb.CreateAccount(sender)
	statedb.SetCode(receiver, common.FromHex(code))
	runtimeConfig := Config{
		Origin:      sender,
		State:       statedb,
		GasLimit:    10000000,
		Difficulty:  big.NewInt(0x200000),
		Time:        0,
		Coinbase:    common.Address{},
		BlockNumber: new(big.Int).SetUint64(1),
		ChainConfig: &params.ChainConfig{
			ChainID:             big.NewInt(1),
			HomesteadBlock:      new(big.Int),
			ByzantiumBlock:      new(big.Int),
			ConstantinopleBlock: new(big.Int),
			DAOForkBlock:        new(big.Int),
			DAOForkSupport:      false,
			EIP150Block:         new(big.Int),
			EIP155Block:         new(big.Int),
			EIP158Block:         new(big.Int),
		},
		EVMConfig: vm.Config{},
	}
	// Warm up the intpools and stuff
	for bench.Loop() {
		Call(receiver, []byte{}, &runtimeConfig)
	}
}

func BenchmarkEVM_CREATE_500(bench *testing.B) {
	// initcode size 500K, repeatedly calls CREATE and then modifies the mem contents
	benchmarkEVM_Create(bench, "5b6207a120600080f0600152600056")
}
func BenchmarkEVM_CREATE2_500(bench *testing.B) {
	// initcode size 500K, repeatedly calls CREATE2 and then modifies the mem contents
	benchmarkEVM_Create(bench, "5b586207a120600080f5600152600056")
}
func BenchmarkEVM_CREATE_1200(bench *testing.B) {
	// initcode size 1200K, repeatedly calls CREATE and then modifies the mem contents
	benchmarkEVM_Create(bench, "5b62124f80600080f0600152600056")
}
func BenchmarkEVM_CREATE2_1200(bench *testing.B) {
	// initcode size 1200K, repeatedly calls CREATE2 and then modifies the mem contents
	benchmarkEVM_Create(bench, "5b5862124f80600080f5600152600056")
}

func BenchmarkEVM_SWAP1(b *testing.B) {
	// returns a contract that does n swaps (SWAP1)
	swapContract := func(n uint64) []byte {
		contract := []byte{
			byte(vm.PUSH0), // PUSH0
			byte(vm.PUSH0), // PUSH0
		}
		for i := uint64(0); i < n; i++ {
			contract = append(contract, byte(vm.SWAP1))
		}
		return contract
	}

	state, _ := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	contractAddr := common.BytesToAddress([]byte("contract"))

	b.Run("10k", func(b *testing.B) {
		contractCode := swapContract(10_000)
		state.SetCode(contractAddr, contractCode)
		for b.Loop() {
			_, _, err := Call(contractAddr, []byte{}, &Config{State: state})
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkEVM_RETURN(b *testing.B) {
	// returns a contract that returns a zero-byte slice of len size
	returnContract := func(size uint64) []byte {
		contract := []byte{
			byte(vm.PUSH8), 0, 0, 0, 0, 0, 0, 0, 0, // PUSH8 0xXXXXXXXXXXXXXXXX
			byte(vm.PUSH0),  // PUSH0
			byte(vm.RETURN), // RETURN
		}
		binary.BigEndian.PutUint64(contract[1:], size)
		return contract
	}

	state, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	contractAddr := common.BytesToAddress([]byte("contract"))

	for _, n := range []uint64{1_000, 10_000, 100_000, 1_000_000} {
		b.Run(strconv.FormatUint(n, 10), func(b *testing.B) {
			b.ReportAllocs()

			contractCode := returnContract(n)
			state.SetCode(contractAddr, contractCode)

			for i := 0; i < b.N; i++ {
				ret, _, err := Call(contractAddr, []byte{}, &Config{State: state})
				if err != nil {
					b.Fatal(err)
				}
				if uint64(len(ret)) != n {
					b.Fatalf("expected return size %d, got %d", n, len(ret))
				}
			}
		})
	}
}

func fakeHeader(n uint64, parentHash common.Hash) *types.Header {
	header := types.Header{
		Coinbase:   common.HexToAddress("0x00000000000000000000000000000000deadbeef"),
		Number:     big.NewInt(int64(n)),
		ParentHash: parentHash,
		Time:       1000,
		Nonce:      types.BlockNonce{0x1},
		Extra:      []byte{},
		Difficulty: big.NewInt(0),
		GasLimit:   100000,
	}
	return &header
}

type dummyChain struct {
	counter int
}

func (d *dummyChain) CurrentHeader() *types.Header {
	panic("implement me")
}

func (d *dummyChain) Config() *params.ChainConfig {
	panic("implement me")
}

// Engine retrieves the chain's consensus engine.
func (d *dummyChain) Engine() consensus.Engine {
	return nil
}

// GetHeader returns the hash corresponding to their hash.
func (d *dummyChain) GetHeader(h common.Hash, n uint64) *types.Header {
	d.counter++
	parentHash := common.Hash{}
	s := common.LeftPadBytes(big.NewInt(int64(n-1)).Bytes(), 32)
	copy(parentHash[:], s)

	//parentHash := common.Hash{byte(n - 1)}
	//fmt.Printf("GetHeader(%x, %d) => header with parent %x\n", h, n, parentHash)
	return fakeHeader(n, parentHash)
}

// TestBlockhash tests the blockhash operation. It's a bit special, since it internally
// requires access to a chain reader.
func TestBlockhash(t *testing.T) {
	// Current head
	n := uint64(1000)
	parentHash := common.Hash{}
	s := common.LeftPadBytes(big.NewInt(int64(n-1)).Bytes(), 32)
	copy(parentHash[:], s)
	header := fakeHeader(n, parentHash)

	// This is the contract we're using. It requests the blockhash for current num (should be all zeroes),
	// then iteratively fetches all blockhashes back to n-260.
	// It returns
	// 1. the first (should be zero)
	// 2. the second (should be the parent hash)
	// 3. the last non-zero hash
	// By making the chain reader return hashes which correlate to the number, we can
	// verify that it obtained the right hashes where it should

	/*

		pragma solidity ^0.5.3;
		contract Hasher{

			function test() public view returns (bytes32, bytes32, bytes32){
				uint256 x = block.number;
				bytes32 first;
				bytes32 last;
				bytes32 zero;
				zero = blockhash(x); // Should be zeroes
				first = blockhash(x-1);
				for(uint256 i = 2 ; i < 260; i++){
					bytes32 hash = blockhash(x - i);
					if (uint256(hash) != 0){
						last = hash;
					}
				}
				return (zero, first, last);
			}
		}

	*/
	// The contract above
	data := common.Hex2Bytes("6080604052348015600f57600080fd5b50600436106045576000357c010000000000000000000000000000000000000000000000000000000090048063f8a8fd6d14604a575b600080fd5b60506074565b60405180848152602001838152602001828152602001935050505060405180910390f35b600080600080439050600080600083409050600184034092506000600290505b61010481101560c35760008186034090506000816001900414151560b6578093505b5080806001019150506094565b508083839650965096505050505090919256fea165627a7a72305820462d71b510c1725ff35946c20b415b0d50b468ea157c8c77dff9466c9cb85f560029")
	// The method call to 'test()'
	input := common.Hex2Bytes("f8a8fd6d")
	chain := &dummyChain{}
	ret, _, err := Execute(data, input, &Config{
		GetHashFn:   core.GetHashFn(header, chain),
		BlockNumber: new(big.Int).Set(header.Number),
	})
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if len(ret) != 96 {
		t.Fatalf("expected returndata to be 96 bytes, got %d", len(ret))
	}

	zero := new(big.Int).SetBytes(ret[0:32])
	first := new(big.Int).SetBytes(ret[32:64])
	last := new(big.Int).SetBytes(ret[64:96])
	if zero.BitLen() != 0 {
		t.Fatalf("expected zeroes, got %x", ret[0:32])
	}
	if first.Uint64() != 999 {
		t.Fatalf("second block should be 999, got %d (%x)", first, ret[32:64])
	}
	if last.Uint64() != 744 {
		t.Fatalf("last block should be 744, got %d (%x)", last, ret[64:96])
	}
	if exp, got := 255, chain.counter; exp != got {
		t.Errorf("suboptimal; too much chain iteration, expected %d, got %d", exp, got)
	}
}

// benchmarkNonModifyingCode benchmarks code, but if the code modifies the
// state, this should not be used, since it does not reset the state between runs.
func benchmarkNonModifyingCode(gas uint64, code []byte, name string, tracerCode string, b *testing.B) {
	cfg := new(Config)
	setDefaults(cfg)
	cfg.State, _ = state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	cfg.GasLimit = gas
	if len(tracerCode) > 0 {
		tracer, err := tracers.DefaultDirectory.New(tracerCode, new(tracers.Context), nil, cfg.ChainConfig)
		if err != nil {
			b.Fatal(err)
		}
		cfg.EVMConfig = vm.Config{
			Tracer: tracer.Hooks,
		}
	}
	destination := common.BytesToAddress([]byte("contract"))
	cfg.State.CreateAccount(destination)
	eoa := common.HexToAddress("E0")
	{
		cfg.State.CreateAccount(eoa)
		cfg.State.SetNonce(eoa, 100, tracing.NonceChangeUnspecified)
	}
	reverting := common.HexToAddress("EE")
	{
		cfg.State.CreateAccount(reverting)
		cfg.State.SetCode(reverting, []byte{
			byte(vm.PUSH1), 0x00,
			byte(vm.PUSH1), 0x00,
			byte(vm.REVERT),
		})
	}

	//cfg.State.CreateAccount(cfg.Origin)
	// set the receiver's (the executing contract) code for execution.
	cfg.State.SetCode(destination, code)
	Call(destination, nil, cfg)

	b.Run(name, func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			Call(destination, nil, cfg)
		}
	})
}

// BenchmarkSimpleLoop test a pretty simple loop which loops until OOG
// 55 ms
func BenchmarkSimpleLoop(b *testing.B) {
	p, lbl := program.New().Jumpdest()
	// Call identity, and pop return value
	staticCallIdentity := p.
		StaticCall(nil, 0x4, 0, 0, 0, 0).
		Op(vm.POP).Jump(lbl).Bytes() // pop return value and jump to label

	p, lbl = program.New().Jumpdest()
	callIdentity := p.
		Call(nil, 0x4, 0, 0, 0, 0, 0).
		Op(vm.POP).Jump(lbl).Bytes() // pop return value and jump to label

	p, lbl = program.New().Jumpdest()
	callInexistant := p.
		Call(nil, 0xff, 0, 0, 0, 0, 0).
		Op(vm.POP).Jump(lbl).Bytes() // pop return value and jump to label

	p, lbl = program.New().Jumpdest()
	callEOA := p.
		Call(nil, 0xE0, 0, 0, 0, 0, 0). // call addr of EOA
		Op(vm.POP).Jump(lbl).Bytes()    // pop return value and jump to label

	p, lbl = program.New().Jumpdest()
	// Push as if we were making call, then pop it off again, and loop
	loopingCode := p.Push(0).
		Op(vm.DUP1, vm.DUP1, vm.DUP1).
		Push(0x4).
		Op(vm.GAS, vm.POP, vm.POP, vm.POP, vm.POP, vm.POP, vm.POP).
		Jump(lbl).Bytes()

	p, lbl = program.New().Jumpdest()
	loopingCode2 := p.
		Push(0x01020304).Push(uint64(0x0102030405)).
		Op(vm.POP, vm.POP).
		Op(vm.PUSH6).Append(make([]byte, 6)).Op(vm.JUMP). // Jumpdest zero expressed in 6 bytes
		Jump(lbl).Bytes()

	p, lbl = program.New().Jumpdest()
	callRevertingContractWithInput := p.
		Call(nil, 0xee, 0, 0, 0x20, 0x0, 0x0).
		Op(vm.POP).Jump(lbl).Bytes() // pop return value and jump to label

	//tracer := logger.NewJSONLogger(nil, os.Stdout)
	//Execute(loopingCode, nil, &Config{
	//	EVMConfig: vm.Config{
	//		Debug:  true,
	//		Tracer: tracer,
	//	}})
	// 100M gas
	benchmarkNonModifyingCode(100000000, staticCallIdentity, "staticcall-identity-100M", "", b)
	benchmarkNonModifyingCode(100000000, callIdentity, "call-identity-100M", "", b)
	benchmarkNonModifyingCode(100000000, loopingCode, "loop-100M", "", b)
	benchmarkNonModifyingCode(100000000, loopingCode2, "loop2-100M", "", b)
	benchmarkNonModifyingCode(100000000, callInexistant, "call-nonexist-100M", "", b)
	benchmarkNonModifyingCode(100000000, callEOA, "call-EOA-100M", "", b)
	benchmarkNonModifyingCode(100000000, callRevertingContractWithInput, "call-reverting-100M", "", b)

	//benchmarkNonModifyingCode(10000000, staticCallIdentity, "staticcall-identity-10M", b)
	//benchmarkNonModifyingCode(10000000, loopingCode, "loop-10M", b)
}

// TestEip2929Cases contains various testcases that are used for
// EIP-2929 about gas repricings
func TestEip2929Cases(t *testing.T) {
	t.Skip("Test only useful for generating documentation")
	id := 1
	prettyPrint := func(comment string, code []byte) {
		fmt.Printf("### Case %d\n\n", id)
		id++
		fmt.Printf("%v\n\nBytecode: \n```\n%#x\n```\n", comment, code)
		Execute(code, nil, &Config{
			EVMConfig: vm.Config{
				Tracer:    logger.NewMarkdownLogger(nil, os.Stdout).Hooks(),
				ExtraEips: []int{2929},
			},
		})
	}

	{ // First eip testcase
		code := []byte{
			// Three checks against a precompile
			byte(vm.PUSH1), 1, byte(vm.EXTCODEHASH), byte(vm.POP),
			byte(vm.PUSH1), 2, byte(vm.EXTCODESIZE), byte(vm.POP),
			byte(vm.PUSH1), 3, byte(vm.BALANCE), byte(vm.POP),
			// Three checks against a non-precompile
			byte(vm.PUSH1), 0xf1, byte(vm.EXTCODEHASH), byte(vm.POP),
			byte(vm.PUSH1), 0xf2, byte(vm.EXTCODESIZE), byte(vm.POP),
			byte(vm.PUSH1), 0xf3, byte(vm.BALANCE), byte(vm.POP),
			// Same three checks (should be cheaper)
			byte(vm.PUSH1), 0xf2, byte(vm.EXTCODEHASH), byte(vm.POP),
			byte(vm.PUSH1), 0xf3, byte(vm.EXTCODESIZE), byte(vm.POP),
			byte(vm.PUSH1), 0xf1, byte(vm.BALANCE), byte(vm.POP),
			// Check the origin, and the 'this'
			byte(vm.ORIGIN), byte(vm.BALANCE), byte(vm.POP),
			byte(vm.ADDRESS), byte(vm.BALANCE), byte(vm.POP),

			byte(vm.STOP),
		}
		prettyPrint("This checks `EXT`(codehash,codesize,balance) of precompiles, which should be `100`, "+
			"and later checks the same operations twice against some non-precompiles. "+
			"Those are cheaper second time they are accessed. Lastly, it checks the `BALANCE` of `origin` and `this`.", code)
	}

	{ // EXTCODECOPY
		code := []byte{
			// extcodecopy( 0xff,0,0,0,0)
			byte(vm.PUSH1), 0x00, byte(vm.PUSH1), 0x00, byte(vm.PUSH1), 0x00, //length, codeoffset, memoffset
			byte(vm.PUSH1), 0xff, byte(vm.EXTCODECOPY),
			// extcodecopy( 0xff,0,0,0,0)
			byte(vm.PUSH1), 0x00, byte(vm.PUSH1), 0x00, byte(vm.PUSH1), 0x00, //length, codeoffset, memoffset
			byte(vm.PUSH1), 0xff, byte(vm.EXTCODECOPY),
			// extcodecopy( this,0,0,0,0)
			byte(vm.PUSH1), 0x00, byte(vm.PUSH1), 0x00, byte(vm.PUSH1), 0x00, //length, codeoffset, memoffset
			byte(vm.ADDRESS), byte(vm.EXTCODECOPY),

			byte(vm.STOP),
		}
		prettyPrint("This checks `extcodecopy( 0xff,0,0,0,0)` twice, (should be expensive first time), "+
			"and then does `extcodecopy( this,0,0,0,0)`.", code)
	}

	{ // SLOAD + SSTORE
		code := []byte{

			// Add slot `0x1` to access list
			byte(vm.PUSH1), 0x01, byte(vm.SLOAD), byte(vm.POP), // SLOAD( 0x1) (add to access list)
			// Write to `0x1` which is already in access list
			byte(vm.PUSH1), 0x11, byte(vm.PUSH1), 0x01, byte(vm.SSTORE), // SSTORE( loc: 0x01, val: 0x11)
			// Write to `0x2` which is not in access list
			byte(vm.PUSH1), 0x11, byte(vm.PUSH1), 0x02, byte(vm.SSTORE), // SSTORE( loc: 0x02, val: 0x11)
			// Write again to `0x2`
			byte(vm.PUSH1), 0x11, byte(vm.PUSH1), 0x02, byte(vm.SSTORE), // SSTORE( loc: 0x02, val: 0x11)
			// Read slot in access list (0x2)
			byte(vm.PUSH1), 0x02, byte(vm.SLOAD), // SLOAD( 0x2)
			// Read slot in access list (0x1)
			byte(vm.PUSH1), 0x01, byte(vm.SLOAD), // SLOAD( 0x1)
		}
		prettyPrint("This checks `sload( 0x1)` followed by `sstore(loc: 0x01, val:0x11)`, then 'naked' sstore:"+
			"`sstore(loc: 0x02, val:0x11)` twice, and `sload(0x2)`, `sload(0x1)`. ", code)
	}
	{ // Call variants
		code := []byte{
			// identity precompile
			byte(vm.PUSH1), 0x0, byte(vm.DUP1), byte(vm.DUP1), byte(vm.DUP1), byte(vm.DUP1),
			byte(vm.PUSH1), 0x04, byte(vm.PUSH1), 0x0, byte(vm.CALL), byte(vm.POP),

			// random account - call 1
			byte(vm.PUSH1), 0x0, byte(vm.DUP1), byte(vm.DUP1), byte(vm.DUP1), byte(vm.DUP1),
			byte(vm.PUSH1), 0xff, byte(vm.PUSH1), 0x0, byte(vm.CALL), byte(vm.POP),

			// random account - call 2
			byte(vm.PUSH1), 0x0, byte(vm.DUP1), byte(vm.DUP1), byte(vm.DUP1), byte(vm.DUP1),
			byte(vm.PUSH1), 0xff, byte(vm.PUSH1), 0x0, byte(vm.STATICCALL), byte(vm.POP),
		}
		prettyPrint("This calls the `identity`-precompile (cheap), then calls an account (expensive) and `staticcall`s the same"+
			"account (cheap)", code)
	}
}

// TestColdAccountAccessCost test that the cold account access cost is reported
// correctly
// see: https://github.com/ethereum/go-ethereum/issues/22649
func TestColdAccountAccessCost(t *testing.T) {
	for i, tc := range []struct {
		code []byte
		step int
		want uint64
	}{
		{ // EXTCODEHASH(0xff)
			code: []byte{byte(vm.PUSH1), 0xFF, byte(vm.EXTCODEHASH), byte(vm.POP)},
			step: 1,
			want: 2600,
		},
		{ // BALANCE(0xff)
			code: []byte{byte(vm.PUSH1), 0xFF, byte(vm.BALANCE), byte(vm.POP)},
			step: 1,
			want: 2600,
		},
		{ // CALL(0xff)
			code: []byte{
				byte(vm.PUSH1), 0x0,
				byte(vm.DUP1), byte(vm.DUP1), byte(vm.DUP1), byte(vm.DUP1),
				byte(vm.PUSH1), 0xff, byte(vm.DUP1), byte(vm.CALL), byte(vm.POP),
			},
			step: 7,
			want: 2855,
		},
		{ // CALLCODE(0xff)
			code: []byte{
				byte(vm.PUSH1), 0x0,
				byte(vm.DUP1), byte(vm.DUP1), byte(vm.DUP1), byte(vm.DUP1),
				byte(vm.PUSH1), 0xff, byte(vm.DUP1), byte(vm.CALLCODE), byte(vm.POP),
			},
			step: 7,
			want: 2855,
		},
		{ // DELEGATECALL(0xff)
			code: []byte{
				byte(vm.PUSH1), 0x0,
				byte(vm.DUP1), byte(vm.DUP1), byte(vm.DUP1),
				byte(vm.PUSH1), 0xff, byte(vm.DUP1), byte(vm.DELEGATECALL), byte(vm.POP),
			},
			step: 6,
			want: 2855,
		},
		{ // STATICCALL(0xff)
			code: []byte{
				byte(vm.PUSH1), 0x0,
				byte(vm.DUP1), byte(vm.DUP1), byte(vm.DUP1),
				byte(vm.PUSH1), 0xff, byte(vm.DUP1), byte(vm.STATICCALL), byte(vm.POP),
			},
			step: 6,
			want: 2855,
		},
		{ // SELFDESTRUCT(0xff)
			code: []byte{
				byte(vm.PUSH1), 0xff, byte(vm.SELFDESTRUCT),
			},
			step: 1,
			want: 7600,
		},
	} {
		var step = 0
		var have = uint64(0)
		Execute(tc.code, nil, &Config{
			EVMConfig: vm.Config{
				Tracer: &tracing.Hooks{
					OnOpcode: func(pc uint64, op byte, gas, cost uint64, scope tracing.OpContext, rData []byte, depth int, err error) {
						// Uncomment to investigate failures:
						//t.Logf("%d: %v %d", step, vm.OpCode(op).String(), cost)
						if step == tc.step {
							have = cost
						}
						step++
					},
				},
			},
		})
		if want := tc.want; have != want {
			t.Fatalf("testcase %d, gas report wrong, step %d, have %d want %d", i, tc.step, have, want)
		}
	}
}

func TestRuntimeJSTracer(t *testing.T) {
	jsTracers := []string{
		`{enters: 0, exits: 0, enterGas: 0, gasUsed: 0, steps:0,
	step: function() { this.steps++},
	fault: function() {},
	result: function() {
		return [this.enters, this.exits,this.enterGas,this.gasUsed, this.steps].join(",")
	},
	enter: function(frame) {
		this.enters++;
		this.enterGas = frame.getGas();
	},
	exit: function(res) {
		this.exits++;
		this.gasUsed = res.getGasUsed();
	}}`,
		`{enters: 0, exits: 0, enterGas: 0, gasUsed: 0, steps:0,
	fault: function() {},
	result: function() {
		return [this.enters, this.exits,this.enterGas,this.gasUsed, this.steps].join(",")
	},
	enter: function(frame) {
		this.enters++;
		this.enterGas = frame.getGas();
	},
	exit: function(res) {
		this.exits++;
		this.gasUsed = res.getGasUsed();
	}}`}
	initcode := program.New().Return(0, 0).Bytes()
	tests := []struct {
		code []byte
		// One result per tracer
		results []string
	}{
		{ // CREATE
			code: program.New().MstoreSmall(initcode, 0).
				Push(len(initcode)).      // length
				Push(32 - len(initcode)). // offset
				Push(0).                  // value
				Op(vm.CREATE).
				Op(vm.POP).Bytes(),
			results: []string{`"1,1,952853,6,12"`, `"1,1,952853,6,0"`},
		},
		{ // CREATE2
			code: program.New().MstoreSmall(initcode, 0).
				Push(1).                  // salt
				Push(len(initcode)).      // length
				Push(32 - len(initcode)). // offset
				Push(0).                  // value
				Op(vm.CREATE2).
				Op(vm.POP).Bytes(),
			results: []string{`"1,1,952844,6,13"`, `"1,1,952844,6,0"`},
		},
		{ // CALL
			code:    program.New().Call(nil, 0xbb, 0, 0, 0, 0, 0).Op(vm.POP).Bytes(),
			results: []string{`"1,1,981796,6,13"`, `"1,1,981796,6,0"`},
		},
		{ // CALLCODE
			code:    program.New().CallCode(nil, 0xcc, 0, 0, 0, 0, 0).Op(vm.POP).Bytes(),
			results: []string{`"1,1,981796,6,13"`, `"1,1,981796,6,0"`},
		},
		{ // STATICCALL
			code:    program.New().StaticCall(nil, 0xdd, 0, 0, 0, 0).Op(vm.POP).Bytes(),
			results: []string{`"1,1,981799,6,12"`, `"1,1,981799,6,0"`},
		},
		{ // DELEGATECALL
			code:    program.New().DelegateCall(nil, 0xee, 0, 0, 0, 0).Op(vm.POP).Bytes(),
			results: []string{`"1,1,981799,6,12"`, `"1,1,981799,6,0"`},
		},
		{ // CALL self-destructing contract
			code:    program.New().Call(nil, 0xff, 0, 0, 0, 0, 0).Op(vm.POP).Bytes(),
			results: []string{`"2,2,0,5003,12"`, `"2,2,0,5003,0"`},
		},
	}
	calleeCode := []byte{
		byte(vm.PUSH1), 0,
		byte(vm.PUSH1), 0,
		byte(vm.RETURN),
	}
	suicideCode := []byte{
		byte(vm.PUSH1), 0xaa,
		byte(vm.SELFDESTRUCT),
	}
	main := common.HexToAddress("0xaa")
	for i, jsTracer := range jsTracers {
		for j, tc := range tests {
			statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
			statedb.SetCode(main, tc.code)
			statedb.SetCode(common.HexToAddress("0xbb"), calleeCode)
			statedb.SetCode(common.HexToAddress("0xcc"), calleeCode)
			statedb.SetCode(common.HexToAddress("0xdd"), calleeCode)
			statedb.SetCode(common.HexToAddress("0xee"), calleeCode)
			statedb.SetCode(common.HexToAddress("0xff"), suicideCode)

			tracer, err := tracers.DefaultDirectory.New(jsTracer, new(tracers.Context), nil, params.TestChainConfig)
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = Call(main, nil, &Config{
				GasLimit: 1000000,
				State:    statedb,
				EVMConfig: vm.Config{
					Tracer: tracer.Hooks,
				}})
			if err != nil {
				t.Fatal("didn't expect error", err)
			}
			res, err := tracer.GetResult()
			if err != nil {
				t.Fatal(err)
			}
			if have, want := string(res), tc.results[i]; have != want {
				t.Errorf("wrong result for tracer %d testcase %d, have \n%v\nwant\n%v\n", i, j, have, want)
			}
		}
	}
}

func TestJSTracerCreateTx(t *testing.T) {
	jsTracer := `
	{enters: 0, exits: 0,
	step: function() {},
	fault: function() {},
	result: function() { return [this.enters, this.exits].join(",") },
	enter: function(frame) { this.enters++ },
	exit: function(res) { this.exits++ }}`
	code := []byte{byte(vm.PUSH1), 0, byte(vm.PUSH1), 0, byte(vm.RETURN)}

	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	tracer, err := tracers.DefaultDirectory.New(jsTracer, new(tracers.Context), nil, params.TestChainConfig)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = Create(code, &Config{
		State: statedb,
		EVMConfig: vm.Config{
			Tracer: tracer.Hooks,
		}})
	if err != nil {
		t.Fatal(err)
	}

	res, err := tracer.GetResult()
	if err != nil {
		t.Fatal(err)
	}
	if have, want := string(res), `"0,0"`; have != want {
		t.Errorf("wrong result for tracer, have \n%v\nwant\n%v\n", have, want)
	}
}

func BenchmarkTracerStepVsCallFrame(b *testing.B) {
	// Simply pushes and pops some values in a loop
	p, lbl := program.New().Jumpdest()
	code := p.Push(0).Push(0).Op(vm.POP, vm.POP).Jump(lbl).Bytes()
	stepTracer := `
	{
	step: function() {},
	fault: function() {},
	result: function() {},
	}`
	callFrameTracer := `
	{
	enter: function() {},
	exit: function() {},
	fault: function() {},
	result: function() {},
	}`

	benchmarkNonModifyingCode(10000000, code, "tracer-step-10M", stepTracer, b)
	benchmarkNonModifyingCode(10000000, code, "tracer-call-frame-10M", callFrameTracer, b)
}

// TestDelegatedAccountAccessCost tests that calling an account with an EIP-7702
// delegation designator incurs the correct amount of gas based on the tracer.
func TestDelegatedAccountAccessCost(t *testing.T) {
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	statedb.SetCode(common.HexToAddress("0xff"), types.AddressToDelegation(common.HexToAddress("0xaa")))
	statedb.SetCode(common.HexToAddress("0xaa"), program.New().Return(0, 0).Bytes())

	for i, tc := range []struct {
		code []byte
		step int
		want uint64
	}{
		{ // CALL(0xff)
			code: []byte{
				byte(vm.PUSH1), 0x0,
				byte(vm.DUP1), byte(vm.DUP1), byte(vm.DUP1), byte(vm.DUP1),
				byte(vm.PUSH1), 0xff, byte(vm.DUP1), byte(vm.CALL), byte(vm.POP),
			},
			step: 7,
			want: 5455,
		},
		{ // CALLCODE(0xff)
			code: []byte{
				byte(vm.PUSH1), 0x0,
				byte(vm.DUP1), byte(vm.DUP1), byte(vm.DUP1), byte(vm.DUP1),
				byte(vm.PUSH1), 0xff, byte(vm.DUP1), byte(vm.CALLCODE), byte(vm.POP),
			},
			step: 7,
			want: 5455,
		},
		{ // DELEGATECALL(0xff)
			code: []byte{
				byte(vm.PUSH1), 0x0,
				byte(vm.DUP1), byte(vm.DUP1), byte(vm.DUP1),
				byte(vm.PUSH1), 0xff, byte(vm.DUP1), byte(vm.DELEGATECALL), byte(vm.POP),
			},
			step: 6,
			want: 5455,
		},
		{ // STATICCALL(0xff)
			code: []byte{
				byte(vm.PUSH1), 0x0,
				byte(vm.DUP1), byte(vm.DUP1), byte(vm.DUP1),
				byte(vm.PUSH1), 0xff, byte(vm.DUP1), byte(vm.STATICCALL), byte(vm.POP),
			},
			step: 6,
			want: 5455,
		},
		{ // SELFDESTRUCT(0xff): should not be affected by resolution
			code: []byte{
				byte(vm.PUSH1), 0xff, byte(vm.SELFDESTRUCT),
			},
			step: 1,
			want: 7600,
		},
	} {
		var step = 0
		var have = uint64(0)
		Execute(tc.code, nil, &Config{
			ChainConfig: params.MergedTestChainConfig,
			State:       statedb,
			EVMConfig: vm.Config{
				Tracer: &tracing.Hooks{
					OnOpcode: func(pc uint64, op byte, gas, cost uint64, scope tracing.OpContext, rData []byte, depth int, err error) {
						// Uncomment to investigate failures:
						t.Logf("%d: %v %d", step, vm.OpCode(op).String(), cost)
						if step == tc.step {
							have = cost
						}
						step++
					},
				},
			},
		})
		if want := tc.want; have != want {
			t.Fatalf("testcase %d, gas report wrong, step %d, have %d want %d", i, tc.step, have, want)
		}
	}
}

func TestDelegatedAccountExtCodeOpcodes(t *testing.T) {
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())

	delegated := common.HexToAddress("0xff")
	target := common.HexToAddress("0xaa")
	delegationCode := types.AddressToDelegation(target)
	targetCode := []byte{0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3}

	statedb.SetCode(delegated, delegationCode)
	statedb.SetCode(target, targetCode)

	for _, tc := range []struct {
		name string
		code []byte
		want []byte
	}{
		{
			name: "extcodesize returns delegation size",
			code: program.New().
				Push(delegated).Op(vm.EXTCODESIZE).
				Push(0).Op(vm.MSTORE).
				Return(0, 32).
				Bytes(),
			want: common.LeftPadBytes(new(big.Int).SetUint64(uint64(len(delegationCode))).Bytes(), 32),
		},
		{
			name: "extcodehash returns delegation hash",
			code: program.New().
				Push(delegated).Op(vm.EXTCODEHASH).
				Push(0).Op(vm.MSTORE).
				Return(0, 32).
				Bytes(),
			want: crypto.Keccak256(delegationCode),
		},
		{
			name: "extcodecopy returns delegation bytes",
			code: program.New().
				ExtcodeCopy(delegated, 0, 0, len(delegationCode)).
				Return(0, len(delegationCode)).
				Bytes(),
			want: delegationCode,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			have, _, err := Execute(tc.code, nil, &Config{
				ChainConfig: params.MergedTestChainConfig,
				State:       statedb.Copy(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(have, tc.want) {
				t.Fatalf("wrong return data, have %x want %x", have, tc.want)
			}
		})
	}
}
