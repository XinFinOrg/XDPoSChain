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

package native

import (
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/eth/tracers"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

// v1GasTracer returns a child tracer exposing only the V1 gas hook.
func v1GasTracer(events *[]uint64) *tracers.Tracer {
	return &tracers.Tracer{Hooks: &tracing.Hooks{
		OnGasChange: func(old, new uint64, _ tracing.GasChangeReason) {
			*events = append(*events, old, new)
		},
	}}
}

// TestMuxTracerGasChangeV1Fallback pins that a child which only implements the
// V1 hook still receives events when the mux fans a V2 event out.
func TestMuxTracerGasChangeV1Fallback(t *testing.T) {
	var events []uint64
	mux := &muxTracer{names: []string{"v1"}, tracers: []*tracers.Tracer{v1GasTracer(&events)}}
	mux.OnGasChangeV2(tracing.Gas{Execution: 10, State: 1}, tracing.Gas{Execution: 5, State: 2}, tracing.GasChangeCallOpCode)
	if len(events) != 2 || events[0] != 10 || events[1] != 5 {
		t.Fatalf("V1-only child got %v, want [10 5]", events)
	}
}

// TestMuxTracerGasChangeV2Preference pins that a child implementing both hook
// variants is only called through V2.
func TestMuxTracerGasChangeV2Preference(t *testing.T) {
	var v1, v2 []tracing.Gas
	mux := &muxTracer{names: []string{"both"}, tracers: []*tracers.Tracer{{Hooks: &tracing.Hooks{
		OnGasChange: func(old, new uint64, _ tracing.GasChangeReason) {
			v1 = append(v1, tracing.Gas{Execution: old}, tracing.Gas{Execution: new})
		},
		OnGasChangeV2: func(old, new tracing.Gas, _ tracing.GasChangeReason) { v2 = append(v2, old, new) },
	}}}}
	mux.OnGasChangeV2(tracing.Gas{Execution: 10, State: 1}, tracing.Gas{Execution: 5, State: 2}, tracing.GasChangeCallOpCode)
	if len(v1) != 0 {
		t.Fatalf("V1 hook called alongside V2: %v", v1)
	}
	if want := []tracing.Gas{{Execution: 10, State: 1}, {Execution: 5, State: 2}}; len(v2) != 2 || v2[0] != want[0] || v2[1] != want[1] {
		t.Fatalf("V2 hook got %v, want %v", v2, want)
	}
}

// TestMuxTracerExposesGasV2 pins that the mux registers the V2 hook on the
// Hooks it exposes upward, and that the fanout reaches a V1-only child.
func TestMuxTracerExposesGasV2(t *testing.T) {
	var events []uint64
	tracers.DefaultDirectory.Register("testGasV1", func(*tracers.Context, json.RawMessage, *params.ChainConfig) (*tracers.Tracer, error) {
		return v1GasTracer(&events), nil
	}, false)
	tracer, err := newMuxTracer(&tracers.Context{}, json.RawMessage(`{"testGasV1":{}}`), params.TestChainConfig)
	if err != nil {
		t.Fatalf("failed to build mux tracer: %v", err)
	}
	if tracer.Hooks.OnGasChangeV2 == nil {
		t.Fatal("mux tracer does not expose OnGasChangeV2 upward")
	}
	tracer.Hooks.EmitGasChange(tracing.Gas{Execution: 10}, tracing.Gas{Execution: 5}, tracing.GasChangeCallOpCode)
	if len(events) != 2 || events[0] != 10 || events[1] != 5 {
		t.Fatalf("child got %v through the mux, want [10 5]", events)
	}
}

func v1NonceTracer(events *[]uint64) *tracers.Tracer {
	return &tracers.Tracer{Hooks: &tracing.Hooks{
		OnNonceChange: func(_ common.Address, prev, next uint64) {
			*events = append(*events, prev, next)
		},
	}}
}

func TestMuxTracerNonceChangeV1Fallback(t *testing.T) {
	var events []uint64
	mux := &muxTracer{names: []string{"v1"}, tracers: []*tracers.Tracer{v1NonceTracer(&events)}}
	mux.OnNonceChangeV2(common.Address{0x01}, 1, 2, tracing.NonceChangeEoACall)
	if len(events) != 2 || events[0] != 1 || events[1] != 2 {
		t.Fatalf("V1-only child got %v, want [1 2]", events)
	}
}

func TestMuxTracerNonceChangeV2Preference(t *testing.T) {
	var v1Calls int
	var v2Prev, v2Next uint64
	var v2Reason tracing.NonceChangeReason
	var v2Addr common.Address
	mux := &muxTracer{names: []string{"both"}, tracers: []*tracers.Tracer{{Hooks: &tracing.Hooks{
		OnNonceChange: func(_ common.Address, _, _ uint64) {
			v1Calls++
		},
		OnNonceChangeV2: func(a common.Address, prev, next uint64, reason tracing.NonceChangeReason) {
			v2Addr, v2Prev, v2Next, v2Reason = a, prev, next, reason
		},
	}}}}
	wantAddr := common.Address{0x02}
	mux.OnNonceChangeV2(wantAddr, 3, 4, tracing.NonceChangeContractCreator)
	if v1Calls != 0 {
		t.Fatalf("V1 hook called %d times alongside V2, want 0", v1Calls)
	}
	if v2Addr != wantAddr || v2Prev != 3 || v2Next != 4 || v2Reason != tracing.NonceChangeContractCreator {
		t.Fatalf("V2 hook got (%s, %d, %d, %v), want (%s, 3, 4, %v)", v2Addr, v2Prev, v2Next, v2Reason, wantAddr, tracing.NonceChangeContractCreator)
	}
}

func TestMuxTracerExposesNonceV2(t *testing.T) {
	var (
		v1Events    []uint64
		v2Events    []uint64
		v2Reasons   []tracing.NonceChangeReason
		bothV1Calls int
		bothV2Calls int
	)
	tracers.DefaultDirectory.Register("testNonceV1", func(*tracers.Context, json.RawMessage, *params.ChainConfig) (*tracers.Tracer, error) {
		return v1NonceTracer(&v1Events), nil
	}, false)
	tracers.DefaultDirectory.Register("testNonceV2", func(*tracers.Context, json.RawMessage, *params.ChainConfig) (*tracers.Tracer, error) {
		return &tracers.Tracer{Hooks: &tracing.Hooks{
			OnNonceChangeV2: func(_ common.Address, prev, next uint64, reason tracing.NonceChangeReason) {
				v2Events = append(v2Events, prev, next)
				v2Reasons = append(v2Reasons, reason)
			},
		}}, nil
	}, false)
	tracers.DefaultDirectory.Register("testNonceBoth", func(*tracers.Context, json.RawMessage, *params.ChainConfig) (*tracers.Tracer, error) {
		return &tracers.Tracer{Hooks: &tracing.Hooks{
			OnNonceChange: func(_ common.Address, _, _ uint64) {
				bothV1Calls++
			},
			OnNonceChangeV2: func(_ common.Address, _, _ uint64, _ tracing.NonceChangeReason) {
				bothV2Calls++
			},
		}}, nil
	}, false)

	tracer, err := newMuxTracer(&tracers.Context{}, json.RawMessage(`{"testNonceV1":{},"testNonceV2":{},"testNonceBoth":{}}`), params.TestChainConfig)
	if err != nil {
		t.Fatalf("failed to build mux tracer: %v", err)
	}
	if tracer.Hooks.OnNonceChange != nil {
		t.Fatal("mux tracer should expose OnNonceChangeV2 instead of OnNonceChange")
	}
	if tracer.Hooks.OnNonceChangeV2 == nil {
		t.Fatal("mux tracer does not expose OnNonceChangeV2 upward")
	}
	tracer.Hooks.OnNonceChangeV2(common.Address{0x01}, 4, 5, tracing.NonceChangeEoACall)
	if len(v1Events) != 2 || v1Events[0] != 4 || v1Events[1] != 5 {
		t.Fatalf("V1-only child got %v, want [4 5]", v1Events)
	}
	if len(v2Events) != 2 || v2Events[0] != 4 || v2Events[1] != 5 {
		t.Fatalf("V2-only child got %v, want [4 5]", v2Events)
	}
	if len(v2Reasons) != 1 || v2Reasons[0] != tracing.NonceChangeEoACall {
		t.Fatalf("V2-only child got reasons %v, want [%v]", v2Reasons, tracing.NonceChangeEoACall)
	}
	if bothV1Calls != 0 {
		t.Fatalf("V1 hook called %d times on child implementing both V1 and V2, want 0", bothV1Calls)
	}
	if bothV2Calls != 1 {
		t.Fatalf("V2 hook called %d times on child implementing both V1 and V2, want 1", bothV2Calls)
	}
}

// TestMuxTracerV2FrameFanout pins the V2 frame/opcode/fault fan-out: V2 children
// receive the full two-dimensional vectors, V1 children receive execution-only
// fallbacks with the entry/exit gas used derived from the LIFO entry stack, and
// children with both variants are only called through V2.
func TestMuxTracerV2FrameFanout(t *testing.T) {
	from := common.HexToAddress("0x01")
	to := common.HexToAddress("0x02")
	faultErr := errors.New("boom")

	var (
		v1Enters    []uint64
		v1Exits     []uint64
		v1Opcode    int
		v1OpGas     uint64
		v1OpCost    uint64
		v1Fault     int
		v1FaultGas  uint64
		v1FaultCost uint64
		v1FaultErr  error
	)
	v1Child := &tracers.Tracer{Hooks: &tracing.Hooks{
		OnEnter: func(_ int, _ byte, _, _ common.Address, _ []byte, gas uint64, _ *big.Int) {
			v1Enters = append(v1Enters, gas)
		},
		OnExit: func(_ int, _ []byte, used uint64, _ error, _ bool) {
			v1Exits = append(v1Exits, used)
		},
		OnOpcode: func(_ uint64, _ byte, gas, cost uint64, _ tracing.OpContext, _ []byte, _ int, _ error) {
			v1Opcode++
			v1OpGas, v1OpCost = gas, cost
		},
		OnFault: func(_ uint64, _ byte, gas, cost uint64, _ tracing.OpContext, _ int, err error) {
			v1Fault++
			v1FaultGas, v1FaultCost, v1FaultErr = gas, cost, err
		},
	}}
	var (
		v2Enters    []tracing.Gas
		v2Exits     []tracing.Gas
		v2Opcode    int
		v2OpGas     tracing.Gas
		v2OpCost    tracing.OpCost
		v2Fault     int
		v2FaultGas  tracing.Gas
		v2FaultCost tracing.OpCost
		v2FaultErr  error
	)
	v2Child := &tracers.Tracer{Hooks: &tracing.Hooks{
		OnEnterV2: func(_ int, _ byte, _, _ common.Address, _ []byte, gas tracing.Gas, _ *big.Int) {
			v2Enters = append(v2Enters, gas)
		},
		OnExitV2: func(_ int, _ []byte, gasLeft tracing.Gas, _ error, _ bool) {
			v2Exits = append(v2Exits, gasLeft)
		},
		OnOpcodeV2: func(_ uint64, _ byte, gas tracing.Gas, cost tracing.OpCost, _ tracing.OpContext, _ []byte, _ int, _ error) {
			v2Opcode++
			v2OpGas, v2OpCost = gas, cost
		},
		OnFaultV2: func(_ uint64, _ byte, gas tracing.Gas, cost tracing.OpCost, _ tracing.OpContext, _ int, err error) {
			v2Fault++
			v2FaultGas, v2FaultCost, v2FaultErr = gas, cost, err
		},
	}}
	var bothV1, bothV2 int
	bothChild := &tracers.Tracer{Hooks: &tracing.Hooks{
		OnEnter: func(int, byte, common.Address, common.Address, []byte, uint64, *big.Int) {
			bothV1++
		},
		OnExit: func(int, []byte, uint64, error, bool) {
			bothV1++
		},
		OnOpcode: func(uint64, byte, uint64, uint64, tracing.OpContext, []byte, int, error) {
			bothV1++
		},
		OnFault: func(uint64, byte, uint64, uint64, tracing.OpContext, int, error) {
			bothV1++
		},
		OnEnterV2: func(int, byte, common.Address, common.Address, []byte, tracing.Gas, *big.Int) {
			bothV2++
		},
		OnExitV2: func(int, []byte, tracing.Gas, error, bool) {
			bothV2++
		},
		OnOpcodeV2: func(uint64, byte, tracing.Gas, tracing.OpCost, tracing.OpContext, []byte, int, error) {
			bothV2++
		},
		OnFaultV2: func(uint64, byte, tracing.Gas, tracing.OpCost, tracing.OpContext, int, error) {
			bothV2++
		},
	}}
	mux := &muxTracer{names: []string{"v1", "v2", "both"}, tracers: []*tracers.Tracer{v1Child, v2Child, bothChild}}

	mux.OnEnterV2(0, byte(vm.CALL), from, to, nil, tracing.Gas{Execution: 1000, State: 5}, big.NewInt(0))
	mux.OnOpcodeV2(1, byte(vm.PUSH1), tracing.Gas{Execution: 1000, State: 5}, tracing.OpCost{Execution: 3, State: 2}, nil, nil, 0, nil)
	mux.OnFaultV2(1, byte(vm.PUSH1), tracing.Gas{Execution: 1000, State: 5}, tracing.OpCost{Execution: 3, State: 2}, nil, 0, faultErr)
	mux.OnEnterV2(1, byte(vm.CALL), from, to, nil, tracing.Gas{Execution: 400, State: 7}, big.NewInt(0))
	mux.OnExitV2(1, nil, tracing.Gas{Execution: 100, State: 7}, nil, false)
	mux.OnEnterV2(2, byte(vm.SELFDESTRUCT), from, to, nil, tracing.Gas{}, nil)
	mux.OnExitV2(2, nil, tracing.Gas{}, nil, false)
	// gasLeft above the frame entry clamps the V1 gasUsed to zero.
	mux.OnExitV2(0, nil, tracing.Gas{Execution: 1200, State: 5}, nil, false)

	if len(mux.entryGas) != 0 {
		t.Fatalf("mux entryGas stack not empty: %+v", mux.entryGas)
	}
	if want := []uint64{1000, 400, 0}; !slices.Equal(v1Enters, want) {
		t.Fatalf("V1 enter gas = %v, want %v", v1Enters, want)
	}
	if want := []uint64{300, 0, 0}; !slices.Equal(v1Exits, want) {
		t.Fatalf("V1 exit gasUsed = %v, want %v", v1Exits, want)
	}
	if v1Opcode != 1 || v1OpGas != 1000 || v1OpCost != 3 {
		t.Fatalf("V1 opcode = (%d, %d, %d), want (1, 1000, 3)", v1Opcode, v1OpGas, v1OpCost)
	}
	if v1Fault != 1 || v1FaultGas != 1000 || v1FaultCost != 3 || v1FaultErr != faultErr {
		t.Fatalf("V1 fault = (%d, %d, %d, %v), want (1, 1000, 3, %v)", v1Fault, v1FaultGas, v1FaultCost, v1FaultErr, faultErr)
	}
	wantV2Enter := []tracing.Gas{{Execution: 1000, State: 5}, {Execution: 400, State: 7}, {}}
	if !slices.Equal(v2Enters, wantV2Enter) {
		t.Fatalf("V2 enter gas = %v, want %v", v2Enters, wantV2Enter)
	}
	wantV2Exit := []tracing.Gas{{Execution: 100, State: 7}, {}, {Execution: 1200, State: 5}}
	if !slices.Equal(v2Exits, wantV2Exit) {
		t.Fatalf("V2 exit gasLeft = %v, want %v", v2Exits, wantV2Exit)
	}
	if v2Opcode != 1 || v2OpGas != (tracing.Gas{Execution: 1000, State: 5}) || v2OpCost != (tracing.OpCost{Execution: 3, State: 2}) {
		t.Fatalf("V2 opcode = (%d, %+v, %+v)", v2Opcode, v2OpGas, v2OpCost)
	}
	if v2Fault != 1 || v2FaultGas != (tracing.Gas{Execution: 1000, State: 5}) || v2FaultCost != (tracing.OpCost{Execution: 3, State: 2}) || v2FaultErr != faultErr {
		t.Fatalf("V2 fault = (%d, %+v, %+v, %v)", v2Fault, v2FaultGas, v2FaultCost, v2FaultErr)
	}
	if bothV1 != 0 || bothV2 != 8 {
		t.Fatalf("both-variant child got v1=%d v2=%d, want v1=0 v2=8", bothV1, bothV2)
	}
}

// TestMuxTracerExposesV2FrameHooks pins that the mux exposes the V2 frame,
// opcode and fault hooks upward instead of the V1 ones.
func TestMuxTracerExposesV2FrameHooks(t *testing.T) {
	tracers.DefaultDirectory.Register("testFrameV1", func(*tracers.Context, json.RawMessage, *params.ChainConfig) (*tracers.Tracer, error) {
		return &tracers.Tracer{Hooks: &tracing.Hooks{
			OnEnter:  func(int, byte, common.Address, common.Address, []byte, uint64, *big.Int) {},
			OnExit:   func(int, []byte, uint64, error, bool) {},
			OnOpcode: func(uint64, byte, uint64, uint64, tracing.OpContext, []byte, int, error) {},
			OnFault:  func(uint64, byte, uint64, uint64, tracing.OpContext, int, error) {},
		}}, nil
	}, false)
	tracer, err := newMuxTracer(&tracers.Context{}, json.RawMessage(`{"testFrameV1":{}}`), params.TestChainConfig)
	if err != nil {
		t.Fatalf("failed to build mux tracer: %v", err)
	}
	if tracer.Hooks.OnEnter != nil || tracer.Hooks.OnExit != nil || tracer.Hooks.OnOpcode != nil || tracer.Hooks.OnFault != nil {
		t.Fatal("mux tracer should expose V2 frame hooks instead of V1 hooks")
	}
	if tracer.Hooks.OnEnterV2 == nil || tracer.Hooks.OnExitV2 == nil || tracer.Hooks.OnOpcodeV2 == nil || tracer.Hooks.OnFaultV2 == nil {
		t.Fatal("mux tracer does not expose all V2 frame hooks upward")
	}
}

// TestMuxTracerV2FrameFanoutEVM runs V1-only and V2-only child tracers together
// through a journal-wrapped mux on a real EVM: a nested reverting call, a nested
// halting call and a SELFDESTRUCT pseudo-frame.
func TestMuxTracerV2FrameFanoutEVM(t *testing.T) {
	caller := common.HexToAddress("0xaaaa")
	childRevert := common.HexToAddress("0xbbbb")
	childHalt := common.HexToAddress("0xcccc")
	beneficiary := common.HexToAddress("0xdddd")

	callAll := func(addr common.Address) []byte {
		b := []byte{0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73}
		b = append(b, addr.Bytes()...)
		return append(b, byte(vm.GAS), byte(vm.CALL), byte(vm.POP))
	}
	callerCode := append(callAll(childRevert), callAll(childHalt)...)
	callerCode = append(callerCode, 0x73)
	callerCode = append(callerCode, beneficiary.Bytes()...)
	callerCode = append(callerCode, byte(vm.SELFDESTRUCT))

	sdb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("failed to open state: %v", err)
	}
	sdb.SetCode(caller, callerCode)
	sdb.SetCode(childRevert, []byte{
		byte(vm.PUSH1), 0x01, byte(vm.PUSH1), 0x00, byte(vm.SSTORE),
		byte(vm.PUSH1), 0x00, byte(vm.PUSH1), 0x00, byte(vm.REVERT),
	})
	sdb.SetCode(childHalt, []byte{byte(vm.INVALID)})

	var (
		v1Enters []uint64
		v1Exits  []uint64
		v1Ops    int
		v1Faults int
		v2Enters []tracing.Gas
		v2Exits  []tracing.Gas
		v2Ops    int
		v2Faults int
		wantUsed []uint64
		entry    []tracing.Gas
	)
	v1Child := &tracers.Tracer{Hooks: &tracing.Hooks{
		OnEnter: func(_ int, _ byte, _, _ common.Address, _ []byte, gas uint64, _ *big.Int) {
			v1Enters = append(v1Enters, gas)
		},
		OnExit: func(_ int, _ []byte, used uint64, _ error, _ bool) {
			v1Exits = append(v1Exits, used)
		},
		OnOpcode: func(uint64, byte, uint64, uint64, tracing.OpContext, []byte, int, error) {
			v1Ops++
		},
		OnFault: func(uint64, byte, uint64, uint64, tracing.OpContext, int, error) {
			v1Faults++
		},
	}}
	v2Child := &tracers.Tracer{Hooks: &tracing.Hooks{
		OnEnterV2: func(_ int, _ byte, _, _ common.Address, _ []byte, gas tracing.Gas, _ *big.Int) {
			v2Enters = append(v2Enters, gas)
			entry = append(entry, gas)
		},
		OnExitV2: func(_ int, _ []byte, gasLeft tracing.Gas, _ error, _ bool) {
			last := entry[len(entry)-1]
			entry = entry[:len(entry)-1]
			var used uint64
			if last.Execution > gasLeft.Execution {
				used = last.Execution - gasLeft.Execution
			}
			wantUsed = append(wantUsed, used)
			v2Exits = append(v2Exits, gasLeft)
		},
		OnOpcodeV2: func(uint64, byte, tracing.Gas, tracing.OpCost, tracing.OpContext, []byte, int, error) {
			v2Ops++
		},
		OnFaultV2: func(uint64, byte, tracing.Gas, tracing.OpCost, tracing.OpContext, int, error) {
			v2Faults++
		},
	}}
	mux := &muxTracer{names: []string{"v1", "v2"}, tracers: []*tracers.Tracer{v1Child, v2Child}}
	hooks := &tracing.Hooks{
		OnEnterV2:       mux.OnEnterV2,
		OnExitV2:        mux.OnExitV2,
		OnOpcodeV2:      mux.OnOpcodeV2,
		OnFaultV2:       mux.OnFaultV2,
		OnBalanceChange: mux.OnBalanceChange,
	}
	wrapped, err := tracing.WrapWithJournal(hooks)
	if err != nil {
		t.Fatalf("failed to wrap hooks: %v", err)
	}
	if wrapped == hooks {
		t.Fatal("WrapWithJournal returned the original hooks; journal is not active")
	}
	evm := vm.NewEVM(vm.BlockContext{
		BlockNumber: big.NewInt(0),
		CanTransfer: func(vm.StateDB, common.Address, *uint256.Int) bool { return true },
		Transfer:    func(vm.StateDB, common.Address, common.Address, *uint256.Int, *params.Rules) {},
	}, sdb, nil, params.TestChainConfig, vm.Config{Tracer: wrapped})
	if _, _, err := evm.Call(common.Address{}, caller, nil, vm.NewGasBudget(3_000_000, 0), new(uint256.Int)); err != nil {
		t.Fatalf("call failed: %v", err)
	}

	if len(mux.entryGas) != 0 {
		t.Fatalf("mux entryGas stack not empty: %+v", mux.entryGas)
	}
	if len(v1Enters) != len(v2Enters) || len(v1Enters) == 0 {
		t.Fatalf("enter counts: v1=%d v2=%d", len(v1Enters), len(v2Enters))
	}
	for i := range v1Enters {
		if v1Enters[i] != v2Enters[i].Execution {
			t.Errorf("frame %d: V1 enter gas %d != V2 %d", i, v1Enters[i], v2Enters[i].Execution)
		}
	}
	if !slices.Equal(v1Exits, wantUsed) {
		t.Errorf("V1 exit gasUsed = %v, want %v (V2 exits %+v)", v1Exits, wantUsed, v2Exits)
	}
	if v1Ops != v2Ops || v1Ops == 0 {
		t.Errorf("opcode counts: v1=%d v2=%d", v1Ops, v2Ops)
	}
	if v1Faults != v2Faults || v1Faults == 0 {
		t.Errorf("fault counts: v1=%d v2=%d", v1Faults, v2Faults)
	}
}
