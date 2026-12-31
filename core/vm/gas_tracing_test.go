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
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

// gasEvent is one gas change as a tracer observes it: the balance before and
// after the change in both dimensions, plus the reason.
type gasEvent struct {
	old, new           uint64
	oldState, newState uint64
	reason             tracing.GasChangeReason
}

// ev builds an event whose state dimension is zero, the only value it can take
// on this tree: the state dimension is never written before Amsterdam.
func ev(old, new uint64, reason tracing.GasChangeReason) gasEvent {
	return gasEvent{old: old, new: new, reason: reason}
}

// evs builds an event with both dimensions spelled out.
func evs(old, new, oldState, newState uint64, reason tracing.GasChangeReason) gasEvent {
	return gasEvent{old: old, new: new, oldState: oldState, newState: newState, reason: reason}
}

// runGasEvents executes a call from a fresh EVM and returns the observed gas
// changes in order, from a tracer that registers exactly one hook variant.
func runGasEvents(t *testing.T, code map[common.Address][]byte, target common.Address, v2Only bool) []gasEvent {
	t.Helper()
	statedb := newCallGasTestStateDB(t)
	for addr, c := range code {
		statedb.SetCode(addr, c)
	}
	var events []gasEvent
	hooks := &tracing.Hooks{}
	if v2Only {
		hooks.OnGasChangeV2 = func(old, new tracing.Gas, reason tracing.GasChangeReason) {
			events = append(events, gasEvent{
				old: old.Execution, new: new.Execution,
				oldState: old.State, newState: new.State,
				reason: reason,
			})
		}
	} else {
		hooks.OnGasChange = func(old, new uint64, reason tracing.GasChangeReason) {
			events = append(events, ev(old, new, reason))
		}
	}
	evm := newCallGasTestEVM(t, statedb, params.Rules{IsEIP150: true, IsEIP158: true})
	evm.Config.Tracer = hooks
	if _, _, err := evm.Call(common.Address{}, target, nil, NewGasBudget(100_000, 0), new(uint256.Int)); err != nil {
		t.Fatalf("call failed: %v", err)
	}
	return events
}

// checkGasEvents compares the events one by one, so a wrong balance, a
// reordered stream and a state dimension carrying a value all fail here.
func checkGasEvents(t *testing.T, what string, have, want []gasEvent) {
	t.Helper()
	if len(have) != len(want) {
		t.Fatalf("%s: have %d events, want %d (all: %v)", what, len(have), len(want), have)
	}
	for i := range want {
		if have[i] != want[i] {
			t.Fatalf("%s: event %d: have %+v, want %+v (all: %v)", what, i, have[i], want[i], have)
		}
	}
}

// TestGasTracingV2MatchesV1 pins the gas change stream a V2-only tracer and a
// V1-only tracer observe across a call and a nested call: the same ordered
// (old, new, reason) records, with no state dimension. The stream is spelled
// out verbatim, so a call site reporting wrong balances, a V2 event carrying
// state gas, and a mistake landing identically in both paths all fail.
func TestGasTracingV2MatchesV1(t *testing.T) {
	t.Run("call", func(t *testing.T) {
		callee := common.HexToAddress("0xc0de")
		code := map[common.Address][]byte{
			callee: {byte(PUSH1), 0x01, byte(POP), byte(STOP)},
		}
		// PUSH1 (3), POP (2), STOP (0), then the leftover returns to the caller.
		want := []gasEvent{
			ev(0, 100_000, tracing.GasChangeCallInitialBalance),
			ev(100_000, 99_997, tracing.GasChangeCallOpCode),
			ev(99_997, 99_995, tracing.GasChangeCallOpCode),
			ev(99_995, 99_995, tracing.GasChangeCallOpCode),
			ev(99_995, 0, tracing.GasChangeCallLeftOverReturned),
		}
		checkGasEvents(t, "V1", runGasEvents(t, code, callee, false), want)
		checkGasEvents(t, "V2", runGasEvents(t, code, callee, true), want)
	})
	t.Run("nested call", func(t *testing.T) {
		parent := common.HexToAddress("0xaaaa")
		child := common.HexToAddress("0xbbbb")
		callChild := []byte{byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH20)}
		callChild = append(callChild, child.Bytes()...)
		callChild = append(callChild, byte(GAS), byte(CALL), byte(POP), byte(STOP))
		code := map[common.Address][]byte{
			parent: callChild,
			child:  {byte(PUSH1), 0x01, byte(POP), byte(STOP)},
		}
		// Six PUSHes and GAS, then CALL: the cold child costs 2600 on top of
		// the 95859 it gets forwarded. The child hands its leftover back, the
		// caller is refunded, and the frame then closes at zero.
		want := []gasEvent{
			ev(0, 100_000, tracing.GasChangeCallInitialBalance),
			ev(100_000, 99_997, tracing.GasChangeCallOpCode),
			ev(99_997, 99_994, tracing.GasChangeCallOpCode),
			ev(99_994, 99_991, tracing.GasChangeCallOpCode),
			ev(99_991, 99_988, tracing.GasChangeCallOpCode),
			ev(99_988, 99_985, tracing.GasChangeCallOpCode),
			ev(99_985, 99_982, tracing.GasChangeCallOpCode),
			ev(99_982, 99_980, tracing.GasChangeCallOpCode),
			ev(99_980, 1_521, tracing.GasChangeCallOpCode),
			ev(0, 95_859, tracing.GasChangeCallInitialBalance),
			ev(95_859, 95_856, tracing.GasChangeCallOpCode),
			ev(95_856, 95_854, tracing.GasChangeCallOpCode),
			ev(95_854, 95_854, tracing.GasChangeCallOpCode),
			ev(95_854, 0, tracing.GasChangeCallLeftOverReturned),
			ev(1_521, 97_375, tracing.GasChangeCallLeftOverRefunded),
			ev(97_375, 97_373, tracing.GasChangeCallOpCode),
			ev(97_373, 97_373, tracing.GasChangeCallOpCode),
			ev(97_373, 0, tracing.GasChangeCallLeftOverReturned),
		}
		checkGasEvents(t, "V1", runGasEvents(t, code, parent, false), want)
		checkGasEvents(t, "V2", runGasEvents(t, code, parent, true), want)
	})
}

// runGasSite runs fn against a fresh EVM and returns the gas events a tracer
// that registers exactly one hook variant observed, in order.
func runGasSite(t *testing.T, v2Only bool, fn func(evm *EVM, statedb StateDB)) []gasEvent {
	t.Helper()
	var events []gasEvent
	hooks := &tracing.Hooks{}
	if v2Only {
		hooks.OnGasChangeV2 = func(old, new tracing.Gas, reason tracing.GasChangeReason) {
			events = append(events, gasEvent{
				old: old.Execution, new: new.Execution,
				oldState: old.State, newState: new.State,
				reason: reason,
			})
		}
	} else {
		hooks.OnGasChange = func(old, new uint64, reason tracing.GasChangeReason) {
			events = append(events, ev(old, new, reason))
		}
	}
	statedb := newCallGasTestStateDB(t)
	evm := newCallGasTestEVM(t, statedb, params.Rules{IsEIP150: true, IsEIP158: true})
	evm.Config.Tracer = hooks
	fn(evm, statedb)
	return events
}

// TestGasTracingV2CallSites pins the ordered gas stream of the call sites the
// successful-call test above does not reach: the four failing call entry
// points, the precompiled contract, the creation path and the contract-address
// collision. Each site is spelled out verbatim for both hook variants, so a
// site that stops dispatching to V2 or reports a wrong balance fails here.
func TestGasTracingV2CallSites(t *testing.T) {
	caller := common.HexToAddress("0xaaaa")
	callee := common.HexToAddress("0xcccc")
	initcode := []byte{byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(RETURN)}
	failing := []gasEvent{
		ev(0, 100_000, tracing.GasChangeCallInitialBalance),
		ev(100_000, 100_000, tracing.GasChangeCallOpCode),
		ev(100_000, 0, tracing.GasChangeCallFailedExecution),
	}
	cases := []struct {
		name string
		fn   func(evm *EVM, statedb StateDB)
		want []gasEvent
	}{
		{
			"Call", func(evm *EVM, statedb StateDB) {
				statedb.SetCode(callee, []byte{0xfe})
				evm.Call(caller, callee, nil, NewGasBudget(100_000, 0), new(uint256.Int))
			}, failing,
		},
		{
			"CallCode", func(evm *EVM, statedb StateDB) {
				statedb.SetCode(callee, []byte{0xfe})
				evm.CallCode(caller, callee, nil, NewGasBudget(100_000, 0), new(uint256.Int))
			}, failing,
		},
		{
			"DelegateCall", func(evm *EVM, statedb StateDB) {
				statedb.SetCode(callee, []byte{0xfe})
				evm.DelegateCall(caller, caller, callee, nil, NewGasBudget(100_000, 0), new(uint256.Int))
			}, failing,
		},
		{
			"StaticCall", func(evm *EVM, statedb StateDB) {
				statedb.SetCode(callee, []byte{0xfe})
				evm.StaticCall(caller, callee, nil, NewGasBudget(100_000, 0))
			}, failing,
		},
		{
			"precompiled contract", func(evm *EVM, statedb StateDB) {
				evm.Call(caller, common.BytesToAddress([]byte{0x01}), nil, NewGasBudget(100_000, 0), new(uint256.Int))
			},
			[]gasEvent{
				ev(0, 100_000, tracing.GasChangeCallInitialBalance),
				ev(100_000, 97_000, tracing.GasChangeCallPrecompiledContract),
				ev(97_000, 0, tracing.GasChangeCallLeftOverReturned),
			},
		},
		{
			"creation", func(evm *EVM, statedb StateDB) {
				evm.Create(caller, initcode, NewGasBudget(100_000, 0), new(uint256.Int))
			},
			[]gasEvent{
				ev(0, 100_000, tracing.GasChangeCallInitialBalance),
				ev(100_000, 99_997, tracing.GasChangeCallOpCode),
				ev(99_997, 99_994, tracing.GasChangeCallOpCode),
				ev(99_994, 99_994, tracing.GasChangeCallOpCode),
				ev(99_994, 99_994, tracing.GasChangeCallCodeStorage),
				ev(99_994, 0, tracing.GasChangeCallLeftOverReturned),
			},
		},
		{
			"address collision", func(evm *EVM, statedb StateDB) {
				addr := crypto.CreateAddress(caller, statedb.GetNonce(caller))
				statedb.SetNonce(addr, 1, tracing.NonceChangeNewContract)
				evm.Create(caller, initcode, NewGasBudget(100_000, 0), new(uint256.Int))
			},
			[]gasEvent{
				ev(0, 100_000, tracing.GasChangeCallInitialBalance),
				ev(100_000, 0, tracing.GasChangeCallFailedExecution),
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checkGasEvents(t, "V1", runGasSite(t, false, tc.fn), tc.want)
			checkGasEvents(t, "V2", runGasSite(t, true, tc.fn), tc.want)
		})
	}
}

// zeroState copies a stream with the state dimension cleared, the view a V1
// hook gets from the dispatcher's fallback.
func zeroState(events []gasEvent) []gasEvent {
	out := make([]gasEvent, len(events))
	for i, e := range events {
		out[i] = gasEvent{old: e.old, new: e.new, reason: e.reason}
	}
	return out
}

// TestGasTracingV2CarriesStateDimension pins that a budget handed to an
// exported entry point keeps its state dimension through the frame begin/end
// events: the initial balance and a returned leftover carry the full vector,
// and a state-only leftover still produces its event.
func TestGasTracingV2CarriesStateDimension(t *testing.T) {
	caller := common.HexToAddress("0xaaaa")
	callee := common.HexToAddress("0xcccc")
	budget := GasBudget{ExecutionGas: 100_000, StateGas: 7}
	initcode := []byte{byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(RETURN)}
	failing := []gasEvent{
		evs(0, 100_000, 0, 7, tracing.GasChangeCallInitialBalance),
		evs(100_000, 100_000, 7, 7, tracing.GasChangeCallOpCode),
		evs(100_000, 0, 7, 7, tracing.GasChangeCallFailedExecution),
		evs(0, 0, 7, 0, tracing.GasChangeCallLeftOverReturned),
	}
	cases := []struct {
		name string
		fn   func(evm *EVM, statedb StateDB)
		want []gasEvent
	}{
		{
			"Call", func(evm *EVM, statedb StateDB) {
				statedb.SetCode(callee, []byte{byte(PUSH1), 0x01, byte(POP), byte(STOP)})
				evm.Call(caller, callee, nil, budget, new(uint256.Int))
			},
			[]gasEvent{
				evs(0, 100_000, 0, 7, tracing.GasChangeCallInitialBalance),
				evs(100_000, 99_997, 7, 7, tracing.GasChangeCallOpCode),
				evs(99_997, 99_995, 7, 7, tracing.GasChangeCallOpCode),
				evs(99_995, 99_995, 7, 7, tracing.GasChangeCallOpCode),
				evs(99_995, 0, 7, 0, tracing.GasChangeCallLeftOverReturned),
			},
		},
		{
			"CallCode", func(evm *EVM, statedb StateDB) {
				statedb.SetCode(callee, []byte{0xfe})
				evm.CallCode(caller, callee, nil, budget, new(uint256.Int))
			}, failing,
		},
		{
			"DelegateCall", func(evm *EVM, statedb StateDB) {
				statedb.SetCode(callee, []byte{0xfe})
				evm.DelegateCall(caller, caller, callee, nil, budget, new(uint256.Int))
			}, failing,
		},
		{
			"StaticCall", func(evm *EVM, statedb StateDB) {
				statedb.SetCode(callee, []byte{0xfe})
				evm.StaticCall(caller, callee, nil, budget)
			}, failing,
		},
		{
			"creation", func(evm *EVM, statedb StateDB) {
				evm.Create(caller, initcode, budget, new(uint256.Int))
			},
			[]gasEvent{
				evs(0, 100_000, 0, 7, tracing.GasChangeCallInitialBalance),
				evs(100_000, 99_997, 7, 7, tracing.GasChangeCallOpCode),
				evs(99_997, 99_994, 7, 7, tracing.GasChangeCallOpCode),
				evs(99_994, 99_994, 7, 7, tracing.GasChangeCallOpCode),
				evs(99_994, 99_994, 7, 7, tracing.GasChangeCallCodeStorage),
				evs(99_994, 0, 7, 0, tracing.GasChangeCallLeftOverReturned),
			},
		},
		{
			"state-only leftover", func(evm *EVM, statedb StateDB) {
				evm.Call(caller, common.HexToAddress("0xdead"), nil, GasBudget{StateGas: 7}, new(uint256.Int))
			},
			[]gasEvent{
				evs(0, 0, 0, 7, tracing.GasChangeCallInitialBalance),
				evs(0, 0, 7, 0, tracing.GasChangeCallLeftOverReturned),
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checkGasEvents(t, "V1", runGasSite(t, false, tc.fn), zeroState(tc.want))
			checkGasEvents(t, "V2", runGasSite(t, true, tc.fn), tc.want)
		})
	}
}

// TestGasTracingV2OpcodeStateCharge pins that an opcode paying state gas
// reports the reservoir movement. The old side is the budget before the
// charge, so the event exposes the debit; reconstructing the result from the
// execution cost would repeat the post-charge reservoir on both sides and hide
// it.
func TestGasTracingV2OpcodeStateCharge(t *testing.T) {
	var events []gasEvent
	hooks := &tracing.Hooks{
		OnGasChangeV2: func(old, new tracing.Gas, reason tracing.GasChangeReason) {
			events = append(events, gasEvent{
				old: old.Execution, new: new.Execution,
				oldState: old.State, newState: new.State,
				reason: reason,
			})
		},
	}
	statedb := newCallGasTestStateDB(t)
	target := common.HexToAddress("0xcccc")
	// PUSH1 1, PUSH1 0, SSTORE: a cold write of a new slot.
	statedb.SetCode(target, []byte{byte(PUSH1), 0x01, byte(PUSH1), 0x00, byte(SSTORE), byte(STOP)})

	evm := newCallGasTestEVM(t, statedb, params.Rules{IsEIP150: true, IsEIP158: true, IsBerlin: true, IsAmsterdam: true})
	evm.Config.Tracer = hooks
	evm.Context.CostPerStateByte = params.CostPerStateByte

	const stateBudget = 150_000
	if _, _, err := evm.Call(common.Address{}, target, nil, NewGasBudget(100_000, stateBudget), new(uint256.Int)); err != nil {
		t.Fatalf("call failed: %v", err)
	}
	var sstore *gasEvent
	for i := range events {
		if events[i].reason != tracing.GasChangeCallOpCode {
			continue
		}
		if events[i].oldState != events[i].newState {
			if sstore != nil {
				t.Fatalf("multiple state-charging opcodes: %v", events)
			}
			sstore = &events[i]
		}
	}
	if sstore == nil {
		t.Fatalf("no opcode event reported the state charge: %v", events)
	}
	charged := uint64(params.StorageCreationSize * params.CostPerStateByte)
	if sstore.oldState != stateBudget || sstore.newState != stateBudget-charged {
		t.Errorf("state dimension: have %d -> %d, want %d -> %d", sstore.oldState, sstore.newState, stateBudget, stateBudget-charged)
	}
	if sstore.reason != tracing.GasChangeCallOpCode {
		t.Errorf("reason mismatch: have %v, want %v", sstore.reason, tracing.GasChangeCallOpCode)
	}
	if sstore.new >= sstore.old {
		t.Errorf("execution dimension did not move: %d -> %d", sstore.old, sstore.new)
	}
}

// TestCaptureTopFrameHaltSkipsUnchangedTracingBalances pins that the synthetic
// top-frame halt compares the tracing balances, not the internal usage
// counters: a rejection whose two dimensions end where they started emits no
// zero-value failed-execution event, but still enters and exits once.
func TestCaptureTopFrameHaltSkipsUnchangedTracingBalances(t *testing.T) {
	statedb := newCallGasTestStateDB(t)
	evm := newCallGasTestEVM(t, statedb, params.Rules{IsEIP150: true, IsEIP158: true})
	var (
		events        []gasEvent
		enters, exits int
	)
	evm.Config.Tracer = &tracing.Hooks{
		OnEnter: func(int, byte, common.Address, common.Address, []byte, uint64, *big.Int) { enters++ },
		OnExit:  func(int, []byte, uint64, error, bool) { exits++ },
		OnGasChangeV2: func(old, next tracing.Gas, reason tracing.GasChangeReason) {
			events = append(events, gasEvent{
				old: old.Execution, new: next.Execution,
				oldState: old.State, newState: next.State,
				reason: reason,
			})
		},
	}
	entry := NewGasBudget(100_000, 7)
	exit := entry
	exit.UsedExecutionGas = 5
	exit.UsedStateGas = 3
	evm.CaptureTopFrameHalt(CALL, common.Address{}, common.HexToAddress("0xdead"), nil, entry, exit, new(big.Int), ErrOutOfGas)

	want := []gasEvent{
		evs(100_000, 0, 7, 0, tracing.GasChangeTxGasForwarded),
		evs(0, 100_000, 0, 7, tracing.GasChangeCallInitialBalance),
		evs(100_000, 0, 7, 0, tracing.GasChangeCallLeftOverReturned),
		evs(0, 100_000, 0, 7, tracing.GasChangeCallLeftOverRefunded),
	}
	checkGasEvents(t, "halt", events, want)
	if enters != 1 || exits != 1 {
		t.Errorf("trace frames: %d enter, %d exit; want one balanced top-level frame", enters, exits)
	}
}

// TestCaptureTopFrameHaltSkipsZeroForwardedDebit pins that a halt with an empty
// entry budget emits no zero-to-zero GasChangeTxGasForwarded event.
func TestCaptureTopFrameHaltSkipsZeroForwardedDebit(t *testing.T) {
	statedb := newCallGasTestStateDB(t)
	evm := newCallGasTestEVM(t, statedb, params.Rules{IsEIP150: true, IsEIP158: true})
	var events []gasEvent
	evm.Config.Tracer = &tracing.Hooks{
		OnGasChangeV2: func(old, next tracing.Gas, reason tracing.GasChangeReason) {
			events = append(events, gasEvent{
				old: old.Execution, new: next.Execution,
				oldState: old.State, newState: next.State,
				reason: reason,
			})
		},
	}
	evm.CaptureTopFrameHalt(CALL, common.Address{}, common.HexToAddress("0xdead"), nil, GasBudget{}, GasBudget{}, new(big.Int), ErrOutOfGas)
	for _, event := range events {
		if event.reason == tracing.GasChangeTxGasForwarded {
			t.Fatalf("zero-budget halt emitted forwarded debit: %+v", events)
		}
	}
}

// TestCaptureTopFrameHaltStateRollback pins that a halt reports the state
// reservoir change together with the execution gas it burns in the
// failed-execution movement.
func TestCaptureTopFrameHaltStateRollback(t *testing.T) {
	tests := []struct {
		name        string
		entry, exit GasBudget
		want        []gasEvent
	}{
		{
			name:  "state refill",
			entry: NewGasBudget(100_000, 7),
			exit:  GasBudget{StateGas: 9},
			want: []gasEvent{
				evs(100_000, 0, 7, 0, tracing.GasChangeTxGasForwarded),
				evs(0, 100_000, 0, 7, tracing.GasChangeCallInitialBalance),
				evs(100_000, 0, 7, 9, tracing.GasChangeCallFailedExecution),
				evs(0, 0, 9, 0, tracing.GasChangeCallLeftOverReturned),
				evs(0, 0, 0, 9, tracing.GasChangeCallLeftOverRefunded),
			},
		},
		{
			name:  "reversed state refund",
			entry: NewGasBudget(100_000, 9),
			exit:  GasBudget{StateGas: 7},
			want: []gasEvent{
				evs(100_000, 0, 9, 0, tracing.GasChangeTxGasForwarded),
				evs(0, 100_000, 0, 9, tracing.GasChangeCallInitialBalance),
				evs(100_000, 0, 9, 7, tracing.GasChangeCallFailedExecution),
				evs(0, 0, 7, 0, tracing.GasChangeCallLeftOverReturned),
				evs(0, 0, 0, 7, tracing.GasChangeCallLeftOverRefunded),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			statedb := newCallGasTestStateDB(t)
			evm := newCallGasTestEVM(t, statedb, params.Rules{IsEIP150: true, IsEIP158: true})
			var events []gasEvent
			evm.Config.Tracer = &tracing.Hooks{
				OnGasChangeV2: func(old, next tracing.Gas, reason tracing.GasChangeReason) {
					events = append(events, gasEvent{
						old: old.Execution, new: next.Execution,
						oldState: old.State, newState: next.State,
						reason: reason,
					})
				},
			}
			evm.CaptureTopFrameHalt(CALL, common.Address{}, common.HexToAddress("0xdead"), nil, tt.entry, tt.exit, new(big.Int), ErrOutOfGas)
			checkGasEvents(t, "halt", events, tt.want)
		})
	}
}

// TestGasTracingV2FrameHooks pins that the V2 enter/exit and opcode/fault
// hooks take precedence over their V1 counterparts and carry the full gas
// vector.
func TestGasTracingV2FrameHooks(t *testing.T) {
	statedb := newCallGasTestStateDB(t)
	target := common.HexToAddress("0xcccc")
	statedb.SetCode(target, []byte{byte(PUSH1), 0x01, byte(POP), byte(STOP)})
	var (
		v1Enters, v2Enters int
		v1Exits, v2Exits   int
		v1Opcodes          int
		v2Opcodes          int
		v2EnterGas         tracing.Gas
		v2ExitGas          tracing.Gas
	)
	hooks := &tracing.Hooks{
		OnEnter: func(int, byte, common.Address, common.Address, []byte, uint64, *big.Int) { v1Enters++ },
		OnEnterV2: func(_ int, _ byte, _, _ common.Address, _ []byte, gas tracing.Gas, _ *big.Int) {
			v2Enters++
			v2EnterGas = gas
		},
		OnExit: func(int, []byte, uint64, error, bool) { v1Exits++ },
		OnExitV2: func(_ int, _ []byte, gasLeft tracing.Gas, _ error, _ bool) {
			v2Exits++
			v2ExitGas = gasLeft
		},
		OnOpcode: func(uint64, byte, uint64, uint64, tracing.OpContext, []byte, int, error) { v1Opcodes++ },
		OnOpcodeV2: func(uint64, byte, tracing.Gas, tracing.OpCost, tracing.OpContext, []byte, int, error) {
			v2Opcodes++
		},
	}
	evm := newCallGasTestEVM(t, statedb, params.Rules{IsEIP150: true, IsEIP158: true})
	evm.Config.Tracer = hooks
	if _, _, err := evm.Call(common.Address{}, target, nil, NewGasBudget(100_000, 7), new(uint256.Int)); err != nil {
		t.Fatalf("call failed: %v", err)
	}
	if v1Enters != 0 || v1Exits != 0 || v1Opcodes != 0 {
		t.Fatalf("V1 hooks called alongside V2: enters=%d exits=%d opcodes=%d", v1Enters, v1Exits, v1Opcodes)
	}
	if v2Enters != 1 || v2Exits != 1 {
		t.Fatalf("V2 frame hooks: enters=%d exits=%d, want 1 each", v2Enters, v2Exits)
	}
	if v2EnterGas != (tracing.Gas{Execution: 100_000, State: 7}) {
		t.Fatalf("V2 enter gas = %+v, want <100000,7>", v2EnterGas)
	}
	if v2ExitGas != (tracing.Gas{Execution: 99_995, State: 7}) {
		t.Fatalf("V2 exit gas = %+v, want <99995,7>", v2ExitGas)
	}
	if v2Opcodes != 3 {
		t.Fatalf("V2 opcode hooks = %d, want 3 (PUSH1, POP, STOP)", v2Opcodes)
	}

	// A fault is reported through OnFaultV2, not the V1 hook.
	v1Faults, v2Faults := 0, 0
	faultState := newCallGasTestStateDB(t)
	faultState.SetCode(target, []byte{0xfe})
	faultEVM := newCallGasTestEVM(t, faultState, params.Rules{IsEIP150: true, IsEIP158: true})
	faultEVM.Config.Tracer = &tracing.Hooks{
		OnOpcodeV2: func(uint64, byte, tracing.Gas, tracing.OpCost, tracing.OpContext, []byte, int, error) {},
		OnFault:    func(uint64, byte, uint64, uint64, tracing.OpContext, int, error) { v1Faults++ },
		OnFaultV2:  func(uint64, byte, tracing.Gas, tracing.OpCost, tracing.OpContext, int, error) { v2Faults++ },
	}
	var invalid *ErrInvalidOpCode
	if _, _, err := faultEVM.Call(common.Address{}, target, nil, NewGasBudget(100_000, 0), new(uint256.Int)); !errors.As(err, &invalid) {
		t.Fatalf("call error = %v, want ErrInvalidOpCode", err)
	}
	if v1Faults != 0 || v2Faults != 1 {
		t.Fatalf("fault hooks: V1=%d V2=%d, want 0 and 1", v1Faults, v2Faults)
	}
}

// TestGasTracingStateGasRepaid pins that merging a child which refilled state
// gas repays the caller's execution gas spill as a separate StateGasRepaid
// movement after the leftover refund.
func TestGasTracingStateGasRepaid(t *testing.T) {
	caller := common.HexToAddress("0xaaaa")
	child := common.HexToAddress("0xbbbb")
	setSlot0 := []byte{byte(PUSH1), 0x01, byte(PUSH1), 0x00, byte(SSTORE)}
	clrSlot0 := []byte{byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(SSTORE)}
	callChild := []byte{
		byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00,
		byte(PUSH20),
	}
	callChild = append(callChild, child.Bytes()...)
	callChild = append(callChild, byte(GAS), byte(DELEGATECALL), byte(POP), byte(STOP))

	statedb := newCallGasTestStateDB(t)
	statedb.SetCode(caller, append(setSlot0, callChild...))
	statedb.SetCode(child, append(clrSlot0, byte(STOP)))

	var events []gasEvent
	hooks := &tracing.Hooks{
		OnGasChangeV2: func(old, new tracing.Gas, reason tracing.GasChangeReason) {
			events = append(events, gasEvent{
				old: old.Execution, new: new.Execution,
				oldState: old.State, newState: new.State,
				reason: reason,
			})
		},
	}
	evm := newCallGasTestEVM(t, statedb, params.Rules{IsEIP150: true, IsEIP158: true, IsBerlin: true, IsAmsterdam: true})
	evm.Config.Tracer = hooks
	evm.Context.CostPerStateByte = params.CostPerStateByte
	if _, _, err := evm.Call(common.Address{}, caller, nil, NewGasBudget(400_000, 0), new(uint256.Int)); err != nil {
		t.Fatalf("call failed: %v", err)
	}
	idx := -1
	for i, e := range events {
		if e.reason == tracing.GasChangeStateGasRepaid {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.Fatalf("no GasChangeStateGasRepaid event in %v", events)
	}
	e := events[idx]
	if e.oldState <= e.newState || e.new <= e.old {
		t.Fatalf("StateGasRepaid event %+v does not move state gas into execution gas", e)
	}
	if e.new-e.old != e.oldState-e.newState {
		t.Fatalf("StateGasRepaid event %+v does not conserve total gas", e)
	}
	if idx == 0 || events[idx-1].reason != tracing.GasChangeCallLeftOverRefunded {
		t.Fatalf("StateGasRepaid not preceded by CallLeftOverRefunded: %v", events)
	}
}

// TestGasTracingFrameRevertRefundsState pins that a reverting frame whose
// state-gas refund changes its budget reports it as RefundRevertedState.
func TestGasTracingFrameRevertRefundsState(t *testing.T) {
	caller := common.HexToAddress("0xaaaa")
	child := common.HexToAddress("0xbbbb")
	setSlot0 := []byte{byte(PUSH1), 0x01, byte(PUSH1), 0x00, byte(SSTORE), byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(REVERT)}
	callChild := []byte{
		byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(PUSH1), 0x00,
		byte(PUSH20),
	}
	callChild = append(callChild, child.Bytes()...)
	callChild = append(callChild, byte(GAS), byte(CALL), byte(POP), byte(STOP))

	statedb := newCallGasTestStateDB(t)
	statedb.SetCode(caller, callChild)
	statedb.SetCode(child, setSlot0)

	var events []gasEvent
	hooks := &tracing.Hooks{
		OnGasChangeV2: func(old, new tracing.Gas, reason tracing.GasChangeReason) {
			events = append(events, gasEvent{
				old: old.Execution, new: new.Execution,
				oldState: old.State, newState: new.State,
				reason: reason,
			})
		},
	}
	evm := newCallGasTestEVM(t, statedb, params.Rules{IsEIP150: true, IsEIP158: true, IsBerlin: true, IsAmsterdam: true})
	evm.Config.Tracer = hooks
	evm.Context.CostPerStateByte = params.CostPerStateByte
	if _, _, err := evm.Call(common.Address{}, caller, nil, NewGasBudget(400_000, 0), new(uint256.Int)); err != nil {
		t.Fatalf("call failed: %v", err)
	}
	found := false
	for _, e := range events {
		if e.reason == tracing.GasChangeRefundRevertedState {
			found = true
			if e.new <= e.old {
				t.Fatalf("RefundRevertedState event %+v does not restore execution gas", e)
			}
		}
	}
	if !found {
		t.Fatalf("no GasChangeRefundRevertedState event in %v", events)
	}
}
