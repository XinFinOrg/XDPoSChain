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
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/eth/tracers"
	"github.com/XinFinOrg/XDPoSChain/params"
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
