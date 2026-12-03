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
	"math"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

func TestGasCostsSumAndString(t *testing.T) {
	costs := GasCosts{RegularGas: 7, StateGas: 5}
	if got := costs.Sum(); got != 12 {
		t.Errorf("Sum: have %d, want 12", got)
	}
	if got := costs.String(); got != "<7,5>" {
		t.Errorf("String: have %q, want %q", got, "<7,5>")
	}
	var zero GasCosts
	if got := zero.Sum(); got != 0 {
		t.Errorf("zero Sum: have %d, want 0", got)
	}
	if got := zero.String(); got != "<0,0>" {
		t.Errorf("zero String: have %q, want %q", got, "<0,0>")
	}
}

func TestGasBudget(t *testing.T) {
	budget := NewGasBudget(100, 10)
	if budget.RegularGas != 100 || budget.StateGas != 10 {
		t.Fatalf("NewGasBudget: have %v, want <100,10>", budget)
	}
	if !budget.CanAfford(GasCosts{RegularGas: 100}) {
		t.Error("CanAfford: exactly covered regular cost rejected")
	}
	if budget.CanAfford(GasCosts{RegularGas: 101}) {
		t.Error("CanAfford: uncovered regular cost accepted")
	}
	// State gas above the reservoir spills into regular gas.
	if !budget.CanAfford(GasCosts{RegularGas: 95, StateGas: 15}) {
		t.Error("CanAfford: spillover within the regular balance rejected")
	}
	if budget.CanAfford(GasCosts{RegularGas: 95, StateGas: 16}) {
		t.Error("CanAfford: spillover above the regular balance accepted")
	}
	if prior, ok := budget.Charge(GasCosts{RegularGas: 100}); !ok || prior.RegularGas != 100 || budget.RegularGas != 0 {
		t.Errorf("Charge exact: prior %v, ok %v, left %d", prior, ok, budget.RegularGas)
	}

	insufficient := NewGasBudget(99, 0)
	if prior, ok := insufficient.Charge(GasCosts{RegularGas: 100}); ok || prior.RegularGas != 99 || insufficient.RegularGas != 99 {
		t.Errorf("Charge short: prior %v, ok %v, left %d", prior, ok, insufficient.RegularGas)
	}
	withState := GasBudget{RegularGas: 1, StateGas: 1000}
	if _, ok := withState.Charge(GasCosts{RegularGas: 2}); ok {
		t.Error("Charge: state gas covered a regular shortfall")
	}

	// Charge debits the reservoir first and only spills the excess.
	spill := NewGasBudget(100, 10)
	prior, ok := spill.Charge(GasCosts{RegularGas: 5, StateGas: 12})
	if !ok {
		t.Fatal("Charge with spillover failed")
	}
	if prior.RegularGas != 100 || prior.StateGas != 10 {
		t.Errorf("Charge pre-charge budget mismatch: %v", prior)
	}
	if spill.RegularGas != 93 || spill.StateGas != 0 {
		t.Errorf("Charge with spillover: have %v, want <93,0>", spill)
	}
	if spill.UsedRegularGas != 5 || spill.UsedStateGas != 12 {
		t.Errorf("Charge usage mismatch: regular %d state %d", spill.UsedRegularGas, spill.UsedStateGas)
	}

	// Used is two-dimensional: the reservoir counts as much as regular gas.
	start := GasBudget{RegularGas: 100, StateGas: 50}
	end := GasBudget{RegularGas: 70, StateGas: 30}
	if used := end.Used(start); used != 50 {
		t.Errorf("Used: have %d, want 50", used)
	}

	// RefundState credits the reservoir and decrements the signed counter.
	refund := GasBudget{RegularGas: 10, StateGas: 0, UsedStateGas: 64}
	refund.RefundState(64)
	if refund.StateGas != 64 || refund.UsedStateGas != 0 {
		t.Errorf("RefundState: have %v", refund)
	}

	// Forward drains regular and the whole reservoir into the child.
	parent := NewGasBudget(100, 30)
	child := parent.Forward(40)
	if parent.RegularGas != 60 || parent.StateGas != 0 || parent.UsedRegularGas != 40 {
		t.Errorf("Forward parent: have %v", parent)
	}
	if child.RegularGas != 40 || child.StateGas != 30 {
		t.Errorf("Forward child: have %v", child)
	}
	all := NewGasBudget(70, 5)
	if child := all.ForwardAll(); child.RegularGas != 70 || child.StateGas != 5 || all.RegularGas != 0 {
		t.Errorf("ForwardAll: child %v parent %v", child, all)
	}

	// Absorb reclaims the unused regular gas and the child reservoir.
	caller := GasBudget{RegularGas: 100, UsedRegularGas: 40}
	leftover := GasBudget{RegularGas: 25, StateGas: 7, UsedRegularGas: 15, UsedStateGas: 3}
	caller.Absorb(leftover, 40)
	if caller.RegularGas != 125 || caller.StateGas != 7 {
		t.Errorf("Absorb balance: have %v", caller)
	}
	if caller.UsedRegularGas != 15 || caller.UsedStateGas != 3 {
		t.Errorf("Absorb usage: have regular %d state %d", caller.UsedRegularGas, caller.UsedStateGas)
	}

	// Exit forms.
	success := GasBudget{RegularGas: 5, StateGas: 6, UsedRegularGas: 9, UsedStateGas: -2}
	if got := success.ExitSuccess(); got != success {
		t.Errorf("ExitSuccess: have %v, want %v", got, success)
	}
	revert := GasBudget{RegularGas: 15, StateGas: 0, UsedRegularGas: 4, UsedStateGas: 6}
	if got := revert.ExitRevert(); got.StateGas != 6 || got.UsedStateGas != 0 || got.RegularGas != 15 {
		t.Errorf("ExitRevert: have %v", got)
	}
	halt := GasBudget{RegularGas: 9, StateGas: 20, UsedRegularGas: 3, UsedStateGas: 0}
	if got := halt.ExitHalt(20); got.RegularGas != 0 || got.StateGas != 20 || got.UsedRegularGas != 12 {
		t.Errorf("ExitHalt: have %v", got)
	}

	for _, tc := range []struct {
		name   string
		budget GasBudget
		want   bool
	}{
		{"zero", GasBudget{}, true},
		{"regular only", GasBudget{RegularGas: 3}, false},
		{"state only", GasBudget{StateGas: 5}, false},
		{"both", GasBudget{RegularGas: 3, StateGas: 5}, false},
	} {
		if got := tc.budget.IsZero(); got != tc.want {
			t.Errorf("IsZero %s: have %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestGasBudgetAsTracing(t *testing.T) {
	budget := GasBudget{RegularGas: 7, StateGas: 5}
	if got := budget.AsTracing(); got.Regular != 7 || got.State != 5 {
		t.Errorf("AsTracing: have %+v, want Regular 7, State 5", got)
	}
	var empty GasBudget
	if got := empty.AsTracing(); got.Regular != 0 || got.State != 0 {
		t.Errorf("zero AsTracing: have %+v, want empty", got)
	}
}

func TestGasCostsStateGasIsZero(t *testing.T) {
	target := common.HexToAddress("0xaa")
	rules := params.Rules{IsEIP150: true, IsEIP158: true}
	tests := []struct {
		name string
		fn   gasFunc
	}{
		{"memory copier", gasMcopy},
		{"sstore legacy", gasSStore},
		{"sstore eip-2200", gasSStoreEIP2200},
		{"sstore eip-2929", gasSStoreEIP2929},
		{"sload eip-2929", gasSLoadEIP2929},
		{"extcodecopy eip-2929", gasExtCodeCopyEIP2929},
		{"account check eip-2929", gasEip2929AccountCheck},
		{"log", makeGasLog(0)},
		{"keccak256", gasKeccak256},
		{"pure memory", pureMemoryGascost},
		{"create", gasCreate},
		{"create2", gasCreate2},
		{"create eip-3860", gasCreateEip3860},
		{"create2 eip-3860", gasCreate2Eip3860},
		{"exp frontier", gasExpFrontier},
		{"exp eip-158", gasExpEIP158},
		{"selfdestruct", gasSelfdestruct},
		{"selfdestruct eip-2929", gasSelfdestructEIP2929},
		{"call variant", gasCall},
		{"call variant eip-2929", gasCallEIP2929},
		{"call variant eip-7702", gasCallEIP7702},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			statedb := newCallGasTestStateDB(t)
			evm := newCallGasTestEVM(t, statedb, rules)
			contract := NewContract(common.Address{}, common.Address{}, new(uint256.Int), NewGasBudget(100000, 0), nil)
			stack := callGasTestStack(0, target, new(uint256.Int))
			defer returnStack(stack)

			costs, err := tt.fn(evm, contract, stack, NewMemory(), 0)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if costs.StateGas != 0 {
				t.Errorf("StateGas: have %d, want 0", costs.StateGas)
			}
			if costs.Sum() != costs.RegularGas {
				t.Errorf("Sum: have %d, want RegularGas %d", costs.Sum(), costs.RegularGas)
			}
		})
	}
}

// TestExitRevertKeepsUncappedReservoir pins that a state reservoir above
// MaxInt64 survives the signed usage adjustment. An uncapped eth_call can
// hand a frame MaxUint64 state gas; narrowing it through int64 used to clear
// the reservoir on REVERT.
func TestExitRevertKeepsUncappedReservoir(t *testing.T) {
	g := GasBudget{RegularGas: 100, StateGas: math.MaxUint64}
	if got := g.ExitRevert(); got.StateGas != math.MaxUint64 {
		t.Fatalf("ExitRevert state reservoir = %d, want %d", got.StateGas, uint64(math.MaxUint64))
	}
	// A signed refund is subtracted without narrowing the reservoir.
	g = GasBudget{StateGas: math.MaxUint64 - 100, UsedStateGas: -100}
	if got, want := g.ExitRevert().StateGas, uint64(math.MaxUint64-200); got != want {
		t.Fatalf("ExitRevert refunded reservoir = %d, want %d", got, want)
	}
	// ExitHalt applies the same unsigned adjustment and only burns the
	// spillover above the frame's initial reservoir.
	g = GasBudget{StateGas: math.MaxUint64 - 100, UsedStateGas: 100}
	got := g.ExitHalt(math.MaxUint64 - 10)
	if got.StateGas != math.MaxUint64-10 {
		t.Fatalf("ExitHalt state reservoir = %d, want %d", got.StateGas, uint64(math.MaxUint64-10))
	}
	if got.UsedRegularGas != 10 {
		t.Fatalf("ExitHalt burned regular gas = %d, want 10", got.UsedRegularGas)
	}
}
