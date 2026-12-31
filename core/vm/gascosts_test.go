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

func TestGasCostsString(t *testing.T) {
	costs := GasCosts{ExecutionGas: 7, StateGas: 5, StateGasRefill: 3}
	if got := costs.String(); got != "<7,5,refill=3>" {
		t.Errorf("String: have %q, want %q", got, "<7,5,refill=3>")
	}
	var zero GasCosts
	if got := zero.String(); got != "<0,0,refill=0>" {
		t.Errorf("zero String: have %q, want %q", got, "<0,0,refill=0>")
	}
}

func TestGasBudget(t *testing.T) {
	budget := NewGasBudget(100, 10)
	if budget.ExecutionGas != 100 || budget.StateGas != 10 {
		t.Fatalf("NewGasBudget: have %v, want <100,10>", budget)
	}
	// State gas above the reservoir spills into execution gas.
	probe := budget
	if _, ok := probe.Charge(GasCosts{ExecutionGas: 95, StateGas: 15}); !ok {
		t.Error("Charge: spillover within the execution balance rejected")
	}
	probe = budget
	if _, ok := probe.Charge(GasCosts{ExecutionGas: 95, StateGas: 16}); ok {
		t.Error("Charge: spillover above the execution balance accepted")
	}
	if prior, ok := budget.Charge(GasCosts{ExecutionGas: 100}); !ok || prior.ExecutionGas != 100 || budget.ExecutionGas != 0 {
		t.Errorf("Charge exact: prior %v, ok %v, left %d", prior, ok, budget.ExecutionGas)
	}

	insufficient := NewGasBudget(99, 0)
	if prior, ok := insufficient.Charge(GasCosts{ExecutionGas: 100}); ok || prior.ExecutionGas != 99 || insufficient.ExecutionGas != 99 {
		t.Errorf("Charge short: prior %v, ok %v, left %d", prior, ok, insufficient.ExecutionGas)
	}
	withState := GasBudget{ExecutionGas: 1, StateGas: 1000}
	if _, ok := withState.Charge(GasCosts{ExecutionGas: 2}); ok {
		t.Error("Charge: state gas covered an execution shortfall")
	}

	// Charge debits the reservoir first and only spills the excess.
	spill := NewGasBudget(100, 10)
	prior, ok := spill.Charge(GasCosts{ExecutionGas: 5, StateGas: 12})
	if !ok {
		t.Fatal("Charge with spillover failed")
	}
	if prior.ExecutionGas != 100 || prior.StateGas != 10 {
		t.Errorf("Charge pre-charge budget mismatch: %v", prior)
	}
	if spill.ExecutionGas != 93 || spill.StateGas != 0 || spill.Spilled != 2 {
		t.Errorf("Charge with spillover: have %v, want <93,0> with 2 borrowed", spill)
	}
	if spill.UsedExecutionGas != 5 || spill.UsedStateGas != 12 {
		t.Errorf("Charge usage mismatch: execution %d state %d", spill.UsedExecutionGas, spill.UsedStateGas)
	}

	// Used is two-dimensional: the reservoir counts as much as execution gas.
	start := GasBudget{ExecutionGas: 100, StateGas: 50}
	end := GasBudget{ExecutionGas: 70, StateGas: 30}
	if used := end.Used(start); used != 50 {
		t.Errorf("Used: have %d, want 50", used)
	}

	// RefundState credits the reservoir and decrements the signed counter.
	refund := GasBudget{ExecutionGas: 10, StateGas: 0, UsedStateGas: 64}
	refund.RefundState(64)
	if refund.StateGas != 64 || refund.UsedStateGas != 0 {
		t.Errorf("RefundState: have %v", refund)
	}

	// Forward drains execution and the whole reservoir into the child.
	parent := NewGasBudget(100, 30)
	child := parent.Forward(40)
	if parent.ExecutionGas != 60 || parent.StateGas != 0 || parent.UsedExecutionGas != 40 {
		t.Errorf("Forward parent: have %v", parent)
	}
	if child.ExecutionGas != 40 || child.StateGas != 30 {
		t.Errorf("Forward child: have %v", child)
	}
	all := NewGasBudget(70, 5)
	if child := all.ForwardAll(); child.ExecutionGas != 70 || child.StateGas != 5 || all.ExecutionGas != 0 {
		t.Errorf("ForwardAll: child %v parent %v", child, all)
	}

	// Absorb reclaims the unused execution gas and the child reservoir.
	caller := GasBudget{ExecutionGas: 100, UsedExecutionGas: 40}
	leftover := GasBudget{ExecutionGas: 25, StateGas: 7, UsedExecutionGas: 15, UsedStateGas: 3}
	caller.Absorb(leftover, nil)
	if caller.ExecutionGas != 125 || caller.StateGas != 7 {
		t.Errorf("Absorb balance: have %v", caller)
	}
	if caller.UsedExecutionGas != 15 || caller.UsedStateGas != 3 {
		t.Errorf("Absorb usage: have execution %d state %d", caller.UsedExecutionGas, caller.UsedStateGas)
	}

	// Exit forms.
	success := GasBudget{ExecutionGas: 5, StateGas: 6, UsedExecutionGas: 9, UsedStateGas: -2}
	if got := success.ExitSuccess(); got != success {
		t.Errorf("ExitSuccess: have %v, want %v", got, success)
	}
	revert := GasBudget{ExecutionGas: 15, StateGas: 0, UsedExecutionGas: 4, UsedStateGas: 6}
	if got := revert.ExitRevert(); got.StateGas != 6 || got.UsedStateGas != 0 || got.ExecutionGas != 15 {
		t.Errorf("ExitRevert: have %v", got)
	}
	halt := GasBudget{ExecutionGas: 9, StateGas: 20, UsedExecutionGas: 3, UsedStateGas: 0}
	if got := halt.ExitHalt(); got.ExecutionGas != 0 || got.StateGas != 20 || got.UsedExecutionGas != 12 {
		t.Errorf("ExitHalt: have %v", got)
	}

	for _, tc := range []struct {
		name   string
		budget GasBudget
		want   bool
	}{
		{"zero", GasBudget{}, true},
		{"execution only", GasBudget{ExecutionGas: 3}, false},
		{"state only", GasBudget{StateGas: 5}, false},
		{"both", GasBudget{ExecutionGas: 3, StateGas: 5}, false},
	} {
		if got := tc.budget.IsZero(); got != tc.want {
			t.Errorf("IsZero %s: have %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Absorb repays the caller's outstanding spill from the child's leftover
// reservoir before crediting it, mirroring an inline state-gas refund.
func TestAbsorbRepaysSpillBeforeReservoir(t *testing.T) {
	initial := NewGasBudget(1000, 0)
	b := initial
	b.ChargeState(150) // reservoir empty: all 150 borrowed from execution gas
	if b.Spilled != 150 || b.ExecutionGas != 850 {
		t.Fatalf("after charge: spilled=%d execution=%d, want 150/850", b.Spilled, b.ExecutionGas)
	}

	child := NewGasBudget(0, 0)
	child.RefundState(200) // a child refund hands 200 state gas back to the caller
	b.Absorb(child, nil)

	if b.Spilled != 0 {
		t.Fatalf("spilled = %d, want 0 (repaid from the child refund)", b.Spilled)
	}
	if b.ExecutionGas != 1000 || b.StateGas != 50 {
		t.Fatalf("execution=%d reservoir=%d, want 1000/50", b.ExecutionGas, b.StateGas)
	}
	if b.UsedStateGas != -50 {
		t.Fatalf("used state = %d, want -50", b.UsedStateGas)
	}
	assertBudgetSane(t, initial, b)
}

// AbsorbTransaction keeps the transaction's returned reservoir in the state
// dimension: a top-level halt burns only the execution gas, so the reservoir
// must not be converted into execution gas first.
func TestAbsorbTransactionKeepsReservoir(t *testing.T) {
	initial := NewGasBudget(1000, 0)
	b := initial
	b.ChargeState(150)            // intrinsic state all borrowed from execution gas
	b.RefundStateToReservoir(150) // e.g. an authorization refund
	if b.StateGas != 150 || b.Spilled != 150 {
		t.Fatalf("after refund: state=%d spilled=%d, want 150/150", b.StateGas, b.Spilled)
	}

	child := b.ForwardAll()
	child = child.ExitHalt() // top-level INVALID: the reservoir survives
	b.AbsorbTransaction(child, nil)

	if b.ExecutionGas != 0 || b.StateGas != 150 || b.Spilled != 150 {
		t.Fatalf("absorbed: execution=%d state=%d spilled=%d, want 0/150/150",
			b.ExecutionGas, b.StateGas, b.Spilled)
	}
	b.DrainExecution()
	if got := b.Used(initial); got != 850 {
		t.Fatalf("used = %d, want 850 (the refund must survive the halt)", got)
	}
}

// RefundStateExact reverses a recipient-creation charge by the amounts it
// debited from each dimension, leaving an earlier authorization spill in place
// instead of repaying it into execution gas for the halt drain.
func TestRefundStateExact(t *testing.T) {
	const (
		intrinsicExecution = 28_816
		execution          = 1_000
	)
	var (
		auth     = uint64(params.AccountCreationSize+params.AuthorizationCreationSize) * params.CostPerStateByte
		creation = uint64(params.AccountCreationSize) * params.CostPerStateByte
	)
	initial := NewGasBudget(intrinsicExecution+auth+execution, 0)
	b := initial
	b.ChargeState(auth)            // intrinsic auth state spills into execution
	b.RefundStateToReservoir(auth) // wrong-chain-ID authorization refund
	b.ChargeState(creation)        // recipient creation, paid from the reservoir

	child := b.ForwardAll()
	child = child.ExitHalt() // the precompile halts: execution gas burnt, reservoir kept
	b.AbsorbTransaction(child, nil)
	if b.Spilled != auth || b.StateGas != auth-creation || b.UsedStateGas != int64(creation) {
		t.Fatalf("after halt: spilled=%d state=%d used=%d, want %d/%d/%d",
			b.Spilled, b.StateGas, b.UsedStateGas, auth, auth-creation, creation)
	}

	// Undo only the creation charge: the authorization refund stays banked.
	b.RefundStateExact(creation, 0)
	if b.StateGas != auth || b.UsedStateGas != 0 || b.Spilled != auth {
		t.Fatalf("after refund: state=%d used=%d spilled=%d, want %d/0/%d",
			b.StateGas, b.UsedStateGas, b.Spilled, auth, auth)
	}
	b.DrainExecution()
	if got := b.Used(initial); got != intrinsicExecution+execution {
		t.Fatalf("used = %d, want %d (creation refunded, execution burnt)", got, intrinsicExecution+execution)
	}
	assertBudgetSane(t, initial, b)
}

// RefundStateToReservoir credits the refund to the state reservoir without
// repaying the execution gas borrowed for the original charge.
func TestRefundStateToReservoir(t *testing.T) {
	initial := NewGasBudget(1000, 0)
	b := initial
	b.ChargeState(150) // reservoir empty: all 150 borrowed from execution gas
	if b.ExecutionGas != 850 || b.StateGas != 0 || b.Spilled != 150 || b.UsedStateGas != 150 {
		t.Fatalf("after charge: execution=%d state=%d spilled=%d used=%d, want 850/0/150/150",
			b.ExecutionGas, b.StateGas, b.Spilled, b.UsedStateGas)
	}

	b.RefundStateToReservoir(150)
	if b.ExecutionGas != 850 {
		t.Fatalf("execution gas = %d, want 850 (spill not repaid)", b.ExecutionGas)
	}
	if b.StateGas != 150 || b.UsedStateGas != 0 || b.Spilled != 150 {
		t.Fatalf("state=%d used=%d spilled=%d, want 150/0/150", b.StateGas, b.UsedStateGas, b.Spilled)
	}
	assertBudgetSane(t, initial, b)
}

func TestGasBudgetAsTracing(t *testing.T) {
	budget := GasBudget{ExecutionGas: 7, StateGas: 5}
	if got := budget.AsTracing(); got.Execution != 7 || got.State != 5 {
		t.Errorf("AsTracing: have %+v, want Execution 7, State 5", got)
	}
	var empty GasBudget
	if got := empty.AsTracing(); got.Execution != 0 || got.State != 0 {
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
			if costs.StateGasRefill != 0 {
				t.Errorf("StateGasRefill: have %d, want 0", costs.StateGasRefill)
			}
		})
	}
}

// TestExitRevertKeepsUncappedReservoir pins that a state reservoir above
// MaxInt64 survives the signed usage adjustment. An uncapped eth_call can
// hand a frame MaxUint64 state gas; narrowing it through int64 used to clear
// the reservoir on REVERT.
func TestExitRevertKeepsUncappedReservoir(t *testing.T) {
	g := GasBudget{ExecutionGas: 100, StateGas: math.MaxUint64}
	if got := g.ExitRevert(); got.StateGas != math.MaxUint64 || got.ExecutionGas != 100 {
		t.Fatalf("ExitRevert: have %v, want execution 100 and state %d", got, uint64(math.MaxUint64))
	}
	// A signed refund is subtracted without narrowing the reservoir.
	g = GasBudget{StateGas: math.MaxUint64 - 100, UsedStateGas: -100}
	if got, want := g.ExitRevert().StateGas, uint64(math.MaxUint64-200); got != want {
		t.Fatalf("ExitRevert refunded reservoir = %d, want %d", got, want)
	}
	// ExitHalt applies the same unsigned adjustment, burns all execution gas and
	// repays the borrowed amount before restoring the reservoir.
	g = GasBudget{ExecutionGas: 5, StateGas: math.MaxUint64 - 100, UsedStateGas: 100, Spilled: 3}
	got := g.ExitHalt()
	if want := uint64(math.MaxUint64 - 3); got.StateGas != want {
		t.Fatalf("ExitHalt state reservoir = %d, want %d", got.StateGas, want)
	}
	if got.ExecutionGas != 0 || got.UsedExecutionGas != 8 || got.Spilled != 0 {
		t.Fatalf("ExitHalt terminal budget = %v, want execution 0, used execution 8, spilled 0", got)
	}
}
