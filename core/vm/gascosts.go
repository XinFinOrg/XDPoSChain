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
	"fmt"
	"math"

	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// GasCosts denotes a vector of gas costs in the multidimensional metering
// paradigm. It represents the charges and state-gas refill of an individual
// operation.
type GasCosts struct {
	ExecutionGas   uint64
	StateGas       uint64
	StateGasRefill uint64
}

// String returns a visual representation of the gas vector.
func (g GasCosts) String() string {
	return fmt.Sprintf("<%v,%v,refill=%v>", g.ExecutionGas, g.StateGas, g.StateGasRefill)
}

// GasBudget is the unified gas-state structure used throughout the EVM.
// It carries two pairs of fields:
//
//   - ExecutionGas / StateGas: the running balance during execution, or the
//     leftover balance the caller must absorb after a sub-call.
//   - UsedExecutionGas / UsedStateGas: per-frame accumulators tracking gross
//     consumption. UsedStateGas is signed so it can be decremented by inline
//     state-gas refunds (e.g., SSTORE 0->A->0).
//
// The same struct serves three roles:
//
//   - During execution: Charge / ChargeExecution / ChargeState / RefundState
//     and RefundStateToReservoir mutate the running balance and the usage
//     accumulators in lockstep.
//
//   - At frame exit: ExitSuccess / ExitRevert / ExitHalt produce a new
//     GasBudget in "leftover" form that packages the result for the caller.
//
//   - At absorption: the caller's Absorb method merges the child's leftover
//     budget into its own running budget.
type GasBudget struct {
	ExecutionGas     uint64 // remaining execution-gas balance (or leftover for caller to absorb)
	StateGas         uint64 // remaining state-gas reservoir (or leftover for caller to absorb)
	UsedExecutionGas uint64 // gross execution gas consumed in this frame
	UsedStateGas     int64  // signed net state-gas consumed in this frame

	// Spilled tracks how much of this frame's execution gas (gas_left)
	// has been borrowed to cover state-gas charges that exceeded the
	// reservoir.
	Spilled uint64
}

// NewGasBudget initializes a fresh GasBudget for execution / forwarding,
// with both usage accumulators set to zero.
func NewGasBudget(execution, state uint64) GasBudget {
	return GasBudget{ExecutionGas: execution, StateGas: state}
}

// NewTxGasBudget splits a transaction gas limit into its two dimensions. Under
// Amsterdam the execution dimension is capped at MaxTxGas and the remainder
// becomes the state reservoir.
func NewTxGasBudget(gasLimit uint64, amsterdam bool) GasBudget {
	execution := gasLimit
	if amsterdam {
		execution = min(gasLimit, params.MaxTxGas)
	}
	return NewGasBudget(execution, gasLimit-execution)
}

// Used returns the total scalar gas consumed relative to an initial budget
// (= (initial.execution + initial.state) − (current.execution + current.state)).
// This is the payment scalar (EIP-8037's tx_gas_used_before_refund).
func (g GasBudget) Used(initial GasBudget) uint64 {
	return (initial.ExecutionGas + initial.StateGas) - (g.ExecutionGas + g.StateGas)
}

// String returns a visual representation of the budget.
func (g GasBudget) String() string {
	return fmt.Sprintf("<%v,%v,used=<%v,%v>,borrowed=%v>", g.ExecutionGas, g.StateGas, g.UsedExecutionGas, g.UsedStateGas, g.Spilled)
}

// Charge deducts the execution and state debits of a cost from the running
// balance and updates the usage accumulators. State gas in excess of the
// reservoir spills into execution gas. StateGasRefill is ignored: a cost that
// carries a refill must be settled by Contract.chargeDynamicGas, which applies
// the refill only after this charge succeeds.
func (g *GasBudget) Charge(cost GasCosts) (GasBudget, bool) {
	prior := *g
	ok := g.charge(cost)
	return prior, ok
}

// chargeExecutionOnly deducts an execution-only cost.
func (g *GasBudget) chargeExecutionOnly(r uint64) bool {
	if g.ExecutionGas < r {
		return false
	}
	g.ExecutionGas -= r
	g.UsedExecutionGas += r
	return true
}

// CanAfford reports whether the running budget can cover the given cost vector
// without going out of gas. The execution cost must fit in the execution balance,
// and any state gas in excess of the reservoir must be coverable by the
// remaining execution gas (the spillover), mirroring charge without mutating.
func (g GasBudget) CanAfford(cost GasCosts) bool {
	if g.ExecutionGas < cost.ExecutionGas {
		return false
	}
	execution := g.ExecutionGas - cost.ExecutionGas
	if cost.StateGas > g.StateGas {
		return cost.StateGas-g.StateGas <= execution
	}
	return true
}

// charge deducts both the state and execution cost.
func (g *GasBudget) charge(cost GasCosts) bool {
	if g.ExecutionGas < cost.ExecutionGas {
		return false
	}
	execution := g.ExecutionGas - cost.ExecutionGas
	state := g.StateGas
	spilled := g.Spilled

	if cost.StateGas > state {
		spillover := cost.StateGas - state
		if spillover > execution {
			return false
		}
		execution -= spillover
		state = 0
		spilled += spillover
	} else {
		state -= cost.StateGas
	}
	g.ExecutionGas = execution
	g.StateGas = state
	g.UsedExecutionGas += cost.ExecutionGas
	g.UsedStateGas += int64(cost.StateGas)
	g.Spilled = spilled
	return true
}

// AsTracing converts the GasBudget into the tracing-facing Gas vector.
func (g GasBudget) AsTracing() tracing.Gas {
	return tracing.Gas{Execution: g.ExecutionGas, State: g.StateGas}
}

// ChargeExecution is a convenience that deducts an execution-only cost.
func (g *GasBudget) ChargeExecution(r uint64) (GasBudget, bool) {
	return g.Charge(GasCosts{ExecutionGas: r})
}

// ChargeState is a convenience that deducts a state-only cost (spills to
// execution when the reservoir is exhausted). Returns false on OOG.
func (g *GasBudget) ChargeState(s uint64) (GasBudget, bool) {
	return g.Charge(GasCosts{StateGas: s})
}

// IsZero returns an indicator if the gas budget has been exhausted.
func (g *GasBudget) IsZero() bool {
	return g.ExecutionGas == 0 && g.StateGas == 0
}

// RefundState applies an inline state-gas refund (e.g., SSTORE 0->A->0).
//
// Per EIP-8037, the refund repays the execution gas previously borrowed for
// state-gas spillover (tracked by Spilled) before crediting the
// reservoir: it is returned to ExecutionGas up to the outstanding borrowed
// amount, and only the remainder tops up StateGas.
//
// The signed usage counter is decremented by the full refund regardless of the
// split, preserving the per-frame invariant:
//
//	StateGas + UsedStateGas == initialStateGas + Spilled
//
// which the revert and halt paths rely on for the correct gross refund.
func (g *GasBudget) RefundState(s uint64) {
	repay := min(s, g.Spilled)
	g.ExecutionGas += repay
	g.Spilled -= repay

	// Whatever is left tops up the reservoir.
	g.StateGas += s - repay
	g.UsedStateGas -= int64(s)
}

// RefundStateToReservoir credits a state-gas refund directly to the
// reservoir, without repaying spilled execution gas first.
//
// Per the spec's set_delegation, authorization refunds (and the post-create
// new-account refund) are added to message.state_gas_reservoir directly, in
// contrast to the LIFO inline refunds handled by RefundState. The usage
// counter is decremented by the full amount, matching the spec's
// tx_state_gas = intrinsic_state + state_gas_used - state_refund and
// preserving the per-frame invariant:
//
//	StateGas + UsedStateGas == initialStateGas + Spilled
func (g *GasBudget) RefundStateToReservoir(s uint64) {
	g.StateGas += s
	g.UsedStateGas -= int64(s)
}

// RefundStateExact reverses a state-gas charge by restoring the exact amounts
// it debited from each dimension: the reservoir portion back to StateGas and
// the portion borrowed from execution gas back to ExecutionGas. Unlike RefundState,
// it does not apply the LIFO spill repayment, so a spill that predates the
// charge (for example an authorization state prepayment) stays borrowed and is
// not converted into execution gas. Spilled must be exactly the amount the
// reversed charge added.
func (g *GasBudget) RefundStateExact(stateGas, spilled uint64) {
	g.StateGas += stateGas
	g.ExecutionGas += spilled
	g.Spilled -= spilled
	g.UsedStateGas -= int64(stateGas + spilled)
}

// RefundExecutionExact reverses an execution-gas charge by restoring the exact
// amount to ExecutionGas and decrementing the usage accumulator.
func (g *GasBudget) RefundExecutionExact(execution uint64) {
	g.ExecutionGas += execution
	g.UsedExecutionGas -= execution
}

// DrainExecution burns the remaining execution gas. It is used at the transaction
// boundary after a top-level halt, where a state-gas refill must not hand
// execution gas back to the sender.
func (g *GasBudget) DrainExecution() {
	g.UsedExecutionGas += g.ExecutionGas
	g.ExecutionGas = 0
}

// Forward drains `execution` execution gas and the entire state reservoir from
// the parent's running budget and returns the initial GasBudget for a child
// frame. The parent's UsedExecutionGas is bumped by the forwarded amount so
// that the absorb-on-return path correctly reclaims the unused portion.
//
// Used by frame boundaries where the execution forward has NOT been pre-
// deducted: tx-level dispatch (state_transition) and CREATE / CREATE2. The
// CALL family pre-deducts the forward via the dynamic gas table for tracer-
// reporting reasons and therefore constructs its child budget directly.
//
// Caller must ensure `execution` does not exceed the running balance and
// apply any EIP-150 1/64 retention before calling Forward.
func (g *GasBudget) Forward(execution uint64) GasBudget {
	g.ExecutionGas -= execution
	g.UsedExecutionGas += execution

	child := GasBudget{
		ExecutionGas: execution,
		StateGas:     g.StateGas,
	}
	g.StateGas = 0
	return child
}

// ForwardAll forwards the parent's full remaining budget (both execution and
// state) to a child frame. Equivalent to Forward(g.ExecutionGas) — used at
// the tx boundary where there is no 1/64 retention.
func (g *GasBudget) ForwardAll() GasBudget {
	return g.Forward(g.ExecutionGas)
}

// ExitSuccess produces the leftover form for a successful frame. Inline
// state-gas refunds have already been folded into StateGas / UsedStateGas
// during execution; the running budget IS the exit budget on success.
func (g GasBudget) ExitSuccess() GasBudget {
	return g
}

// stateReservoir applies the signed usage counter to the unsigned reservoir
// without narrowing the balance through int64, then removes the execution gas
// borrowed for state-gas spillover. The result is the frame's initial state-gas
// allocation, which can legitimately exceed MaxInt64 for an uncapped eth_call.
func (g GasBudget) stateReservoir() (uint64, bool) {
	var reservoir uint64
	if g.UsedStateGas >= 0 {
		used := uint64(g.UsedStateGas)
		if used > math.MaxUint64-g.StateGas {
			return 0, false
		}
		reservoir = g.StateGas + used
	} else {
		if g.UsedStateGas == math.MinInt64 {
			return 0, false
		}
		debit := uint64(-g.UsedStateGas)
		if debit > g.StateGas {
			return 0, false
		}
		reservoir = g.StateGas - debit
	}
	if reservoir < g.Spilled {
		return 0, false
	}
	return reservoir - g.Spilled, true
}

// ExitRevert produces the leftover for a REVERT exit. The frame's state
// changes are discarded, so all state gas it charged is refilled to its origin
// (EIP-8037): up to Spilled is returned to ExecutionGas (the execution
// gas it borrowed), and the remainder restores the reservoir. Because the
// borrowed execution gas is repaid first, the reservoir is made whole back to its
// start-of-frame value.
func (g GasBudget) ExitRevert() GasBudget {
	reservoir, ok := g.stateReservoir()
	if !ok {
		// Reservoir should never be negative. By construction it equals
		// the initial state-gas allocation.
		reservoir = 0
		log.Warn("Negative reservoir at revert", "remaining", g.StateGas, "used", g.UsedStateGas, "borrowed", g.Spilled)
	}
	return GasBudget{
		ExecutionGas:     g.ExecutionGas + g.Spilled,
		StateGas:         reservoir,
		UsedExecutionGas: g.UsedExecutionGas,
		UsedStateGas:     0,
		Spilled:          0,
	}
}

// ExitHalt produces the leftover for an exceptional halt. As with a revert, the
// frame's state changes are rolled back and its state gas is refilled to origin
// (EIP-8037); the difference is that the frame's gas_left is consumed rather
// than returned. The portion refilled to ExecutionGas is therefore burned along
// with the rest of gas_left, leaving only the reservoir portion to survive,
// which equals the reservoir's value at the start of the frame.
func (g GasBudget) ExitHalt() GasBudget {
	reservoir, ok := g.stateReservoir()
	if !ok {
		// Reservoir should never be negative. By construction it equals
		// the initial state-gas allocation.
		reservoir = 0
		log.Warn("Negative reservoir at halt", "remaining", g.StateGas, "used", g.UsedStateGas, "borrowed", g.Spilled)
	}
	return GasBudget{
		ExecutionGas:     0,
		StateGas:         reservoir,
		UsedExecutionGas: g.UsedExecutionGas + g.ExecutionGas + g.Spilled,
		UsedStateGas:     0,
		Spilled:          0,
	}
}

// Exit dispatches on err to the appropriate exit-form constructor
// for the post-evm.Run path:
//
//   - err == nil                  → ExitSuccess
//   - err == ErrExecutionReverted → ExitRevert
//   - any other err               → ExitHalt
func (g GasBudget) Exit(err error) GasBudget {
	switch {
	case err == nil:
		return g.ExitSuccess()
	case err == ErrExecutionReverted:
		return g.ExitRevert()
	default:
		return g.ExitHalt()
	}
}

// Absorb merges a sub-call's leftover GasBudget into this (caller's) running
// budget. Additionally, it does an EIP-8037 spillover correction:
// state-gas that spilled into the execution pool inside the child frame is
// excluded from the UsedExecutionGas.
//
// State gas handed back by a successful child follows the same LIFO rule as
// RefundState: it repays the caller's outstanding Spilled amount into
// ExecutionGas first, and only the remainder tops up StateGas. Otherwise a
// refund routed through a child would leave the caller short of execution gas
// compared to the same refund made inline, which GAS and the 63/64 forwarding
// base can observe.
func (g *GasBudget) Absorb(child GasBudget, logger *tracing.Hooks) {
	prior := *g
	g.absorb(child)
	merged := *g
	g.repaySpill()

	if !logger.HasGasHook() {
		return
	}
	if prior.AsTracing() != merged.AsTracing() {
		logger.EmitGasChange(prior.AsTracing(), merged.AsTracing(), tracing.GasChangeCallLeftOverRefunded)
	}
	if merged.AsTracing() != g.AsTracing() {
		logger.EmitGasChange(merged.AsTracing(), g.AsTracing(), tracing.GasChangeStateGasRepaid)
	}
}

func (g *GasBudget) absorb(child GasBudget) {
	g.UsedExecutionGas -= child.ExecutionGas
	g.ExecutionGas += child.ExecutionGas
	g.StateGas = child.StateGas
	g.UsedStateGas += child.UsedStateGas

	g.UsedExecutionGas -= child.Spilled
	g.Spilled += child.Spilled
}

func (g *GasBudget) repaySpill() {
	repay := min(g.StateGas, g.Spilled)
	g.ExecutionGas += repay
	g.StateGas -= repay
	g.Spilled -= repay
}

// AbsorbTransaction merges a top-level frame's leftover GasBudget into the
// transaction's running budget without repaying Spilled: at the transaction
// boundary the reservoir and execution gas are both refunded to the sender, and
// a halted frame burns only the execution dimension.
func (g *GasBudget) AbsorbTransaction(child GasBudget, logger *tracing.Hooks) {
	prior := *g
	g.absorb(child)
	if logger.HasGasHook() && prior.AsTracing() != g.AsTracing() {
		logger.EmitGasChange(prior.AsTracing(), g.AsTracing(), tracing.GasChangeCallLeftOverRefunded)
	}
}
