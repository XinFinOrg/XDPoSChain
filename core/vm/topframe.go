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
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// CallRecipientFacts describes the pre-execution state of the top-level call
// recipient used to price the EIP-2780 recipient charge.
type CallRecipientFacts struct {
	CreateAccount    bool
	CostPerStateByte uint64
	IsPrecompile     bool
	Delegated        bool
	WarmTarget       bool
}

// CallRecipientCharge records the recipient cost applied before the top frame
// and how its state-gas part split between the reservoir and spilled execution
// gas, so a failed call can undo exactly those debits.
type CallRecipientCharge struct {
	Creation     bool
	StateGas     uint64
	Spilled      uint64
	ExecutionGas uint64
}

// ChargeCallRecipient applies the EIP-2780 transaction top-level gas costs for
// a message-call transaction, charged before any opcode executes:
//
//   - if the recipient is EIP-161 empty and the transaction carries value,
//     charge for account creation in state gas.
//
//   - if the recipient is an EIP-7702 delegated account, resolving the
//     delegation loads the target's code, charged an additional account access
//     in execution gas at the warm rate when the target is already in the access
//     list. EIP-7702 is only resolved from Prague on, and a precompile recipient
//     runs instead of its code, so neither case loads the target.
//
// It reports the applied charge and whether the budget covered the whole cost.
// The charge is atomic: on failure neither dimension is debited.
func ChargeCallRecipient(rules params.Rules, tracer *tracing.Hooks, gas *GasBudget, facts CallRecipientFacts) (CallRecipientCharge, bool) {
	if !rules.IsAmsterdam {
		return CallRecipientCharge{}, true
	}
	var (
		cost   GasCosts
		charge CallRecipientCharge
	)
	if facts.CreateAccount {
		cost.StateGas += uint64(params.AccountCreationSize) * facts.CostPerStateByte
		charge.Creation = true
	}
	if rules.IsPrague && !facts.IsPrecompile && facts.Delegated {
		access := params.ColdAccountAccessAmsterdam
		if facts.WarmTarget {
			access = params.WarmAccountAccessAmsterdam
		}
		cost.ExecutionGas += access
	}
	if cost == (GasCosts{}) {
		return charge, true
	}
	prior, covered := gas.Charge(cost)
	if !covered {
		return CallRecipientCharge{}, false
	}
	charge.ExecutionGas = cost.ExecutionGas
	if cost.StateGas > 0 {
		charge.StateGas = min(cost.StateGas, prior.StateGas)
		charge.Spilled = cost.StateGas - charge.StateGas
	}
	if tracer.HasGasHook() {
		tracer.EmitGasChange(prior.AsTracing(), gas.AsTracing(), tracing.GasChangeTxRuntimeGas)
	}
	return charge, true
}

// HaltTopFrame converts the top frame's budget to its halt leftover and emits
// a balanced pre-dispatch frame to the tracer.
func HaltTopFrame(evm *EVM, gas *GasBudget, typ OpCode, from, to common.Address, input []byte, value *big.Int, err error) {
	entry := *gas
	*gas = entry.ExitHalt()
	evm.CaptureTopFrameHalt(typ, from, to, input, entry, *gas, value, err)
}

// SettleTopFrameCall applies the EIP-2780 top-frame settlement after dispatch:
// a failed call that leaves the recipient empty refunds the account-creation
// state charge, and an exceptional halt burns the remaining execution gas. A
// pre-execution ErrInsufficientBalance keeps its budget.
func SettleTopFrameCall(rules params.Rules, tracer *tracing.Hooks, gas *GasBudget, charge CallRecipientCharge, db StateDB, recipient common.Address, err error) {
	if !rules.IsAmsterdam {
		return
	}
	if charge.Creation && err != nil && (db.Empty(recipient) || err == ErrInsufficientBalance) {
		prior := *gas
		gas.RefundStateExact(charge.StateGas, charge.Spilled)
		if tracer.HasGasHook() && prior.AsTracing() != gas.AsTracing() {
			tracer.EmitGasChange(prior.AsTracing(), gas.AsTracing(), tracing.GasChangeTxRefundAccountCreation)
		}
	}
	if err == ErrInsufficientBalance {
		if charge.ExecutionGas > 0 {
			prior := *gas
			gas.RefundExecutionExact(charge.ExecutionGas)
			if tracer.HasGasHook() {
				tracer.EmitGasChange(prior.AsTracing(), gas.AsTracing(), tracing.GasChangeTxRecipientRefund)
			}
		}
	} else if err != nil && err != ErrExecutionReverted {
		prior := *gas
		gas.DrainExecution()
		if tracer.HasGasHook() && prior.AsTracing() != gas.AsTracing() {
			tracer.EmitGasChange(prior.AsTracing(), gas.AsTracing(), tracing.GasChangeCallFailedExecution)
		}
	}
}
