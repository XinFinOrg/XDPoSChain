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
	"github.com/holiman/uint256"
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

// ChargeRuntimeGas deducts an EIP-2780 runtime charge from a gas budget and
// reports whether the budget covered it.
func ChargeRuntimeGas(gas *GasBudget, tracer *tracing.Hooks, cost GasCosts) bool {
	prior, ok := gas.Charge(cost)
	if !ok {
		return false
	}
	if tracer.HasGasHook() && prior.AsTracing() != gas.AsTracing() {
		tracer.EmitGasChange(prior.AsTracing(), gas.AsTracing(), tracing.GasChangeTxRuntimeGas)
	}
	return true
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
// It reports whether the account-creation charge was applied and whether the
// budget covered all the charges.
func ChargeCallRecipient(rules params.Rules, tracer *tracing.Hooks, gas *GasBudget, facts CallRecipientFacts) (creationCharged bool, ok bool) {
	if !rules.IsAmsterdam {
		return false, true
	}
	if facts.CreateAccount {
		cost := GasCosts{StateGas: uint64(params.AccountCreationSize) * facts.CostPerStateByte}
		if !ChargeRuntimeGas(gas, tracer, cost) {
			return false, false
		}
		creationCharged = true
	}
	if rules.IsPrague && !facts.IsPrecompile && facts.Delegated {
		access := params.ColdAccountAccessAmsterdam
		if facts.WarmTarget {
			access = params.WarmAccountAccessAmsterdam
		}
		if !ChargeRuntimeGas(gas, tracer, GasCosts{ExecutionGas: access}) {
			return creationCharged, false
		}
	}
	return creationCharged, true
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
// state charge, and an exceptional halt burns the remaining execution gas.
func SettleTopFrameCall(rules params.Rules, tracer *tracing.Hooks, gas *GasBudget, db StateDB, recipient common.Address, value *uint256.Int, creationCharged bool, costPerStateByte uint64, err error) {
	if !rules.IsAmsterdam {
		return
	}
	if err != nil && creationCharged && value != nil && !value.IsZero() && db.Empty(recipient) {
		prior := *gas
		gas.RefundState(params.AccountCreationSize * costPerStateByte)
		if tracer.HasGasHook() && prior.AsTracing() != gas.AsTracing() {
			tracer.EmitGasChange(prior.AsTracing(), gas.AsTracing(), tracing.GasChangeRefundAccountCreation)
		}
	}
	if err != nil && err != ErrExecutionReverted {
		prior := *gas
		gas.DrainExecution()
		if tracer.HasGasHook() && prior.AsTracing() != gas.AsTracing() {
			tracer.EmitGasChange(prior.AsTracing(), gas.AsTracing(), tracing.GasChangeCallFailedExecution)
		}
	}
}
