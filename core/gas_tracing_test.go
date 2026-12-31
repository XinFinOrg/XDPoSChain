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

// These examples document the gas change event stream a transaction produces
// under EIP-8037, and pin it: the expected output is the contract.
//
// The stream is double-entry bookkeeping. Every transfer of gas between the
// transaction and a frame, or between a caller and a callee, is recorded on
// both budgets, so every budget opens at zero and closes at zero. Within a
// frame the execution and state dimensions are tracked separately; once the
// transaction settles they are one refundable amount, so the settlement events
// carry only the total. Charges made while computing an opcode's dynamic gas
// are covered by that opcode's own event and report nothing of their own.
//
// Runs of consecutive opcode events are collapsed to a single line showing
// their net movement, except that an opcode raising gas_left (an inline refill)
// is printed on its own. The chain property stays visible either way: each
// line starts where the previous line at the same depth ended.
//
// XDC-specific adaptation: a top-level creation transaction pre-charges the
// account-creation state gas in its two-dimensional intrinsic charge, and the
// prepay authorization model refunds state gas with local reasons
// (GasChangeRefundAuthorization, GasChangeTxRefundAccountCreation). Halt-before-
// frame examples use the local recipient charge failure and top-frame halt path.

package core

import (
	"fmt"
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

// gasPrinter prints every gas event with the depth it belongs to.
type gasPrinter struct {
	depth   int
	opcodes int         // consecutive opcode events pending a summary line
	opFrom  tracing.Gas // where that run started
	opTo    tracing.Gas // where it currently ends
}

func gasStr(g tracing.Gas) string { return fmt.Sprintf("<%d,%d>", g.Execution, g.State) }

func (p *gasPrinter) flush() {
	if p.opcodes == 0 {
		return
	}
	fmt.Printf("d%d %-22s %s -> %s\n", p.depth, fmt.Sprintf("CallOpCode x%d", p.opcodes), gasStr(p.opFrom), gasStr(p.opTo))
	p.opcodes = 0
}

func (p *gasPrinter) hooks() *tracing.Hooks {
	return &tracing.Hooks{
		OnEnterV2: func(depth int, typ byte, from, to common.Address, input []byte, gas tracing.Gas, value *big.Int) {
			p.flush()
			fmt.Printf("d%d enter %s gas=%s\n", p.depth, vm.OpCode(typ), gasStr(gas))
			p.depth++
		},
		OnExitV2: func(depth int, output []byte, gasLeft tracing.Gas, err error, reverted bool) {
			p.flush()
			p.depth--
			fmt.Printf("d%d exit gasLeft=%s\n", p.depth, gasStr(gasLeft))
		},
		OnGasChangeV2: func(old, new tracing.Gas, reason tracing.GasChangeReason) {
			// Opcode events are collapsed into runs, except that one raising gas_left
			// (an inline refill) is printed on its own so the rise stays visible.
			if reason == tracing.GasChangeCallOpCode && new.Execution+new.State <= old.Execution+old.State {
				if p.opcodes == 0 {
					p.opFrom = old
				}
				p.opTo = new
				p.opcodes++
				return
			}
			p.flush()
			fmt.Printf("d%d %-22s %s -> %s\n", p.depth, traceReasonName(reason), gasStr(old), gasStr(new))
		},
	}
}

// traceReasonName mirrors the generated stringer used by upstream geth, which
// this tree does not carry.
func traceReasonName(r tracing.GasChangeReason) string {
	switch r {
	case tracing.GasChangeUnspecified:
		return "Unspecified"
	case tracing.GasChangeTxInitialBalance:
		return "TxInitialBalance"
	case tracing.GasChangeTxIntrinsicGas:
		return "TxIntrinsicGas"
	case tracing.GasChangeTxRefunds:
		return "TxRefunds"
	case tracing.GasChangeTxLeftOverReturned:
		return "TxLeftOverReturned"
	case tracing.GasChangeCallInitialBalance:
		return "CallInitialBalance"
	case tracing.GasChangeCallLeftOverReturned:
		return "CallLeftOverReturned"
	case tracing.GasChangeCallLeftOverRefunded:
		return "CallLeftOverRefunded"
	case tracing.GasChangeCallContractCreation:
		return "CallContractCreation"
	case tracing.GasChangeCallContractCreation2:
		return "CallContractCreation2"
	case tracing.GasChangeCallCodeStorage:
		return "CallCodeStorage"
	case tracing.GasChangeCallOpCode:
		return "CallOpCode"
	case tracing.GasChangeCallPrecompiledContract:
		return "CallPrecompiledContract"
	case tracing.GasChangeCallStorageColdAccess:
		return "CallStorageColdAccess"
	case tracing.GasChangeCallFailedExecution:
		return "CallFailedExecution"
	case tracing.GasChangeTxDataFloor:
		return "TxDataFloor"
	case tracing.GasChangeRefundAccountCreation:
		return "RefundAccountCreation"
	case tracing.GasChangeTxRuntimeGas:
		return "TxRuntimeGas"
	case tracing.GasChangeRefundRevertedState:
		return "RefundRevertedState"
	case tracing.GasChangeTxGasForwarded:
		return "TxGasForwarded"
	case tracing.GasChangeStateGasRepaid:
		return "StateGasRepaid"
	case tracing.GasChangeRefundAuthorization:
		return "RefundAuthorization"
	case tracing.GasChangeTxRecipientRefund:
		return "TxRecipientRefund"
	case tracing.GasChangeTxRefundAccountCreation:
		return "TxRefundAccountCreation"
	case tracing.GasChangeIgnored:
		return "Ignored"
	default:
		return fmt.Sprintf("GasChangeReason(%d)", r)
	}
}

// traceAccount is the pre-state of one account for a traced example.
type traceAccount struct {
	code    []byte
	balance *big.Int
	storage map[common.Hash]common.Hash
}

// runTraced applies msg against alloc and prints its gas events.
func runTraced(alloc map[common.Address]traceAccount, msg *Message) {
	p := &gasPrinter{}
	sdb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		panic(err)
	}
	sdb.SetBalance(testSender, big.NewInt(1_000_000_000_000_000_000), 0)
	for addr, acc := range alloc {
		if acc.balance != nil {
			sdb.SetBalance(addr, acc.balance, 0)
		}
		if len(acc.code) != 0 {
			sdb.SetCode(addr, acc.code)
		}
		for k, v := range acc.storage {
			sdb.SetState(addr, k, v)
		}
	}
	header := &types.Header{
		Number:     big.NewInt(1),
		Difficulty: new(big.Int),
		GasLimit:   30_000_000,
		BaseFee:    new(big.Int),
	}
	author := common.Address{}
	evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), sdb, nil, eip8037CreateConfig(), vm.Config{NoBaseFee: true, Tracer: p.hooks()})
	res, err := ApplyMessage(evm, msg, NewGasPool(header.GasLimit), common.Address{})
	if err != nil {
		panic(err)
	}
	p.flush()
	if res.Failed() {
		fmt.Printf("tx failed: %v\n", res.Err)
	}
}

func traceCallMsg(to common.Address, value int64, gas uint64, data []byte) *Message {
	msg := newTestMessage()
	msg.To = &to
	msg.Value = big.NewInt(value)
	msg.GasLimit = gas
	msg.Data = data
	return msg
}

func traceCreateMsg(gas uint64, initCode []byte) *Message {
	msg := newTestMessage()
	msg.To = nil
	msg.GasLimit = gas
	msg.Data = initCode
	return msg
}

func traceAuth(keyHex, delegateHex string) (common.Address, types.SetCodeAuthorization) {
	key, err := crypto.HexToECDSA(keyHex)
	if err != nil {
		panic(err)
	}
	auth, err := types.SignSetCode(key, types.SetCodeAuthorization{
		ChainID: *uint256.MustFromBig(eip8037CreateConfig().ChainID),
		Address: common.HexToAddress(delegateHex),
		Nonce:   0,
	})
	if err != nil {
		panic(err)
	}
	return crypto.PubkeyToAddress(key.PublicKey), auth
}

var (
	traceCallee = common.BytesToAddress([]byte("callee"))
	traceChild  = common.BytesToAddress([]byte("child"))

	opStop    = []byte{0x00}
	opInvalid = []byte{0xfe}
	opRevert  = []byte{0x60, 0x00, 0x60, 0x00, 0xfd} // REVERT(0, 0)
	setSlot0  = []byte{0x60, 0x01, 0x60, 0x00, 0x55} // SSTORE(0, 1)
	clrSlot0  = []byte{0x60, 0x00, 0x60, 0x00, 0x55} // SSTORE(0, 0)

	deploy3 = []byte{0x60, 0x03, 0x60, 0x00, 0xf3} // init: return 3 bytes of code
)

// callAll is bytecode that CALLs addr with all remaining gas and no value.
func callAll(addr common.Address) []byte {
	b := []byte{0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73}
	b = append(b, addr.Bytes()...)
	return append(b, 0x5a, 0xf1, 0x50) // GAS; CALL; POP
}

// callStipendOnly is bytecode that CALLs addr forwarding no gas at all but one
// wei of value, so the callee runs on nothing but the call stipend.
func callStipendOnly(addr common.Address) []byte {
	b := []byte{0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x01, 0x73}
	b = append(b, addr.Bytes()...)
	return append(b, 0x60, 0x00, 0xf1, 0x50) // PUSH1 0 (gas); CALL; POP
}

// delegateAll is bytecode that DELEGATECALLs addr with all remaining gas, so
// the callee runs against this contract's storage.
func delegateAll(addr common.Address) []byte {
	b := []byte{0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73}
	b = append(b, addr.Bytes()...)
	return append(b, 0x5a, 0xf4, 0x50) // GAS; DELEGATECALL; POP
}

func concat(parts ...[]byte) (out []byte) {
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// The skeleton every transaction shares: the transaction hands its budget to
// the frame, the frame hands its leftover back, and both books close at zero.
func Example_plainCall() {
	runTraced(
		map[common.Address]traceAccount{traceCallee: {code: opStop}},
		traceCallMsg(traceCallee, 0, 100_000, nil),
	)
	// Output:
	// d0 TxInitialBalance       <0,0> -> <100000,0>
	// d0 TxIntrinsicGas         <100000,0> -> <85000,0>
	// d0 TxGasForwarded         <85000,0> -> <0,0>
	// d0 enter CALL gas=<85000,0>
	// d1 CallInitialBalance     <0,0> -> <85000,0>
	// d1 CallOpCode x1          <85000,0> -> <85000,0>
	// d1 CallLeftOverReturned   <85000,0> -> <0,0>
	// d0 exit gasLeft=<85000,0>
	// d0 CallLeftOverRefunded   <0,0> -> <85000,0>
	// d0 TxRefunds              <85000,0> -> <85000,0>
	// d0 TxLeftOverReturned     <85000,0> -> <0,0>
}

// Creating a slot with an empty reservoir spills the state charge into gas_left.
// Clearing it again refills gas_left: the opcode run ends higher than it began.
func Example_stateGasRefill() {
	runTraced(
		map[common.Address]traceAccount{traceCallee: {code: concat(setSlot0, clrSlot0, opStop)}},
		traceCallMsg(traceCallee, 0, 400_000, nil),
	)
	// Output:
	// d0 TxInitialBalance       <0,0> -> <400000,0>
	// d0 TxIntrinsicGas         <400000,0> -> <385000,0>
	// d0 TxGasForwarded         <385000,0> -> <0,0>
	// d0 enter CALL gas=<385000,0>
	// d1 CallInitialBalance     <0,0> -> <385000,0>
	// d1 CallOpCode x5          <385000,0> -> <274968,0>
	// d1 CallOpCode             <274968,0> -> <372788,0>
	// d1 CallOpCode x1          <372788,0> -> <372788,0>
	// d1 CallLeftOverReturned   <372788,0> -> <0,0>
	// d0 exit gasLeft=<372788,0>
	// d0 CallLeftOverRefunded   <0,0> -> <372788,0>
	// d0 TxRefunds              <372788,0> -> <378230,0>
	// d0 TxLeftOverReturned     <378230,0> -> <0,0>
}

// A reverting child is refilled the state gas of the creations it rolled back.
func Example_childRevert() {
	runTraced(
		map[common.Address]traceAccount{
			traceCallee: {code: concat(callAll(traceChild), opStop)},
			traceChild:  {code: concat(setSlot0, opRevert)},
		},
		traceCallMsg(traceCallee, 0, 400_000, nil),
	)
	// Output:
	// d0 TxInitialBalance       <0,0> -> <400000,0>
	// d0 TxIntrinsicGas         <400000,0> -> <385000,0>
	// d0 TxGasForwarded         <385000,0> -> <0,0>
	// d0 enter CALL gas=<385000,0>
	// d1 CallInitialBalance     <0,0> -> <385000,0>
	// d1 CallOpCode x8          <385000,0> -> <5968,0>
	// d1 enter CALL gas=<376012,0>
	// d2 CallInitialBalance     <0,0> -> <376012,0>
	// d2 CallOpCode x6          <376012,0> -> <265980,0>
	// d2 RefundRevertedState    <265980,0> -> <363900,0>
	// d2 CallLeftOverReturned   <363900,0> -> <0,0>
	// d1 exit gasLeft=<363900,0>
	// d1 CallLeftOverRefunded   <5968,0> -> <369868,0>
	// d1 CallOpCode x2          <369868,0> -> <369866,0>
	// d1 CallLeftOverReturned   <369866,0> -> <0,0>
	// d0 exit gasLeft=<369866,0>
	// d0 CallLeftOverRefunded   <0,0> -> <369866,0>
	// d0 TxRefunds              <369866,0> -> <369866,0>
	// d0 TxLeftOverReturned     <369866,0> -> <0,0>
}

// A halting child burns its gas_left; with nothing left there is no leftover
// to hand back, so neither side of that transfer is recorded.
func Example_childHalt() {
	runTraced(
		map[common.Address]traceAccount{
			traceCallee: {code: concat(callAll(traceChild), opStop)},
			traceChild:  {code: concat(setSlot0, opInvalid)},
		},
		traceCallMsg(traceCallee, 0, 400_000, nil),
	)
	// Output:
	// d0 TxInitialBalance       <0,0> -> <400000,0>
	// d0 TxIntrinsicGas         <400000,0> -> <385000,0>
	// d0 TxGasForwarded         <385000,0> -> <0,0>
	// d0 enter CALL gas=<385000,0>
	// d1 CallInitialBalance     <0,0> -> <385000,0>
	// d1 CallOpCode x8          <385000,0> -> <5968,0>
	// d1 enter CALL gas=<376012,0>
	// d2 CallInitialBalance     <0,0> -> <376012,0>
	// d2 CallOpCode x4          <376012,0> -> <265986,0>
	// d2 CallFailedExecution    <265986,0> -> <0,0>
	// d1 exit gasLeft=<0,0>
	// d1 CallOpCode x2          <5968,0> -> <5966,0>
	// d1 CallLeftOverReturned   <5966,0> -> <0,0>
	// d0 exit gasLeft=<5966,0>
	// d0 CallLeftOverRefunded   <0,0> -> <5966,0>
	// d0 TxRefunds              <5966,0> -> <5966,0>
	// d0 TxLeftOverReturned     <5966,0> -> <0,0>
}

// A value transfer hands the callee the 2300 gas stipend on top of whatever the
// caller forwards. The stipend is paid for by the caller's value-transfer fee,
// not moved from its budget, so this is the one transfer where what leaves the
// caller and what arrives at the callee differ. Whatever the callee does not
// use comes back to the caller like any other leftover.
func Example_valueCallStipend() {
	runTraced(
		map[common.Address]traceAccount{
			traceCallee: {code: concat(callStipendOnly(traceChild), opStop), balance: big.NewInt(1)},
			traceChild:  {code: opStop},
		},
		traceCallMsg(traceCallee, 0, 100_000, nil),
	)
	// Output:
	// d0 TxInitialBalance       <0,0> -> <100000,0>
	// d0 TxIntrinsicGas         <100000,0> -> <85000,0>
	// d0 TxGasForwarded         <85000,0> -> <0,0>
	// d0 enter CALL gas=<85000,0>
	// d1 CallInitialBalance     <0,0> -> <85000,0>
	// d1 CallOpCode x8          <85000,0> -> <70679,0>
	// d1 enter CALL gas=<2300,0>
	// d2 CallInitialBalance     <0,0> -> <2300,0>
	// d2 CallOpCode x1          <2300,0> -> <2300,0>
	// d2 CallLeftOverReturned   <2300,0> -> <0,0>
	// d1 exit gasLeft=<2300,0>
	// d1 CallLeftOverRefunded   <70679,0> -> <72979,0>
	// d1 CallOpCode x2          <72979,0> -> <72977,0>
	// d1 CallLeftOverReturned   <72977,0> -> <0,0>
	// d0 exit gasLeft=<72977,0>
	// d0 CallLeftOverRefunded   <0,0> -> <72977,0>
	// d0 TxRefunds              <72977,0> -> <72977,0>
	// d0 TxLeftOverReturned     <72977,0> -> <0,0>
}

// The caller creates a slot with an empty reservoir, spilling the state charge
// into its gas_left, and a DELEGATECALL'd child clears that slot. The refill
// lands in the child's reservoir, since the child owes nothing itself, and is
// handed back with the leftover. The merge then repays the caller's gas_left
// from it, as a separate movement.
func Example_crossFrameRefill() {
	runTraced(
		map[common.Address]traceAccount{
			traceCallee: {code: concat(setSlot0, delegateAll(traceChild), opStop)},
			traceChild:  {code: concat(clrSlot0, opStop)},
		},
		traceCallMsg(traceCallee, 0, 400_000, nil),
	)
	// Output:
	// d0 TxInitialBalance       <0,0> -> <400000,0>
	// d0 TxIntrinsicGas         <400000,0> -> <385000,0>
	// d0 TxGasForwarded         <385000,0> -> <0,0>
	// d0 enter CALL gas=<385000,0>
	// d1 CallInitialBalance     <0,0> -> <385000,0>
	// d1 CallOpCode x10         <385000,0> -> <4249,0>
	// d1 enter DELEGATECALL gas=<267708,0>
	// d2 CallInitialBalance     <0,0> -> <267708,0>
	// d2 CallOpCode x2          <267708,0> -> <267702,0>
	// d2 CallOpCode             <267702,0> -> <267602,97920>
	// d2 CallOpCode x1          <267602,97920> -> <267602,97920>
	// d2 CallLeftOverReturned   <267602,97920> -> <0,0>
	// d1 exit gasLeft=<267602,97920>
	// d1 CallLeftOverRefunded   <4249,0> -> <271851,97920>
	// d1 StateGasRepaid         <271851,97920> -> <369771,0>
	// d1 CallOpCode x2          <369771,0> -> <369769,0>
	// d1 CallLeftOverReturned   <369769,0> -> <0,0>
	// d0 exit gasLeft=<369769,0>
	// d0 CallLeftOverRefunded   <0,0> -> <369769,0>
	// d0 TxRefunds              <369769,0> -> <375815,0>
	// d0 TxLeftOverReturned     <375815,0> -> <0,0>
}

// A contract creation: the transaction pays the account creation as part of its
// two-dimensional intrinsic charge, hands its gas to the init frame, and the
// init frame pays the code deposit in both dimensions.
func Example_create() {
	runTraced(nil, traceCreateMsg(400_000, deploy3))
	// Output:
	// d0 TxInitialBalance       <0,0> -> <400000,0>
	// d0 TxIntrinsicGas         <400000,0> -> <192330,0>
	// d0 TxGasForwarded         <192330,0> -> <0,0>
	// d0 enter CREATE gas=<192330,0>
	// d1 CallInitialBalance     <0,0> -> <192330,0>
	// d1 CallOpCode x3          <192330,0> -> <192321,0>
	// d1 CallCodeStorage        <192321,0> -> <192315,0>
	// d1 CallCodeStorage        <192315,0> -> <187725,0>
	// d1 CallLeftOverReturned   <187725,0> -> <0,0>
	// d0 exit gasLeft=<187725,0>
	// d0 CallLeftOverRefunded   <0,0> -> <187725,0>
	// d0 TxRefunds              <187725,0> -> <187725,0>
	// d0 TxLeftOverReturned     <187725,0> -> <0,0>
}

// A failed creation refunds both the state gas charged inside the init frame
// (on revert) and the account-creation state gas pre-paid in the transaction's
// intrinsic charge.
func Example_createFailed() {
	runTraced(nil, traceCreateMsg(400_000, concat(setSlot0, opRevert)))
	// Output:
	// d0 TxInitialBalance       <0,0> -> <400000,0>
	// d0 TxIntrinsicGas         <400000,0> -> <192274,0>
	// d0 TxGasForwarded         <192274,0> -> <0,0>
	// d0 enter CREATE gas=<192274,0>
	// d1 CallInitialBalance     <0,0> -> <192274,0>
	// d1 CallOpCode x6          <192274,0> -> <82242,0>
	// d1 RefundRevertedState    <82242,0> -> <180162,0>
	// d1 CallLeftOverReturned   <180162,0> -> <0,0>
	// d0 exit gasLeft=<180162,0>
	// d0 CallLeftOverRefunded   <0,0> -> <180162,0>
	// d0 TxRefundAccountCreation <180162,0> -> <180162,183600>
	// d0 TxRefunds              <363762,0> -> <363762,0>
	// d0 TxLeftOverReturned     <363762,0> -> <0,0>
	// tx failed: execution reverted
}

// A runtime recipient charge that the prepaid authorization refund cannot fund
// halts before the call frame is entered. The authorization state is rolled
// back, and the synthetic top-level frame reports the whole entry-to-exit burn
// in CallFailedExecution rather than returning a leftover.
func Example_haltedBeforeFrame() {
	authority, auth := traceAuth("0101010101010101010101010101010101010101010101010101010101010101", "0x00000000000000000000000000000000000000d1")
	const (
		intrinsicExecution = params.TxBaseCost2780 + params.ColdAccountAccessAmsterdam + params.AccountWriteAmsterdam + params.TxAuthTupleRegularGas
		authState          = uint64(params.AccountCreationSize+params.AuthorizationCreationSize) * params.CostPerStateByte
	)
	msg := newTestMessage()
	msg.To = &authority
	msg.GasLimit = intrinsicExecution + authState
	msg.SetCodeAuthorizations = []types.SetCodeAuthorization{auth}
	runTraced(map[common.Address]traceAccount{authority: {balance: big.NewInt(1)}}, msg)
	// Output:
	// d0 TxInitialBalance       <0,0> -> <250606,0>
	// d0 TxIntrinsicGas         <250606,0> -> <0,0>
	// d0 RefundAuthorization    <0,0> -> <0,183600>
	// d0 TxGasForwarded         <0,183600> -> <0,0>
	// d0 enter CALL gas=<0,183600>
	// d1 CallInitialBalance     <0,0> -> <0,183600>
	// d1 CallFailedExecution    <0,183600> -> <0,0>
	// d0 exit gasLeft=<0,0>
	// d0 TxRefunds              <0,0> -> <0,0>
	// tx failed: out of gas
}

// An authorization for an already existing authority credits the prepaid
// account-creation state gas into the transaction's reservoir, then the called
// contract halts inside its frame.
func Example_authorizedThenHalted() {
	authority, auth := traceAuth("0202020202020202020202020202020202020202020202020202002020202020", "0xde1e8a7e")
	msg := traceCallMsg(traceCallee, 0, 400_000, nil)
	msg.SetCodeAuthorizations = []types.SetCodeAuthorization{auth}
	runTraced(map[common.Address]traceAccount{
		authority:   {balance: big.NewInt(1)},
		traceCallee: {code: opInvalid},
	}, msg)
	// Output:
	// d0 TxInitialBalance       <0,0> -> <400000,0>
	// d0 TxIntrinsicGas         <400000,0> -> <149394,0>
	// d0 RefundAuthorization    <149394,0> -> <149394,183600>
	// d0 TxGasForwarded         <149394,183600> -> <0,0>
	// d0 enter CALL gas=<149394,183600>
	// d1 CallInitialBalance     <0,0> -> <149394,183600>
	// d1 CallOpCode x1          <149394,183600> -> <149394,183600>
	// d1 CallFailedExecution    <149394,183600> -> <0,183600>
	// d1 CallLeftOverReturned   <0,183600> -> <0,0>
	// d0 exit gasLeft=<0,183600>
	// d0 CallLeftOverRefunded   <0,0> -> <0,183600>
	// d0 TxRefunds              <183600,0> -> <192600,0>
	// d0 TxLeftOverReturned     <192600,0> -> <0,0>
	// tx failed: invalid opcode: INVALID
}
