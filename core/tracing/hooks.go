// Copyright 2024 The go-ethereum Authors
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

// Package tracing defines hooks for 'live tracing' of block processing and transaction
// execution. Here we define the low-level [Hooks] object that carries hooks which are
// invoked by the go-ethereum core at various points in the state transition.
//
// To create a tracer that can be invoked with Geth, you need to register it using
// [github.com/ethereum/go-ethereum/eth/tracers.LiveDirectory.Register].
//
// See https://geth.ethereum.org/docs/developers/evm-tracing/live-tracing for a tutorial.

package tracing

import (
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

// OpContext provides the context at which the opcode is being
// executed in, including the memory, stack and various contract-level information.
type OpContext interface {
	MemoryData() []byte
	StackData() []uint256.Int
	Caller() common.Address
	Address() common.Address
	CallValue() *uint256.Int
	CallInput() []byte
	ContractCode() []byte
}

// StateDB gives tracers access to the whole state.
type StateDB interface {
	GetBalance(common.Address) *big.Int
	GetNonce(common.Address) uint64
	GetCodeHash(common.Address) common.Hash
	GetCode(common.Address) []byte
	GetState(common.Address, common.Hash) common.Hash
	Exist(common.Address) bool
	GetRefund() uint64
}

// VMContext provides the context for the EVM execution.
type VMContext struct {
	Coinbase    common.Address
	BlockNumber *big.Int
	Time        uint64
	Random      *common.Hash
	BaseFee     *big.Int
	StateDB     StateDB

	// Rules are the chain rules in effect for the execution.
	Rules params.Rules

	// XDPoS tracers need the execution-time gas price because TransactionToMessage
	// may rewrite it for TRC21 and fixed-price fee paths.
	GasPrice *big.Int
}

// BlockEvent is emitted upon tracing an incoming block.
// It contains the block as well as consensus related information.
type BlockEvent struct {
	Block     *types.Block
	TD        *big.Int
	Finalized *types.Header
	Safe      *types.Header
}

type (
	/*
		- VM events -
	*/

	// TxStartHook is called before the execution of a transaction starts.
	// Call simulations don't come with a valid signature. `from` field
	// to be used for address of the caller.
	TxStartHook = func(vm *VMContext, tx *types.Transaction, from common.Address)

	// TxEndHook is called after the execution of a transaction ends.
	TxEndHook = func(receipt *types.Receipt, err error)

	// EnterHook is invoked when the processing of a message starts.
	//
	// Take note that EnterHook, when in the context of a live tracer, can be invoked
	// outside of the `OnTxStart` and `OnTxEnd` hooks when dealing with system calls,
	// see [OnSystemCallStartHook] and [OnSystemCallEndHook] for more information.
	EnterHook = func(depth int, typ byte, from common.Address, to common.Address, input []byte, gas uint64, value *big.Int)

	// ExitHook is invoked when the processing of a message ends.
	// `revert` is true when there was an error during the execution.
	// Exceptionally, before the homestead hardfork a contract creation that
	// ran out of gas when attempting to persist the code to database did not
	// count as a call failure and did not cause a revert of the call. This will
	// be indicated by `reverted == false` and `err == ErrCodeStoreOutOfGas`.
	//
	// Take note that ExitHook, when in the context of a live tracer, can be invoked
	// outside of the `OnTxStart` and `OnTxEnd` hooks when dealing with system calls,
	// see [OnSystemCallStartHook] and [OnSystemCallEndHook] for more information.
	ExitHook = func(depth int, output []byte, gasUsed uint64, err error, reverted bool)

	// EnterHookV2 is the multi-dimensional successor to EnterHook: gas is the
	// frame's complete entry budget rather than its execution dimension alone.
	// Transaction execution keeps State zero before Amsterdam, while direct EVM
	// entry points may carry a caller-supplied State budget. If both hooks are
	// set, only V2 is invoked; register at most one.
	EnterHookV2 = func(depth int, typ byte, from common.Address, to common.Address, input []byte, gas Gas, value *big.Int)

	// ExitHookV2 is the multi-dimensional successor to ExitHook. It reports the
	// budget the frame leaves behind instead of the gas it used: under EIP-8037 a
	// frame can be refilled more state-gas than it charged, so its state usage can
	// be negative and does not fit ExitHook's unsigned difference. Usage is the
	// difference against the gas reported by the matching EnterHookV2. If both
	// hooks are set, only V2 is invoked; register at most one.
	ExitHookV2 = func(depth int, output []byte, gasLeft Gas, err error, reverted bool)

	// OpcodeHook is invoked just prior to the execution of an opcode.
	// If err is non-nil, cost is zero.
	OpcodeHook = func(pc uint64, op byte, gas, cost uint64, scope OpContext, rData []byte, depth int, err error)

	// FaultHook is invoked when an error occurs during the execution of an opcode.
	// Cost is zero; a preceding OpcodeHook may already have reported the computed cost.
	FaultHook = func(pc uint64, op byte, gas, cost uint64, scope OpContext, depth int, err error)

	// OpcodeHookV2 is the multi-dimensional successor to OpcodeHook: gas is the
	// budget before the opcode and cost its two-dimensional cost. If both hooks
	// are set, only V2 is invoked; register at most one.
	// If err is non-nil, cost is empty, matching OpcodeHook's zero cost.
	OpcodeHookV2 = func(pc uint64, op byte, gas Gas, cost OpCost, scope OpContext, rData []byte, depth int, err error)

	// FaultHookV2 is the multi-dimensional successor to FaultHook. See OpcodeHookV2
	// for how the two dimensions relate. Cost is always empty.
	FaultHookV2 = func(pc uint64, op byte, gas Gas, cost OpCost, scope OpContext, depth int, err error)

	// GasChangeHook reports execution gas changes. Transaction settlement
	// values can include execution-plus-state leftovers, including leftovers
	// consisting entirely of state gas. If GasChangeHookV2 is set, only V2 is
	// invoked.
	GasChangeHook = func(old, new uint64, reason GasChangeReason)

	// GasChangeHookV2 reports changes to both gas dimensions. Transaction
	// execution keeps State zero before Amsterdam, while direct EVM entry
	// points may carry a caller-supplied State budget. If both hooks are set,
	// only V2 is invoked.
	GasChangeHookV2 = func(old, new Gas, reason GasChangeReason)

	/*
		- Chain events -
	*/

	// BlockchainInitHook is called when the blockchain is initialized.
	BlockchainInitHook = func(chainConfig *params.ChainConfig)

	// CloseHook is called when the blockchain closes.
	CloseHook = func()

	// BlockStartHook is called before executing `block`.
	// `td` is the total difficulty prior to `block`.
	BlockStartHook = func(event BlockEvent)

	// BlockEndHook is called after executing a block.
	BlockEndHook = func(err error)

	// BlockCommittedHook is called after the import of a traced block has a commit
	// outcome. err is nil when the block was written or adopted, and non-nil when the
	// attempt left it unstored. It runs after BlockEndHook, so a tracer that publishes
	// per-block state can wait for the commit instead of publishing at execution end.
	BlockCommittedHook = func(hash common.Hash, err error)

	// SkippedBlockHook indicates a block was skipped during processing
	// due to it being known previously. This can happen e.g. when recovering
	// from a crash.
	SkippedBlockHook = func(event BlockEvent)

	// GenesisBlockHook is called when the genesis block is being processed.
	GenesisBlockHook = func(genesis *types.Block, alloc types.GenesisAlloc)

	// OnSystemCallStartHook is called when a system call is about to be executed. Today,
	// this hook is invoked when the EIP-4788 system call is about to be executed to set the
	// beacon block root.
	//
	// After this hook, the EVM call tracing will happened as usual so you will receive a `OnEnter/OnExit`
	// as well as state hooks between this hook and the `OnSystemCallEndHook`.
	//
	// Note that system call happens outside normal transaction execution, so the `OnTxStart/OnTxEnd` hooks
	// will not be invoked.
	OnSystemCallStartHook = func()

	// OnSystemCallStartHookV2 is called when a system call is about to be executed. Refer
	// to `OnSystemCallStartHook` for more information.
	OnSystemCallStartHookV2 = func(vm *VMContext)

	// OnSystemCallEndHook is called when a system call has finished executing. Today,
	// this hook is invoked when the EIP-4788 system call is about to be executed to set the
	// beacon block root.
	OnSystemCallEndHook = func()

	/*
		- State events -
	*/

	// BalanceChangeHook is called when the balance of an account changes.
	BalanceChangeHook = func(addr common.Address, prev, new *big.Int, reason BalanceChangeReason)

	// NonceChangeHook is called when the nonce of an account changes.
	NonceChangeHook = func(addr common.Address, prev, new uint64)

	// NonceChangeHookV2 is called when the nonce of an account changes.
	NonceChangeHookV2 = func(addr common.Address, prev, new uint64, reason NonceChangeReason)

	// CodeChangeHook is called when the code of an account changes.
	CodeChangeHook = func(addr common.Address, prevCodeHash common.Hash, prevCode []byte, codeHash common.Hash, code []byte)

	// StorageChangeHook is called when the storage of an account changes.
	StorageChangeHook = func(addr common.Address, slot common.Hash, prev, new common.Hash)

	// LogHook is called when a log is emitted.
	LogHook = func(log *types.Log)

	// BlockHashReadHook is called when EVM reads the blockhash of a block.
	BlockHashReadHook = func(blockNumber uint64, hash common.Hash)
)

type Hooks struct {
	// VM events
	OnTxStart     TxStartHook
	OnTxEnd       TxEndHook
	OnEnter       EnterHook
	OnEnterV2     EnterHookV2
	OnExit        ExitHook
	OnExitV2      ExitHookV2
	OnOpcode      OpcodeHook
	OnOpcodeV2    OpcodeHookV2
	OnFault       FaultHook
	OnFaultV2     FaultHookV2
	OnGasChange   GasChangeHook
	OnGasChangeV2 GasChangeHookV2
	// Chain events
	OnBlockchainInit    BlockchainInitHook
	OnClose             CloseHook
	OnBlockStart        BlockStartHook
	OnBlockEnd          BlockEndHook
	OnBlockCommitted    BlockCommittedHook
	OnSkippedBlock      SkippedBlockHook
	OnGenesisBlock      GenesisBlockHook
	OnSystemCallStart   OnSystemCallStartHook
	OnSystemCallStartV2 OnSystemCallStartHookV2
	OnSystemCallEnd     OnSystemCallEndHook
	// State events
	OnBalanceChange BalanceChangeHook
	OnNonceChange   NonceChangeHook
	OnNonceChangeV2 NonceChangeHookV2
	OnCodeChange    CodeChangeHook
	OnStorageChange StorageChangeHook
	OnLog           LogHook
	// Block hash read
	OnBlockHashRead BlockHashReadHook
}

// EmitSystemCallStart dispatches a system call start, preferring the hook that
// receives the VM context.
func (h *Hooks) EmitSystemCallStart(vm *VMContext) {
	if h == nil {
		return
	}
	if h.OnSystemCallStartV2 != nil {
		h.OnSystemCallStartV2(vm)
		return
	}
	if h.OnSystemCallStart != nil {
		h.OnSystemCallStart()
	}
}

// EmitSystemCallEnd dispatches a system call end.
func (h *Hooks) EmitSystemCallEnd() {
	if h != nil && h.OnSystemCallEnd != nil {
		h.OnSystemCallEnd()
	}
}

// HasGasHook reports whether any gas-change hook is registered.
func (h *Hooks) HasGasHook() bool {
	return h != nil && (h.OnGasChangeV2 != nil || h.OnGasChange != nil)
}

// EmitGasChange dispatches a gas change, preferring the V2 hook and falling
// back to the V1 hook with the execution dimension only. Only one is invoked.
func (h *Hooks) EmitGasChange(old, new Gas, reason GasChangeReason) {
	if h == nil || reason == GasChangeIgnored {
		return
	}
	if h.OnGasChangeV2 != nil {
		h.OnGasChangeV2(old, new, reason)
		return
	}
	if h.OnGasChange != nil {
		h.OnGasChange(old.Execution, new.Execution, reason)
	}
}

// EmitEnter dispatches a frame-entry event, preferring the multi-dimensional
// hook and falling back to the execution dimension for the single-dimensional one.
func (h *Hooks) EmitEnter(depth int, typ byte, from common.Address, to common.Address, input []byte, gas Gas, value *big.Int) {
	if h == nil {
		return
	}
	if h.OnEnterV2 != nil {
		h.OnEnterV2(depth, typ, from, to, input, gas, value)
		return
	}
	if h.OnEnter != nil {
		h.OnEnter(depth, typ, from, to, input, gas.Execution, value)
	}
}

// EmitExit dispatches a frame-exit event. The multi-dimensional hook receives the
// leftover budget; the single-dimensional one keeps receiving the execution gas
// the frame consumed, derived from the entry budget.
func (h *Hooks) EmitExit(depth int, output []byte, gas, gasLeft Gas, err error, reverted bool) {
	if h == nil {
		return
	}
	if h.OnExitV2 != nil {
		h.OnExitV2(depth, output, gasLeft, err, reverted)
		return
	}
	if h.OnExit != nil {
		var used uint64
		if gas.Execution > gasLeft.Execution {
			used = gas.Execution - gasLeft.Execution
		}
		h.OnExit(depth, output, used, err, reverted)
	}
}

// HasOpcodeHook reports whether an opcode hook is registered.
func (h *Hooks) HasOpcodeHook() bool {
	return h != nil && (h.OnOpcodeV2 != nil || h.OnOpcode != nil)
}

// EmitOpcode dispatches an opcode event.
func (h *Hooks) EmitOpcode(pc uint64, op byte, gas Gas, cost OpCost, scope OpContext, rData []byte, depth int, err error) {
	if h == nil {
		return
	}
	if h.OnOpcodeV2 != nil {
		h.OnOpcodeV2(pc, op, gas, cost, scope, rData, depth, err)
		return
	}
	if h.OnOpcode != nil {
		h.OnOpcode(pc, op, gas.Execution, cost.Execution, scope, rData, depth, err)
	}
}

// HasFaultHook reports whether a fault hook is registered.
func (h *Hooks) HasFaultHook() bool {
	return h != nil && (h.OnFaultV2 != nil || h.OnFault != nil)
}

// EmitFault dispatches an opcode fault event.
func (h *Hooks) EmitFault(pc uint64, op byte, gas Gas, cost OpCost, scope OpContext, depth int, err error) {
	if h == nil {
		return
	}
	if h.OnFaultV2 != nil {
		h.OnFaultV2(pc, op, gas, cost, scope, depth, err)
		return
	}
	if h.OnFault != nil {
		h.OnFault(pc, op, gas.Execution, cost.Execution, scope, depth, err)
	}
}

// BalanceChangeReason is used to indicate the reason for a balance change, useful
// for tracing and reporting.
type BalanceChangeReason byte

//go:generate go run golang.org/x/tools/cmd/stringer -type=BalanceChangeReason -output gen_balance_change_reason_stringer.go

const (
	BalanceChangeUnspecified BalanceChangeReason = 0

	// Issuance
	// BalanceIncreaseRewardMineUncle is a reward for mining an uncle block.
	BalanceIncreaseRewardMineUncle BalanceChangeReason = 1
	// BalanceIncreaseRewardMineBlock is a reward for mining a block.
	BalanceIncreaseRewardMineBlock BalanceChangeReason = 2
	// BalanceIncreaseWithdrawal is ether withdrawn from the beacon chain.
	BalanceIncreaseWithdrawal BalanceChangeReason = 3
	// BalanceIncreaseGenesisBalance is ether allocated at the genesis block.
	BalanceIncreaseGenesisBalance BalanceChangeReason = 4

	// Transaction fees
	// BalanceIncreaseRewardTransactionFee is the transaction tip increasing block builder's balance.
	BalanceIncreaseRewardTransactionFee BalanceChangeReason = 5
	// BalanceDecreaseGasBuy is spent to purchase gas for execution a transaction.
	// Part of this gas will be burnt as per EIP-1559 rules.
	BalanceDecreaseGasBuy BalanceChangeReason = 6
	// BalanceIncreaseGasReturn is ether returned for unused gas at the end of execution.
	BalanceIncreaseGasReturn BalanceChangeReason = 7

	// DAO fork
	// BalanceIncreaseDaoContract is ether sent to the DAO refund contract.
	BalanceIncreaseDaoContract BalanceChangeReason = 8
	// BalanceDecreaseDaoAccount is ether taken from a DAO account to be moved to the refund contract.
	BalanceDecreaseDaoAccount BalanceChangeReason = 9

	// BalanceChangeTransfer is ether transferred via a call.
	// it is a decrease for the sender and an increase for the recipient.
	BalanceChangeTransfer BalanceChangeReason = 10
	// BalanceChangeTouchAccount is a transfer of zero value. It is only there to
	// touch-create an account.
	BalanceChangeTouchAccount BalanceChangeReason = 11

	// BalanceIncreaseSelfdestruct is added to the recipient as indicated by a selfdestructing account.
	BalanceIncreaseSelfdestruct BalanceChangeReason = 12
	// BalanceDecreaseSelfdestruct is deducted from a contract due to self-destruct.
	BalanceDecreaseSelfdestruct BalanceChangeReason = 13
	// BalanceDecreaseSelfdestructBurn is the balance burnt by a self-destruct,
	// reported at the end of the transaction: what the destruct cleared plus any
	// ether that arrived in the destructed account afterwards. The EVM moves a
	// transferred balance out before the destruct, so what it clears - and this
	// reports - is the part that is destroyed, namely the balance of a
	// self-destruct that appoints itself as recipient. A destruct whose balance
	// is preserved (EIP-8246) reports no burn.
	//
	// A destruct that appoints itself as recipient also surfaces the clearing
	// as a BalanceDecreaseSelfdestruct at the destruct itself, so the two
	// reasons describe the same burn and must not be added up.
	BalanceDecreaseSelfdestructBurn BalanceChangeReason = 14

	// BalanceChangeRevert is emitted when the balance is reverted back to a previous value due to call failure.
	// It is only emitted when the tracer has opted in to use the journaling wrapper (WrapWithJournal).
	BalanceChangeRevert BalanceChangeReason = 15
)

// Gas is the multi-dimensional gas vector introduced by EIP-8037. Transaction
// execution keeps State zero before Amsterdam, while direct EVM entry points
// may carry a caller-supplied State budget.
type Gas struct {
	Execution uint64
	State     uint64
}

// OpCost is the two-dimensional cost of a single opcode (EIP-8037). State is
// the net state gas the opcode charges before any frame it creates is entered:
// positive for a charge, negative when the opcode refills state gas, as an
// SSTORE does when it clears a slot the transaction created.
type OpCost struct {
	Execution uint64
	State     int64
}

// GasChangeReason is used to indicate the reason for a gas change, useful
// for tracing and reporting.
//
// There is essentially two types of gas changes, those that can be emitted once per transaction
// and those that can be emitted on a call basis, so possibly multiple times per transaction.
//
// They can be recognized easily by their name, those that start with `GasChangeTx` are emitted
// once per transaction, while those that start with `GasChangeCall` are emitted on a call basis.
type GasChangeReason byte

const (
	GasChangeUnspecified GasChangeReason = 0

	// GasChangeTxInitialBalance is the initial balance for the call which will be equal to the gasLimit of the call. There is only
	// one such gas change per transaction.
	GasChangeTxInitialBalance GasChangeReason = 1
	// GasChangeTxIntrinsicGas is the amount of gas that will be charged for the intrinsic cost of the transaction, there is
	// always exactly one of those per transaction.
	GasChangeTxIntrinsicGas GasChangeReason = 2
	// GasChangeTxRefunds is the sum of all refunds which happened during the tx execution (e.g. storage slot being cleared)
	// this generates an increase in gas. There is at most one of such gas change per transaction.
	GasChangeTxRefunds GasChangeReason = 3
	// GasChangeTxLeftOverReturned is the amount of gas left over at the end of transaction's execution that will be returned
	// to the account. This change will always be a negative change as we "drain" left over gas towards 0. If there was no gas
	// left at the end of execution, no such even will be emitted. For native-fee transactions, the returned gas's value in Wei
	// is returned to the sender; for TRC21 token-fee transactions, no Wei is returned, but the event is still emitted.
	// There is at most one of such gas change per transaction.
	GasChangeTxLeftOverReturned GasChangeReason = 4

	// GasChangeCallInitialBalance is the initial balance for the call which will be equal to the gasLimit of the call. There is only
	// one such gas change per call.
	GasChangeCallInitialBalance GasChangeReason = 5
	// GasChangeCallLeftOverReturned is recorded on the callee: its leftover leaving
	// it for the caller, always down to 0. Emitted before the callee's OnExit; not
	// emitted when no gas is left. The caller books the same transfer as
	// GasChangeCallLeftOverRefunded.
	GasChangeCallLeftOverReturned GasChangeReason = 6
	// GasChangeCallLeftOverRefunded is recorded on the caller: the callee's
	// leftover arriving, always an increase. Emitted after the callee's OnExit;
	// not emitted when nothing is refunded. For the top-level frame the caller is
	// the transaction itself.
	GasChangeCallLeftOverRefunded GasChangeReason = 7
	// GasChangeCallContractCreation is the amount of gas that will be burned for a CREATE.
	GasChangeCallContractCreation GasChangeReason = 8
	// GasChangeCallContractCreation2 is the amount of gas that will be burned for a CREATE2.
	GasChangeCallContractCreation2 GasChangeReason = 9
	// GasChangeCallCodeStorage is the amount of gas that will be charged for code storage.
	GasChangeCallCodeStorage GasChangeReason = 10
	// GasChangeCallOpCode is the amount of gas that will be charged for an opcode executed by the EVM, exact opcode that was
	// performed can be check by `OnOpcode` handling.
	GasChangeCallOpCode GasChangeReason = 11
	// GasChangeCallPrecompiledContract is the amount of gas that will be charged for a precompiled contract execution.
	GasChangeCallPrecompiledContract GasChangeReason = 12
	// GasChangeCallStorageColdAccess is the amount of gas that will be charged for a cold storage access as controlled by EIP2929 rules.
	//
	// Deprecated: no longer emitted. Cold accesses are charged while computing an
	// opcode's dynamic gas and are reported by its GasChangeCallOpCode event.
	GasChangeCallStorageColdAccess GasChangeReason = 13
	// GasChangeCallFailedExecution is the whole movement of a halted frame: the
	// execution gas it burns and the state-gas refilled by rolling its state
	// back. A revert reports that refill as GasChangeRefundRevertedState instead.
	GasChangeCallFailedExecution GasChangeReason = 14
	// GasChangeTxDataFloor is the amount of extra gas the transaction has to pay to reach the minimum gas requirement for the
	// transaction data. This change will always be a negative change.
	GasChangeTxDataFloor GasChangeReason = 19

	// GasChangeRefundAccountCreation represents the cancellation of a
	// pre-charged account-creation cost when no account is created inside a
	// frame.
	GasChangeRefundAccountCreation GasChangeReason = 20

	// GasChangeTxRuntimeGas is the gas charged for the state-dependent costs of
	// the transaction per EIP-2780. It always precedes top-level frame entry,
	// but follows intrinsic gas only on paths that emit an intrinsic event; it
	// is emitted by a covered recipient charge in the transaction transition.
	// At most one per transaction.
	GasChangeTxRuntimeGas GasChangeReason = 21

	// GasChangeRefundRevertedState is the state-gas refilled into a frame's budget
	// when it reverts, because the state creations it paid for are rolled back
	// (EIP-8037).
	GasChangeRefundRevertedState GasChangeReason = 23

	// GasChangeTxGasForwarded is the transaction's whole budget being handed to its
	// top-level frame, which reports the receiving side as GasChangeCallInitialBalance.
	// Deeper frames are funded by their caller's opcode instead.
	GasChangeTxGasForwarded GasChangeReason = 24

	// GasChangeStateGasRepaid is state-gas moved from a frame's reservoir back to
	// its gas_left when a child merges, repaying execution gas the frame had lent
	// to state charges that the child then refilled (EIP-8037). Emitted right
	// after GasChangeCallLeftOverRefunded; not emitted when nothing is owed.
	GasChangeStateGasRepaid GasChangeReason = 25

	// GasChangeRefundAuthorization is the net unused part of the EIP-7702
	// authorization state-gas prepayment charged with the intrinsic gas,
	// including the prepayment of tuples that are rejected without applying a
	// delegation. It is emitted at most once, when applying the authorizations
	// changes the balance, and always before the top-level recipient charge.
	//
	// Kept clear of upstream's low reason range.
	GasChangeRefundAuthorization GasChangeReason = 0xFE

	// GasChangeTxRecipientRefund is the cancellation of the EIP-2780 recipient
	// charge when the top-level transfer is rejected before dispatch because a
	// frame callback invalidated the sender's balance. Kept clear of upstream's
	// low reason range.
	GasChangeTxRecipientRefund GasChangeReason = 0xFD

	// GasChangeTxRefundAccountCreation is the transaction-boundary cancellation
	// of the top-level account-creation charge when no account is created.
	// Kept clear of upstream's low reason range.
	GasChangeTxRefundAccountCreation GasChangeReason = 0xFC

	// GasChangeIgnored is a special value that can be used to indicate that the gas change should be ignored as
	// it will be "manually" tracked by a direct emit of the gas change event.
	GasChangeIgnored GasChangeReason = 0xFF
)

// NonceChangeReason is used to indicate the reason for a nonce change.
type NonceChangeReason byte

const (
	NonceChangeUnspecified NonceChangeReason = 0

	// NonceChangeGenesis is the nonce allocated to accounts at genesis.
	NonceChangeGenesis NonceChangeReason = 1

	// NonceChangeEoACall is the nonce change due to an EoA call.
	NonceChangeEoACall NonceChangeReason = 2

	// NonceChangeContractCreator is the nonce change of an account creating a contract.
	NonceChangeContractCreator NonceChangeReason = 3

	// NonceChangeNewContract is the nonce change of a newly created contract.
	NonceChangeNewContract NonceChangeReason = 4

	// NonceChangeAuthorization is the nonce change due to a EIP-7702 authorization.
	NonceChangeAuthorization NonceChangeReason = 5

	// NonceChangeRevert is emitted when the nonce is reverted back to a previous
	// value due to call failure or a top-level pre-execution rollback.
	NonceChangeRevert NonceChangeReason = 6
)
