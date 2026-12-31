// Copyright 2014 The go-ethereum Authors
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

package core

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

// ExecutionResult includes all output after executing given evm
// message no matter the execution itself is successful or not.
type ExecutionResult struct {
	UsedGas    uint64 // Total used gas, refunded gas is deducted
	MaxUsedGas uint64 // Maximum gas consumed during execution, excluding gas refunds.
	Err        error  // Any error encountered during the execution(listed in core/vm/errors.go)
	ReturnData []byte // Returned data from evm(function result or data supplied with revert opcode)
}

// Failed returns the indicator whether the execution is successful or not
func (result *ExecutionResult) Failed() bool { return result.Err != nil }

// Return is a helper function to help caller distinguish between revert reason
// and function return. Return returns the data after execution if no error occurs.
func (result *ExecutionResult) Return() []byte {
	if result.Err != nil {
		return nil
	}
	return common.CopyBytes(result.ReturnData)
}

// Revert returns the concrete revert reason if the execution is aborted by `REVERT`
// opcode. Note the reason can be nil if no data supplied with revert opcode.
func (result *ExecutionResult) Revert() []byte {
	if result.Err != vm.ErrExecutionReverted {
		return nil
	}
	return common.CopyBytes(result.ReturnData)
}

// IntrinsicGas computes the 'intrinsic gas' for a message with the given data.
// EIP-2028 calldata pricing and the EIP-3860 initcode word cost follow this
// chain's own schedule, the Prague and EIP-1559 forks respectively, where
// upstream gates them on Istanbul and Shanghai.
func IntrinsicGas(data []byte, accessList types.AccessList, authList []types.SetCodeAuthorization, from common.Address, to *common.Address, value *uint256.Int, rules params.Rules) (uint64, error) {
	isContractCreation := to == nil

	// Set the starting gas for the raw transaction
	var gas uint64
	if rules.IsAmsterdam {
		gas = intrinsicBaseGasEIP2780(from, to, value)
	} else if isContractCreation && rules.IsHomestead {
		gas = params.TxGasContractCreation
	} else {
		gas = params.TxGas
	}
	// Add gas for authorizations
	if authList != nil {
		if rules.IsAmsterdam {
			gas += uint64(len(authList)) * params.TxAuthTupleRegularGas
		} else {
			gas += uint64(len(authList)) * params.CallNewAccountGas
		}
	}
	dataLen := uint64(len(data))
	// Bump the required gas by the amount of transactional data
	if dataLen > 0 {
		// Zero and non-zero bytes are priced differently
		z := uint64(bytes.Count(data, []byte{0}))
		nz := dataLen - z
		nonZeroGas := params.TxDataNonZeroGasFrontier
		if rules.IsPrague {
			nonZeroGas = params.TxDataNonZeroGasEIP2028
		}

		// Make sure we don't exceed uint64 for all data combinations
		if (math.MaxUint64-gas)/nonZeroGas < nz {
			return 0, ErrGasUintOverflow
		}
		gas += nz * nonZeroGas

		if (math.MaxUint64-gas)/params.TxDataZeroGas < z {
			return 0, ErrGasUintOverflow
		}
		gas += z * params.TxDataZeroGas

		if isContractCreation && rules.IsEIP1559 {
			lenWords := toWordSize(dataLen)
			if (math.MaxUint64-gas)/params.InitCodeWordGas < lenWords {
				return 0, ErrGasUintOverflow
			}
			gas += lenWords * params.InitCodeWordGas
		}
	}
	if accessList != nil {
		addresses := uint64(len(accessList))
		storageKeys := uint64(accessList.StorageKeys())

		// Amsterdam re-prices the per-entry access-list cost
		addressCost := params.TxAccessListAddressGas
		storageKeyCost := params.TxAccessListStorageKeyGas
		if rules.IsAmsterdam {
			addressCost = params.TxAccessListAddressGasAmsterdam
			storageKeyCost = params.TxAccessListStorageKeyGasAmsterdam
		}
		if (math.MaxUint64-gas)/addressCost < addresses {
			return 0, ErrGasUintOverflow
		}
		gas += addresses * addressCost
		if (math.MaxUint64-gas)/storageKeyCost < storageKeys {
			return 0, ErrGasUintOverflow
		}
		gas += storageKeys * storageKeyCost

		// EIP-7981: access list data is charged in addition to the base charge.
		if rules.IsAmsterdam {
			const (
				addressCost    = common.AddressLength * params.TxCostFloorPerToken7976 * params.TxTokenPerNonZeroByte
				storageKeyCost = common.HashLength * params.TxCostFloorPerToken7976 * params.TxTokenPerNonZeroByte
			)
			if (math.MaxUint64-gas)/addressCost < addresses {
				return 0, ErrGasUintOverflow
			}
			gas += addresses * addressCost
			if (math.MaxUint64-gas)/storageKeyCost < storageKeys {
				return 0, ErrGasUintOverflow
			}
			gas += storageKeys * storageKeyCost
		}
	}
	return gas, nil
}

// intrinsicBaseGasEIP2780 computes the intrinsic base cost of the transaction:
// the per-resource decomposition of the flat 21,000.
func intrinsicBaseGasEIP2780(from common.Address, to *common.Address, value *uint256.Int) uint64 {
	var (
		isContractCreation = to == nil
		isSelfTransfer     = to != nil && *to == from
		hasValue           = value != nil && !value.IsZero()
	)
	// tx.sender: signature recovery, the sender account's access and write,
	// and the inclusion of the transaction in the block.
	gas := params.TxBaseCost2780

	// tx.to charge, at the cold rate regardless of the account's actual warmth.
	switch {
	case isSelfTransfer:
		// The recipient account is already accessed and written as the sender.
	case isContractCreation:
		gas += params.CreateAccessAmsterdam
	default:
		gas += params.ColdAccountAccessAmsterdam
	}

	// tx.value charge.
	switch {
	case !hasValue || isSelfTransfer || isContractCreation:
		// No transfer log and no recipient balance write.
	default:
		gas += params.TxValueCost2780
	}
	return gas
}

// FloorDataGas computes the minimum gas required for a transaction based on its
// data tokens. The per-token price follows EIP-7623 before Amsterdam and
// EIP-7976 from Amsterdam on; EIP-7981 charges the access list as tokens too.
func FloorDataGas(rules params.Rules, from common.Address, to *common.Address, value *uint256.Int, data []byte, accessList types.AccessList) (uint64, error) {
	var (
		tokens    uint64
		tokenCost uint64
	)
	if rules.IsAmsterdam {
		// EIP-7976 changes how calldata is priced.
		// From 10/40 to 64/64 for zero/non-zero bytes.
		dataLen := uint64(len(data))
		if math.MaxUint64/params.TxTokenPerNonZeroByte < dataLen {
			return 0, ErrGasUintOverflow
		}
		tokens = dataLen * params.TxTokenPerNonZeroByte
		tokenCost = params.TxCostFloorPerToken7976

		// EIP-7981 adds additional tokens for every entry in the access list.
		const addressTokenCost = uint64(common.AddressLength) * params.TxTokenPerNonZeroByte
		addresses := uint64(len(accessList))
		if (math.MaxUint64-tokens)/addressTokenCost < addresses {
			return 0, ErrGasUintOverflow
		}
		tokens += addresses * addressTokenCost

		const storageKeyTokenCost = uint64(common.HashLength) * params.TxTokenPerNonZeroByte
		storageKeys := uint64(accessList.StorageKeys())
		if (math.MaxUint64-tokens)/storageKeyTokenCost < storageKeys {
			return 0, ErrGasUintOverflow
		}
		tokens += storageKeys * storageKeyTokenCost
	} else {
		var (
			z  = uint64(bytes.Count(data, []byte{0}))
			nz = uint64(len(data)) - z
		)
		// Pre-Amsterdam
		if math.MaxUint64/params.TxTokenPerNonZeroByte < nz {
			return 0, ErrGasUintOverflow
		}
		tokens = nz * params.TxTokenPerNonZeroByte
		if math.MaxUint64-tokens < z {
			return 0, ErrGasUintOverflow
		}
		tokens += z
		tokenCost = params.TxCostFloorPerToken
	}
	// The floor is anchored to the transaction base cost. Under EIP-2780 that
	// base is the per-resource decomposition, so the floor cannot undercut it.
	floorBase := params.TxGas
	if rules.IsAmsterdam {
		floorBase = intrinsicBaseGasEIP2780(from, to, value)
	}
	// Check for overflow
	if (math.MaxUint64-floorBase)/tokenCost < tokens {
		return 0, ErrGasUintOverflow
	}
	// Minimum gas required for a transaction based on its data tokens.
	return floorBase + tokens*tokenCost, nil
}

// toWordSize returns the ceiled word size required for init code payment calculation.
func toWordSize(size uint64) uint64 {
	if size > math.MaxUint64-31 {
		return math.MaxUint64/32 + 1
	}

	return (size + 31) / 32
}

// A Message contains the data derived from a single transaction that is relevant to state
// processing.
type Message struct {
	To                    *common.Address
	From                  common.Address
	Nonce                 uint64
	Value                 *big.Int
	GasLimit              uint64
	GasPrice              *big.Int
	GasFeeCap             *big.Int
	GasTipCap             *big.Int
	BalanceTokenFee       *big.Int
	Data                  []byte
	AccessList            types.AccessList
	SetCodeAuthorizations []types.SetCodeAuthorization

	// When skipNonceCheck is true, the message nonce is not checked against the
	// account nonce in state.
	skipNonceCheck bool

	// When skipEOACheck is true, the message sender is not verified to be an EOA.
	skipEOACheck bool

	// When skipGasLimitCapCheck is true, the message gas limit is not checked
	// against the protocol defined tx gaslimit cap (EIP-7825, or EIP-8037 after
	// Amsterdam).
	skipGasLimitCapCheck bool

	// When skipExecutionGasCap is true, the whole gas limit is available for
	// execution after Amsterdam, instead of capping it at params.MaxTxGas and
	// moving the remainder into the EIP-8037 state gas reservoir.
	skipExecutionGasCap bool
}

// SkipNonceCheck disables the check of the message nonce against the account
// nonce in state.
func (msg *Message) SkipNonceCheck() *Message {
	msg.skipNonceCheck = true
	return msg
}

// SkipEOACheck disables the check that the message sender is an EOA.
func (msg *Message) SkipEOACheck() *Message {
	msg.skipEOACheck = true
	return msg
}

// SkipGasLimitCapCheck disables the check of the message gas limit against the
// protocol defined tx gaslimit cap.
func (msg *Message) SkipGasLimitCapCheck() *Message {
	msg.skipGasLimitCapCheck = true
	return msg
}

// SkipExecutionGasCapCheck lifts the params.MaxTxGas cap on the execution gas
// of the message after Amsterdam, so that the whole gas limit can be spent on
// execution.
func (msg *Message) SkipExecutionGasCapCheck() *Message {
	msg.skipExecutionGasCap = true
	return msg
}

// TransactionToMessage converts a transaction into a Message.
func TransactionToMessage(tx *types.Transaction, s types.Signer, balanceFee, blockNumber, baseFee *big.Int, chainConfig *params.ChainConfig) (*Message, error) {
	msg := &Message{
		Nonce:                 tx.Nonce(),
		GasLimit:              tx.Gas(),
		GasPrice:              tx.GasPrice(),
		GasFeeCap:             tx.GasFeeCap(),
		GasTipCap:             tx.GasTipCap(),
		To:                    tx.To(),
		Value:                 tx.Value(),
		Data:                  tx.Data(),
		AccessList:            tx.AccessList(),
		SetCodeAuthorizations: tx.SetCodeAuthorizations(),
		BalanceTokenFee:       balanceFee,
	}

	if balanceFee != nil {
		if blockNumber != nil {
			price, err := params.GetGasPriceForTRC21(blockNumber, chainConfig)
			if err != nil {
				return nil, err
			}
			msg.GasPrice = price
		}
	} else if baseFee != nil {
		// If baseFee provided, set gasPrice to effectiveGasPrice.
		msg.GasPrice = msg.GasPrice.Add(msg.GasTipCap, baseFee)
		if msg.GasPrice.Cmp(msg.GasFeeCap) > 0 {
			msg.GasPrice = msg.GasFeeCap
		}
	}

	var err error
	msg.From, err = types.Sender(s, tx)
	return msg, err
}

// ApplyMessage computes the new state by applying the given message
// against the old state within the environment.
//
// ApplyMessage returns the bytes returned by any EVM execution (if it took place),
// the gas used (which includes gas refunds) and an error if it failed. An error always
// indicates a core error meaning that the message would always fail for that particular
// state and would never be accepted within a block.
func ApplyMessage(evm *vm.EVM, msg *Message, gp *GasPool, owner common.Address) (*ExecutionResult, error) {
	// Do not panic if the gas pool is nil. This is allowed when executing
	// a single message via RPC invocation.
	if gp == nil {
		gp = NewGasPool(msg.GasLimit)
	}
	evm.SetTxContext(NewEVMTxContext(msg))
	return newStateTransition(evm, msg, gp).execute(owner)
}

// stateTransition represents a state transition.
//
// == The State Transitioning Model
//
// A state transition is a change made when a transaction is applied to the current world
// state. The state transitioning model does all the necessary work to work out a valid new
// state root.
//
//  1. Nonce handling
//  2. Pre pay gas
//  3. Create a new state object if the recipient is nil
//  4. Value transfer
//
// == If contract creation ==
//
//	4a. Attempt to run transaction data
//	4b. If valid, use result as code for the new state object
//
// == end ==
//
//  5. Run Script section
//  6. Derive new state root
type stateTransition struct {
	gp           *GasPool
	msg          *Message
	gasRemaining vm.GasBudget
	state        vm.StateDB
	evm          *vm.EVM

	// pendingAuthChanges records the EIP-7702 nonce and code writes applied
	// before the first frame. A runtime-charge rollback reverts the StateDB
	// snapshot directly, which emits no trace hooks, so these records let the
	// transaction emit the matching inverse events itself.
	pendingAuthChanges []authStateChange
}

// authStateChange is one EIP-7702 nonce or code write applied in the
// pre-execution phase.
type authStateChange struct {
	authority   common.Address
	prevNonce   uint64
	newNonce    uint64
	codeChanged bool
	prevCode    []byte
	newCode     []byte
}

// newStateTransition initialises and returns a new state transition object.
func newStateTransition(evm *vm.EVM, msg *Message, gp *GasPool) *stateTransition {
	return &stateTransition{
		gp:    gp,
		evm:   evm,
		msg:   msg,
		state: evm.StateDB,
	}
}

func (st *stateTransition) from() common.Address {
	f := st.msg.From
	if !st.state.Exist(f) {
		st.state.CreateAccount(f)
	}
	return f
}

func (st *stateTransition) to() common.Address {
	if st.msg == nil {
		return common.Address{}
	}
	to := st.msg.To
	if to == nil {
		return common.Address{} // contract creation
	}
	if !st.state.Exist(*to) {
		st.state.CreateAccount(*to)
	}
	return *to
}

func (st *stateTransition) buyGas() error {
	mgval := new(big.Int).SetUint64(st.msg.GasLimit)
	mgval = mgval.Mul(mgval, st.msg.GasPrice)
	if st.msg.BalanceTokenFee == nil {
		balanceCheck := mgval
		if st.msg.GasFeeCap != nil {
			balanceCheck = new(big.Int).SetUint64(st.msg.GasLimit)
			balanceCheck = balanceCheck.Mul(balanceCheck, st.msg.GasFeeCap)
			balanceCheck.Add(balanceCheck, st.msg.Value)
		}
		if have, want := st.state.GetBalance(st.msg.From), balanceCheck; have.Cmp(want) < 0 {
			return fmt.Errorf("%w: address %v have %v want %v", ErrInsufficientFunds, st.msg.From.Hex(), have, want)
		}
	} else if st.msg.BalanceTokenFee.Cmp(mgval) < 0 {
		return ErrInsufficientFunds
	}
	isAmsterdam := st.evm.ChainConfig().IsAmsterdam(st.evm.Context.BlockNumber)

	// Reserve the gas budget in the block gas pool
	executionGas := st.msg.GasLimit
	if isAmsterdam && !st.msg.skipExecutionGasCap {
		executionGas = min(executionGas, params.MaxTxGas)
	}
	var err error
	if isAmsterdam {
		err = st.gp.CheckGasAmsterdam(executionGas, st.msg.GasLimit)
	} else {
		err = st.gp.CheckGasLegacy(st.msg.GasLimit)
	}
	if err != nil {
		return err
	}

	// After Amsterdam we limit the execution gas to 16M, the data gas to the
	// transaction limit, unless the message lifts the execution cap.
	st.gasRemaining = vm.NewGasBudget(executionGas, st.msg.GasLimit-executionGas)

	if st.evm.Config.Tracer.HasGasHook() {
		st.evm.Config.Tracer.EmitGasChange(tracing.Gas{}, st.gasRemaining.AsTracing(), tracing.GasChangeTxInitialBalance)
	}
	// Deduct the gas cost from the sender's balance
	if st.msg.BalanceTokenFee == nil {
		st.state.SubBalance(st.msg.From, mgval, tracing.BalanceDecreaseGasBuy)
	}
	return nil
}

func (st *stateTransition) preCheck(rules params.Rules) error {
	// Only check transactions that are not fake
	msg := st.msg
	if !msg.skipNonceCheck {
		// Make sure this transaction's nonce is correct.
		stNonce := st.state.GetNonce(msg.From)
		if msgNonce := msg.Nonce; stNonce < msgNonce {
			return fmt.Errorf("%w: address %v, tx: %d state: %d", ErrNonceTooHigh,
				msg.From.Hex(), msgNonce, stNonce)
		} else if stNonce > msgNonce {
			return fmt.Errorf("%w: address %v, tx: %d state: %d", ErrNonceTooLow,
				msg.From.Hex(), msgNonce, stNonce)
		} else if stNonce+1 < stNonce {
			return fmt.Errorf("%w: address %v, nonce: %d", ErrNonceMax,
				msg.From.Hex(), stNonce)
		}
	}
	if !msg.skipGasLimitCapCheck {
		// Verify tx gas limit does not exceed the EIP-8037 total cap, or the
		// EIP-7825 cap before it.
		if err := CheckGasLimitCap(msg.GasLimit, rules); err != nil {
			return err
		}
	}
	if !msg.skipEOACheck {
		// Make sure the sender is an EOA
		code := st.state.GetCode(msg.From)
		_, delegated := types.ParseDelegation(code)
		if len(code) > 0 && !delegated {
			return fmt.Errorf("%w: address %v, len(code): %d", ErrSenderNoEOA, msg.From.Hex(), len(code))
		}
	}
	// Make sure that transaction gasFeeCap is greater than the baseFee (post london)
	if rules.IsEIP1559 {
		// Skip the checks if gas fields are zero and baseFee was explicitly disabled (eth_call)
		skipCheck := st.evm.Config.NoBaseFee && msg.GasFeeCap.BitLen() == 0 && msg.GasTipCap.BitLen() == 0
		if !skipCheck {
			if l := msg.GasFeeCap.BitLen(); l > 256 {
				return fmt.Errorf("%w: address %v, maxFeePerGas bit length: %d", ErrFeeCapVeryHigh,
					msg.From.Hex(), l)
			}
			if l := msg.GasTipCap.BitLen(); l > 256 {
				return fmt.Errorf("%w: address %v, maxPriorityFeePerGas bit length: %d", ErrTipVeryHigh,
					msg.From.Hex(), l)
			}
			if msg.GasFeeCap.Cmp(msg.GasTipCap) < 0 {
				return fmt.Errorf("%w: address %v, maxPriorityFeePerGas: %s, maxFeePerGas: %s", ErrTipAboveFeeCap,
					msg.From.Hex(), msg.GasTipCap, msg.GasFeeCap)
			}
			// This will panic if baseFee is nil, but basefee presence is verified
			// as part of header validation.
			if !types.IsSpecialTx(msg.To) && msg.GasFeeCap.Cmp(st.evm.Context.BaseFee) < 0 {
				return fmt.Errorf("%w: address %v, maxFeePerGas: %s baseFee: %s", ErrFeeCapTooLow,
					msg.From.Hex(), msg.GasFeeCap, st.evm.Context.BaseFee)
			}
		}
	}
	// Check that the access list is only present once type-1 is enabled. The pool
	// gates type-1 on EIP-1559 here, so this follows the pool, not Berlin.
	if msg.AccessList != nil && !rules.IsEIP1559 {
		return fmt.Errorf("%w: access list tx (sender %v)", ErrTxTypeNotSupported, msg.From)
	}
	// Check that EIP-7702 authorization list signatures are well formed.
	if msg.SetCodeAuthorizations != nil {
		if !rules.IsPrague {
			return fmt.Errorf("%w: setcode tx (sender %v)", ErrTxTypeNotSupported, msg.From)
		}
		if msg.To == nil {
			return fmt.Errorf("%w (sender %v)", ErrSetCodeTxCreate, msg.From)
		}
		if len(msg.SetCodeAuthorizations) == 0 {
			return fmt.Errorf("%w (sender %v)", ErrEmptyAuthList, msg.From)
		}
	}
	// Check whether the init code size has been exceeded (EIP-3860).
	if msg.To == nil {
		if err := vm.CheckMaxInitCodeSize(&rules, uint64(len(msg.Data))); err != nil {
			return err
		}
	}
	return st.buyGas()
}

// CheckGasLimitCap checks the tx gas limit against the EIP-8037 total cap, or the EIP-7825 cap before it.
func CheckGasLimitCap(gasLimit uint64, rules params.Rules) error {
	if rules.IsAmsterdam && gasLimit > params.MaxTxTotalGas {
		return fmt.Errorf("%w (cap: %d, tx: %d)", ErrGasLimitTooHigh, params.MaxTxTotalGas, gasLimit)
	}
	if !rules.IsAmsterdam && rules.IsOsaka && gasLimit > params.MaxTxGas {
		return fmt.Errorf("%w (cap: %d, tx: %d)", ErrGasLimitTooHigh, params.MaxTxGas, gasLimit)
	}
	return nil
}

// execute will transition the state by applying the current message and
// returning the evm execution result with following fields.
//
//   - used gas: total gas used (including gas being refunded)
//   - returndata: the returned data from evm
//   - concrete execution error: various EVM errors which abort the execution, e.g.
//     ErrOutOfGas, ErrExecutionReverted
//
// However if any consensus issue encountered, return the error directly with
// nil evm execution result.
func (st *stateTransition) execute(owner common.Address) (*ExecutionResult, error) {
	rules := st.evm.ChainConfig().Rules(st.evm.Context.BlockNumber)
	// Validate the message and pre-pay gas.
	if err := st.preCheck(rules); err != nil {
		return nil, err
	}

	// Charge intrinsic gas (with overflow detection inside IntrinsicGas).
	var (
		msg              = st.msg
		contractCreation = msg.To == nil
		floorDataGas     uint64
	)

	value, overflow := uint256.FromBig(msg.Value)
	if overflow {
		return nil, fmt.Errorf("%w: address %v", types.ErrUint256Overflow, msg.From.Hex())
	}

	intrinsicGas, err := IntrinsicGas(msg.Data, msg.AccessList, msg.SetCodeAuthorizations, msg.From, msg.To, value, rules)
	if err != nil {
		return nil, err
	}
	prior, sufficient := st.gasRemaining.Charge(vm.GasCosts{ExecutionGas: intrinsicGas})
	if !sufficient {
		return nil, fmt.Errorf("%w: have %d, want %d", ErrIntrinsicGas, st.gasRemaining.ExecutionGas, intrinsicGas)
	}
	if st.evm.Config.Tracer.HasGasHook() {
		st.evm.Config.Tracer.EmitGasChange(prior.AsTracing(), st.gasRemaining.AsTracing(), tracing.GasChangeTxIntrinsicGas)
	}

	// Validate the EIP-7623 calldata floor against the gas limit. The floor inflates
	// the total gas usage at tx end, so the gas limit must be sufficient to cover that.
	if rules.IsPrague {
		floorDataGas, err = FloorDataGas(rules, msg.From, msg.To, value, msg.Data, msg.AccessList)
		if err != nil {
			return nil, err
		}
		// Make sure the transaction has sufficient gas allowance to
		// pay the floor cost.
		if msg.GasLimit < floorDataGas {
			return nil, fmt.Errorf("%w: have %d, want %d", ErrFloorDataGas, msg.GasLimit, floorDataGas)
		}
		// In Amsterdam, the transaction gas limit is allowed to exceed
		// params.MaxTxGas, but the calldata floor cost is capped by it.
		if rules.IsAmsterdam && !msg.skipExecutionGasCap && max(intrinsicGas, floorDataGas) > params.MaxTxGas {
			return nil, fmt.Errorf("%w: intrinsic cost %v, floor: %v", ErrFloorDataGas, intrinsicGas, floorDataGas)
		}
	}

	// Top-call affordability, the sender must still be able to cover the value
	// transfer of the top frame after gas pre-pay.
	if !value.IsZero() && !st.evm.Context.CanTransfer(st.state, msg.From, value) {
		return nil, fmt.Errorf("%w: address %v", ErrInsufficientFundsForTransfer, msg.From.Hex())
	}

	// Execute the preparatory steps for state transition which includes:
	// - prepare accessList(post-berlin)
	// - reset transient storage(EIP-1153)
	precompiles := vm.ActivePrecompiles(rules)
	if rules.IsAmsterdam {
		precompiles = st.evm.PrecompileAddresses()
	}
	st.state.Prepare(rules, msg.From, st.evm.Context.Coinbase, msg.To, precompiles, msg.AccessList)

	// Execute the top-most frame
	var (
		ret   []byte
		vmerr error // vm errors do not effect consensus and are therefore not assigned to err
	)
	if contractCreation {
		ret, vmerr = st.executeCreate(rules, value)
	} else {
		ret, vmerr = st.executeCall(rules, value)
	}

	// Settle down the gas usage and refund the ETH back if any remaining
	gasUsed, peakUsed, err := st.settleGas(rules, floorDataGas)
	if err != nil {
		return nil, err
	}

	// GasPrice of special tx is always 0, so we can skip AddBalance
	if !types.IsSpecialTx(msg.To) {
		cfg := st.evm.ChainConfig()
		if cfg != nil && cfg.TIPTRC21FeeBlock != nil && st.evm.Context.BlockNumber.Cmp(cfg.TIPTRC21FeeBlock) > 0 {
			if (owner != common.Address{}) {
				// The burn fork leaves only the tip for the owner (ADR-0007)
				burn := rules.IsTIPBaseFeeBurn && st.evm.Context.BaseFee != nil
				fee := msg.GasPrice
				if burn {
					fee = new(big.Int).Sub(msg.GasPrice, st.evm.Context.BaseFee)
					if fee.Sign() < 0 {
						fee.SetUint64(0)
					}
				}
				// A zero credit still touches an empty owner, which empty-account
				// deletion can remove together with its storage.
				if fee.Sign() > 0 || !burn {
					st.state.AddBalance(owner, new(big.Int).Mul(new(big.Int).SetUint64(gasUsed), fee), tracing.BalanceIncreaseRewardTransactionFee)
				}
			}
		} else {
			effectiveTip := msg.GasPrice
			if rules.IsEIP1559 {
				effectiveTip = new(big.Int).Sub(msg.GasPrice, st.evm.Context.BaseFee)
			}
			if st.evm.Config.NoBaseFee && msg.GasFeeCap.Sign() == 0 && msg.GasTipCap.Sign() == 0 {
				// Zero the tip when NoBaseFee is set and the fee fields are 0.
				// This avoids a negative effectiveTip when simulating calls,
				// while the coinbase is still accessed like in a real block.
				effectiveTip = new(big.Int)
			}
			fee := new(big.Int).SetUint64(gasUsed)
			fee.Mul(fee, effectiveTip)
			st.state.AddBalance(st.evm.Context.Coinbase, fee, tracing.BalanceIncreaseRewardTransactionFee)
		}
	}

	return &ExecutionResult{
		UsedGas:    gasUsed,
		MaxUsedGas: peakUsed,
		Err:        vmerr,
		ReturnData: ret,
	}, nil
}

// executeCreate runs the top-level frame of a contract-creation transaction
// and returns the EVM return data and the frame-level execution error.
func (st *stateTransition) executeCreate(rules params.Rules, value *uint256.Int) ([]byte, error) {
	msg := st.msg

	var chargedCreation bool
	if rules.IsAmsterdam {
		nonce := st.state.GetNonce(msg.From)
		addr := crypto.CreateAddress(msg.From, nonce)
		if nonce != math.MaxUint64 && st.state.Empty(addr) {
			if !st.chargeRuntimeGas(vm.GasCosts{StateGas: params.AccountCreationSize * st.evm.Context.CostPerStateByte}) {
				// The nonce increment normally performed inside evm.Create
				// must still happen for the included transaction.
				st.state.SetNonce(msg.From, nonce+1, tracing.NonceChangeContractCreator)
				vm.HaltTopFrame(st.evm, &st.gasRemaining, vm.CREATE, msg.From, addr, msg.Data, value.ToBig(), vm.ErrOutOfGas)
				return nil, vm.ErrOutOfGas
			}
			chargedCreation = true
		}
	}
	// The first frame is entered with the gas remaining after the runtime charges.
	prior := st.gasRemaining
	child := st.gasRemaining.ForwardAll()
	st.traceBudgetChange(prior, tracing.GasChangeTxGasForwarded)

	ret, _, result, vmerr := st.evm.Create(msg.From, msg.Data, child, value)
	st.gasRemaining.Absorb(result, st.evm.Config.Tracer)

	// If the contract creation failed (e.g. the initcode reverted or halted),
	// refill the account-creation state gas charged at runtime.
	if rules.IsAmsterdam && chargedCreation && vmerr != nil {
		prior = st.gasRemaining
		st.gasRemaining.RefundState(params.AccountCreationSize * st.evm.Context.CostPerStateByte)
		st.traceBudgetChange(prior, tracing.GasChangeRefundAccountCreation)
	}
	// If the top-most frame halted, drain the leftover execution gas rather
	// than returning it to the sender. The frame exit itself already burned
	// its gas left, but the refill above repays the execution gas the charge
	// originally borrowed, and on a halt that repayment must be burned as
	// well. The state dimension is left untouched.
	if rules.IsAmsterdam && vmerr != nil && vmerr != vm.ErrExecutionReverted && vmerr != vm.ErrNonceUintOverflow && vmerr != vm.ErrInsufficientBalance {
		prior = st.gasRemaining
		st.gasRemaining.DrainExecution()
		st.traceBudgetChange(prior, tracing.GasChangeCallFailedExecution)
	}
	return ret, vmerr
}

// executeCall runs the top-level frame of a message-call transaction and
// returns the EVM return data and the frame-level execution error.
func (st *stateTransition) executeCall(rules params.Rules, value *uint256.Int) ([]byte, error) {
	msg := st.msg

	// Increment the nonce for the next transaction.
	st.state.SetNonce(msg.From, st.state.GetNonce(msg.From)+1, tracing.NonceChangeEoACall)

	var (
		recipient             = *msg.To
		isPrecompile          bool
		target                common.Address
		delegated             bool
		chargedCreation       bool
		budgetBeforeRecipient vm.GasBudget
	)
	if rules.IsAmsterdam {
		snapshot := st.state.Snapshot()
		if !st.applyAuthorizations(rules, msg.SetCodeAuthorizations) {
			st.state.RevertToSnapshot(snapshot)
			st.revertAuthChanges()
			vm.HaltTopFrame(st.evm, &st.gasRemaining, vm.CALL, msg.From, recipient, msg.Data, value.ToBig(), vm.ErrOutOfGas)
			return nil, vm.ErrOutOfGas
		}
		isPrecompile = st.evm.IsPrecompile(recipient)
		if rules.IsPrague && !isPrecompile {
			target, delegated = types.ParseDelegation(st.state.GetCode(recipient))
		}
		budgetBeforeRecipient = st.gasRemaining
		var ok bool
		chargedCreation, ok = st.chargeCallRecipientEIP2780(rules, value, recipient, isPrecompile, target, delegated)
		if !ok {
			st.state.RevertToSnapshot(snapshot)
			st.revertAuthChanges()
			vm.HaltTopFrame(st.evm, &st.gasRemaining, vm.CALL, msg.From, recipient, msg.Data, value.ToBig(), vm.ErrOutOfGas)
			return nil, vm.ErrOutOfGas
		}
	} else {
		// Apply EIP-7702 authorizations.
		st.applyAuthorizations(rules, msg.SetCodeAuthorizations)
	}

	// Warm the recipient's final delegation target after the pre-execution phase.
	if rules.IsAmsterdam && rules.IsPrague {
		if delegated {
			st.state.AddAddressToAccessList(target)
		}
	} else if !rules.IsAmsterdam || !isPrecompile {
		if addr, ok := types.ParseDelegation(st.state.GetCode(recipient)); ok {
			st.state.AddAddressToAccessList(addr)
		}
	}

	// Execute the transaction's call.
	to := st.to()
	prior := st.gasRemaining
	child := st.gasRemaining.ForwardAll()
	st.traceBudgetChange(prior, tracing.GasChangeTxGasForwarded)

	ret, result, vmerr := st.evm.Call(msg.From, to, msg.Data, child, value)
	st.gasRemaining.Absorb(result, st.evm.Config.Tracer)
	if rules.IsAmsterdam && vmerr == vm.ErrInsufficientBalance {
		prior = st.gasRemaining
		st.gasRemaining = budgetBeforeRecipient
		st.traceBudgetChange(prior, tracing.GasChangeTxRecipientRefund)
	} else {
		vm.SettleTopFrameCall(rules, st.evm.Config.Tracer, &st.gasRemaining, st.state, to, value, chargedCreation, st.evm.Context.CostPerStateByte, vmerr)
	}
	return ret, vmerr
}

// chargeRuntimeGas deducts an EIP-2780 runtime charge from the transaction's
// gas budget and reports whether the budget covered it.
func (st *stateTransition) chargeRuntimeGas(cost vm.GasCosts) bool {
	return vm.ChargeRuntimeGas(&st.gasRemaining, st.evm.Config.Tracer, cost)
}

// chargeCallRecipientEIP2780 applies the EIP-2780 runtime charges for the
// top-level recipient of a message-call transaction, before the first frame is
// entered.
func (st *stateTransition) chargeCallRecipientEIP2780(rules params.Rules, value *uint256.Int, recipient common.Address, isPrecompile bool, target common.Address, delegated bool) (creationCharged bool, ok bool) {
	return vm.ChargeCallRecipient(rules, st.evm.Config.Tracer, &st.gasRemaining, vm.CallRecipientFacts{
		CreateAccount:    !value.IsZero() && st.state.Empty(recipient),
		CostPerStateByte: st.evm.Context.CostPerStateByte,
		IsPrecompile:     isPrecompile,
		Delegated:        delegated,
		WarmTarget:       delegated && st.state.AddressInAccessList(target),
	})
}

// validateAuthorization validates an EIP-7702 authorization against the state.
func (st *stateTransition) validateAuthorization(auth *types.SetCodeAuthorization) (authority common.Address, err error) {
	// Verify chain ID is null or equal to current chain ID.
	if !auth.ChainID.IsZero() && auth.ChainID.CmpBig(st.evm.ChainConfig().ChainID) != 0 {
		return authority, ErrAuthorizationWrongChainID
	}
	// Limit nonce to 2^64-1 per EIP-2681.
	if auth.Nonce+1 < auth.Nonce {
		return authority, ErrAuthorizationNonceOverflow
	}
	// Validate signature values and recover authority.
	authority, err = auth.Authority()
	if err != nil {
		return authority, fmt.Errorf("%w: %v", ErrAuthorizationInvalidSignature, err)
	}
	// Check the authority account
	//  1) doesn't have code or has existing delegation
	//  2) matches the auth's nonce
	//
	// Note it is added to the access list even if the authorization is invalid.
	st.state.AddAddressToAccessList(authority)
	code := st.state.GetCode(authority)
	if _, ok := types.ParseDelegation(code); len(code) != 0 && !ok {
		return authority, ErrAuthorizationDestinationHasCode
	}
	if have := st.state.GetNonce(authority); have != auth.Nonce {
		return authority, ErrAuthorizationNonceMismatch
	}
	return authority, nil
}

// authTracking tracks the charges already paid for an authority by earlier
// authorizations in the same transaction.
type authTracking struct {
	written         bool // first-write ACCOUNT_WRITE surcharge paid
	authBaseCovered bool // indicator exists at tx start, or paid earlier
}

// applyAuthorization applies an EIP-7702 code delegation to the state.
func (st *stateTransition) applyAuthorization(rules params.Rules, auth *types.SetCodeAuthorization, authorities map[common.Address]*authTracking) error {
	authority, err := st.validateAuthorization(auth)
	if err != nil {
		return err
	}
	prevCode := st.state.GetCode(authority)
	prevDelegation, curDelegated := types.ParseDelegation(prevCode)

	if !rules.IsAmsterdam {
		if st.state.Exist(authority) {
			st.state.AddRefund(params.CallNewAccountGas - params.TxAuthTupleGas)
		}
	} else {
		// EIP-2780: charge the state-dependent authorization costs at runtime.
		// The authority's cold access was already charged unconditionally at the
		// intrinsic phase, so only state-dependent costs remain here.
		var cost vm.GasCosts

		track := authorities[authority]
		if track == nil {
			track = &authTracking{authBaseCovered: curDelegated}
			authorities[authority] = track
		}
		// Every valid authorization writes the authority account: the nonce
		// bump, and possibly the delegation indicator. The first write to an
		// account within the transaction carries the first-write surcharge.
		// The sender, authorities written by preceding valid authorizations
		// and (only on a value-bearing transaction) tx.to have already paid.
		hasValue := st.msg.Value != nil && st.msg.Value.Sign() != 0
		var recipient common.Address
		if st.msg.To != nil {
			recipient = *st.msg.To
		}
		if !track.written && authority != st.msg.From && (authority != recipient || !hasValue) {
			cost.ExecutionGas += params.AccountWriteAmsterdam
			track.written = true
		}
		// Durable state growth of the new account.
		if st.state.Empty(authority) {
			cost.StateGas += params.AccountCreationSize * st.evm.Context.CostPerStateByte
		}
		// Charge the net-new indicator bytes at most once per authority;
		// clearing within the same transaction refunds nothing.
		if auth.Address != (common.Address{}) && !track.authBaseCovered {
			cost.StateGas += params.AuthorizationCreationSize * st.evm.Context.CostPerStateByte
			track.authBaseCovered = true
		}
		if !st.chargeRuntimeGas(cost) {
			return ErrOutOfGasRuntime
		}
	}

	// Update nonce and account code.
	change := authStateChange{
		authority: authority,
		prevNonce: auth.Nonce,
		newNonce:  auth.Nonce + 1,
	}
	st.state.SetNonce(authority, auth.Nonce+1, tracing.NonceChangeAuthorization)

	// Delegation to zero address means clear.
	if auth.Address == (common.Address{}) {
		if curDelegated {
			change.codeChanged = true
			change.prevCode = prevCode
			st.state.SetCode(authority, nil)
		}
		st.trackAuthChange(rules, change)
		return nil
	}

	// Install delegation to auth.Address if the delegation changed
	if !curDelegated || auth.Address != prevDelegation {
		newCode := types.AddressToDelegation(auth.Address)
		change.codeChanged = true
		change.prevCode = prevCode
		change.newCode = newCode
		st.state.SetCode(authority, newCode)
	}
	st.trackAuthChange(rules, change)
	return nil
}

// stateHookPublisher is implemented by the StateDB wrapper that publishes
// state-change hooks. A pre-execution rollback must emit its inverse events to
// the same publisher that emitted the forward events, and emit none at all
// when the state is not wrapped.
type stateHookPublisher interface {
	StateHooks() *tracing.Hooks
}

// stateHooks returns the hooks the execution StateDB publishes state changes
// to, or nil when it publishes none.
func (st *stateTransition) stateHooks() *tracing.Hooks {
	if publisher, ok := st.state.(stateHookPublisher); ok {
		return publisher.StateHooks()
	}
	return nil
}

// trackAuthChange records an applied authorization change when the pre-execution
// phase can be rolled back and the StateDB publishes state-change hooks.
func (st *stateTransition) trackAuthChange(rules params.Rules, change authStateChange) {
	if !rules.IsAmsterdam {
		return
	}
	hooks := st.stateHooks()
	if hooks == nil || (hooks.OnNonceChangeV2 == nil && hooks.OnNonceChange == nil && (!change.codeChanged || hooks.OnCodeChange == nil)) {
		return
	}
	st.pendingAuthChanges = append(st.pendingAuthChanges, change)
}

// revertAuthChanges emits the inverse trace events for the authorization
// changes a rolled-back pre-execution phase applied. The StateDB snapshot
// revert removes the state but emits no hooks of its own.
func (st *stateTransition) revertAuthChanges() {
	hooks := st.stateHooks()
	if hooks == nil || len(st.pendingAuthChanges) == 0 {
		return
	}
	for i := len(st.pendingAuthChanges) - 1; i >= 0; i-- {
		change := st.pendingAuthChanges[i]
		if change.codeChanged && hooks.OnCodeChange != nil {
			hooks.OnCodeChange(
				change.authority,
				crypto.Keccak256Hash(change.newCode), change.newCode,
				crypto.Keccak256Hash(change.prevCode), change.prevCode,
			)
		}
		if hooks.OnNonceChangeV2 != nil {
			hooks.OnNonceChangeV2(change.authority, change.newNonce, change.prevNonce, tracing.NonceChangeRevert)
		} else if hooks.OnNonceChange != nil {
			hooks.OnNonceChange(change.authority, change.newNonce, change.prevNonce)
		}
	}
	st.pendingAuthChanges = nil
}

// applyAuthorizations applies the EIP-7702 code delegations to the state. It
// reports whether the transaction budget covered all runtime authorization
// charges.
func (st *stateTransition) applyAuthorizations(rules params.Rules, auths []types.SetCodeAuthorization) bool {
	authorities := make(map[common.Address]*authTracking)
	for _, auth := range auths {
		if err := st.applyAuthorization(rules, &auth, authorities); errors.Is(err, ErrOutOfGasRuntime) {
			return false
		}
	}
	return true
}

// traceBudgetChange reports a change to the transaction's own gas budget. These
// happen outside any EVM frame, which emits no events of its own for them.
func (st *stateTransition) traceBudgetChange(prior vm.GasBudget, reason tracing.GasChangeReason) {
	if st.evm.Config.Tracer.HasGasHook() {
		if pt, rt := prior.AsTracing(), st.gasRemaining.AsTracing(); pt != rt {
			st.evm.Config.Tracer.EmitGasChange(pt, rt, reason)
		}
	}
}

// settleGas finalizes the per-tx gas accounting after EVM execution:
//
//   - Snapshots the EIP-8037 block-level 2D figures (tx_execution_gas,
//     tx_state_gas) before any refund or floor:
//
//     tx_gas_used_before_refund = tx.gas - gas_left - state_gas_reservoir
//     tx_state_gas              = state_gas_used
//     tx_execution_gas          = max(tx_gas_used_before_refund - tx_state_gas, calldata_floor)
//
//   - Computes the receipt scalar tx_gas_used by applying the EIP-3529
//     refund (capped at tx_gas_used_before_refund/5) and the EIP-7623
//     calldata floor:
//
//     tx_gas_used = max(tx_gas_used_before_refund - tx_gas_refund, calldata_floor)
//
//   - Charges the block gas pool (2D under Amsterdam, scalar pre-Amsterdam).
//
//   - Refunds the leftover gas to the sender as ETH.
func (st *stateTransition) settleGas(rules params.Rules, floorDataGas uint64) (gasUsed, peakUsed uint64, err error) {
	if st.gasRemaining.UsedStateGas < 0 {
		return 0, 0, fmt.Errorf("negative topmost frame state gas usage, %d", st.gasRemaining.UsedStateGas)
	}
	txStateGas := uint64(st.gasRemaining.UsedStateGas)

	// EIP-8037:
	// tx_gas_used_before_refund = tx.gas - tx_output.gas_left - tx_output.state_gas_reservoir
	// tx_state_gas = tx_output.execution_state_gas_used
	// tx_execution_gas = tx_gas_used_before_refund - tx_state_gas
	gasLeft := st.gasRemaining.ExecutionGas + st.gasRemaining.StateGas
	gasUsedBeforeRefund := st.msg.GasLimit - gasLeft

	if gasUsedBeforeRefund < txStateGas {
		return 0, 0, fmt.Errorf("negative topmost frame execution gas usage, total: %d, state: %d", gasUsedBeforeRefund, txStateGas)
	}
	txExecutionGas := max(gasUsedBeforeRefund-txStateGas, floorDataGas)

	// EIP-3529: tx_gas_refund = min(tx_gas_used_before_refund/5, refund_counter).
	refund := st.calcRefund(gasUsedBeforeRefund)
	if st.evm.Config.Tracer.HasGasHook() {
		st.evm.Config.Tracer.EmitGasChange(tracing.Gas{Execution: gasLeft}, tracing.Gas{Execution: gasLeft + refund}, tracing.GasChangeTxRefunds)
	}
	gasLeft += refund
	gasUsed = gasUsedBeforeRefund - refund

	// EIP-7623: tx_gas_used = max(tx_gas_used_after_refund, calldata_floor).
	peakUsed = gasUsedBeforeRefund
	if rules.IsPrague && gasUsed < floorDataGas {
		diff := floorDataGas - gasUsed
		if st.evm.Config.Tracer.HasGasHook() {
			st.evm.Config.Tracer.EmitGasChange(tracing.Gas{Execution: gasLeft}, tracing.Gas{Execution: gasLeft - diff}, tracing.GasChangeTxDataFloor)
		}
		gasLeft -= diff
		gasUsed = floorDataGas
		peakUsed = max(peakUsed, floorDataGas)
	}

	if rules.IsAmsterdam {
		if err = st.gp.ChargeGasAmsterdam(txExecutionGas, txStateGas, gasUsed); err != nil {
			return 0, 0, err
		}
	} else {
		if err = st.gp.ChargeGasLegacy(gasLeft, gasUsed); err != nil {
			return 0, 0, err
		}
	}

	// Refund leftover gas to the sender as ETH.
	if gasLeft > 0 {
		if st.msg.BalanceTokenFee == nil {
			refund := new(big.Int).Mul(new(big.Int).SetUint64(gasLeft), st.msg.GasPrice)
			st.state.AddBalance(st.from(), refund, tracing.BalanceIncreaseGasReturn)
		}
		if st.evm.Config.Tracer.HasGasHook() {
			st.evm.Config.Tracer.EmitGasChange(tracing.Gas{Execution: gasLeft}, tracing.Gas{}, tracing.GasChangeTxLeftOverReturned)
		}
	}
	return gasUsed, peakUsed, nil
}

// calcRefund computes the EIP-3529 refund cap against tx_gas_used_before_refund.
func (st *stateTransition) calcRefund(gasUsedBeforeRefund uint64) uint64 {
	quotient := params.RefundQuotient
	if st.evm.ChainConfig().IsEIP1559(st.evm.Context.BlockNumber) {
		quotient = params.RefundQuotientEIP3529
	}
	refund := gasUsedBeforeRefund / quotient
	if refund > st.state.GetRefund() {
		refund = st.state.GetRefund()
	}
	return refund
}
