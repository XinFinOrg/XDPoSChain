// Copyright 2015 The go-ethereum Authors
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

package runtime

import (
	"math"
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

// Config is a basic type specifying certain configuration flags for running
// the EVM.
type Config struct {
	ChainConfig *params.ChainConfig
	Difficulty  *big.Int
	Origin      common.Address
	Coinbase    common.Address
	BlockNumber *big.Int
	Time        uint64
	GasLimit    uint64
	GasPrice    *big.Int
	Value       *big.Int
	Debug       bool
	EVMConfig   vm.Config
	BaseFee     *big.Int
	Random      *common.Hash

	State     *state.StateDB
	GetHashFn func(n uint64) common.Hash
}

// sets defaults on the config
func setDefaults(cfg *Config) {
	if cfg.ChainConfig == nil {
		cfg.ChainConfig = &params.ChainConfig{
			ChainID:             big.NewInt(1),
			HomesteadBlock:      new(big.Int),
			DAOForkBlock:        new(big.Int),
			DAOForkSupport:      false,
			EIP150Block:         new(big.Int),
			EIP155Block:         new(big.Int),
			EIP158Block:         new(big.Int),
			ByzantiumBlock:      new(big.Int),
			ConstantinopleBlock: new(big.Int),
			PetersburgBlock:     new(big.Int),
			IstanbulBlock:       new(big.Int),
			BerlinBlock:         new(big.Int),
			LondonBlock:         new(big.Int),
			MergeBlock:          new(big.Int),
			ShanghaiBlock:       new(big.Int),
			EIP1559Block:        new(big.Int),
		}
	}

	if cfg.Difficulty == nil {
		cfg.Difficulty = new(big.Int)
	}
	if cfg.GasLimit == 0 {
		cfg.GasLimit = math.MaxUint64
	}
	if cfg.GasPrice == nil {
		cfg.GasPrice = new(big.Int)
	}
	if cfg.Value == nil {
		cfg.Value = new(big.Int)
	}
	if cfg.BlockNumber == nil {
		cfg.BlockNumber = new(big.Int)
	}
	if cfg.GetHashFn == nil {
		cfg.GetHashFn = func(n uint64) common.Hash {
			return common.BytesToHash(crypto.Keccak256([]byte(new(big.Int).SetUint64(n).String())))
		}
	}
	if cfg.BaseFee == nil {
		cfg.BaseFee = big.NewInt(params.InitialBaseFee)
	}
}

// chargeRuntimeCallRecipient charges the EIP-2780 transaction-level recipient
// costs before the frame is entered, matching the transaction boundary: the
// account-creation state gas for a value transfer to an empty recipient and one
// access for resolving a delegation. isEmpty describes the recipient at frame
// entry, so a caller that installs code judges the account after the
// replacement, and code is the code that will run there. It reports whether the
// creation charge was applied and whether the budget covered the costs.
func chargeRuntimeCallRecipient(rules params.Rules, tracer *tracing.Hooks, value *big.Int, isEmpty bool, code []byte, isPrecompile, warmTarget bool, gas *vm.GasBudget) (charged, covered bool) {
	if !rules.IsAmsterdam {
		return false, true
	}
	var cost vm.GasCosts
	if value.Sign() != 0 && isEmpty {
		cost.StateGas += uint64(params.AccountCreationSize * params.CostPerStateByte)
		charged = true
	}
	// An active precompile runs instead of its code, and a designator is only
	// resolved after Prague, so neither case charges for a target access.
	if rules.IsPrague && !isPrecompile {
		if _, delegated := types.ParseDelegation(code); delegated {
			// EIP-2780: resolving the delegation loads the target's code.
			access := params.ColdAccountAccessAmsterdam
			if warmTarget {
				access = params.WarmAccountAccessAmsterdam
			}
			cost.RegularGas += access
		}
	}
	if cost == (vm.GasCosts{}) {
		return charged, true
	}
	prior, ok := gas.Charge(cost)
	if !ok {
		return false, false
	}
	if tracer.HasGasHook() {
		tracer.EmitGasChange(prior.AsTracing(), gas.AsTracing(), tracing.GasChangeTxRuntimeGas)
	}
	return charged, true
}

// txEndError maps a frame error to the error handed to OnTxEnd: an Amsterdam
// frame failure is settled by the receipt, so only a pre-execution rejection
// stays a transaction-level error.
func txEndError(rules params.Rules, err error) error {
	if !rules.IsAmsterdam || err == vm.ErrInsufficientBalance || err == vm.ErrNonceUintOverflow {
		return err
	}
	return nil
}

// txReceipt builds the receipt handed to OnTxEnd. Before Amsterdam the legacy
// hook receives only GasUsed, with Status left at zero; from Amsterdam the
// status follows the frame result even when the hook error maps a settled
// failure to nil.
func txReceipt(rules params.Rules, err error, gasUsed uint64) *types.Receipt {
	receipt := &types.Receipt{GasUsed: gasUsed}
	if rules.IsAmsterdam {
		receipt.Status = types.ReceiptStatusSuccessful
		if err != nil {
			receipt.Status = types.ReceiptStatusFailed
		}
	}
	return receipt
}

// callTopFrame dispatches the top-level frame shared by Execute and Call. It
// applies the transaction-boundary balance check and the EIP-2780 recipient
// charge, installs the given code when installCode is set (Execute), and
// settles the frame's leftover budget back into the transaction's budget. The
// returned budget carries both dimensions, so the caller can report gas left.
func callTopFrame(cfg *Config, vmenv *vm.EVM, rules params.Rules, address common.Address, code, input []byte, installCode bool) ([]byte, vm.GasBudget, error) {
	var (
		tracer     = cfg.EVMConfig.Tracer
		initialGas = vm.NewTxGasBudget(cfg.GasLimit, rules.IsAmsterdam)
		entryGas   = initialGas
		value      = uint256.MustFromBig(cfg.Value)
	)
	// Before Amsterdam, keep the legacy setup: the synthetic account and its
	// code are installed before EVM.Call performs its own balance check, so a
	// rejected transfer still returns the supplied code.
	if !rules.IsAmsterdam && installCode {
		cfg.State.CreateAccount(address)
		cfg.State.SetCode(address, code)
	}
	// Check the value transfer before the recipient charges, so an unfunded
	// transfer keeps its full budget and the traced balance rejection instead
	// of failing a state charge first.
	if rules.IsAmsterdam && value.Sign() != 0 && !vmenv.Context.CanTransfer(cfg.State, cfg.Origin, value) {
		vmenv.CaptureTopFrameHalt(vm.CALL, cfg.Origin, address, input, entryGas, entryGas, value.ToBig(), vm.ErrInsufficientBalance)
		if tracer != nil && tracer.OnTxEnd != nil {
			tracer.OnTxEnd(txReceipt(rules, vm.ErrInsufficientBalance, 0), vm.ErrInsufficientBalance)
		}
		return nil, entryGas, vm.ErrInsufficientBalance
	}
	// Charge the recipient before installing the synthetic account, so a halt
	// leaves the recipient's persistent state unchanged. The account is empty
	// at frame entry only when it is empty now and no code is installed on it.
	// Execute prices the code it is about to install; Call prices the code
	// already in state. Pre-Amsterdam calls have no recipient costs, so they
	// avoid reading the recipient code before EVM.Call rejects the transfer.
	var charged bool
	if rules.IsAmsterdam {
		// An active precompile runs instead of its code, so its blob is never
		// read. Execute prices the replacement bytes it is about to install.
		isPrecompile := vmenv.IsPrecompile(address)
		empty := cfg.State.Empty(address)
		var recipientCode []byte
		if installCode {
			empty = len(code) == 0 && cfg.State.GetNonce(address) == 0 && cfg.State.GetBalance(address).Sign() == 0
			recipientCode = code
		} else if !isPrecompile {
			recipientCode = cfg.State.GetCode(address)
		}
		var warmTarget bool
		if rules.IsPrague && !isPrecompile {
			if target, delegated := types.ParseDelegation(recipientCode); delegated {
				warmTarget = cfg.State.AddressInAccessList(target)
			}
		}
		var covered bool
		charged, covered = chargeRuntimeCallRecipient(rules, tracer, cfg.Value, empty, recipientCode, isPrecompile, warmTarget, &initialGas)
		if !covered {
			leftOverGas := initialGas.ExitHalt()
			vmenv.CaptureTopFrameHalt(vm.CALL, cfg.Origin, address, input, entryGas, leftOverGas, value.ToBig(), vm.ErrOutOfGas)
			if tracer != nil && tracer.OnTxEnd != nil {
				// The frame halt is settled by the receipt; only validation errors
				// are passed to the hook, as the transaction path does.
				tracer.OnTxEnd(txReceipt(rules, vm.ErrOutOfGas, leftOverGas.Used(entryGas)), nil)
			}
			return nil, leftOverGas, vm.ErrOutOfGas
		}
		if installCode {
			// SetCode creates an absent account and preserves an existing one,
			// unlike CreateAccount, which would replace the supplied state. The
			// pre-Amsterdam path installed the code above, before the balance check.
			// Load the replaced code first: the journal stores the cached bytes,
			// so a snapshot revert must restore them instead of clearing a
			// committed blob.
			cfg.State.GetCode(address)
			cfg.State.SetCode(address, code)
		}
		// Warm the delegation target now that the charge has covered its access,
		// mirroring the transaction boundary before dispatch.
		if rules.IsPrague && !isPrecompile {
			if target, delegated := types.ParseDelegation(recipientCode); delegated {
				cfg.State.AddAddressToAccessList(target)
			}
		}
	}
	ret, result, err := vmenv.Call(
		cfg.Origin,
		address,
		input,
		initialGas.ForwardAll(),
		value,
	)
	initialGas.AbsorbTransaction(result)

	// A failed call rolls back the recipient account, so refill the
	// account-creation charge; an exceptional halt then burns the refill with
	// the rest of the frame's regular gas.
	if charged && err != nil && cfg.State.Empty(address) {
		prior := initialGas
		initialGas.RefundState(uint64(params.AccountCreationSize * params.CostPerStateByte))
		if tracer.HasGasHook() {
			tracer.EmitGasChange(prior.AsTracing(), initialGas.AsTracing(), tracing.GasChangeRefundAccountCreation)
		}
	}
	// The balance check ran before any frame, so EVM.Call cannot reject the
	// transfer again; an exceptional halt still burns the frame's remaining
	// regular gas.
	if rules.IsAmsterdam && err != nil && err != vm.ErrExecutionReverted {
		prior := initialGas
		initialGas.DrainRegular()
		if tracer.HasGasHook() && prior.AsTracing() != initialGas.AsTracing() {
			tracer.EmitGasChange(prior.AsTracing(), initialGas.AsTracing(), tracing.GasChangeCallFailedExecution)
		}
	}
	if tracer != nil && tracer.OnTxEnd != nil {
		tracer.OnTxEnd(txReceipt(rules, err, initialGas.Used(entryGas)), txEndError(rules, err))
	}
	return ret, initialGas, err
}

// Execute executes the code using the input as call data during the execution.
// It returns the EVM's return value, the new state and an error if it failed.
//
// Execute sets up an in-memory, temporary, environment for the execution of
// the given code. It makes sure that it's restored to its original state afterwards.
func Execute(code, input []byte, cfg *Config) ([]byte, *state.StateDB, error) {
	if cfg == nil {
		cfg = new(Config)
	}
	setDefaults(cfg)

	if cfg.State == nil {
		db := rawdb.NewMemoryDatabase()
		cfg.State, _ = state.New(types.EmptyRootHash, state.NewDatabase(db))
	}
	var (
		address = common.BytesToAddress([]byte("contract"))
		vmenv   = NewEnv(cfg)
		rules   = cfg.ChainConfig.Rules(vmenv.Context.BlockNumber)
	)
	if cfg.EVMConfig.Tracer != nil && cfg.EVMConfig.Tracer.OnTxStart != nil {
		cfg.EVMConfig.Tracer.OnTxStart(vmenv.GetVMContext(), types.NewTx(&types.LegacyTx{To: &address, Data: input, Value: cfg.Value, Gas: cfg.GasLimit}), cfg.Origin)
	}
	// Execute the preparatory steps for state transition which includes:
	// - prepare accessList(post-berlin)
	// - reset transient storage(eip 1153)
	cfg.State.Prepare(rules, cfg.Origin, cfg.Coinbase, &address, vm.ActivePrecompiles(rules), nil)

	ret, _, err := callTopFrame(cfg, vmenv, rules, address, code, input, true)
	return ret, cfg.State, err
}

// Create executes the code using the EVM create method
func Create(input []byte, cfg *Config) ([]byte, common.Address, uint64, error) {
	if cfg == nil {
		cfg = new(Config)
	}
	setDefaults(cfg)

	if cfg.State == nil {
		db := rawdb.NewMemoryDatabase()
		cfg.State, _ = state.New(types.EmptyRootHash, state.NewDatabase(db))
	}
	var (
		vmenv = NewEnv(cfg)
		rules = cfg.ChainConfig.Rules(vmenv.Context.BlockNumber)
	)
	if cfg.EVMConfig.Tracer != nil && cfg.EVMConfig.Tracer.OnTxStart != nil {
		cfg.EVMConfig.Tracer.OnTxStart(vmenv.GetVMContext(), types.NewTx(&types.LegacyTx{Data: input, Value: cfg.Value, Gas: cfg.GasLimit}), cfg.Origin)
	}
	// Execute the preparatory steps for state transition which includes:
	// - prepare accessList(post-berlin)
	// - reset transient storage(eip 1153)
	cfg.State.Prepare(rules, cfg.Origin, cfg.Coinbase, nil, vm.ActivePrecompiles(rules), nil)

	// Call the code with the given configuration.
	initialGas := vm.NewTxGasBudget(cfg.GasLimit, rules.IsAmsterdam)
	code, address, leftOverGas, _, err := vmenv.Create(
		cfg.Origin,
		input,
		initialGas,
		uint256.MustFromBig(cfg.Value),
	)
	if cfg.EVMConfig.Tracer != nil && cfg.EVMConfig.Tracer.OnTxEnd != nil {
		cfg.EVMConfig.Tracer.OnTxEnd(txReceipt(rules, err, leftOverGas.Used(initialGas)), txEndError(rules, err))
	}
	return code, address, leftOverGas.RegularGas + leftOverGas.StateGas, err
}

// Call executes the code given by the contract's address. It will return the
// EVM's return value or an error if it failed.
//
// Call, unlike Execute, requires a config and also requires the State field to
// be set.
func Call(address common.Address, input []byte, cfg *Config) ([]byte, uint64, error) {
	setDefaults(cfg)

	var (
		vmenv   = NewEnv(cfg)
		statedb = cfg.State
		rules   = cfg.ChainConfig.Rules(vmenv.Context.BlockNumber)
	)
	if cfg.EVMConfig.Tracer != nil && cfg.EVMConfig.Tracer.OnTxStart != nil {
		cfg.EVMConfig.Tracer.OnTxStart(vmenv.GetVMContext(), types.NewTx(&types.LegacyTx{To: &address, Data: input, Value: cfg.Value, Gas: cfg.GasLimit}), cfg.Origin)
	}
	// Execute the preparatory steps for state transition which includes:
	// - prepare accessList(post-berlin)
	// - reset transient storage(eip 1153)
	statedb.Prepare(rules, cfg.Origin, cfg.Coinbase, &address, vm.ActivePrecompiles(rules), nil)

	// EIP-2780: a top-level value transfer to an empty recipient pays the
	// account-creation state gas before the frame is entered, as in the
	// transaction boundary. The opcode path keeps its own charge in the call
	// gas table. callTopFrame leaves the recipient's persistent account
	// untouched when the charge cannot be paid.
	ret, leftOverGas, err := callTopFrame(cfg, vmenv, rules, address, nil, input, false)
	return ret, leftOverGas.RegularGas + leftOverGas.StateGas, err
}
