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

	// State is the state database the invocation operates on. Recipient
	// creation is priced before frame callbacks run. Finish admission writes
	// before calling the helper and keep callbacks observational if their
	// writes must survive a rejection.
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

// topFrameErrors returns the error returned to the caller and the error passed
// to OnTxEnd. A latched state error takes precedence over err.
func topFrameErrors(cfg *Config, rules params.Rules, err error) (error, error) {
	if stateErr := cfg.State.Error(); stateErr != nil {
		return stateErr, stateErr
	}
	return err, txEndError(rules, err)
}

func callTopFrame(cfg *Config, vmenv *vm.EVM, rules params.Rules, address common.Address, code, input []byte, installCode bool) ([]byte, vm.GasBudget, error) {
	var (
		tracer          = cfg.EVMConfig.Tracer
		initialGas      = vm.NewTxGasBudget(cfg.GasLimit, rules.IsAmsterdam)
		entryGas        = initialGas
		value           = uint256.MustFromBig(cfg.Value)
		creationCharged bool
		ok              bool
	)
	// Pre-Amsterdam keeps the legacy setup order.
	if !rules.IsAmsterdam && installCode {
		cfg.State.CreateAccount(address)
		cfg.State.SetCode(address, code)
	}
	// Reject an unfunded transfer before charging the recipient.
	if rules.IsAmsterdam && value.Sign() != 0 && !vmenv.Context.CanTransfer(cfg.State, cfg.Origin, value) {
		vmenv.CaptureTopFrameHalt(vm.CALL, cfg.Origin, address, input, entryGas, entryGas, value.ToBig(), vm.ErrInsufficientBalance)
		finalErr, hookErr := topFrameErrors(cfg, rules, vm.ErrInsufficientBalance)
		if tracer != nil && tracer.OnTxEnd != nil {
			tracer.OnTxEnd(txReceipt(rules, finalErr, 0), hookErr)
		}
		return nil, entryGas, finalErr
	}
	if rules.IsAmsterdam {
		// Active precompiles skip the code read; Call prices delegations only after Prague.
		isPrecompile := vmenv.IsPrecompile(address)
		var (
			target    common.Address
			delegated bool
			empty     bool
		)
		if installCode {
			empty = len(code) == 0 && cfg.State.GetNonce(address) == 0 && cfg.State.GetBalance(address).Sign() == 0
		} else {
			empty = cfg.State.Empty(address)
		}
		if rules.IsPrague && !isPrecompile {
			priced := code
			if !installCode {
				priced = cfg.State.GetCode(address)
			}
			target, delegated = types.ParseDelegation(priced)
		}
		creationCharged, ok = vm.ChargeCallRecipient(rules, tracer, &initialGas, vm.CallRecipientFacts{
			CreateAccount:    cfg.Value.Sign() != 0 && empty,
			CostPerStateByte: vmenv.Context.CostPerStateByte,
			IsPrecompile:     isPrecompile,
			Delegated:        delegated,
			WarmTarget:       delegated && cfg.State.AddressInAccessList(target),
		})
		if !ok {
			leftOverGas := initialGas
			vm.HaltTopFrame(vmenv, &leftOverGas, vm.CALL, cfg.Origin, address, input, value.ToBig(), vm.ErrOutOfGas)
			finalErr, hookErr := topFrameErrors(cfg, rules, vm.ErrOutOfGas)
			if tracer != nil && tracer.OnTxEnd != nil {
				tracer.OnTxEnd(txReceipt(rules, finalErr, leftOverGas.Used(entryGas)), hookErr)
			}
			return nil, leftOverGas, finalErr
		}
		if installCode {
			cfg.State.SetCode(address, code)
		}
		if delegated {
			cfg.State.AddAddressToAccessList(target)
		}
	}
	forwarded := initialGas
	budget := initialGas.ForwardAll()
	if tracer.HasGasHook() && !forwarded.IsZero() {
		tracer.EmitGasChange(forwarded.AsTracing(), tracing.Gas{}, tracing.GasChangeTxGasForwarded)
	}
	ret, result, err := vmenv.Call(cfg.Origin, address, input, budget, value)
	initialGas.Absorb(result, tracer)

	if rules.IsAmsterdam && err == vm.ErrInsufficientBalance {
		// A frame callback invalidated the sender's balance after the
		// pre-charge: treat it as a pre-execution rejection and restore the
		// entry budget.
		prior := initialGas
		initialGas = entryGas
		if tracer.HasGasHook() && prior.AsTracing() != initialGas.AsTracing() {
			tracer.EmitGasChange(prior.AsTracing(), initialGas.AsTracing(), tracing.GasChangeTxRecipientRefund)
		}
	} else {
		vm.SettleTopFrameCall(rules, tracer, &initialGas, cfg.State, address, value, creationCharged, vmenv.Context.CostPerStateByte, err)
	}
	err, hookErr := topFrameErrors(cfg, rules, err)
	if tracer != nil && tracer.OnTxEnd != nil {
		tracer.OnTxEnd(txReceipt(rules, err, initialGas.Used(entryGas)), hookErr)
	}
	return ret, initialGas, err
}

// Execute executes the code using the input as call data during the execution.
// It returns the EVM's return value, the new state and an error if it failed.
//
// Execute sets up an in-memory, temporary environment for the given code.
// Before Amsterdam it replaces the synthetic contract account. Under
// Amsterdam an existing account keeps its balance, nonce and storage and only
// its code is replaced; callers that need independent executions should use a
// fresh StateDB or restore their own snapshot.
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

	entryGas := vm.NewTxGasBudget(cfg.GasLimit, rules.IsAmsterdam)
	initialGas := entryGas
	value := uint256.MustFromBig(cfg.Value)
	creationCost := uint64(params.AccountCreationSize) * vmenv.Context.CostPerStateByte
	creationCharged := false
	if rules.IsAmsterdam && cfg.State.GetNonce(cfg.Origin) != math.MaxUint64 &&
		vmenv.Context.CanTransfer(vmenv.StateDB, cfg.Origin, value) &&
		cfg.State.Empty(crypto.CreateAddress(cfg.Origin, cfg.State.GetNonce(cfg.Origin))) {
		if !vm.ChargeRuntimeGas(&initialGas, cfg.EVMConfig.Tracer, vm.GasCosts{StateGas: creationCost}) {
			address := crypto.CreateAddress(cfg.Origin, cfg.State.GetNonce(cfg.Origin))
			leftOverGas := initialGas
			vm.HaltTopFrame(vmenv, &leftOverGas, vm.CREATE, cfg.Origin, address, input, value.ToBig(), vm.ErrOutOfGas)
			finalErr, hookErr := topFrameErrors(cfg, rules, vm.ErrOutOfGas)
			if cfg.EVMConfig.Tracer != nil && cfg.EVMConfig.Tracer.OnTxEnd != nil {
				cfg.EVMConfig.Tracer.OnTxEnd(txReceipt(rules, finalErr, leftOverGas.Used(entryGas)), hookErr)
			}
			return nil, address, leftOverGas.ExecutionGas + leftOverGas.StateGas, finalErr
		}
		creationCharged = true
	}
	forwarded := initialGas
	budget := initialGas.ForwardAll()
	if cfg.EVMConfig.Tracer.HasGasHook() && !forwarded.IsZero() {
		cfg.EVMConfig.Tracer.EmitGasChange(forwarded.AsTracing(), tracing.Gas{}, tracing.GasChangeTxGasForwarded)
	}
	code, address, result, err := vmenv.Create(
		cfg.Origin,
		input,
		budget,
		value,
	)
	initialGas.Absorb(result, cfg.EVMConfig.Tracer)
	if rules.IsAmsterdam {
		if err == vm.ErrInsufficientBalance || err == vm.ErrNonceUintOverflow {
			prior := initialGas
			initialGas = entryGas
			if creationCharged && cfg.EVMConfig.Tracer.HasGasHook() && prior.AsTracing() != initialGas.AsTracing() {
				cfg.EVMConfig.Tracer.EmitGasChange(prior.AsTracing(), initialGas.AsTracing(), tracing.GasChangeRefundAccountCreation)
			}
		} else {
			if creationCharged && err != nil {
				prior := initialGas
				initialGas.RefundState(creationCost)
				if cfg.EVMConfig.Tracer.HasGasHook() && prior.AsTracing() != initialGas.AsTracing() {
					cfg.EVMConfig.Tracer.EmitGasChange(prior.AsTracing(), initialGas.AsTracing(), tracing.GasChangeRefundAccountCreation)
				}
			}
			if err != nil && err != vm.ErrExecutionReverted {
				prior := initialGas
				initialGas.DrainExecution()
				if cfg.EVMConfig.Tracer.HasGasHook() && prior.AsTracing() != initialGas.AsTracing() {
					cfg.EVMConfig.Tracer.EmitGasChange(prior.AsTracing(), initialGas.AsTracing(), tracing.GasChangeCallFailedExecution)
				}
			}
		}
	}
	err, hookErr := topFrameErrors(cfg, rules, err)
	if cfg.EVMConfig.Tracer != nil && cfg.EVMConfig.Tracer.OnTxEnd != nil {
		cfg.EVMConfig.Tracer.OnTxEnd(txReceipt(rules, err, initialGas.Used(entryGas)), hookErr)
	}
	return code, address, initialGas.ExecutionGas + initialGas.StateGas, err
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

	ret, leftOverGas, err := callTopFrame(cfg, vmenv, rules, address, nil, input, false)
	return ret, leftOverGas.ExecutionGas + leftOverGas.StateGas, err
}
