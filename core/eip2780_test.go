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

// Transaction-level tests for the EIP-2780 top-level recipient charges.

package core

import (
	"bytes"
	"errors"
	"math/big"
	"slices"
	"testing"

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

// applyEIP2780Message applies msg on a fresh state and returns the execution
// result, the 2D gas pool and the post-state.
func applyEIP2780Message(t *testing.T, setup func(*state.StateDB), msg *Message, tracer *tracing.Hooks) (*ExecutionResult, *GasPool, *state.StateDB) {
	t.Helper()
	return applyEIP2780MessageState(t, setup, msg, tracer, true)
}

// applyEIP2780MessageState is applyEIP2780Message with control over whether the
// StateDB is wrapped with the state-change hook publisher.
func applyEIP2780MessageState(t *testing.T, setup func(*state.StateDB), msg *Message, tracer *tracing.Hooks, hooked bool) (*ExecutionResult, *GasPool, *state.StateDB) {
	t.Helper()

	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("failed to open state: %v", err)
	}
	statedb.SetBalance(testSender, big.NewInt(1_000_000_000), 0)
	if setup != nil {
		setup(statedb)
	}
	header := &types.Header{
		Number:     common.Big1,
		Difficulty: new(big.Int),
		GasLimit:   30_000_000,
		BaseFee:    new(big.Int),
	}
	author := common.Address{}
	tracingStateDB := vm.StateDB(statedb)
	if tracer != nil && hooked {
		tracingStateDB = state.NewHookedState(statedb, tracer)
	}
	evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), tracingStateDB, nil, eip8037CreateConfig(), vm.Config{NoBaseFee: true, Tracer: tracer})
	gp := NewGasPool(header.GasLimit)
	res, err := ApplyMessage(evm, msg, gp, common.Address{})
	if err != nil {
		t.Fatalf("ApplyMessage failed: %v", err)
	}
	return res, gp, statedb
}

// applyEIP2780Call applies a message-call transaction and returns the
// execution result, the 2D gas pool and the post-state.
func applyEIP2780Call(t *testing.T, setup func(*state.StateDB), gas uint64, to common.Address, value *big.Int) (*ExecutionResult, *GasPool, *state.StateDB) {
	t.Helper()

	msg := newTestMessage()
	msg.To = &to
	msg.Value = value
	msg.GasLimit = gas
	return applyEIP2780Message(t, setup, msg, nil)
}

// TestCallRecipientCharges pins the transaction-level recipient costs: a
// value transfer to an absent recipient pays the account-creation state gas
// once, a delegated recipient pays the delegation-target cold access, and a
// zero-value call leaves the recipient empty without paying creation gas.
func TestCallRecipientCharges(t *testing.T) {
	var (
		existing  = common.HexToAddress("0x00000000000000000000000000000000000000e1")
		delegated = common.HexToAddress("0x00000000000000000000000000000000000000e2")
		delegate  = common.HexToAddress("0x00000000000000000000000000000000000000e3")
		fresh     = common.HexToAddress("0x00000000000000000000000000000000000000e4")
		emptyAcc  = common.HexToAddress("0x00000000000000000000000000000000000000e5")
		valueCost = params.TxBaseCost2780 + params.ColdAccountAccessAmsterdam + params.TxValueCost2780
	)
	tests := []struct {
		name                   string
		to                     common.Address
		value                  *big.Int
		gas                    uint64
		setup                  func(*state.StateDB)
		wantRegular, wantState uint64
		wantErr                error
		wantEmpty              bool
		wantAbsent             bool
	}{
		{
			name:  "value creates a new account",
			to:    fresh,
			value: big.NewInt(1),
			gas:   300_000,
			// EIP-2780 intrinsic value transfer, plus one account creation
			// as state gas.
			wantRegular: valueCost,
			wantState:   params.AccountCreationSize * params.CostPerStateByte,
		},
		{
			name:  "value recreates an existing empty account",
			to:    emptyAcc,
			value: big.NewInt(1),
			gas:   300_000,
			// A state override can leave an EIP-161-empty object behind; the
			// charge matches the absent-account case.
			setup:       func(db *state.StateDB) { db.CreateAccount(emptyAcc) },
			wantRegular: valueCost,
			wantState:   params.AccountCreationSize * params.CostPerStateByte,
		},
		{
			name:  "zero value leaves a new account empty",
			to:    fresh,
			value: new(big.Int),
			gas:   100_000,
			// EIP-2780 intrinsic zero-value call, no account creation. The
			// touched recipient object may exist but stays EIP-161-empty and
			// is removed at finalisation.
			wantRegular: params.TxBaseCost2780 + params.ColdAccountAccessAmsterdam,
			wantEmpty:   true,
		},
		{
			name:        "value to an existing account",
			to:          existing,
			value:       big.NewInt(1),
			gas:         100_000,
			setup:       func(db *state.StateDB) { db.SetBalance(existing, big.NewInt(1), 0) },
			wantRegular: valueCost,
		},
		{
			name:  "delegated recipient pays the target access",
			to:    delegated,
			value: new(big.Int),
			gas:   100_000,
			setup: func(db *state.StateDB) { db.SetCode(delegated, types.AddressToDelegation(delegate)) },
			// The tx.to cold access is in the intrinsic gas; resolving the
			// delegation adds one more cold account access.
			wantRegular: params.TxBaseCost2780 + 2*params.ColdAccountAccessAmsterdam,
		},
		{
			name:  "insufficient gas halts before the call",
			to:    fresh,
			value: big.NewInt(1),
			// The intrinsic cost leaves no room for the account-creation
			// state charge.
			gas:         valueCost,
			wantRegular: valueCost,
			wantErr:     vm.ErrOutOfGas,
			wantAbsent:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, gp, statedb := applyEIP2780Call(t, tt.setup, tt.gas, tt.to, tt.value)
			if !errors.Is(res.Err, tt.wantErr) {
				t.Fatalf("execution error = %v, want %v", res.Err, tt.wantErr)
			}
			if gp.cumulativeRegular != tt.wantRegular {
				t.Errorf("regular gas = %d, want %d", gp.cumulativeRegular, tt.wantRegular)
			}
			if gp.cumulativeState != tt.wantState {
				t.Errorf("state gas = %d, want %d", gp.cumulativeState, tt.wantState)
			}
			if tt.wantAbsent {
				if statedb.Exist(tt.to) {
					t.Errorf("recipient exists after the unaffordable charge")
				}
			} else if got := statedb.Empty(tt.to); got != tt.wantEmpty {
				t.Errorf("recipient empty = %v, want %v", got, tt.wantEmpty)
			}
		})
	}
}

// TestCallRecipientOOGRejectsAuthorizations pins that a failed runtime charge
// rolls back the whole pre-execution phase: the delegations installed before
// the charge are gone, their state gas is not charged to the block, all
// execution gas is burnt, and the halt still produces one balanced top-level
// trace frame.
func TestCallRecipientOOGRejectsAuthorizations(t *testing.T) {
	config := eip8037CreateConfig()

	authKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate authority key: %v", err)
	}
	authority := crypto.PubkeyToAddress(authKey.PublicKey)
	target := common.HexToAddress("0x00000000000000000000000000000000000000d1")
	auth, err := types.SignSetCode(authKey, types.SetCodeAuthorization{
		ChainID: *uint256.MustFromBig(config.ChainID),
		Address: target,
		Nonce:   0,
	})
	if err != nil {
		t.Fatalf("failed to sign authorization: %v", err)
	}
	// The intrinsic charge spends every unit of regular gas on the auth state
	// prepayment. After the auth refund the recipient is delegated, but its
	// cold delegation-target access can no longer be paid.
	var (
		intrinsicRegular = params.TxBaseCost2780 + params.ColdAccountAccessAmsterdam + params.TxAuthTupleRegularGas
		authState        = uint64(params.AccountCreationSize+params.AuthorizationCreationSize) * params.CostPerStateByte
		gas              = intrinsicRegular + authState
	)
	msg := newTestMessage()
	msg.To = &authority
	msg.GasLimit = gas
	msg.SetCodeAuthorizations = []types.SetCodeAuthorization{auth}

	var (
		enters, exits  int
		stateRollbacks []txGasEvent
		haltBurns      []txGasEvent
	)
	tracer := &tracing.Hooks{
		OnEnter: func(int, byte, common.Address, common.Address, []byte, uint64, *big.Int) { enters++ },
		OnExit:  func(int, []byte, uint64, error, bool) { exits++ },
		OnGasChangeV2: func(prior, next tracing.Gas, reason tracing.GasChangeReason) {
			event := txGasEvent{
				old: prior.Regular, new: next.Regular,
				oldState: prior.State, newState: next.State,
				reason: reason,
			}
			switch reason {
			case tracing.GasChangeRefundRevertedState:
				stateRollbacks = append(stateRollbacks, event)
			case tracing.GasChangeCallFailedExecution:
				haltBurns = append(haltBurns, event)
			}
		},
	}
	res, gp, statedb := applyEIP2780Message(t, func(db *state.StateDB) {
		db.SetBalance(authority, big.NewInt(1), 0)
	}, msg, tracer)
	if !errors.Is(res.Err, vm.ErrOutOfGas) {
		t.Fatalf("execution error = %v, want %v", res.Err, vm.ErrOutOfGas)
	}
	if enters != 1 || exits != 1 {
		t.Fatalf("trace frames: %d enter, %d exit; want one balanced top-level frame", enters, exits)
	}
	if code := statedb.GetCode(authority); len(code) != 0 {
		t.Fatalf("authority code = %x, want the delegation rolled back", code)
	}
	if nonce := statedb.GetNonce(authority); nonce != 0 {
		t.Fatalf("authority nonce = %d, want 0 (authorization rolled back)", nonce)
	}
	if nonce := statedb.GetNonce(testSender); nonce != 1 {
		t.Fatalf("sender nonce = %d, want 1 (transaction nonce kept)", nonce)
	}
	if gp.cumulativeState != 0 {
		t.Fatalf("state gas = %d, want 0 (pre-execution phase rolled back)", gp.cumulativeState)
	}
	if gp.cumulativeRegular != gas {
		t.Fatalf("regular gas = %d, want %d (halt burns all execution gas)", gp.cumulativeRegular, gas)
	}
	// The banked authorization refund disappears with the rolled-back state.
	// It must be reported as a reservoir rollback, not as a failed-execution
	// burn; no regular gas is left for the halt to burn here.
	wantRollback := txGasEvent{
		oldState: uint64(params.AccountCreationSize * params.CostPerStateByte),
		reason:   tracing.GasChangeRefundRevertedState,
	}
	if len(stateRollbacks) != 1 || stateRollbacks[0] != wantRollback {
		t.Fatalf("state rollback events = %v, want [%+v]", stateRollbacks, wantRollback)
	}
	if len(haltBurns) != 0 {
		t.Fatalf("failed-execution events = %v, want none", haltBurns)
	}
}

// TestCallRecipientPrePragueDelegation pins that a pre-Prague transaction does
// not resolve or charge a recipient delegation designator, even when Amsterdam
// is active: the EVM executes the designator bytes as code. The legacy warm-up
// still applies, but the target code is not loaded.
func TestCallRecipientPrePragueDelegation(t *testing.T) {
	config := eip8037CreateConfig()
	config.PragueBlock = nil

	recipient := common.HexToAddress("0x00000000000000000000000000000000000000e6")
	target := common.HexToAddress("0x00000000000000000000000000000000000000e7")
	disk := rawdb.NewMemoryDatabase()
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(disk))
	if err != nil {
		t.Fatalf("failed to open state: %v", err)
	}
	statedb.SetBalance(testSender, big.NewInt(1_000_000_000), 0)
	statedb.SetCode(recipient, types.AddressToDelegation(target))
	// The EVM does not follow the designator before Prague, so the target code
	// is never read; a missing blob must not surface as a state error.
	targetCode := []byte{byte(vm.STOP)}
	statedb.SetCode(target, targetCode)
	root, err := statedb.Commit(0, false)
	if err != nil {
		t.Fatalf("failed to commit state: %v", err)
	}
	if err := statedb.Database().TrieDB().Commit(root, false); err != nil {
		t.Fatalf("failed to flush trie: %v", err)
	}
	rawdb.DeleteCode(disk, crypto.Keccak256Hash(targetCode))
	statedb, err = state.New(root, state.NewDatabase(disk))
	if err != nil {
		t.Fatalf("failed to reopen state: %v", err)
	}

	header := &types.Header{
		Number:     common.Big1,
		Difficulty: new(big.Int),
		GasLimit:   30_000_000,
		BaseFee:    new(big.Int),
	}
	author := common.Address{}
	evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), statedb, nil, config, vm.Config{NoBaseFee: true})

	msg := newTestMessage()
	msg.To = &recipient
	msg.GasLimit = 16_000 // intrinsic leaves less than the 3,000 target access
	res, err := ApplyMessage(evm, msg, NewGasPool(header.GasLimit), common.Address{})
	if err != nil {
		t.Fatalf("ApplyMessage failed: %v", err)
	}
	var invalid *vm.ErrInvalidOpCode
	if !errors.As(res.Err, &invalid) {
		t.Fatalf("execution error = %v, want an invalid opcode from the designator bytes", res.Err)
	}
	if err := statedb.Error(); err != nil {
		t.Errorf("state error = %v, want nil (pre-Prague must not load the delegation target code)", err)
	}
	if !statedb.AddressInAccessList(target) {
		t.Errorf("delegation target %s was not warmed", target)
	}
}

// TestCallRecipientMovedPrecompile pins that a recipient the EVM runs as a
// moved precompile neither pays nor warms the delegation target left in its
// code: the precompile runs instead of the designator.
func TestCallRecipientMovedPrecompile(t *testing.T) {
	config := eip8037CreateConfig()

	recipient := common.HexToAddress("0x00000000000000000000000000000000000000e8")
	target := common.HexToAddress("0x00000000000000000000000000000000000000e9")
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("failed to open state: %v", err)
	}
	statedb.SetBalance(testSender, big.NewInt(1_000_000_000), 0)
	statedb.SetCode(recipient, types.AddressToDelegation(target))

	precompiles := make(vm.PrecompiledContracts)
	for addr, contract := range vm.PrecompiledContractsOsaka {
		precompiles[addr] = contract
	}
	precompiles[recipient] = precompiles[common.BytesToAddress([]byte{4})]

	header := &types.Header{
		Number:     common.Big1,
		Difficulty: new(big.Int),
		GasLimit:   30_000_000,
		BaseFee:    new(big.Int),
	}
	author := common.Address{}
	evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), statedb, nil, config, vm.Config{NoBaseFee: true})
	evm.SetPrecompiles(precompiles)

	input := []byte{0x01, 0x02, 0x03}
	msg := newTestMessage()
	msg.To = &recipient
	msg.Data = input
	msg.GasLimit = 16_000 // intrinsic leaves less than the 3,000 target access
	gp := NewGasPool(header.GasLimit)
	res, err := ApplyMessage(evm, msg, gp, common.Address{})
	if err != nil {
		t.Fatalf("ApplyMessage failed: %v", err)
	}
	if res.Err != nil {
		t.Fatalf("execution error = %v, want the precompile to run", res.Err)
	}
	if !bytes.Equal(res.ReturnData, input) {
		t.Fatalf("return data = %x, want %x", res.ReturnData, input)
	}
	if statedb.AddressInAccessList(target) {
		t.Errorf("delegation target %s is warm after the precompile call", target)
	}
	if gp.cumulativeState != 0 {
		t.Fatalf("state gas = %d, want 0 (no delegation charge)", gp.cumulativeState)
	}
	// Intrinsic (base + tx.to + non-zero calldata) plus the identity
	// precompile's base and per-word cost, lifted to the EIP-7623 calldata
	// floor when the floor binds.
	var (
		intrinsic = params.TxBaseCost2780 + params.ColdAccountAccessAmsterdam + uint64(len(input))*params.TxDataNonZeroGasEIP2028
		identity  = uint64((len(input)+31)/32)*params.IdentityPerWordGas + params.IdentityBaseGas
	)
	floor, err := FloorDataGas(config.Rules(header.Number), msg.From, msg.To, uint256.MustFromBig(msg.Value), msg.Data, nil)
	if err != nil {
		t.Fatalf("FloorDataGas failed: %v", err)
	}
	if want := max(intrinsic+identity, floor); gp.cumulativeRegular != want {
		t.Fatalf("regular gas = %d, want %d", gp.cumulativeRegular, want)
	}
}

// TestCallRecipientMovedPrecompileDelegationTarget pins that a recipient
// delegating to a moved precompile pays the warm target access on Amsterdam:
// Prepare warms the EVM's effective precompile set instead of the default one.
func TestCallRecipientMovedPrecompileDelegationTarget(t *testing.T) {
	config := eip8037CreateConfig()

	recipient := common.HexToAddress("0x00000000000000000000000000000000000000ec")
	identity := common.BytesToAddress([]byte{4})
	target := common.HexToAddress("0x00000000000000000000000000000000000000ed")
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("failed to open state: %v", err)
	}
	statedb.SetBalance(testSender, big.NewInt(1_000_000_000), 0)
	statedb.SetCode(recipient, types.AddressToDelegation(target))

	precompiles := make(vm.PrecompiledContracts)
	for addr, contract := range vm.PrecompiledContractsOsaka {
		precompiles[addr] = contract
	}
	precompiles[target] = precompiles[identity]
	delete(precompiles, identity)

	header := &types.Header{
		Number:     common.Big1,
		Difficulty: new(big.Int),
		GasLimit:   30_000_000,
		BaseFee:    new(big.Int),
	}
	author := common.Address{}
	evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), statedb, nil, config, vm.Config{NoBaseFee: true})
	evm.SetPrecompiles(precompiles)

	msg := newTestMessage()
	msg.To = &recipient
	// Intrinsic (12,000 + 3,000) leaves 1,000 regular gas: enough for the
	// 100-gas warm target access, not the 3,000-gas cold one.
	msg.GasLimit = params.TxBaseCost2780 + params.ColdAccountAccessAmsterdam + 1_000
	gp := NewGasPool(header.GasLimit)
	res, err := ApplyMessage(evm, msg, gp, common.Address{})
	if err != nil {
		t.Fatalf("ApplyMessage failed: %v", err)
	}
	if res.Err != nil {
		t.Fatalf("execution error = %v, want the warm delegation call to succeed", res.Err)
	}
	if want := params.TxBaseCost2780 + params.ColdAccountAccessAmsterdam + params.WarmAccountAccessAmsterdam; gp.cumulativeRegular != want {
		t.Fatalf("regular gas = %d, want %d", gp.cumulativeRegular, want)
	}
	if statedb.AddressInAccessList(identity) {
		t.Errorf("moved precompile source %s is warm after the call", identity)
	}
}

// TestCallRecipientMovedPrecompilePreAmsterdam pins that the EIP-2780
// precompile exclusion does not change the legacy warm-up: before Amsterdam the
// delegation target of a recipient that is also an effective precompile is
// still resolved and warmed.
func TestCallRecipientMovedPrecompilePreAmsterdam(t *testing.T) {
	config := eip8037CreateConfig()
	config.AmsterdamBlock = nil

	recipient := common.HexToAddress("0x00000000000000000000000000000000000000ea")
	target := common.HexToAddress("0x00000000000000000000000000000000000000eb")
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("failed to open state: %v", err)
	}
	statedb.SetBalance(testSender, big.NewInt(1_000_000_000), 0)
	statedb.SetCode(recipient, types.AddressToDelegation(target))

	precompiles := make(vm.PrecompiledContracts)
	for addr, contract := range vm.PrecompiledContractsOsaka {
		precompiles[addr] = contract
	}
	precompiles[recipient] = precompiles[common.BytesToAddress([]byte{4})]

	header := &types.Header{
		Number:     common.Big1,
		Difficulty: new(big.Int),
		GasLimit:   30_000_000,
		BaseFee:    new(big.Int),
	}
	author := common.Address{}
	evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), statedb, nil, config, vm.Config{NoBaseFee: true})
	evm.SetPrecompiles(precompiles)

	input := []byte{0x01, 0x02, 0x03}
	msg := newTestMessage()
	msg.To = &recipient
	msg.Data = input
	msg.GasLimit = 100_000
	res, err := ApplyMessage(evm, msg, NewGasPool(header.GasLimit), common.Address{})
	if err != nil {
		t.Fatalf("ApplyMessage failed: %v", err)
	}
	if res.Err != nil {
		t.Fatalf("execution error = %v, want the precompile to run", res.Err)
	}
	if !bytes.Equal(res.ReturnData, input) {
		t.Fatalf("return data = %x, want %x", res.ReturnData, input)
	}
	if !statedb.AddressInAccessList(target) {
		t.Errorf("delegation target %s was not warmed on the pre-Amsterdam path", target)
	}
}

// TestCallRecipientChargeGasEvent pins that the recipient charge is reported
// under its own transaction-level reason, after the single intrinsic event.
func TestCallRecipientChargeGasEvent(t *testing.T) {
	fresh := common.HexToAddress("0x00000000000000000000000000000000000000e4")
	var reasons []tracing.GasChangeReason
	tracer := &tracing.Hooks{
		OnGasChangeV2: func(_, _ tracing.Gas, reason tracing.GasChangeReason) {
			reasons = append(reasons, reason)
		},
	}
	msg := newTestMessage()
	msg.To = &fresh
	msg.Value = big.NewInt(1)
	msg.GasLimit = 300_000
	res, _, _ := applyEIP2780Message(t, nil, msg, tracer)
	if res.Err != nil {
		t.Fatalf("execution failed: %v", res.Err)
	}
	var txEvents []tracing.GasChangeReason
	for _, reason := range reasons {
		if reason == tracing.GasChangeTxIntrinsicGas || reason == tracing.GasChangeTxRuntimeGas {
			txEvents = append(txEvents, reason)
		}
	}
	want := []tracing.GasChangeReason{tracing.GasChangeTxIntrinsicGas, tracing.GasChangeTxRuntimeGas}
	if !slices.Equal(txEvents, want) {
		t.Fatalf("transaction gas events = %v, want %v", txEvents, want)
	}
}

// TestCallRecipientRejectedCallDoesNotReadDelegationTarget pins that a call
// rejected by the post-OnEnter balance check does not latch a target-code read
// error for the delegation it never dispatches.
func TestCallRecipientRejectedCallDoesNotReadDelegationTarget(t *testing.T) {
	config := eip8037CreateConfig()
	var (
		recipient = common.HexToAddress("0x00000000000000000000000000000000000000e8")
		target    = common.HexToAddress("0x00000000000000000000000000000000000000e9")
	)
	disk := rawdb.NewMemoryDatabase()
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(disk))
	if err != nil {
		t.Fatalf("failed to open state: %v", err)
	}
	statedb.SetBalance(testSender, big.NewInt(1_000_000_000), 0)
	statedb.SetCode(recipient, types.AddressToDelegation(target))
	targetCode := []byte{byte(vm.STOP)}
	statedb.SetCode(target, targetCode)
	root, err := statedb.Commit(0, false)
	if err != nil {
		t.Fatalf("failed to commit state: %v", err)
	}
	if err := statedb.Database().TrieDB().Commit(root, false); err != nil {
		t.Fatalf("failed to flush trie: %v", err)
	}
	rawdb.DeleteCode(disk, crypto.Keccak256Hash(targetCode))
	statedb, err = state.New(root, state.NewDatabase(disk))
	if err != nil {
		t.Fatalf("failed to reopen state: %v", err)
	}
	header := &types.Header{
		Number:     common.Big1,
		Difficulty: new(big.Int),
		GasLimit:   30_000_000,
		BaseFee:    new(big.Int),
	}
	author := common.Address{}
	tracer := &tracing.Hooks{
		OnEnter: func(depth int, _ byte, from common.Address, _ common.Address, _ []byte, _ uint64, _ *big.Int) {
			if depth == 0 {
				statedb.SetBalance(from, new(big.Int), tracing.BalanceChangeUnspecified)
			}
		},
	}
	evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), statedb, nil, config, vm.Config{NoBaseFee: true, Tracer: tracer})
	msg := newTestMessage()
	msg.To = &recipient
	msg.Value = big.NewInt(1)
	msg.GasLimit = 100_000
	res, err := ApplyMessage(evm, msg, NewGasPool(header.GasLimit), common.Address{})
	if err != nil {
		t.Fatalf("ApplyMessage failed: %v", err)
	}
	if !errors.Is(res.Err, vm.ErrInsufficientBalance) {
		t.Fatalf("execution error = %v, want %v", res.Err, vm.ErrInsufficientBalance)
	}
	intrinsic, err := IntrinsicGas(msg.Data, msg.AccessList, msg.SetCodeAuthorizations, msg.From, msg.To, uint256.MustFromBig(msg.Value), config.Rules(header.Number), params.CostPerStateByte)
	if err != nil {
		t.Fatalf("IntrinsicGas failed: %v", err)
	}
	if res.UsedGas != intrinsic.Sum() {
		t.Fatalf("used gas = %d, want %d (only intrinsic gas)", res.UsedGas, intrinsic.Sum())
	}
	if err := statedb.Error(); err != nil {
		t.Fatalf("state error = %v, want nil (rejected call must not read the target code)", err)
	}
}

// TestCallRecipientPinsPricedCodeSelection pins that the recipient code
// selection read while pricing is the one dispatched, even if OnEnter replaces
// the recipient code with a delegation to another contract.
func TestCallRecipientPinsPricedCodeSelection(t *testing.T) {
	var (
		recipient  = common.HexToAddress("0x00000000000000000000000000000000000000ea")
		target     = common.HexToAddress("0x00000000000000000000000000000000000000eb")
		targetCode = []byte{
			byte(vm.PUSH1), 0x2a,
			byte(vm.PUSH1), 0x00,
			byte(vm.MSTORE),
			byte(vm.PUSH1), 0x20,
			byte(vm.PUSH1), 0x00,
			byte(vm.RETURN),
		}
		statedb *state.StateDB
	)
	hooks := &tracing.Hooks{
		OnEnter: func(depth int, _ byte, _ common.Address, _ common.Address, _ []byte, _ uint64, _ *big.Int) {
			if depth == 0 {
				statedb.SetCode(recipient, types.AddressToDelegation(target))
			}
		},
	}
	msg := newTestMessage()
	msg.To = &recipient
	msg.GasLimit = 100_000
	res, _, _ := applyEIP2780MessageState(t, func(db *state.StateDB) {
		statedb = db
		db.SetCode(recipient, []byte{byte(vm.STOP)})
		db.SetCode(target, targetCode)
	}, msg, hooks, true)
	if res.Err != nil {
		t.Fatalf("execution error = %v", res.Err)
	}
	if len(res.ReturnData) != 0 {
		t.Fatalf("return data = %x, want none from the priced STOP code", res.ReturnData)
	}
	if statedb.AddressInAccessList(target) {
		t.Fatalf("target %s was warmed after dispatch used the priced selection", target)
	}
}

// TestCallRecipientPinsCodeForDeletedRecipient pins that a priced selection
// still executes when OnEnter removes a zero-value recipient account.
func TestCallRecipientPinsCodeForDeletedRecipient(t *testing.T) {
	recipient := common.HexToAddress("0x00000000000000000000000000000000000000ec")
	code := []byte{
		byte(vm.PUSH1), 0x2a,
		byte(vm.PUSH1), 0x00,
		byte(vm.MSTORE),
		byte(vm.PUSH1), 0x20,
		byte(vm.PUSH1), 0x00,
		byte(vm.RETURN),
	}
	var statedb *state.StateDB
	hooks := &tracing.Hooks{
		OnEnter: func(depth int, _ byte, _ common.Address, _ common.Address, _ []byte, _ uint64, _ *big.Int) {
			if depth == 0 {
				statedb.DeleteAddress(recipient)
			}
		},
	}
	msg := newTestMessage()
	msg.To = &recipient
	msg.GasLimit = 100_000
	res, _, _ := applyEIP2780MessageState(t, func(db *state.StateDB) {
		statedb = db
		db.SetCode(recipient, code)
	}, msg, hooks, true)
	if res.Err != nil {
		t.Fatalf("execution error = %v", res.Err)
	}
	if want := common.LeftPadBytes([]byte{0x2a}, 32); !bytes.Equal(res.ReturnData, want) {
		t.Fatalf("return data = %x, want %x from the priced code", res.ReturnData, want)
	}
}

// TestCallRecipientFailedCallRefundsCreation pins that a failed top-level call
// to an absent recipient refills the account-creation charge. The top frame
// halts, so the refilled execution gas must be burnt rather than returned.
func TestCallRecipientFailedCallRefundsCreation(t *testing.T) {
	const shortfall = 100
	var (
		ecrecover = common.BytesToAddress([]byte{1})
		valueCost = params.TxBaseCost2780 + params.ColdAccountAccessAmsterdam + params.TxValueCost2780
		creation  = uint64(params.AccountCreationSize) * params.CostPerStateByte
		gas       = valueCost + creation + shortfall
	)
	var (
		refunds []txGasEvent
		drains  []txGasEvent
	)
	tracer := &tracing.Hooks{
		OnGasChangeV2: func(prior, next tracing.Gas, reason tracing.GasChangeReason) {
			event := txGasEvent{
				old: prior.Regular, new: next.Regular,
				oldState: prior.State, newState: next.State,
				reason: reason,
			}
			switch reason {
			case tracing.GasChangeTxRefundAccountCreation:
				refunds = append(refunds, event)
			case tracing.GasChangeTxFailedExecution:
				drains = append(drains, event)
			}
		},
	}
	msg := newTestMessage()
	msg.To = &ecrecover
	msg.Value = big.NewInt(1)
	msg.GasLimit = gas
	res, gp, statedb := applyEIP2780Message(t, nil, msg, tracer)
	if !errors.Is(res.Err, vm.ErrOutOfGas) {
		t.Fatalf("execution error = %v, want %v", res.Err, vm.ErrOutOfGas)
	}
	if gp.cumulativeState != 0 {
		t.Fatalf("state gas = %d, want 0 (creation refilled)", gp.cumulativeState)
	}
	if gp.cumulativeRegular != gas {
		t.Fatalf("regular gas = %d, want %d (halt burns the refill)", gp.cumulativeRegular, gas)
	}
	if !statedb.Empty(ecrecover) {
		t.Fatalf("recipient has state after the failed call")
	}
	if balance := statedb.GetBalance(ecrecover); balance.Sign() != 0 {
		t.Fatalf("recipient balance = %v, want 0", balance)
	}
	// The whole charge spilled into regular gas, so the refund refills it and
	// the halt drain then burns it.
	if want := (txGasEvent{new: creation, reason: tracing.GasChangeTxRefundAccountCreation}); len(refunds) != 1 || refunds[0] != want {
		t.Fatalf("account-creation refund events = %v, want [%+v]", refunds, want)
	}
	if want := (txGasEvent{old: creation, reason: tracing.GasChangeTxFailedExecution}); len(drains) != 1 || drains[0] != want {
		t.Fatalf("halt drain events = %v, want [%+v]", drains, want)
	}
}

// TestCallRecipientFailedCallKeepsAuthorizationRefund pins that reversing the
// account-creation charge after a failed call restores exactly the debits that
// charge made. The wrong-chain-ID authorization refund already banked in the
// reservoir must not be repaid into regular gas and burnt by the halt drain.
func TestCallRecipientFailedCallKeepsAuthorizationRefund(t *testing.T) {
	config := eip8037CreateConfig()

	authKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate authority key: %v", err)
	}
	auth, err := types.SignSetCode(authKey, types.SetCodeAuthorization{
		ChainID: *uint256.NewInt(config.ChainID.Uint64() + 1),
		Address: common.HexToAddress("0x00000000000000000000000000000000000000d1"),
		Nonce:   0,
	})
	if err != nil {
		t.Fatalf("failed to sign authorization: %v", err)
	}
	// The intrinsic auth state prepayment spills into regular gas, the
	// wrong-chain-ID authorization refunds it into the reservoir, and the
	// account-creation charge then comes entirely from that reservoir. The
	// precompile halts because 1,000 regular gas cannot pay its 3,000 cost.
	var (
		ecrecover        = common.BytesToAddress([]byte{1})
		intrinsicRegular = params.TxBaseCost2780 + params.ColdAccountAccessAmsterdam + params.TxValueCost2780 + params.TxAuthTupleRegularGas
		authRefund       = uint64(params.AccountCreationSize+params.AuthorizationCreationSize) * params.CostPerStateByte
		gas              = intrinsicRegular + authRefund + 1_000
	)
	msg := newTestMessage()
	msg.To = &ecrecover
	msg.Value = big.NewInt(1)
	msg.GasLimit = gas
	msg.SetCodeAuthorizations = []types.SetCodeAuthorization{auth}

	var events []txGasEvent
	tracer := &tracing.Hooks{
		OnGasChangeV2: func(prior, next tracing.Gas, reason tracing.GasChangeReason) {
			switch reason {
			case tracing.GasChangeRefundAuthorization, tracing.GasChangeTxRuntimeGas:
				events = append(events, txGasEvent{
					old: prior.Regular, new: next.Regular,
					oldState: prior.State, newState: next.State,
					reason: reason,
				})
			}
		},
	}
	res, gp, statedb := applyEIP2780Message(t, nil, msg, tracer)
	if !errors.Is(res.Err, vm.ErrOutOfGas) {
		t.Fatalf("execution error = %v, want %v", res.Err, vm.ErrOutOfGas)
	}
	if gp.cumulativeState != 0 {
		t.Errorf("state gas = %d, want 0 (creation undone, auth refund kept)", gp.cumulativeState)
	}
	if want := gas - authRefund; gp.cumulativeRegular != want || res.UsedGas != want {
		t.Errorf("regular gas = %d, receipt = %d, want %d", gp.cumulativeRegular, res.UsedGas, want)
	}
	if !statedb.Empty(ecrecover) {
		t.Errorf("recipient has state after the failed call")
	}
	// The intrinsic prepayment spilled into regular gas, so the reservoir was
	// empty when the authorization refund arrived. The credit must precede the
	// recipient charge that spends it, and the charge must start from the
	// reservoir the credit produced.
	creation := uint64(params.AccountCreationSize) * params.CostPerStateByte
	want := []txGasEvent{
		{
			old: 1_000, new: 1_000,
			newState: authRefund,
			reason:   tracing.GasChangeRefundAuthorization,
		},
		{
			old: 1_000, new: 1_000,
			oldState: authRefund, newState: authRefund - creation,
			reason: tracing.GasChangeTxRuntimeGas,
		},
	}
	if !slices.Equal(events, want) {
		t.Fatalf("gas events = %v, want %v", events, want)
	}
}

// TestCallRecipientOOGReversesAuthorizationHooks pins that rolling back the
// pre-execution phase emits the inverse trace events for the authorization
// writes the StateDB snapshot reverts, but only when the state-change hook
// publisher emitted the forward events. A plain StateDB publishes neither.
func TestCallRecipientOOGReversesAuthorizationHooks(t *testing.T) {
	config := eip8037CreateConfig()

	authKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate authority key: %v", err)
	}
	authority := crypto.PubkeyToAddress(authKey.PublicKey)
	target := common.HexToAddress("0x00000000000000000000000000000000000000d1")
	auth, err := types.SignSetCode(authKey, types.SetCodeAuthorization{
		ChainID: *uint256.MustFromBig(config.ChainID),
		Address: target,
		Nonce:   0,
	})
	if err != nil {
		t.Fatalf("failed to sign authorization: %v", err)
	}
	var (
		intrinsicRegular = params.TxBaseCost2780 + params.ColdAccountAccessAmsterdam + params.TxAuthTupleRegularGas
		authState        = uint64(params.AccountCreationSize+params.AuthorizationCreationSize) * params.CostPerStateByte
		gas              = intrinsicRegular + authState
	)
	msg := newTestMessage()
	msg.To = &authority
	msg.GasLimit = gas
	msg.SetCodeAuthorizations = []types.SetCodeAuthorization{auth}

	type nonceChange struct {
		prev, next uint64
		reason     tracing.NonceChangeReason
	}
	type codeChange struct {
		prev, next []byte
	}
	for _, tt := range []struct {
		name     string
		hooked   bool
		reversed bool
	}{
		{"hooked state reverses both writes", true, true},
		{"plain state publishes neither", false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var nonces []nonceChange
			var codes []codeChange
			tracer := &tracing.Hooks{
				OnNonceChangeV2: func(addr common.Address, prev, next uint64, reason tracing.NonceChangeReason) {
					if addr == authority {
						nonces = append(nonces, nonceChange{prev: prev, next: next, reason: reason})
					}
				},
				OnCodeChange: func(addr common.Address, prevCodeHash common.Hash, prev []byte, codeHash common.Hash, code []byte) {
					if addr == authority {
						codes = append(codes, codeChange{prev: prev, next: code})
					}
				},
			}
			res, gp, statedb := applyEIP2780MessageState(t, func(db *state.StateDB) {
				db.SetBalance(authority, big.NewInt(1), 0)
			}, msg, tracer, tt.hooked)
			if !errors.Is(res.Err, vm.ErrOutOfGas) {
				t.Fatalf("execution error = %v, want %v", res.Err, vm.ErrOutOfGas)
			}
			if gp.cumulativeState != 0 {
				t.Fatalf("state gas = %d, want 0 (pre-execution phase rolled back)", gp.cumulativeState)
			}
			if code := statedb.GetCode(authority); len(code) != 0 {
				t.Fatalf("authority code = %x, want the delegation rolled back", code)
			}
			if !tt.reversed {
				if len(nonces) != 0 || len(codes) != 0 {
					t.Fatalf("plain state published events: nonces=%v codes=%v", nonces, codes)
				}
				return
			}
			// One authorization applied, then the rollback reversed it.
			wantNonces := []nonceChange{
				{prev: 0, next: 1, reason: tracing.NonceChangeAuthorization},
				{prev: 1, next: 0, reason: tracing.NonceChangeRevert},
			}
			if len(nonces) != len(wantNonces) {
				t.Fatalf("nonce changes = %v, want %v", nonces, wantNonces)
			}
			for i, want := range wantNonces {
				if nonces[i] != want {
					t.Errorf("nonce change %d = %v, want %v", i, nonces[i], want)
				}
			}
			delegation := types.AddressToDelegation(target)
			if len(codes) != 2 {
				t.Fatalf("code changes = %d, want 2", len(codes))
			}
			if len(codes[0].prev) != 0 || !bytes.Equal(codes[0].next, delegation) {
				t.Errorf("first code change = %x -> %x, want nil -> delegation", codes[0].prev, codes[0].next)
			}
			if !bytes.Equal(codes[1].prev, delegation) || len(codes[1].next) != 0 {
				t.Errorf("second code change = %x -> %x, want delegation -> nil", codes[1].prev, codes[1].next)
			}
		})
	}
}

// TestCallRecipientHaltKeepsAuthorizationRefund pins that a top-level halt
// keeps an authorization refund in the state reservoir: the halt burns only
// the regular dimension, so a 1,000,000-gas transaction with one wrong-chain-ID
// authorization settles 781,210 gas instead of the full limit.
func TestCallRecipientHaltKeepsAuthorizationRefund(t *testing.T) {
	const gas = 1_000_000
	config := eip8037CreateConfig()

	authKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate authority key: %v", err)
	}
	auth, err := types.SignSetCode(authKey, types.SetCodeAuthorization{
		ChainID: *uint256.NewInt(config.ChainID.Uint64() + 1),
		Address: common.HexToAddress("0x00000000000000000000000000000000000000d1"),
		Nonce:   0,
	})
	if err != nil {
		t.Fatalf("failed to sign authorization: %v", err)
	}
	halt := common.HexToAddress("0x00000000000000000000000000000000000000d2")

	msg := newTestMessage()
	msg.To = &halt
	msg.GasLimit = gas
	msg.SetCodeAuthorizations = []types.SetCodeAuthorization{auth}

	res, gp, _ := applyEIP2780Message(t, func(db *state.StateDB) {
		db.SetCode(halt, []byte{byte(vm.INVALID)})
	}, msg, nil)
	var invalid *vm.ErrInvalidOpCode
	if !errors.As(res.Err, &invalid) {
		t.Fatalf("execution error = %v, want an invalid-opcode halt", res.Err)
	}
	// The wrong chain ID refunds the whole per-auth state prepayment.
	authRefund := uint64(params.AccountCreationSize+params.AuthorizationCreationSize) * params.CostPerStateByte
	if gp.cumulativeState != 0 {
		t.Errorf("state gas = %d, want 0", gp.cumulativeState)
	}
	if gp.cumulativeRegular != gas-authRefund {
		t.Errorf("regular gas = %d, want %d (the refund survives the halt)", gp.cumulativeRegular, gas-authRefund)
	}
	if res.UsedGas != gas-authRefund {
		t.Errorf("receipt gas = %d, want %d", res.UsedGas, gas-authRefund)
	}
}

// TestCallRecipientWarmDelegation pins that a delegation target already warmed
// by the transaction access list pays the warm access rate instead of the cold
// one.
func TestCallRecipientWarmDelegation(t *testing.T) {
	var (
		delegated = common.HexToAddress("0x00000000000000000000000000000000000000e2")
		delegate  = common.HexToAddress("0x00000000000000000000000000000000000000e3")
	)
	msg := newTestMessage()
	msg.To = &delegated
	msg.GasLimit = 100_000
	msg.AccessList = types.AccessList{{Address: delegate}}

	res, gp, _ := applyEIP2780Message(t, func(db *state.StateDB) {
		db.SetCode(delegated, types.AddressToDelegation(delegate))
	}, msg, nil)
	if res.Err != nil {
		t.Fatalf("execution error = %v", res.Err)
	}
	want := params.TxBaseCost2780 + params.ColdAccountAccessAmsterdam +
		params.TxAccessListAddressGas + common.AddressLength*params.TxTokenPerNonZeroByte*params.TxCostFloorPerToken7976 +
		params.WarmAccountAccessAmsterdam
	if gp.cumulativeRegular != want {
		t.Errorf("regular gas = %d, want %d", gp.cumulativeRegular, want)
	}
	if gp.cumulativeState != 0 {
		t.Errorf("state gas = %d, want 0", gp.cumulativeState)
	}
}

// TestAuthorizationEmptyAuthorityPaysCreation pins that an EIP-161-empty
// authority is created by the authorization, so its account-creation state
// prepay is not refunded like a funded authority's.
func TestAuthorizationEmptyAuthorityPaysCreation(t *testing.T) {
	config := eip8037CreateConfig()

	authKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate authority key: %v", err)
	}
	authority := crypto.PubkeyToAddress(authKey.PublicKey)
	auth, err := types.SignSetCode(authKey, types.SetCodeAuthorization{
		ChainID: *uint256.MustFromBig(config.ChainID),
		Address: common.HexToAddress("0x00000000000000000000000000000000000000d1"),
		Nonce:   0,
	})
	if err != nil {
		t.Fatalf("failed to sign authorization: %v", err)
	}
	msg := newTestMessage()
	msg.GasLimit = 1_000_000
	msg.SetCodeAuthorizations = []types.SetCodeAuthorization{auth}

	res, gp, _ := applyEIP2780Message(t, func(db *state.StateDB) {
		db.CreateAccount(authority)
	}, msg, nil)
	if res.Err != nil {
		t.Fatalf("execution error = %v", res.Err)
	}
	want := uint64(params.AccountCreationSize+params.AuthorizationCreationSize) * params.CostPerStateByte
	if gp.cumulativeState != want {
		t.Errorf("state gas = %d, want %d", gp.cumulativeState, want)
	}
}

// TestCallHaltKeepsAuthorizationIndicator pins the net state charge of a valid
// authorization for a funded authority when the top frame halts: the authority
// existed, so only the delegation indicator remains charged.
func TestCallHaltKeepsAuthorizationIndicator(t *testing.T) {
	const gas = 1_000_000
	config := eip8037CreateConfig()

	authKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate authority key: %v", err)
	}
	authority := crypto.PubkeyToAddress(authKey.PublicKey)
	auth, err := types.SignSetCode(authKey, types.SetCodeAuthorization{
		ChainID: *uint256.MustFromBig(config.ChainID),
		Address: common.HexToAddress("0x00000000000000000000000000000000000000d1"),
		Nonce:   0,
	})
	if err != nil {
		t.Fatalf("failed to sign authorization: %v", err)
	}
	halt := common.HexToAddress("0x00000000000000000000000000000000000000d2")

	msg := newTestMessage()
	msg.To = &halt
	msg.GasLimit = gas
	msg.SetCodeAuthorizations = []types.SetCodeAuthorization{auth}

	res, gp, statedb := applyEIP2780Message(t, func(db *state.StateDB) {
		db.SetBalance(authority, big.NewInt(1), 0)
		db.SetCode(halt, []byte{byte(vm.INVALID)})
	}, msg, nil)
	var invalid *vm.ErrInvalidOpCode
	if !errors.As(res.Err, &invalid) {
		t.Fatalf("execution error = %v, want an invalid-opcode halt", res.Err)
	}
	creation := uint64(params.AccountCreationSize) * params.CostPerStateByte
	indicator := uint64(params.AuthorizationCreationSize) * params.CostPerStateByte
	if gp.cumulativeState != indicator {
		t.Errorf("state gas = %d, want %d (only the indicator)", gp.cumulativeState, indicator)
	}
	if want := uint64(gas) - creation; res.UsedGas != want {
		t.Errorf("receipt gas = %d, want %d", res.UsedGas, want)
	}
	if code := statedb.GetCode(authority); !bytes.Equal(code, types.AddressToDelegation(auth.Address)) {
		t.Errorf("authority code = %x, want the delegation kept", code)
	}
}

// TestCreateFailureKeepsAuthorizationIndicator pins that a failed CREATE
// refunds its own account-creation state gas while a valid authorization for a
// funded authority keeps only its indicator charge.
func TestCreateFailureKeepsAuthorizationIndicator(t *testing.T) {
	config := eip8037CreateConfig()

	authKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate authority key: %v", err)
	}
	authority := crypto.PubkeyToAddress(authKey.PublicKey)
	auth, err := types.SignSetCode(authKey, types.SetCodeAuthorization{
		ChainID: *uint256.MustFromBig(config.ChainID),
		Address: common.HexToAddress("0x00000000000000000000000000000000000000d1"),
		Nonce:   0,
	})
	if err != nil {
		t.Fatalf("failed to sign authorization: %v", err)
	}
	// Store the invalid initcode 0xfe at memory[0] and run CREATE with it.
	factory := common.HexToAddress("0x00000000000000000000000000000000000000d2")
	code := []byte{
		byte(vm.PUSH1), 0xfe, byte(vm.PUSH1), 0x00, byte(vm.MSTORE8),
		byte(vm.PUSH1), 0x01, byte(vm.PUSH1), 0x00, byte(vm.PUSH1), 0x00, byte(vm.CREATE),
		byte(vm.POP), byte(vm.STOP),
	}
	msg := newTestMessage()
	msg.To = &factory
	msg.GasLimit = 1_000_000
	msg.SetCodeAuthorizations = []types.SetCodeAuthorization{auth}

	var createErr error
	tracer := &tracing.Hooks{
		OnExit: func(depth int, _ []byte, _ uint64, err error, _ bool) {
			if depth == 1 {
				createErr = err
			}
		},
	}
	res, gp, statedb := applyEIP2780Message(t, func(db *state.StateDB) {
		db.SetBalance(authority, big.NewInt(1), 0)
		db.SetCode(factory, code)
	}, msg, tracer)
	if res.Err != nil {
		t.Fatalf("execution error = %v", res.Err)
	}
	var invalid *vm.ErrInvalidOpCode
	if !errors.As(createErr, &invalid) {
		t.Fatalf("child CREATE error = %v, want an invalid-opcode halt", createErr)
	}
	indicator := uint64(params.AuthorizationCreationSize) * params.CostPerStateByte
	if gp.cumulativeState != indicator {
		t.Errorf("state gas = %d, want %d (only the indicator)", gp.cumulativeState, indicator)
	}
	if code := statedb.GetCode(authority); !bytes.Equal(code, types.AddressToDelegation(auth.Address)) {
		t.Errorf("authority code = %x, want the delegation kept", code)
	}
}
