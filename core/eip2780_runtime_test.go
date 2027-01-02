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

package core

import (
	"errors"
	"math/big"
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

// TestEIP2780RuntimeAuthorizationOOG pins that running out of gas on a runtime
// authorization charge halts the transaction and reverts the already applied
// EIP-7702 delegations, while the sender's nonce increment persists.
func TestEIP2780RuntimeAuthorizationOOG(t *testing.T) {
	config := eip8037CreateConfig()

	signAuth := func() (types.SetCodeAuthorization, common.Address) {
		t.Helper()
		key, err := crypto.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		auth, err := types.SignSetCode(key, types.SetCodeAuthorization{
			ChainID: *uint256.MustFromBig(config.ChainID),
			Address: common.HexToAddress("0xde1e8a7e"),
		})
		if err != nil {
			t.Fatal(err)
		}
		return auth, crypto.PubkeyToAddress(key.PublicKey)
	}
	cases := []struct {
		name     string
		gas      uint64
		numAuths int
		wantUsed uint64
	}{
		// Gas covers the intrinsic cost (base + per-authorization face) but
		// not the runtime authorization charges: everything is burnt.
		{"no-reservoir", 30_000, 1, 30_000},
		// A small state reservoir is overwhelmed by the runtime state charges;
		// the halt refill makes it whole and returns it to the sender.
		{"with-reservoir", params.MaxTxGas + 100_000, 100, params.MaxTxGas},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			auths := make([]types.SetCodeAuthorization, tc.numAuths)
			authorities := make([]common.Address, tc.numAuths)
			for i := range auths {
				auths[i], authorities[i] = signAuth()
			}
			msg := newTestMessage()
			msg.To = &testSender
			msg.GasLimit = tc.gas
			msg.SetCodeAuthorizations = auths

			res, gp, statedb := applyEIP2780Message(t, nil, msg, nil)
			if !errors.Is(res.Err, vm.ErrOutOfGas) {
				t.Fatalf("execution error = %v, want %v", res.Err, vm.ErrOutOfGas)
			}
			if res.UsedGas != tc.wantUsed {
				t.Fatalf("used gas = %d, want %d", res.UsedGas, tc.wantUsed)
			}
			if gp.cumulativeState != 0 {
				t.Fatalf("state gas = %d, want 0 (refilled on halt)", gp.cumulativeState)
			}
			if gp.cumulativeExecution != tc.wantUsed {
				t.Fatalf("execution gas = %d, want %d", gp.cumulativeExecution, tc.wantUsed)
			}
			for i, authority := range authorities {
				if code := statedb.GetCode(authority); len(code) != 0 {
					t.Fatalf("delegation %d persisted despite runtime OOG: %x", i, code)
				}
				if statedb.GetNonce(authority) != 0 {
					t.Fatalf("authority %d nonce persisted despite runtime OOG", i)
				}
			}
			if statedb.GetNonce(testSender) != 1 {
				t.Fatal("sender nonce not consumed")
			}
		})
	}
}

// TestEIP2780AuthorityAccountWrite pins the first-write ACCOUNT_WRITE rule for
// authorities: the surcharge applies to the first paid write to the account
// within the transaction, regardless of whether the account exists, and is
// skipped when the write is already paid for by TX_BASE_COST for the sender, by
// TX_VALUE_COST for the recipient of a value-bearing transaction, or by a
// preceding valid authorization.
func TestEIP2780AuthorityAccountWrite(t *testing.T) {
	const (
		base     = params.TxBaseCost2780
		cold     = params.ColdAccountAccessAmsterdam
		aw       = params.AccountWriteAmsterdam
		perAuth  = params.TxAuthTupleRegularGas
		valueCst = params.TxValueCost2780
	)
	config := eip8037CreateConfig()
	existingEOA := common.HexToAddress("0xe0a0000000000000000000000000000000000002")
	delegate := common.HexToAddress("0xde1e8a7e")
	authWorstState := uint64(params.AccountCreationSize+params.AuthorizationCreationSize) * params.CostPerStateByte
	authBaseState := uint64(params.AuthorizationCreationSize) * params.CostPerStateByte

	authKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signAuth := func(nonce uint64) (types.SetCodeAuthorization, common.Address) {
		t.Helper()
		auth, err := types.SignSetCode(authKey, types.SetCodeAuthorization{
			ChainID: *uint256.MustFromBig(config.ChainID),
			Address: delegate,
			Nonce:   nonce,
		})
		if err != nil {
			t.Fatal(err)
		}
		return auth, crypto.PubkeyToAddress(authKey.PublicKey)
	}
	auth0, authority := signAuth(0)
	auth1, _ := signAuth(1)
	authBadNonce, _ := signAuth(5)

	senderKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	senderAddr := crypto.PubkeyToAddress(senderKey.PublicKey)
	senderAuth, err := types.SignSetCode(senderKey, types.SetCodeAuthorization{
		ChainID: *uint256.MustFromBig(config.ChainID),
		Address: delegate,
		Nonce:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	fundedAuthority := func(db *state.StateDB) { db.AddBalance(authority, big.NewInt(1), 0) }

	cases := []struct {
		name      string
		to        common.Address
		value     int64
		auths     []types.SetCodeAuthorization
		setup     func(*state.StateDB)
		wantExec  uint64
		wantState uint64
	}{
		{
			name:      "fresh authority",
			to:        existingEOA,
			auths:     []types.SetCodeAuthorization{auth0},
			wantExec:  base + cold + perAuth + aw,
			wantState: authWorstState,
		},
		{
			name:      "existing authority",
			to:        existingEOA,
			auths:     []types.SetCodeAuthorization{auth0},
			setup:     fundedAuthority,
			wantExec:  base + cold + perAuth + aw,
			wantState: authBaseState,
		},
		{
			name:      "authority is sender",
			to:        existingEOA,
			auths:     []types.SetCodeAuthorization{senderAuth},
			wantExec:  base + cold + perAuth,
			wantState: authBaseState,
		},
		{
			name:      "authority is recipient, zero value",
			to:        authority,
			auths:     []types.SetCodeAuthorization{auth0},
			setup:     fundedAuthority,
			wantExec:  base + cold + perAuth + aw + cold,
			wantState: authBaseState,
		},
		{
			name:      "authority is recipient, value",
			to:        authority,
			value:     1,
			auths:     []types.SetCodeAuthorization{auth0},
			setup:     fundedAuthority,
			wantExec:  base + cold + valueCst + perAuth + cold,
			wantState: authBaseState,
		},
		{
			name:      "authority is fresh recipient, value",
			to:        authority,
			value:     1,
			auths:     []types.SetCodeAuthorization{auth0},
			wantExec:  base + cold + valueCst + perAuth + cold,
			wantState: authWorstState,
		},
		{
			name:      "same authority twice",
			to:        existingEOA,
			auths:     []types.SetCodeAuthorization{auth0, auth1},
			wantExec:  base + cold + 2*perAuth + aw,
			wantState: authWorstState,
		},
		{
			name:      "invalid then valid",
			to:        existingEOA,
			auths:     []types.SetCodeAuthorization{authBadNonce, auth0},
			wantExec:  base + cold + 2*perAuth + aw,
			wantState: authWorstState,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := newTestMessage()
			msg.From = senderAddr
			msg.To = &tc.to
			msg.Value = big.NewInt(tc.value)
			msg.GasLimit = 1_000_000
			msg.SetCodeAuthorizations = tc.auths
			setup := func(db *state.StateDB) {
				db.SetBalance(senderAddr, big.NewInt(1_000_000_000), 0)
				db.SetBalance(existingEOA, big.NewInt(1), 0)
				if tc.setup != nil {
					tc.setup(db)
				}
			}
			res, gp, _ := applyEIP2780Message(t, setup, msg, nil)
			if res.Err != nil {
				t.Fatalf("execution failed: %v", res.Err)
			}
			if gp.cumulativeExecution != tc.wantExec {
				t.Errorf("execution gas = %d, want %d", gp.cumulativeExecution, tc.wantExec)
			}
			if gp.cumulativeState != tc.wantState {
				t.Errorf("state gas = %d, want %d", gp.cumulativeState, tc.wantState)
			}
		})
	}
}

// TestEIP2780CreateInsufficientStateGas pins that a contract-creation
// transaction funded for its intrinsic gas but not the runtime new-account
// state charge is included, halts out of gas and consumes the nonce.
func TestEIP2780CreateInsufficientStateGas(t *testing.T) {
	intrinsic := params.TxBaseCost2780 + params.CreateAccessAmsterdam
	msg := newTestMessage()
	msg.To = nil
	msg.Value = new(big.Int)
	msg.GasLimit = intrinsic

	res, gp, statedb := applyEIP2780Message(t, nil, msg, nil)
	if !errors.Is(res.Err, vm.ErrOutOfGas) {
		t.Fatalf("execution error = %v, want %v", res.Err, vm.ErrOutOfGas)
	}
	if res.UsedGas != intrinsic {
		t.Fatalf("used gas = %d, want %d", res.UsedGas, intrinsic)
	}
	if gp.cumulativeState != 0 || gp.cumulativeExecution != intrinsic {
		t.Fatalf("block gas = <%d,%d>, want <%d,0>", gp.cumulativeExecution, gp.cumulativeState, intrinsic)
	}
	if statedb.GetNonce(testSender) != 1 {
		t.Fatal("sender nonce not consumed")
	}
}

// TestEIP2780CreatePreExecutionOOGPreservesReservoir verifies that when a
// creation transaction cannot afford the runtime account-creation state charge
// before the init-code frame is entered, the transaction halts with all regular
// gas burnt while the state reservoir returned to the sender is preserved.
func TestEIP2780CreatePreExecutionOOGPreservesReservoir(t *testing.T) {
	const (
		regularLeft = 100_000
		reservoir   = 50_000
	)
	rules := eip8037CreateConfig().Rules(common.Big1)
	plainIntrinsic, err := IntrinsicGas(nil, nil, nil, testSender, nil, uint256.NewInt(0), rules)
	if err != nil {
		t.Fatal(err)
	}
	al := types.AccessList{{Address: common.HexToAddress("0xa1")}}
	baseIntrinsic, err := IntrinsicGas(nil, al, nil, testSender, nil, uint256.NewInt(0), rules)
	if err != nil {
		t.Fatal(err)
	}
	perKey := params.TxAccessListStorageKeyGasAmsterdam + uint64(common.HashLength)*params.TxCostFloorPerToken7976*params.TxTokenPerNonZeroByte
	al[0].StorageKeys = make([]common.Hash, (params.MaxTxGas-regularLeft-baseIntrinsic)/perKey)
	alIntrinsic, err := IntrinsicGas(nil, al, nil, testSender, nil, uint256.NewInt(0), rules)
	if err != nil {
		t.Fatal(err)
	}
	creation := uint64(params.AccountCreationSize * params.CostPerStateByte)
	if left := params.MaxTxGas - alIntrinsic; left+reservoir >= creation {
		t.Fatalf("setup: regular %d + reservoir %d must not cover the creation charge %d", left, reservoir, creation)
	}
	cases := []struct {
		name     string
		gas      uint64
		al       types.AccessList
		wantUsed uint64
	}{
		{"no-reservoir", plainIntrinsic + regularLeft, nil, plainIntrinsic + regularLeft},
		{"with-reservoir", params.MaxTxGas + reservoir, al, params.MaxTxGas},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := newTestMessage()
			msg.To = nil
			msg.Value = new(big.Int)
			msg.GasLimit = tc.gas
			msg.AccessList = tc.al

			res, gp, statedb := applyEIP2780Message(t, nil, msg, nil)
			if !errors.Is(res.Err, vm.ErrOutOfGas) {
				t.Fatalf("execution error = %v, want %v", res.Err, vm.ErrOutOfGas)
			}
			if res.UsedGas != tc.wantUsed {
				t.Fatalf("used gas = %d, want %d", res.UsedGas, tc.wantUsed)
			}
			if gp.cumulativeExecution != tc.wantUsed {
				t.Fatalf("execution gas = %d, want %d", gp.cumulativeExecution, tc.wantUsed)
			}
			if gp.cumulativeState != 0 {
				t.Fatalf("state gas = %d, want 0 (charge never applied)", gp.cumulativeState)
			}
			if derived := crypto.CreateAddress(testSender, 0); statedb.Exist(derived) {
				t.Fatal("target account should not be created when the charge cannot be paid")
			}
			if statedb.GetNonce(testSender) != 1 {
				t.Fatal("sender nonce not consumed")
			}
		})
	}
}

// TestEIP2780CreateHaltPreservesReservoir verifies that a creation transaction
// whose init code halts refunds its runtime account-creation charge and returns
// the untouched state reservoir to the sender.
func TestEIP2780CreateHaltPreservesReservoir(t *testing.T) {
	const reservoir = 100_000
	gasLimit := params.MaxTxGas + reservoir
	msg := newTestMessage()
	msg.To = nil
	msg.Value = new(big.Int)
	msg.GasLimit = gasLimit
	msg.Data = []byte{byte(vm.INVALID)}

	res, gp, statedb := applyEIP2780Message(t, nil, msg, nil)
	var invalid *vm.ErrInvalidOpCode
	if !errors.As(res.Err, &invalid) {
		t.Fatalf("execution error = %v, want an invalid-opcode halt", res.Err)
	}
	if res.UsedGas != params.MaxTxGas {
		t.Fatalf("used gas = %d, want %d", res.UsedGas, params.MaxTxGas)
	}
	if gp.cumulativeState != 0 {
		t.Fatalf("state gas = %d, want 0 (creation charge refilled)", gp.cumulativeState)
	}
	if gp.cumulativeExecution != params.MaxTxGas {
		t.Fatalf("execution gas = %d, want %d", gp.cumulativeExecution, params.MaxTxGas)
	}
	if derived := crypto.CreateAddress(testSender, 0); statedb.Exist(derived) {
		t.Fatal("halted creation left an account behind")
	}
	if statedb.GetNonce(testSender) != 1 {
		t.Fatal("sender nonce not consumed")
	}
}

// TestEIP2780CreateBalanceRejectionPreservesGas verifies that a creation
// transaction rejected by the EVM balance precheck after the sender is drained
// by a callback refunds the creation charge and keeps its unused execution gas.
func TestEIP2780CreateBalanceRejectionPreservesGas(t *testing.T) {
	const gasLimit = 300_000
	var statedb *state.StateDB
	drained := false
	tracer := &tracing.Hooks{
		OnGasChangeV2: func(_, _ tracing.Gas, reason tracing.GasChangeReason) {
			if reason == tracing.GasChangeTxGasForwarded && !drained {
				drained = true
				statedb.SetBalance(testSender, new(big.Int), tracing.BalanceChangeUnspecified)
			}
		},
	}
	msg := newTestMessage()
	msg.To = nil
	msg.Value = big.NewInt(1)
	msg.GasLimit = gasLimit

	res, gp, _ := applyEIP2780Message(t, func(db *state.StateDB) { statedb = db }, msg, tracer)
	if !drained {
		t.Fatal("forwarding callback did not run")
	}
	if !errors.Is(res.Err, vm.ErrInsufficientBalance) {
		t.Fatalf("execution error = %v, want %v", res.Err, vm.ErrInsufficientBalance)
	}
	rules := eip8037CreateConfig().Rules(common.Big1)
	want, err := IntrinsicGas(nil, nil, nil, testSender, nil, uint256.NewInt(1), rules)
	if err != nil {
		t.Fatal(err)
	}
	if res.UsedGas != want {
		t.Fatalf("used gas = %d, want %d", res.UsedGas, want)
	}
	if gp.cumulativeState != 0 {
		t.Fatalf("state gas = %d, want 0 (creation charge refilled)", gp.cumulativeState)
	}
	if gp.cumulativeExecution != want {
		t.Fatalf("execution gas = %d, want %d", gp.cumulativeExecution, want)
	}
}

// TestEIP2780CoinbaseZeroTip pins that a simulation call with NoBaseFee and
// zero fee fields still touches the coinbase with a zero fee instead of
// skipping the credit, matching a real block.
func TestEIP2780CoinbaseZeroTip(t *testing.T) {
	config := eip8037CreateConfig()
	config.TIPTRC21FeeBlock = nil // reach the normal fee payment branch
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("failed to open state: %v", err)
	}
	statedb.SetBalance(testSender, big.NewInt(1_000_000_000), 0)
	header := &types.Header{
		Number:     common.Big1,
		Difficulty: new(big.Int),
		GasLimit:   30_000_000,
		BaseFee:    new(big.Int),
	}
	author := common.Address{}
	evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), statedb, nil, config, vm.Config{NoBaseFee: true})
	coinbase := evm.Context.Coinbase
	if statedb.Exist(coinbase) {
		t.Fatal("coinbase exists before the transaction")
	}
	msg := newTestMessage()
	msg.To = &testReceiver
	msg.GasLimit = 100_000
	res, err := ApplyMessage(evm, msg, NewGasPool(header.GasLimit), common.Address{})
	if err != nil {
		t.Fatalf("ApplyMessage failed: %v", err)
	}
	if res.Err != nil {
		t.Fatalf("execution failed: %v", res.Err)
	}
	if !statedb.Exist(coinbase) {
		t.Fatal("coinbase was not accessed by the zero-tip credit")
	}
}
