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

// Transaction-level tests for EIP-8038. These white-box tests invoke
// applyAuthorization directly and observe the EIP-2780 runtime authorization
// charges in both gas dimensions.

package core

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

func newAuthTestState(t *testing.T, alloc types.GenesisAlloc) *state.StateDB {
	t.Helper()
	sdb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("failed to open state: %v", err)
	}
	sdb.SetBalance(testSender, big.NewInt(1_000_000), 0)
	for addr, account := range alloc {
		if account.Balance != nil {
			sdb.SetBalance(addr, account.Balance, 0)
		}
	}
	return sdb
}

// newAuthTestTransition builds a minimal stateTransition with a runtime gas
// budget, suitable for calling applyAuthorization directly.
func newAuthTestTransition(t *testing.T, sdb *state.StateDB) *stateTransition {
	t.Helper()
	blockContext := vm.BlockContext{
		BlockNumber:      common.Big1,
		BaseFee:          new(big.Int),
		CanTransfer:      func(vm.StateDB, common.Address, *uint256.Int) bool { return true },
		Transfer:         func(vm.StateDB, common.Address, common.Address, *uint256.Int, *params.Rules) {},
		CostPerStateByte: params.CostPerStateByte,
	}
	evm := vm.NewEVM(blockContext, sdb, nil, eip8037CreateConfig(), vm.Config{NoBaseFee: true})
	st := newStateTransition(evm, &Message{}, NewGasPool(30_000_000))
	st.gasRemaining = vm.NewGasBudget(1_000_000, 1_000_000)
	return st
}

func eip8038SignAuth(t *testing.T, keyHex string, delegate common.Address, nonce uint64) (types.SetCodeAuthorization, common.Address) {
	t.Helper()
	key, err := crypto.HexToECDSA(keyHex)
	if err != nil {
		t.Fatalf("failed to load key: %v", err)
	}
	auth, err := types.SignSetCode(key, types.SetCodeAuthorization{
		ChainID: *uint256.MustFromBig(eip8037CreateConfig().ChainID),
		Address: delegate,
		Nonce:   nonce,
	})
	if err != nil {
		t.Fatalf("failed to sign authorization: %v", err)
	}
	return auth, crypto.PubkeyToAddress(key.PublicKey)
}

// TestEIP8038Params pins the EIP-8038 price schedule.
func TestEIP8038Params(t *testing.T) {
	checks := []struct {
		name string
		got  uint64
		want uint64
	}{
		{"cold account access", params.ColdAccountAccessAmsterdam, 3000},
		{"warm account access", params.WarmAccountAccessAmsterdam, 100},
		{"account write", params.AccountWriteAmsterdam, 9000},
		{"call value transfer", params.CallValueTransferAmsterdam, 11300},
		{"cold storage access", params.ColdStorageAccessAmsterdam, 2100},
		{"warm storage access", params.WarmStorageAccessAmsterdam, 100},
		{"storage write", params.StorageWriteAmsterdam, 10000},
		{"storage clear refund", params.StorageClearRefundAmsterdam, 11616},
		{"create access", params.CreateAccessAmsterdam, 12000},
		{"access list address gas", params.TxAccessListAddressGasAmsterdam, 2900},
		{"access list storage key gas", params.TxAccessListStorageKeyGasAmsterdam, 2000},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
}

// A net-new delegation on a fresh, cold authority is charged ACCOUNT_WRITE in
// execution gas (the authority's cold access is paid unconditionally at the
// intrinsic phase, not here), plus the account leaf and the indicator bytes in
// state gas.
func TestAuthRuntimeChargeNetNew(t *testing.T) {
	const keyHex = "0202020202020202020202020202020202020202020202020202002020202020"
	auth, _ := eip8038SignAuth(t, keyHex, common.HexToAddress("0xde1e8a7e"), 0)
	st := newAuthTestTransition(t, newAuthTestState(t, nil))
	if err := st.applyAuthorization(eip8037CreateConfig().Rules(common.Big1), &auth, map[common.Address]*authTracking{}); err != nil {
		t.Fatal(err)
	}
	if want := params.AccountWriteAmsterdam; st.gasRemaining.UsedExecutionGas != want {
		t.Fatalf("execution charged = %d, want %d", st.gasRemaining.UsedExecutionGas, want)
	}
	if want := int64(params.AccountCreationSize+params.AuthorizationCreationSize) * params.CostPerStateByte; st.gasRemaining.UsedStateGas != want {
		t.Fatalf("state charged = %d, want %d", st.gasRemaining.UsedStateGas, want)
	}
}

// A pre-existing authority writes no new account leaf, but its first write in
// the transaction still carries ACCOUNT_WRITE; the authority's cold access is
// paid at the intrinsic phase, so only the net-new indicator bytes are charged
// as state gas here.
func TestAuthRuntimeChargeExistingAccount(t *testing.T) {
	const keyHex = "0202020202020202020202020202020202020202020202020202002020202020"
	auth, authority := eip8038SignAuth(t, keyHex, common.HexToAddress("0xde1e8a7e"), 0)
	st := newAuthTestTransition(t, newAuthTestState(t, types.GenesisAlloc{
		authority: {Balance: big.NewInt(1)},
	}))
	if err := st.applyAuthorization(eip8037CreateConfig().Rules(common.Big1), &auth, map[common.Address]*authTracking{}); err != nil {
		t.Fatal(err)
	}
	if want := params.AccountWriteAmsterdam; st.gasRemaining.UsedExecutionGas != want {
		t.Fatalf("execution charged = %d, want %d", st.gasRemaining.UsedExecutionGas, want)
	}
	if want := int64(params.AuthorizationCreationSize) * params.CostPerStateByte; st.gasRemaining.UsedStateGas != want {
		t.Fatalf("state charged = %d, want %d", st.gasRemaining.UsedStateGas, want)
	}
}

// No cold surcharge is ever charged at runtime -- the authority access is
// priced at the intrinsic phase -- so an authority already warmed by the access
// list or an earlier authorization pays only the first-write surcharge.
func TestAuthRuntimeChargeWarmAuthority(t *testing.T) {
	const keyHex = "0202020202020202020202020202020202020202020202020202002020202020"
	auth, authority := eip8038SignAuth(t, keyHex, common.HexToAddress("0xde1e8a7e"), 0)
	st := newAuthTestTransition(t, newAuthTestState(t, types.GenesisAlloc{
		authority: {Balance: big.NewInt(1)},
	}))
	st.state.AddAddressToAccessList(authority)
	if err := st.applyAuthorization(eip8037CreateConfig().Rules(common.Big1), &auth, map[common.Address]*authTracking{}); err != nil {
		t.Fatal(err)
	}
	if want := params.AccountWriteAmsterdam; st.gasRemaining.UsedExecutionGas != want {
		t.Fatalf("execution charged = %d, want %d (warm authority)", st.gasRemaining.UsedExecutionGas, want)
	}
	if want := int64(params.AuthorizationCreationSize) * params.CostPerStateByte; st.gasRemaining.UsedStateGas != want {
		t.Fatalf("state charged = %d, want %d", st.gasRemaining.UsedStateGas, want)
	}
}

// An invalid authorization is skipped without any runtime charge.
func TestAuthRuntimeInvalidNoCharge(t *testing.T) {
	k, _ := crypto.HexToECDSA("0202020202020202020202020202020202020202020202020202002020202020")
	bad, _ := types.SignSetCode(k, types.SetCodeAuthorization{
		ChainID: *uint256.NewInt(999), Address: common.HexToAddress("0xde1e8a7e"), Nonce: 0, // wrong chain id
	})
	st := newAuthTestTransition(t, newAuthTestState(t, nil))
	if err := st.applyAuthorization(eip8037CreateConfig().Rules(common.Big1), &bad, map[common.Address]*authTracking{}); err == nil {
		t.Fatal("expected invalid-authorization error")
	}
	if st.gasRemaining.UsedExecutionGas != 0 || st.gasRemaining.UsedStateGas != 0 {
		t.Fatalf("charged = <%d,%d>, want <0,0> (invalid authorization)",
			st.gasRemaining.UsedExecutionGas, st.gasRemaining.UsedStateGas)
	}
}

// The same authority across two authorizations is charged once: the first auth
// materializes the account and installs the indicator, so the second incurs no
// further charge.
func TestAuthRuntimeDuplicateAuthorityOnce(t *testing.T) {
	const keyHex = "0202020202020202020202020202020202020202020202020202002020202020"
	a0, _ := eip8038SignAuth(t, keyHex, common.HexToAddress("0xde1e8a7e"), 0)
	a1, _ := eip8038SignAuth(t, keyHex, common.HexToAddress("0xde1e8a7e"), 1)
	st := newAuthTestTransition(t, newAuthTestState(t, nil))
	authorities := map[common.Address]*authTracking{}
	if err := st.applyAuthorization(eip8037CreateConfig().Rules(common.Big1), &a0, authorities); err != nil {
		t.Fatal(err)
	}
	if err := st.applyAuthorization(eip8037CreateConfig().Rules(common.Big1), &a1, authorities); err != nil {
		t.Fatal(err)
	}
	if want := params.AccountWriteAmsterdam; st.gasRemaining.UsedExecutionGas != want {
		t.Fatalf("execution charged = %d, want %d (once)", st.gasRemaining.UsedExecutionGas, want)
	}
	if want := int64(params.AccountCreationSize+params.AuthorizationCreationSize) * params.CostPerStateByte; st.gasRemaining.UsedStateGas != want {
		t.Fatalf("state charged = %d, want %d (once)", st.gasRemaining.UsedStateGas, want)
	}
}

// A budget that cannot cover the runtime charge aborts authorization
// processing with ErrOutOfGasRuntime, without mutating the authority.
func TestAuthRuntimeOutOfGas(t *testing.T) {
	const keyHex = "0202020202020202020202020202020202020202020202020202002020202020"
	auth, authority := eip8038SignAuth(t, keyHex, common.HexToAddress("0xde1e8a7e"), 0)
	st := newAuthTestTransition(t, newAuthTestState(t, nil))
	st.gasRemaining = vm.NewGasBudget(10_000, 0) // covers neither leaf nor indicator
	if err := st.applyAuthorization(eip8037CreateConfig().Rules(common.Big1), &auth, map[common.Address]*authTracking{}); err != ErrOutOfGasRuntime {
		t.Fatalf("err = %v, want ErrOutOfGasRuntime", err)
	}
	if st.state.GetNonce(authority) != 0 || len(st.state.GetCode(authority)) != 0 {
		t.Fatal("authority mutated despite out-of-gas runtime charge")
	}
}
