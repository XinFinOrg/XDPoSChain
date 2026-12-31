// Copyright 2026 The XDPoSChain Authors
// This file is part of the XDPoSChain library.

package state

import (
	"math/big"
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// TestBlockAccessListNetChanges verifies that Finalise records only net
// metadata and storage mutations of the transaction window, keyed by the block
// access index set through SetTxContext, and that reverted changes leave no
// trace.
func TestBlockAccessListNetChanges(t *testing.T) {
	t.Parallel()

	sdb, err := New(types.EmptyRootHash, NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("new state: %v", err)
	}
	addr := common.HexToAddress("0x1111")
	other := common.HexToAddress("0x2222")
	slotRead := common.HexToHash("0x01")
	slotWrite := common.HexToHash("0x02")
	rules := params.Rules{IsEIP158: true, IsAmsterdam: true}

	sdb.SetBalance(addr, big.NewInt(100), tracing.BalanceChangeUnspecified)
	sdb.SetNonce(addr, 1, tracing.NonceChangeUnspecified)
	sdb.SetState(addr, slotRead, common.HexToHash("0xaa"))
	sdb.IntermediateRoot(true)

	sdb.Prepare(rules, other, common.Address{}, nil, nil, nil)
	sdb.SetTxContext(common.Hash{0x01}, 0, 1)

	// Snapshot then revert must leave no mutation behind.
	snap := sdb.Snapshot()
	sdb.SetBalance(other, big.NewInt(5), tracing.BalanceChangeUnspecified)
	sdb.SetNonce(other, 7, tracing.NonceChangeUnspecified)
	sdb.RevertToSnapshot(snap)

	sdb.AddBalance(addr, big.NewInt(50), tracing.BalanceChangeUnspecified)
	sdb.SetNonce(addr, 2, tracing.NonceChangeUnspecified)
	sdb.GetState(addr, slotRead)
	sdb.SetState(addr, slotWrite, common.HexToHash("0xbb"))

	list := sdb.Finalise(true)
	if list == nil {
		t.Fatal("Finalise returned nil access list")
	}
	enc := list.ToEncodingObj()
	var found, reverted bool
	for _, acc := range *enc {
		switch acc.Address {
		case other:
			// The access is still recorded as a read footprint, but the
			// reverted balance and nonce mutations must not appear.
			reverted = true
			if len(acc.BalanceChanges) != 0 || len(acc.NonceChanges) != 0 || len(acc.StorageChanges) != 0 {
				t.Fatalf("reverted mutations leaked into access list: %+v", acc)
			}
		case addr:
			found = true
			if len(acc.BalanceChanges) != 1 || acc.BalanceChanges[0].BlockAccessIndex != 1 || acc.BalanceChanges[0].PostBalance.ToBig().Cmp(big.NewInt(150)) != 0 {
				t.Fatalf("unexpected balance changes: %+v", acc.BalanceChanges)
			}
			if len(acc.NonceChanges) != 1 || acc.NonceChanges[0].BlockAccessIndex != 1 || acc.NonceChanges[0].PostNonce != 2 {
				t.Fatalf("unexpected nonce changes: %+v", acc.NonceChanges)
			}
			if len(acc.StorageChanges) != 1 {
				t.Fatalf("unexpected storage writes: %+v", acc.StorageChanges)
			}
			if len(acc.StorageReads) != 1 || acc.StorageReads[0].ToBig().Cmp(slotRead.Big()) != 0 {
				t.Fatalf("unexpected storage reads: %+v", acc.StorageReads)
			}
		}
	}
	if !found {
		t.Fatal("mutated account missing from access list")
	}
	if !reverted {
		t.Fatal("accessed account missing from access list")
	}
	if sdb.stateAccessList != nil {
		t.Fatal("access list not cleared after Finalise")
	}
}

// TestBlockAccessListDeleteAddressRecreateRevert preserves the pre-deletion
// metadata when a recreated account is reverted while the deletion survives.
func TestBlockAccessListDeleteAddressRecreateRevert(t *testing.T) {
	t.Parallel()

	db := rawdb.NewMemoryDatabase()
	addr := common.HexToAddress("0x3333")
	sdb, err := New(types.EmptyRootHash, NewDatabase(db))
	if err != nil {
		t.Fatalf("new state: %v", err)
	}
	sdb.SetBalance(addr, big.NewInt(1234), tracing.BalanceChangeUnspecified)
	sdb.SetNonce(addr, 3, tracing.NonceChangeUnspecified)
	sdb.SetCode(addr, []byte{0x60, 0x00})
	root, err := sdb.Commit(0, false)
	if err != nil {
		t.Fatalf("commit state: %v", err)
	}
	if err := sdb.Database().TrieDB().Commit(root, false); err != nil {
		t.Fatalf("commit trie: %v", err)
	}

	sd, err := New(root, NewDatabase(db))
	if err != nil {
		t.Fatalf("reopen state: %v", err)
	}
	rules := params.Rules{IsEIP158: true, IsAmsterdam: true}
	sd.Prepare(rules, common.Address{}, common.Address{}, nil, nil, nil)
	sd.SetTxContext(common.Hash{0x01}, 0, 1)
	sd.DeleteAddress(addr)
	snap := sd.Snapshot()
	sd.SetBalance(addr, big.NewInt(7), tracing.BalanceChangeUnspecified)
	sd.SetNonce(addr, 9, tracing.NonceChangeUnspecified)
	sd.SetCode(addr, []byte{0x00})
	sd.RevertToSnapshot(snap)
	if sd.Exist(addr) {
		t.Fatal("reverted recreation must leave the account deleted")
	}

	list := sd.Finalise(true)
	if list == nil {
		t.Fatal("Finalise returned nil access list")
	}
	acc := list.Accounts[addr]
	if acc == nil {
		t.Fatal("deleted account missing from access list")
	}
	if bal, ok := acc.BalanceChanges[1]; !ok || !bal.IsZero() {
		t.Fatalf("deleted balance change = %v (present %v), want 0", bal, ok)
	}
	if nonce, ok := acc.NonceChanges[1]; !ok || nonce != 0 {
		t.Fatalf("deleted nonce change = %d (present %v), want 0", nonce, ok)
	}
	if code, ok := acc.CodeChange[1]; !ok || len(code) != 0 {
		t.Fatalf("deleted code change = %x (present %v), want empty", code, ok)
	}
}

// TestBlockAccessListCodeClearColdWarm checks that clearing an existing
// account's code records the same removal whether or not its code was cached.
func TestBlockAccessListCodeClearColdWarm(t *testing.T) {
	t.Parallel()

	db := rawdb.NewMemoryDatabase()
	addr := common.HexToAddress("0x4444")
	sdb, err := New(types.EmptyRootHash, NewDatabase(db))
	if err != nil {
		t.Fatalf("new state: %v", err)
	}
	sdb.SetBalance(addr, big.NewInt(100), tracing.BalanceChangeUnspecified)
	sdb.SetCode(addr, []byte{0x60, 0x00})
	root, err := sdb.Commit(0, false)
	if err != nil {
		t.Fatalf("commit state: %v", err)
	}
	if err := sdb.Database().TrieDB().Commit(root, false); err != nil {
		t.Fatalf("commit trie: %v", err)
	}

	rules := params.Rules{IsEIP158: true, IsAmsterdam: true}
	for _, warm := range []bool{false, true} {
		sd, err := New(root, NewDatabase(db))
		if err != nil {
			t.Fatalf("reopen state: %v", err)
		}
		if warm {
			if len(sd.GetCode(addr)) == 0 {
				t.Fatal("warm state returned no code")
			}
		}
		sd.Prepare(rules, common.Address{}, common.Address{}, nil, nil, nil)
		sd.SetTxContext(common.Hash{0x01}, 0, 1)
		sd.SetCode(addr, nil)
		list := sd.Finalise(true)
		if list == nil {
			t.Fatal("Finalise returned nil access list")
		}
		acc := list.Accounts[addr]
		if acc == nil {
			t.Fatalf("warm=%v: account missing from access list", warm)
		}
		code, ok := acc.CodeChange[1]
		if !ok || len(code) != 0 {
			t.Fatalf("warm=%v: code change = %x (present %v), want empty", warm, code, ok)
		}
	}
}

// TestSetCodeLoadsPrevCodeOnlyWithAccessList checks that the cold previous-code
// DB read is limited to an open block access list.
func TestSetCodeLoadsPrevCodeOnlyWithAccessList(t *testing.T) {
	t.Parallel()

	db := rawdb.NewMemoryDatabase()
	addr := common.HexToAddress("0x5555")
	oldCode := []byte{0x60, 0x00}
	sdb, err := New(types.EmptyRootHash, NewDatabase(db))
	if err != nil {
		t.Fatalf("new state: %v", err)
	}
	sdb.SetBalance(addr, big.NewInt(100), tracing.BalanceChangeUnspecified)
	sdb.SetCode(addr, oldCode)
	root, err := sdb.Commit(0, false)
	if err != nil {
		t.Fatalf("commit state: %v", err)
	}
	if err := sdb.Database().TrieDB().Commit(root, false); err != nil {
		t.Fatalf("commit trie: %v", err)
	}

	cold, err := New(root, NewDatabase(db))
	if err != nil {
		t.Fatalf("reopen state: %v", err)
	}
	if prev := cold.SetCode(addr, nil); len(prev) != 0 {
		t.Fatalf("SetCode without access list returned prev code %x, want empty", prev)
	}

	withList, err := New(root, NewDatabase(db))
	if err != nil {
		t.Fatalf("reopen state: %v", err)
	}
	withList.Prepare(params.Rules{IsEIP158: true, IsAmsterdam: true}, common.Address{}, common.Address{}, nil, nil, nil)
	if prev := withList.SetCode(addr, nil); !slices.Equal(prev, oldCode) {
		t.Fatalf("SetCode with access list returned prev code %x, want %x", prev, oldCode)
	}
}

// TestBlockAccessListLimitRejectsBeforeFinalise checks that a limited
// Finalise over budget leaves the journal and state untouched so the caller
// can still revert the transaction and retry.
func TestBlockAccessListLimitRejectsBeforeFinalise(t *testing.T) {
	t.Parallel()

	sdb, err := New(types.EmptyRootHash, NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("new state: %v", err)
	}
	rules := params.Rules{IsEIP158: true, IsAmsterdam: true}
	addr := common.HexToAddress("0x7777")
	other := common.HexToAddress("0x8888")
	sdb.Prepare(rules, addr, common.Address{}, nil, nil, nil)
	sdb.SetTxContext(common.Hash{0x01}, 0, 1)

	snap := sdb.Snapshot()
	sdb.AddBalance(addr, big.NewInt(5), tracing.BalanceChangeUnspecified)
	sdb.SetState(other, common.HexToHash("0x01"), common.HexToHash("0x02"))
	sdb.SetBlockAccessListLimit(1)
	if list := sdb.Finalise(true); list != nil {
		t.Fatal("Finalise returned a list over the item limit")
	}
	if !sdb.BlockAccessListLimitExceeded() {
		t.Fatal("Finalise did not flag the item limit rejection")
	}
	sdb.ClearBlockAccessListLimit()
	sdb.DiscardBlockAccessList()
	sdb.RevertToSnapshot(snap)
	if got := sdb.GetBalance(addr); got.Sign() != 0 {
		t.Fatalf("balance after rejected Finalise = %v, want 0", got)
	}
	if got := sdb.GetState(other, common.HexToHash("0x01")); got != (common.Hash{}) {
		t.Fatalf("storage after rejected Finalise = %x, want empty", got)
	}

	sdb.Prepare(rules, addr, common.Address{}, nil, nil, nil)
	sdb.SetTxContext(common.Hash{0x02}, 0, 1)
	sdb.AddBalance(addr, big.NewInt(5), tracing.BalanceChangeUnspecified)
	sdb.SetBlockAccessListLimit(10)
	list := sdb.Finalise(true)
	if list == nil || sdb.BlockAccessListLimitExceeded() {
		t.Fatal("Finalise rejected a list within the item limit")
	}
	if got := sdb.GetBalance(addr); got.Cmp(big.NewInt(5)) != 0 {
		t.Fatalf("balance after allowed Finalise = %v, want 5", got)
	}
	sdb.ClearBlockAccessListLimit()
}

// TestBlockAccessListResetClearsRecording checks that Reset drops the open
// recording scope and block access index.
func TestBlockAccessListResetClearsRecording(t *testing.T) {
	t.Parallel()

	sdb, err := New(types.EmptyRootHash, NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("new state: %v", err)
	}
	rules := params.Rules{IsEIP158: true, IsAmsterdam: true}
	first := common.HexToAddress("0x5555")
	second := common.HexToAddress("0x6666")

	sdb.Prepare(rules, common.Address{}, common.Address{}, nil, nil, nil)
	sdb.SetTxContext(common.Hash{0x01}, 0, 3)
	sdb.Touch(first)
	if err := sdb.Reset(types.EmptyRootHash); err != nil {
		t.Fatalf("reset state: %v", err)
	}
	if sdb.stateAccessList != nil {
		t.Fatal("Reset left the access list open")
	}
	if sdb.blockAccessIndex != 0 {
		t.Fatalf("Reset kept block access index %d, want 0", sdb.blockAccessIndex)
	}

	sdb.Prepare(rules, common.Address{}, common.Address{}, nil, nil, nil)
	sdb.SetTxContext(common.Hash{0x02}, 0, 1)
	sdb.Touch(second)
	list := sdb.Finalise(true)
	if list == nil {
		t.Fatal("Finalise returned nil access list")
	}
	if _, ok := list.Accounts[first]; ok {
		t.Fatal("access recorded before Reset leaked into the new list")
	}
	if _, ok := list.Accounts[second]; !ok {
		t.Fatal("access recorded after Reset missing from list")
	}
}
