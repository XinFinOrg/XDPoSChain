// Copyright 2026 The XDPoSChain Authors
// This file is part of the XDPoSChain library.

package core

import (
	"bytes"
	"crypto/ecdsa"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/types/bal"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
)

func balTestConfig() *params.ChainConfig {
	cfg := params.TestChainConfig.Clone()
	cfg.AmsterdamBlock = new(big.Int)
	return cfg
}

func balTestKey(t *testing.T) (*ecdsa.PrivateKey, common.Address) {
	t.Helper()
	key, err := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}
	return key, crypto.PubkeyToAddress(key.PublicKey)
}

func findBALAccount(t *testing.T, list *bal.BlockAccessList, addr common.Address) *bal.AccountAccess {
	t.Helper()
	if list == nil {
		t.Fatalf("block access list is nil")
	}
	for i := range *list {
		if (*list)[i].Address == addr {
			return &(*list)[i]
		}
	}
	return nil
}

func balanceAt(t *testing.T, acc *bal.AccountAccess, index uint32) (*big.Int, bool) {
	t.Helper()
	for _, ch := range acc.BalanceChanges {
		if ch.BlockAccessIndex == index {
			return ch.PostBalance.ToBig(), true
		}
	}
	return nil, false
}

func nonceAt(t *testing.T, acc *bal.AccountAccess, index uint32) (uint64, bool) {
	t.Helper()
	for _, ch := range acc.NonceChanges {
		if ch.BlockAccessIndex == index {
			return ch.PostNonce, true
		}
	}
	return 0, false
}

func hasCodeChangeAt(acc *bal.AccountAccess, index uint32) bool {
	for _, ch := range acc.CodeChanges {
		if ch.BlockAccessIndex == index {
			return true
		}
	}
	return false
}

func hasStorageWriteAt(acc *bal.AccountAccess, slot uint64, index uint32) bool {
	want := common.BigToHash(new(big.Int).SetUint64(slot))
	for _, sc := range acc.StorageChanges {
		if sc.Slot.ToBig().Cmp(want.Big()) == 0 {
			for _, ch := range sc.SlotChanges {
				if ch.BlockAccessIndex == index {
					return true
				}
			}
		}
	}
	return false
}

// TestBlockAccessListRoundTrip verifies that an Amsterdam block carries its
// access list, that insertion persists and exposes it, and that a rewind drops
// the stored list.
func TestBlockAccessListRoundTrip(t *testing.T) {
	t.Parallel()

	config := balTestConfig()
	key, from := balTestKey(t)
	dest := common.HexToAddress("0x00000000000000000000000000000000000000ff")
	gspec := &Genesis{
		Config:  config,
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc: types.GenesisAlloc{
			from: {Balance: big.NewInt(1_000_000_000_000_000_000)},
		},
	}
	db, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		tx := types.NewTransaction(0, dest, big.NewInt(1), 1_000_000, b.BaseFee(), nil)
		signed, err := types.SignTx(tx, types.LatestSigner(config), key)
		if err != nil {
			t.Fatalf("sign tx: %v", err)
		}
		b.AddTx(signed)
	})
	block := blocks[0]
	list := block.AccessList()
	if list == nil {
		t.Fatal("generated Amsterdam block carries no access list")
	}
	if block.Header().BlockAccessListHash == nil {
		t.Fatal("generated Amsterdam block header carries no access list hash")
	}
	if got, want := *block.Header().BlockAccessListHash, list.Hash(); got != want {
		t.Fatalf("header access list hash %x, want %x", got, want)
	}
	if err := list.Validate(block.GasLimit(), len(block.Transactions())); err != nil {
		t.Fatalf("generated access list is invalid: %v", err)
	}

	chain, err := NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("new blockchain: %v", err)
	}
	defer chain.Stop()
	if _, err := chain.InsertChain(blocks); err != nil {
		t.Fatalf("insert block: %v", err)
	}
	hash := block.Hash()
	stored := rawdb.ReadAccessList(db, hash, block.NumberU64())
	if stored == nil {
		t.Fatal("access list was not persisted")
	}
	if got, want := stored.Hash(), list.Hash(); got != want {
		t.Fatalf("stored access list hash %x, want %x", got, want)
	}
	chain.blockCache.Purge()
	readBack := chain.GetBlock(hash, block.NumberU64())
	if readBack == nil || readBack.AccessList() == nil {
		t.Fatal("block read back from database carries no access list")
	}
	if got, want := readBack.AccessList().Hash(), list.Hash(); got != want {
		t.Fatalf("read back access list hash %x, want %x", got, want)
	}

	// Rewinding must delete the persisted access list.
	if err := chain.SetHead(0); err != nil {
		t.Fatalf("rewind chain: %v", err)
	}
	if rawdb.HasAccessList(db, hash, block.NumberU64()) {
		t.Fatal("access list survived chain rewind")
	}
}

// TestBlockAccessListBalancesAndNonces pins the tx-level balance and nonce
// changes recorded for sender and recipient.
func TestBlockAccessListBalancesAndNonces(t *testing.T) {
	t.Parallel()

	config := balTestConfig()
	key, from := balTestKey(t)
	dest := common.HexToAddress("0x00000000000000000000000000000000000000ff")
	gspec := &Genesis{
		Config:  config,
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc: types.GenesisAlloc{
			from: {Balance: big.NewInt(1_000_000_000_000_000_000)},
		},
	}
	var signedTx *types.Transaction
	_, blocks, receipts := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		tx := types.NewTransaction(0, dest, big.NewInt(1), 1_000_000, b.BaseFee(), nil)
		signed, err := types.SignTx(tx, types.LatestSigner(config), key)
		if err != nil {
			t.Fatalf("sign tx: %v", err)
		}
		signedTx = signed
		b.AddTx(signed)
	})
	list := blocks[0].AccessList()
	sender := findBALAccount(t, list, from)
	if sender == nil {
		t.Fatal("sender missing from access list")
	}
	receipt := receipts[0][0]
	spent := new(big.Int).Mul(new(big.Int).SetUint64(receipt.GasUsed), signedTx.GasPrice())
	expected := new(big.Int).Sub(big.NewInt(1_000_000_000_000_000_000), big.NewInt(1))
	expected.Sub(expected, spent)
	balValue, ok := balanceAt(t, sender, 1)
	if !ok || balValue.Cmp(expected) != 0 {
		t.Fatalf("sender balance change = %v (present %v), want %v", balValue, ok, expected)
	}
	if nonce, ok := nonceAt(t, sender, 1); !ok || nonce != 1 {
		t.Fatalf("sender nonce change = %d (present %v), want 1", nonce, ok)
	}
	recipient := findBALAccount(t, list, dest)
	if recipient == nil {
		t.Fatal("recipient missing from access list")
	}
	if recipientBal, ok := balanceAt(t, recipient, 1); !ok || recipientBal.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("recipient balance change = %v (present %v), want 1", recipientBal, ok)
	}
}

// TestBlockAccessListStorageReadWrite pins storage read and write recording.
func TestBlockAccessListStorageReadWrite(t *testing.T) {
	t.Parallel()

	config := balTestConfig()
	key, from := balTestKey(t)
	contract := common.HexToAddress("0x00000000000000000000000000000000000000cc")
	// PUSH1 0 SLOAD POP PUSH1 42 PUSH1 1 SSTORE STOP
	runtimeCode := common.FromHex("0x60005450602a60015500")
	gspec := &Genesis{
		Config:  config,
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc: types.GenesisAlloc{
			from: {Balance: big.NewInt(1_000_000_000_000_000_000)},
			contract: {
				Code:    runtimeCode,
				Storage: map[common.Hash]common.Hash{common.BigToHash(big.NewInt(0)): common.BigToHash(big.NewInt(7))},
			},
		},
	}
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		tx := types.NewTransaction(0, contract, big.NewInt(0), 1_000_000, b.BaseFee(), nil)
		signed, err := types.SignTx(tx, types.LatestSigner(config), key)
		if err != nil {
			t.Fatalf("sign tx: %v", err)
		}
		b.AddTx(signed)
	})
	acc := findBALAccount(t, blocks[0].AccessList(), contract)
	if acc == nil {
		t.Fatal("contract missing from access list")
	}
	if hasStorageWriteAt(acc, 1, 1) != true {
		t.Fatal("storage write to slot 1 missing")
	}
	if hasStorageWriteAt(acc, 0, 1) {
		t.Fatal("slot 0 must not be reported as written")
	}
	readSlot0 := false
	readSlot1 := false
	for _, slot := range acc.StorageReads {
		switch slot.ToBig().Uint64() {
		case 0:
			readSlot0 = true
		case 1:
			readSlot1 = true
		}
	}
	if !readSlot0 {
		t.Fatal("storage read of slot 0 missing")
	}
	if readSlot1 {
		t.Fatal("slot 1 must not be reported as a storage read")
	}
}

// TestBlockAccessListStorageRestoreToOrigin pins that a later transaction
// restoring a storage slot to its block-start value still records the write.
func TestBlockAccessListStorageRestoreToOrigin(t *testing.T) {
	t.Parallel()

	config := balTestConfig()
	key, from := balTestKey(t)
	contract := common.HexToAddress("0x00000000000000000000000000000000000000cd")
	// PUSH1 0 CALLDATALOAD PUSH1 0 SSTORE STOP
	runtimeCode := common.FromHex("0x60003560005500")
	gspec := &Genesis{
		Config:  config,
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc: types.GenesisAlloc{
			from: {Balance: big.NewInt(1_000_000_000_000_000_000)},
			contract: {
				Code: runtimeCode,
			},
		},
	}
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		for nonce, value := range []*big.Int{big.NewInt(1), big.NewInt(0)} {
			tx := types.NewTransaction(uint64(nonce), contract, big.NewInt(0), 1_000_000, b.BaseFee(), common.LeftPadBytes(value.Bytes(), 32))
			signed, err := types.SignTx(tx, types.LatestSigner(config), key)
			if err != nil {
				t.Fatalf("sign tx: %v", err)
			}
			b.AddTx(signed)
		}
	})
	acc := findBALAccount(t, blocks[0].AccessList(), contract)
	if acc == nil {
		t.Fatal("contract missing from access list")
	}
	found := make(map[uint32]*big.Int)
	for _, sc := range acc.StorageChanges {
		if !sc.Slot.IsZero() {
			continue
		}
		for _, ch := range sc.SlotChanges {
			found[ch.BlockAccessIndex] = ch.PostValue.ToBig()
		}
	}
	if found[1] == nil || found[1].Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("write at index 1 = %v, want 1", found[1])
	}
	if found[2] == nil || found[2].Sign() != 0 {
		t.Fatalf("write at index 2 = %v, want 0", found[2])
	}
}

// TestBlockAccessListSignTransactionNonce pins that the non-EVM sign route
// records its explicit nonce increment in the transaction's access list.
func TestBlockAccessListSignTransactionNonce(t *testing.T) {
	t.Parallel()

	config := balTestConfig()
	key, from := balTestKey(t)
	to := common.BlockSignersBinary
	gspec := &Genesis{
		Config:  config,
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc: types.GenesisAlloc{
			from: {Balance: big.NewInt(1_000_000_000_000_000_000)},
		},
	}
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		// The sign route does not inspect the payload, only the destination.
		tx := types.NewTransaction(0, to, big.NewInt(0), 100_000, b.BaseFee(), make([]byte, 68))
		signed, err := types.SignTx(tx, types.LatestSigner(config), key)
		if err != nil {
			t.Fatalf("sign tx: %v", err)
		}
		b.AddTx(signed)
	})
	list := blocks[0].AccessList()
	acc := findBALAccount(t, list, from)
	if acc == nil {
		t.Fatal("signer missing from access list")
	}
	if nonce, ok := nonceAt(t, acc, 1); !ok || nonce != 1 {
		t.Fatalf("signer nonce change = %d (present %v), want 1", nonce, ok)
	}
	if blocks[0].Header().BlockAccessListHash == nil || *blocks[0].Header().BlockAccessListHash != list.Hash() {
		t.Fatal("sign transaction block header access list hash does not match the list")
	}
}

// TestBlockAccessListBlockLevelHooks pins that the XDC block-level hooks
// (EIP-2935 history write, Multicall3 install and EIP-7997 factory install)
// are recorded at block access index 0.
func TestBlockAccessListBlockLevelHooks(t *testing.T) {
	t.Parallel()

	config := balTestConfig()
	gspec := &Genesis{
		Config:  config,
		BaseFee: big.NewInt(params.InitialBaseFee),
	}
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, nil)
	list := blocks[0].AccessList()

	for _, tc := range []struct {
		name string
		addr common.Address
	}{
		{"eip7997 factory", params.DeterministicFactoryAddress},
		{"multicall3", params.Multicall3Address},
		{"history storage", params.HistoryStorageAddress},
	} {
		acc := findBALAccount(t, list, tc.addr)
		if acc == nil {
			t.Fatalf("%s missing from access list", tc.name)
		}
		recorded := hasCodeChangeAt(acc, 0)
		for slot := uint64(0); slot < 2 && !recorded; slot++ {
			recorded = hasStorageWriteAt(acc, slot, 0)
		}
		if !recorded {
			t.Fatalf("%s has no state change at block access index 0", tc.name)
		}
	}
	if findBALAccount(t, list, params.SystemAddress) != nil {
		t.Fatal("system address recorded in access list")
	}
}

// TestRecordBlockLevelChangesMatchesImportOrder verifies that miner-side state
// changes made after ApplyBlockLevelHooks are recorded at index 0 exactly as
// the import path records settlement changes made before the hooks.
func TestRecordBlockLevelChangesMatchesImportOrder(t *testing.T) {
	t.Parallel()

	config := balTestConfig()
	num := big.NewInt(1)
	rules := config.Rules(num)
	coinbase := common.HexToAddress("0x00000000000000000000000000000000000000c0")
	token := common.HexToAddress("0x0000000000000000000000000000000000000070")
	slot := common.BigToHash(big.NewInt(1))

	newState := func() *state.StateDB {
		s, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
		if err != nil {
			t.Fatalf("new state: %v", err)
		}
		return s
	}
	settle := func(s *state.StateDB) {
		s.AddBalance(coinbase, big.NewInt(7), tracing.BalanceChangeUnspecified)
		s.AddBalance(token, big.NewInt(1), tracing.BalanceChangeUnspecified)
		s.SetState(token, slot, common.HexToHash("0x02"))
	}
	hook := func(s *state.StateDB) {
		s.AddBalance(coinbase, big.NewInt(3), tracing.BalanceIncreaseRewardMineBlock)
	}
	open := func(s *state.StateDB) {
		s.Prepare(rules, common.Address{}, common.Address{}, nil, nil, nil)
		s.SetTxContext(common.Hash{}, 0, 0)
	}

	importState := newState()
	settle(importState)
	open(importState)
	hook(importState)
	importList := importState.Finalise(config.IsEIP158(num))

	minerState := newState()
	open(minerState)
	hook(minerState)
	minerList := minerState.Finalise(config.IsEIP158(num))
	settle(minerState)
	evm := vm.NewEVM(vm.BlockContext{
		CanTransfer: CanTransfer,
		Transfer:    Transfer,
		GetHash:     func(uint64) common.Hash { return common.Hash{} },
		BlockNumber: num,
		Difficulty:  big.NewInt(0),
	}, minerState, nil, config, vm.Config{})
	minerList.Merge(RecordBlockLevelChanges(evm))

	if got, want := minerList.ToEncodingObj().Hash(), importList.ToEncodingObj().Hash(); got != want {
		t.Fatalf("miner and import block-level lists differ: %x != %x", got, want)
	}
	encoded := minerList.ToEncodingObj()
	acc := findBALAccount(t, encoded, coinbase)
	if acc == nil {
		t.Fatal("settlement account missing from access list")
	}
	bal, ok := balanceAt(t, acc, 0)
	if !ok || bal.Cmp(big.NewInt(10)) != 0 {
		t.Fatalf("settlement balance change = %v (present %v), want 10 at index 0", bal, ok)
	}
	tokenAcc := findBALAccount(t, encoded, token)
	if tokenAcc == nil || !hasStorageWriteAt(tokenAcc, 1, 0) {
		t.Fatalf("settlement storage write missing from index 0: acc=%+v list=%s", tokenAcc, encoded.PrettyPrint())
	}
}

// TestBlockAccessListDeleteAddress pins that the TIPSigning hard-fork removal
// records the dropped account's pre-state changes at block access index 0.
func TestBlockAccessListDeleteAddress(t *testing.T) {
	t.Parallel()

	config := balTestConfig()
	config.TIPSigningBlock = big.NewInt(1)
	one := big.NewInt(1)
	config.TIPRandomizeBlock = one
	config.TIPIncreaseMasternodesBlock = one
	config.DenylistBlock = one
	config.TIPNoHalvingMNRewardBlock = one
	config.TIPXDCXBlock = one
	config.TIPXDCXLendingBlock = one
	config.TIPXDCXCancellationFeeBlock = one
	config.TIPTRC21FeeBlock = one
	config.TIPBaseFeeBurnBlock = one
	config.ConstantinopleBlock = one
	config.PetersburgBlock = one
	config.IstanbulBlock = one
	config.BerlinBlock = one
	config.LondonBlock = one
	config.MergeBlock = one
	config.ShanghaiBlock = one
	config.Gas50xBlock = one
	config.EIP1559Block = one
	config.CancunBlock = one
	config.PragueBlock = one
	config.OsakaBlock = one
	config.AmsterdamBlock = one
	gspec := &Genesis{
		Config:  config,
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc: types.GenesisAlloc{
			common.BlockSignersBinary: {
				Balance: big.NewInt(5),
				Nonce:   2,
				Code:    []byte{0x00},
			},
		},
	}
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, nil)
	acc := findBALAccount(t, blocks[0].AccessList(), common.BlockSignersBinary)
	if acc == nil {
		t.Fatal("removed account missing from access list")
	}
	if v, ok := balanceAt(t, acc, 0); !ok || v.Sign() != 0 {
		t.Fatalf("removed account balance change = %v (present %v), want 0", v, ok)
	}
	if n, ok := nonceAt(t, acc, 0); !ok || n != 0 {
		t.Fatalf("removed account nonce change = %d (present %v), want 0", n, ok)
	}
	if !hasCodeChangeAt(acc, 0) {
		t.Fatal("removed account code change missing")
	}
}

// TestBlockValidatorRejectsBadAccessLists pins the body validation rules for
// the access list hash and attached list.
func TestBlockValidatorRejectsBadAccessLists(t *testing.T) {
	t.Parallel()

	config := balTestConfig()
	gspec := &Genesis{
		Config:  config,
		BaseFee: big.NewInt(params.InitialBaseFee),
	}
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, nil)
	db := rawdb.NewMemoryDatabase()
	if _, err := gspec.Commit(db); err != nil {
		t.Fatalf("commit genesis: %v", err)
	}
	chain, err := NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("new blockchain: %v", err)
	}
	defer chain.Stop()

	valid := blocks[0]
	if err := chain.validator.ValidateBody(valid); err != nil {
		t.Fatalf("valid block rejected: %v", err)
	}

	header := valid.Header()
	header.BlockAccessListHash = nil
	missingHash := valid.WithSeal(header)
	if err := chain.validator.ValidateBody(missingHash); err == nil {
		t.Fatal("block without access list hash accepted after Amsterdam")
	}

	empty := bal.BlockAccessList{}
	mismatched := valid.WithAccessList(&empty)
	if err := chain.validator.ValidateBody(mismatched); err == nil {
		t.Fatal("block with mismatched attached access list accepted")
	}

	// Pre-Amsterdam blocks must reject any access list marker.
	preConfig := config.Clone()
	preConfig.AmsterdamBlock = big.NewInt(100)
	preGenesis := &Genesis{
		Config:  preConfig,
		BaseFee: big.NewInt(params.InitialBaseFee),
	}
	_, preBlocks, _ := GenerateChainWithGenesis(preGenesis, ethash.NewFaker(), 1, nil)
	preDB := rawdb.NewMemoryDatabase()
	if _, err := preGenesis.Commit(preDB); err != nil {
		t.Fatalf("commit pre genesis: %v", err)
	}
	preChain, err := NewBlockChain(preDB, nil, preGenesis, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("new pre blockchain: %v", err)
	}
	defer preChain.Stop()
	if preBlocks[0].AccessList() != nil || preBlocks[0].Header().BlockAccessListHash != nil {
		t.Fatal("pre-Amsterdam block must not carry an access list")
	}
	badHeader := preBlocks[0].Header()
	badHeader.BlockAccessListHash = &types.EmptyBlockAccessListHash
	if err := preChain.validator.ValidateBody(preBlocks[0].WithSeal(badHeader)); err == nil {
		t.Fatal("pre-Amsterdam block with access list hash accepted")
	}
}

// TestBlockAccessListImportWithoutAttachedList pins that importing a block
// without an attached list recomputes the hash and rejects a header mismatch.
func TestBlockAccessListImportWithoutAttachedList(t *testing.T) {
	t.Parallel()

	config := balTestConfig()
	gspec := &Genesis{
		Config:  config,
		BaseFee: big.NewInt(params.InitialBaseFee),
	}
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, nil)
	valid := blocks[0]
	stripped := valid.WithAccessListUnsafe(nil)

	db := rawdb.NewMemoryDatabase()
	if _, err := gspec.Commit(db); err != nil {
		t.Fatalf("commit genesis: %v", err)
	}
	chain, err := NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("new blockchain: %v", err)
	}
	defer chain.Stop()
	if _, err := chain.InsertChain(types.Blocks{stripped}); err != nil {
		t.Fatalf("valid block without attached list rejected: %v", err)
	}

	badHeader := valid.Header()
	wrongHash := common.HexToHash("0x01")
	badHeader.BlockAccessListHash = &wrongHash
	bad := valid.WithSeal(badHeader).WithAccessListUnsafe(nil)

	badDB := rawdb.NewMemoryDatabase()
	if _, err := gspec.Commit(badDB); err != nil {
		t.Fatalf("commit genesis: %v", err)
	}
	badChain, err := NewBlockChain(badDB, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("new blockchain: %v", err)
	}
	defer badChain.Stop()
	if _, err := badChain.InsertChain(types.Blocks{bad}); err == nil {
		t.Fatal("block with wrong access list hash accepted without attached list")
	}
}

// TestBlockAccessListForkBoundary pins that access lists only appear from the
// Amsterdam activation block on, and that the boundary block itself is valid.
func TestBlockAccessListForkBoundary(t *testing.T) {
	t.Parallel()

	config := params.TestChainConfig.Clone()
	config.AmsterdamBlock = big.NewInt(3)
	gspec := &Genesis{
		Config:  config,
		BaseFee: big.NewInt(params.InitialBaseFee),
	}
	db, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 4, nil)
	for i, block := range blocks {
		active := block.NumberU64() >= 3
		if active {
			if block.AccessList() == nil || block.Header().BlockAccessListHash == nil {
				t.Fatalf("block %d (number %d): missing access list", i, block.NumberU64())
			}
			if err := block.AccessList().Validate(block.GasLimit(), len(block.Transactions())); err != nil {
				t.Fatalf("block %d: invalid access list: %v", i, err)
			}
		} else if block.AccessList() != nil || block.Header().BlockAccessListHash != nil {
			t.Fatalf("block %d (number %d): access list before Amsterdam", i, block.NumberU64())
		}
	}
	chain, err := NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("new blockchain: %v", err)
	}
	defer chain.Stop()
	if _, err := chain.InsertChain(blocks); err != nil {
		t.Fatalf("insert chain across activation boundary: %v", err)
	}
}

// TestEmptyBlockAccessListHash pins the empty list hash constant.
func TestEmptyBlockAccessListHash(t *testing.T) {
	t.Parallel()
	empty := bal.BlockAccessList{}
	if got := empty.Hash(); got != types.EmptyBlockAccessListHash {
		t.Fatalf("empty access list hash %x, want %x", got, types.EmptyBlockAccessListHash)
	}
	if len(empty) != 0 {
		t.Fatal("unexpected")
	}
	// Both are keccak256(rlp([])), so the empty access list and the empty uncle
	// set share the same hash.
	if bytes.Equal(types.EmptyBlockAccessListHash[:], types.EmptyUncleHash[:]) != true {
		t.Fatal("empty block access list hash should equal empty uncle hash")
	}
}

// TestBlockAccessListOwnerLookupDeferred pins that the pre-Prepare coinbase
// owner lookup is not recorded in the access list while the coinbase source
// differs between mining and import.
func TestBlockAccessListOwnerLookupDeferred(t *testing.T) {
	t.Parallel()

	config := balTestConfig()
	key, from := balTestKey(t)
	dest := common.HexToAddress("0x00000000000000000000000000000000000000fe")
	gspec := &Genesis{
		Config:  config,
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc: types.GenesisAlloc{
			from:                             {Balance: big.NewInt(1_000_000_000_000_000_000)},
			common.MasternodeVotingSMCBinary: {Balance: big.NewInt(1)},
		},
	}
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		tx := types.NewTransaction(0, dest, big.NewInt(1), 1_000_000, b.BaseFee(), nil)
		signed, err := types.SignTx(tx, types.LatestSigner(config), key)
		if err != nil {
			t.Fatalf("sign tx: %v", err)
		}
		b.AddTx(signed)
	})
	if acc := findBALAccount(t, blocks[0].AccessList(), common.MasternodeVotingSMCBinary); acc != nil {
		t.Fatal("deferred coinbase owner lookup must not be recorded in the access list")
	}
}

// TestBlockAccessListImportMiningHashEqual verifies that a block generated with
// the attached list and the same block re-imported without it recompute the same
// access list hash.
func TestBlockAccessListImportMiningHashEqual(t *testing.T) {
	t.Parallel()

	config := balTestConfig()
	key, from := balTestKey(t)
	dest := common.HexToAddress("0x00000000000000000000000000000000000000ff")
	gspec := &Genesis{
		Config:  config,
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc: types.GenesisAlloc{
			from: {Balance: big.NewInt(1_000_000_000_000_000_000)},
		},
	}
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 2, func(i int, b *BlockGen) {
		to := dest
		if i == 1 {
			to = common.BlockSignersBinary
		}
		tx := types.NewTransaction(uint64(i), to, big.NewInt(0), 1_000_000, b.BaseFee(), nil)
		signed, err := types.SignTx(tx, types.LatestSigner(config), key)
		if err != nil {
			t.Fatalf("sign tx: %v", err)
		}
		b.AddTx(signed)
	})
	for _, block := range blocks {
		list := block.AccessList()
		if list == nil || block.Header().BlockAccessListHash == nil {
			t.Fatalf("block %d missing generated access list", block.NumberU64())
		}
		if *block.Header().BlockAccessListHash != list.Hash() {
			t.Fatalf("block %d header access list hash mismatch", block.NumberU64())
		}
	}

	db := rawdb.NewMemoryDatabase()
	if _, err := gspec.Commit(db); err != nil {
		t.Fatalf("commit genesis: %v", err)
	}
	chain, err := NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("new blockchain: %v", err)
	}
	defer chain.Stop()
	stripped := make(types.Blocks, len(blocks))
	for i, block := range blocks {
		stripped[i] = block.WithAccessListUnsafe(nil)
	}
	if _, err := chain.InsertChain(stripped); err != nil {
		t.Fatalf("insert stripped chain: %v", err)
	}
	for _, block := range blocks {
		stored := rawdb.ReadAccessList(db, block.Hash(), block.NumberU64())
		if stored == nil {
			t.Fatalf("block %d computed access list was not persisted", block.NumberU64())
		}
		if stored.Hash() != *block.Header().BlockAccessListHash {
			t.Fatalf("block %d imported access list hash %x, want %x", block.NumberU64(), stored.Hash(), *block.Header().BlockAccessListHash)
		}
	}
}

// TestBlockAccessListEmptyTransactionRoute verifies the XDCX empty-transaction
// route under Amsterdam leaves no transaction-scope balance or nonce changes in
// the access list while the block still carries a valid list.
func TestBlockAccessListEmptyTransactionRoute(t *testing.T) {
	t.Parallel()

	config := balTestConfig()
	key, from := balTestKey(t)
	to := common.TradingStateAddrBinary
	gspec := &Genesis{
		Config:  config,
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc: types.GenesisAlloc{
			from: {Balance: big.NewInt(1_000_000_000_000_000_000)},
		},
	}
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		tx := types.NewTransaction(0, to, big.NewInt(0), 1_000_000, b.BaseFee(), nil)
		signed, err := types.SignTx(tx, types.LatestSigner(config), key)
		if err != nil {
			t.Fatalf("sign tx: %v", err)
		}
		b.AddTx(signed)
	})
	block := blocks[0]
	list := block.AccessList()
	if list == nil || block.Header().BlockAccessListHash == nil {
		t.Fatal("empty-transaction block missing access list")
	}
	if *block.Header().BlockAccessListHash != list.Hash() {
		t.Fatal("empty-transaction block header access list hash mismatch")
	}
	for _, addr := range []common.Address{from, to} {
		acc := findBALAccount(t, list, addr)
		if acc == nil {
			continue
		}
		for _, ch := range acc.BalanceChanges {
			if ch.BlockAccessIndex == 1 {
				t.Fatalf("empty-transaction route recorded balance change for %s", addr.Hex())
			}
		}
		for _, ch := range acc.NonceChanges {
			if ch.BlockAccessIndex == 1 {
				t.Fatalf("empty-transaction route recorded nonce change for %s", addr.Hex())
			}
		}
	}

	db := rawdb.NewMemoryDatabase()
	if _, err := gspec.Commit(db); err != nil {
		t.Fatalf("commit genesis: %v", err)
	}
	chain, err := NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("new blockchain: %v", err)
	}
	defer chain.Stop()
	if _, err := chain.InsertChain(blocks); err != nil {
		t.Fatalf("insert empty-transaction block: %v", err)
	}
}

type balFinalizeReader struct {
	*fakeChainReader
	headers map[common.Hash]*types.Header
}

func (r *balFinalizeReader) GetHeaderByHash(hash common.Hash) *types.Header {
	return r.headers[hash]
}

func (r *balFinalizeReader) GetHeader(hash common.Hash, number uint64) *types.Header {
	h := r.headers[hash]
	if h != nil && h.Number.Uint64() == number {
		return h
	}
	return nil
}

func (r *balFinalizeReader) GetHeaderByNumber(number uint64) *types.Header {
	for _, h := range r.headers {
		if h.Number.Uint64() == number {
			return h
		}
	}
	return nil
}

// TestBlockAccessListEpochSwitchReward verifies that a balance change made by
// the XDPoS v1/v2 reward hook inside Finalize is merged into the block access
// list at the post-execution index.
func TestBlockAccessListEpochSwitchReward(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		number    *big.Int
		setupV2   func(*params.ChainConfig)
		setHook   func(*XDPoS.XDPoS)
		parentNum *big.Int
	}{
		{
			name:   "v1",
			number: big.NewInt(3),
			setupV2: func(cfg *params.ChainConfig) {
				cfg.XDPoS.V2.SwitchBlock = big.NewInt(900)
			},
			setHook: func(engine *XDPoS.XDPoS) {
				engine.EngineV1.HookReward = func(chain consensus.ChainReader, stateBlock vm.StateDB, parentState *state.StateDB, header *types.Header) (map[string]interface{}, error) {
					stateBlock.AddBalance(rewardHookTestAddr, big.NewInt(42), tracing.BalanceIncreaseRewardMineBlock)
					return map[string]interface{}{}, nil
				}
			},
			parentNum: big.NewInt(2),
		},
		{
			name:   "v2",
			number: big.NewInt(1),
			setupV2: func(cfg *params.ChainConfig) {
				cfg.XDPoS.V2.SwitchBlock = big.NewInt(1)
			},
			setHook: func(engine *XDPoS.XDPoS) {
				engine.EngineV2.HookReward = func(chain consensus.ChainReader, stateBlock vm.StateDB, parentState *state.StateDB, header *types.Header) (map[string]interface{}, error) {
					stateBlock.AddBalance(rewardHookTestAddr, big.NewInt(42), tracing.BalanceIncreaseRewardMineBlock)
					return map[string]interface{}{}, nil
				}
			},
			parentNum: big.NewInt(0),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := params.TestXDPoSMockChainConfig.Clone()
			cfg.AmsterdamBlock = big.NewInt(0)
			cfg.XDPoS.Epoch = 3
			cfg.XDPoS.Gap = 1
			cfg.XDPoS.RewardCheckpoint = 3
			cfg.XDPoS.SkipV1Validation = true
			tc.setupV2(cfg)
			engine := XDPoS.NewFaker(rawdb.NewMemoryDatabase(), cfg)
			if engine == nil {
				t.Fatal("failed to create XDPoS faker")
			}
			defer engine.Close()

			db := rawdb.NewMemoryDatabase()
			statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(db))
			if err != nil {
				t.Fatalf("new state: %v", err)
			}
			parent := &types.Header{
				Number:   tc.parentNum,
				GasLimit: 10_000_000,
				Time:     10,
			}
			header := &types.Header{
				ParentHash: parent.Hash(),
				Number:     new(big.Int).Set(tc.number),
				GasLimit:   parent.GasLimit,
				GasUsed:    0,
				Time:       20,
			}
			reader := &balFinalizeReader{
				fakeChainReader: &fakeChainReader{config: cfg, engine: engine},
				headers:         map[common.Hash]*types.Header{parent.Hash(): parent},
			}
			rules := cfg.Rules(header.Number)
			statedb.Prepare(rules, common.Address{}, common.Address{}, nil, nil, nil)
			statedb.SetTxContext(common.Hash{}, 0, 1)
			blockAccessList := bal.NewConstructionBlockAccessList()
			tc.setHook(engine)
			var finalize func(consensus.ChainReader, *types.Header, vm.StateDB, *state.StateDB, []*types.Transaction, []*types.Header, []*types.Receipt, *bal.ConstructionBlockAccessList) (*types.Block, error)
			if tc.name == "v1" {
				finalize = engine.EngineV1.Finalize
			} else {
				finalize = engine.EngineV2.Finalize
			}
			if _, err := finalize(reader, header, statedb, statedb.Copy(), nil, nil, nil, blockAccessList); err != nil {
				t.Fatalf("finalize: %v", err)
			}
			list := blockAccessList.ToEncodingObj()
			acc := findBALAccount(t, list, rewardHookTestAddr)
			if acc == nil {
				t.Fatal("reward recipient missing from access list")
			}
			reward, ok := balanceAt(t, acc, 1)
			if !ok || reward.Cmp(big.NewInt(42)) != 0 {
				t.Fatalf("reward balance change = %v (present %v), want 42", reward, ok)
			}
		})
	}
}

var rewardHookTestAddr = common.HexToAddress("0x9999")
