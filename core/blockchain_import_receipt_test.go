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
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// TestInsertReceiptChainReportsInterruption covers the interruption check of a receipt batch.
// The blocks before the one that stopped the batch may already be on disk, so a nil error would
// claim the whole batch had been written. The sentinel is local, so the downloader reports it as
// errLocalInsertFailure: it neither drops the peer nor presents the failure as a cancellation
// somebody requested.
func TestInsertReceiptChainReportsInterruption(t *testing.T) {
	chain, blocks := newInsertChainTester(t, nil, 5, 5)
	receipts := make([]types.Receipts, len(blocks))

	chain.InterruptInsert(true)
	defer chain.InterruptInsert(false)

	n, err := chain.InsertReceiptChain(blocks, receipts)
	if !errors.Is(err, ErrInsertionInterrupted) {
		t.Fatalf("unexpected error: have %v want %v", err, ErrInsertionInterrupted)
	}
	if want := 0; n != want {
		t.Fatalf("unexpected failing index: have %d want %d", n, want)
	}
}

// refusingBatchDB hands out batches that can be told to fail their write, so that the failure
// path of a receipt import can be driven without a real disk failing.
type refusingBatchDB struct {
	ethdb.Database
	refuse atomic.Bool
}

func (db *refusingBatchDB) NewBatch() ethdb.Batch {
	return &refusingBatch{Batch: db.Database.NewBatch(), refuse: &db.refuse}
}

type refusingBatch struct {
	ethdb.Batch
	refuse *atomic.Bool
}

func (b *refusingBatch) Write() error {
	if b.refuse.Load() {
		return errRefusedWrite
	}
	return b.Batch.Write()
}

// bodyReadingDB counts block-body reads, so a redelivery whose lookup already
// names the completed block's own height can pin that no body is reloaded.
type bodyReadingDB struct {
	ethdb.Database
	reads atomic.Int32
}

func (db *bodyReadingDB) Get(key []byte) ([]byte, error) {
	// blockBodyKey = 'b' + number (8 bytes) + hash (32 bytes).
	if len(key) == 1+8+common.HashLength && key[0] == 'b' {
		db.reads.Add(1)
	}
	return db.Database.Get(key)
}

// TestInsertReceiptChainReportsARefusedWrite covers a write the database refuses while a receipt
// batch is being flushed. It says nothing about the peer that served the receipts, so it is
// reported as a local condition.
func TestInsertReceiptChainReportsARefusedWrite(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
	)
	db := &refusingBatchDB{Database: rawdb.NewMemoryDatabase()}
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 5, nil)
	chain, err := NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()

	// Headers only: a receipt import completes a header chain, and a block that is already there
	// would be skipped instead of written.
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert headers: %v", n, err)
	}
	receipts := make([]types.Receipts, len(blocks))

	db.refuse.Store(true)
	defer db.refuse.Store(false)

	n, err := chain.InsertReceiptChain(blocks, receipts)
	if !errors.Is(err, errRefusedWrite) {
		t.Fatalf("index %d: the refused write must be reported with its cause, have %v", n, err)
	}
	if !errors.Is(err, ErrLocalInsertCondition) {
		t.Fatalf("index %d: a refused write must be reported as a local condition, have %v", n, err)
	}
	if !IsLocalInsertError(err) {
		t.Fatalf("a refused write must not be blamed on the peer: %v", err)
	}
}

// interruptingDB hands out batches that report their progress to the test, so an import can be
// interrupted in the middle of its own work: the index an interruption reports only has something
// to leave out once a batch has reached the database and the next one already holds writes.
type interruptingDB struct {
	ethdb.Database
	onWrite func()
	onPut   func()
}

func (db *interruptingDB) NewBatch() ethdb.Batch {
	return &interruptingBatch{Batch: db.Database.NewBatch(), db: db}
}

type interruptingBatch struct {
	ethdb.Batch
	db *interruptingDB
}

func (b *interruptingBatch) Put(key, value []byte) error {
	if err := b.Batch.Put(key, value); err != nil {
		return err
	}
	if b.db.onPut != nil {
		b.db.onPut()
	}
	return nil
}

func (b *interruptingBatch) Write() error {
	if err := b.Batch.Write(); err != nil {
		return err
	}
	if b.db.onWrite != nil {
		b.db.onWrite()
	}
	return nil
}

// TestInsertReceiptChainReportsOnlyWhatReachedDisk covers the index an interrupted receipt import
// reports. Blocks reach the database only when a batch has grown past ethdb.IdealBatchSize, so an
// interruption can land while every block walked since the last flush - the one the loop is on
// included - is still only in the batch. Reporting the loop cursor would count those as written.
// The interruption is raised one block after the first batch has been written, and the index is
// checked against the database: everything below it has to be on disk, and the block at it
// missing.
func TestInsertReceiptChainReportsOnlyWhatReachedDisk(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
		// One body of this size per block, so that a batch of them crosses
		// ethdb.IdealBatchSize a few blocks in and the import flushes while it still has
		// blocks to walk.
		payload = make([]byte, 4096)
	)
	db := &interruptingDB{Database: rawdb.NewMemoryDatabase()}
	// The gas limit covers the Amsterdam calldata floor for the body above.
	_, blocks, receipts := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 40, func(i int, block *BlockGen) {
		tx, err := types.SignTx(types.NewTransaction(block.TxNonce(address), common.Address{0x00}, big.NewInt(1), 300000, block.header.BaseFee, payload), signer, key)
		if err != nil {
			t.Fatalf("block %d: failed to sign the transaction: %v", i, err)
		}
		block.AddTx(tx)
	})
	chain, err := NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()

	// Headers only: a receipt import completes a header chain, and a block that is already
	// there would be skipped instead of written.
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert headers: %v", n, err)
	}
	// Interrupt the import three queued writes after the first batch has been written, which
	// is one block later: the batch then holds blocks the reported index must leave out.
	var puts, putsAtFirstWrite int
	db.onWrite = func() {
		if putsAtFirstWrite == 0 {
			putsAtFirstWrite = puts
		}
	}
	db.onPut = func() {
		puts++
		if putsAtFirstWrite > 0 && puts == putsAtFirstWrite+3 {
			chain.InterruptInsert(true)
		}
	}
	defer chain.InterruptInsert(false)

	n, err := chain.InsertReceiptChain(blocks, receipts)
	if !errors.Is(err, ErrInsertionInterrupted) {
		// Either no batch was flushed on the way (raise the number of blocks or the payload) or
		// the interruption was never raised: either way this check has nothing to verify, so it
		// fails instead of passing vacuously.
		t.Fatalf("the import has to flush a batch and then be interrupted: have index %d err %v", n, err)
	}
	for i := 0; i < n; i++ {
		if !rawdb.HasBody(chain.db, blocks[i].Hash(), blocks[i].NumberU64()) {
			t.Fatalf("index %d counts block %d as written, but its body is not in the database", n, i)
		}
	}
	if n < len(blocks) && rawdb.HasBody(chain.db, blocks[n].Hash(), blocks[n].NumberU64()) {
		t.Fatalf("index %d leaves out block %d, but its body is in the database", n, n)
	}
}

// TestInsertReceiptChainReportsTheStoredPrefix covers the index an interrupted receipt import
// reports for a batch that starts with blocks already on disk: those blocks are part of what the
// database holds, so they are part of the prefix the index describes. Counting only what this very
// loop wrote would report the start of the batch.
func TestInsertReceiptChainReportsTheStoredPrefix(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
		// Small enough that six of these never cross ethdb.IdealBatchSize: the import below
		// must be interrupted before it has written anything of its own.
		payload = make([]byte, 512)
	)
	db := &interruptingDB{Database: rawdb.NewMemoryDatabase()}
	_, blocks, receipts := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 6, func(i int, block *BlockGen) {
		tx, err := types.SignTx(types.NewTransaction(block.TxNonce(address), common.Address{0x00}, big.NewInt(1), 100000, block.header.BaseFee, payload), signer, key)
		if err != nil {
			t.Fatalf("block %d: failed to sign the transaction: %v", i, err)
		}
		block.AddTx(tx)
	})
	chain, err := NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()

	// Headers only: a receipt import completes a header chain, and a block that is already
	// there would be skipped instead of written.
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert headers: %v", n, err)
	}
	// The stored prefix: three blocks this node completed with an import of its own.
	stored := 3
	if n, err := chain.InsertReceiptChain(blocks[:stored], receipts[:stored]); err != nil {
		t.Fatalf("stored prefix: failed to import the receipts: index %d err %v", n, err)
	}
	// Interrupt on the first write the second import queues, so that what it reports has to
	// be the blocks it skipped rather than anything it put into its own batch: nothing in
	// that batch ever reached the database.
	db.onPut = func() {
		chain.InterruptInsert(true)
	}
	defer chain.InterruptInsert(false)

	n, err := chain.InsertReceiptChain(blocks, receipts)
	if !errors.Is(err, ErrInsertionInterrupted) {
		t.Fatalf("the import has to be interrupted before it writes: index %d err %v", n, err)
	}
	// Checked against the database rather than against a count the test computed: every
	// block below the reported index has a body, and the block at it has none.
	if want := stored; n != want {
		t.Fatalf("unexpected failing index: have %d want %d - the stored prefix is part of what the database holds",
			n, want)
	}
	for i := 0; i < n; i++ {
		if !rawdb.HasBody(chain.db, blocks[i].Hash(), blocks[i].NumberU64()) {
			t.Fatalf("index %d counts block %d as written, but its body is not in the database", n, i)
		}
	}
	if n < len(blocks) && rawdb.HasBody(chain.db, blocks[n].Hash(), blocks[n].NumberU64()) {
		t.Fatalf("index %d leaves out block %d, but its body is in the database", n, n)
	}
}

// TestInsertReceiptChainCompletesStoredBody covers a block written by writeBlockWithoutState:
// header, body and total difficulty are on disk, the receipts are not. The receipt import must
// write them instead of taking the stored body for the whole block and skipping it: an Amsterdam
// epoch switch computes the burnt base fee of its range from the receipts, so a block left without
// them cannot be rewarded or finalized.
func TestInsertReceiptChainCompletesStoredBody(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	_, blocks, receipts := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 4, func(i int, block *BlockGen) {
		tx, err := types.SignTx(types.NewTransaction(block.TxNonce(address), common.Address{0x00}, big.NewInt(1), 21000, block.header.BaseFee, nil), signer, key)
		if err != nil {
			t.Fatalf("block %d: failed to sign the transaction: %v", i, err)
		}
		block.AddTx(tx)
	})
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()

	// Headers only, the way fast sync leaves the range before the receipts arrive.
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert headers: %v", n, err)
	}
	// #2 the way insertSideChain leaves a competing block: header, body and total
	// difficulty, no receipts.
	stored := blocks[1]
	parentTd := chain.GetTd(blocks[0].Hash(), blocks[0].NumberU64())
	if parentTd == nil {
		t.Fatal("precondition: the parent's total difficulty is not readable")
	}
	if err := chain.writeBlockWithoutState(stored, new(big.Int).Add(parentTd, stored.Difficulty())); err != nil {
		t.Fatalf("failed to store the block without state: %v", err)
	}
	if !chain.HasBlock(stored.Hash(), stored.NumberU64()) {
		t.Fatal("precondition: the stored block body is missing")
	}
	if chain.HasFastBlock(stored.Hash(), stored.NumberU64()) {
		t.Fatal("precondition: the stored block already counts as complete")
	}

	if n, err := chain.InsertReceiptChain(blocks, receipts); err != nil {
		t.Fatalf("index %d: failed to import the receipts: %v", n, err)
	}
	for _, block := range blocks {
		if !rawdb.HasReceipts(chain.db, block.Hash(), block.NumberU64()) {
			t.Fatalf("block %d: receipts were not written", block.NumberU64())
		}
	}
	if got := chain.GetReceiptsByHash(stored.Hash()); len(got) != len(receipts[1]) {
		t.Fatalf("stored block receipts: have %d want %d", len(got), len(receipts[1]))
	}
}

// TestInsertReceiptChainKeepsCanonicalTxLookup covers a transaction that is
// canonical at one height and also sits in a stored side block at another. The
// receipt import can complete the side block before its branch wins, so it must
// not repoint the lookup: ReadTransaction would then read a canonical block
// that does not contain the transaction and return nil.
func TestInsertReceiptChainKeepsCanonicalTxLookup(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	newTx := func(nonce uint64) *types.Transaction {
		tx, err := types.SignTx(types.NewTransaction(nonce, common.Address{0x00}, big.NewInt(1), 21000, big.NewInt(100_000_000_000), nil), signer, key)
		if err != nil {
			t.Fatalf("failed to sign transaction %d: %v", nonce, err)
		}
		return tx
	}
	// Canonical chain: #1 carries nonce 0 and #2 carries nonce 1.
	genDb, canonical, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 2, func(i int, block *BlockGen) {
		block.AddTx(newTx(uint64(i)))
	})
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	if n, err := chain.InsertChain(canonical); err != nil {
		t.Fatalf("block %d: failed to insert into chain: %v", n, err)
	}
	// The competing branch leaves nonce 1 for #3, so the transaction of canonical
	// #2 also sits in a side block at another height.
	side, sideReceipts := GenerateChain(gspec.Config, canonical[0], ethash.NewFaker(), genDb, 2, func(i int, block *BlockGen) {
		if i == 1 {
			block.AddTx(newTx(1))
		}
	})
	stored := side[1]
	tx := canonical[1].Transactions()[0]
	if hash := stored.Transactions()[0].Hash(); hash != tx.Hash() {
		t.Fatalf("precondition: side transaction mismatch: have %s want %s", hash, tx.Hash())
	}
	parentTd := chain.GetTd(canonical[0].Hash(), canonical[0].NumberU64())
	if parentTd == nil {
		t.Fatal("precondition: the parent's total difficulty is not readable")
	}
	td := new(big.Int).Add(parentTd, side[0].Difficulty())
	td.Add(td, stored.Difficulty())
	if err := chain.writeBlockWithoutState(stored, td); err != nil {
		t.Fatalf("failed to store the side block: %v", err)
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != canonical[1].NumberU64() {
		t.Fatalf("precondition: lookup of the canonical transaction is %v, want %d", number, canonical[1].NumberU64())
	}

	if n, err := chain.InsertReceiptChain([]*types.Block{stored}, []types.Receipts{sideReceipts[1]}); err != nil {
		t.Fatalf("index %d: failed to import the side receipts: %v", n, err)
	}
	if !rawdb.HasReceipts(chain.db, stored.Hash(), stored.NumberU64()) {
		t.Fatal("the stored side block did not receive its receipts")
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != canonical[1].NumberU64() {
		t.Fatalf("lookup of the canonical transaction repointed to the side block: have %v want %d", number, canonical[1].NumberU64())
	}
	if got, blockHash, number, _ := rawdb.ReadTransaction(chain.db, tx.Hash()); got == nil || blockHash != canonical[1].Hash() || number != canonical[1].NumberU64() {
		t.Fatalf("canonical transaction unreadable after the side receipt import: tx %v block %s number %d", got != nil, blockHash, number)
	}
}

// TestInsertReceiptChainKeepsLookupAgainstConcurrentImport covers the window
// between building the receipt batch and committing it: a canonical import can
// write the transaction's lookup there, and the queued side-block entry must
// not overwrite it at the commit.
func TestInsertReceiptChainKeepsLookupAgainstConcurrentImport(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	tx, err := types.SignTx(types.NewTransaction(0, common.Address{0x00}, big.NewInt(1), 21000, big.NewInt(100_000_000_000), nil), signer, key)
	if err != nil {
		t.Fatalf("failed to sign the transaction: %v", err)
	}
	// Three empty canonical blocks, so the transaction is still valid at the tip.
	genDb, canonical, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 3, nil)
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	if n, err := chain.InsertChain(canonical); err != nil {
		t.Fatalf("block %d: failed to insert into chain: %v", n, err)
	}
	// The side block sits at #3 on a branch that left the transaction unmined.
	side, sideReceipts := GenerateChain(gspec.Config, canonical[1], ethash.NewFaker(), genDb, 1, func(i int, block *BlockGen) {
		block.AddTx(tx)
	})
	stored := side[0]
	// The canonical block carrying the transaction is #4, on top of the current head.
	next, _ := GenerateChain(gspec.Config, canonical[2], ethash.NewFaker(), genDb, 1, func(i int, block *BlockGen) {
		block.AddTx(tx)
	})
	parentTd := chain.GetTd(canonical[1].Hash(), canonical[1].NumberU64())
	if parentTd == nil {
		t.Fatal("precondition: the parent's total difficulty is not readable")
	}
	// Store only the side header and its total difficulty: the receipt import has to
	// write the body and the receipts, so the lookup decision is made for a fresh
	// side block rather than one the stored-body rule already leaves alone.
	rawdb.WriteTd(chain.db, stored.Hash(), stored.NumberU64(), new(big.Int).Add(parentTd, stored.Difficulty()))
	rawdb.WriteHeader(chain.db, stored.Header())
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number != nil {
		t.Fatalf("precondition: the transaction already has a lookup at %d", *number)
	}

	// Import the canonical block while the receipt batch is built but not yet
	// committed: the lookup it writes has to survive the commit.
	var inserted atomic.Bool
	hook := func() {
		if !inserted.CompareAndSwap(false, true) {
			return
		}
		if n, err := chain.InsertChain(next); err != nil {
			t.Fatalf("concurrent block %d: failed to insert into chain: %v", n, err)
		}
	}
	testHookBeforeReceiptBatch.Store(&hook)
	defer testHookBeforeReceiptBatch.Store(nil)

	if n, err := chain.InsertReceiptChain([]*types.Block{stored}, []types.Receipts{sideReceipts[0]}); err != nil {
		t.Fatalf("index %d: failed to import the side receipts: %v", n, err)
	}
	if !inserted.Load() {
		t.Fatal("the concurrent canonical import did not run")
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != next[0].NumberU64() {
		t.Fatalf("the receipt commit repointed the concurrent lookup: have %v want %d", number, next[0].NumberU64())
	}
	if got, blockHash, _, _ := rawdb.ReadTransaction(chain.db, tx.Hash()); got == nil || blockHash != next[0].Hash() {
		t.Fatalf("transaction unreadable after the interleaving: tx %v block %s", got != nil, blockHash)
	}
}

// TestInsertReceiptChainKeepsLookupAcrossConcurrentReorg covers the canonical
// path of the same window: the block is canonical when the batch is built, a
// reorg moves its transaction to another height before the commit, and the
// commit must follow the canonical chain instead of writing the queued height.
func TestInsertReceiptChainKeepsLookupAcrossConcurrentReorg(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	tx, err := types.SignTx(types.NewTransaction(0, common.Address{0x00}, big.NewInt(1), 21000, big.NewInt(100_000_000_000), nil), signer, key)
	if err != nil {
		t.Fatalf("failed to sign the transaction: %v", err)
	}
	// The fast sync header chain: #3 carries the transaction, no body or receipts yet.
	genDb, canonical, canonicalReceipts := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 3, func(i int, block *BlockGen) {
		if i == 2 {
			block.AddTx(tx)
		}
	})
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	headers := make([]*types.Header, len(canonical))
	for i, block := range canonical {
		headers[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert headers: %v", n, err)
	}
	if hash := rawdb.ReadCanonicalHash(chain.db, canonical[2].NumberU64()); hash != canonical[2].Hash() {
		t.Fatalf("precondition: #%d is not canonical: have %s want %s", canonical[2].NumberU64(), hash, canonical[2].Hash())
	}
	// The competing branch keeps the transaction for #4.
	fork, _ := GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), genDb, 4, func(i int, block *BlockGen) {
		if i == 3 {
			block.AddTx(tx)
		}
	})
	var reorged atomic.Bool
	hook := func() {
		if !reorged.CompareAndSwap(false, true) {
			return
		}
		if n, err := chain.InsertChain(fork); err != nil {
			t.Fatalf("reorg block %d: failed to insert into chain: %v", n, err)
		}
	}
	testHookBeforeReceiptBatch.Store(&hook)
	defer testHookBeforeReceiptBatch.Store(nil)

	if n, err := chain.InsertReceiptChain(canonical[2:], canonicalReceipts[2:]); err != nil {
		t.Fatalf("index %d: failed to import the canonical receipts: %v", n, err)
	}
	if !reorged.Load() {
		t.Fatal("the concurrent reorg did not run")
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != fork[3].NumberU64() {
		t.Fatalf("the receipt commit repointed the reorged lookup: have %v want %d", number, fork[3].NumberU64())
	}
	if got, blockHash, _, _ := rawdb.ReadTransaction(chain.db, tx.Hash()); got == nil || blockHash != fork[3].Hash() {
		t.Fatalf("transaction unreadable after the reorg interleaving: tx %v block %s", got != nil, blockHash)
	}
}

// TestInsertReceiptChainKeepsLookupAcrossConcurrentHeaderReorg covers the
// header-only variant: the header chain switches to a stored branch while the
// receipt batch is built, the stored side block's lookup becomes valid under the
// new mapping, and the commit must decide canonicality against that mapping
// instead of the one seen while building the batch.
func TestInsertReceiptChainKeepsLookupAcrossConcurrentHeaderReorg(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	tx, err := types.SignTx(types.NewTransaction(0, common.Address{0x00}, big.NewInt(1), 21000, big.NewInt(100_000_000_000), nil), signer, key)
	if err != nil {
		t.Fatalf("failed to sign the transaction: %v", err)
	}
	// A: the canonical header chain, #3 carries the transaction.
	genDb, canonical, canonicalReceipts := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 3, func(i int, block *BlockGen) {
		if i == 2 {
			block.AddTx(tx)
		}
	})
	// F: the competing header chain, the same transaction sits at #2 and #4 wins.
	fork, forkReceipts := GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), genDb, 4, func(i int, block *BlockGen) {
		if i == 1 {
			block.AddTx(tx)
		}
	})
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	headers := make([]*types.Header, len(canonical))
	for i, block := range canonical {
		headers[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert headers: %v", n, err)
	}
	// #2 of the competing branch is stored the way a side import leaves it:
	// header, body, receipts and a lookup that is inert while the old chain is
	// canonical.
	stored := fork[1]
	genesisTd := chain.GetTd(chain.Genesis().Hash(), 0)
	if genesisTd == nil {
		t.Fatal("precondition: the genesis total difficulty is not readable")
	}
	td := new(big.Int).Add(genesisTd, fork[0].Difficulty())
	td.Add(td, stored.Difficulty())
	if err := chain.writeBlockWithoutState(stored, td); err != nil {
		t.Fatalf("failed to store the side block: %v", err)
	}
	rawdb.WriteReceipts(chain.db, stored.Hash(), stored.NumberU64(), forkReceipts[1])
	rawdb.WriteTxLookupEntry(chain.db, tx.Hash(), stored.NumberU64())

	forkHeaders := make([]*types.Header, len(fork))
	for i, block := range fork {
		forkHeaders[i] = block.Header()
	}
	var reorged atomic.Bool
	hook := func() {
		if !reorged.CompareAndSwap(false, true) {
			return
		}
		if n, err := chain.InsertHeaderChain(forkHeaders, 1); err != nil {
			t.Fatalf("header reorg at %d: failed to insert headers: %v", n, err)
		}
	}
	testHookBeforeReceiptBatch.Store(&hook)
	defer testHookBeforeReceiptBatch.Store(nil)

	if n, err := chain.InsertReceiptChain(canonical[2:], canonicalReceipts[2:]); err != nil {
		t.Fatalf("index %d: failed to import the canonical receipts: %v", n, err)
	}
	if !reorged.Load() {
		t.Fatal("the concurrent header reorg did not run")
	}
	if hash := rawdb.ReadCanonicalHash(chain.db, stored.NumberU64()); hash != stored.Hash() {
		t.Fatalf("precondition: #%d did not become canonical: have %s want %s", stored.NumberU64(), hash, stored.Hash())
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != stored.NumberU64() {
		t.Fatalf("the receipt commit repointed the header-reorged lookup: have %v want %d", number, stored.NumberU64())
	}
	if got, blockHash, _, _ := rawdb.ReadTransaction(chain.db, tx.Hash()); got == nil || blockHash != stored.Hash() {
		t.Fatalf("transaction unreadable after the header-reorg interleaving: tx %v block %s", got != nil, blockHash)
	}
}

// TestInsertReceiptChainRepairsLookupOfCompletedBlock covers the ordering the
// HasFastBlock skip leaves behind. Completing a canonical block stored without
// receipts repoints the transaction's lookup at that height (#3); the base
// revision skipped the block and left the lookup on the branch. A later
// header-only reorg promotes the branch, where the transaction sits at #2, so
// the lookup at #3 no longer resolves. Re-delivering the completed block is the
// only receipt import left, and the skip must not leave the lookup stale.
func TestInsertReceiptChainRepairsLookupOfCompletedBlock(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	tx, err := types.SignTx(types.NewTransaction(0, common.Address{0x00}, big.NewInt(1), 21000, big.NewInt(100_000_000_000), nil), signer, key)
	if err != nil {
		t.Fatalf("failed to sign the transaction: %v", err)
	}
	// A: the canonical header chain, #3 carries the transaction.
	genDb, canonical, canonicalReceipts := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 4, func(i int, block *BlockGen) {
		if i == 2 {
			block.AddTx(tx)
		}
	})
	// F: the competing branch, the same transaction sits at #2 and the branch wins.
	fork, forkReceipts := GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), genDb, 5, func(i int, block *BlockGen) {
		if i == 1 {
			block.AddTx(tx)
		}
	})
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	headers := make([]*types.Header, len(canonical))
	for i, block := range canonical {
		headers[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert headers: %v", n, err)
	}
	// #3 the way a side import leaves it: header, body and total difficulty, no
	// receipts.
	stored := canonical[2]
	storedTd := chain.GetTd(stored.Hash(), stored.NumberU64())
	if storedTd == nil {
		t.Fatal("precondition: the stored block's total difficulty is not readable")
	}
	if err := chain.writeBlockWithoutState(stored, storedTd); err != nil {
		t.Fatalf("failed to store the block without state: %v", err)
	}
	// #2 of the competing branch is complete and its lookup is inert while A is
	// canonical: the transaction is not in the canonical #2.
	side := fork[1]
	genesisTd := chain.GetTd(chain.Genesis().Hash(), 0)
	if genesisTd == nil {
		t.Fatal("precondition: the genesis total difficulty is not readable")
	}
	td := new(big.Int).Add(genesisTd, fork[0].Difficulty())
	td.Add(td, side.Difficulty())
	if err := chain.writeBlockWithoutState(side, td); err != nil {
		t.Fatalf("failed to store the side block: %v", err)
	}
	rawdb.WriteReceipts(chain.db, side.Hash(), side.NumberU64(), forkReceipts[1])
	rawdb.WriteTxLookupEntry(chain.db, tx.Hash(), side.NumberU64())
	if got, _, _, _ := rawdb.ReadTransaction(chain.db, tx.Hash()); got != nil {
		t.Fatal("precondition: the inert side lookup already resolves")
	}

	// Completing #3 writes its receipts and points the lookup at the canonical
	// height.
	if n, err := chain.InsertReceiptChain([]*types.Block{stored}, []types.Receipts{canonicalReceipts[2]}); err != nil {
		t.Fatalf("index %d: failed to import the receipts: %v", n, err)
	}
	if !rawdb.HasReceipts(chain.db, stored.Hash(), stored.NumberU64()) {
		t.Fatal("the stored block did not receive its receipts")
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != stored.NumberU64() {
		t.Fatalf("lookup after completing the block: have %v want %d", number, stored.NumberU64())
	}
	// The header-only reorg promotes F, where the transaction is at #2. The
	// lookup at #3 no longer resolves: the receipt import wrote a height that
	// the next canonical mapping invalidated.
	forkHeaders := make([]*types.Header, len(fork))
	for i, block := range fork {
		forkHeaders[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(forkHeaders, 1); err != nil {
		t.Fatalf("header reorg at %d: failed to insert headers: %v", n, err)
	}
	if hash := rawdb.ReadCanonicalHash(chain.db, side.NumberU64()); hash != side.Hash() {
		t.Fatalf("precondition: #%d did not become canonical: have %s want %s", side.NumberU64(), hash, side.Hash())
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != stored.NumberU64() {
		t.Fatalf("precondition: the lookup did not follow the completed block: have %v want %d", number, stored.NumberU64())
	}
	if got, _, _, _ := rawdb.ReadTransaction(chain.db, tx.Hash()); got != nil {
		t.Fatal("precondition: the invalidated lookup still resolves")
	}
	// Re-delivering the completed block has to repair the lookup even though
	// the block itself is skipped.
	if n, err := chain.InsertReceiptChain([]*types.Block{side}, []types.Receipts{forkReceipts[1]}); err != nil {
		t.Fatalf("index %d: failed to reimport the completed block: %v", n, err)
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != side.NumberU64() {
		t.Fatalf("lookup of the completed block after the header reorg: have %v want %d", number, side.NumberU64())
	}
	if got, blockHash, number, _ := rawdb.ReadTransaction(chain.db, tx.Hash()); got == nil || blockHash != side.Hash() || number != side.NumberU64() {
		t.Fatalf("canonical transaction unreadable after the header reorg: tx %v block %s number %d", got != nil, blockHash, number)
	}
}

// TestInsertReceiptChainKeepsLookupOfCompletedSideBlock covers the ordering a
// completed side block leaves behind. Two side branches carry the same
// transaction, one at #2 and one at #3, and the lookup names #2 although
// neither branch is canonical. Re-delivering the completed #3 block must not
// repoint the lookup at #3: a later header-only reorg can promote the #2 block,
// which the #2 lookup then resolves while the #3 one would stay inert. The base
// revision skipped the completed block and left the lookup alone.
func TestInsertReceiptChainKeepsLookupOfCompletedSideBlock(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	tx, err := types.SignTx(types.NewTransaction(0, common.Address{0x00}, big.NewInt(1), 21000, big.NewInt(100_000_000_000), nil), signer, key)
	if err != nil {
		t.Fatalf("failed to sign the transaction: %v", err)
	}
	// C: the canonical chain, no transaction.
	genDb, canonical, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 6, nil)
	// B2: the branch the transaction sits at #2 in; it wins a later header reorg.
	b2, _ := GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), genDb, 7, func(i int, block *BlockGen) {
		if i == 1 {
			block.AddTx(tx)
		}
	})
	// B3: the branch the transaction sits at #3 in; its completed block is
	// delivered again while both branches are still side chains.
	b3, b3Receipts := GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), genDb, 4, func(i int, block *BlockGen) {
		if i == 2 {
			block.AddTx(tx)
		}
	})
	// The header-only reorg below promotes blocks whose bodies are not on disk,
	// so the dirty-state flush at shutdown has nothing to commit.
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), &CacheConfig{TrieDirtyDisabled: true}, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	if n, err := chain.InsertChain(canonical); err != nil {
		t.Fatalf("block %d: failed to insert the canonical chain: %v", n, err)
	}
	// B3's headers make the block insertable but stay below C's head.
	b3Headers := make([]*types.Header, len(b3))
	for i, block := range b3 {
		b3Headers[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(b3Headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert the side headers: %v", n, err)
	}
	// Complete B3's #3 block the way a fast-sync range leaves it: body and
	// receipts on disk, before any receipt import writes a lookup.
	b3Block := b3[2]
	if err := chain.writeBlockWithoutState(b3Block, chain.GetTd(b3Block.Hash(), b3Block.NumberU64())); err != nil {
		t.Fatalf("failed to store the side block: %v", err)
	}
	rawdb.WriteReceipts(chain.db, b3Block.Hash(), b3Block.NumberU64(), b3Receipts[2])
	// The lookup names B2's #2: inert while C is canonical, because C's #2 does
	// not carry the transaction.
	rawdb.WriteTxLookupEntry(chain.db, tx.Hash(), 2)
	if got, _, _, _ := rawdb.ReadTransaction(chain.db, tx.Hash()); got != nil {
		t.Fatal("precondition: the inert side lookup already resolves")
	}
	// Re-delivering the completed side block must leave the lookup alone.
	if n, err := chain.InsertReceiptChain([]*types.Block{b3Block}, []types.Receipts{b3Receipts[2]}); err != nil {
		t.Fatalf("index %d: failed to reimport the completed side block: %v", n, err)
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != 2 {
		t.Fatalf("lookup of the completed side block: have %v want 2", number)
	}
	// The header-only reorg promotes B2, where the transaction sits at #2, so
	// the preserved lookup resolves. Repointing it at B3's #3 would leave it
	// inert.
	b2Headers := make([]*types.Header, len(b2))
	for i, block := range b2 {
		b2Headers[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(b2Headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert the winning headers: %v", n, err)
	}
	// The header-only reorg does not write bodies; the promoted block's body is
	// needed for the lookup to resolve.
	if err := chain.writeBlockWithoutState(b2[1], chain.GetTd(b2[1].Hash(), b2[1].NumberU64())); err != nil {
		t.Fatalf("failed to store the winning side block: %v", err)
	}
	if hash := rawdb.ReadCanonicalHash(chain.db, 2); hash != b2[1].Hash() {
		t.Fatalf("precondition: #2 did not become canonical: have %s want %s", hash, b2[1].Hash())
	}
	if got, blockHash, number, _ := rawdb.ReadTransaction(chain.db, tx.Hash()); got == nil || blockHash != b2[1].Hash() || number != 2 {
		t.Fatalf("canonical transaction unreadable after the header reorg: tx %v block %s number %d", got != nil, blockHash, number)
	}
}

// TestInsertReceiptChainKeepsLookupOfStoredSideBlock covers the ordering
// TestInsertReceiptChainKeepsLookupOfCompletedSideBlock covers, one step
// earlier: the side block at #3 has its body on disk but no receipts, so the
// receipt import completes it. The base revision skipped a stored body, which
// left the inert #2 lookup in place; writing the #3 lookup here would make it
// unreadable if the #2 branch wins the later header-only reorg.
func TestInsertReceiptChainKeepsLookupOfStoredSideBlock(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	tx, err := types.SignTx(types.NewTransaction(0, common.Address{0x00}, big.NewInt(1), 21000, big.NewInt(100_000_000_000), nil), signer, key)
	if err != nil {
		t.Fatalf("failed to sign the transaction: %v", err)
	}
	// C: the canonical chain, no transaction.
	genDb, canonical, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 6, nil)
	// B2: the branch the transaction sits at #2 in; it wins a later header reorg.
	b2, _ := GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), genDb, 7, func(i int, block *BlockGen) {
		if i == 1 {
			block.AddTx(tx)
		}
	})
	// B3: the branch the transaction sits at #3 in; the import completes its
	// stored body while both branches are still side chains.
	b3, b3Receipts := GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), genDb, 4, func(i int, block *BlockGen) {
		if i == 2 {
			block.AddTx(tx)
		}
	})
	// The header-only reorg below promotes blocks whose bodies are not on disk,
	// so the dirty-state flush at shutdown has nothing to commit.
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), &CacheConfig{TrieDirtyDisabled: true}, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	if n, err := chain.InsertChain(canonical); err != nil {
		t.Fatalf("block %d: failed to insert the canonical chain: %v", n, err)
	}
	// B3's headers make the block insertable but stay below C's head.
	b3Headers := make([]*types.Header, len(b3))
	for i, block := range b3 {
		b3Headers[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(b3Headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert the side headers: %v", n, err)
	}
	// B3's #3 the way a side import leaves it: body on disk, no receipts.
	b3Block := b3[2]
	if err := chain.writeBlockWithoutState(b3Block, chain.GetTd(b3Block.Hash(), b3Block.NumberU64())); err != nil {
		t.Fatalf("failed to store the side block: %v", err)
	}
	// The lookup names B2's #2: inert while C is canonical, because C's #2 does
	// not carry the transaction.
	rawdb.WriteTxLookupEntry(chain.db, tx.Hash(), 2)
	if got, _, _, _ := rawdb.ReadTransaction(chain.db, tx.Hash()); got != nil {
		t.Fatal("precondition: the inert side lookup already resolves")
	}
	// Completing the stored #3 block must not repoint the lookup.
	if n, err := chain.InsertReceiptChain([]*types.Block{b3Block}, []types.Receipts{b3Receipts[2]}); err != nil {
		t.Fatalf("index %d: failed to import the receipts: %v", n, err)
	}
	if !rawdb.HasReceipts(chain.db, b3Block.Hash(), b3Block.NumberU64()) {
		t.Fatal("the stored side block did not receive its receipts")
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != 2 {
		t.Fatalf("lookup of the stored side block: have %v want 2", number)
	}
	// The header-only reorg promotes B2, where the transaction sits at #2, so
	// the preserved lookup resolves.
	b2Headers := make([]*types.Header, len(b2))
	for i, block := range b2 {
		b2Headers[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(b2Headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert the winning headers: %v", n, err)
	}
	// The header-only reorg does not write bodies; the promoted block's body is
	// needed for the lookup to resolve.
	if err := chain.writeBlockWithoutState(b2[1], chain.GetTd(b2[1].Hash(), b2[1].NumberU64())); err != nil {
		t.Fatalf("failed to store the winning side block: %v", err)
	}
	if hash := rawdb.ReadCanonicalHash(chain.db, 2); hash != b2[1].Hash() {
		t.Fatalf("precondition: #2 did not become canonical: have %s want %s", hash, b2[1].Hash())
	}
	if got, blockHash, number, _ := rawdb.ReadTransaction(chain.db, tx.Hash()); got == nil || blockHash != b2[1].Hash() || number != 2 {
		t.Fatalf("canonical transaction unreadable after the header reorg: tx %v block %s number %d", got != nil, blockHash, number)
	}
}

// TestInsertReceiptChainKeepsStagedCanonicalLookup covers a canonical block and a
// later side block of the same receipt batch carrying the same transaction. The
// canonical lookup is only staged in the batch, so the side branch cannot see it
// in bc.db and would overwrite it at batch.Write, leaving the transaction
// unreadable at the height the canonical chain serves it. Only an empty-route
// system transaction can repeat within one linked range: it does not take a
// nonce, so the same signed transaction is valid at two heights of one chain.
func TestInsertReceiptChainKeepsStagedCanonicalLookup(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	tx, err := types.SignTx(types.NewTransaction(0, common.TradingStateAddrBinary, big.NewInt(0), params.TxGas, big.NewInt(1), []byte{0x01}), signer, key)
	if err != nil {
		t.Fatalf("failed to sign the transaction: %v", err)
	}
	// B: the receipt batch's chain. The empty-route transaction repeats at #1 and
	// #3 without a nonce change.
	genDb, batch, receipts := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 3, func(i int, block *BlockGen) {
		if i == 0 || i == 2 {
			block.AddTx(tx)
		}
	})
	// A sibling at #3 with a shorter block time, so its total difficulty beats B's
	// #3 and the batch is canonical at #1 and #2 only.
	sibling, _ := GenerateChain(gspec.Config, batch[1], ethash.NewFaker(), genDb, 1, func(i int, block *BlockGen) {
		block.OffsetTime(-9)
	})
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	headers := []*types.Header{batch[0].Header(), batch[1].Header()}
	if n, err := chain.InsertHeaderChain(headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert the canonical headers: %v", n, err)
	}
	if n, err := chain.InsertHeaderChain([]*types.Header{sibling[0].Header()}, 1); err != nil {
		t.Fatalf("header %d: failed to insert the sibling header: %v", n, err)
	}
	if hash := rawdb.ReadCanonicalHash(chain.db, sibling[0].NumberU64()); hash != sibling[0].Hash() {
		t.Fatalf("precondition: #%d is not the sibling: have %s want %s", sibling[0].NumberU64(), hash, sibling[0].Hash())
	}
	// B's #3 header stays known but side, so the receipt batch ends on a side block.
	if n, err := chain.InsertHeaderChain([]*types.Header{batch[2].Header()}, 1); err != nil {
		t.Fatalf("header %d: failed to insert the side header: %v", n, err)
	}
	if hash := rawdb.ReadCanonicalHash(chain.db, batch[2].NumberU64()); hash != sibling[0].Hash() {
		t.Fatalf("precondition: #%d left the sibling: have %s want %s", batch[2].NumberU64(), hash, sibling[0].Hash())
	}

	if n, err := chain.InsertReceiptChain(batch, receipts); err != nil {
		t.Fatalf("index %d: failed to import the receipts: %v", n, err)
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != 1 {
		t.Fatalf("lookup after the batch: have %v want 1", number)
	}
	if got, blockHash, number, _ := rawdb.ReadTransaction(chain.db, tx.Hash()); got == nil || blockHash != batch[0].Hash() || number != 1 {
		t.Fatalf("canonical transaction unreadable: tx %v block %s number %d", got != nil, blockHash, number)
	}
}

// TestInsertReceiptChainKeepsLaterCanonicalLookup pins that re-delivering a
// complete block only repairs a lookup the canonical chain no longer serves. An
// empty-route system transaction can repeat at two canonical heights; the
// receipt import that completed the later block pointed the lookup at it, and
// completing the earlier one again must not move that answer back.
func TestInsertReceiptChainKeepsLaterCanonicalLookup(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	tx, err := types.SignTx(types.NewTransaction(0, common.TradingStateAddrBinary, big.NewInt(0), params.TxGas, big.NewInt(1), []byte{0x01}), signer, key)
	if err != nil {
		t.Fatalf("failed to sign the transaction: %v", err)
	}
	// The empty-route transaction repeats at #1 and #3 without a nonce change.
	_, blocks, receipts := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 3, func(i int, block *BlockGen) {
		if i == 0 || i == 2 {
			block.AddTx(tx)
		}
	})
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert headers: %v", n, err)
	}
	if n, err := chain.InsertReceiptChain(blocks, receipts); err != nil {
		t.Fatalf("index %d: failed to import the receipts: %v", n, err)
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != 3 {
		t.Fatalf("precondition: lookup after the batch: have %v want 3", number)
	}
	// Re-delivering the complete #1 must leave the lookup at the canonical height
	// that still serves the transaction.
	if n, err := chain.InsertReceiptChain(blocks[:1], receipts[:1]); err != nil {
		t.Fatalf("index %d: failed to reimport the completed block: %v", n, err)
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != 3 {
		t.Fatalf("lookup after re-delivering #1: have %v want 3", number)
	}
	if got, blockHash, number, _ := rawdb.ReadTransaction(chain.db, tx.Hash()); got == nil || blockHash != blocks[2].Hash() || number != 3 {
		t.Fatalf("canonical transaction unreadable at #3: tx %v block %s number %d", got != nil, blockHash, number)
	}
}

// TestInsertReceiptChainResolvesOwnHeightWithoutBody pins that a complete block
// whose lookup already names its own height is not routed through the canonical
// body reader: the staged block itself proves the transaction is there, and a
// redelivery must not read the body back under txLookupLock.
func TestInsertReceiptChainResolvesOwnHeightWithoutBody(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	tx, err := types.SignTx(types.NewTransaction(0, common.Address{0x00}, big.NewInt(1), 21000, big.NewInt(100_000_000_000), nil), signer, key)
	if err != nil {
		t.Fatalf("failed to sign the transaction: %v", err)
	}
	_, blocks, receipts := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, func(i int, block *BlockGen) {
		block.AddTx(tx)
	})
	db := &bodyReadingDB{Database: rawdb.NewMemoryDatabase()}
	chain, err := NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	if n, err := chain.InsertHeaderChain([]*types.Header{blocks[0].Header()}, 1); err != nil {
		t.Fatalf("header %d: failed to insert header: %v", n, err)
	}
	rawdb.WriteBody(chain.db, blocks[0].Hash(), blocks[0].NumberU64(), blocks[0].Body())
	rawdb.WriteReceipts(chain.db, blocks[0].Hash(), blocks[0].NumberU64(), receipts[0])
	rawdb.WriteTxLookupEntry(chain.db, tx.Hash(), blocks[0].NumberU64())

	db.reads.Store(0)
	if n, err := chain.InsertReceiptChain(blocks, receipts); err != nil {
		t.Fatalf("index %d: failed to reimport the completed block: %v", n, err)
	}
	if got := db.reads.Load(); got != 0 {
		t.Fatalf("block body reads during the redelivery = %d, want 0", got)
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != blocks[0].NumberU64() {
		t.Fatalf("lookup after the redelivery: have %v want %d", number, blocks[0].NumberU64())
	}
}

// TestInsertReceiptChainRepairsLookupWithoutReceipts pins that another canonical
// occurrence is preserved only when it can serve a receipt. The lookup names
// #1, where the repeated empty-route transaction has a body but no receipts;
// completing #3 must repoint it there so eth_getTransactionReceipt stops
// returning nil.
func TestInsertReceiptChainRepairsLookupWithoutReceipts(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	tx, err := types.SignTx(types.NewTransaction(0, common.TradingStateAddrBinary, big.NewInt(0), params.TxGas, big.NewInt(1), []byte{0x01}), signer, key)
	if err != nil {
		t.Fatalf("failed to sign the transaction: %v", err)
	}
	// The empty-route transaction repeats at #1 and #3 without a nonce change.
	_, blocks, receipts := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 3, func(i int, block *BlockGen) {
		if i == 0 || i == 2 {
			block.AddTx(tx)
		}
	})
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert headers: %v", n, err)
	}
	// #1 has a body but no receipts, and the lookup names it.
	rawdb.WriteBody(chain.db, blocks[0].Hash(), blocks[0].NumberU64(), blocks[0].Body())
	rawdb.WriteTxLookupEntry(chain.db, tx.Hash(), blocks[0].NumberU64())
	if got, _, _, _ := rawdb.ReadTransaction(chain.db, tx.Hash()); got == nil {
		t.Fatal("precondition: the #1 lookup does not resolve by body")
	}
	if receipt, _, _, _ := rawdb.ReadReceipt(chain.db, tx.Hash(), chain.Config()); receipt != nil {
		t.Fatal("precondition: #1 already serves a receipt")
	}
	// #3 has a body but its receipts are the ones this batch writes.
	rawdb.WriteBody(chain.db, blocks[2].Hash(), blocks[2].NumberU64(), blocks[2].Body())
	if n, err := chain.InsertReceiptChain(blocks[2:], receipts[2:]); err != nil {
		t.Fatalf("index %d: failed to import the receipts of #3: %v", n, err)
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != blocks[2].NumberU64() {
		t.Fatalf("lookup after completing #3: have %v want %d", number, blocks[2].NumberU64())
	}
	if receipt, blockHash, number, _ := rawdb.ReadReceipt(chain.db, tx.Hash(), chain.Config()); receipt == nil || blockHash != blocks[2].Hash() || number != blocks[2].NumberU64() {
		t.Fatalf("canonical receipt unreadable at #3: receipt %v block %s number %d", receipt != nil, blockHash, number)
	}
}

// TestInsertReceiptChainSideReceiptsDoNotServeCanonicalLookup pins that receipts
// written for a side block do not make the canonical block at the same height
// receipt-capable. The lookup names canonical #4, whose body has the repeated
// empty-route transaction but whose receipts are missing; the same batch writes
// the receipts of a side block at #4. Completing #3 must still repoint the
// lookup at #3, where the batch writes the receipts.
func TestInsertReceiptChainSideReceiptsDoNotServeCanonicalLookup(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	tx, err := types.SignTx(types.NewTransaction(0, common.TradingStateAddrBinary, big.NewInt(0), params.TxGas, big.NewInt(1), []byte{0x01}), signer, key)
	if err != nil {
		t.Fatalf("failed to sign the transaction: %v", err)
	}
	// Canonical #3 and #4 carry the repeated empty-route transaction.
	genDb, canonical, canonicalReceipts := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 4, func(i int, block *BlockGen) {
		if i >= 2 {
			block.AddTx(tx)
		}
	})
	// A side block at #4 carries the same transaction, with a different hash.
	side, sideReceipts := GenerateChain(gspec.Config, canonical[2], ethash.NewFaker(), genDb, 1, func(i int, block *BlockGen) {
		block.OffsetTime(-1)
		block.AddTx(tx)
	})
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	headers := make([]*types.Header, len(canonical))
	for i, block := range canonical {
		headers[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert headers: %v", n, err)
	}
	// #3 and #4 have bodies but no receipts.
	rawdb.WriteBody(chain.db, canonical[2].Hash(), canonical[2].NumberU64(), canonical[2].Body())
	rawdb.WriteBody(chain.db, canonical[3].Hash(), canonical[3].NumberU64(), canonical[3].Body())
	rawdb.WriteTxLookupEntry(chain.db, tx.Hash(), canonical[3].NumberU64())
	// The side #4 has a stored body too, so its receipts are the ones this batch
	// writes; its hash differs from the canonical block at the same height.
	parentTd := chain.GetTd(canonical[2].Hash(), canonical[2].NumberU64())
	if parentTd == nil {
		t.Fatal("precondition: the parent's total difficulty is not readable")
	}
	td := new(big.Int).Add(parentTd, side[0].Difficulty())
	if err := chain.writeBlockWithoutState(side[0], td); err != nil {
		t.Fatalf("failed to store the side block: %v", err)
	}
	if got, blockHash, number, _ := rawdb.ReadTransaction(chain.db, tx.Hash()); got == nil || blockHash != canonical[3].Hash() || number != canonical[3].NumberU64() {
		t.Fatalf("precondition: the #4 lookup does not resolve by body: tx %v block %s number %d", got != nil, blockHash, number)
	}
	if rawdb.HasReceipts(chain.db, canonical[3].Hash(), canonical[3].NumberU64()) {
		t.Fatal("precondition: canonical #4 already has receipts")
	}
	// Complete #3 and the side #4 in one batch. The side receipts must not make
	// canonical #4 receipt-capable, so the lookup has to move to #3.
	if n, err := chain.InsertReceiptChain(
		[]*types.Block{canonical[2], side[0]},
		[]types.Receipts{canonicalReceipts[2], sideReceipts[0]},
	); err != nil {
		t.Fatalf("index %d: failed to import the receipts: %v", n, err)
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != canonical[2].NumberU64() {
		t.Fatalf("lookup after the batch: have %v want %d", number, canonical[2].NumberU64())
	}
	if receipt, blockHash, number, _ := rawdb.ReadReceipt(chain.db, tx.Hash(), chain.Config()); receipt == nil || blockHash != canonical[2].Hash() || number != canonical[2].NumberU64() {
		t.Fatalf("canonical receipt unreadable at #3: receipt %v block %s number %d", receipt != nil, blockHash, number)
	}
}

// TestInsertReceiptChainKeepsStagedLookupOfStoredBlock pins that a stored
// canonical block defers to a lookup this batch already staged for an earlier
// canonical block. Both heights carry the same empty-route system transaction,
// so resolving the stored block against bc.db would overwrite the staged entry
// and leave the transaction unreadable at the height the batch serves.
func TestInsertReceiptChainKeepsStagedLookupOfStoredBlock(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	tx, err := types.SignTx(types.NewTransaction(0, common.TradingStateAddrBinary, big.NewInt(0), params.TxGas, big.NewInt(1), []byte{0x01}), signer, key)
	if err != nil {
		t.Fatalf("failed to sign the transaction: %v", err)
	}
	// The empty-route transaction repeats at #1 and #3 without a nonce change.
	_, blocks, receipts := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 3, func(i int, block *BlockGen) {
		if i == 0 || i == 2 {
			block.AddTx(tx)
		}
	})
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert headers: %v", n, err)
	}
	// #3 is complete before the batch: body and receipts are on disk, as a body
	// written without state leaves a block whose receipts arrive separately.
	rawdb.WriteBody(chain.db, blocks[2].Hash(), blocks[2].NumberU64(), blocks[2].Body())
	rawdb.WriteReceipts(chain.db, blocks[2].Hash(), blocks[2].NumberU64(), receipts[2])
	// The batch completes #1 and #2 and skips #3. #1 stages the canonical lookup,
	// and #3 must keep it instead of resolving against the empty database.
	if n, err := chain.InsertReceiptChain(blocks, receipts); err != nil {
		t.Fatalf("index %d: failed to import the receipts: %v", n, err)
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != 1 {
		t.Fatalf("lookup after the batch: have %v want 1", number)
	}
	if got, blockHash, number, _ := rawdb.ReadTransaction(chain.db, tx.Hash()); got == nil || blockHash != blocks[0].Hash() || number != 1 {
		t.Fatalf("canonical transaction unreadable at #1: tx %v block %s number %d", got != nil, blockHash, number)
	}
}

// TestInsertReceiptChainSkipsWriteWhenNothingChanges pins that a redelivery
// whose lookups all resolve does not touch the database. The batch is empty, so
// calling Write anyway would turn a read-only redelivery into a local failure on
// a backend that refuses writes, which the base revision's skip did not do.
func TestInsertReceiptChainSkipsWriteWhenNothingChanges(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	tx, err := types.SignTx(types.NewTransaction(0, common.Address{0x00}, big.NewInt(1), 21000, big.NewInt(100_000_000_000), nil), signer, key)
	if err != nil {
		t.Fatalf("failed to sign the transaction: %v", err)
	}
	_, blocks, receipts := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, func(i int, block *BlockGen) {
		block.AddTx(tx)
	})
	db := &refusingBatchDB{Database: rawdb.NewMemoryDatabase()}
	chain, err := NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	headers := []*types.Header{blocks[0].Header()}
	if n, err := chain.InsertHeaderChain(headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert headers: %v", n, err)
	}
	if n, err := chain.InsertReceiptChain(blocks, receipts); err != nil {
		t.Fatalf("index %d: failed to import the receipts: %v", n, err)
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != 1 {
		t.Fatalf("precondition: lookup after the import: have %v want 1", number)
	}
	db.refuse.Store(true)
	defer db.refuse.Store(false)
	if n, err := chain.InsertReceiptChain(blocks, receipts); err != nil {
		t.Fatalf("index %d: a redelivery with nothing to write failed: %v", n, err)
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != 1 {
		t.Fatalf("lookup after the redelivery: have %v want 1", number)
	}
}

// blockingBatchDB hands out batches whose blockAt-th write after arming is
// held open, so a test can observe the writer standing inside the locked
// section instead of inferring it from elapsed time. blockAt is 1-based.
type blockingBatchDB struct {
	ethdb.Database
	armed        atomic.Bool
	writes       atomic.Int32
	blockAt      int32
	once         sync.Once
	writeStarted chan struct{}
	writeRelease chan struct{}
}

func (db *blockingBatchDB) NewBatch() ethdb.Batch {
	return &blockingBatch{Batch: db.Database.NewBatch(), db: db}
}

type blockingBatch struct {
	ethdb.Batch
	db *blockingBatchDB
}

func (b *blockingBatch) Write() error {
	if b.db.armed.Load() && b.db.writes.Add(1) == b.db.blockAt {
		b.db.once.Do(func() {
			close(b.db.writeStarted)
			<-b.db.writeRelease
		})
	}
	return b.Batch.Write()
}

// TestInsertHeaderChainWaitsForLookupLock pins the synchronization the receipt
// commit relies on: header writes hold txLookupLock, so a header-only reorg
// cannot land between commitReceiptBatch's canonicality decision and its write.
// The lock is checked at the marker write, where the writer really is, not after
// an arbitrary delay, and not at the header write, which it could hold while
// releasing the lock before the markers it is supposed to cover.
func TestInsertHeaderChainWaitsForLookupLock(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
	)
	db := &blockingBatchDB{
		Database: rawdb.NewMemoryDatabase(),
		// WriteHeader commits the header and its total difficulty first, then the
		// canonical markers in a second batch: block the marker write.
		blockAt:      2,
		writeStarted: make(chan struct{}),
		writeRelease: make(chan struct{}),
	}
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 3, nil)
	chain, err := NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	// The release has to run before Stop: a timed-out test must not leave the writer
	// waiting for it while holding chainmu, or the deferred Stop waits forever.
	defer chain.Stop()
	release := sync.OnceFunc(func() { close(db.writeRelease) })
	defer release()
	if n, err := chain.InsertChain(blocks[:1]); err != nil {
		t.Fatalf("block %d: failed to insert into chain: %v", n, err)
	}

	// Arm only after the setup insert: the writes from here on belong to the
	// header import, and its second one is the first header's marker batch.
	db.armed.Store(true)
	headers := []*types.Header{blocks[1].Header(), blocks[2].Header()}
	done := make(chan error, 1)
	go func() {
		_, err := chain.InsertHeaderChain(headers, 1)
		done <- err
	}()

	select {
	case <-db.writeStarted:
	case err := <-done:
		t.Fatalf("header import finished before writing to the database: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("header import did not reach the database")
	}
	// The writer is blocked inside the marker batch. If it does not hold the
	// lookup lock, the canonical markers it is about to write can race the
	// lookup commit the lock is supposed to exclude.
	if chain.txLookupLock.TryLock() {
		chain.txLookupLock.Unlock()
		release()
		<-done
		t.Fatal("header import wrote its markers without holding txLookupLock")
	}
	release()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("header import failed after the write was released: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("header import did not finish after the write was released")
	}
	// A lock check alone would also pass if the canonical markers were never
	// written, so pin them too.
	last := blocks[len(blocks)-1]
	if hash := rawdb.ReadCanonicalHash(chain.db, last.NumberU64()); hash != last.Hash() {
		t.Fatalf("canonical hash at #%d not written: have %s want %s", last.NumberU64(), hash, last.Hash())
	}
	if hash := rawdb.ReadHeadHeaderHash(chain.db); hash != last.Hash() {
		t.Fatalf("head header hash not written: have %s want %s", hash, last.Hash())
	}
}

// TestInsertReceiptChainFlushesStagedLookups pins that a redelivery of complete
// blocks commits its lookups in bounded chunks. Those blocks write no batch data,
// so without the lookup-count limit one commit would resolve every lookup under
// txLookupLock.
func TestInsertReceiptChainFlushesStagedLookups(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	_, blocks, receipts := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 5, func(i int, block *BlockGen) {
		// The first block carries two transactions and the rest one each: a
		// transaction-count limit flushes after blocks 1, 3 and 5, while a
		// block-count regression would flush after 2, 4 and 5.
		count := 1
		if i == 0 {
			count = 2
		}
		for j := 0; j < count; j++ {
			tx, err := types.SignTx(types.NewTransaction(block.TxNonce(address), common.Address{0x00}, big.NewInt(1), 21000, big.NewInt(100_000_000_000), nil), signer, key)
			if err != nil {
				t.Fatalf("block %d: failed to sign transaction %d: %v", i, j, err)
			}
			block.AddTx(tx)
		}
	})
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert headers: %v", n, err)
	}
	for i, block := range blocks {
		rawdb.WriteBody(chain.db, block.Hash(), block.NumberU64(), block.Body())
		rawdb.WriteReceipts(chain.db, block.Hash(), block.NumberU64(), receipts[i])
		if !chain.HasFastBlock(block.Hash(), block.NumberU64()) {
			t.Fatalf("block %d: precondition: the block is not complete", i)
		}
	}
	// Two lookups per commit: the 2,1,1,1,1 transaction counts flush after blocks
	// 1, 3 and 5. Recording how many blocks are visible at each flush tells a
	// transaction-count limit from a block-count one, which would flush after 2,
	// 4 and 5.
	oldLimit := receiptLookupBatchSize
	receiptLookupBatchSize = 2
	defer func() { receiptLookupBatchSize = oldLimit }()
	var (
		commits atomic.Int32
		visible []int
	)
	hook := func() {
		commits.Add(1)
		seen := 0
		for _, block := range blocks {
			all := true
			for _, tx := range block.Transactions() {
				if rawdb.ReadTxLookupEntry(chain.db, tx.Hash()) == nil {
					all = false
					break
				}
			}
			if all {
				seen++
			}
		}
		visible = append(visible, seen)
	}
	testHookBeforeReceiptBatch.Store(&hook)
	defer testHookBeforeReceiptBatch.Store(nil)

	if n, err := chain.InsertReceiptChain(blocks, receipts); err != nil {
		t.Fatalf("index %d: failed to import the receipts: %v", n, err)
	}
	if got := commits.Load(); got != 3 {
		t.Fatalf("receipt commits = %d, want 3 (two lookups per commit)", got)
	}
	if want := []int{0, 1, 3}; !slices.Equal(visible, want) {
		t.Fatalf("lookup visibility at the flushes = %v, want %v", visible, want)
	}
	for _, block := range blocks {
		for _, tx := range block.Transactions() {
			if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != block.NumberU64() {
				t.Fatalf("block %d: lookup of %s is %v", block.NumberU64(), tx.Hash(), number)
			}
		}
	}
}

// TestInsertReceiptChainBoundsLookupsAcrossBlocks pins that the staged lookups
// are committed before a later block can push the batch past the limit. Two
// complete blocks with one and two transactions, under a limit of two, must not
// commit three lookups in one lock hold.
func TestInsertReceiptChainBoundsLookupsAcrossBlocks(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	counts := []int{1, 2, 1}
	_, blocks, receipts := GenerateChainWithGenesis(gspec, ethash.NewFaker(), len(counts), func(i int, block *BlockGen) {
		for j := 0; j < counts[i]; j++ {
			tx, err := types.SignTx(types.NewTransaction(block.TxNonce(address), common.Address{0x00}, big.NewInt(1), 21000, big.NewInt(100_000_000_000), nil), signer, key)
			if err != nil {
				t.Fatalf("block %d: failed to sign transaction %d: %v", i, j, err)
			}
			block.AddTx(tx)
		}
	})
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(headers, 1); err != nil {
		t.Fatalf("header %d: failed to insert headers: %v", n, err)
	}
	for i, block := range blocks {
		rawdb.WriteBody(chain.db, block.Hash(), block.NumberU64(), block.Body())
		rawdb.WriteReceipts(chain.db, block.Hash(), block.NumberU64(), receipts[i])
	}
	oldLimit := receiptLookupBatchSize
	receiptLookupBatchSize = 2
	defer func() { receiptLookupBatchSize = oldLimit }()
	var commits atomic.Int32
	hook := func() { commits.Add(1) }
	testHookBeforeReceiptBatch.Store(&hook)
	defer testHookBeforeReceiptBatch.Store(nil)

	if n, err := chain.InsertReceiptChain(blocks, receipts); err != nil {
		t.Fatalf("index %d: failed to import the receipts: %v", n, err)
	}
	// The three transactions are committed as 1+2+1, not 1+3.
	if got := commits.Load(); got != 3 {
		t.Fatalf("receipt commits = %d, want 3 (the 1-tx block is flushed before the 2-tx block)", got)
	}
	for _, block := range blocks {
		for _, tx := range block.Transactions() {
			if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != block.NumberU64() {
				t.Fatalf("block %d: lookup of %s is %v", block.NumberU64(), tx.Hash(), number)
			}
		}
	}
}

// TestInsertReceiptChainCreatesLookupForStoredSideBlock pins that completing a
// stored side block with no lookup at all writes an inert one at its height. A
// later header-only reorg can promote the block without touching the lookups,
// and without this entry its transactions stay unreadable.
func TestInsertReceiptChainCreatesLookupForStoredSideBlock(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	tx, err := types.SignTx(types.NewTransaction(0, common.Address{0x00}, big.NewInt(1), 21000, big.NewInt(100_000_000_000), nil), signer, key)
	if err != nil {
		t.Fatalf("failed to sign the transaction: %v", err)
	}
	// C: the canonical chain, no transaction.
	genDb, canonical, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 6, nil)
	// B: the side branch, with the transaction at #3.
	b, bReceipts := GenerateChain(gspec.Config, gspec.ToBlock(), ethash.NewFaker(), genDb, 4, func(i int, block *BlockGen) {
		if i == 2 {
			block.AddTx(tx)
		}
	})
	// B4: extends B above C's head, so a header-only import promotes B.
	b4, _ := GenerateChain(gspec.Config, b[3], ethash.NewFaker(), genDb, 4, nil)

	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), &CacheConfig{TrieDirtyDisabled: true}, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	if n, err := chain.InsertChain(canonical); err != nil {
		t.Fatalf("block %d: failed to insert the canonical chain: %v", n, err)
	}
	bHeaders := make([]*types.Header, len(b))
	for i, block := range b {
		bHeaders[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(bHeaders, 1); err != nil {
		t.Fatalf("header %d: failed to insert the side headers: %v", n, err)
	}
	bBlock := b[2]
	if err := chain.writeBlockWithoutState(bBlock, chain.GetTd(bBlock.Hash(), bBlock.NumberU64())); err != nil {
		t.Fatalf("failed to store the side block: %v", err)
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number != nil {
		t.Fatalf("precondition: lookup already present at %d", *number)
	}
	if n, err := chain.InsertReceiptChain([]*types.Block{bBlock}, []types.Receipts{bReceipts[2]}); err != nil {
		t.Fatalf("index %d: failed to import the receipts: %v", n, err)
	}
	if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != bBlock.NumberU64() {
		t.Fatalf("lookup of the completed side block: have %v want %d", number, bBlock.NumberU64())
	}
	// The lookup is inert while C is canonical: C's #3 does not carry the tx.
	if got, _, _, _ := rawdb.ReadTransaction(chain.db, tx.Hash()); got != nil {
		t.Fatal("the inert side lookup already resolves")
	}
	b4Headers := make([]*types.Header, len(b4))
	for i, block := range b4 {
		b4Headers[i] = block.Header()
	}
	if n, err := chain.InsertHeaderChain(b4Headers, 1); err != nil {
		t.Fatalf("header %d: failed to promote the side branch: %v", n, err)
	}
	if hash := rawdb.ReadCanonicalHash(chain.db, bBlock.NumberU64()); hash != bBlock.Hash() {
		t.Fatalf("precondition: #%d is not the completed side block: have %s want %s", bBlock.NumberU64(), hash, bBlock.Hash())
	}
	if got, blockHash, number, _ := rawdb.ReadTransaction(chain.db, tx.Hash()); got == nil || blockHash != bBlock.Hash() || number != bBlock.NumberU64() {
		t.Fatalf("canonical transaction unreadable after the header reorg: tx %v block %s number %d", got != nil, blockHash, number)
	}
}

// TestSetHeadWaitsForLookupLock pins that a rewind deletes its canonical markers
// under txLookupLock, the same lock a receipt batch holds across its canonicality
// decision and lookup write.
func TestSetHeadWaitsForLookupLock(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
	)
	db := &blockingBatchDB{
		Database:     rawdb.NewMemoryDatabase(),
		blockAt:      1,
		writeStarted: make(chan struct{}),
		writeRelease: make(chan struct{}),
	}
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 3, nil)
	chain, err := NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	release := sync.OnceFunc(func() { close(db.writeRelease) })
	defer release()
	if n, err := chain.InsertChain(blocks); err != nil {
		t.Fatalf("block %d: failed to insert into chain: %v", n, err)
	}
	db.armed.Store(true)
	done := make(chan error, 1)
	go func() { done <- chain.SetHead(1) }()
	select {
	case <-db.writeStarted:
	case err := <-done:
		t.Fatalf("SetHead finished before writing to the database: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("SetHead did not reach the database")
	}
	if chain.txLookupLock.TryLock() {
		chain.txLookupLock.Unlock()
		release()
		<-done
		t.Fatal("SetHead rewound without holding txLookupLock")
	}
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("SetHead failed after the write was released: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("SetHead did not finish after the write was released")
	}
	if got := chain.CurrentBlock().Number.Uint64(); got != 1 {
		t.Fatalf("chain head after SetHead(1) = %d, want 1", got)
	}
}

// TestInsertReceiptChainChunksCompletedBlockLookups pins that a completed block
// with more transactions than the lookup limit is committed in chunks: the block
// writes no body or receipts, so the block-sized exception does not apply to its
// lookup-only repair.
func TestInsertReceiptChainChunksCompletedBlockLookups(t *testing.T) {
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		address = crypto.PubkeyToAddress(key.PublicKey)
		gspec   = &Genesis{
			Alloc:   types.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		signer = types.LatestSigner(gspec.Config)
	)
	_, blocks, receipts := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, func(i int, block *BlockGen) {
		for j := 0; j < 3; j++ {
			tx, err := types.SignTx(types.NewTransaction(block.TxNonce(address), common.Address{0x00}, big.NewInt(1), 21000, big.NewInt(100_000_000_000), nil), signer, key)
			if err != nil {
				t.Fatalf("failed to sign transaction %d: %v", j, err)
			}
			block.AddTx(tx)
		}
	})
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()
	if n, err := chain.InsertHeaderChain([]*types.Header{blocks[0].Header()}, 1); err != nil {
		t.Fatalf("header %d: failed to insert header: %v", n, err)
	}
	rawdb.WriteBody(chain.db, blocks[0].Hash(), blocks[0].NumberU64(), blocks[0].Body())
	rawdb.WriteReceipts(chain.db, blocks[0].Hash(), blocks[0].NumberU64(), receipts[0])
	oldLimit := receiptLookupBatchSize
	receiptLookupBatchSize = 2
	defer func() { receiptLookupBatchSize = oldLimit }()
	var commits atomic.Int32
	hook := func() { commits.Add(1) }
	testHookBeforeReceiptBatch.Store(&hook)
	defer testHookBeforeReceiptBatch.Store(nil)

	if n, err := chain.InsertReceiptChain(blocks, receipts); err != nil {
		t.Fatalf("index %d: failed to import the receipts: %v", n, err)
	}
	if got := commits.Load(); got != 2 {
		t.Fatalf("receipt commits = %d, want 2 (two lookups, then one)", got)
	}
	for _, tx := range blocks[0].Transactions() {
		if number := rawdb.ReadTxLookupEntry(chain.db, tx.Hash()); number == nil || *number != blocks[0].NumberU64() {
			t.Fatalf("lookup of %s is %v", tx.Hash(), number)
		}
	}
}
