// Copyright 2025 The go-ethereum Authors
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

package locals

import (
	"errors"
	"fmt"
	"maps"
	"math/big"
	"math/rand"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/consensus/misc/eip1559"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/txpool"
	"github.com/XinFinOrg/XDPoSChain/core/txpool/legacypool"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

var (
	key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	address = crypto.PubkeyToAddress(key.PublicKey)
	funds   = big.NewInt(1000000000000000000)
	gspec   = &core.Genesis{
		Config: params.TestChainConfig,
		Alloc: types.GenesisAlloc{
			address: {Balance: funds},
		},
		BaseFee: big.NewInt(params.InitialBaseFee),
	}
)

type testEnv struct {
	chain   *core.BlockChain
	pool    *txpool.TxPool
	tracker *TxTracker
	genDb   ethdb.Database
	signer  types.Signer
}

func newTestEnv(t *testing.T, n int, gasTip uint64, journal string) *testEnv {
	return newTestEnvWithConfig(t, n, gasTip, journal, params.TestChainConfig)
}

// newTestEnvWithConfig builds an environment around cfg. It builds its own
// genesis and signer instead of touching the package level ones, which the
// tests in this file share.
func newTestEnvWithConfig(t *testing.T, n int, gasTip uint64, journal string, cfg *params.ChainConfig) *testEnv {
	gspec := &core.Genesis{
		Config:  cfg,
		Alloc:   types.GenesisAlloc{address: {Balance: new(big.Int).Set(funds)}},
		BaseFee: big.NewInt(params.InitialBaseFee),
	}
	signer := types.LatestSigner(cfg)
	genDb, blocks, _ := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), n, func(i int, gen *core.BlockGen) {
		gasPrice := big.NewInt(params.InitialBaseFee)
		if baseFee := gen.BaseFee(); baseFee != nil {
			gasPrice = new(big.Int).Set(baseFee)
		}
		tx, err := types.SignTx(types.NewTransaction(gen.TxNonce(address), common.Address{0x00}, big.NewInt(1000), params.TxGas, gasPrice, nil), signer, key)
		if err != nil {
			panic(err)
		}
		gen.AddTx(tx)
	})

	db := rawdb.NewMemoryDatabase()
	chain, err := core.NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("Failed to create blockchain: %v", err)
	}

	legacyPool := legacypool.New(legacypool.DefaultConfig, chain)
	pool, err := txpool.New(gasTip, chain, []txpool.SubPool{legacyPool})
	if err != nil {
		t.Fatalf("Failed to create tx pool: %v", err)
	}
	if n, err := chain.InsertChain(blocks); err != nil {
		t.Fatalf("Failed to process block %d: %v", n, err)
	}
	if err := pool.Sync(); err != nil {
		t.Fatalf("Failed to sync the txpool, %v", err)
	}
	return &testEnv{
		chain:   chain,
		pool:    pool,
		tracker: New(journal, time.Minute, gspec.Config, pool),
		genDb:   genDb,
		signer:  signer,
	}
}

// nonce returns the next nonce the test account can spend at the current head.
func (env *testEnv) nonce() uint64 {
	head := env.chain.CurrentHeader()
	state, _ := env.chain.StateAt(head.Root)
	return state.GetNonce(address)
}

// gasPrice returns a gas price the gas schedule of the current head admits.
func (env *testEnv) gasPrice() *big.Int {
	if baseFee := env.chain.CurrentHeader().BaseFee; baseFee != nil {
		return new(big.Int).Set(baseFee)
	}
	return big.NewInt(params.InitialBaseFee)
}

func (env *testEnv) close() {
	if err := env.pool.Close(); err != nil {
		panic(fmt.Sprintf("failed to close tx pool: %v", err))
	}
	env.chain.Stop()
}

func (env *testEnv) makeTxs(n int) []*types.Transaction {
	head := env.chain.CurrentHeader()
	state, _ := env.chain.StateAt(head.Root)
	nonce := state.GetNonce(address)
	gasPrice := big.NewInt(params.InitialBaseFee)
	if head.BaseFee != nil {
		gasPrice = new(big.Int).Set(head.BaseFee)
	}

	var txs []*types.Transaction
	for i := 0; i < n; i++ {
		tx, _ := types.SignTx(types.NewTransaction(nonce+uint64(i), common.Address{0x00}, big.NewInt(1000), params.TxGas, gasPrice, nil), env.signer, key)
		txs = append(txs, tx)
	}
	return txs
}

func TestResubmit(t *testing.T) {
	env := newTestEnv(t, 10, 0, "")
	defer env.close()

	txs := env.makeTxs(10)
	txsA := txs[:len(txs)/2]
	txsB := txs[len(txs)/2:]
	env.pool.Add(txsA, true)

	pending, queued := env.pool.ContentFrom(address)
	if len(pending) != len(txsA) || len(queued) != 0 {
		t.Fatalf("Unexpected txpool content: %d, %d", len(pending), len(queued))
	}
	env.tracker.TrackAll(txs)

	resubmit := env.tracker.recheck(false)
	if len(resubmit) != len(txsB) {
		t.Fatalf("Unexpected transactions to resubmit, got: %d, want: %d", len(resubmit), len(txsB))
	}
	env.tracker.mu.Lock()
	allCopy := maps.Clone(env.tracker.all)
	env.tracker.mu.Unlock()

	if len(allCopy) != len(txs) {
		t.Fatalf("Unexpected transactions being tracked, got: %d, want: %d", len(allCopy), len(txs))
	}
}

func TestJournal(t *testing.T) {
	journalPath := filepath.Join(t.TempDir(), fmt.Sprintf("%d", rand.Int63()))
	env := newTestEnv(t, 10, 0, journalPath)
	defer env.close()

	if err := env.tracker.Start(); err != nil {
		t.Fatalf("Failed to start tracker: %v", err)
	}

	txs := env.makeTxs(10)
	txsA := txs[:len(txs)/2]
	txsB := txs[len(txs)/2:]
	env.pool.Add(txsA, true)

	pending, queued := env.pool.ContentFrom(address)
	if len(pending) != len(txsA) || len(queued) != 0 {
		t.Fatalf("Unexpected txpool content: %d, %d", len(pending), len(queued))
	}
	env.tracker.TrackAll(txsA)
	env.tracker.TrackAll(txsB)
	env.tracker.Stop()

	// Make sure all the transactions are properly journalled
	trackerB := New(journalPath, time.Minute, gspec.Config, env.pool)
	if err := trackerB.journal.load(func(transactions []*types.Transaction) []error {
		trackerB.TrackAll(transactions)
		return nil
	}); err != nil {
		t.Fatalf("Failed to load journal: %v", err)
	}

	trackerB.mu.Lock()
	allCopy := maps.Clone(trackerB.all)
	trackerB.mu.Unlock()

	if len(allCopy) != len(txs) {
		t.Fatalf("Unexpected transactions being tracked, got: %d, want: %d", len(allCopy), len(txs))
	}
}

func TestStartInitializesJournalWriter(t *testing.T) {
	journalPath := filepath.Join(t.TempDir(), fmt.Sprintf("%d", rand.Int63()))
	env := newTestEnv(t, 10, 0, journalPath)
	defer env.close()

	if err := env.tracker.Start(); err != nil {
		t.Fatalf("Failed to start tracker: %v", err)
	}
	defer env.tracker.Stop()

	if env.tracker.journal == nil {
		t.Fatal("Journal should be configured")
	}
	if env.tracker.journal.writer == nil {
		t.Fatal("Journal writer should be initialized before Start returns")
	}
}

func TestStartContinuesOnCorruptedJournal(t *testing.T) {
	journalPath := filepath.Join(t.TempDir(), fmt.Sprintf("%d", rand.Int63()))
	if err := os.WriteFile(journalPath, []byte{0xff, 0x00, 0x01}, 0o644); err != nil {
		t.Fatalf("Failed to create corrupted journal: %v", err)
	}
	env := newTestEnv(t, 10, 0, journalPath)
	defer env.close()

	if err := env.tracker.Start(); err != nil {
		t.Fatalf("Start should continue when journal load fails, got: %v", err)
	}
	defer env.tracker.Stop()

	if env.tracker.journal.writer == nil {
		t.Fatal("Journal writer should be initialized even if journal load fails")
	}
}

// bumpedPrice returns the lowest gas price that clears the pool's price bump
// over price, the price a replacement has to carry to take a nonce from the
// transaction it replaces.
func bumpedPrice(price *big.Int) *big.Int {
	bumped := new(big.Int).Div(
		new(big.Int).Mul(price, big.NewInt(int64(100+legacypool.DefaultConfig.PriceBump))),
		big.NewInt(100))
	return bumped.Add(bumped, big.NewInt(1))
}

// replacementPair returns two transactions sharing a nonce: the one tracked
// first, and the one that replaces it. The replacement clears the pool's price
// bump, so the pair stands for the substitution the pool accepts; two equally
// priced transactions are not a substitution, the pool rejects them.
func replacementPair(env *testEnv) (replaced, replacement *types.Transaction) {
	nonce := env.nonce()
	mk := func(to common.Address, gasPrice *big.Int) *types.Transaction {
		tx, _ := types.SignTx(types.NewTransaction(nonce, to, big.NewInt(1000), params.TxGas, gasPrice, nil), env.signer, key)
		return tx
	}
	return mk(common.Address{0x00}, env.gasPrice()), mk(common.Address{0x01}, bumpedPrice(env.gasPrice()))
}

// writeReplacementJournal writes a journal holding two transactions that share
// a nonce, the way an older version could have left it behind: a transaction
// together with the one that replaced it, in the order selected by reverse.
func writeReplacementJournal(t *testing.T, reverse bool) (path string, replaced, replacement *types.Transaction) {
	t.Helper()

	env := newTestEnv(t, 10, 0, "")
	defer env.close()

	replaced, replacement = replacementPair(env)
	order := []*types.Transaction{replaced, replacement}
	if reverse {
		order = []*types.Transaction{replacement, replaced}
	}
	var journal []byte
	for _, tx := range order {
		blob, err := rlp.EncodeToBytes(tx)
		if err != nil {
			t.Fatalf("Failed to encode transaction: %v", err)
		}
		journal = append(journal, blob...)
	}
	path = filepath.Join(t.TempDir(), fmt.Sprintf("%d", rand.Int63()))
	if err := os.WriteFile(path, journal, 0o644); err != nil {
		t.Fatalf("Failed to write journal: %v", err)
	}
	return path, replaced, replacement
}

// TestTrackAllKeepsTransactionHeldByPool pins which transaction wins a nonce
// when the pool already holds one of them: the pool decides, because the order
// transactions reach TrackAll is not the order they were accepted in. Add
// tracks a local transaction only after SubPool.Add has released its lock, so
// a replacement can arrive here before the transaction it replaced.
func TestTrackAllKeepsTransactionHeldByPool(t *testing.T) {
	for _, tc := range []struct {
		name     string
		reversed bool
	}{
		{name: "pooled first"},
		{name: "replacement first", reversed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t, 10, 0, "")
			defer env.close()

			pooled, replacement := replacementPair(env)
			if err := env.pool.Add([]*types.Transaction{pooled}, true)[0]; err != nil {
				t.Fatalf("failed to add the transaction the pool must hold: %v", err)
			}
			pair := []*types.Transaction{pooled, replacement}
			if tc.reversed {
				pair = []*types.Transaction{replacement, pooled}
			}
			env.tracker.TrackAll(pair)

			env.tracker.mu.Lock()
			defer env.tracker.mu.Unlock()

			if len(env.tracker.all) != 1 {
				t.Fatalf("tracked set must hold a single transaction, got %d", len(env.tracker.all))
			}
			if _, ok := env.tracker.all[pooled.Hash()]; !ok {
				t.Fatalf("the transaction the pool holds must stay tracked: %v", pooled.Hash())
			}
			if kept := env.tracker.byAddr[address].Get(pooled.Nonce()); kept == nil || kept.Hash() != pooled.Hash() {
				t.Fatalf("nonce %d must hold the pooled transaction, got %v", pooled.Nonce(), kept)
			}
		})
	}
}

// TestConcurrentReplacementKeepsPoolTransaction pins the tracker's view of two
// concurrent submissions for the same nonce: the original is added first and
// reaches the tracker last, the window AddLocal leaves between SubPool.Add
// releasing its lock and Track acquiring this one. The transaction the pool
// holds must win the nonce even though it is tracked last, or recheck would
// keep resubmitting the superseded one and the live one would lose the local
// resubmit protection entirely.
func TestConcurrentReplacementKeepsPoolTransaction(t *testing.T) {
	env := newTestEnv(t, 10, 0, "")
	defer env.close()

	nonce := env.nonce()
	price := env.gasPrice()
	mk := func(to common.Address, gasPrice *big.Int) *types.Transaction {
		tx, _ := types.SignTx(types.NewTransaction(nonce, to, big.NewInt(1000), params.TxGas, gasPrice, nil), env.signer, key)
		return tx
	}
	var (
		original    = mk(common.Address{0x00}, price)
		replacement = mk(common.Address{0x01}, bumpedPrice(price))
		added       = make(chan struct{})
		tracked     = make(chan struct{})
		finished    = make(chan error, 2)
	)
	go func() {
		err := env.pool.Add([]*types.Transaction{original}, true)[0]
		close(added)
		<-tracked
		env.tracker.Track(original)
		finished <- err
	}()
	go func() {
		<-added
		err := env.pool.Add([]*types.Transaction{replacement}, true)[0]
		env.tracker.Track(replacement)
		close(tracked)
		finished <- err
	}()
	for i := 0; i < 2; i++ {
		if err := <-finished; err != nil {
			t.Fatalf("failed to submit the transaction: %v", err)
		}
	}

	env.tracker.mu.Lock()
	defer env.tracker.mu.Unlock()

	if len(env.tracker.all) != 1 {
		t.Fatalf("tracked set must hold a single transaction, got %d", len(env.tracker.all))
	}
	if _, ok := env.tracker.all[replacement.Hash()]; !ok {
		t.Fatalf("the replacement the pool holds must stay tracked: %v", replacement.Hash())
	}
}

func TestTrackAllDropsReplacedTransaction(t *testing.T) {
	env := newTestEnv(t, 10, 0, "")
	defer env.close()

	replaced, replacement := replacementPair(env)
	env.tracker.TrackAll([]*types.Transaction{replaced, replacement})

	env.tracker.mu.Lock()
	defer env.tracker.mu.Unlock()

	if len(env.tracker.all) != 1 {
		t.Fatalf("replaced transaction must be dropped: tracking %d", len(env.tracker.all))
	}
	if _, ok := env.tracker.all[replaced.Hash()]; ok {
		t.Fatalf("replaced transaction still tracked: %v", replaced.Hash())
	}
	kept := env.tracker.byAddr[address].Get(replacement.Nonce())
	if kept == nil || kept.Hash() != replacement.Hash() {
		t.Fatalf("nonce %d must hold the replacement, got %v", replacement.Nonce(), kept)
	}
}

func TestRecheckDoesNotResubmitReplacedTransaction(t *testing.T) {
	env := newTestEnv(t, 10, 0, "")
	defer env.close()

	replaced, replacement := replacementPair(env)
	env.tracker.TrackAll([]*types.Transaction{replaced, replacement})

	resubmits := env.tracker.recheck(false)
	if len(resubmits) != 1 || resubmits[0].Hash() != replacement.Hash() {
		t.Fatalf("unexpected transactions to resubmit: %v", resubmits)
	}
}

func TestJournalRotationDropsReplacedTransaction(t *testing.T) {
	journalPath := filepath.Join(t.TempDir(), fmt.Sprintf("%d", rand.Int63()))
	env := newTestEnv(t, 10, 0, journalPath)
	defer env.close()

	if err := env.tracker.Start(); err != nil {
		t.Fatalf("Failed to start tracker: %v", err)
	}
	defer env.tracker.Stop()

	replaced, replacement := replacementPair(env)
	env.tracker.TrackAll([]*types.Transaction{replaced, replacement})

	// Rotate the journal from the tracked set: the replaced transaction has
	// been dropped from it and must not come back.
	env.tracker.recheck(true)

	reloaded := New(journalPath, time.Minute, params.TestChainConfig, env.pool)
	if err := reloaded.journal.load(func(transactions []*types.Transaction) []error {
		reloaded.TrackAll(transactions)
		return nil
	}); err != nil {
		t.Fatalf("Failed to load journal: %v", err)
	}

	reloaded.mu.Lock()
	defer reloaded.mu.Unlock()

	if len(reloaded.all) != 1 {
		t.Fatalf("rotated journal must hold a single transaction, got %d", len(reloaded.all))
	}
	if _, ok := reloaded.all[replacement.Hash()]; !ok {
		t.Fatalf("rotated journal must hold the replacement: %v", replacement.Hash())
	}
}

func TestJournalLoadDropsReplacedTransaction(t *testing.T) {
	journalPath, _, replacement := writeReplacementJournal(t, false)
	env := newTestEnv(t, 10, 0, journalPath)
	defer env.close()

	if err := env.tracker.Start(); err != nil {
		t.Fatalf("Failed to start tracker: %v", err)
	}
	defer env.tracker.Stop()

	env.tracker.mu.Lock()
	defer env.tracker.mu.Unlock()

	if len(env.tracker.all) != 1 {
		t.Fatalf("loading must leave a single transaction, got %d", len(env.tracker.all))
	}
	if _, ok := env.tracker.all[replacement.Hash()]; !ok {
		t.Fatalf("the replacement must survive the load: %v", replacement.Hash())
	}
}

// TestJournalLoadKeepsReplacementPerNonce pins the load path for the reverse
// file order. A journal entry carries no timestamp or sequence number, so an
// older rotation could have written the transaction the user replaced after
// its replacement. Load feeds the file straight into TrackAll, which decides
// the nonce the way the pool would, so the replacement survives whatever order
// the entries come back in.
func TestJournalLoadKeepsReplacementPerNonce(t *testing.T) {
	journalPath, _, replacement := writeReplacementJournal(t, true)
	env := newTestEnv(t, 10, 0, journalPath)
	defer env.close()

	if err := env.tracker.Start(); err != nil {
		t.Fatalf("Failed to start tracker: %v", err)
	}
	defer env.tracker.Stop()

	env.tracker.mu.Lock()
	defer env.tracker.mu.Unlock()

	if len(env.tracker.all) != 1 {
		t.Fatalf("loading must leave a single transaction, got %d", len(env.tracker.all))
	}
	if _, ok := env.tracker.all[replacement.Hash()]; !ok {
		t.Fatalf("the replacement must survive the load whatever the file order is: %v", replacement.Hash())
	}
}

// TestTrackAllKeepsTransactionAcceptedByPool pins the case a dearer tracked
// transaction must not win: the pool accepted this one, so it holds the nonce.
// The dearer one is what an older version journalled after the pool rejected it
// as retryable, and resubmitting it would evict a transaction the user just
// submitted successfully.
func TestTrackAllKeepsTransactionAcceptedByPool(t *testing.T) {
	env := newTestEnv(t, 10, 0, "")
	defer env.close()

	nonce := env.nonce()
	mk := func(to common.Address, gasPrice *big.Int) *types.Transaction {
		tx, _ := types.SignTx(types.NewTransaction(nonce, to, big.NewInt(1000), params.TxGas, gasPrice, nil), env.signer, key)
		return tx
	}
	tracked := mk(common.Address{0x00}, new(big.Int).Mul(env.gasPrice(), big.NewInt(4)))
	accepted := mk(common.Address{0x01}, env.gasPrice())

	env.tracker.Track(tracked)
	if err := env.pool.Add([]*types.Transaction{accepted}, true)[0]; err != nil {
		t.Fatalf("failed to add the transaction the pool must accept: %v", err)
	}
	env.tracker.Track(accepted)

	env.tracker.mu.Lock()
	defer env.tracker.mu.Unlock()

	if len(env.tracker.all) != 1 {
		t.Fatalf("tracked set must hold a single transaction, got %d", len(env.tracker.all))
	}
	if _, ok := env.tracker.all[accepted.Hash()]; !ok {
		t.Fatalf("the transaction the pool accepted must stay tracked: %v", accepted.Hash())
	}
}

// TestTrackAllKeepsReplacementWhenPoolHoldsNeither pins the fallback for two
// transactions the pool has discarded, seen in the order a replacement can
// reach the tracker in: the replacement first, the transaction it replaces
// last. Keeping the replacement is what stops recheck from resubmitting a
// transaction the user already superseded.
//
// This exercises the fallback rule directly rather than the race that reaches
// it: the concurrent interleaving is pinned by
// TestConcurrentReplacementKeepsPoolTransaction, and the pool-discards-both
// state needs no fork to construct.
func TestTrackAllKeepsReplacementWhenPoolHoldsNeither(t *testing.T) {
	env := newTestEnv(t, 10, 0, "")
	defer env.close()

	replaced, replacement := replacementPair(env)
	// Neither is submitted to the pool: what is left once the pool discards
	// both, and the only state the fallback can be decided on.
	env.tracker.Track(replacement)
	env.tracker.Track(replaced)

	env.tracker.mu.Lock()
	defer env.tracker.mu.Unlock()

	if len(env.tracker.all) != 1 {
		t.Fatalf("tracked set must hold a single transaction, got %d", len(env.tracker.all))
	}
	if _, ok := env.tracker.all[replacement.Hash()]; !ok {
		t.Fatalf("the replacement must stay tracked: %v", replacement.Hash())
	}
	if kept := env.tracker.byAddr[address].Get(replacement.Nonce()); kept == nil || kept.Hash() != replacement.Hash() {
		t.Fatalf("nonce %d must hold the replacement, got %v", replacement.Nonce(), kept)
	}
}

// TestTrackAllKeepsTrackedSpecialTransaction pins the exemption that mirrors
// the pool: a regular transaction must not evict a pending special one, so a
// dearer regular transaction must not take the nonce of a tracked special one.
func TestTrackAllKeepsTrackedSpecialTransaction(t *testing.T) {
	env := newTestEnv(t, 10, 0, "")
	defer env.close()

	nonce := env.nonce()
	special, _ := types.SignTx(types.NewTransaction(nonce, common.BlockSignersBinary, big.NewInt(0), params.TxGas, common.Big0, nil), env.signer, key)
	regular, _ := types.SignTx(types.NewTransaction(nonce, common.Address{0x00}, big.NewInt(1000), params.TxGas, bumpedPrice(env.gasPrice()), nil), env.signer, key)

	env.tracker.Track(special)
	env.tracker.Track(regular)

	env.tracker.mu.Lock()
	defer env.tracker.mu.Unlock()

	if len(env.tracker.all) != 1 || env.tracker.all[special.Hash()] == nil {
		t.Fatalf("the special transaction must stay tracked: %v", env.tracker.all)
	}
}

// TestTrackAllLetsSpecialTransactionReplace pins the other half: a special
// transaction always claims its nonce, so it takes it from a dearer tracked
// transaction, exactly as it does in the pool.
func TestTrackAllLetsSpecialTransactionReplace(t *testing.T) {
	env := newTestEnv(t, 10, 0, "")
	defer env.close()

	nonce := env.nonce()
	regular, _ := types.SignTx(types.NewTransaction(nonce, common.Address{0x00}, big.NewInt(1000), params.TxGas, bumpedPrice(env.gasPrice()), nil), env.signer, key)
	special, _ := types.SignTx(types.NewTransaction(nonce, common.BlockSignersBinary, big.NewInt(0), params.TxGas, common.Big0, nil), env.signer, key)

	env.tracker.Track(regular)
	env.tracker.Track(special)

	env.tracker.mu.Lock()
	defer env.tracker.mu.Unlock()

	if len(env.tracker.all) != 1 || env.tracker.all[special.Hash()] == nil {
		t.Fatalf("the special transaction must replace the tracked one: %v", env.tracker.all)
	}
}

// TestTrackAllKeepsFirstTransactionAtEqualPrice pins the tie: equally priced
// transactions are not a substitution, the pool rejects the later one, so the
// transaction already tracked keeps the nonce.
func TestTrackAllKeepsFirstTransactionAtEqualPrice(t *testing.T) {
	env := newTestEnv(t, 10, 0, "")
	defer env.close()

	nonce := env.nonce()
	mk := func(to common.Address) *types.Transaction {
		tx, _ := types.SignTx(types.NewTransaction(nonce, to, big.NewInt(1000), params.TxGas, env.gasPrice(), nil), env.signer, key)
		return tx
	}
	first, second := mk(common.Address{0x00}), mk(common.Address{0x01})

	env.tracker.TrackAll([]*types.Transaction{first, second})

	env.tracker.mu.Lock()
	defer env.tracker.mu.Unlock()

	if len(env.tracker.all) != 1 || env.tracker.all[first.Hash()] == nil {
		t.Fatalf("the first of two equally priced transactions must stay tracked: %v", env.tracker.all)
	}
}

func TestRecheckHoldsBackBelowFloorTransactions(t *testing.T) {
	// Push the gas tier fork past the test chain so the floor resolves to the
	// baseline tier: params.TestChainConfig schedules Gas50x at block 0, which
	// would put the floor at 50x from genesis on. The field cannot be cleared
	// instead, CheckConfigForkOrder requires it. Gas2500xBlock stays nil, which
	// CheckConfigForkOrder accepts; the assignment states it explicitly.
	cfg := *params.TestChainConfig
	cfg.Gas50xBlock = big.NewInt(1000)
	cfg.Gas2500xBlock = nil
	// The inherited burn fork at 0 would precede the Gas50x tier this fixture schedules
	cfg.TIPBaseFeeBurnBlock = nil

	env := newTestEnvWithConfig(t, 1, 0, "", &cfg)
	defer env.close()

	floor := big.NewInt(common.DefaultMinGasPrice)
	nonce := env.nonce()
	mk := func(n uint64, gasPrice *big.Int) *types.Transaction {
		tx, _ := types.SignTx(types.NewTransaction(n, common.Address{0x00}, big.NewInt(1000), params.TxGas, gasPrice, nil), env.signer, key)
		return tx
	}
	// Priced at the floor and one wei below it: the comparison is
	// GasPriceIntCmp(floor) < 0, so only the latter is held back.
	atFloor := mk(nonce, floor)
	belowFloor := mk(nonce+1, new(big.Int).Sub(floor, big.NewInt(1)))

	env.tracker.TrackAll([]*types.Transaction{atFloor, belowFloor})

	resubmits := env.tracker.recheck(false)
	if len(resubmits) != 1 || resubmits[0].Hash() != atFloor.Hash() {
		t.Fatalf("unexpected transactions to resubmit: %v", resubmits)
	}
	// Held back, not dropped: it stays tracked so a lower floor picks it up.
	if len(env.tracker.all) != 2 {
		t.Fatalf("below-floor transaction must stay tracked, got %d", len(env.tracker.all))
	}
}

func TestRecheckResumesAfterFloorDrops(t *testing.T) {
	cfg := *params.TestChainConfig
	cfg.Gas50xBlock = big.NewInt(5)
	// The inherited burn fork at 0 would precede the Gas50x tier this fixture schedules
	cfg.TIPBaseFeeBurnBlock = nil

	env := newTestEnvWithConfig(t, 10, 0, "", &cfg)
	defer env.close()

	// head=10, so the floor resolves at block 11: the 50x tier is active and a
	// baseline-priced transaction is held back.
	tx, _ := types.SignTx(types.NewTransaction(
		env.nonce(), common.Address{0x00}, big.NewInt(1000), params.TxGas,
		big.NewInt(common.DefaultMinGasPrice), nil), env.signer, key)

	env.tracker.Track(tx)
	if resubmits := env.tracker.recheck(false); len(resubmits) != 0 {
		t.Fatalf("transaction below the floor must not be resubmitted: %v", resubmits)
	}
	if len(env.tracker.all) != 1 {
		t.Fatalf("transaction below the floor must stay tracked, got %d", len(env.tracker.all))
	}

	// Roll the head back before the fork: the floor drops to the baseline tier,
	// which is exactly the transaction's price, so it is let through. recheck
	// only filters on Forward(pool.Nonce(sender)), which leaves nonce 10 alone
	// now that the state nonce has fallen back to 3.
	if err := env.chain.SetHead(3); err != nil {
		t.Fatalf("failed to roll back the chain: %v", err)
	}
	if err := env.pool.Sync(); err != nil {
		t.Fatalf("failed to sync the txpool: %v", err)
	}

	resubmits := env.tracker.recheck(false)
	if len(resubmits) != 1 || resubmits[0].Hash() != tx.Hash() {
		t.Fatalf("transaction must be resubmitted once the floor drops: %v", resubmits)
	}
}

// TestRecheckResubmitsSpecialTransactionBelowFloor pins the exemption that keeps
// recheck aligned with admission: special transactions are not priced against
// the floor there either, so a gas tier fork must not strand the ones submitted
// locally, which is what the tracker exists to guard.
func TestRecheckResubmitsSpecialTransactionBelowFloor(t *testing.T) {
	cfg := *params.TestChainConfig
	cfg.Gas50xBlock = big.NewInt(5)
	// The inherited burn fork at 0 would precede the Gas50x tier this fixture schedules
	cfg.TIPBaseFeeBurnBlock = nil

	env := newTestEnvWithConfig(t, 10, 0, "", &cfg)
	defer env.close()

	// head=10, so the floor resolves at block 11 on the 50x tier. The
	// transaction is priced at the baseline tier, which a plain transaction
	// would be held back for.
	tx, _ := types.SignTx(types.NewTransaction(
		env.nonce(), common.BlockSignersBinary, big.NewInt(0), params.TxGas,
		big.NewInt(common.DefaultMinGasPrice), nil), env.signer, key)

	env.tracker.Track(tx)

	resubmits := env.tracker.recheck(false)
	if len(resubmits) != 1 || resubmits[0].Hash() != tx.Hash() {
		t.Fatalf("special transaction below the floor must still be resubmitted: %v", resubmits)
	}
}

// TestAddLocalTracksQueueAdmissionReject tests that a local transaction
// refused at the queue bound stays tracked, and re-enters the pool once the
// gap below the queue is closed and the run promotes.
func TestAddLocalTracksQueueAdmissionReject(t *testing.T) {
	env := newTestEnv(t, 10, 0, "")
	defer env.close()

	env.pool.SetLocalTracker(env.tracker)

	base := env.nonce()
	mk := func(n uint64) *types.Transaction {
		tx, err := types.SignTx(types.NewTransaction(n, common.Address{0x00}, big.NewInt(1000), params.TxGas, env.gasPrice(), nil), env.signer, key)
		if err != nil {
			t.Fatalf("failed to sign transaction %d: %v", n, err)
		}
		return tx
	}
	// Fill the future queue to the bound, every transaction gapped behind base.
	queue := legacypool.DefaultConfig.AccountQueue
	for i := uint64(1); i <= queue; i++ {
		if err := env.pool.Add([]*types.Transaction{mk(base + i)}, true)[0]; err != nil {
			t.Fatalf("failed to fill the queue at nonce %d: %v", base+i, err)
		}
	}
	if _, queued := env.pool.ContentFrom(address); len(queued) != int(queue) {
		t.Fatalf("queued transaction count mismatch: have %d, want %d", len(queued), queue)
	}
	// A local transaction above everything queued is refused and must stay
	// tracked
	next := mk(base + queue + 1)
	if err := env.pool.AddLocal(next, true); !errors.Is(err, txpool.ErrAccountLimitExceeded) {
		t.Fatalf("unexpected error above the bound: have %v, want %v", err, txpool.ErrAccountLimitExceeded)
	}
	env.tracker.mu.Lock()
	_, tracked := env.tracker.all[next.Hash()]
	env.tracker.mu.Unlock()
	if !tracked {
		t.Fatalf("a local transaction rejected at the queue bound must stay tracked")
	}
	// Closing the gap promotes the whole run, which empties the queue.
	if err := env.pool.Add([]*types.Transaction{mk(base)}, true)[0]; err != nil {
		t.Fatalf("failed to add the gap filler: %v", err)
	}
	if _, queued := env.pool.ContentFrom(address); len(queued) != 0 {
		t.Fatalf("queue must drain once the gap is filled, have %d queued", len(queued))
	}
	resubmits := env.tracker.recheck(false)
	if len(resubmits) != 1 || resubmits[0].Hash() != next.Hash() {
		t.Fatalf("unexpected transactions to resubmit: %v", resubmits)
	}
	if err := env.pool.Add(resubmits, true)[0]; err != nil {
		t.Fatalf("failed to resubmit after the queue drained: %v", err)
	}
	if !env.pool.Has(next.Hash()) {
		t.Fatalf("transaction must enter the pool once the queue drained")
	}
}

// TestTxTrackerHoldsBackSweptRandomizeAfterFork verifies that a local zero-price
// RandomizeSMC transaction admitted and tracked pre-fork is swept from the pool
// when the chain crosses TIPRandomizeDisable and is held back by recheck rather
// than re-injected in a loop, while BlockSigners remains exempt.
func TestTxTrackerHoldsBackSweptRandomizeAfterFork(t *testing.T) {
	const fork = 5
	cfg := params.TestChainConfig.Clone()
	cfg.TIPRandomizeDisableBlock = big.NewInt(fork)

	gspec := &core.Genesis{
		Config:  cfg,
		Alloc:   types.GenesisAlloc{address: {Balance: new(big.Int).Set(funds)}},
		BaseFee: big.NewInt(params.InitialBaseFee),
	}
	signer := types.LatestSigner(cfg)
	// Generate empty blocks so address's on-chain nonce stays 0 across the fork.
	_, blocks, _ := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), 6, func(int, *core.BlockGen) {})

	db := rawdb.NewMemoryDatabase()
	chain, err := core.NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()

	legacyPool := legacypool.New(legacypool.DefaultConfig, chain)
	pool, err := txpool.New(0, chain, []txpool.SubPool{legacyPool})
	if err != nil {
		t.Fatalf("failed to create txpool: %v", err)
	}
	defer pool.Close()

	// Advance to head=3 so pending block is 4 (pre-fork).
	if n, err := chain.InsertChain(blocks[:3]); err != nil {
		t.Fatalf("failed to insert pre-fork block %d: %v", n, err)
	}
	if err := pool.Sync(); err != nil {
		t.Fatalf("failed to sync txpool pre-fork: %v", err)
	}
	tracker := New("", time.Minute, cfg, pool)

	zeroRand, err := types.SignTx(
		types.NewTransaction(0, common.RandomizeSMCBinary, common.Big0, 100_000, common.Big0, nil),
		signer, key,
	)
	if err != nil {
		t.Fatalf("failed to sign zero-price randomize tx: %v", err)
	}
	if err := pool.Add([]*types.Transaction{zeroRand}, true)[0]; err != nil {
		t.Fatalf("pre-fork zero-price randomize tx rejected: %v", err)
	}
	tracker.Track(zeroRand)
	if !pool.Has(zeroRand.Hash()) {
		t.Fatal("test setup: zero-price randomize tx not in pool pre-fork")
	}

	// Advance to head=4 so pending block is 5 == TIPRandomizeDisableBlock.
	if n, err := chain.InsertChain(blocks[3:4]); err != nil {
		t.Fatalf("failed to insert fork-crossing block %d: %v", n, err)
	}
	if err := pool.Sync(); err != nil {
		t.Fatalf("failed to sync txpool post-fork: %v", err)
	}
	if pool.Has(zeroRand.Hash()) {
		t.Fatal("zero-price randomize tx survived fork-crossing sweep")
	}

	// recheck must hold back the now-regular zero-price randomize tx instead of
	// returning it for re-injection into the pool.
	if resubmits := tracker.recheck(false); len(resubmits) != 0 {
		t.Fatalf("recheck attempted to re-inject swept zero-price randomize tx post-fork: %v", resubmits)
	}
	tracker.mu.Lock()
	trackedCount := len(tracker.all)
	_, stillTracked := tracker.all[zeroRand.Hash()]
	tracker.mu.Unlock()
	if trackedCount != 1 || !stillTracked {
		t.Fatalf("held-back randomize tx must stay tracked: count=%d stillTracked=%v", trackedCount, stillTracked)
	}

	// BlockSigners (0x89) remains special post-fork and must still be resubmitted.
	signTx, err := types.SignTx(
		types.NewTransaction(1, common.BlockSignersBinary, common.Big0, 100_000, common.Big0, nil),
		signer, key,
	)
	if err != nil {
		t.Fatalf("failed to sign BlockSigners tx: %v", err)
	}
	tracker.Track(signTx)
	resubmits := tracker.recheck(false)
	if len(resubmits) != 1 || resubmits[0].Hash() != signTx.Hash() {
		t.Fatalf("post-fork recheck must resubmit only BlockSigners tx, got %v", resubmits)
	}

	// Rewinding back before the fork restores zeroRand's special exemption so
	// recheck resumes resubmitting it alongside BlockSigners.
	if err := chain.SetHead(3); err != nil {
		t.Fatalf("failed to rewind head pre-fork: %v", err)
	}
	if err := pool.Sync(); err != nil {
		t.Fatalf("failed to sync txpool after rewind: %v", err)
	}
	resubmits = tracker.recheck(false)
	if len(resubmits) != 2 {
		t.Fatalf("after rewind pre-fork, expected both randomize and BlockSigners resubmitted, got %d", len(resubmits))
	}
}

// TestTxTrackerTrackAllRandomizeReplacementAcrossFork verifies that TxTracker
// classifies RandomizeSMC transactions using the current PendingBlockNumber
// snapshot: pre-fork a 0x90 tx replaces unconditionally (and cannot be replaced
// by a regular tx), while post-fork it obeys regular price-bump rules.
func TestTxTrackerTrackAllRandomizeReplacementAcrossFork(t *testing.T) {
	const fork = 5
	mkConfig := func() *params.ChainConfig {
		cfg := params.TestChainConfig.Clone()
		cfg.TIPRandomizeDisableBlock = big.NewInt(fork)
		return cfg
	}

	t.Run("pre-fork randomize replaces unconditionally and resists regular replacement", func(t *testing.T) {
		// head=3 -> pending block is 4 < fork (5).
		env := newTestEnvWithConfig(t, 3, 0, "", mkConfig())
		defer env.close()

		nonce := env.nonce()
		regular, err := types.SignTx(types.NewTransaction(nonce, common.Address{0x01}, big.NewInt(1000), params.TxGas, bumpedPrice(env.gasPrice()), nil), env.signer, key)
		if err != nil {
			t.Fatalf("failed to sign regular tx: %v", err)
		}
		randZero, err := types.SignTx(types.NewTransaction(nonce, common.RandomizeSMCBinary, common.Big0, 100_000, common.Big0, nil), env.signer, key)
		if err != nil {
			t.Fatalf("failed to sign randomize tx: %v", err)
		}

		// Regular first, then randomize: pre-fork randomize takes the nonce unconditionally.
		env.tracker.TrackAll([]*types.Transaction{regular, randZero})
		env.tracker.mu.Lock()
		gotPre := env.tracker.byAddr[address].Get(nonce)
		env.tracker.mu.Unlock()
		if gotPre == nil || gotPre.Hash() != randZero.Hash() {
			t.Fatalf("pre-fork randomize must replace dearer regular tx, got %v", gotPre)
		}

		// Dearer regular arriving after tracked pre-fork randomize must not evict it.
		regularEvenHigher, err := types.SignTx(types.NewTransaction(nonce, common.Address{0x02}, big.NewInt(1000), params.TxGas, bumpedPrice(bumpedPrice(env.gasPrice())), nil), env.signer, key)
		if err != nil {
			t.Fatalf("failed to sign higher regular tx: %v", err)
		}
		env.tracker.TrackAll([]*types.Transaction{regularEvenHigher})
		env.tracker.mu.Lock()
		gotAfter := env.tracker.byAddr[address].Get(nonce)
		env.tracker.mu.Unlock()
		if gotAfter == nil || gotAfter.Hash() != randZero.Hash() {
			t.Fatalf("regular tx must not replace pre-fork special randomize tx, got %v", gotAfter)
		}
	})

	t.Run("post-fork randomize obeys regular price-bump rules", func(t *testing.T) {
		// head=4 -> pending block is 5 == fork (5).
		env := newTestEnvWithConfig(t, 4, 0, "", mkConfig())
		defer env.close()

		nonce := env.nonce()
		basePrice := env.gasPrice()
		higherPrice := bumpedPrice(basePrice)
		highestPrice := bumpedPrice(higherPrice)

		randBase, _ := types.SignTx(types.NewTransaction(nonce, common.RandomizeSMCBinary, common.Big0, 100_000, basePrice, []byte{0x01}), env.signer, key)
		randSamePrice, _ := types.SignTx(types.NewTransaction(nonce, common.RandomizeSMCBinary, common.Big0, 100_000, basePrice, []byte{0x02}), env.signer, key)
		randZero, _ := types.SignTx(types.NewTransaction(nonce, common.RandomizeSMCBinary, common.Big0, 100_000, common.Big0, []byte{0x03}), env.signer, key)
		randBumped, _ := types.SignTx(types.NewTransaction(nonce, common.RandomizeSMCBinary, common.Big0, 100_000, higherPrice, []byte{0x04}), env.signer, key)
		regularBumped, _ := types.SignTx(types.NewTransaction(nonce, common.Address{0x01}, big.NewInt(1000), params.TxGas, highestPrice, nil), env.signer, key)

		// Same-price and zero-price randomize txs must NOT replace randBase post-fork.
		env.tracker.TrackAll([]*types.Transaction{randBase, randSamePrice, randZero})
		env.tracker.mu.Lock()
		kept := env.tracker.byAddr[address].Get(nonce)
		count := len(env.tracker.all)
		env.tracker.mu.Unlock()
		if count != 1 || kept == nil || kept.Hash() != randBase.Hash() {
			t.Fatalf("post-fork non-bumped randomize tx must not replace tracked tx: count=%d kept=%v want=%v", count, kept, randBase.Hash())
		}

		// A price-bumped randomize tx DOES replace randBase.
		env.tracker.TrackAll([]*types.Transaction{randBumped})
		env.tracker.mu.Lock()
		kept = env.tracker.byAddr[address].Get(nonce)
		env.tracker.mu.Unlock()
		if kept == nil || kept.Hash() != randBumped.Hash() {
			t.Fatalf("post-fork price-bumped randomize tx must replace prior randomize tx: got %v want %v", kept, randBumped.Hash())
		}

		// A price-bumped regular tx DOES replace a post-fork randomize tx.
		env.tracker.TrackAll([]*types.Transaction{regularBumped})
		env.tracker.mu.Lock()
		kept = env.tracker.byAddr[address].Get(nonce)
		env.tracker.mu.Unlock()
		if kept == nil || kept.Hash() != regularBumped.Hash() {
			t.Fatalf("post-fork price-bumped regular tx must replace randomize tx: got %v want %v", kept, regularBumped.Hash())
		}

		// BlockSigners (0x89) still replaces unconditionally post-fork.
		signZero, _ := types.SignTx(types.NewTransaction(nonce, common.BlockSignersBinary, common.Big0, 100_000, common.Big0, nil), env.signer, key)
		env.tracker.TrackAll([]*types.Transaction{signZero})
		env.tracker.mu.Lock()
		kept = env.tracker.byAddr[address].Get(nonce)
		env.tracker.mu.Unlock()
		if kept == nil || kept.Hash() != signZero.Hash() {
			t.Fatalf("post-fork BlockSigners must still replace unconditionally: got %v want %v", kept, signZero.Hash())
		}
	})
}

// TestTxTrackerHoldsBackBelowBaseFeeRandomizeAfterFork covers a chain where
// EIP-1559 is active before Gas50x, so the pending base fee sits above the
// gas-price floor. A randomize tx priced between the two is swept at the fork;
// pool admission does not check the base fee, so recheck must hold it back or
// it would re-enter pending unminable and stall the sender's nonce.
func TestTxTrackerHoldsBackBelowBaseFeeRandomizeAfterFork(t *testing.T) {
	const fork = 5
	cfg := params.TestChainConfig.Clone()
	cfg.TIPRandomizeDisableBlock = big.NewInt(fork)
	cfg.Gas50xBlock = big.NewInt(1000) // keep the pre-Gas50x floor for the whole test
	cfg.TIPBaseFeeBurnBlock = nil      // must not precede Gas50x

	gspec := &core.Genesis{
		Config:  cfg,
		Alloc:   types.GenesisAlloc{address: {Balance: new(big.Int).Set(funds)}},
		BaseFee: big.NewInt(params.InitialBaseFee),
	}
	signer := types.LatestSigner(cfg)
	_, blocks, _ := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), 6, func(int, *core.BlockGen) {})

	db := rawdb.NewMemoryDatabase()
	chain, err := core.NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()

	legacyPool := legacypool.New(legacypool.DefaultConfig, chain)
	pool, err := txpool.New(0, chain, []txpool.SubPool{legacyPool})
	if err != nil {
		t.Fatalf("failed to create txpool: %v", err)
	}
	defer pool.Close()

	if n, err := chain.InsertChain(blocks[:3]); err != nil {
		t.Fatalf("failed to insert pre-fork block %d: %v", n, err)
	}
	if err := pool.Sync(); err != nil {
		t.Fatalf("failed to sync txpool pre-fork: %v", err)
	}
	tracker := New("", time.Minute, cfg, pool)

	postFork := big.NewInt(fork)
	floor := params.GetMinGasPrice(postFork, cfg)
	baseFee := eip1559.CalcBaseFeeForBlockNumber(cfg, postFork)
	if baseFee == nil || baseFee.Cmp(new(big.Int).Add(floor, common.Big1)) <= 0 {
		t.Fatalf("test setup: need floor < price < base fee, floor=%v baseFee=%v", floor, baseFee)
	}
	price := new(big.Int).Add(floor, common.Big1)

	randTx, err := types.SignTx(
		types.NewTransaction(0, common.RandomizeSMCBinary, common.Big0, 100_000, price, nil),
		signer, key,
	)
	if err != nil {
		t.Fatalf("failed to sign randomize tx: %v", err)
	}
	if err := pool.Add([]*types.Transaction{randTx}, true)[0]; err != nil {
		t.Fatalf("pre-fork randomize tx rejected: %v", err)
	}
	tracker.Track(randTx)

	// Cross the fork: the sweep drops the tx for its fee cap below the base fee.
	if n, err := chain.InsertChain(blocks[3:4]); err != nil {
		t.Fatalf("failed to insert fork-crossing block %d: %v", n, err)
	}
	if err := pool.Sync(); err != nil {
		t.Fatalf("failed to sync txpool post-fork: %v", err)
	}
	if pool.Has(randTx.Hash()) {
		t.Fatal("below-base-fee randomize tx survived fork-crossing sweep")
	}

	if resubmits := tracker.recheck(false); len(resubmits) != 0 {
		t.Fatalf("recheck re-injected a below-base-fee randomize tx post-fork: %v", resubmits)
	}
	tracker.mu.Lock()
	_, stillTracked := tracker.all[randTx.Hash()]
	tracker.mu.Unlock()
	if !stillTracked {
		t.Fatal("held-back randomize tx must stay tracked")
	}
}

func testXDPoSConfig(epoch uint64) *params.XDPoSConfig {
	xdpos := params.TestXDPoSMockChainConfig.Clone().XDPoS
	xdpos.Epoch = epoch
	if xdpos.Gap >= epoch {
		xdpos.Gap = max(uint64(1), epoch/2)
	}
	return xdpos
}

func makeTrackerSignTxData(number uint64, blockHash common.Hash) []byte {
	data := common.Hex2Bytes(common.HexSignMethod)
	data = append(data, common.LeftPadBytes(new(big.Int).SetUint64(number).Bytes(), 32)...)
	return append(data, blockHash.Bytes()...)
}

func makeTrackerSignTx(t *testing.T, signer types.Signer, nonce, blockNum uint64, blockHash common.Hash) *types.Transaction {
	t.Helper()
	tx, err := types.SignTx(types.NewTransaction(
		nonce, common.BlockSignersBinary, common.Big0, 200_000, common.Big0,
		makeTrackerSignTxData(blockNum, blockHash),
	), signer, key)
	if err != nil {
		t.Fatalf("sign signTx: %v", err)
	}
	return tx
}

// TestTxTrackerTrackAllSignTxReplacementOrder verifies B12/F8: when the pool
// holds neither tx (such as during journal reload), TrackAll enforces
// legacypool.CheckSignTxReplacement so an older sign tx, equal-height sign tx,
// randomize tx, or regular tx can never overwrite a tracked newer sign tx,
// regardless of journal entry order.
func TestTxTrackerTrackAllSignTxReplacementOrder(t *testing.T) {
	cfg := params.TestChainConfig.Clone()
	cfg.TIPRandomizeDisableBlock = big.NewInt(1000)

	env := newTestEnvWithConfig(t, 10, 0, "", cfg)
	defer env.close()

	nonce := env.nonce()
	sign15a := makeTrackerSignTx(t, env.signer, nonce, 15, common.Hash{0x15, 0x01})
	sign15b := makeTrackerSignTx(t, env.signer, nonce, 15, common.Hash{0x15, 0x02})
	sign30 := makeTrackerSignTx(t, env.signer, nonce, 30, common.Hash{0x30, 0x01})
	randTx, err := types.SignTx(types.NewTransaction(nonce, common.RandomizeSMCBinary, common.Big0, 200_000, common.Big0, []byte{0x01}), env.signer, key)
	if err != nil {
		t.Fatalf("sign randomize tx: %v", err)
	}
	regHigh, err := types.SignTx(types.NewTransaction(nonce, common.Address{0xaa}, big.NewInt(1000), params.TxGas, bumpedPrice(env.gasPrice()), nil), env.signer, key)
	if err != nil {
		t.Fatalf("sign regular tx: %v", err)
	}

	cases := []struct {
		name  string
		order []*types.Transaction
		want  *types.Transaction
	}{
		{"old then new sign", []*types.Transaction{sign15a, sign30}, sign30},
		{"new then old sign", []*types.Transaction{sign30, sign15a}, sign30},
		{"same-height signs keep first", []*types.Transaction{sign15a, sign15b}, sign15a},
		{"sign then pre-fork randomize keeps sign", []*types.Transaction{sign30, randTx}, sign30},
		{"pre-fork randomize then sign replaces with sign", []*types.Transaction{randTx, sign30}, sign30},
		{"sign then regular keeps sign", []*types.Transaction{sign30, regHigh}, sign30},
		{"pre-fork randomize then regular keeps randomize", []*types.Transaction{randTx, regHigh}, randTx},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tracker := New("", time.Minute, cfg, env.pool)
			tracker.TrackAll(tc.order)

			tracker.mu.Lock()
			kept := tracker.byAddr[address].Get(nonce)
			count := len(tracker.all)
			tracker.mu.Unlock()
			if count != 1 || kept == nil || kept.Hash() != tc.want.Hash() {
				t.Fatalf("kept = %v (count=%d), want %s", kept, count, tc.want.Hash().Hex())
			}
		})
	}

	// End-to-end journal file load in reverse order ([new, old]) must keep sign30.
	t.Run("journal file reload [new, old] keeps newer sign", func(t *testing.T) {
		var blob []byte
		for _, tx := range []*types.Transaction{sign30, sign15a} {
			enc, err := rlp.EncodeToBytes(tx)
			if err != nil {
				t.Fatalf("rlp encode: %v", err)
			}
			blob = append(blob, enc...)
		}
		jpath := filepath.Join(t.TempDir(), "txs.rlp")
		if err := os.WriteFile(jpath, blob, 0o644); err != nil {
			t.Fatalf("write journal: %v", err)
		}

		reloaded := New(jpath, time.Minute, cfg, env.pool)
		if err := reloaded.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer reloaded.Stop()

		reloaded.mu.Lock()
		kept := reloaded.byAddr[address].Get(nonce)
		count := len(reloaded.all)
		reloaded.mu.Unlock()
		if count != 1 || kept == nil || kept.Hash() != sign30.Hash() {
			t.Fatalf("journal reload kept = %v (count=%d), want sign30 %s", kept, count, sign30.Hash().Hex())
		}
	})
}

// TestTxTrackerRetiresEvictedAndExpiredSignTxs verifies B13/F9:
//   - Evicted expired local sign txs are immediately retired via Untrack, omitted
//     from journal rotation, and not resurrected on reload.
//   - Reorg-orphaned local sign txs are immediately retired via Untrack and not
//     resurrected by recheck.
//   - Pre-crash / direct recheck retires permanent CheckSignTxFields failures
//     before journal rotation while retaining ErrSignTxFutureBlock.
//   - resubmit retires permanent pool rejections (e.g., ErrSpecialTxNotFromSigner)
//     while retaining ErrSignTxFutureBlock.
func TestTxTrackerRetiresEvictedAndExpiredSignTxs(t *testing.T) {
	t.Run("evicted expired local sign tx is untracked and not re-journaled", func(t *testing.T) {
		cfg := params.TestChainConfig.Clone()
		cfg.XDPoS = testXDPoSConfig(15) // 2-epoch window = 30 blocks
		cfg.TIPSignTxRulesBlock = big.NewInt(0)
		cfg.TIPRandomizeDisableBlock = big.NewInt(1000)

		gspec := &core.Genesis{
			Config:    cfg,
			Alloc:     types.GenesisAlloc{address: {Balance: new(big.Int).Set(funds)}},
			BaseFee:   big.NewInt(params.InitialBaseFee),
			ExtraData: append(append(make([]byte, 32), address.Bytes()...), make([]byte, 65)...),
		}
		signer := types.LatestSigner(cfg)
		_, blocks, _ := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), 32, func(int, *core.BlockGen) {})

		chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
		if err != nil {
			t.Fatalf("NewBlockChain: %v", err)
		}
		defer chain.Stop()

		legacyPool := legacypool.New(legacypool.DefaultConfig, chain)
		pool, err := txpool.New(0, chain, []txpool.SubPool{legacyPool})
		if err != nil {
			t.Fatalf("txpool.New: %v", err)
		}
		defer pool.Close()

		pool.SetSignerCheck(func(_ *types.Header, addr common.Address) (bool, error) {
			return addr == address, nil
		})

		journalPath := filepath.Join(t.TempDir(), "expired.rlp")
		tracker := New(journalPath, time.Hour, cfg, pool)
		pool.SetLocalTracker(tracker)
		if err := tracker.Start(); err != nil {
			t.Fatalf("tracker.Start: %v", err)
		}
		defer tracker.Stop()

		sign0 := makeTrackerSignTx(t, signer, 0, 0, chain.Genesis().Hash())
		if err := pool.AddLocal(sign0, true); err != nil {
			t.Fatalf("AddLocal sign(0): %v", err)
		}
		tracker.mu.Lock()
		_, initiallyTracked := tracker.all[sign0.Hash()]
		tracker.mu.Unlock()
		if !initiallyTracked {
			t.Fatal("sign(0) should be tracked immediately after AddLocal")
		}

		// Advance past 2 epochs (head=31 -> pending=32; 32 - 0 > 30 -> expired).
		if n, err := chain.InsertChain(blocks[:31]); err != nil {
			t.Fatalf("InsertChain(%d): %v", n, err)
		}
		if err := pool.Sync(); err != nil {
			t.Fatalf("pool.Sync: %v", err)
		}
		if pool.Has(sign0.Hash()) {
			t.Fatal("expired sign(0) must be evicted from pool")
		}
		tracker.mu.Lock()
		trackedCount := len(tracker.all)
		_, addrEntry := tracker.byAddr[address]
		tracker.mu.Unlock()
		if trackedCount != 0 || addrEntry {
			t.Fatalf("evicted expired sign(0) must be retired from tracker: all=%d byAddrEntry=%v", trackedCount, addrEntry)
		}

		// Rotate journal and reload into a fresh tracker: sign(0) must NOT return.
		if resubmits := tracker.recheck(true); len(resubmits) != 0 {
			t.Fatalf("recheck after eviction returned %d resubmits, want 0", len(resubmits))
		}
		reloaded := New(journalPath, time.Hour, cfg, pool)
		if err := reloaded.journal.load(func(txs []*types.Transaction) []error {
			reloaded.TrackAll(txs)
			return nil
		}); err != nil {
			t.Fatalf("reload journal: %v", err)
		}
		reloaded.mu.Lock()
		reloadedCount := len(reloaded.all)
		reloaded.mu.Unlock()
		if reloadedCount != 0 {
			t.Fatalf("reloaded journal resurrected %d tx(s), want 0", reloadedCount)
		}
	})

	t.Run("reorg-orphaned local sign tx is retired via Untrack and not resurrected", func(t *testing.T) {
		cfg := params.TestChainConfig.Clone()
		cfg.XDPoS = testXDPoSConfig(900)
		cfg.TIPSignTxRulesBlock = big.NewInt(0)
		cfg.TIPRandomizeDisableBlock = big.NewInt(1000)

		gspec := &core.Genesis{
			Config:    cfg,
			Alloc:     types.GenesisAlloc{address: {Balance: new(big.Int).Set(funds)}},
			BaseFee:   big.NewInt(params.InitialBaseFee),
			ExtraData: append(append(make([]byte, 32), address.Bytes()...), make([]byte, 65)...),
		}
		signer := types.LatestSigner(cfg)

		// Shared trunk 0..14; fork A has 15A; fork B has 15B -> 16B (higher TD).
		genDb, trunk, _ := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), 14, func(int, *core.BlockGen) {})
		forkA, _ := core.GenerateChain(cfg, trunk[len(trunk)-1], ethash.NewFaker(), genDb, 1, func(i int, gen *core.BlockGen) {
			gen.SetExtra([]byte("fork-A-15"))
		})
		forkB, _ := core.GenerateChain(cfg, trunk[len(trunk)-1], ethash.NewFaker(), genDb, 2, func(i int, gen *core.BlockGen) {
			gen.SetExtra([]byte("fork-B"))
		})

		chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
		if err != nil {
			t.Fatalf("NewBlockChain: %v", err)
		}
		defer chain.Stop()

		legacyPool := legacypool.New(legacypool.DefaultConfig, chain)
		pool, err := txpool.New(0, chain, []txpool.SubPool{legacyPool})
		if err != nil {
			t.Fatalf("txpool.New: %v", err)
		}
		defer pool.Close()

		pool.SetSignerCheck(func(_ *types.Header, addr common.Address) (bool, error) {
			return addr == address, nil
		})
		tracker := New("", time.Hour, cfg, pool)
		pool.SetLocalTracker(tracker)

		if _, err := chain.InsertChain(trunk); err != nil {
			t.Fatalf("insert trunk: %v", err)
		}
		if _, err := chain.InsertChain(forkA); err != nil {
			t.Fatalf("insert forkA: %v", err)
		}
		if err := pool.Sync(); err != nil {
			t.Fatalf("pool.Sync on forkA: %v", err)
		}

		// Submit local sign(15, forkA[0].Hash()).
		orphanSign := makeTrackerSignTx(t, signer, 0, 15, forkA[0].Hash())
		if err := pool.AddLocal(orphanSign, true); err != nil {
			t.Fatalf("AddLocal orphanSign: %v", err)
		}

		// Reorg to forkB (discards forkA[0]).
		if _, err := chain.InsertChain(forkB); err != nil {
			t.Fatalf("insert forkB: %v", err)
		}
		if err := pool.Sync(); err != nil {
			t.Fatalf("pool.Sync on forkB: %v", err)
		}
		if pool.Has(orphanSign.Hash()) {
			t.Fatal("reorg-orphaned sign tx must be evicted from pool")
		}
		tracker.mu.Lock()
		trackedCount := len(tracker.all)
		tracker.mu.Unlock()
		if trackedCount != 0 {
			t.Fatalf("reorg-orphaned sign tx must be retired from tracker, still tracking %d", trackedCount)
		}
		if resubmits := tracker.recheck(false); len(resubmits) != 0 {
			t.Fatalf("recheck must not resurrect reorg-orphaned sign tx, got %d resubmits", len(resubmits))
		}
	})

	t.Run("recheck retires permanent CheckSignTxFields errors but keeps ErrSignTxFutureBlock", func(t *testing.T) {
		cfg := params.TestChainConfig.Clone()
		cfg.XDPoS = testXDPoSConfig(15) // 2-epoch window = 30 blocks
		cfg.TIPSignTxRulesBlock = big.NewInt(0)
		cfg.TIPRandomizeDisableBlock = big.NewInt(1000)

		gspec := &core.Genesis{
			Config:    cfg,
			Alloc:     types.GenesisAlloc{address: {Balance: new(big.Int).Set(funds)}},
			BaseFee:   big.NewInt(params.InitialBaseFee),
			ExtraData: append(append(make([]byte, 32), address.Bytes()...), make([]byte, 65)...),
		}
		signer := types.LatestSigner(cfg)
		_, blocks, _ := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), 32, func(int, *core.BlockGen) {})

		chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
		if err != nil {
			t.Fatalf("NewBlockChain: %v", err)
		}
		defer chain.Stop()
		if _, err := chain.InsertChain(blocks[:31]); err != nil {
			t.Fatalf("InsertChain: %v", err)
		}

		legacyPool := legacypool.New(legacypool.DefaultConfig, chain)
		pool, err := txpool.New(0, chain, []txpool.SubPool{legacyPool})
		if err != nil {
			t.Fatalf("txpool.New: %v", err)
		}
		defer pool.Close()
		if err := pool.Sync(); err != nil {
			t.Fatalf("pool.Sync: %v", err)
		}
		pool.SetSignerCheck(func(_ *types.Header, addr common.Address) (bool, error) {
			return addr == address, nil
		})

		journalPath := filepath.Join(t.TempDir(), "recheck.rlp")
		tracker := New(journalPath, time.Hour, cfg, pool)
		if err := tracker.Start(); err != nil {
			t.Fatalf("tracker.Start: %v", err)
		}
		defer tracker.Stop()

		// head=31 -> pending=32. Build all 6 permanent CheckSignTxFields failures +
		// 1 transient ErrSignTxFutureBlock (signed block 60 > 32 + 14).
		expired := makeTrackerSignTx(t, signer, 0, 0, common.Hash{0x01})
		badData, _ := types.SignTx(types.NewTransaction(1, common.BlockSignersBinary, common.Big0, 200_000, common.Big0, make([]byte, 100)), signer, key)
		nonZeroVal, _ := types.SignTx(types.NewTransaction(2, common.BlockSignersBinary, big.NewInt(1), 200_000, common.Big0, makeTrackerSignTxData(30, common.Hash{0x02})), signer, key)
		notMerge := makeTrackerSignTx(t, signer, 3, 31, common.Hash{0x03})
		typedSign, _ := types.SignTx(types.NewTx(&types.DynamicFeeTx{
			ChainID: cfg.ChainID, Nonce: 4, To: &common.BlockSignersBinary, Gas: 200_000,
			GasFeeCap: common.Big0, GasTipCap: common.Big0, Value: common.Big0,
			Data: makeTrackerSignTxData(30, common.Hash{0x04}),
		}), signer, key)
		futureSign := makeTrackerSignTx(t, signer, 5, 60, common.Hash{0x05})
		// A signed block number >= 2^64 also reports ErrSignTxFutureBlock, but
		// no head reaches it, so it must be retired rather than kept forever.
		outOfRangeData := append(common.Hex2Bytes(common.HexSignMethod), common.LeftPadBytes(new(big.Int).Lsh(big.NewInt(1), 64).Bytes(), 32)...)
		outOfRangeData = append(outOfRangeData, common.Hash{0x06}.Bytes()...)
		outOfRange, _ := types.SignTx(types.NewTransaction(6, common.BlockSignersBinary, common.Big0, 200_000, common.Big0, outOfRangeData), signer, key)

		tracker.TrackAll([]*types.Transaction{expired, badData, nonZeroVal, notMerge, typedSign, futureSign, outOfRange})

		resubmits := tracker.recheck(true)
		if len(resubmits) != 1 || resubmits[0].Hash() != futureSign.Hash() {
			t.Fatalf("recheck resubmits = %v, want only futureSign %s", resubmits, futureSign.Hash().Hex())
		}
		tracker.mu.Lock()
		_, futureStillTracked := tracker.all[futureSign.Hash()]
		trackedCount := len(tracker.all)
		tracker.mu.Unlock()
		if trackedCount != 1 || !futureStillTracked {
			t.Fatalf("tracker must retire all 6 permanent errors and keep futureSign: count=%d futureStillTracked=%v", trackedCount, futureStillTracked)
		}

		// Calling resubmit with futureSign (which pool rejects with ErrSignTxFutureBlock)
		// MUST NOT prematurely retire futureSign.
		tracker.resubmit(resubmits)
		tracker.mu.Lock()
		_, futureAfterResubmit := tracker.all[futureSign.Hash()]
		tracker.mu.Unlock()
		if !futureAfterResubmit {
			t.Fatal("ErrSignTxFutureBlock must NOT prematurely retire a local sign tx in resubmit")
		}

		// Reloading rotated journal must contain only futureSign.
		reloaded := New(journalPath, time.Hour, cfg, pool)
		if err := reloaded.journal.load(func(txs []*types.Transaction) []error {
			reloaded.TrackAll(txs)
			return nil
		}); err != nil {
			t.Fatalf("reload journal: %v", err)
		}
		reloaded.mu.Lock()
		_, reloadedFuture := reloaded.all[futureSign.Hash()]
		reloadedCount := len(reloaded.all)
		reloaded.mu.Unlock()
		if reloadedCount != 1 || !reloadedFuture {
			t.Fatalf("rotated journal must hold only futureSign: count=%d reloadedFuture=%v", reloadedCount, reloadedFuture)
		}
	})

	t.Run("resubmit retires ErrSpecialTxNotFromSigner while retaining ErrSignTxFutureBlock", func(t *testing.T) {
		cfg := params.TestChainConfig.Clone()
		cfg.TIPSignTxRulesBlock = big.NewInt(0)
		cfg.TIPRandomizeDisableBlock = big.NewInt(1000)

		env := newTestEnvWithConfig(t, 15, 0, "", cfg)
		defer env.close()

		// Address is NOT a signer; pool rejects special txs from it with ErrSpecialTxNotFromSigner.
		env.pool.SetSignerCheck(func(*types.Header, common.Address) (bool, error) {
			return false, nil
		})
		nonce := env.nonce()
		notSignerTx := makeTrackerSignTx(t, env.signer, nonce, 15, common.Hash{0xaa})
		env.tracker.Track(notSignerTx)

		resubmits := env.tracker.recheck(false)
		if len(resubmits) != 1 || resubmits[0].Hash() != notSignerTx.Hash() {
			t.Fatalf("recheck resubmits = %v, want notSignerTx", resubmits)
		}
		env.tracker.resubmit(resubmits)

		env.tracker.mu.Lock()
		trackedCount := len(env.tracker.all)
		_, hasAddr := env.tracker.byAddr[address]
		env.tracker.mu.Unlock()
		if trackedCount != 0 || hasAddr {
			t.Fatalf("resubmit must retire ErrSpecialTxNotFromSigner: count=%d hasAddr=%v", trackedCount, hasAddr)
		}
	})
}

// TestTxTrackerTransientSignerCheckRetainsLocalSpecialTxs verifies that a
// transient signer-snapshot error during resubmit retains valid local sign and
// randomize transactions across resubmit and journal rotation, admits them once
// the snapshot recovers, and still permanently untracks confirmed non-signers.
func TestTxTrackerTransientSignerCheckRetainsLocalSpecialTxs(t *testing.T) {
	cfg := params.TestChainConfig.Clone()
	cfg.XDPoS = testXDPoSConfig(900)
	cfg.TIPSignTxRulesBlock = big.NewInt(0)
	cfg.TIPRandomizeDisableBlock = big.NewInt(1000)

	gspec := &core.Genesis{
		Config:    cfg,
		Alloc:     types.GenesisAlloc{address: {Balance: new(big.Int).Set(funds)}},
		BaseFee:   big.NewInt(params.InitialBaseFee),
		ExtraData: append(append(make([]byte, 32), address.Bytes()...), make([]byte, 65)...),
	}
	signer := types.LatestSigner(cfg)

	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer chain.Stop()

	legacyPool := legacypool.New(legacypool.DefaultConfig, chain)
	pool, err := txpool.New(0, chain, []txpool.SubPool{legacyPool})
	if err != nil {
		t.Fatalf("txpool.New: %v", err)
	}
	defer pool.Close()

	const (
		modeUnavailable int32 = iota
		modeSigner
		modeNonSigner
	)
	var checkMode atomic.Int32
	checkMode.Store(modeUnavailable)

	pool.SetSignerCheck(func(_ *types.Header, addr common.Address) (bool, error) {
		switch checkMode.Load() {
		case modeUnavailable:
			return false, errors.New("transient snapshot unavailable during sync")
		case modeSigner:
			return addr == address, nil
		default:
			return false, nil
		}
	})

	journalPath := filepath.Join(t.TempDir(), "transient.rlp")
	tracker := New(journalPath, time.Hour, cfg, pool)
	pool.SetLocalTracker(tracker)
	if err := tracker.Start(); err != nil {
		t.Fatalf("tracker.Start: %v", err)
	}
	defer tracker.Stop()

	sign0 := makeTrackerSignTx(t, signer, 0, 0, chain.Genesis().Hash())
	randData := append(common.Hex2Bytes(common.HexSetOpening), make([]byte, 32)...)
	rand1, err := types.SignTx(types.NewTransaction(1, common.RandomizeSMCBinary, common.Big0, 200_000, common.Big0, randData), signer, key)
	if err != nil {
		t.Fatalf("sign randomize tx: %v", err)
	}
	tracker.TrackAll([]*types.Transaction{sign0, rand1})

	// Phase 1: transient snapshot error during resubmit + journal rotation keeps both tracked.
	resubmits := tracker.recheck(true)
	if len(resubmits) != 2 {
		t.Fatalf("expected 2 resubmits during transient error, got %d", len(resubmits))
	}
	tracker.resubmit(resubmits)

	tracker.mu.Lock()
	_, signStillTracked := tracker.all[sign0.Hash()]
	_, randStillTracked := tracker.all[rand1.Hash()]
	trackedCount := len(tracker.all)
	tracker.mu.Unlock()
	if trackedCount != 2 || !signStillTracked || !randStillTracked {
		t.Fatalf("transient snapshot error must keep both special txs tracked: count=%d sign=%v rand=%v", trackedCount, signStillTracked, randStillTracked)
	}
	if pool.Has(sign0.Hash()) || pool.Has(rand1.Hash()) {
		t.Fatal("admission must remain fail-closed while snapshot is unavailable")
	}

	// Verify rotated journal retained both txs.
	reloaded := New(journalPath, time.Hour, cfg, pool)
	if err := reloaded.journal.load(func(txs []*types.Transaction) []error {
		reloaded.TrackAll(txs)
		return nil
	}); err != nil {
		t.Fatalf("reload journal after transient error: %v", err)
	}
	reloaded.mu.Lock()
	_, reloadedSign := reloaded.all[sign0.Hash()]
	_, reloadedRand := reloaded.all[rand1.Hash()]
	reloadedCount := len(reloaded.all)
	reloaded.mu.Unlock()
	if reloadedCount != 2 || !reloadedSign || !reloadedRand {
		t.Fatalf("rotated journal lost special txs during transient error: count=%d sign=%v rand=%v", reloadedCount, reloadedSign, reloadedRand)
	}

	// Phase 2: once snapshot recovers, resubmit admits both into the pool.
	checkMode.Store(modeSigner)
	resubmits = tracker.recheck(false)
	if len(resubmits) != 2 {
		t.Fatalf("expected 2 resubmits after snapshot recovery, got %d", len(resubmits))
	}
	tracker.resubmit(resubmits)
	if !pool.Has(sign0.Hash()) || !pool.Has(rand1.Hash()) {
		t.Fatalf("recovered special txs must enter pool: hasSign=%v hasRand=%v", pool.Has(sign0.Hash()), pool.Has(rand1.Hash()))
	}

	// Phase 3: confirmed (false, nil) non-signer still permanently untracks both sign and randomize txs.
	checkMode.Store(modeNonSigner)
	sign2 := makeTrackerSignTx(t, signer, 2, 0, chain.Genesis().Hash())
	rand3, err := types.SignTx(types.NewTransaction(3, common.RandomizeSMCBinary, common.Big0, 200_000, common.Big0, randData), signer, key)
	if err != nil {
		t.Fatalf("sign randomize tx nonce 3: %v", err)
	}
	tracker.TrackAll([]*types.Transaction{sign2, rand3})

	resubmits = tracker.recheck(false)
	if len(resubmits) != 2 {
		t.Fatalf("expected 2 resubmits for non-signer txs, got %d", len(resubmits))
	}
	tracker.resubmit(resubmits)

	tracker.mu.Lock()
	_, sign2Tracked := tracker.all[sign2.Hash()]
	_, rand3Tracked := tracker.all[rand3.Hash()]
	tracker.mu.Unlock()
	if sign2Tracked || rand3Tracked {
		t.Fatalf("confirmed non-signer special txs must be permanently untracked: sign2=%v rand3=%v", sign2Tracked, rand3Tracked)
	}

	// Rotate journal and verify untracked non-signer txs do not come back.
	tracker.recheck(true)
	reloadedAfter := New(journalPath, time.Hour, cfg, pool)
	if err := reloadedAfter.journal.load(func(txs []*types.Transaction) []error {
		reloadedAfter.TrackAll(txs)
		return nil
	}); err != nil {
		t.Fatalf("reload journal after non-signer retirement: %v", err)
	}
	reloadedAfter.mu.Lock()
	_, sign2Reloaded := reloadedAfter.all[sign2.Hash()]
	_, rand3Reloaded := reloadedAfter.all[rand3.Hash()]
	reloadedAfter.mu.Unlock()
	if sign2Reloaded || rand3Reloaded {
		t.Fatalf("retired non-signer special txs returned on journal reload: sign2=%v rand3=%v", sign2Reloaded, rand3Reloaded)
	}
}

// TestAddLocalTracksTransientSignerCheckReject verifies that a local special
// transaction rejected by AddLocal because the signer snapshot could not be
// loaded is tracked as a temporary reject, and is admitted by resubmission once
// the snapshot recovers.
func TestAddLocalTracksTransientSignerCheckReject(t *testing.T) {
	cfg := params.TestChainConfig.Clone()
	cfg.XDPoS = testXDPoSConfig(900)
	cfg.TIPSignTxRulesBlock = big.NewInt(0)
	cfg.TIPRandomizeDisableBlock = big.NewInt(1000)

	gspec := &core.Genesis{
		Config:    cfg,
		Alloc:     types.GenesisAlloc{address: {Balance: new(big.Int).Set(funds)}},
		BaseFee:   big.NewInt(params.InitialBaseFee),
		ExtraData: append(append(make([]byte, 32), address.Bytes()...), make([]byte, 65)...),
	}
	signer := types.LatestSigner(cfg)

	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer chain.Stop()

	legacyPool := legacypool.New(legacypool.DefaultConfig, chain)
	pool, err := txpool.New(0, chain, []txpool.SubPool{legacyPool})
	if err != nil {
		t.Fatalf("txpool.New: %v", err)
	}
	defer pool.Close()

	var snapshotReady atomic.Bool
	pool.SetSignerCheck(func(_ *types.Header, addr common.Address) (bool, error) {
		if !snapshotReady.Load() {
			return false, errors.New("transient snapshot unavailable")
		}
		return addr == address, nil
	})
	tracker := New("", time.Hour, cfg, pool)
	pool.SetLocalTracker(tracker)

	sign0 := makeTrackerSignTx(t, signer, 0, 0, chain.Genesis().Hash())
	err = pool.AddLocal(sign0, true)
	if !errors.Is(err, txpool.ErrSignerCheckUnavailable) {
		t.Fatalf("AddLocal during snapshot outage = %v, want %v", err, txpool.ErrSignerCheckUnavailable)
	}
	if pool.Has(sign0.Hash()) {
		t.Fatal("admission must stay fail-closed while the snapshot is unavailable")
	}
	tracker.mu.Lock()
	_, tracked := tracker.all[sign0.Hash()]
	tracker.mu.Unlock()
	if !tracked {
		t.Fatal("transient signer-check reject must be tracked for resubmission")
	}

	snapshotReady.Store(true)
	tracker.resubmit(tracker.recheck(false))
	if !pool.Has(sign0.Hash()) {
		t.Fatal("tracked sign tx must enter the pool once the snapshot recovers")
	}
}

// TestTxTrackerReorgMinedOrphanSignTxNotResurrected verifies that when a local
// sign(15, H15a) was mined in discarded block H16a and then reorged out to
// H15b->H16b->H17b, LegacyPool.reset untracks sign(15, H15a) via onSpecialEvict
// so TxTracker does not resurrect it and canonical sign(15, H15b) enters cleanly.
func TestTxTrackerReorgMinedOrphanSignTxNotResurrected(t *testing.T) {
	cfg := params.TestChainConfig.Clone()
	cfg.XDPoS = testXDPoSConfig(900)
	cfg.TIPSignTxRulesBlock = big.NewInt(0)
	cfg.TIPRandomizeDisableBlock = big.NewInt(1000)

	gspec := &core.Genesis{
		Config:    cfg,
		Alloc:     types.GenesisAlloc{address: {Balance: new(big.Int).Set(funds)}},
		BaseFee:   big.NewInt(params.InitialBaseFee),
		ExtraData: append(append(make([]byte, 32), address.Bytes()...), make([]byte, 65)...),
	}
	signer := types.LatestSigner(cfg)

	genDB, trunk, _ := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), 14, func(int, *core.BlockGen) {})

	// Fork A: block 15a, followed by block 16a mining sign(15, H15a).
	forkA15, _ := core.GenerateChain(cfg, trunk[len(trunk)-1], ethash.NewFaker(), genDB, 1, func(i int, b *core.BlockGen) {
		b.SetExtra([]byte("forkA-15"))
	})
	block15a := forkA15[0]
	sign15a := makeTrackerSignTx(t, signer, 0, 15, block15a.Hash())

	forkA16, _ := core.GenerateChain(cfg, block15a, ethash.NewFaker(), genDB, 1, func(i int, b *core.BlockGen) {
		b.SetExtra([]byte("forkA-16"))
		b.AddTx(sign15a)
	})
	block16a := forkA16[0]

	// Fork B: blocks 15b->16b->17b (longer chain triggering reorg from 16a to 17b).
	forkB, _ := core.GenerateChain(cfg, trunk[len(trunk)-1], ethash.NewFaker(), genDB, 3, func(i int, b *core.BlockGen) {
		b.SetExtra([]byte("forkB"))
	})
	block15b := forkB[0]

	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer chain.Stop()

	if _, err := chain.InsertChain(trunk); err != nil {
		t.Fatalf("InsertChain trunk: %v", err)
	}

	legacyPool := legacypool.New(legacypool.DefaultConfig, chain)
	pool, err := txpool.New(0, chain, []txpool.SubPool{legacyPool})
	if err != nil {
		t.Fatalf("txpool.New: %v", err)
	}
	defer pool.Close()

	pool.SetSignerCheck(func(_ *types.Header, addr common.Address) (bool, error) {
		return addr == address, nil
	})
	journalPath := filepath.Join(t.TempDir(), "reorg-mined-orphan.rlp")
	tracker := New(journalPath, time.Hour, cfg, pool)
	pool.SetLocalTracker(tracker)
	if err := tracker.Start(); err != nil {
		t.Fatalf("tracker.Start: %v", err)
	}
	defer tracker.Stop()

	// Import 15a and submit local sign(15, H15a) at nonce 0.
	if _, err := chain.InsertChain(types.Blocks{block15a}); err != nil {
		t.Fatalf("InsertChain 15a: %v", err)
	}
	if err := pool.Sync(); err != nil {
		t.Fatalf("pool.Sync 15a: %v", err)
	}
	if err := pool.AddLocal(sign15a, true); err != nil {
		t.Fatalf("AddLocal sign15a: %v", err)
	}

	// Import 16a mining sign15a (pool removes it on Forward; tracker still holds it).
	if _, err := chain.InsertChain(types.Blocks{block16a}); err != nil {
		t.Fatalf("InsertChain 16a: %v", err)
	}
	if err := pool.Sync(); err != nil {
		t.Fatalf("pool.Sync 16a: %v", err)
	}
	if pool.Has(sign15a.Hash()) {
		t.Fatal("sign15a should be removed from pool after being mined in 16a")
	}

	// Reorg from 16a to 17b (discarding 16a and 15a).
	if _, err := chain.InsertChain(forkB); err != nil {
		t.Fatalf("InsertChain forkB: %v", err)
	}
	if err := pool.Sync(); err != nil {
		t.Fatalf("pool.Sync forkB: %v", err)
	}
	if pool.Has(sign15a.Hash()) {
		t.Fatal("reset must not reinject orphaned sign15a")
	}

	// reset() must have untracked sign15a via onSpecialEvict.
	tracker.mu.Lock()
	trackedCount := len(tracker.all)
	_, hasAddr := tracker.byAddr[address]
	tracker.mu.Unlock()
	if trackedCount != 0 || hasAddr {
		t.Fatalf("orphaned sign15a mined in discarded block must be untracked: count=%d hasAddr=%v", trackedCount, hasAddr)
	}

	// Recheck + resubmit + journal rotation must NOT resurrect sign15a.
	resubmits := tracker.recheck(true)
	if len(resubmits) != 0 {
		t.Fatalf("recheck must not resurrect orphaned sign15a, got %d resubmits", len(resubmits))
	}
	tracker.resubmit(resubmits)
	if pool.Has(sign15a.Hash()) {
		t.Fatal("orphaned sign15a was resurrected into pool by TxTracker")
	}

	// Canonical sign(15, H15b) at nonce 0 enters LegacyPool cleanly.
	sign15b := makeTrackerSignTx(t, signer, 0, 15, block15b.Hash())
	if err := pool.AddLocal(sign15b, true); err != nil {
		t.Fatalf("canonical sign15b rejected: %v", err)
	}
	if !pool.Has(sign15b.Hash()) {
		t.Fatal("canonical sign15b must be present in pool")
	}
	tracker.mu.Lock()
	_, canonicalTracked := tracker.all[sign15b.Hash()]
	trackedCount = len(tracker.all)
	tracker.mu.Unlock()
	if trackedCount != 1 || !canonicalTracked {
		t.Fatalf("tracker must hold only canonical sign15b: count=%d tracked=%v", trackedCount, canonicalTracked)
	}
}

// TestTxTrackerHeadRewindFutureBlockSignTxRetainedAndResubmitted verifies that
// when a head rewind causes dropInvalidSpecialTxs to drop a local sign tx for
// core.ErrSignTxFutureBlock, it is removed from LegacyPool without being
// untracked from TxTracker, and is resubmitted cleanly once the head advances.
func TestTxTrackerHeadRewindFutureBlockSignTxRetainedAndResubmitted(t *testing.T) {
	cfg := params.TestChainConfig.Clone()
	cfg.XDPoS = testXDPoSConfig(900)
	cfg.TIPSignTxRulesBlock = big.NewInt(0)
	cfg.TIPRandomizeDisableBlock = big.NewInt(1000)

	gspec := &core.Genesis{
		Config:    cfg,
		Alloc:     types.GenesisAlloc{address: {Balance: new(big.Int).Set(funds)}},
		BaseFee:   big.NewInt(params.InitialBaseFee),
		ExtraData: append(append(make([]byte, 32), address.Bytes()...), make([]byte, 65)...),
	}
	signer := types.LatestSigner(cfg)

	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer chain.Stop()

	_, blocks, _ := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), 15, func(int, *core.BlockGen) {})
	if _, err := chain.InsertChain(blocks); err != nil {
		t.Fatalf("InsertChain: %v", err)
	}

	legacyPool := legacypool.New(legacypool.DefaultConfig, chain)
	pool, err := txpool.New(0, chain, []txpool.SubPool{legacyPool})
	if err != nil {
		t.Fatalf("txpool.New: %v", err)
	}
	defer pool.Close()

	pool.SetSignerCheck(func(_ *types.Header, addr common.Address) (bool, error) {
		return addr == address, nil
	})
	tracker := New("", time.Hour, cfg, pool)
	pool.SetLocalTracker(tracker)

	// Submit sign(30) while head=15 (pending=16, lookahead limit 16+14=30 -> valid).
	sign30 := makeTrackerSignTx(t, signer, 0, 30, common.HexToHash("0x30"))
	if err := pool.AddLocal(sign30, true); err != nil {
		t.Fatalf("AddLocal sign(30): %v", err)
	}
	if !pool.Has(sign30.Hash()) {
		t.Fatal("sign(30) should be in pool at head=15")
	}

	// Rewind head to 14 (pending=15 -> lookahead limit 29 < 30 -> ErrSignTxFutureBlock).
	if err := chain.SetHead(14); err != nil {
		t.Fatalf("SetHead(14): %v", err)
	}
	if err := pool.Sync(); err != nil {
		t.Fatalf("pool.Sync after rewind: %v", err)
	}
	if pool.Has(sign30.Hash()) {
		t.Fatal("sign(30) should be dropped from LegacyPool after head rewind")
	}

	// Must remain tracked in TxTracker (not retired via onSpecialEvict).
	tracker.mu.Lock()
	_, stillTracked := tracker.all[sign30.Hash()]
	tracker.mu.Unlock()
	if !stillTracked {
		t.Fatal("ErrSignTxFutureBlock drop in dropInvalidSpecialTxs must NOT untrack sign(30) from TxTracker")
	}

	// A resubmit attempt while head is still 14 must also leave sign(30) tracked.
	resubmits := tracker.recheck(false)
	if len(resubmits) != 1 || resubmits[0].Hash() != sign30.Hash() {
		t.Fatalf("expected sign(30) in recheck at head=14, got %v", resubmits)
	}
	tracker.resubmit(resubmits)
	if pool.Has(sign30.Hash()) {
		t.Fatal("sign(30) should still be rejected at head=14")
	}
	tracker.mu.Lock()
	_, stillTracked = tracker.all[sign30.Hash()]
	tracker.mu.Unlock()
	if !stillTracked {
		t.Fatal("resubmit ErrSignTxFutureBlock must retain sign(30) in TxTracker")
	}

	// Advance head back to 15 (pending=16 -> lookahead limit 30): TxTracker resubmits cleanly.
	if _, err := chain.InsertChain(blocks[14:15]); err != nil {
		t.Fatalf("re-insert block 15: %v", err)
	}
	if err := pool.Sync(); err != nil {
		t.Fatalf("pool.Sync after advancing head: %v", err)
	}
	resubmits = tracker.recheck(false)
	if len(resubmits) != 1 || resubmits[0].Hash() != sign30.Hash() {
		t.Fatalf("expected sign(30) in recheck at head=15, got %v", resubmits)
	}
	tracker.resubmit(resubmits)
	if !pool.Has(sign30.Hash()) {
		t.Fatal("sign(30) must re-enter LegacyPool once head advances back to 15")
	}
}

// TestTxTrackerOutOfRangeSignTxRetiredAtFork verifies that a local sign tx
// whose signed block number does not fit in a uint64, admitted before
// TIPSignTxRules, is retired from the tracker when the fork evicts it: no head
// ever reaches that block, so it must not be resubmitted or journaled forever.
func TestTxTrackerOutOfRangeSignTxRetiredAtFork(t *testing.T) {
	cfg := params.TestChainConfig.Clone()
	cfg.XDPoS = testXDPoSConfig(900)
	cfg.TIPSignTxRulesBlock = big.NewInt(5)
	cfg.TIPRandomizeDisableBlock = big.NewInt(1000)

	gspec := &core.Genesis{
		Config:    cfg,
		Alloc:     types.GenesisAlloc{address: {Balance: new(big.Int).Set(funds)}},
		BaseFee:   big.NewInt(params.InitialBaseFee),
		ExtraData: append(append(make([]byte, 32), address.Bytes()...), make([]byte, 65)...),
	}
	signer := types.LatestSigner(cfg)

	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer chain.Stop()
	_, blocks, _ := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), 5, func(int, *core.BlockGen) {})

	legacyPool := legacypool.New(legacypool.DefaultConfig, chain)
	pool, err := txpool.New(0, chain, []txpool.SubPool{legacyPool})
	if err != nil {
		t.Fatalf("txpool.New: %v", err)
	}
	defer pool.Close()

	pool.SetSignerCheck(func(_ *types.Header, addr common.Address) (bool, error) {
		return addr == address, nil
	})
	tracker := New("", time.Hour, cfg, pool)
	pool.SetLocalTracker(tracker)

	data := append(common.Hex2Bytes(common.HexSignMethod), common.LeftPadBytes(new(big.Int).Lsh(big.NewInt(1), 64).Bytes(), 32)...)
	data = append(data, common.Hash{0x01}.Bytes()...)
	outOfRange, err := types.SignTx(types.NewTransaction(0, common.BlockSignersBinary, common.Big0, 200_000, common.Big0, data), signer, key)
	if err != nil {
		t.Fatalf("sign out-of-range sign tx: %v", err)
	}
	// head=0 -> pending=1, before TIPSignTxRules: the field rules do not apply yet.
	if err := pool.AddLocal(outOfRange, true); err != nil {
		t.Fatalf("AddLocal before fork: %v", err)
	}
	if !pool.Has(outOfRange.Hash()) {
		t.Fatal("out-of-range sign tx should be pooled before TIPSignTxRules")
	}

	// head=5 -> pending=6, past the fork: the reset sweep evicts it.
	if _, err := chain.InsertChain(blocks); err != nil {
		t.Fatalf("InsertChain: %v", err)
	}
	if err := pool.Sync(); err != nil {
		t.Fatalf("pool.Sync: %v", err)
	}
	if pool.Has(outOfRange.Hash()) {
		t.Fatal("out-of-range sign tx must be evicted once TIPSignTxRules applies")
	}
	tracker.mu.Lock()
	_, stillTracked := tracker.all[outOfRange.Hash()]
	tracker.mu.Unlock()
	if stillTracked {
		t.Fatal("eviction of an out-of-range sign tx must retire it from the tracker")
	}
	if resubmits := tracker.recheck(false); len(resubmits) != 0 {
		t.Fatalf("recheck must not resubmit a retired out-of-range sign tx, got %d", len(resubmits))
	}
}
