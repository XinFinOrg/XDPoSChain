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

package legacypool

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/txpool"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// setupQueueLimitPool creates a pool with a custom per-account queue limit.
func setupQueueLimitPool(t testing.TB, accountQueue uint64) *LegacyPool {
	t.Helper()

	return setupQueueAdmissionPool(t, accountQueue, testTxPoolConfig.GlobalSlots, testTxPoolConfig.GlobalQueue)
}

// newQueueLimitPool creates a pool with a custom per-account queue limit and
// leaves closing it to the caller.
func newQueueLimitPool(t testing.TB, accountQueue uint64) *LegacyPool {
	t.Helper()

	return newQueueAdmissionPool(t, accountQueue, testTxPoolConfig.GlobalSlots, testTxPoolConfig.GlobalQueue)
}

// setupQueueAdmissionPool creates a pool with custom per-account and global
// limits.
func setupQueueAdmissionPool(t testing.TB, accountQueue, globalSlots, globalQueue uint64) *LegacyPool {
	t.Helper()

	pool := newQueueAdmissionPool(t, accountQueue, globalSlots, globalQueue)
	t.Cleanup(func() {
		if err := validatePoolInternals(pool); err != nil {
			t.Errorf("pool internals: %v", err)
		}
		pool.Close()
	})
	return pool
}

// newQueueAdmissionPool creates a pool with custom per-account and global
// limits without registering a cleanup; the caller must close it.
func newQueueAdmissionPool(t testing.TB, accountQueue, globalSlots, globalQueue uint64) *LegacyPool {
	t.Helper()

	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	blockchain := newTestBlockChain(params.TestChainConfig, 1000000, statedb, new(event.Feed))

	config := testTxPoolConfig
	config.AccountQueue = accountQueue
	config.GlobalSlots = globalSlots
	config.GlobalQueue = globalQueue

	pool := New(config, blockchain)
	if err := pool.Init(config.PriceLimit, blockchain.CurrentBlock(), newReserver()); err != nil {
		t.Fatalf("failed to init pool: %v", err)
	}
	<-pool.initDoneCh

	return pool
}

func fundedKey(t testing.TB, pool *LegacyPool) *ecdsa.PrivateKey {
	t.Helper()

	key, _ := crypto.GenerateKey()
	testAddBalance(pool, crypto.PubkeyToAddress(key.PublicKey), big.NewInt(1_000_000_000_000_000))
	return key
}

// addLockedForTest runs the admission path on a batch without triggering the
// pool maintenance loop, so a test can inspect the queue the batch produced.
func addLockedForTest(t *testing.T, pool *LegacyPool, txs types.Transactions) []error {
	t.Helper()

	errs := make([]error, len(txs))
	pool.mu.Lock()
	pool.addTxsLocked(txs, errs, true)
	pool.mu.Unlock()
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internals: %v", err)
	}
	return errs
}

// unaffordableTransaction signs a transaction at the given nonce that spends
// more than the funded balance, so the stateful validation rejects it and the
// gap the batch was going to fill stays open.
func unaffordableTransaction(t testing.TB, key *ecdsa.PrivateKey, nonce uint64) *types.Transaction {
	t.Helper()

	tx, err := types.SignTx(
		types.NewTransaction(nonce, common.Address{}, big.NewInt(2_000_000_000_000_000), 100000, big.NewInt(300000000), nil),
		types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign transaction: %v", err)
	}
	return tx
}

// checkQueueAdmissionResults verifies the invariant a batch must keep: every
// transaction it reports as accepted is in the pool, unless a later candidate
// of the same sender and nonce was accepted and replaced it, and every
// transaction it reports as rejected is not. A transaction that silently
// disappeared fails the check.
func checkQueueAdmissionResults(t *testing.T, pool *LegacyPool, batch types.Transactions, errs []error) {
	t.Helper()

	type slot struct {
		sender common.Address
		nonce  uint64
	}
	// accepted holds the sender and nonce pairs a later candidate of the batch
	// got accepted at, so an earlier candidate at the same slot was replaced.
	accepted := make(map[slot]bool, len(batch))
	for i := len(batch) - 1; i >= 0; i-- {
		tx := batch[i]
		from, _ := types.Sender(pool.signer, tx)
		key := slot{from, tx.Nonce()}
		pooled := pool.all.Get(tx.Hash()) != nil
		switch {
		case accepted[key]:
			if pooled {
				t.Fatalf("nonce %d: replaced by a later candidate but still pooled", tx.Nonce())
			}
		case errs[i] == nil && !pooled:
			t.Fatalf("nonce %d: reported as accepted but not pooled", tx.Nonce())
		case errs[i] != nil && pooled:
			t.Fatalf("nonce %d: rejected (%v) but still pooled", tx.Nonce(), errs[i])
		}
		if errs[i] == nil {
			accepted[key] = true
		}
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internals: %v", err)
	}
}

// Tests that a burst of executable transactions is admitted in full even when
// it is longer than AccountQueue: during the batch they still sit in the queue,
// but each one fills or extends the run from the pending nonce.
func TestQueueAdmissionAllowsExecutableBurst(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 2)
	key := fundedKey(t, pool)

	// The burst is longer than AccountQueue: at admission every transaction
	// fills or extends the contiguous run from the pending nonce, so only the
	// gapped part counts against the queue limit.
	txs := make(types.Transactions, 0, 10)
	for nonce := uint64(0); nonce < 10; nonce++ {
		txs = append(txs, pricedTransaction(nonce, 100000, big.NewInt(300000000), key))
	}
	for i, err := range pool.Add(txs, true) {
		if err != nil {
			t.Fatalf("tx %d rejected: %v", i, err)
		}
	}
	if pending, queued := pool.Stats(); pending != len(txs) || queued != 0 {
		t.Fatalf("pool stats = (%d pending, %d queued), want (%d, 0)", pending, queued, len(txs))
	}
}

// Tests an out-of-order burst: 100 transactions added in reverse nonce order
// carry their own gap filler, so the batch produces one executable run and
// promotion takes it in full. AccountQueue bounds the future queue, not the
// executable run.
func TestQueueAdmissionReverseBurstKeepsExecutableRun(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 64)
	key := fundedKey(t, pool)

	txs := make(types.Transactions, 0, 100)
	for nonce := 99; nonce >= 0; nonce-- {
		txs = append(txs, pricedTransaction(uint64(nonce), 100000, big.NewInt(300000000), key))
	}
	for i, err := range pool.Add(txs, true) {
		if err != nil {
			t.Fatalf("tx %d (nonce %d) rejected: %v", i, 99-i, err)
		}
	}
	if pending, queued := pool.Stats(); pending != 100 || queued != 0 {
		t.Fatalf("pool stats = (%d pending, %d queued), want (100, 0)", pending, queued)
	}
	if got := pool.all.Count(); got != 100 {
		t.Fatalf("total transaction mismatch: have %d, want 100", got)
	}
}

// Tests that a transaction that fills the gap at the head of a full queue is
// admitted: it is executable and unblocks the whole queue.
func TestQueueAdmissionAllowsGapFill(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)

	for nonce := uint64(1); nonce <= 4; nonce++ {
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, big.NewInt(300000000), key)); err != nil {
			t.Fatalf("tx %d: failed to add transaction: %v", nonce, err)
		}
	}
	if err := pool.addRemoteSync(pricedTransaction(0, 100000, big.NewInt(300000000), key)); err != nil {
		t.Fatalf("gap filler rejected: %v", err)
	}
	if pending, queued := pool.Stats(); pending != 5 || queued != 0 {
		t.Fatalf("pool stats = (%d pending, %d queued), want (5, 0)", pending, queued)
	}
}

// Tests that replacing a queued transaction is admitted even when the queue is
// at its limit, because it does not grow the queue.
func TestQueueAdmissionAllowsReplacement(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)

	price := big.NewInt(300000000)
	for nonce := uint64(1); nonce <= 4; nonce++ {
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, price, key)); err != nil {
			t.Fatalf("tx %d: failed to add transaction: %v", nonce, err)
		}
	}
	replacement := pricedTransaction(1, 100000, new(big.Int).Mul(price, big.NewInt(2)), key)
	if err := pool.addRemoteSync(replacement); err != nil {
		t.Fatalf("replacement rejected: %v", err)
	}
	list, _ := pool.queue.get(crypto.PubkeyToAddress(key.PublicKey))
	if list.Len() != 4 {
		t.Fatalf("queue size mismatch: have %d, want %d", list.Len(), 4)
	}
}

// Tests that the admission bound is per account: a full queue for one sender
// does not reject another sender.
func TestQueueAdmissionPerAccount(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	full := fundedKey(t, pool)
	other := fundedKey(t, pool)

	for nonce := uint64(1); nonce <= 4; nonce++ {
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, big.NewInt(300000000), full)); err != nil {
			t.Fatalf("tx %d: failed to add transaction: %v", nonce, err)
		}
	}
	if err := pool.addRemoteSync(pricedTransaction(1, 100000, big.NewInt(300000000), other)); err != nil {
		t.Fatalf("second account rejected: %v", err)
	}
}

// Tests that a gap filler below the highest queued nonce is admitted into a
// full queue by evicting the highest nonce, so an account whose transactions
// arrive out of order keeps moving instead of stalling behind a gap.
func TestQueueAdmissionEvictsHighestForGapFiller(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)

	for nonce := uint64(2); nonce <= 5; nonce++ {
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, big.NewInt(300000000), key)); err != nil {
			t.Fatalf("tx %d: failed to add transaction: %v", nonce, err)
		}
	}
	if err := pool.addRemoteSync(pricedTransaction(1, 100000, big.NewInt(300000000), key)); err != nil {
		t.Fatalf("gap filler rejected: %v", err)
	}
	list, _ := pool.queue.get(crypto.PubkeyToAddress(key.PublicKey))
	if list.Len() != 4 {
		t.Fatalf("queue size mismatch: have %d, want %d", list.Len(), 4)
	}
	if !list.Contains(1) {
		t.Fatalf("gap filler was not queued")
	}
	if list.Contains(5) {
		t.Fatalf("highest nonce was not evicted")
	}
	if pool.all.Count() != 4 {
		t.Fatalf("total transaction mismatch: have %d, want %d", pool.all.Count(), 4)
	}
	if err := pool.addRemoteSync(pricedTransaction(0, 100000, big.NewInt(300000000), key)); err != nil {
		t.Fatalf("head nonce rejected: %v", err)
	}
	if pending, queued := pool.Stats(); pending != 5 || queued != 0 {
		t.Fatalf("pool stats = (%d pending, %d queued), want (5, 0)", pending, queued)
	}
}

// Tests that a transaction above everything queued is still refused when the
// queue is full: the promote-time trim would have dropped it as the highest
// nonce, so the caller observes the rejection instead.
func TestQueueAdmissionRejectsNonceAboveQueue(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)

	for nonce := uint64(1); nonce <= 4; nonce++ {
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, big.NewInt(300000000), key)); err != nil {
			t.Fatalf("tx %d: failed to add transaction: %v", nonce, err)
		}
	}
	err := pool.addRemoteSync(pricedTransaction(9, 100000, big.NewInt(300000000), key))
	if !errors.Is(err, txpool.ErrAccountLimitExceeded) {
		t.Fatalf("tx above the queue: err = %v, want %v", err, txpool.ErrAccountLimitExceeded)
	}
	list, _ := pool.queue.get(crypto.PubkeyToAddress(key.PublicKey))
	if list.Len() != 4 {
		t.Fatalf("queue size mismatch: have %d, want %d", list.Len(), 4)
	}
	if !list.Contains(4) {
		t.Fatalf("accepted transaction at nonce 4 was evicted")
	}
	if pool.all.Count() != 4 {
		t.Fatalf("total transaction mismatch: have %d, want %d", pool.all.Count(), 4)
	}
}

// Tests that a transaction refused by the admission bound is still validated: a
// permanent state failure has to reach the submitter as such, because the local
// tracker treats the capacity error as temporary, journals the transaction and
// the submitting RPC reports success. Only a valid transaction is refused for
// lack of room.
func TestQueueAdmissionValidatesRejectedTx(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	for nonce := uint64(2); nonce <= 5; nonce++ {
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, big.NewInt(300000000), key)); err != nil {
			t.Fatalf("tx %d: failed to add transaction: %v", nonce, err)
		}
	}
	// The value alone spends the whole balance, so add would reject the
	// transaction with a permanent error.
	unaffordable, err := types.SignTx(
		types.NewTransaction(9, common.Address{}, big.NewInt(1_000_000_000_000_000), 100000, big.NewInt(300000000), nil),
		types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign transaction: %v", err)
	}
	if err := pool.addRemoteSync(unaffordable); !errors.Is(err, core.ErrInsufficientFunds) {
		t.Fatalf("unaffordable tx above the queue: err = %v, want %v", err, core.ErrInsufficientFunds)
	}
	list, _ := pool.queue.get(addr)
	if list.Len() != 4 {
		t.Fatalf("queue size mismatch: have %d, want %d", list.Len(), 4)
	}
	if pool.all.Count() != 4 {
		t.Fatalf("total transaction mismatch: have %d, want %d", pool.all.Count(), 4)
	}
	// A valid transaction above the queue is still refused for lack of room.
	err = pool.addRemoteSync(pricedTransaction(9, 100000, big.NewInt(300000000), key))
	if !errors.Is(err, txpool.ErrAccountLimitExceeded) {
		t.Fatalf("valid tx above the queue: err = %v, want %v", err, txpool.ErrAccountLimitExceeded)
	}
}

// Tests that a batch is still allowed to fill the head gap and the nonces above
// it: both the gap filler and the extender are promoted after the batch.
func TestQueueAdmissionAllowsInBatchGapFill(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)

	for nonce := uint64(2); nonce <= 5; nonce++ {
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, big.NewInt(300000000), key)); err != nil {
			t.Fatalf("tx %d: failed to add transaction: %v", nonce, err)
		}
	}
	batch := types.Transactions{
		pricedTransaction(0, 100000, big.NewInt(300000000), key),
		pricedTransaction(1, 100000, big.NewInt(300000000), key),
	}
	for i, err := range pool.Add(batch, true) {
		if err != nil {
			t.Fatalf("tx %d rejected: %v", i, err)
		}
	}
	if pending, queued := pool.Stats(); pending != 6 || queued != 0 {
		t.Fatalf("pool stats = (%d pending, %d queued), want (6, 0)", pending, queued)
	}
}

// Tests that one batch of consecutive gapped nonces cannot use its own growth
// to widen the admission window past AccountQueue.
func TestQueueAdmissionBatchDoesNotGrowPastLimit(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)

	for nonce := uint64(7); nonce <= 10; nonce++ {
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, big.NewInt(300000000), key)); err != nil {
			t.Fatalf("tx %d: failed to add transaction: %v", nonce, err)
		}
	}
	gapped := make(types.Transactions, 0, 6)
	for nonce := uint64(1); nonce <= 6; nonce++ {
		gapped = append(gapped, pricedTransaction(nonce, 100000, big.NewInt(300000000), key))
	}
	for i, err := range pool.Add(gapped, true) {
		nonce := uint64(i + 1)
		if nonce <= 4 {
			if err != nil {
				t.Fatalf("tx %d rejected: %v", nonce, err)
			}
			continue
		}
		if !errors.Is(err, txpool.ErrAccountLimitExceeded) {
			t.Fatalf("tx %d: err = %v, want %v", nonce, err, txpool.ErrAccountLimitExceeded)
		}
	}
	list, _ := pool.queue.get(crypto.PubkeyToAddress(key.PublicKey))
	if list.Len() != 4 {
		t.Fatalf("queue size mismatch: have %d, want %d", list.Len(), 4)
	}
	for nonce := uint64(1); nonce <= 4; nonce++ {
		if !list.Contains(nonce) {
			t.Fatalf("accepted transaction at nonce %d was evicted", nonce)
		}
	}
	if pool.all.Count() != 4 {
		t.Fatalf("total transaction mismatch: have %d, want %d", pool.all.Count(), 4)
	}
}

// Tests that a batch may deliver the executable nonces and a higher nonce
// before the transaction that closes the gap. The executable prefix is promoted
// right after the batch, so it must not count against AccountQueue.
func TestQueueAdmissionBatchOutOfOrderExecutablePrefix(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)

	nonces := []uint64{0, 1, 2, 3, 5, 4}
	batch := make(types.Transactions, 0, len(nonces))
	for _, nonce := range nonces {
		batch = append(batch, pricedTransaction(nonce, 100000, big.NewInt(300000000), key))
	}
	for i, err := range pool.Add(batch, true) {
		if err != nil {
			t.Fatalf("tx %d: rejected: %v", nonces[i], err)
		}
	}
	if pending, queued := pool.Stats(); pending != 6 || queued != 0 {
		t.Fatalf("pool stats = (%d pending, %d queued), want (6, 0)", pending, queued)
	}
}

// Tests that admission counts the capacity the projected run frees when it is
// promoted: the batch fills the executable prefix and carries two gapped
// transactions above it, which fit once the prefix is gone.
func TestQueueAdmissionProjectedRunFreesCapacity(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 2)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	// Nonce 0 arrives last, so while 4 and 5 are admitted the queue still looks
	// full: 1 and 2 are queued and nonce 0 is only a candidate of the batch.
	// Promoting 0, 1 and 2 empties the queue, and 4 and 5 fit exactly.
	nonces := []uint64{1, 2, 4, 5, 0}
	batch := make(types.Transactions, 0, len(nonces))
	for _, nonce := range nonces {
		batch = append(batch, pricedTransaction(nonce, 100000, big.NewInt(300000000), key))
	}
	errs := pool.Add(batch, true)
	for i, err := range errs {
		if err != nil {
			t.Fatalf("tx %d rejected: %v", batch[i].Nonce(), err)
		}
	}
	checkQueueAdmissionResults(t, pool, batch, errs)
	if pending, queued := pool.Stats(); pending != 3 || queued != 2 {
		t.Fatalf("pool stats = (%d pending, %d queued), want (3, 2)", pending, queued)
	}
	list, ok := pool.queue.get(addr)
	if !ok || list.Len() != 2 || !list.Contains(4) || !list.Contains(5) {
		t.Fatalf("queue mismatch: want the gapped transactions at nonce 4 and 5")
	}
}

// Tests that a transaction rejected by a later validation step does not evict
// the queued transaction that was only going to make room for it.
func TestQueueAdmissionKeepsVictimWhenAddFails(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	for nonce := uint64(2); nonce <= 5; nonce++ {
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, big.NewInt(300000000), key)); err != nil {
			t.Fatalf("tx %d: failed to add transaction: %v", nonce, err)
		}
	}
	// The value alone exceeds the funded balance, so the stateful balance
	// check inside add rejects the transaction after admission accepted it.
	tx, err := types.SignTx(
		types.NewTransaction(1, common.Address{}, big.NewInt(1_000_000_000_000_000), 100000, big.NewInt(300000000), nil),
		types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign transaction: %v", err)
	}
	if err := pool.addRemoteSync(tx); !errors.Is(err, core.ErrInsufficientFunds) {
		t.Fatalf("gap filler error mismatch: have %v, want %v", err, core.ErrInsufficientFunds)
	}
	list, _ := pool.queue.get(addr)
	if list.Len() != 4 {
		t.Fatalf("queue size mismatch: have %d, want %d", list.Len(), 4)
	}
	if !list.Contains(5) {
		t.Fatalf("nonce 5 was evicted by a rejected insertion")
	}
	if pool.all.Count() != 4 {
		t.Fatalf("total transaction mismatch: have %d, want %d", pool.all.Count(), 4)
	}
}

// Tests that the saved victim is only evicted when the account queue is still
// over the bound after insertion: a globally full pool may already have
// discarded another queued transaction while making room for the gap filler.
func TestQueueAdmissionRechecksQueueAfterEviction(t *testing.T) {
	t.Parallel()

	// Two executable slots plus four queued slots: the account queue fills the
	// global queue on its own, and admitting one more transaction overflows the
	// pool.
	pool := setupQueueAdmissionPool(t, 4, 2, 4)
	key := fundedKey(t, pool)
	other := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	// Queue nonces 2..5 with increasing prices, so the globally full pool
	// discards the cheapest one (nonce 2) when the gap filler is admitted.
	for nonce := uint64(2); nonce <= 5; nonce++ {
		price := big.NewInt(300000000 + int64(nonce))
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, price, key)); err != nil {
			t.Fatalf("tx %d: failed to add transaction: %v", nonce, err)
		}
	}
	// Fill the remaining global slots with executable transactions.
	for nonce := uint64(0); nonce < 2; nonce++ {
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, big.NewInt(500000000), other)); err != nil {
			t.Fatalf("filler tx %d: failed to add transaction: %v", nonce, err)
		}
	}
	if err := pool.addRemoteSync(pricedTransaction(1, 100000, big.NewInt(400000000), key)); err != nil {
		t.Fatalf("gap filler rejected: %v", err)
	}
	list, _ := pool.queue.get(addr)
	if list.Len() != 4 {
		t.Fatalf("queue size mismatch: have %d, want %d", list.Len(), 4)
	}
	if !list.Contains(1) {
		t.Fatalf("gap filler was not queued")
	}
	if !list.Contains(5) {
		t.Fatalf("victim was evicted twice")
	}
	if list.Contains(2) {
		t.Fatalf("globally full pool did not discard the cheapest queued transaction")
	}
	if pool.all.Count() != 6 {
		t.Fatalf("total transaction mismatch: have %d, want %d", pool.all.Count(), 6)
	}
}

// Tests that a transaction admitted below the highest queued nonce survives the
// insertion even when a globally full pool discards the executable prefix of its
// own account. The prefix is what the admission decision discounted, so losing
// it pushes the queue over AccountQueue again; the trim must evict transactions
// accepted earlier instead of reversing the admission decision.
func TestQueueAdmissionKeepsAdmittedWhenPrefixEvicted(t *testing.T) {
	t.Parallel()

	// One executable slot plus four queued slots: the batch fills the pool and
	// the last transaction makes the pool discard the cheapest one, nonce 0.
	pool := setupQueueAdmissionPool(t, 4, 1, 4)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	// Nonce 0 makes the queue executable and 9 lifts its maximum, so the last
	// transaction, nonce 6, is admitted below the highest queued nonce once the
	// gapped part has reached the bound.
	nonces := []uint64{0, 9, 3, 4, 5, 6}
	batch := make(types.Transactions, 0, len(nonces))
	for _, nonce := range nonces {
		// Increasing prices: nonce 0 is the cheapest, nonce 9 the priciest.
		price := big.NewInt(300000000 + int64(nonce)*1000000)
		batch = append(batch, pricedTransaction(nonce, 100000, price, key))
	}
	// The last insertion discards nonce 0 to make room in the full pool, which
	// breaks the executable run and pushes the queue over the bound: the interim
	// trim then withdraws nonce 9, the highest accepted above the one just
	// admitted, and has to report it. Nonce 0 was inserted and then discarded by
	// the global bound, so its submitter learns about it too.
	errs := pool.Add(batch, true)
	for i, tx := range batch {
		switch nonce := tx.Nonce(); nonce {
		case 0, 9:
			if !errors.Is(errs[i], txpool.ErrAccountLimitExceeded) {
				t.Fatalf("nonce %d: err = %v, want %v", nonce, errs[i], txpool.ErrAccountLimitExceeded)
			}
		default:
			if errs[i] != nil {
				t.Fatalf("nonce %d: rejected: %v", nonce, errs[i])
			}
		}
	}
	if pool.all.Get(batch[0].Hash()) != nil {
		t.Fatal("globally full pool did not discard the cheapest transaction")
	}
	list, ok := pool.queue.get(addr)
	if !ok || !list.Contains(6) {
		t.Fatalf("admitted transaction at nonce 6 was evicted")
	}
	if list.Contains(9) {
		t.Fatalf("trim victim at nonce 9 is still queued")
	}
	if list.Len() != 4 {
		t.Fatalf("queue size mismatch: have %d, want %d", list.Len(), 4)
	}
	if nonce := pool.pendingNonces.get(addr); nonce != 0 {
		t.Fatalf("pending nonce = %d, want 0", nonce)
	}
}

// Tests that queued transactions already covered by a pending transaction at
// the same nonce do not consume future-queue capacity. A signer special
// transaction can take a pending nonce while the ordinary transaction at that
// nonce is still queued; without pruning, the dead entry pushes the admission
// bound over the limit and rejects a valid future transaction.
func TestQueueAdmissionPrunesStaleQueued(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	// Nonce 2 is superseded by a pending transaction at the same nonce, so the
	// gapped part is nonce 3 and the future transactions 5..7.
	stale := pricedTransaction(2, 100000, big.NewInt(300000000), key)
	pendingTx := pricedTransaction(2, 100000, big.NewInt(400000000), key)
	queuedTxs := []*types.Transaction{
		stale,
		pricedTransaction(3, 100000, big.NewInt(300000000), key),
		pricedTransaction(5, 100000, big.NewInt(300000000), key),
		pricedTransaction(6, 100000, big.NewInt(300000000), key),
		pricedTransaction(7, 100000, big.NewInt(300000000), key),
	}

	pool.mu.Lock()
	queued := newList(false)
	for _, tx := range queuedTxs {
		queued.Add(tx, 0)
		pool.all.Add(tx)
		pool.priced.Put(tx)
	}
	pool.queue.queued[addr] = queued
	pool.queue.beats[addr] = time.Now()

	pending := newList(true)
	pending.Add(pendingTx, 0)
	pool.all.Add(pendingTx)
	pool.priced.Put(pendingTx)
	pool.pending[addr] = pending
	pool.pendingNonces.set(addr, 3)
	pool.mu.Unlock()

	// The stale entry would make len(queue)-run == 4 and reject nonce 8; after
	// pruning, the gapped part is 3 and still fits AccountQueue.
	if err := pool.addRemoteSync(pricedTransaction(8, 100000, big.NewInt(300000000), key)); err != nil {
		t.Fatalf("future transaction rejected: %v", err)
	}
	list, _ := pool.queue.get(addr)
	if list.Contains(2) {
		t.Fatalf("stale queued transaction was not pruned")
	}
	if !list.Contains(8) {
		t.Fatalf("admitted transaction was dropped by the promote-time cap")
	}
	if pool.all.Get(stale.Hash()) != nil {
		t.Fatalf("stale transaction still in the pool lookup")
	}
}

// Tests that a replacement accepted into a queue over the admission bound stays
// in the pool. A replacement does not consume a new slot, so trimming has to
// evict the highest gapped transaction instead, and promotion must not drop the
// replacement afterwards.
func TestQueueAdmissionKeepsReplacementWhenTrimming(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	// Seed a queue of six gapped transactions with no executable prefix, so the
	// account is over AccountQueue before the replacement arrives.
	pool.mu.Lock()
	queued := newList(false)
	var original *types.Transaction
	for _, nonce := range []uint64{3, 5, 6, 7, 8, 9} {
		tx := pricedTransaction(nonce, 100000, big.NewInt(300000000), key)
		if nonce == 9 {
			original = tx
		}
		queued.Add(tx, 0)
		pool.all.Add(tx)
		pool.priced.Put(tx)
	}
	pool.queue.queued[addr] = queued
	pool.queue.beats[addr] = time.Now()
	pool.mu.Unlock()

	replacement := pricedTransaction(9, 100000, big.NewInt(900000000), key)
	if err := pool.addRemoteSync(replacement); err != nil {
		t.Fatalf("replacement rejected: %v", err)
	}
	// A replacement is not added to the dirty set, so run the promotion pass a
	// subsequent pool maintenance would perform.
	pool.mu.Lock()
	pool.promoteExecutables([]common.Address{addr})
	pool.mu.Unlock()

	list, _ := pool.queue.get(addr)
	current := list.txs.Get(9)
	if current == nil {
		t.Fatalf("admitted replacement was dropped by the promote-time cap")
	}
	if current.Hash() != replacement.Hash() {
		t.Fatalf("nonce 9 holds transaction %x, want replacement %x", current.Hash(), replacement.Hash())
	}
	if pool.all.Get(original.Hash()) != nil {
		t.Fatalf("replaced transaction is still in the pool lookup")
	}
	if list.Len() != 4 {
		t.Fatalf("queue size mismatch: have %d, want %d", list.Len(), 4)
	}
}

// Tests that admissions made on the projection of a gap filler are settled as
// soon as the batch has no candidate left for that filler: the speculative
// entry the projection kept alive must not justify a later admission that
// evicts a transaction accepted earlier.
func TestQueueAdmissionSettlesProjectionAfterFailedFiller(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	// The queue is full above a missing nonce 0, so nonce 100 is admitted only
	// because the batch still carries nonce 0.
	for nonce := uint64(1); nonce <= 4; nonce++ {
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, big.NewInt(300000000), key)); err != nil {
			t.Fatalf("tx %d: failed to add transaction: %v", nonce, err)
		}
	}
	batch := types.Transactions{
		pricedTransaction(100, 100000, big.NewInt(900000000), key),
		unaffordableTransaction(t, key, 0),
		pricedTransaction(99, 100000, big.NewInt(900000000), key),
	}
	errs := pool.Add(batch, true)
	if !errors.Is(errs[0], txpool.ErrAccountLimitExceeded) {
		t.Fatalf("nonce 100: err = %v, want %v", errs[0], txpool.ErrAccountLimitExceeded)
	}
	if !errors.Is(errs[1], core.ErrInsufficientFunds) {
		t.Fatalf("gap filler: err = %v, want %v", errs[1], core.ErrInsufficientFunds)
	}
	// With the projection settled, nonce 99 is above everything still queued.
	if !errors.Is(errs[2], txpool.ErrAccountLimitExceeded) {
		t.Fatalf("nonce 99: err = %v, want %v", errs[2], txpool.ErrAccountLimitExceeded)
	}
	list, ok := pool.queue.get(addr)
	if !ok || list.Len() != 4 {
		t.Fatalf("queue size mismatch: have %v, want %d", list, 4)
	}
	for nonce := uint64(1); nonce <= 4; nonce++ {
		if !list.Contains(nonce) {
			t.Fatalf("accepted transaction at nonce %d was evicted", nonce)
		}
	}
	if got := pool.all.Count(); got != 4 {
		t.Fatalf("total transaction mismatch: have %d, want %d", got, 4)
	}
}

// Tests that a projected admission is settled when another sender's insertion
// evicts a transaction its executable run was built on. Without settling, the
// projection outlives its filler and lets a later candidate use the inflated
// queue to evict the projected transaction itself.
func TestQueueAdmissionSettlesProjectionOnGlobalEviction(t *testing.T) {
	t.Parallel()

	pool := setupQueueAdmissionPool(t, 2, 4, 1)
	keyA := fundedKey(t, pool)
	keyB := fundedKey(t, pool)
	keyC := fundedKey(t, pool)
	addrA := crypto.PubkeyToAddress(keyA.PublicKey)

	// A's nonces 1 and 2 are queued above the missing nonce 0, and C holds the
	// last global slot, so the batch below drives the pool over its capacity.
	seed := types.Transactions{
		pricedTransaction(1, 100000, big.NewInt(410000000), keyA),
		pricedTransaction(2, 100000, big.NewInt(420000000), keyA),
		pricedTransaction(0, 100000, big.NewInt(450000000), keyC),
	}
	if errs := addLockedForTest(t, pool, seed); errs[0] != nil || errs[1] != nil || errs[2] != nil {
		t.Fatalf("seed rejected: %v", errs)
	}
	// A100 is admitted on the projection of A0; B0 evicts the cheapest queued
	// transaction, which is A0, so that projection is stale when A99 arrives.
	batch := types.Transactions{
		pricedTransaction(100, 100000, big.NewInt(900000000), keyA),
		pricedTransaction(0, 100000, big.NewInt(300000000), keyA),
		pricedTransaction(0, 100000, big.NewInt(500000000), keyB),
		pricedTransaction(99, 100000, big.NewInt(900000000), keyA),
	}
	errs := addLockedForTest(t, pool, batch)
	if !errors.Is(errs[0], txpool.ErrAccountLimitExceeded) {
		t.Fatalf("nonce 100: err = %v, want %v", errs[0], txpool.ErrAccountLimitExceeded)
	}
	if !errors.Is(errs[3], txpool.ErrAccountLimitExceeded) {
		t.Fatalf("nonce 99: err = %v, want %v", errs[3], txpool.ErrAccountLimitExceeded)
	}
	list, ok := pool.queue.get(addrA)
	if !ok {
		t.Fatal("sender queue missing")
	}
	if !list.Contains(1) || !list.Contains(2) {
		t.Fatalf("earlier queued transactions were evicted: %v", list.Flatten())
	}
	if list.Len() != 2 {
		t.Fatalf("queue size mismatch: have %d, want %d", list.Len(), 2)
	}
	for _, tx := range seed[:2] {
		if pool.all.Get(tx.Hash()) == nil {
			t.Fatalf("transaction at nonce %d is missing from the pool", tx.Nonce())
		}
	}
	for _, idx := range []int{0, 3} {
		if pool.all.Get(batch[idx].Hash()) != nil {
			t.Fatalf("rejected transaction at nonce %d is still pooled", batch[idx].Nonce())
		}
	}
	if pool.all.Get(batch[2].Hash()) == nil {
		t.Fatal("the evicting transaction belonging to another sender is missing")
	}
}

// Tests that a transaction this batch inserted and a later insertion then
// discarded to make room in the globally full pool is reported back, instead of
// returning a nil error and disappearing from the pool.
func TestQueueAdmissionReportsGlobalEviction(t *testing.T) {
	t.Parallel()

	// Three executable and one queued slot, all taken before the batch.
	pool := setupQueueAdmissionPool(t, 2, 3, 1)
	keyA := fundedKey(t, pool)
	keyB := fundedKey(t, pool)
	keyC := fundedKey(t, pool)

	// Three of B's pending transactions and C's queued one fill the pool. C1 is
	// the cheapest transaction, so A's first insertion replaces it.
	seed := types.Transactions{
		pricedTransaction(0, 21000, big.NewInt(14000000000), keyB),
		pricedTransaction(1, 21000, big.NewInt(14000000000), keyB),
		pricedTransaction(2, 21000, big.NewInt(14000000000), keyB),
		pricedTransaction(1, 21000, big.NewInt(13500000000), keyC),
	}
	for i, err := range pool.Add(seed, true) {
		if err != nil {
			t.Fatalf("seed tx %d: rejected: %v", i, err)
		}
	}
	// A0 is priced above C1 but below every remaining transaction, so it becomes
	// the cheapest one once C1 is gone. A1's insertion then discards A0 to make
	// room.
	batch := types.Transactions{
		pricedTransaction(0, 21000, big.NewInt(13600000000), keyA),
		pricedTransaction(1, 21000, big.NewInt(20000000000), keyA),
	}
	errs := pool.Add(batch, true)
	if !errors.Is(errs[0], txpool.ErrAccountLimitExceeded) {
		t.Fatalf("nonce 0: err = %v, want %v", errs[0], txpool.ErrAccountLimitExceeded)
	}
	if errs[1] != nil {
		t.Fatalf("nonce 1: rejected: %v", errs[1])
	}
	if pool.all.Get(batch[0].Hash()) != nil {
		t.Fatal("discarded admission is still pooled")
	}
	if pool.all.Get(batch[1].Hash()) == nil {
		t.Fatal("the inserting transaction is missing")
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatal(err)
	}
}

// Tests that a projection survives the eviction of one of its fillers as long
// as another candidate of the same nonce is still pending, and is settled only
// once that candidate is lost as well. Retiring the dependency record with the
// first eviction left the projection alive without a filler, and a later
// candidate then used the inflated queue to evict an earlier transaction.
func TestQueueAdmissionKeepsProjectionForPendingFiller(t *testing.T) {
	t.Parallel()

	pool := setupQueueAdmissionPool(t, 2, 4, 1)
	keyA := fundedKey(t, pool)
	keyB := fundedKey(t, pool)
	keyC := fundedKey(t, pool)
	keyD := fundedKey(t, pool)
	addrA := crypto.PubkeyToAddress(keyA.PublicKey)

	// A's nonces 1 and 2 are queued above the missing nonce 0. C holds the
	// cheapest non-batch transaction, so the second nonce-0 candidate can still
	// evict it without touching A's queued transactions.
	seed := types.Transactions{
		pricedTransaction(1, 100000, big.NewInt(410000000), keyA),
		pricedTransaction(2, 100000, big.NewInt(420000000), keyA),
		pricedTransaction(0, 100000, big.NewInt(350000000), keyC),
	}
	if errs := addLockedForTest(t, pool, seed); errs[0] != nil || errs[1] != nil || errs[2] != nil {
		t.Fatalf("seed rejected: %v", errs)
	}
	// A100 is admitted on the projection of the batch's nonce 0 candidates.
	// B0 evicts the first one while the second is still pending, which must
	// keep the projection; D0 then evicts the second one, and with no filler
	// left A100 has to be withdrawn before A99 is judged.
	batch := types.Transactions{
		pricedTransaction(100, 100000, big.NewInt(900000000), keyA),
		pricedTransaction(0, 100000, big.NewInt(300000000), keyA),
		pricedTransaction(0, 100000, big.NewInt(500000000), keyB),
		pricedTransaction(0, 100000, big.NewInt(360000000), keyA),
		pricedTransaction(0, 100000, big.NewInt(600000000), keyD),
		pricedTransaction(99, 100000, big.NewInt(900000000), keyA),
	}
	errs := addLockedForTest(t, pool, batch)
	if !errors.Is(errs[0], txpool.ErrAccountLimitExceeded) {
		t.Fatalf("nonce 100: err = %v, want %v", errs[0], txpool.ErrAccountLimitExceeded)
	}
	if !errors.Is(errs[5], txpool.ErrAccountLimitExceeded) {
		t.Fatalf("nonce 99: err = %v, want %v", errs[5], txpool.ErrAccountLimitExceeded)
	}
	list, ok := pool.queue.get(addrA)
	if !ok {
		t.Fatal("sender queue missing")
	}
	if list.Len() != 2 || !list.Contains(1) || !list.Contains(2) {
		t.Fatalf("queue mismatch: have %v, want nonces 1 and 2", list.Flatten())
	}
	for _, tx := range seed[:2] {
		if pool.all.Get(tx.Hash()) == nil {
			t.Fatalf("transaction at nonce %d was dropped by the stale projection", tx.Nonce())
		}
	}
	for _, idx := range []int{0, 1, 3, 5} {
		if pool.all.Get(batch[idx].Hash()) != nil {
			t.Fatalf("nonce %d is still pooled", batch[idx].Nonce())
		}
	}
	if pool.all.Get(batch[2].Hash()) == nil || pool.all.Get(batch[4].Hash()) == nil {
		t.Fatal("the evicting transactions belonging to other senders are missing")
	}
}

// Tests that a run record survives its first settlement and that an eviction
// below the run end, including a pending transaction below the recorded start,
// settles the projection again. Retiring the record with the first eviction, or
// matching only nonces above the start, leaves the projection alive without a
// filler; a later candidate then uses the inflated queue to evict a transaction
// the batch had accepted.
func TestQueueAdmissionSettlesSecondEviction(t *testing.T) {
	t.Parallel()

	pool := setupQueueAdmissionPool(t, 2, 5, 1)
	keyA := fundedKey(t, pool)
	keyB := fundedKey(t, pool)
	addrA := crypto.PubkeyToAddress(keyA.PublicKey)

	// A0 is pending and A3/A4 are queued above the missing nonces 1 and 2.
	a0 := pricedTransaction(0, 100000, big.NewInt(400000000), keyA)
	if err := pool.Add(types.Transactions{a0}, true)[0]; err != nil {
		t.Fatalf("nonce 0: rejected: %v", err)
	}
	seed := types.Transactions{
		pricedTransaction(3, 100000, big.NewInt(610000000), keyA),
		pricedTransaction(4, 100000, big.NewInt(300000000), keyA),
	}
	if errs := addLockedForTest(t, pool, seed); errs[0] != nil || errs[1] != nil {
		t.Fatalf("seed rejected: %v", errs)
	}
	// A100 is admitted on the run [1,5) completed by A1 and A2. B0 evicts the
	// cheap A4, the first eviction inside the run; B1 evicts the pending A0
	// below the recorded start. A99 then arrives below the inflated queue top
	// and must be refused instead of evicting A1.
	batch := types.Transactions{
		pricedTransaction(100, 100000, big.NewInt(900000000), keyA),
		pricedTransaction(1, 100000, big.NewInt(500000000), keyA),
		pricedTransaction(2, 100000, big.NewInt(600000000), keyA),
		pricedTransaction(0, 100000, big.NewInt(1000000000), keyB),
		pricedTransaction(1, 100000, big.NewInt(1100000000), keyB),
		pricedTransaction(99, 100000, big.NewInt(900000000), keyA),
	}
	errs := addLockedForTest(t, pool, batch)
	if !errors.Is(errs[0], txpool.ErrAccountLimitExceeded) {
		t.Fatalf("nonce 100: err = %v, want %v", errs[0], txpool.ErrAccountLimitExceeded)
	}
	if !errors.Is(errs[5], txpool.ErrAccountLimitExceeded) {
		t.Fatalf("nonce 99: err = %v, want %v", errs[5], txpool.ErrAccountLimitExceeded)
	}
	for _, i := range []int{1, 2, 3, 4} {
		if errs[i] != nil {
			t.Fatalf("tx %d (nonce %d): rejected: %v", i, batch[i].Nonce(), errs[i])
		}
	}
	list, ok := pool.queue.get(addrA)
	if !ok {
		t.Fatal("sender queue missing")
	}
	if list.Len() != 2 || !list.Contains(1) || !list.Contains(2) {
		t.Fatalf("queue mismatch: have %v, want nonces 1 and 2", list.Flatten())
	}
	if pool.all.Get(batch[1].Hash()) == nil {
		t.Fatal("A1 was silently evicted by the stale projection")
	}
}

// Tests that a projection of a run the batch has already completed keeps the
// normal global eviction path in a full pool. Such a run is not provisional, so
// the admission is not refused and may displace a cheaper transaction.
func TestQueueAdmissionKeepsCompletedRunOnFullPool(t *testing.T) {
	t.Parallel()

	pool := setupQueueAdmissionPool(t, 2, 2, 2)
	keyA := fundedKey(t, pool)
	keyC := fundedKey(t, pool)
	addrA := crypto.PubkeyToAddress(keyA.PublicKey)

	// A's queue holds nonces 1 and 2 above the missing nonce 0, C fills the
	// remaining slots with cheaper queued transactions.
	seed := types.Transactions{
		pricedTransaction(1, 100000, big.NewInt(300000000), keyA),
		pricedTransaction(2, 100000, big.NewInt(300000000), keyA),
		pricedTransaction(1, 100000, big.NewInt(290000000), keyC),
		pricedTransaction(2, 100000, big.NewInt(290000000), keyC),
	}
	if errs := addLockedForTest(t, pool, seed); errs[0] != nil || errs[1] != nil || errs[2] != nil || errs[3] != nil {
		t.Fatalf("seed rejected: %v", errs)
	}
	// A0 lands first and completes A's queued run, so A100 is judged against a
	// run the batch no longer has to extend. Accepting it evicts C's cheaper
	// transactions, which is the normal global bound, not a provisional
	// admission.
	batch := types.Transactions{
		pricedTransaction(0, 100000, big.NewInt(400000000), keyA),
		pricedTransaction(100, 100000, big.NewInt(500000000), keyA),
	}
	errs := addLockedForTest(t, pool, batch)
	if errs[0] != nil || errs[1] != nil {
		t.Fatalf("batch rejected: %v", errs)
	}
	if pool.all.Get(batch[1].Hash()) == nil {
		t.Fatal("completed-run admission was withdrawn")
	}
	for _, tx := range seed[2:] {
		if pool.all.Get(tx.Hash()) != nil {
			t.Fatalf("globally full pool did not discard C's transaction at nonce %d", tx.Nonce())
		}
	}
	if list, ok := pool.queue.get(addrA); !ok || !list.Contains(100) {
		t.Fatal("the admitted transaction was not queued")
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatal(err)
	}
}

// Tests that a failed nonce beyond an already missing gap does not clear the
// protection of the last admitted transaction: only a failure inside the run
// the admission was based on invalidates it.
func TestQueueAdmissionIgnoresFailedNonceBeyondGap(t *testing.T) {
	t.Parallel()

	pool := setupQueueAdmissionPool(t, 2, 4, 1)
	keyA := fundedKey(t, pool)
	keyB := fundedKey(t, pool)
	addrA := crypto.PubkeyToAddress(keyA.PublicKey)

	// A0 to A2 form A's executable prefix; A5 and A6 are gapped. A4 is beyond
	// the missing A3, so its failure cannot invalidate the run A6 was admitted
	// for. B0 then evicts the cheapest transaction, A0.
	batch := types.Transactions{
		pricedTransaction(0, 100000, big.NewInt(300000000), keyA),
		pricedTransaction(1, 100000, big.NewInt(410000000), keyA),
		pricedTransaction(2, 100000, big.NewInt(420000000), keyA),
		pricedTransaction(5, 100000, big.NewInt(430000000), keyA),
		pricedTransaction(6, 100000, big.NewInt(440000000), keyA),
		unaffordableTransaction(t, keyA, 4),
		pricedTransaction(0, 100000, big.NewInt(500000000), keyB),
	}
	errs := addLockedForTest(t, pool, batch)
	if !errors.Is(errs[5], core.ErrInsufficientFunds) {
		t.Fatalf("failed nonce: err = %v, want %v", errs[5], core.ErrInsufficientFunds)
	}
	if errs[4] != nil {
		t.Fatalf("nonce 6: err = %v, want nil (its protection must survive)", errs[4])
	}
	list, ok := pool.queue.get(addrA)
	if !ok || !list.Contains(6) {
		t.Fatalf("protected transaction at nonce 6 was dropped")
	}
	if list.Contains(5) {
		t.Fatalf("trim victim at nonce 5 is still queued")
	}
	if list.Len() != 2 {
		t.Fatalf("queue size mismatch: have %d, want %d", list.Len(), 2)
	}
}

// Tests that a failed insertion does not trim the account's existing queue when
// no admission of the batch ever entered the pool: those transactions were
// accepted by earlier calls, and a submission that fails stateful validation
// says nothing about them. A projected admission counts only once it is
// inserted: a batch whose candidates all fail must leave the queue alone too.
func TestQueueAdmissionFailedInsertionKeepsEarlierQueue(t *testing.T) {
	t.Parallel()

	pool := setupQueueAdmissionPool(t, 1, 1, 4)
	keyA := fundedKey(t, pool)
	keyB := fundedKey(t, pool)
	keyC := fundedKey(t, pool)
	addrA := crypto.PubkeyToAddress(keyA.PublicKey)

	// A's nonces 0 to 3 are pending, nonce 0 the cheapest so the global
	// eviction picks it; C's queued transaction fills the pool.
	earlier := make(types.Transactions, 0, 4)
	for nonce := uint64(0); nonce <= 3; nonce++ {
		price := big.NewInt(400000000)
		if nonce == 0 {
			price = big.NewInt(300000000)
		}
		tx := pricedTransaction(nonce, 100000, price, keyA)
		earlier = append(earlier, tx)
		if err := pool.Add(types.Transactions{tx}, true)[0]; err != nil {
			t.Fatalf("tx %d: rejected: %v", nonce, err)
		}
	}
	if err := pool.Add(types.Transactions{pricedTransaction(1, 100000, big.NewInt(400000000), keyC)}, true)[0]; err != nil {
		t.Fatalf("filler: rejected: %v", err)
	}
	// B's executable transaction evicts A's cheapest pending nonce, which
	// demotes A's nonces 1 to 3 into the queue. A's next submission then fails
	// stateful validation without any admission leaning on the batch.
	batch := types.Transactions{
		pricedTransaction(0, 100000, big.NewInt(400000000), keyB),
		unaffordableTransaction(t, keyA, 0),
	}
	errs := pool.Add(batch, true)
	if errs[0] != nil {
		t.Fatalf("B: rejected: %v", errs[0])
	}
	if !errors.Is(errs[1], core.ErrInsufficientFunds) {
		t.Fatalf("A: err = %v, want %v", errs[1], core.ErrInsufficientFunds)
	}
	// The failed submission must not shrink the queue an earlier call filled.
	list, ok := pool.queue.get(addrA)
	if !ok || list.Len() != 3 || !list.Contains(1) || !list.Contains(2) || !list.Contains(3) {
		t.Fatalf("queue mismatch: want nonces 1 to 3 kept")
	}
	for nonce := 1; nonce <= 3; nonce++ {
		if pool.all.Get(earlier[nonce].Hash()) == nil {
			t.Fatalf("transaction at nonce %d was dropped by an unrelated failure", nonce)
		}
	}

	// The same holds when the batch did project on its own gap filler: A100 is
	// admitted because the batch still carries nonce 0, but fails stateful
	// validation before entering the pool, and nonce 0 fails after it. Neither
	// transaction was inserted, so the queue must stay untouched.
	pool2 := setupQueueAdmissionPool(t, 1, 1, 4)
	keyA2 := fundedKey(t, pool2)
	keyB2 := fundedKey(t, pool2)
	keyC2 := fundedKey(t, pool2)
	addrA2 := crypto.PubkeyToAddress(keyA2.PublicKey)

	earlier2 := make(types.Transactions, 0, 4)
	for nonce := uint64(0); nonce <= 3; nonce++ {
		price := big.NewInt(400000000)
		if nonce == 0 {
			price = big.NewInt(300000000)
		}
		tx := pricedTransaction(nonce, 100000, price, keyA2)
		earlier2 = append(earlier2, tx)
		if err := pool2.Add(types.Transactions{tx}, true)[0]; err != nil {
			t.Fatalf("projected case: tx %d: rejected: %v", nonce, err)
		}
	}
	if err := pool2.Add(types.Transactions{pricedTransaction(1, 100000, big.NewInt(400000000), keyC2)}, true)[0]; err != nil {
		t.Fatalf("projected case: filler: rejected: %v", err)
	}
	batch2 := types.Transactions{
		pricedTransaction(0, 100000, big.NewInt(400000000), keyB2),
		unaffordableTransaction(t, keyA2, 100),
		unaffordableTransaction(t, keyA2, 0),
	}
	errs2 := pool2.Add(batch2, true)
	if errs2[0] != nil {
		t.Fatalf("projected case: B: rejected: %v", errs2[0])
	}
	for _, idx := range []int{1, 2} {
		if !errors.Is(errs2[idx], core.ErrInsufficientFunds) {
			t.Fatalf("projected case: nonce %d: err = %v, want %v", batch2[idx].Nonce(), errs2[idx], core.ErrInsufficientFunds)
		}
	}
	list2, ok := pool2.queue.get(addrA2)
	if !ok || list2.Len() != 3 || !list2.Contains(1) || !list2.Contains(2) || !list2.Contains(3) {
		t.Fatalf("projected case: queue mismatch: want nonces 1 to 3 kept")
	}
	for nonce := 1; nonce <= 3; nonce++ {
		if pool2.all.Get(earlier2[nonce].Hash()) == nil {
			t.Fatalf("projected case: transaction at nonce %d was dropped by a rejected-only batch", nonce)
		}
	}
}

// Tests that a transaction refused at admission is never handed to add: a
// globally full pool would otherwise discard an unrelated cheaper transaction
// just to make room for a transaction that is rejected anyway.
func TestQueueAdmissionRejectsBeforeAdd(t *testing.T) {
	t.Parallel()

	// One executable slot plus six queued slots: the account queue takes four,
	// and the other account fills the rest.
	pool := setupQueueAdmissionPool(t, 4, 1, 6)
	key := fundedKey(t, pool)
	other := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	// Queue four gapped transactions at the higher price, so a pool that is
	// given the chance to make room discards the cheaper ones below.
	for nonce := uint64(2); nonce <= 5; nonce++ {
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, big.NewInt(400000000), key)); err != nil {
			t.Fatalf("tx %d: failed to add transaction: %v", nonce, err)
		}
	}
	// The other account takes the executable slot and queues two cheaper gapped
	// transactions. They are not pending, so the future-transaction guard in add
	// would not protect them from the discard.
	if err := pool.addRemoteSync(pricedTransaction(0, 100000, big.NewInt(500000000), other)); err != nil {
		t.Fatalf("pending filler: failed to add transaction: %v", err)
	}
	var cheap types.Transactions
	for nonce := uint64(2); nonce <= 3; nonce++ {
		tx := pricedTransaction(nonce, 100000, big.NewInt(300000000), other)
		if err := pool.addRemoteSync(tx); err != nil {
			t.Fatalf("filler tx %d: failed to add transaction: %v", nonce, err)
		}
		cheap = append(cheap, tx)
	}
	if count := pool.all.Count(); count != 7 {
		t.Fatalf("pool size mismatch: have %d, want 7", count)
	}
	// A transaction above everything queued is refused before it is inserted.
	err := pool.addRemoteSync(pricedTransaction(6, 100000, big.NewInt(400000000), key))
	if !errors.Is(err, txpool.ErrAccountLimitExceeded) {
		t.Fatalf("tx above the queue: err = %v, want %v", err, txpool.ErrAccountLimitExceeded)
	}
	// The rejection must not have cost the pool an unrelated transaction.
	for _, tx := range cheap {
		if pool.all.Get(tx.Hash()) == nil {
			t.Fatalf("transaction at nonce %d was discarded to make room for a rejected transaction", tx.Nonce())
		}
	}
	if list, _ := pool.queue.get(addr); list.Len() != 4 {
		t.Fatalf("queue size mismatch: have %d, want 4", list.Len())
	}
}

// Tests that one admission can trim many entries after the pool discarded the
// account's executable prefix. The discarded pending transactions are postponed
// back into the queue, so the trim has to walk a queue far above AccountQueue;
// the survivors must be the lowest nonces plus the protected replacement, and
// the queue must end exactly at the bound.
func TestQueueAdmissionTrimsAfterPrefixEviction(t *testing.T) {
	t.Parallel()

	// 256 executable slots, 256 queued slots, 8 queued slots per account.
	pool := setupQueueAdmissionPool(t, 8, 256, 256)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, addr, big.NewInt(1_000_000_000_000_000_000))

	// The sender fills the executable slots; strictly increasing prices make
	// nonce 0 the cheapest transaction in the pool.
	batch := make(types.Transactions, 0, 256)
	for nonce := uint64(0); nonce < 256; nonce++ {
		batch = append(batch, pricedTransaction(nonce, 100000, big.NewInt(300000000+int64(nonce)), key))
	}
	for i, err := range pool.Add(batch, true) {
		if err != nil {
			t.Fatalf("tx %d: rejected: %v", i, err)
		}
	}
	// Fill the global queue with gapped transactions from other accounts, each
	// below AccountQueue.
	for left := 241; left > 0; {
		filler, _ := crypto.GenerateKey()
		testAddBalance(pool, crypto.PubkeyToAddress(filler.PublicKey), big.NewInt(1_000_000_000_000_000_000))
		count := 8
		if left < count {
			count = left
		}
		for nonce := uint64(1000); nonce < uint64(1000+count); nonce++ {
			if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, big.NewInt(600000000), filler)); err != nil {
				t.Fatalf("filler tx %d: %v", nonce, err)
			}
		}
		left -= count
	}
	// The continuation of the executable run plus a better-priced replacement
	// of its first nonce. The last insertion makes the full pool discard nonce
	// 0, which postpones 1..255 back into the queue.
	batch = batch[:0]
	for nonce := uint64(256); nonce < 271; nonce++ {
		batch = append(batch, pricedTransaction(nonce, 100000, big.NewInt(500000000), key))
	}
	replacement := pricedTransaction(256, 100000, big.NewInt(700000000), key)
	batch = append(batch, replacement)

	// The insertions push the account far past the bound, so the trim withdraws
	// most of the batch: every withdrawal has to be reported, and the
	// transactions reported as accepted have to stay.
	errs := pool.Add(batch, true)
	checkQueueAdmissionResults(t, pool, batch, errs)
	list, ok := pool.queue.get(addr)
	if !ok || list.Len() != 8 {
		t.Fatalf("queue size mismatch: have %d, want %d", list.Len(), 8)
	}
	for nonce := uint64(1); nonce <= 7; nonce++ {
		if !list.Contains(nonce) {
			t.Fatalf("nonce %d was evicted", nonce)
		}
	}
	if queued := list.txs.Get(256); queued == nil || queued.Hash() != replacement.Hash() {
		t.Fatalf("nonce 256 does not hold the protected replacement")
	}
	if _, ok := pool.pending[addr]; ok {
		t.Fatalf("executable prefix was not evicted")
	}
	if nonce := pool.pendingNonces.get(addr); nonce != 0 {
		t.Fatalf("pending nonce = %d, want 0", nonce)
	}
}

// Tests that a special transaction taking the pending nonce of a queued regular
// transaction does not make the trim evict a legitimate gapped transaction: the
// stale queue entry is pruned first, so it is the one that goes.
func TestQueueAdmissionPrunesStaleBeforeTrim(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 1)
	pool.SetSigner(func(common.Address) bool { return true })
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	stale := pricedTransaction(0, 100000, big.NewInt(300000000), key)
	special, err := types.SignTx(
		types.NewTransaction(0, common.BlockSignersBinary, big.NewInt(0), 100000, big.NewInt(common.DefaultMinGasPrice+1), []byte{0x01}),
		types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign special transaction: %v", err)
	}
	gapped := pricedTransaction(3, 100000, big.NewInt(300000000), key)

	// The special transaction claims pending nonce 0 while the regular one at
	// that nonce is still queued, so the queue is one entry over the bound once
	// it lands.
	batch := types.Transactions{stale, gapped, special}
	for i, err := range pool.Add(batch, true) {
		if err != nil {
			t.Fatalf("tx %d (nonce %d): rejected: %v", i, batch[i].Nonce(), err)
		}
	}
	list, ok := pool.queue.get(addr)
	if !ok || list.Len() != 1 || !list.Contains(3) {
		t.Fatalf("queue mismatch: %v", list)
	}
	if pool.all.Get(gapped.Hash()) == nil {
		t.Fatal("gapped transaction was evicted by the trim")
	}
	if pool.all.Get(stale.Hash()) != nil {
		t.Fatal("stale queued transaction was not pruned")
	}
	if pool.all.Get(special.Hash()) == nil {
		t.Fatal("special transaction was dropped")
	}
}

// Tests the admission and trim rules that only matter when the queue holds
// entries below the pending nonce: a transaction extending the contiguous run
// is admitted even though the gapped part is at the bound, and the trim never
// evicts the executable prefix.
func TestQueueAdmissionExtendsRunAboveStaleLow(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 1)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	// Seed nonces 0..2 with the pending nonce already at 2 and no pending list:
	// 0 and 1 sit below the pending nonce, 2 starts the executable run.
	pool.mu.Lock()
	queued := newList(false)
	for nonce := uint64(0); nonce <= 2; nonce++ {
		tx := pricedTransaction(nonce, 100000, big.NewInt(300000000), key)
		queued.Add(tx, 0)
		pool.all.Add(tx)
		pool.priced.Put(tx)
	}
	pool.queue.queued[addr] = queued
	pool.queue.beats[addr] = time.Now()
	pool.pendingNonces.set(addr, 2)

	// The gapped part is 2 at a bound of 1. Nonce 3 extends the run, so
	// admission has to accept it, and the trim has to drop nonce 1 rather than
	// the executable nonce 2.
	tx := pricedTransaction(3, 100000, big.NewInt(300000000), key)
	if err := pool.ValidateTxBasics(tx); err != nil {
		pool.mu.Unlock()
		t.Fatalf("failed to validate transaction: %v", err)
	}
	errs := make([]error, 1)
	pool.addTxsLocked(types.Transactions{tx}, errs, true)
	list, _ := pool.queue.get(addr)
	pool.mu.Unlock()

	if errs[0] != nil {
		t.Fatalf("extending transaction rejected: %v", errs[0])
	}
	if list == nil || list.Len() != 3 || !list.Contains(0) || !list.Contains(2) || !list.Contains(3) {
		t.Fatalf("queue mismatch: %v", list)
	}
	if list.Contains(1) {
		t.Fatal("trim did not evict the gapped transaction below the pending nonce")
	}
}

// Tests that a batch which delivers the gap filler after the transactions above
// the gap is admitted in full: the decision must not depend on the order the
// reply happens to list the hashes in.
func TestQueueAdmissionBatchKeepsGapFillLast(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 64)
	key := fundedKey(t, pool)

	batch := make(types.Transactions, 0, 66)
	for nonce := uint64(1); nonce <= 65; nonce++ {
		batch = append(batch, pricedTransaction(nonce, 100000, big.NewInt(300000000), key))
	}
	filler := pricedTransaction(0, 100000, big.NewInt(300000000), key)
	batch = append(batch, filler)

	for i, err := range pool.Add(batch, true) {
		if err != nil {
			t.Fatalf("tx %d (nonce %d) rejected: %v", i, batch[i].Nonce(), err)
		}
	}
	if pending, queued := pool.Stats(); pending != 66 || queued != 0 {
		t.Fatalf("pool stats = (%d pending, %d queued), want (66, 0)", pending, queued)
	}
	if pool.all.Get(filler.Hash()) == nil {
		t.Fatal("gap filler was dropped")
	}
	if got := pool.all.Count(); got != 66 {
		t.Fatalf("total transaction mismatch: have %d, want 66", got)
	}
}

// Tests that a transaction accepted before the batch's gap filler arrives is
// not evicted while the batch is still being applied.
func TestQueueAdmissionReverseBurstKeepsGapFill(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 64)
	key := fundedKey(t, pool)

	highest := pricedTransaction(65, 100000, big.NewInt(300000000), key)
	batch := make(types.Transactions, 0, 66)
	batch = append(batch, highest)
	for nonce := uint64(64); nonce > 0; nonce-- {
		batch = append(batch, pricedTransaction(nonce, 100000, big.NewInt(300000000), key))
	}
	batch = append(batch, pricedTransaction(0, 100000, big.NewInt(300000000), key))

	for i, err := range pool.Add(batch, true) {
		if err != nil {
			t.Fatalf("tx %d (nonce %d) rejected: %v", i, batch[i].Nonce(), err)
		}
	}
	if pending, queued := pool.Stats(); pending != 66 || queued != 0 {
		t.Fatalf("pool stats = (%d pending, %d queued), want (66, 0)", pending, queued)
	}
	if pool.all.Get(highest.Hash()) == nil {
		t.Fatal("transaction accepted before the gap filler was evicted")
	}
}

// Tests that an optimistic admission is withdrawn when the gap filler it relied
// on never enters the pool: the highest transaction is reported as over the
// limit and the transactions accepted below it stay.
func TestQueueAdmissionRevokesWhenGapFillFails(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 64)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	batch := make(types.Transactions, 0, 66)
	for nonce := uint64(1); nonce <= 65; nonce++ {
		batch = append(batch, pricedTransaction(nonce, 100000, big.NewInt(300000000), key))
	}
	// The gap filler alone spends more than the funded balance, so add rejects
	// it and the run the admission promise assumed never materialises.
	batch = append(batch, unaffordableTransaction(t, key, 0))

	for i, err := range pool.Add(batch, true) {
		switch {
		case i == len(batch)-1:
			if !errors.Is(err, core.ErrInsufficientFunds) {
				t.Fatalf("gap filler: err = %v, want %v", err, core.ErrInsufficientFunds)
			}
		case batch[i].Nonce() == 65:
			if !errors.Is(err, txpool.ErrAccountLimitExceeded) {
				t.Fatalf("tx 65: err = %v, want %v", err, txpool.ErrAccountLimitExceeded)
			}
		default:
			if err != nil {
				t.Fatalf("tx %d rejected: %v", batch[i].Nonce(), err)
			}
		}
	}
	list, _ := pool.queue.get(addr)
	if list.Len() != 64 {
		t.Fatalf("queue size mismatch: have %d, want 64", list.Len())
	}
	for nonce := uint64(1); nonce <= 64; nonce++ {
		if !list.Contains(nonce) {
			t.Fatalf("accepted transaction at nonce %d was evicted", nonce)
		}
	}
	if got := pool.all.Count(); got != 64 {
		t.Fatalf("total transaction mismatch: have %d, want 64", got)
	}
}

// Tests that the final trim reports every transaction it withdraws, not only
// the last one the batch accepted. A batch that arrives highest nonce first is
// trimmed from the top, so the victim is the transaction it accepted first.
func TestQueueAdmissionRevokesHighestWhenGapFillFails(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 64)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	batch := make(types.Transactions, 0, 66)
	for nonce := uint64(65); nonce > 0; nonce-- {
		batch = append(batch, pricedTransaction(nonce, 100000, big.NewInt(300000000), key))
	}
	batch = append(batch, unaffordableTransaction(t, key, 0))

	for i, err := range pool.Add(batch, true) {
		switch nonce := batch[i].Nonce(); {
		case nonce == 0:
			if !errors.Is(err, core.ErrInsufficientFunds) {
				t.Fatalf("gap filler: err = %v, want %v", err, core.ErrInsufficientFunds)
			}
		case nonce == 65:
			if !errors.Is(err, txpool.ErrAccountLimitExceeded) {
				t.Fatalf("tx 65: err = %v, want %v", err, txpool.ErrAccountLimitExceeded)
			}
		default:
			if err != nil {
				t.Fatalf("tx %d rejected: %v", nonce, err)
			}
		}
	}
	list, _ := pool.queue.get(addr)
	if list.Len() != 64 {
		t.Fatalf("queue size mismatch: have %d, want 64", list.Len())
	}
	for nonce := uint64(1); nonce <= 64; nonce++ {
		if !list.Contains(nonce) {
			t.Fatalf("accepted transaction at nonce %d was evicted", nonce)
		}
	}
	if got := pool.all.Count(); got != 64 {
		t.Fatalf("total transaction mismatch: have %d, want 64", got)
	}
}

// Tests that a gap filler the batch fails to deliver stops justifying the
// transactions above it, in either arrival order. A globally full pool would
// otherwise evict another sender's transaction to make room for an admission
// the final recheck then revokes, and that eviction is never paid back.
func TestQueueAdmissionFailedGapFillerDoesNotEvict(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		fillerFirst bool
	}{
		{"filler first", true},
		{"filler last", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Sixteen pending slots and eight queued slots, all taken when the
			// batch arrives.
			pool := setupQueueAdmissionPool(t, 4, 16, 8)
			key := fundedKey(t, pool)

			filler := fundedKey(t, pool)
			pending := make(types.Transactions, 0, 16)
			for nonce := uint64(0); nonce < 16; nonce++ {
				pending = append(pending, pricedTransaction(nonce, 100000, big.NewInt(400000000), filler))
			}
			for i, err := range pool.Add(pending, true) {
				if err != nil {
					t.Fatalf("pending tx %d: rejected: %v", i, err)
				}
			}
			// The account queue is filled to the bound above a missing nonce 0.
			fill := make(types.Transactions, 0, 4)
			for nonce := uint64(1); nonce <= 4; nonce++ {
				fill = append(fill, pricedTransaction(nonce, 100000, big.NewInt(900000000), key))
			}
			for i, err := range pool.Add(fill, true) {
				if err != nil {
					t.Fatalf("fill tx %d: rejected: %v", i, err)
				}
			}
			// A second account fills the global queue with cheaper transactions,
			// the eviction candidates of a full pool.
			cheap := fundedKey(t, pool)
			victims := make(types.Transactions, 0, 4)
			for nonce := uint64(1); nonce <= 4; nonce++ {
				tx := pricedTransaction(nonce, 100000, big.NewInt(300000000), cheap)
				if err := pool.Add(types.Transactions{tx}, true)[0]; err != nil {
					t.Fatalf("cheap tx %d: rejected: %v", nonce, err)
				}
				victims = append(victims, tx)
			}
			if slots, limit := uint64(pool.all.Slots()), pool.config.GlobalSlots+pool.config.GlobalQueue; slots != limit {
				t.Fatalf("pool not full: %d of %d slots", slots, limit)
			}
			// The gap filler cannot be paid for, so nonce 5 has no run to belong
			// to. Admitting it first would discard a cheap transaction for an
			// admission the final recheck revokes.
			gap := unaffordableTransaction(t, key, 0)
			high := pricedTransaction(5, 100000, big.NewInt(900000000), key)
			batch := types.Transactions{high, gap}
			if tc.fillerFirst {
				batch = types.Transactions{gap, high}
			}
			errs := pool.Add(batch, true)
			for i, tx := range batch {
				switch tx.Nonce() {
				case 0:
					if !errors.Is(errs[i], core.ErrInsufficientFunds) {
						t.Fatalf("gap filler: err = %v, want %v", errs[i], core.ErrInsufficientFunds)
					}
				case 5:
					if !errors.Is(errs[i], txpool.ErrAccountLimitExceeded) {
						t.Fatalf("nonce 5: err = %v, want %v", errs[i], txpool.ErrAccountLimitExceeded)
					}
				default:
					t.Fatalf("unexpected nonce %d", tx.Nonce())
				}
			}
			for _, tx := range victims {
				if pool.all.Get(tx.Hash()) == nil {
					t.Fatalf("cheap transaction at nonce %d was evicted for a revoked admission", tx.Nonce())
				}
			}
			if got := pool.all.Count(); got != 24 {
				t.Fatalf("total transaction mismatch: have %d, want 24", got)
			}
		})
	}
}

// Tests that a gap filler arriving behind the transactions it unblocks is
// admitted even when the pool is globally full: the lower transaction is below
// the highest queued nonce on its own, so its admission does not depend on the
// batch and the provisional full-pool guard must not refuse it.
func TestQueueAdmissionFullPoolAcceptsGapFillBelowTop(t *testing.T) {
	t.Parallel()

	// A's queue is full above the missing nonces 0 and 1; B's pending and C's
	// and D's queued transactions fill the global slots.
	pool := setupQueueAdmissionPool(t, 2, 2, 6)
	keyA := fundedKey(t, pool)
	keyB := fundedKey(t, pool)
	keyC := fundedKey(t, pool)
	keyD := fundedKey(t, pool)
	addrA := crypto.PubkeyToAddress(keyA.PublicKey)

	add := func(tx *types.Transaction) {
		t.Helper()
		if err := pool.Add(types.Transactions{tx}, true)[0]; err != nil {
			t.Fatalf("nonce %d: rejected: %v", tx.Nonce(), err)
		}
	}
	for _, nonce := range []uint64{2, 3} {
		add(pricedTransaction(nonce, 100000, big.NewInt(300000000), keyA))
	}
	for nonce := uint64(0); nonce < 2; nonce++ {
		add(pricedTransaction(nonce, 100000, big.NewInt(300000000), keyB))
	}
	for _, key := range []*ecdsa.PrivateKey{keyC, keyD} {
		for nonce := uint64(1); nonce <= 2; nonce++ {
			add(pricedTransaction(nonce, 100000, big.NewInt(300000000), key))
		}
	}
	if slots, limit := uint64(pool.all.Slots()), pool.config.GlobalSlots+pool.config.GlobalQueue; slots != limit {
		t.Fatalf("pool not full: %d of %d slots", slots, limit)
	}
	// Nonce 1 fills the head of A's run and nonce 0 completes it; neither may
	// be refused just because the pool is full.
	batch := types.Transactions{
		pricedTransaction(1, 100000, big.NewInt(900000000), keyA),
		pricedTransaction(0, 100000, big.NewInt(900000000), keyA),
	}
	errs := pool.Add(batch, true)
	checkQueueAdmissionResults(t, pool, batch, errs)
	if errs[0] != nil || errs[1] != nil {
		t.Fatalf("gap fill rejected: %v", errs)
	}
	if nonce := pool.Nonce(addrA); nonce != 2 {
		t.Fatalf("pending nonce = %d, want 2", nonce)
	}
	if pending := pool.pending[addrA]; pending == nil || !pending.Contains(1) {
		t.Fatal("nonce 1 was not promoted")
	}
}

// Tests that a transaction the provisional full-pool guard refuses keeps the
// underpriced error, so the fetcher caches it instead of fetching the
// transaction again as an account-limit rejection.
func TestQueueAdmissionUnderpricedFullPool(t *testing.T) {
	t.Parallel()

	// Sixteen executable slots and eight queued slots, all taken before the
	// batch arrives.
	pool := setupQueueAdmissionPool(t, 4, 16, 8)
	key := fundedKey(t, pool)

	filler := fundedKey(t, pool)
	pending := make(types.Transactions, 0, 16)
	for nonce := uint64(0); nonce < 16; nonce++ {
		pending = append(pending, pricedTransaction(nonce, 21000, big.NewInt(13000000000), filler))
	}
	for i, err := range pool.Add(pending, true) {
		if err != nil {
			t.Fatalf("pending tx %d: rejected: %v", i, err)
		}
	}
	// The account queue is filled to the bound above the missing nonce 0, and
	// the second account occupies the remaining global slots.
	fill := make(types.Transactions, 0, 4)
	for nonce := uint64(1); nonce <= 4; nonce++ {
		fill = append(fill, pricedTransaction(nonce, 21000, big.NewInt(20000000000), key))
	}
	for i, err := range pool.Add(fill, true) {
		if err != nil {
			t.Fatalf("fill tx %d: rejected: %v", i, err)
		}
	}
	cheap := fundedKey(t, pool)
	for nonce := uint64(1); nonce <= 4; nonce++ {
		if err := pool.Add(types.Transactions{pricedTransaction(nonce, 21000, big.NewInt(15000000000), cheap)}, true)[0]; err != nil {
			t.Fatalf("cheap tx %d: rejected: %v", nonce, err)
		}
	}
	// Nonce 5 needs the batch's gap filler to be executable, so it reaches the
	// provisional full-pool guard. Its price is above the chain minimum but
	// below every pooled transaction.
	batch := types.Transactions{
		pricedTransaction(5, 21000, big.NewInt(12600000000), key),
		unaffordableTransaction(t, key, 0),
	}
	errs := pool.Add(batch, true)
	if !errors.Is(errs[0], txpool.ErrUnderpriced) {
		t.Fatalf("nonce 5: err = %v, want %v", errs[0], txpool.ErrUnderpriced)
	}
	if !errors.Is(errs[1], core.ErrInsufficientFunds) {
		t.Fatalf("gap filler: err = %v, want %v", errs[1], core.ErrInsufficientFunds)
	}
	if got := pool.all.Count(); got != 24 {
		t.Fatalf("total transaction mismatch: have %d, want 24", got)
	}
}

// Tests that a nonce whose first candidate fails still backs the transactions
// above it while another candidate of the same batch can fill it.
func TestQueueAdmissionLateCandidateFillsGap(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	fill := make(types.Transactions, 0, 4)
	for nonce := uint64(1); nonce <= 4; nonce++ {
		fill = append(fill, pricedTransaction(nonce, 100000, big.NewInt(300000000), key))
	}
	for i, err := range pool.Add(fill, true) {
		if err != nil {
			t.Fatalf("fill tx %d: rejected: %v", i, err)
		}
	}
	// The first candidate at nonce 0 cannot be paid for, the second one can, so
	// nonce 5 still belongs to the run the batch completes.
	batch := types.Transactions{
		unaffordableTransaction(t, key, 0),
		pricedTransaction(5, 100000, big.NewInt(300000000), key),
		pricedTransaction(0, 100000, big.NewInt(300000000), key),
	}
	errs := pool.Add(batch, true)
	if !errors.Is(errs[0], core.ErrInsufficientFunds) {
		t.Fatalf("gap filler: err = %v, want %v", errs[0], core.ErrInsufficientFunds)
	}
	for _, i := range []int{1, 2} {
		if errs[i] != nil {
			t.Fatalf("nonce %d: rejected: %v", batch[i].Nonce(), errs[i])
		}
	}
	if got := pool.all.Count(); got != 6 {
		t.Fatalf("total transaction mismatch: have %d, want 6", got)
	}
	list, ok := pool.pending[addr]
	if !ok || list.Len() != 6 {
		t.Fatalf("pending list mismatch: want nonces 0 to 5 pooled")
	}
}

// Tests that a final trim which withdraws several admissions reports all of
// them, in either arrival order: an accepted transaction must never be dropped
// without its submitter learning about it.
func TestQueueAdmissionRevokesEveryTrimmedAdmission(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		order []uint64
	}{
		{"ascending", []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}},
		{"descending", []uint64{10, 9, 8, 7, 6, 5, 4, 3, 2, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			pool := setupQueueLimitPool(t, 4)
			key := fundedKey(t, pool)
			addr := crypto.PubkeyToAddress(key.PublicKey)

			batch := make(types.Transactions, 0, len(tc.order)+1)
			for _, nonce := range tc.order {
				batch = append(batch, pricedTransaction(nonce, 100000, big.NewInt(300000000), key))
			}
			batch = append(batch, unaffordableTransaction(t, key, 0))

			for i, err := range pool.Add(batch, true) {
				switch nonce := batch[i].Nonce(); {
				case nonce == 0:
					if !errors.Is(err, core.ErrInsufficientFunds) {
						t.Fatalf("gap filler: err = %v, want %v", err, core.ErrInsufficientFunds)
					}
				case nonce > 4:
					if !errors.Is(err, txpool.ErrAccountLimitExceeded) {
						t.Fatalf("tx %d: err = %v, want %v", nonce, err, txpool.ErrAccountLimitExceeded)
					}
				default:
					if err != nil {
						t.Fatalf("tx %d rejected: %v", nonce, err)
					}
				}
			}
			list, _ := pool.queue.get(addr)
			if list.Len() != 4 {
				t.Fatalf("queue size mismatch: have %d, want 4", list.Len())
			}
			for nonce := uint64(1); nonce <= 4; nonce++ {
				if !list.Contains(nonce) {
					t.Fatalf("accepted transaction at nonce %d was evicted", nonce)
				}
			}
			if got := pool.all.Count(); got != 4 {
				t.Fatalf("total transaction mismatch: have %d, want 4", got)
			}
		})
	}
}

// Tests that the settlement of a global eviction keeps the transaction the batch
// admitted last while it trims and reports earlier admissions. B0 evicts the
// pending A0 during the insertion loop, which drops the executable prefix, so
// settleEvicted trims A2 and A5 at that point and the final pass finds no excess.
// The failed replacement for A1 must not count as a missing filler while the
// original A1 still covers nonce 1.
func TestQueueAdmissionRevokesAfterPrefixEviction(t *testing.T) {
	t.Parallel()

	pool := setupQueueAdmissionPool(t, 2, 4, 1)
	keyA := fundedKey(t, pool)
	keyB := fundedKey(t, pool)
	addrA := crypto.PubkeyToAddress(keyA.PublicKey)

	// A0 is pending and A1 is queued above the missing nonce 0. A0 is the
	// cheapest transaction, so the globally full pool discards it once B0
	// arrives.
	a0 := pricedTransaction(0, 100000, big.NewInt(300000000), keyA)
	if err := pool.Add(types.Transactions{a0}, true)[0]; err != nil {
		t.Fatalf("nonce 0: rejected: %v", err)
	}
	a1 := pricedTransaction(1, 100000, big.NewInt(400000000), keyA)
	if errs := addLockedForTest(t, pool, types.Transactions{a1}); errs[0] != nil {
		t.Fatalf("nonce 1: rejected: %v", errs[0])
	}
	// A2, A5 and A6 fill the queue below the bound; A6 is the last insertion.
	// B0 then evicts A0 during the insertion loop. settleEvicted trims A2 and A5
	// at that point, so the final pass finds no excess.
	batch := types.Transactions{
		pricedTransaction(2, 100000, big.NewInt(500000000), keyA),
		pricedTransaction(5, 100000, big.NewInt(700000000), keyA),
		pricedTransaction(6, 100000, big.NewInt(800000000), keyA),
		unaffordableTransaction(t, keyA, 1),
		pricedTransaction(0, 100000, big.NewInt(900000000), keyB),
	}
	errs := addLockedForTest(t, pool, batch)
	if !errors.Is(errs[3], core.ErrInsufficientFunds) {
		t.Fatalf("failed replacement: err = %v, want %v", errs[3], core.ErrInsufficientFunds)
	}
	// The settlement keeps the last insertion and withdraws the earlier
	// admissions instead, reporting them back.
	if errs[2] != nil {
		t.Fatalf("nonce 6: err = %v, want nil", errs[2])
	}
	for _, i := range []int{0, 1} {
		if !errors.Is(errs[i], txpool.ErrAccountLimitExceeded) {
			t.Fatalf("nonce %d: err = %v, want %v", batch[i].Nonce(), errs[i], txpool.ErrAccountLimitExceeded)
		}
	}
	if errs[4] != nil {
		t.Fatalf("B: rejected: %v", errs[4])
	}
	list, ok := pool.queue.get(addrA)
	if !ok {
		t.Fatal("sender queue missing")
	}
	if list.Len() != 2 || !list.Contains(1) || !list.Contains(6) {
		t.Fatalf("queue mismatch: have %v, want nonces 1 and 6", list.Flatten())
	}
	if pool.all.Get(a0.Hash()) != nil {
		t.Fatalf("nonce 0 should have been evicted by the global bound")
	}
	if nonce := pool.pendingNonces.get(addrA); nonce != 0 {
		t.Fatalf("pending nonce = %d, want 0", nonce)
	}
}

// Tests that a transaction this call accepted and an interim trim then withdrew
// is reported: the trim runs after every insertion, so it can shed a transaction
// of the same batch long before the final recheck, which then has nothing left to
// report.
func TestQueueAdmissionRevokesInterimTrim(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 2)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	// Inserting nonce 1 makes the queue three transactions deep while nonce 0 is
	// still missing, so the interim trim drops nonce 3 to keep the bound.
	batch := types.Transactions{
		pricedTransaction(3, 100000, big.NewInt(300000000), key),
		pricedTransaction(2, 100000, big.NewInt(300000000), key),
		pricedTransaction(1, 100000, big.NewInt(300000000), key),
	}
	errs := pool.Add(batch, true)
	if !errors.Is(errs[0], txpool.ErrAccountLimitExceeded) {
		t.Fatalf("nonce 3: err = %v, want %v", errs[0], txpool.ErrAccountLimitExceeded)
	}
	for _, i := range []int{1, 2} {
		if errs[i] != nil {
			t.Fatalf("nonce %d: rejected: %v", batch[i].Nonce(), errs[i])
		}
	}
	list, ok := pool.queue.get(addr)
	if !ok || list.Len() != 2 || !list.Contains(1) || !list.Contains(2) || list.Contains(3) {
		t.Fatalf("queue mismatch: want the transactions at nonce 1 and 2 only")
	}
	if got := pool.all.Count(); got != 2 {
		t.Fatalf("total transaction mismatch: have %d, want 2", got)
	}
}

// Tests that a transaction an earlier call admitted is not reported as rejected
// by the batch whose trim happens to withdraw it: the submitter of that
// transaction was already told it was pooled, and this call is not the one
// answering for it.
func TestQueueAdmissionDoesNotReportEarlierVictim(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 2)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	prefill := types.Transactions{pricedTransaction(3, 100000, big.NewInt(300000000), key)}
	if err := pool.Add(prefill, true)[0]; err != nil {
		t.Fatalf("failed to pre-fill the queue: %v", err)
	}
	// Inserting nonce 1 brings the queue to three transactions with nonce 0
	// still missing, so the interim trim withdraws nonce 3, admitted above.
	batch := types.Transactions{
		pricedTransaction(2, 100000, big.NewInt(300000000), key),
		pricedTransaction(1, 100000, big.NewInt(300000000), key),
	}
	for i, err := range pool.Add(batch, true) {
		if err != nil {
			t.Fatalf("nonce %d: rejected: %v", batch[i].Nonce(), err)
		}
	}
	list, ok := pool.queue.get(addr)
	if !ok || list.Len() != 2 || !list.Contains(1) || !list.Contains(2) || list.Contains(3) {
		t.Fatalf("queue mismatch: want the transactions at nonce 1 and 2 only")
	}
}

// Tests that a queued transaction an earlier call admitted survives the interim
// trim when the batch's projected run frees enough capacity for it.
func TestQueueAdmissionTrimsAfterProjectedPromotion(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 2)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	prefill := types.Transactions{
		pricedTransaction(4, 100000, big.NewInt(300000000), key),
		pricedTransaction(5, 100000, big.NewInt(300000000), key),
	}
	for i, err := range pool.Add(prefill, true) {
		if err != nil {
			t.Fatalf("prefill tx %d: rejected: %v", prefill[i].Nonce(), err)
		}
	}
	// The batch promotes 0, 1 and 2, which leaves only the pre-filled 4 and 5
	// in the queue: together they are exactly AccountQueue, so the interim trim
	// must not withdraw either of them.
	batch := types.Transactions{
		pricedTransaction(1, 100000, big.NewInt(300000000), key),
		pricedTransaction(2, 100000, big.NewInt(300000000), key),
		pricedTransaction(0, 100000, big.NewInt(300000000), key),
	}
	errs := pool.Add(batch, true)
	for i, err := range errs {
		if err != nil {
			t.Fatalf("tx %d rejected: %v", batch[i].Nonce(), err)
		}
	}
	checkQueueAdmissionResults(t, pool, batch, errs)
	if pending, queued := pool.Stats(); pending != 3 || queued != 2 {
		t.Fatalf("pool stats = (%d pending, %d queued), want (3, 2)", pending, queued)
	}
	list, ok := pool.queue.get(addr)
	if !ok || list.Len() != 2 || !list.Contains(4) || !list.Contains(5) {
		t.Fatalf("queue mismatch: want the pre-filled nonce 4 and 5")
	}
	for _, tx := range prefill {
		if pool.all.Get(tx.Hash()) == nil {
			t.Fatalf("pre-filled nonce %d was evicted", tx.Nonce())
		}
	}
}

// BenchmarkQueueAdmissionBatch measures one large batch from a single account,
// the shape a peer response can deliver. The ordered burst is the case where
// neither admission nor the trim may walk the rest of the batch: the queue's
// cached run already covers every insertion.
func BenchmarkQueueAdmissionBatch(b *testing.B) {
	for _, size := range []uint64{512, 4096} {
		for _, order := range []string{"ordered", "gapfill-last"} {
			b.Run(fmt.Sprintf("%s/%d", order, size), func(b *testing.B) {
				key, _ := crypto.GenerateKey()
				for i := 0; i < b.N; i++ {
					b.StopTimer()
					pool := newQueueLimitPool(b, 64)
					testAddBalance(pool, crypto.PubkeyToAddress(key.PublicKey), new(big.Int).Exp(big.NewInt(10), big.NewInt(22), nil))

					batch := make(types.Transactions, 0, size)
					if order == "ordered" {
						for nonce := uint64(0); nonce < size; nonce++ {
							batch = append(batch, pricedTransaction(nonce, 100000, big.NewInt(300000000), key))
						}
					} else {
						for nonce := uint64(1); nonce < size; nonce++ {
							batch = append(batch, pricedTransaction(nonce, 100000, big.NewInt(300000000), key))
						}
						batch = append(batch, pricedTransaction(0, 100000, big.NewInt(300000000), key))
					}
					b.StartTimer()

					pool.Add(batch, true)

					b.StopTimer()
					pool.Close()
				}
			})
		}
	}
}

// Tests that a burst that leaves the head nonce missing is still bounded: the
// highest nonces are refused at admission, matching the promote-time trim.
func TestQueueAdmissionGappedBurstRejectsHighest(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 64)
	key := fundedKey(t, pool)

	batch := make(types.Transactions, 0, 100)
	for nonce := uint64(1); nonce <= 100; nonce++ {
		batch = append(batch, pricedTransaction(nonce, 100000, big.NewInt(300000000), key))
	}
	for i, err := range pool.Add(batch, true) {
		nonce := batch[i].Nonce()
		if nonce <= 64 {
			if err != nil {
				t.Fatalf("tx %d rejected: %v", nonce, err)
			}
			continue
		}
		if !errors.Is(err, txpool.ErrAccountLimitExceeded) {
			t.Fatalf("tx %d: err = %v, want %v", nonce, err, txpool.ErrAccountLimitExceeded)
		}
	}
	list, _ := pool.queue.get(crypto.PubkeyToAddress(key.PublicKey))
	if list.Len() != 64 {
		t.Fatalf("queue size mismatch: have %d, want 64", list.Len())
	}
	for nonce := uint64(1); nonce <= 64; nonce++ {
		if !list.Contains(nonce) {
			t.Fatalf("accepted transaction at nonce %d is missing", nonce)
		}
	}
	if got := pool.all.Count(); got != 64 {
		t.Fatalf("total transaction mismatch: have %d, want 64", got)
	}
}

// Tests that queued transactions below the pending nonce do not block a
// transaction that extends the contiguous run from the pending nonce. The state
// is reachable when every pending transaction of an account is dropped as
// unpayable: the pending list is deleted, but the tracked pending nonce stays
// past it until the next reset.
func TestQueueAdmissionRunAboveStaleQueue(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	pool.mu.Lock()
	queued := newList(false)
	for _, nonce := range []uint64{0, 1, 2, 3, 10, 11} {
		tx := pricedTransaction(nonce, 100000, big.NewInt(300000000), key)
		queued.Add(tx, 0)
		pool.all.Add(tx)
		pool.priced.Put(tx)
	}
	pool.queue.queued[addr] = queued
	pool.queue.beats[addr] = time.Now()
	pool.pendingNonces.set(addr, 10)
	pool.mu.Unlock()

	// Nonce 12 extends the run from the pending nonce (10 and 11 are queued) and
	// must be admitted even though the gapped part (0..3) already fills
	// AccountQueue.
	tx := pricedTransaction(12, 100000, big.NewInt(300000000), key)
	if err := pool.addRemoteSync(tx); err != nil {
		t.Fatalf("run extender rejected: %v", err)
	}
	if list, _ := pool.queue.get(addr); !list.Contains(12) {
		t.Fatalf("run extender at nonce 12 was not queued")
	}
}

// Tests that a special transaction taking the pending nonce drops an ordinary
// transaction still queued at that nonce. The dead entry can never be promoted
// and must not consume future-queue capacity and reject a valid future
// transaction.
func TestQueueAdmissionDropsQueuedTxSupersededBySpecialTx(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)
	pool.SetSigner(func(common.Address) bool { return true })

	// Queue nonce 0 behind the pending nonce plus three future transactions, so
	// the gapped part already fills AccountQueue.
	stale := pricedTransaction(0, 100000, big.NewInt(300000000), key)
	pool.mu.Lock()
	queued := newList(false)
	for _, tx := range []*types.Transaction{
		stale,
		pricedTransaction(2, 100000, big.NewInt(300000000), key),
		pricedTransaction(3, 100000, big.NewInt(300000000), key),
		pricedTransaction(4, 100000, big.NewInt(300000000), key),
	} {
		queued.Add(tx, 0)
		pool.all.Add(tx)
		pool.priced.Put(tx)
	}
	pool.queue.queued[addr] = queued
	pool.queue.beats[addr] = time.Now()
	pool.mu.Unlock()

	// The signer special transaction takes nonce 0 directly in pending. The
	// ordinary transaction queued at the same nonce becomes unpromotable. The
	// future transaction is in the same batch, so admission sees the dead entry
	// before any promotion pass could clean it up.
	special, err := types.SignTx(types.NewTransaction(0, common.BlockSignersBinary, big.NewInt(1), 100000, big.NewInt(300000000), nil), types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign special transaction: %v", err)
	}
	if !special.IsSpecialTransaction() {
		t.Fatal("test setup: transaction is not special")
	}
	batch := types.Transactions{special, pricedTransaction(5, 100000, big.NewInt(300000000), key)}
	for i, err := range pool.Add(batch, true) {
		if err != nil {
			t.Fatalf("batch tx %d rejected: %v", i, err)
		}
	}
	list, _ := pool.queue.get(addr)
	if list.Contains(0) {
		t.Fatalf("queued transaction superseded by the special transaction was not dropped")
	}
	if pool.all.Get(stale.Hash()) != nil {
		t.Fatalf("superseded transaction still in the pool lookup")
	}
	if !list.Contains(5) {
		t.Fatalf("admitted transaction was dropped by the promote-time cap")
	}
}

// Tests that a replacement keeps the trim protection when making room in a
// globally full pool discards the original itself, leaving add to report the
// transaction as new.
func TestQueueAdmissionKeepsReplacementAfterOriginalEvicted(t *testing.T) {
	t.Parallel()

	// Two executable slots plus five queued slots: the account queue is one
	// over AccountQueue and the pool is full on its own.
	pool := setupQueueAdmissionPool(t, 4, 2, 5)
	key := fundedKey(t, pool)
	other := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	// Queue nonces 2..6 with the original at nonce 6 priced cheapest, so the
	// globally full pool discards the original itself when the replacement is
	// admitted.
	var original *types.Transaction
	pool.mu.Lock()
	queued := newList(false)
	for nonce := uint64(2); nonce <= 6; nonce++ {
		price := big.NewInt(500000000)
		if nonce == 6 {
			price = big.NewInt(300000000)
		}
		tx := pricedTransaction(nonce, 100000, price, key)
		if nonce == 6 {
			original = tx
		}
		queued.Add(tx, 0)
		pool.all.Add(tx)
		pool.priced.Put(tx)
	}
	pool.queue.queued[addr] = queued
	pool.queue.beats[addr] = time.Now()
	pool.mu.Unlock()

	for nonce := uint64(0); nonce < 2; nonce++ {
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, big.NewInt(500000000), other)); err != nil {
			t.Fatalf("filler tx %d: failed to add transaction: %v", nonce, err)
		}
	}

	replacement := pricedTransaction(6, 100000, big.NewInt(900000000), key)
	if err := pool.addRemoteSync(replacement); err != nil {
		t.Fatalf("replacement rejected: %v", err)
	}
	list, _ := pool.queue.get(addr)
	if tx := list.txs.Get(6); tx == nil || tx.Hash() != replacement.Hash() {
		t.Fatalf("nonce 6 does not hold the replacement")
	}
	if pool.all.Get(original.Hash()) != nil {
		t.Fatalf("replaced transaction still in the pool lookup")
	}
	if list.Len() != 4 {
		t.Fatalf("queue size mismatch: have %d, want %d", list.Len(), 4)
	}
}

// Tests that a queue left far above AccountQueue, the state a reset leaves
// behind after demoting a large pending list, is trimmed back to the bound in
// one admission pass, evicting from the highest gapped nonce down while a
// replacement keeps its slot.
func TestQueueAdmissionTrimsOversizedQueueInOnePass(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	var original *types.Transaction
	pool.mu.Lock()
	queued := newList(false)
	for nonce := uint64(100); nonce < 120; nonce++ {
		tx := pricedTransaction(nonce, 100000, big.NewInt(300000000), key)
		if nonce == 119 {
			original = tx
		}
		queued.Add(tx, 0)
		pool.all.Add(tx)
		pool.priced.Put(tx)
	}
	pool.queue.queued[addr] = queued
	pool.queue.beats[addr] = time.Now()
	pool.mu.Unlock()

	// The replacement at the highest nonce keeps its slot while the trim walks
	// down from the highest gapped nonce
	replacement := pricedTransaction(119, 100000, big.NewInt(900000000), key)
	if err := pool.addRemoteSync(replacement); err != nil {
		t.Fatalf("replacement rejected: %v", err)
	}

	list, ok := pool.queue.get(addr)
	if !ok {
		t.Fatalf("account queue missing after trim")
	}
	if list.Len() != 4 {
		t.Fatalf("queue size mismatch: have %d, want %d", list.Len(), 4)
	}
	for _, nonce := range []uint64{100, 101, 102, 119} {
		if !list.Contains(nonce) {
			t.Fatalf("nonce %d missing from trimmed queue", nonce)
		}
	}
	if tx := list.txs.Get(119); tx == nil || tx.Hash() != replacement.Hash() {
		t.Fatalf("nonce 119 does not hold the replacement")
	}
	if pool.all.Get(original.Hash()) != nil {
		t.Fatalf("replaced transaction still in the pool lookup")
	}
}

// Tests that a gap filler later in the batch makes a transaction above the
// current run admissible even when the queue still carries a stale prefix that
// keeps len(queue)-covered at the bound. Only the batch lookahead admits it:
// the capacity the projected promotion frees is not enough on its own.
func TestQueueAdmissionBatchLookaheadAboveStaleQueue(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 2)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	// Nonce 8 arrives before the filler 7 that makes it executable. The stale
	// prefix 0..2 is over AccountQueue once the run 5, 6 is discounted, so only
	// the lookahead over the rest of the batch can admit it.
	batch := types.Transactions{
		pricedTransaction(8, 100000, big.NewInt(300000000), key),
		pricedTransaction(7, 100000, big.NewInt(300000000), key),
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()

	// A dropped pending list leaves the tracked nonce at 5 while 0..2 are stale
	// and the executable run 5, 6 is still queued.
	queued := newList(false)
	for _, nonce := range []uint64{0, 1, 2, 5, 6} {
		tx := pricedTransaction(nonce, 100000, big.NewInt(300000000), key)
		queued.Add(tx, 0)
		pool.all.Add(tx)
		pool.priced.Put(tx)
	}
	pool.queue.queued[addr] = queued
	pool.queue.beats[addr] = time.Now()
	pool.pendingNonces.set(addr, 5)

	for i, tx := range batch {
		if err := pool.ValidateTxBasics(tx); err != nil {
			t.Fatalf("tx %d: failed to validate: %v", i, err)
		}
	}
	errs := make([]error, len(batch))
	pool.addTxsLocked(batch, errs, true)
	for i, err := range errs {
		if err != nil {
			t.Fatalf("tx %d (nonce %d) rejected: %v", i, batch[i].Nonce(), err)
		}
	}
	list, _ := pool.queue.get(addr)
	if !list.Contains(7) || !list.Contains(8) {
		t.Fatalf("batch transactions missing from the queue: contains(7)=%v contains(8)=%v",
			list.Contains(7), list.Contains(8))
	}
	if !list.Contains(0) || !list.Contains(1) {
		t.Fatalf("stale prefix below the pending nonce was trimmed")
	}
}
