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
func setupQueueLimitPool(t *testing.T, accountQueue uint64) *LegacyPool {
	t.Helper()

	return setupQueueAdmissionPool(t, accountQueue, testTxPoolConfig.GlobalSlots, testTxPoolConfig.GlobalQueue)
}

// setupQueueAdmissionPool creates a pool with custom per-account and global
// limits.
func setupQueueAdmissionPool(t *testing.T, accountQueue, globalSlots, globalQueue uint64) *LegacyPool {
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
	t.Cleanup(func() { pool.Close() })
	t.Cleanup(func() {
		if err := validatePoolInternals(pool); err != nil {
			t.Errorf("pool internals invalid: %v", err)
		}
	})
	<-pool.initDoneCh

	return pool
}

func fundedKey(t *testing.T, pool *LegacyPool) *ecdsa.PrivateKey {
	t.Helper()

	key, _ := crypto.GenerateKey()
	testAddBalance(pool, crypto.PubkeyToAddress(key.PublicKey), big.NewInt(1_000_000_000_000_000))
	return key
}

// Tests that a burst of executable transactions is admitted in full even when
// it is longer than AccountQueue: during the batch they still sit in the queue,
// but each one fills or extends the run from the pending nonce.
func TestQueueAdmissionAllowsExecutableBurst(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 2)
	key := fundedKey(t, pool)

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

// Tests that 100 transactions added in reverse nonce order are all admitted
// and promoted: the batch is processed from the gap filler up, so every
// transaction joins the executable run before the bound is measured.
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
	if pending, queued := pool.Stats(); pending != len(txs) || queued != 0 {
		t.Fatalf("pool stats = (%d pending, %d queued), want (%d, 0)", pending, queued, len(txs))
	}
	if got := pool.all.Count(); got != len(txs) {
		t.Fatalf("total transaction mismatch: have %d, want %d", got, len(txs))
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

// Tests that a transaction above everything queued is refused when the gapped
// part of the queue is full, so the caller observes the rejection instead of a
// silent trim.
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
// transaction that can never be accepted must fail with its own error, not with
// the temporary capacity rejection the local tracker retries.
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
	if err := pool.addRemoteSync(pricedTransaction(9, 100000, big.NewInt(300000000), key)); !errors.Is(err, txpool.ErrAccountLimitExceeded) {
		t.Fatalf("valid tx above the queue: err = %v, want %v", err, txpool.ErrAccountLimitExceeded)
	}
}

// Tests that a replacement accepted while the pool is globally full stays in
// the pool after promotion, even though the insertion evicts the cheapest
// queued transaction and the account queue then needs trimming. Every
// transaction this batch loses is reported back instead of returning nil.
func TestQueueAdmissionKeepsReplacementAfterGlobalEviction(t *testing.T) {
	t.Parallel()

	// Four executable slots plus four queued slots: admitting the replacement
	// overflows the pool, so making room evicts the cheapest queued transaction.
	pool := setupQueueAdmissionPool(t, 4, 4, 4)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	prices := map[uint64]int64{0: 300000000, 1: 310000000, 2: 320000000, 3: 330000000, 5: 350000000, 6: 360000000, 7: 370000000, 8: 380000000}
	var batch types.Transactions
	for _, nonce := range []uint64{0, 1, 2, 3, 5, 6, 7, 8} {
		batch = append(batch, pricedTransaction(nonce, 100000, big.NewInt(prices[nonce]), key))
	}
	replacement := pricedTransaction(8, 100000, big.NewInt(900000000), key)
	batch = append(batch, replacement)

	errs := pool.Add(batch, true)
	for i, err := range errs {
		nonce := batch[i].Nonce()
		lost := nonce == 0 || nonce == 5 || nonce == 6 || nonce == 7
		if lost {
			if !errors.Is(err, txpool.ErrAccountLimitExceeded) {
				t.Fatalf("tx %d (nonce %d): err = %v, want %v", i, nonce, err, txpool.ErrAccountLimitExceeded)
			}
			continue
		}
		if err != nil {
			t.Fatalf("tx %d (nonce %d) rejected: %v", i, nonce, err)
		}
	}
	if !pool.Has(replacement.Hash()) {
		t.Fatalf("replacement was dropped after the global eviction")
	}
	list, _ := pool.queue.get(addr)
	if queued := list.txs.Get(8); queued == nil || queued.Hash() != replacement.Hash() {
		t.Fatalf("nonce 8 does not hold the replacement")
	}
	if list.Contains(0) {
		t.Fatalf("globally full pool did not discard the cheapest queued transaction")
	}
	if list.Len() != 4 {
		t.Fatalf("queue size mismatch: have %d, want %d", list.Len(), 4)
	}
	if pool.all.Get(batch[7].Hash()) != nil {
		t.Fatalf("replaced transaction still in the pool lookup")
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

// Tests that the post-insertion trim leaves the queue alone when the insertion
// already made room: a globally full pool discards the cheapest queued
// transaction while admitting the gap filler, and the highest nonce must not
// be evicted on top of that.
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
		t.Fatalf("highest nonce was evicted twice")
	}
	if list.Contains(2) {
		t.Fatalf("globally full pool did not discard the cheapest queued transaction")
	}
	if pool.all.Count() != 6 {
		t.Fatalf("total transaction mismatch: have %d, want %d", pool.all.Count(), 6)
	}
}

// Tests that both transactions lost when a globally full pool discards the
// executable prefix of an account are reported back: the evicted prefix entry
// (nonce 0) and the incoming transaction (nonce 6) that no longer fits the
// gapped bound afterwards. A nil result would promise a transaction that is
// not in the pool.
func TestQueueAdmissionRejectsAfterPrefixEviction(t *testing.T) {
	t.Parallel()

	// One executable slot plus four queued slots: the batch fills the pool and
	// the last transaction makes the pool discard the cheapest one, nonce 0.
	pool := setupQueueAdmissionPool(t, 4, 1, 4)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	nonces := []uint64{0, 1, 2, 3, 5, 6}
	batch := make(types.Transactions, 0, len(nonces))
	for _, nonce := range nonces {
		// Increasing prices: nonce 0 is the cheapest, nonce 6 the priciest.
		price := big.NewInt(300000000 + int64(nonce)*1000000)
		batch = append(batch, pricedTransaction(nonce, 100000, price, key))
	}
	errs := pool.Add(batch, true)
	for i, err := range errs {
		if nonces[i] == 0 || nonces[i] == 6 {
			if !errors.Is(err, txpool.ErrAccountLimitExceeded) {
				t.Fatalf("nonce %d: err = %v, want %v", nonces[i], err, txpool.ErrAccountLimitExceeded)
			}
			continue
		}
		if err != nil {
			t.Fatalf("nonce %d: rejected: %v", nonces[i], err)
		}
	}
	list, _ := pool.queue.get(addr)
	if list.Len() != 4 {
		t.Fatalf("queue size mismatch: have %d, want %d", list.Len(), 4)
	}
	if list.Contains(6) {
		t.Fatalf("rejected transaction at nonce 6 was queued")
	}
	if pool.all.Count() != 4 {
		t.Fatalf("total transaction mismatch: have %d, want %d", pool.all.Count(), 4)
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
		queued.Add(tx, 0, preForkSpecial)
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
	if !special.IsSpecialTransaction(nil, nil) {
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

// Tests that a submission below a stale pending nonce does not make the
// post-insert trim evict the executable run above it. The incoming transaction
// is the highest gapped entry, so it is the one rejected and the run stays.
func TestQueueAdmissionStaleGapFillerKeepsRun(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	// A dropped pending list leaves the tracked nonce at 10 while nonces 0..3
	// and the executable run 10, 11 are still queued.
	pool.mu.Lock()
	queued := newList(false)
	for _, nonce := range []uint64{0, 1, 2, 3, 10, 11} {
		tx := pricedTransaction(nonce, 100000, big.NewInt(300000000), key)
		queued.Add(tx, 0, preForkSpecial)
		pool.all.Add(tx)
		pool.priced.Put(tx)
	}
	pool.queue.queued[addr] = queued
	pool.queue.beats[addr] = time.Now()
	pool.pendingNonces.set(addr, 10)
	pool.mu.Unlock()

	tx := pricedTransaction(4, 100000, big.NewInt(300000000), key)
	if err := pool.addRemoteSync(tx); !errors.Is(err, txpool.ErrAccountLimitExceeded) {
		t.Fatalf("stale gap filler: err = %v, want %v", err, txpool.ErrAccountLimitExceeded)
	}
	list, _ := pool.queue.get(addr)
	if !list.Contains(10) || !list.Contains(11) {
		t.Fatalf("executable run was trimmed: contains(10)=%v contains(11)=%v", list.Contains(10), list.Contains(11))
	}
	if list.Contains(4) {
		t.Fatalf("rejected transaction was left queued")
	}
	if list.Len() != 6 {
		t.Fatalf("queue size mismatch: have %d, want %d", list.Len(), 6)
	}
	if pool.all.Get(tx.Hash()) != nil {
		t.Fatalf("rejected transaction still in the pool lookup")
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
	var original *types.Transaction
	pool.mu.Lock()
	queued := newList(false)
	for _, nonce := range []uint64{3, 5, 6, 7, 8, 9} {
		tx := pricedTransaction(nonce, 100000, big.NewInt(300000000), key)
		if nonce == 9 {
			original = tx
		}
		queued.Add(tx, 0, preForkSpecial)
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
	if queued := list.txs.Get(9); queued == nil || queued.Hash() != replacement.Hash() {
		t.Fatalf("nonce 9 does not hold the replacement")
	}
	if pool.all.Get(original.Hash()) != nil {
		t.Fatalf("replaced transaction still in the pool lookup")
	}
	if list.Len() != 4 {
		t.Fatalf("queue size mismatch: have %d, want %d", list.Len(), 4)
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
		queued.Add(tx, 0, preForkSpecial)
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
		queued.Add(tx, 0, preForkSpecial)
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
		queued.Add(tx, 0, preForkSpecial)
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

// Tests that a transaction above everything queued is refused before it is
// inserted. If the admission check let it through, the globally full pool would
// discard the cheapest queued transaction while making room for a transaction
// the bound cannot keep.
func TestQueueAdmissionRejectsBeforeEviction(t *testing.T) {
	t.Parallel()

	pool := setupQueueAdmissionPool(t, 4, 2, 4)
	key := fundedKey(t, pool)
	other := fundedKey(t, pool)
	addr := crypto.PubkeyToAddress(key.PublicKey)

	// Fill the future queue up to AccountQueue with gapped nonces. Nonce 2 is
	// the cheapest entry and therefore the first eviction candidate.
	for nonce := uint64(2); nonce <= 5; nonce++ {
		price := big.NewInt(300000000 + int64(nonce))
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, price, key)); err != nil {
			t.Fatalf("tx %d: failed to add transaction: %v", nonce, err)
		}
	}
	for nonce := uint64(0); nonce < 2; nonce++ {
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, big.NewInt(500000000), other)); err != nil {
			t.Fatalf("filler tx %d: failed to add transaction: %v", nonce, err)
		}
	}
	// A pricier transaction above everything queued: inserting it first would
	// make room by discarding the cheapest queued transaction (nonce 2).
	err := pool.addRemoteSync(pricedTransaction(9, 100000, big.NewInt(600000000), key))
	if !errors.Is(err, txpool.ErrAccountLimitExceeded) {
		t.Fatalf("tx above the queue: err = %v, want %v", err, txpool.ErrAccountLimitExceeded)
	}
	list, _ := pool.queue.get(addr)
	if list.Len() != 4 {
		t.Fatalf("queue size mismatch: have %d, want 4", list.Len())
	}
	for nonce := uint64(2); nonce <= 5; nonce++ {
		if !list.Contains(nonce) {
			t.Fatalf("queued nonce %d was evicted by a rejected admission", nonce)
		}
	}
	if pool.all.Count() != 6 {
		t.Fatalf("total transaction mismatch: have %d, want 6", pool.all.Count())
	}
}
