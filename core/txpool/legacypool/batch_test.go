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
	"math/rand"
	"reflect"
	"sort"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/txpool"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
)

// Tests the batch result ledger under global eviction pressure against a
// randomized invariant: at the end of the addTxsLocked pass, every transaction
// with a nil result must still be pooled or superseded by a later accepted
// transaction at the same sender and nonce. Promotion runs after the pass and
// may drop transactions silently, so the invariant is checked on the pass
// boundary.
func TestQueueAdmissionEvictionLedgerInvariant(t *testing.T) {
	t.Parallel()

	for seed := int64(1); seed <= 8; seed++ {
		rng := rand.New(rand.NewSource(seed))
		for trial := 0; trial < 10; trial++ {
			testEvictionLedgerInvariant(t, rng, seed, trial)
		}
	}
}

func testEvictionLedgerInvariant(t *testing.T, rng *rand.Rand, seed int64, trial int) {
	t.Helper()

	aq := uint64(rng.Intn(4) + 1)
	gs := uint64(rng.Intn(5) + 1)
	gq := uint64(rng.Intn(5) + 1)
	pool := setupQueueAdmissionPool(t, aq, gs, gq)

	nkeys := rng.Intn(3) + 1
	keys := make([]*ecdsa.PrivateKey, nkeys)
	addrs := make([]common.Address, nkeys)
	for i := range keys {
		keys[i] = fundedKey(t, pool)
		addrs[i] = crypto.PubkeyToAddress(keys[i].PublicKey)
	}
	var (
		txs  types.Transactions
		from []common.Address
	)
	for ki, key := range keys {
		for nonce := uint64(0); nonce <= 6; nonce++ {
			if rng.Intn(100) >= 60 {
				continue
			}
			price := int64(300_000_000 + rng.Intn(20)*10_000_000)
			txs = append(txs, pricedTransaction(nonce, 100000, big.NewInt(price), key))
			from = append(from, addrs[ki])
			if rng.Intn(100) < 35 {
				txs = append(txs, pricedTransaction(nonce, 100000, big.NewInt(price*2+1), key))
				from = append(from, addrs[ki])
			}
		}
	}
	if len(txs) == 0 {
		return
	}
	perm := rng.Perm(len(txs))
	batch := make(types.Transactions, len(txs))
	batchFrom := make([]common.Address, len(txs))
	for i, p := range perm {
		batch[i] = txs[p]
		batchFrom[i] = from[p]
	}

	errs := make([]error, len(batch))
	pool.mu.Lock()
	pool.addTxsLocked(batch, errs, true)
	pooled := make(map[common.Hash]bool)
	for _, list := range pool.pending {
		for _, tx := range list.Flatten() {
			pooled[tx.Hash()] = true
		}
	}
	for _, list := range pool.queue.queued {
		for _, tx := range list.Flatten() {
			pooled[tx.Hash()] = true
		}
	}
	pool.mu.Unlock()

	for i, err := range errs {
		hash := batch[i].Hash()
		if err != nil {
			if pooled[hash] && !errors.Is(err, txpool.ErrAlreadyKnown) {
				t.Fatalf("seed=%d trial=%d aq=%d gs=%d gq=%d tx[%d] nonce=%d rejected (%v) but still pooled\nbatch=%v",
					seed, trial, aq, gs, gq, i, batch[i].Nonce(), err, batchSummary(batch, batchFrom))
			}
			continue
		}
		if pooled[hash] {
			continue
		}
		superseded := false
		for j := i + 1; j < len(batch); j++ {
			if batchFrom[j] == batchFrom[i] && batch[j].Nonce() == batch[i].Nonce() &&
				errs[j] == nil && pooled[batch[j].Hash()] {
				superseded = true
				break
			}
		}
		if !superseded {
			t.Fatalf("seed=%d trial=%d aq=%d gs=%d gq=%d tx[%d] nonce=%d nil result but not pooled\nbatch=%v",
				seed, trial, aq, gs, gq, i, batch[i].Nonce(), batchSummary(batch, batchFrom))
		}
	}
}

// Tests that the batch is ordered per sender by ascending nonce while senders
// keep their first-seen order.
func TestBatchOrderGroupsSendersAndSortsNonces(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	keyA, _ := crypto.GenerateKey()
	keyB, _ := crypto.GenerateKey()
	txA := func(nonce uint64) *types.Transaction {
		return pricedTransaction(nonce, 100000, big.NewInt(300000000), keyA)
	}
	txB := func(nonce uint64) *types.Transaction {
		return pricedTransaction(nonce, 100000, big.NewInt(300000000), keyB)
	}
	txs := []*types.Transaction{txA(5), txB(3), txA(2), txB(1), txA(4)}
	errs := make([]error, len(txs))
	order := batchOrder(pool, txs, errs)
	want := []int{2, 4, 0, 3, 1}
	if !reflect.DeepEqual(order, want) {
		t.Fatalf("batch order mismatch: have %v, want %v", order, want)
	}
}

// Tests that a single batch that delivers the gap filler last still admits
// and promotes the whole executable run.
func TestQueueAdmissionGapFillLastStaysExecutable(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 64)
	key := fundedKey(t, pool)

	var batch types.Transactions
	for nonce := uint64(1); nonce <= 65; nonce++ {
		batch = append(batch, pricedTransaction(nonce, 100000, big.NewInt(300000000), key))
	}
	batch = append(batch, pricedTransaction(0, 100000, big.NewInt(300000000), key))
	for i, err := range pool.Add(batch, true) {
		if err != nil {
			t.Fatalf("tx %d (nonce %d) rejected: %v", i, batch[i].Nonce(), err)
		}
	}
	if pending, queued := pool.Stats(); pending != len(batch) || queued != 0 {
		t.Fatalf("pool stats = (%d pending, %d queued), want (%d, 0)", pending, queued, len(batch))
	}
	if got := pool.all.Count(); got != len(batch) {
		t.Fatalf("total transaction mismatch: have %d, want %d", got, len(batch))
	}
}

// Tests that a split batch keeps every accepted transaction: the second call
// delivers the fillers behind the first call's queued nonces.
func TestQueueAdmissionSplitBatchKeepsRun(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)

	first := types.Transactions{
		pricedTransaction(5, 100000, big.NewInt(300000000), key),
		pricedTransaction(4, 100000, big.NewInt(300000000), key),
		pricedTransaction(3, 100000, big.NewInt(300000000), key),
		pricedTransaction(2, 100000, big.NewInt(300000000), key),
	}
	for i, err := range pool.Add(first, true) {
		if err != nil {
			t.Fatalf("first batch tx %d rejected: %v", i, err)
		}
	}
	if pending, queued := pool.Stats(); pending != 0 || queued != len(first) {
		t.Fatalf("pool stats after first batch = (%d pending, %d queued), want (0, %d)", pending, queued, len(first))
	}
	second := types.Transactions{
		pricedTransaction(1, 100000, big.NewInt(300000000), key),
		pricedTransaction(0, 100000, big.NewInt(300000000), key),
	}
	for i, err := range pool.Add(second, true) {
		if err != nil {
			t.Fatalf("second batch tx %d rejected: %v", i, err)
		}
	}
	total := len(first) + len(second)
	if pending, queued := pool.Stats(); pending != total || queued != 0 {
		t.Fatalf("pool stats = (%d pending, %d queued), want (%d, 0)", pending, queued, total)
	}
	if got := pool.all.Count(); got != total {
		t.Fatalf("total transaction mismatch: have %d, want %d", got, total)
	}
}

// Tests that a duplicate hash in a batch reports ErrAlreadyKnown while the
// transaction remains pooled.
func TestQueueAdmissionDuplicateHashInBatch(t *testing.T) {
	t.Parallel()

	pool := setupQueueLimitPool(t, 4)
	key := fundedKey(t, pool)
	tx := pricedTransaction(1, 100000, big.NewInt(300000000), key)
	errs := pool.Add(types.Transactions{tx, tx}, true)
	if errs[0] != nil {
		t.Fatalf("first copy rejected: %v", errs[0])
	}
	if !errors.Is(errs[1], txpool.ErrAlreadyKnown) {
		t.Fatalf("second copy: err = %v, want %v", errs[1], txpool.ErrAlreadyKnown)
	}
	if !pool.Has(tx.Hash()) {
		t.Fatalf("duplicate batch discarded the pooled transaction")
	}
}

// Tests that a full pool rejects an underpriced batch transaction with
// ErrUnderpriced without evicting an existing transaction.
func TestQueueAdmissionUnderpricedFullPool(t *testing.T) {
	t.Parallel()

	pool := setupQueueAdmissionPool(t, 4, 2, 2)
	other := fundedKey(t, pool)
	key := fundedKey(t, pool)

	for _, nonce := range []uint64{0, 1, 3, 4} {
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, big.NewInt(900000000), other)); err != nil {
			t.Fatalf("seed tx %d: %v", nonce, err)
		}
	}
	if ctx := pool.all.Count(); ctx != 4 {
		t.Fatalf("seeded pool count = %d, want 4", ctx)
	}
	tx := pricedTransaction(1, 100000, big.NewInt(300000000), key)
	if err := pool.addRemoteSync(tx); !errors.Is(err, txpool.ErrUnderpriced) {
		t.Fatalf("underpriced batch tx: err = %v, want %v", err, txpool.ErrUnderpriced)
	}
	if pool.all.Count() != 4 {
		t.Fatalf("full pool lost a seeded transaction: have %d, want 4", pool.all.Count())
	}
}

// Tests that an underpriced transaction in a globally full pool is reported
// with ErrUnderpriced even when admission would first refuse it for the
// account queue bound.
func TestQueueAdmissionUnderpricedBeforeAccountLimit(t *testing.T) {
	t.Parallel()

	pool := setupQueueAdmissionPool(t, 2, 1, 2)
	key := fundedKey(t, pool)
	other := fundedKey(t, pool)

	for _, nonce := range []uint64{2, 3} {
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, big.NewInt(300000000), key)); err != nil {
			t.Fatalf("queued seed %d: %v", nonce, err)
		}
	}
	if err := pool.addRemoteSync(pricedTransaction(0, 100000, big.NewInt(900000000), other)); err != nil {
		t.Fatalf("pending seed: %v", err)
	}
	tx := pricedTransaction(9, 100000, big.NewInt(299000000), key)
	if err := pool.addRemoteSync(tx); !errors.Is(err, txpool.ErrUnderpriced) {
		t.Fatalf("underpriced admission: err = %v, want %v", err, txpool.ErrUnderpriced)
	}
	if pool.all.Count() != 3 {
		t.Fatalf("pool count after rejected admission = %d, want 3", pool.all.Count())
	}
}

// Tests that evicting another sender's pending transaction does not trim that
// sender's demoted tail during this batch, even when the insertion then fails.
func TestQueueAdmissionEvictedPendingDoesNotTrimOtherSender(t *testing.T) {
	t.Parallel()

	pool := setupQueueAdmissionPool(t, 2, 6, 2)
	sender := fundedKey(t, pool)
	replacer := fundedKey(t, pool)
	other := fundedKey(t, pool)
	senderAddr := crypto.PubkeyToAddress(sender.PublicKey)

	for nonce := uint64(0); nonce <= 4; nonce++ {
		price := big.NewInt(300000000 + int64(nonce)*1000000)
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, price, sender)); err != nil {
			t.Fatalf("sender tx %d: %v", nonce, err)
		}
	}
	if err := pool.addRemoteSync(pricedTransaction(0, 100000, big.NewInt(400000000), replacer)); err != nil {
		t.Fatalf("replacer seed: %v", err)
	}
	for nonce := uint64(2); nonce <= 3; nonce++ {
		price := big.NewInt(320000000 + int64(nonce)*1000000)
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, price, other)); err != nil {
			t.Fatalf("other queued tx %d: %v", nonce, err)
		}
	}

	// The replacement is above the cheapest queued transaction, so the full
	// pool discards sender's pending nonce 0 and demotes nonces 1..4 into its
	// future queue; the pending replacement then fails its price bump.
	replacement := pricedTransaction(0, 100000, big.NewInt(350000000), replacer)
	errs := make([]error, 1)
	pool.mu.Lock()
	pool.addTxsLocked(types.Transactions{replacement}, errs, true)
	list, _ := pool.queue.get(senderAddr)
	var nonces []uint64
	if list != nil {
		for _, tx := range list.Flatten() {
			nonces = append(nonces, tx.Nonce())
		}
	}
	count := pool.all.Count()
	pool.mu.Unlock()

	if !errors.Is(errs[0], txpool.ErrReplaceUnderpriced) {
		t.Fatalf("replacement err = %v, want %v", errs[0], txpool.ErrReplaceUnderpriced)
	}
	if !reflect.DeepEqual(nonces, []uint64{1, 2, 3, 4}) {
		t.Fatalf("evicted sender's demoted tail = %v, want [1 2 3 4]", nonces)
	}
	if count != 7 {
		t.Fatalf("pool count after failed replacement = %d, want 7", count)
	}
}

// Tests the sorted-batch queue semantics against a small reference model with
// random senders, nonces, gaps, replacements and account queue limits.
func TestQueueAdmissionModelDifferential(t *testing.T) {
	t.Parallel()

	totalTrims := 0
	for _, seed := range []int64{1, 2, 3} {
		rng := rand.New(rand.NewSource(seed))
		for trial := 0; trial < 25; trial++ {
			totalTrims += testBatchDifferential(t, rng, seed, trial)
		}
	}
	if totalTrims == 0 {
		t.Fatal("model differential never exercised the trim path")
	}
}

func testBatchDifferential(t *testing.T, rng *rand.Rand, seed int64, trial int) int {
	t.Helper()

	// The reference model covers admission, replacements and per-account
	// trims. setupQueueLimitPool leaves the default global limits in place, so
	// global eviction is never triggered here; TestQueueAdmissionEvictionLedgerInvariant
	// covers the ledger invariant under global pressure.
	aq := uint64(rng.Intn(4) + 1)
	pool := setupQueueLimitPool(t, aq)

	nkeys := rng.Intn(3) + 1
	keys := make([]*ecdsa.PrivateKey, nkeys)
	for i := range keys {
		keys[i] = fundedKey(t, pool)
		testAddBalance(pool, crypto.PubkeyToAddress(keys[i].PublicKey), big.NewInt(1_000_000_000_000_000_000))
	}
	// Seed a full gapped queue for the first sender so a later batch can
	// insert below its highest nonce and exercise the trim path.
	seedAddr := crypto.PubkeyToAddress(keys[0].PublicKey)
	initialQueues := map[common.Address]map[uint64]*types.Transaction{
		seedAddr: make(map[uint64]*types.Transaction),
	}
	var initial types.Transactions
	for nonce := uint64(2); nonce < 2+aq; nonce++ {
		price := big.NewInt(800000000 + int64(nonce)*1000000)
		tx := pricedTransaction(nonce, 100000, price, keys[0])
		initial = append(initial, tx)
		initialQueues[seedAddr][nonce] = tx
	}
	for i, err := range pool.Add(initial, true) {
		if err != nil {
			t.Fatalf("seed tx %d rejected: %v", i, err)
		}
	}
	var (
		txs  types.Transactions
		from []common.Address
	)
	for _, key := range keys {
		addr := crypto.PubkeyToAddress(key.PublicKey)
		used := make(map[uint64]map[int64]bool)
		for nonce := uint64(0); nonce <= 5; nonce++ {
			if rng.Intn(100) >= 55 {
				continue
			}
			price := int64(300_000_000 + rng.Intn(10)*10_000_000)
			add := func(p int64) {
				if used[nonce] == nil {
					used[nonce] = make(map[int64]bool)
				}
				if used[nonce][p] {
					p++
				}
				used[nonce][p] = true
				txs = append(txs, pricedTransaction(nonce, 100000, big.NewInt(p), key))
				from = append(from, addr)
			}
			add(price)
			if rng.Intn(100) < 30 {
				if rng.Intn(2) == 0 {
					add(price * 2)
				} else if price > 1000 {
					add(price - 1000)
				}
			}
		}
	}
	if len(txs) == 0 {
		return 0
	}
	perm := rng.Perm(len(txs))
	batch := make(types.Transactions, len(txs))
	batchFrom := make([]common.Address, len(txs))
	for i, p := range perm {
		batch[i] = txs[p]
		batchFrom[i] = from[p]
	}
	order := modelBatchOrder(batchFrom, batch)
	wantErrs, wantPending, wantQueued, trims := runBatchModel(batch, batchFrom, order, aq, initialQueues)

	gotErrs := pool.Add(batch, true)
	for i := range batch {
		if errorClass(gotErrs[i]) != errorClass(wantErrs[i]) {
			t.Fatalf("seed=%d trial=%d aq=%d tx[%d] nonce=%d: err=%v, want %v\nbatch=%v",
				seed, trial, aq, i, batch[i].Nonce(), gotErrs[i], wantErrs[i], batchSummary(batch, batchFrom))
		}
	}
	gotPending := make(map[common.Hash]bool)
	for _, list := range pool.pending {
		for _, tx := range list.Flatten() {
			gotPending[tx.Hash()] = true
		}
	}
	gotQueued := make(map[common.Hash]bool)
	for _, list := range pool.queue.queued {
		for _, tx := range list.Flatten() {
			gotQueued[tx.Hash()] = true
		}
	}
	if !reflect.DeepEqual(gotPending, wantPending) {
		t.Fatalf("seed=%d trial=%d aq=%d pending mismatch: have %d, want %d\nbatch=%v",
			seed, trial, aq, len(gotPending), len(wantPending), batchSummary(batch, batchFrom))
	}
	if !reflect.DeepEqual(gotQueued, wantQueued) {
		t.Fatalf("seed=%d trial=%d aq=%d queued mismatch: have %d, want %d\nbatch=%v",
			seed, trial, aq, len(gotQueued), len(wantQueued), batchSummary(batch, batchFrom))
	}
	// Every nil result must still be pooled, unless a later accepted
	// replacement at the same nonce superseded it.
	for i, err := range gotErrs {
		if err != nil {
			continue
		}
		hash := batch[i].Hash()
		if gotPending[hash] || gotQueued[hash] {
			continue
		}
		superseded := false
		for j := i + 1; j < len(batch); j++ {
			if batchFrom[j] == batchFrom[i] && batch[j].Nonce() == batch[i].Nonce() &&
				gotErrs[j] == nil && (gotPending[batch[j].Hash()] || gotQueued[batch[j].Hash()]) {
				superseded = true
				break
			}
		}
		if !superseded {
			t.Fatalf("seed=%d trial=%d aq=%d tx[%d] nonce=%d returned nil but is not pooled\nbatch=%v",
				seed, trial, aq, i, batch[i].Nonce(), batchSummary(batch, batchFrom))
		}
	}
	return trims
}

func modelBatchOrder(from []common.Address, txs []*types.Transaction) []int {
	var senders []common.Address
	groups := make(map[common.Address][]int)
	for i := range txs {
		if _, ok := groups[from[i]]; !ok {
			senders = append(senders, from[i])
		}
		groups[from[i]] = append(groups[from[i]], i)
	}
	var order []int
	for _, sender := range senders {
		idxs := groups[sender]
		sort.SliceStable(idxs, func(i, j int) bool {
			return txs[idxs[i]].Nonce() < txs[idxs[j]].Nonce()
		})
		order = append(order, idxs...)
	}
	return order
}

func modelRun(q map[uint64]*types.Transaction, start uint64) uint64 {
	var run uint64
	for q[start+run] != nil {
		run++
	}
	return run
}

func modelCanReplace(old, tx *types.Transaction) bool {
	if old.GasFeeCapCmp(tx) >= 0 || old.GasTipCapCmp(tx) >= 0 {
		return false
	}
	fee := new(big.Int).Mul(big.NewInt(110), old.GasFeeCap())
	fee.Div(fee, big.NewInt(100))
	tip := new(big.Int).Mul(big.NewInt(110), old.GasTipCap())
	tip.Div(tip, big.NewInt(100))
	return tx.GasFeeCapIntCmp(fee) >= 0 && tx.GasTipCapIntCmp(tip) >= 0
}

func modelTrim(q map[uint64]*types.Transaction, aq uint64, protect *types.Transaction) types.Transactions {
	run := modelRun(q, 0)
	over := len(q) - int(run) - int(aq)
	if over <= 0 {
		return nil
	}
	nonces := make([]uint64, 0, len(q))
	for nonce := range q {
		nonces = append(nonces, nonce)
	}
	sort.Slice(nonces, func(i, j int) bool { return nonces[i] > nonces[j] })
	var victims types.Transactions
	for _, nonce := range nonces {
		if nonce < run {
			continue
		}
		if protect != nil && q[nonce].Hash() == protect.Hash() {
			continue
		}
		victims = append(victims, q[nonce])
		if len(victims) == over {
			break
		}
	}
	return victims
}

func runBatchModel(txs types.Transactions, from []common.Address, order []int, aq uint64, initial map[common.Address]map[uint64]*types.Transaction) ([]error, map[common.Hash]bool, map[common.Hash]bool, int) {
	errs := make([]error, len(txs))
	prev := make([]int, len(txs))
	for i := range prev {
		prev[i] = -1
	}
	queues := make(map[common.Address]map[uint64]*types.Transaction)
	active := make(map[common.Hash]bool)
	inserted := make(map[common.Hash]int)
	lastAt := make(map[batchKey]int)
	for sender, seeded := range initial {
		q := make(map[uint64]*types.Transaction, len(seeded))
		for nonce, tx := range seeded {
			q[nonce] = tx
			active[tx.Hash()] = true
		}
		queues[sender] = q
	}
	trims := 0

	withdraw := func(tx *types.Transaction) {
		idx, ok := inserted[tx.Hash()]
		if !ok {
			return
		}
		for ; idx >= 0; idx = prev[idx] {
			if errs[idx] == nil {
				errs[idx] = txpool.ErrAccountLimitExceeded
			}
		}
	}
	for _, idx := range order {
		tx := txs[idx]
		hash := tx.Hash()
		if active[hash] {
			errs[idx] = txpool.ErrAlreadyKnown
			continue
		}
		sender := from[idx]
		q := queues[sender]
		if q == nil {
			q = make(map[uint64]*types.Transaction)
			queues[sender] = q
		}
		old := q[tx.Nonce()]
		if old != nil {
			if !modelCanReplace(old, tx) {
				errs[idx] = txpool.ErrReplaceUnderpriced
				continue
			}
		} else {
			// Reproduce the admission predicate over the queue as it is at
			// this point in sorted order.
			reject := false
			if len(q) >= int(aq) {
				run := modelRun(q, 0)
				accept := false
				switch {
				case tx.Nonce() == 0:
					accept = true
				case len(q)-int(run) < int(aq):
					accept = true
				case tx.Nonce() <= run:
					accept = true
				default:
					var top uint64
					hasTop := false
					for nonce := range q {
						if !hasTop || nonce > top {
							top, hasTop = nonce, true
						}
					}
					if hasTop && tx.Nonce() < top {
						accept = true
					}
				}
				reject = !accept
			}
			if reject {
				errs[idx] = txpool.ErrAccountLimitExceeded
				continue
			}
		}
		replacedQueued := old != nil
		if replacedQueued {
			delete(active, old.Hash())
		}
		q[tx.Nonce()] = tx
		active[hash] = true
		key := batchKey{sender, tx.Nonce()}
		if p, ok := lastAt[key]; ok {
			prev[idx] = p
		}
		lastAt[key] = idx
		inserted[hash] = idx

		var protect *types.Transaction
		if replacedQueued {
			protect = tx
		}
		victims := modelTrim(q, aq, protect)
		if len(victims) > 0 {
			trims++
		}
		for _, victim := range victims {
			delete(q, victim.Nonce())
			delete(active, victim.Hash())
			withdraw(victim)
		}
	}
	pending := make(map[common.Hash]bool)
	queued := make(map[common.Hash]bool)
	for _, q := range queues {
		run := modelRun(q, 0)
		for nonce, tx := range q {
			if nonce < run {
				pending[tx.Hash()] = true
			} else {
				queued[tx.Hash()] = true
			}
		}
	}
	return errs, pending, queued, trims
}

func errorClass(err error) string {
	switch {
	case err == nil:
		return "nil"
	case errors.Is(err, txpool.ErrAccountLimitExceeded):
		return "limit"
	case errors.Is(err, txpool.ErrReplaceUnderpriced):
		return "replace"
	case errors.Is(err, txpool.ErrAlreadyKnown):
		return "known"
	default:
		return err.Error()
	}
}

func batchSummary(txs types.Transactions, from []common.Address) string {
	out := ""
	for i, tx := range txs {
		out += fmt.Sprintf("[%d:%s nonce=%d price=%s] ", i, from[i].Hex()[:6], tx.Nonce(), tx.GasPrice())
	}
	return out
}
