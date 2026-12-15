// Copyright 2016 The go-ethereum Authors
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
	"math"
	"math/big"
	"math/rand"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

// preForkSpecial classifies txs as before TIPRandomizeDisable: txs to
// BlockSigners and to the randomize contract are both special.
func preForkSpecial(tx *types.Transaction) bool { return tx.IsSpecialTransaction(nil, nil) }

// Tests that transactions can be added to strict lists and list contents and
// nonce boundaries are correctly maintained.
func TestStrictListAdd(t *testing.T) {
	// Generate a list of transactions to insert
	key, _ := crypto.GenerateKey()

	txs := make(types.Transactions, 1024)
	for i := 0; i < len(txs); i++ {
		txs[i] = transaction(uint64(i), 0, key)
	}
	// Insert the transactions in a random order
	list := newList(true)
	for _, v := range rand.Perm(len(txs)) {
		list.Add(txs[v], DefaultConfig.PriceBump, preForkSpecial)
	}
	// Verify internal state
	if len(list.txs.items) != len(txs) {
		t.Errorf("transaction count mismatch: have %d, want %d", len(list.txs.items), len(txs))
	}
	for i, tx := range txs {
		if list.txs.items[tx.Nonce()] != tx {
			t.Errorf("item %d: transaction mismatch: have %v, want %v", i, list.txs.items[tx.Nonce()], tx)
		}
	}
}

// TestListAddVeryExpensive tests adding txs which exceed 256 bits in cost. It is
// expected that the list does not panic.
func TestListAddVeryExpensive(t *testing.T) {
	key, _ := crypto.GenerateKey()
	list := newList(true)
	for i := 0; i < 3; i++ {
		value := big.NewInt(100)
		gasprice, _ := new(big.Int).SetString("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 0)
		gaslimit := uint64(i)
		tx, _ := types.SignTx(types.NewTransaction(uint64(i), common.Address{}, value, gaslimit, gasprice, nil), types.HomesteadSigner{}, key)
		t.Logf("cost: %x bitlen: %d\n", tx.Cost(), tx.Cost().BitLen())
		list.Add(tx, DefaultConfig.PriceBump, preForkSpecial)
	}
}

// TestPricedListSetBaseFeeNilPreserved tests priced list set base fee nil preserved.
func TestPricedListSetBaseFeeNilPreserved(t *testing.T) {
	pl := newPricedList(newLookup())

	pl.SetBaseFee(nil)
	if pl.urgent.baseFee != nil {
		t.Fatalf("unexpected non-nil base fee after nil input")
	}
}

// TestPricedListSetBaseFeeOverflowClearsBaseFee tests priced list set base fee overflow clears base fee.
func TestPricedListSetBaseFeeOverflowClearsBaseFee(t *testing.T) {
	pl := newPricedList(newLookup())

	pl.SetBaseFee(big.NewInt(1))
	if pl.urgent.baseFee == nil {
		t.Fatalf("expected non-nil base fee after valid input")
	}

	overflow := new(big.Int).Lsh(big.NewInt(1), 300)
	pl.SetBaseFee(overflow)
	if pl.urgent.baseFee != nil {
		t.Fatalf("expected nil base fee when input overflows uint256")
	}
}

// TestPriceHeapCmp tests that the price heap comparison function works as intended.
// It also tests combinations where the basefee is higher than the gas fee cap, which
// are useful to sort in the mempool to support basefee changes.
func TestPriceHeapCmp(t *testing.T) {
	key, _ := crypto.GenerateKey()
	txs := []*types.Transaction{
		// nonce, gaslimit, gasfee, gastip
		dynamicFeeTx(0, 1000, big.NewInt(2), big.NewInt(1), key),
		dynamicFeeTx(0, 1000, big.NewInt(1), big.NewInt(2), key),
		dynamicFeeTx(0, 1000, big.NewInt(1), big.NewInt(1), key),
		dynamicFeeTx(0, 1000, big.NewInt(1), big.NewInt(0), key),
	}

	// create priceHeap
	ph := &priceHeap{}

	// now set the basefee on the heap
	for _, basefee := range []uint64{0, 1, 2, 3} {
		ph.baseFee = uint256.NewInt(basefee)

		for i := 0; i < len(txs); i++ {
			for j := 0; j < len(txs); j++ {
				switch {
				case i == j:
					if c := ph.cmp(txs[i], txs[j]); c != 0 {
						t.Errorf("tx %d should be equal priority to tx %d with basefee %d (cmp=%d)", i, j, basefee, c)
					}
				case i < j:
					if c := ph.cmp(txs[i], txs[j]); c != 1 {
						t.Errorf("tx %d vs tx %d comparison inconsistent with basefee %d (cmp=%d)", i, j, basefee, c)
					}
				}
			}
		}
	}
}

// TestListFilterUsesGas50xBlockForTokenFeeTransactions tests list filtering
// uses TxCost(number, cfg) instead of the legacy tx gas price when a
// token-fee transaction is evaluated after the Gas50x fork.
func TestListFilterUsesGas50xBlockForTokenFeeTransactions(t *testing.T) {
	to := common.HexToAddress("0x1000000000000000000000000000000000000001")
	tx := types.NewTransaction(0, to, big.NewInt(0), 1, big.NewInt(1), nil)
	list := newList(true)
	list.Add(tx, DefaultConfig.PriceBump, preForkSpecial)
	cfg := &params.ChainConfig{Gas50xBlock: big.NewInt(0)}

	removed, invalids := list.Filter(big.NewInt(0), tx.Gas(), map[common.Address]*big.Int{to: big.NewInt(1)}, big.NewInt(0), cfg)
	if len(invalids) != 0 {
		t.Fatalf("expected no invalids, got %d", len(invalids))
	}
	if len(removed) != 1 || removed[0].Hash() != tx.Hash() {
		t.Fatalf("expected transaction to be removed by Gas50x pricing, got %d removed", len(removed))
	}
	if list.Len() != 0 {
		t.Fatalf("expected list to be empty after filtering, have %d items", list.Len())
	}

	legacyCost := tx.Cost()
	if legacyCost.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("unexpected legacy tx cost: have %v want 1", legacyCost)
	}
	gas50xCost := tx.TxCost(big.NewInt(0), cfg)
	if gas50xCost.Cmp(big.NewInt(1)) <= 0 {
		t.Fatalf("expected gas50x tx cost to exceed legacy cost: have %v legacy %v", gas50xCost, legacyCost)
	}
	if gas50xCost.Cmp(big.NewInt(1)) <= 0 {
		t.Fatalf("expected gas50x tx cost to exceed legacy balance plus capacity: have %v threshold %v", gas50xCost, big.NewInt(1))
	}
	if legacyCost.Cmp(big.NewInt(1)) > 0 {
		t.Fatalf("expected legacy tx cost to remain within balance plus capacity: have %v threshold %v", legacyCost, big.NewInt(1))
	}
}

// TestListFilterDoesNotShortCircuitTokenFeeTransactions tests the cached
// early-return path does not keep underfunded TRC21 transactions when the
// runtime TxCost(number, cfg) exceeds the balance plus issuer fee capacity.
func TestListFilterDoesNotShortCircuitTokenFeeTransactions(t *testing.T) {
	to := common.HexToAddress("0x1000000000000000000000000000000000000002")
	tx := types.NewTransaction(0, to, big.NewInt(0), 1, big.NewInt(1), nil)
	list := newList(true)
	list.Add(tx, DefaultConfig.PriceBump, preForkSpecial)
	cfg := &params.ChainConfig{Gas50xBlock: big.NewInt(0)}

	removed, invalids := list.Filter(big.NewInt(1), tx.Gas(), map[common.Address]*big.Int{to: big.NewInt(0)}, big.NewInt(0), cfg)
	if len(invalids) != 0 {
		t.Fatalf("expected no invalids, got %d", len(invalids))
	}
	if len(removed) != 1 || removed[0].Hash() != tx.Hash() {
		t.Fatalf("expected transaction to be removed despite matching legacy cost cap, got %d removed", len(removed))
	}
}

// TestListFilterTRC21ValueNeedsOwnBalance checks that the issuer's fee
// capacity covers only the fee of a TRC21 transaction: the sender must hold the
// value itself, as at admission, or the transaction is evicted.
func TestListFilterTRC21ValueNeedsOwnBalance(t *testing.T) {
	to := common.HexToAddress("0x1000000000000000000000000000000000000003")
	cfg := &params.ChainConfig{}
	// Far more fee capacity than the transaction cost, value included.
	issuers := map[common.Address]*big.Int{to: new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(1000))}

	for _, tc := range []struct {
		name    string
		balance int64
		value   int64
		removed bool
	}{
		{name: "no value, no balance", balance: 0, value: 0},
		{name: "value held by sender", balance: 5, value: 5},
		{name: "value above sender balance", balance: 4, value: 5, removed: true},
		{name: "value with empty sender", balance: 0, value: 1, removed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := types.NewTransaction(0, to, big.NewInt(tc.value), params.TxGas, big.NewInt(1), nil)
			list := newList(true)
			list.Add(tx, DefaultConfig.PriceBump, preForkSpecial)

			unaffordable := list.hasUnaffordableTRC21Tx(big.NewInt(tc.balance), issuers, big.NewInt(1), cfg)
			removed, _ := list.Filter(big.NewInt(tc.balance), tx.Gas(), issuers, big.NewInt(1), cfg)
			if have := len(removed) == 1; have != tc.removed {
				t.Errorf("unexpected filter result: have removed %v want %v", have, tc.removed)
			}
			if unaffordable != tc.removed {
				t.Errorf("unexpected unaffordable check: have %v want %v", unaffordable, tc.removed)
			}
			if have := list.Len() == 0; have != tc.removed {
				t.Fatalf("unexpected list length %d", list.Len())
			}
		})
	}
}

func TestListHasTRC21ReceiverCacheTracksMutations(t *testing.T) {
	issuer := common.HexToAddress("0x1000000000000000000000000000000000000010")
	other := common.HexToAddress("0x1000000000000000000000000000000000000020")
	issuers := map[common.Address]*big.Int{issuer: big.NewInt(0)}

	list := newList(false)
	txIssuer := types.NewTransaction(0, issuer, big.NewInt(0), 1, big.NewInt(1), nil)
	if ok, _ := list.Add(txIssuer, DefaultConfig.PriceBump, preForkSpecial); !ok {
		t.Fatalf("failed to add issuer transaction")
	}
	if !list.hasTRC21Receiver(issuers) {
		t.Fatalf("expected issuer receiver to be cached")
	}

	txOtherReplacement := types.NewTransaction(0, other, big.NewInt(0), 1, big.NewInt(2), nil)
	if ok, _ := list.Add(txOtherReplacement, DefaultConfig.PriceBump, preForkSpecial); !ok {
		t.Fatalf("failed to replace issuer transaction")
	}
	if list.hasTRC21Receiver(issuers) {
		t.Fatalf("expected issuer receiver cache to clear after replacement")
	}

	txIssuerA := types.NewTransaction(1, issuer, big.NewInt(0), 1, big.NewInt(1), nil)
	txIssuerB := types.NewTransaction(2, issuer, big.NewInt(0), 1, big.NewInt(1), nil)
	if ok, _ := list.Add(txIssuerA, DefaultConfig.PriceBump, preForkSpecial); !ok {
		t.Fatalf("failed to add first issuer transaction")
	}
	if ok, _ := list.Add(txIssuerB, DefaultConfig.PriceBump, preForkSpecial); !ok {
		t.Fatalf("failed to add second issuer transaction")
	}
	if !list.hasTRC21Receiver(issuers) {
		t.Fatalf("expected issuer receiver cache to be restored")
	}

	if removed, _ := list.Remove(txIssuerA); !removed {
		t.Fatalf("failed to remove first issuer transaction")
	}
	if !list.hasTRC21Receiver(issuers) {
		t.Fatalf("expected issuer receiver cache to remain set while one tx remains")
	}

	if removed, _ := list.Remove(txIssuerB); !removed {
		t.Fatalf("failed to remove second issuer transaction")
	}
	if list.hasTRC21Receiver(issuers) {
		t.Fatalf("expected issuer receiver cache to clear when issuer txs are gone")
	}
}

// BenchmarkListAdd benchmarks list add.
func BenchmarkListAdd(t *testing.B) {
	// Generate a list of transactions to insert
	key, _ := crypto.GenerateKey()

	txs := make(types.Transactions, 100000)
	for i := 0; i < len(txs); i++ {
		txs[i] = transaction(uint64(i), 0, key)
	}
	// Insert the transactions in a random order
	list := newList(true)
	priceLimit := big.NewInt(int64(DefaultConfig.PriceLimit))
	t.ResetTimer()
	for _, v := range rand.Perm(len(txs)) {
		list.Add(txs[v], DefaultConfig.PriceBump, preForkSpecial)
		list.Filter(priceLimit, DefaultConfig.PriceBump, nil, nil, nil)
	}
}

// BenchmarkListCapOneTx benchmarks list cap one tx.
func BenchmarkListCapOneTx(b *testing.B) {
	// Generate a list of transactions to insert
	key, _ := crypto.GenerateKey()

	txs := make(types.Transactions, 32)
	for i := 0; i < len(txs); i++ {
		txs[i] = transaction(uint64(i), 0, key)
	}

	for b.Loop() {
		list := newList(true)
		// Insert the transactions in a random order
		for _, v := range rand.Perm(len(txs)) {
			list.Add(txs[v], DefaultConfig.PriceBump, preForkSpecial)
		}
		b.StartTimer()
		list.Cap(list.Len() - 1)
		b.StopTimer()
	}
}

// Tests that the cached contiguous-run length survives the mutations the map
// supports: extending above the run, filling a gap, removals inside and below
// it, Ready/Filter/Forward/Cap, and a different base.
func TestSortedMapRunLengthTracksMutations(t *testing.T) {
	m := NewSortedMap()
	tx := func(nonce uint64) *types.Transaction {
		return types.NewTransaction(nonce, common.Address{}, big.NewInt(1), 21000, big.NewInt(1), nil)
	}
	scan := func(base uint64) uint64 {
		var run uint64
		for m.items[base+run] != nil {
			run++
		}
		return run
	}
	check := func(base uint64) {
		t.Helper()
		if cached, want := m.RunLength(base), scan(base); cached != want {
			t.Fatalf("base %d: cached run length %d, want %d", base, cached, want)
		}
	}
	put := func(nonces ...uint64) {
		for _, nonce := range nonces {
			m.Put(tx(nonce))
		}
	}
	// Extending the run one nonce at a time, then filling a gap below a nonce
	// that was already queued: the cache must count what sits above the gap.
	put(10, 11, 12, 13)
	check(10)
	put(16)
	check(10)
	put(14)
	check(10)
	put(15)
	check(10)
	put(5)
	check(10)
	m.Remove(5)
	check(10)
	m.Remove(17)
	check(10)
	m.Remove(12)
	check(10)
	put(12)
	check(10)
	// Ready removes a prefix, Filter a suffix, Forward everything below a nonce
	// and Cap the highest nonces.
	if ready := m.Ready(10); len(ready) != 7 {
		t.Fatalf("ready count %d, want 7", len(ready))
	}
	check(10)
	put(10, 11, 12, 13, 14, 15, 16)
	check(10)
	m.Filter(func(tx *types.Transaction) bool { return tx.Nonce() >= 14 })
	check(10)
	put(12, 13)
	check(10)
	m.Forward(13)
	check(10)
	put(10, 11, 12, 13, 14, 15, 16, 17, 18, 19)
	check(10)
	m.Cap(5)
	check(10)
	put(30)
	check(10)
	check(30)
	// A run crossing MaxUint64 wraps: MaxUint64 and 0 are consecutive, and
	// removing either member must invalidate the cache.
	m = NewSortedMap()
	put(math.MaxUint64, 0)
	check(math.MaxUint64)
	m.Remove(0)
	check(math.MaxUint64)
	put(0)
	check(math.MaxUint64)
	m.Remove(math.MaxUint64)
	check(math.MaxUint64)
}

// Tests that removing the head of the cached run advances the cache instead of
// invalidating it, so successive head removals stay O(1).
func TestSortedMapRunLengthAdvancesOnHeadRemoval(t *testing.T) {
	t.Parallel()

	m := NewSortedMap()
	tx := func(nonce uint64) *types.Transaction {
		return types.NewTransaction(nonce, common.Address{}, big.NewInt(1), 21000, big.NewInt(1), nil)
	}
	for nonce := uint64(10); nonce < 15; nonce++ {
		m.Put(tx(nonce))
	}
	if n := m.RunLength(10); n != 5 {
		t.Fatalf("run length mismatch: have %d, want 5", n)
	}
	for i := uint64(1); i < 5; i++ {
		m.Remove(10 + i - 1)
		if !m.runValid || m.runBase != 10+i || m.runLen != 5-i {
			t.Fatalf("head removal %d did not advance the cache: valid=%v base=%d len=%d",
				i, m.runValid, m.runBase, m.runLen)
		}
		if n := m.RunLength(10 + i); n != 5-i {
			t.Fatalf("run length mismatch after head removal %d: have %d, want %d", i, n, 5-i)
		}
	}
	m.Remove(14)
	if n := m.RunLength(15); n != 0 {
		t.Fatalf("empty run mismatch: have %d, want 0", n)
	}
}

// Tests that RemoveBatch drops exactly the transactions that are present,
// keeps the rest sorted, and rebuilds the heap so the list stays usable.
func TestListRemoveBatch(t *testing.T) {
	t.Parallel()

	l := newList(false)
	tx := func(nonce uint64, cost int64) *types.Transaction {
		return types.NewTransaction(nonce, common.Address{}, big.NewInt(cost), 21000, big.NewInt(1), nil)
	}
	for _, nonce := range []uint64{1, 2, 3, 5, 8} {
		if inserted, _ := l.Add(tx(nonce, 1), 0, preForkSpecial); !inserted {
			t.Fatalf("failed to insert nonce %d", nonce)
		}
	}
	// The stranger shares a nonce with a stored transaction but not its hash.
	stranger := tx(3, 2)

	removed := l.RemoveBatch(types.Transactions{l.txs.Get(2), l.txs.Get(8), stranger})
	if len(removed) != 2 {
		t.Fatalf("removed count mismatch: have %d, want 2", len(removed))
	}
	if l.Len() != 3 {
		t.Fatalf("list size mismatch: have %d, want 3", l.Len())
	}
	for _, nonce := range []uint64{1, 3, 5} {
		if !l.Contains(nonce) {
			t.Fatalf("nonce %d missing after batch removal", nonce)
		}
	}
	if l.Contains(2) || l.Contains(8) {
		t.Fatalf("removed nonce still present")
	}
	if flattened := l.Flatten(); len(flattened) != 3 ||
		flattened[0].Nonce() != 1 || flattened[1].Nonce() != 3 || flattened[2].Nonce() != 5 {
		t.Fatalf("list is not sorted after batch removal")
	}
	// The heap is rebuilt, so the highest nonce is still reachable.
	if last := l.LastElement(); last == nil || last.Nonce() != 5 {
		t.Fatalf("last element mismatch after batch removal")
	}
	// Ready consumes the nonce heap: a stale entry for the deleted nonce 2
	// would surface as a nil or extra transaction.
	if ready := l.Ready(1); len(ready) != 1 || ready[0] == nil || ready[0].Nonce() != 1 {
		t.Fatalf("stale nonce heap after batch removal: %d transactions", len(ready))
	}
	// Unknown transactions are ignored.
	if removed := l.RemoveBatch(types.Transactions{stranger}); len(removed) != 0 {
		t.Fatalf("unexpected removal of a stranger: %d", len(removed))
	}
	if removed := l.RemoveBatch(nil); removed != nil {
		t.Fatalf("unexpected removal of an empty batch: %v", removed)
	}
}

// TestListAddRandomizeAfterTIPRandomizeDisable checks that the replacement rules
// follow the fork: before it a tx to the randomize contract is special and takes
// its nonce without a price bump; from the fork on it is a regular tx and needs
// the bump like any other.
func TestListAddRandomizeAfterTIPRandomizeDisable(t *testing.T) {
	key, _ := crypto.GenerateKey()
	signer := types.HomesteadSigner{}
	mk := func(price int64, payload byte) *types.Transaction {
		tx, err := types.SignTx(types.NewTransaction(0, common.RandomizeSMCBinary, big.NewInt(0), 100000, big.NewInt(price), []byte{payload}), signer, key)
		if err != nil {
			t.Fatalf("failed to sign tx: %v", err)
		}
		return tx
	}
	const fork = 10
	config := params.TestChainConfig.Clone()
	config.TIPRandomizeDisableBlock = big.NewInt(fork)
	at := func(number int64) func(*types.Transaction) bool {
		return func(tx *types.Transaction) bool { return tx.IsSpecialTransaction(config, big.NewInt(number)) }
	}

	for _, tt := range []struct {
		name      string
		isSpecial func(*types.Transaction) bool
		want      bool
	}{
		{"before the fork, special: replaced without a bump", at(fork - 1), true},
		{"after the fork, regular: needs the bump", at(fork), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l := newList(true)
			if ok, _ := l.Add(mk(100, 0x01), DefaultConfig.PriceBump, tt.isSpecial); !ok {
				t.Fatal("failed to insert the first tx")
			}
			if ok, _ := l.Add(mk(100, 0x02), DefaultConfig.PriceBump, tt.isSpecial); ok != tt.want {
				t.Fatalf("same-price replacement accepted = %v, want %v", ok, tt.want)
			}
		})
	}
}
