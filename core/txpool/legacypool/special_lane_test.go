// Copyright 2026 The XDPoSChain Authors
// This file is part of the XDPoSChain library.
//
// The XDPoSChain library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The XDPoSChain library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the XDPoSChain library. If not, see <http://www.gnu.org/licenses/>.

package legacypool

import (
	"crypto/ecdsa"
	"errors"
	"math/big"
	"sync/atomic"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/txpool"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/params"
)

func signTxDataWithHash(number uint64, blockHash common.Hash) []byte {
	data := common.Hex2Bytes(common.HexSignMethod)
	data = append(data, common.LeftPadBytes(new(big.Int).SetUint64(number).Bytes(), 32)...)
	return append(data, blockHash.Bytes()...)
}

func makeSignTx(signer types.Signer, key *ecdsa.PrivateKey, nonce, blockNum uint64, tag byte) *types.Transaction {
	return types.MustSignNewTx(key, signer, &types.LegacyTx{
		Nonce:    nonce,
		To:       &common.BlockSignersBinary,
		Gas:      200_000,
		GasPrice: big.NewInt(0),
		Value:    big.NewInt(0),
		Data:     signTxDataAt(blockNum, tag),
	})
}

func makeSignTxForHash(signer types.Signer, key *ecdsa.PrivateKey, nonce, blockNum uint64, blockHash common.Hash) *types.Transaction {
	return types.MustSignNewTx(key, signer, &types.LegacyTx{
		Nonce:    nonce,
		To:       &common.BlockSignersBinary,
		Gas:      200_000,
		GasPrice: big.NewInt(0),
		Value:    big.NewInt(0),
		Data:     signTxDataWithHash(blockNum, blockHash),
	})
}

func makeRandomizeTx(signer types.Signer, key *ecdsa.PrivateKey, nonce uint64, gasPrice *big.Int, tag byte) *types.Transaction {
	data := append(common.Hex2Bytes(common.HexSetSecret), make([]byte, 96)...)
	data[len(data)-1] = tag
	return types.MustSignNewTx(key, signer, &types.LegacyTx{
		Nonce:    nonce,
		To:       &common.RandomizeSMCBinary,
		Gas:      200_000,
		GasPrice: gasPrice,
		Value:    big.NewInt(0),
		Data:     data,
	})
}

func makeRegularTx(signer types.Signer, key *ecdsa.PrivateKey, nonce uint64, gasPrice *big.Int) *types.Transaction {
	return types.MustSignNewTx(key, signer, &types.LegacyTx{
		Nonce:    nonce,
		To:       &common.Address{0xaa},
		Gas:      params.TxGas,
		GasPrice: gasPrice,
		Value:    big.NewInt(100),
	})
}

func newSpecialLanePool(t *testing.T, chainCfg *params.ChainConfig, poolCfg Config, headNum uint64) (*LegacyPool, *laggingHeadChain) {
	t.Helper()
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	chain := &laggingHeadChain{
		testBlockChain: newTestBlockChain(chainCfg, 10_000_000, statedb, new(event.Feed)),
		head:           headNum,
	}
	pool := New(poolCfg, chain)
	if err := pool.Init(poolCfg.PriceLimit, chain.CurrentBlock(), newReserver()); err != nil {
		t.Fatalf("pool.Init: %v", err)
	}
	t.Cleanup(func() { pool.Close() })
	<-pool.initDoneCh
	return pool, chain
}

// TestSpecialLaneCapacityIsolation verifies B1/F1: special-lane transactions
// (0x89 and pre-TIPRandomizeDisable 0x90) consume 0 regular slots, stay out of
// the price heap, survive higher-priced regular floods, SetGasTip bumps, and
// GlobalSlots/GlobalQueue truncation without displacing regular transactions.
func TestSpecialLaneCapacityIsolation(t *testing.T) {
	t.Parallel()

	chainCfg := signTxRulesTestConfig()
	chainCfg.TIPRandomizeDisableBlock = big.NewInt(1000)

	poolCfg := testTxPoolConfig
	poolCfg.AccountSlots = 2
	poolCfg.GlobalSlots = 4
	poolCfg.AccountQueue = 2
	poolCfg.GlobalQueue = 2

	pool, _ := newSpecialLanePool(t, chainCfg, poolCfg, 30)

	signerAKey, _ := crypto.GenerateKey()
	signerBKey, _ := crypto.GenerateKey()
	signerA := crypto.PubkeyToAddress(signerAKey.PublicKey)
	signerB := crypto.PubkeyToAddress(signerBKey.PublicKey)
	pool.SetSigner(func(addr common.Address) bool {
		return addr == signerA || addr == signerB
	})
	testAddBalance(pool, signerA, big.NewInt(1))
	testAddBalance(pool, signerB, big.NewInt(1))

	minPrice := big.NewInt(common.DefaultMinGasPrice)
	// Fill GlobalSlots with 4 regular pending txs from 2 accounts.
	regKeys := make([]*ecdsa.PrivateKey, 2)
	var regTxs []*types.Transaction
	for i := range regKeys {
		k, _ := crypto.GenerateKey()
		regKeys[i] = k
		testAddBalance(pool, crypto.PubkeyToAddress(k.PublicKey), new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(10)))
		for n := range uint64(2) {
			tx := makeRegularTx(pool.signer, k, n, new(big.Int).Mul(minPrice, big.NewInt(2)))
			if err := pool.addRemoteSync(tx); err != nil {
				t.Fatalf("add regular tx (%d,%d): %v", i, n, err)
			}
			regTxs = append(regTxs, tx)
		}
	}
	if got := pool.all.Slots(); got != 4 {
		t.Fatalf("regular slots = %d, want 4", got)
	}

	// Admit pending and queued special-lane txs (0x89 and 0x90) at 0 gas price
	// while the pool is already at GlobalSlots.
	signPending := makeSignTx(pool.signer, signerAKey, 0, 15, 1)
	randPending := makeRandomizeTx(pool.signer, signerAKey, 1, common.Big0, 2)
	signQueued := makeSignTx(pool.signer, signerBKey, 2, 15, 3)
	randQueued := makeRandomizeTx(pool.signer, signerBKey, 3, common.Big0, 4)

	for _, tx := range []*types.Transaction{signPending, randPending, signQueued, randQueued} {
		if err := pool.addRemoteSync(tx); err != nil {
			t.Fatalf("admit special tx %s on full pool: %v", tx.Hash().Hex(), err)
		}
		if !pool.all.IsExempt(tx.Hash()) {
			t.Fatalf("special tx %s should be exempt", tx.Hash().Hex())
		}
	}

	// Special txs consume 0 regular slots and displaced 0 regular txs.
	if got := pool.all.Slots(); got != 4 {
		t.Fatalf("slots after adding specials = %d, want 4", got)
	}
	for _, tx := range regTxs {
		if pool.all.Get(tx.Hash()) == nil {
			t.Fatalf("regular tx %s was displaced by special-lane tx", tx.Hash().Hex())
		}
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals after special add: %v", err)
	}

	// Flood with higher-priced regular pending txs to trigger price-heap eviction
	// and truncatePending while specials survive.
	highPrice := new(big.Int).Mul(minPrice, big.NewInt(20))
	for i := range 4 {
		k, _ := crypto.GenerateKey()
		testAddBalance(pool, crypto.PubkeyToAddress(k.PublicKey), new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(10)))
		if err := pool.addRemoteSync(makeRegularTx(pool.signer, k, 0, highPrice)); err != nil {
			t.Fatalf("add high-priced regular pending tx %d: %v", i, err)
		}
	}

	// Bump gas tip far above 0; special txs must survive SetGasTip / TxsBelowTip
	// while regular txs are evicted, freeing slots for a GlobalQueue flood.
	pool.SetGasTip(new(big.Int).Mul(minPrice, big.NewInt(100)))
	if got := pool.all.Slots(); got != 0 {
		t.Fatalf("regular slots after high SetGasTip = %d, want 0", got)
	}

	// Now flood regular queued txs above GlobalQueue (2) and trigger truncateQueue.
	veryHighPrice := new(big.Int).Mul(minPrice, big.NewInt(200))
	for i := range 4 {
		k, _ := crypto.GenerateKey()
		testAddBalance(pool, crypto.PubkeyToAddress(k.PublicKey), new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(10)))
		if err := pool.addRemoteSync(makeRegularTx(pool.signer, k, 5, veryHighPrice)); err != nil {
			t.Fatalf("add regular queued tx %d: %v", i, err)
		}
	}
	<-pool.requestReset(nil, nil)
	// truncateQueue must trim regular queued down to GlobalQueue (2) while
	// preserving all special-lane txs (pending and queued).
	if got := pool.all.Slots(); got != 2 {
		t.Fatalf("regular slots after truncateQueue = %d, want 2 (GlobalQueue)", got)
	}

	for _, tx := range []*types.Transaction{signPending, randPending, signQueued, randQueued} {
		if pool.all.Get(tx.Hash()) == nil {
			t.Fatalf("special tx %s was evicted by regular flood / SetGasTip / truncateQueue", tx.Hash().Hex())
		}
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals after flood, SetGasTip, and truncateQueue: %v", err)
	}
}

// TestSpecialLaneQueueAdmissionExempt verifies B1/F1 against #3076 queue
// admission rules: special-lane txs bypass admitFutureTx, do not count toward
// AccountQueue / futureQueueOverLimit, do not trick admitFutureTx when parked
// at a high nonce, and are preserved by post-insert trim and promoteExecutables.
func TestSpecialLaneQueueAdmissionExempt(t *testing.T) {
	t.Parallel()

	minPrice := big.NewInt(common.DefaultMinGasPrice)

	t.Run("gapped special txs bypass AccountQueue and do not distort regular ceiling", func(t *testing.T) {
		t.Parallel()

		chainCfg := signTxRulesTestConfig()
		chainCfg.TIPRandomizeDisableBlock = big.NewInt(1000)
		poolCfg := testTxPoolConfig
		poolCfg.AccountQueue = 2

		pool, _ := newSpecialLanePool(t, chainCfg, poolCfg, 30)
		key, _ := crypto.GenerateKey()
		addr := crypto.PubkeyToAddress(key.PublicKey)
		pool.SetSigner(func(a common.Address) bool { return a == addr })
		testAddBalance(pool, addr, new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(10)))

		// Fill AccountQueue (2) with gapped regular txs at nonces 2 and 3.
		reg2 := makeRegularTx(pool.signer, key, 2, minPrice)
		reg3 := makeRegularTx(pool.signer, key, 3, minPrice)
		for _, tx := range []*types.Transaction{reg2, reg3} {
			if err := pool.addRemoteSync(tx); err != nil {
				t.Fatalf("add regular nonce %d: %v", tx.Nonce(), err)
			}
		}

		// Gapped special txs at high nonces 100 and 101 must be admitted even
		// though regular AccountQueue is full.
		spec100 := makeSignTx(pool.signer, key, 100, 15, 1)
		spec101 := makeRandomizeTx(pool.signer, key, 101, common.Big0, 2)
		for _, tx := range []*types.Transaction{spec100, spec101} {
			if err := pool.addRemoteSync(tx); err != nil {
				t.Fatalf("add gapped special nonce %d: %v", tx.Nonce(), err)
			}
		}

		// Adversarial check: a 3rd gapped regular tx at nonce 50 is below the
		// special tx at nonce 100, but above the highest gapped regular nonce (3).
		// admitFutureTx must compute max regular nonce (3) and reject nonce 50.
		reg50 := makeRegularTx(pool.signer, key, 50, minPrice)
		if err := pool.addRemoteSync(reg50); !errors.Is(err, txpool.ErrAccountLimitExceeded) {
			t.Fatalf("regular nonce 50 above regular queue cap: err = %v, want %v", err, txpool.ErrAccountLimitExceeded)
		}

		// A lower gapped regular tx at nonce 1 IS admitted and must trim the
		// highest gapped regular tx (nonce 3), leaving specials at 100 & 101 intact.
		reg1 := makeRegularTx(pool.signer, key, 1, minPrice)
		if err := pool.addRemoteSync(reg1); err != nil {
			t.Fatalf("add lower gapped regular nonce 1: %v", err)
		}
		if pool.all.Get(reg3.Hash()) != nil {
			t.Fatal("expected highest gapped regular tx (nonce 3) to be trimmed")
		}
		for _, want := range []*types.Transaction{reg1, reg2, spec100, spec101} {
			if pool.all.Get(want.Hash()) == nil {
				t.Fatalf("expected tx nonce %d to remain pooled", want.Nonce())
			}
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatalf("validatePoolInternals: %v", err)
		}
	})

	t.Run("batch insert and promoteExecutables trim only excess regular queued txs", func(t *testing.T) {
		t.Parallel()

		chainCfg := signTxRulesTestConfig()
		chainCfg.TIPRandomizeDisableBlock = big.NewInt(1000)
		poolCfg := testTxPoolConfig
		poolCfg.AccountQueue = 2

		pool, _ := newSpecialLanePool(t, chainCfg, poolCfg, 30)
		key, _ := crypto.GenerateKey()
		addr := crypto.PubkeyToAddress(key.PublicKey)
		pool.SetSigner(func(a common.Address) bool { return a == addr })
		testAddBalance(pool, addr, new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(10)))

		// Reverse-nonce batch containing 4 gapped regulars (2..5) + 2 specials (10, 11).
		// Sorted-batch admission processes ascending nonces per sender, so reg2 and reg3
		// fill AccountQueue, reg4 and reg5 are rejected with ErrAccountLimitExceeded, and
		// spec10/spec11 remain exempt.
		spec11 := makeRandomizeTx(pool.signer, key, 11, common.Big0, 11)
		spec10 := makeSignTx(pool.signer, key, 10, 15, 10)
		reg5 := makeRegularTx(pool.signer, key, 5, minPrice)
		reg4 := makeRegularTx(pool.signer, key, 4, minPrice)
		reg3 := makeRegularTx(pool.signer, key, 3, minPrice)
		reg2 := makeRegularTx(pool.signer, key, 2, minPrice)

		batch := []*types.Transaction{spec11, spec10, reg5, reg4, reg3, reg2}
		errs := pool.Add(batch, true)
		for i, err := range errs {
			if batch[i] == reg4 || batch[i] == reg5 {
				if !errors.Is(err, txpool.ErrAccountLimitExceeded) {
					t.Fatalf("batch Add[%d] (nonce %d): err = %v, want %v", i, batch[i].Nonce(), err, txpool.ErrAccountLimitExceeded)
				}
				continue
			}
			if err != nil {
				t.Fatalf("batch Add[%d] (nonce %d): %v", i, batch[i].Nonce(), err)
			}
		}
		// Only lowest 2 regular nonces (2, 3) plus both specials (10, 11) should remain.
		for _, want := range []*types.Transaction{reg2, reg3, spec10, spec11} {
			if pool.all.Get(want.Hash()) == nil {
				t.Fatalf("expected tx nonce %d to survive AccountQueue admission", want.Nonce())
			}
		}
		for _, dropped := range []*types.Transaction{reg4, reg5} {
			if pool.all.Get(dropped.Hash()) != nil {
				t.Fatalf("expected excess regular tx nonce %d to be rejected", dropped.Nonce())
			}
		}
		// A later batch of lower regular nonces (1) triggers trimFutureQueue: it must
		// trim the highest gapped regular (reg3) while keeping special-lane txs (10, 11).
		reg1 := makeRegularTx(pool.signer, key, 1, minPrice)
		if err := pool.addRemoteSync(reg1); err != nil {
			t.Fatalf("add lower gapped regular nonce 1: %v", err)
		}
		if pool.all.Get(reg3.Hash()) != nil {
			t.Fatal("expected highest gapped regular tx (nonce 3) to be trimmed")
		}
		for _, want := range []*types.Transaction{reg1, reg2, spec10, spec11} {
			if pool.all.Get(want.Hash()) == nil {
				t.Fatalf("expected tx nonce %d to survive trimFutureQueue", want.Nonce())
			}
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatalf("validatePoolInternals: %v", err)
		}
	})
}

// TestSpecialLaneForkCrossingAccounting verifies B6/F1: crossing
// TIPRandomizeDisable forward and backward (including reverse crossing under
// transient snapshot error and requestReset(old, nil)) preserves exact
// all.Slots(), all.exempt, and priced.stales without underflow or drift.
func TestSpecialLaneForkCrossingAccounting(t *testing.T) {
	t.Parallel()

	const fork = 5
	chainCfg := signTxRulesTestConfig()
	chainCfg.TIPRandomizeDisableBlock = big.NewInt(fork)

	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	bc := &reorgTestChain{
		testBlockChain: newTestBlockChain(chainCfg, 10_000_000, statedb, new(event.Feed)),
		blocks:         make(map[common.Hash]*types.Block),
	}
	// Build a linear chain 0..5.
	headers := make([]*types.Header, 6)
	var parentHash common.Hash
	for i := range headers {
		h := &types.Header{
			ParentHash: parentHash,
			Number:     big.NewInt(int64(i)),
			Root:       types.EmptyRootHash,
			GasLimit:   10_000_000,
		}
		blk := types.NewBlock(h, nil, nil, nil)
		bc.blocks[blk.Hash()] = blk
		headers[i] = blk.Header()
		parentHash = blk.Hash()
	}

	pool := New(testTxPoolConfig, bc)
	if err := pool.Init(testTxPoolConfig.PriceLimit, headers[3], newReserver()); err != nil {
		t.Fatalf("pool.Init: %v", err)
	}
	defer pool.Close()
	<-pool.initDoneCh

	signerAKey, _ := crypto.GenerateKey()
	signerBKey, _ := crypto.GenerateKey()
	outsiderKey, _ := crypto.GenerateKey()
	regKey, _ := crypto.GenerateKey()
	signerA := crypto.PubkeyToAddress(signerAKey.PublicKey)
	signerB := crypto.PubkeyToAddress(signerBKey.PublicKey)
	outsider := crypto.PubkeyToAddress(outsiderKey.PublicKey)
	regAddr := crypto.PubkeyToAddress(regKey.PublicKey)

	var snapshotErr atomic.Bool
	pool.SetSignerCheck(func(_ *types.Header, addr common.Address) (bool, error) {
		if snapshotErr.Load() {
			return false, errors.New("snapshot temporarily unavailable")
		}
		return addr == signerA || addr == signerB, nil
	})
	for _, addr := range []common.Address{signerA, signerB, outsider, regAddr} {
		testAddBalance(pool, addr, new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(10)))
	}

	minPrice := new(big.Int).Mul(big.NewInt(params.GWei), big.NewInt(50))
	// At head=3 (pending=4 < fork): add priced 0x90 (survives fork), a second
	// priced 0x90 (removed post-fork to verify flipped slot accounting), zero-price
	// 0x90 (swept on fork), 0x89 sign tx (stays exempt), and a regular tx.
	pricedRand := makeRandomizeTx(pool.signer, signerAKey, 0, minPrice, 1)
	pricedRandFlipRemove := makeRandomizeTx(pool.signer, signerAKey, 2, minPrice, 9)
	zeroRand := makeRandomizeTx(pool.signer, signerBKey, 0, common.Big0, 2)
	signTx := makeSignTx(pool.signer, signerAKey, 1, 0, 3)
	regTx := makeRegularTx(pool.signer, regKey, 0, minPrice)

	for _, tx := range []*types.Transaction{pricedRand, pricedRandFlipRemove, zeroRand, signTx, regTx} {
		if err := pool.addRemoteSync(tx); err != nil {
			t.Fatalf("pre-fork add %s: %v", tx.Hash().Hex(), err)
		}
	}
	if !pool.all.IsExempt(pricedRand.Hash()) || !pool.all.IsExempt(pricedRandFlipRemove.Hash()) || !pool.all.IsExempt(zeroRand.Hash()) || !pool.all.IsExempt(signTx.Hash()) {
		t.Fatal("pre-fork special txs must be marked exempt")
	}
	if got := pool.all.Slots(); got != 1 {
		t.Fatalf("pre-fork slots = %d, want 1 (regular only)", got)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals pre-fork: %v", err)
	}

	// Cross TIPRandomizeDisable forward: head 3 -> 4 (pending 4 -> 5 == fork).
	<-pool.requestReset(headers[3], headers[4])

	if pool.all.Get(zeroRand.Hash()) != nil {
		t.Fatal("zero-price 0x90 must be swept on forward TIPRandomizeDisable crossing")
	}
	if pool.all.Get(pricedRand.Hash()) == nil || pool.all.Get(pricedRandFlipRemove.Hash()) == nil {
		t.Fatal("priced 0x90 txs must survive forward TIPRandomizeDisable crossing")
	}
	if pool.all.IsExempt(pricedRand.Hash()) || pool.all.IsExempt(pricedRandFlipRemove.Hash()) {
		t.Fatal("surviving 0x90 txs must flip to non-exempt post-TIPRandomizeDisable")
	}
	if !pool.all.IsExempt(signTx.Hash()) {
		t.Fatal("0x89 sign tx must stay exempt post-TIPRandomizeDisable")
	}
	if got := pool.all.Slots(); got != 3 {
		t.Fatalf("post-fork slots = %d, want 3 (regTx + 2 pricedRand)", got)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals after forward crossing: %v", err)
	}

	// Replace pricedRandFlipRemove post-fork with a bumped regular tx to verify
	// removing a fork-flipped 0x90 decrements slots and tracks stales cleanly.
	bumpedReg := makeRegularTx(pool.signer, signerAKey, 2, new(big.Int).Mul(minPrice, big.NewInt(2)))
	if err := pool.addRemoteSync(bumpedReg); err != nil {
		t.Fatalf("post-fork replace flipped 0x90 with bumped regular tx: %v", err)
	}
	if pool.all.Get(pricedRandFlipRemove.Hash()) != nil {
		t.Fatal("pricedRandFlipRemove should have been replaced")
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals after replacing fork-flipped 0x90: %v", err)
	}

	// Post-fork, an outsider can submit a priced 0x90 tx (now a regular tx).
	outsiderRand := makeRandomizeTx(pool.signer, outsiderKey, 0, minPrice, 4)
	if err := pool.addRemoteSync(outsiderRand); err != nil {
		t.Fatalf("post-fork outsider priced 0x90 rejected: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals after post-fork outsider 0x90: %v", err)
	}

	// Reorg backward across TIPRandomizeDisable: head 4 -> 3 (pending 5 -> 4 < fork).
	<-pool.requestReset(headers[4], headers[3])

	if pool.all.Get(outsiderRand.Hash()) != nil {
		t.Fatal("outsider 0x90 must be swept on backward TIPRandomizeDisable crossing")
	}
	if pool.all.Get(pricedRand.Hash()) == nil {
		t.Fatal("signer priced 0x90 must survive backward TIPRandomizeDisable crossing")
	}
	if !pool.all.IsExempt(pricedRand.Hash()) {
		t.Fatal("surviving signer 0x90 must flip back to exempt after backward crossing")
	}
	if got := pool.all.Slots(); got != 2 {
		t.Fatalf("post-rewind slots = %d, want 2 (regTx + bumpedReg)", got)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals after backward crossing: %v", err)
	}

	// Cross forward again, re-add outsiderRand, then cross backward while the
	// signer snapshot returns a transient error: reverse sweep must defer
	// candidate-based eviction rather than dropping valid txs, and accounting
	// must remain exact.
	<-pool.requestReset(headers[3], headers[4])
	outsiderRand2 := makeRandomizeTx(pool.signer, outsiderKey, 0, minPrice, 5)
	if err := pool.addRemoteSync(outsiderRand2); err != nil {
		t.Fatalf("re-add outsider 0x90 post-fork: %v", err)
	}
	snapshotErr.Store(true)
	<-pool.requestReset(headers[4], headers[3])
	snapshotErr.Store(false)

	if pool.all.Get(pricedRand.Hash()) == nil || pool.all.Get(outsiderRand2.Hash()) == nil {
		t.Fatal("reverse crossing under snapshot error must defer candidate-based eviction")
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals after reverse crossing with snapshot error: %v", err)
	}

	// Exercise requestReset(nil, nil) (newHead == nil resolves to CurrentBlock,
	// number 0) and confirm Reheap/Recount keep internals consistent.
	<-pool.requestReset(nil, nil)
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals after requestReset(nil, nil): %v", err)
	}
}

// TestSpecialLaneTruncatePendingSpecialTailFairness verifies B14/F10
// (CodeRabbit #13): an account with regular pending txs above AccountSlots plus
// a special-lane tail (or interleaved special txs) still has its excess regular
// pending txs trimmed fairly down to AccountSlots when GlobalSlots is exceeded,
// while preserving special txs (demoted cleanly to queue).
func TestSpecialLaneTruncatePendingSpecialTailFairness(t *testing.T) {
	t.Parallel()

	minPrice := big.NewInt(common.DefaultMinGasPrice)

	t.Run("oversized regular backlog with trailing specials", func(t *testing.T) {
		t.Parallel()

		chainCfg := signTxRulesTestConfig()
		chainCfg.TIPRandomizeDisableBlock = big.NewInt(1000)

		poolCfg := testTxPoolConfig
		poolCfg.AccountSlots = 2
		poolCfg.GlobalSlots = 4
		poolCfg.AccountQueue = 4
		poolCfg.GlobalQueue = 4

		pool, _ := newSpecialLanePool(t, chainCfg, poolCfg, 30)

		spammerKey, _ := crypto.GenerateKey()
		honestKey, _ := crypto.GenerateKey()
		spammer := crypto.PubkeyToAddress(spammerKey.PublicKey)
		honest := crypto.PubkeyToAddress(honestKey.PublicKey)
		pool.SetSigner(func(addr common.Address) bool { return addr == spammer })

		balance := new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(10))
		testAddBalance(pool, spammer, balance)
		testAddBalance(pool, honest, balance)

		// Spammer submits 5 regular pending txs (nonces 0..4) + 2 trailing specials (5, 6).
		var spammerRegs []*types.Transaction
		for n := range uint64(5) {
			tx := makeRegularTx(pool.signer, spammerKey, n, minPrice)
			if err := pool.addRemoteSync(tx); err != nil {
				t.Fatalf("spammer regular nonce %d: %v", n, err)
			}
			spammerRegs = append(spammerRegs, tx)
		}
		spec5 := makeSignTx(pool.signer, spammerKey, 5, 15, 5)
		spec6 := makeRandomizeTx(pool.signer, spammerKey, 6, common.Big0, 6)
		for _, tx := range []*types.Transaction{spec5, spec6} {
			if err := pool.addRemoteSync(tx); err != nil {
				t.Fatalf("spammer trailing special nonce %d: %v", tx.Nonce(), err)
			}
		}

		// Honest user adds 3 higher-priced regular pending txs (nonces 0..2),
		// pushing regular pending over GlobalSlots (4).
		highPrice := new(big.Int).Mul(minPrice, big.NewInt(5))
		for n := range uint64(3) {
			if err := pool.addRemoteSync(makeRegularTx(pool.signer, honestKey, n, highPrice)); err != nil {
				t.Fatalf("honest regular nonce %d: %v", n, err)
			}
		}

		// Trigger reset/truncatePending to enforce GlobalSlots fairness.
		<-pool.requestReset(nil, nil)

		spammerPending, spammerQueued := pool.ContentFrom(spammer)
		honestPending, _ := pool.ContentFrom(honest)

		if len(spammerPending) != 2 {
			t.Fatalf("spammer pending count = %d, want 2 (fair AccountSlots share)", len(spammerPending))
		}
		if len(honestPending) != 2 {
			t.Fatalf("honest pending count = %d, want 2 (fair AccountSlots share)", len(honestPending))
		}
		// Spammer's excess regular txs (nonces 2..4) must be dropped.
		for _, dropped := range spammerRegs[2:] {
			if pool.all.Get(dropped.Hash()) != nil {
				t.Fatalf("expected excess regular tx nonce %d to be evicted", dropped.Nonce())
			}
		}
		// Trailing specials (nonces 5, 6) must be preserved in queue!
		if len(spammerQueued) != 2 {
			t.Fatalf("spammer queued count = %d, want 2 (demoted trailing specials)", len(spammerQueued))
		}
		for _, wantSpec := range []*types.Transaction{spec5, spec6} {
			if pool.all.Get(wantSpec.Hash()) == nil {
				t.Fatalf("trailing special tx nonce %d was lost instead of demoted to queue", wantSpec.Nonce())
			}
		}
		if got := pool.Nonce(spammer); got != 2 {
			t.Fatalf("spammer pendingNonce = %d, want 2", got)
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatalf("validatePoolInternals: %v", err)
		}
	})

	t.Run("interleaved specials and all-special account", func(t *testing.T) {
		t.Parallel()

		chainCfg := signTxRulesTestConfig()
		chainCfg.TIPRandomizeDisableBlock = big.NewInt(1000)

		poolCfg := testTxPoolConfig
		poolCfg.AccountSlots = 2
		poolCfg.GlobalSlots = 4
		poolCfg.AccountQueue = 4
		poolCfg.GlobalQueue = 4

		pool, _ := newSpecialLanePool(t, chainCfg, poolCfg, 30)

		mixedKey, _ := crypto.GenerateKey()
		allSpecKey, _ := crypto.GenerateKey()
		honestKey, _ := crypto.GenerateKey()
		mixed := crypto.PubkeyToAddress(mixedKey.PublicKey)
		allSpec := crypto.PubkeyToAddress(allSpecKey.PublicKey)
		honest := crypto.PubkeyToAddress(honestKey.PublicKey)
		pool.SetSigner(func(addr common.Address) bool { return addr == mixed || addr == allSpec })

		balance := new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(10))
		testAddBalance(pool, mixed, balance)
		testAddBalance(pool, allSpec, big.NewInt(1))
		testAddBalance(pool, honest, balance)

		// Mixed account: reg(0), reg(1), spec(2), reg(3), reg(4), spec(5) -> 4 regulars + 2 specials.
		mixedTxs := []*types.Transaction{
			makeRegularTx(pool.signer, mixedKey, 0, minPrice),
			makeRegularTx(pool.signer, mixedKey, 1, minPrice),
			makeRandomizeTx(pool.signer, mixedKey, 2, common.Big0, 2),
			makeRegularTx(pool.signer, mixedKey, 3, minPrice),
			makeRegularTx(pool.signer, mixedKey, 4, minPrice),
			makeSignTx(pool.signer, mixedKey, 5, 15, 5),
		}
		for _, tx := range mixedTxs {
			if err := pool.addRemoteSync(tx); err != nil {
				t.Fatalf("mixed tx nonce %d: %v", tx.Nonce(), err)
			}
		}

		// All-special account: 4 pending specials (nonces 0..3), 0 regulars.
		var allSpecTxs []*types.Transaction
		for n := range uint64(4) {
			tx := makeRandomizeTx(pool.signer, allSpecKey, n, common.Big0, byte(n+10))
			if err := pool.addRemoteSync(tx); err != nil {
				t.Fatalf("allSpec tx nonce %d: %v", n, err)
			}
			allSpecTxs = append(allSpecTxs, tx)
		}

		// Honest account adds 2 higher-priced regular txs -> total regular pending = 6 > GlobalSlots (4).
		highPrice := new(big.Int).Mul(minPrice, big.NewInt(5))
		for n := range uint64(2) {
			if err := pool.addRemoteSync(makeRegularTx(pool.signer, honestKey, n, highPrice)); err != nil {
				t.Fatalf("honest tx nonce %d: %v", n, err)
			}
		}

		<-pool.requestReset(nil, nil)

		// Mixed account: reg(3) & reg(4) dropped; spec(5) demoted to queue;
		// reg(0), reg(1), spec(2) remain pending (2 regulars + 1 special).
		mixedPending, mixedQueued := pool.ContentFrom(mixed)
		if len(mixedPending) != 3 {
			t.Fatalf("mixed pending = %d, want 3 (reg 0, reg 1, spec 2)", len(mixedPending))
		}
		if len(mixedQueued) != 1 || mixedQueued[0].Hash() != mixedTxs[5].Hash() {
			t.Fatalf("mixed queued = %d, want only demoted spec(5)", len(mixedQueued))
		}
		if pool.all.Get(mixedTxs[3].Hash()) != nil || pool.all.Get(mixedTxs[4].Hash()) != nil {
			t.Fatal("mixed excess regulars (nonces 3, 4) should have been evicted")
		}
		// All-special account must be completely untouched.
		allSpecPending, _ := pool.ContentFrom(allSpec)
		if len(allSpecPending) != len(allSpecTxs) {
			t.Fatalf("allSpec pending = %d, want %d", len(allSpecPending), len(allSpecTxs))
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatalf("validatePoolInternals: %v", err)
		}
	})
}

// TestSpecialLaneDisabledWithoutSignerCheck verifies B15/F11 (CodeRabbit #14):
// when no signer check is installed (non-XDPoS chains), 0x89 and 0x90 txs do
// NOT get special-lane budget exemptions: they consume all.Slots(), enter the
// price heap, and are evicted by higher-priced regular txs at GlobalSlots.
// It also checks toggling SetSigner on a non-empty pool keeps accounting exact.
func TestSpecialLaneDisabledWithoutSignerCheck(t *testing.T) {
	t.Parallel()

	chainCfg := signTxRulesTestConfig()
	chainCfg.TIPRandomizeDisableBlock = big.NewInt(1000)

	poolCfg := testTxPoolConfig
	poolCfg.AccountSlots = 1
	poolCfg.GlobalSlots = 2
	poolCfg.AccountQueue = 1
	poolCfg.GlobalQueue = 1

	pool, _ := newSpecialLanePool(t, chainCfg, poolCfg, 30)
	// Deliberately do NOT call pool.SetSigner / pool.SetSignerCheck!

	keyA, _ := crypto.GenerateKey()
	keyB, _ := crypto.GenerateKey()
	addrA := crypto.PubkeyToAddress(keyA.PublicKey)
	addrB := crypto.PubkeyToAddress(keyB.PublicKey)
	testAddBalance(pool, addrA, big.NewInt(1))
	testAddBalance(pool, addrB, big.NewInt(1))

	signTx := makeSignTx(pool.signer, keyA, 0, 15, 1)
	randTx := makeRandomizeTx(pool.signer, keyB, 0, common.Big0, 2)
	for _, tx := range []*types.Transaction{signTx, randTx} {
		if err := pool.addRemoteSync(tx); err != nil {
			t.Fatalf("add %s without signer check: %v", tx.Hash().Hex(), err)
		}
		if pool.all.IsExempt(tx.Hash()) {
			t.Fatalf("tx %s must NOT be exempt without signer check", tx.Hash().Hex())
		}
	}
	if got := pool.all.Slots(); got != 2 {
		t.Fatalf("slots without signer check = %d, want 2", got)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals without signer check: %v", err)
	}

	// Higher-priced regular txs exceeding GlobalSlots+GlobalQueue (3) must evict
	// the 0-price 0x89/0x90 txs from the price heap.
	minPrice := big.NewInt(common.DefaultMinGasPrice)
	for i := range 3 {
		k, _ := crypto.GenerateKey()
		testAddBalance(pool, crypto.PubkeyToAddress(k.PublicKey), new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(10)))
		if err := pool.addRemoteSync(makeRegularTx(pool.signer, k, 0, new(big.Int).Mul(minPrice, big.NewInt(5)))); err != nil {
			t.Fatalf("add displacing regular tx %d: %v", i, err)
		}
	}
	if pool.all.Get(signTx.Hash()) != nil || pool.all.Get(randTx.Hash()) != nil {
		t.Fatal("0-price 0x89/0x90 txs must be evicted by higher-priced regular txs when no signer check is installed")
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals after displacement: %v", err)
	}

	// Installing and clearing SetSigner on a non-empty pool recounts & reheaps cleanly.
	slotsBefore := pool.all.Slots()
	pool.SetSigner(func(addr common.Address) bool { return addr == addrA || addr == addrB })
	signTx2 := makeSignTx(pool.signer, keyA, 0, 15, 3)
	if err := pool.addRemoteSync(signTx2); err != nil {
		t.Fatalf("add sign tx after SetSigner: %v", err)
	}
	if !pool.all.IsExempt(signTx2.Hash()) || pool.all.Slots() != slotsBefore {
		t.Fatalf("after SetSigner: exempt=%v slots=%d, want true, %d", pool.all.IsExempt(signTx2.Hash()), pool.all.Slots(), slotsBefore)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals after SetSigner: %v", err)
	}

	// Clearing SetSigner(nil) turns signTx2 back into a non-exempt regular slot.
	pool.SetSigner(nil)
	if pool.all.IsExempt(signTx2.Hash()) || pool.all.Slots() != slotsBefore+1 {
		t.Fatalf("after SetSigner(nil): exempt=%v slots=%d, want false, %d", pool.all.IsExempt(signTx2.Hash()), pool.all.Slots(), slotsBefore+1)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals after SetSigner(nil): %v", err)
	}
}
