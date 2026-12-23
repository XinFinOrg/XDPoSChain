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
	"errors"
	"math/big"
	"sync"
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

// TestSpecialLanePerSenderCap verifies B2/F12: a sender can hold at most
// maxSpecialTxsPerAccount (16) special-lane txs across pending and queued
// combined; the 17th distinct nonce fails with txpool.ErrSpecialTxLimit, while
// same-nonce replacement succeeds at the cap and other senders have independent
// budgets.
func TestSpecialLanePerSenderCap(t *testing.T) {
	t.Parallel()

	chainCfg := signTxRulesTestConfig()
	chainCfg.TIPRandomizeDisableBlock = big.NewInt(1000)

	pool, _ := newSpecialLanePool(t, chainCfg, testTxPoolConfig, 300)
	keyA, _ := crypto.GenerateKey()
	keyB, _ := crypto.GenerateKey()
	addrA := crypto.PubkeyToAddress(keyA.PublicKey)
	addrB := crypto.PubkeyToAddress(keyB.PublicKey)
	pool.SetSigner(func(addr common.Address) bool { return addr == addrA || addr == addrB })
	testAddBalance(pool, addrA, big.NewInt(1))
	testAddBalance(pool, addrB, big.NewInt(1))

	// Fill addrA with 16 special-lane txs split across pending (0..7) and queued (10..17):
	// 8 sign txs at distinct merge blocks + 8 randomize txs.
	for i := range uint64(8) {
		tx := makeSignTx(pool.signer, keyA, i, i*15, byte(i+1))
		if err := pool.addRemoteSync(tx); err != nil {
			t.Fatalf("pending sign tx %d: %v", i, err)
		}
	}
	for i := range uint64(8) {
		tx := makeRandomizeTx(pool.signer, keyA, 10+i, common.Big0, byte(i+20))
		if err := pool.addRemoteSync(tx); err != nil {
			t.Fatalf("queued randomize tx %d: %v", i, err)
		}
	}
	if pending, queued := pool.Stats(); pending != 8 || queued != 8 {
		t.Fatalf("stats = (%d, %d), want (8, 8)", pending, queued)
	}

	// 17th special-lane tx at a new nonce must fail with txpool.ErrSpecialTxLimit.
	overSign := makeSignTx(pool.signer, keyA, 18, 120, 99)
	if err := pool.addRemoteSync(overSign); !errors.Is(err, txpool.ErrSpecialTxLimit) {
		t.Fatalf("17th sign tx: err = %v, want %v", err, txpool.ErrSpecialTxLimit)
	}
	overRand := makeRandomizeTx(pool.signer, keyA, 19, common.Big0, 100)
	if err := pool.addRemoteSync(overRand); !errors.Is(err, txpool.ErrSpecialTxLimit) {
		t.Fatalf("17th randomize tx: err = %v, want %v", err, txpool.ErrSpecialTxLimit)
	}

	// Same-nonce replacement at the cap MUST succeed:
	// 1) Newer sign tx replacing pending sign tx at nonce 0.
	newerSign := makeSignTx(pool.signer, keyA, 0, 135, 101)
	if err := pool.addRemoteSync(newerSign); err != nil {
		t.Fatalf("same-nonce newer sign replacement at cap failed: %v", err)
	}
	if pool.all.Get(newerSign.Hash()) == nil {
		t.Fatal("newer sign tx not pooled after replacement at cap")
	}
	// 2) Sign tx replacing queued randomize tx at nonce 10.
	replaceRandWithSign := makeSignTx(pool.signer, keyA, 10, 150, 102)
	if err := pool.addRemoteSync(replaceRandWithSign); err != nil {
		t.Fatalf("same-nonce sign replacing queued randomize at cap failed: %v", err)
	}

	// Another signer still has its full independent budget.
	if err := pool.addRemoteSync(makeSignTx(pool.signer, keyB, 0, 15, 103)); err != nil {
		t.Fatalf("second signer at cap of first signer failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals: %v", err)
	}
}

// TestSpecialLaneDuplicateSignTxRejected verifies B3/F12: a sender cannot pool
// two sign transactions for the same block at different nonces (pending or
// queued), returning txpool.ErrDuplicateSignTx, while different block numbers
// or different senders are allowed.
func TestSpecialLaneDuplicateSignTxRejected(t *testing.T) {
	t.Parallel()

	chainCfg := signTxRulesTestConfig()
	pool, _ := newSpecialLanePool(t, chainCfg, testTxPoolConfig, 60)

	keyA, _ := crypto.GenerateKey()
	keyB, _ := crypto.GenerateKey()
	addrA := crypto.PubkeyToAddress(keyA.PublicKey)
	addrB := crypto.PubkeyToAddress(keyB.PublicKey)
	pool.SetSigner(func(addr common.Address) bool { return addr == addrA || addr == addrB })
	testAddBalance(pool, addrA, big.NewInt(1))
	testAddBalance(pool, addrB, big.NewInt(1))

	// Pending sign(15) at nonce 0.
	sign15Pending := makeSignTx(pool.signer, keyA, 0, 15, 1)
	if err := pool.addRemoteSync(sign15Pending); err != nil {
		t.Fatalf("add pending sign(15): %v", err)
	}

	// Same block (15) at pending nonce 1 -> ErrDuplicateSignTx.
	if err := pool.addRemoteSync(makeSignTx(pool.signer, keyA, 1, 15, 2)); !errors.Is(err, txpool.ErrDuplicateSignTx) {
		t.Fatalf("duplicate sign(15) at nonce 1: err = %v, want %v", err, txpool.ErrDuplicateSignTx)
	}
	// Same block (15) at queued nonce 5 -> ErrDuplicateSignTx.
	if err := pool.addRemoteSync(makeSignTx(pool.signer, keyA, 5, 15, 3)); !errors.Is(err, txpool.ErrDuplicateSignTx) {
		t.Fatalf("duplicate sign(15) at queued nonce 5: err = %v, want %v", err, txpool.ErrDuplicateSignTx)
	}
	// Same block (15) at SAME nonce 0 -> ErrSignTxNotNewer (not ErrDuplicateSignTx).
	if err := pool.addRemoteSync(makeSignTx(pool.signer, keyA, 0, 15, 4)); !errors.Is(err, txpool.ErrSignTxNotNewer) {
		t.Fatalf("same-nonce same-height sign(15): err = %v, want %v", err, txpool.ErrSignTxNotNewer)
	}

	// Queued sign(30) at nonce 4.
	if err := pool.addRemoteSync(makeSignTx(pool.signer, keyA, 4, 30, 5)); err != nil {
		t.Fatalf("add queued sign(30): %v", err)
	}
	// Duplicate of queued sign(30) at pending nonce 1 -> ErrDuplicateSignTx.
	if err := pool.addRemoteSync(makeSignTx(pool.signer, keyA, 1, 30, 6)); !errors.Is(err, txpool.ErrDuplicateSignTx) {
		t.Fatalf("duplicate of queued sign(30) at nonce 1: err = %v, want %v", err, txpool.ErrDuplicateSignTx)
	}

	// Different block (45) from same sender succeeds.
	if err := pool.addRemoteSync(makeSignTx(pool.signer, keyA, 1, 45, 7)); err != nil {
		t.Fatalf("different block sign(45) at nonce 1: %v", err)
	}
	// Same block (15) from a DIFFERENT sender succeeds.
	if err := pool.addRemoteSync(makeSignTx(pool.signer, keyB, 0, 15, 8)); err != nil {
		t.Fatalf("different sender sign(15): %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals: %v", err)
	}
}

// TestSpecialLaneStrictNewerSignReplacement verifies B4/F2/F5/F12: a pooled
// sign tx (pending or queued) can only be replaced at the same nonce by a sign
// tx for a strictly greater block number. Equal/older sign txs and randomize
// txs fail with txpool.ErrSignTxNotNewer; regular txs fail with
// txpool.ErrReplaceUnderpriced.
func TestSpecialLaneStrictNewerSignReplacement(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		nonce uint64 // 0 -> pending, 2 -> queued
	}{
		{"pending sign tx", 0},
		{"queued sign tx", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chainCfg := signTxRulesTestConfig()
			chainCfg.TIPRandomizeDisableBlock = big.NewInt(1000)

			pool, _ := newSpecialLanePool(t, chainCfg, testTxPoolConfig, 60)
			key, _ := crypto.GenerateKey()
			addr := crypto.PubkeyToAddress(key.PublicKey)
			pool.SetSigner(func(a common.Address) bool { return a == addr })
			testAddBalance(pool, addr, new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(10)))

			initial := makeSignTx(pool.signer, key, tc.nonce, 15, 1)
			if err := pool.addRemoteSync(initial); err != nil {
				t.Fatalf("add initial sign(15): %v", err)
			}

			// Equal block height -> ErrSignTxNotNewer.
			sameHeight := makeSignTx(pool.signer, key, tc.nonce, 15, 2)
			if err := pool.addRemoteSync(sameHeight); !errors.Is(err, txpool.ErrSignTxNotNewer) {
				t.Fatalf("same-height sign replacement: err = %v, want %v", err, txpool.ErrSignTxNotNewer)
			}
			// Older block height -> ErrSignTxNotNewer.
			older := makeSignTx(pool.signer, key, tc.nonce, 0, 3)
			if err := pool.addRemoteSync(older); !errors.Is(err, txpool.ErrSignTxNotNewer) {
				t.Fatalf("older sign replacement: err = %v, want %v", err, txpool.ErrSignTxNotNewer)
			}
			// Randomize tx at same nonce -> ErrSignTxNotNewer.
			randTx := makeRandomizeTx(pool.signer, key, tc.nonce, common.Big0, 4)
			if err := pool.addRemoteSync(randTx); !errors.Is(err, txpool.ErrSignTxNotNewer) {
				t.Fatalf("randomize replacing sign tx: err = %v, want %v", err, txpool.ErrSignTxNotNewer)
			}
			// High-priced regular tx at same nonce -> ErrReplaceUnderpriced.
			highPrice := new(big.Int).Mul(big.NewInt(common.DefaultMinGasPrice), big.NewInt(100))
			regTx := makeRegularTx(pool.signer, key, tc.nonce, highPrice)
			if err := pool.addRemoteSync(regTx); !errors.Is(err, txpool.ErrReplaceUnderpriced) {
				t.Fatalf("regular tx replacing sign tx: err = %v, want %v", err, txpool.ErrReplaceUnderpriced)
			}
			if pool.all.Get(initial.Hash()) == nil {
				t.Fatal("initial sign(15) should still be pooled after rejected replacements")
			}

			// Strictly newer sign(30) succeeds and replaces sign(15).
			newer := makeSignTx(pool.signer, key, tc.nonce, 30, 5)
			if err := pool.addRemoteSync(newer); err != nil {
				t.Fatalf("newer sign(30) replacement: %v", err)
			}
			if pool.all.Get(initial.Hash()) != nil || pool.all.Get(newer.Hash()) == nil {
				t.Fatal("newer sign(30) should have replaced sign(15)")
			}
			if err := validatePoolInternals(pool); err != nil {
				t.Fatalf("validatePoolInternals: %v", err)
			}
		})
	}
}

// TestSpecialLaneRandomizeReplacementAcrossFork verifies B5/F7:
//   - Pre-TIPRandomizeDisable: regular tx CANNOT replace pooled 0x90 (pending or
//     queued), while incoming sign tx CAN replace 0x90, and incoming 0x90
//     replaces a regular tx unconditionally at 0 gas price.
//   - Post-TIPRandomizeDisable: 0x90 obeys normal price-bump replacement rules.
func TestSpecialLaneRandomizeReplacementAcrossFork(t *testing.T) {
	t.Parallel()

	const fork = 5
	minPrice := big.NewInt(common.DefaultMinGasPrice)
	bumped := new(big.Int).Mul(minPrice, big.NewInt(2))
	veryHigh := new(big.Int).Mul(minPrice, big.NewInt(100))

	t.Run("pre-TIPRandomizeDisable protects 0x90 from regular tx and allows sign tx", func(t *testing.T) {
		t.Parallel()

		chainCfg := signTxRulesTestConfig()
		chainCfg.TIPRandomizeDisableBlock = big.NewInt(fork)

		// head=3 -> pending=4 < fork.
		pool, _ := newSpecialLanePool(t, chainCfg, testTxPoolConfig, 3)
		key, _ := crypto.GenerateKey()
		addr := crypto.PubkeyToAddress(key.PublicKey)
		pool.SetSigner(func(a common.Address) bool { return a == addr })
		testAddBalance(pool, addr, new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(10)))

		// Regular tx at nonce 0 replaced unconditionally by zero-price 0x90.
		reg0 := makeRegularTx(pool.signer, key, 0, veryHigh)
		if err := pool.addRemoteSync(reg0); err != nil {
			t.Fatalf("add regular nonce 0: %v", err)
		}
		rand0 := makeRandomizeTx(pool.signer, key, 0, common.Big0, 1)
		if err := pool.addRemoteSync(rand0); err != nil {
			t.Fatalf("pre-fork 0x90 replacing regular tx: %v", err)
		}
		if pool.all.Get(rand0.Hash()) == nil || pool.all.Get(reg0.Hash()) != nil {
			t.Fatal("pre-fork 0x90 must replace regular tx")
		}

		// High-priced regular tx CANNOT replace pending 0x90.
		regReplacePending := makeRegularTx(pool.signer, key, 0, new(big.Int).Mul(veryHigh, big.NewInt(2)))
		if err := pool.addRemoteSync(regReplacePending); !errors.Is(err, txpool.ErrReplaceUnderpriced) {
			t.Fatalf("regular replacing pending pre-fork 0x90: err = %v, want %v", err, txpool.ErrReplaceUnderpriced)
		}
		if pool.all.Get(rand0.Hash()) == nil {
			t.Fatal("pending pre-fork 0x90 must stay pooled")
		}

		// Queued 0x90 at nonce 2 is also protected from high-priced regular tx.
		rand2 := makeRandomizeTx(pool.signer, key, 2, common.Big0, 2)
		if err := pool.addRemoteSync(rand2); err != nil {
			t.Fatalf("add queued 0x90: %v", err)
		}
		if err := pool.addRemoteSync(makeRegularTx(pool.signer, key, 2, veryHigh)); !errors.Is(err, txpool.ErrReplaceUnderpriced) {
			t.Fatalf("regular replacing queued pre-fork 0x90: err = %v, want %v", err, txpool.ErrReplaceUnderpriced)
		}

		// Incoming sign tx CAN replace pending 0x90.
		sign0 := makeSignTx(pool.signer, key, 0, 0, 3)
		if err := pool.addRemoteSync(sign0); err != nil {
			t.Fatalf("sign tx replacing pre-fork 0x90: %v", err)
		}
		if pool.all.Get(sign0.Hash()) == nil || pool.all.Get(rand0.Hash()) != nil {
			t.Fatal("incoming sign tx must replace pending 0x90")
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatalf("validatePoolInternals: %v", err)
		}
	})

	t.Run("post-TIPRandomizeDisable treats 0x90 as regular tx for replacement", func(t *testing.T) {
		t.Parallel()

		chainCfg := signTxRulesTestConfig()
		chainCfg.TIPRandomizeDisableBlock = big.NewInt(fork)

		// head=4 -> pending=5 == fork.
		pool, _ := newSpecialLanePool(t, chainCfg, testTxPoolConfig, 4)
		key, _ := crypto.GenerateKey()
		addr := crypto.PubkeyToAddress(key.PublicKey)
		pool.SetSigner(func(a common.Address) bool { return a == addr })
		testAddBalance(pool, addr, new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(10)))

		rand0 := makeRandomizeTx(pool.signer, key, 0, minPrice, 10)
		if err := pool.addRemoteSync(rand0); err != nil {
			t.Fatalf("add post-fork priced 0x90: %v", err)
		}
		if pool.all.IsExempt(rand0.Hash()) {
			t.Fatal("post-fork 0x90 must not be exempt")
		}

		// Same-price regular tx fails with ErrReplaceUnderpriced.
		if err := pool.addRemoteSync(makeRegularTx(pool.signer, key, 0, minPrice)); !errors.Is(err, txpool.ErrReplaceUnderpriced) {
			t.Fatalf("unbumped regular replacing post-fork 0x90: err = %v, want %v", err, txpool.ErrReplaceUnderpriced)
		}
		// Bumped regular tx SUCCEEDS and replaces post-fork 0x90.
		regBumped := makeRegularTx(pool.signer, key, 0, bumped)
		if err := pool.addRemoteSync(regBumped); err != nil {
			t.Fatalf("bumped regular replacing post-fork 0x90: %v", err)
		}
		if pool.all.Get(regBumped.Hash()) == nil || pool.all.Get(rand0.Hash()) != nil {
			t.Fatal("bumped regular tx must replace post-fork 0x90")
		}

		// Zero-price 0x90 cannot replace regular tx post-fork.
		zeroRand := makeRandomizeTx(pool.signer, key, 0, common.Big0, 11)
		if err := pool.addRemoteSync(zeroRand); err == nil {
			t.Fatal("post-fork zero-price 0x90 must be rejected")
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatalf("validatePoolInternals: %v", err)
		}
	})
}

// TestSpecialLaneSignTxPredicateConsistency verifies F5: pre-TIPSignTxRules a
// malformed 0x89 tx (non-IsSigningTransaction calldata) is still treated as a
// special tx (protected from regular replacement), can be superseded by a valid
// sign tx (CheckSignTxReplacement guards only IsSigningTransaction), and is
// evicted once TIPSignTxRules activates.
func TestSpecialLaneSignTxPredicateConsistency(t *testing.T) {
	t.Parallel()

	chainCfg := params.TestChainConfig.Clone()
	chainCfg.TIPSignTxRulesBlock = big.NewInt(10)
	chainCfg.TIPRandomizeDisableBlock = big.NewInt(1000)

	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	bc := &reorgTestChain{
		testBlockChain: newTestBlockChain(chainCfg, 10_000_000, statedb, new(event.Feed)),
		blocks:         make(map[common.Hash]*types.Block),
	}
	headers := make([]*types.Header, 11)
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
	if err := pool.Init(testTxPoolConfig.PriceLimit, headers[0], newReserver()); err != nil {
		t.Fatalf("pool.Init: %v", err)
	}
	defer pool.Close()
	<-pool.initDoneCh

	keyA, _ := crypto.GenerateKey()
	keyB, _ := crypto.GenerateKey()
	addrA := crypto.PubkeyToAddress(keyA.PublicKey)
	addrB := crypto.PubkeyToAddress(keyB.PublicKey)
	pool.SetSigner(func(a common.Address) bool { return a == addrA || a == addrB })
	testAddBalance(pool, addrA, new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(10)))

	// Malformed 0x89 (100-byte calldata, not IsSigningTransaction) is admitted pre-fork.
	malformedA := types.MustSignNewTx(keyA, pool.signer, &types.LegacyTx{
		Nonce:    0,
		To:       &common.BlockSignersBinary,
		Gas:      200_000,
		GasPrice: common.Big0,
		Value:    common.Big0,
		Data:     make([]byte, 100),
	})
	malformedB := types.MustSignNewTx(keyB, pool.signer, &types.LegacyTx{
		Nonce:    0,
		To:       &common.BlockSignersBinary,
		Gas:      200_000,
		GasPrice: common.Big0,
		Value:    common.Big0,
		Data:     make([]byte, 100),
	})
	for _, tx := range []*types.Transaction{malformedA, malformedB} {
		if err := pool.addRemoteSync(tx); err != nil {
			t.Fatalf("pre-fork malformed 0x89 rejected: %v", err)
		}
	}

	// Regular tx cannot replace malformed 0x89 (protected by isSpecial).
	highPrice := new(big.Int).Mul(big.NewInt(common.DefaultMinGasPrice), big.NewInt(50))
	if err := pool.addRemoteSync(makeRegularTx(pool.signer, keyA, 0, highPrice)); !errors.Is(err, txpool.ErrReplaceUnderpriced) {
		t.Fatalf("regular replacing malformed 0x89: err = %v, want %v", err, txpool.ErrReplaceUnderpriced)
	}

	// Valid sign tx CAN supersede malformedA (old.IsSigningTransaction() is false).
	validSignA := makeSignTx(pool.signer, keyA, 0, 0, 1)
	if err := pool.addRemoteSync(validSignA); err != nil {
		t.Fatalf("valid sign tx replacing malformed 0x89 failed: %v", err)
	}
	if pool.all.Get(validSignA.Hash()) == nil || pool.all.Get(malformedA.Hash()) != nil {
		t.Fatal("valid sign tx must replace malformedA")
	}

	// Cross TIPSignTxRulesBlock (head=9 -> pending=10 == fork): malformedB is
	// evicted by CheckSignTxFields, while validSignA survives.
	<-pool.requestReset(headers[0], headers[9])
	if pool.all.Get(malformedB.Hash()) != nil {
		t.Fatal("malformedB must be evicted once TIPSignTxRules activates")
	}
	if pool.all.Get(validSignA.Hash()) == nil {
		t.Fatal("validSignA must survive TIPSignTxRules activation")
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals: %v", err)
	}
}

// TestValidateTxBasicsConcurrentSetSignerCheck verifies that unlocked
// ValidateTxBasics loads pool.signerCheck atomically once so concurrent
// SetSignerCheck(nil) toggling under -race never causes a false
// ErrSpecialTxNotFromSigner rejection.
func TestValidateTxBasicsConcurrentSetSignerCheck(t *testing.T) {
	t.Parallel()

	chainCfg := signTxRulesTestConfig()
	chainCfg.TIPRandomizeDisableBlock = big.NewInt(1000)

	pool, _ := newSpecialLanePool(t, chainCfg, testTxPoolConfig, 60)
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	addr := crypto.PubkeyToAddress(key.PublicKey)

	signTx := makeSignTx(pool.signer, key, 0, 60, 1)
	randTx := makeRandomizeTx(pool.signer, key, 1, common.Big0, 2)

	allowSigner := func(_ *types.Header, from common.Address) (bool, error) {
		return from == addr, nil
	}
	pool.SetSignerCheck(allowSigner)

	var (
		done     atomic.Bool
		checks   atomic.Int64
		firstErr atomic.Pointer[error]
		ready    sync.WaitGroup
		wg       sync.WaitGroup
	)
	recordErr := func(err error) {
		if err != nil {
			firstErr.CompareAndSwap(nil, &err)
		}
	}

	// Concurrent readers repeatedly validate both sign and randomize txs.
	const readers = 4
	ready.Add(readers)
	for range readers {
		wg.Go(func() {
			ready.Done()
			for !done.Load() {
				recordErr(pool.ValidateTxBasics(signTx))
				recordErr(pool.ValidateTxBasics(randTx))
				checks.Add(2)
			}
		})
	}

	// Wait until all readers are live, then toggle between an authorized signer check and nil.
	wg.Go(func() {
		defer done.Store(true)
		ready.Wait()
		for range 2000 {
			pool.SetSignerCheck(nil)
			pool.SetSignerCheck(allowSigner)
		}
	})
	wg.Wait()

	if checks.Load() == 0 {
		t.Fatal("expected concurrent ValidateTxBasics calls to execute")
	}
	if errPtr := firstErr.Load(); errPtr != nil {
		t.Fatalf("concurrent ValidateTxBasics + SetSignerCheck returned unexpected error: %v", *errPtr)
	}
}
