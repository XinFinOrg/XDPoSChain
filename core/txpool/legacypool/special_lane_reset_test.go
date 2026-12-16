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
	"slices"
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
	"github.com/XinFinOrg/XDPoSChain/trie"
)

func buildLinearChainBlocks(bc *reorgTestChain, count int) []*types.Block {
	blocks := make([]*types.Block, count)
	var parentHash common.Hash
	for i := range count {
		h := &types.Header{
			ParentHash: parentHash,
			Number:     big.NewInt(int64(i)),
			Root:       types.EmptyRootHash,
			GasLimit:   10_000_000,
		}
		blk := types.NewBlock(h, nil, nil, trie.NewStackTrie(nil))
		bc.blocks[blk.Hash()] = blk
		blocks[i] = blk
		parentHash = blk.Hash()
	}
	return blocks
}

// TestSpecialLaneResetSameHeightReorgDropsOrphanSignTx verifies B7/F2 (Option B):
// on a reorg that orphans block H_a (H % 15 == 0) in favor of H_b:
//   - pooled pending and queued sign(H, hash(H_a)) are evicted during reset;
//   - orphaned sign(H, hash(H_a)) inside H_a is NOT reinjected, while non-orphan
//     sign(0, ...) inside H_a IS reinjected;
//   - sign(H, hash(H_b)) at the same nonce is admitted immediately afterward;
//   - a subsequent non-reorg same-height replacement still fails with ErrSignTxNotNewer;
//   - SetSpecialEvictCallback runs outside pool.mu with the evicted hashes.
func TestSpecialLaneResetSameHeightReorgDropsOrphanSignTx(t *testing.T) {
	t.Parallel()

	chainCfg := signTxRulesTestConfig()
	chainCfg.TIPRandomizeDisableBlock = big.NewInt(1000)

	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	bc := &reorgTestChain{
		testBlockChain: newTestBlockChain(chainCfg, 10_000_000, statedb, new(event.Feed)),
		blocks:         make(map[common.Hash]*types.Block),
	}
	// Blocks 0..14 form the shared trunk; block 15 forks into block15A and block15B.
	trunk := buildLinearChainBlocks(bc, 15)
	parent14 := trunk[14]

	key1, _ := crypto.GenerateKey()
	key2, _ := crypto.GenerateKey()
	key3, _ := crypto.GenerateKey()
	key4, _ := crypto.GenerateKey()
	key5, _ := crypto.GenerateKey()
	signers := map[common.Address]bool{
		crypto.PubkeyToAddress(key1.PublicKey): true,
		crypto.PubkeyToAddress(key2.PublicKey): true,
		crypto.PubkeyToAddress(key3.PublicKey): true,
		crypto.PubkeyToAddress(key4.PublicKey): true,
		crypto.PubkeyToAddress(key5.PublicKey): true,
	}

	// Build a temporary header for block15A? We need block15A's hash for the
	// orphaned tx inside a child block16A (since a block cannot contain a tx
	// referencing its own hash before sealing). So reorg across 15A -> 16A vs 15B -> 16B!
	block15A := types.NewBlock(&types.Header{
		ParentHash: parent14.Hash(),
		Number:     big.NewInt(15),
		Root:       types.EmptyRootHash,
		GasLimit:   10_000_000,
		Extra:      []byte("branch-A-15"),
	}, nil, nil, trie.NewStackTrie(nil))
	bc.blocks[block15A.Hash()] = block15A

	txSigner := types.LatestSigner(chainCfg)
	// Put an orphaned sign(15, block15A.Hash()) and a valid sign(0, trunk[0].Hash())
	// inside discarded block 16A so reset() must filter reinjection.
	inBlockOrphan := makeSignTxForHash(txSigner, key4, 0, 15, block15A.Hash())
	inBlockValid := makeSignTxForHash(txSigner, key5, 0, 0, trunk[0].Hash())
	block16A := types.NewBlock(&types.Header{
		ParentHash: block15A.Hash(),
		Number:     big.NewInt(16),
		Root:       types.EmptyRootHash,
		GasLimit:   10_000_000,
		Extra:      []byte("branch-A-16"),
	}, &types.Body{Transactions: types.Transactions{inBlockOrphan, inBlockValid}}, nil, trie.NewStackTrie(nil))
	bc.blocks[block16A.Hash()] = block16A

	block15B := types.NewBlock(&types.Header{
		ParentHash: parent14.Hash(),
		Number:     big.NewInt(15),
		Root:       types.EmptyRootHash,
		GasLimit:   10_000_000,
		Extra:      []byte("branch-B-15"),
	}, nil, nil, trie.NewStackTrie(nil))
	bc.blocks[block15B.Hash()] = block15B

	block16B := types.NewBlock(&types.Header{
		ParentHash: block15B.Hash(),
		Number:     big.NewInt(16),
		Root:       types.EmptyRootHash,
		GasLimit:   10_000_000,
		Extra:      []byte("branch-B-16"),
	}, nil, nil, trie.NewStackTrie(nil))
	bc.blocks[block16B.Hash()] = block16B

	pool := New(testTxPoolConfig, bc)
	if err := pool.Init(testTxPoolConfig.PriceLimit, block16A.Header(), newReserver()); err != nil {
		t.Fatalf("pool.Init: %v", err)
	}
	defer pool.Close()
	<-pool.initDoneCh

	pool.SetSigner(func(addr common.Address) bool { return signers[addr] })
	for addr := range signers {
		testAddBalance(pool, addr, big.NewInt(1))
	}

	var (
		evictMu sync.Mutex
		evicted []common.Hash
	)
	pool.SetSpecialEvictCallback(func(hashes []common.Hash) {
		// Calling pool.Has acquires pool.mu.RLock (or all.lock); also call
		// pool.Stats() which acquires pool.mu.RLock to prove the callback runs
		// strictly outside pool.mu (no deadlock).
		_, _ = pool.Stats()
		evictMu.Lock()
		evicted = append(evicted, hashes...)
		evictMu.Unlock()
	})

	// Pooled txs on branch A:
	// - key1: pending sign(15, block15A.Hash()) at nonce 0
	// - key2: queued sign(15, block15A.Hash()) at nonce 2
	// - key3: pending sign(0, trunk[0].Hash()) at nonce 0 (common ancestor, must survive)
	pendingOrphan := makeSignTxForHash(pool.signer, key1, 0, 15, block15A.Hash())
	queuedOrphan := makeSignTxForHash(pool.signer, key2, 2, 15, block15A.Hash())
	ancestorSign := makeSignTxForHash(pool.signer, key3, 0, 0, trunk[0].Hash())

	for _, tx := range []*types.Transaction{pendingOrphan, queuedOrphan, ancestorSign} {
		if err := pool.addRemoteSync(tx); err != nil {
			t.Fatalf("add pooled sign tx %s: %v", tx.Hash().Hex(), err)
		}
	}

	// Reorg from branch A (16A) to branch B (16B): discards 16A and 15A.
	<-pool.requestReset(block16A.Header(), block16B.Header())

	if pool.all.Get(pendingOrphan.Hash()) != nil {
		t.Fatal("pending sign(15, block15A) must be evicted on reorg")
	}
	if pool.all.Get(queuedOrphan.Hash()) != nil {
		t.Fatal("queued sign(15, block15A) must be evicted on reorg")
	}
	if pool.all.Get(ancestorSign.Hash()) == nil {
		t.Fatal("common-ancestor sign(0) must survive reorg")
	}
	if pool.all.Get(inBlockOrphan.Hash()) != nil {
		t.Fatal("orphaned sign(15, block15A) from discarded block 16A must NOT be reinjected")
	}
	if pool.all.Get(inBlockValid.Hash()) == nil {
		t.Fatal("valid non-orphan sign(0) from discarded block 16A must be reinjected")
	}
	if got := pool.Nonce(crypto.PubkeyToAddress(key1.PublicKey)); got != 0 {
		t.Fatalf("key1 pending nonce after orphan eviction = %d, want 0", got)
	}

	// Verify eviction callback received both pooled orphans.
	evictMu.Lock()
	gotEvicted := slices.Clone(evicted)
	evictMu.Unlock()
	if !slices.Contains(gotEvicted, pendingOrphan.Hash()) || !slices.Contains(gotEvicted, queuedOrphan.Hash()) {
		t.Fatalf("eviction callback hashes = %v, want both %s and %s", gotEvicted, pendingOrphan.Hash().Hex(), queuedOrphan.Hash().Hex())
	}

	// Canonical same-height sign(15, block15B.Hash()) at nonce 0 enters cleanly!
	canonicalSign := makeSignTxForHash(pool.signer, key1, 0, 15, block15B.Hash())
	if err := pool.addRemoteSync(canonicalSign); err != nil {
		t.Fatalf("canonical sign(15, block15B) rejected after reorg: %v", err)
	}
	if pool.all.Get(canonicalSign.Hash()) == nil {
		t.Fatal("canonical sign(15, block15B) not pooled")
	}

	// Without a reorg, another same-height sign(15, otherHash) at nonce 0 MUST
	// still fail with txpool.ErrSignTxNotNewer.
	competingSameHeight := makeSignTxForHash(pool.signer, key1, 0, 15, common.Hash{0xde, 0xad})
	if err := pool.addRemoteSync(competingSameHeight); !errors.Is(err, txpool.ErrSignTxNotNewer) {
		t.Fatalf("non-reorg same-height replacement: err = %v, want %v", err, txpool.ErrSignTxNotNewer)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals: %v", err)
	}
}

// TestSpecialLaneResetTIPSignTxRulesForkGate verifies B8/F4: before
// TIPSignTxRules activates, dropInvalidSpecialTxs does NOT evict pooled sign
// txs for field/window rules; once TIPSignTxRules activates, expired and
// malformed sign txs are evicted and subsequent pending nonces demote cleanly
// to the queue.
func TestSpecialLaneResetTIPSignTxRulesForkGate(t *testing.T) {
	t.Parallel()

	chainCfg := params.TestChainConfig.Clone()
	chainCfg.XDPoS = &params.XDPoSConfig{Epoch: 900}
	chainCfg.TIPSignTxRulesBlock = big.NewInt(2000)
	chainCfg.TIPRandomizeDisableBlock = big.NewInt(10000)

	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	bc := newTestBlockChain(chainCfg, 10_000_000, statedb, new(event.Feed))

	mkHeader := func(num uint64) *types.Header {
		return &types.Header{
			Number:   new(big.Int).SetUint64(num),
			Root:     types.EmptyRootHash,
			GasLimit: 10_000_000,
		}
	}

	pool := New(testTxPoolConfig, bc)
	if err := pool.Init(testTxPoolConfig.PriceLimit, mkHeader(1900), newReserver()); err != nil {
		t.Fatalf("pool.Init: %v", err)
	}
	defer pool.Close()
	<-pool.initDoneCh

	keyExpired, _ := crypto.GenerateKey()
	keyMalformed, _ := crypto.GenerateKey()
	keyFresh, _ := crypto.GenerateKey()
	addrExpired := crypto.PubkeyToAddress(keyExpired.PublicKey)
	addrMalformed := crypto.PubkeyToAddress(keyMalformed.PublicKey)
	addrFresh := crypto.PubkeyToAddress(keyFresh.PublicKey)

	pool.SetSigner(func(addr common.Address) bool {
		return addr == addrExpired || addr == addrMalformed || addr == addrFresh
	})
	testAddBalance(pool, addrExpired, new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(10)))

	// At head=1900 (pending=1901 < 2000, pre-TIPSignTxRules):
	// - sign(0) is already > 2 epochs (1800 blocks) old, admitted pre-fork.
	// - regular tx at nonce 1 sits behind sign(0) in pending.
	// - malformed 0x89 (100 bytes) admitted pre-fork.
	// - sign(1890) is within the 2-epoch window (2000 - 1890 = 110 <= 1800).
	expiredSign := makeSignTx(pool.signer, keyExpired, 0, 0, 1)
	trailingReg := makeRegularTx(pool.signer, keyExpired, 1, big.NewInt(common.DefaultMinGasPrice))
	malformedSign := types.MustSignNewTx(keyMalformed, pool.signer, &types.LegacyTx{
		Nonce:    0,
		To:       &common.BlockSignersBinary,
		Gas:      200_000,
		GasPrice: common.Big0,
		Value:    common.Big0,
		Data:     make([]byte, 100),
	})
	freshSign := makeSignTx(pool.signer, keyFresh, 0, 1890, 2)

	for _, tx := range []*types.Transaction{expiredSign, trailingReg, malformedSign, freshSign} {
		if err := pool.addRemoteSync(tx); err != nil {
			t.Fatalf("pre-fork add %s: %v", tx.Hash().Hex(), err)
		}
	}

	// Reset to head=1950 (pending=1951 < 2000, still pre-fork): nothing evicted.
	<-pool.requestReset(mkHeader(1900), mkHeader(1950))
	for _, tx := range []*types.Transaction{expiredSign, trailingReg, malformedSign, freshSign} {
		if pool.all.Get(tx.Hash()) == nil {
			t.Fatalf("pre-fork reset unexpectedly evicted %s", tx.Hash().Hex())
		}
	}

	// Cross TIPSignTxRulesBlock: head=1999 -> pending=2000 == TIPSignTxRulesBlock.
	<-pool.requestReset(mkHeader(1950), mkHeader(1999))
	if pool.all.Get(expiredSign.Hash()) != nil {
		t.Fatal("expired sign(0) must be evicted at TIPSignTxRules activation")
	}
	if pool.all.Get(malformedSign.Hash()) != nil {
		t.Fatal("malformed 0x89 must be evicted at TIPSignTxRules activation")
	}
	if pool.all.Get(freshSign.Hash()) == nil {
		t.Fatal("in-window sign(1890) must survive TIPSignTxRules activation")
	}
	// trailingReg (nonce 1) behind evicted nonce 0 must be demoted to queue.
	pend, queued := pool.ContentFrom(addrExpired)
	if len(pend) != 0 || len(queued) != 1 || queued[0].Hash() != trailingReg.Hash() {
		t.Fatalf("after nonce 0 eviction: pending=%d queued=%d, want 0 pending and trailingReg queued", len(pend), len(queued))
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals: %v", err)
	}
}

// TestSpecialLaneResetDropsResignedValidatorRandomizeTx verifies B9/F6:
// when a sender is confirmed not a signer (!signer && err == nil):
//   - pre-TIPRandomizeDisable: BOTH BlockSigners (0x89) and RandomizeSMC (0x90)
//     at nonce >= stateNonce (pending & queued) are evicted, restoring
//     pendingNonces to stateNonce, while already-mined tx (nonce < stateNonce)
//     is left to Forward (not reported as special-evicted) and active signers'
//     txs survive.
//   - post-TIPRandomizeDisable: resigned validator's priced 0x90 is NOT evicted
//     by dropInvalidSpecialTxs (it is a regular tx), while its 0x89 IS evicted.
func TestSpecialLaneResetDropsResignedValidatorRandomizeTx(t *testing.T) {
	t.Parallel()

	t.Run("pre-TIPRandomizeDisable evicts resigned validator 0x89 and 0x90 at nonce >= stateNonce", func(t *testing.T) {
		t.Parallel()

		chainCfg := signTxRulesTestConfig()
		chainCfg.TIPRandomizeDisableBlock = big.NewInt(1000)

		statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
		bc := newTestBlockChain(chainCfg, 10_000_000, statedb, new(event.Feed))

		mkHeader := func(num uint64) *types.Header {
			return &types.Header{
				Number:   new(big.Int).SetUint64(num),
				Root:     types.EmptyRootHash,
				GasLimit: 10_000_000,
			}
		}

		pool := New(testTxPoolConfig, bc)
		if err := pool.Init(testTxPoolConfig.PriceLimit, mkHeader(15), newReserver()); err != nil {
			t.Fatalf("pool.Init: %v", err)
		}
		defer pool.Close()
		<-pool.initDoneCh

		resignedKey, _ := crypto.GenerateKey()
		activeKey, _ := crypto.GenerateKey()
		resigned := crypto.PubkeyToAddress(resignedKey.PublicKey)
		active := crypto.PubkeyToAddress(activeKey.PublicKey)

		var resignedIsSigner atomic.Bool
		resignedIsSigner.Store(true)
		pool.SetSignerCheck(func(_ *types.Header, addr common.Address) (bool, error) {
			if addr == active {
				return true, nil
			}
			if addr == resigned {
				return resignedIsSigner.Load(), nil
			}
			return false, nil
		})
		testAddBalance(pool, resigned, big.NewInt(1))
		testAddBalance(pool, active, big.NewInt(1))

		var (
			evictMu sync.Mutex
			evicted []common.Hash
		)
		pool.SetSpecialEvictCallback(func(hashes []common.Hash) {
			evictMu.Lock()
			evicted = append(evicted, hashes...)
			evictMu.Unlock()
		})

		// Resigned validator pools:
		// - nonce 0: 0x90 (will be mined before reset -> nonce < stateNonce=1)
		// - nonce 1: 0x90 (pending, >= stateNonce)
		// - nonce 2: 0x89 (pending, >= stateNonce)
		// - nonce 4: 0x90 (queued, >= stateNonce)
		// - nonce 5: 0x89 (queued, >= stateNonce)
		minedRand := makeRandomizeTx(pool.signer, resignedKey, 0, common.Big0, 1)
		pendRand := makeRandomizeTx(pool.signer, resignedKey, 1, common.Big0, 2)
		pendSign := makeSignTx(pool.signer, resignedKey, 2, 0, 3)
		queuedRand := makeRandomizeTx(pool.signer, resignedKey, 4, common.Big0, 4)
		queuedSign := makeSignTx(pool.signer, resignedKey, 5, 15, 5)

		// Active validator pools pending & queued 0x90 and 0x89.
		activePendRand := makeRandomizeTx(pool.signer, activeKey, 0, common.Big0, 6)
		activePendSign := makeSignTx(pool.signer, activeKey, 1, 15, 7)
		activeQueuedRand := makeRandomizeTx(pool.signer, activeKey, 3, common.Big0, 8)

		for _, tx := range []*types.Transaction{
			minedRand, pendRand, pendSign, queuedRand, queuedSign,
			activePendRand, activePendSign, activeQueuedRand,
		} {
			if err := pool.addRemoteSync(tx); err != nil {
				t.Fatalf("add tx nonce %d: %v", tx.Nonce(), err)
			}
		}

		// Simulate block 16 mining nonce 0 (stateNonce -> 1) and resigned leaving the signer set.
		testSetNonce(pool, resigned, 1)
		resignedIsSigner.Store(false)
		<-pool.requestReset(mkHeader(15), mkHeader(16))

		// All of resigned's nonces 1, 2, 4, 5 must be evicted and reported via callback.
		for _, dropped := range []*types.Transaction{pendRand, pendSign, queuedRand, queuedSign} {
			if pool.all.Get(dropped.Hash()) != nil {
				t.Fatalf("resigned validator tx nonce %d must be evicted", dropped.Nonce())
			}
		}
		if got := pool.Nonce(resigned); got != 1 {
			t.Fatalf("resigned pendingNonce = %d, want 1 (on-chain stateNonce)", got)
		}

		evictMu.Lock()
		gotEvicted := slices.Clone(evicted)
		evictMu.Unlock()
		for _, h := range []common.Hash{pendRand.Hash(), pendSign.Hash(), queuedRand.Hash(), queuedSign.Hash()} {
			if !slices.Contains(gotEvicted, h) {
				t.Fatalf("expected evicted hash %s in callback, got %v", h.Hex(), gotEvicted)
			}
		}
		// Mined nonce 0 (< stateNonce) must NOT be evicted by dropInvalidSpecialTxs
		// (it is pruned by list.Forward instead).
		if slices.Contains(gotEvicted, minedRand.Hash()) {
			t.Fatalf("mined tx (nonce < stateNonce) must not be evicted by dropInvalidSpecialTxs")
		}

		// Active validator's pending & queued 0x90 and 0x89 must all survive.
		for _, kept := range []*types.Transaction{activePendRand, activePendSign, activeQueuedRand} {
			if pool.all.Get(kept.Hash()) == nil {
				t.Fatalf("active validator tx nonce %d must survive reset", kept.Nonce())
			}
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatalf("validatePoolInternals: %v", err)
		}
	})

	t.Run("post-TIPRandomizeDisable keeps resigned validator priced 0x90 while evicting 0x89", func(t *testing.T) {
		t.Parallel()

		chainCfg := signTxRulesTestConfig()
		chainCfg.TIPRandomizeDisableBlock = big.NewInt(5)

		statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
		bc := newTestBlockChain(chainCfg, 10_000_000, statedb, new(event.Feed))
		mkHeader := func(num uint64) *types.Header {
			return &types.Header{Number: new(big.Int).SetUint64(num), Root: types.EmptyRootHash, GasLimit: 10_000_000}
		}

		pool := New(testTxPoolConfig, bc)
		if err := pool.Init(testTxPoolConfig.PriceLimit, mkHeader(15), newReserver()); err != nil {
			t.Fatalf("pool.Init: %v", err)
		}
		defer pool.Close()
		<-pool.initDoneCh

		key, _ := crypto.GenerateKey()
		addr := crypto.PubkeyToAddress(key.PublicKey)
		testAddBalance(pool, addr, new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(10)))

		var isSigner atomic.Bool
		isSigner.Store(true)
		pool.SetSignerCheck(func(_ *types.Header, a common.Address) (bool, error) {
			return a == addr && isSigner.Load(), nil
		})

		pricedRand := makeRandomizeTx(pool.signer, key, 0, big.NewInt(common.DefaultMinGasPrice), 1)
		signTx := makeSignTx(pool.signer, key, 1, 15, 2)
		for _, tx := range []*types.Transaction{pricedRand, signTx} {
			if err := pool.addRemoteSync(tx); err != nil {
				t.Fatalf("add tx nonce %d: %v", tx.Nonce(), err)
			}
		}

		isSigner.Store(false)
		<-pool.requestReset(mkHeader(15), mkHeader(16))

		if pool.all.Get(signTx.Hash()) != nil {
			t.Fatal("resigned validator 0x89 must be evicted post-TIPRandomizeDisable")
		}
		if pool.all.Get(pricedRand.Hash()) == nil {
			t.Fatal("post-TIPRandomizeDisable priced 0x90 is a regular tx and must NOT be evicted")
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatalf("validatePoolInternals: %v", err)
		}
	})
}

// TestSpecialLaneResetSnapshotErrorKeepsValidTxs verifies B10/F3:
// when SetSignerCheck returns a transient snapshot error:
//   - dropInvalidSpecialTxs does NOT evict valid sign or randomize txs;
//   - CheckSignTxFields (post-TIPSignTxRules) and discardedHashes (on reorg)
//     STILL run and evict expired and reorg-orphaned sign txs;
//   - snapshot failure short-circuits so the failing lookup is called at most once
//     per reset pass;
//   - admission fails closed with ErrSpecialTxNotFromSigner while snapshot fails.
func TestSpecialLaneResetSnapshotErrorKeepsValidTxs(t *testing.T) {
	t.Parallel()

	chainCfg := signTxRulesTestConfig()
	chainCfg.XDPoS = &params.XDPoSConfig{Epoch: 15} // 2-epoch window = 30 blocks
	chainCfg.TIPRandomizeDisableBlock = big.NewInt(1000)

	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	bc := &reorgTestChain{
		testBlockChain: newTestBlockChain(chainCfg, 10_000_000, statedb, new(event.Feed)),
		blocks:         make(map[common.Hash]*types.Block),
	}
	// Shared trunk 0..29; fork at block 30 (30 % 15 == 0) into 30A -> 31A and 30B -> 31B.
	trunk := buildLinearChainBlocks(bc, 30)
	parent29 := trunk[29]

	block30A := types.NewBlock(&types.Header{
		ParentHash: parent29.Hash(), Number: big.NewInt(30), Root: types.EmptyRootHash, GasLimit: 10_000_000, Extra: []byte("30A"),
	}, nil, nil, trie.NewStackTrie(nil))
	block31A := types.NewBlock(&types.Header{
		ParentHash: block30A.Hash(), Number: big.NewInt(31), Root: types.EmptyRootHash, GasLimit: 10_000_000, Extra: []byte("31A"),
	}, nil, nil, trie.NewStackTrie(nil))
	block30B := types.NewBlock(&types.Header{
		ParentHash: parent29.Hash(), Number: big.NewInt(30), Root: types.EmptyRootHash, GasLimit: 10_000_000, Extra: []byte("30B"),
	}, nil, nil, trie.NewStackTrie(nil))
	block31B := types.NewBlock(&types.Header{
		ParentHash: block30B.Hash(), Number: big.NewInt(31), Root: types.EmptyRootHash, GasLimit: 10_000_000, Extra: []byte("31B"),
	}, nil, nil, trie.NewStackTrie(nil))
	for _, b := range []*types.Block{block30A, block31A, block30B, block31B} {
		bc.blocks[b.Hash()] = b
	}

	pool := New(testTxPoolConfig, bc)
	// Start at block 29 (pending=30, so sign(0) is right at the edge: 30 - 0 == 30 <= 30, valid!).
	if err := pool.Init(testTxPoolConfig.PriceLimit, parent29.Header(), newReserver()); err != nil {
		t.Fatalf("pool.Init: %v", err)
	}
	defer pool.Close()
	<-pool.initDoneCh

	keyA, _ := crypto.GenerateKey()
	keyB, _ := crypto.GenerateKey()
	keyC, _ := crypto.GenerateKey()
	keyD, _ := crypto.GenerateKey()
	signers := map[common.Address]bool{
		crypto.PubkeyToAddress(keyA.PublicKey): true,
		crypto.PubkeyToAddress(keyB.PublicKey): true,
		crypto.PubkeyToAddress(keyC.PublicKey): true,
		crypto.PubkeyToAddress(keyD.PublicKey): true,
	}

	var (
		failSnapshot atomic.Bool
		lookupCalls  atomic.Int64
	)
	pool.SetSignerCheck(func(_ *types.Header, addr common.Address) (bool, error) {
		lookupCalls.Add(1)
		if failSnapshot.Load() {
			return false, errors.New("missing snapshot")
		}
		return signers[addr], nil
	})
	for addr := range signers {
		testAddBalance(pool, addr, big.NewInt(1))
	}

	// Advance to 31A? First pool txs while at block 29 (pending=30):
	// - keyA: valid sign(30, trunk-independent) + valid 0x90 (pending & queued)
	// - keyB: sign(0) -> valid at pending=30 (30-0==30), EXPIRED at pending=32 (32-0==32 > 30)!
	// - keyC: sign(30, block30A.Hash()) -> ORPHANED when reorging 31A -> 31B!
	// - keyD: valid 0x90 (separate account to verify snapshotUnavailable short-circuits!)
	validSignA := makeSignTx(pool.signer, keyA, 0, 30, 1)
	validRandA := makeRandomizeTx(pool.signer, keyA, 1, common.Big0, 2)
	validQueuedRandA := makeRandomizeTx(pool.signer, keyA, 3, common.Big0, 3)
	expiringSignB := makeSignTx(pool.signer, keyB, 0, 0, 4)
	orphanSignC := makeSignTxForHash(pool.signer, keyC, 0, 30, block30A.Hash())
	validRandD := makeRandomizeTx(pool.signer, keyD, 0, common.Big0, 5)

	for _, tx := range []*types.Transaction{
		validSignA, validRandA, validQueuedRandA, expiringSignB, orphanSignC, validRandD,
	} {
		if err := pool.addRemoteSync(tx); err != nil {
			t.Fatalf("add tx %s: %v", tx.Hash().Hex(), err)
		}
	}

	// Now inject transient snapshot failure and reset via reorg 31A -> 31B (discards 30A, 31A; new pending=32).
	failSnapshot.Store(true)
	lookupCalls.Store(0)
	<-pool.requestReset(block31A.Header(), block31B.Header())

	// Snapshot lookup must have short-circuited after the first error.
	if calls := lookupCalls.Load(); calls != 1 {
		t.Fatalf("snapshot lookup called %d times during failing reset, want 1", calls)
	}
	// Valid txs must survive transient snapshot failure!
	for _, kept := range []*types.Transaction{validSignA, validRandA, validQueuedRandA, validRandD} {
		if pool.all.Get(kept.Hash()) == nil {
			t.Fatalf("valid special tx %s was wrongly evicted during transient snapshot error", kept.Hash().Hex())
		}
	}
	// Expired sign(0) and reorg-orphaned sign(30, block30A) MUST still be evicted!
	if pool.all.Get(expiringSignB.Hash()) != nil {
		t.Fatal("expired sign(0) must still be evicted by CheckSignTxFields despite snapshot error")
	}
	if pool.all.Get(orphanSignC.Hash()) != nil {
		t.Fatal("reorg-orphaned sign(30, block30A) must still be evicted despite snapshot error")
	}

	// Admission while snapshot fails must fail closed with ErrSpecialTxNotFromSigner.
	newSpecial := makeRandomizeTx(pool.signer, keyD, 1, common.Big0, 99)
	if err := pool.addRemoteSync(newSpecial); !errors.Is(err, txpool.ErrSpecialTxNotFromSigner) {
		t.Fatalf("admission during snapshot error: err = %v, want %v", err, txpool.ErrSpecialTxNotFromSigner)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals: %v", err)
	}
}

// TestSpecialLaneResetAbortedDoesNotEvict verifies B11: if reset() aborts
// (moved == false, e.g., StateAt returns an error), dropInvalidSpecialTxs does
// not run and no pooled special transactions are evicted.
func TestSpecialLaneResetAbortedDoesNotEvict(t *testing.T) {
	t.Parallel()

	chainCfg := signTxRulesTestConfig()
	chainCfg.TIPRandomizeDisableBlock = big.NewInt(1000)

	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	baseChain := newTestBlockChain(chainCfg, 10_000_000, statedb, new(event.Feed))
	chain := &failingStateChain{BlockChain: baseChain}

	pool, _ := setupPoolWithChain(chain)
	defer pool.Close()

	key, _ := crypto.GenerateKey()
	addr := crypto.PubkeyToAddress(key.PublicKey)

	var isSigner atomic.Bool
	isSigner.Store(true)
	pool.SetSignerCheck(func(_ *types.Header, a common.Address) (bool, error) {
		return a == addr && isSigner.Load(), nil
	})
	testAddBalance(pool, addr, big.NewInt(1))

	var evictCalls atomic.Int64
	pool.SetSpecialEvictCallback(func([]common.Hash) {
		evictCalls.Add(1)
	})

	signTx := makeSignTx(pool.signer, key, 0, 0, 1)
	randTx := makeRandomizeTx(pool.signer, key, 1, common.Big0, 2)
	for _, tx := range []*types.Transaction{signTx, randTx} {
		if err := pool.addRemoteSync(tx); err != nil {
			t.Fatalf("add special tx: %v", err)
		}
	}

	// Resign the validator and fail StateAt so reset aborts (moved == false).
	isSigner.Store(false)
	chain.fail.Store(true)
	oldHead := pool.currentHead.Load()
	newHead := &types.Header{Number: big.NewInt(1), Root: common.Hash{0xaa}, GasLimit: 10_000_000}
	<-pool.requestReset(oldHead, newHead)

	if pool.all.Get(signTx.Hash()) == nil || pool.all.Get(randTx.Hash()) == nil {
		t.Fatal("aborted reset must not evict pooled special txs")
	}
	if calls := evictCalls.Load(); calls != 0 {
		t.Fatalf("evict callback called %d times on aborted reset, want 0", calls)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("validatePoolInternals: %v", err)
	}
}
