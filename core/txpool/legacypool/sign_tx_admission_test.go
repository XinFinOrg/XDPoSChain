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
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/contracts"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/txpool"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/trie"
)

// signTxRulesTestConfig clones params.TestChainConfig with TIPSignTxRules
// active from genesis so baseline admission/reorg tests exercise post-fork rules.
func signTxRulesTestConfig() *params.ChainConfig {
	cfg := params.TestChainConfig.Clone()
	cfg.TIPSignTxRulesBlock = big.NewInt(0)
	return cfg
}

// TestSignTxAdmissionRules checks that the pool admits only sign transactions
// that are valid for the next block: well-formed calls from a signer.
func TestSignTxAdmissionRules(t *testing.T) {
	t.Parallel()

	candidateKey, _ := crypto.GenerateKey()
	outsiderKey, _ := crypto.GenerateKey()
	candidate := crypto.PubkeyToAddress(candidateKey.PublicKey)

	tests := []struct {
		name string
		tx   func(signer types.Signer) *types.Transaction
		want error
	}{
		{"well-formed from a signer", func(signer types.Signer) *types.Transaction {
			return types.MustSignNewTx(candidateKey, signer, &types.LegacyTx{To: &common.BlockSignersBinary, Gas: 200000, GasPrice: big.NewInt(0), Value: big.NewInt(0), Data: signTxData(0)})
		}, nil},
		{"malformed call", func(signer types.Signer) *types.Transaction {
			return types.MustSignNewTx(candidateKey, signer, &types.LegacyTx{To: &common.BlockSignersBinary, Gas: 200000, GasPrice: big.NewInt(0), Value: big.NewInt(0), Data: make([]byte, 100)})
		}, core.ErrSignTxData},
		{"value", func(signer types.Signer) *types.Transaction {
			return types.MustSignNewTx(candidateKey, signer, &types.LegacyTx{To: &common.BlockSignersBinary, Gas: 200000, GasPrice: big.NewInt(0), Value: big.NewInt(1), Data: signTxData(0)})
		}, core.ErrSignTxValue},
		{"typed transaction", func(signer types.Signer) *types.Transaction {
			return types.MustSignNewTx(candidateKey, signer, &types.DynamicFeeTx{ChainID: signer.ChainID(), To: &common.BlockSignersBinary, Gas: 200000, GasFeeCap: big.NewInt(0), GasTipCap: big.NewInt(0), Value: big.NewInt(0), Data: signTxData(0)})
		}, core.ErrSignTxType},
		{"from a non-signer", func(signer types.Signer) *types.Transaction {
			return types.MustSignNewTx(outsiderKey, signer, &types.LegacyTx{To: &common.BlockSignersBinary, Gas: 200000, GasPrice: big.NewInt(0), Value: big.NewInt(0), Data: signTxData(0)})
		}, txpool.ErrSpecialTxNotFromSigner},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pool, _ := setupPoolWithConfig(signTxRulesTestConfig())
			defer pool.Close()
			pool.SetSigner(func(addr common.Address) bool { return addr == candidate })
			testAddBalance(pool, candidate, big.NewInt(1_000_000_000_000_000))

			tx := tt.tx(pool.signer)
			err := pool.addRemoteSync(tx)
			if !errors.Is(err, tt.want) || (tt.want == nil && err != nil) {
				t.Fatalf("add: err = %v, want %v", err, tt.want)
			}
			if inPool := pool.all.Get(tx.Hash()) != nil; inPool != (tt.want == nil) {
				t.Fatalf("in pool = %v, want %v", inPool, tt.want == nil)
			}
		})
	}
}

// reorgTestChain is a testBlockChain that also serves blocks by hash, so a
// pool reset can walk a reorg.
type reorgTestChain struct {
	*testBlockChain
	blocks map[common.Hash]*types.Block
}

func (bc *reorgTestChain) GetBlock(hash common.Hash, number uint64) *types.Block {
	return bc.blocks[hash]
}

// TestReorgReinjectionChecksSpecialTxs checks that the special transactions of
// a block dropped by a reorg go through the pool's basic validation before
// they are reinjected, while regular transactions are reinjected as before.
func TestReorgReinjectionChecksSpecialTxs(t *testing.T) {
	t.Parallel()

	candidateKey, _ := crypto.GenerateKey()
	otherCandidateKey, _ := crypto.GenerateKey()
	outsiderKey, _ := crypto.GenerateKey()
	payerKey, _ := crypto.GenerateKey()
	candidate := crypto.PubkeyToAddress(candidateKey.PublicKey)
	otherCandidate := crypto.PubkeyToAddress(otherCandidateKey.PublicKey)
	payer := crypto.PubkeyToAddress(payerKey.PublicKey)

	diskdb := rawdb.NewMemoryDatabase()
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(diskdb))
	chain := &reorgTestChain{
		testBlockChain: newTestBlockChain(signTxRulesTestConfig(), 10000000, statedb, new(event.Feed)),
		blocks:         make(map[common.Hash]*types.Block),
	}
	pool, _ := setupPoolWithChain(chain)
	defer pool.Close()
	pool.SetSigner(func(addr common.Address) bool { return addr == candidate || addr == otherCandidate })
	testAddBalance(pool, payer, big.NewInt(1_000_000_000_000_000))

	signer := pool.signer
	signTx := func(key *ecdsa.PrivateKey, nonce uint64, data []byte) *types.Transaction {
		return types.MustSignNewTx(key, signer, &types.LegacyTx{Nonce: nonce, To: &common.BlockSignersBinary, Gas: 200000, GasPrice: big.NewInt(0), Value: big.NewInt(0), Data: data})
	}
	valid := signTx(candidateKey, 0, signTxData(0))
	// Each sign tx has its own sender at nonce 0, so only the checks under
	// test decide whether it comes back.
	malformed := signTx(otherCandidateKey, 0, make([]byte, 100))
	outsider := signTx(outsiderKey, 0, signTxData(0))
	regular := pricedTransaction(0, 100000, big.NewInt(common.DefaultMinGasPrice), payerKey)

	genesis := types.NewBlock(&types.Header{Number: big.NewInt(0), Root: types.EmptyRootHash, GasLimit: 10000000}, nil, nil, trie.NewStackTrie(nil))
	dropped := types.NewBlock(&types.Header{ParentHash: genesis.Hash(), Number: big.NewInt(1), Root: types.EmptyRootHash, GasLimit: 10000000},
		&types.Body{Transactions: types.Transactions{valid, malformed, outsider, regular}}, nil, trie.NewStackTrie(nil))
	canonical := types.NewBlock(&types.Header{ParentHash: genesis.Hash(), Number: big.NewInt(1), Root: types.EmptyRootHash, GasLimit: 10000000, Extra: []byte("canonical")},
		nil, nil, trie.NewStackTrie(nil))
	for _, block := range []*types.Block{genesis, dropped, canonical} {
		chain.blocks[block.Hash()] = block
	}

	<-pool.requestReset(dropped.Header(), canonical.Header())

	for _, want := range []struct {
		name string
		tx   *types.Transaction
		in   bool
	}{
		{"valid sign tx", valid, true},
		{"malformed sign tx", malformed, false},
		{"sign tx from a non-signer", outsider, false},
		{"regular tx", regular, true},
	} {
		if inPool := pool.all.Get(want.tx.Hash()) != nil; inPool != want.in {
			t.Errorf("%s: in pool = %v, want %v", want.name, inPool, want.in)
		}
	}
}

// laggingHeadChain is a testBlockChain whose head is a given block number.
type laggingHeadChain struct {
	*testBlockChain
	head uint64
}

func (bc *laggingHeadChain) CurrentBlock() *types.Header {
	header := bc.testBlockChain.CurrentBlock()
	header.Number = new(big.Int).SetUint64(bc.head)
	return header
}

// TestSignTxAdmittedWhilePoolHeadLags checks that the pool admits the sign
// transaction a node creates for a block it has just imported or mined, before
// the pool has reset to that block. The pool moves to a new head
// asynchronously, so its head can still be the signed block's parent.
func TestSignTxAdmittedWhilePoolHeadLags(t *testing.T) {
	t.Parallel()

	key, _ := crypto.GenerateKey()
	addr := crypto.PubkeyToAddress(key.PublicKey)
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	// The node imported block 15, a merge block; the pool is still at 14.
	chain := &laggingHeadChain{testBlockChain: newTestBlockChain(signTxRulesTestConfig(), 10000000, statedb, new(event.Feed)), head: 14}
	pool, _ := setupPoolWithChain(chain)
	defer pool.Close()
	pool.SetSigner(func(a common.Address) bool { return a == addr })

	data := common.Hex2Bytes(common.HexSignMethod)
	data = append(data, common.LeftPadBytes(big.NewInt(15).Bytes(), 32)...)
	data = append(data, common.Hash{0x15}.Bytes()...)
	tx := types.MustSignNewTx(key, pool.signer, &types.LegacyTx{To: &common.BlockSignersBinary, Gas: 200000, GasPrice: big.NewInt(0), Value: big.NewInt(0), Data: data})
	if err := pool.Add([]*types.Transaction{tx}, true)[0]; err != nil {
		t.Fatalf("sign tx for the block just imported was rejected: %v", err)
	}
}

// TestSignTxAdmissionLookahead checks the cap on how far past its head the pool
// accepts a signed block: a pool head lagging a whole merge range still admits
// the honest sign transaction, while one signing further ahead is refused.
func TestSignTxAdmissionLookahead(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		signed int64
		want   error
	}{
		{"pool head lags a merge range", 30, nil},
		{"beyond one merge range", 45, core.ErrSignTxFutureBlock},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, _ := crypto.GenerateKey()
			addr := crypto.PubkeyToAddress(key.PublicKey)
			statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
			chain := &laggingHeadChain{testBlockChain: newTestBlockChain(signTxRulesTestConfig(), 10000000, statedb, new(event.Feed)), head: 15}
			pool, _ := setupPoolWithChain(chain)
			defer pool.Close()
			pool.SetSigner(func(a common.Address) bool { return a == addr })

			data := common.Hex2Bytes(common.HexSignMethod)
			data = append(data, common.LeftPadBytes(big.NewInt(tt.signed).Bytes(), 32)...)
			data = append(data, common.Hash{0x15}.Bytes()...)
			tx := types.MustSignNewTx(key, pool.signer, &types.LegacyTx{To: &common.BlockSignersBinary, Gas: 200000, GasPrice: big.NewInt(0), Value: big.NewInt(0), Data: data})
			err := pool.Add([]*types.Transaction{tx}, true)[0]
			if !errors.Is(err, tt.want) || (tt.want == nil && err != nil) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

// signTxForBlock builds a signed CreateTxSign transaction matching the format
// produced by contracts.CreateTransactionSign.
func signTxForBlock(t *testing.T, signer types.Signer, key *ecdsa.PrivateKey, nonce uint64, signedBlock uint64, tag byte) *types.Transaction {
	t.Helper()
	tx := contracts.CreateTxSign(new(big.Int).SetUint64(signedBlock), common.Hash{tag, byte(signedBlock)}, nonce, common.BlockSignersBinary)
	signed, err := types.SignTx(tx, signer, key)
	if err != nil {
		t.Fatalf("sign CreateTxSign: %v", err)
	}
	return signed
}

// TestSignTxAdmissionForkGating verifies pre-fork vs exact fork boundary
// admission for lagging local CreateTxSign transactions and malformed sign txs.
func TestSignTxAdmissionForkGating(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name          string
		forkBlock     *big.Int // pool head is 15 -> pending is 16
		wantLagging   error
		wantMalformed error
		wantWithinCap error
	}{
		{"nil TIPSignTxRulesBlock admits lagging and malformed", nil, nil, nil, nil},
		{"pending equals fork minus one admits lagging and malformed", big.NewInt(17), nil, nil, nil},
		{"pending equals fork enforces lookahead and field rules", big.NewInt(16), core.ErrSignTxFutureBlock, core.ErrSignTxData, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := params.TestChainConfig.Clone()
			cfg.TIPSignTxRulesBlock = tc.forkBlock

			key1, _ := crypto.GenerateKey()
			key2, _ := crypto.GenerateKey()
			key3, _ := crypto.GenerateKey()
			outsiderKey, _ := crypto.GenerateKey()
			addr1 := crypto.PubkeyToAddress(key1.PublicKey)
			addr2 := crypto.PubkeyToAddress(key2.PublicKey)
			addr3 := crypto.PubkeyToAddress(key3.PublicKey)

			statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
			chain := &laggingHeadChain{testBlockChain: newTestBlockChain(cfg, 10000000, statedb, new(event.Feed)), head: 15}
			pool, _ := setupPoolWithChain(chain)
			defer pool.Close()
			pool.SetSigner(func(a common.Address) bool { return a == addr1 || a == addr2 || a == addr3 })

			// 1. Lagging local node creates a sign tx for block 45 while pool head is 15.
			laggingTx := signTxForBlock(t, pool.signer, key1, 0, 45, 0x01)
			if err := pool.Add([]*types.Transaction{laggingTx}, true)[0]; !errors.Is(err, tc.wantLagging) || (tc.wantLagging == nil && err != nil) {
				t.Fatalf("lagging local sign tx: err = %v, want %v", err, tc.wantLagging)
			}

			// 2. Malformed 100-byte sign tx from signer.
			malformedTx := types.MustSignNewTx(key2, pool.signer, &types.LegacyTx{
				Nonce: 0, To: &common.BlockSignersBinary, Gas: 200000, GasPrice: big.NewInt(0), Value: big.NewInt(0), Data: make([]byte, 100),
			})
			if err := pool.Add([]*types.Transaction{malformedTx}, true)[0]; !errors.Is(err, tc.wantMalformed) || (tc.wantMalformed == nil && err != nil) {
				t.Fatalf("malformed sign tx: err = %v, want %v", err, tc.wantMalformed)
			}

			// 3. Sign tx within lookahead (signed = 30 <= 16 + 14) is always admitted.
			withinCapTx := signTxForBlock(t, pool.signer, key3, 0, 30, 0x02)
			if err := pool.Add([]*types.Transaction{withinCapTx}, true)[0]; !errors.Is(err, tc.wantWithinCap) || (tc.wantWithinCap == nil && err != nil) {
				t.Fatalf("within-cap sign tx: err = %v, want %v", err, tc.wantWithinCap)
			}

			// 4. Non-signer is always rejected both pre-fork and post-fork.
			outsiderTx := signTxForBlock(t, pool.signer, outsiderKey, 0, 15, 0x03)
			if err := pool.Add([]*types.Transaction{outsiderTx}, true)[0]; !errors.Is(err, txpool.ErrSpecialTxNotFromSigner) {
				t.Fatalf("outsider sign tx: err = %v, want %v", err, txpool.ErrSpecialTxNotFromSigner)
			}
		})
	}
}

// TestSignTxAdmissionUnderLockRecheck exercises the TOCTOU window between
// unlocked ValidateTxBasics and locked validateTx/add under pool.mu:
//   - head advances past the 2-epoch expiry boundary
//   - head advances across TIPSignTxRulesBlock (pre-fork -> post-fork)
//   - head rewinds (backward reorg) past the lookahead cap
func TestSignTxAdmissionUnderLockRecheck(t *testing.T) {
	t.Parallel()

	newHeader := func(num uint64) *types.Header {
		return &types.Header{
			Number:   new(big.Int).SetUint64(num),
			Root:     types.EmptyRootHash,
			GasLimit: 10_000_000,
		}
	}

	t.Run("head advances past 2-epoch expiry boundary under lock", func(t *testing.T) {
		t.Parallel()
		cfg := signTxRulesTestConfig()
		cfg.XDPoS = &params.XDPoSConfig{Epoch: 900, Gap: 450}
		pool, key := setupPoolWithConfig(cfg)
		defer pool.Close()
		addr := crypto.PubkeyToAddress(key.PublicKey)
		pool.SetSigner(func(a common.Address) bool { return a == addr })

		// Start at head=1799 -> pending=1800: signing block 0 is exactly at the 2*900=1800 edge.
		<-pool.requestReset(nil, newHeader(1799))
		tx := signTxForBlock(t, pool.signer, key, 0, 0, 0x10)
		if err := pool.ValidateTxBasics(tx); err != nil {
			t.Fatalf("ValidateTxBasics at head=1799 failed: %v", err)
		}

		// Head advances to 1800 -> pending=1801 (1801 - 0 > 1800) before lock is acquired.
		<-pool.requestReset(newHeader(1799), newHeader(1800))

		pool.mu.Lock()
		_, _, err := pool.add(tx)
		pool.mu.Unlock()
		if !errors.Is(err, core.ErrSignTxOutOfWindow) {
			t.Fatalf("locked add after expiry advance = %v, want %v", err, core.ErrSignTxOutOfWindow)
		}
		if pool.Has(tx.Hash()) {
			t.Fatal("expired sign tx entered pool after head advance TOCTOU")
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatalf("pool internals corrupted: %v", err)
		}
	})

	t.Run("head advances across TIPSignTxRulesBlock under lock", func(t *testing.T) {
		t.Parallel()
		const fork = 100
		cfg := params.TestChainConfig.Clone()
		cfg.TIPSignTxRulesBlock = big.NewInt(fork)
		cfg.XDPoS = &params.XDPoSConfig{Epoch: 900, Gap: 450}
		pool, key := setupPoolWithConfig(cfg)
		defer pool.Close()
		addr := crypto.PubkeyToAddress(key.PublicKey)
		pool.SetSigner(func(a common.Address) bool { return a == addr })

		// Start pre-fork: head=98 -> pending=99 == fork-1.
		<-pool.requestReset(nil, newHeader(fork-2))
		malformed := types.MustSignNewTx(key, pool.signer, &types.LegacyTx{
			Nonce: 0, To: &common.BlockSignersBinary, Gas: 200000, GasPrice: big.NewInt(0), Value: big.NewInt(0), Data: make([]byte, 100),
		})
		lagging := signTxForBlock(t, pool.signer, key, 0, 150, 0x20)
		valid := signTxForBlock(t, pool.signer, key, 0, 90, 0x21)

		// Phase 1 (unlocked): all three pass ValidateTxBasics pre-fork.
		for _, tx := range []*types.Transaction{malformed, lagging, valid} {
			if err := pool.ValidateTxBasics(tx); err != nil {
				t.Fatalf("pre-fork ValidateTxBasics failed: %v", err)
			}
		}

		// Head crosses into fork: head=99 -> pending=100 == fork.
		<-pool.requestReset(newHeader(fork-2), newHeader(fork-1))

		// Phase 2 (locked): malformed and lagging must be rejected; valid admitted.
		pool.mu.Lock()
		_, _, malformedErr := pool.add(malformed)
		_, _, laggingErr := pool.add(lagging)
		_, _, validErr := pool.add(valid)
		pool.mu.Unlock()

		if !errors.Is(malformedErr, core.ErrSignTxData) {
			t.Fatalf("locked add(malformed) after fork = %v, want %v", malformedErr, core.ErrSignTxData)
		}
		if !errors.Is(laggingErr, core.ErrSignTxFutureBlock) {
			t.Fatalf("locked add(lagging) after fork = %v, want %v", laggingErr, core.ErrSignTxFutureBlock)
		}
		if validErr != nil {
			t.Fatalf("locked add(valid) after fork failed: %v", validErr)
		}
		if pool.Has(malformed.Hash()) || pool.Has(lagging.Hash()) || !pool.Has(valid.Hash()) {
			t.Fatalf("unexpected pool membership after fork-crossing TOCTOU")
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatalf("pool internals corrupted: %v", err)
		}
	})

	t.Run("head rewinds past lookahead cap under lock", func(t *testing.T) {
		t.Parallel()
		cfg := signTxRulesTestConfig()
		cfg.XDPoS = &params.XDPoSConfig{Epoch: 900, Gap: 450}
		pool, key := setupPoolWithConfig(cfg)
		defer pool.Close()
		addr := crypto.PubkeyToAddress(key.PublicKey)
		pool.SetSigner(func(a common.Address) bool { return a == addr })

		// Start at head=30 -> pending=31: signed=45 is exactly at lookahead limit 31+14=45.
		<-pool.requestReset(nil, newHeader(30))
		tx := signTxForBlock(t, pool.signer, key, 0, 45, 0x30)
		if err := pool.ValidateTxBasics(tx); err != nil {
			t.Fatalf("ValidateTxBasics at head=30 failed: %v", err)
		}

		// Head rewinds to 29 -> pending=30 (lookahead cap 30+14=44 < 45).
		<-pool.requestReset(newHeader(30), newHeader(29))

		pool.mu.Lock()
		_, _, err := pool.add(tx)
		pool.mu.Unlock()
		if !errors.Is(err, core.ErrSignTxFutureBlock) {
			t.Fatalf("locked add after lookahead rewind = %v, want %v", err, core.ErrSignTxFutureBlock)
		}
		if pool.Has(tx.Hash()) {
			t.Fatal("future sign tx entered pool after rewind TOCTOU")
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatalf("pool internals corrupted: %v", err)
		}
	})
}

// TestSignTxReorgReinjectionForkBoundaries checks LegacyPool.reset reinjection
// across pre-fork, reorg forward onto TIPSignTxRulesBlock, and reorg backward
// below TIPSignTxRulesBlock.
func TestSignTxReorgReinjectionForkBoundaries(t *testing.T) {
	t.Parallel()

	newSetup := func(t *testing.T, forkBlock *big.Int) (
		*LegacyPool, *reorgTestChain,
		*ecdsa.PrivateKey, *ecdsa.PrivateKey, *ecdsa.PrivateKey, *ecdsa.PrivateKey, *ecdsa.PrivateKey,
	) {
		t.Helper()
		candAKey, _ := crypto.GenerateKey()
		candBKey, _ := crypto.GenerateKey()
		candCKey, _ := crypto.GenerateKey()
		outsiderKey, _ := crypto.GenerateKey()
		payerKey, _ := crypto.GenerateKey()
		candA := crypto.PubkeyToAddress(candAKey.PublicKey)
		candB := crypto.PubkeyToAddress(candBKey.PublicKey)
		candC := crypto.PubkeyToAddress(candCKey.PublicKey)
		payer := crypto.PubkeyToAddress(payerKey.PublicKey)

		cfg := params.TestChainConfig.Clone()
		cfg.TIPSignTxRulesBlock = forkBlock

		diskdb := rawdb.NewMemoryDatabase()
		statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(diskdb))
		chain := &reorgTestChain{
			testBlockChain: newTestBlockChain(cfg, 10_000_000, statedb, new(event.Feed)),
			blocks:         make(map[common.Hash]*types.Block),
		}
		pool, _ := setupPoolWithChain(chain)
		t.Cleanup(func() { pool.Close() })
		pool.SetSigner(func(addr common.Address) bool {
			return addr == candA || addr == candB || addr == candC
		})
		testAddBalance(pool, payer, big.NewInt(1_000_000_000_000_000))
		return pool, chain, candAKey, candBKey, candCKey, outsiderKey, payerKey
	}

	makeBlock := func(parent *types.Block, num uint64, extra string, txs types.Transactions) *types.Block {
		var parentHash common.Hash
		if parent != nil {
			parentHash = parent.Hash()
		}
		var body *types.Body
		if len(txs) > 0 {
			body = &types.Body{Transactions: txs}
		}
		return types.NewBlock(&types.Header{
			ParentHash: parentHash,
			Number:     new(big.Int).SetUint64(num),
			Root:       types.EmptyRootHash,
			GasLimit:   10_000_000,
			Extra:      []byte(extra),
		}, body, nil, trie.NewStackTrie(nil))
	}

	t.Run("pre-fork reorg keeps malformed and lagging signer txs and drops non-signer", func(t *testing.T) {
		t.Parallel()
		pool, chain, candAKey, candBKey, candCKey, outsiderKey, payerKey := newSetup(t, nil)

		valid := signTxForBlock(t, pool.signer, candAKey, 0, 0, 0x01)
		malformed := types.MustSignNewTx(candBKey, pool.signer, &types.LegacyTx{
			Nonce: 0, To: &common.BlockSignersBinary, Gas: 200000, GasPrice: big.NewInt(0), Value: big.NewInt(0), Data: make([]byte, 100),
		})
		lagging := signTxForBlock(t, pool.signer, candCKey, 0, 45, 0x02)
		outsider := signTxForBlock(t, pool.signer, outsiderKey, 0, 0, 0x03)
		regular := pricedTransaction(0, 100000, big.NewInt(common.DefaultMinGasPrice), payerKey)

		genesis := makeBlock(nil, 0, "gen", nil)
		dropped := makeBlock(genesis, 1, "drop", types.Transactions{valid, malformed, lagging, outsider, regular})
		canonical := makeBlock(genesis, 1, "canon", nil)
		for _, b := range []*types.Block{genesis, dropped, canonical} {
			chain.blocks[b.Hash()] = b
		}

		<-pool.requestReset(dropped.Header(), canonical.Header())

		for _, want := range []struct {
			name string
			tx   *types.Transaction
			in   bool
		}{
			{"valid sign tx", valid, true},
			{"malformed sign tx (pre-fork kept)", malformed, true},
			{"lagging sign tx (pre-fork kept)", lagging, true},
			{"outsider sign tx (always dropped)", outsider, false},
			{"regular tx", regular, true},
		} {
			if got := pool.all.Get(want.tx.Hash()) != nil; got != want.in {
				t.Errorf("%s: in pool = %v, want %v", want.name, got, want.in)
			}
		}
	})

	t.Run("reorg forward onto TIPSignTxRulesBlock drops pre-fork invalid sign txs", func(t *testing.T) {
		t.Parallel()
		// Fork activates at block 3; reorg lands at newHead = 2 -> pending = 3 == fork.
		pool, chain, candAKey, candBKey, candCKey, outsiderKey, payerKey := newSetup(t, big.NewInt(3))

		valid := signTxForBlock(t, pool.signer, candAKey, 0, 0, 0x01)
		malformed := types.MustSignNewTx(candBKey, pool.signer, &types.LegacyTx{
			Nonce: 0, To: &common.BlockSignersBinary, Gas: 200000, GasPrice: big.NewInt(0), Value: big.NewInt(0), Data: make([]byte, 100),
		})
		nonMerge := signTxForBlock(t, pool.signer, candCKey, 0, 1, 0x02)
		outsider := signTxForBlock(t, pool.signer, outsiderKey, 0, 0, 0x03)
		regular := pricedTransaction(0, 100000, big.NewInt(common.DefaultMinGasPrice), payerKey)

		genesis := makeBlock(nil, 0, "gen", nil)
		common1 := makeBlock(genesis, 1, "c1", nil)
		dropped2 := makeBlock(common1, 2, "drop2", types.Transactions{valid, malformed, nonMerge, outsider, regular})
		canonical2 := makeBlock(common1, 2, "canon2", nil)
		for _, b := range []*types.Block{genesis, common1, dropped2, canonical2} {
			chain.blocks[b.Hash()] = b
		}

		<-pool.requestReset(dropped2.Header(), canonical2.Header())

		for _, want := range []struct {
			name string
			tx   *types.Transaction
			in   bool
		}{
			{"valid sign tx", valid, true},
			{"malformed sign tx (dropped at fork)", malformed, false},
			{"non-merge sign tx (dropped at fork)", nonMerge, false},
			{"outsider sign tx (dropped)", outsider, false},
			{"regular tx", regular, true},
		} {
			if got := pool.all.Get(want.tx.Hash()) != nil; got != want.in {
				t.Errorf("%s: in pool = %v, want %v", want.name, got, want.in)
			}
		}
	})

	t.Run("reorg backward below TIPSignTxRulesBlock restores pre-fork reinjection", func(t *testing.T) {
		t.Parallel()
		// Fork activates at block 3; reorg unwinds from head=3 back to head=1 -> pending=2 < 3.
		pool, chain, candAKey, candBKey, candCKey, outsiderKey, payerKey := newSetup(t, big.NewInt(3))

		valid := signTxForBlock(t, pool.signer, candAKey, 0, 0, 0x01)
		malformed := types.MustSignNewTx(candBKey, pool.signer, &types.LegacyTx{
			Nonce: 0, To: &common.BlockSignersBinary, Gas: 200000, GasPrice: big.NewInt(0), Value: big.NewInt(0), Data: make([]byte, 100),
		})
		lagging := signTxForBlock(t, pool.signer, candCKey, 0, 45, 0x02)
		outsider := signTxForBlock(t, pool.signer, outsiderKey, 0, 0, 0x03)
		regular := pricedTransaction(0, 100000, big.NewInt(common.DefaultMinGasPrice), payerKey)

		genesis := makeBlock(nil, 0, "gen", nil)
		common1 := makeBlock(genesis, 1, "c1", nil)
		dropped2 := makeBlock(common1, 2, "drop2", types.Transactions{malformed, lagging, outsider})
		dropped3 := makeBlock(dropped2, 3, "drop3", types.Transactions{valid, regular})
		for _, b := range []*types.Block{genesis, common1, dropped2, dropped3} {
			chain.blocks[b.Hash()] = b
		}

		<-pool.requestReset(dropped3.Header(), common1.Header())

		for _, want := range []struct {
			name string
			tx   *types.Transaction
			in   bool
		}{
			{"valid sign tx", valid, true},
			{"malformed sign tx (reinjected pre-fork)", malformed, true},
			{"lagging sign tx (reinjected pre-fork)", lagging, true},
			{"outsider sign tx (always dropped)", outsider, false},
			{"regular tx", regular, true},
		} {
			if got := pool.all.Get(want.tx.Hash()) != nil; got != want.in {
				t.Errorf("%s: in pool = %v, want %v", want.name, got, want.in)
			}
		}
	})

	t.Run("post-fork reorg drops expired out-of-window sign tx", func(t *testing.T) {
		t.Parallel()
		candAKey, _ := crypto.GenerateKey()
		candBKey, _ := crypto.GenerateKey()
		candA := crypto.PubkeyToAddress(candAKey.PublicKey)
		candB := crypto.PubkeyToAddress(candBKey.PublicKey)

		cfg := signTxRulesTestConfig()
		cfg.XDPoS = &params.XDPoSConfig{Epoch: 10, Gap: 5} // 2-epoch window = 20 blocks

		diskdb := rawdb.NewMemoryDatabase()
		statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(diskdb))
		chain := &reorgTestChain{
			testBlockChain: newTestBlockChain(cfg, 10_000_000, statedb, new(event.Feed)),
			blocks:         make(map[common.Hash]*types.Block),
		}
		pool, _ := setupPoolWithChain(chain)
		defer pool.Close()
		pool.SetSigner(func(addr common.Address) bool { return addr == candA || addr == candB })

		// Reorg at height 30 -> pending = 31: signed=0 is 31 > 20 blocks old (expired),
		// while signed=15 is 16 <= 20 blocks old (still valid).
		expired := signTxForBlock(t, pool.signer, candAKey, 0, 0, 0x11)
		fresh := signTxForBlock(t, pool.signer, candBKey, 0, 15, 0x12)

		common29 := makeBlock(nil, 29, "c29", nil)
		dropped30 := makeBlock(common29, 30, "drop30", types.Transactions{expired, fresh})
		canonical30 := makeBlock(common29, 30, "canon30", nil)
		for _, b := range []*types.Block{common29, dropped30, canonical30} {
			chain.blocks[b.Hash()] = b
		}

		<-pool.requestReset(dropped30.Header(), canonical30.Header())

		if pool.all.Get(expired.Hash()) != nil {
			t.Errorf("expired sign tx was reinjected after post-fork reorg")
		}
		if pool.all.Get(fresh.Hash()) == nil {
			t.Errorf("fresh sign tx was not reinjected after post-fork reorg")
		}
	})
}
