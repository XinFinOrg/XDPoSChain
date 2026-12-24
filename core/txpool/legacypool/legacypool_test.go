// Copyright 2015 The go-ethereum Authors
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
	crand "crypto/rand"
	"errors"
	"fmt"
	"math"
	"math/big"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/misc/eip1559"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/txpool"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/internal/testshort"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/trie"
	"github.com/holiman/uint256"
)

var (
	// testTxPoolConfig is a transaction pool configuration without stateful disk
	// sideeffects used during testing.
	testTxPoolConfig Config

	// eip1559Config is a chain config with EIP-1559 enabled at block 0.
	eip1559Config *params.ChainConfig
)

const testLegacyPoolFutureGas50xBlock = 1_000_000_000

func init() {
	testTxPoolConfig = DefaultConfig
	testTxPoolConfig.Journal = ""

	cpy := *params.TestChainConfig
	if cpy.Gas50xBlock != nil && cpy.Gas50xBlock.Sign() == 0 {
		cpy.Gas50xBlock = big.NewInt(testLegacyPoolFutureGas50xBlock)
	}
	eip1559Config = &cpy
	eip1559Config.BerlinBlock = common.Big0
	eip1559Config.EIP1559Block = common.Big0
}

func cloneLegacyPoolTestChainConfig(config *params.ChainConfig) *params.ChainConfig {
	if config == nil {
		return nil
	}
	clone := config.Clone()
	if clone.Gas50xBlock != nil && clone.Gas50xBlock.Sign() == 0 {
		clone.Gas50xBlock = big.NewInt(testLegacyPoolFutureGas50xBlock)
	}
	return clone
}

type testBlockChain struct {
	config        *params.ChainConfig
	gasLimit      atomic.Uint64
	statedb       *state.StateDB
	chainHeadFeed *event.Feed
}

func newTestBlockChain(config *params.ChainConfig, gasLimit uint64, statedb *state.StateDB, chainHeadFeed *event.Feed) *testBlockChain {
	cloned := cloneLegacyPoolTestChainConfig(config)
	if statedb != nil && cloned != nil && statedb.ChainConfig() == nil {
		statedb.SetChainConfig(cloned)
	}
	bc := testBlockChain{config: cloned, statedb: statedb, chainHeadFeed: new(event.Feed)}
	bc.gasLimit.Store(gasLimit)
	return &bc
}

func (bc *testBlockChain) Engine() consensus.Engine {
	return nil
}

func (bc *testBlockChain) GetHeader(common.Hash, uint64) *types.Header {
	return nil
}

func (bc *testBlockChain) CurrentHeader() *types.Header {
	return nil
}

func (bc *testBlockChain) Config() *params.ChainConfig {
	return bc.config
}

func (bc *testBlockChain) CurrentBlock() *types.Header {
	return &types.Header{
		Root:       types.EmptyRootHash,
		Number:     new(big.Int),
		Difficulty: common.Big0,
		GasLimit:   bc.gasLimit.Load(),
	}
}

func (bc *testBlockChain) GetBlock(hash common.Hash, number uint64) *types.Block {
	return types.NewBlock(bc.CurrentBlock(), nil, nil, trie.NewStackTrie(nil))
}

func (bc *testBlockChain) StateAt(common.Hash) (*state.StateDB, error) {
	return bc.statedb, nil
}

// TestNewTestBlockChainAttachesChainConfig tests test block chain construction attaches chain config.
func TestNewTestBlockChainAttachesChainConfig(t *testing.T) {
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	issuer := common.HexToAddress("0x00000000000000000000000000000000000000a1")
	config := &params.ChainConfig{TRC21IssuerSMC: issuer}
	blockchain := newTestBlockChain(config, 1000000, statedb, new(event.Feed))

	if statedb.ChainConfig() == nil {
		t.Fatal("expected chain config to be attached during test block chain construction")
	}

	reader, err := blockchain.StateAt(types.EmptyRootHash)
	if err != nil {
		t.Fatalf("failed to get state: %v", err)
	}

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("expected chain config to be propagated to statedb, got panic %v", r)
		}
	}()

	reader.GetTRC21FeeCapacityFromStateWithCache(types.EmptyRootHash)
}

func TestSetupPoolUsesPreGas50xTestConfig(t *testing.T) {
	t.Parallel()

	pool, _ := setupPool()
	defer pool.Close()

	want := big.NewInt(common.DefaultMinGasPrice)
	if got := params.GetMinGasPrice(pool.currentHead.Load().Number, pool.chainconfig); got.Cmp(want) != 0 {
		t.Fatalf("unexpected min gas price for legacypool tests: have %v want %v", got, want)
	}
}

// TestDemoteUnexecutablesUsesNextBlockGasSchedule verifies that pending TRC21
// transactions are priced against the block they can first be included in.
func TestDemoteUnexecutablesUsesNextBlockGasSchedule(t *testing.T) {
	t.Parallel()

	token := common.HexToAddress("0x00000000000000000000000000000000000000cc")
	gas50xCapacity := new(big.Int).Mul(new(big.Int).Mul(common.TRC21GasPrice, big.NewInt(50)), new(big.Int).SetUint64(params.TxGas))

	tests := []struct {
		name    string
		head    int64
		dropped bool
	}{
		{name: "gas50x capacity kept before gas2500x boundary", head: 198, dropped: false},
		{name: "gas50x capacity dropped when next block reaches gas2500x", head: 199, dropped: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			pool, key := setupPoolWithConfig(gasTierTestConfig())
			defer pool.Close()

			pool.mu.Lock()
			defer pool.mu.Unlock()

			head := *pool.currentHead.Load()
			head.Number = big.NewInt(tt.head)
			pool.currentHead.Store(&head)
			pool.trc21FeeCapacity = map[common.Address]*big.Int{token: gas50xCapacity}

			tx, err := types.SignTx(types.NewTransaction(0, token, big.NewInt(0), params.TxGas, big.NewInt(1), nil), types.HomesteadSigner{}, key)
			if err != nil {
				t.Fatalf("failed to sign transaction: %v", err)
			}
			from, _ := types.Sender(pool.signer, tx)

			list := newList(true)
			list.Add(tx, pool.config.PriceBump, preForkSpecial)
			pool.pending[from] = list
			pool.all.Add(tx)

			pool.demoteUnexecutables()

			if dropped := pool.all.Get(tx.Hash()) == nil; dropped != tt.dropped {
				t.Fatalf("unexpected drop decision at head %d: have %v want %v", tt.head, dropped, tt.dropped)
			}
		})
	}
}

// TestAddTRC21TxValueAboveBalance checks that the TRC21 fee capacity pays for
// gas only: execution takes the value from the sender's own balance, so the
// pool does not admit a sponsored transaction whose value the sender cannot
// hold.
func TestAddTRC21TxValueAboveBalance(t *testing.T) {
	t.Parallel()

	token := common.HexToAddress("0x00000000000000000000000000000000000000cc")
	// Far more fee capacity than the transaction cost, value included.
	capacity := new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(1000))

	for _, tc := range []struct {
		name    string
		balance int64
		value   int64
		wantErr error
	}{
		{name: "no value, no balance", balance: 0, value: 0},
		{name: "value held by sender", balance: 5, value: 5},
		{name: "value above sender balance", balance: 4, value: 5, wantErr: core.ErrInsufficientFundsForTransfer},
		{name: "value with empty sender", balance: 0, value: 1, wantErr: core.ErrInsufficientFundsForTransfer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, key := setupPool()
			defer pool.Close()

			pool.mu.Lock()
			pool.trc21FeeCapacity = map[common.Address]*big.Int{token: capacity}
			pool.mu.Unlock()
			testAddBalance(pool, crypto.PubkeyToAddress(key.PublicKey), big.NewInt(tc.balance))

			tx, err := types.SignTx(types.NewTransaction(0, token, big.NewInt(tc.value), 50000, big.NewInt(common.DefaultMinGasPrice), []byte{0x01, 0x02, 0x03, 0x04}), types.HomesteadSigner{}, key)
			if err != nil {
				t.Fatalf("failed to sign transaction: %v", err)
			}
			err = pool.addRemotesSync([]*types.Transaction{tx})[0]
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("unexpected error: have %v want %v", err, tc.wantErr)
			}
		})
	}
}

// TestDemoteUnexecutablesDropsTRC21TxValueAboveBalance checks that a TRC21
// transaction admitted while its sender held the value is evicted once the
// sender's own balance drops below the value, although the issuer's fee
// capacity still covers fee and value together. A sender who still holds the
// value keeps its transaction.
func TestDemoteUnexecutablesDropsTRC21TxValueAboveBalance(t *testing.T) {
	t.Parallel()

	pool, key := setupPool()
	defer pool.Close()
	honestKey, _ := crypto.GenerateKey()

	var (
		token    = common.HexToAddress("0x00000000000000000000000000000000000000cc")
		capacity = new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(1000))
		value    = big.NewInt(1000)
		from     = crypto.PubkeyToAddress(key.PublicKey)
		honest   = crypto.PubkeyToAddress(honestKey.PublicKey)
	)
	pool.mu.Lock()
	pool.trc21FeeCapacity = map[common.Address]*big.Int{token: capacity}
	pool.mu.Unlock()
	testAddBalance(pool, from, value)
	testAddBalance(pool, honest, value)

	sign := func(key *ecdsa.PrivateKey) *types.Transaction {
		tx, err := types.SignTx(types.NewTransaction(0, token, value, 50000, big.NewInt(common.DefaultMinGasPrice), []byte{0x01, 0x02, 0x03, 0x04}), types.HomesteadSigner{}, key)
		if err != nil {
			t.Fatalf("failed to sign transaction: %v", err)
		}
		return tx
	}
	tx, honestTx := sign(key), sign(honestKey)
	for i, err := range pool.addRemotesSync([]*types.Transaction{tx, honestTx}) {
		if err != nil {
			t.Fatalf("failed to add transaction %d: %v", i, err)
		}
	}
	if pending, _ := pool.Stats(); pending != 2 {
		t.Fatalf("pending transactions mismatched: have %d want 2", pending)
	}

	// The sender spends part of its own XDC: the fee capacity still covers
	// fee and value together, but execution takes the value from the sender.
	pool.mu.Lock()
	pool.currentState.SubBalance(from, big.NewInt(1), tracing.BalanceChangeUnspecified)
	pool.demoteUnexecutables()
	pool.mu.Unlock()

	if pool.all.Get(tx.Hash()) != nil {
		t.Fatal("transaction with value above the sender's balance still pooled")
	}
	if pool.all.Get(honestTx.Hash()) == nil {
		t.Fatal("transaction with value held by the sender evicted")
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// gasTierTestConfig is the chain config the gas schedule tests run on. With
// gas2500x at block 200, head 198 makes 199 the last pending block still on
// the gas50x tier, so moving the head to 199 crosses the fork.
func gasTierTestConfig() *params.ChainConfig {
	return &params.ChainConfig{
		ChainID:       big.NewInt(1339),
		Ethash:        new(params.EthashConfig),
		Gas50xBlock:   big.NewInt(100),
		Gas2500xBlock: big.NewInt(200),
	}
}

// scaledGasPrice returns the gas tier price for the given multiplier.
func scaledGasPrice(multiplier int64) *big.Int {
	return new(big.Int).Mul(big.NewInt(common.DefaultMinGasPrice), big.NewInt(multiplier))
}

// newTestHeader builds a head header the test blockchain can resolve a state for.
func newTestHeader(number int64) *types.Header {
	return &types.Header{
		Root:       types.EmptyRootHash,
		Number:     big.NewInt(number),
		Difficulty: common.Big0,
		GasLimit:   10000000,
	}
}

// TestRaisedGasPriceFloor verifies that the sweep is armed only when moving the
// head raises the floor of the block pending on top of it, however many gas
// schedule forks the move crosses at once.
func TestRaisedGasPriceFloor(t *testing.T) {
	t.Parallel()

	pool, _ := setupPoolWithConfig(gasTierTestConfig())
	defer pool.Close()

	tests := []struct {
		name     string
		from, to int64
		raised   *big.Int
		previous *big.Int
	}{
		{name: "within a tier", from: 200, to: 201},
		{name: "onto the fork block itself", from: 197, to: 198},
		{name: "reorg lowering the floor", from: 199, to: 198},
		{name: "reorg back across the fork", from: 205, to: 150},
		{name: "crossing gas2500x", from: 198, to: 199, raised: scaledGasPrice(2500), previous: scaledGasPrice(50)},
		{name: "crossing both tiers at once", from: 98, to: 199, raised: scaledGasPrice(2500), previous: scaledGasPrice(1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			raised, previous := pool.raisedGasPriceFloor(
				&types.Header{Number: big.NewInt(tt.from)},
				&types.Header{Number: big.NewInt(tt.to)},
			)
			if tt.raised == nil {
				if raised != nil || previous != nil {
					t.Fatalf("floor reported as raised from %d to %d: have %v previous %v", tt.from, tt.to, raised, previous)
				}
				return
			}
			if raised == nil || raised.Cmp(tt.raised) != 0 {
				t.Fatalf("raised floor from %d to %d: have %v want %v", tt.from, tt.to, raised, tt.raised)
			}
			if previous == nil || previous.Cmp(tt.previous) != 0 {
				t.Fatalf("previous floor from %d to %d: have %v want %v", tt.from, tt.to, previous, tt.previous)
			}
		})
	}
}

// TestRaisedGasPriceFloorNilNumber verifies that the floor lookup bails out
// defensively when a head carries no number, which a hand-built header can.
func TestRaisedGasPriceFloorNilNumber(t *testing.T) {
	t.Parallel()

	pool, _ := setupPoolWithConfig(gasTierTestConfig())
	defer pool.Close()

	for _, tt := range []struct {
		name    string
		oldHead *types.Header
		newHead *types.Header
	}{
		{name: "old head without number", oldHead: &types.Header{}, newHead: &types.Header{Number: big.NewInt(199)}},
		{name: "new head without number", oldHead: &types.Header{Number: big.NewInt(198)}, newHead: &types.Header{}},
		{name: "both heads without number", oldHead: &types.Header{}, newHead: &types.Header{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if raised, previous := pool.raisedGasPriceFloor(tt.oldHead, tt.newHead); raised != nil || previous != nil {
				t.Fatalf("floor reported for nil head number: have %v previous %v", raised, previous)
			}
		})
	}
}

// TestSweepUnderpricedOnGasScheduleFork verifies that transactions admitted under
// a cheaper gas tier are evicted once a fork raises the pool's minimum gas price,
// so the pending nonce no longer points past an unmineable transaction.
func TestSweepUnderpricedOnGasScheduleFork(t *testing.T) {
	t.Parallel()

	pool, key := setupPoolWithConfig(gasTierTestConfig())
	defer pool.Close()

	addr := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, addr, big.NewInt(1000000000000000000))

	// Head 198 makes 199 the pending block, the last one still on the gas50x tier.
	<-pool.requestReset(nil, newTestHeader(198))

	cheap := pricedTransaction(0, 100000, scaledGasPrice(50), key)
	costly := pricedTransaction(1, 100000, scaledGasPrice(2500), key)
	for i, err := range pool.addRemotesSync([]*types.Transaction{cheap, costly}) {
		if err != nil {
			t.Fatalf("failed to add transaction %d: %v", i, err)
		}
	}
	if nonce := pool.Nonce(addr); nonce != 2 {
		t.Fatalf("pending nonce before fork: have %d want 2", nonce)
	}

	// Head 199 makes 200 the pending block, activating the gas2500x tier.
	<-pool.requestReset(newTestHeader(198), newTestHeader(199))

	if pool.all.Get(cheap.Hash()) != nil {
		t.Fatal("underpriced transaction survived the gas schedule fork")
	}
	if pool.all.Get(costly.Hash()) == nil {
		t.Fatal("transaction meeting the raised floor was dropped")
	}
	if _, ok := pool.pending[addr]; ok {
		t.Fatal("expected the pending list to be emptied by the sweep")
	}
	if list, ok := pool.queue.get(addr); !ok || list.txs.Get(costly.Nonce()) == nil {
		t.Fatal("expected the still-valid transaction to be demoted to the queue")
	}
	if nonce := pool.Nonce(addr); nonce != 0 {
		t.Fatalf("pending nonce after fork: have %d want 0", nonce)
	}

	// A later reset within the same tier must not evict anything else.
	<-pool.requestReset(newTestHeader(199), newTestHeader(200))

	if pool.all.Get(costly.Hash()) == nil {
		t.Fatal("valid transaction dropped by a reset that did not raise the floor")
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// TestSweepUnderpricedDropsQueued verifies that transactions parked in the queue
// behind a nonce gap are swept as well, since promoteExecutables does not check
// price and would otherwise promote them straight back into pending.
func TestSweepUnderpricedDropsQueued(t *testing.T) {
	t.Parallel()

	pool, key := setupPoolWithConfig(gasTierTestConfig())
	defer pool.Close()

	addr := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, addr, big.NewInt(1000000000000000000))

	// Head 198 makes 199 the pending block, the last one still on the gas50x tier.
	<-pool.requestReset(nil, newTestHeader(198))

	// Both transactions sit behind a nonce gap, so they never reach the pending
	// list and can only be reached by the queue half of the sweep.
	cheap := pricedTransaction(1, 100000, scaledGasPrice(50), key)
	costly := pricedTransaction(2, 100000, scaledGasPrice(2500), key)
	for i, err := range pool.addRemotesSync([]*types.Transaction{cheap, costly}) {
		if err != nil {
			t.Fatalf("failed to add transaction %d: %v", i, err)
		}
	}
	if pending, queued := pool.Stats(); pending != 0 || queued != 2 {
		t.Fatalf("pool status before fork: have %d pending %d queued, want 0 and 2", pending, queued)
	}

	// Head 199 makes 200 the pending block, activating the gas2500x tier.
	<-pool.requestReset(newTestHeader(198), newTestHeader(199))

	if pool.all.Get(cheap.Hash()) != nil {
		t.Fatal("underpriced queued transaction survived the gas schedule fork")
	}
	if pool.all.Get(costly.Hash()) == nil {
		t.Fatal("queued transaction meeting the raised floor was dropped")
	}
	if pending, queued := pool.Stats(); pending != 0 || queued != 1 {
		t.Fatalf("pool status after fork: have %d pending %d queued, want 0 and 1", pending, queued)
	}
	if list, ok := pool.queue.get(addr); !ok || list.txs.Get(costly.Nonce()) == nil {
		t.Fatal("expected the still-valid transaction to stay in the queue")
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// TestSweepUnderpricedMiddleNonce verifies that sweeping a transaction out of
// the middle of a pending sequence rolls the pending nonce back to it, keeps
// the executable prefix pending and demotes the successors into the queue.
func TestSweepUnderpricedMiddleNonce(t *testing.T) {
	t.Parallel()

	pool, key := setupPoolWithConfig(gasTierTestConfig())
	defer pool.Close()

	addr := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, addr, big.NewInt(1000000000000000000))

	// Head 198 makes 199 the pending block, the last one still on the gas50x tier.
	<-pool.requestReset(nil, newTestHeader(198))

	first := pricedTransaction(0, 100000, scaledGasPrice(2500), key)
	cheap := pricedTransaction(1, 100000, scaledGasPrice(50), key)
	last := pricedTransaction(2, 100000, scaledGasPrice(2500), key)
	for i, err := range pool.addRemotesSync([]*types.Transaction{first, cheap, last}) {
		if err != nil {
			t.Fatalf("failed to add transaction %d: %v", i, err)
		}
	}
	if nonce := pool.Nonce(addr); nonce != 3 {
		t.Fatalf("pending nonce before fork: have %d want 3", nonce)
	}

	// Head 199 makes 200 the pending block, activating the gas2500x tier.
	<-pool.requestReset(newTestHeader(198), newTestHeader(199))

	if pool.all.Get(cheap.Hash()) != nil {
		t.Fatal("underpriced transaction in the middle of the sequence survived the sweep")
	}
	if pool.all.Get(first.Hash()) == nil || pool.all.Get(last.Hash()) == nil {
		t.Fatal("sweep dropped a transaction meeting the raised floor")
	}
	if list, ok := pool.pending[addr]; !ok || list.txs.Get(first.Nonce()) == nil {
		t.Fatal("expected the executable prefix to stay pending")
	}
	if list, ok := pool.queue.get(addr); !ok || list.txs.Get(last.Nonce()) == nil {
		t.Fatal("expected the successor to be demoted to the queue")
	}
	if nonce := pool.Nonce(addr); nonce != 1 {
		t.Fatalf("pending nonce after fork: have %d want 1", nonce)
	}
	if pending, queued := pool.Stats(); pending != 1 || queued != 1 {
		t.Fatalf("pool status after fork: have %d pending %d queued, want 1 and 1", pending, queued)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// statelessBlockChain aborts every reset the way a pruned or missing state does.
type statelessBlockChain struct {
	BlockChain
}

func (statelessBlockChain) StateAt(common.Hash) (*state.StateDB, error) {
	return nil, errors.New("missing state")
}

// missingBlockChain wraps a BlockChain and has no block for one hash, so a reset
// whose new head is that block aborts before opening any state.
type missingBlockChain struct {
	BlockChain
	missing common.Hash
}

func (bc missingBlockChain) GetBlock(hash common.Hash, number uint64) *types.Block {
	if hash == bc.missing {
		return nil
	}
	return bc.BlockChain.GetBlock(hash, number)
}

// TestSweepUnderpricedAfterAbortedReset verifies that the fork is still caught by
// the reset that follows an aborted one, even though the head it is asked to move
// from is already past the fork: the pool never got there, so its transactions
// were admitted under the old tier.
func TestSweepUnderpricedAfterAbortedReset(t *testing.T) {
	t.Parallel()

	pool, key := setupPoolWithConfig(gasTierTestConfig())
	defer pool.Close()

	addr := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, addr, big.NewInt(1000000000000000000))

	// Head 198 makes 199 the pending block, the last one still on the gas50x tier.
	<-pool.requestReset(nil, newTestHeader(198))

	cheap := pricedTransaction(0, 100000, scaledGasPrice(50), key)
	if err := pool.addRemotesSync([]*types.Transaction{cheap})[0]; err != nil {
		t.Fatalf("failed to add transaction: %v", err)
	}
	// Abort the reset that crosses the fork, leaving the pool on head 198 while the
	// pool driver already considers 199 the head to move on from.
	pool.mu.Lock()
	chain := pool.chain
	pool.chain = statelessBlockChain{chain}
	pool.mu.Unlock()

	<-pool.requestReset(newTestHeader(198), newTestHeader(199))

	if head := pool.currentHead.Load(); head.Number.Uint64() != 198 {
		t.Fatalf("head advanced past an aborted reset: have %d want 198", head.Number)
	}
	if pool.all.Get(cheap.Hash()) == nil {
		t.Fatal("transaction swept by a reset that never advanced the head")
	}
	pool.mu.Lock()
	pool.chain = chain
	pool.mu.Unlock()

	<-pool.requestReset(newTestHeader(199), newTestHeader(200))

	if head := pool.currentHead.Load(); head.Number.Uint64() != 200 {
		t.Fatalf("head after the recovered reset: have %d want 200", head.Number)
	}
	if pool.all.Get(cheap.Hash()) != nil {
		t.Fatal("underpriced transaction survived the reset that recovered from an abort")
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// TestAbortedResetKeepsPoolOnPreviousHead verifies that a reset aborted because
// the requested head's state cannot be opened, or because the new head block is
// missing, leaves the pool exactly on its previous head: no repricing for the
// requested head and no pending set changes.
func TestAbortedResetKeepsPoolOnPreviousHead(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		abort func(BlockChain) BlockChain
	}{
		{"state unavailable", func(bc BlockChain) BlockChain { return statelessBlockChain{bc} }},
		{"new head missing", func(bc BlockChain) BlockChain {
			return missingBlockChain{bc, newTestHeader(199).Hash()}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			testAbortedResetKeepsPoolOnPreviousHead(t, tt.abort)
		})
	}
}

func testAbortedResetKeepsPoolOnPreviousHead(t *testing.T, abort func(BlockChain) BlockChain) {
	config := gasTierTestConfig()
	config.EIP1559Block = common.Big0
	pool, key := setupPoolWithConfig(config)
	defer pool.Close()

	addr := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, addr, big.NewInt(1000000000000000000))

	// Head 198 makes 199 the pending block, the last one on the gas50x tier;
	// head 199 would make 200, on the gas2500x tier, the pending block.
	<-pool.requestReset(nil, newTestHeader(198))
	keptFee := eip1559.CalcBaseFeeForBlockNumber(pool.chainconfig, big.NewInt(199))
	requestedFee := eip1559.CalcBaseFeeForBlockNumber(pool.chainconfig, big.NewInt(200))
	if keptFee.Cmp(requestedFee) == 0 {
		t.Fatalf("test needs distinct base fees around the fork, both are %v", keptFee)
	}
	tx := pricedTransaction(0, 100000, scaledGasPrice(2500), key)
	if err := pool.addRemotesSync([]*types.Transaction{tx})[0]; err != nil {
		t.Fatalf("failed to add transaction: %v", err)
	}
	baseFee := func() *big.Int {
		pool.mu.RLock()
		defer pool.mu.RUnlock()
		return pool.priced.urgent.baseFee.ToBig()
	}
	if have := baseFee(); have.Cmp(keptFee) != 0 {
		t.Fatalf("base fee before the aborted reset: have %v want %v", have, keptFee)
	}

	pool.mu.Lock()
	chain := pool.chain
	pool.chain = abort(chain)
	pool.mu.Unlock()

	<-pool.requestReset(newTestHeader(198), newTestHeader(199))

	if head := pool.currentHead.Load(); head.Number.Uint64() != 198 {
		t.Fatalf("head advanced past an aborted reset: have %d want 198", head.Number)
	}
	if have := baseFee(); have.Cmp(keptFee) != 0 {
		t.Fatalf("aborted reset repriced the pool for the requested head: have %v want %v", have, keptFee)
	}
	if pending, queued := pool.Stats(); pending != 1 || queued != 0 {
		t.Fatalf("pool status after the aborted reset: have %d pending %d queued, want 1 and 0", pending, queued)
	}
	pool.mu.Lock()
	pool.chain = chain
	pool.mu.Unlock()

	// The next reset that can open its state moves the pool and reprices it.
	<-pool.requestReset(newTestHeader(198), newTestHeader(199))
	if head := pool.currentHead.Load(); head.Number.Uint64() != 199 {
		t.Fatalf("head after the recovered reset: have %d want 199", head.Number)
	}
	if have := baseFee(); have.Cmp(requestedFee) != 0 {
		t.Fatalf("base fee after the recovered reset: have %v want %v", have, requestedFee)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// TestResetAnnouncesQueuedReplacement verifies that a pending transaction
// replacement queued for the same reorg run as a reset is announced whether the
// reset moves the pool or aborts: an aborted reset leaves the pool's nonces as
// they were, so they must not be used to discard the queued announcements.
func TestResetAnnouncesQueuedReplacement(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		abort func(BlockChain) BlockChain // nil keeps the reset successful
	}{
		{"successful reset", nil},
		{"state unavailable", func(bc BlockChain) BlockChain { return statelessBlockChain{bc} }},
		{"new head missing", func(bc BlockChain) BlockChain {
			return missingBlockChain{bc, newTestHeader(2).Hash()}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			testResetAnnouncesQueuedReplacement(t, tt.abort)
		})
	}
}

func testResetAnnouncesQueuedReplacement(t *testing.T, abort func(BlockChain) BlockChain) {
	pool, key := setupPool()
	defer pool.Close()

	addr := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, addr, big.NewInt(1000000000000000000))
	<-pool.requestReset(nil, newTestHeader(1))

	events := make(chan core.NewTxsEvent, 32)
	sub := pool.txFeed.Subscribe(events)
	defer sub.Unsubscribe()

	original := pricedTransaction(0, 100000, big.NewInt(250000000), key)
	if err := pool.addRemoteSync(original); err != nil {
		t.Fatalf("failed to add transaction: %v", err)
	}
	if err := validateEvents(events, 1); err != nil {
		t.Fatalf("original announcement: %v", err)
	}
	// Replace the pending transaction without requesting a reorg of its own, so
	// its announcement waits for the reset below, as when a new head arrives
	// together with the replacement.
	replacement := pricedTransaction(0, 100000, big.NewInt(300000000), key)
	pool.mu.Lock()
	if _, _, err := pool.add(replacement); err != nil {
		pool.mu.Unlock()
		t.Fatalf("failed to replace transaction: %v", err)
	}
	chain := pool.chain
	if abort != nil {
		pool.chain = abort(chain)
	}
	pool.mu.Unlock()

	<-pool.requestReset(newTestHeader(1), newTestHeader(2))

	wantHead := uint64(2)
	if abort != nil {
		wantHead = 1
	}
	if head := pool.currentHead.Load(); head.Number.Uint64() != wantHead {
		t.Fatalf("head after the reset: have %d want %d", head.Number, wantHead)
	}
	select {
	case ev := <-events:
		if len(ev.Txs) != 1 || ev.Txs[0].Hash() != replacement.Hash() {
			t.Fatalf("announced %d transactions, want only the replacement %x", len(ev.Txs), replacement.Hash())
		}
	case <-time.After(time.Second):
		t.Fatal("replacement was not announced")
	}
	if err := validateEvents(events, 0); err != nil {
		t.Fatalf("extra announcements: %v", err)
	}
	if pool.all.Get(replacement.Hash()) == nil || pool.all.Get(original.Hash()) != nil {
		t.Fatal("pool does not hold the replacement in place of the original")
	}
	if pending, queued := pool.Stats(); pending != 1 || queued != 0 {
		t.Fatalf("pool status after the reset: have %d pending %d queued, want 1 and 0", pending, queued)
	}
	pool.mu.Lock()
	pool.chain = chain
	pool.mu.Unlock()
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// TestSweepUnderpricedSuppressesStaleAnnouncements verifies that a queued
// transaction the sweep removes before promotion never makes it into the
// announcements of the reorg that crosses the gas schedule fork.
func TestSweepUnderpricedSuppressesStaleAnnouncements(t *testing.T) {
	t.Parallel()

	pool, cheapKey := setupPoolWithConfig(gasTierTestConfig())
	defer pool.Close()

	costlyKey, _ := crypto.GenerateKey()
	cheapAddr := crypto.PubkeyToAddress(cheapKey.PublicKey)
	costlyAddr := crypto.PubkeyToAddress(costlyKey.PublicKey)
	testAddBalance(pool, cheapAddr, big.NewInt(1000000000000000000))
	testAddBalance(pool, costlyAddr, big.NewInt(1000000000000000000))

	// Head 198 makes 199 the pending block, the last one still on the gas50x tier.
	<-pool.requestReset(nil, newTestHeader(198))

	events := make(chan core.NewTxsEvent, 32)
	sub := pool.txFeed.Subscribe(events)
	defer sub.Unsubscribe()

	// Both transactions sit in the queue behind a nonce gap, so neither is
	// announced until the reorg below promotes them.
	cheap := pricedTransaction(1, 100000, scaledGasPrice(50), cheapKey)
	costly := pricedTransaction(1, 100000, scaledGasPrice(2500), costlyKey)
	for i, err := range pool.addRemotesSync([]*types.Transaction{cheap, costly}) {
		if err != nil {
			t.Fatalf("failed to add transaction %d: %v", i, err)
		}
	}
	if _, queued := pool.Stats(); queued != 2 {
		t.Fatalf("queued transactions mismatched: have %d, want 2", queued)
	}
	// Close the nonce gap and move the head past the gas2500x fork. The sweep runs
	// before promoteExecutables, so the cheap transaction is dropped while still
	// queued and never enters the announcement batch of this run.
	testSetNonce(pool, cheapAddr, 1)
	testSetNonce(pool, costlyAddr, 1)
	<-pool.requestReset(newTestHeader(198), newTestHeader(199))

	if pool.all.Get(cheap.Hash()) != nil {
		t.Fatal("underpriced transaction survived the gas schedule fork")
	}
	if err := validateEvents(events, 1); err != nil {
		t.Fatalf("promotion event firing failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// TestSweepUnderpricedSuppressesSweptAddEvents verifies that an announcement
// already queued for a transaction the gas schedule fork sweeps away is not
// sent: only transactions still in the pool are announced, since a peer told
// about a dropped hash marks it as known and would not relay an identical
// re-submission later. This deliberately departs from upstream geth.
func TestSweepUnderpricedSuppressesSweptAddEvents(t *testing.T) {
	t.Parallel()

	pool, key := setupPoolWithConfig(gasTierTestConfig())
	defer pool.Close()

	addr := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, addr, big.NewInt(1000000000000000000))

	// Head 198 makes 199 the pending block, the last one still on the gas50x tier.
	<-pool.requestReset(nil, newTestHeader(198))

	cheap := pricedTransaction(0, 100000, scaledGasPrice(50), key)
	if err := pool.addRemotesSync([]*types.Transaction{cheap})[0]; err != nil {
		t.Fatalf("failed to add transaction: %v", err)
	}

	feed := make(chan core.NewTxsEvent, 32)
	sub := pool.txFeed.Subscribe(feed)
	defer sub.Unsubscribe()

	// Replay the addition the way scheduleReorgLoop batches one that arrived since
	// the previous run, then cross the gas2500x fork within that same reorg.
	events := map[common.Address]*SortedMap{addr: NewSortedMap()}
	events[addr].Put(cheap)

	done := make(chan struct{})
	pool.runReorg(done, &txpoolResetRequest{oldHead: newTestHeader(198), newHead: newTestHeader(199)}, nil, events)
	<-done

	if pool.all.Get(cheap.Hash()) != nil {
		t.Fatal("underpriced transaction survived the gas schedule fork")
	}
	if err := validateEvents(feed, 0); err != nil {
		t.Fatalf("swept transaction was announced: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// TestSweepUnderpricedKeepsDemotedAnnouncements verifies that a transaction the
// sweep only demotes into the queue is still announced, since suppressing it
// would deprive a perfectly valid transaction of its propagation.
func TestSweepUnderpricedKeepsDemotedAnnouncements(t *testing.T) {
	t.Parallel()

	pool, key := setupPoolWithConfig(gasTierTestConfig())
	defer pool.Close()

	addr := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, addr, big.NewInt(1000000000000000000))

	// Head 198 makes 199 the pending block, the last one still on the gas50x tier.
	<-pool.requestReset(nil, newTestHeader(198))

	cheap := pricedTransaction(0, 100000, scaledGasPrice(50), key)
	costly := pricedTransaction(1, 100000, scaledGasPrice(2500), key)
	for i, err := range pool.addRemotesSync([]*types.Transaction{cheap, costly}) {
		if err != nil {
			t.Fatalf("failed to add transaction %d: %v", i, err)
		}
	}

	feed := make(chan core.NewTxsEvent, 32)
	sub := pool.txFeed.Subscribe(feed)
	defer sub.Unsubscribe()

	// Announce the costly transaction the way scheduleReorgLoop batches one that
	// arrived since the previous run. Sweeping the cheap transaction in front of it
	// pushes it back into the queue, but it stays pooled and must still be sent.
	events := map[common.Address]*SortedMap{addr: NewSortedMap()}
	events[addr].Put(costly)

	done := make(chan struct{})
	pool.runReorg(done, &txpoolResetRequest{oldHead: newTestHeader(198), newHead: newTestHeader(199)}, nil, events)
	<-done

	if pool.all.Get(cheap.Hash()) != nil {
		t.Fatal("underpriced transaction survived the gas schedule fork")
	}
	if list, ok := pool.queue.get(addr); !ok || list.txs.Get(costly.Nonce()) == nil {
		t.Fatal("expected the still-valid transaction to be demoted to the queue")
	}
	if err := validateEvents(feed, 1); err != nil {
		t.Fatalf("demoted transaction announcement failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// TestSweepUnderpricedKeepsSpecialTransactions verifies that the sweep exempts
// special transactions, which are consensus critical and carry a zero gas price.
func TestSweepUnderpricedKeepsSpecialTransactions(t *testing.T) {
	t.Parallel()

	pool, key := setupPool()
	defer pool.Close()

	regularKey, _ := crypto.GenerateKey()

	special, err := types.SignTx(types.NewTransaction(0, common.BlockSignersBinary, common.Big0, 100000, common.Big0, nil), types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign special transaction: %v", err)
	}
	regular := pricedTransaction(0, 100000, big.NewInt(1), regularKey)

	pool.mu.Lock()
	for _, tx := range []*types.Transaction{special, regular} {
		from, _ := types.Sender(pool.signer, tx)
		list := newList(true)
		list.Add(tx, pool.config.PriceBump, preForkSpecial)
		pool.pending[from] = list
		pool.all.Add(tx)
		pool.priced.Put(tx)
		pool.pendingNonces.set(from, tx.Nonce()+1)
	}

	dropped := pool.sweepUnderpriced(big.NewInt(2))
	pool.mu.Unlock()

	if dropped != 1 {
		t.Fatalf("unexpected number of swept transactions: have %d want 1", dropped)
	}
	if pool.all.Get(special.Hash()) == nil {
		t.Fatal("special transaction was swept despite its zero gas price exemption")
	}
	if pool.all.Get(regular.Hash()) != nil {
		t.Fatal("underpriced regular transaction survived the sweep")
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// TestSweepUnderpricedNilFloor verifies that a nil floor sweeps nothing instead
// of panicking on the price comparison.
func TestSweepUnderpricedNilFloor(t *testing.T) {
	t.Parallel()

	pool, key := setupPool()
	defer pool.Close()

	tx := pricedTransaction(0, 100000, scaledGasPrice(1), key)

	pool.mu.Lock()
	from, _ := types.Sender(pool.signer, tx)
	list := newList(true)
	list.Add(tx, pool.config.PriceBump, preForkSpecial)
	pool.pending[from] = list
	pool.all.Add(tx)
	pool.priced.Put(tx)

	dropped := pool.sweepUnderpriced(nil)
	pool.mu.Unlock()

	if dropped != 0 {
		t.Fatalf("unexpected number of swept transactions: have %d want 0", dropped)
	}
	if pool.all.Get(tx.Hash()) == nil {
		t.Fatal("transaction swept by a nil floor")
	}
}

// TestLegacyPoolResetWithoutTRC21Issuer tests legacy pool reset without trc 21 issuer.
func TestLegacyPoolResetWithoutTRC21Issuer(t *testing.T) {
	t.Parallel()

	pool, _ := setupPoolWithConfig(&params.ChainConfig{
		ChainID: big.NewInt(1338),
		Ethash:  new(params.EthashConfig),
	})
	defer pool.Close()

	<-pool.requestReset(nil, nil)

	pool.mu.RLock()
	defer pool.mu.RUnlock()
	if len(pool.trc21FeeCapacity) != 0 {
		t.Fatalf("expected empty TRC21 fee capacity, got %v", pool.trc21FeeCapacity)
	}
}

func (bc *testBlockChain) SubscribeChainHeadEvent(ch chan<- core.ChainHeadEvent) event.Subscription {
	return bc.chainHeadFeed.Subscribe(ch)
}

func transaction(nonce uint64, gaslimit uint64, key *ecdsa.PrivateKey) *types.Transaction {
	return pricedTransaction(nonce, gaslimit, big.NewInt(1), key)
}

func pricedTransaction(nonce uint64, gaslimit uint64, gasprice *big.Int, key *ecdsa.PrivateKey) *types.Transaction {
	tx, _ := types.SignTx(types.NewTransaction(nonce, common.Address{}, big.NewInt(100), gaslimit, gasprice, nil), types.HomesteadSigner{}, key)
	return tx
}

// pricedDataTransaction generates a signed transaction with fixed-size data,
// and ensures that the resulting signature components (r and s) are exactly 32 bytes each,
// producing transactions with deterministic size.
//
// This avoids variability in transaction size caused by leading zeros being omitted in
// RLP encoding of r/s. Since r and s are derived from ECDSA, they occasionally have leading
// zeros and thus can be shorter than 32 bytes.
//
// For example:
//
//	r: 0 leading zeros, bytesSize: 32, bytes: [221 ... 101]
//	s: 1 leading zeros, bytesSize: 31, bytes: [0 75 ... 47]
func pricedDataTransaction(nonce uint64, gaslimit uint64, gasprice *big.Int, key *ecdsa.PrivateKey, dataBytes uint64) *types.Transaction {
	var tx *types.Transaction

	// 10 attempts is statistically sufficient since leading zeros in ECDSA signatures are rare and randomly distributed.
	var retryTimes = 10
	for i := 0; i < retryTimes; i++ {
		data := make([]byte, dataBytes)
		crand.Read(data)

		tx, _ = types.SignTx(types.NewTransaction(nonce, common.Address{}, big.NewInt(0), gaslimit, gasprice, data), types.HomesteadSigner{}, key)
		_, r, s := tx.RawSignatureValues()
		if len(r.Bytes()) == 32 && len(s.Bytes()) == 32 {
			break
		}
	}
	return tx
}

func dynamicFeeTx(nonce uint64, gaslimit uint64, gasFee *big.Int, tip *big.Int, key *ecdsa.PrivateKey) *types.Transaction {
	tx, _ := types.SignNewTx(key, types.LatestSignerForChainID(params.TestChainConfig.ChainID), &types.DynamicFeeTx{
		ChainID:    params.TestChainConfig.ChainID,
		Nonce:      nonce,
		GasTipCap:  tip,
		GasFeeCap:  gasFee,
		Gas:        gaslimit,
		To:         &common.Address{},
		Value:      big.NewInt(100),
		Data:       nil,
		AccessList: nil,
	})
	return tx
}

type unsignedAuth struct {
	nonce uint64
	key   *ecdsa.PrivateKey
}

func setCodeTx(nonce uint64, key *ecdsa.PrivateKey, unsigned []unsignedAuth) *types.Transaction {
	return pricedSetCodeTx(nonce, 1_000_000, uint256.NewInt(common.DefaultMinGasPrice), uint256.NewInt(1), key, unsigned)
}

func pricedSetCodeTx(nonce uint64, gaslimit uint64, gasFee, tip *uint256.Int, key *ecdsa.PrivateKey, unsigned []unsignedAuth) *types.Transaction {
	var authList []types.SetCodeAuthorization
	for _, u := range unsigned {
		auth, _ := types.SignSetCode(u.key, types.SetCodeAuthorization{
			ChainID: *uint256.MustFromBig(params.TestChainConfig.ChainID),
			Address: common.Address{0x42},
			Nonce:   u.nonce,
		})
		authList = append(authList, auth)
	}
	return pricedSetCodeTxWithAuth(nonce, gaslimit, gasFee, tip, key, authList)
}

func pricedSetCodeTxWithAuth(nonce uint64, gaslimit uint64, gasFee, tip *uint256.Int, key *ecdsa.PrivateKey, authList []types.SetCodeAuthorization) *types.Transaction {
	return types.MustSignNewTx(key, types.LatestSignerForChainID(params.TestChainConfig.ChainID), &types.SetCodeTx{
		ChainID:    uint256.MustFromBig(params.TestChainConfig.ChainID),
		Nonce:      nonce,
		GasTipCap:  tip,
		GasFeeCap:  gasFee,
		Gas:        gaslimit,
		To:         common.Address{},
		Value:      uint256.NewInt(100),
		Data:       nil,
		AccessList: nil,
		AuthList:   authList,
	})
}

func setupPool() (*LegacyPool, *ecdsa.PrivateKey) {
	return setupPoolWithConfig(params.TestChainConfig)
}

// reserver is a utility struct to sanity check that accounts are
// properly reserved by the blobpool (no duplicate reserves or unreserves).
type reserver struct {
	accounts map[common.Address]struct{}
	lock     sync.RWMutex
}

func newReserver() txpool.Reserver {
	return &reserver{accounts: make(map[common.Address]struct{})}
}

func (r *reserver) Hold(addr common.Address) error {
	r.lock.Lock()
	defer r.lock.Unlock()
	if _, exists := r.accounts[addr]; exists {
		panic("already reserved")
	}
	r.accounts[addr] = struct{}{}
	return nil
}

func (r *reserver) Release(addr common.Address) error {
	r.lock.Lock()
	defer r.lock.Unlock()
	if _, exists := r.accounts[addr]; !exists {
		panic("not reserved")
	}
	delete(r.accounts, addr)
	return nil
}

func (r *reserver) Has(address common.Address) bool {
	return false // reserver only supports a single pool
}

func (r *reserver) Owns(address common.Address) bool {
	r.lock.RLock()
	defer r.lock.RUnlock()
	_, exists := r.accounts[address]
	return exists
}

func setupPoolWithConfig(config *params.ChainConfig) (*LegacyPool, *ecdsa.PrivateKey) {
	diskdb := rawdb.NewMemoryDatabase()
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(diskdb))
	blockchain := newTestBlockChain(config, 10000000, statedb, new(event.Feed))
	return setupPoolWithChain(blockchain)
}

// setupPoolWithChain is setupPoolWithConfig with a caller-supplied chain, for
// tests that wrap the chain to inject failures such as missing state.
func setupPoolWithChain(chain BlockChain) (*LegacyPool, *ecdsa.PrivateKey) {
	key, _ := crypto.GenerateKey()
	pool := New(testTxPoolConfig, chain)
	if err := pool.Init(testTxPoolConfig.PriceLimit, chain.CurrentBlock(), newReserver()); err != nil {
		panic(err)
	}
	// wait for the pool to initialize
	<-pool.initDoneCh
	return pool, key
}

// failingStateChain aborts state access while its gate is set, the way a
// pruned or missing state does. The gate lets tests inject the failure without
// swapping pool.chain, which the pool only reads under its lock. While release
// is set, StateAt waits for it to close before delegating, holding a reorg run
// in flight so later reset requests coalesce in the reorg loop.
type failingStateChain struct {
	BlockChain
	fail    atomic.Bool
	release <-chan struct{}
}

func (c *failingStateChain) StateAt(root common.Hash) (*state.StateDB, error) {
	if c.fail.Load() {
		return nil, errors.New("missing state")
	}
	if c.release != nil {
		<-c.release
	}
	return c.BlockChain.StateAt(root)
}

// osakaTestEnv bundles the chain config, block gas limit, chain, pool and
// oversized sender key the Osaka gas cap tests run with. With the cap active
// at block 300, head 298 makes 299 the last pending block still without the
// cap, so moving the head to 300 crosses the fork.
type osakaTestEnv struct {
	config       *params.ChainConfig
	gasLimit     uint64
	chain        BlockChain
	pool         *LegacyPool
	oversizedKey *ecdsa.PrivateKey
}

// osakaTestForkBlock returns the block at which the test environment activates
// the Osaka fork.
func osakaTestForkBlock() *big.Int { return big.NewInt(300) }

// newOsakaTestEnv creates an Osaka test environment over an in-memory test
// chain, with Amsterdam activating at the given block when amsterdam is
// non-nil. Its GetBlock returns a synthetic block for any hash, so the reorg
// walk in reset short-circuits and the headers built by header move the pool
// head directly instead of bailing out on the missing old head.
func newOsakaTestEnv(amsterdam *big.Int) *osakaTestEnv {
	return newOsakaTestEnvWithGasLimit(amsterdam, params.MaxTxGas+100000)
}

// newOsakaTestEnvWithGasLimit is newOsakaTestEnv with a custom block gas
// limit, for cases that need headroom above the Amsterdam total cap.
func newOsakaTestEnvWithGasLimit(amsterdam *big.Int, gasLimit uint64) *osakaTestEnv {
	env := &osakaTestEnv{
		config: &params.ChainConfig{
			ChainID:        big.NewInt(1339),
			Ethash:         new(params.EthashConfig),
			OsakaBlock:     osakaTestForkBlock(),
			AmsterdamBlock: amsterdam,
		},
		gasLimit: gasLimit,
	}
	diskdb := rawdb.NewMemoryDatabase()
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(diskdb))
	env.chain = newTestBlockChain(env.config, env.gasLimit, statedb, new(event.Feed))
	return env
}

// forkHeight is a block height relative to the Osaka fork block, typing the
// off-by-one relationships between the heads the tests use.
type forkHeight int64

// header builds a head header whose gas limit exceeds the Osaka transaction
// gas cap, so over-cap transactions can be admitted before the fork and only
// be removed by the fork crossing.
func (env *osakaTestEnv) header(number forkHeight) *types.Header {
	return &types.Header{
		Root:       types.EmptyRootHash,
		Number:     big.NewInt(int64(number)),
		Difficulty: common.Big0,
		GasLimit:   env.gasLimit,
	}
}

// forkBlock returns the block at which the Osaka cap activates.
func (env *osakaTestEnv) forkBlock() forkHeight {
	return forkHeight(env.config.OsakaBlock.Int64())
}

// lastPreForkHead returns the last head before the fork: its pending block is
// the first one with the cap active.
func (env *osakaTestEnv) lastPreForkHead() forkHeight {
	return env.forkBlock() - 1
}

// parkedHead returns the head the pool parks on before the fork: its pending
// block is the last one still without the cap.
func (env *osakaTestEnv) parkedHead() forkHeight {
	return env.forkBlock() - 2
}

// resetHead requests a reset from the given head to the target and waits for
// it to run. A nil from starts from the pool's current state.
func (env *osakaTestEnv) resetHead(from *types.Header, to forkHeight) {
	<-env.pool.requestReset(from, env.header(to))
}

// setupPool sets up a legacy pool on the environment, funds the oversized
// sender, parks the pool on the parked head, and registers the pool for
// cleanup.
func (env *osakaTestEnv) setupPool(t *testing.T) {
	t.Helper()

	pool, oversizedKey := setupPoolWithChain(env.chain)
	env.pool = pool
	env.oversizedKey = oversizedKey
	testAddBalance(pool, env.oversizedAddr(), big.NewInt(1000000000000000000))

	env.resetHead(nil, env.parkedHead())
	t.Cleanup(func() { pool.Close() })
}

// newStartedEnv creates the Osaka test environment with the pool set up on
// the parked head.
func newStartedEnv(t *testing.T) *osakaTestEnv {
	t.Helper()

	env := newOsakaTestEnv(nil)
	env.setupPool(t)
	return env
}

// newStartedEnvWithAmsterdamAtOsaka creates the Osaka test environment with
// Amsterdam activating at the same block, a block gas limit above the
// Amsterdam total cap, and the pool set up on the parked head.
func newStartedEnvWithAmsterdamAtOsaka(t *testing.T) *osakaTestEnv {
	t.Helper()

	env := newOsakaTestEnvWithGasLimit(osakaTestForkBlock(), params.MaxTxTotalGas+100000)
	env.setupPool(t)
	return env
}

// newStartedEnvWithFailingState is like newStartedEnv, but with a chain that
// aborts state access while the returned gate is set, for the aborted-reset
// test.
func newStartedEnvWithFailingState(t *testing.T) (*osakaTestEnv, *failingStateChain) {
	t.Helper()

	env := newOsakaTestEnv(nil)
	gate := env.failState()
	env.setupPool(t)
	return env, gate
}

// failState wraps the environment's chain with a failing-state gate and
// returns the gate.
func (env *osakaTestEnv) failState() *failingStateChain {
	gate := &failingStateChain{BlockChain: env.chain}
	env.chain = gate
	return gate
}

// oversizedAddr returns the address of the oversized sender.
func (env *osakaTestEnv) oversizedAddr() common.Address {
	return crypto.PubkeyToAddress(env.oversizedKey.PublicKey)
}

// oversizedTx builds the over-cap transaction the Osaka gas cap tests run
// with, priced above the floor for the balance the pool grants its sender.
func (env *osakaTestEnv) oversizedTx() *types.Transaction {
	return pricedTransaction(0, params.MaxTxGas+1, big.NewInt(300000000), env.oversizedKey)
}

// addTransactions funds a normal sender alongside the oversized one and adds
// one over-cap transaction and one transaction within the cap to the pool,
// returning both.
func (env *osakaTestEnv) addTransactions(t *testing.T) (*types.Transaction, *types.Transaction) {
	t.Helper()

	normalKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate normal sender key: %v", err)
	}
	normalAddr := crypto.PubkeyToAddress(normalKey.PublicKey)
	testAddBalance(env.pool, normalAddr, big.NewInt(1000000000000000000))

	oversized := env.oversizedTx()
	normal := pricedTransaction(0, 21000, big.NewInt(300000000), normalKey)
	for i, err := range env.pool.addRemotesSync([]*types.Transaction{oversized, normal}) {
		if err != nil {
			t.Fatalf("failed to add transaction %d: %v", i, err)
		}
	}
	return oversized, normal
}

// crossForkExpectDrop moves the pool from the given head onto the fork block
// in a single reset, then fails the test if the over-cap transaction
// survived.
func (env *osakaTestEnv) crossForkExpectDrop(t *testing.T, oversized *types.Transaction, from forkHeight, reason string) {
	t.Helper()

	env.resetHead(env.header(from), env.forkBlock())
	if env.pool.Has(oversized.Hash()) {
		t.Fatalf("over-cap transaction survived %s", reason)
	}
}

// assertPresent fails the test if the transaction is no longer in the pool.
func (env *osakaTestEnv) assertPresent(t *testing.T, tx *types.Transaction, msg string) {
	t.Helper()

	if !env.pool.Has(tx.Hash()) {
		t.Fatal(msg)
	}
}

// validateInternals fails the test if the pool's internal invariants are
// broken.
func (env *osakaTestEnv) validateInternals(t *testing.T) {
	t.Helper()

	if err := validatePoolInternals(env.pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// TestOsakaGasCapDropsOversizedTransactions verifies that a reset crossing the
// Osaka fork removes the transactions whose gas limit exceeds the cap without
// touching transactions within the cap, and that the reset onto the last block
// before the fork does not drop anything yet.
func TestOsakaGasCapDropsOversizedTransactions(t *testing.T) {
	t.Parallel()

	env := newStartedEnv(t)

	oversized, normal := env.addTransactions(t)
	oversizedAddr := env.oversizedAddr()

	// A transaction exactly at the cap is the keep boundary of the sweep.
	atCapKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate at-cap sender key: %v", err)
	}
	testAddBalance(env.pool, crypto.PubkeyToAddress(atCapKey.PublicKey), big.NewInt(1000000000000000000))
	atCap := pricedTransaction(0, params.MaxTxGas, big.NewInt(300000000), atCapKey)
	if err := env.pool.addRemotesSync([]*types.Transaction{atCap})[0]; err != nil {
		t.Fatalf("failed to add at-cap transaction: %v", err)
	}
	if pending, _ := env.pool.Stats(); pending != 3 {
		t.Fatalf("pool status before the fork: have %d pending, want 3", pending)
	}

	// Moving to the last pre-fork head makes the fork block pending, the first
	// with the cap active, but the reset leaves the pool before the fork, so
	// nothing may be discarded yet.
	env.resetHead(env.header(env.parkedHead()), env.lastPreForkHead())

	env.assertPresent(t, oversized, "over-cap transaction was dropped by a reset that did not reach Osaka")

	// Crossing the fork must discard the transaction the cap excludes.
	env.crossForkExpectDrop(t, oversized, env.lastPreForkHead(), "the Osaka fork")
	env.assertPresent(t, normal, "transaction within the gas cap was dropped by the Osaka fork crossing")
	env.assertPresent(t, atCap, "transaction at the gas cap was dropped by the Osaka fork crossing")
	if pending, _ := env.pool.Stats(); pending != 2 {
		t.Fatalf("pool status after the fork: have %d pending, want 2", pending)
	}
	if nonce := env.pool.Nonce(oversizedAddr); nonce != 0 {
		t.Fatalf("pending nonce after the fork: have %d, want 0", nonce)
	}
	env.validateInternals(t)
}

// TestOsakaGasCapKeepsOversizedWhenAmsterdamAtFork verifies that the boundary
// discard leaves transactions within the Amsterdam total cap in the pool when
// Amsterdam activates at the same block, while still dropping those above it.
func TestOsakaGasCapKeepsOversizedWhenAmsterdamAtFork(t *testing.T) {
	t.Parallel()

	env := newStartedEnvWithAmsterdamAtOsaka(t)

	oversized := env.oversizedTx()
	aboveTotalKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate above-total sender key: %v", err)
	}
	testAddBalance(env.pool, crypto.PubkeyToAddress(aboveTotalKey.PublicKey), big.NewInt(2000000000000000000))
	aboveTotal := pricedTransaction(0, 1<<32, big.NewInt(300000000), aboveTotalKey)

	// A transaction exactly at the total cap is the keep boundary: it must stay.
	atTotalKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate at-total sender key: %v", err)
	}
	testAddBalance(env.pool, crypto.PubkeyToAddress(atTotalKey.PublicKey), big.NewInt(2000000000000000000))
	atTotal := pricedTransaction(0, 1<<32-1, big.NewInt(300000000), atTotalKey)

	for i, tx := range []*types.Transaction{oversized, aboveTotal, atTotal} {
		if err := env.pool.addRemotesSync([]*types.Transaction{tx})[0]; err != nil {
			t.Fatalf("failed to add transaction %d: %v", i, err)
		}
	}
	env.resetHead(env.header(env.lastPreForkHead()), env.forkBlock())
	env.assertPresent(t, oversized, "over-cap transaction was dropped although Amsterdam activated with Osaka")
	env.assertPresent(t, atTotal, "transaction at the Amsterdam total cap was dropped at the fork")
	if env.pool.Has(aboveTotal.Hash()) {
		t.Fatal("transaction above the Amsterdam total cap was kept at the fork")
	}
	env.validateInternals(t)
}

// TestOsakaGasCapDropsOnOsakaOnlyResetAfterAmsterdam verifies that a reset
// falling back from an Amsterdam head to an Osaka-only head discards the
// transactions admitted under the total cap, while a reset that stays on
// Amsterdam keeps them.
func TestOsakaGasCapDropsOnOsakaOnlyResetAfterAmsterdam(t *testing.T) {
	t.Parallel()

	env := newOsakaTestEnv(big.NewInt(340))
	env.setupPool(t)

	amsterdamHead := forkHeight(350)
	env.resetHead(nil, amsterdamHead)

	oversized, normal := env.addTransactions(t)

	// Staying on Amsterdam keeps the total cap, so nothing is discarded.
	env.resetHead(env.header(amsterdamHead), forkHeight(345))
	env.assertPresent(t, oversized, "over-cap transaction was dropped by a reset that stayed on Amsterdam")
	env.assertPresent(t, normal, "transaction within the gas cap was dropped by a reset that stayed on Amsterdam")

	// Falling back to an Osaka-only head restores the EIP-7825 cap.
	env.resetHead(env.header(345), forkHeight(310))
	if env.pool.Has(oversized.Hash()) {
		t.Fatal("over-cap transaction survived the fallback to an Osaka-only head")
	}
	env.assertPresent(t, normal, "transaction within the Osaka gas cap was dropped by the fallback")
	env.validateInternals(t)
}

// TestOsakaGasCapRejectsAdmissionAfterForkReset verifies that a transaction
// whose basic check ran under the pre-fork head cannot enter the pool through
// the locked admission path once a reset has crossed the Osaka fork: the sweep
// cannot discard a transaction that is not pooled yet.
func TestOsakaGasCapRejectsAdmissionAfterForkReset(t *testing.T) {
	t.Parallel()

	env := newStartedEnv(t)

	atCapKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate at-cap sender key: %v", err)
	}
	testAddBalance(env.pool, crypto.PubkeyToAddress(atCapKey.PublicKey), big.NewInt(1000000000000000000))

	oversized := env.oversizedTx()
	atCap := pricedTransaction(0, params.MaxTxGas, big.NewInt(300000000), atCapKey)

	// Add's first phase runs the basic checks without the pool lock, under the
	// pre-fork head where the cap is not active yet.
	for i, tx := range []*types.Transaction{oversized, atCap} {
		if err := env.pool.ValidateTxBasics(tx); err != nil {
			t.Fatalf("basic check of transaction %d under the pre-fork head: %v", i, err)
		}
	}
	// The reset onto the fork runs before Add takes the pool lock, so its sweep
	// finds an empty pool.
	env.resetHead(nil, env.forkBlock())

	// Add's second phase admits under the pool lock.
	env.pool.mu.Lock()
	_, _, err = env.pool.add(oversized)
	env.pool.mu.Unlock()
	if !errors.Is(err, core.ErrGasLimitTooHigh) {
		t.Fatalf("over-cap admission after the fork reset: have %v, want %v", err, core.ErrGasLimitTooHigh)
	}
	if env.pool.Has(oversized.Hash()) {
		t.Fatal("over-cap transaction entered the pool after the fork reset")
	}

	env.pool.mu.Lock()
	_, _, err = env.pool.add(atCap)
	env.pool.mu.Unlock()
	if err != nil {
		t.Fatalf("at-cap admission after the fork reset: %v", err)
	}
	env.assertPresent(t, atCap, "transaction at the gas cap was rejected by the admission re-check")
	env.validateInternals(t)
}

// TestOsakaGasCapRejectsAdmissionAfterAmsterdamFallback verifies the same for a
// reset that falls back from an Amsterdam head to an Osaka-only one, where the
// basic check ran under the wider Amsterdam total cap.
func TestOsakaGasCapRejectsAdmissionAfterAmsterdamFallback(t *testing.T) {
	t.Parallel()

	env := newOsakaTestEnv(big.NewInt(340))
	env.setupPool(t)

	amsterdamHead := forkHeight(350)
	env.resetHead(nil, amsterdamHead)

	atCapKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate at-cap sender key: %v", err)
	}
	testAddBalance(env.pool, crypto.PubkeyToAddress(atCapKey.PublicKey), big.NewInt(1000000000000000000))

	oversized := env.oversizedTx()
	atCap := pricedTransaction(0, params.MaxTxGas, big.NewInt(300000000), atCapKey)

	// Both pass the basic checks under Amsterdam, whose total cap admits the
	// oversized one.
	for i, tx := range []*types.Transaction{oversized, atCap} {
		if err := env.pool.ValidateTxBasics(tx); err != nil {
			t.Fatalf("basic check of transaction %d under the Amsterdam head: %v", i, err)
		}
	}
	// Falling back to an Osaka-only head restores the EIP-7825 cap before the
	// admission lock is taken.
	env.resetHead(env.header(amsterdamHead), forkHeight(310))

	env.pool.mu.Lock()
	_, _, err = env.pool.add(oversized)
	env.pool.mu.Unlock()
	if !errors.Is(err, core.ErrGasLimitTooHigh) {
		t.Fatalf("over-cap admission after the Amsterdam fallback: have %v, want %v", err, core.ErrGasLimitTooHigh)
	}
	if env.pool.Has(oversized.Hash()) {
		t.Fatal("over-cap transaction entered the pool after the Amsterdam fallback")
	}

	env.pool.mu.Lock()
	_, _, err = env.pool.add(atCap)
	env.pool.mu.Unlock()
	if err != nil {
		t.Fatalf("at-cap admission after the Amsterdam fallback: %v", err)
	}
	env.assertPresent(t, atCap, "transaction at the gas cap was rejected by the admission re-check")
	env.validateInternals(t)
}

// TestOsakaGasCapAbortedResetDoesNotDrop verifies that a reset which is asked
// to cross the Osaka fork but never reaches it does not discard over-cap
// transactions, since the pool remains on a head where they are still valid.
func TestOsakaGasCapAbortedResetDoesNotDrop(t *testing.T) {
	t.Parallel()

	env, chain := newStartedEnvWithFailingState(t)

	oversized := env.oversizedTx()
	if err := env.pool.addRemotesSync([]*types.Transaction{oversized})[0]; err != nil {
		t.Fatalf("failed to add transaction: %v", err)
	}
	// Abort the reset that crosses the fork, leaving the pool on the parked
	// head while the pool driver already considers the fork block the head to
	// move on from.
	chain.fail.Store(true)
	env.resetHead(env.header(env.parkedHead()), env.forkBlock())

	if head := env.pool.currentHead.Load().Number.Uint64(); head != uint64(env.parkedHead()) {
		t.Fatalf("head advanced past an aborted reset: have %d want %d", head, env.parkedHead())
	}
	env.assertPresent(t, oversized, "over-cap transaction was dropped by a reset that never crossed Osaka")
	chain.fail.Store(false)

	// A reset that reaches the fork must still discard the transaction.
	env.crossForkExpectDrop(t, oversized, env.lastPreForkHead(), "the reset that recovered from an abort")
	env.validateInternals(t)
}

// TestOsakaGasCapCoalescedResetUsesActualHead verifies that the Osaka gas-cap
// discard keys off the heads the pool actually lands on, not the heads a reset
// request carries. The reorg loop coalesces pending resets by replacing only
// the new head, so the requested old head goes stale: with a stale old head
// past the fork, the requested-head check skips the discard although the pool
// crossed the fork.
func TestOsakaGasCapCoalescedResetUsesActualHead(t *testing.T) {
	t.Parallel()

	env, chain := newStartedEnvWithFailingState(t)

	oversized := env.oversizedTx()
	if err := env.pool.addRemotesSync([]*types.Transaction{oversized})[0]; err != nil {
		t.Fatalf("failed to add transaction: %v", err)
	}

	// Hold the first run in flight by blocking state access, so the resets
	// queued below stay pending in the reorg loop and coalesce.
	release := make(chan struct{})
	chain.release = release
	first := env.pool.requestReset(nil, env.header(env.lastPreForkHead()))

	// Queue a reset whose old head is already past the fork - a head the pool
	// never reached - and immediately coalesce a second reset into it. The
	// pending request keeps its old head and only replaces the new head, so
	// the pool crosses the fork with a stale old head in the request.
	pending := env.pool.requestReset(env.header(env.forkBlock()), env.header(env.forkBlock()))
	next := env.pool.requestReset(env.header(env.forkBlock()), env.header(env.forkBlock()+1))
	close(release)
	<-first
	<-pending
	<-next

	if env.pool.Has(oversized.Hash()) {
		t.Fatal("over-cap transaction survived a fork crossing with a stale requested old head")
	}
	env.validateInternals(t)
}

// TestOsakaGasCapSuppressesDiscarded verifies that an announcement queued for a
// transaction the Osaka gas cap discards is not sent, while a transaction
// surviving the crossing is still announced. Only transactions still in the
// pool are announced: a peer told about a dropped hash marks it as known and
// would not relay an identical re-submission later. This deliberately departs
// from upstream geth, which announces queued transactions unconditionally.
func TestOsakaGasCapSuppressesDiscarded(t *testing.T) {
	t.Parallel()

	env := newStartedEnv(t)

	oversized, normal := env.addTransactions(t)

	// Subscribe after the additions, so only the announcements from the fork
	// crossing below are observed.
	feed := make(chan core.NewTxsEvent, 32)
	sub := env.pool.txFeed.Subscribe(feed)
	defer sub.Unsubscribe()

	// Queue the announcements the way scheduleReorgLoop batches ones that
	// arrived since the previous run, then cross the fork in the same reorg
	// run. The pool must move from the parked head directly, so the discard
	// and the queued announcements share a single run.
	env.pool.queueTxEvent(oversized)
	env.pool.queueTxEvent(normal)
	env.crossForkExpectDrop(t, oversized, env.parkedHead(), "the Osaka fork")
	// Only the transaction surviving the crossing is announced.
	select {
	case ev := <-feed:
		if len(ev.Txs) != 1 || ev.Txs[0].Hash() != normal.Hash() {
			t.Fatalf("announced %d transactions, want only the surviving one", len(ev.Txs))
		}
	case <-time.After(time.Second):
		t.Fatal("surviving transaction was not announced")
	}
	if err := validateEvents(feed, 0); err != nil {
		t.Fatalf("unexpected extra announcements: %v", err)
	}
	env.validateInternals(t)
}

// validatePoolInternals checks various consistency invariants within the pool.
func validatePoolInternals(pool *LegacyPool) error {
	pool.mu.RLock()
	defer pool.mu.RUnlock()

	// Ensure the total transaction set is consistent with pending + queued
	pending, queued := pool.stats()
	if total := pool.all.Count(); total != pending+queued {
		return fmt.Errorf("total transaction count %d != %d pending + %d queued", total, pending, queued)
	}
	pool.priced.Reheap()
	priced, remote := pool.priced.urgent.Len()+pool.priced.floating.Len(), pool.all.Count()
	if priced != remote {
		return fmt.Errorf("total priced transaction count %d != %d", priced, remote)
	}
	// Ensure the next nonce to assign is the correct one
	for addr, txs := range pool.pending {
		// Find the last transaction
		var last uint64
		for nonce := range txs.txs.items {
			if last < nonce {
				last = nonce
			}
		}
		if nonce := pool.pendingNonces.get(addr); nonce != last+1 {
			return fmt.Errorf("pending nonce mismatch: have %v, want %v", nonce, last+1)
		}
		if txs.totalcost.Sign() < 0 {
			return fmt.Errorf("totalcost went negative: %v", txs.totalcost)
		}
	}
	return nil
}

// validateEvents checks that the correct number of transaction addition events
// were fired on the pool's event feed.
func validateEvents(events chan core.NewTxsEvent, count int) error {
	var received []*types.Transaction

	for len(received) < count {
		select {
		case ev := <-events:
			received = append(received, ev.Txs...)
		case <-time.After(time.Second):
			return fmt.Errorf("event #%d not fired", len(received))
		}
	}
	if len(received) > count {
		return fmt.Errorf("more than %d events fired: %v", count, received[count:])
	}
	select {
	case ev := <-events:
		return fmt.Errorf("more than %d events fired: %v", count, ev.Txs)

	case <-time.After(50 * time.Millisecond):
		// This branch should be "default", but it's a data race between goroutines,
		// reading the event channel and pushing into it, so better wait a bit ensuring
		// really nothing gets injected.
	}
	return nil
}

func deriveSender(tx *types.Transaction) (common.Address, error) {
	return types.Sender(types.HomesteadSigner{}, tx)
}

// TestPromoteSpecialTxUpdatesTotalCost tests promote special tx updates total cost.
func TestPromoteSpecialTxUpdatesTotalCost(t *testing.T) {
	pool, key := setupPool()
	defer pool.Close()

	normal := transaction(0, 21000, key)
	addr, err := deriveSender(normal)
	if err != nil {
		t.Fatalf("failed to derive sender: %v", err)
	}
	special := setCodeTx(0, key, nil)

	pool.mu.Lock()
	defer pool.mu.Unlock()

	pool.pending[addr] = newList(true)
	list := pool.pending[addr]

	inserted, _ := list.Add(normal, pool.config.PriceBump, preForkSpecial)
	if !inserted {
		t.Fatal("failed to insert baseline transaction")
	}
	if _, err := pool.promoteSpecialTx(addr, special); err != nil {
		t.Fatalf("promoteSpecialTx failed: %v", err)
	}
	want, overflow := uint256.FromBig(special.Cost())
	if overflow {
		t.Fatal("special tx cost overflowed uint256 in test setup")
	}
	if list.totalcost.Cmp(want) != 0 {
		t.Fatalf("totalcost mismatch after special promotion: have %v want %v", list.totalcost, want)
	}

	// Removing the pending tx should not underflow totalcost.
	list.Forward(1)
	if list.totalcost.Sign() != 0 {
		t.Fatalf("totalcost should be zero after removal, have %v", list.totalcost)
	}
}

// TestListAddReplacementAvoidsIntermediateOverflow tests list add replacement avoids intermediate overflow.
func TestListAddReplacementAvoidsIntermediateOverflow(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	max := new(big.Int).Sub(new(big.Int).Lsh(common.Big1, 256), common.Big1)
	oldPrice := new(big.Int).Sub(new(big.Int).Rsh(new(big.Int).Set(max), 1), big.NewInt(100))
	newPrice := new(big.Int).Add(oldPrice, common.Big1)

	oldTx, err := types.SignTx(types.NewTransaction(0, common.Address{}, common.Big0, 1, oldPrice, nil), types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign old tx: %v", err)
	}
	newTx, err := types.SignTx(types.NewTransaction(0, common.Address{}, common.Big0, 1, newPrice, nil), types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign replacement tx: %v", err)
	}

	list := newList(true)
	inserted, _ := list.Add(oldTx, 0, preForkSpecial)
	if !inserted {
		t.Fatal("failed to insert baseline transaction")
	}
	inserted, replaced := list.Add(newTx, 0, preForkSpecial)
	if !inserted {
		t.Fatal("replacement transaction should not overflow after subtracting old cost")
	}
	if replaced == nil || replaced.Hash() != oldTx.Hash() {
		t.Fatal("expected old transaction to be replaced")
	}
	want, overflow := uint256.FromBig(newTx.Cost())
	if overflow {
		t.Fatal("replacement tx cost overflowed uint256 in test setup")
	}
	if list.totalcost.Cmp(want) != 0 {
		t.Fatalf("totalcost mismatch after replacement: have %v want %v", list.totalcost, want)
	}
	if tx := list.txs.Get(newTx.Nonce()); tx == nil || tx.Hash() != newTx.Hash() {
		t.Fatal("replacement transaction was not stored in list")
	}
	list.Forward(1)
	if list.totalcost.Sign() != 0 {
		t.Fatalf("totalcost should be zero after removal, have %v", list.totalcost)
	}
}

// TestPromoteSpecialTxReplacementAvoidsIntermediateOverflow tests promote special tx replacement avoids intermediate overflow.
func TestPromoteSpecialTxReplacementAvoidsIntermediateOverflow(t *testing.T) {
	pool, key := setupPool()
	defer pool.Close()

	max := new(big.Int).Sub(new(big.Int).Lsh(common.Big1, 256), common.Big1)
	oldPrice := new(big.Int).Sub(new(big.Int).Rsh(new(big.Int).Set(max), 1), big.NewInt(100))
	newPrice := new(big.Int).Add(oldPrice, common.Big1)
	oldTx, err := types.SignTx(types.NewTransaction(0, common.Address{}, common.Big0, 1, oldPrice, nil), types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign old tx: %v", err)
	}
	addr, err := deriveSender(oldTx)
	if err != nil {
		t.Fatalf("failed to derive sender: %v", err)
	}
	special := pricedSetCodeTx(0, 1, uint256.MustFromBig(newPrice), uint256.NewInt(1), key, nil)

	pool.mu.Lock()
	defer pool.mu.Unlock()

	pool.pending[addr] = newList(true)
	list := pool.pending[addr]
	inserted, _ := list.Add(oldTx, 0, preForkSpecial)
	if !inserted {
		t.Fatal("failed to insert baseline transaction")
	}
	replaced, err := pool.promoteSpecialTx(addr, special)
	if err != nil {
		t.Fatalf("promoteSpecialTx failed (should not overflow after subtracting old cost): %v", err)
	}
	if !replaced {
		t.Fatal("special tx should be reported as replacing the baseline transaction")
	}
	want, overflow := uint256.FromBig(special.Cost())
	if overflow {
		t.Fatal("special tx cost overflowed uint256 in test setup")
	}
	if list.totalcost.Cmp(want) != 0 {
		t.Fatalf("totalcost mismatch after special replacement: have %v want %v", list.totalcost, want)
	}
	if tx := list.txs.Get(special.Nonce()); tx == nil || tx.Hash() != special.Hash() {
		t.Fatal("special replacement transaction was not stored in list")
	}
	list.Forward(1)
	if list.totalcost.Sign() != 0 {
		t.Fatalf("totalcost should be zero after removal, have %v", list.totalcost)
	}
}

// TestListAddSpecialTxReplacement verifies that a pending special (block-signing)
// transaction can be replaced by another special transaction at the same nonce,
// while a regular transaction cannot evict it.
func TestListAddSpecialTxReplacement(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	// Two distinct special (block-signing) txs sharing nonce 0; the differing
	// payload gives them different hashes.
	oldSpecial, err := types.SignTx(types.NewTransaction(0, common.BlockSignersBinary, common.Big0, 100000, big.NewInt(1), []byte{0x01}), types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign old special tx: %v", err)
	}
	newSpecial, err := types.SignTx(types.NewTransaction(0, common.BlockSignersBinary, common.Big0, 100000, big.NewInt(1), []byte{0x02}), types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign new special tx: %v", err)
	}
	regular, err := types.SignTx(types.NewTransaction(0, common.Address{}, common.Big0, 21000, big.NewInt(1), nil), types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign regular tx: %v", err)
	}
	if !oldSpecial.IsSpecialTransaction(nil, nil) || !newSpecial.IsSpecialTransaction(nil, nil) || regular.IsSpecialTransaction(nil, nil) {
		t.Fatal("test setup: tx special-ness is wrong")
	}

	l := newList(true)

	// Seed the pending list with a special tx.
	if inserted, _ := l.Add(oldSpecial, 0, preForkSpecial); !inserted {
		t.Fatal("failed to insert baseline special tx")
	}

	// A regular tx must NOT replace the pending special tx.
	if inserted, _ := l.Add(regular, 0, preForkSpecial); inserted {
		t.Fatal("regular tx should not be able to replace a special tx")
	}
	if tx := l.txs.Get(0); tx == nil || tx.Hash() != oldSpecial.Hash() {
		t.Fatal("special tx should still occupy the nonce after a rejected regular replacement")
	}

	// A special tx must be able to evict a pending regular tx at the same nonce.
	l2 := newList(true)
	if inserted, _ := l2.Add(regular, 0, preForkSpecial); !inserted {
		t.Fatal("failed to insert baseline regular tx")
	}
	if inserted, replaced := l2.Add(oldSpecial, 0, preForkSpecial); !inserted || replaced == nil || replaced.Hash() != regular.Hash() {
		t.Fatal("special tx should evict a pending regular tx at the same nonce")
	}
	if tx := l2.txs.Get(0); tx == nil || tx.Hash() != oldSpecial.Hash() {
		t.Fatal("special tx should occupy the nonce after evicting the regular tx")
	}

	// Another special tx MUST replace the pending special tx.
	inserted, replaced := l.Add(newSpecial, 0, preForkSpecial)
	if !inserted {
		t.Fatal("special tx should replace existing special tx")
	}
	if replaced == nil || replaced.Hash() != oldSpecial.Hash() {
		t.Fatal("replaced tx should be the old special tx")
	}
	if tx := l.txs.Get(0); tx == nil || tx.Hash() != newSpecial.Hash() {
		t.Fatal("new special tx should occupy the nonce")
	}

	// Total cost should reflect only the surviving (new) tx.
	want, overflow := uint256.FromBig(newSpecial.Cost())
	if overflow {
		t.Fatal("special tx cost overflowed uint256 in test setup")
	}
	if l.totalcost.Cmp(want) != 0 {
		t.Fatalf("totalcost mismatch after special replacement: have %v want %v", l.totalcost, want)
	}
}

// TestSpecialTxReplacementThroughPool exercises the special-tx replacement rules
// end-to-end through the pool's add path (which routes a same-nonce tx into
// list.Add): a regular tx cannot evict a pending special tx, a special tx
// replaces a pending special tx, and a special tx evicts a pending regular tx.
func TestSpecialTxReplacementThroughPool(t *testing.T) {
	t.Parallel()

	// A nonzero price keeps validation simple; list.Add bypasses the price-bump
	// rules for special txs regardless of the actual price.
	price := big.NewInt(common.DefaultMinGasPrice + 1)
	mkSpecial := func(key *ecdsa.PrivateKey, payload []byte) *types.Transaction {
		tx, err := types.SignTx(types.NewTransaction(0, common.BlockSignersBinary, big.NewInt(0), 100000, price, payload), types.HomesteadSigner{}, key)
		if err != nil {
			t.Fatalf("failed to sign special tx: %v", err)
		}
		return tx
	}

	// Case 1: a regular tx must NOT evict a pending special tx at the same nonce.
	t.Run("regular cannot evict special", func(t *testing.T) {
		pool, _ := setupPool()
		defer pool.Close()
		key, _ := crypto.GenerateKey()
		addr := crypto.PubkeyToAddress(key.PublicKey)
		testAddBalance(pool, addr, big.NewInt(1_000_000_000_000_000))

		special := mkSpecial(key, []byte{0x01})
		if err := pool.addRemoteSync(special); err != nil {
			t.Fatalf("failed to add special tx: %v", err)
		}
		regular := pricedTransaction(0, 100000, new(big.Int).Add(new(big.Int).Set(price), big.NewInt(1000)), key)
		if err := pool.addRemoteSync(regular); !errors.Is(err, txpool.ErrReplaceUnderpriced) {
			t.Fatalf("regular tx should be rejected, got err: %v", err)
		}
		if pool.all.Get(special.Hash()) == nil {
			t.Fatal("special tx should still be present")
		}
		if pool.all.Get(regular.Hash()) != nil {
			t.Fatal("rejected regular tx should not be present")
		}
	})

	// Case 2: a fresh special tx replaces a pending special tx at the same nonce.
	t.Run("special replaces special", func(t *testing.T) {
		pool, _ := setupPool()
		defer pool.Close()
		key, _ := crypto.GenerateKey()
		addr := crypto.PubkeyToAddress(key.PublicKey)
		testAddBalance(pool, addr, big.NewInt(1_000_000_000_000_000))

		oldSpecial := mkSpecial(key, []byte{0x01})
		newSpecial := mkSpecial(key, []byte{0x02})
		if err := pool.addRemoteSync(oldSpecial); err != nil {
			t.Fatalf("failed to add old special tx: %v", err)
		}
		if err := pool.addRemoteSync(newSpecial); err != nil {
			t.Fatalf("special-replaces-special should succeed, got err: %v", err)
		}
		if pool.all.Get(oldSpecial.Hash()) != nil {
			t.Fatal("old special tx should have been replaced")
		}
		if pool.all.Get(newSpecial.Hash()) == nil {
			t.Fatal("new special tx should be present")
		}
	})

	// Case 3: a special tx evicts a pending regular tx at the same nonce.
	t.Run("special evicts regular", func(t *testing.T) {
		pool, _ := setupPool()
		defer pool.Close()
		key, _ := crypto.GenerateKey()
		addr := crypto.PubkeyToAddress(key.PublicKey)
		testAddBalance(pool, addr, big.NewInt(1_000_000_000_000_000))

		regular := pricedTransaction(0, 100000, new(big.Int).Add(new(big.Int).Set(price), big.NewInt(1000)), key)
		if err := pool.addRemoteSync(regular); err != nil {
			t.Fatalf("failed to add regular tx: %v", err)
		}
		special := mkSpecial(key, []byte{0x01})
		if err := pool.addRemoteSync(special); err != nil {
			t.Fatalf("special tx should evict regular tx, got err: %v", err)
		}
		if pool.all.Get(regular.Hash()) != nil {
			t.Fatal("regular tx should have been evicted")
		}
		if pool.all.Get(special.Hash()) == nil {
			t.Fatal("special tx should be present")
		}
	})
}

// TestSpecialTxReplacesHeadOfStuckBacklog models the sign-tx reset of #3056: a
// signer's special txs at nonces 0..3 are pending but never mined, and the next
// sign tx, created at the on-chain nonce 0, replaces the head of that backlog.
// The tail stays, and neither the pending count nor the pending nonce grows.
func TestSpecialTxReplacesHeadOfStuckBacklog(t *testing.T) {
	t.Parallel()

	pool, _ := setupPool()
	defer pool.Close()
	pool.SetSigner(func(common.Address) bool { return true })

	key, _ := crypto.GenerateKey()
	addr := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, addr, big.NewInt(1_000_000_000_000_000))

	// Sign txs carry a zero gas price; the payload only makes the hashes differ.
	mkSpecial := func(nonce uint64, payload byte) *types.Transaction {
		tx, err := types.SignTx(types.NewTransaction(nonce, common.BlockSignersBinary, big.NewInt(0), 200000, big.NewInt(0), []byte{payload}), types.HomesteadSigner{}, key)
		if err != nil {
			t.Fatalf("failed to sign special tx: %v", err)
		}
		return tx
	}
	var backlog []*types.Transaction
	for nonce := uint64(0); nonce < 4; nonce++ {
		tx := mkSpecial(nonce, 0x01)
		if err := pool.addRemoteSync(tx); err != nil {
			t.Fatalf("failed to add backlog tx %d: %v", nonce, err)
		}
		backlog = append(backlog, tx)
	}
	if got := pool.Nonce(addr); got != 4 {
		t.Fatalf("pending nonce with the backlog = %d, want 4", got)
	}

	fresh := mkSpecial(0, 0x02)
	if err := pool.addRemoteSync(fresh); err != nil {
		t.Fatalf("fresh sign tx at the on-chain nonce was rejected: %v", err)
	}
	if pool.all.Get(fresh.Hash()) == nil {
		t.Fatal("fresh sign tx is not in the pool")
	}
	if pool.all.Get(backlog[0].Hash()) != nil {
		t.Fatal("stuck sign tx at the on-chain nonce was not replaced")
	}
	for _, tx := range backlog[1:] {
		if pool.all.Get(tx.Hash()) == nil {
			t.Fatalf("backlog tx at nonce %d was dropped, want it kept", tx.Nonce())
		}
	}
	if pending, queued := pool.Stats(); pending != 4 || queued != 0 {
		t.Fatalf("pool stats = (%d pending, %d queued), want (4, 0)", pending, queued)
	}
	if got := pool.Nonce(addr); got != 4 {
		t.Fatalf("pending nonce after the replacement = %d, want 4", got)
	}
}

// TestSpecialTxReplacementOnFullPool checks that a signer's sign tx is admitted
// on a full pool, both at the next pending nonce and when it replaces a stuck
// one, and that it is kept out of the price heap at admission, so ordinary txs
// admitted before the next reheap cannot evict it.
func TestSpecialTxReplacementOnFullPool(t *testing.T) {
	t.Parallel()

	pool, _ := setupPool()
	defer pool.Close()
	pool.SetSigner(func(common.Address) bool { return true })
	pool.config.GlobalSlots = 4
	pool.config.GlobalQueue = 0

	signerKey, _ := crypto.GenerateKey()
	signer := crypto.PubkeyToAddress(signerKey.PublicKey)
	testAddBalance(pool, signer, big.NewInt(1_000_000_000_000_000))
	mkSpecial := func(nonce uint64, payload byte) *types.Transaction {
		tx, err := types.SignTx(types.NewTransaction(nonce, common.BlockSignersBinary, big.NewInt(0), 200000, big.NewInt(0), []byte{payload}), types.HomesteadSigner{}, signerKey)
		if err != nil {
			t.Fatalf("failed to sign special tx: %v", err)
		}
		return tx
	}
	inPriceHeap := func(tx *types.Transaction) bool {
		for _, h := range []*priceHeap{&pool.priced.urgent, &pool.priced.floating} {
			for _, heapTx := range h.list {
				if heapTx.Hash() == tx.Hash() {
					return true
				}
			}
		}
		return false
	}

	// Fill the pool: two stuck sign txs plus two ordinary txs.
	stuck := mkSpecial(0, 0x01)
	for _, tx := range []*types.Transaction{stuck, mkSpecial(1, 0x01)} {
		if err := pool.addRemoteSync(tx); err != nil {
			t.Fatalf("failed to add stuck sign tx %d: %v", tx.Nonce(), err)
		}
	}
	userKey, _ := crypto.GenerateKey()
	testAddBalance(pool, crypto.PubkeyToAddress(userKey.PublicKey), big.NewInt(1_000_000_000_000_000))
	for nonce := uint64(0); nonce < 2; nonce++ {
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, big.NewInt(common.DefaultMinGasPrice), userKey)); err != nil {
			t.Fatalf("failed to add ordinary tx %d: %v", nonce, err)
		}
	}
	if got := pool.all.Slots(); uint64(got) != pool.config.GlobalSlots+pool.config.GlobalQueue {
		t.Fatalf("pool slots = %d, want the pool full", got)
	}

	// A fresh sign tx at the on-chain nonce replaces the stuck one.
	fresh := mkSpecial(0, 0x02)
	if err := pool.addRemoteSync(fresh); err != nil {
		t.Fatalf("sign tx replacing a stuck one on a full pool was rejected: %v", err)
	}
	if pool.all.Get(stuck.Hash()) != nil || pool.all.Get(fresh.Hash()) == nil {
		t.Fatal("stuck sign tx was not replaced by the fresh one")
	}
	if got := pool.Nonce(signer); got != 2 {
		t.Fatalf("pending nonce after the replacement = %d, want 2", got)
	}
	// A sign tx at the next pending nonce is admitted too.
	next := mkSpecial(2, 0x01)
	if err := pool.addRemoteSync(next); err != nil {
		t.Fatalf("sign tx at the pending nonce on a full pool was rejected: %v", err)
	}
	for _, tx := range []*types.Transaction{fresh, next} {
		if inPriceHeap(tx) {
			t.Fatalf("sign tx at nonce %d is in the price heap", tx.Nonce())
		}
	}

	// Until the next reheap, better-paying ordinary txs evict ordinary txs, not
	// the sign txs.
	otherKey, _ := crypto.GenerateKey()
	testAddBalance(pool, crypto.PubkeyToAddress(otherKey.PublicKey), big.NewInt(1_000_000_000_000_000))
	for nonce := uint64(0); nonce < 2; nonce++ {
		if err := pool.addRemoteSync(pricedTransaction(nonce, 100000, big.NewInt(2*common.DefaultMinGasPrice), otherKey)); err != nil {
			t.Fatalf("failed to add better-paying tx %d: %v", nonce, err)
		}
	}
	for _, tx := range []*types.Transaction{fresh, next} {
		if pool.all.Get(tx.Hash()) == nil {
			t.Fatalf("sign tx at nonce %d was evicted by an ordinary tx", tx.Nonce())
		}
	}
}

// TestSignerSpecialTxEvictsPendingRegular pins that a signer's sign tx at the
// on-chain nonce replaces the signer's own pending regular tx at that nonce
// without an error, and that the regular tx cannot come back at that nonce.
func TestSignerSpecialTxEvictsPendingRegular(t *testing.T) {
	t.Parallel()

	pool, _ := setupPool()
	defer pool.Close()
	pool.SetSigner(func(common.Address) bool { return true })

	key, _ := crypto.GenerateKey()
	addr := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, addr, big.NewInt(1_000_000_000_000_000))

	regular := pricedTransaction(0, 100000, big.NewInt(common.DefaultMinGasPrice), key)
	if err := pool.addRemoteSync(regular); err != nil {
		t.Fatalf("failed to add regular tx: %v", err)
	}
	special, err := types.SignTx(types.NewTransaction(0, common.BlockSignersBinary, big.NewInt(0), 200000, big.NewInt(0), nil), types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign special tx: %v", err)
	}
	if err := pool.addRemoteSync(special); err != nil {
		t.Fatalf("sign tx was rejected: %v", err)
	}
	if pool.all.Get(regular.Hash()) != nil || pool.all.Get(special.Hash()) == nil {
		t.Fatal("sign tx did not replace the pending regular tx")
	}
	if err := pool.addRemoteSync(regular); !errors.Is(err, txpool.ErrReplaceUnderpriced) {
		t.Fatalf("re-adding the regular tx: have %v, want %v", err, txpool.ErrReplaceUnderpriced)
	}
	if got := pool.Nonce(addr); got != 1 {
		t.Fatalf("pending nonce = %d, want 1", got)
	}
}

// TestPromoteSpecialTxOverflowReturnsErrorWithoutMutation tests promote special tx overflow returns error without mutation.
func TestPromoteSpecialTxOverflowReturnsErrorWithoutMutation(t *testing.T) {
	pool, key := setupPool()
	defer pool.Close()

	normal := transaction(0, 21000, key)
	addr, err := deriveSender(normal)
	if err != nil {
		t.Fatalf("failed to derive sender: %v", err)
	}
	max := new(big.Int).Sub(new(big.Int).Lsh(common.Big1, 256), common.Big1)
	special := pricedSetCodeTx(0, 2, uint256.MustFromBig(max), uint256.NewInt(1), key, nil)

	pool.mu.Lock()
	defer pool.mu.Unlock()

	replaced, err := pool.promoteSpecialTx(addr, special)
	if replaced {
		t.Fatal("overflowing special tx must not replace anything")
	}
	if !errors.Is(err, txpool.ErrSpecialTxCostOverflow) {
		t.Fatalf("wrong error: have %v, want %v", err, txpool.ErrSpecialTxCostOverflow)
	}
	if _, ok := pool.pending[addr]; ok {
		t.Fatal("pending list created for rejected special tx")
	}
	if pool.all.Get(special.Hash()) != nil {
		t.Fatal("rejected special tx should not be tracked in lookup")
	}
	if pool.pendingNonces.get(addr) != 0 {
		t.Fatalf("pending nonce changed for rejected special tx: have %d want 0", pool.pendingNonces.get(addr))
	}
}

// TestPromoteExecutablesQueueEmptyWithoutReservation tests promote executables queue empty without reservation.
func TestPromoteExecutablesQueueEmptyWithoutReservation(t *testing.T) {
	t.Parallel()

	diskdb := rawdb.NewMemoryDatabase()
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(diskdb))
	chain := newTestBlockChain(params.TestChainConfig, 10000000, statedb, new(event.Feed))

	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	addr := crypto.PubkeyToAddress(key.PublicKey)
	statedb.AddBalance(addr, big.NewInt(1_000_000_000_000_000), tracing.BalanceChangeUnspecified)

	r := &reserver{accounts: make(map[common.Address]struct{})}
	pool := New(testTxPoolConfig, chain)
	if err := pool.Init(testTxPoolConfig.PriceLimit, chain.CurrentBlock(), r); err != nil {
		t.Fatalf("failed to init pool: %v", err)
	}
	defer pool.Close()
	<-pool.initDoneCh

	queuedTx := pricedTransaction(5, 100000, big.NewInt(common.DefaultMinGasPrice+1), key)
	if err := pool.addRemoteSync(queuedTx); err != nil {
		t.Fatalf("failed to add queued tx: %v", err)
	}

	r.lock.Lock()
	delete(r.accounts, addr)
	r.lock.Unlock()

	pool.mu.Lock()
	pool.currentState.SetNonce(addr, 10, tracing.NonceChangeUnspecified)
	pool.promoteExecutables([]common.Address{addr})
	pool.mu.Unlock()

	if _, ok := pool.queue.get(addr); ok {
		t.Fatal("queue should be empty after stale tx is dropped")
	}
}

type testChain struct {
	*testBlockChain
	address common.Address
	trigger *bool
}

// testChain.State() is used multiple times to reset the pending state.
// when simulate is true it will create a state that indicates
// that tx0 and tx1 are included in the chain.
func (c *testChain) State() (*state.StateDB, error) {
	// delay "state change" by one. The tx pool fetches the
	// state multiple times and by delaying it a bit we simulate
	// a state change between those fetches.
	stdb := c.statedb
	if *c.trigger {
		c.statedb, _ = state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
		// simulate that the new head block included tx0 and tx1
		c.statedb.SetNonce(c.address, 2, tracing.NonceChangeUnspecified)
		c.statedb.SetBalance(c.address, new(big.Int).SetUint64(params.Ether), tracing.BalanceChangeUnspecified)
		*c.trigger = false
	}
	return stdb, nil
}

// This test simulates a scenario where a new block is imported during a
// state reset and tests whether the pending state is in sync with the
// block head event that initiated the resetState().
func TestStateChangeDuringReset(t *testing.T) {
	t.Parallel()

	var (
		db         = rawdb.NewMemoryDatabase()
		key, _     = crypto.GenerateKey()
		address    = crypto.PubkeyToAddress(key.PublicKey)
		statedb, _ = state.New(types.EmptyRootHash, state.NewDatabase(db))
		trigger    = false
	)

	// setup pool with 2 transaction in it
	statedb.SetBalance(address, new(big.Int).SetUint64(params.Ether), tracing.BalanceChangeUnspecified)
	blockchain := &testChain{newTestBlockChain(params.TestChainConfig, 1000000000, statedb, new(event.Feed)), address, &trigger}

	tx0 := pricedTransaction(0, 100000, big.NewInt(250000000), key)
	tx1 := pricedTransaction(1, 100000, big.NewInt(250000000), key)

	pool := New(testTxPoolConfig, blockchain)
	pool.Init(testTxPoolConfig.PriceLimit, blockchain.CurrentBlock(), newReserver())
	defer pool.Close()

	nonce := pool.Nonce(address)
	if nonce != 0 {
		t.Fatalf("Invalid nonce, want 0, got %d", nonce)
	}

	pool.addRemotesSync([]*types.Transaction{tx0, tx1})

	nonce = pool.Nonce(address)
	if nonce != 2 {
		t.Fatalf("Invalid nonce, want 2, got %d", nonce)
	}

	// trigger state change in the background
	trigger = true
	<-pool.requestReset(nil, nil)

	nonce = pool.Nonce(address)
	if nonce != 2 {
		t.Fatalf("Invalid nonce, want 2, got %d", nonce)
	}
}

func testAddBalance(pool *LegacyPool, addr common.Address, amount *big.Int) {
	pool.mu.Lock()
	pool.currentState.AddBalance(addr, amount, tracing.BalanceChangeUnspecified)
	pool.mu.Unlock()
}

func testSetNonce(pool *LegacyPool, addr common.Address, nonce uint64) {
	pool.mu.Lock()
	pool.currentState.SetNonce(addr, nonce, tracing.NonceChangeUnspecified)
	pool.mu.Unlock()
}

// TestInvalidTransactions tests invalid transactions.
func TestInvalidTransactions(t *testing.T) {
	t.Parallel()

	pool, key := setupPool()
	defer pool.Close()

	tx := transaction(0, 100, key)
	from, _ := deriveSender(tx)

	// Intrinsic gas too low
	testAddBalance(pool, from, big.NewInt(1))
	if err, want := pool.addRemote(tx), core.ErrIntrinsicGas; !errors.Is(err, want) {
		t.Errorf("want %v have %v", want, err)
	}

	// Insufficient funds
	tx = transaction(0, 100000, key)
	if err, want := pool.addRemote(tx), core.ErrInsufficientFunds; !errors.Is(err, want) {
		t.Errorf("want %v have %v", want, err)
	}

	testSetNonce(pool, from, 1)
	testAddBalance(pool, from, big.NewInt(0xffffffffffffff))
	tx = transaction(0, 100000, key)
	if err, want := pool.addRemote(tx), core.ErrNonceTooLow; !errors.Is(err, want) {
		t.Errorf("want %v have %v", want, err)
	}

	// Test underpriced: set pool gasTip first, then create transaction with lower gas price
	// MinGasPrice is 250000000 (0.25 Gwei), so use gas price 300000000 (0.3 Gwei)
	// which is higher than MinGasPrice but lower than pool's gasTip (1 Gwei)
	pool.gasTip.Store(uint256.NewInt(1000000000)) // Set pool gasTip to 1 Gwei (1000000000)
	tx = pricedTransaction(1, 100000, big.NewInt(300000000), key)
	if err, want := pool.addRemote(tx), txpool.ErrTxGasPriceTooLow; !errors.Is(err, want) {
		t.Errorf("want %v have %v", want, err)
	}
}

// TestQueue tests queue.
func TestQueue(t *testing.T) {
	t.Parallel()

	pool, key := setupPool()
	defer pool.Close()

	tx := transaction(0, 100, key)
	from, _ := deriveSender(tx)
	testAddBalance(pool, from, big.NewInt(1000))
	<-pool.requestReset(nil, nil)

	pool.enqueueTx(tx.Hash(), tx, true)
	<-pool.requestPromoteExecutables(newAccountSet(pool.signer, from))
	if len(pool.pending) != 1 {
		t.Error("expected valid txs to be 1 is", len(pool.pending))
	}

	tx = transaction(1, 100, key)
	from, _ = deriveSender(tx)
	testSetNonce(pool, from, 2)
	pool.enqueueTx(tx.Hash(), tx, true)

	<-pool.requestPromoteExecutables(newAccountSet(pool.signer, from))
	if _, ok := pool.pending[from].txs.items[tx.Nonce()]; ok {
		t.Error("expected transaction to be in tx pool")
	}

	if addrs := pool.queue.addresses(); len(addrs) > 0 {
		t.Error("expected transaction queue to be empty. is", len(addrs))
	}
}

// TestQueue2 tests queue 2.
func TestQueue2(t *testing.T) {
	t.Parallel()

	pool, key := setupPool()
	defer pool.Close()

	tx1 := transaction(0, 100, key)
	tx2 := transaction(10, 100, key)
	tx3 := transaction(11, 100, key)
	from, _ := deriveSender(tx1)
	testAddBalance(pool, from, big.NewInt(1000))
	pool.reset(nil, nil)

	pool.enqueueTx(tx1.Hash(), tx1, true)
	pool.enqueueTx(tx2.Hash(), tx2, true)
	pool.enqueueTx(tx3.Hash(), tx3, true)

	pool.promoteExecutables([]common.Address{from})
	if len(pool.pending) != 1 {
		t.Error("expected pending length to be 1, got", len(pool.pending))
	}
	if list, _ := pool.queue.get(from); list.Len() != 2 {
		t.Error("expected len(queue) == 2, got", list.Len())
	}
}

// TestNegativeValue tests negative value.
func TestNegativeValue(t *testing.T) {
	t.Parallel()

	pool, key := setupPool()
	defer pool.Close()

	tx, _ := types.SignTx(types.NewTransaction(0, common.Address{}, big.NewInt(-1), 100, big.NewInt(1), nil), types.HomesteadSigner{}, key)
	from, _ := deriveSender(tx)
	testAddBalance(pool, from, big.NewInt(1))
	if err := pool.addRemote(tx); !errors.Is(err, txpool.ErrNegativeValue) {
		t.Error("expected", txpool.ErrNegativeValue, "got", err)
	}
}

// TestValueOverflow tests value overflow.
func TestValueOverflow(t *testing.T) {
	t.Parallel()

	pool, key := setupPool()
	defer pool.Close()

	tooBigValue := new(big.Int).Lsh(big.NewInt(1), 256)
	tx, _ := types.SignTx(types.NewTransaction(0, common.Address{}, tooBigValue, 100, big.NewInt(1), nil), types.HomesteadSigner{}, key)
	if err := pool.ValidateTxBasics(tx); !errors.Is(err, types.ErrUint256Overflow) {
		t.Error("expected", types.ErrUint256Overflow, "got", err)
	}
}

// TestValidateTransactionEIP2681 tests that the pool correctly validates transactions
// according to EIP-2681, which limits the nonce to a maximum value of 2^64 - 1.
func TestValidateTransactionEIP2681(t *testing.T) {
	t.Parallel()

	pool, key := setupPool()
	defer pool.Close()

	addr := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, addr, big.NewInt(2e18))

	to := common.HexToAddress("0x0000000000000000000000000000000000000001")

	tests := []struct {
		name     string
		nonce    uint64
		value    *big.Int
		gas      uint64
		gasPrice *big.Int
		wantErr  error
	}{
		{
			"nonce 0",
			0,
			big.NewInt(1e18),
			21000,
			big.NewInt(2e10),
			nil,
		},
		{
			"nonce 1",
			1,
			big.NewInt(1e18),
			21000,
			big.NewInt(2e10),
			nil,
		},
		{
			"EIP-2681 overflow",
			math.MaxUint64,
			big.NewInt(1e18),
			21000,
			big.NewInt(2e10),
			core.ErrNonceMax,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tx := types.NewTx(&types.LegacyTx{
				Nonce:    tt.nonce,
				To:       &to,
				Value:    tt.value,
				Gas:      tt.gas,
				GasPrice: tt.gasPrice,
			})
			signedTx, _ := types.SignTx(tx, types.HomesteadSigner{}, key)
			err := pool.ValidateTxBasics(signedTx)

			if tt.wantErr == nil && err != nil {
				t.Errorf("expected nil, got %v", err)
			} else if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("expected %v, got %v", tt.wantErr, err)
			}
		})
	}
}

// TestTipAboveFeeCap tests tip above fee cap.
func TestTipAboveFeeCap(t *testing.T) {
	t.Parallel()

	pool, key := setupPoolWithConfig(eip1559Config)
	defer pool.Close()

	tx := dynamicFeeTx(0, 100, big.NewInt(1), big.NewInt(2), key)

	if err := pool.addRemote(tx); !errors.Is(err, core.ErrTipAboveFeeCap) {
		t.Error("expected", core.ErrTipAboveFeeCap, "got", err)
	}
}

// TestVeryHighValues tests very high values.
func TestVeryHighValues(t *testing.T) {
	t.Parallel()

	pool, key := setupPoolWithConfig(eip1559Config)
	defer pool.Close()

	veryBigNumber := big.NewInt(1)
	veryBigNumber.Lsh(veryBigNumber, 300)

	tx := dynamicFeeTx(0, 100, big.NewInt(1), veryBigNumber, key)
	if err := pool.addRemote(tx); !errors.Is(err, core.ErrTipVeryHigh) {
		t.Error("expected", core.ErrTipVeryHigh, "got", err)
	}

	tx2 := dynamicFeeTx(0, 100, veryBigNumber, big.NewInt(1), key)
	if err := pool.addRemote(tx2); !errors.Is(err, core.ErrFeeCapVeryHigh) {
		t.Error("expected", core.ErrFeeCapVeryHigh, "got", err)
	}
}

// TestChainFork tests chain fork.
func TestChainFork(t *testing.T) {
	t.Parallel()

	pool, key := setupPool()
	defer pool.Close()

	addr := crypto.PubkeyToAddress(key.PublicKey)
	resetState := func() {
		statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
		statedb.AddBalance(addr, big.NewInt(100000000000000), tracing.BalanceChangeUnspecified)

		pool.chain = newTestBlockChain(pool.chainconfig, 1000000, statedb, new(event.Feed))
		<-pool.requestReset(nil, nil)
	}
	resetState()

	tx := pricedTransaction(0, 100000, big.NewInt(300000000), key)
	if _, _, err := pool.add(tx); err != nil {
		t.Error("didn't expect error", err)
	}
	pool.removeTx(tx.Hash(), true, true)

	// reset the pool's internal state
	resetState()
	if _, _, err := pool.add(tx); err != nil {
		t.Error("didn't expect error", err)
	}
}

// TestDoubleNonce tests double nonce.
func TestDoubleNonce(t *testing.T) {
	t.Parallel()

	pool, key := setupPool()
	defer pool.Close()

	addr := crypto.PubkeyToAddress(key.PublicKey)
	resetState := func() {
		statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
		statedb.AddBalance(addr, big.NewInt(600000000000000), tracing.BalanceChangeUnspecified)

		pool.chain = newTestBlockChain(pool.chainconfig, 1000000, statedb, new(event.Feed))
		<-pool.requestReset(nil, nil)
	}
	resetState()

	signer := types.HomesteadSigner{}
	// Gas prices are chosen to keep the original 1:2 price ratio (250,000,000 vs. 500,000,000 wei)
	// while satisfying the chain's MinGasPrice requirement of 250,000,000 wei.
	tx1, _ := types.SignTx(types.NewTransaction(0, common.Address{}, big.NewInt(100), 100000, big.NewInt(250000000), nil), signer, key)
	tx2, _ := types.SignTx(types.NewTransaction(0, common.Address{}, big.NewInt(100), 1000000, big.NewInt(500000000), nil), signer, key)
	tx3, _ := types.SignTx(types.NewTransaction(0, common.Address{}, big.NewInt(100), 1000000, big.NewInt(250000000), nil), signer, key)

	// Add the first two transaction, ensure higher priced stays only
	if replace, _, err := pool.add(tx1); err != nil || replace {
		t.Errorf("first transaction insert failed (%v) or reported replacement (%v)", err, replace)
	}
	if replace, _, err := pool.add(tx2); err != nil || !replace {
		t.Errorf("second transaction insert failed (%v) or not reported replacement (%v)", err, replace)
	}
	<-pool.requestPromoteExecutables(newAccountSet(signer, addr))
	if pool.pending[addr].Len() != 1 {
		t.Error("expected 1 pending transactions, got", pool.pending[addr].Len())
	}
	if tx := pool.pending[addr].txs.items[0]; tx.Hash() != tx2.Hash() {
		t.Errorf("transaction mismatch: have %x, want %x", tx.Hash(), tx2.Hash())
	}

	// Add the third transaction and ensure it's not saved (smaller price)
	_, _, _ = pool.add(tx3)
	<-pool.requestPromoteExecutables(newAccountSet(signer, addr))
	if pool.pending[addr].Len() != 1 {
		t.Error("expected 1 pending transactions, got", pool.pending[addr].Len())
	}
	if tx := pool.pending[addr].txs.items[0]; tx.Hash() != tx2.Hash() {
		t.Errorf("transaction mismatch: have %x, want %x", tx.Hash(), tx2.Hash())
	}
	// Ensure the total transaction count is correct
	if pool.all.Count() != 1 {
		t.Error("expected 1 total transactions, got", pool.all.Count())
	}
}

// TestMissingNonce tests missing nonce.
func TestMissingNonce(t *testing.T) {
	t.Parallel()

	pool, key := setupPool()
	defer pool.Close()

	addr := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, addr, big.NewInt(100000000000000))
	tx := pricedTransaction(1, 100000, big.NewInt(300000000), key)
	if _, _, err := pool.add(tx); err != nil {
		t.Error("didn't expect error", err)
	}
	if len(pool.pending) != 0 {
		t.Error("expected 0 pending transactions, got", len(pool.pending))
	}
	if list, _ := pool.queue.get(addr); list.Len() != 1 {
		t.Error("expected 1 queued transaction, got", list.Len())
	}
	if pool.all.Count() != 1 {
		t.Error("expected 1 total transactions, got", pool.all.Count())
	}
}

// TestNonceRecovery tests nonce recovery.
func TestNonceRecovery(t *testing.T) {
	t.Parallel()

	const n = 10
	pool, key := setupPool()
	defer pool.Close()

	addr := crypto.PubkeyToAddress(key.PublicKey)
	testSetNonce(pool, addr, n)
	testAddBalance(pool, addr, big.NewInt(100000000000000))
	<-pool.requestReset(nil, nil)

	tx := pricedTransaction(n, 100000, big.NewInt(300000000), key)
	if err := pool.addRemote(tx); err != nil {
		t.Error(err)
	}
	// simulate some weird re-order of transactions and missing nonce(s)
	testSetNonce(pool, addr, n-1)
	<-pool.requestReset(nil, nil)
	if fn := pool.Nonce(addr); fn != n-1 {
		t.Errorf("expected nonce to be %d, got %d", n-1, fn)
	}
}

// Tests that if an account runs out of funds, any pending and queued transactions
// are dropped.
func TestDropping(t *testing.T) {
	t.Parallel()

	// Create a test account and fund it
	pool, key := setupPool()
	defer pool.Close()

	account := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, account, big.NewInt(1000))

	// Add some pending and some queued transactions
	var (
		tx0  = transaction(0, 100, key)
		tx1  = transaction(1, 200, key)
		tx2  = transaction(2, 300, key)
		tx10 = transaction(10, 100, key)
		tx11 = transaction(11, 200, key)
		tx12 = transaction(12, 300, key)
	)
	pool.all.Add(tx0)
	pool.priced.Put(tx0)
	pool.promoteTx(account, tx0.Hash(), tx0)

	pool.all.Add(tx1)
	pool.priced.Put(tx1)
	pool.promoteTx(account, tx1.Hash(), tx1)

	pool.all.Add(tx2)
	pool.priced.Put(tx2)
	pool.promoteTx(account, tx2.Hash(), tx2)

	pool.enqueueTx(tx10.Hash(), tx10, true)
	pool.enqueueTx(tx11.Hash(), tx11, true)
	pool.enqueueTx(tx12.Hash(), tx12, true)

	// Check that pre and post validations leave the pool as is
	if pool.pending[account].Len() != 3 {
		t.Errorf("pending transaction mismatch: have %d, want %d", pool.pending[account].Len(), 3)
	}
	if list, _ := pool.queue.get(account); list.Len() != 3 {
		t.Errorf("queued transaction mismatch: have %d, want %d", list.Len(), 3)
	}
	if pool.all.Count() != 6 {
		t.Errorf("total transaction mismatch: have %d, want %d", pool.all.Count(), 6)
	}
	<-pool.requestReset(nil, nil)
	if pool.pending[account].Len() != 3 {
		t.Errorf("pending transaction mismatch: have %d, want %d", pool.pending[account].Len(), 3)
	}
	if list, _ := pool.queue.get(account); list.Len() != 3 {
		t.Errorf("queued transaction mismatch: have %d, want %d", list.Len(), 3)
	}
	if pool.all.Count() != 6 {
		t.Errorf("total transaction mismatch: have %d, want %d", pool.all.Count(), 6)
	}
	// Reduce the balance of the account, and check that invalidated transactions are dropped
	testAddBalance(pool, account, big.NewInt(-650))
	<-pool.requestReset(nil, nil)

	if _, ok := pool.pending[account].txs.items[tx0.Nonce()]; !ok {
		t.Errorf("funded pending transaction missing: %v", tx0)
	}
	if _, ok := pool.pending[account].txs.items[tx1.Nonce()]; !ok {
		t.Errorf("funded pending transaction missing: %v", tx0)
	}
	if _, ok := pool.pending[account].txs.items[tx2.Nonce()]; ok {
		t.Errorf("out-of-fund pending transaction present: %v", tx1)
	}
	list, _ := pool.queue.get(account)
	if _, ok := list.txs.items[tx10.Nonce()]; !ok {
		t.Errorf("funded queued transaction missing: %v", tx10)
	}
	if _, ok := list.txs.items[tx11.Nonce()]; !ok {
		t.Errorf("funded queued transaction missing: %v", tx10)
	}
	if _, ok := list.txs.items[tx12.Nonce()]; ok {
		t.Errorf("out-of-fund queued transaction present: %v", tx11)
	}
	if pool.all.Count() != 4 {
		t.Errorf("total transaction mismatch: have %d, want %d", pool.all.Count(), 4)
	}
	// Reduce the block gas limit, check that invalidated transactions are dropped
	pool.chain.(*testBlockChain).gasLimit.Store(100)
	<-pool.requestReset(nil, nil)

	if _, ok := pool.pending[account].txs.items[tx0.Nonce()]; !ok {
		t.Errorf("funded pending transaction missing: %v", tx0)
	}
	if _, ok := pool.pending[account].txs.items[tx1.Nonce()]; ok {
		t.Errorf("over-gased pending transaction present: %v", tx1)
	}
	list, _ = pool.queue.get(account)
	if _, ok := list.txs.items[tx10.Nonce()]; !ok {
		t.Errorf("funded queued transaction missing: %v", tx10)
	}
	if _, ok := list.txs.items[tx11.Nonce()]; ok {
		t.Errorf("over-gased queued transaction present: %v", tx11)
	}
	if pool.all.Count() != 2 {
		t.Errorf("total transaction mismatch: have %d, want %d", pool.all.Count(), 2)
	}
}

// Tests that if a transaction is dropped from the current pending pool (e.g. out
// of fund), all consecutive (still valid, but not executable) transactions are
// postponed back into the future queue to prevent broadcasting them.
func TestPostponing(t *testing.T) {
	t.Parallel()

	// Create the pool to test the postponing with
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	blockchain := newTestBlockChain(params.TestChainConfig, 1000000, statedb, new(event.Feed))

	pool := New(testTxPoolConfig, blockchain)
	pool.Init(testTxPoolConfig.PriceLimit, blockchain.CurrentBlock(), newReserver())
	defer pool.Close()

	// Create two test accounts to produce different gap profiles with
	keys := make([]*ecdsa.PrivateKey, 2)
	accs := make([]common.Address, len(keys))

	for i := 0; i < len(keys); i++ {
		keys[i], _ = crypto.GenerateKey()
		accs[i] = crypto.PubkeyToAddress(keys[i].PublicKey)
		testAddBalance(pool, crypto.PubkeyToAddress(keys[i].PublicKey), big.NewInt(113000000001000))
	}
	// Add a batch consecutive pending transactions for validation
	txs := []*types.Transaction{}
	for i, key := range keys {
		for j := 0; j < 10; j++ {
			var tx *types.Transaction
			if (i+j)%2 == 0 {
				tx = pricedTransaction(uint64(j), 25000, big.NewInt(300000000), key)
			} else {
				tx = pricedTransaction(uint64(j), 50000, big.NewInt(300000000), key)
			}
			txs = append(txs, tx)
		}
	}
	for i, err := range pool.addRemotesSync(txs) {
		if err != nil {
			t.Fatalf("tx %d: failed to add transactions: %v", i, err)
		}
	}
	// Check that pre and post validations leave the pool as is
	if pending := pool.pending[accs[0]].Len() + pool.pending[accs[1]].Len(); pending != len(txs) {
		t.Errorf("pending transaction mismatch: have %d, want %d", pending, len(txs))
	}
	if len(pool.queue.addresses()) != 0 {
		t.Errorf("queued accounts mismatch: have %d, want %d", len(pool.queue.addresses()), 0)
	}
	if pool.all.Count() != len(txs) {
		t.Errorf("total transaction mismatch: have %d, want %d", pool.all.Count(), len(txs))
	}
	<-pool.requestReset(nil, nil)
	if pending := pool.pending[accs[0]].Len() + pool.pending[accs[1]].Len(); pending != len(txs) {
		t.Errorf("pending transaction mismatch: have %d, want %d", pending, len(txs))
	}
	if len(pool.queue.addresses()) != 0 {
		t.Errorf("queued accounts mismatch: have %d, want %d", len(pool.queue.addresses()), 0)
	}
	if pool.all.Count() != len(txs) {
		t.Errorf("total transaction mismatch: have %d, want %d", pool.all.Count(), len(txs))
	}
	// Reduce the balance of the account, and check that transactions are reorganised
	for _, addr := range accs {
		testAddBalance(pool, addr, big.NewInt(-105500000000000))
	}
	<-pool.requestReset(nil, nil)

	// The first account's first transaction remains valid, check that subsequent
	// ones are either filtered out, or queued up for later.
	if _, ok := pool.pending[accs[0]].txs.items[txs[0].Nonce()]; !ok {
		t.Errorf("tx %d: valid and funded transaction missing from pending pool: %v", 0, txs[0])
	}
	list, _ := pool.queue.get(accs[0])
	if _, ok := list.txs.items[txs[0].Nonce()]; ok {
		t.Errorf("tx %d: valid and funded transaction present in future queue: %v", 0, txs[0])
	}
	for i, tx := range txs[1:10] {
		if i%2 == 1 {
			if _, ok := pool.pending[accs[0]].txs.items[tx.Nonce()]; ok {
				t.Errorf("tx %d: valid but future transaction present in pending pool: %v", i+1, tx)
			}
			if _, ok := list.txs.items[tx.Nonce()]; !ok {
				t.Errorf("tx %d: valid but future transaction missing from future queue: %v", i+1, tx)
			}
		} else {
			if _, ok := pool.pending[accs[0]].txs.items[tx.Nonce()]; ok {
				t.Errorf("tx %d: out-of-fund transaction present in pending pool: %v", i+1, tx)
			}
			if _, ok := list.txs.items[tx.Nonce()]; ok {
				t.Errorf("tx %d: out-of-fund transaction present in future queue: %v", i+1, tx)
			}
		}
	}
	// The second account's first transaction got invalid, check that all transactions
	// are either filtered out, or queued up for later.
	if pool.pending[accs[1]] != nil {
		t.Errorf("invalidated account still has pending transactions")
	}
	list, _ = pool.queue.get(accs[1])
	for i, tx := range txs[10:] {
		if i%2 == 1 {
			if _, ok := list.txs.items[tx.Nonce()]; !ok {
				t.Errorf("tx %d: valid but future transaction missing from future queue: %v", 100+i, tx)
			}
		} else {
			if _, ok := list.txs.items[tx.Nonce()]; ok {
				t.Errorf("tx %d: out-of-fund transaction present in future queue: %v", 100+i, tx)
			}
		}
	}
	if pool.all.Count() != len(txs)/2 {
		t.Errorf("total transaction mismatch: have %d, want %d", pool.all.Count(), len(txs)/2)
	}
}

// Tests that if the transaction pool has both executable and non-executable
// transactions from an origin account, filling the nonce gap moves all queued
// ones into the pending pool.
func TestGapFilling(t *testing.T) {
	t.Parallel()

	// Create a test account and fund it
	pool, key := setupPool()
	defer pool.Close()

	account := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, account, big.NewInt(90000000000000))

	// Keep track of transaction events to ensure all executables get announced
	events := make(chan core.NewTxsEvent, testTxPoolConfig.AccountQueue+5)
	sub := pool.txFeed.Subscribe(events)
	defer sub.Unsubscribe()

	// Create a pending and a queued transaction with a nonce-gap in between
	pool.addRemotesSync([]*types.Transaction{
		pricedTransaction(0, 100000, big.NewInt(300000000), key),
		pricedTransaction(2, 100000, big.NewInt(300000000), key),
	})
	pending, queued := pool.Stats()
	if pending != 1 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 1)
	}
	if queued != 1 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 1)
	}
	if err := validateEvents(events, 1); err != nil {
		t.Fatalf("original event firing failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
	// Fill the nonce gap and ensure all transactions become pending
	if err := pool.addRemoteSync(pricedTransaction(1, 100000, big.NewInt(300000000), key)); err != nil {
		t.Fatalf("failed to add gapped transaction: %v", err)
	}
	pending, queued = pool.Stats()
	if pending != 3 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 3)
	}
	if queued != 0 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 0)
	}
	if err := validateEvents(events, 2); err != nil {
		t.Fatalf("gap-filling event firing failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// Tests that a transaction that would grow the future queue of a single
// account past AccountQueue is rejected at admission instead of trimmed later.
func TestQueueAccountLimiting(t *testing.T) {
	t.Parallel()

	// Create the pool to test the per-account queue limit enforcement with.
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	blockchain := newTestBlockChain(params.TestChainConfig, 1000000, statedb, new(event.Feed))

	const accountQueue = uint64(4)
	config := testTxPoolConfig
	config.AccountQueue = accountQueue

	pool := New(config, blockchain)
	if err := pool.Init(config.PriceLimit, blockchain.CurrentBlock(), newReserver()); err != nil {
		t.Fatalf("failed to init pool: %v", err)
	}
	defer pool.Close()
	<-pool.initDoneCh

	key, _ := crypto.GenerateKey()
	account := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, account, big.NewInt(300000000000000))

	// Fill the queue up to the limit, every transaction gapped behind nonce 0
	for i := uint64(1); i <= accountQueue; i++ {
		if err := pool.addRemoteSync(pricedTransaction(i, 100000, big.NewInt(300000000), key)); err != nil {
			t.Fatalf("tx %d: failed to add transaction: %v", i, err)
		}
		if len(pool.pending) != 0 {
			t.Errorf("tx %d: pending pool size mismatch: have %d, want %d", i, len(pool.pending), 0)
		}
		if list, _ := pool.queue.get(account); list.Len() != int(i) {
			t.Errorf("tx %d: queue size mismatch: have %d, want %d", i, list.Len(), i)
		}
	}
	// The next gapped transaction is refused and the queue is left untouched
	err := pool.addRemoteSync(pricedTransaction(accountQueue+1, 100000, big.NewInt(300000000), key))
	if !errors.Is(err, txpool.ErrAccountLimitExceeded) {
		t.Fatalf("tx %d: error mismatch: have %v, want %v", accountQueue+1, err, txpool.ErrAccountLimitExceeded)
	}
	if list, _ := pool.queue.get(account); list.Len() != int(accountQueue) {
		t.Errorf("queue size mismatch: have %d, want %d", list.Len(), accountQueue)
	}
	if pool.all.Count() != int(accountQueue) {
		t.Errorf("total transaction mismatch: have %d, want %d", pool.all.Count(), accountQueue)
	}
}

// TestFutureNonceQueued checks that a transaction far ahead of the pending nonce
// is queued rather than rejected, as upstream does; AccountQueue still bounds it.
func TestFutureNonceQueued(t *testing.T) {
	t.Parallel()

	pool, key := setupPool()
	defer pool.Close()
	testAddBalance(pool, crypto.PubkeyToAddress(key.PublicKey), big.NewInt(1_000_000_000_000_000))

	// Well past the 10-nonce window the pool used to enforce.
	if err := pool.addRemoteSync(pricedTransaction(20, 100000, big.NewInt(300000000), key)); err != nil {
		t.Fatalf("future-nonce tx rejected: %v", err)
	}
	if pending, queued := pool.Stats(); pending != 0 || queued != 1 {
		t.Fatalf("pool stats = (%d pending, %d queued), want (0, 1)", pending, queued)
	}
}

// TestOutOfOrderDeliveryPromotesAll pins the #3056 scenario: propagation is
// announce-once and a rejected hash is never offered again, so a burst from
// one sender must end up pending whatever order it arrives in. With the old
// 10-nonce window, the highest nonces were rejected for good and left a
// permanent gap.
func TestOutOfOrderDeliveryPromotesAll(t *testing.T) {
	t.Parallel()

	const count = 20
	price := big.NewInt(300000000)

	t.Run("ordinary", func(t *testing.T) {
		pool, key := setupPool()
		defer pool.Close()
		testAddBalance(pool, crypto.PubkeyToAddress(key.PublicKey), big.NewInt(1_000_000_000_000_000))

		for nonce := count - 1; nonce >= 0; nonce-- {
			if err := pool.addRemoteSync(pricedTransaction(uint64(nonce), 100000, price, key)); err != nil {
				t.Fatalf("tx %d rejected: %v", nonce, err)
			}
		}
		if pending, queued := pool.Stats(); pending != count || queued != 0 {
			t.Fatalf("pool stats = (%d pending, %d queued), want (%d, 0)", pending, queued, count)
		}
	})

	t.Run("special", func(t *testing.T) {
		pool, key := setupPool()
		defer pool.Close()
		pool.SetSigner(func(common.Address) bool { return true })
		testAddBalance(pool, crypto.PubkeyToAddress(key.PublicKey), big.NewInt(1_000_000_000_000_000))

		// Sign txs from a candidate: zero gas price, to the BlockSigners contract.
		for nonce := count - 1; nonce >= 0; nonce-- {
			tx, err := types.SignTx(types.NewTransaction(uint64(nonce), common.BlockSignersBinary, big.NewInt(0), 200000, big.NewInt(0), nil), types.HomesteadSigner{}, key)
			if err != nil {
				t.Fatalf("failed to sign special tx %d: %v", nonce, err)
			}
			if err := pool.addRemoteSync(tx); err != nil {
				t.Fatalf("special tx %d rejected: %v", nonce, err)
			}
		}
		if pending, queued := pool.Stats(); pending != count || queued != 0 {
			t.Fatalf("pool stats = (%d pending, %d queued), want (%d, 0)", pending, queued, count)
		}
	})
}

// Tests that if the transaction count belonging to multiple accounts go above
// some threshold, the higher transactions are dropped to prevent DOS attacks.
//
// This logic should not hold for local transactions, unless the local tracking
// mechanism is disabled.
func TestQueueGlobalLimiting(t *testing.T) {
	t.Parallel()

	// Create the pool to test the limit enforcement with
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	blockchain := newTestBlockChain(params.TestChainConfig, 1000000, statedb, new(event.Feed))

	config := testTxPoolConfig
	config.NoLocals = true
	config.AccountQueue = 1
	config.GlobalQueue = config.AccountQueue*3 - 1 // reduce the queue limits to shorten test time (-1 to make it non divisible)

	pool := New(config, blockchain)
	pool.Init(testTxPoolConfig.PriceLimit, blockchain.CurrentBlock(), newReserver())
	defer pool.Close()

	// Create a number of test accounts and fund them (last one will be the local)
	keys := make([]*ecdsa.PrivateKey, 5)
	for i := 0; i < len(keys); i++ {
		keys[i], _ = crypto.GenerateKey()
		testAddBalance(pool, crypto.PubkeyToAddress(keys[i].PublicKey), big.NewInt(100000000000000))
	}

	// Generate and queue a batch of transactions
	nonces := make(map[common.Address]uint64)

	txs := make(types.Transactions, 0, 3*config.GlobalQueue)
	for len(txs) < cap(txs) {
		key := keys[rand.Intn(len(keys)-1)] // skip adding transactions with the local account
		addr := crypto.PubkeyToAddress(key.PublicKey)

		txs = append(txs, pricedTransaction(nonces[addr]+1, 100000, big.NewInt(300000000), key))
		nonces[addr]++
	}
	// Import the batch and verify that limits have been enforced
	pool.addRemotesSync(txs)

	queued := 0
	for _, addr := range pool.queue.addresses() {
		list, _ := pool.queue.get(addr)
		if list.Len() > int(config.AccountQueue) {
			t.Errorf("addr %x: queued accounts overflown allowance: %d > %d", addr, list.Len(), config.AccountQueue)
		}
		queued += list.Len()
	}
	if queued > int(config.GlobalQueue) {
		t.Fatalf("total transactions overflow allowance: %d > %d", queued, config.GlobalQueue)
	}
}

// Tests that if an account remains idle for a prolonged amount of time, any
// non-executable transactions queued up are dropped to prevent wasting resources
// on shuffling them around.
//
// This logic should not hold for local transactions, unless the local tracking
// mechanism is disabled.
func TestQueueTimeLimiting(t *testing.T) {
	testshort.Skip(t)
	// Keep the interval and lifetime in proportion: the sleeps count
	// intervals, the assertions compare ages against the lifetime
	defer func(old time.Duration) { evictionInterval = old }(evictionInterval)
	evictionInterval = time.Millisecond * 25

	// Create the pool to test the non-expiration enforcement
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	blockchain := newTestBlockChain(params.TestChainConfig, 1000000, statedb, new(event.Feed))

	config := testTxPoolConfig
	config.Lifetime = 250 * time.Millisecond

	pool := New(config, blockchain)
	pool.Init(config.PriceLimit, blockchain.CurrentBlock(), newReserver())
	defer pool.Close()

	// Create a test account to ensure remotes expire
	remote, _ := crypto.GenerateKey()

	testAddBalance(pool, crypto.PubkeyToAddress(remote.PublicKey), big.NewInt(100000000000000))

	// Add the transaction and ensure it is queued up
	if err := pool.addRemote(pricedTransaction(1, 100000, big.NewInt(300000000), remote)); err != nil {
		t.Fatalf("failed to add remote transaction: %v", err)
	}
	pending, queued := pool.Stats()
	if pending != 0 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 0)
	}
	if queued != 1 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 1)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}

	// Allow the eviction interval to run
	time.Sleep(2 * evictionInterval)

	// Transactions should not be evicted from the queue yet since lifetime duration has not passed
	pending, queued = pool.Stats()
	if pending != 0 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 0)
	}
	if queued != 1 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 1)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}

	// Wait a bit for eviction to run and clean up any leftovers, and ensure only the local remains
	time.Sleep(2 * config.Lifetime)

	pending, queued = pool.Stats()
	if pending != 0 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 0)
	}
	if queued != 0 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 0)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}

	// remove current transactions and increase nonce to prepare for a reset and cleanup
	statedb.SetNonce(crypto.PubkeyToAddress(remote.PublicKey), 2, tracing.NonceChangeUnspecified)
	<-pool.requestReset(nil, nil)

	// make sure queue, pending are cleared
	pending, queued = pool.Stats()
	if pending != 0 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 0)
	}
	if queued != 0 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 0)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}

	// Queue gapped transactions
	if err := pool.addRemoteSync(pricedTransaction(4, 100000, big.NewInt(300000000), remote)); err != nil {
		t.Fatalf("failed to add remote transaction: %v", err)
	}
	time.Sleep(5 * evictionInterval) // A half lifetime pass

	// Queue executable transactions, the life cycle should be restarted.
	if err := pool.addRemoteSync(pricedTransaction(2, 100000, big.NewInt(300000000), remote)); err != nil {
		t.Fatalf("failed to add remote transaction: %v", err)
	}
	time.Sleep(6 * evictionInterval)

	// All gapped transactions shouldn't be kicked out
	pending, queued = pool.Stats()
	if pending != 1 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 1)
	}
	if queued != 1 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 1)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}

	// The whole life time pass after last promotion, kick out stale transactions
	time.Sleep(2 * config.Lifetime)
	pending, queued = pool.Stats()
	if pending != 1 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 1)
	}
	if queued != 0 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 0)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// Tests that even if the transaction count belonging to a single account goes
// above some threshold, as long as the transactions are executable, they are
// accepted.
func TestPendingLimiting(t *testing.T) {
	t.Parallel()

	// Create the pool with a low per-account queue limit to verify it does not
	// cap pending transactions.
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	blockchain := newTestBlockChain(params.TestChainConfig, 1000000, statedb, new(event.Feed))

	const accountQueue = uint64(10)
	config := testTxPoolConfig
	config.AccountQueue = accountQueue

	pool := New(config, blockchain)
	if err := pool.Init(config.PriceLimit, blockchain.CurrentBlock(), newReserver()); err != nil {
		t.Fatalf("failed to init pool: %v", err)
	}
	defer pool.Close()
	<-pool.initDoneCh

	key, _ := crypto.GenerateKey()
	account := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, account, big.NewInt(400000000000000))

	// Keep track of transaction events to ensure all executables get announced
	events := make(chan core.NewTxsEvent, accountQueue+1)
	sub := pool.txFeed.Subscribe(events)
	defer sub.Unsubscribe()

	// Keep adding executable transactions: they must all be accepted even though
	// the count exceeds the account queue limit, which only caps non-executable ones.
	for i := uint64(0); i <= accountQueue; i++ {
		if err := pool.addRemoteSync(pricedTransaction(i, 100000, big.NewInt(300000000), key)); err != nil {
			t.Fatalf("tx %d: failed to add transaction: %v", i, err)
		}
		if pool.pending[account].Len() != int(i)+1 {
			t.Errorf("tx %d: pending pool size mismatch: have %d, want %d", i, pool.pending[account].Len(), i+1)
		}
		if len(pool.queue.addresses()) != 0 {
			t.Errorf("tx %d: queue size mismatch: have %d, want %d", i, len(pool.queue.addresses()), 0)
		}
	}
	if pool.all.Count() != int(accountQueue)+1 {
		t.Errorf("total transaction mismatch: have %d, want %d", pool.all.Count(), accountQueue+1)
	}
	if err := validateEvents(events, int(accountQueue)+1); err != nil {
		t.Fatalf("event firing failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// Tests that if the transaction count belonging to multiple accounts go above
// some hard threshold, the higher transactions are dropped to prevent DOS
// attacks.
func TestPendingGlobalLimiting(t *testing.T) {
	t.Parallel()

	// Create the pool to test the limit enforcement with
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	blockchain := newTestBlockChain(params.TestChainConfig, 1000000, statedb, new(event.Feed))

	config := testTxPoolConfig
	config.GlobalSlots = config.AccountSlots * 10

	pool := New(config, blockchain)
	pool.Init(config.PriceLimit, blockchain.CurrentBlock(), newReserver())
	defer pool.Close()

	// Create a number of test accounts and fund them
	keys := make([]*ecdsa.PrivateKey, 5)
	for i := 0; i < len(keys); i++ {
		keys[i], _ = crypto.GenerateKey()
		testAddBalance(pool, crypto.PubkeyToAddress(keys[i].PublicKey), big.NewInt(1000000))
	}
	// Generate and queue a batch of transactions
	nonces := make(map[common.Address]uint64)

	txs := types.Transactions{}
	for _, key := range keys {
		addr := crypto.PubkeyToAddress(key.PublicKey)
		for j := 0; j < int(config.GlobalSlots)/len(keys)*2; j++ {
			txs = append(txs, transaction(nonces[addr], 100000, key))
			nonces[addr]++
		}
	}
	// Import the batch and verify that limits have been enforced
	pool.addRemotesSync(txs)

	pending := 0
	for _, list := range pool.pending {
		pending += list.Len()
	}
	if pending > int(config.GlobalSlots) {
		t.Fatalf("total pending transactions overflow allowance: %d > %d", pending, config.GlobalSlots)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// Tests that a transaction promoted and then evicted by the pending limit in the
// same reorg is not announced. Announcing it would make peers mark the hash as
// known, so an identical re-submission would not be relayed to them later.
func TestPendingLimitEvictedTxsNotAnnounced(t *testing.T) {
	t.Parallel()

	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	blockchain := newTestBlockChain(params.TestChainConfig, 1000000, statedb, new(event.Feed))

	// Small limits keep every nonce within the pool's queued-nonce threshold.
	config := testTxPoolConfig
	config.AccountSlots = 2
	config.GlobalSlots = 10

	pool := New(config, blockchain)
	pool.Init(config.PriceLimit, blockchain.CurrentBlock(), newReserver())
	defer pool.Close()

	events := make(chan core.NewTxsEvent, 1024)
	sub := pool.txFeed.Subscribe(events)
	defer sub.Unsubscribe()

	keys := make([]*ecdsa.PrivateKey, 5)
	for i := 0; i < len(keys); i++ {
		keys[i], _ = crypto.GenerateKey()
		testAddBalance(pool, crypto.PubkeyToAddress(keys[i].PublicKey), big.NewInt(params.Ether))
	}
	// Twice the global pending allowance: every transaction is promoted in the
	// same reorg, and the pending limit then evicts half of them.
	price := big.NewInt(common.DefaultMinGasPrice)
	txs := types.Transactions{}
	for _, key := range keys {
		for j := 0; j < int(config.GlobalSlots)/len(keys)*2; j++ {
			txs = append(txs, pricedTransaction(uint64(j), 100000, price, key))
		}
	}
	for i, err := range pool.addRemotesSync(txs) {
		if err != nil {
			t.Fatalf("transaction %d rejected: %v", i, err)
		}
	}

	var announced []*types.Transaction
	for done := false; !done; {
		select {
		case ev := <-events:
			announced = append(announced, ev.Txs...)
		case <-time.After(200 * time.Millisecond):
			done = true
		}
	}
	pending, _ := pool.Stats()
	if pending >= len(txs) {
		t.Fatalf("pending limit not reached: %d pending of %d added", pending, len(txs))
	}
	for _, tx := range announced {
		if pool.all.Get(tx.Hash()) == nil {
			t.Errorf("announced transaction %x was evicted from the pool", tx.Hash())
		}
	}
	if len(announced) != pending {
		t.Fatalf("announced %d transactions, want the %d left pending", len(announced), pending)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// Test the limit on transaction size is enforced correctly.
// This test verifies every transaction having allowed size
// is added to the pool, and longer transactions are rejected.
func TestAllowedTxSize(t *testing.T) {
	t.Parallel()

	// Create a test account and fund it
	pool, key := setupPool()
	defer pool.Close()

	account := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, account, big.NewInt(1000000000000000000))
	minGasPrice := params.GetMinGasPrice(pool.currentHead.Load().Number, pool.chainconfig)

	// Find the maximum data length for the kind of transaction which will
	// be generated in the pool.addRemoteSync calls below.
	const largeDataLength = txMaxSize - 200 // enough to have a 5 bytes RLP encoding of the data length number
	txWithLargeData := pricedDataTransaction(0, pool.currentHead.Load().GasLimit, minGasPrice, key, largeDataLength)
	maxTxLengthWithoutData := txWithLargeData.Size() - largeDataLength // 103 bytes
	maxTxDataLength := txMaxSize - maxTxLengthWithoutData              // 131072 - 103 = 130969 bytes

	// Try adding a transaction with maximal allowed size
	tx := pricedDataTransaction(0, pool.currentHead.Load().GasLimit, minGasPrice, key, maxTxDataLength)
	if err := pool.addRemoteSync(tx); err != nil {
		t.Fatalf("failed to add transaction of size %d, close to maximal: %v", int(tx.Size()), err)
	}
	// Try adding a transaction with random allowed size
	if err := pool.addRemoteSync(pricedDataTransaction(1, pool.currentHead.Load().GasLimit, minGasPrice, key, uint64(rand.Intn(int(maxTxDataLength+1))))); err != nil {
		t.Fatalf("failed to add transaction of random allowed size: %v", err)
	}
	// Try adding a transaction above maximum size by one
	if err := pool.addRemoteSync(pricedDataTransaction(2, pool.currentHead.Load().GasLimit, minGasPrice, key, maxTxDataLength+1)); err == nil {
		t.Fatalf("expected rejection on slightly oversize transaction")
	}
	// Try adding a transaction above maximum size by more than one
	if err := pool.addRemoteSync(pricedDataTransaction(2, pool.currentHead.Load().GasLimit, minGasPrice, key, maxTxDataLength+1+uint64(rand.Intn(10*txMaxSize)))); err == nil {
		t.Fatalf("expected rejection on oversize transaction")
	}
	// Run some sanity checks on the pool internals
	pending, queued := pool.Stats()
	if pending != 2 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 2)
	}
	if queued != 0 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 0)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// Tests that if transactions start being capped, transactions are also removed from 'all'
func TestCapClearsFromAll(t *testing.T) {
	t.Parallel()

	// Create the pool to test the limit enforcement with
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	blockchain := newTestBlockChain(params.TestChainConfig, 1000000, statedb, new(event.Feed))

	config := testTxPoolConfig
	config.AccountSlots = 2
	config.AccountQueue = 2
	config.GlobalSlots = 8

	pool := New(config, blockchain)
	pool.Init(config.PriceLimit, blockchain.CurrentBlock(), newReserver())
	defer pool.Close()

	// Create a number of test accounts and fund them
	key, _ := crypto.GenerateKey()
	addr := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, addr, big.NewInt(1000000))

	txs := types.Transactions{}
	for j := 0; j < int(config.GlobalSlots)*2; j++ {
		txs = append(txs, transaction(uint64(j), 100000, key))
	}
	// Import the batch and verify that limits have been enforced
	pool.AddRemotes(txs)
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// Tests that if the transaction count belonging to multiple accounts go above
// some hard threshold, if they are under the minimum guaranteed slot count then
// the transactions are still kept.
func TestPendingMinimumAllowance(t *testing.T) {
	t.Parallel()

	// Create the pool to test the limit enforcement with
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	blockchain := newTestBlockChain(params.TestChainConfig, 1000000, statedb, new(event.Feed))

	config := testTxPoolConfig
	config.AccountSlots = 5
	config.GlobalSlots = 1

	pool := New(config, blockchain)
	pool.Init(config.PriceLimit, blockchain.CurrentBlock(), newReserver())
	defer pool.Close()

	// Create a number of test accounts and fund them
	keys := make([]*ecdsa.PrivateKey, 5)
	for i := 0; i < len(keys); i++ {
		keys[i], _ = crypto.GenerateKey()
		testAddBalance(pool, crypto.PubkeyToAddress(keys[i].PublicKey), big.NewInt(1000000))
	}
	// Generate and queue a batch of transactions
	nonces := make(map[common.Address]uint64)

	txs := types.Transactions{}
	for _, key := range keys {
		addr := crypto.PubkeyToAddress(key.PublicKey)
		for j := 0; j < int(config.AccountSlots)*2; j++ {
			txs = append(txs, transaction(nonces[addr], 100000, key))
			nonces[addr]++
		}
	}
	// Import the batch and verify that limits have been enforced
	pool.addRemotesSync(txs)

	for addr, list := range pool.pending {
		if list.Len() != int(config.AccountSlots) {
			t.Errorf("addr %x: total pending transactions mismatch: have %d, want %d", addr, list.Len(), config.AccountSlots)
		}
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// Tests that setting the transaction pool gas price to a higher value correctly
// discards everything cheaper than that and moves any gapped transactions back
// from the pending pool to the queue.
//
// Note, local transactions are never allowed to be dropped.
func TestRepricing(t *testing.T) {
	t.Parallel()

	// Create the pool to test the pricing enforcement with
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	blockchain := newTestBlockChain(params.TestChainConfig, 1000000, statedb, new(event.Feed))

	pool := New(testTxPoolConfig, blockchain)
	pool.Init(testTxPoolConfig.PriceLimit, blockchain.CurrentBlock(), newReserver())
	defer pool.Close()

	// Keep track of transaction events to ensure all executables get announced
	events := make(chan core.NewTxsEvent, 32)
	sub := pool.txFeed.Subscribe(events)
	defer sub.Unsubscribe()

	// Create a number of test accounts and fund them
	keys := make([]*ecdsa.PrivateKey, 3)
	for i := 0; i < len(keys); i++ {
		keys[i], _ = crypto.GenerateKey()
		testAddBalance(pool, crypto.PubkeyToAddress(keys[i].PublicKey), big.NewInt(200000000000000))
	}
	// Generate and queue a batch of transactions, both pending and queued
	txs := types.Transactions{}

	txs = append(txs, pricedTransaction(0, 100000, big.NewInt(500000000), keys[0]))
	txs = append(txs, pricedTransaction(1, 100000, big.NewInt(250000000), keys[0]))
	txs = append(txs, pricedTransaction(2, 100000, big.NewInt(500000000), keys[0]))

	txs = append(txs, pricedTransaction(0, 100000, big.NewInt(250000000), keys[1]))
	txs = append(txs, pricedTransaction(1, 100000, big.NewInt(500000000), keys[1]))
	txs = append(txs, pricedTransaction(2, 100000, big.NewInt(500000000), keys[1]))

	txs = append(txs, pricedTransaction(1, 100000, big.NewInt(500000000), keys[2]))
	txs = append(txs, pricedTransaction(2, 100000, big.NewInt(250000000), keys[2]))
	txs = append(txs, pricedTransaction(3, 100000, big.NewInt(500000000), keys[2]))

	// Import the batch and that both pending and queued transactions match up
	pool.addRemotesSync(txs)

	pending, queued := pool.Stats()
	if pending != 6 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 6)
	}
	if queued != 3 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 3)
	}
	if err := validateEvents(events, 6); err != nil {
		t.Fatalf("original event firing failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
	// Reprice the pool and check that underpriced transactions get dropped
	pool.SetGasTip(big.NewInt(500000000))

	pending, queued = pool.Stats()
	if pending != 1 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 1)
	}
	if queued != 5 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 5)
	}
	if err := validateEvents(events, 0); err != nil {
		t.Fatalf("reprice event firing failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
	// Check that we can't add the old transactions back
	if err := pool.addRemote(pricedTransaction(1, 100000, big.NewInt(250000000), keys[0])); !errors.Is(err, txpool.ErrTxGasPriceTooLow) {
		t.Fatalf("adding underpriced pending transaction error mismatch: have %v, want %v", err, txpool.ErrTxGasPriceTooLow)
	}
	if err := pool.addRemote(pricedTransaction(0, 100000, big.NewInt(250000000), keys[1])); !errors.Is(err, txpool.ErrTxGasPriceTooLow) {
		t.Fatalf("adding underpriced pending transaction error mismatch: have %v, want %v", err, txpool.ErrTxGasPriceTooLow)
	}
	if err := pool.addRemote(pricedTransaction(2, 100000, big.NewInt(250000000), keys[2])); !errors.Is(err, txpool.ErrTxGasPriceTooLow) {
		t.Fatalf("adding underpriced queued transaction error mismatch: have %v, want %v", err, txpool.ErrTxGasPriceTooLow)
	}
	if err := validateEvents(events, 0); err != nil {
		t.Fatalf("post-reprice event firing failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
	// we can fill gaps with properly priced transactions
	if err := pool.addRemote(pricedTransaction(1, 100000, big.NewInt(500000000), keys[0])); err != nil {
		t.Fatalf("failed to add pending transaction: %v", err)
	}
	if err := pool.addRemote(pricedTransaction(0, 100000, big.NewInt(500000000), keys[1])); err != nil {
		t.Fatalf("failed to add pending transaction: %v", err)
	}
	if err := pool.addRemoteSync(pricedTransaction(2, 100000, big.NewInt(500000000), keys[2])); err != nil {
		t.Fatalf("failed to add queued transaction: %v", err)
	}
	if err := validateEvents(events, 5); err != nil {
		t.Fatalf("post-reprice event firing failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// TestMinGasPriceEnforced tests min gas price enforced.
func TestMinGasPriceEnforced(t *testing.T) {
	t.Parallel()

	// Create the pool to test the pricing enforcement with
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	blockchain := newTestBlockChain(eip1559Config, 10000000, statedb, new(event.Feed))

	txPoolConfig := DefaultConfig
	txPoolConfig.NoLocals = true
	pool := New(txPoolConfig, blockchain)
	pool.Init(txPoolConfig.PriceLimit, blockchain.CurrentBlock(), newReserver())
	defer pool.Close()

	key, _ := crypto.GenerateKey()
	testAddBalance(pool, crypto.PubkeyToAddress(key.PublicKey), big.NewInt(1_000_000_000_000_000_000))

	minGasPrice := params.GetMinGasPrice(blockchain.CurrentBlock().Number, blockchain.Config())
	legacyPrice := new(big.Int).Add(minGasPrice, big.NewInt(1))
	dynamicTip := new(big.Int).Add(minGasPrice, big.NewInt(1))
	dynamicFeeCap := new(big.Int).Add(minGasPrice, big.NewInt(2))

	tx := pricedTransaction(0, 100000, legacyPrice, key)
	pool.SetGasTip(new(big.Int).Add(legacyPrice, big.NewInt(1)))

	if err := pool.Add([]*types.Transaction{tx}, false)[0]; !errors.Is(err, txpool.ErrTxGasPriceTooLow) {
		t.Fatalf("Min tip not enforced")
	}

	tx = dynamicFeeTx(0, 100000, dynamicFeeCap, dynamicTip, key)
	pool.SetGasTip(new(big.Int).Add(dynamicTip, big.NewInt(1)))

	if err := pool.Add([]*types.Transaction{tx}, true)[0]; !errors.Is(err, txpool.ErrTxGasPriceTooLow) {
		t.Fatalf("Min tip not enforced")
	}
}

// Tests that setting the transaction pool gas price to a higher value correctly
// discards everything cheaper (legacy & dynamic fee) than that and moves any
// gapped transactions back from the pending pool to the queue.
//
// Note, local transactions are never allowed to be dropped.
func TestRepricingDynamicFee(t *testing.T) {
	t.Parallel()

	// Create the pool to test the pricing enforcement with
	pool, _ := setupPoolWithConfig(eip1559Config)
	defer pool.Close()

	// Keep track of transaction events to ensure all executables get announced
	events := make(chan core.NewTxsEvent, 32)
	sub := pool.txFeed.Subscribe(events)
	defer sub.Unsubscribe()

	// Create a number of test accounts and fund them
	keys := make([]*ecdsa.PrivateKey, 4)
	for i := 0; i < len(keys); i++ {
		keys[i], _ = crypto.GenerateKey()
		testAddBalance(pool, crypto.PubkeyToAddress(keys[i].PublicKey), big.NewInt(200000000000000))
	}
	// Generate and queue a batch of transactions, both pending and queued
	txs := types.Transactions{}

	txs = append(txs, pricedTransaction(0, 100000, big.NewInt(350000000), keys[0]))
	txs = append(txs, pricedTransaction(1, 100000, big.NewInt(300000000), keys[0]))
	txs = append(txs, pricedTransaction(2, 100000, big.NewInt(350000000), keys[0]))

	txs = append(txs, dynamicFeeTx(0, 100000, big.NewInt(350000000), big.NewInt(300000000), keys[1]))
	txs = append(txs, dynamicFeeTx(1, 100000, big.NewInt(400000000), big.NewInt(350000000), keys[1]))
	txs = append(txs, dynamicFeeTx(2, 100000, big.NewInt(400000000), big.NewInt(350000000), keys[1]))

	txs = append(txs, dynamicFeeTx(1, 100000, big.NewInt(350000000), big.NewInt(350000000), keys[2]))
	txs = append(txs, dynamicFeeTx(2, 100000, big.NewInt(300000000), big.NewInt(300000000), keys[2]))
	txs = append(txs, dynamicFeeTx(3, 100000, big.NewInt(350000000), big.NewInt(350000000), keys[2]))

	// Import the batch and that both pending and queued transactions match up
	pool.addRemotesSync(txs)

	pending, queued := pool.Stats()
	if pending != 6 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 6)
	}
	if queued != 3 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 3)
	}
	if err := validateEvents(events, 6); err != nil {
		t.Fatalf("original event firing failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
	// Reprice the pool and check that underpriced transactions get dropped
	pool.SetGasTip(big.NewInt(350000000))

	pending, queued = pool.Stats()
	if pending != 1 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 1)
	}
	if queued != 5 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 5)
	}
	if err := validateEvents(events, 0); err != nil {
		t.Fatalf("reprice event firing failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
	// Check that we can't add the old transactions back
	tx := pricedTransaction(1, 100000, big.NewInt(300000000), keys[0])
	if err := pool.addRemote(tx); !errors.Is(err, txpool.ErrTxGasPriceTooLow) {
		t.Fatalf("adding underpriced pending transaction error mismatch: have %v, want %v", err, txpool.ErrTxGasPriceTooLow)
	}
	tx = dynamicFeeTx(0, 100000, big.NewInt(350000000), big.NewInt(300000000), keys[1])
	if err := pool.addRemote(tx); !errors.Is(err, txpool.ErrTxGasPriceTooLow) {
		t.Fatalf("adding underpriced pending transaction error mismatch: have %v, want %v", err, txpool.ErrTxGasPriceTooLow)
	}
	tx = dynamicFeeTx(2, 100000, big.NewInt(300000000), big.NewInt(300000000), keys[2])
	if err := pool.addRemote(tx); !errors.Is(err, txpool.ErrTxGasPriceTooLow) {
		t.Fatalf("adding underpriced queued transaction error mismatch: have %v, want %v", err, txpool.ErrTxGasPriceTooLow)
	}
	if err := validateEvents(events, 0); err != nil {
		t.Fatalf("post-reprice event firing failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}

	// And we can fill gaps with properly priced transactions
	tx = pricedTransaction(1, 100000, big.NewInt(350000000), keys[0])
	if err := pool.addRemote(tx); err != nil {
		t.Fatalf("failed to add pending transaction: %v", err)
	}
	tx = dynamicFeeTx(0, 100000, big.NewInt(400000000), big.NewInt(350000000), keys[1])
	if err := pool.addRemote(tx); err != nil {
		t.Fatalf("failed to add pending transaction: %v", err)
	}
	tx = dynamicFeeTx(2, 100000, big.NewInt(350000000), big.NewInt(350000000), keys[2])
	if err := pool.addRemoteSync(tx); err != nil {
		t.Fatalf("failed to add queued transaction: %v", err)
	}
	if err := validateEvents(events, 5); err != nil {
		t.Fatalf("post-reprice event firing failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// Tests that when the pool reaches its global transaction limit, underpriced
// transactions are gradually shifted out for more expensive ones and any gapped
// pending transactions are moved into the queue.
//
// Note, local transactions are never allowed to be dropped.
func TestUnderpricing(t *testing.T) {
	t.Parallel()

	// Create the pool to test the pricing enforcement with
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	blockchain := newTestBlockChain(params.TestChainConfig, 1000000, statedb, new(event.Feed))

	config := testTxPoolConfig
	config.GlobalSlots = 2
	config.GlobalQueue = 2

	pool := New(config, blockchain)
	pool.Init(config.PriceLimit, blockchain.CurrentBlock(), newReserver())
	defer pool.Close()

	// Keep track of transaction events to ensure all executables get announced
	events := make(chan core.NewTxsEvent, 32)
	sub := pool.txFeed.Subscribe(events)
	defer sub.Unsubscribe()

	// Create a number of test accounts and fund them
	keys := make([]*ecdsa.PrivateKey, 5)
	for i := 0; i < len(keys); i++ {
		keys[i], _ = crypto.GenerateKey()
		testAddBalance(pool, crypto.PubkeyToAddress(keys[i].PublicKey), big.NewInt(6000000000000000))
	}
	// Generate and queue a batch of transactions, both pending and queued
	txs := types.Transactions{}

	txs = append(txs, pricedTransaction(0, 100000, big.NewInt(250000000), keys[0])) // pending
	txs = append(txs, pricedTransaction(1, 100000, big.NewInt(500000000), keys[0])) // pending
	txs = append(txs, pricedTransaction(0, 100000, big.NewInt(250000000), keys[2])) // pending

	txs = append(txs, pricedTransaction(1, 100000, big.NewInt(250000000), keys[1])) // queued
	// Import the batch and that both pending and queued transactions match up
	pool.addRemotesSync(txs)

	pending, queued := pool.Stats()
	if pending != 3 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 3)
	}
	if queued != 1 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 1)
	}
	if err := validateEvents(events, 3); err != nil {
		t.Fatalf("original event firing failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
	// Ensure that adding an underpriced transaction on block limit fails
	if err := pool.addRemoteSync(pricedTransaction(0, 100000, big.NewInt(250000000), keys[1])); !errors.Is(err, txpool.ErrUnderpriced) {
		t.Fatalf("adding underpriced pending transaction error mismatch: have %v, want %v", err, txpool.ErrUnderpriced)
	}
	// Replace a future transaction with a future transaction
	if err := pool.addRemoteSync(pricedTransaction(1, 100000, big.NewInt(500000000), keys[1])); err != nil { // +K1:1 => -K1:1 => Pend K0:0, K0:1, K2:0; Que K1:1
		t.Fatalf("failed to add well priced transaction: %v", err)
	}
	// Ensure that adding high priced transactions drops cheap ones, but not own
	if err := pool.addRemoteSync(pricedTransaction(0, 100000, big.NewInt(750000000), keys[1])); err != nil { // +K1:0 => -K1:1 => Pend K0:0, K0:1, K1:0, K2:0; Que -
		t.Fatalf("failed to add well priced transaction: %v", err)
	}
	if err := pool.addRemoteSync(pricedTransaction(2, 100000, big.NewInt(1000000000), keys[1])); err != nil { // +K1:2 => -K0:0 => Pend K1:0, K2:0; Que K0:1 K1:2
		t.Fatalf("failed to add well priced transaction: %v", err)
	}
	if err := pool.addRemoteSync(pricedTransaction(3, 100000, big.NewInt(1250000000), keys[1])); err != nil { // +K1:3 => -K0:1 => Pend K1:0, K2:0; Que K1:2 K1:3
		t.Fatalf("failed to add well priced transaction: %v", err)
	}
	// Ensure nonce continuity for key[1] before the future-replacement assertion.
	if err := pool.addRemoteSync(pricedTransaction(1, 100000, big.NewInt(1500000000), keys[1])); err != nil {
		t.Fatalf("failed to restore contiguous pending set: %v", err)
	}
	// Ensure that replacing a pending transaction with a future transaction fails
	if err := pool.addRemoteSync(pricedTransaction(5, 100000, big.NewInt(1750000000), keys[1])); !errors.Is(err, ErrFutureReplacePending) {
		t.Fatalf("adding future replace transaction error mismatch: have %v, want %v", err, ErrFutureReplacePending)
	}
	pending, queued = pool.Stats()
	if pending != 4 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 4)
	}
	if queued != 0 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 0)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// Tests that more expensive transactions push out cheap ones from the pool, but
// without producing instability by creating gaps that start jumping transactions
// back and forth between queued/pending.
func TestStableUnderpricing(t *testing.T) {
	t.Parallel()

	// Create the pool to test the pricing enforcement with
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	blockchain := newTestBlockChain(params.TestChainConfig, 1000000, statedb, new(event.Feed))

	config := testTxPoolConfig
	config.GlobalSlots = common.LimitThresholdNonceInQueue
	config.GlobalQueue = 0
	config.AccountSlots = config.GlobalSlots - 1

	pool := New(config, blockchain)
	pool.Init(config.PriceLimit, blockchain.CurrentBlock(), newReserver())
	defer pool.Close()

	// Keep track of transaction events to ensure all executables get announced
	events := make(chan core.NewTxsEvent, 32)
	sub := pool.txFeed.Subscribe(events)
	defer sub.Unsubscribe()

	// Create a number of test accounts and fund them
	keys := make([]*ecdsa.PrivateKey, 2)
	for i := 0; i < len(keys); i++ {
		keys[i], _ = crypto.GenerateKey()
		testAddBalance(pool, crypto.PubkeyToAddress(keys[i].PublicKey), big.NewInt(400000000000000))
	}
	// Fill up the entire queue with the same transaction price points
	txs := types.Transactions{}
	for i := uint64(0); i < config.GlobalSlots; i++ {
		txs = append(txs, pricedTransaction(i, 100000, big.NewInt(300000000), keys[0]))
	}
	pool.addRemotesSync(txs)

	pending, queued := pool.Stats()
	if pending != int(config.GlobalSlots) {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, config.GlobalSlots)
	}
	if queued != 0 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 0)
	}
	if err := validateEvents(events, int(config.GlobalSlots)); err != nil {
		t.Fatalf("original event firing failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
	// Ensure that adding high priced transactions drops a cheap, but doesn't produce a gap
	if err := pool.addRemoteSync(pricedTransaction(0, 100000, big.NewInt(350000000), keys[1])); err != nil {
		t.Fatalf("failed to add well priced transaction: %v", err)
	}
	pending, queued = pool.Stats()
	if pending != int(config.GlobalSlots) {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, config.GlobalSlots)
	}
	if queued != 0 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 0)
	}
	if err := validateEvents(events, 1); err != nil {
		t.Fatalf("additional event firing failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// Tests that when the pool reaches its global transaction limit, underpriced
// transactions (legacy & dynamic fee) are gradually shifted out for more
// expensive ones and any gapped pending transactions are moved into the queue.
func TestUnderpricingDynamicFee(t *testing.T) {
	t.Parallel()

	pool, _ := setupPoolWithConfig(eip1559Config)
	defer pool.Close()

	pool.config.GlobalSlots = 2
	pool.config.GlobalQueue = 2

	// Keep track of transaction events to ensure all executables get announced
	events := make(chan core.NewTxsEvent, 32)
	sub := pool.txFeed.Subscribe(events)
	defer sub.Unsubscribe()

	// Create a number of test accounts and fund them
	keys := make([]*ecdsa.PrivateKey, 4)
	for i := 0; i < len(keys); i++ {
		keys[i], _ = crypto.GenerateKey()
		testAddBalance(pool, crypto.PubkeyToAddress(keys[i].PublicKey), big.NewInt(200000000000000))
	}

	// Generate and queue a batch of transactions, both pending and queued
	txs := types.Transactions{}

	txs = append(txs, dynamicFeeTx(0, 100000, big.NewInt(270000000), big.NewInt(260000000), keys[0])) // pending
	txs = append(txs, pricedTransaction(1, 100000, big.NewInt(260000000), keys[0]))                   // pending
	txs = append(txs, dynamicFeeTx(1, 100000, big.NewInt(260000000), big.NewInt(250000000), keys[1])) // queued
	txs = append(txs, dynamicFeeTx(0, 100000, big.NewInt(260000000), big.NewInt(250000000), keys[2])) // pending

	// Import the batch and that both pending and queued transactions match up
	pool.addRemotesSync(txs) // Pend K0:0, K0:1; Que K1:1

	pending, queued := pool.Stats()
	if pending != 3 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 3)
	}
	if queued != 1 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 1)
	}
	if err := validateEvents(events, 3); err != nil {
		t.Fatalf("original event firing failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}

	// Ensure that adding an underpriced transaction fails
	tx := dynamicFeeTx(0, 100000, big.NewInt(260000000), big.NewInt(250000000), keys[1])
	if err := pool.addRemoteSync(tx); !errors.Is(err, txpool.ErrUnderpriced) { // Pend K0:0, K0:1, K2:0; Que K1:1
		t.Fatalf("adding underpriced pending transaction error mismatch: have %v, want %v", err, txpool.ErrUnderpriced)
	}

	// Ensure that adding high priced transactions drops cheap ones, but not own
	tx = pricedTransaction(0, 100000, big.NewInt(260000000), keys[1])
	if err := pool.addRemoteSync(tx); err != nil { // +K1:0, -K1:1 => Pend K0:0, K0:1, K1:0, K2:0; Que -
		t.Fatalf("failed to add well priced transaction: %v", err)
	}

	tx = pricedTransaction(1, 100000, big.NewInt(270000000), keys[1])
	if err := pool.addRemoteSync(tx); err != nil { // +K1:2, -K0:1 => Pend K0:0 K1:0, K2:0; Que K1:2
		t.Fatalf("failed to add well priced transaction: %v", err)
	}
	tx = dynamicFeeTx(2, 100000, big.NewInt(280000000), big.NewInt(250000000), keys[1])
	if err := pool.addRemoteSync(tx); err != nil { // +K1:3, -K1:0 => Pend K0:0 K2:0; Que K1:2 K1:3
		t.Fatalf("failed to add well priced transaction: %v", err)
	}
	pending, queued = pool.Stats()
	if pending != 4 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 4)
	}
	if queued != 0 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 0)
	}
	if err := validateEvents(events, 3); err != nil {
		t.Fatalf("additional event firing failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// Tests whether highest fee cap transaction is retained after a batch of high effective
// tip transactions are added and vice versa
func TestDualHeapEviction(t *testing.T) {
	t.Parallel()

	pool, _ := setupPoolWithConfig(eip1559Config)
	defer pool.Close()

	pool.config.GlobalSlots = 10
	pool.config.GlobalQueue = 10

	var (
		highTip, highCap *types.Transaction
		baseFee          int
	)

	check := func(tx *types.Transaction, name string) {
		if pool.all.Get(tx.Hash()) == nil {
			t.Fatalf("highest %s transaction evicted from the pool", name)
		}
	}

	add := func(urgent bool) {
		for i := 0; i < 20; i++ {
			var tx *types.Transaction
			// Create a test accounts and fund it
			key, _ := crypto.GenerateKey()
			testAddBalance(pool, crypto.PubkeyToAddress(key.PublicKey), big.NewInt(100000000000000))
			if urgent {
				tx = dynamicFeeTx(0, 100000, big.NewInt(int64(250000000+baseFee+1+i)), big.NewInt(int64(250000000+1+i)), key)
				highTip = tx
			} else {
				tx = dynamicFeeTx(0, 100000, big.NewInt(int64(250000000+baseFee+200+i)), big.NewInt(250000000), key)
				highCap = tx
			}
			pool.addRemotesSync([]*types.Transaction{tx})
		}
		pending, queued := pool.Stats()
		if pending+queued != 20 {
			t.Fatalf("transaction count mismatch: have %d, want %d", pending+queued, 20)
		}
	}

	add(false)
	for baseFee = 0; baseFee <= 1000; baseFee += 100 {
		pool.priced.SetBaseFee(big.NewInt(int64(baseFee)))
		add(true)
		check(highCap, "fee cap")
		add(false)
		check(highTip, "effective tip")
	}

	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// Tests that the pool rejects duplicate transactions.
func TestDeduplication(t *testing.T) {
	t.Parallel()

	// Create the pool to test the pricing enforcement with
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	blockchain := newTestBlockChain(params.TestChainConfig, 1000000, statedb, new(event.Feed))

	pool := New(testTxPoolConfig, blockchain)
	pool.Init(testTxPoolConfig.PriceLimit, blockchain.CurrentBlock(), newReserver())
	defer pool.Close()

	// Create a test account to add transactions with
	key, _ := crypto.GenerateKey()
	testAddBalance(pool, crypto.PubkeyToAddress(key.PublicKey), big.NewInt(300000000000000))

	// Create a batch of transactions and add a few of them
	txs := make([]*types.Transaction, common.LimitThresholdNonceInQueue)
	for i := 0; i < len(txs); i++ {
		txs[i] = pricedTransaction(uint64(i), 100000, big.NewInt(300000000), key)
	}
	var firsts []*types.Transaction
	for i := 0; i < len(txs); i += 2 {
		firsts = append(firsts, txs[i])
	}
	errs := pool.addRemotesSync(firsts)
	if len(errs) != len(firsts) {
		t.Fatalf("first add mismatching result count: have %d, want %d", len(errs), len(firsts))
	}
	for i, err := range errs {
		if err != nil {
			t.Errorf("add %d failed: %v", i, err)
		}
	}
	pending, queued := pool.Stats()
	if pending != 1 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 1)
	}
	if queued != len(txs)/2-1 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, len(txs)/2-1)
	}
	// Try to add all of them now and ensure previous ones error out as knowns
	errs = pool.addRemotesSync(txs)
	if len(errs) != len(txs) {
		t.Fatalf("all add mismatching result count: have %d, want %d", len(errs), len(txs))
	}
	for i, err := range errs {
		if i%2 == 0 && err == nil {
			t.Errorf("add %d succeeded, should have failed as known", i)
		}
		if i%2 == 1 && err != nil {
			t.Errorf("add %d failed: %v", i, err)
		}
	}
	pending, queued = pool.Stats()
	if pending != len(txs) {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, len(txs))
	}
	if queued != 0 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 0)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// Tests that the pool rejects replacement transactions that don't meet the minimum
// price bump required.
func TestReplacement(t *testing.T) {
	t.Parallel()

	// Create the pool to test the pricing enforcement with
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	blockchain := newTestBlockChain(params.TestChainConfig, 1000000, statedb, new(event.Feed))

	pool := New(testTxPoolConfig, blockchain)
	pool.Init(testTxPoolConfig.PriceLimit, blockchain.CurrentBlock(), newReserver())
	defer pool.Close()

	// Keep track of transaction events to ensure all executables get announced
	events := make(chan core.NewTxsEvent, 32)
	sub := pool.txFeed.Subscribe(events)
	defer sub.Unsubscribe()

	// Create a test account to add transactions with
	key, _ := crypto.GenerateKey()
	testAddBalance(pool, crypto.PubkeyToAddress(key.PublicKey), big.NewInt(500000000000000))

	// Add pending transactions, ensuring the minimum price bump is enforced for replacement (for ultra low prices too)
	price := int64(500000000)
	threshold := (price * (100 + int64(testTxPoolConfig.PriceBump))) / 100

	if err := pool.addRemoteSync(pricedTransaction(0, 100000, big.NewInt(250000000), key)); err != nil {
		t.Fatalf("failed to add original cheap pending transaction: %v", err)
	}
	if err := pool.addRemote(pricedTransaction(0, 100001, big.NewInt(250000000), key)); !errors.Is(err, txpool.ErrReplaceUnderpriced) {
		t.Fatalf("original cheap pending transaction replacement error mismatch: have %v, want %v", err, txpool.ErrReplaceUnderpriced)
	}
	if err := pool.addRemote(pricedTransaction(0, 100000, big.NewInt(300000000), key)); err != nil {
		t.Fatalf("failed to replace original cheap pending transaction: %v", err)
	}
	if err := validateEvents(events, 2); err != nil {
		t.Fatalf("cheap replacement event firing failed: %v", err)
	}

	if err := pool.addRemoteSync(pricedTransaction(0, 100000, big.NewInt(price), key)); err != nil {
		t.Fatalf("failed to add original proper pending transaction: %v", err)
	}
	if err := pool.addRemote(pricedTransaction(0, 100001, big.NewInt(threshold-1), key)); !errors.Is(err, txpool.ErrReplaceUnderpriced) {
		t.Fatalf("original proper pending transaction replacement error mismatch: have %v, want %v", err, txpool.ErrReplaceUnderpriced)
	}
	if err := pool.addRemote(pricedTransaction(0, 100000, big.NewInt(threshold), key)); err != nil {
		t.Fatalf("failed to replace original proper pending transaction: %v", err)
	}
	if err := validateEvents(events, 2); err != nil {
		t.Fatalf("proper replacement event firing failed: %v", err)
	}

	// Add queued transactions, ensuring the minimum price bump is enforced for replacement (for ultra low prices too)
	if err := pool.addRemote(pricedTransaction(2, 100000, big.NewInt(250000000), key)); err != nil {
		t.Fatalf("failed to add original cheap queued transaction: %v", err)
	}
	if err := pool.addRemote(pricedTransaction(2, 100001, big.NewInt(250000000), key)); !errors.Is(err, txpool.ErrReplaceUnderpriced) {
		t.Fatalf("original cheap queued transaction replacement error mismatch: have %v, want %v", err, txpool.ErrReplaceUnderpriced)
	}
	if err := pool.addRemote(pricedTransaction(2, 100000, big.NewInt(300000000), key)); err != nil {
		t.Fatalf("failed to replace original cheap queued transaction: %v", err)
	}

	if err := pool.addRemote(pricedTransaction(2, 100000, big.NewInt(price), key)); err != nil {
		t.Fatalf("failed to add original proper queued transaction: %v", err)
	}
	if err := pool.addRemote(pricedTransaction(2, 100001, big.NewInt(threshold-1), key)); !errors.Is(err, txpool.ErrReplaceUnderpriced) {
		t.Fatalf("original proper queued transaction replacement error mismatch: have %v, want %v", err, txpool.ErrReplaceUnderpriced)
	}
	if err := pool.addRemote(pricedTransaction(2, 100000, big.NewInt(threshold), key)); err != nil {
		t.Fatalf("failed to replace original proper queued transaction: %v", err)
	}

	if err := validateEvents(events, 0); err != nil {
		t.Fatalf("queued replacement event firing failed: %v", err)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// Tests that the pool rejects replacement dynamic fee transactions that don't
// meet the minimum price bump required.
func TestReplacementDynamicFee(t *testing.T) {
	t.Parallel()

	// Create the pool to test the pricing enforcement with
	pool, key := setupPoolWithConfig(eip1559Config)
	defer pool.Close()
	testAddBalance(pool, crypto.PubkeyToAddress(key.PublicKey), big.NewInt(500000000000000))

	// Keep track of transaction events to ensure all executables get announced
	events := make(chan core.NewTxsEvent, 32)
	sub := pool.txFeed.Subscribe(events)
	defer sub.Unsubscribe()

	// Add pending transactions, ensuring the minimum price bump is enforced for replacement (for ultra low prices too)
	gasFeeCap := int64(500000000)
	feeCapThreshold := (gasFeeCap * (100 + int64(testTxPoolConfig.PriceBump))) / 100
	gasTipCap := int64(400000000)
	tipThreshold := (gasTipCap * (100 + int64(testTxPoolConfig.PriceBump))) / 100

	// Run the following identical checks for both the pending and queue pools:
	//	1.  Send initial tx => accept
	//	2.  Don't bump tip or fee cap => discard
	//	3.  Bump both more than min => accept
	//	4.  Check events match expected (2 new executable txs during pending, 0 during queue)
	//	5.  Send new tx with larger tip and gasFeeCap => accept
	//	6.  Bump tip max allowed so it's still underpriced => discard
	//	7.  Bump fee cap max allowed so it's still underpriced => discard
	//	8.  Bump tip min for acceptance => discard
	//	9.  Bump feecap min for acceptance => discard
	//	10. Bump feecap and tip min for acceptance => accept
	//	11. Check events match expected (2 new executable txs during pending, 0 during queue)
	stages := []string{"pending", "queued"}
	for _, stage := range stages {
		// Since state is empty, 0 nonce txs are "executable" and can go
		// into pending immediately. 2 nonce txs are "happed
		nonce := uint64(0)
		if stage == "queued" {
			nonce = 2
		}

		// 1.  Send initial tx => accept
		tx := dynamicFeeTx(nonce, 100000, big.NewInt(300000000), big.NewInt(250000000), key)
		if err := pool.addRemoteSync(tx); err != nil {
			t.Fatalf("failed to add original cheap %s transaction: %v", stage, err)
		}
		// 2.  Don't bump tip or feecap => discard
		tx = dynamicFeeTx(nonce, 100001, big.NewInt(300000000), big.NewInt(250000000), key)
		if err := pool.addRemote(tx); !errors.Is(err, txpool.ErrReplaceUnderpriced) {
			t.Fatalf("original cheap %s transaction replacement error mismatch: have %v, want %v", stage, err, txpool.ErrReplaceUnderpriced)
		}
		// 3.  Bump both more than min => accept
		tx = dynamicFeeTx(nonce, 100000, big.NewInt(350000000), big.NewInt(300000000), key)
		if err := pool.addRemote(tx); err != nil {
			t.Fatalf("failed to replace original cheap %s transaction: %v", stage, err)
		}
		// 4.  Check events match expected (2 new executable txs during pending, 0 during queue)
		count := 2
		if stage == "queued" {
			count = 0
		}
		if err := validateEvents(events, count); err != nil {
			t.Fatalf("cheap %s replacement event firing failed: %v", stage, err)
		}
		// 5.  Send new tx with larger tip and feeCap => accept
		tx = dynamicFeeTx(nonce, 100000, big.NewInt(gasFeeCap), big.NewInt(gasTipCap), key)
		if err := pool.addRemoteSync(tx); err != nil {
			t.Fatalf("failed to add original proper %s transaction: %v", stage, err)
		}

		// 6.  Bump tip max allowed so it's still underpriced => discard
		tx = dynamicFeeTx(nonce, 100000, big.NewInt(gasFeeCap), big.NewInt(tipThreshold-1), key)
		if err := pool.addRemote(tx); !errors.Is(err, txpool.ErrReplaceUnderpriced) {
			t.Fatalf("original proper %s transaction replacement error mismatch: have %v, want %v", stage, err, txpool.ErrReplaceUnderpriced)
		}
		// 7.  Bump fee cap max allowed so it's still underpriced => discard
		tx = dynamicFeeTx(nonce, 100000, big.NewInt(feeCapThreshold-1), big.NewInt(gasTipCap), key)
		if err := pool.addRemote(tx); !errors.Is(err, txpool.ErrReplaceUnderpriced) {
			t.Fatalf("original proper %s transaction replacement error mismatch: have %v, want %v", stage, err, txpool.ErrReplaceUnderpriced)
		}
		// 8.  Bump tip min for acceptance => accept
		tx = dynamicFeeTx(nonce, 100000, big.NewInt(gasFeeCap), big.NewInt(tipThreshold), key)
		if err := pool.addRemote(tx); !errors.Is(err, txpool.ErrReplaceUnderpriced) {
			t.Fatalf("original proper %s transaction replacement error mismatch: have %v, want %v", stage, err, txpool.ErrReplaceUnderpriced)
		}
		// 9.  Bump fee cap min for acceptance => accept
		tx = dynamicFeeTx(nonce, 100000, big.NewInt(feeCapThreshold), big.NewInt(gasTipCap), key)
		if err := pool.addRemote(tx); !errors.Is(err, txpool.ErrReplaceUnderpriced) {
			t.Fatalf("original proper %s transaction replacement error mismatch: have %v, want %v", stage, err, txpool.ErrReplaceUnderpriced)
		}
		// 10. Check events match expected (3 new executable txs during pending, 0 during queue)
		tx = dynamicFeeTx(nonce, 100000, big.NewInt(feeCapThreshold), big.NewInt(tipThreshold), key)
		if err := pool.addRemote(tx); err != nil {
			t.Fatalf("failed to replace original cheap %s transaction: %v", stage, err)
		}
		// 11. Check events match expected (3 new executable txs during pending, 0 during queue)
		count = 2
		if stage == "queued" {
			count = 0
		}
		if err := validateEvents(events, count); err != nil {
			t.Fatalf("replacement %s event firing failed: %v", stage, err)
		}
	}

	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
}

// TestTransactionStatusCheck tests that the pool can correctly retrieve the
// pending status of individual transactions.
func TestStatusCheck(t *testing.T) {
	t.Parallel()

	// Create the pool to test the status retrievals with
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	blockchain := newTestBlockChain(params.TestChainConfig, 1000000, statedb, new(event.Feed))

	pool := New(testTxPoolConfig, blockchain)
	pool.Init(testTxPoolConfig.PriceLimit, blockchain.CurrentBlock(), newReserver())
	defer pool.Close()

	// Create the test accounts to check various transaction statuses with
	keys := make([]*ecdsa.PrivateKey, 3)
	for i := 0; i < len(keys); i++ {
		keys[i], _ = crypto.GenerateKey()
		testAddBalance(pool, crypto.PubkeyToAddress(keys[i].PublicKey), big.NewInt(100000000000000))
	}
	// Generate and queue a batch of transactions, both pending and queued
	txs := types.Transactions{}

	txs = append(txs, pricedTransaction(0, 100000, big.NewInt(300000000), keys[0])) // Pending only
	txs = append(txs, pricedTransaction(0, 100000, big.NewInt(300000000), keys[1])) // Pending and queued
	txs = append(txs, pricedTransaction(2, 100000, big.NewInt(300000000), keys[1]))
	txs = append(txs, pricedTransaction(2, 100000, big.NewInt(300000000), keys[2])) // Queued only

	// Import the transaction and ensure they are correctly added
	pool.addRemotesSync(txs)

	pending, queued := pool.Stats()
	if pending != 2 {
		t.Fatalf("pending transactions mismatched: have %d, want %d", pending, 2)
	}
	if queued != 2 {
		t.Fatalf("queued transactions mismatched: have %d, want %d", queued, 2)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatalf("pool internal state corrupted: %v", err)
	}
	// Retrieve the status of each transaction and validate them
	hashes := make([]common.Hash, len(txs))
	for i, tx := range txs {
		hashes[i] = tx.Hash()
	}
	hashes = append(hashes, common.Hash{})
	expect := []txpool.TxStatus{txpool.TxStatusPending, txpool.TxStatusPending, txpool.TxStatusQueued, txpool.TxStatusQueued, txpool.TxStatusUnknown}

	for i := 0; i < len(hashes); i++ {
		if status := pool.Status(hashes[i]); status != expect[i] {
			t.Errorf("transaction %d: status mismatch: have %v, want %v", i, status, expect[i])
		}
	}
}

// Test the transaction slots consumption is computed correctly
func TestSlotCount(t *testing.T) {
	t.Parallel()

	key, _ := crypto.GenerateKey()

	// Check that an empty transaction consumes a single slot
	smallTx := pricedDataTransaction(0, 0, big.NewInt(0), key, 0)
	if slots := numSlots(smallTx); slots != 1 {
		t.Fatalf("small transactions slot count mismatch: have %d want %d", slots, 1)
	}
	// Check that a large transaction consumes the correct number of slots
	bigTx := pricedDataTransaction(0, 0, big.NewInt(0), key, uint64(10*txSlotSize))
	if slots := numSlots(bigTx); slots != 11 {
		t.Fatalf("big transactions slot count mismatch: have %d want %d", slots, 11)
	}
}

// TestSetCodeTransactions tests a few scenarios regarding the EIP-7702
// SetCodeTx.
func TestSetCodeTransactions(t *testing.T) {
	t.Parallel()

	// Create the pool to test the status retrievals with
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	blockchain := newTestBlockChain(params.MergedTestChainConfig, 1000000, statedb, new(event.Feed))

	pool := New(testTxPoolConfig, blockchain)
	pool.Init(testTxPoolConfig.PriceLimit, blockchain.CurrentBlock(), newReserver())
	defer pool.Close()

	// Create the test accounts
	var (
		keyA, _ = crypto.GenerateKey()
		keyB, _ = crypto.GenerateKey()
		keyC, _ = crypto.GenerateKey()
		addrA   = crypto.PubkeyToAddress(keyA.PublicKey)
		addrB   = crypto.PubkeyToAddress(keyB.PublicKey)
		addrC   = crypto.PubkeyToAddress(keyC.PublicKey)
	)
	testAddBalance(pool, addrA, big.NewInt(params.Ether))
	testAddBalance(pool, addrB, big.NewInt(params.Ether))
	testAddBalance(pool, addrC, big.NewInt(params.Ether))

	minGasPrice := big.NewInt(common.DefaultMinGasPrice)
	minGasFee := uint256.MustFromBig(minGasPrice)
	tripleGasFee := new(uint256.Int).Mul(new(uint256.Int).Set(minGasFee), uint256.NewInt(3))
	legacyReplacePrice := new(big.Int).Mul(minGasPrice, big.NewInt(10))

	for _, tt := range []struct {
		name    string
		pending int
		queued  int
		run     func(string)
	}{
		{
			// Check that only one in-flight transaction is allowed for accounts
			// with delegation set.
			name:    "accept-one-inflight-tx-of-delegated-account",
			pending: 1,
			run: func(name string) {
				aa := common.Address{0xaa, 0xaa}
				statedb.SetCode(addrA, append(types.DelegationPrefix, aa.Bytes()...))
				statedb.SetCode(aa, []byte{byte(vm.ADDRESS), byte(vm.PUSH0), byte(vm.SSTORE)})

				// Send gapped transaction, it should be rejected.
				if err := pool.addRemoteSync(pricedTransaction(2, 100000, minGasPrice, keyA)); !errors.Is(err, ErrOutOfOrderTxFromDelegated) {
					t.Fatalf("%s: error mismatch: want %v, have %v", name, ErrOutOfOrderTxFromDelegated, err)
				}
				// Send transactions. First is accepted, second is rejected.
				if err := pool.addRemoteSync(pricedTransaction(0, 100000, minGasPrice, keyA)); err != nil {
					t.Fatalf("%s: failed to add remote transaction: %v", name, err)
				}
				// Second and further transactions shall be rejected
				if err := pool.addRemoteSync(pricedTransaction(1, 100000, minGasPrice, keyA)); !errors.Is(err, txpool.ErrInflightTxLimitReached) {
					t.Fatalf("%s: error mismatch: want %v, have %v", name, txpool.ErrInflightTxLimitReached, err)
				}
				// Check gapped transaction again.
				if err := pool.addRemoteSync(pricedTransaction(2, 100000, minGasPrice, keyA)); !errors.Is(err, txpool.ErrInflightTxLimitReached) {
					t.Fatalf("%s: error mismatch: want %v, have %v", name, txpool.ErrInflightTxLimitReached, err)
				}
				// Replace by fee.
				if err := pool.addRemoteSync(pricedTransaction(0, 100000, legacyReplacePrice, keyA)); err != nil {
					t.Fatalf("%s: failed to replace with remote transaction: %v", name, err)
				}

				// Reset the delegation, avoid leaking state into the other tests
				statedb.SetCode(addrA, nil)
			},
		},
		{
			// This test is analogous to the previous one, but the delegation is pending
			// instead of set.
			name:    "allow-one-tx-from-pooled-delegation",
			pending: 2,
			run: func(name string) {
				// Create a pending delegation request from B.
				if err := pool.addRemoteSync(setCodeTx(0, keyA, []unsignedAuth{{0, keyB}})); err != nil {
					t.Fatalf("%s: failed to add with remote setcode transaction: %v", name, err)
				}
				// First transaction from B is accepted.
				if err := pool.addRemoteSync(pricedTransaction(0, 100000, minGasPrice, keyB)); err != nil {
					t.Fatalf("%s: failed to add remote transaction: %v", name, err)
				}
				// Second transaction fails due to limit.
				if err := pool.addRemoteSync(pricedTransaction(1, 100000, minGasPrice, keyB)); !errors.Is(err, txpool.ErrInflightTxLimitReached) {
					t.Fatalf("%s: error mismatch: want %v, have %v", name, txpool.ErrInflightTxLimitReached, err)
				}
				// Replace by fee for first transaction from B works.
				if err := pool.addRemoteSync(pricedTransaction(0, 100000, legacyReplacePrice, keyB)); err != nil {
					t.Fatalf("%s: failed to add remote transaction: %v", name, err)
				}
			},
		},
		{
			// This is the symmetric case of the previous one, where the delegation request
			// is received after the transaction. The resulting state shall be the same.
			name:    "accept-authorization-from-sender-of-one-inflight-tx",
			pending: 2,
			run: func(name string) {
				// The first in-flight transaction is accepted.
				if err := pool.addRemoteSync(pricedTransaction(0, 100000, minGasPrice, keyB)); err != nil {
					t.Fatalf("%s: failed to add with pending delegation: %v", name, err)
				}
				// Delegation is accepted.
				if err := pool.addRemoteSync(setCodeTx(0, keyA, []unsignedAuth{{0, keyB}})); err != nil {
					t.Fatalf("%s: failed to add remote transaction: %v", name, err)
				}
				// The second in-flight transaction is rejected.
				if err := pool.addRemoteSync(pricedTransaction(1, 100000, minGasPrice, keyB)); !errors.Is(err, txpool.ErrInflightTxLimitReached) {
					t.Fatalf("%s: error mismatch: want %v, have %v", name, txpool.ErrInflightTxLimitReached, err)
				}
			},
		},
		{
			name:    "reject-authorization-from-sender-with-more-than-one-inflight-tx",
			pending: 2,
			run: func(name string) {
				// Submit two transactions.
				if err := pool.addRemoteSync(pricedTransaction(0, 100000, minGasPrice, keyB)); err != nil {
					t.Fatalf("%s: failed to add with pending delegation: %v", name, err)
				}
				if err := pool.addRemoteSync(pricedTransaction(1, 100000, minGasPrice, keyB)); err != nil {
					t.Fatalf("%s: failed to add with pending delegation: %v", name, err)
				}
				// Delegation rejected since two txs are already in-flight.
				if err := pool.addRemoteSync(setCodeTx(0, keyA, []unsignedAuth{{0, keyB}})); !errors.Is(err, ErrAuthorityReserved) {
					t.Fatalf("%s: error mismatch: want %v, have %v", name, ErrAuthorityReserved, err)
				}
			},
		},
		{
			name:    "allow-setcode-tx-with-pending-authority-tx",
			pending: 2,
			run: func(name string) {
				// Send two transactions where the first has no conflicting delegations and
				// the second should be allowed despite conflicting with the authorities in the first.
				if err := pool.addRemoteSync(setCodeTx(0, keyA, []unsignedAuth{{1, keyC}})); err != nil {
					t.Fatalf("%s: failed to add with remote setcode transaction: %v", name, err)
				}
				if err := pool.addRemoteSync(setCodeTx(0, keyB, []unsignedAuth{{1, keyC}})); err != nil {
					t.Fatalf("%s: failed to add conflicting delegation: %v", name, err)
				}
			},
		},
		{
			name:    "replace-by-fee-setcode-tx",
			pending: 1,
			run: func(name string) {
				if err := pool.addRemoteSync(setCodeTx(0, keyB, []unsignedAuth{{1, keyC}})); err != nil {
					t.Fatalf("%s: failed to add with remote setcode transaction: %v", name, err)
				}
				if err := pool.addRemoteSync(pricedSetCodeTx(0, 1_000_000, tripleGasFee, tripleGasFee, keyB, []unsignedAuth{{0, keyC}})); err != nil {
					t.Fatalf("%s: failed to add with remote setcode transaction: %v", name, err)
				}
			},
		},
		{
			name:    "allow-more-than-one-tx-from-replaced-authority",
			pending: 3,
			run: func(name string) {
				// Send transaction from A with B as an authority.
				if err := pool.addRemoteSync(pricedSetCodeTx(0, 1_000_000, minGasFee, minGasFee, keyA, []unsignedAuth{{0, keyB}})); err != nil {
					t.Fatalf("%s: failed to add with remote setcode transaction: %v", name, err)
				}
				// Replace transaction with another having C as an authority.
				if err := pool.addRemoteSync(pricedSetCodeTx(0, 1_000_000, tripleGasFee, tripleGasFee, keyA, []unsignedAuth{{0, keyC}})); err != nil {
					t.Fatalf("%s: failed to add with remote setcode transaction: %v", name, err)
				}
				// B should not be considred as having an in-flight delegation, so
				// should allow more than one pooled transaction.
				if err := pool.addRemoteSync(pricedTransaction(0, 100000, minGasPrice, keyB)); err != nil {
					t.Fatalf("%s: failed to replace with remote transaction: %v", name, err)
				}
				if err := pool.addRemoteSync(pricedTransaction(1, 100000, minGasPrice, keyB)); err != nil {
					t.Fatalf("%s: failed to replace with remote transaction: %v", name, err)
				}
			},
		},
		{
			// This test is analogous to the previous one, but the the replaced
			// transaction is self-sponsored.
			name:    "allow-tx-from-replaced-self-sponsor-authority",
			pending: 3,
			run: func(name string) {
				// Send transaction from A with A as an authority.
				if err := pool.addRemoteSync(pricedSetCodeTx(0, 1_000_000, minGasFee, minGasFee, keyA, []unsignedAuth{{0, keyA}})); err != nil {
					t.Fatalf("%s: failed to add with remote setcode transaction: %v", name, err)
				}
				// Replace transaction with a transaction with B as an authority.
				if err := pool.addRemoteSync(pricedSetCodeTx(0, 1_000_000, tripleGasFee, tripleGasFee, keyA, []unsignedAuth{{0, keyB}})); err != nil {
					t.Fatalf("%s: failed to add with remote setcode transaction: %v", name, err)
				}
				// The one in-flight transaction limit from A no longer applies, so we
				// can stack a second transaction for the account.
				if err := pool.addRemoteSync(pricedTransaction(1, 100000, legacyReplacePrice, keyA)); err != nil {
					t.Fatalf("%s: failed to replace with remote transaction: %v", name, err)
				}
				// B should still be able to send transactions.
				if err := pool.addRemoteSync(pricedTransaction(0, 100000, legacyReplacePrice, keyB)); err != nil {
					t.Fatalf("%s: failed to replace with remote transaction: %v", name, err)
				}
				// However B still has the limitation to one in-flight transaction.
				if err := pool.addRemoteSync(pricedTransaction(1, 100000, minGasPrice, keyB)); !errors.Is(err, txpool.ErrInflightTxLimitReached) {
					t.Fatalf("%s: error mismatch: want %v, have %v", name, txpool.ErrInflightTxLimitReached, err)
				}
			},
		},
		{
			name:    "replacements-respect-inflight-tx-count",
			pending: 2,
			run: func(name string) {
				// Send transaction from A with B as an authority.
				if err := pool.addRemoteSync(pricedSetCodeTx(0, 1_000_000, minGasFee, minGasFee, keyA, []unsignedAuth{{0, keyB}})); err != nil {
					t.Fatalf("%s: failed to add with remote setcode transaction: %v", name, err)
				}
				// Send two transactions from B. Only the first should be accepted due
				// to in-flight limit.
				if err := pool.addRemoteSync(pricedTransaction(0, 100000, minGasPrice, keyB)); err != nil {
					t.Fatalf("%s: failed to add remote transaction: %v", name, err)
				}
				if err := pool.addRemoteSync(pricedTransaction(1, 100000, minGasPrice, keyB)); !errors.Is(err, txpool.ErrInflightTxLimitReached) {
					t.Fatalf("%s: error mismatch: want %v, have %v", name, txpool.ErrInflightTxLimitReached, err)
				}
				// Replace the in-flight transaction from B.
				if err := pool.addRemoteSync(pricedTransaction(0, 100000, legacyReplacePrice, keyB)); err != nil {
					t.Fatalf("%s: failed to replace with remote transaction: %v", name, err)
				}
				// Ensure the in-flight limit for B is still in place.
				if err := pool.addRemoteSync(pricedTransaction(1, 100000, minGasPrice, keyB)); !errors.Is(err, txpool.ErrInflightTxLimitReached) {
					t.Fatalf("%s: error mismatch: want %v, have %v", name, txpool.ErrInflightTxLimitReached, err)
				}
			},
		},
		{
			// Since multiple authorizations can be pending simultaneously, replacing
			// one of them should not break the one in-flight-transaction limit.
			name:    "track-multiple-conflicting-delegations",
			pending: 3,
			run: func(name string) {
				// Send two setcode txs both with C as an authority.
				if err := pool.addRemoteSync(pricedSetCodeTx(0, 1_000_000, minGasFee, minGasFee, keyA, []unsignedAuth{{0, keyC}})); err != nil {
					t.Fatalf("%s: failed to add with remote setcode transaction: %v", name, err)
				}
				if err := pool.addRemoteSync(pricedSetCodeTx(0, 1_000_000, tripleGasFee, tripleGasFee, keyB, []unsignedAuth{{0, keyC}})); err != nil {
					t.Fatalf("%s: failed to add with remote setcode transaction: %v", name, err)
				}
				// Replace the tx from A with a non-setcode tx.
				if err := pool.addRemoteSync(pricedTransaction(0, 100000, new(big.Int).Set(legacyReplacePrice), keyA)); err != nil {
					t.Fatalf("%s: failed to replace with remote transaction: %v", name, err)
				}
				// Make sure we can only pool one tx from keyC since it is still a
				// pending authority.
				if err := pool.addRemoteSync(pricedTransaction(0, 100000, minGasPrice, keyC)); err != nil {
					t.Fatalf("%s: failed to added single pooled for account with pending delegation: %v", name, err)
				}
				if err, want := pool.addRemoteSync(pricedTransaction(1, 100000, minGasPrice, keyC)), txpool.ErrInflightTxLimitReached; !errors.Is(err, want) {
					t.Fatalf("%s: error mismatch: want %v, have %v", name, want, err)
				}
			},
		},
		{
			name:    "remove-hash-from-authority-tracker",
			pending: 10,
			run: func(name string) {
				var keys []*ecdsa.PrivateKey
				for i := 0; i < 30; i++ {
					key, _ := crypto.GenerateKey()
					keys = append(keys, key)
					addr := crypto.PubkeyToAddress(key.PublicKey)
					testAddBalance(pool, addr, big.NewInt(params.Ether))
				}
				// Create a transactions with 3 unique auths so the lookup's auth map is
				// filled with addresses.
				for i := 0; i < 30; i += 3 {
					if err := pool.addRemoteSync(pricedSetCodeTx(0, 1_000_000, minGasFee, minGasFee, keys[i], []unsignedAuth{{0, keys[i]}, {0, keys[i+1]}, {0, keys[i+2]}})); err != nil {
						t.Fatalf("%s: failed to add with remote setcode transaction: %v", name, err)
					}
				}
				// Replace one of the transactions with a normal transaction so that the
				// original hash is removed from the tracker. The hash should be
				// associated with 3 different authorities.
				if err := pool.addRemoteSync(pricedTransaction(0, 100000, legacyReplacePrice, keys[0])); err != nil {
					t.Fatalf("%s: failed to replace with remote transaction: %v", name, err)
				}
			},
		},
	} {
		tt.run(tt.name)
		pending, queued := pool.Stats()
		if pending != tt.pending {
			t.Fatalf("%s: pending transactions mismatched: have %d, want %d", tt.name, pending, tt.pending)
		}
		if queued != tt.queued {
			t.Fatalf("%s: queued transactions mismatched: have %d, want %d", tt.name, queued, tt.queued)
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatalf("%s: pool internal state corrupted: %v", tt.name, err)
		}
		pool.Clear()
	}
}

// TestSetCodeTransactionsReorg tests set code transactions reorg.
func TestSetCodeTransactionsReorg(t *testing.T) {
	t.Parallel()

	// Create the pool to test the status retrievals with
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	blockchain := newTestBlockChain(params.MergedTestChainConfig, 1000000, statedb, new(event.Feed))

	pool := New(testTxPoolConfig, blockchain)
	pool.Init(testTxPoolConfig.PriceLimit, blockchain.CurrentBlock(), newReserver())
	defer pool.Close()

	// Create the test accounts
	var (
		keyA, _ = crypto.GenerateKey()
		addrA   = crypto.PubkeyToAddress(keyA.PublicKey)
	)
	testAddBalance(pool, addrA, big.NewInt(params.Ether))

	minGasFee := uint256.NewInt(common.DefaultMinGasPrice)
	doubleGasFee := new(uint256.Int).Mul(new(uint256.Int).Set(minGasFee), uint256.NewInt(2))
	legacyPrice := big.NewInt(common.DefaultMinGasPrice * 10)

	// Send an authorization for 0x42
	var authList []types.SetCodeAuthorization
	auth, _ := types.SignSetCode(keyA, types.SetCodeAuthorization{
		ChainID: *uint256.MustFromBig(params.TestChainConfig.ChainID),
		Address: common.Address{0x42},
		Nonce:   0,
	})
	authList = append(authList, auth)
	if err := pool.addRemoteSync(pricedSetCodeTxWithAuth(0, 1_000_000, minGasFee, uint256.NewInt(3), keyA, authList)); err != nil {
		t.Fatalf("failed to add with remote setcode transaction: %v", err)
	}
	// Simulate the chain moving
	blockchain.statedb.SetNonce(addrA, 1, tracing.NonceChangeUnspecified)
	blockchain.statedb.SetCode(addrA, types.AddressToDelegation(auth.Address))
	<-pool.requestReset(nil, nil)
	// Set an authorization for 0x00
	auth, _ = types.SignSetCode(keyA, types.SetCodeAuthorization{
		ChainID: *uint256.MustFromBig(params.TestChainConfig.ChainID),
		Address: common.Address{},
		Nonce:   0,
	})
	authList = append(authList, auth)
	if err := pool.addRemoteSync(pricedSetCodeTxWithAuth(1, 1_000_000, doubleGasFee, uint256.NewInt(3), keyA, authList)); err != nil {
		t.Fatalf("failed to add with remote setcode transaction: %v", err)
	}
	// Try to add a transactions in
	if err := pool.addRemoteSync(pricedTransaction(2, 100000, new(big.Int).Set(legacyPrice), keyA)); !errors.Is(err, txpool.ErrInflightTxLimitReached) {
		t.Fatalf("unexpected error %v, expecting %v", err, txpool.ErrInflightTxLimitReached)
	}
	// Simulate the chain moving
	blockchain.statedb.SetNonce(addrA, 2, tracing.NonceChangeUnspecified)
	blockchain.statedb.SetCode(addrA, nil)
	<-pool.requestReset(nil, nil)
	// Now send two transactions from addrA
	if err := pool.addRemoteSync(pricedTransaction(2, 100000, new(big.Int).Set(legacyPrice), keyA)); err != nil {
		t.Fatalf("failed to added single transaction: %v", err)
	}
	if err := pool.addRemoteSync(pricedTransaction(3, 100000, new(big.Int).Set(legacyPrice), keyA)); err != nil {
		t.Fatalf("failed to added single transaction: %v", err)
	}
}

// Benchmarks the speed of validating the contents of the pending queue of the
// transaction pool.
func BenchmarkPendingDemotion100(b *testing.B) { benchmarkPendingDemotion(b, 100) }

// BenchmarkPendingDemotion1000 benchmarks pending demotion 1000.
func BenchmarkPendingDemotion1000(b *testing.B) { benchmarkPendingDemotion(b, 1000) }

// BenchmarkPendingDemotion10000 benchmarks pending demotion 10000.
func BenchmarkPendingDemotion10000(b *testing.B) { benchmarkPendingDemotion(b, 10000) }

func benchmarkPendingDemotion(b *testing.B, size int) {
	// Add a batch of transactions to a pool one by one
	pool, key := setupPool()
	defer pool.Close()

	account := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, account, big.NewInt(1000000))

	for i := 0; i < size; i++ {
		tx := transaction(uint64(i), 100000, key)
		pool.promoteTx(account, tx.Hash(), tx)
	}
	// Benchmark the speed of pool validation
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pool.demoteUnexecutables()
	}
}

// Benchmarks the speed of scheduling the contents of the future queue of the
// transaction pool.
func BenchmarkFuturePromotion100(b *testing.B) { benchmarkFuturePromotion(b, 100) }

// BenchmarkFuturePromotion1000 benchmarks future promotion 1000.
func BenchmarkFuturePromotion1000(b *testing.B) { benchmarkFuturePromotion(b, 1000) }

// BenchmarkFuturePromotion10000 benchmarks future promotion 10000.
func BenchmarkFuturePromotion10000(b *testing.B) { benchmarkFuturePromotion(b, 10000) }

func benchmarkFuturePromotion(b *testing.B, size int) {
	// Add a batch of transactions to a pool one by one
	pool, key := setupPool()
	defer pool.Close()

	account := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, account, big.NewInt(1000000))

	for i := 0; i < size; i++ {
		tx := transaction(uint64(1+i), 100000, key)
		pool.enqueueTx(tx.Hash(), tx, true)
	}
	// Benchmark the speed of pool validation
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pool.promoteExecutables(nil)
	}
}

// Benchmarks the speed of batched transaction insertion.
func BenchmarkBatchInsert100(b *testing.B) { benchmarkBatchInsert(b, 100) }

// BenchmarkBatchInsert1000 benchmarks batch insert 1000.
func BenchmarkBatchInsert1000(b *testing.B) { benchmarkBatchInsert(b, 1000) }

// BenchmarkBatchInsert10000 benchmarks batch insert 10000.
func BenchmarkBatchInsert10000(b *testing.B) { benchmarkBatchInsert(b, 10000) }

func benchmarkBatchInsert(b *testing.B, size int) {
	// Generate a batch of transactions to enqueue into the pool
	pool, key := setupPool()
	defer pool.Close()

	account := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, account, big.NewInt(1000000000000000000))

	batches := make([]types.Transactions, b.N)
	for i := 0; i < b.N; i++ {
		batches[i] = make(types.Transactions, size)
		for j := 0; j < size; j++ {
			batches[i][j] = transaction(uint64(size*i+j), 100000, key)
		}
	}
	// Benchmark importing the transactions into the queue
	b.ResetTimer()
	for _, batch := range batches {
		pool.AddRemotes(batch)
	}
}

// Benchmarks the speed of batch transaction insertion in case of multiple accounts.
func BenchmarkMultiAccountBatchInsert(b *testing.B) {
	// Generate a batch of transactions to enqueue into the pool
	pool, _ := setupPool()
	defer pool.Close()
	b.ReportAllocs()
	batches := make(types.Transactions, b.N)
	for i := 0; i < b.N; i++ {
		key, _ := crypto.GenerateKey()
		account := crypto.PubkeyToAddress(key.PublicKey)
		pool.currentState.AddBalance(account, big.NewInt(1000000), tracing.BalanceChangeUnspecified)
		tx := transaction(uint64(0), 100000, key)
		batches[i] = tx
	}
	// Benchmark importing the transactions into the queue
	b.ResetTimer()
	for _, tx := range batches {
		pool.addRemotesSync([]*types.Transaction{tx})
	}
}

// TestPendingMinTipThreshold tests pending min tip threshold.
func TestPendingMinTipThreshold(t *testing.T) {
	t.Parallel()

	pool, key := setupPool()
	defer pool.Close()

	addr := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, addr, big.NewInt(1_000_000_000_000_000))
	threshold := big.NewInt(common.DefaultMinGasPrice + 100)
	aboveThreshold := new(big.Int).Set(threshold)
	belowThreshold := new(big.Int).Sub(new(big.Int).Set(threshold), big.NewInt(1))

	if err := pool.addRemoteSync(pricedTransaction(0, 100000, aboveThreshold, key)); err != nil {
		t.Fatalf("failed to add tx nonce 0: %v", err)
	}
	if err := pool.addRemoteSync(pricedTransaction(1, 100000, belowThreshold, key)); err != nil {
		t.Fatalf("failed to add tx nonce 1: %v", err)
	}

	filtered := pool.Pending(txpool.PendingFilter{MinTip: uint256.MustFromBig(threshold)})
	txs := filtered[addr]
	if len(txs) != 1 {
		t.Fatalf("unexpected filtered tx count: have %d, want %d", len(txs), 1)
	}
	resolved := txs[0].Resolve()
	if resolved == nil || resolved.Nonce() != 0 {
		have := uint64(math.MaxUint64)
		if resolved != nil {
			have = resolved.Nonce()
		}
		t.Fatalf("unexpected surviving tx after tip filter: got nonce %d", have)
	}

	all := pool.Pending(txpool.PendingFilter{})
	if len(all[addr]) != 2 {
		t.Fatalf("unexpected unfiltered tx count: have %d, want %d", len(all[addr]), 2)
	}
}

// TestPendingMinTipWithBaseFee tests pending min tip with base fee.
func TestPendingMinTipWithBaseFee(t *testing.T) {
	t.Parallel()

	pool, key := setupPoolWithConfig(eip1559Config)
	defer pool.Close()

	addr := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, addr, big.NewInt(1_000_000_000_000_000))
	minGasTip := big.NewInt(common.DefaultMinGasPrice)
	tipPass := new(big.Int).Add(new(big.Int).Set(minGasTip), big.NewInt(80))
	tipPassWithoutBaseFeeOnly := new(big.Int).Add(new(big.Int).Set(minGasTip), big.NewInt(60))

	if err := pool.addRemoteSync(dynamicFeeTx(0, 100000, new(big.Int).Add(new(big.Int).Set(minGasTip), big.NewInt(300)), tipPass, key)); err != nil {
		t.Fatalf("failed to add tx nonce 0: %v", err)
	}
	if err := pool.addRemoteSync(dynamicFeeTx(1, 100000, new(big.Int).Add(new(big.Int).Set(minGasTip), big.NewInt(240)), tipPassWithoutBaseFeeOnly, key)); err != nil {
		t.Fatalf("failed to add tx nonce 1: %v", err)
	}
	if err := pool.addRemoteSync(dynamicFeeTx(2, 100000, new(big.Int).Add(new(big.Int).Set(minGasTip), big.NewInt(240)), tipPassWithoutBaseFeeOnly, key)); err != nil {
		t.Fatalf("failed to add tx nonce 2: %v", err)
	}

	minTipBig := new(big.Int).Add(new(big.Int).Set(minGasTip), big.NewInt(45))
	baseFeeBig := big.NewInt(200)
	minTip := uint256.MustFromBig(minTipBig)
	baseFee := uint256.MustFromBig(baseFeeBig)

	withBaseFee := pool.Pending(txpool.PendingFilter{MinTip: minTip, BaseFee: baseFee})
	txs := withBaseFee[addr]
	if len(txs) != 1 {
		t.Fatalf("unexpected tx count with base fee filter: have %d, want %d", len(txs), 1)
	}
	resolved := txs[0].Resolve()
	if resolved == nil || resolved.Nonce() != 0 {
		have := uint64(math.MaxUint64)
		if resolved != nil {
			have = resolved.Nonce()
		}
		t.Fatalf("unexpected surviving tx with base fee filter: got nonce %d", have)
	}

	withoutBaseFee := pool.Pending(txpool.PendingFilter{MinTip: minTip})
	if len(withoutBaseFee[addr]) != 3 {
		t.Fatalf("unexpected tx count without base fee filter: have %d, want %d", len(withoutBaseFee[addr]), 3)
	}
}

// TestPendingKeepsLocalAndSpecialTransactions tests pending keeps local and special transactions.
func TestPendingKeepsLocalAndSpecialTransactions(t *testing.T) {
	t.Parallel()

	pool, _ := setupPool()
	defer pool.Close()
	minGasTip := big.NewInt(common.DefaultMinGasPrice)
	filterTip := new(big.Int).Add(new(big.Int).Set(minGasTip), big.NewInt(100))

	specialKey, _ := crypto.GenerateKey()
	specialAddr := crypto.PubkeyToAddress(specialKey.PublicKey)
	testAddBalance(pool, specialAddr, big.NewInt(1_000_000_000_000_000))

	specialTx, _ := types.SignTx(types.NewTransaction(0, common.BlockSignersBinary, big.NewInt(1), 100000, new(big.Int).Add(new(big.Int).Set(minGasTip), big.NewInt(1)), nil), types.HomesteadSigner{}, specialKey)
	if err := pool.addRemoteSync(specialTx); err != nil {
		t.Fatalf("failed to add special tx: %v", err)
	}
	normalTx := pricedTransaction(1, 100000, new(big.Int).Add(new(big.Int).Set(minGasTip), big.NewInt(200)), specialKey)
	if err := pool.addRemoteSync(normalTx); err != nil {
		t.Fatalf("failed to add normal tx after special tx: %v", err)
	}

	localKey, _ := crypto.GenerateKey()
	localAddr := crypto.PubkeyToAddress(localKey.PublicKey)
	testAddBalance(pool, localAddr, big.NewInt(1_000_000_000_000_000))
	localTx := pricedTransaction(0, 100000, new(big.Int).Add(new(big.Int).Set(filterTip), big.NewInt(1)), localKey)
	if err := pool.addRemoteSync(localTx); err != nil {
		t.Fatalf("failed to add local account tx: %v", err)
	}

	filtered := pool.Pending(txpool.PendingFilter{MinTip: uint256.MustFromBig(filterTip)})

	specialPending := filtered[specialAddr]
	if len(specialPending) != 2 {
		t.Fatalf("unexpected special account tx count: have %d, want %d", len(specialPending), 2)
	}
	first := specialPending[0].Resolve()
	if first == nil || first.Nonce() != 0 || !first.IsSpecialTransaction(nil, nil) {
		t.Fatalf("special tx should survive filtering at nonce 0")
	}
	second := specialPending[1].Resolve()
	if second == nil || second.Nonce() != 1 {
		t.Fatalf("unexpected tx order for special account")
	}

	localPending := filtered[localAddr]
	if len(localPending) != 1 {
		t.Fatalf("unexpected local account tx count: have %d, want %d", len(localPending), 1)
	}
	local := localPending[0].Resolve()
	if local == nil || local.Nonce() != 0 {
		t.Fatalf("unexpected local tx after filtering")
	}
}

// TestPendingDynamicFeeThresholdWithoutBaseFee tests pending dynamic fee threshold without base fee.
func TestPendingDynamicFeeThresholdWithoutBaseFee(t *testing.T) {
	t.Parallel()

	pool, key := setupPoolWithConfig(eip1559Config)
	defer pool.Close()

	addr := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, addr, big.NewInt(1_000_000_000_000_000))

	minTipBig := big.NewInt(common.DefaultMinGasPrice + 50)
	equalTip := new(big.Int).Set(minTipBig)
	belowTip := new(big.Int).Sub(new(big.Int).Set(minTipBig), big.NewInt(1))

	if err := pool.addRemoteSync(dynamicFeeTx(0, 100000, new(big.Int).Add(new(big.Int).Set(equalTip), big.NewInt(100)), equalTip, key)); err != nil {
		t.Fatalf("failed to add tx nonce 0: %v", err)
	}
	if err := pool.addRemoteSync(dynamicFeeTx(1, 100000, new(big.Int).Add(new(big.Int).Set(equalTip), big.NewInt(100)), belowTip, key)); err != nil {
		t.Fatalf("failed to add tx nonce 1: %v", err)
	}

	filtered := pool.Pending(txpool.PendingFilter{MinTip: uint256.MustFromBig(minTipBig)})
	txs := filtered[addr]
	if len(txs) != 1 {
		t.Fatalf("unexpected filtered tx count: have %d, want %d", len(txs), 1)
	}
	resolved := txs[0].Resolve()
	if resolved == nil || resolved.Nonce() != 0 {
		have := uint64(math.MaxUint64)
		if resolved != nil {
			have = resolved.Nonce()
		}
		t.Fatalf("unexpected surviving tx without base fee: got nonce %d", have)
	}

	all := pool.Pending(txpool.PendingFilter{})
	if len(all[addr]) != 2 {
		t.Fatalf("unexpected unfiltered tx count: have %d, want %d", len(all[addr]), 2)
	}
}

// TestInitClampsTipAboveMax checks that the tip a pool is initialized with goes
// through the same ceiling SetGasTip enforces, so an over-limit
// --txpool-pricelimit cannot set a floor the other entry points reject.
func TestInitClampsTipAboveMax(t *testing.T) {
	diskdb := rawdb.NewMemoryDatabase()
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(diskdb))
	blockchain := newTestBlockChain(params.TestChainConfig, 10000000, statedb, new(event.Feed))
	pool := New(testTxPoolConfig, blockchain)
	defer pool.Close()

	above := new(big.Int).Add(defaultMaxTip, big.NewInt(1))
	if err := pool.Init(above.Uint64(), blockchain.CurrentBlock(), newReserver()); err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	<-pool.initDoneCh
	if got := pool.gasTip.Load().ToBig(); got.Cmp(defaultMaxTip) != 0 {
		t.Fatalf("gas tip not clamped to the ceiling: have %v, want %v", got, defaultMaxTip)
	}
}

// TestSetGasPrice tests set gas price.
func TestSetGasPrice(t *testing.T) {
	testCases := []struct {
		name        string
		tip         *big.Int
		wantErr     error
		description string
	}{
		// Invalid cases - should be rejected
		{
			name:        "nil gas tip",
			tip:         nil,
			wantErr:     errors.New("reject nil gas tip"),
			description: "nil pointer should be rejected gracefully",
		},
		{
			name:        "negative gas tip",
			tip:         big.NewInt(-1),
			wantErr:     fmt.Errorf("reject negative gas tip: %v", big.NewInt(-1)),
			description: "negative value should be rejected",
		},
		{
			name:        "exceeds maximum by 1",
			tip:         new(big.Int).Add(defaultMaxTip, big.NewInt(1)),
			wantErr:     fmt.Errorf("reject too high gas tip: %v, maximum: %v", new(big.Int).Add(defaultMaxTip, big.NewInt(1)), defaultMaxTip),
			description: "value exceeding the maximum should be rejected",
		},
		{
			name:        "exceeds maximum significantly",
			tip:         new(big.Int).Mul(defaultMaxTip, big.NewInt(2)),
			wantErr:     fmt.Errorf("reject too high gas tip: %v, maximum: %v", new(big.Int).Mul(defaultMaxTip, big.NewInt(2)), defaultMaxTip),
			description: "value far exceeding maximum should be rejected",
		},
		// Valid cases - should be accepted
		{
			name:        "zero gas tip",
			tip:         big.NewInt(0),
			wantErr:     nil,
			description: "zero is valid as it's not negative",
		},
		{
			name:        "minimum positive value",
			tip:         big.NewInt(1),
			wantErr:     nil,
			description: "minimum positive value should be accepted",
		},
		{
			name:        "1 GWei",
			tip:         big.NewInt(params.GWei),
			wantErr:     nil,
			description: "1 GWei should be accepted",
		},
		{
			name:        "100 GWei",
			tip:         big.NewInt(100 * params.GWei),
			wantErr:     nil,
			description: "100 GWei should be accepted",
		},
		{
			name:        "500 GWei",
			tip:         big.NewInt(500 * params.GWei),
			wantErr:     nil,
			description: "500 GWei should be accepted",
		},
		{
			name:        "just below maximum",
			tip:         new(big.Int).Sub(defaultMaxTip, big.NewInt(1)),
			wantErr:     nil,
			description: "value just below maximum should be accepted",
		},
		{
			name:        "exactly at maximum",
			tip:         defaultMaxTip,
			wantErr:     nil,
			description: "exactly at the maximum should be accepted",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Create a fresh pool instance for each test case to ensure isolation
			pool, _ := setupPool()
			defer pool.Close()

			oldPrice := pool.gasTip.Load()
			haveErr := pool.SetGasTip(tc.tip)
			newPrice := pool.gasTip.Load()

			if tc.wantErr != nil {
				// Invalid case: should return error and price should remain unchanged
				if haveErr == nil {
					t.Errorf("%s: Expected error %q, got nil", tc.description, tc.wantErr)
				} else if haveErr.Error() != tc.wantErr.Error() {
					t.Errorf("%s: Expected error %q, got %q", tc.description, tc.wantErr, haveErr)
				}
				if newPrice.Cmp(oldPrice) != 0 {
					t.Errorf("%s: Gas price should not change. Expected %v, got %v", tc.description, oldPrice, newPrice)
				}
			} else {
				// Valid case: should return nil error and price should be updated
				if haveErr != nil {
					t.Errorf("%s: Expected no error, got: %v", tc.description, haveErr)
				}
				if newPrice.ToBig().Cmp(tc.tip) != 0 {
					t.Errorf("%s: Expected gas price to be set to %v, got %v", tc.description, tc.tip, newPrice)
				}
			}
		})
	}
}

// TestSpecialTxPromotionDoesNotBlockOnTxFeed reproduces the mainnet freeze: promoting a
// special transaction delivered its NewTxsEvent while holding the pool write lock, so a
// subscriber that stopped draining wedged the pool itself and, through it, every peer
// goroutine that wanted to add or read transactions.
func TestSpecialTxPromotionDoesNotBlockOnTxFeed(t *testing.T) {
	pool, key := setupPool()
	defer pool.Close()

	pool.SetSigner(func(common.Address) bool { return true })
	testAddBalance(pool, crypto.PubkeyToAddress(key.PublicKey), big.NewInt(1_000_000_000_000_000_000))

	// Subscriber that never reads, modelling a stalled txBroadcastLoop.
	sink := make(chan core.NewTxsEvent)
	sub := pool.SubscribeTransactions(sink, false)
	defer sub.Unsubscribe()

	gasPrice := new(big.Int).SetUint64(common.DefaultMinGasPrice + 1)
	specialTx, err := types.SignTx(types.NewTransaction(0, common.BlockSignersBinary, big.NewInt(1), 100000, gasPrice, nil), types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign special tx: %v", err)
	}
	if !specialTx.IsSpecialTransaction(nil, nil) {
		t.Fatal("test setup: transaction is not special")
	}

	added := make(chan error, 1)
	go func() {
		added <- pool.Add([]*types.Transaction{specialTx}, false)[0]
	}()
	select {
	case err := <-added:
		if err != nil {
			t.Fatalf("failed to add special tx: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Add blocked: the special tx event is delivered while holding the pool lock")
	}

	// Rigidity check: the special tx must actually be promoted to pending, not just
	// accepted into the queue. A regression that skipped promotion would let this test
	// pass trivially (Add returns, the lock is free) while the tx never reached pending.
	promoted := false
	deadline := time.Now().Add(2 * time.Second)
	for !promoted && time.Now().Before(deadline) {
		pending, _ := pool.Content()
		for _, txs := range pending {
			for _, ptx := range txs {
				if ptx.Hash() == specialTx.Hash() {
					promoted = true
					break
				}
			}
			if promoted {
				break
			}
		}
		if !promoted {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if !promoted {
		t.Fatal("special tx was accepted but never promoted to pending")
	}

	usable := make(chan struct{})
	go func() {
		defer close(usable)
		pool.Stats()
	}()
	select {
	case <-usable:
	case <-time.After(5 * time.Second):
		t.Fatal("pool lock still held after promoting a special tx")
	}
}

// TestSpecialTxEventDeliveredInSingleReorg locks in the enqueue-before-request
// ordering: queueTxEvent rendezvouses with scheduleReorgLoop while the pool lock
// is held, so the event is already batched when Add requests the promotion and a
// single reorg run announces it. A regression that decoupled the two would split
// this into an event-only run plus a second maintenance run.
func TestSpecialTxEventDeliveredInSingleReorg(t *testing.T) {
	pool, key := setupPool()
	defer pool.Close()

	pool.SetSigner(func(common.Address) bool { return true })
	testAddBalance(pool, crypto.PubkeyToAddress(key.PublicKey), big.NewInt(1_000_000_000_000_000_000))

	// Draining subscriber, buffered so runReorg never blocks on the send.
	events := make(chan core.NewTxsEvent, 4)
	sub := pool.SubscribeTransactions(events, false)
	defer sub.Unsubscribe()

	gasPrice := new(big.Int).SetUint64(common.DefaultMinGasPrice + 1)
	tx, err := types.SignTx(types.NewTransaction(0, common.BlockSignersBinary, big.NewInt(1), 100000, gasPrice, nil), types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign special tx: %v", err)
	}
	if !tx.IsSpecialTransaction(nil, nil) {
		t.Fatal("test setup: transaction is not special")
	}

	// Sync add: runReorg sends the announcement before closing its done channel.
	if err := pool.Add([]*types.Transaction{tx}, true)[0]; err != nil {
		t.Fatalf("failed to add special tx: %v", err)
	}

	select {
	case ev := <-events:
		if len(ev.Txs) != 1 || ev.Txs[0].Hash() != tx.Hash() {
			t.Fatalf("unexpected event: got %d txs, first hash %v want %v", len(ev.Txs), ev.Txs[0].Hash(), tx.Hash())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("special tx event was not delivered by the requested reorg run")
	}
	if err := validateEvents(events, 0); err != nil {
		t.Fatalf("special tx announced by more than one reorg run: %v", err)
	}
}

type reorgBlockChain struct {
	BlockChain
	blocks map[common.Hash]*types.Block
}

func (bc *reorgBlockChain) GetBlock(hash common.Hash, number uint64) *types.Block {
	if blk, ok := bc.blocks[hash]; ok && blk.NumberU64() == number {
		return blk
	}
	return bc.BlockChain.GetBlock(hash, number)
}

func signToTx(t *testing.T, signer types.Signer, key *ecdsa.PrivateKey, nonce uint64, to common.Address, gasPrice *big.Int) *types.Transaction {
	t.Helper()
	tx, err := types.SignTx(types.NewTransaction(nonce, to, common.Big0, 100_000, gasPrice, nil), signer, key)
	if err != nil {
		t.Fatalf("failed to sign legacy tx: %v", err)
	}
	return tx
}

func signDynamicToTx(t *testing.T, signer types.Signer, key *ecdsa.PrivateKey, nonce uint64, to common.Address, feeCap, tipCap *big.Int) *types.Transaction {
	t.Helper()
	tx, err := types.SignNewTx(key, signer, &types.DynamicFeeTx{
		ChainID:   signer.ChainID(),
		Nonce:     nonce,
		GasTipCap: tipCap,
		GasFeeCap: feeCap,
		Gas:       100_000,
		To:        &to,
		Value:     common.Big0,
	})
	if err != nil {
		t.Fatalf("failed to sign dynamic fee tx: %v", err)
	}
	return tx
}

// TestSweepRandomizeOnTIPRandomizeDisableFork verifies that LegacyPool.runReorg
// sweeps newly-invalid RandomizeSMC (0x90) transactions when crossing
// TIPRandomizeDisable in either direction, leaves valid and unrelated
// transactions untouched, unblocks the sender's nonce sequence, and drops
// nothing if the reset aborts.
func TestSweepRandomizeOnTIPRandomizeDisableFork(t *testing.T) {
	t.Parallel()

	const fork = int64(20)
	balance := new(big.Int).Mul(big.NewInt(10), big.NewInt(params.Ether))

	t.Run("forward crossing evicts invalid pending and queued randomize txs and unblocks nonce", func(t *testing.T) {
		t.Parallel()

		cfg := cloneLegacyPoolTestChainConfig(params.TestChainConfig)
		cfg.TIPRandomizeDisableBlock = big.NewInt(fork)
		cfg.EIP1559Block = nil

		pool, _ := setupPoolWithConfig(cfg)
		defer pool.Close()

		minGas := params.GetMinGasPrice(big.NewInt(fork), pool.chainconfig)
		gasTip := new(big.Int).Mul(minGas, big.NewInt(2))
		if err := pool.SetGasTip(gasTip); err != nil {
			t.Fatalf("failed to set gas tip: %v", err)
		}

		// Generate 7 distinct keys: 6 signers + 1 regular sender.
		keys := make([]*ecdsa.PrivateKey, 7)
		addrs := make([]common.Address, 7)
		signers := make(map[common.Address]bool)
		for i := range keys {
			k, err := crypto.GenerateKey()
			if err != nil {
				t.Fatalf("failed to generate key %d: %v", i, err)
			}
			keys[i] = k
			addrs[i] = crypto.PubkeyToAddress(k.PublicKey)
			testAddBalance(pool, addrs[i], balance)
			if i < 6 {
				signers[addrs[i]] = true
			}
		}
		pool.SetSigner(func(addr common.Address) bool { return signers[addr] })

		// Park at head = fork-2 so pending block = fork-1 (pre-fork).
		<-pool.requestReset(nil, newTestHeader(fork-2))

		belowMin := new(big.Int).Sub(minGas, common.Big1)
		txSigner := pool.signer

		zeroPending := signToTx(t, txSigner, keys[0], 0, common.RandomizeSMCBinary, common.Big0)
		zeroQueued := signToTx(t, txSigner, keys[0], 2, common.RandomizeSMCBinary, common.Big0)
		belowMinPending := signToTx(t, txSigner, keys[1], 0, common.RandomizeSMCBinary, belowMin)
		belowMinQueued := signToTx(t, txSigner, keys[1], 2, common.RandomizeSMCBinary, belowMin)
		belowTipPending := signToTx(t, txSigner, keys[2], 0, common.RandomizeSMCBinary, minGas)
		belowTipQueued := signToTx(t, txSigner, keys[2], 2, common.RandomizeSMCBinary, minGas)
		validRand := signToTx(t, txSigner, keys[3], 0, common.RandomizeSMCBinary, gasTip)
		blockSignersTx := signToTx(t, txSigner, keys[4], 0, common.BlockSignersBinary, common.Big0)
		stallingRand := signToTx(t, txSigner, keys[5], 0, common.RandomizeSMCBinary, common.Big0)
		regularTx := signToTx(t, txSigner, keys[6], 0, common.Address{0x01}, gasTip)

		initial := []*types.Transaction{
			zeroPending, zeroQueued,
			belowMinPending, belowMinQueued,
			belowTipPending, belowTipQueued,
			validRand, blockSignersTx, stallingRand, regularTx,
		}
		for i, err := range pool.addRemotesSync(initial) {
			if err != nil {
				t.Fatalf("pre-fork add tx %d failed: %v", i, err)
			}
		}
		if pool.Nonce(addrs[5]) != 1 {
			t.Fatalf("test setup: stalling sender nonce = %d, want 1", pool.Nonce(addrs[5]))
		}

		// Advance head to fork-1 so pending block = fork (crosses TIPRandomizeDisable).
		<-pool.requestReset(newTestHeader(fork-2), newTestHeader(fork-1))

		for _, tc := range []struct {
			name string
			tx   *types.Transaction
		}{
			{"zero-price pending randomize", zeroPending},
			{"zero-price queued randomize", zeroQueued},
			{"below-minGasPrice pending randomize", belowMinPending},
			{"below-minGasPrice queued randomize", belowMinQueued},
			{"below-gasTip pending randomize", belowTipPending},
			{"below-gasTip queued randomize", belowTipQueued},
			{"stalling zero-price randomize", stallingRand},
		} {
			if pool.Has(tc.tx.Hash()) {
				t.Fatalf("%s survived forward TIPRandomizeDisable fork crossing", tc.name)
			}
		}

		for _, tc := range []struct {
			name string
			tx   *types.Transaction
		}{
			{"valid priced randomize", validRand},
			{"BlockSigners tx", blockSignersTx},
			{"unrelated regular tx", regularTx},
		} {
			if !pool.Has(tc.tx.Hash()) {
				t.Fatalf("%s was unexpectedly dropped on forward fork crossing", tc.name)
			}
		}

		// Stalling sender's nonce must be unblocked so a subsequent BlockSigners tx
		// at nonce 0 is immediately admitted and executable in Pending.
		if got := pool.Nonce(addrs[5]); got != 0 {
			t.Fatalf("stalling sender nonce after sweep = %d, want 0", got)
		}
		followUpSign := signToTx(t, txSigner, keys[5], 0, common.BlockSignersBinary, common.Big0)
		if err := pool.addRemotesSync([]*types.Transaction{followUpSign})[0]; err != nil {
			t.Fatalf("subsequent BlockSigners tx after sweep failed: %v", err)
		}
		pending := pool.Pending(txpool.PendingFilter{})
		if txs := pending[addrs[5]]; len(txs) != 1 || txs[0].Hash != followUpSign.Hash() {
			t.Fatalf("subsequent BlockSigners tx not executable in Pending: got %v", txs)
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatalf("pool internal state corrupted: %v", err)
		}
	})

	t.Run("forward crossing under EIP-1559 evicts randomize tx below BaseFee", func(t *testing.T) {
		t.Parallel()

		cfg := cloneLegacyPoolTestChainConfig(params.TestChainConfig)
		cfg.BerlinBlock = common.Big0
		cfg.EIP1559Block = common.Big0
		cfg.TIPRandomizeDisableBlock = big.NewInt(fork)

		pool, _ := setupPoolWithConfig(cfg)
		defer pool.Close()

		if err := pool.SetGasTip(common.Big1); err != nil {
			t.Fatalf("failed to set gas tip: %v", err)
		}

		baseFee := eip1559.CalcBaseFeeForBlockNumber(pool.chainconfig, big.NewInt(fork))
		minGas := params.GetMinGasPrice(big.NewInt(fork), pool.chainconfig)
		if baseFee == nil || baseFee.Cmp(common.Big1) <= 0 {
			t.Fatalf("test setup requires BaseFee > 1, got %v", baseFee)
		}
		belowBaseFee := new(big.Int).Sub(baseFee, common.Big1)
		validFeeCap := new(big.Int).Set(baseFee)
		if minGas.Cmp(validFeeCap) > 0 {
			validFeeCap.Set(minGas)
		}

		keyBelow, _ := crypto.GenerateKey()
		keyValid, _ := crypto.GenerateKey()
		addrBelow := crypto.PubkeyToAddress(keyBelow.PublicKey)
		addrValid := crypto.PubkeyToAddress(keyValid.PublicKey)
		testAddBalance(pool, addrBelow, balance)
		testAddBalance(pool, addrValid, balance)
		pool.SetSigner(func(addr common.Address) bool { return addr == addrBelow || addr == addrValid })

		<-pool.requestReset(nil, newTestHeader(fork-2))

		belowPending := signDynamicToTx(t, pool.signer, keyBelow, 0, common.RandomizeSMCBinary, belowBaseFee, common.Big1)
		belowQueued := signDynamicToTx(t, pool.signer, keyBelow, 2, common.RandomizeSMCBinary, belowBaseFee, common.Big1)
		validDynamic := signDynamicToTx(t, pool.signer, keyValid, 0, common.RandomizeSMCBinary, validFeeCap, common.Big1)

		for i, err := range pool.addRemotesSync([]*types.Transaction{belowPending, belowQueued, validDynamic}) {
			if err != nil {
				t.Fatalf("pre-fork EIP-1559 add tx %d failed: %v", i, err)
			}
		}

		<-pool.requestReset(newTestHeader(fork-2), newTestHeader(fork-1))

		if pool.Has(belowPending.Hash()) {
			t.Fatal("pending EIP-1559 randomize tx below BaseFee survived forward fork crossing")
		}
		if pool.Has(belowQueued.Hash()) {
			t.Fatal("queued EIP-1559 randomize tx below BaseFee survived forward fork crossing")
		}
		if !pool.Has(validDynamic.Hash()) {
			t.Fatal("valid EIP-1559 randomize tx at/above BaseFee was unexpectedly dropped")
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatalf("pool internal state corrupted: %v", err)
		}
	})

	t.Run("aborted reset across fork drops nothing", func(t *testing.T) {
		t.Parallel()

		cfg := cloneLegacyPoolTestChainConfig(params.TestChainConfig)
		cfg.TIPRandomizeDisableBlock = big.NewInt(fork)

		pool, key := setupPoolWithConfig(cfg)
		defer pool.Close()

		addr := crypto.PubkeyToAddress(key.PublicKey)
		testAddBalance(pool, addr, balance)
		pool.SetSigner(func(a common.Address) bool { return a == addr })

		<-pool.requestReset(nil, newTestHeader(fork-2))

		zeroRand := signToTx(t, pool.signer, key, 0, common.RandomizeSMCBinary, common.Big0)
		if err := pool.addRemotesSync([]*types.Transaction{zeroRand})[0]; err != nil {
			t.Fatalf("pre-fork add zero-price randomize tx failed: %v", err)
		}

		// Force the fork-crossing reset to abort due to unavailable state.
		pool.mu.Lock()
		origChain := pool.chain
		pool.chain = statelessBlockChain{origChain}
		pool.mu.Unlock()

		<-pool.requestReset(newTestHeader(fork-2), newTestHeader(fork-1))

		if head := pool.currentHead.Load().Number.Int64(); head != fork-2 {
			t.Fatalf("head advanced past aborted reset: have %d, want %d", head, fork-2)
		}
		if !pool.Has(zeroRand.Hash()) {
			t.Fatal("zero-price randomize tx was dropped by an aborted reset")
		}

		// Restore chain and confirm the recovered reset sweeps the tx even when
		// the caller passes fork-1 as oldHead.
		pool.mu.Lock()
		pool.chain = origChain
		pool.mu.Unlock()

		<-pool.requestReset(newTestHeader(fork-1), newTestHeader(fork))

		if head := pool.currentHead.Load().Number.Int64(); head != fork {
			t.Fatalf("head after recovered reset: have %d, want %d", head, fork)
		}
		if pool.Has(zeroRand.Hash()) {
			t.Fatal("zero-price randomize tx survived the recovered reset across fork")
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatalf("pool internal state corrupted: %v", err)
		}
	})

	t.Run("reverse crossing evicts non-signer randomize txs and keeps signer randomize txs", func(t *testing.T) {
		t.Parallel()

		cfg := cloneLegacyPoolTestChainConfig(params.TestChainConfig)
		cfg.TIPRandomizeDisableBlock = big.NewInt(fork)

		pool, signerKey := setupPoolWithConfig(cfg)
		defer pool.Close()

		nonSignerKey, _ := crypto.GenerateKey()
		regularKey, _ := crypto.GenerateKey()
		signerAddr := crypto.PubkeyToAddress(signerKey.PublicKey)
		nonSignerAddr := crypto.PubkeyToAddress(nonSignerKey.PublicKey)
		regularAddr := crypto.PubkeyToAddress(regularKey.PublicKey)

		for _, addr := range []common.Address{signerAddr, nonSignerAddr, regularAddr} {
			testAddBalance(pool, addr, balance)
		}
		pool.SetSigner(func(addr common.Address) bool { return addr == signerAddr })

		// Park post-fork: head = fork -> pending = fork+1 >= fork.
		<-pool.requestReset(nil, newTestHeader(fork))

		validPrice := new(big.Int).Mul(params.GetMinGasPrice(big.NewInt(fork+1), pool.chainconfig), big.NewInt(2))
		nonSignerPending := signToTx(t, pool.signer, nonSignerKey, 0, common.RandomizeSMCBinary, validPrice)
		nonSignerQueued := signToTx(t, pool.signer, nonSignerKey, 2, common.RandomizeSMCBinary, validPrice)
		signerRand := signToTx(t, pool.signer, signerKey, 0, common.RandomizeSMCBinary, validPrice)
		nonSignerRegular := signToTx(t, pool.signer, regularKey, 0, common.Address{0x02}, validPrice)

		for i, err := range pool.addRemotesSync([]*types.Transaction{nonSignerPending, nonSignerQueued, signerRand, nonSignerRegular}) {
			if err != nil {
				t.Fatalf("post-fork add tx %d failed: %v", i, err)
			}
		}

		// Rewind head to fork-2 -> pending = fork-1 < fork (reverse crossing).
		<-pool.requestReset(newTestHeader(fork), newTestHeader(fork-2))

		if pool.Has(nonSignerPending.Hash()) {
			t.Fatal("non-signer pending randomize tx survived reverse fork crossing")
		}
		if pool.Has(nonSignerQueued.Hash()) {
			t.Fatal("non-signer queued randomize tx survived reverse fork crossing")
		}
		if !pool.Has(signerRand.Hash()) {
			t.Fatal("signer randomize tx was unexpectedly evicted on reverse fork crossing")
		}
		if !pool.Has(nonSignerRegular.Hash()) {
			t.Fatal("non-signer regular tx was unexpectedly evicted on reverse fork crossing")
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatalf("pool internal state corrupted: %v", err)
		}
	})
}

// TestTIPRandomizeDisableAdmissionTOCTOU verifies that LegacyPool re-enforces
// special-transaction admission rules under pool.mu against the locked pending
// height in both fork-crossing TOCTOU directions and during reorg reinjection.
func TestTIPRandomizeDisableAdmissionTOCTOU(t *testing.T) {
	t.Parallel()

	const fork = int64(20)
	balance := new(big.Int).Mul(big.NewInt(10), big.NewInt(params.Ether))

	t.Run("post-fork to pre-fork rewind rejects non-signer randomize under lock", func(t *testing.T) {
		t.Parallel()

		cfg := cloneLegacyPoolTestChainConfig(params.TestChainConfig)
		cfg.TIPRandomizeDisableBlock = big.NewInt(fork)

		pool, signerKey := setupPoolWithConfig(cfg)
		defer pool.Close()

		nonSignerKey, _ := crypto.GenerateKey()
		signerAddr := crypto.PubkeyToAddress(signerKey.PublicKey)
		nonSignerAddr := crypto.PubkeyToAddress(nonSignerKey.PublicKey)
		testAddBalance(pool, signerAddr, balance)
		testAddBalance(pool, nonSignerAddr, balance)
		pool.SetSigner(func(addr common.Address) bool { return addr == signerAddr })

		// Start post-fork: head = fork -> pending = fork+1 >= fork.
		<-pool.requestReset(nil, newTestHeader(fork))

		price := new(big.Int).Mul(params.GetMinGasPrice(big.NewInt(fork+1), pool.chainconfig), big.NewInt(2))
		nonSignerRand := signToTx(t, pool.signer, nonSignerKey, 0, common.RandomizeSMCBinary, price)
		signerRand := signToTx(t, pool.signer, signerKey, 0, common.RandomizeSMCBinary, price)

		// Phase 1 (unlocked): both pass ValidateTxBasics under post-fork head.
		if err := pool.ValidateTxBasics(nonSignerRand); err != nil {
			t.Fatalf("post-fork ValidateTxBasics(non-signer randomize) failed: %v", err)
		}
		if err := pool.ValidateTxBasics(signerRand); err != nil {
			t.Fatalf("post-fork ValidateTxBasics(signer randomize) failed: %v", err)
		}

		// Head rewinds pre-fork before pool.mu is acquired.
		<-pool.requestReset(newTestHeader(fork), newTestHeader(fork-2))

		// Phase 2 (locked): non-signer must now be rejected; signer still admitted.
		pool.mu.Lock()
		_, _, err := pool.add(nonSignerRand)
		pool.mu.Unlock()
		if !errors.Is(err, txpool.ErrSpecialTxNotFromSigner) {
			t.Fatalf("locked add(non-signer randomize) after rewind = %v, want %v", err, txpool.ErrSpecialTxNotFromSigner)
		}
		if pool.Has(nonSignerRand.Hash()) {
			t.Fatal("non-signer randomize tx entered pool after rewind TOCTOU")
		}

		pool.mu.Lock()
		_, _, err = pool.add(signerRand)
		pool.mu.Unlock()
		if err != nil {
			t.Fatalf("locked add(signer randomize) after rewind failed: %v", err)
		}
		if !pool.Has(signerRand.Hash()) {
			t.Fatal("signer randomize tx missing after locked add")
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatalf("pool internal state corrupted: %v", err)
		}
	})

	t.Run("pre-fork to post-fork advance rejects zero-price and below-tip randomize under lock", func(t *testing.T) {
		t.Parallel()

		cfg := cloneLegacyPoolTestChainConfig(params.TestChainConfig)
		cfg.TIPRandomizeDisableBlock = big.NewInt(fork)

		pool, signerKey := setupPoolWithConfig(cfg)
		defer pool.Close()

		signerAddr := crypto.PubkeyToAddress(signerKey.PublicKey)
		testAddBalance(pool, signerAddr, balance)
		pool.SetSigner(func(addr common.Address) bool { return addr == signerAddr })

		minGas := params.GetMinGasPrice(big.NewInt(fork), pool.chainconfig)
		gasTip := new(big.Int).Mul(minGas, big.NewInt(2))
		if err := pool.SetGasTip(gasTip); err != nil {
			t.Fatalf("failed to set gas tip: %v", err)
		}

		// Start pre-fork: head = fork-2 -> pending = fork-1 < fork.
		<-pool.requestReset(nil, newTestHeader(fork-2))

		zeroPriceTx := signToTx(t, pool.signer, signerKey, 0, common.RandomizeSMCBinary, common.Big0)
		belowTipTx := signToTx(t, pool.signer, signerKey, 0, common.RandomizeSMCBinary, minGas)
		validPricedTx := signToTx(t, pool.signer, signerKey, 0, common.RandomizeSMCBinary, gasTip)

		// Phase 1 (unlocked): all three pass ValidateTxBasics under pre-fork head.
		for _, tc := range []struct {
			name string
			tx   *types.Transaction
		}{
			{"zero-price", zeroPriceTx},
			{"below-gasTip", belowTipTx},
			{"valid-priced", validPricedTx},
		} {
			if err := pool.ValidateTxBasics(tc.tx); err != nil {
				t.Fatalf("pre-fork ValidateTxBasics(%s randomize) failed: %v", tc.name, err)
			}
		}

		// Head advances across fork before pool.mu is acquired (pending = fork).
		<-pool.requestReset(newTestHeader(fork-2), newTestHeader(fork-1))

		// Phase 2 (locked): zero-price and below-tip must be rejected; valid priced admitted.
		pool.mu.Lock()
		_, _, zeroErr := pool.add(zeroPriceTx)
		_, _, tipErr := pool.add(belowTipTx)
		_, _, validErr := pool.add(validPricedTx)
		pool.mu.Unlock()

		if !errors.Is(zeroErr, txpool.ErrZeroGasPrice) {
			t.Fatalf("locked add(zero-price randomize) after fork = %v, want %v", zeroErr, txpool.ErrZeroGasPrice)
		}
		if !errors.Is(tipErr, txpool.ErrTxGasPriceTooLow) {
			t.Fatalf("locked add(below-tip randomize) after fork = %v, want %v", tipErr, txpool.ErrTxGasPriceTooLow)
		}
		if validErr != nil {
			t.Fatalf("locked add(valid-priced randomize) after fork failed: %v", validErr)
		}
		if pool.Has(zeroPriceTx.Hash()) || pool.Has(belowTipTx.Hash()) {
			t.Fatal("invalid randomize tx entered pool after forward TOCTOU")
		}
		if !pool.Has(validPricedTx.Hash()) {
			t.Fatal("valid priced randomize tx missing after locked add")
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatalf("pool internal state corrupted: %v", err)
		}
	})

	t.Run("reorg reinjection across fork rejects newly invalid randomize txs", func(t *testing.T) {
		t.Parallel()

		t.Run("forward reorg rejects reinjected zero-price randomize tx", func(t *testing.T) {
			t.Parallel()

			cfg := cloneLegacyPoolTestChainConfig(params.TestChainConfig)
			cfg.TIPRandomizeDisableBlock = big.NewInt(fork)

			diskdb := rawdb.NewMemoryDatabase()
			statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(diskdb))
			baseChain := newTestBlockChain(cfg, 10_000_000, statedb, new(event.Feed))
			chain := &reorgBlockChain{BlockChain: baseChain, blocks: make(map[common.Hash]*types.Block)}

			pool, signerKey := setupPoolWithChain(chain)
			defer pool.Close()

			signerAddr := crypto.PubkeyToAddress(signerKey.PublicKey)
			testAddBalance(pool, signerAddr, balance)
			pool.SetSigner(func(addr common.Address) bool { return addr == signerAddr })

			ancestor := types.NewBlock(&types.Header{
				Root: types.EmptyRootHash, Number: big.NewInt(fork - 2), Difficulty: common.Big0, GasLimit: 10_000_000,
			}, nil, nil, trie.NewStackTrie(nil))
			zeroRand := signToTx(t, pool.signer, signerKey, 0, common.RandomizeSMCBinary, common.Big0)
			oldBlock := types.NewBlock(&types.Header{
				ParentHash: ancestor.Hash(), Root: types.EmptyRootHash, Number: big.NewInt(fork - 1), Difficulty: common.Big0, GasLimit: 10_000_000, Extra: []byte("old"),
			}, &types.Body{Transactions: []*types.Transaction{zeroRand}}, nil, trie.NewStackTrie(nil))
			newBlock := types.NewBlock(&types.Header{
				ParentHash: ancestor.Hash(), Root: types.EmptyRootHash, Number: big.NewInt(fork - 1), Difficulty: common.Big0, GasLimit: 10_000_000, Extra: []byte("new"),
			}, nil, nil, trie.NewStackTrie(nil))
			chain.blocks[ancestor.Hash()] = ancestor
			chain.blocks[oldBlock.Hash()] = oldBlock
			chain.blocks[newBlock.Hash()] = newBlock

			<-pool.requestReset(nil, oldBlock.Header())
			// Reorg from oldBlock (contains zeroRand) to newBlock (empty; pending = fork).
			<-pool.requestReset(oldBlock.Header(), newBlock.Header())

			if pool.Has(zeroRand.Hash()) {
				t.Fatal("zero-price randomize tx was reinjected into post-fork pool during reorg")
			}
			if err := validatePoolInternals(pool); err != nil {
				t.Fatalf("pool internal state corrupted: %v", err)
			}
		})

		t.Run("reverse reorg rejects reinjected non-signer randomize tx", func(t *testing.T) {
			t.Parallel()

			cfg := cloneLegacyPoolTestChainConfig(params.TestChainConfig)
			cfg.TIPRandomizeDisableBlock = big.NewInt(fork)

			diskdb := rawdb.NewMemoryDatabase()
			statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(diskdb))
			baseChain := newTestBlockChain(cfg, 10_000_000, statedb, new(event.Feed))
			chain := &reorgBlockChain{BlockChain: baseChain, blocks: make(map[common.Hash]*types.Block)}

			pool, signerKey := setupPoolWithChain(chain)
			defer pool.Close()

			nonSignerKey, _ := crypto.GenerateKey()
			signerAddr := crypto.PubkeyToAddress(signerKey.PublicKey)
			nonSignerAddr := crypto.PubkeyToAddress(nonSignerKey.PublicKey)
			testAddBalance(pool, signerAddr, balance)
			testAddBalance(pool, nonSignerAddr, balance)
			pool.SetSigner(func(addr common.Address) bool { return addr == signerAddr })

			ancestor := types.NewBlock(&types.Header{
				Root: types.EmptyRootHash, Number: big.NewInt(fork - 3), Difficulty: common.Big0, GasLimit: 10_000_000,
			}, nil, nil, trie.NewStackTrie(nil))
			oldB1 := types.NewBlock(&types.Header{
				ParentHash: ancestor.Hash(), Root: types.EmptyRootHash, Number: big.NewInt(fork - 2), Difficulty: common.Big0, GasLimit: 10_000_000, Extra: []byte("old-1"),
			}, nil, nil, trie.NewStackTrie(nil))
			oldB2 := types.NewBlock(&types.Header{
				ParentHash: oldB1.Hash(), Root: types.EmptyRootHash, Number: big.NewInt(fork - 1), Difficulty: common.Big0, GasLimit: 10_000_000, Extra: []byte("old-2"),
			}, nil, nil, trie.NewStackTrie(nil))
			price := new(big.Int).Mul(params.GetMinGasPrice(big.NewInt(fork), pool.chainconfig), big.NewInt(2))
			nonSignerRand := signToTx(t, pool.signer, nonSignerKey, 0, common.RandomizeSMCBinary, price)
			oldForkBlock := types.NewBlock(&types.Header{
				ParentHash: oldB2.Hash(), Root: types.EmptyRootHash, Number: big.NewInt(fork), Difficulty: common.Big0, GasLimit: 10_000_000, Extra: []byte("old-fork"),
			}, &types.Body{Transactions: []*types.Transaction{nonSignerRand}}, nil, trie.NewStackTrie(nil))
			newPreForkBlock := types.NewBlock(&types.Header{
				ParentHash: ancestor.Hash(), Root: types.EmptyRootHash, Number: big.NewInt(fork - 2), Difficulty: common.Big0, GasLimit: 10_000_000, Extra: []byte("new-prefork"),
			}, nil, nil, trie.NewStackTrie(nil))
			for _, blk := range []*types.Block{ancestor, oldB1, oldB2, oldForkBlock, newPreForkBlock} {
				chain.blocks[blk.Hash()] = blk
			}

			<-pool.requestReset(nil, oldForkBlock.Header())
			// Reorg from oldForkBlock (contains nonSignerRand) back to newPreForkBlock (pending = fork-1 < fork).
			<-pool.requestReset(oldForkBlock.Header(), newPreForkBlock.Header())

			if pool.Has(nonSignerRand.Hash()) {
				t.Fatal("non-signer randomize tx was reinjected into pre-fork pool during reverse reorg")
			}
			if err := validatePoolInternals(pool); err != nil {
				t.Fatalf("pool internal state corrupted: %v", err)
			}
		})
	})
}
