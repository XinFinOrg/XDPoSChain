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

package core

import (
	"errors"
	"math/big"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// TestBlockchainInitHook pins that a live tracer attached through vm.Config
// receives the chain configuration when the blockchain is created. The supply
// tracer decides from this hook whether SELFDESTRUCT still burns the destructed
// balance (EIP-8246); if the call disappears the tracer keeps the pre-fork
// accounting silently, so the delivery itself needs a guard.
func TestBlockchainInitHook(t *testing.T) {
	gspec := &Genesis{
		Config: &params.ChainConfig{
			ChainID:        big.NewInt(1338),
			HomesteadBlock: new(big.Int),
			Ethash:         new(params.EthashConfig),
		},
		Alloc: types.GenesisAlloc{
			common.Address{1}: {Balance: big.NewInt(1)},
		},
		Difficulty: big.NewInt(1),
	}

	var (
		calls  int
		gotCfg *params.ChainConfig
	)
	hooks := &tracing.Hooks{
		OnBlockchainInit: func(chainConfig *params.ChainConfig) {
			calls++
			gotCfg = chainConfig
		},
	}
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{Tracer: hooks})
	if err != nil {
		t.Fatalf("failed to create the blockchain: %v", err)
	}
	defer chain.Stop()

	if calls != 1 {
		t.Fatalf("OnBlockchainInit called %d time(s), want 1", calls)
	}
	if gotCfg == nil {
		t.Fatal("OnBlockchainInit received a nil chain config")
	}
	if gotCfg.ChainID.Cmp(gspec.Config.ChainID) != 0 {
		t.Errorf("OnBlockchainInit chain id = %v, want %v", gotCfg.ChainID, gspec.Config.ChainID)
	}
	if gotCfg.HomesteadBlock.Cmp(gspec.Config.HomesteadBlock) != 0 {
		t.Errorf("OnBlockchainInit homestead block = %v, want %v", gotCfg.HomesteadBlock, gspec.Config.HomesteadBlock)
	}
	if gotCfg.AmsterdamBlock != nil {
		t.Errorf("OnBlockchainInit Amsterdam block = %v, want nil", gotCfg.AmsterdamBlock)
	}
}

// checkTraceMuHeld probes chain.traceMu from inside a tracer callback. A live-tracer
// lifecycle holds the mutex from OnBlockStart through OnBlockEnd, OnTxEnd included; if the
// callback can acquire it, the lock does not cover the lifecycle.
func checkTraceMuHeld(t *testing.T, chain *BlockChain) {
	t.Helper()
	if chain == nil || !chain.traceMu.TryLock() {
		return
	}
	chain.traceMu.Unlock()
	t.Error("live-tracer callback ran without traceMu held")
}

// waitImport waits for a concurrent import result and names the import on failure.
func waitImport(t *testing.T, name string, results <-chan error) {
	t.Helper()
	select {
	case err := <-results:
		if err != nil {
			t.Fatalf("%s import failed: %v", name, err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("%s import did not finish", name)
	}
}

// stopChainBounded stops chain without letting a stalled import keep the test from
// reporting its own failure.
func stopChainBounded(t *testing.T, chain *BlockChain) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		chain.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Error("BlockChain.Stop did not return; an import is still stalled")
	}
}

// TestLiveTracerLifecycle pins which import paths drive the live tracer, and
// that every callback sits inside an OnBlockStart/OnBlockEnd pair. PrepareBlock
// computes speculatively and must stay silent, or its transactions would
// accumulate into the block another goroutine is tracing. InsertBlock commits
// its result and must fire the callbacks through its own lifecycle, and the
// batch insertion path must keep firing them.
func TestLiveTracerLifecycle(t *testing.T) {
	t.Parallel()

	var (
		key, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr   = crypto.PubkeyToAddress(key.PublicKey)
		to     = common.HexToAddress("0x000000000000000000000000000000000000aaaa")
		config = params.AllEthashProtocolChanges.Clone()
		gspec  = &Genesis{
			Config:  config,
			BaseFee: big.NewInt(params.InitialBaseFee),
			Alloc: types.GenesisAlloc{
				addr: {Balance: big.NewInt(params.Ether)},
			},
		}
		chain  *BlockChain
		events []string
	)
	// The imports below run in isolation, so a mutex that can be acquired inside a
	// callback is a real gap rather than another import holding it.
	hooks := &tracing.Hooks{
		OnBlockStart: func(tracing.BlockEvent) { checkTraceMuHeld(t, chain); events = append(events, "start") },
		OnTxEnd:      func(*types.Receipt, error) { checkTraceMuHeld(t, chain); events = append(events, "tx") },
		OnBlockEnd:   func(error) { checkTraceMuHeld(t, chain); events = append(events, "end") },
	}
	var err error
	chain, err = NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{Tracer: hooks})
	if err != nil {
		t.Fatalf("failed to create the blockchain: %v", err)
	}
	defer chain.Stop()

	signer := types.LatestSigner(gspec.Config)
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 3, func(i int, b *BlockGen) {
		b.SetCoinbase(common.Address{1})
		b.AddTx(types.MustSignNewTx(key, signer, &types.LegacyTx{
			Nonce:    uint64(i),
			To:       &to,
			Gas:      params.TxGas,
			GasPrice: new(big.Int).Mul(big.NewInt(100), big.NewInt(params.GWei)),
			Value:    big.NewInt(1),
		}))
	})
	// A fresh single-block insertion runs outside processBlock, so it has to
	// provide the lifecycle itself.
	if err := chain.InsertBlock(blocks[0]); err != nil {
		t.Fatalf("failed to insert the prepared block: %v", err)
	}
	if want := []string{"start", "tx", "end"}; !slices.Equal(events, want) {
		t.Fatalf("single-block insertion events = %v, want %v", events, want)
	}
	// PrepareBlock calculates the next block without committing it and must not
	// touch the tracer.
	events = nil
	if err := chain.PrepareBlock(blocks[1]); err != nil {
		t.Fatalf("failed to prepare the block: %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("PrepareBlock fired tracer events: %v", events)
	}
	// InsertBlock cannot reuse that untraced result when a tracer is configured:
	// it executes the block again so the committed block still gets callbacks.
	events = nil
	if err := chain.InsertBlock(blocks[1]); err != nil {
		t.Fatalf("failed to insert the prepared block: %v", err)
	}
	if want := []string{"start", "tx", "end"}; !slices.Equal(events, want) {
		t.Fatalf("prepared-block insertion events = %v, want %v", events, want)
	}
	// The batch path keeps its own lifecycle too.
	events = nil
	if _, err := chain.InsertChain(blocks[2:]); err != nil {
		t.Fatalf("failed to insert the batch block: %v", err)
	}
	if want := []string{"start", "tx", "end"}; !slices.Equal(events, want) {
		t.Fatalf("batch insertion events = %v, want %v", events, want)
	}
}

// TestLiveTracerLifecycleSerialized pins that the batch and single-block import
// paths cannot run their tracer lifecycles at the same time. Both execute before
// they take chainmu, and the hooks are shared, so an overlapping pair would mix
// the state of two blocks.
func TestLiveTracerLifecycleSerialized(t *testing.T) {
	t.Parallel()

	var (
		key, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr   = crypto.PubkeyToAddress(key.PublicKey)
		to     = common.HexToAddress("0x000000000000000000000000000000000000aaaa")
		config = params.AllEthashProtocolChanges.Clone()
		gspec  = &Genesis{
			Config:  config,
			BaseFee: big.NewInt(params.InitialBaseFee),
			Alloc: types.GenesisAlloc{
				addr: {Balance: big.NewInt(params.Ether)},
			},
		}
		chain    *BlockChain
		active   atomic.Int32
		overlap  atomic.Bool
		mu       sync.Mutex
		current  common.Hash
		starts   = make(map[common.Hash]int)
		ends     = make(map[common.Hash]int)
		firstAt  = make(chan struct{})
		firstGo  = make(chan struct{})
		firstOne sync.Once
	)
	// The lifecycle has to hold traceMu from OnBlockStart through OnBlockEnd. The
	// overlap counter alone would pass a missing lock whenever the two imports do
	// not line up, so the callbacks probe the mutex directly. The first callback
	// stays open until the other import reaches admission: a gate that drops a
	// different-hash lifecycle fails the per-hash counts below.
	hooks := &tracing.Hooks{
		OnBlockStart: func(ev tracing.BlockEvent) {
			checkTraceMuHeld(t, chain)
			mu.Lock()
			starts[ev.Block.Hash()]++
			current = ev.Block.Hash()
			mu.Unlock()
			if active.Add(1) > 1 {
				overlap.Store(true)
			}
			firstOne.Do(func() {
				close(firstAt)
				<-firstGo
			})
		},
		OnTxEnd: func(*types.Receipt, error) {
			time.Sleep(5 * time.Millisecond)
		},
		OnBlockEnd: func(error) {
			checkTraceMuHeld(t, chain)
			mu.Lock()
			ends[current]++
			mu.Unlock()
			active.Add(-1)
		},
	}
	var err error
	chain, err = NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{Tracer: hooks})
	if err != nil {
		t.Fatalf("failed to create the blockchain: %v", err)
	}
	defer stopChainBounded(t, chain)
	releaseFirst := sync.OnceFunc(func() { close(firstGo) })
	defer releaseFirst()

	signer := types.LatestSigner(gspec.Config)
	// Two competing blocks at height 1. The different coinbases give them
	// different hashes, so both imports execute regardless of fork choice.
	generate := func(coinbase common.Address) types.Blocks {
		_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
			b.SetCoinbase(coinbase)
			b.AddTx(types.MustSignNewTx(key, signer, &types.LegacyTx{
				Nonce:    0,
				To:       &to,
				Gas:      params.TxGas,
				GasPrice: new(big.Int).Mul(big.NewInt(100), big.NewInt(params.GWei)),
				Value:    big.NewInt(1),
			}))
		})
		return blocks
	}
	single, batch := generate(common.Address{1}), generate(common.Address{2})

	batchAtGate := make(chan struct{})
	var batchOnce sync.Once
	batchHook := func(bc *BlockChain, traced bool) {
		if bc != chain {
			return
		}
		batchOnce.Do(func() { close(batchAtGate) })
	}
	testHookAfterBatchAdmission.Store(&batchHook)
	defer testHookAfterBatchAdmission.Store(nil)

	type importResult struct {
		name string
		err  error
	}
	results := make(chan importResult, 2)
	// The single-block import goes first and holds its lifecycle open, so the
	// batch reaches admission while that lifecycle is still running.
	go func() {
		results <- importResult{"single-block", chain.InsertBlock(single[0])}
	}()
	select {
	case <-firstAt:
	case <-time.After(10 * time.Second):
		t.Fatal("single-block import never reached OnBlockStart")
	}
	go func() {
		_, err := chain.InsertChain(batch)
		results <- importResult{"batch", err}
	}()
	select {
	case <-batchAtGate:
	case <-time.After(10 * time.Second):
		t.Fatal("batch import never reached tracer admission")
	}
	releaseFirst()
	pending := map[string]bool{"single-block": true, "batch": true}
	for range 2 {
		select {
		case result := <-results:
			delete(pending, result.name)
			if result.err != nil {
				t.Fatalf("%s import failed: %v", result.name, result.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("concurrent import stalled: single-block=%v batch=%v", pending["single-block"], pending["batch"])
		}
	}
	if overlap.Load() {
		t.Fatal("live-tracer lifecycles overlapped")
	}
	if got := active.Load(); got != 0 {
		t.Fatalf("%d live-tracer lifecycle(s) left open", got)
	}
	mu.Lock()
	defer mu.Unlock()
	for name, block := range map[string]*types.Block{"single-block": single[0], "batch": batch[0]} {
		if got := starts[block.Hash()]; got != 1 {
			t.Fatalf("OnBlockStart called %d time(s) for the %s block, want 1", got, name)
		}
		if got := ends[block.Hash()]; got != 1 {
			t.Fatalf("OnBlockEnd called %d time(s) for the %s block, want 1", got, name)
		}
	}
}

// TestLiveTracerBatchStopsQueuedOnMutex pins that a batch whose lifecycle is
// already admitted but still queued on traceMu answers an interruption before it
// starts any callback or executes the block.
func TestLiveTracerBatchStopsQueuedOnMutex(t *testing.T) {
	gspec := &Genesis{
		Config:  params.AllEthashProtocolChanges.Clone(),
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc:   types.GenesisAlloc{common.Address{1}: {Balance: big.NewInt(params.Ether)}},
	}
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, nil)

	var starts, ends atomic.Int32
	hooks := &tracing.Hooks{
		OnBlockStart: func(tracing.BlockEvent) { starts.Add(1) },
		OnBlockEnd:   func(error) { ends.Add(1) },
	}
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{Tracer: hooks})
	if err != nil {
		t.Fatalf("failed to create the blockchain: %v", err)
	}
	// Hold traceMu so the import is admitted and queued instead of tracing. The
	// defer releases it before Stop, which would otherwise wait for the queued
	// lifecycle forever.
	chain.traceMu.Lock()
	unlocked := false
	defer func() {
		if !unlocked {
			chain.traceMu.Unlock()
		}
		chain.InterruptInsert(false)
		stopChainBounded(t, chain)
	}()

	atAdmission := make(chan struct{})
	var (
		once     sync.Once
		admitted atomic.Bool
	)
	admissionHook := func(bc *BlockChain, traced bool) {
		if bc != chain {
			return
		}
		admitted.Store(traced)
		once.Do(func() { close(atAdmission) })
	}
	testHookAfterBatchAdmission.Store(&admissionHook)
	defer testHookAfterBatchAdmission.Store(nil)

	done := make(chan error, 1)
	go func() {
		_, err := chain.InsertChain(blocks)
		done <- err
	}()
	select {
	case <-atAdmission:
	case <-time.After(10 * time.Second):
		t.Fatal("batch import never reached tracer admission")
	}
	if !admitted.Load() {
		t.Fatal("batch import was not admitted to the live tracer")
	}
	chain.InterruptInsert(true)
	chain.traceMu.Unlock()
	unlocked = true
	select {
	case err := <-done:
		if !errors.Is(err, ErrInsertionInterrupted) {
			t.Fatalf("batch import error = %v, want %v", err, ErrInsertionInterrupted)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("batch import did not finish after the interruption")
	}
	if got := starts.Load(); got != 0 {
		t.Fatalf("OnBlockStart called %d time(s), want 0", got)
	}
	if got := ends.Load(); got != 0 {
		t.Fatalf("OnBlockEnd called %d time(s), want 0", got)
	}
}

// TestLiveTracerSingleBlockStopsQueuedOnMutex pins that a committed single-block
// import interrupted while queued on traceMu answers before OnBlockStart.
func TestLiveTracerSingleBlockStopsQueuedOnMutex(t *testing.T) {
	gspec := &Genesis{
		Config:  params.AllEthashProtocolChanges.Clone(),
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc:   types.GenesisAlloc{common.Address{1}: {Balance: big.NewInt(params.Ether)}},
	}
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, nil)

	var starts, ends atomic.Int32
	hooks := &tracing.Hooks{
		OnBlockStart: func(tracing.BlockEvent) { starts.Add(1) },
		OnBlockEnd:   func(error) { ends.Add(1) },
	}
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{Tracer: hooks})
	if err != nil {
		t.Fatalf("failed to create the blockchain: %v", err)
	}
	// Hold traceMu so the import parks after its pre-lifecycle checks instead of
	// tracing. The defer releases it before Stop.
	chain.traceMu.Lock()
	unlocked := false
	defer func() {
		if !unlocked {
			chain.traceMu.Unlock()
		}
		chain.InterruptInsert(false)
		stopChainBounded(t, chain)
	}()

	atMutex := make(chan struct{})
	var once sync.Once
	mutexHook := func(bc *BlockChain) {
		if bc != chain {
			return
		}
		once.Do(func() { close(atMutex) })
	}
	testHookBeforeSingleBlockMutex.Store(&mutexHook)
	defer testHookBeforeSingleBlockMutex.Store(nil)

	done := make(chan error, 1)
	go func() { done <- chain.InsertBlock(blocks[0]) }()
	select {
	case <-atMutex:
	case <-time.After(10 * time.Second):
		t.Fatal("single-block import never reached traceMu")
	}
	chain.InterruptInsert(true)
	chain.traceMu.Unlock()
	unlocked = true
	select {
	case err := <-done:
		if !errors.Is(err, ErrInsertionInterrupted) {
			t.Fatalf("single-block import error = %v, want %v", err, ErrInsertionInterrupted)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("single-block import did not finish after the interruption")
	}
	if got := starts.Load(); got != 0 {
		t.Fatalf("OnBlockStart called %d time(s), want 0", got)
	}
	if got := ends.Load(); got != 0 {
		t.Fatalf("OnBlockEnd called %d time(s), want 0", got)
	}
}

// TestLiveTracerCommitOutcome pins that the single-block path reports the commit
// outcome after the execution lifecycle. An interruption in the
// lifecycle-to-write gap ends OnBlockEnd with nil and OnBlockCommitted with the
// interruption, so a tracer that publishes on commit does not record the block.
func TestLiveTracerCommitOutcome(t *testing.T) {
	gspec := &Genesis{
		Config:  params.AllEthashProtocolChanges.Clone(),
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc:   types.GenesisAlloc{common.Address{1}: {Balance: big.NewInt(params.Ether)}},
	}
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, nil)

	var (
		chain       *BlockChain
		blockEndErr error
		commitErr   error
		commitHash  common.Hash
	)
	hooks := &tracing.Hooks{
		OnBlockStart: func(tracing.BlockEvent) {},
		OnBlockEnd:   func(err error) { blockEndErr = err },
		OnBlockCommitted: func(hash common.Hash, err error) {
			checkTraceMuHeld(t, chain)
			commitHash, commitErr = hash, err
		},
	}
	var err error
	chain, err = NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{Tracer: hooks})
	if err != nil {
		t.Fatalf("failed to create the blockchain: %v", err)
	}
	defer chain.Stop()
	defer chain.InterruptInsert(false)
	hook := func(bc *BlockChain) {
		if bc != chain {
			return
		}
		chain.InterruptInsert(true)
	}
	testHookAfterSingleBlockTrace.Store(&hook)
	defer testHookAfterSingleBlockTrace.Store(nil)

	if err := chain.InsertBlock(blocks[0]); !errors.Is(err, ErrInsertionInterrupted) {
		t.Fatalf("single-block import error = %v, want %v", err, ErrInsertionInterrupted)
	}
	if blockEndErr != nil {
		t.Fatalf("OnBlockEnd error = %v, want nil for a successful execution", blockEndErr)
	}
	if !errors.Is(commitErr, ErrInsertionInterrupted) {
		t.Fatalf("OnBlockCommitted error = %v, want %v", commitErr, ErrInsertionInterrupted)
	}
	if commitHash != blocks[0].Hash() {
		t.Fatalf("OnBlockCommitted hash = %v, want %v", commitHash, blocks[0].Hash())
	}
}

// TestLiveTracerStopWaitsForCommit pins that an insertion paused after its
// traced execution still holds tracer admission and the wait group: Stop must
// not reach OnClose before the commit callback.
func TestLiveTracerStopWaitsForCommit(t *testing.T) {
	gspec := &Genesis{
		Config:  params.AllEthashProtocolChanges.Clone(),
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc:   types.GenesisAlloc{common.Address{1}: {Balance: big.NewInt(params.Ether)}},
	}
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, nil)

	var (
		atTrace    = make(chan struct{})
		release    = make(chan struct{})
		atDrain    = make(chan struct{})
		afterDrain = make(chan struct{})
		stopped    = make(chan struct{})
		closeOrder atomic.Bool
		traceOnce  sync.Once
		stopOnce   sync.Once
	)
	hooks := &tracing.Hooks{
		OnBlockStart: func(tracing.BlockEvent) {},
		OnBlockEnd:   func(error) {},
		OnBlockCommitted: func(common.Hash, error) {
			if closeOrder.Load() {
				t.Error("OnBlockCommitted ran after OnClose")
			}
		},
		OnClose: func() { closeOrder.Store(true) },
	}
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{Tracer: hooks})
	if err != nil {
		t.Fatalf("failed to create the blockchain: %v", err)
	}
	releaseOnce := sync.OnceFunc(func() { close(release) })
	startStop := func() {
		chain.Stop()
		close(stopped)
	}
	// A failed test must release the insertion and wait for the Stop it started.
	defer func() {
		releaseOnce()
		stopOnce.Do(startStop)
		select {
		case <-stopped:
		case <-time.After(10 * time.Second):
			t.Error("BlockChain.Stop did not return")
		}
	}()
	traceHook := func(bc *BlockChain) {
		if bc != chain {
			return
		}
		traceOnce.Do(func() {
			close(atTrace)
			<-release
		})
	}
	testHookAfterSingleBlockTrace.Store(&traceHook)
	defer testHookAfterSingleBlockTrace.Store(nil)
	beforeDrainHook := func(bc *BlockChain) {
		if bc != chain {
			return
		}
		close(atDrain)
	}
	testHookBeforeTracerDrain.Store(&beforeDrainHook)
	defer testHookBeforeTracerDrain.Store(nil)
	afterDrainHook := func(bc *BlockChain) {
		if bc != chain {
			return
		}
		close(afterDrain)
	}
	testHookAfterTracerDrain.Store(&afterDrainHook)
	defer testHookAfterTracerDrain.Store(nil)

	inserted := make(chan error, 1)
	go func() { inserted <- chain.InsertBlock(blocks[0]) }()
	select {
	case <-atTrace:
	case <-time.After(10 * time.Second):
		t.Fatal("single-block insertion never reached the post-trace hook")
	}
	go stopOnce.Do(startStop)
	select {
	case <-atDrain:
	case <-time.After(10 * time.Second):
		t.Fatal("Stop never reached the tracer drain")
	}
	// Stop is in the drain wait. The insertion is paused after its traced
	// execution, so neither the drain nor OnClose may complete until it finishes.
	select {
	case <-afterDrain:
		t.Fatal("the drain returned while the insertion was paused")
	case <-time.After(100 * time.Millisecond):
	}
	if closeOrder.Load() {
		t.Fatal("OnClose ran while the insertion was paused")
	}
	releaseOnce()
	select {
	case err := <-inserted:
		if !errors.Is(err, ErrChainStopped) && !errors.Is(err, ErrInsertionInterrupted) {
			t.Fatalf("single-block import error = %v, want a local interruption", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("single-block insertion did not finish after the release")
	}
	select {
	case <-afterDrain:
	case <-time.After(10 * time.Second):
		t.Fatal("the drain did not return after the insertion finished")
	}
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("Stop did not return")
	}
	if !closeOrder.Load() {
		t.Fatal("OnClose did not run after the drain")
	}
}

// TestLiveTracerStopDrainsLifecycle pins that Stop does not release the tracer
// while a lifecycle is still running. A single-block insertion traces before it
// registers with bc.wg, so the chain mutex and the wait group alone do not cover
// it: OnClose must wait for the callback pair itself.
func TestLiveTracerStopDrainsLifecycle(t *testing.T) {
	gspec := &Genesis{
		Config:  params.AllEthashProtocolChanges.Clone(),
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc: types.GenesisAlloc{
			common.Address{1}: {Balance: big.NewInt(params.Ether)},
		},
	}
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, nil)

	var (
		started      = make(chan struct{})
		startRelease = make(chan struct{})
		endEntered   = make(chan struct{})
		endRelease   = make(chan struct{})
		ended        = make(chan struct{})
		drained      = make(chan struct{})
		afterDrained = make(chan struct{})
		closed       = make(chan struct{})
		startOnce    sync.Once
		endOnce      sync.Once
		blockEndErr  error
		overlap      atomic.Bool
	)
	hooks := &tracing.Hooks{
		OnBlockStart: func(tracing.BlockEvent) {
			startOnce.Do(func() { close(started) })
			<-startRelease
		},
		OnBlockEnd: func(err error) {
			blockEndErr = err
			endOnce.Do(func() { close(endEntered) })
			<-endRelease
			close(ended)
		},
		OnClose: func() {
			select {
			case <-ended:
			default:
				overlap.Store(true)
			}
			close(closed)
		},
	}
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{Tracer: hooks})
	if err != nil {
		t.Fatalf("failed to create the blockchain: %v", err)
	}
	hook := func(bc *BlockChain) {
		if bc == chain {
			close(drained)
		}
	}
	afterHook := func(bc *BlockChain) {
		if bc == chain {
			close(afterDrained)
		}
	}
	testHookBeforeTracerDrain.Store(&hook)
	testHookAfterTracerDrain.Store(&afterHook)
	defer testHookBeforeTracerDrain.Store(nil)
	defer testHookAfterTracerDrain.Store(nil)
	// A failed test must not leave the insertion blocked in a callback, or the
	// deferred Stop below would wait for the drain forever. A barrier that was
	// never reached is already released by the time its callback arrives.
	startReleaseOnce := sync.OnceFunc(func() { close(startRelease) })
	endReleaseOnce := sync.OnceFunc(func() { close(endRelease) })
	defer func() {
		startReleaseOnce()
		endReleaseOnce()
		stopChainBounded(t, chain)
	}()

	inserted := make(chan error, 1)
	go func() {
		// The chain is stopped below, so the insertion ends with the local
		// interruption sentinel. The callbacks are checked below; the result
		// distinguishes an interrupted lifecycle from a successful trace whose
		// write failed after Stop closed the chain mutex.
		inserted <- chain.InsertBlock(blocks[0])
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("single-block insertion never reached OnBlockStart")
	}

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		chain.Stop()
	}()
	select {
	case <-drained:
	case <-time.After(10 * time.Second):
		t.Fatal("Stop never reached the tracer drain")
	}
	// Stop has closed admission and registered the drain wait. OnClose must not have
	// run, and the drain must not have returned while the lifecycle is blocked.
	select {
	case <-closed:
		t.Fatal("OnClose ran while a live-tracer lifecycle was active")
	default:
	}
	select {
	case <-afterDrained:
		t.Fatal("the drain returned while the lifecycle was still active")
	case <-time.After(100 * time.Millisecond):
	}
	startReleaseOnce()
	select {
	case <-endEntered:
	case <-time.After(10 * time.Second):
		t.Fatal("OnBlockEnd did not run after OnBlockStart was released")
	}
	// OnBlockEnd is now blocked. The gate's leave runs after it returns, so neither
	// the drain nor OnClose may complete while it is still in the callback.
	select {
	case <-closed:
		t.Fatal("OnClose ran while OnBlockEnd was blocked")
	default:
	}
	select {
	case <-afterDrained:
		t.Fatal("the drain returned while OnBlockEnd was blocked")
	case <-time.After(100 * time.Millisecond):
	}
	endReleaseOnce()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("OnBlockEnd did not finish after it was released")
	}
	select {
	case <-afterDrained:
	case <-time.After(10 * time.Second):
		t.Fatal("the drain did not return after the lifecycle was released")
	}
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("OnClose did not run after the lifecycle drained")
	}
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("Stop did not return after the lifecycle drained")
	}
	select {
	case err := <-inserted:
		if !errors.Is(err, ErrInsertionInterrupted) {
			t.Fatalf("interrupted insertion error: have %v want %v", err, ErrInsertionInterrupted)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("single-block insertion did not finish after the drain")
	}
	if !errors.Is(blockEndErr, ErrInsertionInterrupted) {
		t.Fatalf("OnBlockEnd error: have %v want %v", blockEndErr, ErrInsertionInterrupted)
	}
	if overlap.Load() {
		t.Fatal("OnClose ran before OnBlockEnd")
	}
}

// TestLiveTracerAdoptsBlockStoredByConcurrentImport pins that a committed
// single-block insertion does not run a lifecycle for a block a concurrent batch
// import stored after the insertion's first known-block look. That import ran a
// lifecycle of its own, so tracing the stored block again would duplicate the
// tracer output for one block.
func TestLiveTracerAdoptsBlockStoredByConcurrentImport(t *testing.T) {
	var (
		key, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr   = crypto.PubkeyToAddress(key.PublicKey)
		to     = common.HexToAddress("0x000000000000000000000000000000000000aaaa")
		config = params.AllEthashProtocolChanges.Clone()
		gspec  = &Genesis{
			Config:  config,
			BaseFee: big.NewInt(params.InitialBaseFee),
			Alloc: types.GenesisAlloc{
				addr: {Balance: big.NewInt(params.Ether)},
			},
		}
	)
	signer := types.LatestSigner(gspec.Config)
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		b.SetCoinbase(common.Address{1})
		b.AddTx(types.MustSignNewTx(key, signer, &types.LegacyTx{
			Nonce:    0,
			To:       &to,
			Gas:      params.TxGas,
			GasPrice: new(big.Int).Mul(big.NewInt(100), big.NewInt(params.GWei)),
			Value:    big.NewInt(1),
		}))
	})
	var (
		starts      atomic.Int32
		ends        atomic.Int32
		batchStart  = make(chan struct{})
		singleReady = make(chan struct{})
		singleGo    = make(chan struct{})
		once        sync.Once
	)
	hooks := &tracing.Hooks{
		OnBlockStart: func(tracing.BlockEvent) {
			starts.Add(1)
			once.Do(func() { close(batchStart) })
		},
		OnBlockEnd: func(error) { ends.Add(1) },
	}
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{Tracer: hooks})
	if err != nil {
		t.Fatalf("failed to create the blockchain: %v", err)
	}
	defer stopChainBounded(t, chain)
	hook := func(bc *BlockChain) {
		if bc != chain {
			return
		}
		close(singleReady)
		<-singleGo
	}
	testHookBeforeSingleBlockTracing.Store(&hook)
	defer testHookBeforeSingleBlockTracing.Store(nil)
	// A failed test must not leave the single-block insertion parked at the hook.
	singleOnce := sync.OnceFunc(func() { close(singleGo) })
	defer singleOnce()

	// The single-block insertion goes first, so it passes the downloading-block
	// check before the batch marks the block, and stops just before tracer
	// admission. The batch then takes traceMu and stores the block.
	singleDone := make(chan error, 1)
	go func() { singleDone <- chain.InsertBlock(blocks[0]) }()
	select {
	case <-singleReady:
	case <-time.After(10 * time.Second):
		t.Fatal("single-block insertion never reached tracer admission")
	}
	batchDone := make(chan error, 1)
	go func() {
		_, err := chain.InsertChain(blocks)
		batchDone <- err
	}()
	select {
	case <-batchStart:
	case <-time.After(10 * time.Second):
		t.Fatal("batch import never reached OnBlockStart")
	}
	// OnBlockStart only says the batch began tracing. Wait for it to finish and
	// confirm it stored the block before letting the single-block call run, or the
	// single-block write could supply the only lifecycle pair.
	select {
	case err := <-batchDone:
		if err != nil {
			t.Fatalf("batch import failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("batch import did not finish")
	}
	if !chain.HasExecutedBlock(blocks[0].Hash(), blocks[0].NumberU64()) {
		t.Fatal("batch import returned without storing the block")
	}
	singleOnce()
	waitImport(t, "single-block", singleDone)
	if got := starts.Load(); got != 1 {
		t.Fatalf("OnBlockStart called %d time(s) for one stored block, want 1", got)
	}
	if got := ends.Load(); got != 1 {
		t.Fatalf("OnBlockEnd called %d time(s) for one stored block, want 1", got)
	}
}

// TestLiveTracerDeduplicatesConcurrentTrace covers the opposite order of
// TestLiveTracerAdoptsBlockStoredByConcurrentImport: the single-block insertion
// starts tracing first, and the batch import reaches its own lifecycle while
// that trace is still open. The batch still executes and writes the block, but
// must run untraced instead of waiting for traceMu and firing a second
// lifecycle for the same block.
func TestLiveTracerDeduplicatesConcurrentTrace(t *testing.T) {
	var (
		key, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr   = crypto.PubkeyToAddress(key.PublicKey)
		to     = common.HexToAddress("0x000000000000000000000000000000000000aaaa")
		config = params.AllEthashProtocolChanges.Clone()
		gspec  = &Genesis{
			Config:  config,
			BaseFee: big.NewInt(params.InitialBaseFee),
			Alloc: types.GenesisAlloc{
				addr: {Balance: big.NewInt(params.Ether)},
			},
		}
	)
	signer := types.LatestSigner(gspec.Config)
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		b.SetCoinbase(common.Address{1})
		b.AddTx(types.MustSignNewTx(key, signer, &types.LegacyTx{
			Nonce:    0,
			To:       &to,
			Gas:      params.TxGas,
			GasPrice: new(big.Int).Mul(big.NewInt(100), big.NewInt(params.GWei)),
			Value:    big.NewInt(1),
		}))
	})
	var (
		starts        atomic.Int32
		ends          atomic.Int32
		txEnds        atomic.Int32
		singleStarted = make(chan struct{})
		singleRelease = make(chan struct{})
		batchAtGate   = make(chan struct{})
		batchGo       = make(chan struct{})
		singleOnce    sync.Once
		batchOnce     sync.Once
	)
	hooks := &tracing.Hooks{
		OnBlockStart: func(tracing.BlockEvent) {
			starts.Add(1)
			// Hold the first lifecycle open until the batch has tried to start its
			// own. A second lifecycle (the regression) must not block here.
			singleOnce.Do(func() {
				close(singleStarted)
				<-singleRelease
			})
		},
		OnTxEnd:    func(*types.Receipt, error) { txEnds.Add(1) },
		OnBlockEnd: func(error) { ends.Add(1) },
	}
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{Tracer: hooks})
	if err != nil {
		t.Fatalf("failed to create the blockchain: %v", err)
	}
	defer stopChainBounded(t, chain)
	batchHook := func(bc *BlockChain) {
		if bc != chain {
			return
		}
		batchOnce.Do(func() {
			close(batchAtGate)
			<-batchGo
		})
	}
	testHookBeforeBatchTracing.Store(&batchHook)
	defer testHookBeforeBatchTracing.Store(nil)
	// A failed test must not leave either import parked at a barrier.
	releaseOnce := sync.OnceFunc(func() { close(singleRelease) })
	goOnce := sync.OnceFunc(func() { close(batchGo) })
	defer releaseOnce()
	defer goOnce()

	singleDone := make(chan error, 1)
	go func() { singleDone <- chain.InsertBlock(blocks[0]) }()
	select {
	case <-singleStarted:
	case <-time.After(10 * time.Second):
		t.Fatal("single-block insertion never reached OnBlockStart")
	}
	batchDone := make(chan error, 1)
	go func() {
		_, err := chain.InsertChain(blocks)
		batchDone <- err
	}()
	select {
	case <-batchAtGate:
	case <-time.After(10 * time.Second):
		t.Fatal("batch import never reached tracer admission")
	}
	// The single-block lifecycle still holds traceMu. The batch must refuse to
	// trace the same block and run untraced, not queue behind the mutex.
	goOnce()
	select {
	case err := <-batchDone:
		if err != nil {
			t.Fatalf("batch import failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("batch import waited for traceMu instead of running untraced")
	}
	if !chain.HasExecutedBlock(blocks[0].Hash(), blocks[0].NumberU64()) {
		t.Fatal("batch import returned without storing the block")
	}
	if got := txEnds.Load(); got != 0 {
		t.Fatalf("refused batch emitted %d transaction callback(s), want 0", got)
	}
	releaseOnce()
	waitImport(t, "single-block", singleDone)
	if got := starts.Load(); got != 1 {
		t.Fatalf("OnBlockStart called %d time(s) for one block, want 1", got)
	}
	if got := ends.Load(); got != 1 {
		t.Fatalf("OnBlockEnd called %d time(s) for one block, want 1", got)
	}
	if got := txEnds.Load(); got != 1 {
		t.Fatalf("OnTxEnd called %d time(s) for one block, want 1", got)
	}
}

// TestLiveTracerTwoSingleImports pins that a second single-block import does not
// cancel the calculation that owns the live-tracer lifecycle. The canceled import
// would abort after OnBlockStart and publish a partial record, while the second one
// would have to trace the block the first never stored.
func TestLiveTracerTwoSingleImports(t *testing.T) {
	var (
		key, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr   = crypto.PubkeyToAddress(key.PublicKey)
		to     = common.HexToAddress("0x000000000000000000000000000000000000aaaa")
		config = params.AllEthashProtocolChanges.Clone()
		gspec  = &Genesis{
			Config:  config,
			BaseFee: big.NewInt(params.InitialBaseFee),
			Alloc: types.GenesisAlloc{
				addr: {Balance: big.NewInt(params.Ether)},
			},
		}
	)
	signer := types.LatestSigner(gspec.Config)
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		b.SetCoinbase(common.Address{1})
		b.AddTx(types.MustSignNewTx(key, signer, &types.LegacyTx{
			Nonce:    0,
			To:       &to,
			Gas:      params.TxGas,
			GasPrice: new(big.Int).Mul(big.NewInt(100), big.NewInt(params.GWei)),
			Value:    big.NewInt(1),
		}))
	})
	var (
		starts       atomic.Int32
		ends         atomic.Int32
		firstStarted = make(chan struct{})
		firstRelease = make(chan struct{})
		secondReady  = make(chan struct{})
		secondGo     = make(chan struct{})
		firstOnce    sync.Once
		secondOnce   sync.Once
	)
	hooks := &tracing.Hooks{
		OnBlockStart: func(tracing.BlockEvent) {
			starts.Add(1)
			firstOnce.Do(func() {
				close(firstStarted)
				<-firstRelease
			})
		},
		OnBlockEnd: func(error) { ends.Add(1) },
	}
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{Tracer: hooks})
	if err != nil {
		t.Fatalf("failed to create the blockchain: %v", err)
	}
	defer stopChainBounded(t, chain)
	releaseOnce := sync.OnceFunc(func() { close(firstRelease) })
	defer releaseOnce()
	secondGoOnce := sync.OnceFunc(func() { close(secondGo) })
	defer secondGoOnce()

	firstDone := make(chan error, 1)
	go func() { firstDone <- chain.InsertBlock(blocks[0]) }()
	select {
	case <-firstStarted:
	case <-time.After(10 * time.Second):
		t.Fatal("first single-block import never reached OnBlockStart")
	}
	// Only the second import hits the hook: the first one is already past it.
	secondHook := func(bc *BlockChain) {
		if bc != chain {
			return
		}
		secondOnce.Do(func() {
			close(secondReady)
			<-secondGo
		})
	}
	testHookBeforeSingleBlockTracing.Store(&secondHook)
	defer testHookBeforeSingleBlockTracing.Store(nil)

	// The second import runs its cancellation decision and stops before admission.
	secondDone := make(chan error, 1)
	go func() { secondDone <- chain.InsertBlock(blocks[0]) }()
	select {
	case <-secondReady:
	case <-time.After(10 * time.Second):
		t.Fatal("second single-block import never reached tracer admission")
	}
	// Let the first import finish while the second waits before admission. The
	// second must not have canceled the lifecycle the first owns.
	releaseOnce()
	select {
	case err := <-firstDone:
		if err != nil {
			t.Fatalf("first single-block import failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("first single-block import did not finish")
	}
	secondGoOnce()
	select {
	case err := <-secondDone:
		if err != nil {
			t.Fatalf("second single-block import failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("second single-block import did not finish")
	}
	if got := starts.Load(); got != 1 {
		t.Fatalf("OnBlockStart called %d time(s) for one block, want 1", got)
	}
	if got := ends.Load(); got != 1 {
		t.Fatalf("OnBlockEnd called %d time(s) for one block, want 1", got)
	}
}

// TestLiveTracerTracesBlockStoredUnderClaim pins that a single-block import which
// claimed a block still traces it when a batch import stores the block while the
// single-block call waits on traceMu. The batch ran untraced because of the claim,
// so adopting the stored copy without a lifecycle would leave the block with no
// callbacks at all.
func TestLiveTracerTracesBlockStoredUnderClaim(t *testing.T) {
	var (
		key, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr   = crypto.PubkeyToAddress(key.PublicKey)
		to     = common.HexToAddress("0x000000000000000000000000000000000000aaaa")
		config = params.AllEthashProtocolChanges.Clone()
		gspec  = &Genesis{
			Config:  config,
			BaseFee: big.NewInt(params.InitialBaseFee),
			Alloc: types.GenesisAlloc{
				addr: {Balance: big.NewInt(params.Ether)},
			},
		}
	)
	signer := types.LatestSigner(gspec.Config)
	generate := func(coinbase common.Address) *types.Block {
		_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
			b.SetCoinbase(coinbase)
			b.AddTx(types.MustSignNewTx(key, signer, &types.LegacyTx{
				Nonce:    0,
				To:       &to,
				Gas:      params.TxGas,
				GasPrice: new(big.Int).Mul(big.NewInt(100), big.NewInt(params.GWei)),
				Value:    big.NewInt(1),
			}))
		})
		return blocks[0]
	}
	blockY, blockX := generate(common.Address{1}), generate(common.Address{2})

	var (
		mu       sync.Mutex
		starts   = make(map[common.Hash]int)
		ends     = make(map[common.Hash]int)
		current  atomic.Pointer[types.Block]
		yStarted = make(chan struct{})
		yRelease = make(chan struct{})
		xClaimed = make(chan struct{})
		yOnce    sync.Once
		xOnce    sync.Once
	)
	hooks := &tracing.Hooks{
		OnBlockStart: func(ev tracing.BlockEvent) {
			mu.Lock()
			starts[ev.Block.Hash()]++
			mu.Unlock()
			current.Store(ev.Block)
			if ev.Block.Hash() == blockY.Hash() {
				yOnce.Do(func() {
					close(yStarted)
					<-yRelease
				})
			}
		},
		OnBlockEnd: func(error) {
			block := current.Load()
			if block == nil {
				return
			}
			mu.Lock()
			ends[block.Hash()]++
			mu.Unlock()
		},
	}
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{Tracer: hooks})
	if err != nil {
		t.Fatalf("failed to create the blockchain: %v", err)
	}
	defer stopChainBounded(t, chain)
	releaseOnce := sync.OnceFunc(func() { close(yRelease) })
	defer releaseOnce()

	// Y keeps traceMu busy; the single-block import of X claims X and queues on it.
	yDone := make(chan error, 1)
	go func() { yDone <- chain.InsertBlock(blockY) }()
	select {
	case <-yStarted:
	case <-time.After(10 * time.Second):
		t.Fatal("Y import never reached OnBlockStart")
	}
	// Only X hits the admission hook: Y is already past it.
	admissionHook := func(bc *BlockChain) {
		if bc != chain {
			return
		}
		xOnce.Do(func() { close(xClaimed) })
	}
	testHookAfterSingleBlockAdmission.Store(&admissionHook)
	defer testHookAfterSingleBlockAdmission.Store(nil)
	xDone := make(chan error, 1)
	go func() { xDone <- chain.InsertBlock(blockX) }()
	select {
	case <-xClaimed:
	case <-time.After(10 * time.Second):
		t.Fatal("X import never claimed the block")
	}
	// The batch takes chainmu and finds X claimed, so it stores X untraced.
	batchDone := make(chan error, 1)
	go func() {
		_, err := chain.InsertChain([]*types.Block{blockX})
		batchDone <- err
	}()
	select {
	case err := <-batchDone:
		if err != nil {
			t.Fatalf("batch import failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		buf := make([]byte, 1<<20)
		n := runtime.Stack(buf, true)
		t.Fatalf("batch import did not finish\n%s", buf[:n])
	}
	if !chain.HasExecutedBlock(blockX.Hash(), blockX.NumberU64()) {
		t.Fatal("batch import returned without storing the block")
	}
	// Y releases traceMu; the queued X import must trace the block the batch stored.
	releaseOnce()
	select {
	case err := <-yDone:
		if err != nil {
			t.Fatalf("Y import failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Y import did not finish")
	}
	select {
	case err := <-xDone:
		if err != nil {
			t.Fatalf("X import failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("X import did not finish")
	}
	mu.Lock()
	defer mu.Unlock()
	if got := starts[blockX.Hash()]; got != 1 {
		t.Fatalf("OnBlockStart called %d time(s) for X, want 1", got)
	}
	if got := ends[blockX.Hash()]; got != 1 {
		t.Fatalf("OnBlockEnd called %d time(s) for X, want 1", got)
	}
	if got := starts[blockY.Hash()]; got != 1 {
		t.Fatalf("OnBlockStart called %d time(s) for Y, want 1", got)
	}
	if got := ends[blockY.Hash()]; got != 1 {
		t.Fatalf("OnBlockEnd called %d time(s) for Y, want 1", got)
	}
}

// TestLiveTracerKeepsClaimUntilWrite covers the gap between the end of the
// single-block lifecycle and its write. The single-block path releases traceMu
// before it takes chainmu, so a batch that already holds chainmu can reach
// admission after that lifecycle ended but before the block is written. The
// tracer claim has to outlive the lifecycle and keep the batch untraced.
func TestLiveTracerKeepsClaimUntilWrite(t *testing.T) {
	var (
		key, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr   = crypto.PubkeyToAddress(key.PublicKey)
		to     = common.HexToAddress("0x000000000000000000000000000000000000aaaa")
		config = params.AllEthashProtocolChanges.Clone()
		gspec  = &Genesis{
			Config:  config,
			BaseFee: big.NewInt(params.InitialBaseFee),
			Alloc: types.GenesisAlloc{
				addr: {Balance: big.NewInt(params.Ether)},
			},
		}
	)
	signer := types.LatestSigner(gspec.Config)
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		b.SetCoinbase(common.Address{1})
		b.AddTx(types.MustSignNewTx(key, signer, &types.LegacyTx{
			Nonce:    0,
			To:       &to,
			Gas:      params.TxGas,
			GasPrice: new(big.Int).Mul(big.NewInt(100), big.NewInt(params.GWei)),
			Value:    big.NewInt(1),
		}))
	})
	var (
		starts        atomic.Int32
		ends          atomic.Int32
		singleAtGate  = make(chan struct{})
		singleGateGo  = make(chan struct{})
		singleAtWrite = make(chan struct{})
		singleWriteGo = make(chan struct{})
		batchAtGate   = make(chan struct{})
		batchGo       = make(chan struct{})
		onceHidden    sync.Once
		onceAtWrite   sync.Once
		onceBatch     sync.Once
	)
	hooks := &tracing.Hooks{
		OnBlockStart: func(tracing.BlockEvent) { starts.Add(1) },
		OnBlockEnd:   func(error) { ends.Add(1) },
	}
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{Tracer: hooks})
	if err != nil {
		t.Fatalf("failed to create the blockchain: %v", err)
	}
	defer stopChainBounded(t, chain)
	gateHook := func(bc *BlockChain) {
		if bc != chain {
			return
		}
		onceHidden.Do(func() {
			close(singleAtGate)
			<-singleGateGo
		})
	}
	writeHook := func(bc *BlockChain) {
		if bc != chain {
			return
		}
		onceAtWrite.Do(func() {
			close(singleAtWrite)
			<-singleWriteGo
		})
	}
	batchHook := func(bc *BlockChain) {
		if bc != chain {
			return
		}
		onceBatch.Do(func() {
			close(batchAtGate)
			<-batchGo
		})
	}
	testHookBeforeSingleBlockTracing.Store(&gateHook)
	testHookAfterSingleBlockTrace.Store(&writeHook)
	testHookBeforeBatchTracing.Store(&batchHook)
	defer testHookBeforeSingleBlockTracing.Store(nil)
	defer testHookAfterSingleBlockTrace.Store(nil)
	defer testHookBeforeBatchTracing.Store(nil)
	// A failed test must not leave any import parked at a barrier.
	gateGoOnce := sync.OnceFunc(func() { close(singleGateGo) })
	writeGoOnce := sync.OnceFunc(func() { close(singleWriteGo) })
	batchGoOnce := sync.OnceFunc(func() { close(batchGo) })
	defer gateGoOnce()
	defer writeGoOnce()
	defer batchGoOnce()

	// The single-block import passes the downloading-block check before the batch
	// marks the block, and stops before tracer admission.
	singleDone := make(chan error, 1)
	go func() { singleDone <- chain.InsertBlock(blocks[0]) }()
	select {
	case <-singleAtGate:
	case <-time.After(10 * time.Second):
		t.Fatal("single-block insertion never reached tracer admission")
	}
	// The batch takes chainmu and waits before its own admission.
	batchDone := make(chan error, 1)
	go func() {
		_, err := chain.InsertChain(blocks)
		batchDone <- err
	}()
	select {
	case <-batchAtGate:
	case <-time.After(10 * time.Second):
		t.Fatal("batch import never reached tracer admission")
	}
	// Let the single-block trace run to completion and park in the claim-to-write
	// gap while the batch still holds chainmu.
	gateGoOnce()
	select {
	case <-singleAtWrite:
	case <-time.After(10 * time.Second):
		t.Fatal("single-block insertion never reached the write")
	}
	// The batch must run untraced on the claim the single-block path still holds.
	batchGoOnce()
	select {
	case err := <-batchDone:
		if err != nil {
			t.Fatalf("batch import failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("batch import did not finish")
	}
	if !chain.HasExecutedBlock(blocks[0].Hash(), blocks[0].NumberU64()) {
		t.Fatal("batch import returned without storing the block")
	}
	writeGoOnce()
	select {
	case err := <-singleDone:
		if err != nil {
			t.Fatalf("single-block import failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("single-block import did not finish")
	}
	if got := starts.Load(); got != 1 {
		t.Fatalf("OnBlockStart called %d time(s) for one block, want 1", got)
	}
	if got := ends.Load(); got != 1 {
		t.Fatalf("OnBlockEnd called %d time(s) for one block, want 1", got)
	}
}

// TestLiveTracerTracesBlockStoredBeforeStop covers a batch that stores the
// claimed block while the single-block import is between tracer admission and
// its first stop check. The batch ran untraced because of the claim; if Stop
// then interrupts the claim owner before OnBlockStart, the stored block would
// have no lifecycle at all and a later delivery would adopt it untraced. The
// claim owner must trace the stored block even though the chain is stopping.
func TestLiveTracerTracesBlockStoredBeforeStop(t *testing.T) {
	var (
		key, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr   = crypto.PubkeyToAddress(key.PublicKey)
		to     = common.HexToAddress("0x000000000000000000000000000000000000aaaa")
		config = params.AllEthashProtocolChanges.Clone()
		gspec  = &Genesis{
			Config:  config,
			BaseFee: big.NewInt(params.InitialBaseFee),
			Alloc: types.GenesisAlloc{
				addr: {Balance: big.NewInt(params.Ether)},
			},
		}
	)
	signer := types.LatestSigner(gspec.Config)
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		b.SetCoinbase(common.Address{1})
		b.AddTx(types.MustSignNewTx(key, signer, &types.LegacyTx{
			Nonce:    0,
			To:       &to,
			Gas:      params.TxGas,
			GasPrice: new(big.Int).Mul(big.NewInt(100), big.NewInt(params.GWei)),
			Value:    big.NewInt(1),
		}))
	})
	var (
		starts      atomic.Int32
		ends        atomic.Int32
		mu          sync.Mutex
		endErrs     []error
		atAdmission = make(chan struct{})
		release     = make(chan struct{})
		once        sync.Once
	)
	hooks := &tracing.Hooks{
		OnBlockStart: func(tracing.BlockEvent) { starts.Add(1) },
		OnBlockEnd: func(err error) {
			ends.Add(1)
			mu.Lock()
			endErrs = append(endErrs, err)
			mu.Unlock()
		},
	}
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{Tracer: hooks})
	if err != nil {
		t.Fatalf("failed to create the blockchain: %v", err)
	}
	defer stopChainBounded(t, chain)
	releaseOnce := sync.OnceFunc(func() { close(release) })
	defer releaseOnce()
	admissionHook := func(bc *BlockChain) {
		if bc != chain {
			return
		}
		once.Do(func() {
			close(atAdmission)
			<-release
		})
	}
	testHookAfterSingleBlockAdmission.Store(&admissionHook)
	defer testHookAfterSingleBlockAdmission.Store(nil)

	singleDone := make(chan error, 1)
	go func() { singleDone <- chain.InsertBlock(blocks[0]) }()
	select {
	case <-atAdmission:
	case <-time.After(10 * time.Second):
		t.Fatal("single-block import never claimed the block")
	}
	// The batch runs untraced because the single-block call holds the claim, and
	// stores the block the claim owner is about to trace.
	if _, err := chain.InsertChain(blocks); err != nil {
		t.Fatalf("batch import failed: %v", err)
	}
	if !chain.HasExecutedBlock(blocks[0].Hash(), blocks[0].NumberU64()) {
		t.Fatal("batch import returned without storing the block")
	}
	chain.InterruptInsert(true)
	defer chain.InterruptInsert(false)
	releaseOnce()

	select {
	case err := <-singleDone:
		if !errors.Is(err, ErrInsertionInterrupted) {
			t.Fatalf("single-block import error = %v, want %v", err, ErrInsertionInterrupted)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("single-block import did not finish")
	}
	if got := starts.Load(); got != 1 {
		t.Fatalf("OnBlockStart called %d time(s) for the stored block, want 1", got)
	}
	if got := ends.Load(); got != 1 {
		t.Fatalf("OnBlockEnd called %d time(s) for the stored block, want 1", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(endErrs) != 1 || endErrs[0] != nil {
		t.Fatalf("OnBlockEnd errors = %v, want a single nil for the stored block", endErrs)
	}
}

// TestLiveTracerRetriesBlockRemovedAfterAdoption covers the sentinel path when
// the stored copy is removed between tracer admission and adoption: a rewind
// can win that race with SetHead. The single-block import has to recompute the
// block from the current parent state and store it, not hand the internal
// "block stored during tracing" sentinel to the fetcher.
func TestLiveTracerRetriesBlockRemovedAfterAdoption(t *testing.T) {
	var (
		key, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr   = crypto.PubkeyToAddress(key.PublicKey)
		to     = common.HexToAddress("0x000000000000000000000000000000000000aaaa")
		config = params.AllEthashProtocolChanges.Clone()
		gspec  = &Genesis{
			Config:  config,
			BaseFee: big.NewInt(params.InitialBaseFee),
			Alloc: types.GenesisAlloc{
				addr: {Balance: big.NewInt(params.Ether)},
			},
		}
	)
	signer := types.LatestSigner(gspec.Config)
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		b.SetCoinbase(common.Address{1})
		b.AddTx(types.MustSignNewTx(key, signer, &types.LegacyTx{
			Nonce:    0,
			To:       &to,
			Gas:      params.TxGas,
			GasPrice: new(big.Int).Mul(big.NewInt(100), big.NewInt(params.GWei)),
			Value:    big.NewInt(1),
		}))
	})
	var (
		starts     atomic.Int32
		ends       atomic.Int32
		beforeOnce sync.Once
		admitOnce  sync.Once
		beforeAt   = make(chan struct{})
		beforeGo   = make(chan struct{})
		admitAt    = make(chan struct{})
		admitGo    = make(chan struct{})
	)
	hooks := &tracing.Hooks{
		OnBlockStart: func(tracing.BlockEvent) { starts.Add(1) },
		OnBlockEnd:   func(error) { ends.Add(1) },
	}
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{Tracer: hooks})
	if err != nil {
		t.Fatalf("failed to create the blockchain: %v", err)
	}
	defer stopChainBounded(t, chain)
	beforeHook := func(bc *BlockChain) {
		if bc != chain {
			return
		}
		beforeOnce.Do(func() {
			close(beforeAt)
			<-beforeGo
		})
	}
	admitHook := func(bc *BlockChain) {
		if bc != chain {
			return
		}
		admitOnce.Do(func() {
			close(admitAt)
			<-admitGo
		})
	}
	testHookBeforeSingleBlockTracing.Store(&beforeHook)
	testHookAfterSingleBlockAdmission.Store(&admitHook)
	defer testHookBeforeSingleBlockTracing.Store(nil)
	defer testHookAfterSingleBlockAdmission.Store(nil)
	beforeGoOnce := sync.OnceFunc(func() { close(beforeGo) })
	admitGoOnce := sync.OnceFunc(func() { close(admitGo) })
	defer beforeGoOnce()
	defer admitGoOnce()

	singleDone := make(chan error, 1)
	go func() { singleDone <- chain.InsertBlock(blocks[0]) }()
	select {
	case <-beforeAt:
	case <-time.After(10 * time.Second):
		t.Fatal("single-block import never reached tracer admission")
	}
	// Store the block before the claim is taken, so admission answers adopt=true.
	if _, err := chain.InsertChain(blocks); err != nil {
		t.Fatalf("batch import failed: %v", err)
	}
	beforeGoOnce()
	select {
	case <-admitAt:
	case <-time.After(10 * time.Second):
		t.Fatal("single-block import never reached the stored-copy path")
	}
	// A rewind removes the stored copy before the claim owner adopts it.
	if err := chain.SetHead(0); err != nil {
		t.Fatalf("SetHead(0) failed: %v", err)
	}
	if chain.HasExecutedBlock(blocks[0].Hash(), blocks[0].NumberU64()) {
		t.Fatal("precondition: SetHead(0) left the block on disk")
	}
	admitGoOnce()

	select {
	case err := <-singleDone:
		if err != nil {
			t.Fatalf("single-block import was not retried: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("single-block import did not finish")
	}
	if !chain.HasExecutedBlock(blocks[0].Hash(), blocks[0].NumberU64()) {
		t.Fatal("the retried single-block import did not store the block")
	}
	if got := chain.CurrentBlock().Hash(); got != blocks[0].Hash() {
		t.Fatalf("chain head = %s, want %s", got, blocks[0].Hash())
	}
	// One lifecycle belongs to the batch that stored the block before the claim;
	// the retried single-block import adds the second. A third would mean the
	// failed adoption was traced again instead of the block being recomputed.
	if got := starts.Load(); got != 2 {
		t.Fatalf("OnBlockStart called %d time(s), want 2", got)
	}
	if got := ends.Load(); got != 2 {
		t.Fatalf("OnBlockEnd called %d time(s), want 2", got)
	}
}

// TestBlockEndErrorKeepsPersistedBlock pins the live-tracer outcome of a write
// that fails after the block, its state and the executed marker are on disk: the
// per-block trace is complete and must be published, not discarded as a partial
// execution.
func TestBlockEndErrorKeepsPersistedBlock(t *testing.T) {
	var (
		key, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr   = crypto.PubkeyToAddress(key.PublicKey)
		gspec  = &Genesis{
			Config:  params.AllEthashProtocolChanges.Clone(),
			BaseFee: big.NewInt(params.InitialBaseFee),
			Alloc:   types.GenesisAlloc{addr: {Balance: big.NewInt(params.Ether)}},
		}
	)
	_, blocks, _ := GenerateChainWithGenesis(gspec, ethash.NewFaker(), 2, nil)
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create the blockchain: %v", err)
	}
	defer stopChainBounded(t, chain)
	if n, err := chain.InsertChain(blocks[:1]); err != nil {
		t.Fatalf("block %d: failed to insert: %v", n, err)
	}
	adoptionErr := errors.New("adoption failed after persistence")
	if got := chain.blockEndError(blocks[0], adoptionErr); got != nil {
		t.Fatalf("executed block reported error %v, want nil", got)
	}
	if got := chain.blockEndError(blocks[1], adoptionErr); !errors.Is(got, adoptionErr) {
		t.Fatalf("unstored block reported %v, want %v", got, adoptionErr)
	}
}
