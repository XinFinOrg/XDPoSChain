// Copyright 2021 The go-ethereum Authors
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

package tracers

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/eth/tracers/logger"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/internal/ethapi"
	"github.com/XinFinOrg/XDPoSChain/internal/ethapi/override"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rpc"
)

var (
	errStateNotFound = errors.New("state not found")
	errBlockNotFound = errors.New("block not found")
)

type testBackend struct {
	chainConfig *params.ChainConfig
	engine      consensus.Engine
	chaindb     ethdb.Database
	chain       *core.BlockChain

	refHook func() // Hook is invoked when the requested state is referenced
	relHook func() // Hook is invoked when the requested state is released
}

type freshStateTraceBackend struct {
	*testBackend
	lastState *state.StateDB
}

// newTestBackend creates a new test backend. OBS: After test is done, teardown must be
// invoked in order to release associated resources.
func newTestBackend(t *testing.T, n int, gspec *core.Genesis, generator func(i int, b *core.BlockGen)) *testBackend {
	backend := &testBackend{
		chainConfig: gspec.Config,
		engine:      ethash.NewFaker(),
		chaindb:     rawdb.NewMemoryDatabase(),
	}
	// Generate blocks for testing
	_, blocks, _ := core.GenerateChainWithGenesis(gspec, backend.engine, n, generator)

	// Import the canonical chain
	cacheConfig := &core.CacheConfig{
		TrieCleanLimit:    256,
		TrieDirtyLimit:    256,
		TrieTimeLimit:     5 * time.Minute,
		TrieDirtyDisabled: true, // Archive mode
	}
	chain, err := core.NewBlockChain(backend.chaindb, cacheConfig, gspec, backend.engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create tester chain: %v", err)
	}
	if n, err := chain.InsertChain(blocks); err != nil {
		t.Fatalf("block %d: failed to insert into chain: %v", n, err)
	}
	backend.chain = chain
	return backend
}

func (b *testBackend) AccountManager() *accounts.Manager {
	return nil // Not used in tests
}

func (b *testBackend) HeaderByHash(ctx context.Context, hash common.Hash) (*types.Header, error) {
	return b.chain.GetHeaderByHash(hash), nil
}

func (b *testBackend) HeaderByNumber(ctx context.Context, number rpc.BlockNumber) (*types.Header, error) {
	if number == rpc.PendingBlockNumber || number == rpc.LatestBlockNumber {
		return b.chain.CurrentHeader(), nil
	}
	return b.chain.GetHeaderByNumber(uint64(number)), nil
}

func (b *testBackend) BlockByHash(ctx context.Context, hash common.Hash) (*types.Block, error) {
	return b.chain.GetBlockByHash(hash), nil
}

func (b *testBackend) BlockByNumber(ctx context.Context, number rpc.BlockNumber) (*types.Block, error) {
	if number == rpc.PendingBlockNumber || number == rpc.LatestBlockNumber {
		return b.chain.GetBlockByNumber(b.chain.CurrentBlock().Number.Uint64()), nil
	}
	return b.chain.GetBlockByNumber(uint64(number)), nil
}

func (b *testBackend) GetTransaction(ctx context.Context, txHash common.Hash) (*types.Transaction, common.Hash, uint64, uint64, error) {
	tx, hash, blockNumber, index := rawdb.ReadTransaction(b.chaindb, txHash)
	return tx, hash, blockNumber, index, nil
}

func (b *testBackend) RPCGasCap() uint64 {
	return 25000000
}

func (b *testBackend) ChainConfig() *params.ChainConfig {
	return b.chainConfig
}

func (b *testBackend) Engine() consensus.Engine {
	return b.engine
}

func (b *testBackend) ChainDb() ethdb.Database {
	return b.chaindb
}

// teardown releases the associated resources.
func (b *testBackend) teardown() {
	b.chain.Stop()
}

func (b *testBackend) StateAtBlock(ctx context.Context, block *types.Block, reexec uint64, base *state.StateDB, readOnly bool, preferDisk bool) (*state.StateDB, StateReleaseFunc, error) {
	statedb, err := b.chain.StateAt(block.Root())
	if err != nil {
		return nil, nil, errStateNotFound
	}
	if b.refHook != nil {
		b.refHook()
	}
	release := func() {
		if b.relHook != nil {
			b.relHook()
		}
	}
	return statedb, release, nil
}

func (b *freshStateTraceBackend) StateAtBlock(ctx context.Context, block *types.Block, reexec uint64, base *state.StateDB, readOnly bool, preferDisk bool) (*state.StateDB, StateReleaseFunc, error) {
	statedb, err := state.New(block.Root(), state.NewDatabase(b.chaindb))
	if err != nil {
		return nil, nil, errStateNotFound
	}
	b.lastState = statedb
	return statedb, func() {}, nil
}

func (b *freshStateTraceBackend) StateAtTransaction(ctx context.Context, block *types.Block, txIndex int, reexec uint64) (*types.Transaction, vm.BlockContext, *state.StateDB, StateReleaseFunc, error) {
	parent := b.chain.GetBlock(block.ParentHash(), block.NumberU64()-1)
	if parent == nil {
		return nil, vm.BlockContext{}, nil, nil, errBlockNotFound
	}
	statedb, release, err := b.StateAtBlock(ctx, parent, reexec, nil, true, false)
	if err != nil {
		return nil, vm.BlockContext{}, nil, nil, errStateNotFound
	}
	context := core.NewEVMBlockContext(block.Header(), b.chain, nil)
	evm := vm.NewEVM(context, statedb, nil, b.chainConfig, vm.Config{})
	// Block level state changes block processing applies before the first transaction.
	// Without them the pre-state handed to the tracer is not the one the block ran on.
	core.ApplyBlockLevelHooks(block.ParentHash(), evm)
	if txIndex == 0 && len(block.Transactions()) == 0 {
		return nil, vm.BlockContext{}, statedb, release, nil
	}
	signer := types.MakeSigner(b.chainConfig, block.Number())
	feeCapacity := statedb.GetTRC21FeeCapacityFromState()
	for idx, tx := range block.Transactions() {
		if idx == txIndex {
			return tx, context, statedb, release, nil
		}
		var balance *big.Int
		if tx.To() != nil {
			if value, ok := feeCapacity[*tx.To()]; ok {
				balance = value
			}
		}
		msg, _ := core.TransactionToMessage(tx, signer, balance, block.Number(), block.BaseFee(), b.chainConfig)
		// Replay through the same entry point production uses, handing it the same fee
		// capacity and the same transaction context, so the pre-state handed to the tracer
		// matches the block that is being traced: the routing, the sender nonce handling and
		// the TRC21 fee handling are the production ones. The replay finalises the pending
		// state itself, the way block processing does, so there is nothing left to commit
		// here.
		statedb.SetTxContext(tx.Hash(), idx)
		if err := core.ApplyTransactionForReplay(msg, core.NewGasPool(msg.GasLimit), block.Number(), tx, evm, balance); err != nil {
			// An EVM this replay cannot use is a problem of this caller, not of the
			// transaction: report it as it is instead of blaming the transaction.
			if errors.Is(err, core.ErrReplayTracingEVM) || errors.Is(err, core.ErrReplayStateType) {
				return nil, vm.BlockContext{}, nil, nil, err
			}
			return nil, vm.BlockContext{}, nil, nil, fmt.Errorf("transaction %#x failed: %v", tx.Hash(), err)
		}
	}
	return nil, vm.BlockContext{}, nil, nil, fmt.Errorf("transaction index %d out of range for block %#x", txIndex, block.Hash())
}

func (b *testBackend) StateAtTransaction(ctx context.Context, block *types.Block, txIndex int, reexec uint64) (*types.Transaction, vm.BlockContext, *state.StateDB, StateReleaseFunc, error) {
	parent := b.chain.GetBlock(block.ParentHash(), block.NumberU64()-1)
	if parent == nil {
		return nil, vm.BlockContext{}, nil, nil, errBlockNotFound
	}
	statedb, release, err := b.StateAtBlock(ctx, parent, reexec, nil, true, false)
	if err != nil {
		return nil, vm.BlockContext{}, nil, nil, errStateNotFound
	}
	context := core.NewEVMBlockContext(block.Header(), b.chain, nil)
	evm := vm.NewEVM(context, statedb, nil, b.chainConfig, vm.Config{})
	// Block level state changes block processing applies before the first transaction.
	// Without them the pre-state handed to the tracer is not the one the block ran on.
	core.ApplyBlockLevelHooks(block.ParentHash(), evm)
	if txIndex == 0 && len(block.Transactions()) == 0 {
		return nil, vm.BlockContext{}, statedb, release, nil
	}
	// Recompute transactions up to the target index.
	signer := types.MakeSigner(b.chainConfig, block.Number())
	feeCapacity := statedb.GetTRC21FeeCapacityFromState()
	for idx, tx := range block.Transactions() {
		if idx == txIndex {
			return tx, context, statedb, release, nil
		}
		var balance *big.Int
		if tx.To() != nil {
			if value, ok := feeCapacity[*tx.To()]; ok {
				balance = value
			}
		}
		msg, _ := core.TransactionToMessage(tx, signer, balance, block.Number(), block.BaseFee(), b.chainConfig)
		// Replay through the same entry point production uses, handing it the same fee
		// capacity and the same transaction context, so the pre-state handed to the tracer
		// matches the block that is being traced: the routing, the sender nonce handling and
		// the TRC21 fee handling are the production ones. The replay finalises the pending
		// state itself, the way block processing does, so there is nothing left to commit
		// here.
		statedb.SetTxContext(tx.Hash(), idx)
		if err := core.ApplyTransactionForReplay(msg, core.NewGasPool(msg.GasLimit), block.Number(), tx, evm, balance); err != nil {
			// An EVM this replay cannot use is a problem of this caller, not of the
			// transaction: report it as it is instead of blaming the transaction.
			if errors.Is(err, core.ErrReplayTracingEVM) || errors.Is(err, core.ErrReplayStateType) {
				return nil, vm.BlockContext{}, nil, nil, err
			}
			return nil, vm.BlockContext{}, nil, nil, fmt.Errorf("transaction %#x failed: %v", tx.Hash(), err)
		}
	}
	return nil, vm.BlockContext{}, nil, nil, fmt.Errorf("transaction index %d out of range for block %#x", txIndex, block.Hash())
}

type stateTracer struct {
	Balance map[common.Address]*hexutil.Big
	Nonce   map[common.Address]hexutil.Uint64
	Storage map[common.Address]map[common.Hash]common.Hash
}

func newStateTracer(ctx *Context, cfg json.RawMessage, chainCfg *params.ChainConfig) (*Tracer, error) {
	t := &stateTracer{
		Balance: make(map[common.Address]*hexutil.Big),
		Nonce:   make(map[common.Address]hexutil.Uint64),
		Storage: make(map[common.Address]map[common.Hash]common.Hash),
	}
	return &Tracer{
		GetResult: func() (json.RawMessage, error) {
			return json.Marshal(t)
		},
		Hooks: &tracing.Hooks{
			OnBalanceChange: func(addr common.Address, prev, new *big.Int, reason tracing.BalanceChangeReason) {
				t.Balance[addr] = (*hexutil.Big)(new)
			},
			OnNonceChange: func(addr common.Address, prev, new uint64) {
				t.Nonce[addr] = hexutil.Uint64(new)
			},
			OnStorageChange: func(addr common.Address, slot common.Hash, prev, new common.Hash) {
				if t.Storage[addr] == nil {
					t.Storage[addr] = make(map[common.Hash]common.Hash)
				}
				t.Storage[addr][slot] = new
			},
		},
	}, nil
}

func init() {
	// Register the tracers up front, so that parallel tests can use them without racing
	// on the directory map. The native tracers are not linked into this test binary, so
	// a name like callTracer is unavailable here, and so is the JS evaluator
	// (DefaultDirectory.jsEval is nil): an unregistered name would call a nil function
	// instead of falling through to a working evaluator.
	DefaultDirectory.Register("stateTracer", newStateTracer, false)
	DefaultDirectory.Register(parallelProbeTracerName, newParallelProbeTracer, true)
}

// TestStateHooks tests state hooks.
func TestStateHooks(t *testing.T) {
	t.Parallel()

	// Initialize test accounts
	var (
		key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		from    = crypto.PubkeyToAddress(key.PublicKey)
		to      = common.HexToAddress("0x00000000000000000000000000000000deadbeef")
		config  = *params.TestChainConfig
		genesis = &core.Genesis{
			Config: &config,
			Alloc: types.GenesisAlloc{
				from: {Balance: big.NewInt(params.Ether)},
				to: {
					Code: []byte{
						byte(vm.PUSH1), 0x2a, // stack: [42]
						byte(vm.PUSH1), 0x0, // stack: [0, 42]
						byte(vm.SSTORE), // stack: []
						byte(vm.STOP),
					},
				},
			},
		}
		genBlocks = 2
		signer    = types.HomesteadSigner{}
		nonce     = uint64(0)
	)
	backend := newTestBackend(t, genBlocks, genesis, func(i int, b *core.BlockGen) {
		// Transfer from account[0] to account[1]
		//    value: 1000 wei
		//    fee:   0 wei
		tx, _ := types.SignTx(types.NewTx(&types.LegacyTx{
			Nonce:    nonce,
			To:       &to,
			Value:    big.NewInt(1000),
			Gas:      params.TxGas,
			GasPrice: b.BaseFee(),
			Data:     nil}),
			signer, key)
		b.AddTx(tx)
		nonce++
	})
	defer backend.teardown()
	api := NewAPI(backend)
	tracer := "stateTracer"
	res, err := api.TraceCall(context.Background(), ethapi.TransactionArgs{From: &from, To: &to, Value: (*hexutil.Big)(big.NewInt(1000))}, rpc.BlockNumberOrHashWithNumber(rpc.LatestBlockNumber), &TraceCallConfig{TraceConfig: TraceConfig{Tracer: &tracer}})
	if err != nil {
		t.Fatalf("failed to trace call: %v", err)
	}
	payload, ok := res.(json.RawMessage)
	if !ok {
		t.Fatalf("unexpected trace result type %T", res)
	}
	var got stateTracer
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatalf("failed to unmarshal trace result: %v", err)
	}
	if got.Balance[to] == nil || (*big.Int)(got.Balance[to]).Cmp(big.NewInt(1000)) != 0 {
		t.Fatalf("unexpected receiver balance: %v", got.Balance[to])
	}
	if senderBal := got.Balance[from]; senderBal == nil || (*big.Int)(senderBal).Sign() <= 0 || (*big.Int)(senderBal).Cmp(big.NewInt(params.Ether)) >= 0 {
		t.Fatalf("unexpected sender balance: %v", senderBal)
	}
	if got.Nonce[from] != hexutil.Uint64(3) {
		t.Fatalf("unexpected sender nonce: %v", got.Nonce[from])
	}
	if got.Storage[to][common.Hash{}] != common.HexToHash("0x2a") {
		t.Fatalf("unexpected storage value: %v", got.Storage[to][common.Hash{}])
	}
}

// TestTraceCall tests trace call.
func TestTraceCall(t *testing.T) {
	t.Parallel()

	// Initialize test accounts
	config := *params.TestChainConfig
	accounts := newAccounts(3)
	genesis := &core.Genesis{
		Config: &config,
		Alloc: types.GenesisAlloc{
			accounts[0].addr: {Balance: big.NewInt(params.Ether)},
			accounts[1].addr: {Balance: big.NewInt(params.Ether)},
			accounts[2].addr: {Balance: big.NewInt(params.Ether)},
		}}
	genBlocks := 10
	signer := types.HomesteadSigner{}
	nonce := uint64(0)
	backend := newTestBackend(t, genBlocks, genesis, func(i int, b *core.BlockGen) {
		// Transfer from account[0] to account[1]
		//    value: 1000 wei
		//    fee:   0 wei
		tx, _ := types.SignTx(types.NewTx(&types.LegacyTx{
			Nonce:    nonce,
			To:       &accounts[1].addr,
			Value:    big.NewInt(1000),
			Gas:      params.TxGas,
			GasPrice: b.BaseFee(),
			Data:     nil}),
			signer, accounts[0].key)
		b.AddTx(tx)
		nonce++

		if i == genBlocks-2 {
			// Transfer from account[0] to account[2]
			tx, _ = types.SignTx(types.NewTx(&types.LegacyTx{
				Nonce:    nonce,
				To:       &accounts[2].addr,
				Value:    big.NewInt(1000),
				Gas:      params.TxGas,
				GasPrice: b.BaseFee(),
				Data:     nil}),
				signer, accounts[0].key)
			b.AddTx(tx)
			nonce++

			// Transfer from account[0] to account[1] again
			tx, _ = types.SignTx(types.NewTx(&types.LegacyTx{
				Nonce:    nonce,
				To:       &accounts[1].addr,
				Value:    big.NewInt(1000),
				Gas:      params.TxGas,
				GasPrice: b.BaseFee(),
				Data:     nil}),
				signer, accounts[0].key)
			b.AddTx(tx)
			nonce++
		}
	})

	defer backend.teardown()
	api := NewAPI(backend)
	var testSuite = []struct {
		blockNumber rpc.BlockNumber
		call        ethapi.TransactionArgs
		config      *TraceCallConfig
		expectErr   error
		expect      string
	}{
		// Standard JSON trace upon the genesis, plain transfer.
		{
			blockNumber: rpc.BlockNumber(0),
			call: ethapi.TransactionArgs{
				From:  &accounts[0].addr,
				To:    &accounts[1].addr,
				Value: (*hexutil.Big)(big.NewInt(1000)),
			},
			config:    nil,
			expectErr: nil,
			expect:    `{"gas":21000,"failed":false,"returnValue":"","structLogs":[]}`,
		},
		// Standard JSON trace upon the head, plain transfer.
		{
			blockNumber: rpc.BlockNumber(genBlocks),
			call: ethapi.TransactionArgs{
				From:  &accounts[0].addr,
				To:    &accounts[1].addr,
				Value: (*hexutil.Big)(big.NewInt(1000)),
			},
			config:    nil,
			expectErr: nil,
			expect:    `{"gas":21000,"failed":false,"returnValue":"","structLogs":[]}`,
		},
		// Upon the last state, default to the post block's state
		{
			blockNumber: rpc.BlockNumber(genBlocks - 1),
			call: ethapi.TransactionArgs{
				From:  &accounts[2].addr,
				To:    &accounts[0].addr,
				Value: (*hexutil.Big)(new(big.Int).Add(big.NewInt(params.Ether), big.NewInt(100))),
			},
			config: nil,
			expect: `{"gas":21000,"failed":false,"returnValue":"","structLogs":[]}`,
		},
		// Before the first transaction, should be failed
		{
			blockNumber: rpc.BlockNumber(genBlocks - 1),
			call: ethapi.TransactionArgs{
				From:  &accounts[2].addr,
				To:    &accounts[0].addr,
				Value: (*hexutil.Big)(new(big.Int).Add(big.NewInt(params.Ether), big.NewInt(100))),
			},
			config:    &TraceCallConfig{TxIndex: uintPtr(0)},
			expectErr: fmt.Errorf("tracing failed: insufficient funds for gas * price + value: address %s have 1000000000000000000 want 1000000000000000100", accounts[2].addr.String()),
		},
		// Before the target transaction, should be failed
		{
			blockNumber: rpc.BlockNumber(genBlocks - 1),
			call: ethapi.TransactionArgs{
				From:  &accounts[2].addr,
				To:    &accounts[0].addr,
				Value: (*hexutil.Big)(new(big.Int).Add(big.NewInt(params.Ether), big.NewInt(100))),
			},
			config:    &TraceCallConfig{TxIndex: uintPtr(1)},
			expectErr: fmt.Errorf("tracing failed: insufficient funds for gas * price + value: address %s have 1000000000000000000 want 1000000000000000100", accounts[2].addr.String()),
		},
		// After the target transaction, should be succeeded
		{
			blockNumber: rpc.BlockNumber(genBlocks - 1),
			call: ethapi.TransactionArgs{
				From:  &accounts[2].addr,
				To:    &accounts[0].addr,
				Value: (*hexutil.Big)(new(big.Int).Add(big.NewInt(params.Ether), big.NewInt(100))),
			},
			config:    &TraceCallConfig{TxIndex: uintPtr(2)},
			expectErr: nil,
			expect:    `{"gas":21000,"failed":false,"returnValue":"","structLogs":[]}`,
		},
		// Standard JSON trace upon the non-existent block, error expects
		{
			blockNumber: rpc.BlockNumber(genBlocks + 1),
			call: ethapi.TransactionArgs{
				From:  &accounts[0].addr,
				To:    &accounts[1].addr,
				Value: (*hexutil.Big)(big.NewInt(1000)),
			},
			config:    nil,
			expectErr: fmt.Errorf("block #%d not found", genBlocks+1),
			// expect:    nil,
		},
		// Standard JSON trace upon the latest block
		{
			blockNumber: rpc.LatestBlockNumber,
			call: ethapi.TransactionArgs{
				From:  &accounts[0].addr,
				To:    &accounts[1].addr,
				Value: (*hexutil.Big)(big.NewInt(1000)),
			},
			config:    nil,
			expectErr: nil,
			expect:    `{"gas":21000,"failed":false,"returnValue":"","structLogs":[]}`,
		},
		// Tracing on 'pending' should fail
		{
			blockNumber: rpc.PendingBlockNumber,
			call: ethapi.TransactionArgs{
				From:  &accounts[0].addr,
				To:    &accounts[1].addr,
				Value: (*hexutil.Big)(big.NewInt(1000)),
			},
			config:    nil,
			expectErr: errors.New("tracing on top of pending is not supported"),
		},
		{
			blockNumber: rpc.LatestBlockNumber,
			call: ethapi.TransactionArgs{
				From:  &accounts[0].addr,
				Input: &hexutil.Bytes{0x43}, // blocknumber
			},
			config: &TraceCallConfig{
				BlockOverrides: &override.BlockOverrides{Number: (*hexutil.Big)(big.NewInt(0x1337))},
			},
			expectErr: nil,
			expect: ` {"gas":207620,"failed":false,"returnValue":"","structLogs":[
		{"pc":0,"op":"NUMBER","gas":24792382,"gasCost":2,"depth":1,"stack":[]},
		{"pc":1,"op":"STOP","gas":24792380,"gasCost":0,"depth":1,"stack":["0x1337"]}]}`,
		},
	}
	for i, testspec := range testSuite {
		result, err := api.TraceCall(context.Background(), testspec.call, rpc.BlockNumberOrHash{BlockNumber: &testspec.blockNumber}, testspec.config)
		if testspec.expectErr != nil {
			if err == nil {
				t.Errorf("test %d: expect error %v, got nothing", i, testspec.expectErr)
				continue
			}
			if !reflect.DeepEqual(err.Error(), testspec.expectErr.Error()) {
				t.Errorf("test %d: error mismatch, want '%v', got '%v'", i, testspec.expectErr, err)
			}
		} else {
			if err != nil {
				t.Errorf("test %d: expect no error, got %v", i, err)
				continue
			}
			var have *logger.ExecutionResult
			if err := json.Unmarshal(result.(json.RawMessage), &have); err != nil {
				t.Errorf("test %d: failed to unmarshal result %v", i, err)
			}
			var want *logger.ExecutionResult
			if err := json.Unmarshal([]byte(testspec.expect), &want); err != nil {
				t.Errorf("test %d: failed to unmarshal result %v", i, err)
			}
			if !reflect.DeepEqual(have, want) {
				t.Errorf("test %d: result mismatch, want %v, got %v", i, testspec.expect, string(result.(json.RawMessage)))
			}
		}
	}
}

// TestTraceCallExecutionGasCapAmsterdam checks that after Amsterdam (EIP-8037),
// debug_traceCall may spend more than params.MaxTxGas on execution, as eth_call.
func TestTraceCallExecutionGasCapAmsterdam(t *testing.T) {
	t.Parallel()

	var (
		accounts = newAccounts(1)
		contract = common.HexToAddress("0x000000000000000000000000000000000000c0de")
		config   = *params.MergedTestChainConfig
		genesis  = &core.Genesis{
			Config:     &config,
			Difficulty: common.Big0,
			GasLimit:   60_000_000,
			Alloc: types.GenesisAlloc{
				accounts[0].addr: {Balance: big.NewInt(params.Ether)},
				// Returns the gas left at entry if it is at least 20M, reverts otherwise:
				//   GAS PUSH4 20000000 DUP2 LT PUSH1 0x11 JUMPI
				//   PUSH0 MSTORE PUSH1 0x20 PUSH0 RETURN
				//   JUMPDEST PUSH0 PUSH0 REVERT
				contract: {Code: common.FromHex("0x5a6301312d0081106011575f5260205ff35b5f5ffd")},
			},
		}
	)
	config.AmsterdamBlock = new(big.Int)
	backend := newTestBackend(t, 0, genesis, nil)
	defer backend.teardown()
	api := NewAPI(backend)

	gas := hexutil.Uint64(backend.RPCGasCap())
	latest := rpc.BlockNumberOrHashWithNumber(rpc.LatestBlockNumber)
	result, err := api.TraceCall(context.Background(), ethapi.TransactionArgs{From: &accounts[0].addr, To: &contract, Gas: &gas}, latest, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	raw, ok := result.(json.RawMessage)
	if !ok {
		data, err := json.Marshal(result)
		if err != nil {
			t.Fatalf("failed to marshal result: %v", err)
		}
		raw = data
	}
	var have struct {
		Failed bool `json:"failed"`
	}
	if err := json.Unmarshal(raw, &have); err != nil {
		t.Fatalf("failed to unmarshal result: %v", err)
	}
	if have.Failed {
		t.Fatalf("execution failed, want execution gas above params.MaxTxGas: %s", raw)
	}
}

// TestTraceTransaction tests trace transaction.
func TestTraceTransaction(t *testing.T) {
	t.Parallel()

	// Initialize test accounts
	accounts := newAccounts(2)
	genesis := &core.Genesis{
		Config: params.TestChainConfig,
		Alloc: types.GenesisAlloc{
			accounts[0].addr: {Balance: big.NewInt(9000000000000000000)},
			accounts[1].addr: {Balance: big.NewInt(9000000000000000000)},
		}}
	target := common.Hash{}
	signer := types.HomesteadSigner{}
	backend := newTestBackend(t, 1, genesis, func(i int, b *core.BlockGen) {
		// Transfer from account[0] to account[1]
		//    value: 1000 wei
		//    fee:   0 wei
		tx, _ := types.SignTx(types.NewTx(&types.LegacyTx{
			Nonce:    uint64(i),
			To:       &accounts[1].addr,
			Value:    big.NewInt(1000),
			Gas:      params.TxGas,
			GasPrice: b.BaseFee(),
			Data:     nil}),
			signer, accounts[0].key)
		b.AddTx(tx)
		target = tx.Hash()
	})
	defer backend.chain.Stop()
	api := NewAPI(backend)
	result, err := api.TraceTransaction(context.Background(), target, nil)
	if err != nil {
		t.Errorf("Failed to trace transaction %v", err)
	}
	var have *logger.ExecutionResult
	if err := json.Unmarshal(result.(json.RawMessage), &have); err != nil {
		t.Errorf("failed to unmarshal result %v", err)
	}
	if !reflect.DeepEqual(have, &logger.ExecutionResult{
		Gas:         params.TxGas,
		Failed:      false,
		ReturnValue: "",
		StructLogs:  []json.RawMessage{},
	}) {
		t.Error("Transaction tracing result is different")
	}

	// Test non-existent transaction
	_, err = api.TraceTransaction(context.Background(), common.Hash{42}, nil)
	if !errors.Is(err, errTxNotFound) {
		t.Fatalf("want %v, have %v", errTxNotFound, err)
	}
}

func TestTraceTransactionAttachesChainConfigToFreshState(t *testing.T) {
	t.Parallel()

	accounts := newAccounts(2)
	genesis := &core.Genesis{
		Config: params.TestChainConfig,
		Alloc: types.GenesisAlloc{
			accounts[0].addr: {Balance: big.NewInt(9000000000000000000)},
			accounts[1].addr: {Balance: big.NewInt(9000000000000000000)},
		},
	}
	var target common.Hash
	signer := types.HomesteadSigner{}
	backend := &freshStateTraceBackend{testBackend: newTestBackend(t, 1, genesis, func(i int, b *core.BlockGen) {
		tx, _ := types.SignTx(types.NewTx(&types.LegacyTx{
			Nonce:    uint64(i),
			To:       &accounts[1].addr,
			Value:    big.NewInt(1000),
			Gas:      params.TxGas,
			GasPrice: b.BaseFee(),
		}), signer, accounts[0].key)
		b.AddTx(tx)
		target = tx.Hash()
	})}
	defer backend.teardown()

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("TraceTransaction panicked with fresh state db: %v", r)
		}
	}()

	result, err := NewAPI(backend).TraceTransaction(context.Background(), target, nil)
	if err != nil {
		t.Fatalf("TraceTransaction returned error: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil trace result")
	}
	if backend.lastState == nil {
		t.Fatal("expected fresh backend to capture the trace state db")
	}
	if backend.lastState.ChainConfig() != backend.ChainConfig() {
		t.Fatal("expected TraceTransaction to attach chain config to fresh state db")
	}
}

// TestTraceBlock tests trace block.
func TestTraceBlock(t *testing.T) {
	t.Parallel()

	// Initialize test accounts
	accounts := newAccounts(3)
	genesis := &core.Genesis{
		Config: params.TestChainConfig,
		Alloc: types.GenesisAlloc{
			accounts[0].addr: {Balance: big.NewInt(9000000000000000000)},
			accounts[1].addr: {Balance: big.NewInt(9000000000000000000)},
			accounts[2].addr: {Balance: big.NewInt(9000000000000000000)},
		}}
	genBlocks := 10
	signer := types.HomesteadSigner{}
	var txHash common.Hash
	backend := newTestBackend(t, genBlocks, genesis, func(i int, b *core.BlockGen) {
		// Transfer from account[0] to account[1]
		//    value: 1000 wei
		//    fee:   0 wei
		tx, _ := types.SignTx(types.NewTx(&types.LegacyTx{
			Nonce:    uint64(i),
			To:       &accounts[1].addr,
			Value:    big.NewInt(1000),
			Gas:      params.TxGas,
			GasPrice: b.BaseFee(),
			Data:     nil}),
			signer, accounts[0].key)
		b.AddTx(tx)
		txHash = tx.Hash()
	})
	defer backend.chain.Stop()
	api := NewAPI(backend)

	var testSuite = []struct {
		blockNumber rpc.BlockNumber
		config      *TraceConfig
		want        string
		expectErr   error
	}{
		// Trace genesis block, expect error
		{
			blockNumber: rpc.BlockNumber(0),
			expectErr:   errors.New("genesis is not traceable"),
		},
		// Trace head block
		{
			blockNumber: rpc.BlockNumber(genBlocks),
			want:        fmt.Sprintf(`[{"txHash":"%v","result":{"gas":21000,"failed":false,"returnValue":"","structLogs":[]}}]`, txHash),
		},
		// Trace non-existent block
		{
			blockNumber: rpc.BlockNumber(genBlocks + 1),
			expectErr:   fmt.Errorf("block #%d not found", genBlocks+1),
		},
		// Trace latest block
		{
			blockNumber: rpc.LatestBlockNumber,
			want:        fmt.Sprintf(`[{"txHash":"%v","result":{"gas":21000,"failed":false,"returnValue":"","structLogs":[]}}]`, txHash),
		},
		// Trace pending block
		{
			blockNumber: rpc.PendingBlockNumber,
			want:        fmt.Sprintf(`[{"txHash":"%v","result":{"gas":21000,"failed":false,"returnValue":"","structLogs":[]}}]`, txHash),
		},
	}
	for i, tc := range testSuite {
		result, err := api.TraceBlockByNumber(context.Background(), tc.blockNumber, tc.config)
		if tc.expectErr != nil {
			if err == nil {
				t.Errorf("test %d, want error %v", i, tc.expectErr)
				continue
			}
			if !reflect.DeepEqual(err, tc.expectErr) {
				t.Errorf("test %d: error mismatch, want %v, get %v", i, tc.expectErr, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("test %d, want no error, have %v", i, err)
			continue
		}
		have, _ := json.Marshal(result)
		want := tc.want
		if string(have) != want {
			t.Errorf("test %d, result mismatch, have\n%v\n, want\n%v\n", i, string(have), want)
		}
	}
}

func TestTraceBlockAttachesChainConfigToFreshState(t *testing.T) {
	t.Parallel()

	accounts := newAccounts(2)
	genesis := &core.Genesis{
		Config: params.TestChainConfig,
		Alloc: types.GenesisAlloc{
			accounts[0].addr: {Balance: big.NewInt(9000000000000000000)},
			accounts[1].addr: {Balance: big.NewInt(9000000000000000000)},
		},
	}
	signer := types.HomesteadSigner{}
	backend := &freshStateTraceBackend{testBackend: newTestBackend(t, 1, genesis, func(i int, b *core.BlockGen) {
		tx, _ := types.SignTx(types.NewTx(&types.LegacyTx{
			Nonce:    uint64(i),
			To:       &accounts[1].addr,
			Value:    big.NewInt(1000),
			Gas:      params.TxGas,
			GasPrice: b.BaseFee(),
		}), signer, accounts[0].key)
		b.AddTx(tx)
	})}
	defer backend.teardown()

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("TraceBlockByNumber panicked with fresh state db: %v", r)
		}
	}()

	result, err := NewAPI(backend).TraceBlockByNumber(context.Background(), rpc.BlockNumber(1), nil)
	if err != nil {
		t.Fatalf("TraceBlockByNumber returned error: %v", err)
	}
	if len(result) != 1 {
		t.Fatalf("expected 1 trace result, got %d", len(result))
	}
	if result[0] == nil {
		t.Fatal("expected non-nil trace result")
	}
}

// TestTraceBlockReturnsTransactionToMessageError tests trace block returns transaction to message error.
func TestTraceBlockReturnsTransactionToMessageError(t *testing.T) {
	t.Parallel()

	accounts := newAccounts(2)
	token := common.HexToAddress("0x00000000000000000000000000000000000000aa")
	issuer := common.HexToAddress("0x00000000000000000000000000000000000000bb")
	config := params.TestChainConfig.Clone()
	config.Gas50xBlock = big.NewInt(1_000_000_000)
	// The inherited burn fork at 0 would precede the Gas50x tier this fixture schedules
	config.TIPBaseFeeBurnBlock = nil
	config.TRC21IssuerSMC = issuer
	feeCapacity := new(big.Int).Mul(new(big.Int).SetUint64(params.TxGas), common.TRC21GasPrice)

	slotTokensHash := common.BigToHash(new(big.Int).SetUint64(state.SlotTRC21Issuer["tokens"]))
	tokenSlot := state.GetLocDynamicArrAtElement(slotTokensHash, 0, 1)
	tokenStateSlot := common.BigToHash(state.GetLocMappingAtKey(token.Hash(), state.SlotTRC21Issuer["tokensState"]))

	genesis := &core.Genesis{
		Config: config,
		Alloc: types.GenesisAlloc{
			accounts[0].addr: {Balance: big.NewInt(params.Ether)},
			issuer: {
				Balance: new(big.Int).Set(feeCapacity),
				Storage: map[common.Hash]common.Hash{
					slotTokensHash: common.BigToHash(big.NewInt(1)),
					tokenSlot:      common.BytesToHash(token.Bytes()),
					tokenStateSlot: common.BigToHash(feeCapacity),
				},
			},
			token: {Balance: big.NewInt(0)},
		},
	}

	backend := newTestBackend(t, 1, genesis, func(i int, b *core.BlockGen) {
		tx, err := types.SignTx(types.NewTx(&types.LegacyTx{
			Nonce:    0,
			To:       &token,
			Value:    big.NewInt(0),
			Gas:      params.TxGas,
			GasPrice: b.BaseFee(),
		}), types.HomesteadSigner{}, accounts[0].key)
		if err != nil {
			t.Fatalf("failed to sign tx: %v", err)
		}
		b.AddTx(tx)
	})
	defer backend.teardown()

	backend.chainConfig = backend.chainConfig.Clone()
	backend.chainConfig.TIPTRC21FeeBlock = nil

	_, err := NewAPI(backend).TraceBlockByNumber(context.Background(), rpc.BlockNumber(1), nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), "missing TIPTRC21FeeBlock") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestTracingWithOverrides tests tracing with overrides.
func TestTracingWithOverrides(t *testing.T) {
	t.Parallel()

	// Initialize test accounts
	config := *params.TestChainConfig
	accounts := newAccounts(3)
	genesis := &core.Genesis{
		Config: &config,
		Alloc: types.GenesisAlloc{
			accounts[0].addr: {Balance: big.NewInt(params.Ether)},
			accounts[1].addr: {Balance: big.NewInt(params.Ether)},
			accounts[2].addr: {Balance: big.NewInt(params.Ether)},
		},
	}
	genBlocks := 10
	signer := types.HomesteadSigner{}
	backend := newTestBackend(t, genBlocks, genesis, func(i int, b *core.BlockGen) {
		// Transfer from account[0] to account[1]
		//    value: 1000 wei
		//    fee:   0 wei
		tx, _ := types.SignTx(types.NewTx(&types.LegacyTx{
			Nonce:    uint64(i),
			To:       &accounts[1].addr,
			Value:    big.NewInt(1000),
			Gas:      params.TxGas,
			GasPrice: b.BaseFee(),
			Data:     nil}),
			signer, accounts[0].key)
		b.AddTx(tx)
	})
	defer backend.chain.Stop()
	api := NewAPI(backend)
	randomAccounts := newAccounts(3)
	type res struct {
		Gas         int
		Failed      bool
		ReturnValue string
	}
	var testSuite = []struct {
		blockNumber rpc.BlockNumber
		call        ethapi.TransactionArgs
		config      *TraceCallConfig
		expectErr   error
		want        string
	}{
		// Call which can only succeed if state is state overridden
		{
			blockNumber: rpc.LatestBlockNumber,
			call: ethapi.TransactionArgs{
				From:  &randomAccounts[0].addr,
				To:    &randomAccounts[1].addr,
				Value: (*hexutil.Big)(big.NewInt(1000)),
			},
			config: &TraceCallConfig{
				StateOverrides: &override.StateOverride{
					randomAccounts[0].addr: override.OverrideAccount{Balance: newRPCBalance(new(big.Int).Mul(big.NewInt(1), big.NewInt(params.Ether)))},
				},
			},
			want: `{"gas":204600,"failed":false,"returnValue":""}`,
		},
		// Invalid call without state overriding
		{
			blockNumber: rpc.LatestBlockNumber,
			call: ethapi.TransactionArgs{
				From:  &randomAccounts[0].addr,
				To:    &randomAccounts[1].addr,
				Value: (*hexutil.Big)(big.NewInt(1000)),
			},
			config:    &TraceCallConfig{},
			expectErr: core.ErrInsufficientFunds,
		},
		// Successful simple contract call
		//
		// // SPDX-License-Identifier: GPL-3.0
		//
		//  pragma solidity >=0.7.0 <0.8.0;
		//
		//  /**
		//   * @title Storage
		//   * @dev Store & retrieve value in a variable
		//   */
		//  contract Storage {
		//      uint256 public number;
		//      constructor() {
		//          number = block.number;
		//      }
		//  }
		{
			blockNumber: rpc.LatestBlockNumber,
			call: ethapi.TransactionArgs{
				From: &randomAccounts[0].addr,
				To:   &randomAccounts[2].addr,
				Data: newRPCBytes(common.Hex2Bytes("8381f58a")), // call number()
			},
			config: &TraceCallConfig{
				//Tracer: &tracer,
				StateOverrides: &override.StateOverride{
					randomAccounts[2].addr: override.OverrideAccount{
						Code:      newRPCBytes(common.Hex2Bytes("6080604052348015600f57600080fd5b506004361060285760003560e01c80638381f58a14602d575b600080fd5b60336049565b6040518082815260200191505060405180910390f35b6000548156fea2646970667358221220eab35ffa6ab2adfe380772a48b8ba78e82a1b820a18fcb6f59aa4efb20a5f60064736f6c63430007040033")),
						StateDiff: newStates([]common.Hash{{}}, []common.Hash{common.BigToHash(big.NewInt(123))}),
					},
				},
			},
			want: `{"gas":17347,"failed":false,"returnValue":"000000000000000000000000000000000000000000000000000000000000007b"}`,
		},
		{ // Override blocknumber
			blockNumber: rpc.LatestBlockNumber,
			call: ethapi.TransactionArgs{
				From: &accounts[0].addr,
				// BLOCKNUMBER PUSH1 MSTORE
				Input: newRPCBytes(common.Hex2Bytes("4360005260206000f3")),
			},
			config: &TraceCallConfig{
				BlockOverrides: &override.BlockOverrides{Number: (*hexutil.Big)(big.NewInt(0x1337))},
			},
			want: `{"gas":256705,"failed":false,"returnValue":"0000000000000000000000000000000000000000000000000000000000001337"}`,
		},
		{ // Override blocknumber, and query a blockhash
			blockNumber: rpc.LatestBlockNumber,
			call: ethapi.TransactionArgs{
				From: &accounts[0].addr,
				Input: &hexutil.Bytes{
					0x60, 0x00, 0x40, // BLOCKHASH(0)
					0x60, 0x00, 0x52, // STORE memory offset 0
					0x61, 0x13, 0x36, 0x40, // BLOCKHASH(0x1336)
					0x60, 0x20, 0x52, // STORE memory offset 32
					0x61, 0x13, 0x37, 0x40, // BLOCKHASH(0x1337)
					0x60, 0x40, 0x52, // STORE memory offset 64
					0x60, 0x60, 0x60, 0x00, 0xf3, // RETURN (0-96)

				}, // blocknumber
			},
			config: &TraceCallConfig{
				BlockOverrides: &override.BlockOverrides{Number: (*hexutil.Big)(big.NewInt(0x1337))},
			},
			want: `{"gas":354966,"failed":false,"returnValue":"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"}`,
		},
	}
	for i, tc := range testSuite {
		result, err := api.TraceCall(context.Background(), tc.call, rpc.BlockNumberOrHash{BlockNumber: &tc.blockNumber}, tc.config)
		if tc.expectErr != nil {
			if err == nil {
				t.Errorf("test %d: want error %v, have nothing", i, tc.expectErr)
				continue
			}
			if !errors.Is(err, tc.expectErr) {
				t.Errorf("test %d: error mismatch, want %v, have %v", i, tc.expectErr, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("test %d: want no error, have %v", i, err)
			continue
		}
		// Turn result into res-struct
		var (
			have res
			want res
		)
		resBytes, _ := json.Marshal(result)
		json.Unmarshal(resBytes, &have)
		json.Unmarshal([]byte(tc.want), &want)
		if !reflect.DeepEqual(have, want) {
			t.Logf("result: %v\n", string(resBytes))
			t.Errorf("test %d, result mismatch, have\n%v\n, want\n%v\n", i, have, want)
		}
	}
}

type Account struct {
	key  *ecdsa.PrivateKey
	addr common.Address
}

// skipNonceForkCases are the receiver fork settings the skip-nonce tests share. With the
// fork active the first transaction of the block leaves the sender nonce untouched, so the
// second one reuses its nonce; without it the first transaction bumps the nonce and the
// second one carries nonce+1.
var skipNonceForkCases = []struct {
	name         string
	tipXDCXBlock *big.Int
	secondNonce  uint64
}{
	{name: "receiver fork inactive", tipXDCXBlock: nil, secondNonce: 1},
	{name: "receiver fork active", tipXDCXBlock: common.Big0, secondNonce: 0},
}

// newSkipNonceBackend builds a chain whose block carries two transactions of the same
// sender. The first one goes to the XDCX trading state address, which block processing
// routes to ApplyEmptyTransaction while the receiver fork is active: it neither checks nor
// increments the sender nonce, so the second transaction is an ordinary transfer that
// reuses that nonce (secondNonce 0). Outside the fork window the first one is an ordinary
// EVM call that bumps the nonce, so the second one carries nonce+1 (secondNonce 1).
// Dropping the first transaction therefore leaves the nonce un-bumped and fails the second
// one with "nonce too high"; replaying it with core.ApplyMessage instead bumps it and
// fails the second one with "nonce too low" (Apothem block 0x2e69c13, issue
// gzliudan/XDPoSChain#256).
func newSkipNonceBackend(t *testing.T, tipXDCXBlock *big.Int, secondNonce uint64) (*testBackend, *types.Transaction, *types.Transaction) {
	t.Helper()

	config := *params.TestChainConfig
	config.TIPXDCXBlock = tipXDCXBlock
	config.TIPXDCXReceiverDisableBlock = nil

	accounts := newAccounts(2)
	genesis := &core.Genesis{
		Config: &config,
		Alloc: types.GenesisAlloc{
			accounts[0].addr: {Balance: big.NewInt(9000000000000000000)},
			accounts[1].addr: {Balance: big.NewInt(9000000000000000000)},
		},
	}
	signer := types.MakeSigner(&config, common.Big1)
	tradingState := common.TradingStateAddrBinary
	var first, second *types.Transaction

	backend := newTestBackend(t, 1, genesis, func(i int, b *core.BlockGen) {
		var err error
		first, err = types.SignTx(types.NewTx(&types.LegacyTx{
			Nonce:    0,
			To:       &tradingState,
			Value:    big.NewInt(1000),
			Gas:      params.TxGas,
			GasPrice: b.BaseFee(),
		}), signer, accounts[0].key)
		if err != nil {
			t.Fatalf("failed to sign the trading transaction: %v", err)
		}
		b.AddTx(first)

		second, err = types.SignTx(types.NewTx(&types.LegacyTx{
			Nonce:    secondNonce,
			To:       &accounts[1].addr,
			Value:    big.NewInt(1000),
			Gas:      params.TxGas,
			GasPrice: b.BaseFee(),
		}), signer, accounts[0].key)
		if err != nil {
			t.Fatalf("failed to sign the following transaction: %v", err)
		}
		b.AddTx(second)
	})
	return backend, first, second
}

// TestTraceBlockSkipNonceTransactions traces a block that carries a transaction to one
// of the XDCX system addresses followed by another transaction of the same sender.
//
// With the receiver fork active the first transaction goes through
// ApplyEmptyTransaction and leaves the sender nonce untouched, so the second one reuses
// the same nonce. With the fork inactive the first transaction bumps the nonce, so the
// second one carries nonce+1 — and dropping the first would make it fail with
// "nonce too high" instead.
//
// Either way both transactions must appear in the result array: a dropped entry is a
// silent hole in the debug_traceBlock* response.
func TestTraceBlockSkipNonceTransactions(t *testing.T) {
	for _, tc := range skipNonceForkCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			backend, _, _ := newSkipNonceBackend(t, tc.tipXDCXBlock, tc.secondNonce)
			defer backend.teardown()

			api := NewAPI(backend)
			stateTracer := "stateTracer"
			for _, tracer := range []struct {
				name string
				cfg  *TraceConfig
			}{
				{name: "default struct logger", cfg: nil},
				{name: "named tracer", cfg: &TraceConfig{Tracer: &stateTracer}},
			} {
				res, err := api.TraceBlockByNumber(context.Background(), rpc.BlockNumber(1), tracer.cfg)
				if err != nil {
					t.Fatalf("%s: TraceBlockByNumber failed: %v", tracer.name, err)
				}
				if len(res) != 2 {
					t.Fatalf("%s: trace result length = %d, want 2", tracer.name, len(res))
				}
				for i, traced := range res {
					if traced == nil {
						t.Errorf("%s: transaction %d is missing from the trace result", tracer.name, i)
						continue
					}
					// traceTx aborts the whole call when a trace fails, so these two are
					// guards: a transaction that carries no result fails the test either way.
					if traced.Error != "" {
						t.Errorf("%s: transaction %d failed to trace: %s", tracer.name, i, traced.Error)
					}
					if traced.Result == nil {
						t.Errorf("%s: transaction %d has no trace result", tracer.name, i)
					}
				}
			}
		})
	}
}

// parallelProbeTracerName is registered as evaluating JS code, so that traceBlock sends
// the block through its parallel path without the JS evaluator being linked into this
// test binary: both IsJS and New look the name up in the directory before falling back to
// the evaluator.
const parallelProbeTracerName = "parallelProbeTracer"

// newParallelProbeTracer reports nothing. The test using it asserts on the state feeder of
// traceBlockParallel, not on the trace it produces.
func newParallelProbeTracer(*Context, json.RawMessage, *params.ChainConfig) (*Tracer, error) {
	return &Tracer{
		Hooks:     &tracing.Hooks{},
		GetResult: func() (json.RawMessage, error) { return json.RawMessage("{}"), nil },
		Stop:      func(error) {},
	}, nil
}

// TestTraceBlockParallelSkipNonceTransactions covers the state feeder of
// traceBlockParallel, which only tracers that evaluate JS code reach (api.go, IsJS). The
// block carries a transaction to an XDCX system address followed by another transaction
// of the same sender: nonce+1 while the receiver fork is inactive and the same nonce
// while it is active (see skipNonceForkCases). A feeder skipping the first one outright
// leaves the nonce un-bumped and fails the second one with "nonce too high"; replaying
// the first one with core.ApplyMessage instead of the block processing routing bumps it
// and fails the second one with "nonce too low". TraceBlockByNumber returns that error.
func TestTraceBlockParallelSkipNonceTransactions(t *testing.T) {
	for _, tc := range skipNonceForkCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			backend, _, _ := newSkipNonceBackend(t, tc.tipXDCXBlock, tc.secondNonce)
			defer backend.teardown()

			api := NewAPI(backend)
			tracer := parallelProbeTracerName
			res, err := api.TraceBlockByNumber(context.Background(), rpc.BlockNumber(1), &TraceConfig{Tracer: &tracer})
			if err != nil {
				t.Fatalf("TraceBlockByNumber failed: %v", err)
			}
			if len(res) != 2 {
				t.Fatalf("trace result length = %d, want 2", len(res))
			}
			for i, traced := range res {
				if traced == nil {
					t.Errorf("transaction %d is missing from the trace result", i)
					continue
				}
				// The workers of traceBlockParallel store their failures in
				// txTraceResult.Error instead of returning them, so a nil check alone
				// would pass even if every trace failed and produced no result.
				if traced.Error != "" {
					t.Errorf("transaction %d failed to trace: %s", i, traced.Error)
				}
				if traced.Result == nil {
					t.Errorf("transaction %d has no trace result", i)
				}
			}
		})
	}
}

func newAccounts(n int) (accounts []Account) {
	for i := 0; i < n; i++ {
		key, _ := crypto.GenerateKey()
		addr := crypto.PubkeyToAddress(key.PublicKey)
		accounts = append(accounts, Account{key: key, addr: addr})
	}
	slices.SortFunc(accounts, func(a, b Account) int { return a.addr.Cmp(b.addr) })
	return accounts
}

func newRPCBalance(balance *big.Int) *hexutil.Big {
	rpcBalance := (*hexutil.Big)(balance)
	return rpcBalance
}

func newRPCBytes(bytes []byte) *hexutil.Bytes {
	rpcBytes := hexutil.Bytes(bytes)
	return &rpcBytes
}

func newStates(keys []common.Hash, vals []common.Hash) map[common.Hash]common.Hash {
	if len(keys) != len(vals) {
		panic("invalid input")
	}
	m := make(map[common.Hash]common.Hash)
	for i := 0; i < len(keys); i++ {
		m[keys[i]] = vals[i]
	}
	return m
}

// TestTraceChain tests trace chain.
func TestTraceChain(t *testing.T) {
	// Initialize test accounts
	accounts := newAccounts(3)
	genesis := &core.Genesis{
		Config: params.TestChainConfig,
		Alloc: types.GenesisAlloc{
			accounts[0].addr: {Balance: big.NewInt(params.Ether)},
			accounts[1].addr: {Balance: big.NewInt(params.Ether)},
			accounts[2].addr: {Balance: big.NewInt(params.Ether)},
		},
	}
	genBlocks := 50
	signer := types.HomesteadSigner{}

	var (
		ref   atomic.Uint32 // total refs has made
		rel   atomic.Uint32 // total rels has made
		nonce uint64
	)
	backend := newTestBackend(t, genBlocks, genesis, func(i int, b *core.BlockGen) {
		// Transfer from account[0] to account[1]
		//    value: 1000 wei
		//    fee:   0 wei
		for j := 0; j < i+1; j++ {
			tx, _ := types.SignTx(types.NewTransaction(nonce, accounts[1].addr, big.NewInt(1000), params.TxGas, b.BaseFee(), nil), signer, accounts[0].key)
			b.AddTx(tx)
			nonce += 1
		}
	})
	backend.refHook = func() { ref.Add(1) }
	backend.relHook = func() { rel.Add(1) }
	api := NewAPI(backend)

	single := `{"txHash":"0x0000000000000000000000000000000000000000000000000000000000000000","result":{"gas":21000,"failed":false,"returnValue":"","structLogs":[]}}`
	var cases = []struct {
		start  uint64
		end    uint64
		config *TraceConfig
	}{
		{0, 50, nil},  // the entire chain range, blocks [1, 50]
		{10, 20, nil}, // the middle chain range, blocks [11, 20]
	}
	for _, c := range cases {
		ref.Store(0)
		rel.Store(0)

		from, _ := api.blockByNumber(context.Background(), rpc.BlockNumber(c.start))
		to, _ := api.blockByNumber(context.Background(), rpc.BlockNumber(c.end))
		resCh := api.traceChain(from, to, c.config, nil)

		next := c.start + 1
		for result := range resCh {
			if have, want := uint64(result.Block), next; have != want {
				t.Fatalf("unexpected tracing block, have %d want %d", have, want)
			}
			if have, want := len(result.Traces), int(next); have != want {
				t.Fatalf("unexpected result length, have %d want %d", have, want)
			}
			for _, trace := range result.Traces {
				trace.TxHash = common.Hash{}
				blob, _ := json.Marshal(trace)
				if have, want := string(blob), single; have != want {
					t.Fatalf("unexpected tracing result, have\n%v\nwant:\n%v", have, want)
				}
			}
			next += 1
		}
		if next != c.end+1 {
			t.Error("Missing tracing block")
		}

		if nref, nrel := ref.Load(), rel.Load(); nref != nrel {
			t.Errorf("Ref and deref actions are not equal, ref %d rel %d", nref, nrel)
		}
	}
}

// TestTraceChainWithoutTRC21Issuer tests trace chain without trc 21 issuer.
func TestTraceChainWithoutTRC21Issuer(t *testing.T) {
	t.Parallel()

	accounts := newAccounts(2)
	genesis := &core.Genesis{
		Config: &params.ChainConfig{
			ChainID:        big.NewInt(1338),
			HomesteadBlock: new(big.Int),
			Ethash:         new(params.EthashConfig),
		},
		Alloc: types.GenesisAlloc{
			accounts[0].addr: {Balance: big.NewInt(params.Ether)},
			accounts[1].addr: {Balance: big.NewInt(params.Ether)},
		},
	}
	signer := types.HomesteadSigner{}
	backend := newTestBackend(t, 2, genesis, func(i int, b *core.BlockGen) {
		tx, _ := types.SignTx(types.NewTransaction(uint64(i), accounts[1].addr, big.NewInt(1000), params.TxGas, b.BaseFee(), nil), signer, accounts[0].key)
		b.AddTx(tx)
	})
	defer backend.teardown()

	api := NewAPI(backend)
	from, err := api.blockByNumber(context.Background(), rpc.BlockNumber(0))
	if err != nil {
		t.Fatalf("failed to fetch start block: %v", err)
	}
	to, err := api.blockByNumber(context.Background(), rpc.BlockNumber(2))
	if err != nil {
		t.Fatalf("failed to fetch end block: %v", err)
	}

	var traced int
	for result := range api.traceChain(from, to, nil, nil) {
		for _, trace := range result.Traces {
			if trace.Error != "" {
				t.Fatalf("unexpected trace error: %v", trace.Error)
			}
		}
		traced++
	}
	if traced != 2 {
		t.Fatalf("unexpected traced block count %d", traced)
	}
}

// TestTraceCallBlockSigners tests tracing calls to the BlockSignersBinary contract (0x89)
// This regression test ensures that debug_traceCall works for calls to system contracts
// that previously failed with "invalid transaction v, r, s values" error.
func TestTraceCallBlockSigners(t *testing.T) {
	t.Parallel()

	// Initialize test accounts
	accounts := newAccounts(1)
	genesis := &core.Genesis{
		Alloc: types.GenesisAlloc{
			accounts[0].addr:          {Balance: big.NewInt(params.Ether)},
			common.BlockSignersBinary: {Balance: big.NewInt(0)}, // System contract
		},
		Config: params.TestChainConfig,
	}
	backend := newTestBackend(t, 1, genesis, func(i int, b *core.BlockGen) {
		// Just create an empty block
	})
	defer backend.teardown()

	api := NewAPI(backend)
	blockSignersAddr := common.BlockSignersBinary

	// Test data: e341eaa4 is a function selector + some data (from the bug report)
	testData := hexutil.MustDecode("0xe341eaa40000000000000000000000000000000000000000000000000000000005c9212eaa6f69addff0a2d21ec701940a81975992a67dc4b01aa89e039795852705edb1")

	testCases := []struct {
		name      string
		call      ethapi.TransactionArgs
		config    *TraceCallConfig
		expectErr bool
	}{
		{
			name: "Call to BlockSignersBinary with default tracer",
			call: ethapi.TransactionArgs{
				From:  &accounts[0].addr,
				To:    &blockSignersAddr,
				Value: (*hexutil.Big)(big.NewInt(0)),
				Gas:   uint64Ptr(200000),
				Data:  (*hexutil.Bytes)(&testData),
			},
			config:    nil,
			expectErr: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			blockNum := rpc.BlockNumber(1)
			result, err := api.TraceCall(context.Background(), tc.call, rpc.BlockNumberOrHash{BlockNumber: &blockNum}, tc.config)

			if tc.expectErr {
				if err == nil {
					t.Errorf("expected error but got none")
				}
			} else {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				} else if result == nil {
					t.Errorf("expected result but got nil")
				}
			}
		})
	}
}

// TestTraceCallBlockSignersNonceValidation tests that traceCall skips nonce validation
// This regression test ensures that debug_traceCall works even when the account nonce
// doesn't match the transaction nonce (which would fail with "nonce too low" in real execution).
func TestTraceCallBlockSignersNonceValidation(t *testing.T) {
	t.Parallel()

	// Initialize test accounts
	accounts := newAccounts(1)
	genesis := &core.Genesis{
		Alloc: types.GenesisAlloc{
			accounts[0].addr:          {Balance: big.NewInt(params.Ether), Nonce: 5}, // Account has nonce 5
			common.BlockSignersBinary: {Balance: big.NewInt(0)},                      // System contract
		},
		Config: params.TestChainConfig,
	}
	backend := newTestBackend(t, 1, genesis, func(i int, b *core.BlockGen) {
		// Just create an empty block
	})
	defer backend.teardown()

	api := NewAPI(backend)
	blockSignersAddr := common.BlockSignersBinary
	testData := hexutil.MustDecode("0xe341eaa40000000000000000000000000000000000000000000000000000000005c9212eaa6f69addff0a2d21ec701940a81975992a67dc4b01aa89e039795852705edb1")

	testCases := []struct {
		name      string
		call      ethapi.TransactionArgs
		expectErr bool
		errMsg    string
	}{
		{
			name: "TraceCall with nonce=0 (lower than account nonce=5) should succeed",
			call: ethapi.TransactionArgs{
				From:  &accounts[0].addr,
				To:    &blockSignersAddr,
				Value: (*hexutil.Big)(big.NewInt(0)),
				Gas:   uint64Ptr(200000),
				Nonce: uint64Ptr(0), // Nonce 0, but account has nonce 5
				Data:  (*hexutil.Bytes)(&testData),
			},
			expectErr: false,
			errMsg:    "",
		},
		{
			name: "TraceCall with nonce=10 (higher than account nonce=5) should succeed",
			call: ethapi.TransactionArgs{
				From:  &accounts[0].addr,
				To:    &blockSignersAddr,
				Value: (*hexutil.Big)(big.NewInt(0)),
				Gas:   uint64Ptr(200000),
				Nonce: uint64Ptr(10), // Nonce 10, but account has nonce 5
				Data:  (*hexutil.Bytes)(&testData),
			},
			expectErr: false,
			errMsg:    "",
		},
		{
			name: "TraceCall without explicit nonce should succeed",
			call: ethapi.TransactionArgs{
				From:  &accounts[0].addr,
				To:    &blockSignersAddr,
				Value: (*hexutil.Big)(big.NewInt(0)),
				Gas:   uint64Ptr(200000),
				// Nonce not specified - will use 0
				Data: (*hexutil.Bytes)(&testData),
			},
			expectErr: false,
			errMsg:    "",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			blockNum := rpc.BlockNumber(1)
			result, err := api.TraceCall(context.Background(), tc.call, rpc.BlockNumberOrHash{BlockNumber: &blockNum}, nil)

			if tc.expectErr {
				if err == nil {
					t.Errorf("expected error but got none")
				} else if tc.errMsg != "" && !strings.Contains(err.Error(), tc.errMsg) {
					t.Errorf("expected error containing %q, got: %v", tc.errMsg, err)
				}
			} else {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				} else if result == nil {
					t.Errorf("expected result but got nil")
				}
			}
		})
	}
}

func uintPtr(i int) *hexutil.Uint {
	x := hexutil.Uint(i)
	return &x
}

func uint64Ptr(u uint64) *hexutil.Uint64 {
	ret := hexutil.Uint64(u)
	return &ret
}

// TestTraceTransactionSkipNonceTransactions traces both transactions of a block in
// which the second one reuses the nonce of the first, because the first goes through
// ApplyEmptyTransaction while the XDCX receiver fork is active and does not increment
// the sender nonce. With the fork inactive the first transaction bumps the nonce, so
// the second one carries nonce+1.
//
// stateAtTransaction rebuilds the pre-state by replaying the earlier transactions;
// replaying the first one with core.ApplyMessage bumps the nonce while the fork is
// active and makes the second one fail with "nonce too low" (Apothem block 0x2e69c13,
// issue gzliudan/XDPoSChain#256).
//
// Note: this runs against testBackend.StateAtTransaction, the mirror of the production
// replay that this change updates as well, so on its own it cannot catch the production
// one drifting away again. TestStateAtTransactionReplayKeepsNonceLessSenderNonce in
// package eth drives eth.stateAtTransaction directly and is what pins the production
// behaviour.
func TestTraceTransactionSkipNonceTransactions(t *testing.T) {
	for _, tc := range skipNonceForkCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			backend, first, second := newSkipNonceBackend(t, tc.tipXDCXBlock, tc.secondNonce)
			defer backend.teardown()

			api := NewAPI(backend)
			for _, traced := range []struct {
				name string
				tx   *types.Transaction
			}{
				{name: "first, to the trading state address", tx: first},
				{name: "second, reusing the nonce", tx: second},
			} {
				if _, err := api.TraceTransaction(context.Background(), traced.tx.Hash(), nil); err != nil {
					t.Errorf("%s: TraceTransaction failed: %v", traced.name, err)
				}
			}
		})
	}
}

// TestTraceBlockTracerPanic checks that a panicking tracer fails the trace
// instead of terminating the process. The tracer registered as evaluating JS
// takes the worker goroutines of traceBlockParallel.
func TestTraceBlockTracerPanic(t *testing.T) {
	newPanicTracer := func(*Context, json.RawMessage, *params.ChainConfig) (*Tracer, error) {
		return &Tracer{
			Hooks:     &tracing.Hooks{OnTxStart: func(*tracing.VMContext, *types.Transaction, common.Address) { panic("boom") }},
			GetResult: func() (json.RawMessage, error) { return json.RawMessage("{}"), nil },
			Stop:      func(error) {},
		}, nil
	}
	const want = "tracing panicked: boom"

	backend, _, _ := newSkipNonceBackend(t, nil, 1)
	defer backend.teardown()
	api := NewAPI(backend)

	parallel := "parallelPanicTracer"
	DefaultDirectory.Register(parallel, newPanicTracer, true)
	res, err := api.TraceBlockByNumber(context.Background(), rpc.BlockNumber(1), &TraceConfig{Tracer: &parallel})
	if err != nil {
		t.Fatalf("parallel: %v", err)
	}
	if len(res) != 2 {
		t.Fatalf("parallel: trace result length = %d, want 2", len(res))
	}
	for i, traced := range res {
		if traced == nil || traced.Error != want {
			t.Errorf("parallel: transaction %d: have %+v, want error %q", i, traced, want)
		}
	}

	sequential := "sequentialPanicTracer"
	DefaultDirectory.Register(sequential, newPanicTracer, false)
	if _, err := api.TraceBlockByNumber(context.Background(), rpc.BlockNumber(1), &TraceConfig{Tracer: &sequential}); err == nil || err.Error() != want {
		t.Errorf("sequential: have error %v, want %q", err, want)
	}
}
