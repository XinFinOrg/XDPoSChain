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

package filters

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethereum "github.com/XinFinOrg/XDPoSChain"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/filtermaps"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/internal/ethapi"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rpc"
)

type testBackend struct {
	db              ethdb.Database
	fm              *filtermaps.FilterMaps
	txFeed          event.Feed
	logsFeed        event.Feed
	rmLogsFeed      event.Feed
	chainFeed       event.Feed
	pendingBlock    *types.Block
	pendingReceipts types.Receipts

	// headerLookups counts block header lookups through HeaderByHash (also
	// reached through GetHeader) and numeric HeaderByNumber calls, which lets
	// tests observe block scan progress.
	headerLookups      atomic.Int64
	matcherLookupHook  func()
	matcherLookupAfter int
}

// advancingHeadBackend advances the executed head once after the first latest
// lookup, letting a test move the head between range validation and the search.
type advancingHeadBackend struct {
	*testBackend
	latest      int
	advancedTop *types.Header
}

func (b *advancingHeadBackend) HeaderByNumber(ctx context.Context, blockNr rpc.BlockNumber) (*types.Header, error) {
	if blockNr == rpc.LatestBlockNumber {
		b.latest++
		if b.latest == 1 {
			return b.testBackend.HeaderByNumber(ctx, blockNr)
		}
		rawdb.WriteHeadBlockHash(b.db, b.advancedTop.Hash())
		return b.testBackend.HeaderByHash(ctx, b.advancedTop.Hash())
	}
	return b.testBackend.HeaderByNumber(ctx, blockNr)
}

func (b *testBackend) ChainConfig() *params.ChainConfig {
	return params.TestChainConfig
}

func (b *testBackend) CurrentHeader() *types.Header {
	hdr, _ := b.HeaderByNumber(context.TODO(), rpc.LatestBlockNumber)
	return hdr
}

func (b *testBackend) CurrentBlock() *types.Header {
	return b.CurrentHeader()
}

func (b *testBackend) ChainDb() ethdb.Database {
	return b.db
}

func (b *testBackend) GetCanonicalHash(number uint64) common.Hash {
	return rawdb.ReadCanonicalHash(b.db, number)
}

func (b *testBackend) GetHeader(hash common.Hash, number uint64) *types.Header {
	hdr, _ := b.HeaderByHash(context.Background(), hash)
	if hdr == nil || hdr.Number == nil || hdr.Number.Uint64() != number {
		return nil
	}
	return hdr
}

func (b *testBackend) HeaderByHashAndNumber(hash common.Hash, number uint64) *types.Header {
	return b.GetHeader(hash, number)
}

func (b *testBackend) GetReceiptsByHash(hash common.Hash) types.Receipts {
	r, _ := b.GetReceipts(context.Background(), hash)
	return r
}

func (b *testBackend) HeaderByNumber(ctx context.Context, blockNr rpc.BlockNumber) (*types.Header, error) {
	header, _, err := b.HeaderByNumberWithHash(ctx, blockNr)
	return header, err
}

func (b *testBackend) HeaderByNumberWithHash(ctx context.Context, blockNr rpc.BlockNumber) (*types.Header, common.Hash, error) {
	if blockNr >= 0 {
		b.headerLookups.Add(1)
	}
	var (
		hash common.Hash
		num  uint64
	)
	switch blockNr {
	case rpc.LatestBlockNumber:
		hash = rawdb.ReadHeadBlockHash(b.db)
		number := rawdb.ReadHeaderNumber(b.db, hash)
		if number == nil {
			return nil, common.Hash{}, nil
		}
		num = *number
	default:
		num = uint64(blockNr)
		hash = rawdb.ReadCanonicalHash(b.db, num)
	}
	return rawdb.ReadHeader(b.db, hash, num), hash, nil
}

func (b *testBackend) HeaderByHash(ctx context.Context, hash common.Hash) (*types.Header, error) {
	b.headerLookups.Add(1)
	number := rawdb.ReadHeaderNumber(b.db, hash)
	if number == nil {
		return nil, nil
	}
	return rawdb.ReadHeader(b.db, hash, *number), nil
}

func (b *testBackend) GetBody(ctx context.Context, hash common.Hash, number rpc.BlockNumber) (*types.Body, error) {
	if body := rawdb.ReadBody(b.db, hash, uint64(number)); body != nil {
		return body, nil
	}
	return nil, errors.New("block body not found")
}

func (b *testBackend) GetReceipts(ctx context.Context, hash common.Hash) (types.Receipts, error) {
	if number := rawdb.ReadHeaderNumber(b.db, hash); number != nil {
		if header := rawdb.ReadHeader(b.db, hash, *number); header != nil {
			return rawdb.ReadReceipts(b.db, hash, *number, params.TestChainConfig), nil
		}
	}
	return nil, nil
}

func (b *testBackend) GetRawReceipts(hash common.Hash, number uint64) types.Receipts {
	return rawdb.ReadRawReceipts(b.db, hash, number)
}

func (b *testBackend) GetLogs(ctx context.Context, hash common.Hash, number uint64) ([][]*types.Log, error) {
	logs := rawdb.ReadLogs(b.db, hash, number)
	return logs, nil
}

func (b *testBackend) SubscribeNewTxsEvent(ch chan<- core.NewTxsEvent) event.Subscription {
	return b.txFeed.Subscribe(ch)
}

func (b *testBackend) SubscribeRemovedLogsEvent(ch chan<- core.RemovedLogsEvent) event.Subscription {
	return b.rmLogsFeed.Subscribe(ch)
}

func (b *testBackend) SubscribeLogsEvent(ch chan<- []*types.Log) event.Subscription {
	return b.logsFeed.Subscribe(ch)
}

func (b *testBackend) SubscribeChainEvent(ch chan<- core.ChainEvent) event.Subscription {
	return b.chainFeed.Subscribe(ch)
}

func (b *testBackend) NewMatcherBackend() filtermaps.MatcherBackend {
	mb, _ := b.NewMatcherBackendWithContext(context.Background())
	return mb
}

func (b *testBackend) NewMatcherBackendWithContext(ctx context.Context) (filtermaps.MatcherBackend, error) {
	mb, err := b.fm.NewMatcherBackendWithContext(ctx)
	if err != nil {
		return nil, err
	}
	if b.matcherLookupHook == nil {
		return mb, nil
	}
	after := b.matcherLookupAfter
	if after == 0 {
		after = 1
	}
	return &hookedMatcherBackend{MatcherBackend: mb, hook: b.matcherLookupHook, after: after}, nil
}

// hookedMatcherBackend invokes hook after the configured block pointer lookup
// so a test can coordinate an index change with the search.
type hookedMatcherBackend struct {
	filtermaps.MatcherBackend
	hook  func()
	after int
	calls int
}

func (b *hookedMatcherBackend) GetBlockLvPointer(ctx context.Context, blockNumber uint64) (uint64, error) {
	ptr, err := b.MatcherBackend.GetBlockLvPointer(ctx, blockNumber)
	b.calls++
	if b.calls == b.after {
		b.hook()
	}
	return ptr, err
}

func (b *testBackend) startFilterMaps(history uint64, disabled bool, params filtermaps.Params) {
	b.startFilterMapsOnChain(history, disabled, params, b)
}

func (b *testBackend) startFilterMapsOnChain(history uint64, disabled bool, params filtermaps.Params, chain chainViewBackend) {
	head := b.CurrentBlock()
	chainView := filtermaps.NewChainView(chain, head.Number.Uint64(), head.Hash())
	config := filtermaps.Config{
		History:        history,
		Disabled:       disabled,
		ExportFileName: "",
	}
	b.fm, _ = filtermaps.NewFilterMaps(b.db, chainView, 0, 0, params, config)
	b.fm.Start()
	b.fm.WaitIdle()
}

func (b *testBackend) stopFilterMaps() {
	b.fm.Stop()
	b.fm = nil
}

func (b *testBackend) setPending(block *types.Block, receipts types.Receipts) {
	b.pendingBlock = block
	b.pendingReceipts = receipts
}

func newTestFilterSystem(db ethdb.Database, cfg Config) (*testBackend, *FilterSystem) {
	backend := &testBackend{db: db}
	sys := NewFilterSystem(backend, cfg)
	return backend, sys
}

// TestBlockSubscription tests if a block subscription returns block hashes for posted chain events.
// It creates multiple subscriptions:
// - one at the start and should receive all posted chain events and a second (blockHashes)
// - one that is created after a cutoff moment and uninstalled after a second cutoff moment (blockHashes[cutoff1:cutoff2])
// - one that is created after the second cutoff moment (blockHashes[cutoff2:])
func TestBlockSubscription(t *testing.T) {
	t.Parallel()

	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		api          = NewFilterAPI(sys)
		genesis      = &core.Genesis{
			Config:  params.TestChainConfig,
			BaseFee: big.NewInt(params.InitialBaseFee),
		}
		_, chain, _ = core.GenerateChainWithGenesis(genesis, ethash.NewFaker(), 10, func(i int, gen *core.BlockGen) {})
		chainEvents []core.ChainEvent
	)

	for _, blk := range chain {
		chainEvents = append(chainEvents, core.ChainEvent{Block: blk})
	}

	chan0 := make(chan *types.Header)
	sub0, err := api.events.SubscribeNewHeads(chan0)
	if err != nil {
		t.Fatal(err)
	}
	chan1 := make(chan *types.Header)
	sub1, err := api.events.SubscribeNewHeads(chan1)
	if err != nil {
		t.Fatal(err)
	}

	go func() { // simulate client
		i1, i2 := 0, 0
		for i1 != len(chainEvents) || i2 != len(chainEvents) {
			select {
			case header := <-chan0:
				if chainEvents[i1].Block.Hash() != header.Hash() {
					t.Errorf("sub0 received invalid hash on index %d, want %x, got %x", i1, chainEvents[i1].Block.Hash(), header.Hash())
				}
				i1++
			case header := <-chan1:
				if chainEvents[i2].Block.Hash() != header.Hash() {
					t.Errorf("sub1 received invalid hash on index %d, want %x, got %x", i2, chainEvents[i2].Block.Hash(), header.Hash())
				}
				i2++
			}
		}

		sub0.Unsubscribe()
		sub1.Unsubscribe()
	}()

	time.Sleep(1 * time.Second)
	for _, e := range chainEvents {
		backend.chainFeed.Send(e)
	}

	<-sub0.Err()
	<-sub1.Err()
}

// TestPendingTxFilter tests whether pending tx filters retrieve all pending transactions that are posted to the event mux.
func TestPendingTxFilter(t *testing.T) {
	t.Parallel()

	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		api          = NewFilterAPI(sys)

		transactions = []*types.Transaction{
			types.NewTransaction(0, common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil),
			types.NewTransaction(1, common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil),
			types.NewTransaction(2, common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil),
			types.NewTransaction(3, common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil),
			types.NewTransaction(4, common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil),
		}

		hashes []common.Hash
	)

	fid0, err := api.NewPendingTransactionFilter(nil)
	if err != nil {
		t.Fatal(err)
	}

	time.Sleep(1 * time.Second)
	backend.txFeed.Send(core.NewTxsEvent{Txs: transactions})

	timeout := time.Now().Add(1 * time.Second)
	for {
		results, err := api.GetFilterChanges(fid0)
		if err != nil {
			t.Fatalf("Unable to retrieve logs: %v", err)
		}

		h := results.([]common.Hash)
		hashes = append(hashes, h...)
		if len(hashes) >= len(transactions) {
			break
		}
		// check timeout
		if time.Now().After(timeout) {
			break
		}

		time.Sleep(100 * time.Millisecond)
	}

	if len(hashes) != len(transactions) {
		t.Errorf("invalid number of transactions, want %d transactions(s), got %d", len(transactions), len(hashes))
		return
	}
	for i := range hashes {
		if hashes[i] != transactions[i].Hash() {
			t.Errorf("hashes[%d] invalid, want %x, got %x", i, transactions[i].Hash(), hashes[i])
		}
	}
}

// TestPendingTxFilterFullTx tests whether pending tx filters retrieve all pending transactions that are posted to the event mux.
func TestPendingTxFilterFullTx(t *testing.T) {
	t.Parallel()

	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		api          = NewFilterAPI(sys)

		transactions = []*types.Transaction{
			types.NewTransaction(0, common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil),
			types.NewTransaction(1, common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil),
			types.NewTransaction(2, common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil),
			types.NewTransaction(3, common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil),
			types.NewTransaction(4, common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil),
		}

		txs []*ethapi.RPCTransaction
	)

	fullTx := true
	fid0, err := api.NewPendingTransactionFilter(&fullTx)
	if err != nil {
		t.Fatal(err)
	}

	time.Sleep(1 * time.Second)
	backend.txFeed.Send(core.NewTxsEvent{Txs: transactions})

	timeout := time.Now().Add(1 * time.Second)
	for {
		results, err := api.GetFilterChanges(fid0)
		if err != nil {
			t.Fatalf("Unable to retrieve logs: %v", err)
		}

		tx := results.([]*ethapi.RPCTransaction)
		txs = append(txs, tx...)
		if len(txs) >= len(transactions) {
			break
		}
		// check timeout
		if time.Now().After(timeout) {
			break
		}

		time.Sleep(100 * time.Millisecond)
	}

	if len(txs) != len(transactions) {
		t.Errorf("invalid number of transactions, want %d transactions(s), got %d", len(transactions), len(txs))
		return
	}
	for i := range txs {
		if txs[i].Hash != transactions[i].Hash() {
			t.Errorf("hashes[%d] invalid, want %x, got %x", i, transactions[i].Hash(), txs[i].Hash)
		}
	}
}

// TestLogFilterCreation test whether a given filter criteria makes sense.
// If not it must return an error.
func TestLogFilterCreation(t *testing.T) {
	var (
		db     = rawdb.NewMemoryDatabase()
		_, sys = newTestFilterSystem(db, Config{})
		api    = NewFilterAPI(sys)

		testCases = []struct {
			crit    FilterCriteria
			success bool
			wantErr error
		}{
			// defaults
			{FilterCriteria{}, true, nil},
			// valid block number range
			{FilterCriteria{FromBlock: big.NewInt(1), ToBlock: big.NewInt(2)}, true, nil},
			// "mined" block range to pending
			{FilterCriteria{FromBlock: big.NewInt(1), ToBlock: big.NewInt(rpc.LatestBlockNumber.Int64())}, true, nil},
			// from block "higher" than to block
			{FilterCriteria{FromBlock: big.NewInt(2), ToBlock: big.NewInt(1)}, false, errInvalidBlockRange},
			// pending end with a valid numeric start
			{FilterCriteria{FromBlock: big.NewInt(1), ToBlock: big.NewInt(rpc.PendingBlockNumber.Int64())}, false, errPendingLogsUnsupported},
			// from block "higher" than to block
			{FilterCriteria{FromBlock: big.NewInt(rpc.LatestBlockNumber.Int64()), ToBlock: big.NewInt(100)}, false, errInvalidBlockRange},
			// pending start
			{FilterCriteria{FromBlock: big.NewInt(rpc.PendingBlockNumber.Int64()), ToBlock: big.NewInt(100)}, false, errPendingLogsUnsupported},
			{FilterCriteria{FromBlock: big.NewInt(rpc.PendingBlockNumber.Int64()), ToBlock: big.NewInt(rpc.LatestBlockNumber.Int64())}, false, errPendingLogsUnsupported},
			// topics more than 4
			{FilterCriteria{Topics: [][]common.Hash{{}, {}, {}, {}, {}}}, false, errExceedMaxTopics},
		}
	)

	for i, test := range testCases {
		id, err := api.NewFilter(test.crit)
		if err != test.wantErr {
			t.Errorf("case %d: error = %v, want %v", i, err, test.wantErr)
		}
		if err == nil {
			api.UninstallFilter(id)
		}
	}
}

// TestInvalidLogFilterCreation tests whether invalid filter log criteria results in an error
// when the filter is created.
func TestInvalidLogFilterCreation(t *testing.T) {
	t.Parallel()

	var (
		db     = rawdb.NewMemoryDatabase()
		_, sys = newTestFilterSystem(db, Config{})
		api    = NewFilterAPI(sys)
	)

	// different situations where log filter creation should fail.
	// Reason: fromBlock > toBlock
	testCases := []FilterCriteria{
		0: {FromBlock: big.NewInt(rpc.PendingBlockNumber.Int64()), ToBlock: big.NewInt(rpc.LatestBlockNumber.Int64())},
		1: {FromBlock: big.NewInt(rpc.PendingBlockNumber.Int64()), ToBlock: big.NewInt(100)},
		2: {FromBlock: big.NewInt(rpc.LatestBlockNumber.Int64()), ToBlock: big.NewInt(100)},
		3: {Topics: [][]common.Hash{{}, {}, {}, {}, {}}},
	}

	for i, test := range testCases {
		if _, err := api.NewFilter(test); err == nil {
			t.Errorf("Expected NewFilter for case #%d to fail", i)
		}
	}
}

// TestInvalidGetLogsRequest tests invalid getLogs requests
func TestInvalidGetLogsRequest(t *testing.T) {
	t.Parallel()

	var (
		db        = rawdb.NewMemoryDatabase()
		_, sys    = newTestFilterSystem(db, Config{})
		api       = NewFilterAPI(sys)
		blockHash = common.HexToHash("0x1111111111111111111111111111111111111111111111111111111111111111")
	)

	// Reason: Cannot specify both BlockHash and FromBlock/ToBlock
	testCases := []struct {
		crit FilterCriteria
		err  error
	}{
		0: {FilterCriteria{BlockHash: &blockHash, FromBlock: big.NewInt(100)}, errBlockHashWithRange},
		1: {FilterCriteria{BlockHash: &blockHash, ToBlock: big.NewInt(500)}, errBlockHashWithRange},
		2: {FilterCriteria{BlockHash: &blockHash, FromBlock: big.NewInt(rpc.LatestBlockNumber.Int64())}, errBlockHashWithRange},
		3: {FilterCriteria{BlockHash: &blockHash, Topics: [][]common.Hash{{}, {}, {}, {}, {}}}, errExceedMaxTopics},
	}

	for i, test := range testCases {
		if _, err := api.GetLogs(context.Background(), test.crit); err != test.err {
			t.Errorf("case %d: wrong error %v, want %v", i, err, test.err)
		}
	}
}

// TestTopicAlternativesQueryLimit tests that topic alternatives are limited by
// the configured log query limit rather than the JSON decoder.
func TestTopicAlternativesQueryLimit(t *testing.T) {
	t.Parallel()

	alternatives := make([]string, 1001)
	for i := range alternatives {
		alternatives[i] = common.BigToHash(big.NewInt(int64(i + 1))).Hex()
	}
	data, err := json.Marshal(map[string]any{"topics": [][]string{alternatives}})
	if err != nil {
		t.Fatal(err)
	}
	var crit FilterCriteria
	if err := json.Unmarshal(data, &crit); err != nil {
		t.Fatalf("decoder rejected %d topic alternatives: %v", len(alternatives), err)
	}
	if len(crit.Topics) != 1 || len(crit.Topics[0]) != len(alternatives) {
		t.Fatalf("decoded topics = %d x %d, want 1 x %d", len(crit.Topics), len(crit.Topics[0]), len(alternatives))
	}

	db := rawdb.NewMemoryDatabase()
	_, sys := newTestFilterSystem(db, Config{})
	defer db.Close()
	if err := NewFilterAPI(sys).checkLogQueryLimit(crit); err != nil {
		t.Fatalf("unlimited log query limit rejected alternatives: %v", err)
	}

	db2 := rawdb.NewMemoryDatabase()
	_, sys2 := newTestFilterSystem(db2, Config{LogQueryLimit: 1000})
	defer db2.Close()
	api2 := NewFilterAPI(sys2)
	err = api2.checkLogQueryLimit(crit)
	if err != errExceedLogQueryLimit {
		t.Fatalf("limited log query returned %v, want %v", err, errExceedLogQueryLimit)
	}
	var rpcErr rpc.Error
	if !errors.As(err, &rpcErr) || rpcErr.ErrorCode() != -32602 {
		t.Fatalf("limited log query error %v does not carry -32602", err)
	}
	if _, err := api2.GetLogs(context.Background(), crit); err != errExceedLogQueryLimit {
		t.Fatalf("GetLogs returned %v, want %v", err, errExceedLogQueryLimit)
	}
	if _, err := api2.NewFilter(crit); err != errExceedLogQueryLimit {
		t.Fatalf("NewFilter returned %v, want %v", err, errExceedLogQueryLimit)
	}
}

// TestInvalidGetRangeLogsRequest tests getLogs with invalid block range
func TestInvalidGetRangeLogsRequest(t *testing.T) {
	t.Parallel()

	var (
		db     = rawdb.NewMemoryDatabase()
		_, sys = newTestFilterSystem(db, Config{})
		api    = NewFilterAPI(sys)
	)

	if _, err := api.GetLogs(context.Background(), FilterCriteria{FromBlock: big.NewInt(2), ToBlock: big.NewInt(1)}); err != errInvalidBlockRange {
		t.Errorf("Expected Logs for invalid range return error, but got: %v", err)
	}
	// A range that starts after genesis but ends at block 0 must be rejected as well.
	if _, err := api.GetLogs(context.Background(), FilterCriteria{FromBlock: big.NewInt(5), ToBlock: big.NewInt(0)}); err != errInvalidBlockRange {
		t.Errorf("Expected Logs for range ending at genesis return error, but got: %v", err)
	}
}

// TestLogBoundsRejectNonInt64 checks that direct Go callers cannot bypass
// bounds validation through Int64 truncation in GetLogs, NewFilter, or
// SubscribeLogs.
func TestLogBoundsRejectNonInt64(t *testing.T) {
	t.Parallel()

	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	_, sys := newTestFilterSystem(db, Config{})
	api := NewFilterAPI(sys)

	oversized := new(big.Int).Lsh(big.NewInt(1), 64)
	underflow := new(big.Int).Neg(oversized)
	for _, bounds := range []struct {
		name string
		crit FilterCriteria
	}{
		{name: "from above int64", crit: FilterCriteria{FromBlock: oversized}},
		{name: "to above int64", crit: FilterCriteria{ToBlock: oversized}},
		{name: "from below int64", crit: FilterCriteria{FromBlock: underflow}},
		{name: "to below int64", crit: FilterCriteria{ToBlock: underflow}},
	} {
		t.Run(bounds.name, func(t *testing.T) {
			if _, err := api.GetLogs(context.Background(), bounds.crit); err != errInvalidBlockRange {
				t.Fatalf("GetLogs returned %v, want %v", err, errInvalidBlockRange)
			}
			if _, err := api.events.SubscribeLogs(ethereum.FilterQuery(bounds.crit), make(chan []*types.Log)); err != errInvalidBlockRange {
				t.Fatalf("SubscribeLogs returned %v, want %v", err, errInvalidBlockRange)
			}
			if _, err := api.NewFilter(bounds.crit); err != errInvalidBlockRange {
				t.Fatalf("NewFilter returned %v, want %v", err, errInvalidBlockRange)
			}
		})
	}
}

// TestLogBoundsRejectUnsupportedNegative checks that negative bounds other
// than the recognized sentinels are classified as invalid block ranges.
func TestLogBoundsRejectUnsupportedNegative(t *testing.T) {
	t.Parallel()

	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	_, sys := newTestFilterSystem(db, Config{})
	api := NewFilterAPI(sys)
	negative := big.NewInt(-4)
	crit := FilterCriteria{FromBlock: negative, ToBlock: negative}
	if _, err := api.GetLogs(context.Background(), crit); err != errInvalidBlockRange {
		t.Fatalf("GetLogs returned %v, want %v", err, errInvalidBlockRange)
	}
	if _, err := api.events.SubscribeLogs(ethereum.FilterQuery(crit), make(chan []*types.Log)); err != errInvalidBlockRange {
		t.Fatalf("SubscribeLogs returned %v, want %v", err, errInvalidBlockRange)
	}
	if _, err := api.NewFilter(crit); err != errInvalidBlockRange {
		t.Fatalf("NewFilter returned %v, want %v", err, errInvalidBlockRange)
	}
}

// TestRangeLimit tests that a range query wider than the configured limit is
// rejected with the invalid params error code.
func TestRangeLimit(t *testing.T) {
	t.Parallel()

	var (
		db     = rawdb.NewMemoryDatabase()
		_, sys = newTestFilterSystem(db, Config{RangeLimit: 5})
		api    = NewFilterAPI(sys)
	)
	defer db.Close()

	_, err := api.GetLogs(context.Background(), FilterCriteria{FromBlock: big.NewInt(0), ToBlock: big.NewInt(9)})
	if err == nil {
		t.Fatal("expected range limit error, got nil")
	}
	var rpcErr rpc.Error
	if !errors.As(err, &rpcErr) {
		t.Fatalf("expected rpc.Error, got %T", err)
	}
	if rpcErr.ErrorCode() != -32602 {
		t.Fatalf("expected error code -32602, got %d", rpcErr.ErrorCode())
	}

	// A "latest" end must not bypass the limit: with the head above the limit,
	// the effective range [0, head] exceeds it.
	header := &types.Header{Number: big.NewInt(10)}
	rawdb.WriteHeader(db, header)
	rawdb.WriteCanonicalHash(db, header.Hash(), 10)
	rawdb.WriteHeadBlockHash(db, header.Hash())

	_, err = api.GetLogs(context.Background(), FilterCriteria{FromBlock: big.NewInt(0), ToBlock: big.NewInt(int64(rpc.LatestBlockNumber))})
	if err == nil {
		t.Fatal("expected range limit error for latest end, got nil")
	}
	if !errors.As(err, &rpcErr) || rpcErr.ErrorCode() != -32602 {
		t.Fatalf("expected error code -32602 for latest end, got %v", err)
	}
}

// TestLogFilter tests whether log filters match the correct logs that are posted to the event feed.
func TestLogFilter(t *testing.T) {
	t.Parallel()

	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		api          = NewFilterAPI(sys)

		firstAddr      = common.HexToAddress("0x1111111111111111111111111111111111111111")
		secondAddr     = common.HexToAddress("0x2222222222222222222222222222222222222222")
		thirdAddress   = common.HexToAddress("0x3333333333333333333333333333333333333333")
		notUsedAddress = common.HexToAddress("0x9999999999999999999999999999999999999999")
		firstTopic     = common.HexToHash("0x1111111111111111111111111111111111111111111111111111111111111111")
		secondTopic    = common.HexToHash("0x2222222222222222222222222222222222222222222222222222222222222222")
		notUsedTopic   = common.HexToHash("0x9999999999999999999999999999999999999999999999999999999999999999")

		// posted twice, once as regular logs and once as pending logs.
		allLogs = []*types.Log{
			{Address: firstAddr},
			{Address: firstAddr, Topics: []common.Hash{firstTopic}, BlockNumber: 1},
			{Address: secondAddr, Topics: []common.Hash{firstTopic}, BlockNumber: 1},
			{Address: thirdAddress, Topics: []common.Hash{secondTopic}, BlockNumber: 2},
			{Address: thirdAddress, Topics: []common.Hash{secondTopic}, BlockNumber: 3},
		}

		testCases = []struct {
			crit     FilterCriteria
			expected []*types.Log
			id       rpc.ID
		}{
			// match all
			0: {FilterCriteria{}, allLogs, ""},
			// match none due to no matching addresses
			1: {FilterCriteria{Addresses: []common.Address{{}, notUsedAddress}, Topics: [][]common.Hash{nil}}, []*types.Log{}, ""},
			// match logs based on addresses, ignore topics
			2: {FilterCriteria{Addresses: []common.Address{firstAddr}}, allLogs[:2], ""},
			// match none due to no matching topics (match with address)
			3: {FilterCriteria{Addresses: []common.Address{secondAddr}, Topics: [][]common.Hash{{notUsedTopic}}}, []*types.Log{}, ""},
			// match logs based on addresses and topics
			4: {FilterCriteria{Addresses: []common.Address{thirdAddress}, Topics: [][]common.Hash{{firstTopic, secondTopic}}}, allLogs[3:5], ""},
			// match logs based on multiple addresses and "or" topics
			5: {FilterCriteria{Addresses: []common.Address{secondAddr, thirdAddress}, Topics: [][]common.Hash{{firstTopic, secondTopic}}}, allLogs[2:5], ""},
			// all "mined" logs with block num >= 2
			6: {FilterCriteria{FromBlock: big.NewInt(2), ToBlock: big.NewInt(rpc.LatestBlockNumber.Int64())}, allLogs[3:], ""},
			// all "mined" logs
			7: {FilterCriteria{ToBlock: big.NewInt(rpc.LatestBlockNumber.Int64())}, allLogs, ""},
			// all "mined" logs with 1>= block num <=2 and topic secondTopic
			8: {FilterCriteria{FromBlock: big.NewInt(1), ToBlock: big.NewInt(2), Topics: [][]common.Hash{{secondTopic}}}, allLogs[3:4], ""},
			// match all logs due to wildcard topic
			9: {FilterCriteria{Topics: [][]common.Hash{nil}}, allLogs[1:], ""},
		}
	)

	// create all filters
	for i := range testCases {
		testCases[i].id, _ = api.NewFilter(testCases[i].crit)
	}

	// raise events
	time.Sleep(1 * time.Second)
	if nsend := backend.logsFeed.Send(allLogs); nsend == 0 {
		t.Fatal("Logs event not delivered")
	}

	for i, tt := range testCases {
		var fetched []*types.Log
		timeout := time.Now().Add(1 * time.Second)
		for { // fetch all expected logs
			results, err := api.GetFilterChanges(tt.id)
			if err != nil {
				t.Fatalf("test %d: unable to fetch logs: %v", i, err)
			}

			fetched = append(fetched, results.([]*types.Log)...)
			if len(fetched) >= len(tt.expected) {
				break
			}
			// check timeout
			if time.Now().After(timeout) {
				break
			}

			time.Sleep(100 * time.Millisecond)
		}

		if len(fetched) != len(tt.expected) {
			t.Errorf("invalid number of logs for case %d, want %d log(s), got %d", i, len(tt.expected), len(fetched))
			return
		}

		for l := range fetched {
			if fetched[l].Removed {
				t.Errorf("expected log not to be removed for log %d in case %d", l, i)
			}
			if !reflect.DeepEqual(fetched[l], tt.expected[l]) {
				t.Errorf("invalid log on index %d for case %d", l, i)
			}
		}
	}
}

// TestSubscribeLogsQueryLimit tests that live log subscriptions enforce the
// configured log query limit before installing the filter.
func TestSubscribeLogsQueryLimit(t *testing.T) {
	t.Parallel()

	var (
		db     = rawdb.NewMemoryDatabase()
		_, sys = newTestFilterSystem(db, Config{LogQueryLimit: 2})
		api    = NewFilterAPI(sys)
		addr1  = common.HexToAddress("0x1111111111111111111111111111111111111111")
		addr2  = common.HexToAddress("0x2222222222222222222222222222222222222222")
		addr3  = common.HexToAddress("0x3333333333333333333333333333333333333333")
		logs   = make(chan []*types.Log)
	)
	defer db.Close()

	sub, err := api.events.SubscribeLogs(ethereum.FilterQuery{Addresses: []common.Address{addr1, addr2}}, logs)
	if err != nil {
		t.Fatalf("subscription with 2 addresses returned error: %v", err)
	}
	sub.Unsubscribe()

	if _, err := api.events.SubscribeLogs(ethereum.FilterQuery{Addresses: []common.Address{addr1, addr2, addr3}}, logs); err != errExceedLogQueryLimit {
		t.Fatalf("subscription with 3 addresses returned error %v, want %v", err, errExceedLogQueryLimit)
	} else {
		var rpcErr rpc.Error
		if !errors.As(err, &rpcErr) || rpcErr.ErrorCode() != -32602 {
			t.Fatalf("subscription query limit error %v does not carry -32602", err)
		}
	}

	overBoth := make([][]common.Hash, maxTopics+1)
	for i := range overBoth {
		overBoth[i] = []common.Hash{{1}, {2}, {3}}
	}
	if _, err := api.events.SubscribeLogs(ethereum.FilterQuery{Topics: overBoth}, logs); err != errExceedMaxTopics {
		t.Fatalf("subscription exceeding topics and alternatives returned %v, want %v", err, errExceedMaxTopics)
	}
	if _, err := api.NewFilter(FilterCriteria{Topics: overBoth}); err != errExceedMaxTopics {
		t.Fatalf("NewFilter exceeding topics and alternatives returned %v, want %v", err, errExceedMaxTopics)
	}
}

// TestGetLogsRangeBeyondHead tests that ranges extending beyond the chain head
// are rejected instead of searching the head block or returning empty results.
func TestGetLogsRangeBeyondHead(t *testing.T) {
	t.Parallel()

	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		addr         = common.HexToAddress("0x1111111111111111111111111111111111111111")
		gspec        = &core.Genesis{
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
	)
	defer db.Close()

	_, chain, receipts := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), 3, func(i int, gen *core.BlockGen) {
		if i == 2 {
			receipt := makeReceipt(addr)
			gen.AddUncheckedReceipt(receipt)
			gen.AddUncheckedTx(types.NewTransaction(999, common.HexToAddress("0x999"), big.NewInt(999), 999, gen.BaseFee(), nil))
		}
	})
	gspec.MustCommit(db)
	for i, block := range chain {
		rawdb.WriteBlock(db, block)
		rawdb.WriteCanonicalHash(db, block.Hash(), block.NumberU64())
		rawdb.WriteHeadBlockHash(db, block.Hash())
		rawdb.WriteReceipts(db, block.Hash(), block.NumberU64(), receipts[i])
	}
	backend.startFilterMaps(0, true, filtermaps.DefaultParams)
	defer backend.stopFilterMaps()

	api := NewFilterAPI(sys)
	if _, err := api.GetLogs(context.Background(), FilterCriteria{FromBlock: big.NewInt(4), ToBlock: big.NewInt(5)}); err != errBlockRangeIntoFuture {
		t.Fatalf("GetLogs beyond head returned %v, want %v", err, errBlockRangeIntoFuture)
	}

	// A "latest" start must be resolved to the head before the range is checked
	// for inversion, not compared as the MaxUint64 sentinel.
	logs, err := api.GetLogs(context.Background(), FilterCriteria{FromBlock: big.NewInt(int64(rpc.LatestBlockNumber)), ToBlock: big.NewInt(3)})
	if err != nil {
		t.Fatalf("GetLogs [latest, 3] returned error: %v", err)
	}
	if len(logs) != 1 {
		t.Fatalf("expected 1 log for [latest, 3], got %d", len(logs))
	}
	if _, err := api.GetLogs(context.Background(), FilterCriteria{FromBlock: big.NewInt(1), ToBlock: big.NewInt(5)}); err != errBlockRangeIntoFuture {
		t.Fatalf("GetLogs ending above head returned %v, want %v", err, errBlockRangeIntoFuture)
	}
	if _, err := api.GetLogs(context.Background(), FilterCriteria{FromBlock: big.NewInt(int64(rpc.LatestBlockNumber)), ToBlock: big.NewInt(5)}); err != errBlockRangeIntoFuture {
		t.Fatalf("GetLogs [latest, 5] returned %v, want %v", err, errBlockRangeIntoFuture)
	}
	if _, err := api.GetLogs(context.Background(), FilterCriteria{FromBlock: big.NewInt(4), ToBlock: big.NewInt(int64(rpc.LatestBlockNumber))}); err != errInvalidBlockRange {
		t.Fatalf("GetLogs [4, latest] returned %v, want %v", err, errInvalidBlockRange)
	}
	if _, err := api.GetLogs(context.Background(), FilterCriteria{FromBlock: big.NewInt(int64(rpc.LatestBlockNumber)), ToBlock: big.NewInt(2)}); err != errInvalidBlockRange {
		t.Fatalf("expected invalid block range for [latest, 2], got %v", err)
	}
}

// TestGetLogsLatestStartStableHead tests that a "latest" start resolved during
// validation is kept for the search even if the head advances in between.
func TestGetLogsLatestStartStableHead(t *testing.T) {
	t.Parallel()

	var (
		db    = rawdb.NewMemoryDatabase()
		addr  = common.HexToAddress("0x1111111111111111111111111111111111111111")
		gspec = &core.Genesis{
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
	)
	defer db.Close()

	_, chain, receipts := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), 4, func(i int, gen *core.BlockGen) {
		if i == 2 {
			receipt := makeReceipt(addr)
			gen.AddUncheckedReceipt(receipt)
			gen.AddUncheckedTx(types.NewTransaction(999, common.HexToAddress("0x999"), big.NewInt(999), 999, gen.BaseFee(), nil))
		}
	})
	gspec.MustCommit(db)
	for i, block := range chain {
		rawdb.WriteBlock(db, block)
		rawdb.WriteCanonicalHash(db, block.Hash(), block.NumberU64())
		rawdb.WriteHeadBlockHash(db, block.Hash())
		rawdb.WriteReceipts(db, block.Hash(), block.NumberU64(), receipts[i])
	}
	// Start at block 3; the backend advances the head to block 4 after the
	// range validation resolves "latest".
	rawdb.WriteHeadBlockHash(db, chain[2].Hash())
	backend := &advancingHeadBackend{
		testBackend: &testBackend{db: db},
		advancedTop: chain[3].Header(),
	}
	sys := NewFilterSystem(backend, Config{})
	backend.startFilterMaps(0, true, filtermaps.DefaultParams)
	defer backend.stopFilterMaps()

	api := NewFilterAPI(sys)
	logs, err := api.GetLogs(context.Background(), FilterCriteria{
		FromBlock: big.NewInt(int64(rpc.LatestBlockNumber)),
		ToBlock:   big.NewInt(3),
	})
	if err != nil {
		t.Fatalf("GetLogs [latest, 3] returned error: %v", err)
	}
	if len(logs) != 1 {
		t.Fatalf("expected 1 log for [latest, 3], got %d", len(logs))
	}
}

// TestGetLogsLatestStartFixedEndSameHead tests that a "latest" start and a
// fixed end are resolved against the same executed head when a range limit is
// enabled, even if the head advances between the limit check and the search.
func TestGetLogsLatestStartFixedEndSameHead(t *testing.T) {
	t.Parallel()

	var (
		db    = rawdb.NewMemoryDatabase()
		addr  = common.HexToAddress("0x1111111111111111111111111111111111111111")
		gspec = &core.Genesis{
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
	)
	defer db.Close()

	_, chain, receipts := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), 4, func(i int, gen *core.BlockGen) {
		if i == 2 || i == 3 {
			receipt := makeReceipt(addr)
			gen.AddUncheckedReceipt(receipt)
			gen.AddUncheckedTx(types.NewTransaction(999, common.HexToAddress("0x999"), big.NewInt(999), 999, gen.BaseFee(), nil))
		}
	})
	gspec.MustCommit(db)
	for i, block := range chain {
		rawdb.WriteBlock(db, block)
		rawdb.WriteCanonicalHash(db, block.Hash(), block.NumberU64())
		rawdb.WriteHeadBlockHash(db, block.Hash())
		rawdb.WriteReceipts(db, block.Hash(), block.NumberU64(), receipts[i])
	}
	// Head starts at block 3; the backend advances it to block 4 after the
	// first latest lookup (the range-limit check).
	rawdb.WriteHeadBlockHash(db, chain[2].Hash())
	backend := &advancingHeadBackend{
		testBackend: &testBackend{db: db},
		advancedTop: chain[3].Header(),
	}
	sys := NewFilterSystem(backend, Config{RangeLimit: 5})
	backend.startFilterMaps(0, true, filtermaps.DefaultParams)
	defer backend.stopFilterMaps()

	api := NewFilterAPI(sys)
	logs, err := api.GetLogs(context.Background(), FilterCriteria{
		FromBlock: big.NewInt(int64(rpc.LatestBlockNumber)),
		ToBlock:   big.NewInt(4),
	})
	if err != nil {
		t.Fatalf("GetLogs [latest, 4] returned error: %v", err)
	}
	if len(logs) != 1 || logs[0].BlockNumber != 4 {
		t.Fatalf("got logs %v, want only block 4", logs)
	}
}

// rewindingHeadBackend rewinds the executed head after the range validation's
// first latest lookup, letting a test move the head between range validation
// and the search.
type rewindingHeadBackend struct {
	*testBackend
	latest     int
	rewindHash common.Hash
}

func (b *rewindingHeadBackend) HeaderByNumber(ctx context.Context, blockNr rpc.BlockNumber) (*types.Header, error) {
	if blockNr == rpc.LatestBlockNumber {
		b.latest++
		if b.latest > 1 {
			rawdb.WriteHeadBlockHash(b.db, b.rewindHash)
		}
	}
	return b.testBackend.HeaderByNumber(ctx, blockNr)
}

// TestGetLogsLatestEndFollowsRewind tests that a "latest" end bounded by the
// range limit still follows a head rewind instead of failing as a future range.
func TestGetLogsLatestEndFollowsRewind(t *testing.T) {
	t.Parallel()

	var (
		db      = rawdb.NewMemoryDatabase()
		headers = make([]*types.Header, 6)
	)
	defer db.Close()
	headers[0] = &types.Header{Number: big.NewInt(0), Extra: []byte("genesis")}
	for i := 1; i < len(headers); i++ {
		headers[i] = &types.Header{
			Number:     big.NewInt(int64(i)),
			ParentHash: headers[i-1].Hash(),
			Extra:      []byte{byte(i)},
		}
	}
	for _, h := range headers {
		rawdb.WriteHeader(db, h)
		rawdb.WriteCanonicalHash(db, h.Hash(), h.Number.Uint64())
	}
	rawdb.WriteHeadBlockHash(db, headers[5].Hash())

	backend := &rewindingHeadBackend{
		testBackend: &testBackend{db: db},
		rewindHash:  headers[4].Hash(),
	}
	backend.startFilterMaps(0, true, filtermaps.DefaultParams)
	defer backend.stopFilterMaps()
	backend.latest = 0 // count only the latest lookups made by Logs
	sys := NewFilterSystem(backend, Config{RangeLimit: 5})

	if _, err := sys.NewRangeFilter(1, rpc.LatestBlockNumber.Int64(), []common.Address{{0x01}}, nil, 5).Logs(context.Background()); err != nil {
		t.Fatalf("GetLogs with latest end after rewind returned error: %v", err)
	}
}

// TestSearchSessionRewindClearsMatches tests that a head rewind which discards
// the whole search range does not return results collected before the rewind.
func TestSearchSessionRewindClearsMatches(t *testing.T) {
	t.Parallel()

	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		header99     = &types.Header{Number: big.NewInt(99)}
		header100    = &types.Header{Number: big.NewInt(100), ParentHash: header99.Hash()}
	)
	defer db.Close()

	rawdb.WriteHeader(db, header99)
	rawdb.WriteHeader(db, header100)
	rawdb.WriteCanonicalHash(db, header99.Hash(), 99)
	rawdb.WriteCanonicalHash(db, header100.Hash(), 100)
	rawdb.WriteHeadBlockHash(db, header100.Hash())

	view := filtermaps.NewChainView(backend, 100, header100.Hash())
	if view == nil {
		t.Fatal("could not create the chain view")
	}
	s := &searchSession{
		ctx:    context.Background(),
		filter: sys.NewRangeFilter(100, 100, nil, nil, 0),
		mb: &staleViewMatcherBackend{syncRange: filtermaps.SyncRange{
			IndexedView:   view,
			IndexedBlocks: common.NewRange[uint64](0, 101),
			ValidBlocks:   common.NewRange[uint64](100, 1),
		}},
		firstBlock: 100,
		lastBlock:  100,
	}
	s.matchRange = common.NewRange[uint64](100, 1)
	s.matches = []*types.Log{{BlockNumber: 100}}
	s.validRanges = []validatedRange{{blocks: common.NewRange[uint64](100, 1), endHash: header100.Hash()}}

	if err := s.syncMatcher(); err != nil {
		t.Fatalf("syncMatcher returned error: %v", err)
	}
	if s.matchRange.IsEmpty() || len(s.matches) != 1 {
		t.Fatalf("match was discarded before the rewind: range=%v logs=%d", s.matchRange, len(s.matches))
	}

	// Rewind the executed head below the seeded match.
	rawdb.WriteHeadBlockHash(db, header99.Hash())
	if err := s.syncMatcher(); err != errBlockRangeIntoFuture {
		t.Fatalf("syncMatcher returned %v, want %v", err, errBlockRangeIntoFuture)
	}
	if !s.matchRange.IsEmpty() || len(s.matches) != 0 {
		t.Fatalf("match survived the rewind: range=%v logs=%d", s.matchRange, len(s.matches))
	}
}

// TestPendingTxFilterDeadlock tests if the event loop hangs when pending
// txes arrive at the same time that one of multiple filters is timing out.
// Please refer to #22131 for more details.
func TestPendingTxFilterDeadlock(t *testing.T) {
	t.Parallel()
	timeout := 100 * time.Millisecond

	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{Timeout: timeout})
		api          = NewFilterAPI(sys)
		done         = make(chan struct{})
	)
	defer close(done)

	go func() {
		// Bombard feed with txes until signal was received to stop
		i := uint64(0)
		for {
			select {
			case <-done:
				return
			default:
			}

			tx := types.NewTransaction(i, common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil)
			backend.txFeed.Send(core.NewTxsEvent{Txs: []*types.Transaction{tx}})
			i++
		}
	}()

	// Create a bunch of filters that will
	// timeout either in 100ms or 200ms
	subs := make([]*Subscription, 20)
	for i := range subs {
		fid, err := api.NewPendingTransactionFilter(nil)
		if err != nil {
			t.Fatal(err)
		}
		api.filtersMu.Lock()
		f, ok := api.filters[fid]
		api.filtersMu.Unlock()
		if !ok {
			t.Fatalf("Filter %s should exist", fid)
		}
		subs[i] = f.s
		// Wait for at least one tx to arrive in filter
		for {
			hashes, err := api.GetFilterChanges(fid)
			if err != nil {
				t.Fatalf("Filter should exist: %v\n", err)
			}
			if len(hashes.([]common.Hash)) > 0 {
				break
			}
			runtime.Gosched()
		}
	}

	// Wait until filters have timed out and unsubscribed from the event system.
	deadline := time.After(2 * time.Second)
	for _, sub := range subs {
		select {
		case <-sub.Err():
		case <-deadline:
			t.Fatalf("Filter %s was not unsubscribed after timing out", sub.ID)
		}
	}

	// If tx loop doesn't consume `done` after a second
	// it's hanging.
	select {
	case done <- struct{}{}:
		// Check that all filters have been uninstalled
		for _, sub := range subs {
			if _, err := api.GetFilterChanges(sub.ID); err == nil {
				t.Errorf("Filter %s should have been uninstalled\n", sub.ID)
			}
		}
	case <-time.After(1 * time.Second):
		t.Error("Tx sending loop hangs")
	}
}

// pendingTxsDeliveryTimeout bounds how long the tests below wait for pending
// transactions to arrive. It only matters when delivery is broken.
const pendingTxsDeliveryTimeout = 20 * time.Second

// newPendingTxBatches returns n batches of one distinct transaction each.
func newPendingTxBatches(n int) []*types.Transaction {
	txs := make([]*types.Transaction, n)
	for i := range txs {
		txs[i] = types.NewTransaction(uint64(i), common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil)
	}
	return txs
}

// sendPendingTxBatches sends every transaction as its own NewTxsEvent, the way
// the pool does at the end of a reorg. The returned channel is closed once the
// feed has taken them all.
func sendPendingTxBatches(backend *testBackend, txs []*types.Transaction) <-chan struct{} {
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		for _, tx := range txs {
			backend.txFeed.Send(core.NewTxsEvent{Txs: []*types.Transaction{tx}})
		}
	}()
	return sent
}

// pollPendingTxFilter polls the pending transaction filter id until it returned
// n hashes, and fails the test if that takes longer than timeout.
func pollPendingTxFilter(t *testing.T, api *FilterAPI, id rpc.ID, n int, timeout <-chan time.Time) []common.Hash {
	t.Helper()

	var hashes []common.Hash
	for len(hashes) < n {
		changes, err := api.GetFilterChanges(id)
		if err != nil {
			t.Fatalf("filter %s: %v", id, err)
		}
		got := changes.([]common.Hash)
		hashes = append(hashes, got...)
		if len(got) > 0 {
			continue
		}
		select {
		case <-timeout:
			t.Fatalf("pending transaction filter returned %d of %d hashes", len(hashes), n)
		case <-time.After(time.Millisecond):
		}
	}
	return hashes
}

// checkPendingTxHashes fails the test unless hashes are the hashes of txs, in order.
func checkPendingTxHashes(t *testing.T, hashes []common.Hash, txs []*types.Transaction) {
	t.Helper()

	if len(hashes) != len(txs) {
		t.Fatalf("got %d hashes, want %d", len(hashes), len(txs))
	}
	for i, tx := range txs {
		if hashes[i] != tx.Hash() {
			t.Fatalf("hash %d: got %x, want %x", i, hashes[i], tx.Hash())
		}
	}
}

// TestPendingTxFilterReturnsEveryBatch checks that eth_getFilterChanges returns
// every pending transaction since the last poll, while it polls concurrently with
// a burst of batches larger than every buffer on the way.
func TestPendingTxFilterReturnsEveryBatch(t *testing.T) {
	t.Parallel()

	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		api          = NewFilterAPI(sys)
		txs          = newPendingTxBatches(txChanSize + pendingTxsChanSize + 100)
	)
	id, err := api.NewPendingTransactionFilter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer api.UninstallFilter(id)

	sent := sendPendingTxBatches(backend, txs)
	hashes := pollPendingTxFilter(t, api, id, len(txs), time.After(pendingTxsDeliveryTimeout))
	<-sent
	checkPendingTxHashes(t, hashes, txs)
}

// TestPendingTxSubscriptionReceivesBurst checks that a newPendingTransactions
// subscriber that keeps reading receives every transaction of a burst that is
// much larger than the channel the event system delivers to.
func TestPendingTxSubscriptionReceivesBurst(t *testing.T) {
	t.Parallel()

	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		api          = NewFilterAPI(sys)
		server       = rpc.NewServer()
		txs          = newPendingTxBatches(2000)
	)
	defer server.Stop()
	if err := server.RegisterName("eth", api); err != nil {
		t.Fatal(err)
	}
	client := rpc.DialInProc(server)
	defer client.Close()

	hashes := make(chan common.Hash)
	sub, err := client.EthSubscribe(context.Background(), hashes, "newPendingTransactions")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Unsubscribe()

	sent := sendPendingTxBatches(backend, txs)
	timeout := time.After(pendingTxsDeliveryTimeout)
	for i, tx := range txs {
		select {
		case hash := <-hashes:
			if hash != tx.Hash() {
				t.Fatalf("notification %d: got %x, want %x", i, hash, tx.Hash())
			}
		case err := <-sub.Err():
			t.Fatalf("subscription failed after %d notifications: %v", i, err)
		case <-timeout:
			t.Fatalf("subscriber received %d of %d transactions", i, len(txs))
		}
	}
	<-sent
}

// TestStuckPendingTxSubscriberDoesNotStallFeed checks that a
// newPendingTransactions client that stops reading cannot block the transaction
// feed (XDC-15): the pool sends its events synchronously at the end of every
// reorg, so a stalled event system would stall the pool. The feed must take
// every batch while the first notification write to the client is still
// blocked; without the fix it waits until that write times out. The
// transactions the client cannot take are dropped and counted, a polling filter
// still returns every transaction, and closing the connection stops the
// subscription.
//
// It is not parallel, so no other test runs subscription goroutines while it
// checks that they exit.
func TestStuckPendingTxSubscriberDoesNotStallFeed(t *testing.T) {
	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		api          = NewFilterAPI(sys)
		server       = rpc.NewServer()

		// More batches than the event system's txsCh buffer, the subscriber's
		// channel and its queue hold together.
		txs = newPendingTxBatches(txChanSize + pendingTxsChanSize + pendingTxsQueueLimit + 1000)
	)
	defer server.Stop()
	if err := server.RegisterName("eth", api); err != nil {
		t.Fatal(err)
	}

	// Subscribe over a synchronous pipe and read the response and one
	// notification, which shows the subscription is active. Then stop
	// reading, so the next notification write blocks.
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	go server.ServeCodec(rpc.NewCodec(serverConn), 0)
	clientConn.SetDeadline(time.Now().Add(pendingTxsDeliveryTimeout))
	if _, err := io.WriteString(clientConn, `{"jsonrpc":"2.0","id":1,"method":"eth_subscribe","params":["newPendingTransactions"]}`+"\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(clientConn)
	response, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(response, `"result"`) {
		t.Fatalf("subscribe failed: %s", response)
	}
	probe := types.NewTransaction(uint64(len(txs)), common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil)
	backend.txFeed.Send(core.NewTxsEvent{Txs: []*types.Transaction{probe}})
	notification, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(notification, probe.Hash().Hex()) {
		t.Fatalf("unexpected notification: %s", notification)
	}

	id, err := api.NewPendingTransactionFilter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer api.UninstallFilter(id)
	droppedBefore := pendingTxsDroppedCounter.Snapshot().Count()

	sent := sendPendingTxBatches(backend, txs)
	select {
	case <-sent:
	case <-time.After(pendingTxsDeliveryTimeout):
		t.Fatal("transaction feed blocked by a subscriber that does not read")
	}
	timeout := time.After(pendingTxsDeliveryTimeout)
	checkPendingTxHashes(t, pollPendingTxFilter(t, api, id, len(txs), timeout), txs)

	// The stuck subscriber keeps a full queue and up to one batch in the
	// blocked write, and drops the rest.
	minDropped := int64(len(txs) - pendingTxsQueueLimit - 1)
	maxDropped := int64(len(txs) - pendingTxsQueueLimit)
	for {
		dropped := pendingTxsDroppedCounter.Snapshot().Count() - droppedBefore
		if dropped > maxDropped {
			t.Fatalf("dropped transactions: got %d, want in [%d, %d]", dropped, minDropped, maxDropped)
		}
		if dropped >= minDropped {
			break
		}
		select {
		case <-timeout:
			t.Fatalf("dropped transactions: got %d, want in [%d, %d]", dropped, minDropped, maxDropped)
		case <-time.After(time.Millisecond):
		}
	}

	// The first notification after the probe is still being written: nothing
	// above waited for the client. The write would have failed if it had waited
	// for the 10 second write timeout of the RPC connection.
	notification, err = reader.ReadString('\n')
	if err != nil {
		t.Fatalf("blocked notification write did not wait for the client: %v", err)
	}
	if !strings.Contains(notification, txs[0].Hash().Hex()) {
		t.Fatalf("unexpected notification: %s", notification)
	}

	// Closing the connection ends the subscription and both of its goroutines.
	clientConn.Close()
	for {
		buf := make([]byte, 1<<20)
		buf = buf[:runtime.Stack(buf, true)]
		if !strings.Contains(string(buf), "(*FilterAPI).NewPendingTransactions.func") {
			break
		}
		select {
		case <-timeout:
			t.Fatalf("subscription goroutines still running after the connection closed:\n%s", buf)
		case <-time.After(time.Millisecond):
		}
	}
}

// TestPendingTxUnsubscribeUnderBacklogAndLoad checks that eth_unsubscribe on a
// newPendingTransactions subscription with a full backlog and continuous
// incoming transaction events terminates both subscription goroutines promptly
// and stops delivering notifications without draining the backlog.
//
// It is not parallel, so no other test runs subscription goroutines while it
// checks that they exit.
func TestPendingTxUnsubscribeUnderBacklogAndLoad(t *testing.T) {
	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		api          = NewFilterAPI(sys)
		server       = rpc.NewServer()
	)
	defer server.Stop()
	if err := server.RegisterName("eth", api); err != nil {
		t.Fatal(err)
	}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	go server.ServeCodec(rpc.NewCodec(serverConn), 0)
	clientConn.SetDeadline(time.Now().Add(pendingTxsDeliveryTimeout))

	// Subscribe and wait for one probe notification to confirm the subscription is active.
	if _, err := io.WriteString(clientConn, `{"jsonrpc":"2.0","id":1,"method":"eth_subscribe","params":["newPendingTransactions"]}`+"\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(clientConn)
	response, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	var subResp struct {
		Result string `json:"result"`
	}
	if err := json.Unmarshal([]byte(response), &subResp); err != nil || subResp.Result == "" {
		t.Fatalf("subscribe failed: %s (err=%v)", response, err)
	}

	probe := types.NewTransaction(0, common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil)
	backend.txFeed.Send(core.NewTxsEvent{Txs: []*types.Transaction{probe}})
	notification, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(notification, probe.Hash().Hex()) {
		t.Fatalf("unexpected notification: %s", notification)
	}

	// Stop reading from clientConn and build up a full backlog: one single-tx
	// batch to occupy the blocked write, one multi-tx batch to exercise the
	// inner per-transaction loop, and enough single-tx batches to fill the
	// queue and overflow into drops.
	droppedBefore := pendingTxsDroppedCounter.Snapshot().Count()
	backlog := newPendingTxBatches(txChanSize + pendingTxsChanSize + pendingTxsQueueLimit + 500)
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		backend.txFeed.Send(core.NewTxsEvent{Txs: backlog[0:1]})
		backend.txFeed.Send(core.NewTxsEvent{Txs: backlog[1:501]})
		for _, tx := range backlog[501:] {
			backend.txFeed.Send(core.NewTxsEvent{Txs: []*types.Transaction{tx}})
		}
	}()
	select {
	case <-sent:
	case <-time.After(pendingTxsDeliveryTimeout):
		t.Fatal("transaction feed blocked while filling backlog")
	}
	fillTimeout := time.After(pendingTxsDeliveryTimeout)
	for pendingTxsDroppedCounter.Snapshot().Count() <= droppedBefore {
		select {
		case <-fillTimeout:
			t.Fatal("pending transaction queue did not fill before unsubscribe")
		case <-time.After(time.Millisecond):
		}
	}

	// Keep streaming batches continuously while unsubscribing so an unfixed
	// drain loop never empties the queue and starves rpcSub.Err().
	stopFeed := make(chan struct{})
	feedDone := make(chan struct{})
	streamTx := types.NewTransaction(uint64(len(backlog)+1), common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil)
	go func() {
		defer close(feedDone)
		for {
			select {
			case <-stopFeed:
				return
			default:
			}
			backend.txFeed.Send(core.NewTxsEvent{Txs: []*types.Transaction{streamTx}})
			runtime.Gosched()
		}
	}()
	defer func() {
		close(stopFeed)
		<-feedDone
	}()

	// Send eth_unsubscribe while the backlog is full and batches keep arriving.
	unsubReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"eth_unsubscribe","params":[%q]}`+"\n", subResp.Result)
	if _, err := io.WriteString(clientConn, unsubReq); err != nil {
		t.Fatal(err)
	}

	// Drain clientConn so in-flight writes and the unsubscribe response are
	// never blocked by the pipe, counting notifications before and after the
	// unsubscribe acknowledgment.
	var (
		unsubAcked             = make(chan struct{})
		readerDone             = make(chan struct{})
		totalNotifications     atomic.Int64
		postUnsubNotifications atomic.Int64
	)
	go func() {
		defer close(readerDone)
		acked := false
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			if !acked && strings.Contains(line, `"id":2`) && strings.Contains(line, `"result":true`) {
				acked = true
				close(unsubAcked)
				continue
			}
			if strings.Contains(line, `"eth_subscription"`) {
				totalNotifications.Add(1)
				if acked {
					postUnsubNotifications.Add(1)
				}
			}
		}
	}()
	defer func() {
		clientConn.Close()
		<-readerDone
	}()

	// Both the unsubscribe response and exit of both subscription goroutines
	// (which proves pendingTxSub was unsubscribed) must complete promptly while
	// batches are still streaming.
	timeout := time.After(2 * time.Second)
	select {
	case <-unsubAcked:
	case <-readerDone:
		t.Fatalf("connection closed before eth_unsubscribe response (notifications=%d)", totalNotifications.Load())
	case <-timeout:
		t.Fatalf("timed out waiting for eth_unsubscribe response (notifications=%d)", totalNotifications.Load())
	}

	for {
		buf := make([]byte, 1<<20)
		buf = buf[:runtime.Stack(buf, true)]
		if !strings.Contains(string(buf), "(*FilterAPI).NewPendingTransactions.func") {
			break
		}
		select {
		case <-timeout:
			t.Fatalf("subscription goroutines still running after eth_unsubscribe (totalNotifications=%d, postUnsubNotifications=%d):\n%s",
				totalNotifications.Load(), postUnsubNotifications.Load(), buf)
		case <-time.After(time.Millisecond):
		}
	}

	// Close the server side so the reader drains any remaining bytes to EOF
	// before checking notification counts.
	server.Stop()
	<-readerDone

	// Because h.unsubscribe closes rpcSub.Err() before writing the unsubscribe
	// response, at most one in-flight notification that passed the Err() check
	// prior to unsubscribe can still be written afterwards.
	if got := postUnsubNotifications.Load(); got > 1 {
		t.Fatalf("notifications flooded after eth_unsubscribe: got %d, want <= 1", got)
	}
	if got := totalNotifications.Load(); got >= int64(pendingTxsQueueLimit/2) {
		t.Fatalf("backlog drained around eth_unsubscribe: got %d notifications, want < %d", got, pendingTxsQueueLimit/2)
	}
}

// TestPendingTxQueue checks that the queue of a newPendingTransactions
// subscriber keeps batches in order, drops batches beyond its limit, lets a
// batch larger than the limit into an empty queue, and ignores empty batches.
func TestPendingTxQueue(t *testing.T) {
	t.Parallel()

	txs := newPendingTxBatches(8)
	q := newPendingTxQueue(4)
	assertEmptyPushNoop := func(state string) {
		t.Helper()
		wantBatches, wantQueued := len(q.batches), q.queued
		for _, empty := range [][]*types.Transaction{nil, {}} {
			if !q.push(empty) {
				t.Fatalf("empty batch dropped on %s queue", state)
			}
			if len(q.batches) != wantBatches || q.queued != wantQueued {
				t.Fatalf("empty batch changed %s queue: batches=%d queued=%d, want batches=%d queued=%d",
					state, len(q.batches), q.queued, wantBatches, wantQueued)
			}
			select {
			case <-q.ready:
				t.Fatalf("empty batch signalled ready on %s queue", state)
			default:
			}
		}
	}
	assertEmptyPushNoop("empty")

	for i, batch := range [][]*types.Transaction{txs[0:1], txs[1:3]} {
		if !q.push(batch) {
			t.Fatalf("batch %d dropped from a queue with room", i)
		}
	}
	if q.push(txs[3:5]) {
		t.Fatal("batch beyond the limit queued")
	}
	if !q.push(txs[3:4]) {
		t.Fatal("batch that fits the limit dropped")
	}
	if q.push(txs[4:5]) {
		t.Fatal("batch queued into a full queue")
	}
	select {
	case <-q.ready:
	default:
	}
	assertEmptyPushNoop("full")

	for _, want := range [][]*types.Transaction{txs[0:1], txs[1:3], txs[3:4]} {
		got, ok := q.pop()
		if !ok || !reflect.DeepEqual(got, want) {
			t.Fatalf("pop: got %v %v, want %v", got, ok, want)
		}
	}
	if _, ok := q.pop(); ok {
		t.Fatal("pop from an empty queue")
	}
	if !q.push(txs[0:8]) {
		t.Fatal("oversized batch dropped from an empty queue")
	}
	if q.push(txs[0:1]) {
		t.Fatal("batch queued behind an oversized batch")
	}
	select {
	case <-q.ready:
	default:
	}
	assertEmptyPushNoop("oversized")

	if got, ok := q.pop(); !ok || len(got) != 8 {
		t.Fatalf("pop: got %d transactions, want 8", len(got))
	}
}

// TestLogAndHeadSubscribersDoNotStallTxFeed checks that log and new head
// subscribers that stop reading cannot block the transaction feed, while a
// polling pending transaction filter still returns every transaction and live
// log and head subscribers receive every event once the stalled subscribers go
// away.
func TestLogAndHeadSubscribersDoNotStallTxFeed(t *testing.T) {
	t.Parallel()

	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(db, Config{})
		api          = NewFilterAPI(sys)

		// More batches than the event system's txsCh buffer, so the feed
		// blocks once nothing drains it.
		txs = newPendingTxBatches(txChanSize + 100)
		// Fewer events than the logsCh and chainCh buffers, so their feeds
		// never block while the stalled subscribers hold up delivery.
		events = 3

		stuckLogs    = make(chan []*types.Log)  // never read
		stuckHeaders = make(chan *types.Header) // never read
		liveLogs     = make(chan []*types.Log, events)
		liveHeaders  = make(chan *types.Header, events)
	)
	liveLogSub, err := api.events.SubscribeLogs(ethereum.FilterQuery{}, liveLogs)
	if err != nil {
		t.Fatal(err)
	}
	defer liveLogSub.Unsubscribe()
	liveHeadSub, err := api.events.SubscribeNewHeads(liveHeaders)
	if err != nil {
		t.Fatal(err)
	}
	defer liveHeadSub.Unsubscribe()
	id, err := api.NewPendingTransactionFilter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer api.UninstallFilter(id)

	stuckLogSub, err := api.events.SubscribeLogs(ethereum.FilterQuery{}, stuckLogs)
	if err != nil {
		t.Fatal(err)
	}
	stuckHeadSub, err := api.events.SubscribeNewHeads(stuckHeaders)
	if err != nil {
		t.Fatal(err)
	}
	// Unsubscribing drains the stalled channels, which releases a blocked
	// event loop, also when the test fails. Each Unsubscribe drains only its
	// own channels, so both run at once.
	unsubscribeStuck := func() {
		var wg sync.WaitGroup
		for _, sub := range []*Subscription{stuckLogSub, stuckHeadSub} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sub.Unsubscribe()
			}()
		}
		wg.Wait()
	}
	defer unsubscribeStuck()

	addr := common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268")
	for i := 0; i < events; i++ {
		backend.logsFeed.Send([]*types.Log{{Address: addr, BlockNumber: uint64(i + 1)}})
		block := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(int64(i + 1))})
		backend.chainFeed.Send(core.ChainEvent{Block: block, Hash: block.Hash()})
	}

	sent := sendPendingTxBatches(backend, txs)
	timeout := time.After(pendingTxsDeliveryTimeout)
	select {
	case <-sent:
	case <-timeout:
		t.Fatal("transaction feed blocked by log and head subscribers that do not read")
	}
	checkPendingTxHashes(t, pollPendingTxFilter(t, api, id, len(txs), timeout), txs)

	// Log and head delivery waits for the stalled subscribers, it does not
	// drop events. Once they leave, the live subscribers get every event.
	unsubscribeStuck()
	for i := 0; i < events; i++ {
		select {
		case logs := <-liveLogs:
			if len(logs) != 1 || logs[0].BlockNumber != uint64(i+1) {
				t.Fatalf("log event %d: unexpected logs %v", i, logs)
			}
		case <-timeout:
			t.Fatalf("live log subscriber received %d of %d events", i, events)
		}
	}
	for i := 0; i < events; i++ {
		select {
		case h := <-liveHeaders:
			if h.Number.Uint64() != uint64(i+1) {
				t.Fatalf("head event %d: unexpected number %d", i, h.Number)
			}
		case <-timeout:
			t.Fatalf("live head subscriber received %d of %d events", i, events)
		}
	}
}

// TestEventSystemStopsWithBlockedSubscriber checks that cancelling the backend
// subscriptions releases an event loop that is blocked delivering to a
// subscriber which stopped reading, so the loop and its subscriptions exit.
func TestEventSystemStopsWithBlockedSubscriber(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	backend, sys := newTestFilterSystem(db, Config{})
	api := NewFilterAPI(sys)

	stuckLogs := make(chan []*types.Log)     // never read
	stuckHeaders := make(chan *types.Header) // never read
	logSub, err := api.events.SubscribeLogs(ethereum.FilterQuery{}, stuckLogs)
	if err != nil {
		t.Fatal(err)
	}
	headSub, err := api.events.SubscribeNewHeads(stuckHeaders)
	if err != nil {
		t.Fatal(err)
	}
	defer headSub.Unsubscribe()
	defer logSub.Unsubscribe()

	backend.logsFeed.Send([]*types.Log{{BlockNumber: 1}})

	timeout := time.After(pendingTxsDeliveryTimeout)
	for {
		buf := make([]byte, 1<<20)
		buf = buf[:runtime.Stack(buf, true)]
		if strings.Contains(string(buf), "(*EventSystem).handleLogs") {
			break
		}
		select {
		case <-timeout:
			t.Fatalf("event loop did not block on the stalled log subscriber:\n%s", buf)
		case <-time.After(time.Millisecond):
		}
	}

	// Closing a backend feed subscription must be enough to stop the blocked
	// event loop and close every outstanding subscription error channel.
	api.events.logsSub.Unsubscribe()
	for name, sub := range map[string]*Subscription{"logs": logSub, "heads": headSub} {
		select {
		case <-sub.Err():
		case <-timeout:
			t.Fatalf("%s subscription was not released by the backend shutdown", name)
		}
	}
}

// TestEventSystemSubscribeStopsOnShutdown checks that blocked and post-shutdown
// installs fail with a shutdown error instead of hanging.
func TestEventSystemSubscribeStopsOnShutdown(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	backend, sys := newTestFilterSystem(db, Config{})
	api := NewFilterAPI(sys)

	stuckLogs := make(chan []*types.Log)
	logSub, err := api.events.SubscribeLogs(ethereum.FilterQuery{}, stuckLogs)
	if err != nil {
		t.Fatal(err)
	}
	stuckTxs := make(chan []*types.Transaction)
	txSub, err := api.events.SubscribePendingTxs(stuckTxs)
	if err != nil {
		t.Fatal(err)
	}
	defer logSub.Unsubscribe()
	defer txSub.Unsubscribe()
	defer api.events.unsubscribeAll()

	backend.logsFeed.Send([]*types.Log{{BlockNumber: 1}})
	tx := types.NewTransaction(0, common.Address{}, new(big.Int), 21000, new(big.Int), nil)
	backend.txFeed.Send(core.NewTxsEvent{Txs: []*types.Transaction{tx}})

	timeout := time.Now().Add(5 * time.Second)
	for {
		buf := make([]byte, 1<<20)
		stack := string(buf[:runtime.Stack(buf, true)])
		if strings.Contains(stack, "(*EventSystem).handleLogs") &&
			strings.Contains(stack, "(*EventSystem).handleTxsEvent") {
			break
		}
		if time.Now().After(timeout) {
			t.Fatalf("event loops did not block on the stalled subscribers:\n%s", stack)
		}
		time.Sleep(time.Millisecond)
	}

	type installResult struct {
		sub *Subscription
		err error
	}
	results := make(chan installResult, 2)
	go func() {
		sub, err := api.events.SubscribeNewHeads(make(chan *types.Header))
		results <- installResult{sub: sub, err: err}
	}()
	go func() {
		sub, err := api.events.SubscribePendingTxs(make(chan []*types.Transaction))
		results <- installResult{sub: sub, err: err}
	}()
	timeout = time.Now().Add(5 * time.Second)
	for {
		buf := make([]byte, 1<<20)
		stack := string(buf[:runtime.Stack(buf, true)])
		if strings.Count(stack, "(*EventSystem).subscribe") >= 2 {
			break
		}
		if time.Now().After(timeout) {
			t.Fatalf("subscribe calls did not block on the event loops:\n%s", stack)
		}
		time.Sleep(time.Millisecond)
	}

	// Stopping the backend subscriptions lets the watcher stop the loops;
	// the blocked installs must fail instead of hanging.
	api.events.logsSub.Unsubscribe()
	for i := 0; i < 2; i++ {
		select {
		case res := <-results:
			if res.err != errEventSystemStopped || res.sub != nil {
				t.Fatalf("blocked subscribe returned (%v, %v), want (nil, %v)", res.sub, res.err, errEventSystemStopped)
			}
		case <-time.After(pendingTxsDeliveryTimeout):
			t.Fatal("blocked subscribe did not return after shutdown")
		}
	}

	// Installs after the loops have exited must also fail without blocking.
	eventPtr := fmt.Sprintf("%p", api.events)
	timeout = time.Now().Add(5 * time.Second)
	for {
		buf := make([]byte, 1<<20)
		stack := string(buf[:runtime.Stack(buf, true)])
		if !strings.Contains(stack, "(*EventSystem).eventLoop("+eventPtr+")") &&
			!strings.Contains(stack, "(*EventSystem).txLoop("+eventPtr+")") {
			break
		}
		if time.Now().After(timeout) {
			t.Fatalf("event loops did not exit after shutdown:\n%s", stack)
		}
		time.Sleep(time.Millisecond)
	}
	if sub, err := api.events.SubscribeLogs(ethereum.FilterQuery{}, make(chan []*types.Log)); err != errEventSystemStopped || sub != nil {
		t.Fatalf("SubscribeLogs after shutdown returned (%v, %v), want (nil, %v)", sub, err, errEventSystemStopped)
	}
	if sub, err := api.events.SubscribeNewHeads(make(chan *types.Header)); err != errEventSystemStopped || sub != nil {
		t.Fatalf("SubscribeNewHeads after shutdown returned (%v, %v), want (nil, %v)", sub, err, errEventSystemStopped)
	}
	if sub, err := api.events.SubscribePendingTxs(make(chan []*types.Transaction)); err != errEventSystemStopped || sub != nil {
		t.Fatalf("SubscribePendingTxs after shutdown returned (%v, %v), want (nil, %v)", sub, err, errEventSystemStopped)
	}
	if _, err := api.NewBlockFilter(); err != errEventSystemStopped {
		t.Fatalf("NewBlockFilter after shutdown returned %v, want %v", err, errEventSystemStopped)
	}
	if _, err := api.NewPendingTransactionFilter(nil); err != errEventSystemStopped {
		t.Fatalf("NewPendingTransactionFilter after shutdown returned %v, want %v", err, errEventSystemStopped)
	}
}

// TestSubscriptionForwardersExitWhenEventSystemStops checks that RPC
// subscription forwarders release their event subscriptions when the event
// system stops, even while the client keeps the connection open.
func TestSubscriptionForwardersExitWhenEventSystemStops(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	_, sys := newTestFilterSystem(db, Config{})
	api := NewFilterAPI(sys)
	server := rpc.NewServer()
	defer server.Stop()
	if err := server.RegisterName("eth", api); err != nil {
		t.Fatal(err)
	}
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	go server.ServeCodec(rpc.NewCodec(serverConn), 0)
	clientConn.SetDeadline(time.Now().Add(pendingTxsDeliveryTimeout))
	reader := bufio.NewReader(clientConn)
	for _, req := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"eth_subscribe","params":["newHeads"]}`,
		`{"jsonrpc":"2.0","id":2,"method":"eth_subscribe","params":["logs",{}]}`,
		`{"jsonrpc":"2.0","id":3,"method":"eth_subscribe","params":["newPendingTransactions"]}`,
	} {
		if _, err := io.WriteString(clientConn, req+"\n"); err != nil {
			t.Fatal(err)
		}
		response, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(response, `"result"`) {
			t.Fatalf("subscribe failed: %s", response)
		}
	}
	api.events.unsubscribeAll()
	timeout := time.After(pendingTxsDeliveryTimeout)
	for {
		buf := make([]byte, 1<<20)
		stack := string(buf[:runtime.Stack(buf, true)])
		if !strings.Contains(stack, "(*FilterAPI).NewHeads.func") &&
			!strings.Contains(stack, "(*FilterAPI).Logs.func") &&
			!strings.Contains(stack, "(*FilterAPI).NewPendingTransactions.func") {
			break
		}
		select {
		case <-timeout:
			t.Fatalf("subscription goroutines still running after event system stop:\n%s", stack)
		case <-time.After(time.Millisecond):
		}
	}
}

// TestPendingTxFilterReturnsHashes checks the JSON hash-array response contract.
// No subscription goroutines are needed to inspect the RPC return contract.
func TestPendingTxFilterReturnsHashes(t *testing.T) {
	tx := types.NewTransaction(0, common.Address{0x42}, big.NewInt(0), 21000, big.NewInt(1), nil)
	f := &filter{typ: PendingTransactionsSubscription, deadline: time.NewTimer(time.Hour), txs: []*types.Transaction{tx}}
	defer f.deadline.Stop()
	_, sys := newTestFilterSystem(rawdb.NewMemoryDatabase(), Config{})
	api := NewFilterAPI(sys)
	api.filters["pending"] = f
	api.timeout = time.Hour
	result, err := api.GetFilterChanges("pending")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var hashes []common.Hash
	if err := json.Unmarshal(encoded, &hashes); err != nil {
		t.Fatalf("eth_getFilterChanges pending response cannot be decoded as hashes: %v; response=%s", err, encoded)
	}
	if len(hashes) != 1 || hashes[0] != tx.Hash() {
		t.Fatalf("wrong hashes: %v", hashes)
	}
}

// TestPendingTxFilterEmptyPollIsArray checks that repeated empty polls encode as [].
func TestPendingTxFilterEmptyPollIsArray(t *testing.T) {
	f := &filter{typ: PendingTransactionsSubscription, deadline: time.NewTimer(time.Hour), txs: []*types.Transaction{}}
	defer f.deadline.Stop()
	_, sys := newTestFilterSystem(rawdb.NewMemoryDatabase(), Config{})
	api := NewFilterAPI(sys)
	api.filters["pending"] = f
	api.timeout = time.Hour
	for i := 0; i < 2; i++ {
		result, err := api.GetFilterChanges("pending")
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		if string(encoded) != "[]" {
			t.Fatalf("poll %d: got %s, want []", i+1, encoded)
		}
	}
}
