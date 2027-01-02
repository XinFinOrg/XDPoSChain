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
	"math/rand"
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
	"github.com/XinFinOrg/XDPoSChain/core/bloombits"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rpc"
)

type testBackend struct {
	db              ethdb.Database
	sections        uint64
	txFeed          event.Feed
	logsFeed        event.Feed
	rmLogsFeed      event.Feed
	pendingLogsFeed event.Feed
	chainFeed       event.Feed
	pendingBlock    *types.Block
	pendingReceipts types.Receipts
}

func (b *testBackend) ChainConfig() *params.ChainConfig {
	panic("implement me")
}

func (b *testBackend) CurrentHeader() *types.Header {
	panic("implement me")
}

func (b *testBackend) ChainDb() ethdb.Database {
	return b.db
}

func (b *testBackend) HeaderByNumber(ctx context.Context, blockNr rpc.BlockNumber) (*types.Header, error) {
	var (
		hash common.Hash
		num  uint64
	)
	switch blockNr {
	case rpc.LatestBlockNumber:
		hash = rawdb.ReadHeadBlockHash(b.db)
		number := rawdb.ReadHeaderNumber(b.db, hash)
		if number == nil {
			return nil, nil
		}
		num = *number
	case rpc.FinalizedBlockNumber:
		return nil, nil
	default:
		num = uint64(blockNr)
		hash = rawdb.ReadCanonicalHash(b.db, num)
	}
	return rawdb.ReadHeader(b.db, hash, num), nil
}

func (b *testBackend) HeaderByHash(ctx context.Context, blockHash common.Hash) (*types.Header, error) {
	number := rawdb.ReadHeaderNumber(b.db, blockHash)
	if number == nil {
		return nil, nil
	}
	return rawdb.ReadHeader(b.db, blockHash, *number), nil
}

func (b *testBackend) GetBody(ctx context.Context, hash common.Hash, number rpc.BlockNumber) (*types.Body, error) {
	if body := rawdb.ReadBody(b.db, hash, uint64(number)); body != nil {
		return body, nil
	}
	return nil, errors.New("block body not found")
}

func (b *testBackend) GetReceipts(ctx context.Context, blockHash common.Hash) (types.Receipts, error) {
	if number := rawdb.ReadHeaderNumber(b.db, blockHash); number != nil {
		return rawdb.ReadReceipts(b.db, blockHash, *number, params.TestChainConfig), nil
	}
	return nil, nil
}

func (b *testBackend) GetLogs(ctx context.Context, hash common.Hash, number uint64) ([][]*types.Log, error) {
	logs := rawdb.ReadLogs(b.db, hash, number)
	return logs, nil
}

func (b *testBackend) PendingBlockAndReceipts() (*types.Block, types.Receipts) {
	return b.pendingBlock, b.pendingReceipts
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

func (b *testBackend) SubscribePendingLogsEvent(ch chan<- []*types.Log) event.Subscription {
	return b.pendingLogsFeed.Subscribe(ch)
}

func (b *testBackend) SubscribeChainEvent(ch chan<- core.ChainEvent) event.Subscription {
	return b.chainFeed.Subscribe(ch)
}

func (b *testBackend) BloomStatus() (uint64, uint64) {
	return params.BloomBitsBlocks, b.sections
}

func (b *testBackend) ServiceFilter(ctx context.Context, session *bloombits.MatcherSession) {
	requests := make(chan chan *bloombits.Retrieval)

	go session.Multiplex(16, 0, requests)
	go func() {
		for {
			// Wait for a service request or a shutdown
			select {
			case <-ctx.Done():
				return

			case request := <-requests:
				task := <-request

				task.Bitsets = make([][]byte, len(task.Sections))
				for i, section := range task.Sections {
					if rand.Int()%4 != 0 { // Handle occasional missing deliveries
						head := rawdb.ReadCanonicalHash(b.db, (section+1)*params.BloomBitsBlocks-1)
						task.Bitsets[i], _ = rawdb.ReadBloomBits(b.db, task.Bit, section, head)
					}
				}
				request <- task
			}
		}
	}()
}

func newTestFilterSystem(t testing.TB, db ethdb.Database, cfg Config) (*testBackend, *FilterSystem) {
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
		backend, sys = newTestFilterSystem(t, db, Config{})
		api          = NewFilterAPI(sys, false)
		genesis      = &core.Genesis{
			BaseFee: big.NewInt(params.InitialBaseFee),
			Config:  params.TestChainConfig,
		}
		_, chain, _ = core.GenerateChainWithGenesis(genesis, ethash.NewFaker(), 10, func(i int, gen *core.BlockGen) {})
		chainEvents = []core.ChainEvent{}
	)

	for _, blk := range chain {
		chainEvents = append(chainEvents, core.ChainEvent{Hash: blk.Hash(), Block: blk})
	}

	chan0 := make(chan *types.Header)
	sub0 := api.events.SubscribeNewHeads(chan0)
	chan1 := make(chan *types.Header)
	sub1 := api.events.SubscribeNewHeads(chan1)

	go func() { // simulate client
		i1, i2 := 0, 0
		for i1 != len(chainEvents) || i2 != len(chainEvents) {
			select {
			case header := <-chan0:
				if chainEvents[i1].Hash != header.Hash() {
					t.Errorf("sub0 received invalid hash on index %d, want %x, got %x", i1, chainEvents[i1].Hash, header.Hash())
				}
				i1++
			case header := <-chan1:
				if chainEvents[i2].Hash != header.Hash() {
					t.Errorf("sub1 received invalid hash on index %d, want %x, got %x", i2, chainEvents[i2].Hash, header.Hash())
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
		backend, sys = newTestFilterSystem(t, db, Config{})
		api          = NewFilterAPI(sys, false)

		transactions = []*types.Transaction{
			types.NewTransaction(0, common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil),
			types.NewTransaction(1, common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil),
			types.NewTransaction(2, common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil),
			types.NewTransaction(3, common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil),
			types.NewTransaction(4, common.HexToAddress("0xb794f5ea0ba39494ce83a213fffba74279579268"), new(big.Int), 0, new(big.Int), nil),
		}

		txs []common.Hash
	)

	fid0 := api.NewPendingTransactionFilter()

	time.Sleep(1 * time.Second)
	backend.txFeed.Send(core.NewTxsEvent{Txs: transactions})

	timeout := time.Now().Add(1 * time.Second)
	for {
		results, err := api.GetFilterChanges(fid0)
		if err != nil {
			t.Fatalf("Unable to retrieve logs: %v", err)
		}

		tx := results.([]common.Hash)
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
		if txs[i] != transactions[i].Hash() {
			t.Errorf("hashes[%d] invalid, want %x, got %x", i, transactions[i].Hash(), txs[i])
		}
	}
}

// TestLogFilterCreation test whether a given filter criteria makes sense.
// If not it must return an error.
func TestLogFilterCreation(t *testing.T) {
	var (
		db     = rawdb.NewMemoryDatabase()
		_, sys = newTestFilterSystem(t, db, Config{})
		api    = NewFilterAPI(sys, false)

		testCases = []struct {
			crit    FilterCriteria
			success bool
		}{
			// defaults
			{FilterCriteria{}, true},
			// valid block number range
			{FilterCriteria{FromBlock: big.NewInt(1), ToBlock: big.NewInt(2)}, true},
			// "mined" block range to pending
			{FilterCriteria{FromBlock: big.NewInt(1), ToBlock: big.NewInt(rpc.LatestBlockNumber.Int64())}, true},
			// new mined and pending blocks
			{FilterCriteria{FromBlock: big.NewInt(rpc.LatestBlockNumber.Int64()), ToBlock: big.NewInt(rpc.PendingBlockNumber.Int64())}, true},
			// from block "higher" than to block
			{FilterCriteria{FromBlock: big.NewInt(2), ToBlock: big.NewInt(1)}, false},
			// from block "higher" than to block
			{FilterCriteria{FromBlock: big.NewInt(rpc.LatestBlockNumber.Int64()), ToBlock: big.NewInt(100)}, false},
			// from block "higher" than to block
			{FilterCriteria{FromBlock: big.NewInt(rpc.PendingBlockNumber.Int64()), ToBlock: big.NewInt(100)}, false},
			// from block "higher" than to block
			{FilterCriteria{FromBlock: big.NewInt(rpc.PendingBlockNumber.Int64()), ToBlock: big.NewInt(rpc.LatestBlockNumber.Int64())}, false},
			// topics more than 4
			{FilterCriteria{Topics: [][]common.Hash{{}, {}, {}, {}, {}}}, false},
		}
	)

	for i, test := range testCases {
		_, err := api.NewFilter(test.crit)
		if test.success && err != nil {
			t.Errorf("expected filter creation for case %d to success, got %v", i, err)
		}
		if !test.success && err == nil {
			t.Errorf("expected testcase %d to fail with an error", i)
		}
	}
}

// TestInvalidLogFilterCreation tests whether invalid filter log criteria results in an error
// when the filter is created.
func TestInvalidLogFilterCreation(t *testing.T) {
	t.Parallel()

	var (
		db     = rawdb.NewMemoryDatabase()
		_, sys = newTestFilterSystem(t, db, Config{LogQueryLimit: 1000})
		api    = NewFilterAPI(sys, false)
	)

	// different situations where log filter creation should fail.
	// Reason: fromBlock > toBlock
	testCases := []FilterCriteria{
		0: {FromBlock: big.NewInt(rpc.PendingBlockNumber.Int64()), ToBlock: big.NewInt(rpc.LatestBlockNumber.Int64())},
		1: {FromBlock: big.NewInt(rpc.PendingBlockNumber.Int64()), ToBlock: big.NewInt(100)},
		2: {FromBlock: big.NewInt(rpc.LatestBlockNumber.Int64()), ToBlock: big.NewInt(100)},
		3: {Topics: [][]common.Hash{{}, {}, {}, {}, {}}},
		4: {Addresses: make([]common.Address, api.logQueryLimit+1)},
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
		genesis = &core.Genesis{
			Config:  params.TestChainConfig,
			BaseFee: big.NewInt(params.InitialBaseFee),
		}
		db, blocks, _    = core.GenerateChainWithGenesis(genesis, ethash.NewFaker(), 10, func(i int, gen *core.BlockGen) {})
		_, sys           = newTestFilterSystem(t, db, Config{LogQueryLimit: 10})
		api              = NewFilterAPI(sys, false)
		blockHash        = blocks[0].Hash()
		unknownBlockHash = common.HexToHash("0x1111111111111111111111111111111111111111111111111111111111111111")
	)

	// Insert the blocks into the chain so filter can look them up
	blockchain, err := core.NewBlockChain(db, nil, genesis, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create tester chain: %v", err)
	}
	if n, err := blockchain.InsertChain(blocks); err != nil {
		t.Fatalf("block %d: failed to insert into chain: %v", n, err)
	}

	type testcase struct {
		f   FilterCriteria
		err error
	}
	testCases := []testcase{
		{
			f:   FilterCriteria{BlockHash: &blockHash, FromBlock: big.NewInt(100)},
			err: errBlockHashWithRange,
		},
		{
			f:   FilterCriteria{BlockHash: &blockHash, ToBlock: big.NewInt(500)},
			err: errBlockHashWithRange,
		},
		{
			f:   FilterCriteria{BlockHash: &blockHash, FromBlock: big.NewInt(rpc.LatestBlockNumber.Int64())},
			err: errBlockHashWithRange,
		},
		{
			f:   FilterCriteria{BlockHash: &unknownBlockHash},
			err: errUnknownBlock,
		},
		{
			f:   FilterCriteria{BlockHash: &blockHash, Topics: [][]common.Hash{{}, {}, {}, {}, {}}},
			err: errExceedMaxTopics,
		},
		{
			f:   FilterCriteria{BlockHash: &blockHash, Topics: [][]common.Hash{{}, {}, {}, {}, {}}},
			err: errExceedMaxTopics,
		},
		{
			f:   FilterCriteria{BlockHash: &blockHash, Addresses: make([]common.Address, api.logQueryLimit+1)},
			err: errExceedLogQueryLimit,
		},
	}

	for i, test := range testCases {
		_, err := api.GetLogs(context.Background(), test.f)
		if !errors.Is(err, test.err) {
			t.Errorf("case %d: wrong error: %q\nwant: %q", i, err, test.err)
		}
	}
}

// TestInvalidGetRangeLogsRequest tests getLogs with invalid block range
func TestInvalidGetRangeLogsRequest(t *testing.T) {
	t.Parallel()

	var (
		db     = rawdb.NewMemoryDatabase()
		_, sys = newTestFilterSystem(t, db, Config{})
		api    = NewFilterAPI(sys, false)
	)

	if _, err := api.GetLogs(context.Background(), FilterCriteria{FromBlock: big.NewInt(2), ToBlock: big.NewInt(1)}); err != errInvalidBlockRange {
		t.Errorf("Expected Logs for invalid range return error, but got: %v", err)
	}
	if _, err := api.GetLogs(context.Background(), FilterCriteria{FromBlock: big.NewInt(5), ToBlock: big.NewInt(0)}); err != errInvalidBlockRange {
		t.Errorf("Expected Logs for range ending at genesis return error, but got: %v", err)
	}
}

// TestLogFilter tests whether log filters match the correct logs that are posted to the event feed.
func TestLogFilter(t *testing.T) {
	t.Parallel()

	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(t, db, Config{})
		api          = NewFilterAPI(sys, false)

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

		expectedCase7  = []*types.Log{allLogs[3], allLogs[4], allLogs[0], allLogs[1], allLogs[2], allLogs[3], allLogs[4]}
		expectedCase11 = []*types.Log{allLogs[1], allLogs[2], allLogs[1], allLogs[2]}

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
			// logs in the pending block
			6: {FilterCriteria{Addresses: []common.Address{firstAddr}, FromBlock: big.NewInt(rpc.PendingBlockNumber.Int64()), ToBlock: big.NewInt(rpc.PendingBlockNumber.Int64())}, allLogs[:2], ""},
			// mined logs with block num >= 2 or pending logs
			7: {FilterCriteria{FromBlock: big.NewInt(2), ToBlock: big.NewInt(rpc.PendingBlockNumber.Int64())}, expectedCase7, ""},
			// all "mined" logs with block num >= 2
			8: {FilterCriteria{FromBlock: big.NewInt(2), ToBlock: big.NewInt(rpc.LatestBlockNumber.Int64())}, allLogs[3:], ""},
			// all "mined" logs
			9: {FilterCriteria{ToBlock: big.NewInt(rpc.LatestBlockNumber.Int64())}, allLogs, ""},
			// all "mined" logs with 1>= block num <=2 and topic secondTopic
			10: {FilterCriteria{FromBlock: big.NewInt(1), ToBlock: big.NewInt(2), Topics: [][]common.Hash{{secondTopic}}}, allLogs[3:4], ""},
			// all "mined" and pending logs with topic firstTopic
			11: {FilterCriteria{FromBlock: big.NewInt(rpc.LatestBlockNumber.Int64()), ToBlock: big.NewInt(rpc.PendingBlockNumber.Int64()), Topics: [][]common.Hash{{firstTopic}}}, expectedCase11, ""},
			// match all logs due to wildcard topic
			12: {FilterCriteria{Topics: [][]common.Hash{nil}}, allLogs[1:], ""},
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
	if nsend := backend.pendingLogsFeed.Send(allLogs); nsend == 0 {
		t.Fatal("Pending logs event not delivered")
	}

	for i, tt := range testCases {
		var fetched []*types.Log
		timeout := time.Now().Add(1 * time.Second)
		for { // fetch all expected logs
			results, err := api.GetFilterChanges(tt.id)
			if err != nil {
				t.Fatalf("Unable to fetch logs: %v", err)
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

// TestPendingLogsSubscription tests if a subscription receives the correct pending logs that are posted to the event feed.
func TestPendingLogsSubscription(t *testing.T) {
	t.Parallel()

	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(t, db, Config{})
		api          = NewFilterAPI(sys, false)

		firstAddr      = common.HexToAddress("0x1111111111111111111111111111111111111111")
		secondAddr     = common.HexToAddress("0x2222222222222222222222222222222222222222")
		thirdAddress   = common.HexToAddress("0x3333333333333333333333333333333333333333")
		notUsedAddress = common.HexToAddress("0x9999999999999999999999999999999999999999")
		firstTopic     = common.HexToHash("0x1111111111111111111111111111111111111111111111111111111111111111")
		secondTopic    = common.HexToHash("0x2222222222222222222222222222222222222222222222222222222222222222")
		thirdTopic     = common.HexToHash("0x3333333333333333333333333333333333333333333333333333333333333333")
		fourthTopic    = common.HexToHash("0x4444444444444444444444444444444444444444444444444444444444444444")
		notUsedTopic   = common.HexToHash("0x9999999999999999999999999999999999999999999999999999999999999999")

		allLogs = [][]*types.Log{
			{{Address: firstAddr, Topics: []common.Hash{}, BlockNumber: 0}},
			{{Address: firstAddr, Topics: []common.Hash{firstTopic}, BlockNumber: 1}},
			{{Address: secondAddr, Topics: []common.Hash{firstTopic}, BlockNumber: 2}},
			{{Address: thirdAddress, Topics: []common.Hash{secondTopic}, BlockNumber: 3}},
			{{Address: thirdAddress, Topics: []common.Hash{secondTopic}, BlockNumber: 4}},
			{
				{Address: thirdAddress, Topics: []common.Hash{firstTopic}, BlockNumber: 5},
				{Address: thirdAddress, Topics: []common.Hash{thirdTopic}, BlockNumber: 5},
				{Address: thirdAddress, Topics: []common.Hash{fourthTopic}, BlockNumber: 5},
				{Address: firstAddr, Topics: []common.Hash{firstTopic}, BlockNumber: 5},
			},
		}

		pendingBlockNumber = big.NewInt(rpc.PendingBlockNumber.Int64())

		testCases = []struct {
			crit     ethereum.FilterQuery
			expected []*types.Log
			c        chan []*types.Log
			sub      *Subscription
			err      chan error
		}{
			// match all
			{
				ethereum.FilterQuery{FromBlock: pendingBlockNumber, ToBlock: pendingBlockNumber},
				flattenLogs(allLogs),
				nil, nil, nil,
			},
			// match none due to no matching addresses
			{
				ethereum.FilterQuery{Addresses: []common.Address{{}, notUsedAddress}, Topics: [][]common.Hash{nil}, FromBlock: pendingBlockNumber, ToBlock: pendingBlockNumber},
				nil,
				nil, nil, nil,
			},
			// match logs based on addresses, ignore topics
			{
				ethereum.FilterQuery{Addresses: []common.Address{firstAddr}, FromBlock: pendingBlockNumber, ToBlock: pendingBlockNumber},
				append(flattenLogs(allLogs[:2]), allLogs[5][3]),
				nil, nil, nil,
			},
			// match none due to no matching topics (match with address)
			{
				ethereum.FilterQuery{Addresses: []common.Address{secondAddr}, Topics: [][]common.Hash{{notUsedTopic}}, FromBlock: pendingBlockNumber, ToBlock: pendingBlockNumber},
				nil,
				nil, nil, nil,
			},
			// match logs based on addresses and topics
			{
				ethereum.FilterQuery{Addresses: []common.Address{thirdAddress}, Topics: [][]common.Hash{{firstTopic, secondTopic}}, FromBlock: pendingBlockNumber, ToBlock: pendingBlockNumber},
				append(flattenLogs(allLogs[3:5]), allLogs[5][0]),
				nil, nil, nil,
			},
			// match logs based on multiple addresses and "or" topics
			{
				ethereum.FilterQuery{Addresses: []common.Address{secondAddr, thirdAddress}, Topics: [][]common.Hash{{firstTopic, secondTopic}}, FromBlock: pendingBlockNumber, ToBlock: pendingBlockNumber},
				append(flattenLogs(allLogs[2:5]), allLogs[5][0]),
				nil, nil, nil,
			},
			// multiple pending logs, should match only 2 topics from the logs in block 5
			{
				ethereum.FilterQuery{Addresses: []common.Address{thirdAddress}, Topics: [][]common.Hash{{firstTopic, fourthTopic}}, FromBlock: pendingBlockNumber, ToBlock: pendingBlockNumber},
				[]*types.Log{allLogs[5][0], allLogs[5][2]},
				nil, nil, nil,
			},
			// match none due to only matching new mined logs
			{
				ethereum.FilterQuery{},
				nil,
				nil, nil, nil,
			},
			// match none due to only matching mined logs within a specific block range
			{
				ethereum.FilterQuery{FromBlock: big.NewInt(1), ToBlock: big.NewInt(2)},
				nil,
				nil, nil, nil,
			},
			// match all due to matching mined and pending logs
			{
				ethereum.FilterQuery{FromBlock: big.NewInt(rpc.LatestBlockNumber.Int64()), ToBlock: big.NewInt(rpc.PendingBlockNumber.Int64())},
				flattenLogs(allLogs),
				nil, nil, nil,
			},
			// match none due to matching logs from a specific block number to new mined blocks
			{
				ethereum.FilterQuery{FromBlock: big.NewInt(1), ToBlock: big.NewInt(rpc.LatestBlockNumber.Int64())},
				nil,
				nil, nil, nil,
			},
		}
	)

	// create all subscriptions, this ensures all subscriptions are created before the events are posted.
	// on slow machines this could otherwise lead to missing events when the subscription is created after
	// (some) events are posted.
	for i := range testCases {
		testCases[i].c = make(chan []*types.Log)
		testCases[i].err = make(chan error)

		var err error
		testCases[i].sub, err = api.events.SubscribeLogs(testCases[i].crit, testCases[i].c)
		if err != nil {
			t.Fatalf("SubscribeLogs %d failed: %v\n", i, err)
		}
	}

	for n, test := range testCases {
		i := n
		tt := test
		go func() {
			defer tt.sub.Unsubscribe()

			var fetched []*types.Log

			timeout := time.After(1 * time.Second)
		fetchLoop:
			for {
				select {
				case logs := <-tt.c:
					// Do not break early if we've fetched greater, or equal,
					// to the number of logs expected. This ensures we do not
					// deadlock the filter system because it will do a blocking
					// send on this channel if another log arrives.
					fetched = append(fetched, logs...)
				case <-timeout:
					break fetchLoop
				}
			}

			if len(fetched) != len(tt.expected) {
				tt.err <- fmt.Errorf("invalid number of logs for case %d, want %d log(s), got %d", i, len(tt.expected), len(fetched))
				return
			}

			for l := range fetched {
				if fetched[l].Removed {
					tt.err <- fmt.Errorf("expected log not to be removed for log %d in case %d", l, i)
					return
				}
				if !reflect.DeepEqual(fetched[l], tt.expected[l]) {
					tt.err <- fmt.Errorf("invalid log on index %d for case %d\n", l, i)
					return
				}
			}
			tt.err <- nil
		}()
	}

	// raise events
	for _, ev := range allLogs {
		backend.pendingLogsFeed.Send(ev)
	}

	for i := range testCases {
		err := <-testCases[i].err
		if err != nil {
			t.Fatalf("test %d failed: %v", i, err)
		}
		<-testCases[i].sub.Err()
	}
}

func TestLightFilterLogs(t *testing.T) {
	t.Parallel()

	var (
		db           = rawdb.NewMemoryDatabase()
		backend, sys = newTestFilterSystem(t, db, Config{})
		api          = NewFilterAPI(sys, true)
		signer       = types.HomesteadSigner{}

		firstAddr      = common.HexToAddress("0x1111111111111111111111111111111111111111")
		secondAddr     = common.HexToAddress("0x2222222222222222222222222222222222222222")
		thirdAddress   = common.HexToAddress("0x3333333333333333333333333333333333333333")
		notUsedAddress = common.HexToAddress("0x9999999999999999999999999999999999999999")
		firstTopic     = common.HexToHash("0x1111111111111111111111111111111111111111111111111111111111111111")
		secondTopic    = common.HexToHash("0x2222222222222222222222222222222222222222222222222222222222222222")

		// posted twice, once as regular logs and once as pending logs.
		allLogs = []*types.Log{
			// Block 1
			{Address: firstAddr, Topics: []common.Hash{}, Data: []byte{}, BlockNumber: 2, Index: 0},
			// Block 2
			{Address: firstAddr, Topics: []common.Hash{firstTopic}, Data: []byte{}, BlockNumber: 3, Index: 0},
			{Address: secondAddr, Topics: []common.Hash{firstTopic}, Data: []byte{}, BlockNumber: 3, Index: 1},
			{Address: thirdAddress, Topics: []common.Hash{secondTopic}, Data: []byte{}, BlockNumber: 3, Index: 2},
			// Block 3
			{Address: thirdAddress, Topics: []common.Hash{secondTopic}, Data: []byte{}, BlockNumber: 4, Index: 0},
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
			// match logs based on addresses and topics
			3: {FilterCriteria{Addresses: []common.Address{thirdAddress}, Topics: [][]common.Hash{{firstTopic, secondTopic}}}, allLogs[3:5], ""},
			// all logs with block num >= 3
			4: {FilterCriteria{FromBlock: big.NewInt(3), ToBlock: big.NewInt(5)}, allLogs[1:], ""},
			// all logs
			5: {FilterCriteria{FromBlock: big.NewInt(0), ToBlock: big.NewInt(5)}, allLogs, ""},
			// all logs with 1>= block num <=2 and topic secondTopic
			6: {FilterCriteria{FromBlock: big.NewInt(2), ToBlock: big.NewInt(3), Topics: [][]common.Hash{{secondTopic}}}, allLogs[3:4], ""},
		}

		key, _  = crypto.GenerateKey()
		addr    = crypto.PubkeyToAddress(key.PublicKey)
		genesis = &core.Genesis{
			Alloc: types.GenesisAlloc{
				addr: {Balance: big.NewInt(params.Ether)},
			},
			Config: params.TestChainConfig,
		}
		receipts = []*types.Receipt{{
			Logs: []*types.Log{allLogs[0]},
		}, {
			Logs: []*types.Log{allLogs[1], allLogs[2], allLogs[3]},
		}, {
			Logs: []*types.Log{allLogs[4]},
		}}
	)

	_, blocks, _ := core.GenerateChainWithGenesis(genesis, ethash.NewFaker(), 4, func(i int, b *core.BlockGen) {
		if i == 0 {
			return
		}
		receipts[i-1].Bloom = types.CreateBloom(types.Receipts{receipts[i-1]})
		b.AddUncheckedReceipt(receipts[i-1])
		fee := b.BaseFee()
		if fee == nil {
			fee = big.NewInt(params.InitialBaseFee)
		}
		tx, _ := types.SignTx(types.NewTx(&types.LegacyTx{Nonce: uint64(i - 1), To: &common.Address{}, Value: big.NewInt(1000), Gas: params.TxGas, GasPrice: fee, Data: nil}), signer, key)
		b.AddTx(tx)
	})
	for i, block := range blocks {
		rawdb.WriteBlock(db, block)
		rawdb.WriteCanonicalHash(db, block.Hash(), block.NumberU64())
		rawdb.WriteHeadBlockHash(db, block.Hash())
		if i > 0 {
			rawdb.WriteReceipts(db, block.Hash(), block.NumberU64(), []*types.Receipt{receipts[i-1]})
		}
	}
	// create all filters
	for i := range testCases {
		id, err := api.NewFilter(testCases[i].crit)
		if err != nil {
			t.Fatal(err)
		}
		testCases[i].id = id
	}

	// raise events
	time.Sleep(1 * time.Second)
	for _, block := range blocks {
		backend.chainFeed.Send(core.ChainEvent{Block: block, Hash: common.Hash{}, Logs: allLogs})
	}

	for i, tt := range testCases {
		var fetched []*types.Log
		timeout := time.Now().Add(1 * time.Second)
		for { // fetch all expected logs
			results, err := api.GetFilterChanges(tt.id)
			if err != nil {
				t.Fatalf("Unable to fetch logs: %v", err)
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
			expected := *tt.expected[l]
			blockNum := expected.BlockNumber - 1
			expected.BlockHash = blocks[blockNum].Hash()
			expected.TxHash = blocks[blockNum].Transactions()[0].Hash()
			if !reflect.DeepEqual(fetched[l], &expected) {
				t.Errorf("invalid log on index %d for case %d", l, i)
			}
		}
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
		backend, sys = newTestFilterSystem(t, db, Config{Timeout: timeout})
		api          = NewFilterAPI(sys, false)
		done         = make(chan struct{})
	)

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
	fids := make([]rpc.ID, 20)
	for i := 0; i < len(fids); i++ {
		fid := api.NewPendingTransactionFilter()
		fids[i] = fid
		// Wait for at least one tx to arrive in filter
		for {
			txs, err := api.GetFilterChanges(fid)
			if err != nil {
				t.Fatalf("Filter should exist: %v\n", err)
			}
			if len(txs.([]common.Hash)) > 0 {
				break
			}
			runtime.Gosched()
		}
	}

	// Wait until filters have timed out
	time.Sleep(3 * timeout)

	// If tx loop doesn't consume `done` after a second
	// it's hanging.
	select {
	case done <- struct{}{}:
		// Check that all filters have been uninstalled
		for _, fid := range fids {
			if _, err := api.GetFilterChanges(fid); err == nil {
				t.Errorf("Filter %s should have been uninstalled\n", fid)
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
		backend, sys = newTestFilterSystem(t, db, Config{})
		api          = NewFilterAPI(sys, false)
		txs          = newPendingTxBatches(txChanSize + pendingTxsChanSize + 100)
	)
	id := api.NewPendingTransactionFilter()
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
		backend, sys = newTestFilterSystem(t, db, Config{})
		api          = NewFilterAPI(sys, false)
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
		backend, sys = newTestFilterSystem(t, db, Config{})
		api          = NewFilterAPI(sys, false)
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

	id := api.NewPendingTransactionFilter()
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
		backend, sys = newTestFilterSystem(t, db, Config{})
		api          = NewFilterAPI(sys, false)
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
		backend, sys = newTestFilterSystem(t, db, Config{})
		api          = NewFilterAPI(sys, false)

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
	liveHeadSub := api.events.SubscribeNewHeads(liveHeaders)
	defer liveHeadSub.Unsubscribe()
	id := api.NewPendingTransactionFilter()
	defer api.UninstallFilter(id)

	stuckLogSub, err := api.events.SubscribeLogs(ethereum.FilterQuery{}, stuckLogs)
	if err != nil {
		t.Fatal(err)
	}
	stuckHeadSub := api.events.SubscribeNewHeads(stuckHeaders)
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

func flattenLogs(pl [][]*types.Log) []*types.Log {
	var logs []*types.Log
	for _, l := range pl {
		logs = append(logs, l...)
	}
	return logs
}

// TestPendingTxFilterReturnsHashes checks the JSON hash-array response contract.
// No subscription goroutines are needed to inspect the RPC return contract.
func TestPendingTxFilterReturnsHashes(t *testing.T) {
	tx := types.NewTransaction(0, common.Address{0x42}, big.NewInt(0), 21000, big.NewInt(1), nil)
	f := &filter{typ: PendingTransactionsSubscription, deadline: time.NewTimer(time.Hour), txs: []*types.Transaction{tx}}
	defer f.deadline.Stop()
	// Leave sys nil: this hash-only pending branch does not access the backend.
	// If that precondition changes, construct the API with newTestFilterSystem.
	api := &FilterAPI{filters: map[rpc.ID]*filter{"pending": f}, timeout: time.Hour}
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
	// Leave sys nil: this hash-only pending branch does not access the backend.
	// If that precondition changes, construct the API with newTestFilterSystem.
	api := &FilterAPI{filters: map[rpc.ID]*filter{"pending": f}, timeout: time.Hour}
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
