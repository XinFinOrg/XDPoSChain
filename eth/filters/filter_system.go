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

// Package filters implements an ethereum filtering system for block,
// transactions and log events.
package filters

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	ethereum "github.com/XinFinOrg/XDPoSChain"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/filtermaps"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rpc"
)

var errEventSystemStopped = errors.New("event system stopped")

// Config represents the configuration of the filter system.
type Config struct {
	LogCacheSize  int           // maximum number of cached blocks (default: 32)
	Timeout       time.Duration // how long filters stay active (default: 5min)
	LogQueryLimit int           // maximum number of addresses allowed in filter criteria (default: 1000)
	RangeLimit    uint64        // maximum block range allowed in filter criteria (default: 0)
}

func (cfg Config) withDefaults() Config {
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Minute
	}
	if cfg.LogCacheSize == 0 {
		cfg.LogCacheSize = 32
	}
	return cfg
}

type Backend interface {
	ChainDb() ethdb.Database
	HeaderByNumber(ctx context.Context, blockNr rpc.BlockNumber) (*types.Header, error)
	HeaderByNumberWithHash(ctx context.Context, blockNr rpc.BlockNumber) (*types.Header, common.Hash, error)
	HeaderByHash(ctx context.Context, blockHash common.Hash) (*types.Header, error)
	HeaderByHashAndNumber(hash common.Hash, number uint64) *types.Header
	GetBody(ctx context.Context, hash common.Hash, number rpc.BlockNumber) (*types.Body, error)
	GetReceipts(ctx context.Context, blockHash common.Hash) (types.Receipts, error)
	GetLogs(ctx context.Context, blockHash common.Hash, number uint64) ([][]*types.Log, error)

	CurrentHeader() *types.Header
	ChainConfig() *params.ChainConfig
	SubscribeNewTxsEvent(chan<- core.NewTxsEvent) event.Subscription
	SubscribeChainEvent(ch chan<- core.ChainEvent) event.Subscription
	SubscribeRemovedLogsEvent(ch chan<- core.RemovedLogsEvent) event.Subscription
	SubscribeLogsEvent(ch chan<- []*types.Log) event.Subscription

	NewMatcherBackend() filtermaps.MatcherBackend
}

// contextMatcherBackend is implemented by backends that can stop waiting for
// index resources when the query context is done.
type contextMatcherBackend interface {
	NewMatcherBackendWithContext(context.Context) (filtermaps.MatcherBackend, error)
}

// fastSyncPivotSource is implemented by backends that report the head
// committed by fast sync.
type fastSyncPivotSource interface {
	FastSyncPivot() *types.Header
}

// repairedHeadSource is implemented by backends that report a head lowered by
// startup repair together with the head block marker left above it.
type repairedHeadSource interface {
	RepairedHead() (*types.Header, common.Hash)
}

// canonicalHashSnapshotSource is implemented by backends that can read the
// canonical mapping as one consistent snapshot.
type canonicalHashSnapshotSource interface {
	CanonicalHashSnapshot(numbers []uint64) []common.Hash
}

// FilterSystem holds resources shared by all filters.
type FilterSystem struct {
	backend   Backend
	logsCache *lru.Cache[common.Hash, *logCacheElem]
	cfg       *Config
}

// NewFilterSystem creates a filter system.
func NewFilterSystem(backend Backend, config Config) *FilterSystem {
	config = config.withDefaults()
	return &FilterSystem{
		backend:   backend,
		logsCache: lru.NewCache[common.Hash, *logCacheElem](config.LogCacheSize),
		cfg:       &config,
	}
}

type logCacheElem struct {
	logs []*types.Log
	body atomic.Pointer[types.Body]
}

// cachedLogElem loads block logs from the backend and caches the result.
func (sys *FilterSystem) cachedLogElem(ctx context.Context, blockHash common.Hash, number uint64) (*logCacheElem, error) {
	cached, ok := sys.logsCache.Get(blockHash)
	if ok {
		return cached, nil
	}

	logs, err := sys.backend.GetLogs(ctx, blockHash, number)
	if err != nil {
		return nil, err
	}
	if logs == nil {
		return nil, fmt.Errorf("failed to get logs for block #%d (0x%s)", number, blockHash.TerminalString())
	}
	// Database logs are un-derived.
	// Fill in whatever we can (txHash is inaccessible at this point).
	flattened := make([]*types.Log, 0)
	var logIdx uint
	for i, txLogs := range logs {
		for _, log := range txLogs {
			log.BlockHash = blockHash
			log.BlockNumber = number
			log.TxIndex = uint(i)
			log.Index = logIdx
			logIdx++
			flattened = append(flattened, log)
		}
	}
	elem := &logCacheElem{logs: flattened}
	sys.logsCache.Add(blockHash, elem)
	return elem, nil
}

func (sys *FilterSystem) cachedGetBody(ctx context.Context, elem *logCacheElem, hash common.Hash, number uint64) (*types.Body, error) {
	if body := elem.body.Load(); body != nil {
		return body, nil
	}
	body, err := sys.backend.GetBody(ctx, hash, rpc.BlockNumber(number))
	if err != nil {
		return nil, err
	}
	elem.body.Store(body)
	return body, nil
}

// Type determines the kind of filter and is used to put the filter in to
// the correct bucket when added.
type Type byte

const (
	// UnknownSubscription indicates an unknown subscription type
	UnknownSubscription Type = iota
	// LogsSubscription queries for new or removed (chain reorg) logs
	LogsSubscription
	// PendingTransactionsSubscription queries for pending transactions entering
	// the pending state
	PendingTransactionsSubscription
	// BlocksSubscription queries hashes for blocks that are imported
	BlocksSubscription
	// LastIndexSubscription keeps track of the last index
	LastIndexSubscription
)

const (
	// txChanSize is the size of channel listening to NewTxsEvent.
	// The number is referenced from the size of tx pool.
	txChanSize = 4096
	// rmLogsChanSize is the size of channel listening to RemovedLogsEvent.
	rmLogsChanSize = 10
	// logsChanSize is the size of channel listening to LogsEvent.
	logsChanSize = 10
	// chainEvChanSize is the size of channel listening to ChainEvent.
	chainEvChanSize = 10
)

type subscription struct {
	id        rpc.ID
	typ       Type
	created   time.Time
	logsCrit  ethereum.FilterQuery
	logs      chan []*types.Log
	txs       chan []*types.Transaction
	headers   chan *types.Header
	installed chan struct{} // closed when the filter is installed
	err       chan error    // closed when the filter is uninstalled
}

// EventSystem creates subscriptions, processes events and broadcasts them to the
// subscription which match the subscription criteria.
type EventSystem struct {
	backend Backend
	sys     *FilterSystem

	// Subscriptions
	txsSub    event.Subscription // Subscription for new transaction event
	logsSub   event.Subscription // Subscription for new log event
	rmLogsSub event.Subscription // Subscription for removed log event
	chainSub  event.Subscription // Subscription for new chain event

	// Channels
	install     chan *subscription         // install filter for event notification
	uninstall   chan *subscription         // remove filter for event notification
	txInstall   chan *subscription         // install pending transaction filter
	txUninstall chan *subscription         // remove pending transaction filter
	txsCh       chan core.NewTxsEvent      // Channel to receive new transactions event
	logsCh      chan []*types.Log          // Channel to receive new log event
	rmLogsCh    chan core.RemovedLogsEvent // Channel to receive removed log event
	chainCh     chan core.ChainEvent       // Channel to receive new chain event

	unsubOnce sync.Once
	quit      chan struct{} // closed when the backend subscriptions are cancelled
}

// NewEventSystem creates a new manager that listens for event on the given mux,
// parses and filters them. It uses the all map to retrieve filter changes. The
// work loop holds its own index that is used to forward events to filters.
//
// The returned manager has a loop that needs to be stopped with the Stop function
// or by stopping the given mux.
func NewEventSystem(sys *FilterSystem) *EventSystem {
	m := &EventSystem{
		sys:         sys,
		backend:     sys.backend,
		install:     make(chan *subscription),
		uninstall:   make(chan *subscription),
		txInstall:   make(chan *subscription),
		txUninstall: make(chan *subscription),
		txsCh:       make(chan core.NewTxsEvent, txChanSize),
		logsCh:      make(chan []*types.Log, logsChanSize),
		rmLogsCh:    make(chan core.RemovedLogsEvent, rmLogsChanSize),
		chainCh:     make(chan core.ChainEvent, chainEvChanSize),
		quit:        make(chan struct{}),
	}

	// Subscribe events
	m.txsSub = m.backend.SubscribeNewTxsEvent(m.txsCh)
	m.logsSub = m.backend.SubscribeLogsEvent(m.logsCh)
	m.rmLogsSub = m.backend.SubscribeRemovedLogsEvent(m.rmLogsCh)
	m.chainSub = m.backend.SubscribeChainEvent(m.chainCh)

	// Make sure none of the subscriptions are empty
	if m.txsSub == nil || m.logsSub == nil || m.rmLogsSub == nil || m.chainSub == nil {
		log.Crit("Subscribe for event system failed")
	}

	go m.watchSubscriptions()
	go m.eventLoop()
	go m.txLoop()

	return m
}

// Subscription is created when the client registers itself for a particular event.
type Subscription struct {
	ID        rpc.ID
	f         *subscription
	es        *EventSystem
	unsubOnce sync.Once
}

// Err returns a channel that is closed when unsubscribed.
func (sub *Subscription) Err() <-chan error {
	return sub.f.err
}

// Unsubscribe uninstalls the subscription from the event broadcast loop.
func (sub *Subscription) Unsubscribe() {
	sub.unsubOnce.Do(func() {
		uninstall := sub.es.uninstall
		if sub.f.typ == PendingTransactionsSubscription {
			uninstall = sub.es.txUninstall
		}
	uninstallLoop:
		for {
			// write uninstall request and consume logs/hashes. This prevents
			// the eventLoop broadcast method to deadlock when writing to the
			// filter event channel while the subscription loop is waiting for
			// this method to return (and thus not reading these events).
			select {
			case uninstall <- sub.f:
				break uninstallLoop
			case <-sub.Err():
				return
			case <-sub.f.logs:
			case <-sub.f.txs:
			case <-sub.f.headers:
			}
		}

		// wait for filter to be uninstalled in work loop before returning
		// this ensures that the manager won't use the event channel which
		// will probably be closed by the client asap after this method returns.
		<-sub.Err()
	})
}

// subscribe installs the subscription in the event broadcast loop.
func (es *EventSystem) subscribe(sub *subscription) (*Subscription, error) {
	select {
	case <-es.quit:
		return nil, errEventSystemStopped
	default:
	}
	install := es.install
	if sub.typ == PendingTransactionsSubscription {
		install = es.txInstall
	}
	select {
	case install <- sub:
	case <-es.quit:
		return nil, errEventSystemStopped
	}
	<-sub.installed
	select {
	case <-es.quit:
		<-sub.err
		return nil, errEventSystemStopped
	default:
	}
	return &Subscription{ID: sub.id, f: sub, es: es}, nil
}

// SubscribeLogs creates a subscription that will write all logs matching the
// given criteria to the given logs channel. Default value for the from and to
// block is "latest". If the fromBlock > toBlock an error is returned.
func (es *EventSystem) SubscribeLogs(crit ethereum.FilterQuery, logs chan []*types.Log) (*Subscription, error) {
	if len(crit.Topics) > maxTopics {
		return nil, errExceedMaxTopics
	}
	if es.sys.cfg.LogQueryLimit != 0 {
		if len(crit.Addresses) > es.sys.cfg.LogQueryLimit {
			return nil, errExceedLogQueryLimit
		}
		for _, topics := range crit.Topics {
			if len(topics) > es.sys.cfg.LogQueryLimit {
				return nil, errExceedLogQueryLimit
			}
		}
	}
	from, err := blockNumberFromCriteria(crit.FromBlock)
	if err != nil {
		return nil, err
	}
	to, err := blockNumberFromCriteria(crit.ToBlock)
	if err != nil {
		return nil, err
	}

	// Pending logs are not supported anymore.
	if from == rpc.PendingBlockNumber || to == rpc.PendingBlockNumber {
		return nil, errPendingLogsUnsupported
	}

	// only interested in new mined logs
	if from == rpc.LatestBlockNumber && to == rpc.LatestBlockNumber {
		return es.subscribeLogs(crit, logs)
	}
	// only interested in mined logs within a specific block range
	if from >= 0 && to >= 0 && to >= from {
		return es.subscribeLogs(crit, logs)
	}
	// interested in logs from a specific block number to new mined blocks
	if from >= 0 && to == rpc.LatestBlockNumber {
		return es.subscribeLogs(crit, logs)
	}
	return nil, errInvalidBlockRange
}

// subscribeLogs creates a subscription that will write all logs matching the
// given criteria to the given logs channel.
func (es *EventSystem) subscribeLogs(crit ethereum.FilterQuery, logs chan []*types.Log) (*Subscription, error) {
	sub := &subscription{
		id:        rpc.NewID(),
		typ:       LogsSubscription,
		logsCrit:  crit,
		created:   time.Now(),
		logs:      logs,
		txs:       make(chan []*types.Transaction),
		headers:   make(chan *types.Header),
		installed: make(chan struct{}),
		err:       make(chan error),
	}
	return es.subscribe(sub)
}

// SubscribeNewHeads creates a subscription that writes the header of a block that is
// imported in the chain.
func (es *EventSystem) SubscribeNewHeads(headers chan *types.Header) (*Subscription, error) {
	sub := &subscription{
		id:        rpc.NewID(),
		typ:       BlocksSubscription,
		created:   time.Now(),
		logs:      make(chan []*types.Log),
		txs:       make(chan []*types.Transaction),
		headers:   headers,
		installed: make(chan struct{}),
		err:       make(chan error),
	}
	return es.subscribe(sub)
}

// SubscribePendingTxs creates a subscription that writes transactions for
// transactions that enter the transaction pool.
func (es *EventSystem) SubscribePendingTxs(txs chan []*types.Transaction) (*Subscription, error) {
	sub := &subscription{
		id:        rpc.NewID(),
		typ:       PendingTransactionsSubscription,
		created:   time.Now(),
		logs:      make(chan []*types.Log),
		txs:       txs,
		headers:   make(chan *types.Header),
		installed: make(chan struct{}),
		err:       make(chan error),
	}
	return es.subscribe(sub)
}

type filterIndex map[Type]map[rpc.ID]*subscription

func closeIndexSubscriptions(index filterIndex) {
	for _, subs := range index {
		for _, f := range subs {
			close(f.err)
		}
	}
}

// watchSubscriptions stops the loops when a backend subscription closes on
// its own, so a blocked delivery cannot keep the event system running.
func (es *EventSystem) watchSubscriptions() {
	select {
	case <-es.txsSub.Err():
	case <-es.logsSub.Err():
	case <-es.rmLogsSub.Err():
	case <-es.chainSub.Err():
	}
	es.unsubscribeAll()
}

func (es *EventSystem) handleLogs(filters filterIndex, ev []*types.Log) {
	if len(ev) == 0 {
		return
	}
	for _, f := range filters[LogsSubscription] {
		matchedLogs, err := filterLogs(context.Background(), ev, f.logsCrit.FromBlock, f.logsCrit.ToBlock, f.logsCrit.Addresses, f.logsCrit.Topics)
		if err != nil {
			return
		}
		if len(matchedLogs) > 0 {
			select {
			case f.logs <- matchedLogs:
			case <-es.quit:
				return
			}
		}
	}
}

func (es *EventSystem) handleTxsEvent(filters filterIndex, ev core.NewTxsEvent) {
	for _, f := range filters[PendingTransactionsSubscription] {
		select {
		case f.txs <- ev.Txs:
		case <-es.quit:
			return
		}
	}
}

func (es *EventSystem) handleChainEvent(filters filterIndex, ev core.ChainEvent) {
	for _, f := range filters[BlocksSubscription] {
		select {
		case f.headers <- ev.Block.Header():
		case <-es.quit:
			return
		}
	}
}

// unsubscribeAll cancels every backend subscription, which stops both the
// event loop and the transaction loop.
func (es *EventSystem) unsubscribeAll() {
	es.unsubOnce.Do(func() {
		close(es.quit)
		es.txsSub.Unsubscribe()
		es.logsSub.Unsubscribe()
		es.rmLogsSub.Unsubscribe()
		es.chainSub.Unsubscribe()
	})
}

// txLoop (un)installs pending transaction filters and delivers new pool
// transactions to them. It runs apart from the event loop because the pool
// sends its events synchronously at the end of every reorg: a log or head
// subscriber that stops reading blocks the event loop, and must not reach the
// pool through it. Such a subscriber still blocks the event loop, and with it
// the chain and log feeds.
func (es *EventSystem) txLoop() {
	defer es.unsubscribeAll()

	index := filterIndex{PendingTransactionsSubscription: make(map[rpc.ID]*subscription)}
	defer closeIndexSubscriptions(index)
	for {
		select {
		case ev := <-es.txsCh:
			es.handleTxsEvent(index, ev)

		case f := <-es.txInstall:
			index[f.typ][f.id] = f
			close(f.installed)

		case f := <-es.txUninstall:
			delete(index[f.typ], f.id)
			close(f.err)

		// System stopped
		case <-es.txsSub.Err():
			return
		}
	}
}

// eventLoop (un)installs log and head filters and processes their events.
func (es *EventSystem) eventLoop() {
	// Ensure all subscriptions get cleaned up
	defer es.unsubscribeAll()

	index := make(filterIndex)
	for i := UnknownSubscription; i < LastIndexSubscription; i++ {
		index[i] = make(map[rpc.ID]*subscription)
	}
	defer closeIndexSubscriptions(index)

	for {
		select {
		case ev := <-es.logsCh:
			es.handleLogs(index, ev)
		case ev := <-es.rmLogsCh:
			es.handleLogs(index, ev.Logs)
		case ev := <-es.chainCh:
			es.handleChainEvent(index, ev)

		case f := <-es.install:
			index[f.typ][f.id] = f
			close(f.installed)

		case f := <-es.uninstall:
			delete(index[f.typ], f.id)
			close(f.err)

		// System stopped
		case <-es.logsSub.Err():
			return
		case <-es.rmLogsSub.Err():
			return
		case <-es.chainSub.Err():
			return
		}
	}
}
