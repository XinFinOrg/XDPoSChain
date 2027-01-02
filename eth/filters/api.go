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

package filters

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"

	ethereum "github.com/XinFinOrg/XDPoSChain"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/internal/ethapi"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/metrics"
	"github.com/XinFinOrg/XDPoSChain/rpc"
)

var (
	errInvalidTopic           = invalidParamsErr("invalid topic(s)")
	errInvalidBlockRange      = invalidParamsErr("invalid block range params")
	errBlockRangeIntoFuture   = invalidParamsErr("block range extends beyond current head block")
	errBlockHashWithRange     = invalidParamsErr("can't specify fromBlock/toBlock with blockHash")
	errFilterNotFound         = errors.New("filter not found")
	errPendingLogsUnsupported = invalidParamsErr("pending logs are not supported")
	errExceedMaxTopics        = errors.New("exceed max topics")
	errExceedLogQueryLimit    = invalidParamsErr("exceed max addresses or topics per search position")

	// pendingTxsDroppedCounter counts the pending transactions dropped for
	// newPendingTransactions subscribers whose queue was full.
	pendingTxsDroppedCounter = metrics.NewRegisteredCounter("eth/filters/pendingtxs/dropped", nil)
)

type invalidParamsError struct {
	err error
}

func (e invalidParamsError) Error() string  { return e.err.Error() }
func (e invalidParamsError) ErrorCode() int { return -32602 }

func invalidParamsErr(format string, args ...any) error {
	return invalidParamsError{fmt.Errorf(format, args...)}
}

const (
	// The maximum number of topic criteria allowed, vm.LOG4 - vm.LOG0
	maxTopics = 4

	// pendingTxsChanSize is the number of pending transaction batches buffered
	// for the receiver goroutine of a newPendingTransactions subscription. The
	// event system waits when the buffer is full, so that goroutine must never
	// wait for the client.
	pendingTxsChanSize = 128

	// pendingTxsQueueLimit is the number of pending transactions queued for one
	// newPendingTransactions subscriber that its client has not read yet.
	// Further batches are dropped until the client catches up. 4096 is the
	// pending capacity of the default pool without its floating slots
	// (legacypool GlobalSlots is 4096 + 1024), so a client can fall behind by
	// about a full pool before it loses anything. The queue holds pointers to
	// transactions that are mostly still in the pool, so a full queue costs
	// about 32 KiB of pointers; in the worst case it keeps 4096 transactions
	// alive after they left the pool.
	pendingTxsQueueLimit = 4096

	// pendingTxsDropLogInterval is the minimum time between two warnings about
	// dropped pending transactions.
	pendingTxsDropLogInterval = time.Minute
)

// filter is a helper struct that holds meta information over the filter type
// and associated subscription in the event system.
type filter struct {
	typ      Type
	deadline *time.Timer // filter is inactive when deadline triggers
	hashes   []common.Hash
	fullTx   bool
	txs      []*types.Transaction
	crit     FilterCriteria
	logs     []*types.Log
	s        *Subscription // associated subscription in event system
}

// FilterAPI offers support to create and manage filters. This will allow external clients to retrieve various
// information related to the Ethereum protocol such als blocks, transactions and logs.
type FilterAPI struct {
	sys           *FilterSystem
	events        *EventSystem
	filtersMu     sync.Mutex
	filters       map[rpc.ID]*filter
	timeout       time.Duration
	logQueryLimit int
	rangeLimit    uint64

	droppedMu     sync.Mutex
	dropped       int       // pending transactions dropped since the last warning
	droppedLogged time.Time // time of the last warning about dropped transactions
}

// NewFilterAPI returns a new FilterAPI instance.
func NewFilterAPI(system *FilterSystem) *FilterAPI {
	api := &FilterAPI{
		sys:           system,
		events:        NewEventSystem(system),
		filters:       make(map[rpc.ID]*filter),
		timeout:       system.cfg.Timeout,
		logQueryLimit: system.cfg.LogQueryLimit,
		rangeLimit:    system.cfg.RangeLimit,
	}
	go api.timeoutLoop(system.cfg.Timeout)

	return api
}

// timeoutLoop runs at the interval set by 'timeout' and deletes filters
// that have not been recently used. It is started when the API is created.
func (api *FilterAPI) timeoutLoop(timeout time.Duration) {
	var toUninstall []*Subscription
	ticker := time.NewTicker(timeout)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
		case <-api.events.chainSub.Err():
			return
		}
		api.filtersMu.Lock()
		for id, f := range api.filters {
			select {
			case <-f.deadline.C:
				toUninstall = append(toUninstall, f.s)
				delete(api.filters, id)
			default:
				continue
			}
		}
		api.filtersMu.Unlock()

		// Unsubscribes are processed outside the lock to avoid the following scenario:
		// event loop attempts broadcasting events to still active filters while
		// Unsubscribe is waiting for it to process the uninstall request.
		for _, s := range toUninstall {
			s.Unsubscribe()
		}
		toUninstall = nil
	}
}

// NewPendingTransactionFilter creates a filter that fetches pending transactions
// as transactions enter the pending state. It returns the filter ID. If fullTx
// is true, eth_getFilterChanges returns the full transaction objects; otherwise
// it returns the transaction hashes.
//
// It is part of the filter package because this filter can be used through the
// `eth_getFilterChanges` polling method that is also used for log filters.
//
// https://github.com/ethereum/wiki/wiki/JSON-RPC#eth_newpendingtransactionfilter
func (api *FilterAPI) NewPendingTransactionFilter(fullTx *bool) (rpc.ID, error) {
	pendingTxs := make(chan []*types.Transaction)
	pendingTxSub, err := api.events.SubscribePendingTxs(pendingTxs)
	if err != nil {
		return "", err
	}

	api.filtersMu.Lock()
	api.filters[pendingTxSub.ID] = &filter{typ: PendingTransactionsSubscription, fullTx: fullTx != nil && *fullTx, deadline: time.NewTimer(api.timeout), txs: make([]*types.Transaction, 0), s: pendingTxSub}
	api.filtersMu.Unlock()

	// The event system waits for this goroutine, so eth_getFilterChanges returns
	// every transaction since the last poll. It only waits for filtersMu, whose
	// holders never wait for the event system or a client.
	go func() {
		defer pendingTxSub.Unsubscribe()
		for {
			select {
			case pTx := <-pendingTxs:
				api.filtersMu.Lock()
				if f, found := api.filters[pendingTxSub.ID]; found {
					f.txs = append(f.txs, pTx...)
				}
				api.filtersMu.Unlock()
			case <-pendingTxSub.Err():
				api.filtersMu.Lock()
				delete(api.filters, pendingTxSub.ID)
				api.filtersMu.Unlock()
				return
			}
		}
	}()

	return pendingTxSub.ID, nil
}

// NewPendingTransactions creates a subscription that is triggered each time a
// transaction enters the transaction pool. If fullTx is true the full tx is
// sent to the client, otherwise the hash is sent.
func (api *FilterAPI) NewPendingTransactions(ctx context.Context, fullTx *bool) (*rpc.Subscription, error) {
	notifier, supported := rpc.NotifierFromContext(ctx)
	if !supported {
		return &rpc.Subscription{}, rpc.ErrNotificationsUnsupported
	}

	txs := make(chan []*types.Transaction, pendingTxsChanSize)
	pendingTxSub, err := api.events.SubscribePendingTxs(txs)
	if err != nil {
		return nil, err
	}
	rpcSub := notifier.CreateSubscription()
	queue := newPendingTxQueue(pendingTxsQueueLimit)

	// The event system waits for this goroutine, so it only moves batches to
	// the queue and never waits for the client. A batch that does not fit is
	// dropped.
	go func() {
		for {
			select {
			case batch := <-txs:
				if !queue.push(batch) {
					api.dropPendingTxs(rpcSub.ID, len(batch))
				}
			case <-pendingTxSub.Err():
				return
			}
		}
	}()

	// This goroutine sends the queued transactions to the client, as fast as
	// the client reads them.
	go func() {
		defer pendingTxSub.Unsubscribe()

		chainConfig := api.sys.backend.ChainConfig()

		for {
			select {
			case <-queue.ready:
				for {
					select {
					case <-rpcSub.Err():
						return
					case <-pendingTxSub.Err():
						return
					default:
					}
					batch, ok := queue.pop()
					if !ok {
						break
					}
					// To keep the original behaviour, send a single tx hash in one notification.
					// TODO(rjl493456442) Send a batch of tx hashes in one notification
					latest := api.sys.backend.CurrentHeader()
					for _, tx := range batch {
						select {
						case <-rpcSub.Err():
							return
						case <-pendingTxSub.Err():
							return
						default:
						}
						var err error
						if fullTx != nil && *fullTx {
							rpcTx := ethapi.NewRPCPendingTransaction(tx, latest, chainConfig)
							err = notifier.Notify(rpcSub.ID, rpcTx)
						} else {
							err = notifier.Notify(rpcSub.ID, tx.Hash())
						}
						if err != nil {
							return
						}
					}
				}
			case <-rpcSub.Err():
				return
			case <-pendingTxSub.Err():
				return
			}
		}
	}()

	return rpcSub, nil
}

// dropPendingTxs records n pending transactions dropped for the
// newPendingTransactions subscription id, and warns at most once per
// pendingTxsDropLogInterval.
func (api *FilterAPI) dropPendingTxs(id rpc.ID, n int) {
	pendingTxsDroppedCounter.Inc(int64(n))

	api.droppedMu.Lock()
	api.dropped += n
	if time.Since(api.droppedLogged) < pendingTxsDropLogInterval {
		api.droppedMu.Unlock()
		return
	}
	dropped := api.dropped
	api.dropped, api.droppedLogged = 0, time.Now()
	api.droppedMu.Unlock()

	log.Warn("Dropped pending transactions for slow subscribers", "dropped", dropped, "lastsub", id, "queuelimit", pendingTxsQueueLimit)
}

// pendingTxQueue holds the pending transactions of one newPendingTransactions
// subscription until they are sent to the client, so the event system never
// waits for the client. It holds at most limit transactions and drops whole
// batches beyond that.
type pendingTxQueue struct {
	mu      sync.Mutex
	batches [][]*types.Transaction
	queued  int // number of transactions in batches
	limit   int
	ready   chan struct{} // signalled after a batch is queued
}

func newPendingTxQueue(limit int) *pendingTxQueue {
	return &pendingTxQueue{limit: limit, ready: make(chan struct{}, 1)}
}

// push queues a batch and reports whether it was queued. It drops a batch that
// does not fit, unless the queue is empty: a batch larger than the limit still
// reaches a client that keeps up.
func (q *pendingTxQueue) push(txs []*types.Transaction) bool {
	if len(txs) == 0 {
		return true
	}
	q.mu.Lock()
	if q.queued > 0 && q.queued+len(txs) > q.limit {
		q.mu.Unlock()
		return false
	}
	q.batches = append(q.batches, txs)
	q.queued += len(txs)
	q.mu.Unlock()

	select {
	case q.ready <- struct{}{}:
	default:
	}
	return true
}

// pop removes and returns the oldest batch. It reports false if the queue is
// empty.
func (q *pendingTxQueue) pop() ([]*types.Transaction, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if len(q.batches) == 0 {
		return nil, false
	}
	txs := q.batches[0]
	q.batches[0] = nil
	q.batches = q.batches[1:]
	if len(q.batches) == 0 {
		q.batches = nil // release the backing array
	}
	q.queued -= len(txs)
	return txs, true
}

// NewBlockFilter creates a filter that fetches blocks that are imported into the chain.
// It is part of the filter package since polling goes with eth_getFilterChanges.
//
// https://github.com/ethereum/wiki/wiki/JSON-RPC#eth_newblockfilter
func (api *FilterAPI) NewBlockFilter() (rpc.ID, error) {
	headers := make(chan *types.Header)
	headerSub, err := api.events.SubscribeNewHeads(headers)
	if err != nil {
		return "", err
	}

	api.filtersMu.Lock()
	api.filters[headerSub.ID] = &filter{typ: BlocksSubscription, deadline: time.NewTimer(api.timeout), hashes: make([]common.Hash, 0), s: headerSub}
	api.filtersMu.Unlock()

	go func() {
		defer headerSub.Unsubscribe()
		for {
			select {
			case h := <-headers:
				api.filtersMu.Lock()
				if f, found := api.filters[headerSub.ID]; found {
					f.hashes = append(f.hashes, h.Hash())
				}
				api.filtersMu.Unlock()
			case <-headerSub.Err():
				api.filtersMu.Lock()
				delete(api.filters, headerSub.ID)
				api.filtersMu.Unlock()
				return
			}
		}
	}()

	return headerSub.ID, nil
}

// NewHeads send a notification each time a new (header) block is appended to the chain.
func (api *FilterAPI) NewHeads(ctx context.Context) (*rpc.Subscription, error) {
	notifier, supported := rpc.NotifierFromContext(ctx)
	if !supported {
		return &rpc.Subscription{}, rpc.ErrNotificationsUnsupported
	}

	headers := make(chan *types.Header)
	headersSub, err := api.events.SubscribeNewHeads(headers)
	if err != nil {
		return nil, err
	}
	rpcSub := notifier.CreateSubscription()

	go func() {
		defer headersSub.Unsubscribe()

		for {
			select {
			case h := <-headers:
				if err := notifier.Notify(rpcSub.ID, h); err != nil {
					return
				}
			case <-rpcSub.Err():
				return
			case <-headersSub.Err():
				return
			}
		}
	}()

	return rpcSub, nil
}

// Logs creates a subscription that fires for all new log that match the given filter criteria.
func (api *FilterAPI) Logs(ctx context.Context, crit FilterCriteria) (*rpc.Subscription, error) {
	notifier, supported := rpc.NotifierFromContext(ctx)
	if !supported {
		return &rpc.Subscription{}, rpc.ErrNotificationsUnsupported
	}

	var (
		matchedLogs = make(chan []*types.Log)
	)

	logsSub, err := api.events.SubscribeLogs(ethereum.FilterQuery(crit), matchedLogs)
	if err != nil {
		return nil, err
	}
	rpcSub := notifier.CreateSubscription()

	go func() {
		defer logsSub.Unsubscribe()
		for {
			select {
			case logs := <-matchedLogs:
				for _, log := range logs {
					select {
					case <-rpcSub.Err():
						return
					case <-logsSub.Err():
						return
					default:
					}
					if err := notifier.Notify(rpcSub.ID, &log); err != nil {
						return
					}
				}
			case <-rpcSub.Err(): // client send an unsubscribe request
				return
			case <-logsSub.Err():
				return
			}
		}
	}()

	return rpcSub, nil
}

// FilterCriteria represents a request to create a new filter.
// Same as ethereum.FilterQuery but with UnmarshalJSON() method.
type FilterCriteria ethereum.FilterQuery

// NewFilter creates a new filter and returns the filter id. It can be
// used to retrieve logs when the state changes. This method cannot be
// used to fetch logs that are already stored in the state.
//
// Default criteria for the from and to block are "latest".
// Using "latest" as block number will return logs for mined blocks.
// Using "pending" as block number is not supported and returns an error.
// In case logs are removed (chain reorg) previously returned logs are returned
// again but with the removed property set to true.
//
// In case "fromBlock" > "toBlock" an error is returned.
//
// https://github.com/ethereum/wiki/wiki/JSON-RPC#eth_newfilter
func (api *FilterAPI) NewFilter(crit FilterCriteria) (rpc.ID, error) {
	logs := make(chan []*types.Log)
	logsSub, err := api.events.SubscribeLogs(ethereum.FilterQuery(crit), logs)
	if err != nil {
		return "", err
	}

	api.filtersMu.Lock()
	api.filters[logsSub.ID] = &filter{typ: LogsSubscription, crit: crit, deadline: time.NewTimer(api.timeout), logs: make([]*types.Log, 0), s: logsSub}
	api.filtersMu.Unlock()

	go func() {
		defer logsSub.Unsubscribe()
		for {
			select {
			case l := <-logs:
				api.filtersMu.Lock()
				if f, found := api.filters[logsSub.ID]; found {
					f.logs = append(f.logs, l...)
				}
				api.filtersMu.Unlock()
			case <-logsSub.Err():
				api.filtersMu.Lock()
				delete(api.filters, logsSub.ID)
				api.filtersMu.Unlock()
				return
			}
		}
	}()

	return logsSub.ID, nil
}

// checkLogQueryLimit enforces the configured limit on the number of addresses
// and topics allowed per search position.
func (api *FilterAPI) checkLogQueryLimit(crit FilterCriteria) error {
	if api.logQueryLimit == 0 {
		return nil
	}
	if len(crit.Addresses) > api.logQueryLimit {
		return errExceedLogQueryLimit
	}
	for _, topics := range crit.Topics {
		if len(topics) > api.logQueryLimit {
			return errExceedLogQueryLimit
		}
	}
	return nil
}

// blockNumberFromCriteria converts an optional criteria block bound, rejecting
// values outside the int64 range of rpc.BlockNumber.
func blockNumberFromCriteria(v *big.Int) (rpc.BlockNumber, error) {
	if v == nil {
		return rpc.LatestBlockNumber, nil
	}
	if !v.IsInt64() {
		return 0, errInvalidBlockRange
	}
	return rpc.BlockNumber(v.Int64()), nil
}

// GetLogs returns logs matching the given argument that are stored within the state.
//
// https://github.com/ethereum/wiki/wiki/JSON-RPC#eth_getlogs
func (api *FilterAPI) GetLogs(ctx context.Context, crit FilterCriteria) ([]*types.Log, error) {
	if len(crit.Topics) > maxTopics {
		return nil, errExceedMaxTopics
	}
	if err := api.checkLogQueryLimit(crit); err != nil {
		return nil, err
	}
	var filter *Filter
	if crit.BlockHash != nil {
		if crit.FromBlock != nil || crit.ToBlock != nil {
			return nil, errBlockHashWithRange
		}
		// Block filter requested, construct a single-shot filter
		filter = api.sys.NewBlockFilter(*crit.BlockHash, crit.Addresses, crit.Topics)
	} else {
		// Convert the RPC block numbers into internal representations
		begin, err := blockNumberFromCriteria(crit.FromBlock)
		if err != nil {
			return nil, err
		}
		end, err := blockNumberFromCriteria(crit.ToBlock)
		if err != nil {
			return nil, err
		}
		if begin >= 0 && end >= 0 && begin > end {
			return nil, errInvalidBlockRange
		}
		// Construct the range filter
		filter = api.sys.NewRangeFilter(begin.Int64(), end.Int64(), crit.Addresses, crit.Topics, api.rangeLimit)
	}
	// Run the filter and return all the logs
	logs, err := filter.Logs(ctx)
	if err != nil {
		return nil, err
	}
	return returnLogs(logs), err
}

// UninstallFilter removes the filter with the given filter id.
//
// https://github.com/ethereum/wiki/wiki/JSON-RPC#eth_uninstallfilter
func (api *FilterAPI) UninstallFilter(id rpc.ID) bool {
	api.filtersMu.Lock()
	f, found := api.filters[id]
	if found {
		delete(api.filters, id)
	}
	api.filtersMu.Unlock()
	if found {
		f.s.Unsubscribe()
	}

	return found
}

// GetFilterLogs returns the logs for the filter with the given id.
// If the filter could not be found an empty array of logs is returned.
//
// https://github.com/ethereum/wiki/wiki/JSON-RPC#eth_getfilterlogs
func (api *FilterAPI) GetFilterLogs(ctx context.Context, id rpc.ID) ([]*types.Log, error) {
	api.filtersMu.Lock()
	f, found := api.filters[id]
	api.filtersMu.Unlock()

	if !found || f.typ != LogsSubscription {
		return nil, errFilterNotFound
	}

	var filter *Filter
	if f.crit.BlockHash != nil {
		// Block filter requested, construct a single-shot filter
		filter = api.sys.NewBlockFilter(*f.crit.BlockHash, f.crit.Addresses, f.crit.Topics)
	} else {
		// Convert the RPC block numbers into internal representations
		begin := rpc.LatestBlockNumber.Int64()
		if f.crit.FromBlock != nil {
			begin = f.crit.FromBlock.Int64()
		}
		end := rpc.LatestBlockNumber.Int64()
		if f.crit.ToBlock != nil {
			end = f.crit.ToBlock.Int64()
		}
		// Construct the range filter
		filter = api.sys.NewRangeFilter(begin, end, f.crit.Addresses, f.crit.Topics, api.rangeLimit)
	}
	// Run the filter and return all the logs
	logs, err := filter.Logs(ctx)
	if err != nil {
		return nil, err
	}
	return returnLogs(logs), nil
}

// GetFilterChanges returns the logs for the filter with the given id since
// last time it was called. This can be used for polling.
//
// Block filters return block hashes as []common.Hash. Pending transaction
// filters return full transaction objects when the filter was created with
// fullTx set to true, and transaction hashes as []common.Hash otherwise. Log
// filters return []Log.
//
// https://github.com/ethereum/wiki/wiki/JSON-RPC#eth_getfilterchanges
func (api *FilterAPI) GetFilterChanges(id rpc.ID) (interface{}, error) {
	api.filtersMu.Lock()
	f, found := api.filters[id]
	if !found {
		api.filtersMu.Unlock()
		return []interface{}{}, errFilterNotFound
	}
	if !f.deadline.Stop() {
		// timer expired but filter is not yet removed in timeout loop
		// receive timer value and reset timer
		<-f.deadline.C
	}
	f.deadline.Reset(api.timeout)

	var (
		typ    = f.typ
		fullTx = f.fullTx
		hashes []common.Hash
		txs    []*types.Transaction
		logs   []*types.Log
	)
	switch typ {
	case BlocksSubscription:
		hashes = f.hashes
		f.hashes = nil
	case PendingTransactionsSubscription:
		txs = f.txs
		f.txs = nil
	case LogsSubscription:
		logs = f.logs
		f.logs = nil
	}
	api.filtersMu.Unlock()

	switch typ {
	case BlocksSubscription:
		return returnHashes(hashes), nil
	case PendingTransactionsSubscription:
		if fullTx {
			// Format after releasing filtersMu so a slow batch does not block
			// other filters from receiving events.
			chainConfig := api.sys.backend.ChainConfig()
			latest := api.sys.backend.CurrentHeader()
			rpcTxs := make([]*ethapi.RPCTransaction, 0, len(txs))
			for _, tx := range txs {
				rpcTxs = append(rpcTxs, ethapi.NewRPCPendingTransaction(tx, latest, chainConfig))
			}
			return rpcTxs, nil
		}
		rpcHashes := make([]common.Hash, 0, len(txs))
		for _, tx := range txs {
			rpcHashes = append(rpcHashes, tx.Hash())
		}
		return rpcHashes, nil
	case LogsSubscription:
		return returnLogs(logs), nil
	}
	return []interface{}{}, errFilterNotFound
}

// returnHashes is a helper that will return an empty hash array case the given hash array is nil,
// otherwise the given hashes array is returned.
func returnHashes(hashes []common.Hash) []common.Hash {
	if hashes == nil {
		return []common.Hash{}
	}
	return hashes
}

// returnLogs is a helper that will return an empty log array in case the given logs array is nil,
// otherwise the given logs array is returned.
func returnLogs(logs []*types.Log) []*types.Log {
	if logs == nil {
		return []*types.Log{}
	}
	return logs
}

// UnmarshalJSON sets *args fields with given data.
func (args *FilterCriteria) UnmarshalJSON(data []byte) error {
	type input struct {
		BlockHash *common.Hash     `json:"blockHash"`
		FromBlock *rpc.BlockNumber `json:"fromBlock"`
		ToBlock   *rpc.BlockNumber `json:"toBlock"`
		Addresses interface{}      `json:"address"`
		Topics    []interface{}    `json:"topics"`
	}

	var raw input
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	if raw.BlockHash != nil {
		if raw.FromBlock != nil || raw.ToBlock != nil {
			// BlockHash is mutually exclusive with FromBlock/ToBlock criteria
			return errors.New("cannot specify both BlockHash and FromBlock/ToBlock, choose one or the other")
		}
		args.BlockHash = raw.BlockHash
	} else {
		if raw.FromBlock != nil {
			args.FromBlock = big.NewInt(raw.FromBlock.Int64())
		}

		if raw.ToBlock != nil {
			args.ToBlock = big.NewInt(raw.ToBlock.Int64())
		}
	}

	args.Addresses = []common.Address{}

	if raw.Addresses != nil {
		// raw.Address can contain a single address or an array of addresses
		switch rawAddr := raw.Addresses.(type) {
		case []interface{}:
			for i, addr := range rawAddr {
				if strAddr, ok := addr.(string); ok {
					addr, err := decodeAddress(strAddr)
					if err != nil {
						return fmt.Errorf("invalid address at index %d: %v", i, err)
					}
					args.Addresses = append(args.Addresses, addr)
				} else {
					return fmt.Errorf("non-string address at index %d", i)
				}
			}
		case string:
			addr, err := decodeAddress(rawAddr)
			if err != nil {
				return fmt.Errorf("invalid address: %v", err)
			}
			args.Addresses = []common.Address{addr}
		default:
			return errors.New("invalid addresses in query")
		}
	}
	if len(raw.Topics) > maxTopics {
		return errExceedMaxTopics
	}

	// topics is an array consisting of strings and/or arrays of strings.
	// JSON null values are converted to common.Hash{} and ignored by the filter manager.
	if len(raw.Topics) > 0 {
		args.Topics = make([][]common.Hash, len(raw.Topics))
		for i, t := range raw.Topics {
			switch topic := t.(type) {
			case nil:
				// ignore topic when matching logs

			case string:
				// match specific topic
				top, err := decodeTopic(topic)
				if err != nil {
					return err
				}
				args.Topics[i] = []common.Hash{top}

			case []interface{}:
				// or case e.g. [null, "topic0", "topic1"]
				for _, rawTopic := range topic {
					if rawTopic == nil {
						// null component, match all
						args.Topics[i] = nil
						break
					}
					if topic, ok := rawTopic.(string); ok {
						parsed, err := decodeTopic(topic)
						if err != nil {
							return err
						}
						args.Topics[i] = append(args.Topics[i], parsed)
					} else {
						return errInvalidTopic
					}
				}
			default:
				return errInvalidTopic
			}
		}
	}

	return nil
}

func hasXDCPrefix(str string) bool {
	return len(str) >= 3 && (str[0] == 'x' || str[0] == 'X') && (str[1] == 'd' || str[1] == 'D') && (str[2] == 'c' || str[2] == 'C')
}

func decodeAddress(s string) (common.Address, error) {
	if hasXDCPrefix(s) {
		s = "0x" + s[3:]
	}
	b, err := hexutil.Decode(s)
	if err == nil && len(b) != common.AddressLength {
		err = fmt.Errorf("hex has invalid length %d after decoding; expected %d for address", len(b), common.AddressLength)
	}
	return common.BytesToAddress(b), err
}

func decodeTopic(s string) (common.Hash, error) {
	b, err := hexutil.Decode(s)
	if err == nil && len(b) != common.HashLength {
		err = fmt.Errorf("hex has invalid length %d after decoding; expected %d for topic", len(b), common.HashLength)
	}
	return common.BytesToHash(b), err
}
