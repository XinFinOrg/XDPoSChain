// Copyright 2014 The go-ethereum Authors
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

// Package legacypool implements the normal EVM execution transaction pool.

package legacypool

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"math/big"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/prque"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/misc/eip1559"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/txpool"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/metrics"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

const (
	// chainHeadChanSize is the size of channel listening to ChainHeadEvent.
	chainHeadChanSize = 10

	// txSlotSize is used to calculate how many data slots a single transaction
	// takes up based on its size. The slots are used as DoS protection, ensuring
	// that validating a new transaction remains a constant operation (in reality
	// O(maxslots), where max slots are 4 currently).
	txSlotSize = 32 * 1024

	// txMaxSize is the maximum size a single transaction can have. This field has
	// non-trivial consequences: larger transactions are significantly harder and
	// more expensive to propagate; larger transactions also take more resources
	// to validate whether they fit into the pool or not.
	txMaxSize = 2 * txSlotSize // 64KB, don't bump without EIP-2464 support
)

var (
	// ErrTxPoolOverflow is returned if the transaction pool is full and can't accept
	// another remote transaction.
	ErrTxPoolOverflow = errors.New("txpool is full")

	// ErrOutOfOrderTxFromDelegated is returned when the transaction with gapped
	// nonce received from the accounts with delegation or pending delegation.
	ErrOutOfOrderTxFromDelegated = errors.New("gapped-nonce tx from delegated accounts")

	// ErrAuthorityReserved is returned if a transaction has an authorization
	// signed by an address which already has in-flight transactions known to the
	// pool.
	ErrAuthorityReserved = errors.New("authority already reserved")

	// ErrFutureReplacePending is returned if a future transaction replaces a pending
	// one. Future transactions should only be able to replace other future transactions.
	ErrFutureReplacePending = errors.New("future transaction tries to replace pending")
)

var (
	evictionInterval    = time.Minute     // Time interval to check for evictable transactions
	statsReportInterval = 8 * time.Second // Time interval to report transaction pool stats
)

var (
	// Metrics for the pending pool
	pendingDiscardMeter   = metrics.NewRegisteredMeter("txpool/pending/discard", nil)
	pendingReplaceMeter   = metrics.NewRegisteredMeter("txpool/pending/replace", nil)
	pendingRateLimitMeter = metrics.NewRegisteredMeter("txpool/pending/ratelimit", nil) // Dropped due to rate limiting
	pendingNofundsMeter   = metrics.NewRegisteredMeter("txpool/pending/nofunds", nil)   // Dropped due to out-of-funds

	// Metrics for the queued pool
	queuedDiscardMeter       = metrics.NewRegisteredMeter("txpool/queued/discard", nil)
	queuedReplaceMeter       = metrics.NewRegisteredMeter("txpool/queued/replace", nil)
	queuedRateLimitMeter     = metrics.NewRegisteredMeter("txpool/queued/ratelimit", nil) // Dropped due to rate limiting
	queuedAdmissionMeter     = metrics.NewRegisteredMeter("txpool/queued/admission", nil)
	queuedAdmissionTrimMeter = metrics.NewRegisteredMeter("txpool/queued/admission-trim", nil)
	queuedNofundsMeter       = metrics.NewRegisteredMeter("txpool/queued/nofunds", nil)  // Dropped due to out-of-funds
	queuedEvictionMeter      = metrics.NewRegisteredMeter("txpool/queued/eviction", nil) // Dropped due to lifetime

	// General tx metrics
	knownTxMeter       = metrics.NewRegisteredMeter("txpool/known", nil)
	validTxMeter       = metrics.NewRegisteredMeter("txpool/valid", nil)
	invalidTxMeter     = metrics.NewRegisteredMeter("txpool/invalid", nil)
	underpricedTxMeter = metrics.NewRegisteredMeter("txpool/underpriced", nil)
	overflowedTxMeter  = metrics.NewRegisteredMeter("txpool/overflowed", nil)

	// Dropped by a raised gas price floor, pending and queue combined
	belowFloorMeter = metrics.NewRegisteredMeter("txpool/belowfloor", nil)

	// throttleTxMeter counts how many transactions are rejected due to too-many-changes between
	// txpool reorgs.
	throttleTxMeter = metrics.NewRegisteredMeter("txpool/throttle", nil)
	// reorgDurationTimer measures how long time a txpool reorg takes.
	reorgDurationTimer = metrics.NewRegisteredTimer("txpool/reorgtime", nil)
	// dropBetweenReorgHistogram counts how many drops we experience between two reorg runs. It is expected
	// that this number is pretty low, since txpool reorgs happen very frequently.
	dropBetweenReorgHistogram = metrics.NewRegisteredHistogram("txpool/dropbetweenreorg", nil, metrics.NewExpDecaySample(1028, 0.015))

	pendingGauge = metrics.NewRegisteredGauge("txpool/pending", nil)
	queuedGauge  = metrics.NewRegisteredGauge("txpool/queued", nil)
	slotsGauge   = metrics.NewRegisteredGauge("txpool/slots", nil)

	pendingAddrsGauge = metrics.NewRegisteredGauge("txpool/pending/accounts", nil)
	queuedAddrsGauge  = metrics.NewRegisteredGauge("txpool/queued/accounts", nil)

	reheapTimer = metrics.NewRegisteredTimer("txpool/reheap", nil)
)

// BlockChain defines the minimal set of methods needed to back a tx pool with
// a chain. Exists to allow mocking the live chain out of tests.
type BlockChain interface {
	// Config retrieves the blockchain's chain configuration.
	Config() *params.ChainConfig

	// CurrentBlock returns the current head of the chain.
	CurrentBlock() *types.Header

	// GetBlock retrieves a specific block, used during pool resets.
	GetBlock(hash common.Hash, number uint64) *types.Block

	// StateAt returns a state database for a given root hash (generally the head).
	StateAt(root common.Hash) (*state.StateDB, error)

	// Engine retrieves the chain's consensus engine.
	Engine() consensus.Engine

	// GetHeader returns the hash corresponding to their hash.
	GetHeader(common.Hash, uint64) *types.Header

	// CurrentHeader retrieves the current header from the local chain.
	CurrentHeader() *types.Header
}

// Config are the configuration parameters of the transaction pool.
type Config struct {
	Locals    []common.Address // Addresses that should be treated by default as local
	NoLocals  bool             // Whether local transaction handling should be disabled
	Journal   string           // Journal of local transactions to survive node restarts
	Rejournal time.Duration    // Time interval to regenerate the local transaction journal

	PriceLimit uint64 // Minimum gas price tip to enforce for acceptance into the pool
	PriceBump  uint64 // Minimum price bump percentage to replace an already existing transaction (nonce)

	AccountSlots uint64 // Number of executable transaction slots guaranteed per account
	GlobalSlots  uint64 // Maximum number of executable transaction slots for all accounts
	AccountQueue uint64 // Maximum number of non-executable transaction slots permitted per account
	GlobalQueue  uint64 // Maximum number of non-executable transaction slots for all accounts

	Lifetime time.Duration // Maximum amount of time an account can remain stale in the non-executable pool
}

// DefaultConfig contains the default configurations for the transaction pool.
var DefaultConfig = Config{
	Journal:   "transactions.rlp",
	Rejournal: time.Hour,

	PriceLimit: 0,
	PriceBump:  10,

	AccountSlots: 16,
	GlobalSlots:  4096 + 1024, // urgent + floating queue capacity with 4:1 ratio
	AccountQueue: 64,
	GlobalQueue:  1024,

	Lifetime: 3 * time.Hour,
}

// defaultMaxTip is 80x the gas2500x tier price, the headroom the ceiling kept
// over the tier price before that fork.
var defaultMaxTip = big.NewInt(50_000 * params.GWei)

// sanitize checks the provided user configurations and changes anything that's
// unreasonable or unworkable.
func (config *Config) sanitize() Config {
	conf := *config
	if conf.PriceBump < 1 {
		log.Warn("Sanitizing invalid txpool price bump", "provided", conf.PriceBump, "updated", DefaultConfig.PriceBump)
		conf.PriceBump = DefaultConfig.PriceBump
	}
	if conf.AccountSlots < 1 {
		log.Warn("Sanitizing invalid txpool account slots", "provided", conf.AccountSlots, "updated", DefaultConfig.AccountSlots)
		conf.AccountSlots = DefaultConfig.AccountSlots
	}
	if conf.GlobalSlots < 1 {
		log.Warn("Sanitizing invalid txpool global slots", "provided", conf.GlobalSlots, "updated", DefaultConfig.GlobalSlots)
		conf.GlobalSlots = DefaultConfig.GlobalSlots
	}
	if conf.AccountQueue < 1 {
		log.Warn("Sanitizing invalid txpool account queue", "provided", conf.AccountQueue, "updated", DefaultConfig.AccountQueue)
		conf.AccountQueue = DefaultConfig.AccountQueue
	}
	if conf.GlobalQueue < 1 {
		log.Warn("Sanitizing invalid txpool global queue", "provided", conf.GlobalQueue, "updated", DefaultConfig.GlobalQueue)
		conf.GlobalQueue = DefaultConfig.GlobalQueue
	}
	if conf.Lifetime < 1 {
		log.Warn("Sanitizing invalid txpool lifetime", "provided", conf.Lifetime, "updated", DefaultConfig.Lifetime)
		conf.Lifetime = DefaultConfig.Lifetime
	}
	return conf
}

// LegacyPool contains all currently known transactions. Transactions
// enter the pool when they are received from the network or submitted
// locally. They exit the pool when they are included in the blockchain.
//
// The pool separates processable transactions (which can be applied to the
// current state) and future transactions. Transactions move between those
// two states over time as they are received and processed.
//
// In addition to tracking transactions, the pool also tracks a set of pending SetCode
// authorizations (EIP7702). This helps minimize the number of transactions that can be
// trivially churned in the pool. As a standard rule, any account with a deployed
// delegation or an in-flight authorization to deploy a delegation will only be allowed a
// single transaction slot instead of the standard number. This is due to the possibility
// of the account being swept by an unrelated account.
//
// Because SetCode transactions can have many authorizations included, we avoid explicitly
// checking their validity to save the state lookup. So long as the encompassing
// transaction is valid, the authorization will be accepted and tracked by the pool. In
// case the pool is tracking a pending / queued transaction from a specific account, it
// will reject new transactions with delegations from that account with standard in-flight
// transactions.
type LegacyPool struct {
	config      Config
	chainconfig *params.ChainConfig
	chain       BlockChain
	gasTip      atomic.Pointer[uint256.Int]
	txFeed      event.Feed
	signer      types.Signer
	mu          sync.RWMutex

	currentHead   atomic.Pointer[types.Header] // Current head of the blockchain
	currentState  *state.StateDB               // Current state in the blockchain head
	pendingNonces *noncer                      // Pending state tracking virtual nonces
	reserver      txpool.Reserver              // Address reserver to ensure exclusivity across subpools

	pending map[common.Address]*list // All currently processable transactions
	queue   *queue
	all     *lookup     // All transactions to allow lookups
	priced  *pricedList // All transactions sorted by price

	reqResetCh      chan *txpoolResetRequest
	reqPromoteCh    chan *accountSet
	queueTxEventCh  chan *types.Transaction
	reorgDoneCh     chan chan struct{}
	reorgShutdownCh chan struct{}  // requests shutdown of scheduleReorgLoop
	wg              sync.WaitGroup // tracks loop, scheduleReorgLoop
	initDoneCh      chan struct{}  // is closed once the pool is initialized (for tests)

	changesSinceReorg int // A counter for how many drops we've performed in-between reorg.

	isSigner         func(address common.Address) bool
	trc21FeeCapacity map[common.Address]*big.Int
}

type txpoolResetRequest struct {
	oldHead, newHead *types.Header
}

// New creates a new transaction pool to gather, sort and filter inbound
// transactions from the network.
func New(config Config, chain BlockChain) *LegacyPool {
	// Sanitize the input to ensure no vulnerable gas prices are set
	config = (&config).sanitize()

	// Create the transaction pool with its initial settings
	signer := types.LatestSigner(chain.Config())
	pool := &LegacyPool{
		config:           config,
		chain:            chain,
		chainconfig:      chain.Config(),
		signer:           signer,
		pending:          make(map[common.Address]*list),
		queue:            newQueue(config, signer),
		all:              newLookup(),
		reqResetCh:       make(chan *txpoolResetRequest),
		reqPromoteCh:     make(chan *accountSet),
		queueTxEventCh:   make(chan *types.Transaction),
		reorgDoneCh:      make(chan chan struct{}),
		reorgShutdownCh:  make(chan struct{}),
		initDoneCh:       make(chan struct{}),
		trc21FeeCapacity: map[common.Address]*big.Int{},
	}
	pool.priced = newPricedList(pool.all)

	return pool
}

// Filter returns whether the given transaction can be consumed by the legacy
// pool, specifically, whether it is a Legacy, AccessList or Dynamic transaction.
func (pool *LegacyPool) Filter(tx *types.Transaction) bool {
	switch tx.Type() {
	case types.LegacyTxType, types.AccessListTxType, types.DynamicFeeTxType, types.SetCodeTxType:
		return true
	default:
		return false
	}
}

// Init sets the gas price needed to keep a transaction in the pool and the chain
// head to allow balance / nonce checks. The internal
// goroutines will be spun up and the pool deemed operational afterwards.
func (pool *LegacyPool) Init(gasTip uint64, head *types.Header, reserver txpool.Reserver) error {
	// Set the address reserver to request exclusive access to pooled accounts
	pool.reserver = reserver

	// Set the basic pool parameters. The pool enforces one tip ceiling whatever
	// the entry point, so an over-limit --txpool-pricelimit is clamped here
	// instead of being applied while miner_setGasPrice and --miner.gasprice
	// reject the same value.
	tip := new(big.Int).SetUint64(gasTip)
	if tip.Cmp(defaultMaxTip) > 0 {
		log.Warn("Sanitizing invalid gas tip", "provided", tip, "updated", defaultMaxTip)
		tip.Set(defaultMaxTip)
	}
	pool.gasTip.Store(uint256.MustFromBig(tip))

	// Initialize the state with head block, or fallback to empty one in
	// case the head state is not available (might occur when node is not
	// fully synced).
	statedb, err := pool.chain.StateAt(head.Root)
	if err != nil {
		statedb, err = pool.chain.StateAt(types.EmptyRootHash)
	}
	if err != nil {
		return err
	}
	pool.currentHead.Store(head)
	pool.currentState = statedb
	pool.pendingNonces = newNoncer(statedb)

	pool.wg.Go(pool.scheduleReorgLoop)
	pool.wg.Go(pool.loop)
	return nil
}

// loop is the transaction pool's main event loop, waiting for and reacting to
// outside blockchain events as well as for various reporting and transaction
// eviction events.
func (pool *LegacyPool) loop() {
	var (
		prevPending, prevQueued, prevStales int

		// Start the stats reporting and transaction eviction tickers
		report = time.NewTicker(statsReportInterval)
		evict  = time.NewTicker(evictionInterval)
	)
	defer report.Stop()
	defer evict.Stop()

	// Notify tests that the init phase is done
	close(pool.initDoneCh)
	for {
		select {
		// Handle pool shutdown
		case <-pool.reorgShutdownCh:
			return

		// Handle stats reporting ticks
		case <-report.C:
			pool.mu.RLock()
			pending, queued := pool.stats()
			pool.mu.RUnlock()
			stales := int(pool.priced.stales.Load())

			if pending != prevPending || queued != prevQueued || stales != prevStales {
				log.Debug("Transaction pool status report", "executable", pending, "queued", queued, "stales", stales)
				prevPending, prevQueued, prevStales = pending, queued, stales
			}

		// Handle inactive account transaction eviction
		case <-evict.C:
			pool.mu.Lock()
			for _, hash := range pool.queue.evictList() {
				pool.removeTx(hash, true, true)
			}
			pool.mu.Unlock()
		}
	}
}

// Close terminates the transaction pool.
func (pool *LegacyPool) Close() error {
	// Terminate the pool reorger and return
	close(pool.reorgShutdownCh)
	pool.wg.Wait()

	log.Info("Transaction pool stopped")
	return nil
}

// Reset implements txpool.SubPool, allowing the legacy pool's internal state to be
// kept in sync with the main transaction pool's internal state.
func (pool *LegacyPool) Reset(oldHead, newHead *types.Header) {
	wait := pool.requestReset(oldHead, newHead)
	<-wait
}

// SubscribeTransactions registers a subscription for new transaction events,
// supporting feeding only newly seen or also resurrected transactions.
func (pool *LegacyPool) SubscribeTransactions(ch chan<- core.NewTxsEvent, reorgs bool) event.Subscription {
	// The legacy pool has a very messed up internal shuffling, so it's kind of
	// hard to separate newly discovered transactions from resurrected ones. This
	// is because the new txs are added to the queue, resurrected ones too and
	// reorgs run lazily, so separating the two would need a marker.
	return pool.txFeed.Subscribe(ch)
}

// SetGasTip updates the minimum gas tip required by the transaction pool for a
// new transaction, and drops all transactions below this threshold. Negative
// gas prices and prices above defaultMaxTip are considered invalid and will be
// rejected without updating the threshold.
func (pool *LegacyPool) SetGasTip(tip *big.Int) error {
	pool.mu.Lock()
	defer pool.mu.Unlock()

	if tip == nil {
		log.Warn("Reject nil gas tip")
		return errors.New("reject nil gas tip")
	}
	if tip.Sign() < 0 {
		log.Warn("Reject invalid gas tip", "tip", tip)
		return fmt.Errorf("reject negative gas tip: %v", tip)
	}
	if tip.Cmp(defaultMaxTip) > 0 {
		log.Warn("Reject invalid gas tip", "tip", tip, "max", defaultMaxTip)
		return fmt.Errorf("reject too high gas tip: %v, maximum: %v", tip, defaultMaxTip)
	}

	var (
		newTip = uint256.MustFromBig(tip)
		old    = pool.gasTip.Load()
	)
	pool.gasTip.Store(newTip)
	// If the min miner fee increased, remove transactions below the new threshold
	if newTip.Cmp(old) > 0 {
		// pool.priced is sorted by GasFeeCap, so we have to iterate through pool.all instead
		drop := pool.all.TxsBelowTip(tip)
		for _, tx := range drop {
			pool.removeTx(tx.Hash(), false, true)
		}
		pool.priced.Removed(len(drop))
	}
	log.Info("Legacy pool tip threshold updated", "tip", newTip)
	return nil
}

// Nonce returns the PENDING nonce of an account: the next nonce with all
// transactions executable by the pool already applied on top. It implements
// SubPool.Nonce, which TxPool.PoolNonce aggregates. Note that TxPool.Nonce,
// despite the same name, returns the on-chain nonce instead.
func (pool *LegacyPool) Nonce(addr common.Address) uint64 {
	pool.mu.RLock()
	defer pool.mu.RUnlock()

	return pool.pendingNonces.get(addr)
}

// Stats retrieves the current pool stats, namely the number of pending and the
// number of queued (non-executable) transactions.
func (pool *LegacyPool) Stats() (int, int) {
	pool.mu.RLock()
	defer pool.mu.RUnlock()

	return pool.stats()
}

// stats retrieves the current pool stats, namely the number of pending and the
// number of queued (non-executable) transactions.
func (pool *LegacyPool) stats() (int, int) {
	pending := 0
	for _, list := range pool.pending {
		pending += list.Len()
	}
	return pending, pool.queue.stats()
}

// Content retrieves the data content of the transaction pool, returning all the
// pending as well as queued transactions, grouped by account and sorted by nonce.
func (pool *LegacyPool) Content() (map[common.Address][]*types.Transaction, map[common.Address][]*types.Transaction) {
	pool.mu.RLock()
	defer pool.mu.RUnlock()

	pending := make(map[common.Address][]*types.Transaction, len(pool.pending))
	for addr, list := range pool.pending {
		pending[addr] = list.Flatten()
	}
	queued := pool.queue.content()
	return pending, queued
}

// ContentFrom retrieves the data content of the transaction pool, returning the
// pending as well as queued transactions of this address, grouped by nonce.
func (pool *LegacyPool) ContentFrom(addr common.Address) ([]*types.Transaction, []*types.Transaction) {
	pool.mu.RLock()
	defer pool.mu.RUnlock()

	var pending []*types.Transaction
	if list, ok := pool.pending[addr]; ok {
		pending = list.Flatten()
	}
	queued := pool.queue.contentFrom(addr)
	return pending, queued
}

// Pending retrieves all currently processable transactions, grouped by origin
// account and sorted by nonce.
//
// The transactions can also be pre-filtered by the dynamic fee components to
// reduce allocations and load on downstream subsystems.
func (pool *LegacyPool) Pending(filter txpool.PendingFilter) map[common.Address][]*txpool.LazyTransaction {
	pool.mu.RLock()
	defer pool.mu.RUnlock()

	pending := make(map[common.Address][]*txpool.LazyTransaction, len(pool.pending))
	for addr, list := range pool.pending {
		txs := list.Flatten()

		// If the miner requests tip enforcement, cap the lists now
		if filter.MinTip != nil || filter.GasLimitCap != 0 {
			for i, tx := range txs {
				if filter.MinTip != nil {
					if !tx.IsSpecialTransaction() && tx.EffectiveGasTipIntCmp(filter.MinTip, filter.BaseFee) < 0 {
						txs = txs[:i]
						break
					}
				}
				if filter.GasLimitCap != 0 {
					if tx.Gas() > filter.GasLimitCap {
						txs = txs[:i]
						break
					}
				}
			}
		}
		if len(txs) > 0 {
			lazies := make([]*txpool.LazyTransaction, len(txs))
			for i := 0; i < len(txs); i++ {
				lazies[i] = &txpool.LazyTransaction{
					Pool:      pool,
					Hash:      txs[i].Hash(),
					Tx:        txs[i],
					Time:      txs[i].Time(),
					GasFeeCap: uint256.MustFromBig(txs[i].GasFeeCap()),
					GasTipCap: uint256.MustFromBig(txs[i].GasTipCap()),
					Gas:       txs[i].Gas(),
				}
			}
			pending[addr] = lazies
		}
	}
	return pending
}

// ValidateTxBasics checks whether a transaction is valid according to the consensus
// rules, but does not check state-dependent validation such as sufficient balance.
// This check is meant as an early check which only needs to be performed once,
// and does not require the pool mutex to be held.
func (pool *LegacyPool) ValidateTxBasics(tx *types.Transaction) error {
	opts := &txpool.ValidationOptions{
		Config: pool.chainconfig,
		Accept: 0 |
			1<<types.LegacyTxType |
			1<<types.AccessListTxType |
			1<<types.DynamicFeeTxType |
			1<<types.SetCodeTxType,
		MaxSize: txMaxSize,
		MinTip:  pool.gasTip.Load().ToBig(),
		NotSigner: func(from common.Address) bool {
			return pool.isSigner != nil && !pool.isSigner(from)
		},
	}
	return txpool.ValidateTransaction(tx, pool.currentHead.Load(), pool.signer, opts)
}

// validateTx checks whether a transaction is valid according to the consensus
// rules and adheres to some heuristic limits of the local node (price and size).
func (pool *LegacyPool) validateTx(tx *types.Transaction) error {
	// ValidateTxBasics ran without the pool lock, so the head may have crossed
	// a fork boundary since. Re-check the cap of the head the transaction
	// actually lands under: the reset sweep cannot catch a transaction that was
	// not pooled yet.
	if head := pool.currentHead.Load(); head != nil {
		if err := core.CheckGasLimitCap(tx.Gas(), pool.chainconfig.Rules(head.Number)); err != nil {
			return err
		}
	}
	opts := &txpool.ValidationOptionsWithState{
		Config: pool.chainconfig,

		State: pool.currentState,

		FirstNonceGap:    nil, // Pool allows arbitrary arrival order, don't invalidate nonce gaps
		UsedAndLeftSlots: nil, // Pool has own mechanism to limit the number of transactions
		ExistingExpenditure: func(addr common.Address) *big.Int {
			if list := pool.pending[addr]; list != nil {
				return list.totalcost.ToBig()
			}
			return new(big.Int)
		},
		ExistingCost: func(addr common.Address, nonce uint64) *big.Int {
			if list := pool.pending[addr]; list != nil {
				if tx := list.txs.Get(nonce); tx != nil {
					return tx.Cost()
				}
			}
			return nil
		},

		Trc21FeeCapacity: pool.trc21FeeCapacity,

		CurrentNumber: func() *big.Int {
			header := pool.currentHead.Load()
			if header == nil {
				return nil
			}
			return header.Number
		},
	}
	if err := txpool.ValidateTransactionWithState(tx, pool.signer, opts); err != nil {
		return err
	}

	// Validate minFee slot for XDCZ
	if tx.IsXDCZApplyTransaction(pool.chainconfig) {
		copyState := opts.State.Copy()
		return core.ValidateXDCZApplyTransaction(pool.chain, nil, copyState, common.BytesToAddress(tx.Data()[4:]))
	}

	// Validate balance slot, token decimal for XDCX
	if tx.IsXDCXApplyTransaction(pool.chainconfig) {
		copyState := opts.State.Copy()
		return core.ValidateXDCXApplyTransaction(pool.chain, nil, copyState, common.BytesToAddress(tx.Data()[4:]))
	}

	return pool.validateAuth(tx)
}

// checkDelegationLimit determines if the tx sender is delegated or has a
// pending delegation, and if so, ensures they have at most one in-flight
// **executable** transaction, e.g. disallow stacked and gapped transactions
// from the account.
func (pool *LegacyPool) checkDelegationLimit(tx *types.Transaction) error {
	from, _ := types.Sender(pool.signer, tx) // validated

	// Short circuit if the sender has neither delegation nor pending delegation.
	if pool.currentState.GetCodeHash(from) == types.EmptyCodeHash && !pool.all.hasAuth(from) {
		return nil
	}
	pending := pool.pending[from]
	if pending == nil {
		// Transaction with gapped nonce is not supported for delegated accounts
		if pool.pendingNonces.get(from) != tx.Nonce() {
			return ErrOutOfOrderTxFromDelegated
		}
		return nil
	}
	// Transaction replacement is supported
	if pending.Contains(tx.Nonce()) {
		return nil
	}
	return txpool.ErrInflightTxLimitReached
}

// validateAuth verifies that the transaction complies with code authorization
// restrictions brought by SetCode transaction type.
func (pool *LegacyPool) validateAuth(tx *types.Transaction) error {
	// Allow at most one in-flight tx for delegated accounts or those with a
	// pending authorization.
	if err := pool.checkDelegationLimit(tx); err != nil {
		return err
	}
	// For symmetry, allow at most one in-flight tx for any authority with a
	// pending transaction.
	if auths := tx.SetCodeAuthorities(); len(auths) > 0 {
		for _, auth := range auths {
			var count int
			if pending := pool.pending[auth]; pending != nil {
				count += pending.Len()
			}
			if queue, ok := pool.queue.get(auth); ok {
				count += queue.Len()
			}
			if count > 1 {
				return ErrAuthorityReserved
			}
			// Because there is no exclusive lock held between different subpools
			// when processing transactions, the SetCode transaction may be accepted
			// while other transactions with the same sender address are also
			// accepted simultaneously in the other pools.
			//
			// This scenario is considered acceptable, as the rule primarily ensures
			// that attackers cannot easily stack a SetCode transaction when the sender
			// is reserved by other pools.
			if pool.reserver.Has(auth) {
				return ErrAuthorityReserved
			}
		}
	}
	return nil
}

// add validates a transaction and inserts it into the non-executable queue for later
// pending promotion and execution. If the transaction is a replacement for an already
// pending or queued one, it overwrites the previous transaction if its price is higher.
// It also returns the transactions it discarded to make room in a globally full pool.
func (pool *LegacyPool) add(tx *types.Transaction) (replaced bool, evicted types.Transactions, err error) {
	// If the transaction is already known, discard it
	hash := tx.Hash()
	if pool.all.Get(hash) != nil {
		log.Trace("Discarding already known transaction", "hash", hash)
		knownTxMeter.Mark(1)
		return false, nil, txpool.ErrAlreadyKnown
	}

	// If the transaction fails basic validation, discard it
	if err := pool.validateTx(tx); err != nil {
		log.Trace("Discarding invalid transaction", "hash", hash, "err", err)
		invalidTxMeter.Mark(1)
		return false, nil, err
	}
	// already validated by this point
	from, _ := types.Sender(pool.signer, tx)

	// If the address is not yet known, request exclusivity to track the account
	// only by this subpool until all transactions are evicted
	var (
		_, hasPending = pool.pending[from]
		_, hasQueued  = pool.queue.get(from)
	)
	if !hasPending && !hasQueued {
		if err := pool.reserver.Hold(from); err != nil {
			return false, nil, err
		}
		defer func() {
			// If the transaction is rejected by some post-validation check, remove
			// the lock on the reservation set.
			//
			// Note, `err` here is the named error return, which will be initialized
			// by a return statement before running deferred methods. Take care with
			// removing or subscoping err as it will break this clause.
			if err != nil {
				pool.releaseReservation(from)
			}
		}()
	}

	// Special transactions must also honor the reservation semantics to keep
	// the coordinator's ownership accounting balanced. A signer's special tx at
	// the next pending nonce, or replacing one it already has pending, bypasses
	// the pool-full check and is kept out of the price heap at admission, so a
	// sign tx is not refused on price. A replacement takes the old tx's slot and
	// does not grow the pool. Like any tx, it can be evicted after a reheap.
	if tx.IsSpecialTransaction() && pool.IsSigner(from) &&
		(pool.pendingNonces.get(from) == tx.Nonce() || (hasPending && pool.pending[from].Contains(tx.Nonce()))) {
		replaced, err := pool.promoteSpecialTx(from, tx)
		return replaced, nil, err
	}

	// If the transaction pool is full, discard underpriced transactions
	if uint64(pool.all.Slots()+numSlots(tx)) > pool.config.GlobalSlots+pool.config.GlobalQueue {
		// If the new transaction is underpriced, don't accept it
		if pool.priced.Underpriced(tx) {
			log.Trace("Discarding underpriced transaction", "hash", hash, "gasTipCap", tx.GasTipCap(), "gasFeeCap", tx.GasFeeCap())
			underpricedTxMeter.Mark(1)
			return false, nil, txpool.ErrUnderpriced
		}
		// We're about to replace a transaction. The reorg does a more thorough
		// analysis of what to remove and how, but it runs async. We don't want to
		// do too many replacements between reorg-runs, so we cap the number of
		// replacements to 25% of the slots
		if pool.changesSinceReorg > int(pool.config.GlobalSlots/4) {
			throttleTxMeter.Mark(1)
			return false, nil, ErrTxPoolOverflow
		}

		// New transaction is better than our worse ones, make room for it.
		// If we can't make enough room for new one, abort the operation.
		drop, success := pool.priced.Discard(pool.all.Slots() - int(pool.config.GlobalSlots+pool.config.GlobalQueue) + numSlots(tx))

		// Special case, we still can't make the room for the new remote one.
		if !success {
			log.Trace("Discarding overflown transaction", "hash", hash)
			overflowedTxMeter.Mark(1)
			return false, nil, ErrTxPoolOverflow
		}

		// If the new transaction is a future transaction it should never churn pending transactions
		if pool.isGapped(from, tx) {
			var replacesPending bool
			for _, dropTx := range drop {
				dropSender, _ := types.Sender(pool.signer, dropTx)
				if list := pool.pending[dropSender]; list != nil && list.Contains(dropTx.Nonce()) {
					replacesPending = true
					break
				}
			}
			// Add all transactions back to the priced queue
			if replacesPending {
				for _, dropTx := range drop {
					pool.priced.Put(dropTx)
				}
				log.Trace("Discarding future transaction replacing pending tx", "hash", hash)
				return false, nil, ErrFutureReplacePending
			}
		}

		// Kick out the underpriced remote transactions.
		for _, tx := range drop {
			log.Trace("Discarding freshly underpriced transaction", "hash", tx.Hash(), "gasTipCap", tx.GasTipCap(), "gasFeeCap", tx.GasFeeCap())
			underpricedTxMeter.Mark(1)

			sender, _ := types.Sender(pool.signer, tx)
			dropped := pool.removeTx(tx.Hash(), false, sender != from) // Don't unreserve the sender of the tx being added if last from the acc

			pool.changesSinceReorg += dropped
			evicted = append(evicted, tx)
		}
	}

	// Try to replace an existing transaction in the pending pool
	if list := pool.pending[from]; list != nil && list.Contains(tx.Nonce()) {
		// Nonce already pending, check if required price bump is met
		inserted, old := list.Add(tx, pool.config.PriceBump)
		if !inserted {
			pendingDiscardMeter.Mark(1)
			return false, evicted, txpool.ErrReplaceUnderpriced
		}
		// New transaction is better, replace old one
		if old != nil {
			pool.all.Remove(old.Hash())
			pool.priced.Removed(1)
			pendingReplaceMeter.Mark(1)
		}
		pool.all.Add(tx)
		pool.priced.Put(tx)
		pool.queueTxEvent(tx)
		log.Trace("Pooled new executable transaction", "hash", hash, "from", from, "to", tx.To())

		// Successful replacement. If needed, bump the heartbeat giving more time to queued txs.
		pool.queue.bump(from)
		return old != nil, evicted, nil
	}
	// New transaction isn't replacing a pending one, push into queue
	replaced, err = pool.enqueueTx(hash, tx, true)
	if err != nil {
		return false, evicted, err
	}

	log.Trace("Pooled new future transaction", "hash", hash, "from", from, "to", tx.To())
	return replaced, evicted, nil
}

// admitFutureTx checks whether tx may enter the account's future queue. It
// judges the queue the batch produces instead of the intermediate queue each
// insertion passes through, so a transaction blocked by a nonce the batch still
// has to insert is not refused.
//
// projected reports whether the decision leaned on the rest of the batch, so
// the caller settles it when a filler fails. end is the exclusive end of the
// executable run the decision was based on.
func (pool *LegacyPool) admitFutureTx(tx *types.Transaction, ahead map[uint64]int) (bool, uint64, error) {
	from, _ := types.Sender(pool.signer, tx) // already validated
	list, ok := pool.queue.get(from)
	if !ok || uint64(list.Len()) < pool.config.AccountQueue {
		return false, 0, nil
	}
	// Transactions already covered by a pending transaction at the same nonce
	// can never be promoted; drop them before measuring the future queue.
	pool.pruneStaleQueued(from)
	if list, ok = pool.queue.get(from); !ok || uint64(list.Len()) < pool.config.AccountQueue {
		return false, 0, nil
	}
	if list.Contains(tx.Nonce()) {
		return false, 0, nil
	}
	// Walk the contiguous run above the pending nonce instead of trusting the
	// queue length to prove continuity. The executable prefix is promoted
	// right after the batch, so it does not occupy the future-queue bound;
	// only the gapped part does.
	next := pool.pendingNonces.get(from)
	if tx.Nonce() <= next {
		return false, 0, nil
	}
	run := contiguousRun(list, next)
	if uint64(list.Len())-run < pool.config.AccountQueue || tx.Nonce() <= next+run {
		return false, next + run, nil
	}
	// The decisions above only looked at the queue as it is now. A transaction
	// below the highest queued nonce would also survive on its own, so admit it
	// without leaning on the rest of the batch: rejecting it would stall an
	// account whose transactions arrived out of order.
	if last := list.LastElement(); last != nil && tx.Nonce() < last.Nonce() {
		return false, next + run, nil
	}
	// Only a transaction above the cached run has to look at the rest of the
	// batch, and only once the gapped part has reached the bound.
	end, covered := pool.runEndWith(list, next, ahead)
	// The run frees its slots once promoted, so only the part it does not cover
	// counts against the bound.
	if tx.Nonce() >= end && uint64(list.Len()-covered) >= pool.config.AccountQueue {
		return false, end, pool.futureQueueLimitError(from)
	}
	// The admission relies on a filler still to come from the batch. Making
	// room for it in a globally full pool would evict an already pooled
	// transaction; if the filler then fails, settlement withdraws this one but
	// cannot restore the victim. Refuse it instead and leave the pool untouched.
	if uint64(pool.all.Slots()+numSlots(tx)) > pool.config.GlobalSlots+pool.config.GlobalQueue {
		if pool.priced.Underpriced(tx) {
			return false, end, txpool.ErrUnderpriced
		}
		return false, end, pool.futureQueueLimitError(from)
	}
	return true, end, nil
}

// contiguousRun counts the consecutive queued nonces starting at next.
func contiguousRun(list *list, next uint64) uint64 {
	return list.txs.RunLength(next)
}

// runEndWith returns the exclusive end of the contiguous nonce run that starts
// at next through the queue, extended by the extra nonces, together with the
// number of queued transactions the run covers. The walk stops at
// math.MaxUint64 so it cannot wrap onto nonce zero.
func (pool *LegacyPool) runEndWith(list *list, next uint64, extra map[uint64]int) (uint64, int) {
	end := next + contiguousRun(list, next)
	covered := int(end - next)
	for end != math.MaxUint64 {
		if list.Contains(end) {
			end++
			covered++
			continue
		}
		if extra[end] == 0 {
			break
		}
		end++
	}
	return end, covered
}

// futureQueueOverLimit reports whether the account's future queue still exceeds
// AccountQueue once the executable prefix is discounted.
func (pool *LegacyPool) futureQueueOverLimit(from common.Address) bool {
	list, ok := pool.queue.get(from)
	if !ok {
		return false
	}
	run := contiguousRun(list, pool.pendingNonces.get(from))
	return uint64(list.Len())-run > pool.config.AccountQueue
}

// pruneStaleQueued drops queued transactions whose nonce is already covered by
// a pending transaction. A signer special transaction can take a pending nonce
// without passing through the queue, and a pending replacement changes the hash
// at a nonce, leaving the queued transaction at that nonce impossible to
// promote. Such entries must not occupy future-queue capacity or be counted by
// the promote-time trim.
func (pool *LegacyPool) pruneStaleQueued(addr common.Address) {
	pending, ok := pool.pending[addr]
	if !ok {
		return
	}
	list, ok := pool.queue.get(addr)
	if !ok {
		return
	}
	// A queued transaction can only be superseded by a pending transaction at the
	// same nonce if it sits below the account's pending nonce: pending starts at
	// that nonce, so the collision is created by an insertion that advances it,
	// and only entries the advance left behind are stale. Skip the scan when the
	// whole queue is at or above it, which is the layout of a consecutive batch.
	if first, ok := list.txs.FirstNonce(); !ok || first >= pool.pendingNonces.get(addr) {
		return
	}
	// Iterate the queue instead of its flattened view: pruning needs no nonce
	// order, and sorting a queue that grows with every insertion of a batch would
	// cost O(n log n) per insertion.
	var stale types.Transactions
	list.txs.Range(func(tx *types.Transaction) bool {
		if !pending.Contains(tx.Nonce()) {
			return true
		}
		if current := pending.txs.Get(tx.Nonce()); current != nil && current.Hash() == tx.Hash() {
			return true
		}
		stale = append(stale, tx)
		return true
	})
	if len(stale) > 0 {
		pool.removeQueuedTxs(addr, stale)
	}
}

// isGapped reports whether the given transaction is immediately executable.
func (pool *LegacyPool) isGapped(from common.Address, tx *types.Transaction) bool {
	// Short circuit if transaction falls within the scope of the pending list
	// or matches the next pending nonce which can be promoted as an executable
	// transaction afterwards. Note, the tx staleness is already checked in
	// 'validateTx' function previously.
	next := pool.pendingNonces.get(from)
	if tx.Nonce() <= next {
		return false
	}
	// The transaction has a nonce gap with pending list, it's only considered
	// as executable if transactions in queue can fill up the nonce gap.
	queue, ok := pool.queue.get(from)
	if !ok {
		return true
	}
	for nonce := next; nonce < tx.Nonce(); nonce++ {
		if !queue.Contains(nonce) {
			return true // txs in queue can't fill up the nonce gap
		}
	}
	return false
}

// enqueueTx inserts a new transaction into the non-executable transaction queue.
//
// Note, this method assumes the pool lock is held!
func (pool *LegacyPool) enqueueTx(hash common.Hash, tx *types.Transaction, addAll bool) (bool, error) {
	replaced, err := pool.queue.add(tx)
	if err != nil {
		return false, err
	}
	if replaced != nil {
		pool.removeTx(*replaced, true, true)
	}
	// If the transaction isn't in lookup set but it's expected to be there,
	// show the error log.
	if pool.all.Get(hash) == nil && !addAll {
		log.Error("Missing transaction in lookup set, please report the issue", "hash", hash)
	}
	if addAll {
		pool.all.Add(tx)
		pool.priced.Put(tx)
	}
	return replaced != nil, nil
}

// promoteTx adds a transaction to the pending (processable) list of transactions
// and returns whether it was inserted or an older was better.
//
// Note, this method assumes the pool lock is held!
func (pool *LegacyPool) promoteTx(addr common.Address, hash common.Hash, tx *types.Transaction) bool {
	// Try to insert the transaction into the pending queue
	if pool.pending[addr] == nil {
		pool.pending[addr] = newList(true)
		pendingAddrsGauge.Inc(1)
	}
	list := pool.pending[addr]

	inserted, old := list.Add(tx, pool.config.PriceBump)
	if !inserted {
		// An older transaction was better, discard this
		pool.all.Remove(hash)
		pool.priced.Removed(1)
		pendingDiscardMeter.Mark(1)
		return false
	}
	// Otherwise discard any previous transaction and mark this
	if old != nil {
		pool.all.Remove(old.Hash())
		pool.priced.Removed(1)
		pendingReplaceMeter.Mark(1)
	} else {
		// Nothing was replaced, bump the pending counter
		pendingGauge.Inc(1)
	}
	// Set the potentially new pending nonce and notify any subsystems of the new tx
	pool.pendingNonces.set(addr, tx.Nonce()+1)

	// Successful promotion, bump the heartbeat, giving more time to queued txs.
	pool.queue.bump(addr)
	return true
}

// promoteSpecialTx inserts a special transaction from a signer straight into the
// pending list at the account's pending nonce. Like add, it reports whether the
// transaction replaced an existing one, not merely whether it was inserted: on a
// plain insertion add's caller must mark the account dirty, so that the reorg
// promotes the transactions queued behind this nonce right away rather than at
// the next chain head.
func (pool *LegacyPool) promoteSpecialTx(addr common.Address, tx *types.Transaction) (replaced bool, err error) {
	list := pool.pending[addr]
	newPending := list == nil
	if newPending {
		list = newList(true)
	}

	base := new(uint256.Int).Set(list.totalcost)
	old := list.txs.Get(tx.Nonce())
	if old != nil {
		// Old is being replaced, subtract old cost. A special tx replaces any
		// tx at its nonce, special or not, as list.Add does.
		if _, underflow := base.SubOverflow(base, uint256.MustFromBig(old.Cost())); underflow {
			panic("totalcost underflow")
		}
	}
	// Keep overflow behavior aligned with list.Add.
	cost, overflow := uint256.FromBig(tx.Cost())
	if overflow {
		return false, txpool.ErrSpecialTxCostOverflow
	}
	total, overflow := new(uint256.Int).AddOverflow(base, cost)
	if overflow {
		return false, txpool.ErrSpecialTxCostOverflow
	}
	// An ordinary transaction still queued at this nonce can never be promoted
	// once this takes the nonce in pending, so drop it before it counts against
	// the future-queue bound
	if queued, ok := pool.queue.get(addr); ok {
		if stale := queued.txs.Get(tx.Nonce()); stale != nil && stale.Hash() != tx.Hash() {
			pool.queue.remove(addr, stale)
			pool.all.Remove(stale.Hash())
			pool.priced.Removed(1)
		}
	}
	list.totalcost = total
	if newPending {
		pool.pending[addr] = list
		pendingAddrsGauge.Inc(1)
	}

	// Otherwise discard any previous transaction and mark this
	if old != nil {
		pool.all.Remove(old.Hash())
		pool.priced.Removed(1)
		pendingReplaceMeter.Mark(1)
	} else {
		// Nothing was replaced, bump the pending counter
		pendingGauge.Inc(1)
	}
	list.txs.Put(tx)
	if cost := tx.Cost(); list.costcap.Cmp(cost) < 0 {
		list.costcap = cost
	}
	if gas := tx.Gas(); list.gascap < gas {
		list.gascap = gas
	}
	// Failsafe to work around direct pending inserts (tests)
	if pool.all.Get(tx.Hash()) == nil {
		pool.all.Add(tx)
	}
	// Set the potentially new pending nonce and notify any subsystems of the new tx.
	// A replacement keeps the pending nonce: it may sit below the list's tail.
	pool.queue.bump(addr)
	if old == nil {
		pool.pendingNonces.set(addr, tx.Nonce()+1)
	}
	pool.queueTxEvent(tx)
	return old != nil, nil
}

// AddRemotes enqueues a batch of transactions into the pool if they are valid.
// Full pricing constraints will apply.
//
// This method is used to add transactions from the p2p network and does not wait for pool
// reorganization and internal event propagation.
func (pool *LegacyPool) AddRemotes(txs []*types.Transaction) []error {
	return pool.Add(txs, false)
}

// addRemote enqueues a single transaction into the pool if it is valid. This is a convenience
// wrapper around AddRemotes.
func (pool *LegacyPool) addRemote(tx *types.Transaction) error {
	return pool.AddRemotes([]*types.Transaction{tx})[0]
}

// AddRemotesSync is like AddRemotes, but waits for pool reorganization. Tests use this method.
func (pool *LegacyPool) addRemotesSync(txs []*types.Transaction) []error {
	return pool.Add(txs, true)
}

// This is like AddRemotes with a single transaction, but waits for pool reorganization. Tests use this method.
func (pool *LegacyPool) addRemoteSync(tx *types.Transaction) error {
	return pool.Add([]*types.Transaction{tx}, true)[0]
}

// Add enqueues a batch of transactions into the pool if they are valid.
//
// Note, if sync is set the method will block until all internal maintenance
// related to the add is finished. Only use this during tests for determinism.
func (pool *LegacyPool) Add(txs []*types.Transaction, sync bool) []error {
	// Filter out known ones without obtaining the pool lock or recovering signatures
	var (
		hasValid bool
		errs     = make([]error, len(txs))
	)
	for i, tx := range txs {
		// If the transaction is known, pre-set the error slot
		if pool.all.Get(tx.Hash()) != nil {
			errs[i] = txpool.ErrAlreadyKnown
			knownTxMeter.Mark(1)
			continue
		}
		// Exclude transactions with basic errors, e.g invalid signatures and
		// insufficient intrinsic gas as soon as possible and cache senders
		// in transactions before obtaining lock
		if err := pool.ValidateTxBasics(tx); err != nil {
			errs[i] = err
			invalidTxMeter.Mark(1)
			continue
		}
		hasValid = true
	}
	if !hasValid {
		return errs
	}

	// While holding the pool lock, process all txs and let addTxsLocked
	// populate errs in-place for those that passed the basic prechecks.
	pool.mu.Lock()
	dirtyAddrs := pool.addTxsLocked(txs, errs, true)
	pool.mu.Unlock()

	// Reorg the pool internals if needed and return
	done := pool.requestPromoteExecutables(dirtyAddrs)
	if sync {
		<-done
	}
	return errs
}

// addTxsLocked attempts to queue a batch of transactions if they are valid.
// The transaction pool lock must be held.
// Sets the error for each tx, and the set of accounts that might became promotable.
// We only try to add txs that have no error set in the errs slice.
// If adding the transaction returns an error, we set the error in the errs slice.
// Requires len(txs) == len(errs).
//
// enforceQueueLimit applies the per-account queue bound at admission.
// Reinjected reorg transactions bypass it so a reorg cannot reject its own
// transactions. The global bound and the promotion step can still drop them.
func (pool *LegacyPool) addTxsLocked(txs []*types.Transaction, errs []error, enforceQueueLimit bool) *accountSet {
	var (
		dirty = newAccountSet(pool.signer)
		valid int64
	)
	// A batch is decided as a whole: a gap filler delivered after the
	// transactions above the gap still makes them executable, so admission and
	// trimming must not judge the intermediate queue the batch passes through.
	// ahead holds the nonces of a sender with a candidate still to be inserted;
	// unfilled holds the nonces of the batch minus the ones that entered the
	// pool, which is what the final recheck judges the batch by.
	var (
		relied   map[common.Address]bool
		ahead    map[common.Address]map[uint64]int
		unfilled map[common.Address]map[uint64]struct{}
		start    map[common.Address]uint64
		last     map[common.Address]*types.Transaction
		inserted map[common.Hash]int
		runLimit map[common.Address]uint64
		runEnd   map[common.Address]uint64
		senders  []common.Address
	)
	if enforceQueueLimit {
		relied = make(map[common.Address]bool)
		ahead = make(map[common.Address]map[uint64]int)
		unfilled = make(map[common.Address]map[uint64]struct{})
		start = make(map[common.Address]uint64)
		last = make(map[common.Address]*types.Transaction)
		inserted = make(map[common.Hash]int)
		runLimit = make(map[common.Address]uint64)
		runEnd = make(map[common.Address]uint64)
		for i, tx := range txs {
			if errs[i] != nil {
				continue
			}
			from, _ := types.Sender(pool.signer, tx)
			set, ok := ahead[from]
			if !ok {
				set = make(map[uint64]int)
				ahead[from] = set
				unfilled[from] = make(map[uint64]struct{})
				start[from] = pool.pendingNonces.get(from)
				senders = append(senders, from)
			}
			set[tx.Nonce()]++
			unfilled[from][tx.Nonce()] = struct{}{}
		}
	}
	// dropAhead ends one candidate's claim on its nonce. The nonce keeps
	// justifying the transactions above it only until the batch has no candidate
	// left for it, so a replacement arriving later still counts.
	dropAhead := func(from common.Address, nonce uint64) {
		set := ahead[from]
		if set[nonce] <= 1 {
			delete(set, nonce)
			return
		}
		set[nonce]--
	}
	// revoke reports every transaction this batch inserted and a trim then
	// withdrew: a nil error told the submitter it was pooled, and the remote
	// fetcher treats it as delivered. The trim takes the highest gapped nonces,
	// so in a batch that arrived out of order the victims can be any accepted
	// transaction, not just the last one. A victim an earlier call admitted is
	// left alone: this batch is not the one that accepted it.
	revoke := func(from common.Address, evicted types.Transactions) {
		for _, tx := range evicted {
			idx, ok := inserted[tx.Hash()]
			if !ok {
				continue
			}
			errs[idx] = pool.futureQueueLimitError(from)
			queuedAdmissionMeter.Mark(1)
			valid--
		}
	}
	// settleEvicted withdraws a sender's projected admissions when a global
	// eviction removed a transaction their executable run was built on. The run
	// starts at the pending nonce the batch observed, so an eviction below its
	// end, including a pending transaction below the start, leaves the
	// projection stale. Without settling it, the projection outlives the filler
	// it assumed, and a later candidate uses the inflated queue to evict the
	// projected transaction itself. A nonce the batch still has a candidate for
	// is not lost: that candidate keeps the projection supported until it
	// either lands or fails, and the failure path settles the admissions that
	// leaned on it. The record is kept after settling so a later eviction in
	// the same run settles again instead of outliving the first one.
	settleEvicted := func(victim *types.Transaction) {
		sender, _ := types.Sender(pool.signer, victim)
		nonce := victim.Nonce()
		if nonce >= runLimit[sender] || ahead[sender][nonce] > 0 {
			return
		}
		if t := last[sender]; t != nil && pool.all.Get(t.Hash()) == nil {
			last[sender] = nil
		}
		// Keep the transaction the batch admitted last, as the interim trim
		// does: evicting the earlier admissions is enough to restore the
		// bound, and the submitter of the last one was just told it landed.
		revoke(sender, pool.trimFutureQueue(sender, last[sender], ahead[sender]))
	}
	for i, tx := range txs {
		if errs[i] != nil {
			continue
		}
		from, _ := types.Sender(pool.signer, tx)
		var (
			projected bool
			end       uint64
		)
		if enforceQueueLimit {
			var err error
			projected, end, err = pool.admitFutureTx(tx, ahead[from])
			if err != nil {
				// This nonce will not be delivered by the batch, so it must stop
				// justifying the transactions above it. If it was the last
				// candidate for a filler an earlier admission relied on, settle
				// that projection before the next candidate judges the queue.
				dropAhead(from, tx.Nonce())
				if ahead[from][tx.Nonce()] == 0 && relied[from] {
					revoke(from, pool.trimFutureQueue(from, nil, ahead[from]))
				}
				// Admission runs before the stateful validation add performs, so
				// a transaction that can never be accepted would surface as a
				// temporary capacity error: the local tracker journals those and
				// the submitting RPC reports success. Validate the rejected
				// candidate and let its own error win; only a valid transaction
				// is refused for lack of room.
				if verr := pool.validateTx(tx); verr != nil {
					log.Trace("Discarding invalid transaction", "hash", tx.Hash(), "err", verr)
					invalidTxMeter.Mark(1)
					errs[i] = verr
					continue
				}
				queuedAdmissionMeter.Mark(1)
				errs[i] = err
				continue
			}
		}
		replaced, evicted, err := pool.add(tx)
		errs[i] = err
		if enforceQueueLimit {
			if err == nil {
				// The transaction is in the pool now, so the admission it
				// leaned on did take effect. Register both, and the projection
				// the admission relied on, before the insertion's own global
				// victims are settled: a settlement that withdraws this very
				// transaction has to be reported back, and the final recheck
				// has to judge the batch by the queue that really landed. A
				// failed insertion registers nothing: its projection never
				// entered the pool, and settling it would trim transactions an
				// earlier call accepted.
				dropAhead(from, tx.Nonce())
				delete(unfilled[from], tx.Nonce())
				last[from] = tx
				inserted[tx.Hash()] = i
				runEnd[from] = end
				// The settlement below judges any eviction inside the run the
				// admission was based on, including a run the batch did not
				// have to extend. Record it whether or not it leaned on ahead.
				if end > runLimit[from] {
					runLimit[from] = end
				}
				if projected {
					relied[from] = true
				}
				// Count the insertion before settling: revoke discounts a
				// withdrawal through valid, and this transaction is already in
				// the pool when the settlement runs.
				valid++
			} else {
				// Same as an admission rejection: the nonce never entered the
				// pool, so the rest of the batch cannot lean on it. Admitting a
				// later transaction on its behalf would make room in a globally
				// full pool by evicting another sender's transaction, only for
				// the final recheck to revoke the admission.
				dropAhead(from, tx.Nonce())
			}
			// A globally full pool may have discarded a transaction the
			// admission of this sender projected as executable. The projection
			// is stale now: settle it before the next candidate judges the
			// queue, or the inflated length would let that candidate evict the
			// projected transaction itself. A victim this batch inserted must
			// be reported as rejected instead of vanishing with a nil error.
			for _, victim := range evicted {
				victimSender, _ := types.Sender(pool.signer, victim)
				revoke(victimSender, types.Transactions{victim})
				settleEvicted(victim)
			}
		}
		if err != nil {
			if enforceQueueLimit {
				// Once the batch has no candidate left for the failed nonce,
				// nothing justifies the admissions that leaned on it: settle
				// them before the next admission judges the queue, or a
				// speculative entry kept alive by the failure would let a later
				// transaction evict a queued one and then be withdrawn itself.
				// Only an admission that leaned on the batch projection is at
				// stake: without one, the failed submission says nothing about
				// the queue, and trimming it would withdraw transactions an
				// earlier call accepted.
				if ahead[from][tx.Nonce()] == 0 && relied[from] {
					revoke(from, pool.trimFutureQueue(from, nil, ahead[from]))
				}
			}
			continue
		}
		// Trim only after the new transaction has been inserted: a rejected
		// insertion must leave the queue untouched. The insertion itself may
		// have dropped queued transactions while making room in a globally full
		// pool, including the executable prefix the admission decision relied
		// on, so the bound is enforced again on the resulting queue. Promotion
		// drops the highest queued nonces, so trimming from the top keeps the
		// admission bound and the promote-time trim in agreement. The incoming
		// transaction is never a victim: admission accepted it, so reporting a
		// later rejection would contradict that decision. Transactions accepted
		// earlier are evicted instead, which is the deliberate tradeoff for an
		// account whose transactions arrive out of order; it is only traced,
		// never reported to that submitter.
		if enforceQueueLimit {
			if errs[i] != nil {
				// The settlement withdrew the transaction that was just
				// inserted; its submitter must not be told it was accepted.
				continue
			}
			// The trim below protects the executable run the batch still has a
			// candidate for. A later failure of that candidate has to settle
			// the account even when this admission itself did not lean on it.
			if len(ahead[from]) > 0 {
				relied[from] = true
			}
			revoke(from, pool.trimFutureQueue(from, tx, ahead[from]))
		} else {
			valid++
		}
		if !replaced {
			dirty.addTx(tx)
		}
	}
	if enforceQueueLimit {
		// The batch may have failed to deliver a gap filler an admission relied
		// on, or a globally full pool may have discarded queued transactions
		// after the last insertion. Re-check every sender on the queue the batch
		// produced.
		for _, from := range senders {
			protect := last[from]
			if protect == nil {
				continue
			}
			// A gap filler that never made it into the pool breaks the promise
			// the admission made: the batch no longer completes the run it was
			// admitted for, so the last transaction is not protected either. A
			// nonce the account still covers through another transaction, such
			// as the original of a failed replacement, did not leave a gap and
			// keeps the protection. Only a failure inside the run the admission
			// actually projected counts: a nonce beyond an already missing gap
			// never made the transaction executable, so its own failure says
			// nothing about the protection.
			for nonce := range unfilled[from] {
				if nonce >= start[from] && nonce < runEnd[from] && !pool.nonceCovered(from, nonce) {
					protect = nil
					break
				}
			}
			revoke(from, pool.trimFutureQueue(from, protect, nil))
		}
	}
	validTxMeter.Mark(valid)
	return dirty
}

// trimFutureQueue evicts the highest gapped queued transactions until the
// account's future queue is back within AccountQueue, returning the removed
// transactions. Transactions that are part of the executable run, transactions
// the rest of the batch will make executable, and protect are never victims.
// The run is promoted right after the batch and frees its slots, so only the
// part of the queue the run does not cover counts against the bound.
func (pool *LegacyPool) trimFutureQueue(from common.Address, protect *types.Transaction, ahead map[uint64]int) types.Transactions {
	// Must run before selecting victims: a queued transaction sharing a nonce
	// with a pending one would otherwise be counted against the bound.
	pool.pruneStaleQueued(from)
	list, ok := pool.queue.get(from)
	if !ok {
		return nil
	}
	// Nothing is evicted unless the gapped part exceeds the bound. Checking
	// that before the lookahead keeps a batch that only grows the executable
	// run from walking the rest of the batch on every insertion.
	if !pool.futureQueueOverLimit(from) {
		return nil
	}
	next := pool.pendingNonces.get(from)
	runEnd, covered := pool.runEndWith(list, next, ahead)
	// Only the part of the queue the run does not cover counts against the
	// bound. Run entries are never victims, which also keeps a batch whose head
	// nonce arrives last from building a snapshot only to skip it.
	excess := list.Len() - covered - int(pool.config.AccountQueue)
	if excess <= 0 {
		return nil
	}
	var (
		victims types.Transactions
		evicted types.Transactions
		index   int
	)
	for excess > 0 {
		if victims == nil {
			// Select every victim from one ordered snapshot: removing the batch
			// at the end rebuilds the nonce heap once, and the queue only
			// shrinks here while the victims stay above the executable prefix.
			victims = list.Flatten()
			index = len(victims)
		}
		var victim *types.Transaction
		for index > 0 {
			index--
			candidate := victims[index]
			if nonce := candidate.Nonce(); nonce >= next && nonce < runEnd {
				continue
			}
			if protect != nil && candidate.Hash() == protect.Hash() {
				// Admission accepted the incoming transaction, so this trim
				// must not reject it. A globally full pool may have just
				// discarded the executable prefix the admission decision relied
				// on, which puts the queue over the bound again; evicting
				// transactions accepted earlier keeps the admission promise. A
				// replacement does not consume a new slot either, so it is
				// protected for the same reason.
				continue
			}
			victim = candidate
			break
		}
		if victim == nil {
			break
		}
		log.Trace("Removing over-limit queued transaction", "hash", victim.Hash(), "nonce", victim.Nonce(), "queued", list.Len())
		evicted = append(evicted, victim)
		excess--
	}
	if len(evicted) > 0 {
		pool.removeQueuedTxs(from, evicted)
		queuedAdmissionTrimMeter.Mark(int64(len(evicted)))
	}
	return evicted
}

// futureQueueLimitError reports the admission capacity error for an account,
// including the queue length the trim left behind.
func (pool *LegacyPool) futureQueueLimitError(from common.Address) error {
	queued := 0
	if list, ok := pool.queue.get(from); ok {
		queued = list.Len()
	}
	return fmt.Errorf("%w: queued %d txs", txpool.ErrAccountLimitExceeded, queued)
}

// nonceCovered reports whether the account already has a transaction at the
// nonce, either pending or in the future queue. A batch candidate that failed
// to enter the pool left no gap if another transaction covers its nonce.
func (pool *LegacyPool) nonceCovered(from common.Address, nonce uint64) bool {
	if nonce < pool.pendingNonces.get(from) {
		return true
	}
	list, ok := pool.queue.get(from)
	return ok && list.Contains(nonce)
}

// Status returns the status (unknown/pending/queued) of a batch of transactions
// identified by their hashes.
func (pool *LegacyPool) Status(hash common.Hash) txpool.TxStatus {
	tx := pool.get(hash)
	if tx == nil {
		return txpool.TxStatusUnknown
	}
	from, _ := types.Sender(pool.signer, tx) // already validated

	pool.mu.RLock()
	defer pool.mu.RUnlock()

	if txList := pool.pending[from]; txList != nil && txList.txs.items[tx.Nonce()] != nil {
		return txpool.TxStatusPending
	} else if txList, ok := pool.queue.get(from); ok && txList.txs.items[tx.Nonce()] != nil {
		return txpool.TxStatusQueued
	}
	return txpool.TxStatusUnknown
}

// Get returns a transaction if it is contained in the pool and nil otherwise.
func (pool *LegacyPool) Get(hash common.Hash) *types.Transaction {
	return pool.get(hash)
}

// get returns a transaction if it is contained in the pool and nil otherwise.
func (pool *LegacyPool) get(hash common.Hash) *types.Transaction {
	return pool.all.Get(hash)
}

type ownerReserver interface {
	Owns(common.Address) bool
}

func (pool *LegacyPool) releaseReservation(addr common.Address) {
	if ownerAware, ok := pool.reserver.(ownerReserver); ok {
		if !ownerAware.Owns(addr) {
			return
		}
	}
	_ = pool.reserver.Release(addr)
}

// Has returns an indicator whether txpool has a transaction cached with the
// given hash.
func (pool *LegacyPool) Has(hash common.Hash) bool {
	return pool.all.Get(hash) != nil
}

// removeTx removes a single transaction from the queue, moving all subsequent
// transactions back to the future queue.
//
// If unreserve is false, the account will not be relinquished to the main txpool
// even if there are no more references to it. This is used to handle a race when
// a tx being added, and it evicts a previously scheduled tx from the same account,
// which could lead to a premature release of the lock.
//
// Returns the number of transactions removed from the pending queue.
func (pool *LegacyPool) removeTx(hash common.Hash, outofbound bool, unreserve bool) int {
	// Fetch the transaction we wish to delete
	tx := pool.all.Get(hash)
	if tx == nil {
		return 0
	}
	addr, _ := types.Sender(pool.signer, tx) // already validated during insertion

	// If after deletion there are no more transactions belonging to this account,
	// relinquish the address reservation. It's a bit convoluted do this, via a
	// defer, but it's safer vs. the many return pathways.
	if unreserve {
		defer func() {
			var (
				_, hasPending = pool.pending[addr]
				_, hasQueued  = pool.queue.get(addr)
			)
			if !hasPending && !hasQueued {
				pool.releaseReservation(addr)
			}
		}()
	}
	// Remove it from the list of known transactions
	pool.all.Remove(hash)
	if outofbound {
		pool.priced.Removed(1)
	}
	// Remove the transaction from the pending lists and reset the account nonce
	if pending := pool.pending[addr]; pending != nil {
		if removed, invalids := pending.Remove(tx); removed {
			// If no more pending transactions are left, remove the list
			if pending.Empty() {
				delete(pool.pending, addr)
				pendingAddrsGauge.Dec(1)
			}
			// Postpone any invalidated transactions
			for _, tx := range invalids {
				// Internal shuffle shouldn't touch the lookup set.
				pool.enqueueTx(tx.Hash(), tx, false)
			}
			// Update the account nonce if needed
			pool.pendingNonces.setIfLower(addr, tx.Nonce())
			// Reduce the pending counter
			pendingGauge.Dec(int64(1 + len(invalids)))
			return 1 + len(invalids)
		}
	}
	// Transaction is in the future queue
	pool.queue.remove(addr, tx)
	return 0
}

// removeQueuedTxs drops queued transactions of one account in one pass,
// rebuilding the nonce heap once instead of scanning it per transaction.
func (pool *LegacyPool) removeQueuedTxs(addr common.Address, txs types.Transactions) {
	removed := pool.queue.removeTxs(addr, txs)
	for _, tx := range removed {
		pool.all.Remove(tx.Hash())
		pool.priced.Removed(1)
	}
	if _, hasPending := pool.pending[addr]; !hasPending {
		if _, hasQueued := pool.queue.get(addr); !hasQueued {
			pool.releaseReservation(addr)
		}
	}
}

// requestReset requests a pool reset to the new head block.
// The returned channel is closed when the reset has occurred.
func (pool *LegacyPool) requestReset(oldHead *types.Header, newHead *types.Header) chan struct{} {
	select {
	case pool.reqResetCh <- &txpoolResetRequest{oldHead, newHead}:
		return <-pool.reorgDoneCh
	case <-pool.reorgShutdownCh:
		return pool.reorgShutdownCh
	}
}

// requestPromoteExecutables requests transaction promotion checks for the given addresses.
// The returned channel is closed when the promotion checks have occurred.
func (pool *LegacyPool) requestPromoteExecutables(set *accountSet) chan struct{} {
	select {
	case pool.reqPromoteCh <- set:
		return <-pool.reorgDoneCh
	case <-pool.reorgShutdownCh:
		return pool.reorgShutdownCh
	}
}

// queueTxEvent enqueues a transaction event to be sent in the next reorg run.
func (pool *LegacyPool) queueTxEvent(tx *types.Transaction) {
	select {
	case pool.queueTxEventCh <- tx:
	case <-pool.reorgShutdownCh:
	}
}

// scheduleReorgLoop schedules runs of reset and promoteExecutables. Code above should not
// call those methods directly, but request them being run using requestReset and
// requestPromoteExecutables instead.
func (pool *LegacyPool) scheduleReorgLoop() {
	var (
		curDone       chan struct{} // non-nil while runReorg is active
		nextDone      = make(chan struct{})
		launchNextRun bool
		reset         *txpoolResetRequest
		dirtyAccounts *accountSet
		queuedEvents  = make(map[common.Address]*SortedMap)
	)
	for {
		// Launch next background reorg if needed
		if curDone == nil && launchNextRun {
			// Run the background reorg and announcements
			go pool.runReorg(nextDone, reset, dirtyAccounts, queuedEvents)

			// Prepare everything for the next round of reorg
			curDone, nextDone = nextDone, make(chan struct{})
			launchNextRun = false

			reset, dirtyAccounts = nil, nil
			queuedEvents = make(map[common.Address]*SortedMap)
		}

		select {
		case req := <-pool.reqResetCh:
			// Reset request: update head if request is already pending.
			if reset == nil {
				reset = req
			} else {
				reset.newHead = req.newHead
			}
			launchNextRun = true
			pool.reorgDoneCh <- nextDone

		case req := <-pool.reqPromoteCh:
			// Promote request: update address set if request is already pending.
			if dirtyAccounts == nil {
				dirtyAccounts = req
			} else {
				dirtyAccounts.merge(req)
			}
			launchNextRun = true
			pool.reorgDoneCh <- nextDone

		case tx := <-pool.queueTxEventCh:
			// Queue up the event, but don't schedule a reorg. It's up to the caller to
			// request one later if they want the events sent.
			addr, _ := types.Sender(pool.signer, tx)
			if _, ok := queuedEvents[addr]; !ok {
				queuedEvents[addr] = NewSortedMap()
			}
			queuedEvents[addr].Put(tx)

		case <-curDone:
			curDone = nil

		case <-pool.reorgShutdownCh:
			// Wait for current run to finish.
			if curDone != nil {
				<-curDone
			}
			close(nextDone)
			return
		}
	}
}

// runReorg runs reset and promoteExecutables on behalf of scheduleReorgLoop.
func (pool *LegacyPool) runReorg(done chan struct{}, reset *txpoolResetRequest, dirtyAccounts *accountSet, events map[common.Address]*SortedMap) {
	defer func(t0 time.Time) {
		reorgDurationTimer.Update(time.Since(t0))
	}(time.Now())
	defer close(done)

	var (
		promoteAddrs []common.Address
		moved        bool // whether a reset moved the pool to the requested head
	)
	if dirtyAccounts != nil && reset == nil {
		// Only dirty accounts need to be promoted, unless we're resetting.
		// For resets, all addresses in the tx queue will be promoted and
		// the flatten operation can be avoided.
		promoteAddrs = dirtyAccounts.flatten()
	}
	pool.mu.Lock()
	if reset != nil {
		// Key the Osaka gas-cap discard off the heads the pool actually lands on:
		// an aborted reset never reaches the requested heads, and the reorg loop
		// coalesces pending resets by replacing only the new head, so the old
		// head goes stale. Keying off the requested heads would drop transactions
		// still valid under the head the pool remains on. This deliberately
		// diverges from upstream geth, which keys the discard off the requested
		// heads.
		oldPoolHead := pool.currentHead.Load()

		// Reset from the old head to the new, rescheduling any reorged transactions
		moved = pool.reset(reset.oldHead, reset.newHead)
		newPoolHead := pool.currentHead.Load()

		// Discard transactions above the gas cap that applies at the head the
		// pool actually landed on, whenever the move tightens it: entering
		// Osaka-only activates the EIP-7825 cap, entering Amsterdam activates
		// the EIP-8037 total cap, and falling back from Amsterdam to an
		// Osaka-only head restores the EIP-7825 cap. Moves between heads under
		// the same cap keep their transactions.
		if newPoolHead != nil && oldPoolHead != nil {
			var limit uint64
			switch {
			case pool.chainconfig.IsAmsterdam(newPoolHead.Number) && !pool.chainconfig.IsAmsterdam(oldPoolHead.Number):
				limit = params.MaxTxTotalGas
			case pool.chainconfig.IsOsaka(newPoolHead.Number) && !pool.chainconfig.IsAmsterdam(newPoolHead.Number) &&
				(!pool.chainconfig.IsOsaka(oldPoolHead.Number) || pool.chainconfig.IsAmsterdam(oldPoolHead.Number)):
				limit = params.MaxTxGas
			}
			if limit != 0 {
				pool.dropWhere(func(tx *types.Transaction) bool {
					return tx.Gas() <= limit
				}, "gas-limit-cap")
			}
		}

		// Discard transactions a gas schedule fork priced out of the pool. Sweeping
		// must precede promoteExecutables, which does not check price and would
		// otherwise pull them back into pending.
		if floor, previous := pool.raisedGasPriceFloor(oldPoolHead, newPoolHead); floor != nil {
			if dropped := pool.sweepUnderpriced(floor); dropped > 0 {
				belowFloorMeter.Mark(int64(dropped))
				log.Info("Dropped transactions below raised gas price floor", "dropped", dropped, "floor", floor, "previous", previous)
			}
		}
		// Nonces were reset, discard any events that became stale. Skip it when
		// the reset was aborted: pendingNonces still holds the pool's virtual
		// nonces, so pruning would drop events for pending replacements.
		if moved {
			for addr := range events {
				events[addr].Forward(pool.pendingNonces.get(addr))
				if events[addr].Len() == 0 {
					delete(events, addr)
				}
			}
		}
		// Reset needs promote for all addresses
		promoteAddrs = pool.queue.addresses()
	}
	// Check for pending transactions for every account that sent new ones
	promoted := pool.promoteExecutables(promoteAddrs)

	// If a new block appeared, validate the pool of pending transactions. This will
	// remove any transaction that has been included in the block or was invalidated
	// because of another transaction (e.g. higher gas price). Skip it when the
	// reset was aborted: the pool is still on its previous head and state, and
	// repricing for the requested head would put it out of step with them.
	if moved {
		pool.demoteUnexecutables()
		if reset.newHead != nil {
			nextNumber := new(big.Int).Add(reset.newHead.Number, common.Big1)
			if pool.chainconfig.IsEIP1559(nextNumber) {
				pendingBaseFee := eip1559.CalcBaseFeeForBlockNumber(pool.chainconfig, nextNumber)
				pool.priced.SetBaseFee(pendingBaseFee)
			} else {
				pool.priced.Reheap()
			}
		}
		// Update all accounts to the latest known pending nonce
		nonces := make(map[common.Address]uint64, len(pool.pending))
		for addr, list := range pool.pending {
			highestPending := list.LastElement()
			nonces[addr] = highestPending.Nonce() + 1
		}
		pool.pendingNonces.setAll(nonces)
	}
	// Ensure pool.queue and pool.pending sizes stay within the configured limits.
	pool.truncatePending()
	pool.truncateQueue()

	dropBetweenReorgHistogram.Update(int64(pool.changesSinceReorg))
	pool.changesSinceReorg = 0 // Reset change counter
	pool.mu.Unlock()

	// Notify subsystems for newly added transactions
	for _, tx := range promoted {
		addr, _ := types.Sender(pool.signer, tx)
		if _, ok := events[addr]; !ok {
			events[addr] = NewSortedMap()
		}
		events[addr].Put(tx)
	}
	var txs []*types.Transaction
	for _, set := range events {
		for _, tx := range set.Flatten() {
			// A transaction promoted or queued for announcement may have left
			// the pool since: through the Osaka gas-cap discard or the
			// gas-schedule sweep, demoteUnexecutables, truncatePending or
			// truncateQueue in this run, or any removal (a replacement, a
			// lifetime eviction) after the pool lock was released. Announcing it
			// would make peers mark the hash as known, so an identical
			// re-submission would not be relayed to them later.
			if pool.all.Get(tx.Hash()) != nil {
				txs = append(txs, tx)
			}
		}
	}
	if len(txs) > 0 {
		pool.txFeed.Send(core.NewTxsEvent{Txs: txs})
	}
}

// reset retrieves the current state of the blockchain and ensures the content
// of the transaction pool is valid with regard to the chain state. It reports
// whether the pool moved to newHead; on false the pool stays on its previous
// head and state.
func (pool *LegacyPool) reset(oldHead, newHead *types.Header) bool {
	// If we're reorging an old state, reinject all dropped transactions
	var reinject types.Transactions

	if oldHead != nil && oldHead.Hash() != newHead.ParentHash {
		// If the reorg is too deep, avoid doing it (will happen during fast sync)
		oldNum := oldHead.Number.Uint64()
		newNum := newHead.Number.Uint64()

		if depth := uint64(math.Abs(float64(oldNum) - float64(newNum))); depth > 64 {
			log.Debug("Skipping deep transaction reorg", "depth", depth)
		} else {
			// Reorg seems shallow enough to pull in all transactions into memory
			var (
				rem = pool.chain.GetBlock(oldHead.Hash(), oldHead.Number.Uint64())
				add = pool.chain.GetBlock(newHead.Hash(), newHead.Number.Uint64())
			)
			if rem == nil {
				// This can happen if a setHead is performed, where we simply discard the old
				// head from the chain.
				// If that is the case, we don't have the lost transactions anymore, and
				// there's nothing to add
				if newNum >= oldNum {
					// If we reorged to a same or higher number, then it's not a case of setHead
					log.Warn("Transaction pool reset with missing old head",
						"old", oldHead.Hash(), "oldnum", oldNum, "new", newHead.Hash(), "newnum", newNum)
					return false
				}
				// If the reorg ended up on a lower number, it's indicative of setHead being the cause
				log.Debug("Skipping transaction reset caused by setHead",
					"old", oldHead.Hash(), "oldnum", oldNum, "new", newHead.Hash(), "newnum", newNum)
				// We still need to update the current state s.th. the lost transactions can be readded by the user
			} else {
				if add == nil {
					// if the new head is nil, it means that something happened between
					// the firing of newhead-event and _now_: most likely a
					// reorg caused by sync-reversion or explicit sethead back to an
					// earlier block.
					log.Warn("Transaction pool reset with missing new head", "number", newHead.Number, "hash", newHead.Hash())
					return false
				}
				var discarded, included types.Transactions
				for rem.NumberU64() > add.NumberU64() {
					discarded = append(discarded, rem.Transactions()...)
					if rem = pool.chain.GetBlock(rem.ParentHash(), rem.NumberU64()-1); rem == nil {
						log.Error("Unrooted old chain seen by tx pool", "block", oldHead.Number, "hash", oldHead.Hash())
						return false
					}
				}
				for add.NumberU64() > rem.NumberU64() {
					included = append(included, add.Transactions()...)
					if add = pool.chain.GetBlock(add.ParentHash(), add.NumberU64()-1); add == nil {
						log.Error("Unrooted new chain seen by tx pool", "block", newHead.Number, "hash", newHead.Hash())
						return false
					}
				}
				for rem.Hash() != add.Hash() {
					discarded = append(discarded, rem.Transactions()...)
					if rem = pool.chain.GetBlock(rem.ParentHash(), rem.NumberU64()-1); rem == nil {
						log.Error("Unrooted old chain seen by tx pool", "block", oldHead.Number, "hash", oldHead.Hash())
						return false
					}
					included = append(included, add.Transactions()...)
					if add = pool.chain.GetBlock(add.ParentHash(), add.NumberU64()-1); add == nil {
						log.Error("Unrooted new chain seen by tx pool", "block", newHead.Number, "hash", newHead.Hash())
						return false
					}
				}
				lost := make([]*types.Transaction, 0, len(discarded))
				for _, tx := range types.TxDifference(discarded, included) {
					if pool.Filter(tx) {
						lost = append(lost, tx)
					}
				}
				reinject = lost
			}
		}
	}
	// Initialize the internal state to the current head
	if newHead == nil {
		newHead = pool.chain.CurrentBlock() // Special case during testing
	}
	statedb, err := pool.chain.StateAt(newHead.Root)
	if err != nil {
		log.Error("Failed to reset txpool state", "err", err)
		return false
	}
	pool.currentHead.Store(newHead)
	pool.currentState = statedb
	pool.trc21FeeCapacity = statedb.GetTRC21FeeCapacityFromStateWithCache(newHead.Root)
	pool.pendingNonces = newNoncer(statedb)

	// Inject any transactions discarded due to reorgs
	log.Debug("Reinjecting stale transactions", "count", len(reinject))
	core.SenderCacher().Recover(pool.signer, reinject)
	pool.addTxsLocked(reinject, make([]error, len(reinject)), false)
	return true
}

// promoteExecutables moves transactions that have become processable from the
// future queue to the set of pending transactions. During this process, all
// invalidated transactions (low nonce, low balance) are deleted.
func (pool *LegacyPool) promoteExecutables(accounts []common.Address) []*types.Transaction {
	head := pool.currentHead.Load()
	gasLimit := head.GasLimit
	// Pooled txs can only be included from the next block onwards, so affordability
	// checks below resolve the gas schedule at that height.
	nextNumber := new(big.Int).Add(head.Number, common.Big1)
	promotable, dropped, removedAddresses := pool.queue.promoteExecutables(accounts, gasLimit, pool.currentState, pool.pendingNonces, pool.trc21FeeCapacity, nextNumber, pool.chainconfig)

	// promote all promotable transactions
	promoted := make([]*types.Transaction, 0, len(promotable))
	for _, tx := range promotable {
		// already validated during pool admission
		from, _ := types.Sender(pool.signer, tx)
		if pool.promoteTx(from, tx.Hash(), tx) {
			promoted = append(promoted, tx)
		}
	}

	// remove all removable transactions
	for _, hash := range dropped {
		pool.all.Remove(hash)
	}
	pool.priced.Removed(len(dropped))

	// release all accounts that have no more transactions in the pool
	for _, addr := range removedAddresses {
		_, hasPending := pool.pending[addr]
		if !hasPending {
			pool.releaseReservation(addr)
		}
	}
	return promoted
}

// truncatePending removes transactions from the pending queue if the pool is above the
// pending limit. The algorithm tries to reduce transaction counts by an approximately
// equal number for all for accounts with many pending transactions.
func (pool *LegacyPool) truncatePending() {
	pending := uint64(0)

	// Assemble a spam order to penalize large transactors first
	spammers := prque.New[uint64, common.Address](nil)
	for addr, list := range pool.pending {
		// Only evict transactions from high rollers
		length := uint64(list.Len())
		pending += length
		if length > pool.config.AccountSlots {
			spammers.Push(addr, length)
		}
	}
	if pending <= pool.config.GlobalSlots {
		return
	}
	pendingBeforeCap := pending

	// Gradually drop transactions from offenders
	offenders := []common.Address{}
	for pending > pool.config.GlobalSlots && !spammers.Empty() {
		// Retrieve the next offender
		offender, _ := spammers.Pop()
		offenders = append(offenders, offender)

		// Equalize balances until all the same or below threshold
		if len(offenders) > 1 {
			// Calculate the equalization threshold for all current offenders
			threshold := pool.pending[offender].Len()

			// Iteratively reduce all offenders until below limit or threshold reached
			for pending > pool.config.GlobalSlots && pool.pending[offenders[len(offenders)-2]].Len() > threshold {
				for i := 0; i < len(offenders)-1; i++ {
					list := pool.pending[offenders[i]]

					caps := list.Cap(list.Len() - 1)
					for _, tx := range caps {
						// Drop the transaction from the global pools too
						hash := tx.Hash()
						pool.all.Remove(hash)

						// Update the account nonce to the dropped transaction
						pool.pendingNonces.setIfLower(offenders[i], tx.Nonce())
						log.Trace("Removed fairness-exceeding pending transaction", "hash", hash)
					}
					pool.priced.Removed(len(caps))
					pendingGauge.Dec(int64(len(caps)))
					pending--
				}
			}
		}
	}

	// If still above threshold, reduce to limit or min allowance
	if pending > pool.config.GlobalSlots && len(offenders) > 0 {
		for pending > pool.config.GlobalSlots && uint64(pool.pending[offenders[len(offenders)-1]].Len()) > pool.config.AccountSlots {
			for _, addr := range offenders {
				list := pool.pending[addr]

				caps := list.Cap(list.Len() - 1)
				for _, tx := range caps {
					// Drop the transaction from the global pools too
					hash := tx.Hash()
					pool.all.Remove(hash)

					// Update the account nonce to the dropped transaction
					pool.pendingNonces.setIfLower(addr, tx.Nonce())
					log.Trace("Removed fairness-exceeding pending transaction", "hash", hash)
				}
				pool.priced.Removed(len(caps))
				pendingGauge.Dec(int64(len(caps)))
				pending--
			}
		}
	}
	pendingRateLimitMeter.Mark(int64(pendingBeforeCap - pending))
}

// truncateQueue drops the oldest transactions in the queue if the pool is above the global queue limit.
func (pool *LegacyPool) truncateQueue() {
	removed, removedAddresses := pool.queue.truncate()

	// Remove all removable transactions from the lookup and global price list
	for _, hash := range removed {
		pool.all.Remove(hash)
	}
	pool.priced.Removed(len(removed))

	for _, addr := range removedAddresses {
		_, hasPending := pool.pending[addr]
		if !hasPending {
			pool.releaseReservation(addr)
		}
	}
}

// demoteUnexecutables removes invalid and processed transactions from the pools
// executable/pending queue and any subsequent transactions that become unexecutable
// are moved back into the future queue.
//
// Note: transactions are not marked as removed in the priced list because re-heaping
// is always explicitly triggered by SetBaseFee and it would be unnecessary and wasteful
// to trigger a re-heap is this function
func (pool *LegacyPool) demoteUnexecutables() {
	// Iterate over all accounts and demote any non-executable transactions
	head := pool.currentHead.Load()
	gasLimit := head.GasLimit
	// Pending txs can only be included from the next block onwards, so affordability
	// checks below resolve the gas schedule at that height.
	nextNumber := new(big.Int).Add(head.Number, common.Big1)
	for addr, list := range pool.pending {
		nonce := pool.currentState.GetNonce(addr)

		// Drop all transactions that are deemed too old (low nonce)
		olds := list.Forward(nonce)
		for _, tx := range olds {
			hash := tx.Hash()
			pool.all.Remove(hash)
			log.Trace("Removed old pending transaction", "hash", hash)
		}
		// Drop all transactions that are too costly (low balance or out of gas), and queue any invalids back for later
		drops, invalids := list.Filter(pool.currentState.GetBalance(addr), gasLimit, pool.trc21FeeCapacity, nextNumber, pool.chainconfig)
		for _, tx := range drops {
			hash := tx.Hash()
			pool.all.Remove(hash)
			log.Trace("Removed unpayable pending transaction", "hash", hash)
		}
		pendingNofundsMeter.Mark(int64(len(drops)))

		for _, tx := range invalids {
			hash := tx.Hash()
			log.Trace("Demoting pending transaction", "hash", hash)

			// Internal shuffle shouldn't touch the lookup set.
			pool.enqueueTx(hash, tx, false)
		}
		pool.priced.Removed(len(olds) + len(drops))
		pendingGauge.Dec(int64(len(olds) + len(drops) + len(invalids)))

		// If there's a gap in front, alert (should never happen) and postpone all transactions
		if list.Len() > 0 && list.txs.Get(nonce) == nil {
			gapped := list.Cap(0)
			for _, tx := range gapped {
				hash := tx.Hash()
				log.Warn("Demoting invalidated transaction", "hash", hash)

				// Internal shuffle shouldn't touch the lookup set.
				pool.enqueueTx(hash, tx, false)
			}
			pendingGauge.Dec(int64(len(gapped)))
		}
		// Delete the entire pending entry if it became empty.
		if list.Empty() {
			delete(pool.pending, addr)
			pendingAddrsGauge.Dec(1)
			if _, ok := pool.queue.get(addr); !ok {
				pool.releaseReservation(addr)
			}
		}
	}
}

// raisedGasPriceFloor returns the minimum gas price of the block pending on top
// of newHead when moving there raises it, plus the floor it replaces; nil
// otherwise. The nil-number guard is defensive.
func (pool *LegacyPool) raisedGasPriceFloor(oldHead, newHead *types.Header) (raised, previous *big.Int) {
	if oldHead == nil || newHead == nil || oldHead.Number == nil || newHead.Number == nil {
		return nil, nil
	}
	next := params.GetMinGasPrice(new(big.Int).Add(newHead.Number, common.Big1), pool.chainconfig)
	prev := params.GetMinGasPrice(new(big.Int).Add(oldHead.Number, common.Big1), pool.chainconfig)
	if next.Cmp(prev) <= 0 {
		return nil, nil
	}
	return next, prev
}

// sweepUnderpriced drops every pooled transaction priced below the pool floor,
// returning how many were dropped. A nil floor sweeps nothing.
//
// A gas schedule fork raises the floor above transactions admitted under the
// previous tier; they can no longer be mined, yet keeping them pending would
// leave pendingNonces pointing past them. The queue is swept too because
// promoteExecutables does not check price and would promote them straight back
// into pending. Special transactions are exempt exactly as during admission.
//
// The count is not split between the pending list and the queue: removing a
// pending transaction demotes its successors into the queue, so which of the two
// a given transaction is taken out of depends on the order the sweep reaches
// them in, and that order comes out of a map range.
func (pool *LegacyPool) sweepUnderpriced(minGasPrice *big.Int) int {
	if minGasPrice == nil {
		return 0
	}
	return pool.dropWhere(func(tx *types.Transaction) bool {
		return tx.IsSpecialTransaction() || tx.GasPriceIntCmp(minGasPrice) >= 0
	}, "below-gas-price-floor")
}

// dropWhere removes every pooled transaction the keep predicate rejects,
// returning how many were dropped. reason lands in the per-transaction trace
// log, so a transaction disappearing from the pool can be traced back to the
// rule that removed it.
//
// The hashes to drop are collected before anything is removed: removeTx takes
// the write lock of the lookup set, which the range below holds for reading.
// The price heap is charged once for the whole batch rather than once per
// removal, so it reheaps at most once instead of part way through, the way
// SetGasTip charges its own. Hashes already gone by their turn are skipped and
// left out of the count.
func (pool *LegacyPool) dropWhere(keep func(tx *types.Transaction) bool, reason string) int {
	var hashes []common.Hash
	pool.all.Range(func(hash common.Hash, tx *types.Transaction) bool {
		if !keep(tx) {
			hashes = append(hashes, hash)
		}
		return true
	})

	dropped := 0
	for _, hash := range hashes {
		if pool.all.Get(hash) == nil {
			continue
		}
		pool.removeTx(hash, false, true)
		log.Trace("Dropped pooled transaction", "hash", hash, "reason", reason)
		dropped++
	}
	pool.priced.Removed(dropped)
	return dropped
}

// SetSigner sets the function to identify signer addresses.
func (pool *LegacyPool) SetSigner(f func(address common.Address) bool) {
	pool.isSigner = f
}

// IsSigner checks if the given address is a signer.
func (pool *LegacyPool) IsSigner(addr common.Address) bool {
	return pool.isSigner != nil && pool.isSigner(addr)
}

// accountSet is simply a set of addresses to check for existence, and a signer
// capable of deriving addresses from transactions.
type accountSet struct {
	accounts map[common.Address]struct{}
	signer   types.Signer
	cache    *[]common.Address
}

// newAccountSet creates a new address set with an associated signer for sender
// derivations.
func newAccountSet(signer types.Signer, addrs ...common.Address) *accountSet {
	as := &accountSet{
		accounts: make(map[common.Address]struct{}, len(addrs)),
		signer:   signer,
	}
	for _, addr := range addrs {
		as.add(addr)
	}
	return as
}

// add inserts a new address into the set to track.
func (as *accountSet) add(addr common.Address) {
	as.accounts[addr] = struct{}{}
	as.cache = nil
}

// addTx adds the sender of tx into the set.
func (as *accountSet) addTx(tx *types.Transaction) {
	if addr, err := types.Sender(as.signer, tx); err == nil {
		as.add(addr)
	}
}

// flatten returns the list of addresses within this set, also caching it for later
// reuse. The returned slice should not be changed!
func (as *accountSet) flatten() []common.Address {
	if as.cache == nil {
		accounts := slices.Collect(maps.Keys(as.accounts))
		as.cache = &accounts
	}
	return *as.cache
}

// merge adds all addresses from the 'other' set into 'as'.
func (as *accountSet) merge(other *accountSet) {
	maps.Copy(as.accounts, other.accounts)
	as.cache = nil
}

// lookup is used internally by LegacyPool to track transactions while allowing
// lookup without mutex contention.
//
// Note, although this type is properly protected against concurrent access, it
// is **not** a type that should ever be mutated or even exposed outside of the
// transaction pool, since its internal state is tightly coupled with the pools
// internal mechanisms. The sole purpose of the type is to permit out-of-bound
// peeking into the pool in LegacyPool.Get without having to acquire the widely scoped
// LegacyPool.mu mutex.
type lookup struct {
	slots int
	lock  sync.RWMutex
	txs   map[common.Hash]*types.Transaction

	auths map[common.Address][]common.Hash // All accounts with a pooled authorization
}

// newLookup returns a new lookup structure.
func newLookup() *lookup {
	return &lookup{
		txs:   make(map[common.Hash]*types.Transaction),
		auths: make(map[common.Address][]common.Hash),
	}
}

// Range calls f on each key and value present in the map. The callback passed
// should return the indicator whether the iteration needs to be continued.
// Callers need to specify which set (or both) to be iterated.
func (t *lookup) Range(f func(hash common.Hash, tx *types.Transaction) bool) {
	t.lock.RLock()
	defer t.lock.RUnlock()

	for key, value := range t.txs {
		if !f(key, value) {
			return
		}
	}
}

// Get returns a transaction if it exists in the lookup, or nil if not found.
func (t *lookup) Get(hash common.Hash) *types.Transaction {
	t.lock.RLock()
	defer t.lock.RUnlock()

	return t.txs[hash]
}

// Count returns the current number of transactions in the lookup.
func (t *lookup) Count() int {
	t.lock.RLock()
	defer t.lock.RUnlock()

	return len(t.txs)
}

// Slots returns the current number of slots used in the lookup.
func (t *lookup) Slots() int {
	t.lock.RLock()
	defer t.lock.RUnlock()

	return t.slots
}

// Add adds a transaction to the lookup.
func (t *lookup) Add(tx *types.Transaction) {
	t.lock.Lock()
	defer t.lock.Unlock()

	t.slots += numSlots(tx)
	slotsGauge.Update(int64(t.slots))

	t.txs[tx.Hash()] = tx
	t.addAuthorities(tx)
}

// Remove removes a transaction from the lookup.
func (t *lookup) Remove(hash common.Hash) {
	t.lock.Lock()
	defer t.lock.Unlock()

	t.removeAuthorities(hash)
	tx, ok := t.txs[hash]
	if !ok {
		log.Error("No transaction found to be deleted", "hash", hash)
		return
	}
	t.slots -= numSlots(tx)
	slotsGauge.Update(int64(t.slots))

	delete(t.txs, hash)
}

// Clear resets the lookup structure, removing all stored entries.
func (t *lookup) Clear() {
	t.lock.Lock()
	defer t.lock.Unlock()

	t.slots = 0
	t.txs = make(map[common.Hash]*types.Transaction)
	t.auths = make(map[common.Address][]common.Hash)
}

// TxsBelowTip finds all remote transactions below the given tip threshold.
func (t *lookup) TxsBelowTip(threshold *big.Int) types.Transactions {
	found := make(types.Transactions, 0, 128)
	t.Range(func(hash common.Hash, tx *types.Transaction) bool {
		if tx.GasTipCapIntCmp(threshold) < 0 {
			found = append(found, tx)
		}
		return true
	})
	return found
}

// addAuthorities tracks the supplied tx in relation to each authority it
// specifies.
func (t *lookup) addAuthorities(tx *types.Transaction) {
	for _, addr := range tx.SetCodeAuthorities() {
		list, ok := t.auths[addr]
		if !ok {
			list = []common.Hash{}
		}
		if slices.Contains(list, tx.Hash()) {
			// Don't add duplicates.
			continue
		}
		list = append(list, tx.Hash())
		t.auths[addr] = list
	}
}

// removeAuthorities stops tracking the supplied tx in relation to its
// authorities.
func (t *lookup) removeAuthorities(hash common.Hash) {
	for addr := range t.auths {
		list := t.auths[addr]
		// Remove tx from tracker.
		if i := slices.Index(list, hash); i >= 0 {
			list = append(list[:i], list[i+1:]...)
		} else {
			log.Error("Authority with untracked tx", "addr", addr, "hash", hash)
		}
		if len(list) == 0 {
			// If list is newly empty, delete it entirely.
			delete(t.auths, addr)
			continue
		}
		t.auths[addr] = list
	}
}

// hasAuth returns a flag indicating whether there are pending authorizations
// from the specified address.
func (t *lookup) hasAuth(addr common.Address) bool {
	t.lock.RLock()
	defer t.lock.RUnlock()

	return len(t.auths[addr]) > 0
}

// numSlots calculates the number of slots needed for a single transaction.
func numSlots(tx *types.Transaction) int {
	return int((tx.Size() + txSlotSize - 1) / txSlotSize)
}

// Clear implements txpool.SubPool, removing all tracked txs from the pool
// and rotating the journal.
//
// Note, do not use this in production / live code. In live code, the pool is
// meant to reset on a separate thread to avoid DoS vectors.
func (pool *LegacyPool) Clear() {
	pool.mu.Lock()
	defer pool.mu.Unlock()

	// unreserve each tracked account. Ideally, we could just clear the
	// reservation map in the parent txpool context. However, if we clear in
	// parent context, to avoid exposing the subpool lock, we have to lock the
	// reservations and then lock each subpool.
	//
	// This creates the potential for a deadlock situation:
	//
	// * TxPool.Clear locks the reservations
	// * a new transaction is received which locks the subpool mutex
	// * TxPool.Clear attempts to lock subpool mutex
	//
	// The transaction addition may attempt to reserve the sender addr which
	// can't happen until Clear releases the reservation lock. Clear cannot
	// acquire the subpool lock until the transaction addition is completed.
	for addr := range pool.pending {
		if _, ok := pool.queue.get(addr); !ok {
			pool.releaseReservation(addr)
		}
	}
	for _, addr := range pool.queue.addresses() {
		pool.releaseReservation(addr)
	}
	pool.all.Clear()
	pool.priced.Reheap()
	pool.pending = make(map[common.Address]*list)
	pool.queue = newQueue(pool.config, pool.signer)
	pool.pendingNonces = newNoncer(pool.currentState)

	// Reset gauges
	pendingGauge.Update(0)
	queuedGauge.Update(0)
	slotsGauge.Update(0)
	pendingAddrsGauge.Update(0)
	queuedAddrsGauge.Update(0)
}

// HasPendingAuth returns a flag indicating whether there are pending
// authorizations from the specific address cached in the pool.
func (pool *LegacyPool) HasPendingAuth(addr common.Address) bool {
	return pool.all.hasAuth(addr)
}
