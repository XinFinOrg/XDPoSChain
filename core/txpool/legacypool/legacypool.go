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

	// maxSpecialTxsPerAccount is the number of special-lane transactions (to the
	// BlockSigners and pre-TIPRandomizeDisable Randomize contracts) one account
	// may have in the pool, pending and queued together. Special-lane
	// transactions take no slots from the pool capacity, so this bounds their
	// share of it. An honest signer has about one sign transaction and one or
	// two randomize transactions pooled.
	maxSpecialTxsPerAccount = 16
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

	errSignTxOrphaned = errors.New("sign transaction targets discarded block")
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

	signerCheck      atomic.Pointer[signerLookup]
	onSpecialEvict   atomic.Pointer[func([]common.Hash)]
	trc21FeeCapacity map[common.Address]*big.Int
}

type signerLookup struct {
	check txpool.SignerCheckFunc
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
	pool.all.isExempt = pool.isSpecialLane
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
		priced := 0
		for _, tx := range drop {
			if _, wasPriced := pool.removeTx(tx.Hash(), false, true); wasPriced {
				priced++
			}
		}
		if priced > 0 {
			pool.priced.Removed(priced)
		}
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
					if !pool.isSpecial(tx) && tx.EffectiveGasTipIntCmp(filter.MinTip, filter.BaseFee) < 0 {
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
	head := pool.currentHead.Load()
	opts := &txpool.ValidationOptions{
		Config: pool.chainconfig,
		Accept: 0 |
			1<<types.LegacyTxType |
			1<<types.AccessListTxType |
			1<<types.DynamicFeeTxType |
			1<<types.SetCodeTxType,
		MaxSize: txMaxSize,
		MinTip:  pool.gasTip.Load().ToBig(),
	}
	if lookup := pool.signerCheck.Load(); lookup != nil {
		opts.SignerCheck = func(from common.Address) (bool, error) {
			return lookup.check(head, from)
		}
	}
	return txpool.ValidateTransaction(tx, head, pool.signer, opts)
}

// validateTx checks whether a transaction is valid according to the consensus
// rules and adheres to some heuristic limits of the local node (price and size).
func (pool *LegacyPool) validateTx(tx *types.Transaction) error {
	// ValidateTxBasics ran without the pool lock, so the head may have crossed
	// a fork boundary since. Re-check the cap and special-transaction rules
	// against the head the transaction actually lands under: the reset sweep
	// cannot catch a transaction that was not pooled yet.
	head := pool.currentHead.Load()
	if head != nil {
		if err := core.CheckGasLimitCap(tx.Gas(), pool.chainconfig.Rules(head.Number)); err != nil {
			return err
		}
	}
	if pool.isSpecial(tx) {
		if lookup := pool.signerCheck.Load(); lookup != nil {
			from, err := types.Sender(pool.signer, tx)
			if err != nil {
				return fmt.Errorf("%w: %v", txpool.ErrInvalidSender, err)
			}
			ok, err := lookup.check(head, from)
			if err != nil {
				return fmt.Errorf("%w: %w: %w", txpool.ErrSpecialTxNotFromSigner, txpool.ErrSignerCheckUnavailable, err)
			}
			if !ok {
				return fmt.Errorf("%w: %s", txpool.ErrSpecialTxNotFromSigner, from.Hex())
			}
		}
		if err := core.CheckSignTxFields(pool.chainconfig, pool.pendingBlockNumber(), tx); err != nil {
			return err
		}
	} else {
		if tx.GasPrice().Sign() == 0 {
			return txpool.ErrZeroGasPrice
		}
		if minTip := pool.gasTip.Load(); minTip != nil && tx.GasTipCapIntCmp(minTip.ToBig()) < 0 {
			return fmt.Errorf("%w: gas tip cap %v, minimum needed %v", txpool.ErrTxGasPriceTooLow, tx.GasTipCap(), minTip.ToBig())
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
// It also returns the transactions discarded to make room in a globally full pool.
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

	// Special transactions follow their own admission rules, see checkSpecialTx.
	if pool.isSpecial(tx) {
		if err := pool.checkSpecialTx(from, tx); err != nil {
			log.Trace("Discarding special transaction", "hash", hash, "err", err)
			return false, nil, err
		}
	}

	// If the transaction pool is full, discard underpriced transactions.
	// Special-lane transactions have their own budget, bounded per sender, and
	// neither need room from nor take room from regular ones.
	if !pool.isSpecialLane(tx) && uint64(pool.all.Slots()+numSlots(tx)) > pool.config.GlobalSlots+pool.config.GlobalQueue {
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
			dropped, _ := pool.removeTx(tx.Hash(), false, sender != from) // Don't unreserve the sender of the tx being added if last from the acc

			pool.changesSinceReorg += dropped
			evicted = append(evicted, tx)
		}
	}

	// Try to replace an existing transaction in the pending pool
	if list := pool.pending[from]; list != nil && list.Contains(tx.Nonce()) {
		// Nonce already pending, check if required price bump is met
		inserted, old := list.Add(tx, pool.config.PriceBump, pool.isSpecial)
		if !inserted {
			pendingDiscardMeter.Mark(1)
			return false, evicted, txpool.ErrReplaceUnderpriced
		}
		// New transaction is better, replace old one
		if old != nil {
			if pool.all.Remove(old.Hash()) {
				pool.priced.Removed(1)
			}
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

// pooledAt returns the sender's pooled transaction at the given nonce, pending
// or queued, or nil if there is none.
func (pool *LegacyPool) pooledAt(from common.Address, nonce uint64) *types.Transaction {
	if list := pool.pending[from]; list != nil {
		if tx := list.txs.Get(nonce); tx != nil {
			return tx
		}
	}
	if list, ok := pool.queue.get(from); ok {
		return list.txs.Get(nonce)
	}
	return nil
}

// pooledSpecials returns the sender's pooled special transactions, pending and
// queued, in no particular order.
func (pool *LegacyPool) pooledSpecials(from common.Address) []*types.Transaction {
	var specials []*types.Transaction
	collect := func(l *list) {
		for _, tx := range l.txs.items {
			if pool.isSpecial(tx) {
				specials = append(specials, tx)
			}
		}
	}
	if list := pool.pending[from]; list != nil {
		collect(list)
	}
	if list, ok := pool.queue.get(from); ok {
		collect(list)
	}
	return specials
}

// checkSpecialTx applies the pool rules for a special transaction from sender
// from:
//
//   - a sender may pool one sign transaction per signed block: one signing a
//     block the sender already has a sign transaction for at another nonce is
//     refused, as only one of them could ever count;
//   - a pooled sign transaction is replaced only by a sign transaction for a
//     strictly newer block, which an honest node re-signing a stuck nonce
//     always sends;
//   - when the special lane is active (a signer check is installed), each
//     sender may pool at most maxSpecialTxsPerAccount special transactions
//     across pending and queued combined; replacing an existing special
//     transaction at the same nonce does not grow that count.
//
// Note, this method assumes the pool lock is held!
func (pool *LegacyPool) checkSpecialTx(from common.Address, tx *types.Transaction) error {
	specials := pool.pooledSpecials(from)
	if tx.IsSigningTransaction() {
		signed := core.SignedBlockNumber(tx)
		for _, pooled := range specials {
			if pooled.Nonce() != tx.Nonce() && pooled.IsSigningTransaction() && core.SignedBlockNumber(pooled).Cmp(signed) == 0 {
				return fmt.Errorf("%w: block %v at nonce %d", txpool.ErrDuplicateSignTx, signed, pooled.Nonce())
			}
		}
	}
	if old := pool.pooledAt(from, tx.Nonce()); old != nil && pool.isSpecial(old) {
		return CheckSignTxReplacement(old, tx)
	}
	if pool.isSpecialLane(tx) && len(specials) >= maxSpecialTxsPerAccount {
		return fmt.Errorf("%w: limit %d", txpool.ErrSpecialTxLimit, maxSpecialTxsPerAccount)
	}
	return nil
}

// CheckSignTxReplacement reports whether tx may replace the pooled transaction
// old at the same nonce, as far as old being a sign transaction is concerned: a
// pooled sign transaction is replaced only by a sign transaction that signs a
// strictly newer block. It returns nil when old is not a sign transaction.
func CheckSignTxReplacement(old, tx *types.Transaction) error {
	if old == nil || !old.IsSigningTransaction() {
		return nil
	}
	if !tx.IsSigningTransaction() {
		return fmt.Errorf("%w: replacement to %v", txpool.ErrSignTxNotNewer, tx.To())
	}
	if core.SignedBlockNumber(tx).Cmp(core.SignedBlockNumber(old)) <= 0 {
		return fmt.Errorf("%w: signs %v, pooled signs %v", txpool.ErrSignTxNotNewer, core.SignedBlockNumber(tx), core.SignedBlockNumber(old))
	}
	return nil
}

func hasHash(m map[common.Hash]struct{}, h common.Hash) bool {
	_, ok := m[h]
	return ok
}

// dropInvalidSpecialTxs re-checks pooled special transactions (pending and
// queued) against the block after the pool head and any block hashes discarded
// by a reorg:
//
//   - If the sender is confirmed not to be an authorized signer at the pool
//     head, all of the sender's pooled special transactions (BlockSigners and
//     pre-TIPRandomizeDisable RandomizeSMC) at or above stateNonce are dropped.
//     When the signer snapshot is transiently unavailable, candidate-based
//     eviction is deferred so valid transactions are not falsely dropped.
//   - If a sign transaction targets a block hash discarded by a reorg, it is
//     dropped regardless of fork height or snapshot availability.
//   - If TIPSignTxRules is active at the next block and a sign transaction
//     fails core.CheckSignTxFields, it is dropped regardless of snapshot
//     availability.
//
// Transactions below the sender's on-chain state nonce are already mined and
// left for list.Forward so demoting them does not push later executable
// transactions back to the queue.
//
// Returns the hashes of permanently invalid dropped transactions so the caller
// can retire them from any local transaction tracker after releasing pool.mu.
// Transactions dropped solely for core.ErrSignTxFutureBlock (for example after
// a head rewind) are removed from the pool without being retired so a local
// tracker can resubmit them once the head advances, unless the signed block
// number is out of range (core.ErrSignTxBlockOutOfRange) and never reachable.
//
// Note, this method assumes the pool lock is held!
func (pool *LegacyPool) dropInvalidSpecialTxs(discardedHashes map[common.Hash]struct{}) []common.Hash {
	head := pool.currentHead.Load()
	if head == nil {
		return nil
	}
	next := txpool.PendingBlockNumber(head.Number)
	hasCheck := pool.hasSignerCheck()

	type accountInfo struct {
		known    bool
		isSigner bool
		nonce    uint64
	}
	accounts := make(map[common.Address]accountInfo)
	snapshotUnavailable := false

	type dropItem struct {
		hash   common.Hash
		retire bool
	}
	var drop []dropItem
	check := func(addr common.Address, l *list) {
		info, loaded := accounts[addr]
		for _, tx := range l.txs.items {
			if !pool.isSpecial(tx) {
				continue
			}
			if !loaded {
				info.nonce = pool.currentState.GetNonce(addr)
				if hasCheck && !snapshotUnavailable {
					ok, err := pool.checkSignerAt(head, addr)
					if err != nil {
						snapshotUnavailable = true
					} else {
						info.known = true
						info.isSigner = ok
					}
				}
				accounts[addr] = info
				loaded = true
			}
			if tx.Nonce() < info.nonce {
				continue
			}
			switch {
			case info.known && !info.isSigner:
				drop = append(drop, dropItem{hash: tx.Hash(), retire: true})
			case len(discardedHashes) > 0 && tx.IsSigningTransaction() && hasHash(discardedHashes, core.SignedBlockHash(tx)):
				drop = append(drop, dropItem{hash: tx.Hash(), retire: true})
			default:
				if err := core.CheckSignTxFields(pool.chainconfig, next, tx); err != nil {
					drop = append(drop, dropItem{
						hash:   tx.Hash(),
						retire: !errors.Is(err, core.ErrSignTxFutureBlock) || errors.Is(err, core.ErrSignTxBlockOutOfRange),
					})
				}
			}
		}
	}
	for addr, list := range pool.pending {
		check(addr, list)
	}
	for _, addr := range pool.queue.addresses() {
		if list, ok := pool.queue.get(addr); ok {
			check(addr, list)
		}
	}
	if len(drop) == 0 {
		return nil
	}
	var retired []common.Hash
	for _, item := range drop {
		if pool.all.Get(item.hash) == nil {
			continue
		}
		pool.removeTx(item.hash, true, true)
		if item.retire {
			retired = append(retired, item.hash)
		}
		log.Trace("Dropped special transaction no longer valid", "hash", item.hash)
	}
	return retired
}

// admitFutureTx reports whether tx may enter the account's future queue.
// A transaction above everything queued is refused here so the caller observes
// the rejection instead of the post-insertion trim silently dropping it.
// Everything else is admitted: special-lane transactions have their own
// per-sender budget and are exempt from AccountQueue, a replacement never
// grows the queue, a transaction that fills or extends the run from the
// pending nonce is executable after the batch, and a lower gap filler survives
// the trim that drops the highest regular entries. This predicate does not
// modify the pool.
func (pool *LegacyPool) admitFutureTx(from common.Address, tx *types.Transaction) error {
	if pool.isSpecialLane(tx) {
		return nil
	}
	list, ok := pool.queue.get(from)
	if !ok || uint64(list.Len()) < pool.config.AccountQueue {
		return nil
	}
	if list.Contains(tx.Nonce()) {
		return nil
	}
	// The queue length alone does not prove continuity, so walk the run from
	// the pending nonce
	next := pool.pendingNonces.get(from)
	if tx.Nonce() <= next {
		return nil
	}
	run := contiguousRun(list, next)
	if tx.Nonce() <= next+run {
		return nil
	}
	// The run is promoted right after the batch and special-lane transactions
	// have their own per-sender budget, so only gapped regular transactions
	// count against the bound.
	gappedRegular, maxRegularNonce, hasMax := pool.gappedRegularStats(list, next, run)
	if gappedRegular < pool.config.AccountQueue {
		return nil
	}
	if hasMax && tx.Nonce() < maxRegularNonce {
		return nil
	}
	return fmt.Errorf("%w: queued %d txs", txpool.ErrAccountLimitExceeded, gappedRegular)
}

// gappedRegularStats returns the number of gapped non-special-lane transactions
// in list (excluding the contiguous run [next, next+run)) and the highest
// nonce among them.
func (pool *LegacyPool) gappedRegularStats(list *list, next, run uint64) (count uint64, maxNonce uint64, hasMax bool) {
	if !pool.hasSignerCheck() {
		count = uint64(list.Len()) - run
		if count > 0 {
			if last := list.LastElement(); last != nil {
				return count, last.Nonce(), true
			}
		}
		return count, 0, false
	}
	for nonce, qtx := range list.txs.items {
		if nonce >= next && nonce-next < run {
			continue
		}
		if pool.isSpecialLane(qtx) {
			continue
		}
		count++
		if !hasMax || nonce > maxNonce {
			maxNonce = nonce
			hasMax = true
		}
	}
	return count, maxNonce, hasMax
}

// contiguousRun counts the consecutive queued nonces starting at next.
func contiguousRun(list *list, next uint64) uint64 {
	return list.txs.RunLength(next)
}

// futureQueueOverLimit reports whether the account's future queue still exceeds
// AccountQueue regular transactions once the executable prefix is discounted.
func (pool *LegacyPool) futureQueueOverLimit(from common.Address) bool {
	list, ok := pool.queue.get(from)
	if !ok {
		return false
	}
	next := pool.pendingNonces.get(from)
	run := contiguousRun(list, next)
	gappedRegular, _, _ := pool.gappedRegularStats(list, next, run)
	return gappedRegular > pool.config.AccountQueue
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
	replaced, err := pool.queue.add(tx, pool.isSpecial)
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

	inserted, old := list.Add(tx, pool.config.PriceBump, pool.isSpecial)
	if !inserted {
		// An older transaction was better, discard this
		if pool.all.Remove(hash) {
			pool.priced.Removed(1)
		}
		pendingDiscardMeter.Mark(1)
		return false
	}
	// Otherwise discard any previous transaction and mark this
	if old != nil {
		if pool.all.Remove(old.Hash()) {
			pool.priced.Removed(1)
		}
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
// enforceQueueLimit applies the per-account queue bound at admission and
// reports transactions this pass withdraws in errs.
// Reinjected reorg transactions bypass it so a reorg cannot reject its own
// transactions. The global bound and the promotion step can still drop them.
// Promotion-time drops (AccountQueue cap, GlobalQueue truncate, Forward/Filter)
// happen afterwards and still return nil.
func (pool *LegacyPool) addTxsLocked(txs []*types.Transaction, errs []error, enforceQueueLimit bool) *accountSet {
	var (
		dirty = newAccountSet(pool.signer)
		valid int64
	)
	var order []int
	if enforceQueueLimit {
		order = batchOrder(pool, txs, errs)
	} else {
		for i := range txs {
			if errs[i] == nil {
				order = append(order, i)
			}
		}
	}
	var results *batchResults
	if enforceQueueLimit {
		results = newBatchResults(pool, txs, errs, &valid)
	}
	for _, i := range order {
		tx := txs[i]
		if errs[i] != nil {
			continue
		}
		var from common.Address
		var replacingQueued bool
		if enforceQueueLimit {
			from, _ = types.Sender(pool.signer, tx) // already validated
			// Capture the replacement status before insertion: making room in
			// a globally full pool can discard the original, and add then
			// reports the transaction as new.
			if list, ok := pool.queue.get(from); ok && list.Contains(tx.Nonce()) {
				replacingQueued = true
			}
			if err := pool.admitFutureTx(from, tx); err != nil {
				// Admission rejects before add runs its stateful checks, so an
				// invalid transaction would surface as a capacity error the
				// local tracker journals while the RPC reports success. Let
				// validation decide. Only a valid transaction is refused for
				// room.
				if verr := pool.validateTx(tx); verr != nil {
					log.Trace("Discarding invalid transaction", "hash", tx.Hash(), "err", verr)
					invalidTxMeter.Mark(1)
					errs[i] = verr
					continue
				}
				if uint64(pool.all.Slots()+numSlots(tx)) > pool.config.GlobalSlots+pool.config.GlobalQueue && pool.priced.Underpriced(tx) {
					log.Trace("Discarding underpriced transaction", "hash", tx.Hash(), "gasTipCap", tx.GasTipCap(), "gasFeeCap", tx.GasFeeCap())
					underpricedTxMeter.Mark(1)
					errs[i] = txpool.ErrUnderpriced
					continue
				}
				queuedAdmissionMeter.Mark(1)
				errs[i] = err
				continue
			}
		}
		replaced, evicted, err := pool.add(tx)
		if err != nil {
			errs[i] = err
		}
		if enforceQueueLimit {
			// Report this batch's victims; other senders keep their demoted
			// tail for promotion instead of being trimmed here.
			for _, victim := range evicted {
				results.withdraw(victim)
			}
			if err != nil {
				continue
			}
			results.added(i, tx)
			var protect *types.Transaction
			if replacingQueued {
				protect = tx
			}
			trimmed := 0
			for _, victim := range pool.trimFutureQueue(from, protect) {
				if !results.withdraw(victim) {
					trimmed++
				}
			}
			if trimmed > 0 {
				queuedAdmissionTrimMeter.Mark(int64(trimmed))
			}
			if !replaced && results.has(tx) {
				dirty.addTx(tx)
			}
			continue
		}
		if err != nil {
			continue
		}
		if !replaced {
			dirty.addTx(tx)
		}
		valid++
	}
	validTxMeter.Mark(valid)
	return dirty
}

// trimFutureQueue evicts the highest gapped regular queued transactions of from
// until its future queue is back within AccountQueue, skipping the executable
// run promoted after the batch and special-lane transactions which have their
// own per-sender budget. protect keeps a replacement from being evicted for
// another gapped entry since it reuses the replaced transaction's slot.
func (pool *LegacyPool) trimFutureQueue(from common.Address, protect *types.Transaction) types.Transactions {
	if !pool.futureQueueOverLimit(from) {
		return nil
	}
	list, ok := pool.queue.get(from)
	if !ok {
		return nil
	}
	snapshot := list.Flatten()
	next := pool.pendingNonces.get(from)
	run := contiguousRun(list, next)
	gappedRegular, _, _ := pool.gappedRegularStats(list, next, run)
	over := int(gappedRegular) - int(pool.config.AccountQueue)
	if over <= 0 {
		return nil
	}
	victims := make(types.Transactions, 0, over)
	for j := len(snapshot) - 1; j >= 0 && len(victims) < over; j-- {
		victim := snapshot[j]
		if pool.isSpecialLane(victim) {
			continue
		}
		if victim.Nonce() >= next && victim.Nonce()-next < run {
			continue
		}
		if protect != nil && victim.Hash() == protect.Hash() {
			continue
		}
		victims = append(victims, victim)
	}
	if len(victims) > 0 {
		pool.removeQueuedTxs(from, victims)
	}
	return victims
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
// Returns the number of transactions removed from the pending queue and whether
// the removed transaction was tracked in the regular price heap (not exempt).
func (pool *LegacyPool) removeTx(hash common.Hash, outofbound bool, unreserve bool) (int, bool) {
	// Fetch the transaction we wish to delete
	tx := pool.all.Get(hash)
	if tx == nil {
		return 0, false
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
	wasPriced := pool.all.Remove(hash)
	if outofbound && wasPriced {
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
			return 1 + len(invalids), wasPriced
		}
	}
	// Transaction is in the future queue
	pool.queue.remove(addr, tx)
	return 0, wasPriced
}

// removeQueuedTxs drops queued transactions of one account in one pass,
// rebuilding the nonce heap once instead of scanning it per transaction.
func (pool *LegacyPool) removeQueuedTxs(addr common.Address, txs types.Transactions) {
	removed := pool.queue.removeTxs(addr, txs)
	priced := 0
	for _, tx := range removed {
		if pool.all.Remove(tx.Hash()) {
			priced++
		}
	}
	if priced > 0 {
		pool.priced.Removed(priced)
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
		promoteAddrs   []common.Address
		moved          bool // whether a reset moved the pool to the requested head
		newPoolHead    *types.Header
		evictedSpecial []common.Hash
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
		var (
			discardedHashes map[common.Hash]struct{}
			skippedOrphans  []common.Hash
		)
		moved, discardedHashes, skippedOrphans = pool.reset(reset.oldHead, reset.newHead)
		newPoolHead = pool.currentHead.Load()

		// Drop special transactions invalidated at the new head (resigned
		// signers, reorg-orphaned sign targets, or post-TIPSignTxRules field
		// and window failures). Must precede promoteExecutables so dropped
		// queued txs cannot be promoted back into pending.
		if moved {
			evictedSpecial = pool.dropInvalidSpecialTxs(discardedHashes)
			evictedSpecial = append(evictedSpecial, skippedOrphans...)
		}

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
		// Discard randomize-contract transactions invalidated by crossing
		// TIPRandomizeDisable in either direction, then recount exempt/regular
		// slots and reheap if the fork boundary was crossed so surviving 0x90
		// txs transition cleanly between special-lane and regular budgets.
		// Must precede promoteExecutables so dropped queued txs cannot be
		// promoted back into pending.
		if moved {
			if dropped := pool.sweepTIPRandomizeDisableCross(oldPoolHead, newPoolHead); dropped > 0 {
				log.Info("Dropped randomize transactions across TIPRandomizeDisable boundary", "dropped", dropped, "oldHead", oldPoolHead.Number, "newHead", newPoolHead.Number)
			}
			if pool.crossedTIPRandomizeDisable(oldPoolHead, newPoolHead) {
				pool.all.Recount()
				pool.priced.Reheap()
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
		if newPoolHead != nil {
			nextNumber := new(big.Int).Add(newPoolHead.Number, common.Big1)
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

	// Notify any local tracker of permanently evicted special transactions
	// strictly outside pool.mu to preserve lock ordering.
	if len(evictedSpecial) > 0 {
		if cb := pool.onSpecialEvict.Load(); cb != nil {
			(*cb)(evictedSpecial)
		}
	}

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
// whether the pool moved to newHead, the set of block hashes discarded by any
// reorg walk (nil on normal non-reorg advances), and the hashes of any
// orphaned sign transactions skipped from reinjection so they can be retired
// from a local tracker; on false the pool stays on its previous head and state.
func (pool *LegacyPool) reset(oldHead, newHead *types.Header) (bool, map[common.Hash]struct{}, []common.Hash) {
	// If we're reorging an old state, reinject all dropped transactions
	var (
		reinject        types.Transactions
		discardedHashes map[common.Hash]struct{}
	)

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
					return false, nil, nil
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
					return false, nil, nil
				}
				var discarded, included types.Transactions
				recordDiscarded := func(b *types.Block) {
					if discardedHashes == nil {
						discardedHashes = make(map[common.Hash]struct{})
					}
					discardedHashes[b.Hash()] = struct{}{}
					discarded = append(discarded, b.Transactions()...)
				}
				for rem.NumberU64() > add.NumberU64() {
					recordDiscarded(rem)
					if rem = pool.chain.GetBlock(rem.ParentHash(), rem.NumberU64()-1); rem == nil {
						log.Error("Unrooted old chain seen by tx pool", "block", oldHead.Number, "hash", oldHead.Hash())
						return false, nil, nil
					}
				}
				for add.NumberU64() > rem.NumberU64() {
					included = append(included, add.Transactions()...)
					if add = pool.chain.GetBlock(add.ParentHash(), add.NumberU64()-1); add == nil {
						log.Error("Unrooted new chain seen by tx pool", "block", newHead.Number, "hash", newHead.Hash())
						return false, nil, nil
					}
				}
				for rem.Hash() != add.Hash() {
					recordDiscarded(rem)
					if rem = pool.chain.GetBlock(rem.ParentHash(), rem.NumberU64()-1); rem == nil {
						log.Error("Unrooted old chain seen by tx pool", "block", oldHead.Number, "hash", oldHead.Hash())
						return false, nil, nil
					}
					included = append(included, add.Transactions()...)
					if add = pool.chain.GetBlock(add.ParentHash(), add.NumberU64()-1); add == nil {
						log.Error("Unrooted new chain seen by tx pool", "block", newHead.Number, "hash", newHead.Hash())
						return false, nil, nil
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
		return false, nil, nil
	}
	pool.currentHead.Store(newHead)
	pool.currentState = statedb
	pool.trc21FeeCapacity = statedb.GetTRC21FeeCapacityFromStateWithCache(newHead.Root)
	pool.pendingNonces = newNoncer(statedb)

	// Inject any transactions discarded due to reorgs
	log.Debug("Reinjecting stale transactions", "count", len(reinject))
	core.SenderCacher().Recover(pool.signer, reinject)
	// Reinjected transactions skip the basic validation Add runs. A special
	// transaction runs it anyway: the pool admits fewer of them than block
	// validation does before TIPSignTxRules, so a dropped block can carry
	// special transactions the pool would refuse. Skip reinjecting any sign
	// transaction targeting a discarded block hash from the reorg and record
	// its hash so the caller retires it from any local transaction tracker.
	var skippedOrphans []common.Hash
	errs := make([]error, len(reinject))
	for i, tx := range reinject {
		if len(discardedHashes) > 0 && tx.IsSigningTransaction() && hasHash(discardedHashes, core.SignedBlockHash(tx)) {
			errs[i] = errSignTxOrphaned
			skippedOrphans = append(skippedOrphans, tx.Hash())
			continue
		}
		if pool.isSpecial(tx) {
			errs[i] = pool.ValidateTxBasics(tx)
		}
	}
	pool.addTxsLocked(reinject, errs, false)
	return true, discardedHashes, skippedOrphans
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
	promotable, dropped, removedAddresses := pool.queue.promoteExecutables(accounts, gasLimit, pool.currentState, pool.pendingNonces, pool.trc21FeeCapacity, nextNumber, pool.chainconfig, pool.isSpecialLane)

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
	priced := 0
	for _, hash := range dropped {
		if pool.all.Remove(hash) {
			priced++
		}
	}
	if priced > 0 {
		pool.priced.Removed(priced)
	}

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
//
// Special-lane transactions have their own budget, bounded per sender at
// admission: they do not count toward GlobalSlots or AccountSlots and are
// never dropped here. When an offender's highest-nonce pending transactions
// are special-lane, the highest-nonce regular transaction below them is
// dropped and the special-lane suffix is demoted back to the future queue so a
// special tail cannot shield an oversized regular pending backlog.
func (pool *LegacyPool) truncatePending() {
	pending := uint64(0)
	specials := make(map[common.Address]int)

	// Assemble a spam order to penalize large transactors first
	spammers := prque.New[uint64, common.Address](nil)
	for addr, list := range pool.pending {
		special := 0
		if pool.hasSignerCheck() {
			for _, tx := range list.txs.items {
				if pool.isSpecialLane(tx) {
					special++
				}
			}
		}
		if special > 0 {
			specials[addr] = special
		}
		// Only evict transactions from high rollers
		length := uint64(list.Len() - special)
		pending += length
		if length > pool.config.AccountSlots {
			spammers.Push(addr, length)
		}
	}
	if pending <= pool.config.GlobalSlots {
		return
	}
	pendingBeforeCap := pending

	regularLen := func(addr common.Address) int {
		list := pool.pending[addr]
		if list == nil {
			return 0
		}
		return list.Len() - specials[addr]
	}

	dropHighestRegular := func(addr common.Address) bool {
		list := pool.pending[addr]
		if list == nil || list.Empty() {
			return false
		}
		// Fast path: the highest-nonce pending tx is regular.
		if !pool.isSpecialLane(list.LastElement()) {
			caps := list.Cap(list.Len() - 1)
			priced := 0
			for _, tx := range caps {
				hash := tx.Hash()
				if pool.all.Remove(hash) {
					priced++
				}
				pool.pendingNonces.setIfLower(addr, tx.Nonce())
				log.Trace("Removed fairness-exceeding pending transaction", "hash", hash)
			}
			if priced > 0 {
				pool.priced.Removed(priced)
			}
			pendingGauge.Dec(int64(len(caps)))
			if list.Empty() {
				delete(pool.pending, addr)
				pendingAddrsGauge.Dec(1)
				if _, ok := pool.queue.get(addr); !ok {
					pool.releaseReservation(addr)
				}
			}
			return len(caps) > 0
		}

		// Special-tail path: drop the highest-nonce regular tx and demote any
		// special-lane suffix above it back into the future queue.
		txs := list.Flatten()
		var victim *types.Transaction
		for i := len(txs) - 1; i >= 0; i-- {
			if !pool.isSpecialLane(txs[i]) {
				victim = txs[i]
				break
			}
		}
		if victim == nil {
			return false
		}
		removed, invalids := list.Remove(victim)
		if !removed {
			return false
		}
		hash := victim.Hash()
		if pool.all.Remove(hash) {
			pool.priced.Removed(1)
		}
		pool.pendingNonces.setIfLower(addr, victim.Nonce())
		log.Trace("Removed fairness-exceeding pending transaction", "hash", hash)
		for _, demoted := range invalids {
			// Internal shuffle shouldn't touch the lookup set.
			if _, err := pool.enqueueTx(demoted.Hash(), demoted, false); err != nil {
				if pool.all.Remove(demoted.Hash()) {
					pool.priced.Removed(1)
				}
				log.Warn("Failed to demote special-lane tail transaction", "hash", demoted.Hash(), "err", err)
			}
			if pool.isSpecialLane(demoted) {
				specials[addr]--
			}
		}
		pendingGauge.Dec(int64(1 + len(invalids)))
		if list.Empty() {
			delete(pool.pending, addr)
			pendingAddrsGauge.Dec(1)
			if _, ok := pool.queue.get(addr); !ok {
				pool.releaseReservation(addr)
			}
		}
		return true
	}

	// Gradually drop transactions from offenders
	offenders := []common.Address{}
	for pending > pool.config.GlobalSlots && !spammers.Empty() {
		// Retrieve the next offender
		offender, _ := spammers.Pop()
		offenders = append(offenders, offender)

		// Equalize balances until all the same or below threshold
		if len(offenders) > 1 {
			// Calculate the equalization threshold for all current offenders
			threshold := regularLen(offender)

			// Iteratively reduce all offenders until below limit or threshold reached
			for pending > pool.config.GlobalSlots && regularLen(offenders[len(offenders)-2]) > threshold {
				progress := false
				for i := 0; i < len(offenders)-1; i++ {
					if regularLen(offenders[i]) > threshold && dropHighestRegular(offenders[i]) {
						pending--
						progress = true
					}
				}
				if !progress {
					break
				}
			}
		}
	}

	// If still above threshold, reduce to limit or min allowance
	if pending > pool.config.GlobalSlots && len(offenders) > 0 {
		for pending > pool.config.GlobalSlots && uint64(regularLen(offenders[len(offenders)-1])) > pool.config.AccountSlots {
			progress := false
			for _, addr := range offenders {
				if uint64(regularLen(addr)) > pool.config.AccountSlots && dropHighestRegular(addr) {
					pending--
					progress = true
				}
			}
			if !progress {
				break
			}
		}
	}
	pendingRateLimitMeter.Mark(int64(pendingBeforeCap - pending))
}

// truncateQueue drops the oldest transactions in the queue if the pool is above the global queue limit.
func (pool *LegacyPool) truncateQueue() {
	removed, removedAddresses := pool.queue.truncate(pool.isSpecialLane)

	// Remove all removable transactions from the lookup and global price list
	priced := 0
	for _, hash := range removed {
		if pool.all.Remove(hash) {
			priced++
		}
	}
	if priced > 0 {
		pool.priced.Removed(priced)
	}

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

		priced := 0
		// Drop all transactions that are deemed too old (low nonce)
		olds := list.Forward(nonce)
		for _, tx := range olds {
			hash := tx.Hash()
			if pool.all.Remove(hash) {
				priced++
			}
			log.Trace("Removed old pending transaction", "hash", hash)
		}
		// Drop all transactions that are too costly (low balance or out of gas), and queue any invalids back for later
		drops, invalids := list.Filter(pool.currentState.GetBalance(addr), gasLimit, pool.trc21FeeCapacity, nextNumber, pool.chainconfig)
		for _, tx := range drops {
			hash := tx.Hash()
			if pool.all.Remove(hash) {
				priced++
			}
			log.Trace("Removed unpayable pending transaction", "hash", hash)
		}
		pendingNofundsMeter.Mark(int64(len(drops)))

		for _, tx := range invalids {
			hash := tx.Hash()
			log.Trace("Demoting pending transaction", "hash", hash)

			// Internal shuffle shouldn't touch the lookup set.
			pool.enqueueTx(hash, tx, false)
		}
		if priced > 0 {
			pool.priced.Removed(priced)
		}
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
		return pool.isSpecial(tx) || tx.GasPriceIntCmp(minGasPrice) >= 0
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

	dropped, priced := 0, 0
	for _, hash := range hashes {
		if pool.all.Get(hash) == nil {
			continue
		}
		if _, wasPriced := pool.removeTx(hash, false, true); wasPriced {
			priced++
		}
		log.Trace("Dropped pooled transaction", "hash", hash, "reason", reason)
		dropped++
	}
	if priced > 0 {
		pool.priced.Removed(priced)
	}
	return dropped
}

// SetSigner sets the function to identify signer addresses.
func (pool *LegacyPool) SetSigner(f func(address common.Address) bool) {
	if f == nil {
		pool.SetSignerCheck(nil)
		return
	}
	pool.SetSignerCheck(func(_ *types.Header, addr common.Address) (bool, error) {
		return f(addr), nil
	})
}

// SetSignerCheck sets a head-scoped, error-aware function to identify signer
// accounts. Changing whether a signer check is installed affects whether
// special transactions use the exempt lane, so any already-pooled transactions
// are recounted and reheaped under the pool lock.
func (pool *LegacyPool) SetSignerCheck(f txpool.SignerCheckFunc) {
	pool.mu.Lock()
	defer pool.mu.Unlock()

	if f == nil {
		pool.signerCheck.Store(nil)
	} else {
		pool.signerCheck.Store(&signerLookup{check: f})
	}
	if pool.all.Count() > 0 {
		pool.all.Recount()
		pool.priced.Reheap()
	}
}

// SetSpecialEvictCallback configures a callback invoked outside pool.mu
// whenever reset-time special-transaction eviction drops one or more
// transactions from the pool.
func (pool *LegacyPool) SetSpecialEvictCallback(fn func([]common.Hash)) {
	if fn == nil {
		pool.onSpecialEvict.Store(nil)
		return
	}
	pool.onSpecialEvict.Store(&fn)
}

// hasSignerCheck reports whether a signer predicate is installed.
func (pool *LegacyPool) hasSignerCheck() bool {
	return pool.signerCheck.Load() != nil
}

// checkSignerAt evaluates the installed signer predicate for addr at header.
// When no predicate is installed, it returns (false, nil).
func (pool *LegacyPool) checkSignerAt(header *types.Header, addr common.Address) (bool, error) {
	lookup := pool.signerCheck.Load()
	if lookup == nil {
		return false, nil
	}
	return lookup.check(header, addr)
}

// IsSigner checks if the given address is a signer at the pool's current head.
func (pool *LegacyPool) IsSigner(addr common.Address) bool {
	ok, err := pool.checkSignerAt(pool.currentHead.Load(), addr)
	return err == nil && ok
}

// crossedTIPRandomizeDisable reports whether the pending block height crossed
// TIPRandomizeDisableBlock in either direction between oldHead and newHead.
func (pool *LegacyPool) crossedTIPRandomizeDisable(oldHead, newHead *types.Header) bool {
	if oldHead == nil || newHead == nil || oldHead.Number == nil || newHead.Number == nil {
		return false
	}
	oldNext := txpool.PendingBlockNumber(oldHead.Number)
	newNext := txpool.PendingBlockNumber(newHead.Number)
	return pool.chainconfig.IsTIPRandomizeDisable(oldNext) != pool.chainconfig.IsTIPRandomizeDisable(newNext)
}

// sweepTIPRandomizeDisableCross sweeps pooled randomize-contract (0x90)
// transactions when the pending block height crosses TIPRandomizeDisableBlock.
//
// Crossing forward turns 0x90 into a regular contract, so zero-price,
// below-floor, below-tip, or below-base-fee 0x90 transactions become unmineable
// and would stall the sender's nonce sequence (including subsequent BlockSigners
// transactions). Crossing backward restores signer-only admission for 0x90, so
// any confirmed non-signer 0x90 transaction must be dropped; transient snapshot
// lookup errors defer eviction rather than falsely dropping valid signer txs.
func (pool *LegacyPool) sweepTIPRandomizeDisableCross(oldHead, newHead *types.Header) int {
	if oldHead == nil || newHead == nil || oldHead.Number == nil || newHead.Number == nil {
		return 0
	}
	oldNext := txpool.PendingBlockNumber(oldHead.Number)
	newNext := txpool.PendingBlockNumber(newHead.Number)
	oldDisabled := pool.chainconfig.IsTIPRandomizeDisable(oldNext)
	newDisabled := pool.chainconfig.IsTIPRandomizeDisable(newNext)

	switch {
	case !oldDisabled && newDisabled:
		minGasPrice := params.GetMinGasPrice(newNext, pool.chainconfig)
		var minTip *big.Int
		if tip := pool.gasTip.Load(); tip != nil {
			minTip = tip.ToBig()
		}
		var pendingBaseFee *big.Int
		if pool.chainconfig.IsEIP1559(newNext) {
			pendingBaseFee = eip1559.CalcBaseFeeForBlockNumber(pool.chainconfig, newNext)
		}
		return pool.dropWhere(func(tx *types.Transaction) bool {
			if to := tx.To(); to == nil || *to != common.RandomizeSMCBinary {
				return true
			}
			if tx.GasPrice().Sign() == 0 {
				return false
			}
			if minGasPrice != nil && tx.GasPriceIntCmp(minGasPrice) < 0 {
				return false
			}
			if minTip != nil && tx.GasTipCapIntCmp(minTip) < 0 {
				return false
			}
			if pendingBaseFee != nil && tx.GasFeeCapIntCmp(pendingBaseFee) < 0 {
				return false
			}
			return true
		}, "randomize-disable-fork")

	case oldDisabled && !newDisabled:
		if !pool.hasSignerCheck() {
			return 0
		}
		snapshotUnavailable := false
		return pool.dropWhere(func(tx *types.Transaction) bool {
			if to := tx.To(); to == nil || *to != common.RandomizeSMCBinary {
				return true
			}
			if snapshotUnavailable {
				return true
			}
			from, err := types.Sender(pool.signer, tx)
			if err != nil {
				return false
			}
			ok, err := pool.checkSignerAt(newHead, from)
			if err != nil {
				snapshotUnavailable = true
				return true
			}
			return ok
		}, "randomize-disable-rewind-non-signer")
	}
	return 0
}

// pendingBlockNumber returns the height of the block pending on top of the
// pool's current head, or nil if no head is set.
func (pool *LegacyPool) pendingBlockNumber() *big.Int {
	head := pool.currentHead.Load()
	if head == nil {
		return nil
	}
	return txpool.PendingBlockNumber(head.Number)
}

// isSpecial reports whether tx gets special-transaction treatment, judged at
// the block after the pool's head: the earliest block it can be mined in, so
// the pool agrees with the miner and block processing at a fork boundary.
func (pool *LegacyPool) isSpecial(tx *types.Transaction) bool {
	return tx.IsSpecialTransaction(pool.chainconfig, pool.pendingBlockNumber())
}

// isSpecialLane reports whether tx uses the isolated special-transaction lane
// (exempt from regular slot capacity, price heap, and regular queue/pending
// eviction). The lane is only enabled when a signer predicate is installed so
// non-XDPoS chains cannot let arbitrary senders bypass GlobalSlots.
func (pool *LegacyPool) isSpecialLane(tx *types.Transaction) bool {
	return pool.hasSignerCheck() && pool.isSpecial(tx)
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
	slots    int
	lock     sync.RWMutex
	txs      map[common.Hash]*types.Transaction
	exempt   map[common.Hash]struct{}
	isExempt func(*types.Transaction) bool

	auths map[common.Address][]common.Hash // All accounts with a pooled authorization
}

// newLookup returns a new lookup structure.
func newLookup() *lookup {
	return &lookup{
		txs:    make(map[common.Hash]*types.Transaction),
		exempt: make(map[common.Hash]struct{}),
		auths:  make(map[common.Address][]common.Hash),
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

// RangePriced calls f on each non-exempt (priced) transaction present in the
// lookup.
func (t *lookup) RangePriced(f func(hash common.Hash, tx *types.Transaction) bool) {
	t.lock.RLock()
	defer t.lock.RUnlock()

	for key, value := range t.txs {
		if _, exempt := t.exempt[key]; exempt {
			continue
		}
		if !f(key, value) {
			return
		}
	}
}

// IsExempt reports whether hash is currently tracked as an exempt special-lane
// transaction (excluded from regular slot capacity and the price heap).
func (t *lookup) IsExempt(hash common.Hash) bool {
	t.lock.RLock()
	defer t.lock.RUnlock()

	_, ok := t.exempt[hash]
	return ok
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

// Slots returns the current number of slots used in the lookup by regular
// transactions. Exempt special-lane transactions have their own per-sender
// budget and take no slots from the pool capacity.
func (t *lookup) Slots() int {
	t.lock.RLock()
	defer t.lock.RUnlock()

	return t.slots
}

// Add adds a transaction to the lookup.
func (t *lookup) Add(tx *types.Transaction) {
	t.lock.Lock()
	defer t.lock.Unlock()

	hash := tx.Hash()
	if t.isExempt != nil && t.isExempt(tx) {
		t.exempt[hash] = struct{}{}
	} else {
		t.slots += numSlots(tx)
		slotsGauge.Update(int64(t.slots))
	}
	t.txs[hash] = tx
	t.addAuthorities(tx)
}

// Remove removes a transaction from the lookup and reports whether it was
// tracked in the regular slot budget and price heap (i.e. not exempt).
func (t *lookup) Remove(hash common.Hash) bool {
	t.lock.Lock()
	defer t.lock.Unlock()

	t.removeAuthorities(hash)
	tx, ok := t.txs[hash]
	if !ok {
		log.Error("No transaction found to be deleted", "hash", hash)
		return false
	}
	delete(t.txs, hash)
	if _, exempt := t.exempt[hash]; exempt {
		delete(t.exempt, hash)
		return false
	}
	t.slots -= numSlots(tx)
	slotsGauge.Update(int64(t.slots))
	return true
}

// Recount recomputes the exempt set and regular slot count from the currently
// pooled transactions using isExempt. Callers must reheap the priced list
// afterwards so the price heap matches the new exempt set.
func (t *lookup) Recount() {
	t.lock.Lock()
	defer t.lock.Unlock()

	clear(t.exempt)
	slots := 0
	for hash, tx := range t.txs {
		if t.isExempt != nil && t.isExempt(tx) {
			t.exempt[hash] = struct{}{}
		} else {
			slots += numSlots(tx)
		}
	}
	t.slots = slots
	slotsGauge.Update(int64(t.slots))
}

// Clear resets the lookup structure, removing all stored entries.
func (t *lookup) Clear() {
	t.lock.Lock()
	defer t.lock.Unlock()

	t.slots = 0
	t.txs = make(map[common.Hash]*types.Transaction)
	t.exempt = make(map[common.Hash]struct{})
	t.auths = make(map[common.Address][]common.Hash)
}

// TxsBelowTip finds all non-exempt transactions below the given tip threshold.
// Exempt special-lane transactions carry no price and are never dropped on price.
func (t *lookup) TxsBelowTip(threshold *big.Int) types.Transactions {
	found := make(types.Transactions, 0, 128)
	t.RangePriced(func(hash common.Hash, tx *types.Transaction) bool {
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
