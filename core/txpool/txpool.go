// Copyright 2023 The go-ethereum Authors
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

package txpool

import (
	"errors"
	"fmt"
	"maps"
	"math/big"
	"sync"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// TxStatus is the current status of a transaction as seen by the pool.
type TxStatus uint

const (
	TxStatusUnknown TxStatus = iota
	TxStatusQueued
	TxStatusPending
	TxStatusIncluded
)

// BlockChain defines the minimal set of methods needed to back a tx pool with
// a chain. Exists to allow mocking the live chain out of tests.
type BlockChain interface {
	// Config retrieves the chain's fork configuration.
	Config() *params.ChainConfig

	// CurrentBlock returns the current head of the chain.
	CurrentBlock() *types.Header

	// SubscribeChainHeadEvent subscribes to new blocks being added to the chain.
	SubscribeChainHeadEvent(ch chan<- core.ChainHeadEvent) event.Subscription

	// StateAt returns a state database for a given root hash (generally the head).
	StateAt(root common.Hash) (*state.StateDB, error)
}

// TxPool is an aggregator for various transaction specific pools, collectively
// tracking all the transactions deemed interesting by the node. Transactions
// enter the pool when they are received from the network or submitted locally.
// They exit the pool when they are included in the blockchain or evicted due to
// resource constraints.
type TxPool struct {
	subpools []SubPool // List of subpools for specialized transaction handling
	chain    BlockChain

	stateLock sync.RWMutex   // The lock for protecting state instance
	state     *state.StateDB // Current state at the blockchain head

	localTracker LocalTracker // Optional tracker for local tx submissions

	subs event.SubscriptionScope // Subscription scope to unsubscribe all on shutdown
	quit chan chan error         // Quit channel to tear down the head updater
	term chan struct{}           // Termination channel to detect a closed pool

	newHeadCh  chan core.ChainHeadEvent // Channel of chain head events to trigger subpool resets
	newHeadSub event.Subscription       // Subscription to the chain head events

	sync chan chan error // Testing / simulator channel to block until internal reset is done
}

// LocalTracker is the minimal local transaction tracking functionality used by
// TxPool local submission helpers.
type LocalTracker interface {
	Track(tx *types.Transaction)
	IsRetryableReject(err error) bool
}

// New creates a new transaction pool to gather, sort and filter inbound
// transactions from the network.
func New(gasTip uint64, chain BlockChain, subpools []SubPool) (*TxPool, error) {
	// Retrieve the current head so that all subpools and this main coordinator
	// pool will have the same starting state, even if the chain moves forward
	// during initialization.
	head := chain.CurrentBlock()

	// Initialize the state with head block, or fallback to empty one in
	// case the head state is not available (might occur when node is not
	// fully synced).
	statedb, err := chain.StateAt(head.Root)
	if err != nil {
		statedb, err = chain.StateAt(types.EmptyRootHash)
	}
	if err != nil {
		return nil, err
	}
	pool := &TxPool{
		subpools:  subpools,
		chain:     chain,
		state:     statedb,
		quit:      make(chan chan error),
		term:      make(chan struct{}),
		sync:      make(chan chan error),
		newHeadCh: make(chan core.ChainHeadEvent),
	}
	// Subscribe to chain head events synchronously, before any block is inserted,
	// so head events emitted right after initialization are not lost.
	pool.newHeadSub = chain.SubscribeChainHeadEvent(pool.newHeadCh)
	reserver := NewReservationTracker()
	for i, subpool := range subpools {
		if err := subpool.Init(gasTip, head, reserver.NewHandle(i)); err != nil {
			// The head event subscription is normally released by the loop's
			// defer, which never runs on this error path. Unsubscribe now, or
			// the chain feed keeps sending head events into an unconsumed,
			// unbuffered channel and blocks on the next head publication.
			pool.newHeadSub.Unsubscribe()
			for j := i - 1; j >= 0; j-- {
				subpools[j].Close()
			}
			return nil, err
		}
	}
	go pool.loop(head)
	return pool, nil
}

// Close terminates the transaction pool and all its subpools.
func (p *TxPool) Close() error {
	var errs []error

	// Terminate the reset loop and wait for it to finish
	errc := make(chan error)
	p.quit <- errc
	if err := <-errc; err != nil {
		errs = append(errs, err)
	}
	// Terminate each subpool
	for _, subpool := range p.subpools {
		if err := subpool.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	// Unsubscribe anyone still listening for tx events
	p.subs.Close()

	if len(errs) > 0 {
		return fmt.Errorf("subpool close errors: %v", errs)
	}
	return nil
}

// loop is the transaction pool's main event loop, waiting for and reacting to
// outside blockchain events as well as for various reporting and transaction
// eviction events.
func (p *TxPool) loop(head *types.Header) {
	// Close the termination marker when the pool stops
	defer close(p.term)

	// Consume chain head events to trigger subpool resets. The subscription is
	// established synchronously in New, so head events emitted immediately after
	// initialization are delivered instead of being lost.
	newHeadCh := p.newHeadCh
	defer p.newHeadSub.Unsubscribe()

	// Track the previous and current head to feed to an idle reset
	var (
		oldHead = head
		newHead = oldHead
	)
	// Consume chain head events and start resets when none is running
	var (
		resetBusy = make(chan struct{}, 1) // Allow 1 reset to run concurrently
		resetDone = make(chan *types.Header)

		resetForced bool       // Whether a forced reset was requested, only used in simulator mode
		resetWaiter chan error // Channel waiting on a forced reset, only used in simulator mode
	)
	// Notify the live reset waiter when the pool terminates. The send blocks
	// until Sync() picks it up; it cannot abort via p.term (closed only after
	// this defer runs), so the notification is guaranteed to be delivered.
	defer func() {
		if resetWaiter != nil {
			resetWaiter <- errors.New("pool already terminated")
			resetWaiter = nil
		}
	}()
	var errc chan error
	for errc == nil {
		// Something interesting might have happened, run a reset if there is
		// one needed but none is running. The resetter will run on its own
		// goroutine to allow chain head events to be consumed contiguously.
		if newHead != oldHead || resetForced {
			// Try to inject a busy marker and start a reset if successful
			select {
			case resetBusy <- struct{}{}:
				// Updates the statedb with the new chain head. The head state may be
				// unavailable if the initial state sync has not yet completed.
				if statedb, err := p.chain.StateAt(newHead.Root); err != nil {
					log.Error("Failed to reset txpool state", "err", err)
				} else {
					p.stateLock.Lock()
					p.state = statedb
					p.stateLock.Unlock()
				}

				// Busy marker injected, start a new subpool reset
				go func(oldHead, newHead *types.Header) {
					for _, subpool := range p.subpools {
						subpool.Reset(oldHead, newHead)
					}
					select {
					case resetDone <- newHead:
					case <-p.term:
					}
				}(oldHead, newHead)

				// If the reset operation was explicitly requested, consider it
				// being fulfilled and drop the request marker. If it was not,
				// this is a noop.
				resetForced = false

			default:
				// Reset already running, wait until it finishes.
				//
				// Note, this will not drop any forced reset request. If a forced
				// reset was requested, but we were busy, then when the currently
				// running reset finishes, a new one will be spun up.
			}
		}
		// Wait for the next chain head event or a previous reset finish
		select {
		case event := <-newHeadCh:
			// Chain moved forward, store the head for later consumption
			newHead = event.Block.Header()

		case head := <-resetDone:
			// Previous reset finished, update the old head and allow a new reset
			oldHead = head
			<-resetBusy

			// If someone is waiting for a reset to finish, notify them, unless
			// the forced op is still pending. In that case, wait another round
			// of resets.
			if resetWaiter != nil && !resetForced {
				// Block until the waiter receives the notification. Sync() is
				// guaranteed to be waiting on its waiter channel (it cannot
				// abort via p.term while this loop is still running), so a
				// non-blocking send here could drop the notification and leave
				// Sync() blocked forever.
				resetWaiter <- nil
				resetWaiter = nil
			}

		case errc = <-p.quit:
			// Termination requested, break out on the next loop round

		case syncc := <-p.sync:
			// Transaction pool is running inside a simulator, and we are about
			// to create a new block. Request a forced sync operation to ensure
			// that any running reset operation finishes to make block imports
			// deterministic. On top of that, run a new reset operation to make
			// transaction insertions deterministic instead of being stuck in a
			// queue waiting for a reset.
			if resetWaiter != nil {
				// A previous sync waiter is still pending; notify it to avoid
				// leaking a goroutine waiting on the old channel.
				resetWaiter <- errors.New("sync request superseded by a new request")
				resetWaiter = nil
			}
			resetForced = true
			resetWaiter = syncc
		}
	}
	// Notify the closer of termination (no error possible for now)
	errc <- nil
}

// SetGasTip updates the minimum gas tip required by the transaction pool for a
// new transaction, and drops all transactions below this threshold.
func (p *TxPool) SetGasTip(tip *big.Int) error {
	for _, subpool := range p.subpools {
		if err := subpool.SetGasTip(tip); err != nil {
			return err
		}
	}
	return nil
}

// Has returns an indicator whether the pool has a transaction cached with the
// given hash.
func (p *TxPool) Has(hash common.Hash) bool {
	for _, subpool := range p.subpools {
		if subpool.Has(hash) {
			return true
		}
	}
	return false
}

// Get returns a transaction if it is contained in the pool, or nil otherwise.
func (p *TxPool) Get(hash common.Hash) *types.Transaction {
	for _, subpool := range p.subpools {
		if tx := subpool.Get(hash); tx != nil {
			return tx
		}
	}
	return nil
}

// Add enqueues a batch of transactions into the pool if they are valid. Due
//
// Note, if sync is set the method will block until all internal maintenance
// related to the add is finished. Only use this during tests for determinism.
func (p *TxPool) Add(txs []*types.Transaction, sync bool) []error {
	// Split the input transactions between the subpools. It shouldn't really
	// happen that we receive merged batches, but better graceful than strange
	// errors.
	//
	// We also need to track how the transactions were split across the subpools,
	// so we can piece back the returned errors into the original order.
	txsets := make([][]*types.Transaction, len(p.subpools))
	splits := make([]int, len(txs))

	for i, tx := range txs {
		// Mark this transaction belonging to no-subpool
		splits[i] = -1

		// Try to find a subpool that accepts the transaction
		for j, subpool := range p.subpools {
			if subpool.Filter(tx) {
				txsets[j] = append(txsets[j], tx)
				splits[i] = j
				break
			}
		}
	}
	// Add the transactions split apart to the individual subpools and piece
	// back the errors into the original sort order.
	errsets := make([][]error, len(p.subpools))
	for i := 0; i < len(p.subpools); i++ {
		errsets[i] = p.subpools[i].Add(txsets[i], sync)
	}
	errs := make([]error, len(txs))
	for i, split := range splits {
		// If the transaction was rejected by all subpools, mark it unsupported
		if split == -1 {
			errs[i] = core.ErrTxTypeNotSupported
			continue
		}
		// Find which subpool handled it and pull in the corresponding error
		errs[i] = errsets[split][0]
		errsets[split] = errsets[split][1:]
	}
	return errs
}

// untrackLocalTracker is optionally implemented by a LocalTracker to retire
// transactions evicted permanently by a subpool.
type untrackLocalTracker interface {
	Untrack(hashes ...common.Hash)
}

// specialEvictSubPool is optionally implemented by a SubPool that can notify
// a callback when pooled special transactions are permanently evicted.
type specialEvictSubPool interface {
	SetSpecialEvictCallback(fn func([]common.Hash))
}

// signerCheckSubPool is optionally implemented by a SubPool that accepts a
// head-scoped, error-aware signer check.
type signerCheckSubPool interface {
	SetSignerCheck(f SignerCheckFunc)
}

// SetLocalTracker configures an optional tracker that will receive all local
// transaction submissions.
func (p *TxPool) SetLocalTracker(tracker LocalTracker) {
	p.localTracker = tracker
	var cb func([]common.Hash)
	if tracker != nil {
		if ut, ok := tracker.(untrackLocalTracker); ok {
			cb = func(hashes []common.Hash) {
				ut.Untrack(hashes...)
			}
		}
	}
	for _, subpool := range p.subpools {
		if sp, ok := subpool.(specialEvictSubPool); ok {
			sp.SetSpecialEvictCallback(cb)
		}
	}
}

// AddLocal enqueues a single local transaction into the pool and return the
// original error. The transaction will be tracked if it was accepted, already
// known to the pool, or rejected for a temporary reason, allowing the local
// tracker to implement re-journal and re-submit flows.
func (p *TxPool) AddLocal(tx *types.Transaction, sync bool) error {
	err := p.Add([]*types.Transaction{tx}, sync)[0]
	if p.localTracker != nil {
		// An already-known transaction is in the desired state: it lost a race
		// to a concurrent submission of the same transaction, so track it to
		// keep the local resubmit protection, but still surface the error.
		if err == nil || p.localTracker.IsRetryableReject(err) || errors.Is(err, ErrAlreadyKnown) {
			p.localTracker.Track(tx)
		}
	}
	return err
}

// Pending retrieves all currently processable transactions, grouped by origin
// account and sorted by nonce.
//
// The transactions can also be pre-filtered by the dynamic fee components to
// reduce allocations and load on downstream subsystems.
func (p *TxPool) Pending(filter PendingFilter) map[common.Address][]*LazyTransaction {
	txs := make(map[common.Address][]*LazyTransaction)
	for _, subpool := range p.subpools {
		maps.Copy(txs, subpool.Pending(filter))
	}
	return txs
}

// SubscribeTransactions registers a subscription for new transaction events,
// supporting feeding only newly seen or also resurrected transactions.
func (p *TxPool) SubscribeTransactions(ch chan<- core.NewTxsEvent, reorgs bool) event.Subscription {
	subs := make([]event.Subscription, len(p.subpools))
	for i, subpool := range p.subpools {
		subs[i] = subpool.SubscribeTransactions(ch, reorgs)
	}
	return p.subs.Track(event.JoinSubscriptions(subs...))
}

// PoolNonce returns the PENDING nonce of an account: the next nonce with all
// transactions executable by the pool already applied on top, i.e. the on-chain
// nonce plus the account's executable transactions in the pool. A transaction
// built on it is stacked behind the ones still in the pool.
//
// Not to be confused with Nonce, which returns the ON-CHAIN nonce. SubPool.Nonce,
// despite its name, is the pending nonce, and this method aggregates it. The
// names follow upstream (go-ethereum #31496); before that rename, TxPool.Nonce
// returned this value, so code written against older versions may mean this.
func (p *TxPool) PoolNonce(addr common.Address) uint64 {
	// Since (for now) accounts are unique to subpools, only one pool will have
	// (at max) a non-state nonce. To avoid stateful lookups, just return the
	// highest nonce for now.
	var nonce uint64
	for _, subpool := range p.subpools {
		if next := subpool.Nonce(addr); nonce < next {
			nonce = next
		}
	}
	return nonce
}

// Nonce returns the ON-CHAIN nonce of an account: the next nonce at the pool's
// current head, ignoring every transaction still in the pool. A transaction built
// on it takes the nonce of the account's oldest unmined transaction, if any.
//
// Not to be confused with PoolNonce, which returns the PENDING nonce, nor with
// SubPool.Nonce / LegacyPool.Nonce, which also return the pending nonce despite
// sharing this name. The pool refreshes its head state asynchronously on each
// chain head event, so right after a block import this can lag one head behind.
func (p *TxPool) Nonce(addr common.Address) uint64 {
	p.stateLock.RLock()
	defer p.stateLock.RUnlock()

	return p.state.GetNonce(addr)
}

// MinGasPrice returns the gas price floor the pool enforces on the transactions
// it admits. A pooled transaction can only be included from the next block
// onwards, so the floor is resolved at the height of the block pending on top
// of the current head, the height admission validation prices a transaction at.
//
// The head here is the chain's, which advances on block insertion, while
// admission resolves it against the subpool's, which follows on head events.
// The two drift for as long as a head event is in flight, so a floor read in
// that window can differ from the one admission applies. It self-corrects on
// the next recheck, whose period is orders of magnitude longer than the window.
func (p *TxPool) MinGasPrice() *big.Int {
	return params.GetMinGasPrice(p.PendingBlockNumber(), p.chain.Config())
}

// PendingBlockNumber returns the height of the block pending on top of the
// chain head: the earliest block a pooled transaction can be included in.
// Returns nil if no chain head is known.
func (p *TxPool) PendingBlockNumber() *big.Int {
	var number *big.Int
	if head := p.chain.CurrentBlock(); head != nil {
		number = head.Number
	}
	return PendingBlockNumber(number)
}

// Stats retrieves the current pool stats, namely the number of pending and the
// number of queued (non-executable) transactions.
func (p *TxPool) Stats() (int, int) {
	var runnable, blocked int
	for _, subpool := range p.subpools {
		run, block := subpool.Stats()

		runnable += run
		blocked += block
	}
	return runnable, blocked
}

// Content retrieves the data content of the transaction pool, returning all the
// pending as well as queued transactions, grouped by account and sorted by nonce.
func (p *TxPool) Content() (map[common.Address][]*types.Transaction, map[common.Address][]*types.Transaction) {
	var (
		runnable = make(map[common.Address][]*types.Transaction)
		blocked  = make(map[common.Address][]*types.Transaction)
	)
	for _, subpool := range p.subpools {
		run, block := subpool.Content()

		for addr, txs := range run {
			runnable[addr] = txs
		}
		for addr, txs := range block {
			blocked[addr] = txs
		}
	}
	return runnable, blocked
}

// ContentFrom retrieves the data content of the transaction pool, returning the
// pending as well as queued transactions of this address, grouped by nonce.
func (p *TxPool) ContentFrom(addr common.Address) ([]*types.Transaction, []*types.Transaction) {
	for _, subpool := range p.subpools {
		run, block := subpool.ContentFrom(addr)
		if len(run) != 0 || len(block) != 0 {
			return run, block
		}
	}
	return []*types.Transaction{}, []*types.Transaction{}
}

// Status returns the known status (unknown/pending/queued) of a transaction
// identified by its hashes.
func (p *TxPool) Status(hash common.Hash) TxStatus {
	for _, subpool := range p.subpools {
		if status := subpool.Status(hash); status != TxStatusUnknown {
			return status
		}
	}
	return TxStatusUnknown
}

// SetSigner sets the function to identify signer accounts.
func (p *TxPool) SetSigner(f func(address common.Address) bool) {
	for _, subpool := range p.subpools {
		subpool.SetSigner(f)
	}
}

// SetSignerCheck sets a head-scoped, error-aware function to identify signer
// accounts on subpools that support it.
func (p *TxPool) SetSignerCheck(f SignerCheckFunc) {
	for _, subpool := range p.subpools {
		if sp, ok := subpool.(signerCheckSubPool); ok {
			sp.SetSignerCheck(f)
		}
	}
}

// IsSigner checks if the given address is a signer.
func (p *TxPool) IsSigner(addr common.Address) bool {
	for _, subpool := range p.subpools {
		if subpool.IsSigner(addr) {
			return true
		}
	}
	return false
}

// Sync is a helper method for unit tests or simulator runs where the chain events
// are arriving in quick succession, without any time in between them to run the
// internal background reset operations. This method will run an explicit reset
// operation to ensure the pool stabilises, thus avoiding flaky behavior.
//
// Note, this method is only used for testing and is susceptible to DoS vectors.
// In production code, the pool is meant to reset on a separate thread.
func (p *TxPool) Sync() error {
	waiter := make(chan error)
	select {
	case p.sync <- waiter:
		return <-waiter
	case <-p.term:
		return errors.New("pool already terminated")
	}
}
