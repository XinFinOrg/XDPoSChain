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

package legacypool

import (
	"fmt"
	"sort"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/txpool"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// batchOrder returns the indexes of the valid batch transactions in the order
// they should be inserted. Transactions of one sender are processed in
// ascending nonce order (ties keep their input order), while senders keep the
// order in which they first appear. A gap filler therefore enters the queue
// before the transactions above it, so admission judges the real queue the
// sender will have instead of an intermediate one.
func batchOrder(pool *LegacyPool, txs []*types.Transaction, errs []error) []int {
	var senders []common.Address
	groups := make(map[common.Address][]int)
	for i, tx := range txs {
		if errs[i] != nil {
			continue
		}
		from, _ := types.Sender(pool.signer, tx)
		if _, ok := groups[from]; !ok {
			senders = append(senders, from)
		}
		groups[from] = append(groups[from], i)
	}
	order := make([]int, 0, len(txs))
	for _, from := range senders {
		idxs := groups[from]
		sort.SliceStable(idxs, func(i, j int) bool {
			return txs[idxs[i]].Nonce() < txs[idxs[j]].Nonce()
		})
		order = append(order, idxs...)
	}
	return order
}

// batchResults tracks transactions inserted by this addTxsLocked pass so a
// trim or eviction in the same pass can report them as rejected, along with
// same-nonce replacement predecessors.
type batchResults struct {
	pool     *LegacyPool
	errs     []error
	inserted map[common.Hash]int
	lastAt   map[batchKey]int
	prev     []int
	valid    *int64
}

type batchKey struct {
	from  common.Address
	nonce uint64
}

func newBatchResults(pool *LegacyPool, txs []*types.Transaction, errs []error, valid *int64) *batchResults {
	prev := make([]int, len(txs))
	for i := range prev {
		prev[i] = -1
	}
	return &batchResults{
		pool:     pool,
		errs:     errs,
		inserted: make(map[common.Hash]int),
		lastAt:   make(map[batchKey]int),
		prev:     prev,
		valid:    valid,
	}
}

// added records a successful insertion of txs[idx].
func (r *batchResults) added(idx int, tx *types.Transaction) {
	from, _ := types.Sender(r.pool.signer, tx)
	key := batchKey{from, tx.Nonce()}
	if p, ok := r.lastAt[key]; ok {
		r.prev[idx] = p
	}
	r.lastAt[key] = idx
	r.inserted[tx.Hash()] = idx
	*r.valid++
}

// withdraw marks every transaction in tx's replacement chain that this batch
// inserted and then lost (by a trim or a global eviction) as rejected, and
// reports whether tx belonged to this batch. A victim an earlier call admitted
// is left alone: this batch is not the one that accepted it.
func (r *batchResults) withdraw(tx *types.Transaction) bool {
	idx, ok := r.inserted[tx.Hash()]
	if !ok {
		return false
	}
	from, _ := types.Sender(r.pool.signer, tx)
	for ; idx >= 0; idx = r.prev[idx] {
		if r.errs[idx] != nil {
			break
		}
		r.errs[idx] = r.pool.futureQueueLimitError(from)
		queuedAdmissionMeter.Mark(1)
		*r.valid--
	}
	return true
}

// has reports whether the batch inserted tx and has not withdrawn it.
func (r *batchResults) has(tx *types.Transaction) bool {
	idx, ok := r.inserted[tx.Hash()]
	return ok && idx >= 0 && r.errs[idx] == nil
}

// futureQueueLimitError reports the admission capacity error for an account.
func (pool *LegacyPool) futureQueueLimitError(from common.Address) error {
	queued := 0
	if list, ok := pool.queue.get(from); ok {
		queued = list.Len()
	}
	return fmt.Errorf("%w: queued %d txs", txpool.ErrAccountLimitExceeded, queued)
}
