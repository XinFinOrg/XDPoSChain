// Copyright 2024 The go-ethereum Authors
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

package filtermaps

import (
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

func TestMatcher(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()

	ts.chain.addBlocks(100, 10, 10, 4, true)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()

	for i := 0; i < 2000; i++ {
		bhash := ts.chain.canonical[rand.Intn(len(ts.chain.canonical))]
		receipts := ts.chain.receipts[bhash]
		if len(receipts) == 0 {
			continue
		}
		receipt := receipts[rand.Intn(len(receipts))]
		if len(receipt.Logs) == 0 {
			continue
		}
		log := receipt.Logs[rand.Intn(len(receipt.Logs))]
		var ok bool
		addresses := make([]common.Address, rand.Intn(3))
		for i := range addresses {
			crand.Read(addresses[i][:])
		}
		if len(addresses) > 0 {
			addresses[rand.Intn(len(addresses))] = log.Address
			ok = true
		}
		topics := make([][]common.Hash, rand.Intn(len(log.Topics)+1))
		for j := range topics {
			topics[j] = make([]common.Hash, rand.Intn(3))
			for i := range topics[j] {
				crand.Read(topics[j][i][:])
			}
			if len(topics[j]) > 0 {
				topics[j][rand.Intn(len(topics[j]))] = log.Topics[j]
				ok = true
			}
		}
		if !ok {
			continue // cannot search for match-all pattern
		}
		mb := ts.fm.NewMatcherBackend()
		logs, err := GetPotentialMatches(context.Background(), mb, 0, 1000, addresses, topics)
		mb.Close()
		if err != nil {
			t.Fatalf("Log search error: %v", err)
		}
		var found bool
		for _, l := range logs {
			if l == log {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("Log search did not return expected log (addresses: %v, topics: %v, expected log: %v)", addresses, topics, *log)
		}
	}
}

// hookBackend forwards every request to the wrapped backend, optionally calling
// a hook first. Once armed, it counts the requests that were served without an
// error.
type hookBackend struct {
	MatcherBackend
	beforeGetFilterMapRows func()
	beforeGetLogByLvIndex  func()

	armed                  atomic.Bool
	servedRows, servedLogs atomic.Int32 // requests started after arming and served successfully
}

func (b *hookBackend) GetFilterMapRows(ctx context.Context, mapIndices []uint32, rowIndex uint32, baseLayerOnly bool) ([]FilterRow, error) {
	if b.beforeGetFilterMapRows != nil {
		b.beforeGetFilterMapRows()
	}
	armed := b.armed.Load()
	rows, err := b.MatcherBackend.GetFilterMapRows(ctx, mapIndices, rowIndex, baseLayerOnly)
	if armed && err == nil {
		b.servedRows.Add(1)
	}
	return rows, err
}

func (b *hookBackend) GetLogByLvIndex(ctx context.Context, lvIndex uint64) (*types.Log, error) {
	if b.beforeGetLogByLvIndex != nil {
		b.beforeGetLogByLvIndex()
	}
	armed := b.armed.Load()
	log, err := b.MatcherBackend.GetLogByLvIndex(ctx, lvIndex)
	if armed && err == nil {
		b.servedLogs.Add(1)
	}
	return log, err
}

// newMatcherTestSetup creates an indexed test chain and returns a matcher backend
// along with an address filter matching at least one of its logs.
func newMatcherTestSetup(t *testing.T) (*testSetup, *FilterMapsMatcherBackend, []common.Address) {
	ts := newTestSetup(t)
	ts.chain.addBlocks(100, 10, 10, 4, true)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()

	for _, bhash := range ts.chain.canonical {
		for _, receipt := range ts.chain.receipts[bhash] {
			if len(receipt.Logs) > 0 {
				return ts, ts.fm.NewMatcherBackend(), []common.Address{receipt.Logs[0].Address}
			}
		}
	}
	ts.close()
	t.Fatal("Test chain has no logs")
	return nil, nil, nil
}

// waitSearch waits for a log search to return its error.
func waitSearch(t *testing.T, errCh chan error) error {
	select {
	case err := <-errCh:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("Log search did not return")
		return nil
	}
}

// TestMatcherCancel checks that a cancelled search returns with the context
// error and does not process any further requests.
func TestMatcherCancel(t *testing.T) {
	ts, mb, addresses := newMatcherTestSetup(t)
	defer ts.close()
	defer mb.Close()

	// search with an already cancelled context
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := GetPotentialMatches(ctx, mb, 0, 1000, addresses, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("Search with cancelled context returned error %v, want %v", err, context.Canceled)
	}

	// cancel the search when it first accesses the filter maps
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()

	var (
		backend = &hookBackend{MatcherBackend: mb}
		once    sync.Once
		errCh   = make(chan error, 1)
	)
	backend.beforeGetFilterMapRows = func() {
		once.Do(func() {
			cancel()
			backend.armed.Store(true)
		})
	}
	go func() {
		_, err := GetPotentialMatches(ctx, backend, 0, 1000, addresses, nil)
		errCh <- err
	}()
	if err := waitSearch(t, errCh); !errors.Is(err, context.Canceled) {
		t.Fatalf("Cancelled search returned error %v, want %v", err, context.Canceled)
	}
	if rows, logs := backend.servedRows.Load(), backend.servedLogs.Load(); rows != 0 || logs != 0 {
		t.Fatalf("Cancelled search kept running (rows served: %d, logs served: %d)", rows, logs)
	}
}

// TestMatcherCancelWhileWaitingForIndexLock checks that log lookups waiting for
// the indexer to release the index lock do not proceed once the lock is
// released if the search has been cancelled in the meantime.
func TestMatcherCancelWhileWaitingForIndexLock(t *testing.T) {
	ts, mb, addresses := newMatcherTestSetup(t)
	defer ts.close()
	defer mb.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		backend = &hookBackend{MatcherBackend: mb}
		once    sync.Once
		locked  = make(chan struct{})
		errCh   = make(chan error, 1)
	)
	backend.beforeGetLogByLvIndex = func() {
		once.Do(func() {
			// stand in for the indexer writing a batch of rendered maps
			ts.fm.indexLock.Lock()
			backend.armed.Store(true)
			close(locked)
		})
	}
	go func() {
		_, err := GetPotentialMatches(ctx, backend, 0, 1000, addresses, nil)
		errCh <- err
	}()
	select {
	case <-locked:
	case err := <-errCh:
		t.Fatalf("Search finished without a log lookup (error: %v)", err)
	}
	cancel()
	ts.fm.indexLock.Unlock()

	if err := waitSearch(t, errCh); !errors.Is(err, context.Canceled) {
		t.Fatalf("Cancelled search returned error %v, want %v", err, context.Canceled)
	}
	if logs := backend.servedLogs.Load(); logs != 0 {
		t.Fatalf("Cancelled search looked up %d logs after the index lock was released", logs)
	}
}

func TestMatcherPartialRangeEndPointer(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()

	ts.chain.addBlocks(100, 10, 10, 4, true)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()

	// Stop the indexer before mutating the range; the indexer loop reads the
	// range without the index lock while waiting for a new head.
	fm := ts.fm
	ts.fm = nil // ts.close must not stop the indexer twice
	fm.Stop()

	// Find a log in the last full block below the head. The following block is
	// then the partially indexed block of the simulated temporary range, and its
	// start pointer is already stored by the full index.
	var (
		logBlock uint64
		logAddr  common.Address
	)
	for b := fm.indexedRange.blocks.Last() - 1; b > 0; b-- {
		for _, receipt := range ts.chain.receipts[ts.chain.canonical[b]] {
			if len(receipt.Logs) > 0 {
				logBlock, logAddr = b, receipt.Logs[0].Address
				break
			}
		}
		if logBlock != 0 {
			break
		}
	}
	if logBlock == 0 {
		t.Fatal("test chain has no log below the head")
	}
	partialBlock := logBlock + 1

	mb := fm.NewMatcherBackend()
	defer mb.Close()

	// Model the temporary range committed while a rewrite is in progress:
	// [0, partialBlock) is fully indexed and partialBlock is the partially
	// indexed block. The full index above already stored its start pointer.
	fm.indexLock.Lock()
	oldRange := fm.indexedRange.blocks
	oldHeadIndexed := fm.indexedRange.headIndexed
	fm.indexedRange.blocks = common.NewRange(uint64(0), partialBlock)
	fm.indexedRange.headIndexed = false
	fm.indexLock.Unlock()
	defer func() {
		fm.indexLock.Lock()
		fm.indexedRange.blocks = oldRange
		fm.indexedRange.headIndexed = oldHeadIndexed
		fm.indexLock.Unlock()
	}()

	ctx := context.Background()
	want, err := fm.getBlockLvPointer(partialBlock)
	if err != nil {
		t.Fatalf("failed to read start pointer of partial block %d: %v", partialBlock, err)
	}
	got, err := mb.GetBlockLvPointer(ctx, partialBlock)
	if err != nil {
		t.Fatalf("GetBlockLvPointer(%d) failed: %v", partialBlock, err)
	}
	if got != want {
		t.Fatalf("GetBlockLvPointer(%d) = %d, want %d (start of the partial block)", partialBlock, got, want)
	}
	// A request past the partially indexed block is clamped to its start
	// pointer, the exclusive end of the fully indexed range.
	got, err = mb.GetBlockLvPointer(ctx, partialBlock+1)
	if err != nil {
		t.Fatalf("GetBlockLvPointer(%d) failed: %v", partialBlock+1, err)
	}
	if got != want {
		t.Fatalf("GetBlockLvPointer(%d) = %d, want %d (clamped to the start of the partial block)", partialBlock+1, got, want)
	}

	logs, err := GetPotentialMatches(ctx, mb, 0, logBlock, []common.Address{logAddr}, nil)
	if err != nil {
		t.Fatalf("log search failed: %v", err)
	}
	for _, log := range logs {
		if log.BlockNumber == logBlock && log.Address == logAddr {
			return
		}
	}
	t.Fatalf("log search ending at block %d omitted a log from that block", logBlock)
}

// TestMatcherIntermediateBatchEndPointer checks the partial-head endpoint while
// the renderer has published a temporary range between write batches. The
// renderer is paused after an intermediate commit, so the test sees the same
// range a crash or a concurrent matcher read would see.
func TestMatcherIntermediateBatchEndPointer(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()

	ts.chain.addBlocks(100, 5, 2, 4, false)
	ts.setHistory(0, false)
	ts.fm.WaitIdle()

	// Force multi-batch writes so the temporary range is published while the
	// rewrite is still in progress.
	fm := ts.fm
	fm.testRowsPerBatch = 4

	var (
		checked  bool
		checkErr error
	)
	fm.testProcessEventsHook = func() {
		if checked || !fm.hasTempRange || fm.indexedRange.blocks.IsEmpty() {
			return
		}
		checked = true

		blocks := fm.indexedRange.blocks
		lastFull, partial := blocks.Last(), blocks.AfterLast()
		if partial != lastFull+1 {
			checkErr = fmt.Errorf("temporary range is not contiguous: last full block %d, partial block %d", lastFull, partial)
			return
		}
		mb := fm.NewMatcherBackend()
		defer mb.Close()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()

		got, err := mb.GetBlockLvPointer(ctx, partial)
		if err != nil {
			checkErr = fmt.Errorf("failed to read the partial block pointer: %w", err)
			return
		}
		want, err := fm.getBlockLvPointer(partial)
		if err != nil {
			checkErr = fmt.Errorf("failed to read the partial block pointer directly: %w", err)
			return
		}
		if got != want {
			checkErr = fmt.Errorf("GetBlockLvPointer(%d) = %d, want %d (start of the partial block)", partial, got, want)
			return
		}
		wrong, err := fm.getBlockLvPointer(lastFull)
		if err != nil {
			checkErr = fmt.Errorf("failed to read the last full block pointer: %w", err)
			return
		}
		if got == wrong {
			checkErr = fmt.Errorf("GetBlockLvPointer(%d) returned the start of the last full block", partial)
			return
		}
		// A search ending at the last fully indexed block must still return
		// its logs while the rewrite is between batches.
		hash := ts.chain.GetCanonicalHash(lastFull)
		for _, receipt := range ts.chain.GetReceiptsByHash(hash) {
			if len(receipt.Logs) == 0 {
				continue
			}
			addr := receipt.Logs[0].Address
			logs, err := GetPotentialMatches(ctx, mb, 0, lastFull, []common.Address{addr}, nil)
			if err != nil {
				checkErr = fmt.Errorf("log search failed: %w", err)
				return
			}
			for _, log := range logs {
				if log.BlockNumber == lastFull && log.Address == addr {
					return
				}
			}
			checkErr = fmt.Errorf("log search ending at block %d omitted its log", lastFull)
			return
		}
		checkErr = fmt.Errorf("block %d has no receipt log to search", lastFull)
	}

	// Extend the chain to trigger a head rewrite with multiple write batches.
	ts.chain.addBlocks(50, 5, 2, 4, false)
	ts.fm.WaitIdle()

	if !checked {
		t.Fatal("rewrite never published a temporary range")
	}
	if checkErr != nil {
		t.Fatal(checkErr)
	}
}
