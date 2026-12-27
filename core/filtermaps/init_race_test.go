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

package filtermaps

import (
	"bytes"
	"context"
	"errors"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
)

type failFilterMapsCleanupDB struct {
	ethdb.KeyValueStore
	fmCalls      atomic.Int32
	inReset      chan struct{}
	releaseReset chan struct{}
}

type failingIterator struct {
	ethdb.Iterator
	err error
}

func (it *failingIterator) Error() error { return it.err }

func (db *failFilterMapsCleanupDB) NewIterator(prefix, start []byte) ethdb.Iterator {
	if bytes.HasPrefix(prefix, []byte("fm-")) || bytes.HasPrefix(start, []byte("fm-")) {
		switch db.fmCalls.Add(1) {
		case 1:
			return &failingIterator{
				Iterator: db.KeyValueStore.NewIterator(prefix, start),
				err:      errors.New("simulated filter maps cleanup failure"),
			}
		case 2:
			if db.inReset != nil {
				close(db.inReset)
				<-db.releaseReset
			}
		}
	}
	return db.KeyValueStore.NewIterator(prefix, start)
}

func TestInitFailureSyncLogIndexNoRace(t *testing.T) {
	t.Parallel()

	base := rawdb.NewMemoryDatabase()
	defer base.Close()
	releaseReset := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseReset) }) }
	db := &failFilterMapsCleanupDB{
		KeyValueStore: base,
		inReset:       make(chan struct{}),
		releaseReset:  releaseReset,
	}

	h0 := testBlockHash(1, 0)
	h1 := testBlockHash(1, 1)
	chain := &reorgTestChain{
		canonical: map[uint64]common.Hash{0: h0, 1: h1},
		headers: map[common.Hash]*types.Header{
			h0: {Number: big.NewInt(0)},
			h1: {Number: big.NewInt(1), ParentHash: h0},
		},
	}
	view := NewChainView(chain, 1, h1)
	if view == nil {
		t.Fatal("NewChainView returned nil")
	}

	fm, err := NewFilterMaps(db, view, 0, 0, DefaultParams, Config{HashScheme: false})
	if err != nil {
		t.Fatalf("NewFilterMaps: %v", err)
	}
	mb := fm.NewMatcherBackend()
	defer mb.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	// Start a concurrent SyncLogIndex caller and wait until it registers its request.
	resCh := make(chan SyncRange, 1)
	errCh := make(chan error, 1)
	go func() {
		sr, err := mb.SyncLogIndex(ctx)
		if err != nil {
			errCh <- err
			return
		}
		resCh <- sr
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		fm.matcherSyncMu.Lock()
		n := len(fm.matcherSyncRequests)
		fm.matcherSyncMu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for SyncLogIndex to register request")
		}
		time.Sleep(time.Millisecond)
	}

	fm.Start()
	defer func() {
		release()
		fm.Stop()
	}()

	// Wait until f.reset() is executing its DeleteFilterMapsDb pass.
	select {
	case <-db.inReset:
	case <-ctx.Done():
		t.Fatal("timed out waiting for reset() after init() failure")
	}

	// While reset() is still running, disabledCh must remain open so SyncLogIndex
	// cannot observe a concurrent reset() write to indexedView.
	select {
	case <-fm.disabledCh:
		t.Fatal("disabledCh closed before reset() completed")
	default:
	}

	release()

	select {
	case err := <-errCh:
		t.Fatalf("SyncLogIndex returned unexpected error: %v", err)
	case sr := <-resCh:
		if sr.IndexedView != nil {
			t.Fatalf("SyncLogIndex after init failure returned non-nil IndexedView: %v", sr.IndexedView)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for SyncLogIndex to return after disableForError")
	}
}
