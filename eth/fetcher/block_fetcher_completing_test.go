// Copyright 2026 The XDPoSChain Authors
// This file is part of the XDPoSChain library.
//
// The XDPoSChain library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The XDPoSChain library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the XDPoSChain library. If not, see <http://www.gnu.org/licenses/>.

package fetcher

import (
	"math/big"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	eth "github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
)

// headerAge backdates headers so completing entries expire ~1s after the body
// request, while staying under fetchTimeout until they reach completing.
const headerAge = fetchTimeout - time.Second

// waitPastFetchTimeout keeps the loop waking until headerAge entries expire,
// then stops it so the test can read the fetcher's maps.
func waitPastFetchTimeout(t *testing.T, f *BlockFetcher) {
	t.Helper()
	deadline := time.Now().Add(fetchTimeout - headerAge + 500*time.Millisecond)
	for time.Now().Before(deadline) {
		syncLoop(t, f)
		time.Sleep(50 * time.Millisecond)
	}
	f.Stop()
	<-f.loopDone
}

func waitBodyRequest(t *testing.T, completing chan []common.Hash) {
	t.Helper()
	select {
	case <-completing:
	case <-time.After(2 * time.Second):
		t.Fatal("body was never requested")
	}
}

// TestCompletingExpiresWithoutBody: a body that never arrives must not leave
// its completing entry behind after fetchTimeout.
func TestCompletingExpiresWithoutBody(t *testing.T) {
	tester := newTester(t)
	f := tester.fetcher

	header := &types.Header{
		ParentHash: genesis.Hash(),
		Number:     big.NewInt(1),
		TxHash:     common.Hash{1}, // non-empty, so a body is requested
		UncleHash:  types.EmptyUncleHash,
		Difficulty: big.NewInt(1),
	}
	hash := header.Hash()

	completing := make(chan []common.Hash, 1)
	f.completingHook = func(hashes []common.Hash) { completing <- hashes }

	serveHeader := func(common.Hash, chan *eth.Response) (*eth.Request, error) {
		go f.FilterHeaders(capTestPeer, []*types.Header{header}, time.Now().Add(-headerAge))
		return nil, nil
	}
	withholdBody := func([]common.Hash, chan *eth.Response) (*eth.Request, error) { return nil, nil }

	if err := f.Notify(capTestPeer, hash, 1, time.Now().Add(-arriveTimeout), serveHeader, withholdBody); err != nil {
		t.Fatal(err)
	}
	waitBodyRequest(t, completing)
	waitPastFetchTimeout(t, f)

	if _, ok := f.completing[hash]; ok {
		t.Fatalf("completing entry for %x survived past fetchTimeout with no body delivered", hash)
	}
}

// TestCompletingKeptWhileQueued: a block whose body arrived and is waiting in
// the import queue must keep its completing entry.
func TestCompletingKeptWhileQueued(t *testing.T) {
	tester := newTester(t)
	f := tester.fetcher

	// Block 4 has a transaction, so its body is requested. It stays queued because
	// the tester's head is genesis: the import loop pushes back any block above
	// height+1 without looking at its parent.
	hashes, blocks := makeChain(4, 0, genesis)
	hash := hashes[0]
	if blocks[hash].NumberU64() != 4 || len(blocks[hash].Transactions()) == 0 {
		t.Fatalf("test chain: want block 4 with transactions, have number %d with %d txs",
			blocks[hash].NumberU64(), len(blocks[hash].Transactions()))
	}

	completing := make(chan []common.Hash, 1)
	f.completingHook = func(hashes []common.Hash) { completing <- hashes }

	headerFetcher := tester.makeHeaderFetcher(capTestPeer, blocks, -headerAge)
	bodyFetcher := tester.makeBodyFetcher(capTestPeer, blocks, 0)
	if err := f.Notify(capTestPeer, hash, 4, time.Now().Add(-arriveTimeout), headerFetcher, bodyFetcher); err != nil {
		t.Fatal(err)
	}
	waitBodyRequest(t, completing)
	waitPastFetchTimeout(t, f)

	if f.queued[hash] == nil {
		t.Fatalf("block %x was not queued for import; the test did not reach the queued state", hash)
	}
	if _, ok := f.completing[hash]; !ok {
		t.Fatalf("completing entry for queued block %x was expired; only unfinished retrievals should be", hash)
	}
}

// TestCompletingKeptWhileQueuedEmpty: a header-only block waiting in the import
// queue must keep its completing entry too. Its header request used to stay in
// fetching, so the fetching sweep expired the completing entry with it.
func TestCompletingKeptWhileQueuedEmpty(t *testing.T) {
	tester := newTester(t)
	f := tester.fetcher

	// Block 4 is empty, so its body request is skipped. It stays queued because the
	// tester's head is genesis: the import loop pushes back any block above
	// height+1 without looking at its parent.
	header := &types.Header{
		ParentHash: common.Hash{0xde, 0xad},
		Number:     big.NewInt(4),
		TxHash:     types.EmptyTxsHash,
		UncleHash:  types.EmptyUncleHash,
		Difficulty: big.NewInt(1),
	}
	hash := header.Hash()

	serveHeader := func(common.Hash, chan *eth.Response) (*eth.Request, error) {
		go f.FilterHeaders(capTestPeer, []*types.Header{header}, time.Now().Add(-headerAge))
		return nil, nil
	}
	noBody := func([]common.Hash, chan *eth.Response) (*eth.Request, error) { return nil, nil }
	if err := f.Notify(capTestPeer, hash, 4, time.Now().Add(-arriveTimeout), serveHeader, noBody); err != nil {
		t.Fatal(err)
	}
	waitPastFetchTimeout(t, f)

	if f.queued[hash] == nil {
		t.Fatalf("block %x was not queued for import; the test did not reach the queued state", hash)
	}
	if _, ok := f.completing[hash]; !ok {
		t.Fatalf("completing entry for queued empty block %x was expired; only unfinished retrievals should be", hash)
	}
	if _, ok := f.fetching[hash]; ok {
		t.Fatalf("fetching entry for empty block %x outlived its header delivery", hash)
	}
}

// TestAnnounceAfterIdleExpiry: an announcement arriving after a body request
// expired must be accepted even if the loop stayed idle past fetchTimeout, so no
// sweep ran before it.
func TestAnnounceAfterIdleExpiry(t *testing.T) {
	tester := newTester(t)
	f := tester.fetcher
	rec := newAnnounceRecorder(f)

	header := &types.Header{
		ParentHash: genesis.Hash(),
		Number:     big.NewInt(1),
		TxHash:     common.Hash{1}, // non-empty, so a body is requested
		UncleHash:  types.EmptyUncleHash,
		Difficulty: big.NewInt(1),
	}
	hash := header.Hash()

	completing := make(chan []common.Hash, 1)
	f.completingHook = func(hashes []common.Hash) { completing <- hashes }

	serveHeader := func(common.Hash, chan *eth.Response) (*eth.Request, error) {
		go f.FilterHeaders(capTestPeer, []*types.Header{header}, time.Now().Add(-headerAge))
		return nil, nil
	}
	withholdBody := func([]common.Hash, chan *eth.Response) (*eth.Request, error) { return nil, nil }
	if err := f.Notify(capTestPeer, hash, 1, time.Now().Add(-arriveTimeout), serveHeader, withholdBody); err != nil {
		t.Fatal(err)
	}
	waitBodyRequest(t, completing)

	rec.mu.Lock()
	delete(rec.added, hash)
	rec.mu.Unlock()

	// Send nothing until the body request has expired, so no sweep runs first.
	time.Sleep(fetchTimeout - headerAge + 500*time.Millisecond)
	if err := f.Notify("second", hash, 1, time.Now().Add(time.Hour), serveHeader, withholdBody); err != nil {
		t.Fatal(err)
	}
	syncLoop(t, f)

	if rec.admitted([]common.Hash{hash}) != 1 {
		t.Fatalf("announcement for %x was dropped by an expired body request", hash)
	}
}

// TestQueuedAnnounceRejectedAfterIdleExpiry: the expiry in the announce path
// must leave a queued block alone. After the same idle wait, an announcement for
// a block that is waiting in the import queue is still rejected.
func TestQueuedAnnounceRejectedAfterIdleExpiry(t *testing.T) {
	tester := newTester(t)
	f := tester.fetcher
	rec := newAnnounceRecorder(f)

	// Block 4 is empty and above height+1 (the tester's head is genesis), so it
	// skips body retrieval and the import loop keeps pushing it back to the queue.
	header := &types.Header{
		ParentHash: common.Hash{0xbe, 0xef},
		Number:     big.NewInt(4),
		TxHash:     types.EmptyTxsHash,
		UncleHash:  types.EmptyUncleHash,
		Difficulty: big.NewInt(1),
	}
	hash := header.Hash()

	queued := make(chan struct{}, 1)
	f.queueChangeHook = func(h common.Hash, added bool) {
		if h == hash && added {
			select {
			case queued <- struct{}{}:
			default:
			}
		}
	}
	serveHeader := func(common.Hash, chan *eth.Response) (*eth.Request, error) {
		go f.FilterHeaders(capTestPeer, []*types.Header{header}, time.Now().Add(-headerAge))
		return nil, nil
	}
	noBody := func([]common.Hash, chan *eth.Response) (*eth.Request, error) { return nil, nil }
	if err := f.Notify(capTestPeer, hash, 4, time.Now().Add(-arriveTimeout), serveHeader, noBody); err != nil {
		t.Fatal(err)
	}
	select {
	case <-queued:
	case <-time.After(2 * time.Second):
		t.Fatal("block was never queued")
	}
	rec.mu.Lock()
	delete(rec.added, hash)
	rec.mu.Unlock()

	// Send nothing until the completing entry is past fetchTimeout.
	time.Sleep(fetchTimeout - headerAge + 500*time.Millisecond)
	if err := f.Notify("second", hash, 4, time.Now().Add(time.Hour), serveHeader, noBody); err != nil {
		t.Fatal(err)
	}
	syncLoop(t, f)
	f.Stop()
	<-f.loopDone

	if rec.admitted([]common.Hash{hash}) != 0 {
		t.Fatalf("announcement for queued block %x was admitted", hash)
	}
	if f.queued[hash] == nil {
		t.Fatalf("block %x left the import queue", hash)
	}
	if _, ok := f.completing[hash]; !ok {
		t.Fatalf("completing entry for queued block %x was expired while the block was still queued", hash)
	}
}
