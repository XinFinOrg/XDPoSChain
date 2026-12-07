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
	"sync"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	eth "github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
)

// XDC-32 regression tests: each admitted announce must release the peer's
// counter exactly once. Future timestamps keep a hash in f.announced; timestamps
// older than fetchTimeout make it fetch and expire at once.

const capTestPeer = "attacker"

// announceRecorder records hashes admitted into f.announced.
type announceRecorder struct {
	mu    sync.Mutex
	added map[common.Hash]bool
}

func newAnnounceRecorder(f *BlockFetcher) *announceRecorder {
	r := &announceRecorder{added: make(map[common.Hash]bool)}
	f.announceChangeHook = func(hash common.Hash, added bool) {
		if added {
			r.mu.Lock()
			r.added[hash] = true
			r.mu.Unlock()
		}
	}
	return r
}

func (r *announceRecorder) admitted(hashes []common.Hash) int {
	r.mu.Lock()
	defer r.mu.Unlock()

	n := 0
	for _, h := range hashes {
		if r.added[h] {
			n++
		}
	}
	return n
}

// randomHashes returns n distinct hashes unknown to any tester chain.
func randomHashes(tag string, n int) []common.Hash {
	hashes := make([]common.Hash, n)
	for i := range hashes {
		hashes[i] = crypto.Keccak256Hash([]byte(tag), []byte{byte(i >> 8), byte(i)})
	}
	return hashes
}

// syncLoop returns once the loop has processed all earlier Notify calls.
func syncLoop(t *testing.T, f *BlockFetcher) {
	t.Helper()
	probe := crypto.Keccak256Hash([]byte("sync-probe"), []byte(time.Now().String()))
	if err := f.Notify("sync-probe", probe, 1, time.Now().Add(time.Hour), nil, nil); err != nil {
		t.Fatalf("probe notify failed: %v", err)
	}
}

func notifyAll(t *testing.T, f *BlockFetcher, hashes []common.Hash, at time.Time, header headerRequesterFn) {
	t.Helper()
	body := func([]common.Hash, chan *eth.Response) (*eth.Request, error) { return nil, nil }
	for _, h := range hashes {
		if err := f.Notify(capTestPeer, h, 1, at, header, body); err != nil {
			t.Fatalf("notify failed: %v", err)
		}
	}
}

// waitFetching waits until want header requests were made.
func waitFetching(t *testing.T, fetching chan []common.Hash, want int) {
	t.Helper()
	got := 0
	deadline := time.After(2 * time.Second)
	for got < want {
		select {
		case batch := <-fetching:
			got += len(batch)
		case <-deadline:
			t.Fatalf("fetch timer requested %d headers, want %d", got, want)
		}
	}
}

// TestAnnounceCapSurvivesFetchExpiry: an expired fetch must not release the
// peer's counter a second time (the XDC-32 report scenario).
func TestAnnounceCapSurvivesFetchExpiry(t *testing.T) {
	tester := newTester(t)
	f := tester.fetcher

	rec := newAnnounceRecorder(f)
	fetching := make(chan []common.Hash, 16)
	f.fetchingHook = func(hashes []common.Hash) { fetching <- hashes }

	silent := func(common.Hash, chan *eth.Response) (*eth.Request, error) { return nil, nil } // never delivers headers

	half := hashLimit / 2
	parked := randomHashes("parked", half)
	expiring := randomHashes("expiring", half)
	fresh := randomHashes("fresh", hashLimit)

	// Parked first, so the fetch timer waits a full arriveTimeout.
	notifyAll(t, f, parked, time.Now().Add(time.Hour), silent)
	notifyAll(t, f, expiring, time.Now().Add(-2*fetchTimeout), silent)
	syncLoop(t, f)
	if n := rec.admitted(append(append([]common.Hash{}, parked...), expiring...)); n != hashLimit {
		t.Fatalf("setup: admitted %d announces, want %d", n, hashLimit)
	}

	// The expiring batch is fetched, then expired on the next loop pass.
	waitFetching(t, fetching, half)

	notifyAll(t, f, fresh, time.Now().Add(time.Hour), silent)
	syncLoop(t, f)

	if got, want := rec.admitted(fresh), hashLimit-half; got != want {
		t.Fatalf("after fetch expiry the peer was admitted %d new announces, want %d "+
			"(%d still parked + %d new = %d outstanding, cap is %d)",
			got, want, half, got, half+got, hashLimit)
	}
}

// TestAnnounceCapSurvivesKnownHeader: a header for an already-imported block
// must not release the peer's counter a second time.
func TestAnnounceCapSurvivesKnownHeader(t *testing.T) {
	tester := newTester(t)
	f := tester.fetcher

	rec := newAnnounceRecorder(f)
	silent := func(common.Hash, chan *eth.Response) (*eth.Request, error) { return nil, nil }

	_, blocks := makeChain(1, 0, genesis)
	var block *types.Block
	for _, b := range blocks {
		if b.NumberU64() == 1 {
			block = b
		}
	}

	// Import the block locally, then deliver its header.
	delivered := make(chan struct{})
	knownHeader := func(common.Hash, chan *eth.Response) (*eth.Request, error) {
		go func() {
			if err := tester.insertBlock(block); err != nil {
				t.Errorf("insert block: %v", err)
			}
			f.FilterHeaders(capTestPeer, []*types.Header{block.Header()}, time.Now())
			close(delivered)
		}()
		return nil, nil
	}

	parked := randomHashes("parked", hashLimit-1)
	notifyAll(t, f, parked, time.Now().Add(time.Hour), silent)
	notifyAll(t, f, []common.Hash{block.Hash()}, time.Now(), knownHeader)
	syncLoop(t, f)
	if n := rec.admitted(append(parked, block.Hash())); n != hashLimit {
		t.Fatalf("setup: admitted %d announces, want %d", n, hashLimit)
	}

	select {
	case <-delivered:
	case <-time.After(2 * time.Second):
		t.Fatal("header for the announced block was never requested")
	}

	// hashLimit-1 are still parked, so exactly one more fits.
	fresh := randomHashes("fresh", 8)
	notifyAll(t, f, fresh, time.Now().Add(time.Hour), silent)
	syncLoop(t, f)

	if got := rec.admitted(fresh); got != 1 {
		t.Fatalf("after one announce left the pipeline the peer was admitted %d new announces, want 1 "+
			"(%d outstanding, cap is %d)", got, hashLimit-1+got, hashLimit)
	}
}
