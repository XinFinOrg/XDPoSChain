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

package downloader

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
)

// oversizedNodeDataPeer wraps a regular tester peer and pads NodeData responses
// with junk blobs that were never requested, so the response carries more items
// than the request asked for.
type oversizedNodeDataPeer struct {
	Peer                     // Delegates every other request to the honest peer
	tester   *downloadTester // Used to look up the honest state data
	id       string          // Peer id under which responses are delivered
	overCap  bool            // Pad past MaxStateFetch (true) or to one item over the request (false)
	limit    int32           // Number of requests to pad (0 = all of them)
	requests atomic.Int32    // Number of NodeData requests served
	padded   atomic.Int32    // Number of responses that were padded
	junk     atomic.Int32    // Number of junk blobs injected in total
	unpadded atomic.Int32    // Number of requests that should have been padded but could not be
}

// RequestNodeData always answers through the legacy delivery path, ignoring
// sink, so the padded response reaches the state sync without the dispatcher.
func (p *oversizedNodeDataPeer) RequestNodeData(hashes []common.Hash, sink chan *eth.Response) (*eth.Request, error) {
	n := p.requests.Add(1)
	results := p.tester.nodeData(hashes, nil)

	if p.limit == 0 || n <= p.limit {
		// The target size does not depend on how many requested hashes the
		// peer database holds, so the response is always over-sized.
		target := MaxStateFetch + 1
		if !p.overCap {
			target = len(hashes) + 1
		}
		if target > MaxStateFetch && !p.overCap {
			// A full-sized request cannot be exceeded without also exceeding
			// MaxStateFetch. Record it, so the test fails for that reason.
			p.unpadded.Add(1)
		} else {
			for i := 0; len(results) < target; i++ {
				results = append(results, []byte(fmt.Sprintf("xdc-16 junk node %d-%d", n, i)))
				p.junk.Add(1)
			}
			p.padded.Add(1)
		}
	}
	go p.tester.downloader.DeliverNodeData(p.id, results)
	return nil, eth.ErrLegacyRequest
}

// wrapOversizedPeer registers a peer and replaces its NodeData handler with
// one that pads responses.
func wrapOversizedPeer(t *testing.T, tester *downloadTester, id string, protocol uint, chain *testChain, overCap bool, limit int32) *oversizedNodeDataPeer {
	t.Helper()

	if err := tester.newPeer(id, protocol, chain); err != nil {
		t.Fatalf("failed to register peer %s: %v", id, err)
	}
	conn := tester.downloader.peers.Peer(id)
	if conn == nil {
		t.Fatalf("peer %s not registered with the downloader", id)
	}
	p := &oversizedNodeDataPeer{Peer: conn.peer, tester: tester, id: id, overCap: overCap, limit: limit}
	conn.peer = p
	return p
}

// unexpectedNodeData returns the number of unrequested blobs that were hashed.
func unexpectedNodeData(tester *downloadTester) uint64 {
	tester.downloader.syncStatsLock.RLock()
	defer tester.downloader.syncStatsLock.RUnlock()
	return tester.downloader.syncStatsState.unexpected
}

// TestOversizedNodeDataResponseDropsPeer is a regression test for XDC-16: a
// NodeData response with more items than any request may ask for
// (MaxStateFetch) must be rejected before any of it is hashed, and the peer
// that sent it must be dropped.
func TestOversizedNodeDataResponseDropsPeer100(t *testing.T) {
	testOversizedNodeDataResponseDropsPeer(t, xdc100)
}
func TestOversizedNodeDataResponseDropsPeer164(t *testing.T) {
	testOversizedNodeDataResponseDropsPeer(t, xdc164)
}
func TestOversizedNodeDataResponseDropsPeer165(t *testing.T) {
	testOversizedNodeDataResponseDropsPeer(t, xdc165)
}
func TestOversizedNodeDataResponseDropsPeer166(t *testing.T) {
	testOversizedNodeDataResponseDropsPeer(t, xdc166)
}

func testOversizedNodeDataResponseDropsPeer(t *testing.T, protocol uint) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()

	chain := testChainBase.shorten(blockCacheMaxItems - 15)
	attacker := wrapOversizedPeer(t, tester, "attacker", protocol, chain, true, 0)

	// The sync outcome itself is not asserted: the attacker is the master
	// peer, so the sync is expected to abort.
	_ = tester.sync("attacker", nil, FastSync)

	if attacker.padded.Load() == 0 {
		t.Fatal("precondition failed: fast sync issued no NodeData requests")
	}
	if n := unexpectedNodeData(tester); n != 0 {
		t.Errorf("over-sized response was processed: %d unrequested blobs hashed (of %d injected)", n, attacker.junk.Load())
	}
	if tester.downloader.peers.Peer("attacker") != nil {
		t.Errorf("peer sending over-sized NodeData responses was not dropped (%d requests served)", attacker.requests.Load())
	}
}

// TestLargerThanRequestedNodeDataIsProcessed checks that a response larger than
// its request but within MaxStateFetch is processed rather than discarded: the
// requested items are kept, the extra blobs are counted as unexpected, and the
// peer is not penalised. Every response that can be padded within MaxStateFetch
// is padded (a request already at MaxStateFetch is served unpadded), so if such
// responses were discarded the same items would be requested from the peer
// forever and the sync would never complete.
func TestLargerThanRequestedNodeDataIsProcessed100(t *testing.T) {
	testLargerThanRequestedNodeDataIsProcessed(t, xdc100)
}
func TestLargerThanRequestedNodeDataIsProcessed164(t *testing.T) {
	testLargerThanRequestedNodeDataIsProcessed(t, xdc164)
}
func TestLargerThanRequestedNodeDataIsProcessed165(t *testing.T) {
	testLargerThanRequestedNodeDataIsProcessed(t, xdc165)
}
func TestLargerThanRequestedNodeDataIsProcessed166(t *testing.T) {
	testLargerThanRequestedNodeDataIsProcessed(t, xdc166)
}

func testLargerThanRequestedNodeDataIsProcessed(t *testing.T, protocol uint) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()

	chain := testChainBase.shorten(blockCacheMaxItems - 15)
	peer := wrapOversizedPeer(t, tester, "peer", protocol, chain, false, 0)

	// A stalled sync never returns, so bound it: the test must fail rather
	// than hang the package until the go test timeout.
	done := make(chan error, 1)
	go func() { done <- tester.sync("peer", nil, FastSync) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("sync failed: %v", err)
		}
	case <-time.After(30 * time.Second):
		tester.downloader.Cancel()
		<-done
		t.Fatalf("sync stalled: %d NodeData requests served, %d padded", peer.requests.Load(), peer.padded.Load())
	}
	if peer.padded.Load() == 0 {
		t.Fatal("precondition failed: no NodeData response was padded")
	}
	// FastSync starts state sync at the head root and restarts it at the
	// pivot root, so a response served to the cancelled sync can be dropped
	// without reaching process(): peer.junk can exceed the counted unexpected
	// blobs. A late response from that sync can also be matched to the new
	// sync, counting blobs the new sync did not request as unexpected. Only
	// require that processed extra blobs are counted.
	if n := unexpectedNodeData(tester); n == 0 {
		t.Errorf("no unrequested blobs were counted as unexpected (%d injected junk blobs)", peer.junk.Load())
	}
	if tester.downloader.peers.Peer("peer") == nil {
		t.Error("peer sending a larger-than-requested NodeData response was dropped")
	}
	assertOwnChain(t, tester, chain.len())
}

// TestOversizedNodeDataFromNonMasterPeer checks that dropping a non-master peer
// for an over-sized response does not abort the sync: its items are retried
// from the master peer and the sync completes.
func TestOversizedNodeDataFromNonMasterPeer100(t *testing.T) {
	testOversizedNodeDataFromNonMasterPeer(t, xdc100)
}
func TestOversizedNodeDataFromNonMasterPeer164(t *testing.T) {
	testOversizedNodeDataFromNonMasterPeer(t, xdc164)
}
func TestOversizedNodeDataFromNonMasterPeer165(t *testing.T) {
	testOversizedNodeDataFromNonMasterPeer(t, xdc165)
}
func TestOversizedNodeDataFromNonMasterPeer166(t *testing.T) {
	testOversizedNodeDataFromNonMasterPeer(t, xdc166)
}

func testOversizedNodeDataFromNonMasterPeer(t *testing.T, protocol uint) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()

	chain := testChainBase.shorten(blockCacheMaxItems - 15)
	if err := tester.newPeer("master", protocol, chain); err != nil {
		t.Fatalf("failed to register master peer: %v", err)
	}
	attacker := wrapOversizedPeer(t, tester, "attacker", protocol, chain, true, 0)

	// Idle peers are served in order of state throughput. Rate the attacker
	// highest, so it is asked for state before the master and its items have
	// to be retried from the master once it is dropped. The sync resets all
	// throughputs on start, so this is done from the init hook, which runs
	// after the reset and before state sync begins.
	conn := tester.downloader.peers.Peer("attacker")
	tester.downloader.syncInitHook = func(uint64, uint64) {
		conn.lock.Lock()
		conn.stateThroughput = 1e6
		conn.lock.Unlock()
	}

	if err := tester.sync("master", nil, FastSync); err != nil {
		t.Fatalf("sync failed: %v", err)
	}
	if attacker.padded.Load() == 0 {
		t.Fatal("precondition failed: attacker was not assigned any NodeData request")
	}
	if n := unexpectedNodeData(tester); n != 0 {
		t.Errorf("over-sized response was processed: %d unrequested blobs hashed (of %d injected)", n, attacker.junk.Load())
	}
	if tester.downloader.peers.Peer("attacker") != nil {
		t.Error("non-master peer sending over-sized NodeData responses was not dropped")
	}
	assertOwnChain(t, tester, chain.len())
}

// TestStateSyncIgnoresDepartedPeerAttempts checks that peers which already
// disconnected do not count towards a task's attempts. Otherwise a task tried
// only by departed peers would abort the sync as "failed with all peers" while
// a connected peer has never been asked for it.
func TestStateSyncIgnoresDepartedPeerAttempts(t *testing.T) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()

	if err := tester.newPeer("master", xdc166, testChainBase.shorten(1)); err != nil {
		t.Fatalf("failed to register master peer: %v", err)
	}
	s := newStateSync(tester.downloader, common.Hash{})

	// Both "departed" (returned nothing, then disconnected) and "dropped" (the
	// sender of this empty response, since removed) have tried the item. Only
	// "master" is still connected and has never been asked.
	tt := &trieTask{
		hash:     common.HexToHash("0x01"),
		attempts: map[string]struct{}{"departed": {}, "dropped": {}},
	}
	code := &codeTask{attempts: map[string]struct{}{"departed": {}, "dropped": {}}}
	codeHash := common.HexToHash("0x02")

	req := &stateReq{
		nItems:    2,
		trieTasks: map[string]*trieTask{"path": tt},
		codeTasks: map[common.Hash]*codeTask{codeHash: code},
		peer:      &peerConnection{id: "dropped"},
		response:  [][]byte{}, // Empty, not timed out: attempts are kept
	}
	if _, err := s.process(req); err != nil {
		t.Fatalf("process aborted the sync: %v", err)
	}
	if s.trieTasks["path"] != tt {
		t.Error("trie task was not put back on the retry queue")
	}
	if s.codeTasks[codeHash] != code {
		t.Error("code task was not put back on the retry queue")
	}
}

// TestStateSyncExhaustsTaskTriedByAllLivePeers checks the end state of a peer
// leaving while process runs: "a" is the only connected peer and has tried the
// item, and "departed" tried it too before disconnecting. No connected peer can
// take the item any more, so process must report it exhausted instead of
// requeueing it, which would stall the sync with nothing left to assign.
func TestStateSyncExhaustsTaskTriedByAllLivePeers(t *testing.T) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()

	if err := tester.newPeer("a", xdc166, testChainBase.shorten(1)); err != nil {
		t.Fatalf("failed to register peer: %v", err)
	}
	s := newStateSync(tester.downloader, common.Hash{})

	for _, kind := range []string{"trie", "code"} {
		req := &stateReq{
			nItems:    2,
			trieTasks: map[string]*trieTask{},
			codeTasks: map[common.Hash]*codeTask{},
			peer:      &peerConnection{id: "a"},
			response:  [][]byte{}, // Empty, not timed out: attempts are kept
		}
		attempts := map[string]struct{}{"a": {}, "departed": {}}
		if kind == "trie" {
			req.trieTasks["path"] = &trieTask{hash: common.HexToHash("0x01"), attempts: attempts}
		} else {
			req.codeTasks[common.HexToHash("0x02")] = &codeTask{attempts: attempts}
		}
		if _, err := s.process(req); err == nil {
			t.Errorf("%s task tried by every connected peer was requeued instead of exhausted", kind)
		}
	}
}

// TestLiveAttempts checks that attempts are counted against the given peer
// snapshot only, so the count and the peer total always describe the same set.
func TestLiveAttempts(t *testing.T) {
	t.Parallel()

	set := func(ids ...string) map[string]struct{} {
		m := make(map[string]struct{}, len(ids))
		for _, id := range ids {
			m[id] = struct{}{}
		}
		return m
	}
	tests := []struct {
		name      string
		attempts  map[string]struct{}
		live      map[string]struct{}
		tries     int
		exhausted bool
	}{
		{name: "every live peer tried", attempts: set("a", "b"), live: set("a", "b"), tries: 2, exhausted: true},
		{name: "departed peer not counted", attempts: set("a", "b"), live: set("a"), tries: 1, exhausted: true},
		{name: "untried live peer left", attempts: set("a", "departed"), live: set("a", "master"), tries: 1, exhausted: false},
		{name: "no attempts", attempts: set(), live: set("a"), tries: 0, exhausted: false},
		{name: "no live peers", attempts: set("a"), live: set(), tries: 0, exhausted: true},
	}
	for _, test := range tests {
		tries := liveAttempts(test.attempts, test.live)
		if tries != test.tries {
			t.Errorf("%s: tries = %d, want %d", test.name, tries, test.tries)
		}
		if exhausted := tries >= len(test.live); exhausted != test.exhausted {
			t.Errorf("%s: exhausted = %v, want %v", test.name, exhausted, test.exhausted)
		}
	}
}
