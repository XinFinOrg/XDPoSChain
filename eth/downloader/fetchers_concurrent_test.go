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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
)

// gatedBodyPeer wraps a downloadTesterPeer and holds its body responses back
// until the test releases them. That keeps same-kind requests in flight across
// several peers at once, which is the state the concurrent fetcher is meant to
// maintain and the legacy single-in-flight gate never reaches.
type gatedBodyPeer struct {
	*downloadTesterPeer

	warmup  int           // number of body requests served before gating starts
	release chan struct{} // closed to serve the gated responses
	arrived chan string   // receives the peer id when a response gets gated

	mu     sync.Mutex
	served int
	acked  int32 // responses whose Done verdict the fetcher delivered
}

func newGatedBodyPeer(tester *downloadTester, id string, chain *testChain, warmup int) *gatedBodyPeer {
	return &gatedBodyPeer{
		downloadTesterPeer: &downloadTesterPeer{dl: tester, id: id, chain: chain, sink: true},
		warmup:             warmup,
		release:            make(chan struct{}),
		arrived:            make(chan string, 8),
	}
}

func (p *gatedBodyPeer) RequestBodies(hashes []common.Hash, sink chan *eth.Response) (*eth.Request, error) {
	txs, uncles := p.chain.bodies(hashes)
	packet := eth.BlockBodiesPacket(make([]*eth.BlockBody, len(txs)))
	for i := range txs {
		packet[i] = &eth.BlockBody{Transactions: txs[i], Uncles: uncles[i]}
	}
	req := &eth.Request{Peer: p.id, Sent: time.Now()}
	res := &eth.Response{Req: req, Res: &packet, Time: 1, Done: make(chan error, 1)}

	p.mu.Lock()
	p.served++
	gate := p.served > p.warmup
	p.mu.Unlock()

	// The request is returned immediately; only the reply is held back, so the
	// fetcher can keep assigning requests to other peers in the same round.
	cancel := p.dl.downloader.cancelSignal()
	go func() {
		if gate {
			p.arrived <- p.id
			select {
			case <-p.release:
			case <-cancel:
				return
			}
		}
		select {
		case sink <- res:
		case <-cancel:
			return
		}
		// Mimic the dispatcher and wait for the consumer's Done verdict.
		select {
		case <-res.Done:
			atomic.AddInt32(&p.acked, 1)
		case <-cancel:
		}
	}()
	return req, nil
}

// registerGatedPeer registers a gated peer with the downloader while keeping
// the plain tester peer in the bookkeeping map, which the sync helper reads the
// target chain from.
func (dl *downloadTester) registerGatedPeer(p *gatedBodyPeer, version uint) error {
	dl.lock.Lock()
	dl.peers[p.id] = p.downloadTesterPeer
	dl.lock.Unlock()

	return dl.downloader.RegisterPeer(p.id, version, p)
}

// TestConcurrentFetchMultiPeer verifies that two xdc/166 peers hold body
// requests at the same time and that both replies are accepted afterwards.
func TestConcurrentFetchMultiPeer(t *testing.T) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()

	chain := testChainBase.shorten(600)

	peerA := newGatedBodyPeer(tester, "peer A", chain, 0)
	peerB := newGatedBodyPeer(tester, "peer B", chain, 0)
	if err := tester.registerGatedPeer(peerA, xdc166); err != nil {
		t.Fatalf("failed to register peer A: %v", err)
	}
	if err := tester.registerGatedPeer(peerB, xdc166); err != nil {
		t.Fatalf("failed to register peer B: %v", err)
	}

	errc := make(chan error, 1)
	go func() { errc <- tester.sync("peer A", nil, FullSync) }()

	// The fetcher assigns one request per idle peer in the same scheduling
	// round, so both peers must report an in-flight request before either
	// response is served.
	arrived := make(map[string]bool)
	timeout := time.After(10 * time.Second)
	for len(arrived) < 2 {
		select {
		case id := <-peerA.arrived:
			arrived[id] = true
		case id := <-peerB.arrived:
			arrived[id] = true
		case <-timeout:
			t.Fatalf("timed out waiting for both peers; arrived %v", arrived)
		}
	}
	close(peerA.release)
	close(peerB.release)

	if err := <-errc; err != nil {
		t.Fatalf("sync failed: %v", err)
	}
	assertOwnChain(t, tester, chain.len())

	// Every response the fetcher took must have been acknowledged on Done, the
	// way the real dispatcher expects before it releases the reader.
	for _, peer := range []*gatedBodyPeer{peerA, peerB} {
		deadline := time.Now().Add(2 * time.Second)
		for atomic.LoadInt32(&peer.acked) == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if acked := atomic.LoadInt32(&peer.acked); acked == 0 {
			t.Fatalf("peer %s: no response was acknowledged on Done", peer.id)
		}
	}
}

// TestConcurrentFetchPeerChurn verifies that a peer joining mid-sync receives
// work and that a peer leaving with a request in flight has its tasks
// reassigned instead of stalling the sync.
func TestConcurrentFetchPeerChurn(t *testing.T) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()

	chain := testChainBase.shorten(600)

	tester.newPeer("master", xdc166, chain)

	leaver := newGatedBodyPeer(tester, "leaver", chain, 0)
	if err := tester.registerGatedPeer(leaver, xdc166); err != nil {
		t.Fatalf("failed to register leaver: %v", err)
	}
	errc := make(chan error, 1)
	go func() { errc <- tester.sync("master", nil, FullSync) }()

	// Wait until the leaver holds a body request, then join a fresh peer.
	select {
	case <-leaver.arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("leaver never received a body request")
	}
	joiner := newGatedBodyPeer(tester, "joiner", chain, 0)
	if err := tester.registerGatedPeer(joiner, xdc166); err != nil {
		t.Fatalf("failed to register joiner: %v", err)
	}
	select {
	case <-joiner.arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("joiner never received a body request")
	}
	// Drop the leaver while its request is still in flight, then deliver the
	// late reply: it must be discarded without stalling the sync.
	if err := tester.downloader.UnregisterPeer("leaver"); err != nil {
		t.Fatalf("failed to unregister leaver: %v", err)
	}
	close(leaver.release)
	close(joiner.release)

	select {
	case err := <-errc:
		if err != nil {
			t.Fatalf("sync failed after peer churn: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("sync stalled after peer churn")
	}
	assertOwnChain(t, tester, chain.len())
}

// TestConcurrentFetchStaleTimeout verifies the #26652 path: a request times out
// locally, its late reply arrives afterwards and must be discarded as stale
// instead of resurrecting the popped timeout entry and panicking.
func TestConcurrentFetchStaleTimeout(t *testing.T) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()

	chain := testChainBase.shorten(600)

	// Serve two body requests normally so the timed-out request is larger than
	// the two-item minimum and the timeout only lowers the capacity instead of
	// dropping the master peer, then hold the third response.
	peer := newGatedBodyPeer(tester, "peer", chain, 2)
	if err := tester.registerGatedPeer(peer, xdc166); err != nil {
		t.Fatalf("failed to register peer: %v", err)
	}
	// Record every body request and pin the request timeout short from the
	// fetch hook: it runs right before the fetcher reads the TTL of the request
	// it is about to send, so the background QoS tuner cannot stretch it. The
	// double-fetch assertion below is what proves the stale timeout path ran;
	// without it a raised TTL would silently turn this into a plain delivery
	// test.
	var (
		fetchesMu sync.Mutex
		fetches   = make(map[uint64]int)
	)
	tester.downloader.bodyFetchHook = func(headers []*types.Header) {
		atomic.StoreUint64(&tester.downloader.rttEstimate, uint64(100*time.Millisecond))
		atomic.StoreUint64(&tester.downloader.rttConfidence, 1000000)

		fetchesMu.Lock()
		fetches[headers[0].Number.Uint64()]++
		fetchesMu.Unlock()
	}
	errc := make(chan error, 1)
	go func() { errc <- tester.sync("peer", nil, FullSync) }()

	select {
	case <-peer.arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("peer never received a gated body request")
	}
	// Let the request time out and the fetcher stop tracking it, then deliver
	// the reply late.
	time.Sleep(time.Second)
	close(peer.release)

	select {
	case err := <-errc:
		if err != nil {
			t.Fatalf("sync failed after a stale body request: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("sync stalled after a stale body request")
	}
	assertOwnChain(t, tester, chain.len())

	// The timed-out range must have been requested again after the requeue;
	// a single request means the stale timeout path never ran.
	fetchesMu.Lock()
	defer fetchesMu.Unlock()
	repeated := false
	for _, count := range fetches {
		if count >= 2 {
			repeated = true
			break
		}
	}
	if !repeated {
		t.Fatalf("no body range was fetched twice, the stale timeout path did not run: %v", fetches)
	}
}

// recordingPeer records every request the downloader sends it.
type recordingPeer struct {
	*downloadTesterPeer

	mu    sync.Mutex
	calls []string
}

func (p *recordingPeer) record(kind string) {
	p.mu.Lock()
	p.calls = append(p.calls, kind)
	p.mu.Unlock()
}

func (p *recordingPeer) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return len(p.calls)
}

func (p *recordingPeer) RequestHeadersByHash(h common.Hash, amount int, skip int, reverse bool, sink chan *eth.Response) (*eth.Request, error) {
	p.record("headers-by-hash")
	return p.downloadTesterPeer.RequestHeadersByHash(h, amount, skip, reverse, sink)
}

func (p *recordingPeer) RequestHeadersByNumber(from uint64, amount int, skip int, reverse bool, sink chan *eth.Response) (*eth.Request, error) {
	p.record("headers-by-number")
	return p.downloadTesterPeer.RequestHeadersByNumber(from, amount, skip, reverse, sink)
}

func (p *recordingPeer) RequestBodies(hashes []common.Hash, sink chan *eth.Response) (*eth.Request, error) {
	p.record("bodies")
	return p.downloadTesterPeer.RequestBodies(hashes, sink)
}

func (p *recordingPeer) RequestReceipts(hashes []common.Hash, sink chan *eth.Response) (*eth.Request, error) {
	p.record("receipts")
	return p.downloadTesterPeer.RequestReceipts(hashes, sink)
}

func (p *recordingPeer) RequestNodeData(hashes []common.Hash, sink chan *eth.Response) (*eth.Request, error) {
	p.record("node-data")
	return p.downloadTesterPeer.RequestNodeData(hashes, sink)
}

// TestConcurrentFetchLegacyPeerIgnored verifies that an xdc/166 sync never
// assigns requests to a legacy peer: its replies arrive on the shared delivery
// channels, which the concurrent fetchers do not read.
func TestConcurrentFetchLegacyPeerIgnored(t *testing.T) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()

	chain := testChainBase.shorten(600)
	tester.newPeer("master", xdc166, chain)

	legacy := &recordingPeer{downloadTesterPeer: &downloadTesterPeer{dl: tester, id: "legacy", chain: chain}}
	tester.lock.Lock()
	tester.peers["legacy"] = legacy.downloadTesterPeer
	tester.lock.Unlock()
	if err := tester.downloader.RegisterPeer("legacy", xdc100, legacy); err != nil {
		t.Fatalf("failed to register legacy peer: %v", err)
	}

	if err := tester.sync("master", nil, FullSync); err != nil {
		t.Fatalf("sync failed: %v", err)
	}
	assertOwnChain(t, tester, chain.len())

	if calls := legacy.count(); calls != 0 {
		t.Fatalf("legacy peer received %d requests from the concurrent fetchers", calls)
	}
}
