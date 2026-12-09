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
	"errors"
	"fmt"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
	"github.com/XinFinOrg/XDPoSChain/log"
)

// gatedBodyPeer holds body replies so same-kind requests can be in flight
// across peers, a state the legacy single-in-flight gate never reaches.
type gatedBodyPeer struct {
	*downloadTesterPeer

	warmup  int
	release chan struct{}
	arrived chan string

	mu     sync.Mutex
	served int
	acked  int32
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
	res := &eth.Response{Req: req, Res: &packet, Meta: responseMeta(&packet), Time: 1, Done: make(chan error, 1)}

	p.mu.Lock()
	p.served++
	gate := p.served > p.warmup
	p.mu.Unlock()

	// Return the request immediately and hold only the reply, so the fetcher
	// can assign more work in the same round.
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
		// The dispatcher waits for the consumer's Done verdict.
		select {
		case <-res.Done:
			atomic.AddInt32(&p.acked, 1)
		case <-cancel:
			// Both channels can be ready when the sync completes; count a
			// verdict that was already buffered before giving up.
			select {
			case <-res.Done:
				atomic.AddInt32(&p.acked, 1)
			default:
			}
		}
	}()
	return req, nil
}

// registerGatedPeer keeps the plain tester peer in the bookkeeping map, which
// the sync helper reads the target chain from.
func (dl *downloadTester) registerGatedPeer(p *gatedBodyPeer, version uint) error {
	dl.lock.Lock()
	dl.peers[p.id] = p.downloadTesterPeer
	dl.lock.Unlock()

	return dl.downloader.RegisterPeer(p.id, version, p)
}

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

	// Both peers must report an in-flight request before either reply is served.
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

	// The real dispatcher needs a Done verdict for every response it hands over.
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

func TestConcurrentFetchPeerChurn(t *testing.T) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()

	chain := testChainBase.shorten(600)

	// Gate the master too, or it drains all body work before the joiner arrives.
	master := newGatedBodyPeer(tester, "master", chain, 0)
	if err := tester.registerGatedPeer(master, xdc166); err != nil {
		t.Fatalf("failed to register master: %v", err)
	}
	leaver := newGatedBodyPeer(tester, "leaver", chain, 0)
	if err := tester.registerGatedPeer(leaver, xdc166); err != nil {
		t.Fatalf("failed to register leaver: %v", err)
	}
	errc := make(chan error, 1)
	go func() { errc <- tester.sync("master", nil, FullSync) }()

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
	// The late reply from the dropped peer must be discarded without stalling.
	if err := tester.downloader.UnregisterPeer("leaver"); err != nil {
		t.Fatalf("failed to unregister leaver: %v", err)
	}
	close(leaver.release)
	close(joiner.release)
	close(master.release)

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

// TestConcurrentFetchStaleTimeout covers the #26652 late-reply path.
func TestConcurrentFetchStaleTimeout(t *testing.T) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()

	chain := testChainBase.shorten(600)

	// Keep the timed-out request above the two-item minimum so it lowers
	// capacity instead of dropping the peer; hold the third response.
	peer := newGatedBodyPeer(tester, "peer", chain, 2)
	if err := tester.registerGatedPeer(peer, xdc166); err != nil {
		t.Fatalf("failed to register peer: %v", err)
	}
	// Pin the TTL from the fetch hook: it runs before the fetcher reads the
	// request TTL, so the QoS tuner cannot stretch it. The double-fetch
	// assertion below proves the stale path ran.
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
	// Let the request time out before delivering the reply.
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

	// A single request would mean the stale timeout path never ran.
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

// emptyBodyQueue consumes the last tasks without creating a request.
type emptyBodyQueue struct {
	wakerCh      chan bool
	pendingCount int
	reserves     int
}

func (q *emptyBodyQueue) waker() chan bool                                   { return q.wakerCh }
func (q *emptyBodyQueue) pending() int                                       { return q.pendingCount }
func (q *emptyBodyQueue) capacity(*peerConnection, time.Duration) int        { return 1 }
func (q *emptyBodyQueue) updateCapacity(*peerConnection, int, time.Duration) {}

func (q *emptyBodyQueue) reserve(*peerConnection, int) (*fetchRequest, bool, bool) {
	q.reserves++
	if q.reserves == 2 {
		q.pendingCount = 0
	}
	return nil, true, false
}

func (q *emptyBodyQueue) unreserve(string) int { return 0 }

func (q *emptyBodyQueue) request(*peerConnection, *fetchRequest, chan *eth.Response) (*eth.Request, error) {
	panic("reservation-only fetch must not send a request")
}

func (q *emptyBodyQueue) deliver(*peerConnection, *eth.Response) (int, error) {
	panic("reservation-only fetch must not deliver a response")
}

func TestConcurrentFetchReservationOnlyCompletion(t *testing.T) {
	t.Parallel()

	d := &Downloader{
		peers:    newPeerSet(),
		cancelCh: make(chan struct{}),
	}
	if err := d.peers.Register(newPeerConnection("peer", eth.XDC166, nil, log.New(), nil, nil)); err != nil {
		t.Fatalf("failed to register peer: %v", err)
	}
	queue := &emptyBodyQueue{
		wakerCh:      make(chan bool, 1),
		pendingCount: 1,
	}
	queue.wakerCh <- false // mark the header fetcher finished

	done := make(chan error, 1)
	go func() { done <- d.concurrentFetch(queue) }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("concurrent fetch failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent fetch stalled after consuming the last empty tasks")
	}
}

// localProgressQueue reports no work until the first select, then keeps one
// unservable task. Its first reservation makes local-only progress; the second
// observes the same task with no progress.
type localProgressQueue struct {
	wakerCh      chan bool
	pendingCalls int32
	reserves     int32
}

func (q *localProgressQueue) waker() chan bool { return q.wakerCh }
func (q *localProgressQueue) pending() int {
	if atomic.AddInt32(&q.pendingCalls, 1) == 1 {
		return 0
	}
	return 1
}
func (q *localProgressQueue) capacity(*peerConnection, time.Duration) int        { return 1 }
func (q *localProgressQueue) updateCapacity(*peerConnection, int, time.Duration) {}

func (q *localProgressQueue) reserve(*peerConnection, int) (*fetchRequest, bool, bool) {
	return nil, atomic.AddInt32(&q.reserves, 1) == 1, false
}

func (q *localProgressQueue) unreserve(string) int { return 0 }

func (q *localProgressQueue) request(*peerConnection, *fetchRequest, chan *eth.Response) (*eth.Request, error) {
	panic("local-only progress must not send a request")
}

func (q *localProgressQueue) deliver(*peerConnection, *eth.Response) (int, error) {
	panic("local-only progress must not deliver a response")
}

func TestConcurrentFetchLocalProgressRetries(t *testing.T) {
	t.Parallel()

	d := &Downloader{
		peers:    newPeerSet(),
		cancelCh: make(chan struct{}),
	}
	if err := d.peers.Register(newPeerConnection("peer", eth.XDC166, nil, log.New(), nil, nil)); err != nil {
		t.Fatalf("failed to register peer: %v", err)
	}
	queue := &localProgressQueue{wakerCh: make(chan bool, 1)}
	queue.wakerCh <- false // mark the header fetcher finished before the pass

	done := make(chan error, 1)
	go func() { done <- d.concurrentFetch(queue) }()

	select {
	case err := <-done:
		if !errors.Is(err, errPeersUnavailable) {
			t.Fatalf("concurrent fetch returned %v, want %v", err, errPeersUnavailable)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("concurrent fetch slept with work remaining after local-only progress")
	}
}

// stallingQueue holds the fetcher in unreserve until the lifecycle feed is full.
type stallingQueue struct {
	wakerCh      chan bool
	pendingCount int32
	fillStarted  chan struct{}
	fillDone     chan struct{}
	reserved     bool
}

func (q *stallingQueue) waker() chan bool                                   { return q.wakerCh }
func (q *stallingQueue) pending() int                                       { return int(atomic.LoadInt32(&q.pendingCount)) }
func (q *stallingQueue) capacity(*peerConnection, time.Duration) int        { return 1 }
func (q *stallingQueue) updateCapacity(*peerConnection, int, time.Duration) {}

func (q *stallingQueue) reserve(p *peerConnection, _ int) (*fetchRequest, bool, bool) {
	if q.reserved {
		return nil, false, false
	}
	q.reserved = true
	return &fetchRequest{Peer: p, Time: time.Now()}, false, false
}

func (q *stallingQueue) unreserve(string) int {
	close(q.fillStarted)
	<-q.fillDone
	atomic.StoreInt32(&q.pendingCount, 0)
	return 1
}

func (q *stallingQueue) request(peer *peerConnection, _ *fetchRequest, _ chan *eth.Response) (*eth.Request, error) {
	return &eth.Request{Peer: peer.id, Sent: time.Now()}, nil
}

func (q *stallingQueue) deliver(*peerConnection, *eth.Response) (int, error) { return 0, nil }

func TestConcurrentFetchDropWithFullEventFeed(t *testing.T) {
	t.Parallel()

	d := &Downloader{
		peers:         newPeerSet(),
		rttEstimate:   uint64(30 * time.Millisecond),
		rttConfidence: 1000000,
		cancelCh:      make(chan struct{}),
	}
	dropped := make(chan string, 1)
	d.dropPeer = func(id string, _ Peer) {
		d.peers.Unregister(id)
		dropped <- id
	}
	d.cancelPeer = "master"

	if err := d.peers.Register(newPeerConnection("master", eth.XDC166, nil, log.New(), nil, nil)); err != nil {
		t.Fatalf("failed to register master peer: %v", err)
	}
	queue := &stallingQueue{
		wakerCh:      make(chan bool),
		pendingCount: 1,
		fillStarted:  make(chan struct{}),
		fillDone:     make(chan struct{}),
	}
	done := make(chan error, 1)
	go func() { done <- d.concurrentFetch(queue) }()

	select {
	case <-queue.fillStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent fetch never timed out its request")
	}
	// Fill the lifecycle feed while the fetcher cannot consume it.
	for i := 0; i < 64; i++ {
		filler := newPeerConnection(fmt.Sprintf("filler-%02d", i), eth.XDC166, nil, log.New(), nil, nil)
		if err := d.peers.Register(filler); err != nil {
			t.Fatalf("failed to register filler peer %d: %v", i, err)
		}
	}
	close(queue.fillDone)

	select {
	case err := <-done:
		if !errors.Is(err, errTimeout) {
			t.Fatalf("concurrent fetch returned %v, want %v", err, errTimeout)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent fetch deadlocked dropping a peer with a full lifecycle feed")
	}
	// The detached drop must finish even with the lifecycle feed full.
	select {
	case id := <-dropped:
		if id != "master" {
			t.Fatalf("dropped peer %q, want master", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("detached peer drop did not finish")
	}
	if d.peers.Peer("master") != nil {
		t.Fatal("master peer still registered after the detached drop")
	}
}

func TestConcurrentFetchStaleGraceDrop(t *testing.T) {
	oldGrace := timeoutGracePeriod
	timeoutGracePeriod = 500 * time.Millisecond
	t.Cleanup(func() { timeoutGracePeriod = oldGrace })

	tester := newTester()
	defer tester.terminate()

	chain := testChainBase.shorten(600)

	// Keep the timed-out request above the two-item minimum so it lowers
	// capacity instead of dropping the peer; hold the third response forever.
	peer := newGatedBodyPeer(tester, "peer", chain, 2)
	if err := tester.registerGatedPeer(peer, xdc166); err != nil {
		t.Fatalf("failed to register peer: %v", err)
	}
	var lastFetch int
	tester.downloader.bodyFetchHook = func(headers []*types.Header) {
		lastFetch = len(headers)
		atomic.StoreUint64(&tester.downloader.rttEstimate, uint64(50*time.Millisecond))
		atomic.StoreUint64(&tester.downloader.rttConfidence, 1000000)
	}
	errc := make(chan error, 1)
	go func() { errc <- tester.sync("peer", nil, FullSync) }()

	select {
	case <-peer.arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("peer never received a gated body request")
	}
	// Below three failures the timeout path drops the peer before the grace timer.
	if lastFetch <= 2 {
		t.Fatalf("gated body request has %d headers, want more than 2", lastFetch)
	}
	// Never release the response: only the grace timer can drop the peer.
	select {
	case err := <-errc:
		if !errors.Is(err, errNoPeers) {
			t.Fatalf("sync returned %v, want %v", err, errNoPeers)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("sync stalled: the stale peer was not dropped after the grace period")
	}
}

// reconnectQueue replaces a timed-out peer with a reconnect reusing its id.
type reconnectQueue struct {
	d            *Downloader
	wakerCh      chan bool
	pendingCount int32
	newConn      *peerConnection
	reserved     bool
	fails        int
}

func (q *reconnectQueue) waker() chan bool                            { return q.wakerCh }
func (q *reconnectQueue) pending() int                                { return int(atomic.LoadInt32(&q.pendingCount)) }
func (q *reconnectQueue) capacity(*peerConnection, time.Duration) int { return 1 }
func (q *reconnectQueue) updateCapacity(*peerConnection, int, time.Duration) {
}

func (q *reconnectQueue) reserve(p *peerConnection, _ int) (*fetchRequest, bool, bool) {
	if q.reserved {
		return nil, false, false
	}
	q.reserved = true
	return &fetchRequest{Peer: p, Time: time.Now()}, false, false
}

func (q *reconnectQueue) unreserve(string) int {
	// Swap without a lifecycle event so the stale request still references the
	// old connection when the grace check runs.
	q.d.peers.lock.Lock()
	q.d.peers.peers["peer"] = q.newConn
	q.d.peers.lock.Unlock()

	atomic.StoreInt32(&q.pendingCount, 0)
	return q.fails
}

func (q *reconnectQueue) request(peer *peerConnection, _ *fetchRequest, _ chan *eth.Response) (*eth.Request, error) {
	return &eth.Request{Peer: peer.id, Sent: time.Now().Add(-time.Hour)}, nil
}

func (q *reconnectQueue) deliver(*peerConnection, *eth.Response) (int, error) { return 0, nil }

func TestConcurrentFetchDropUsesOriginalPeer(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name  string
		fails int
	}{
		{"timeout", 1},
		{"grace", 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			oldPeer := &downloadTesterPeer{id: "old"}
			newPeer := &downloadTesterPeer{id: "new"}
			oldConn := newPeerConnection("peer", eth.XDC166, oldPeer, log.New(), nil, nil)
			newConn := newPeerConnection("peer", eth.XDC166, newPeer, log.New(), nil, nil)

			d := &Downloader{
				peers:         newPeerSet(),
				rttEstimate:   uint64(10 * time.Millisecond),
				rttConfidence: 1000000,
				cancelCh:      make(chan struct{}),
			}
			dropped := make(chan Peer, 1)
			d.dropPeer = func(_ string, peer Peer) { dropped <- peer }
			if err := d.peers.Register(oldConn); err != nil {
				t.Fatalf("failed to register peer: %v", err)
			}
			queue := &reconnectQueue{
				d:            d,
				wakerCh:      make(chan bool, 1),
				pendingCount: 1,
				newConn:      newConn,
				fails:        test.fails,
			}
			queue.wakerCh <- false // terminate after the drop

			done := make(chan error, 1)
			go func() { done <- d.concurrentFetch(queue) }()

			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("concurrent fetch failed: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("concurrent fetch stalled")
			}
			select {
			case peer := <-dropped:
				if peer != Peer(oldPeer) {
					t.Fatalf("dropped %p, want the original connection's peer %p", peer, oldPeer)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("no peer drop was requested")
			}
		})
	}
}

// staleLeaveQueue delivers the old connection's departure after its id is
// reused by a replacement with a request in flight.
type staleLeaveQueue struct {
	wakerCh      chan bool
	pendingCount int32

	requests   chan *leaveRequest
	reserves   int32
	unreserves int32

	swap       func()
	firstStale chan struct{}
}

type leaveRequest struct {
	req  *eth.Request
	sink chan *eth.Response
}

// sendLeaveResponse injects a response without letting a fetcher that already
// exited strand the test on the unbuffered sink.
func sendLeaveResponse(t *testing.T, sink chan *eth.Response, res *eth.Response) {
	t.Helper()

	select {
	case sink <- res:
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent fetch did not consume the injected response")
	}
}

func (q *staleLeaveQueue) waker() chan bool                            { return q.wakerCh }
func (q *staleLeaveQueue) pending() int                                { return int(atomic.LoadInt32(&q.pendingCount)) }
func (q *staleLeaveQueue) capacity(*peerConnection, time.Duration) int { return 1 }
func (q *staleLeaveQueue) updateCapacity(*peerConnection, int, time.Duration) {
}

func (q *staleLeaveQueue) reserve(p *peerConnection, _ int) (*fetchRequest, bool, bool) {
	if atomic.AddInt32(&q.reserves, 1) == 3 {
		atomic.StoreInt32(&q.pendingCount, 0)
	}
	return &fetchRequest{Peer: p, Time: time.Now()}, false, false
}

func (q *staleLeaveQueue) unreserve(string) int {
	if atomic.AddInt32(&q.unreserves, 1) == 1 {
		q.swap()
		close(q.firstStale)
	}
	return 1
}

func (q *staleLeaveQueue) request(peer *peerConnection, _ *fetchRequest, sink chan *eth.Response) (*eth.Request, error) {
	req := &eth.Request{Peer: peer.id, Sent: time.Now()}
	q.requests <- &leaveRequest{req: req, sink: sink}
	return req, nil
}

func (q *staleLeaveQueue) deliver(*peerConnection, *eth.Response) (int, error) { return 0, nil }

func TestConcurrentFetchLeaveKeepsReplacementRequest(t *testing.T) {
	t.Parallel()

	oldPeer := &downloadTesterPeer{id: "old"}
	newPeer := &downloadTesterPeer{id: "new"}
	markerPeer := &downloadTesterPeer{id: "marker"}

	oldConn := newPeerConnection("peer", eth.XDC166, oldPeer, log.New(), nil, nil)
	newConn := newPeerConnection("peer", eth.XDC166, newPeer, log.New(), nil, nil)
	markerConn := newPeerConnection("marker", eth.XDC166, markerPeer, log.New(), nil, nil)

	d := &Downloader{
		peers:         newPeerSet(),
		rttEstimate:   uint64(10 * time.Millisecond),
		rttConfidence: 1000000,
		cancelCh:      make(chan struct{}),
	}
	if err := d.peers.Register(oldConn); err != nil {
		t.Fatalf("failed to register peer: %v", err)
	}
	queue := &staleLeaveQueue{
		wakerCh:      make(chan bool, 1),
		pendingCount: 1,
		requests:     make(chan *leaveRequest, 3),
		firstStale:   make(chan struct{}),
	}
	queue.swap = func() {
		// Keep the replacement requests from timing out during the test.
		atomic.StoreUint64(&d.rttEstimate, uint64(10*time.Second))

		d.peers.lock.Lock()
		d.peers.peers["peer"] = newConn
		d.peers.lock.Unlock()
	}
	done := make(chan error, 1)
	go func() { done <- d.concurrentFetch(queue) }()

	var first *leaveRequest
	select {
	case first = <-queue.requests:
	case <-time.After(5 * time.Second):
		t.Fatal("peer never received a request")
	}
	select {
	case <-queue.firstStale:
	case <-time.After(5 * time.Second):
		t.Fatal("first request never timed out")
	}
	// The late reply frees the id for the replacement.
	sendLeaveResponse(t, first.sink, &eth.Response{Req: first.req, Done: make(chan error, 1)})

	var second *leaveRequest
	select {
	case second = <-queue.requests:
	case <-time.After(5 * time.Second):
		t.Fatal("replacement connection never received a request")
	}
	// The marker peer gets work only after the old departure is processed,
	// which tells the test the leave was handled before the next reply.
	d.peers.lock.Lock()
	d.peers.peers["marker"] = markerConn
	d.peers.lock.Unlock()
	d.peers.events.Send(&peeringEvent{peer: oldConn})

	var third *leaveRequest
	select {
	case third = <-queue.requests:
	case <-time.After(5 * time.Second):
		t.Fatal("marker peer never received a request")
	}
	sendLeaveResponse(t, second.sink, &eth.Response{Req: second.req, Done: make(chan error, 1)})
	sendLeaveResponse(t, third.sink, &eth.Response{Req: third.req, Done: make(chan error, 1)})
	queue.wakerCh <- false

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("concurrent fetch failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent fetch stalled")
	}
	// Only the timed-out request may have been returned to the queue; the old
	// connection's departure must not unreserve the replacement's request.
	if got := atomic.LoadInt32(&queue.unreserves); got != 1 {
		t.Fatalf("unreserved %d times, want only the timed-out request", got)
	}
}

// staleResponseQueue keeps one unservable task until the second request, then
// reports no work. The first request is retired by a leave event and replaced
// by a request from the reconnect.
type staleResponseQueue struct {
	d            *Downloader
	wakerCh      chan bool
	pendingCount int32
	requests     chan *leaveRequest

	reserves     int32
	unregistered int32
	delivered    int32
	newConn      *peerConnection
}

func (q *staleResponseQueue) waker() chan bool { return q.wakerCh }
func (q *staleResponseQueue) pending() int     { return int(atomic.LoadInt32(&q.pendingCount)) }

func (q *staleResponseQueue) capacity(*peerConnection, time.Duration) int        { return 1 }
func (q *staleResponseQueue) updateCapacity(*peerConnection, int, time.Duration) {}

func (q *staleResponseQueue) reserve(p *peerConnection, _ int) (*fetchRequest, bool, bool) {
	if atomic.AddInt32(&q.reserves, 1) == 2 {
		atomic.StoreInt32(&q.pendingCount, 0)
	}
	return &fetchRequest{Peer: p, Time: time.Now()}, false, false
}

func (q *staleResponseQueue) unreserve(string) int {
	if atomic.AddInt32(&q.unregistered, 1) == 1 {
		q.d.peers.lock.Lock()
		q.d.peers.peers["peer"] = q.newConn
		q.d.peers.lock.Unlock()
	}
	return 0
}

func (q *staleResponseQueue) request(peer *peerConnection, _ *fetchRequest, sink chan *eth.Response) (*eth.Request, error) {
	req := &eth.Request{Peer: peer.id, Sent: time.Now()}
	q.requests <- &leaveRequest{req: req, sink: sink}
	return req, nil
}

func (q *staleResponseQueue) deliver(*peerConnection, *eth.Response) (int, error) {
	atomic.AddInt32(&q.delivered, 1)
	return 1, nil
}

func TestConcurrentFetchDiscardedResponseKeepsReplacement(t *testing.T) {
	t.Parallel()

	oldPeer := &downloadTesterPeer{id: "old"}
	newPeer := &downloadTesterPeer{id: "new"}
	oldConn := newPeerConnection("peer", eth.XDC166, oldPeer, log.New(), nil, nil)
	newConn := newPeerConnection("peer", eth.XDC166, newPeer, log.New(), nil, nil)

	d := &Downloader{
		peers:         newPeerSet(),
		rttEstimate:   uint64(10 * time.Second),
		rttConfidence: 1000000,
		cancelCh:      make(chan struct{}),
	}
	defer func() {
		select {
		case <-d.cancelCh:
		default:
			close(d.cancelCh)
		}
	}()
	if err := d.peers.Register(oldConn); err != nil {
		t.Fatalf("failed to register peer: %v", err)
	}
	queue := &staleResponseQueue{
		d:            d,
		wakerCh:      make(chan bool, 1),
		pendingCount: 1,
		requests:     make(chan *leaveRequest, 2),
		newConn:      newConn,
	}
	// Don't signal the waker up front: if it wins the select while the old
	// peer is unregistered but unreserve has not installed the replacement
	// yet, concurrentFetch sees an empty peer set and returns errNoPeers.
	done := make(chan error, 1)
	go func() { done <- d.concurrentFetch(queue) }()

	var first *leaveRequest
	select {
	case first = <-queue.requests:
	case <-time.After(5 * time.Second):
		t.Fatal("old peer never received a request")
	}
	// Retire the old connection; unreserve installs the reconnect under the id.
	if err := d.peers.Unregister("peer"); err != nil {
		t.Fatalf("failed to unregister old peer: %v", err)
	}
	var second *leaveRequest
	select {
	case second = <-queue.requests:
	case <-time.After(5 * time.Second):
		t.Fatal("reconnect never received a request")
	}
	queue.wakerCh <- false // finish header processing now that the race is resolved
	// The old response reaches the shared sink after the id was reused. It must
	// not remove the replacement's pending entry.
	sendLeaveResponse(t, first.sink, &eth.Response{Req: first.req, Done: make(chan error, 1)})
	select {
	case err := <-done:
		t.Fatalf("concurrent fetch returned (%v) after a discarded old response", err)
	case <-time.After(500 * time.Millisecond):
	}
	sendLeaveResponse(t, second.sink, &eth.Response{Req: second.req, Done: make(chan error, 1)})

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("concurrent fetch failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent fetch stalled after the replacement response")
	}
	if got := atomic.LoadInt32(&queue.delivered); got != 1 {
		t.Fatalf("delivered %d responses, want only the replacement", got)
	}
}

// staggeredTimerQueue hands one request to each peer and records timeouts in
// the order they fire. The first request has a longer TTL than the second.
type staggeredTimerQueue struct {
	d            *Downloader
	wakerCh      chan bool
	pendingCount int32
	unreserved   chan string
}

func (q *staggeredTimerQueue) waker() chan bool { return q.wakerCh }
func (q *staggeredTimerQueue) pending() int     { return int(atomic.LoadInt32(&q.pendingCount)) }

func (q *staggeredTimerQueue) capacity(peer *peerConnection, _ time.Duration) int {
	if peer.id == "slow" {
		return 2
	}
	return 1
}
func (q *staggeredTimerQueue) updateCapacity(*peerConnection, int, time.Duration) {}

func (q *staggeredTimerQueue) reserve(p *peerConnection, _ int) (*fetchRequest, bool, bool) {
	if atomic.AddInt32(&q.pendingCount, -1) < 0 {
		return nil, false, false
	}
	return &fetchRequest{Peer: p, Time: time.Now()}, false, false
}

func (q *staggeredTimerQueue) unreserve(peer string) int {
	q.unreserved <- peer
	return 3 // Keep the peer; this test only observes timeout ordering.
}

func (q *staggeredTimerQueue) request(peer *peerConnection, _ *fetchRequest, _ chan *eth.Response) (*eth.Request, error) {
	switch peer.id {
	case "slow":
		atomic.StoreUint64(&q.d.rttEstimate, uint64(2*time.Second))
	case "fast":
		atomic.StoreUint64(&q.d.rttEstimate, uint64(500*time.Millisecond))
	}
	return &eth.Request{Peer: peer.id, Sent: time.Now()}, nil
}

func (q *staggeredTimerQueue) deliver(*peerConnection, *eth.Response) (int, error) {
	panic("no responses are delivered")
}

func TestConcurrentFetchRearmsForShorterTimeout(t *testing.T) {
	t.Parallel()

	d := &Downloader{
		peers:         newPeerSet(),
		cancelCh:      make(chan struct{}),
		rttConfidence: 1000000,
	}
	defer func() {
		select {
		case <-d.cancelCh:
		default:
			close(d.cancelCh)
		}
	}()
	for _, id := range []string{"slow", "fast"} {
		peer := &downloadTesterPeer{id: id}
		if err := d.peers.Register(newPeerConnection(id, eth.XDC166, peer, log.New(), nil, nil)); err != nil {
			t.Fatalf("failed to register %s: %v", id, err)
		}
	}
	queue := &staggeredTimerQueue{
		d:            d,
		wakerCh:      make(chan bool),
		pendingCount: 2,
		unreserved:   make(chan string, 2),
	}
	done := make(chan error, 1)
	go func() { done <- d.concurrentFetch(queue) }()

	// The slow request was inserted first with a 6s TTL, the fast one second
	// with a 1.5s TTL. Without rearming on the new heap root, the fetcher only
	// wakes for the slow request and the fast one waits an extra 4.5s.
	select {
	case peer := <-queue.unreserved:
		if peer != "fast" {
			t.Fatalf("first timeout for %q, want fast", peer)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("shorter timeout did not fire before the first request's timer")
	}
	close(d.cancelCh)

	select {
	case err := <-done:
		if !errors.Is(err, errCanceled) {
			t.Fatalf("concurrent fetch returned %v, want %v", err, errCanceled)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent fetch did not stop after cancellation")
	}
}

// orphanResponseQueue keeps one request pending until a response is delivered.
type orphanResponseQueue struct {
	wakerCh      chan bool
	pendingCount int32
	requests     chan *leaveRequest
	delivered    int32
}

func (q *orphanResponseQueue) waker() chan bool { return q.wakerCh }
func (q *orphanResponseQueue) pending() int     { return int(atomic.LoadInt32(&q.pendingCount)) }

func (q *orphanResponseQueue) capacity(peer *peerConnection, _ time.Duration) int {
	if peer.id == "peer" {
		return 2
	}
	return 1
}
func (q *orphanResponseQueue) updateCapacity(*peerConnection, int, time.Duration) {}

func (q *orphanResponseQueue) reserve(p *peerConnection, _ int) (*fetchRequest, bool, bool) {
	if atomic.AddInt32(&q.pendingCount, -1) < 0 {
		return nil, false, false
	}
	return &fetchRequest{Peer: p, Time: time.Now()}, false, false
}

func (q *orphanResponseQueue) unreserve(string) int { return 0 }

func (q *orphanResponseQueue) request(peer *peerConnection, _ *fetchRequest, sink chan *eth.Response) (*eth.Request, error) {
	req := &eth.Request{Peer: peer.id, Sent: time.Now()}
	q.requests <- &leaveRequest{req: req, sink: sink}
	return req, nil
}

func (q *orphanResponseQueue) deliver(*peerConnection, *eth.Response) (int, error) {
	atomic.AddInt32(&q.delivered, 1)
	atomic.StoreInt32(&q.pendingCount, 0)
	q.wakerCh <- false
	return 1, nil
}

func TestConcurrentFetchDeliversAfterUnregister(t *testing.T) {
	t.Parallel()

	d := &Downloader{
		peers:         newPeerSet(),
		rttEstimate:   uint64(10 * time.Second),
		rttConfidence: 1000000,
		cancelCh:      make(chan struct{}),
	}
	defer func() {
		select {
		case <-d.cancelCh:
		default:
			close(d.cancelCh)
		}
	}()
	for _, id := range []string{"peer", "keeper"} {
		peer := &downloadTesterPeer{id: id}
		if err := d.peers.Register(newPeerConnection(id, eth.XDC166, peer, log.New(), nil, nil)); err != nil {
			t.Fatalf("failed to register %s: %v", id, err)
		}
	}
	queue := &orphanResponseQueue{
		wakerCh:      make(chan bool, 1),
		pendingCount: 1,
		requests:     make(chan *leaveRequest, 2),
	}
	done := make(chan error, 1)
	go func() { done <- d.concurrentFetch(queue) }()

	var first *leaveRequest
	select {
	case first = <-queue.requests:
	case <-time.After(5 * time.Second):
		t.Fatal("peer never received a request")
	}
	// UnregisterPeer removes the peer from the set before Revoke requeues its
	// reservation. A response landing in that window must still be delivered.
	d.peers.lock.Lock()
	delete(d.peers.peers, "peer")
	d.peers.lock.Unlock()

	sendLeaveResponse(t, first.sink, &eth.Response{Req: first.req, Time: 1, Done: make(chan error, 1)})

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("concurrent fetch failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("response from the unregistered peer was not delivered")
	}
	if got := atomic.LoadInt32(&queue.delivered); got != 1 {
		t.Fatalf("delivered %d responses, want 1", got)
	}
}

// withholdingHeaderPeer serves the skeleton but withholds direct replies above
// a configured height, as if it advertised more headers than it delivers.
type withholdingHeaderPeer struct {
	*downloadTesterPeer

	last    uint64
	reorged bool
	short   bool
	// skeletonOnce makes the peer answer only the first skeleton request with
	// one anchor, then withhold further skeleton batches.
	skeletonOnce   bool
	skeletonServed bool
}

func (p *withholdingHeaderPeer) Head() (common.Hash, *big.Int) {
	hash, td := p.downloadTesterPeer.Head()
	if p.reorged {
		hash = common.Hash{0x01}
	}
	return hash, td
}

func (p *withholdingHeaderPeer) RequestHeadersByNumber(from uint64, amount int, skip int, reverse bool, sink chan *eth.Response) (*eth.Request, error) {
	if skip > 0 && p.skeletonOnce {
		if p.skeletonServed {
			return p.replyHeaders(nil, sink)
		}
		p.skeletonServed = true
		amount = 1 // Return a single anchor so the next skeleton range is withheld.
	}
	if skip == 0 {
		if from > p.last {
			return p.replyHeaders(nil, sink)
		}
		if p.short {
			result := p.chain.headersByNumber(from, amount, skip)
			if limit := int(p.last - from + 1); len(result) > limit {
				result = result[:limit]
			}
			return p.replyHeaders(result, sink)
		}
	}
	return p.downloadTesterPeer.RequestHeadersByNumber(from, amount, skip, reverse, sink)
}

func TestConcurrentFetchWithheldDirectHeaders(t *testing.T) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()

	chain := testChainBase.shorten(200)
	peer := &withholdingHeaderPeer{
		downloadTesterPeer: &downloadTesterPeer{dl: tester, id: "peer", chain: chain, sink: true},
		last:               192,
	}
	tester.lock.Lock()
	tester.peers["peer"] = peer.downloadTesterPeer
	tester.lock.Unlock()
	if err := tester.downloader.RegisterPeer("peer", xdc166, peer); err != nil {
		t.Fatalf("failed to register peer: %v", err)
	}

	if err := tester.sync("peer", nil, FullSync); !errors.Is(err, errStallingPeer) {
		t.Fatalf("sync error mismatch: have %v, want %v", err, errStallingPeer)
	}
}

func TestConcurrentFetchHeadChangeEndsWithoutDrop(t *testing.T) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()

	chain := testChainBase.shorten(200)
	peer := &withholdingHeaderPeer{
		downloadTesterPeer: &downloadTesterPeer{dl: tester, id: "peer", chain: chain, sink: true},
		last:               192,
		reorged:            true,
	}
	tester.lock.Lock()
	tester.peers["peer"] = peer.downloadTesterPeer
	tester.lock.Unlock()
	if err := tester.downloader.RegisterPeer("peer", xdc166, peer); err != nil {
		t.Fatalf("failed to register peer: %v", err)
	}

	// The short reply is consistent with the peer's advertised head moving
	// below the old target, so it must not be classified as withholding.
	if err := tester.sync("peer", nil, FullSync); err != nil {
		t.Fatalf("sync failed after the peer head changed: %v", err)
	}
	tester.lock.RLock()
	_, registered := tester.peers["peer"]
	tester.lock.RUnlock()
	if !registered {
		t.Fatal("peer was dropped after its advertised head changed")
	}
}

func TestConcurrentFetchShortReplyStalls(t *testing.T) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()

	chain := testChainBase.shorten(200)
	peer := &withholdingHeaderPeer{
		downloadTesterPeer: &downloadTesterPeer{dl: tester, id: "peer", chain: chain, sink: true},
		last:               195,
		short:              true,
	}
	tester.lock.Lock()
	tester.peers["peer"] = peer.downloadTesterPeer
	tester.lock.Unlock()
	if err := tester.downloader.RegisterPeer("peer", xdc166, peer); err != nil {
		t.Fatalf("failed to register peer: %v", err)
	}

	// A short reply below an unchanged advertised head is still withholding.
	if err := tester.sync("peer", nil, FullSync); !errors.Is(err, errStallingPeer) {
		t.Fatalf("sync error mismatch: have %v, want %v", err, errStallingPeer)
	}
}

func TestConcurrentFetchShortReplyWithChangedHeadEnds(t *testing.T) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()

	chain := testChainBase.shorten(200)
	peer := &withholdingHeaderPeer{
		downloadTesterPeer: &downloadTesterPeer{dl: tester, id: "peer", chain: chain, sink: true},
		last:               195,
		reorged:            true,
		short:              true,
	}
	tester.lock.Lock()
	tester.peers["peer"] = peer.downloadTesterPeer
	tester.lock.Unlock()
	if err := tester.downloader.RegisterPeer("peer", xdc166, peer); err != nil {
		t.Fatalf("failed to register peer: %v", err)
	}

	// The short reply is consistent with the advertised head moving below the
	// old target, so it must not be classified as withholding.
	if err := tester.sync("peer", nil, FullSync); err != nil {
		t.Fatalf("sync failed after the peer head changed: %v", err)
	}
	tester.lock.RLock()
	_, registered := tester.peers["peer"]
	tester.lock.RUnlock()
	if !registered {
		t.Fatal("peer was dropped after its advertised head changed")
	}
}

func TestConcurrentFetchWithheldSkeletonStalls(t *testing.T) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()

	chain := testChainBase.shorten(600)
	peer := &withholdingHeaderPeer{
		downloadTesterPeer: &downloadTesterPeer{dl: tester, id: "peer", chain: chain, sink: true},
		last:               uint64(chain.len()),
		skeletonOnce:       true,
	}
	tester.lock.Lock()
	tester.peers["peer"] = peer.downloadTesterPeer
	tester.lock.Unlock()
	if err := tester.downloader.RegisterPeer("peer", xdc166, peer); err != nil {
		t.Fatalf("failed to register peer: %v", err)
	}

	// Withholding the second skeleton batch below an unchanged advertised head
	// must still drop the peer.
	if err := tester.sync("peer", nil, FullSync); !errors.Is(err, errStallingPeer) {
		t.Fatalf("sync error mismatch: have %v, want %v", err, errStallingPeer)
	}
}

func TestConcurrentFetchHeadChangeSkeletonDoesNotStall(t *testing.T) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()

	chain := testChainBase.shorten(600)
	peer := &withholdingHeaderPeer{
		downloadTesterPeer: &downloadTesterPeer{dl: tester, id: "peer", chain: chain, sink: true},
		last:               uint64(chain.len()),
		reorged:            true,
		skeletonOnce:       true,
	}
	tester.lock.Lock()
	tester.peers["peer"] = peer.downloadTesterPeer
	tester.lock.Unlock()
	if err := tester.downloader.RegisterPeer("peer", xdc166, peer); err != nil {
		t.Fatalf("failed to register peer: %v", err)
	}

	// The missing second skeleton batch is consistent with a shorter chain
	// after a reorg, so the peer must not be dropped.
	if err := tester.sync("peer", nil, FullSync); err != nil {
		t.Fatalf("sync failed after the peer head changed: %v", err)
	}
	tester.lock.RLock()
	_, registered := tester.peers["peer"]
	tester.lock.RUnlock()
	if !registered {
		t.Fatal("peer was dropped after its advertised head changed")
	}
}
