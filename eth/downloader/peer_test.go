// Copyright 2020 The go-ethereum Authors
// This file is part of go-ethereum.
//
// go-ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// go-ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with go-ethereum. If not, see <http://www.gnu.org/licenses/>.

package downloader

import (
	"errors"
	"fmt"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	eth "github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
	"github.com/XinFinOrg/XDPoSChain/log"
)

// TestWaitResponseAcknowledgesDeliveryError checks that a response taken from
// the sink always gets a Done verdict, even when queueing it fails.
func TestWaitResponseAcknowledgesDeliveryError(t *testing.T) {
	deliverErr := errors.New("delivery failed")
	resCh := make(chan *eth.Response, 1)
	res := &eth.Response{
		Res:  &eth.BlockHeadersPacket{},
		Done: make(chan error, 1),
	}
	resCh <- res

	p := &peerConnection{deliver: func(dataPack, <-chan struct{}) error { return deliverErr }}
	p.waitResponse(&eth.Request{}, resCh, func(*eth.Response) dataPack { return &headerPack{} }, make(chan struct{}))

	select {
	case err := <-res.Done:
		if !errors.Is(err, deliverErr) {
			t.Fatalf("Done verdict: have %v, want %v", err, deliverErr)
		}
	default:
		t.Fatal("response was not acknowledged on Done")
	}
}

// TestWaitResponseAcknowledgesLocalCancel checks that a delivery aborted by a
// cancelled sync is acknowledged with nil instead of disconnecting the peer,
// which did nothing wrong.
func TestWaitResponseAcknowledgesLocalCancel(t *testing.T) {
	resCh := make(chan *eth.Response, 1)
	res := &eth.Response{
		Res:  &eth.BlockHeadersPacket{},
		Done: make(chan error, 1),
	}
	resCh <- res

	p := &peerConnection{deliver: func(dataPack, <-chan struct{}) error { return errNoSyncActive }}
	p.waitResponse(&eth.Request{}, resCh, func(*eth.Response) dataPack { return &headerPack{} }, make(chan struct{}))

	select {
	case err := <-res.Done:
		if err != nil {
			t.Fatalf("Done verdict: have %v, want nil", err)
		}
	default:
		t.Fatal("response was not acknowledged on Done")
	}
}

// TestWaitResponseUsesIssuingSyncChannel checks that a reply is delivered with
// the cancellation channel of the sync that issued the request, not with
// whatever channel happens to be current when the waiting goroutine runs.
func TestWaitResponseUsesIssuingSyncChannel(t *testing.T) {
	passed := make(chan struct{})
	current := make(chan struct{})
	var got <-chan struct{}

	p := &peerConnection{
		deliver: func(_ dataPack, cancel <-chan struct{}) error {
			got = cancel
			return nil
		},
		cancel: func() <-chan struct{} { return current },
	}
	resCh := make(chan *eth.Response, 1)
	res := &eth.Response{Res: &eth.BlockHeadersPacket{}, Done: make(chan error, 1)}
	resCh <- res

	p.waitResponse(&eth.Request{}, resCh, func(*eth.Response) dataPack { return &headerPack{} }, passed)

	if got != (<-chan struct{})(passed) {
		t.Fatal("delivery used the current sync channel instead of the issuing sync's")
	}
}

// TestDeliverWithCancelRejectsCancelledSync checks that a reply is judged
// against the sync that issued its request: once that sync is cancelled the
// packet must not enter the shared delivery channel, even while a newer sync is
// already running.
func TestDeliverWithCancelRejectsCancelledSync(t *testing.T) {
	// A newer sync is already running: its channel must not admit the packet.
	d := &Downloader{headerCh: make(chan dataPack, 1), cancelCh: make(chan struct{})}

	cancelled := make(chan struct{})
	close(cancelled)
	if err := d.deliverWithCancel("peer", d.headerCh, &headerPack{peerId: "peer"}, headerInMeter, headerDropMeter, cancelled); !errors.Is(err, errNoSyncActive) {
		t.Fatalf("delivery from a cancelled sync: have %v, want %v", err, errNoSyncActive)
	}
	select {
	case packet := <-d.headerCh:
		t.Fatalf("packet from a cancelled sync was delivered: %v", packet)
	default:
	}
	// The same packet must go through while the issuing sync is still live.
	live := make(chan struct{})
	if err := d.deliverWithCancel("peer", d.headerCh, &headerPack{peerId: "peer"}, headerInMeter, headerDropMeter, live); err != nil {
		t.Fatalf("delivery from a live sync failed: %v", err)
	}
	select {
	case <-d.headerCh:
	default:
		t.Fatal("packet from a live sync was not delivered")
	}
}

// TestCancelWaitsForInFlightDelivery checks the delivery barrier: Cancel must
// not return while a reply that already passed the cancellation precheck is
// still being admitted, or that reply could land in a channel the next sync has
// already drained.
func TestCancelWaitsForInFlightDelivery(t *testing.T) {
	tester := newTester()
	defer tester.terminate()

	d := tester.downloader
	// Cancel closes the sync channel before it takes the delivery gate, so
	// waiting on the channel proves that Cancel is running and blocked on the
	// gate instead of merely not being scheduled yet.
	cancelled := make(chan struct{})
	d.cancelCh = cancelled
	d.deliverGate.RLock() // Stand in for an in-flight delivery past the precheck.

	done := make(chan struct{})
	go func() {
		d.Cancel()
		close(done)
	}()
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("Cancel did not close the sync channel")
	}
	select {
	case <-done:
		t.Fatal("Cancel returned while a delivery was in flight")
	case <-time.After(100 * time.Millisecond):
	}
	d.deliverGate.RUnlock()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Cancel did not return after the delivery finished")
	}
}

// TestIdlePeersProtocolVersions verifies that peers running every supported
// protocol version (xdc100, xdc164, xdc165, xdc166) are eligible for concurrent
// downloads. A regression here silently disables skeleton filling and body,
// receipt and state fetches, stalling any node that falls behind.
//
// The xdc167 peer runs one version above maxProtocolVer and must stay
// ineligible: it pins the upper bound, so raising the cap without updating the
// version table fails here.
func TestIdlePeersProtocolVersions(t *testing.T) {
	ps := newPeerSet()
	for i, version := range []uint{xdc100, xdc164, xdc165, xdc166, xdc167} {
		id := fmt.Sprintf("peer-%d", i)
		if err := ps.Register(newPeerConnection(id, version, nil, log.New("id", id), nil, nil)); err != nil {
			t.Fatalf("failed to register version %d peer: %v", version, err)
		}
	}
	tests := []struct {
		name  string
		peers func() ([]*peerConnection, int)
		total int
	}{
		{"HeaderIdlePeers", ps.HeaderIdlePeers, 4},
		{"BodyIdlePeers", ps.BodyIdlePeers, 4},
		{"ReceiptIdlePeers", ps.ReceiptIdlePeers, 4},
		{"NodeDataIdlePeers", ps.NodeDataIdlePeers, 4},
	}
	for _, tt := range tests {
		idle, total := tt.peers()
		if len(idle) != tt.total || total != tt.total {
			t.Errorf("%s: got %d idle / %d total, want %d / %d", tt.name, len(idle), total, tt.total, tt.total)
		}
	}
}

func TestPeerThroughputSorting(t *testing.T) {
	a := &peerConnection{
		id:               "a",
		headerThroughput: 1.25,
	}
	b := &peerConnection{
		id:               "b",
		headerThroughput: 1.21,
	}
	c := &peerConnection{
		id:               "c",
		headerThroughput: 1.23,
	}

	peers := []*peerConnection{a, b, c}
	tps := []float64{a.headerThroughput,
		b.headerThroughput, c.headerThroughput}
	sortPeers := &peerThroughputSort{peers, tps}
	sort.Sort(sortPeers)
	if got, exp := sortPeers.p[0].id, "a"; got != exp {
		t.Errorf("sort fail, got %v exp %v", got, exp)
	}
	if got, exp := sortPeers.p[1].id, "c"; got != exp {
		t.Errorf("sort fail, got %v exp %v", got, exp)
	}
	if got, exp := sortPeers.p[2].id, "b"; got != exp {
		t.Errorf("sort fail, got %v exp %v", got, exp)
	}
}

// TestShortPeerID verifies the log helper keeps short ids, such as the ones the
// tests use, intact and trims a long peer id to the 16 characters the sync logs
// keep.
func TestShortPeerID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		id   string
		want string
	}{
		{"empty id", "", ""},
		{"short id", "peer", "peer"},
		{"fifteen characters", "0123456789abcde", "0123456789abcde"},
		{"sixteen characters", "0123456789abcdef", "0123456789abcdef"},
		{"sixty-four character node id", "e5a1f9b4c7d0a2e64c3b8f19d0a7e2c5b6f419d0a7e2c5b6f419d0a7e2c5b6f4", "e5a1f9b4c7d0a2e6"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := shortPeerID(tt.id); got != tt.want {
				t.Errorf("shortPeerID(%q) = %q, want %q", tt.id, got, tt.want)
			}
		})
	}
}

// TestReleaseIdleSlotIgnoresStaleReservation checks that a failed request only
// reopens the slot it reserved: a later sync may have reset the slot and
// reserved it again, and that newer reservation must survive the stale worker.
func TestReleaseIdleSlotIgnoresStaleReservation(t *testing.T) {
	var idle int32
	var epoch uint64

	// The reservation that failed is still the current one: the slot is freed.
	atomic.StoreInt32(&idle, 1)
	atomic.StoreUint64(&epoch, 1)
	releaseIdleSlot(&idle, &epoch, 1)
	if got := atomic.LoadInt32(&idle); got != 0 {
		t.Fatalf("current reservation: idle = %d, want 0", got)
	}
	// A newer reservation owns the slot: the stale worker must leave it busy.
	atomic.StoreInt32(&idle, 1)
	atomic.StoreUint64(&epoch, 2)
	releaseIdleSlot(&idle, &epoch, 1)
	if got := atomic.LoadInt32(&idle); got != 1 {
		t.Fatalf("stale reservation: idle = %d, want 1", got)
	}
}

// failingNodeDataPeer answers node-data requests with a send error, leaving the
// rest of the Peer surface unused.
type failingNodeDataPeer struct {
	Peer
	requested chan struct{}
}

func (p *failingNodeDataPeer) RequestNodeData([]common.Hash, chan *eth.Response) (*eth.Request, error) {
	close(p.requested)
	return nil, errors.New("send failed")
}

// TestFetchNodeDataKeepsSlotOnSendFailure checks that a failed node-data send
// leaves the slot to the state scheduler's request timer. Releasing it here
// would let the scheduler assign a second request while the first stateReq is
// still tracked, and retiring the first would then clear the second's slot.
func TestFetchNodeDataKeepsSlotOnSendFailure(t *testing.T) {
	peer := &failingNodeDataPeer{requested: make(chan struct{})}
	p := newPeerConnection("peer", xdc166, peer, log.Root(), nil, nil)

	if err := p.FetchNodeData(nil); err != nil {
		t.Fatalf("FetchNodeData: %v", err)
	}
	select {
	case <-peer.requested:
	case <-time.After(time.Second):
		t.Fatal("node data request was not attempted")
	}
	// The worker fails asynchronously; give it a window to (wrongly) release
	// the slot before asserting that it stays busy.
	deadline := time.Now().Add(100 * time.Millisecond)
	for time.Now().Before(deadline) {
		if atomic.LoadInt32(&p.stateIdle) != 1 {
			t.Fatal("failed send released the state slot")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestConcurrentPeersFiltersLegacy(t *testing.T) {
	ps := newPeerSet()
	for _, version := range []uint{xdc100, xdc164, xdc165, xdc166} {
		id := fmt.Sprintf("peer-%d", version)
		if err := ps.Register(newPeerConnection(id, version, nil, log.New("id", id), nil, nil)); err != nil {
			t.Fatalf("failed to register version %d peer: %v", version, err)
		}
	}
	peers := ps.ConcurrentPeers()
	if len(peers) != 1 || peers[0].version != xdc166 {
		t.Fatalf("concurrent peers = %v, want only the xdc/166 peer", peers)
	}
}

func TestUpdateRateMeasuresThroughput(t *testing.T) {
	p := newPeerConnection("peer", xdc166, nil, log.New("id", "peer"), nil, nil)

	if got := p.HeaderCapacity(time.Second); got != 2 {
		t.Fatalf("initial header capacity = %d, want 2", got)
	}
	p.UpdateHeaderRate(100, time.Millisecond)
	if got := p.HeaderCapacity(time.Second); got != MaxHeaderFetch {
		t.Fatalf("header capacity after measurement = %d, want %d", got, MaxHeaderFetch)
	}
	p.lock.RLock()
	throughput, rtt := p.headerThroughput, p.rtt
	p.lock.RUnlock()
	if throughput <= 0 || rtt <= 0 {
		t.Fatalf("measurement not recorded: throughput %f rtt %v", throughput, rtt)
	}
}

func TestMedianRTTIndexSelection(t *testing.T) {
	const base = 2 * time.Second

	ascending := func(n int, step time.Duration) []time.Duration {
		rtts := make([]time.Duration, n)
		for i := range rtts {
			rtts[i] = base + time.Duration(i)*step
		}
		return rtts
	}

	for _, tt := range []struct {
		name string
		rtts []time.Duration
		want time.Duration
	}{
		{"no peers", nil, rttMaxEstimate},
		{"single peer", []time.Duration{3 * time.Second}, 3 * time.Second},
		{"single fast peer clamped", []time.Duration{100 * time.Millisecond}, rttMinEstimate},
		{"single slow peer clamped", []time.Duration{rttMaxEstimate + time.Minute}, rttMaxEstimate},
		{"unsorted input", []time.Duration{3 * time.Second, 2 * time.Second, 4 * time.Second}, 3 * time.Second},
		{"four peers", []time.Duration{2 * time.Second, 3 * time.Second, 4 * time.Second, 5 * time.Second}, 4 * time.Second},
		{"five peers", ascending(5, 100*time.Millisecond), 2200 * time.Millisecond},
		{"nine peers", ascending(9, 100*time.Millisecond), 2300 * time.Millisecond},
		{"sixteen peers", ascending(16, 100*time.Millisecond), 2400 * time.Millisecond},
		{"200 peers", ascending(200, 10*time.Millisecond), 2140 * time.Millisecond},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ps := newPeerSet()
			for i, rtt := range tt.rtts {
				id := fmt.Sprintf("peer-%d", i)
				p := newPeerConnection(id, xdc166, nil, log.New("id", id), nil, nil)
				if err := ps.Register(p); err != nil {
					t.Fatalf("failed to register %s: %v", id, err)
				}
				p.lock.Lock()
				p.rtt = rtt
				p.lock.Unlock()
			}
			if got := ps.medianRTT(); got != tt.want {
				t.Fatalf("median RTT = %v, want %v", got, tt.want)
			}
		})
	}
}
