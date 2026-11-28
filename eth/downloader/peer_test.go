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

	p := &peerConnection{deliver: func(dataPack) error { return deliverErr }}
	p.waitResponse(&eth.Request{}, resCh, func(*eth.Response) dataPack { return &headerPack{} })

	select {
	case err := <-res.Done:
		if !errors.Is(err, deliverErr) {
			t.Fatalf("Done verdict: have %v, want %v", err, deliverErr)
		}
	default:
		t.Fatal("response was not acknowledged on Done")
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
