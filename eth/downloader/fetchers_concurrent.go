// Copyright 2021 The go-ethereum Authors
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
	"sort"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/prque"
	"github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
	"github.com/XinFinOrg/XDPoSChain/log"
)

// timeoutGracePeriod lets a peer answer a request that already timed out
// locally; failing to answer after it is a protocol violation.
var timeoutGracePeriod = 2 * time.Minute

type typedQueue interface {
	waker() chan bool
	pending() int
	capacity(peer *peerConnection, rtt time.Duration) int
	updateCapacity(peer *peerConnection, items int, elapsed time.Duration)
	reserve(peer *peerConnection, items int) (*fetchRequest, bool, bool)
	unreserve(peer string) int
	request(peer *peerConnection, req *fetchRequest, resCh chan *eth.Response) (*eth.Request, error)
	deliver(peer *peerConnection, packet *eth.Response) (int, error)
}

func (d *Downloader) concurrentFetch(queue typedQueue) error {
	responses := make(chan *eth.Response)

	pending := make(map[string]*eth.Request)
	defer func() {
		// Late replies are dropped by the dispatcher once nobody is listening.
		for _, req := range pending {
			req.Close()
		}
	}()
	ordering := make(map[*eth.Request]int)
	timeouts := prque.New[int64, *eth.Request](func(req *eth.Request, index int) {
		ordering[req] = index
	})

	timeout := time.NewTimer(0)
	if !timeout.Stop() {
		<-timeout.C
	}
	defer timeout.Stop()

	// Timed-out requests leave the timeout heap, so their grace deadline needs
	// its own wakeup.
	graceTimeout := time.NewTimer(0)
	if !graceTimeout.Stop() {
		<-graceTimeout.C
	}
	defer graceTimeout.Stop()

	// Keep timed-out requests tracked so late replies can still unblock their
	// peers, which stay marked busy until then.
	stales := make(map[string]*eth.Request)
	defer func() {
		for _, req := range stales {
			req.Close()
		}
	}()
	// Peer ids can be reused by a reconnect before a late reply or timeout.
	requestPeers := make(map[*eth.Request]*peerConnection)
	peering := make(chan *peeringEvent, 64)

	peeringSub := d.peers.SubscribeEvents(peering)
	defer peeringSub.Unsubscribe()

	// Drop asynchronously: removal publishes on the lifecycle feed this loop
	// consumes and can deadlock when the buffer is full.
	dropPeer := func(peer *peerConnection) {
		if peer == nil || d.dropPeer == nil {
			return
		}
		go d.dropPeer(peer.id, peer.peer)
	}

	// Remember peers already dropped so the grace check does not repeat.
	dropping := make(map[string]struct{})

	finished := false
	for {
		// Drop peers whose timed-out request passed the grace period.
		for id, req := range stales {
			if _, ok := dropping[id]; ok {
				continue
			}
			waited := time.Since(req.Sent)
			if waited <= timeoutGracePeriod {
				continue
			}
			dropping[id] = struct{}{}

			peer := requestPeers[req]
			logger := log.New("peer", shortPeerID(id))
			if peer != nil {
				logger = peer.log
			}
			logger.Warn("Peer stalling, dropping", "waited", common.PrettyDuration(waited))
			dropPeer(peer)
		}
		peers := d.peers.ConcurrentPeers()

		if len(peers) == 0 {
			return errNoPeers
		}
		if queue.pending() == 0 {
			if len(pending) == 0 && finished {
				return nil
			}
		} else {
			var (
				idles []*peerConnection
				caps  []int
			)
			for _, peer := range peers {
				if pending[peer.id] == nil && stales[peer.id] == nil {
					idles = append(idles, peer)
					caps = append(caps, queue.capacity(peer, time.Second))
				}
			}
			sort.Sort(&peerCapacitySort{idles, caps})

			var (
				progressed bool
				throttled  bool
				queued     = queue.pending()
			)
			for _, peer := range idles {
				if throttled {
					break
				}
				if queued = queue.pending(); queued == 0 {
					break
				}
				request, progress, throttle := queue.reserve(peer, queue.capacity(peer, d.requestRTT()))
				if progress {
					progressed = true
				}
				if throttle {
					throttled = true
					throttleCounter.Inc(1)
				}
				if request == nil {
					continue
				}
				req, err := queue.request(peer, request, responses)
				if err != nil {
					// The peer likely disconnected between reservation and send;
					// unreserve now instead of waiting for its async removal.
					queue.unreserve(peer.id) // TODO(karalabe): This needs a non-expiration method
					continue
				}
				pending[peer.id] = req
				requestPeers[req] = peer

				deadline := time.Now().Add(d.requestTTL())

				timeouts.Push(req, -deadline.UnixNano())
				if ordering[req] == 0 {
					// The new request may expire before the current heap root,
					// e.g. when the QoS tuner lowered the TTL since the root was
					// inserted. Rearm for the earliest deadline.
					if !timeout.Stop() {
						select {
						case <-timeout.C:
						default:
						}
					}
					timeout.Reset(time.Until(deadline))
				}
			}
			// A reservation pass can consume the last empty bodies or receipts
			// without creating a request, so recheck completion before sleeping.
			if queue.pending() == 0 && len(pending) == 0 && finished {
				return nil
			}
			// Local-only progress (empty or already delivered tasks) can hide
			// that every remaining task is unavailable to the idle peers. Run
			// another pass so it observes no progress and reports the peers as
			// unavailable instead of sleeping without a request timer.
			if progressed && len(pending) == 0 && !throttled && queue.pending() > 0 {
				continue
			}
			if !progressed && !throttled && len(pending) == 0 && len(idles) == len(peers) && queued > 0 {
				return errPeersUnavailable
			}
		}
		// Arm the grace timer for the earliest stale request, or a loop with no
		// request timers and no peer churn would never release a stalling peer.
		var graceDeadline time.Time
		for id, req := range stales {
			if _, ok := dropping[id]; ok {
				continue
			}
			if deadline := req.Sent.Add(timeoutGracePeriod); graceDeadline.IsZero() || deadline.Before(graceDeadline) {
				graceDeadline = deadline
			}
		}
		if graceDeadline.IsZero() {
			graceTimeout.Stop()
		} else {
			graceTimeout.Reset(time.Until(graceDeadline))
		}
		select {
		case <-d.cancelCh:
			return errCanceled

		case event := <-peering:
			peerid := event.peer.id

			if event.join {
				if _, ok := pending[peerid]; ok {
					event.peer.log.Error("Pending request exists for joining peer")
				}
				if _, ok := stales[peerid]; ok {
					event.peer.log.Error("Stale request exists for joining peer")
				}
				continue
			}
			// A reconnect may reuse the id before this departure is processed,
			// so only cancel the request sent to the leaving connection.
			if req, ok := pending[peerid]; ok && requestPeers[req] == event.peer {
				queue.unreserve(peerid) // TODO(karalabe): This needs a non-expiration method
				delete(pending, peerid)
				delete(requestPeers, req)
				req.Close()

				if index, live := ordering[req]; live {
					timeouts.Remove(index)
					if index == 0 {
						if !timeout.Stop() {
							<-timeout.C
						}
						if timeouts.Size() > 0 {
							_, exp := timeouts.Peek()
							timeout.Reset(time.Until(time.Unix(0, -exp)))
						}
					}
					delete(ordering, req)
				}
			}
			if req, ok := stales[peerid]; ok && requestPeers[req] == event.peer {
				delete(stales, peerid)
				delete(requestPeers, req)
				req.Close()
			}
			delete(dropping, peerid)

		case <-graceTimeout.C:
			// Loop back to the grace check at the top.

		case <-timeout.C:
			// The heap can still be waiting after a reset; rearm instead of
			// processing a request whose deadline has not passed.
			req, exp := timeouts.Peek()
			if now, at := time.Now(), time.Unix(0, -exp); now.Before(at) {
				log.Error("Timeout triggered but not reached", "left", at.Sub(now))
				timeout.Reset(at.Sub(now))
				continue
			}

			// Keep the peer busy so a late reply can still free it.
			delete(pending, req.Peer)
			stales[req.Peer] = req

			// Pop reorders ordering; delete after it or the stale request is
			// resurrected and panics.
			timeouts.Pop()
			if timeouts.Size() > 0 {
				_, exp := timeouts.Peek()
				timeout.Reset(time.Until(time.Unix(0, -exp)))
			}
			delete(ordering, req)

			fails := queue.unreserve(req.Peer)

			// More than two failures lowers the capacity instead of dropping the
			// peer. The minimum is 2 because RTT and bandwidth are estimated
			// separately, which needs one request above the minimum in flight.
			peer := requestPeers[req]
			if peer == nil {
				// A tracked request always has a connection; skip the verdict
				// rather than crash on corrupted bookkeeping.
				log.Error("Delivery timeout from unknown peer", "peer", req.Peer)
				continue
			}
			if fails > 2 {
				queue.updateCapacity(peer, 0, 0)
			} else {
				// Suppress the grace check; the leave event cleans up the maps.
				dropping[peer.id] = struct{}{}
				dropPeer(peer)

				d.cancelLock.RLock()
				master := peer.id == d.cancelPeer
				d.cancelLock.RUnlock()

				if master {
					d.cancel()
					return errTimeout
				}
			}

		case res := <-responses:
			index, live := ordering[res.Req]
			if live {
				timeouts.Remove(index)
				if index == 0 {
					if !timeout.Stop() {
						<-timeout.C
					}
					if timeouts.Size() > 0 {
						_, exp := timeouts.Peek()
						timeout.Reset(time.Until(time.Unix(0, -exp)))
					}
				}
				delete(ordering, res.Req)
			}
			// Keep the connection that sent the request: the peer set may already
			// have dropped it, but its reservation is still revoked separately.
			peer := requestPeers[res.Req]
			// Only clear bookkeeping that still belongs to this request. The id
			// may have been reused by a reconnect whose request is now tracked
			// under the same peer id.
			peerid := res.Req.Peer
			tracked := pending[peerid] == res.Req
			if tracked {
				delete(pending, peerid)
			}
			if stales[peerid] == res.Req {
				delete(stales, peerid)
				tracked = true
			}
			if tracked {
				delete(dropping, peerid)
			}
			delete(requestPeers, res.Req)

			// Acknowledge before delivery; invalid data drops the peer separately.
			res.Done <- nil
			res.Req.Close()

			if tracked && peer != nil {
				accepted, err := queue.deliver(peer, res)
				if errors.Is(err, errInvalidChain) {
					return err
				}
				// A stale delivery already idled the peer.
				if !errors.Is(err, errStaleDelivery) {
					queue.updateCapacity(peer, accepted, res.Time)
				}
			}

		case cont := <-queue.waker():
			if !cont {
				finished = true
			}
		}
	}
}
