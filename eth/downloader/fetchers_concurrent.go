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

	// Keep timed-out requests tracked so late replies can still unblock their
	// peers, which stay marked busy until then.
	stales := make(map[string]*eth.Request)
	defer func() {
		for _, req := range stales {
			req.Close()
		}
	}()
	peering := make(chan *peeringEvent, 64)

	peeringSub := d.peers.SubscribeEvents(peering)
	defer peeringSub.Unsubscribe()

	finished := false
	for {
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
				pendingReq, stale := pending[peer.id], stales[peer.id]
				if pendingReq == nil && stale == nil {
					idles = append(idles, peer)
					caps = append(caps, queue.capacity(peer, time.Second))
				} else if stale != nil {
					if waited := time.Since(stale.Sent); waited > timeoutGracePeriod {
						peer.log.Warn("Peer stalling, dropping", "waited", common.PrettyDuration(waited))
						d.dropPeer(peer.id)
					}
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

				ttl := d.requestTTL()
				ordering[req] = timeouts.Size()

				timeouts.Push(req, -time.Now().Add(ttl).UnixNano())
				if timeouts.Size() == 1 {
					timeout.Reset(ttl)
				}
			}
			if !progressed && !throttled && len(pending) == 0 && len(idles) == len(peers) && queued > 0 {
				return errPeersUnavailable
			}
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
			if req, ok := pending[peerid]; ok {
				queue.unreserve(peerid) // TODO(karalabe): This needs a non-expiration method
				delete(pending, peerid)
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
			if req, ok := stales[peerid]; ok {
				delete(stales, peerid)
				req.Close()
			}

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

			// Below three failures, lower the capacity instead of dropping the
			// peer. The minimum is 2 because RTT and bandwidth are estimated
			// separately, which needs one request above the minimum in flight.
			peer := d.peers.Peer(req.Peer)
			if peer == nil {
				// The peer may have disconnected already; skip its verdict.
				log.Error("Delivery timeout from unknown peer", "peer", req.Peer)
				continue
			}
			if fails > 2 {
				queue.updateCapacity(peer, 0, 0)
			} else {
				d.dropPeer(peer.id)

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
			delete(pending, res.Req.Peer)
			delete(stales, res.Req.Peer)

			// Acknowledge before delivery; invalid data drops the peer separately.
			res.Done <- nil
			res.Req.Close()

			if peer := d.peers.Peer(res.Req.Peer); peer != nil {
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
