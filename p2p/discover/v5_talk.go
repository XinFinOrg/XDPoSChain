// Copyright 2023 The go-ethereum Authors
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

package discover

import (
	"net"
	"sync"
	"time"

	"github.com/XinFinOrg/XDPoSChain/p2p/discover/v5wire"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
)

// This is a limit for the number of concurrent talk requests.
const maxActiveTalkRequests = 1024

// This is the timeout for acquiring a handler execution slot for a talk request.
// The timeout should be short enough to fit within the request timeout.
const talkHandlerLaunchTimeout = 400 * time.Millisecond

// TalkRequestHandler callback processes a talk request and returns a response.
//
// Note that talk handlers are expected to come up with a response very quickly, within at
// most 200ms or so. If the handler takes longer than that, the remote end may time out
// and wont receive the response. Handlers may be called concurrently and must be safe
// for concurrent use.
//
// The returned response is encoded and sent after the handler returns, so the handler
// must not modify the returned buffer afterwards. Handlers must not call Close on the
// transport, because Close waits for all running handlers to return.
//
// Handlers must not synchronously call TalkRequestToID back to the sender when
// the sender's handler may do the same, because outgoing calls are serialized
// per peer: both nested calls would queue behind the original calls and time
// out.
type TalkRequestHandler func(enode.ID, *net.UDPAddr, []byte) []byte

type talkSystem struct {
	transport *UDPv5

	mutex     sync.Mutex
	handlers  map[string]TalkRequestHandler
	slots     chan struct{}
	lastLog   time.Time
	dropCount int

	// pending tracks endpoints with TALKREQ handlers in flight and the latest
	// confirmed session seen for each endpoint. It is only accessed by dispatch.
	pending map[talkEndpoint]*pendingTalkReplies
}

type talkEndpoint struct {
	id   enode.ID
	addr string
}

type pendingTalkReplies struct {
	count   int
	session *v5wire.Session
}

func newTalkSystem(transport *UDPv5) *talkSystem {
	t := &talkSystem{
		transport: transport,
		handlers:  make(map[string]TalkRequestHandler),
		slots:     make(chan struct{}, maxActiveTalkRequests),
		pending:   make(map[talkEndpoint]*pendingTalkReplies),
	}
	for i := 0; i < cap(t.slots); i++ {
		t.slots <- struct{}{}
	}
	return t
}

// register adds a protocol handler.
func (t *talkSystem) register(protocol string, handler TalkRequestHandler) {
	t.mutex.Lock()
	t.handlers[protocol] = handler
	t.mutex.Unlock()
}

// handleRequest handles a talk request.
func (t *talkSystem) handleRequest(id enode.ID, addr *net.UDPAddr, req *v5wire.TalkRequest) {
	t.mutex.Lock()
	handler, ok := t.handlers[req.Protocol]
	t.mutex.Unlock()

	if !ok || handler == nil {
		resp := &v5wire.TalkResponse{ReqID: req.ReqID}
		t.transport.sendResponse(id, addr, resp)
		return
	}

	// Wait for a slot to become available, then run the handler.
	timeout := time.NewTimer(talkHandlerLaunchTimeout)
	defer timeout.Stop()
	select {
	case <-t.slots:
		select {
		case <-t.transport.closeCtx.Done():
			t.slots <- struct{}{}
			return
		default:
		}
		replyAddr := copyUDPAddr(addr)
		session := t.transport.codec.CachedSession(id, endpointString(addr))
		pendingKey := t.addPendingReply(id, addr, session)
		go func() {
			defer func() { t.slots <- struct{}{} }()
			respMessage := handler(id, copyUDPAddr(replyAddr), req.Message)
			resp := &v5wire.TalkResponse{ReqID: req.ReqID, Message: respMessage}
			t.transport.sendFromAnotherThread(id, replyAddr, session, pendingKey, resp)
		}()
	case <-timeout.C:
		// Couldn't get it in time, drop the request.
		t.dropCount++
		if time.Since(t.lastLog) > 5*time.Second {
			t.transport.log.Warn("Dropping TALKREQ due to overload", "ndrop", t.dropCount)
			t.lastLog = time.Now()
		}
	case <-t.transport.closeCtx.Done():
		// Transport closed, drop the request.
	}
}

// addPendingReply marks an endpoint as having a TALKREQ handler in flight and
// records the session captured when the request arrived. It returns the
// pending entry key so the dispatch can release the original entry even if the
// endpoint's string form changes while the handler runs.
func (t *talkSystem) addPendingReply(id enode.ID, addr *net.UDPAddr, session *v5wire.Session) talkEndpoint {
	key := talkEndpoint{id: id, addr: endpointString(addr)}
	entry := t.pending[key]
	if entry == nil {
		entry = &pendingTalkReplies{}
		t.pending[key] = entry
	}
	entry.count++
	if session != nil {
		entry.session = session
	}
	return key
}

// hasPendingReply reports whether a TALKREQ handler is in flight for the
// endpoint.
func (t *talkSystem) hasPendingReply(id enode.ID, addr string) bool {
	_, ok := t.pending[talkEndpoint{id: id, addr: addr}]
	return ok
}

// noteSession retains a session for an endpoint while at least one TALK reply
// is pending, so eviction from the codec cache cannot force the reply onto
// stale keys.
func (t *talkSystem) noteSession(id enode.ID, addr string, session *v5wire.Session) {
	if session == nil {
		return
	}
	if entry := t.pending[talkEndpoint{id: id, addr: addr}]; entry != nil {
		entry.session = session
	}
}

// replySession returns the latest retained session for a pending TALK reply and
// releases one pending reference.
func (t *talkSystem) replySession(key talkEndpoint) *v5wire.Session {
	entry := t.pending[key]
	if entry == nil {
		return nil
	}
	session := entry.session
	entry.count--
	if entry.count <= 0 {
		delete(t.pending, key)
	}
	return session
}

// wait blocks until all active requests have finished, and prevents new request
// handlers from being launched.
func (t *talkSystem) wait() {
	for i := 0; i < cap(t.slots); i++ {
		<-t.slots
	}
}
