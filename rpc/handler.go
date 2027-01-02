// Copyright 2019 The go-ethereum Authors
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

package rpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/XinFinOrg/XDPoSChain/log"
)

// teardownResponseGrace is how long a torn down connection gives its in-flight
// calls to deliver their response before their contexts are cancelled. The
// read side of a connection can be gone while the peer is still reading the
// response to a request it already sent, which is what TestServerShortLivedConn
// checks, so cancelling right away would drop a response that can still be
// delivered. A teardown this node initiated does not wait for it, see
// closeAbort.
//
// The grace is 3 seconds, the value go-ethereum used for its shutdown grace
// period (stopPendingRequestTimeout, removed in go-ethereum #2808). There the
// delay was on closing the codecs, here it is on cancelling the contexts of
// the calls; a call that takes longer than the grace still gets cancelled.
const teardownResponseGrace = 3 * time.Second

// teardownDrainGrace bounds how long a teardown waits for its call goroutines
// after their contexts were cancelled. A call that observes its context returns
// right away, and the wait covers the response it may still be writing through
// the codec, which is closed when the teardown releases the connection. A call that ignores
// the cancellation does not return on its own: waiting for it would keep the
// codec of the connection open forever, so ServeCodec would never return and
// its deferred untrackCodec would never drop the codec from Server.codecs, and
// Client.Close would never finish. The connection is therefore released once
// this bound has elapsed, with the call goroutine still running and its waiter
// released together with it. Stopping that call needs the call itself to
// respect cancellation, which #2640 tracks. A subscription a call registers
// after this point is failed by addSubscriptions instead of being left behind,
// and a write it performs after this point fails silently, because the codec of
// the connection is closed when the teardown releases the connection.
const teardownDrainGrace = 500 * time.Millisecond

// handler handles JSON-RPC messages. There is one handler per connection. Note that
// handler is not safe for concurrent use. Message handling never blocks indefinitely
// because RPCs are processed on background goroutines launched by handler.
//
// The entry points for incoming messages are:
//
//	h.handleMsg(message)
//	h.handleBatch(message)
//
// Outgoing calls use the requestOp struct. Register the request before sending it
// on the connection:
//
//	op := &requestOp{ids: ...}
//	h.addRequestOp(op)
//
// Now send the request, then wait for the reply to be delivered through handleMsg:
//
//	if err := op.wait(...); err != nil {
//		h.removeRequestOp(op) // timeout, etc.
//	}
type handler struct {
	reg                  *serviceRegistry
	unsubscribeCb        *callback
	idgen                func() ID                      // subscription ID generator
	respWait             map[string]*requestOp          // active client requests
	clientSubs           map[string]*ClientSubscription // active client subscriptions
	callWG               sync.WaitGroup                 // pending call goroutines
	rootCtx              context.Context                // canceled by close() and closeAbort()
	cancelRoot           func()                         // cancel function for rootCtx
	conn                 jsonWriter                     // where responses will be sent
	log                  log.Logger
	allowSubscribe       bool
	batchRequestLimit    int
	batchResponseMaxSize int

	// inactiveNotifyBytes is the encoded notification bytes buffered by all
	// notifiers of this connection that are still waiting for activation.
	inactiveNotifyBytes atomic.Int64

	subLock    sync.Mutex
	serverSubs map[ID]*Subscription
	// pendingSubs holds notifiers whose confirmation has not been written yet,
	// so teardown can cancel them without exposing them to unsubscribe.
	pendingSubs map[*Notifier]struct{}

	// subsClosed and subsErr record that cancelServerSubscriptions ran. A call
	// that outlives the teardown of its connection can still reach
	// addSubscriptions, and a subscription added then would never be closed
	// again: addSubscriptions fails it right away instead of keeping it.
	subsClosed bool
	subsErr    error
}

type callProc struct {
	ctx       context.Context
	notifiers []*Notifier
}

func newHandler(connCtx context.Context, conn jsonWriter, idgen func() ID, reg *serviceRegistry, batchRequestLimit, batchResponseMaxSize int) *handler {
	rootCtx, cancelRoot := context.WithCancel(connCtx)
	h := &handler{
		reg:                  reg,
		idgen:                idgen,
		conn:                 conn,
		respWait:             make(map[string]*requestOp),
		clientSubs:           make(map[string]*ClientSubscription),
		rootCtx:              rootCtx,
		cancelRoot:           cancelRoot,
		allowSubscribe:       true,
		serverSubs:           make(map[ID]*Subscription),
		pendingSubs:          make(map[*Notifier]struct{}),
		log:                  log.Root(),
		batchRequestLimit:    batchRequestLimit,
		batchResponseMaxSize: batchResponseMaxSize,
	}
	if conn.remoteAddr() != "" {
		h.log = h.log.New("conn", conn.remoteAddr())
	}
	h.unsubscribeCb = newCallback(reflect.Value{}, reflect.ValueOf(h.unsubscribe))
	return h
}

// reserveInactiveBytes accounts size bytes against the connection-wide budget
// for notifications buffered before activation, reporting whether they fit.
func (h *handler) reserveInactiveBytes(size int) bool {
	if h.inactiveNotifyBytes.Add(int64(size)) > maxInactiveNotificationBytes {
		h.inactiveNotifyBytes.Add(-int64(size))
		return false
	}
	return true
}

func (h *handler) releaseInactiveBytes(size int) {
	h.inactiveNotifyBytes.Add(-int64(size))
}

// batchCallBuffer manages in progress call messages and their responses during a batch
// call. Calls need to be synchronized between the processing and timeout-triggering
// goroutines.
type batchResponse struct {
	msg       *jsonrpcMessage
	notifiers []*Notifier
}

type batchCallBuffer struct {
	h         *handler
	mutex     sync.Mutex
	calls     []*jsonrpcMessage
	resp      []batchResponse
	wrote     bool
	confirmed map[*Notifier]struct{}
}

// nextCall returns the next unprocessed message.
func (b *batchCallBuffer) nextCall() *jsonrpcMessage {
	b.mutex.Lock()
	defer b.mutex.Unlock()

	if len(b.calls) == 0 {
		return nil
	}
	// The popping happens in `pushAnswer`. The in progress call is kept
	// so we can return an error for it in case of timeout.
	msg := b.calls[0]
	return msg
}

// pushResponse adds the response to last call returned by nextCall.
func (b *batchCallBuffer) pushResponse(answer *jsonrpcMessage, notifiers ...*Notifier) {
	b.mutex.Lock()
	defer b.mutex.Unlock()

	if answer != nil {
		b.resp = append(b.resp, batchResponse{msg: answer, notifiers: notifiers})
	}
	b.calls = b.calls[1:]
}

// write sends the responses. It reports whether this call wrote them and the
// write error, if any.
func (b *batchCallBuffer) write(ctx context.Context, conn jsonWriter) (bool, error) {
	b.mutex.Lock()
	defer b.mutex.Unlock()

	return b.doWrite(ctx, conn, false)
}

// respondWithError sends the responses added so far. For the remaining unanswered call
// messages, it responds with the given error.
func (b *batchCallBuffer) respondWithError(ctx context.Context, conn jsonWriter, err error) (bool, error) {
	b.mutex.Lock()
	defer b.mutex.Unlock()

	for _, msg := range b.calls {
		if !msg.isNotification() {
			b.resp = append(b.resp, batchResponse{msg: msg.errorResponse(err)})
		}
	}
	return b.doWrite(ctx, conn, true)
}

// doWrite actually writes the response.
// This assumes b.mutex is held.
func (b *batchCallBuffer) doWrite(ctx context.Context, conn jsonWriter, isErrorResponse bool) (bool, error) {
	if b.wrote {
		return false, nil
	}
	b.wrote = true // can only write once
	if len(b.resp) == 0 {
		return true, nil
	}
	var (
		msgs      = make([]*jsonrpcMessage, len(b.resp))
		confirmed []*Notifier
	)
	for i, entry := range b.resp {
		msgs[i] = entry.msg
		if entry.msg.Error == nil {
			confirmed = append(confirmed, entry.notifiers...)
		}
	}
	b.h.addSubscriptions(confirmed)
	if err := conn.writeJSON(ctx, msgs, isErrorResponse); err != nil {
		b.h.cancelSubscriptions(confirmed)
		return true, err
	}
	b.confirmed = make(map[*Notifier]struct{}, len(confirmed))
	for _, n := range confirmed {
		b.confirmed[n] = struct{}{}
	}
	b.h.activateSubscriptions(confirmed)
	return true, nil
}

func (b *batchCallBuffer) unconfirmed(nn []*Notifier) []*Notifier {
	b.mutex.Lock()
	defer b.mutex.Unlock()

	var pending []*Notifier
	for _, n := range nn {
		if _, ok := b.confirmed[n]; !ok {
			pending = append(pending, n)
		}
	}
	return pending
}

// handleBatch executes all messages in a batch and returns the responses.
func (h *handler) handleBatch(msgs []*jsonrpcMessage) {
	// Emit error response for empty batches:
	if len(msgs) == 0 {
		h.startCallProc(func(cp *callProc) {
			resp := errorMessage(&invalidRequestError{"empty batch"})
			h.conn.writeJSON(cp.ctx, resp, true)
		})
		return
	}
	// Apply limit on total number of requests.
	if h.batchRequestLimit != 0 && len(msgs) > h.batchRequestLimit {
		h.startCallProc(func(cp *callProc) {
			h.respondWithBatchTooLarge(cp, msgs)
		})
		return
	}

	// Handle non-call messages first.
	// Here we need to find the requestOp that sent the request batch.
	calls := make([]*jsonrpcMessage, 0, len(msgs))
	h.handleResponses(msgs, func(msg *jsonrpcMessage) {
		calls = append(calls, msg)
	})
	if len(calls) == 0 {
		return
	}

	// Process calls on a goroutine because they may block indefinitely:
	h.startCallProc(func(cp *callProc) {
		var (
			timer      *time.Timer
			cancel     context.CancelFunc
			callBuffer = &batchCallBuffer{h: h, calls: calls}
		)

		cp.ctx, cancel = context.WithCancel(cp.ctx)
		defer cancel()

		// Cancel the request context after timeout and send an error response. Since the
		// currently-running method might not return immediately on timeout, we must wait
		// for the timeout concurrently with processing the request.
		if timeout, ok := ContextRequestTimeout(cp.ctx); ok {
			timer = time.AfterFunc(timeout, func() {
				cancel()
				err := &internalServerError{errcodeTimeout, errMsgTimeout}
				if _, writeErr := callBuffer.respondWithError(cp.ctx, h.conn, err); writeErr != nil {
					h.conn.close()
				}
			})
		}

		responseBytes := 0
		for {
			// No need to handle rest of calls if timed out.
			if cp.ctx.Err() != nil {
				break
			}
			msg := callBuffer.nextCall()
			if msg == nil {
				break
			}
			before := len(cp.notifiers)
			resp := h.handleCallMsg(cp, msg)
			callBuffer.pushResponse(resp, cp.notifiers[before:]...)
			if resp != nil && h.batchResponseMaxSize != 0 {
				responseBytes += len(resp.Result)
				if responseBytes > h.batchResponseMaxSize {
					err := &internalServerError{errcodeResponseTooLarge, errMsgResponseTooLarge}
					if _, writeErr := callBuffer.respondWithError(cp.ctx, h.conn, err); writeErr != nil {
						h.conn.close()
					}
					break
				}
			}
		}
		if timer != nil {
			timer.Stop()
		}

		if _, err := callBuffer.write(cp.ctx, h.conn); err != nil {
			h.conn.close()
		}
		h.cancelSubscriptions(callBuffer.unconfirmed(cp.notifiers))
	})
}

func (h *handler) respondWithBatchTooLarge(cp *callProc, batch []*jsonrpcMessage) {
	resp := errorMessage(&invalidRequestError{errMsgBatchTooLarge})
	// Find the first call and add its "id" field to the error.
	// This is the best we can do, given that the protocol doesn't have a way
	// of reporting an error for the entire batch.
	for _, msg := range batch {
		if msg.isCall() {
			resp.ID = msg.ID
			break
		}
	}
	h.conn.writeJSON(cp.ctx, []*jsonrpcMessage{resp}, true)
}

// handleMsg handles a single message.
func (h *handler) handleMsg(msg *jsonrpcMessage) {
	msgs := []*jsonrpcMessage{msg}
	h.handleResponses(msgs, func(msg *jsonrpcMessage) {
		h.startCallProc(func(cp *callProc) {
			h.handleNonBatchCall(cp, msg)
		})
	})
}

func (h *handler) handleNonBatchCall(cp *callProc, msg *jsonrpcMessage) {
	var (
		responded sync.Once
		timer     *time.Timer
		cancel    context.CancelFunc
	)
	cp.ctx, cancel = context.WithCancel(cp.ctx)
	defer cancel()

	// Cancel the request context after timeout and send an error response. Since the
	// running method might not return immediately on timeout, we must wait for the
	// timeout concurrently with processing the request.
	if timeout, ok := ContextRequestTimeout(cp.ctx); ok {
		timer = time.AfterFunc(timeout, func() {
			cancel()
			responded.Do(func() {
				resp := msg.errorResponse(&internalServerError{errcodeTimeout, errMsgTimeout})
				if err := h.conn.writeJSON(cp.ctx, resp, true); err != nil {
					h.conn.close()
				}
			})
		})
	}

	answer := h.handleCallMsg(cp, msg)
	if timer != nil {
		timer.Stop()
	}
	h.addSubscriptions(cp.notifiers)
	confirmed := false
	if answer != nil {
		responded.Do(func() {
			if err := h.conn.writeJSON(cp.ctx, answer, false); err != nil {
				h.conn.close()
				return
			}
			confirmed = answer.Error == nil
		})
	}
	if confirmed {
		h.activateSubscriptions(cp.notifiers)
	} else {
		h.cancelSubscriptions(cp.notifiers)
	}
}

// close cancels all requests except for inflightReq and waits for
// call goroutines to shut down. The contexts of the calls are cancelled only
// after they returned, so a method that is still producing a response is not
// interrupted: single requests are served through this path (see
// serveSingleRequest) and must not be aborted mid-flight. Those calls run on
// the HTTP request's context, which the server cancels when the client goes
// away, so this wait is not the unbounded one a connection teardown had: that
// path has no such source, and the waits of closeAbort are bounded.
func (h *handler) close(err error, inflightReq *requestOp) {
	h.cancelAllRequests(err, inflightReq)
	h.callWG.Wait()
	h.cancelRoot()
	h.cancelServerSubscriptions(err)
}

// closeAbort cancels all requests except for inflightReq and shuts the call
// goroutines down. The contexts of the calls are cancelled once they had the
// chance to deliver their response, so a call that only returns once its
// context is done cannot block the teardown of the connection.
//
// grace bounds that chance: it is zero for a teardown this node initiated
// (Client.Close, a reconnect), where the connection is gone and no response
// can be delivered anymore, so the calls are cancelled right away. A read
// error passes teardownResponseGrace instead, see there for why such a
// connection can still deliver a response.
//
// abort and clientAbort end that wait before the grace elapsed. abort is closed
// when this node starts tearing the connection down while the wait is running
// (a reconnect), and clientAbort when the client itself is closed. Either
// signal takes precedence over the response the grace was waiting for: the
// calls are then cancelled as in the zero-grace case. clientAbort is client
// wide on purpose, so it ends the wait of every connection of the client and
// not only of the one dispatch happens to serve. A nil channel never ends the
// wait.
//
// Both waits are bounded, so the teardown of the connection always returns and
// the codec is always released. The wait after the contexts were cancelled is
// bounded by teardownDrainGrace: a call that ignores the cancellation keeps
// running past it, but it cannot hold the connection anymore. The connection is
// closed before server subscriptions are cancelled, so a notification write
// blocked in activation cannot keep the teardown waiting on a notifier lock.
func (h *handler) closeAbort(err error, inflightReq *requestOp, grace time.Duration, abort, clientAbort <-chan struct{}) {
	h.cancelAllRequests(err, inflightReq)

	// Wait for the call goroutines concurrently with the grace period, with the
	// closure of the connection and with a local teardown of it. cancelRoot can
	// only unblock a call that observes its context, so it must not run before
	// the calls had the chance to deliver their response.
	done := make(chan struct{})
	go func() {
		h.callWG.Wait()
		close(done)
	}()

	if grace > 0 {
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-done:
			// Every call returned, its response was written.
		case <-h.conn.closed():
			// The connection was closed locally, a response written from now on
			// would not reach the peer anymore. For a connection this node
			// dialed the codec stays open during the grace and is closed by this
			// function afterwards, so the abort signal ends the wait instead of
			// this case; Server.Stop closes the codec of a connection it serves
			// directly.
		case <-abort:
			// This node replaces the connection (a reconnect), so no response is
			// wanted anymore and the calls are cancelled right away.
		case <-clientAbort:
			// The client is closing, whether or not it saw this connection in
			// curConn when Close took its snapshot.
		case <-timer.C:
		}
	}
	h.cancelRoot()
	// The contexts are cancelled, so a call that observes them returns now and
	// the response it still writes reaches the peer through the codec, which
	// stays open until the drain ends. Only a call that ignores the
	// cancellation can outlast the drain, and it must not keep the connection.
	drain := time.NewTimer(teardownDrainGrace)
	defer drain.Stop()
	select {
	case <-done:
	case <-drain.C:
		h.log.Warn("RPC call did not return after its context was cancelled, releasing the connection", "drain", teardownDrainGrace)
	}
	// Close the transport, then cancel server subscriptions without waiting
	// for a notification write that it could not interrupt.
	h.conn.close()
	h.cancelServerSubscriptions(err)
}

// addRequestOp registers a request operation.
func (h *handler) addRequestOp(op *requestOp) {
	for _, id := range op.ids {
		h.respWait[string(id)] = op
	}
}

// removeRequestOp stops waiting for the given request IDs.
func (h *handler) removeRequestOp(op *requestOp) {
	for _, id := range op.ids {
		delete(h.respWait, string(id))
	}
}

// cancelAllRequests unblocks and removes pending requests and active subscriptions.
func (h *handler) cancelAllRequests(err error, inflightReq *requestOp) {
	didClose := make(map[*requestOp]bool)
	if inflightReq != nil {
		didClose[inflightReq] = true
	}

	for id, op := range h.respWait {
		// Remove the op so that later calls will not close op.resp again.
		delete(h.respWait, id)

		if !didClose[op] {
			op.err = err
			close(op.resp)
			didClose[op] = true
		}
	}
	for id, sub := range h.clientSubs {
		delete(h.clientSubs, id)
		sub.close(err)
	}
}

// failRequestOp fails the given request operation with err, unblocking the
// caller waiting for its response. The operation is removed from respWait
// first, otherwise a later cancelAllRequests could close the same channel
// again. op must have a response channel to close: a request failed without an
// error is indistinguishable from an answered one, because the caller would
// read an empty response batch instead.
func (h *handler) failRequestOp(op *requestOp, err error) {
	// Callers select the operation with mustFailAfterReadErr, so neither op nor
	// err is nil in practice; the two checks are kept as a guard for a future
	// caller that does not. A missing op.resp is part of the contract above.
	if op == nil || err == nil {
		return
	}
	h.removeRequestOp(op)
	op.err = err
	close(op.resp)
}

func (h *handler) addSubscriptions(nn []*Notifier) {
	h.subLock.Lock()
	defer h.subLock.Unlock()

	for _, n := range nn {
		sub := n.takeSubscription()
		if sub == nil {
			delete(h.pendingSubs, n)
			continue
		}
		if h.subsClosed {
			delete(h.pendingSubs, n)
			// The teardown of the connection already cancelled its
			// subscriptions, so this one would never be closed again, and the
			// client it belongs to is gone. Fail it right away.
			n.cancel(h.subsErr)
			continue
		}
		h.serverSubs[sub.ID] = sub
	}
}

// activateSubscriptions flushes buffered notifications after the confirmation
// response was written. Notifiers stay in pendingSubs until activation finishes
// so teardown can still cancel them and release their buffers.
func (h *handler) activateSubscriptions(nn []*Notifier) {
	for _, n := range nn {
		n.activate()
		h.subLock.Lock()
		delete(h.pendingSubs, n)
		h.subLock.Unlock()
	}
}

// cancelSubscriptions unregisters and cancels subscriptions whose confirmation
// could not be written.
func (h *handler) cancelSubscriptions(nn []*Notifier) {
	h.subLock.Lock()
	defer h.subLock.Unlock()

	for _, n := range nn {
		n.mu.Lock()
		sub := n.sub
		n.mu.Unlock()
		delete(h.pendingSubs, n)
		if sub != nil && h.serverSubs[sub.ID] == sub {
			delete(h.serverSubs, sub.ID)
		}
		n.fail(nil)
	}
}

// cancelServerSubscriptions cancels all subscriptions and closes their error
// channels without waiting for a blocked notification write. Active notifiers
// are canceled too so a Notify still encoding cannot write after teardown. The
// error is remembered so a subscription registered after this call (see
// addSubscriptions) is failed the same way instead of being kept.
func (h *handler) cancelServerSubscriptions(err error) {
	h.subLock.Lock()
	defer h.subLock.Unlock()

	h.subsClosed = true
	h.subsErr = err
	for id, s := range h.serverSubs {
		if s.notifier != nil {
			s.notifier.cancel(err)
		} else {
			s.close(err)
		}
		delete(h.serverSubs, id)
	}
	for n := range h.pendingSubs {
		n.cancel(err)
	}
	clear(h.pendingSubs)
}

// startCallProc runs fn in a new goroutine and starts tracking it in the h.calls wait group.
func (h *handler) startCallProc(fn func(*callProc)) {
	h.callWG.Add(1)
	go func() {
		ctx, cancel := context.WithCancel(h.rootCtx)
		defer h.callWG.Done()
		defer cancel()
		fn(&callProc{ctx: ctx})
	}()
}

// handleResponses processes method call responses.
func (h *handler) handleResponses(batch []*jsonrpcMessage, handleCall func(*jsonrpcMessage)) {
	var resolvedops []*requestOp
	handleResp := func(msg *jsonrpcMessage) {
		op := h.respWait[string(msg.ID)]
		if op == nil {
			h.log.Debug("Unsolicited RPC response", "reqid", idForLog{msg.ID})
			return
		}
		resolvedops = append(resolvedops, op)
		delete(h.respWait, string(msg.ID))

		// For subscription responses, start the subscription if the server
		// indicates success. EthSubscribe gets unblocked in either case through
		// the op.resp channel.
		if op.sub != nil {
			if msg.Error != nil {
				op.err = msg.Error
			} else {
				op.err = json.Unmarshal(msg.Result, &op.sub.subid)
				if op.err == nil {
					go op.sub.run()
					h.clientSubs[op.sub.subid] = op.sub
				}
			}
		}

		if !op.hadResponse {
			op.hadResponse = true
			op.resp <- batch
		}
	}

	for _, msg := range batch {
		start := time.Now()
		switch {
		case msg.isResponse():
			handleResp(msg)
			h.log.Trace("Handled RPC response", "reqid", idForLog{msg.ID}, "duration", time.Since(start))

		case msg.isNotification():
			if strings.HasSuffix(msg.Method, notificationMethodSuffix) {
				h.handleSubscriptionResult(msg)
				continue
			}
			handleCall(msg)

		default:
			handleCall(msg)
		}
	}

	for _, op := range resolvedops {
		h.removeRequestOp(op)
	}
}

// handleSubscriptionResult processes subscription notifications.
func (h *handler) handleSubscriptionResult(msg *jsonrpcMessage) {
	var result subscriptionResult
	if err := json.Unmarshal(msg.Params, &result); err != nil {
		h.log.Debug("Dropping invalid subscription message")
		return
	}
	if h.clientSubs[result.ID] != nil {
		h.clientSubs[result.ID].deliver(result.Result)
	}
}

// handleCallMsg executes a call message and returns the answer.
func (h *handler) handleCallMsg(ctx *callProc, msg *jsonrpcMessage) *jsonrpcMessage {
	start := time.Now()
	switch {
	case msg.isNotification():
		h.handleCall(ctx, msg)
		h.log.Debug("Served "+msg.Method, "duration", time.Since(start))
		return nil

	case msg.isCall():
		resp := h.handleCall(ctx, msg)
		var logctx []any
		logctx = append(logctx, "reqid", idForLog{msg.ID}, "duration", time.Since(start))
		if resp.Error != nil {
			logctx = append(logctx, "err", resp.Error.Message)
			if resp.Error.Data != nil {
				logctx = append(logctx, "errdata", formatErrorData(resp.Error.Data))
			}
			h.log.Warn("Served "+msg.Method, logctx...)
		} else {
			h.log.Debug("Served "+msg.Method, logctx...)
		}
		return resp

	case msg.hasValidID():
		return msg.errorResponse(&invalidRequestError{"invalid request"})

	default:
		return errorMessage(&invalidRequestError{"invalid request"})
	}
}

// handleCall processes method calls.
func (h *handler) handleCall(cp *callProc, msg *jsonrpcMessage) *jsonrpcMessage {
	if msg.isSubscribe() {
		return h.handleSubscribe(cp, msg)
	}
	var callb *callback
	if msg.isUnsubscribe() {
		callb = h.unsubscribeCb
	} else {
		// Check method name length
		if len(msg.Method) > maxMethodNameLength {
			return msg.errorResponse(&invalidRequestError{fmt.Sprintf("method name too long: %d > %d", len(msg.Method), maxMethodNameLength)})
		}
		callb = h.reg.callback(msg.Method)
	}
	if callb == nil {
		return msg.errorResponse(&methodNotFoundError{method: msg.Method})
	}

	args, err := parsePositionalArguments(msg.Params, callb.argTypes)
	if err != nil {
		return msg.errorResponse(&invalidParamsError{err.Error()})
	}
	start := time.Now()
	answer := h.runMethod(cp.ctx, msg, callb, args)

	// Collect the statistics for RPC calls if metrics is enabled.
	// We only care about pure rpc call. Filter out subscription.
	if callb != h.unsubscribeCb {
		rpcRequestGauge.Inc(1)
		if answer.Error != nil {
			failedRequestGauge.Inc(1)
		} else {
			successfulRequestGauge.Inc(1)
		}
		rpcServingTimer.UpdateSince(start)
		updateServeTimeHistogram(msg.Method, answer.Error == nil, time.Since(start))
	}

	return answer
}

// handleSubscribe processes *_subscribe method calls.
func (h *handler) handleSubscribe(cp *callProc, msg *jsonrpcMessage) *jsonrpcMessage {
	if msg.isNotification() {
		return nil
	}
	if !h.allowSubscribe {
		return msg.errorResponse(ErrNotificationsUnsupported)
	}

	// Check method name length
	if len(msg.Method) > maxMethodNameLength {
		return msg.errorResponse(&invalidRequestError{fmt.Sprintf("subscription name too long: %d > %d", len(msg.Method), maxMethodNameLength)})
	}

	// Subscription method name is first argument.
	name, err := parseSubscriptionName(msg.Params)
	if err != nil {
		return msg.errorResponse(&invalidParamsError{err.Error()})
	}
	namespace := msg.namespace()
	callb := h.reg.subscription(namespace, name)
	if callb == nil {
		return msg.errorResponse(&subscriptionNotFoundError{namespace, name})
	}

	// Parse subscription name arg too, but remove it before calling the callback.
	argTypes := append([]reflect.Type{stringType}, callb.argTypes...)
	args, err := parsePositionalArguments(msg.Params, argTypes)
	if err != nil {
		return msg.errorResponse(&invalidParamsError{err.Error()})
	}
	args = args[1:]

	// Install notifier in context so the subscription handler can find it.
	n := &Notifier{h: h, namespace: namespace}
	h.subLock.Lock()
	if h.subsClosed {
		err := h.subsErr
		h.subLock.Unlock()
		if err == nil {
			err = errors.New("connection closed")
		}
		return msg.errorResponse(err)
	}
	if h.pendingSubs == nil {
		h.pendingSubs = make(map[*Notifier]struct{})
	}
	h.pendingSubs[n] = struct{}{}
	h.subLock.Unlock()
	cp.notifiers = append(cp.notifiers, n)
	ctx := context.WithValue(cp.ctx, notifierKey{}, n)

	answer := h.runMethod(ctx, msg, callb, args)
	if answer != nil && answer.Error != nil {
		h.subLock.Lock()
		delete(h.pendingSubs, n)
		h.subLock.Unlock()
		n.fail(nil)
	}
	return answer
}

// runMethod runs the Go callback for an RPC method.
func (h *handler) runMethod(ctx context.Context, msg *jsonrpcMessage, callb *callback, args []reflect.Value) *jsonrpcMessage {
	result, err := callb.call(ctx, msg.Method, args)
	if err != nil {
		return msg.errorResponse(err)
	}
	return msg.response(result)
}

// unsubscribe is the callback function for all *_unsubscribe calls.
func (h *handler) unsubscribe(ctx context.Context, id ID) (bool, error) {
	h.subLock.Lock()
	s := h.serverSubs[id]
	if s == nil {
		h.subLock.Unlock()
		return false, ErrSubscriptionNotFound
	}
	delete(h.serverSubs, id)
	h.subLock.Unlock()

	// Cancelling through the notifier waits for any in-flight notification write,
	// so a notification is either sent before this call returns or dropped.
	if s.notifier != nil {
		s.notifier.fail(nil)
	} else {
		s.close(nil)
	}
	return true, nil
}

type idForLog struct{ json.RawMessage }

func (id idForLog) String() string {
	if s, err := strconv.Unquote(string(id.RawMessage)); err == nil {
		return s
	}
	return string(id.RawMessage)
}

var errTruncatedOutput = errors.New("truncated output")

type limitedBuffer struct {
	output []byte
	limit  int
}

func (buf *limitedBuffer) Write(data []byte) (int, error) {
	avail := buf.limit - len(buf.output)
	if avail <= 0 {
		return 0, errTruncatedOutput
	}
	if len(data) <= avail {
		buf.output = append(buf.output, data...)
		return len(data), nil
	}
	buf.output = append(buf.output, data[:avail]...)
	return avail, errTruncatedOutput
}

func formatErrorData(v any) string {
	buf := limitedBuffer{limit: 1024}
	err := json.NewEncoder(&buf).Encode(v)
	switch {
	case err == nil:
		return string(bytes.TrimRight(buf.output, "\n"))
	case errors.Is(err, errTruncatedOutput):
		return fmt.Sprintf("%s... (truncated)", buf.output)
	default:
		return fmt.Sprintf("bad error data (err=%v)", err)
	}
}
