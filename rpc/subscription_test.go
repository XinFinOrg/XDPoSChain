// Copyright 2016 The go-ethereum Authors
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
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

func TestNewID(t *testing.T) {
	t.Parallel()

	hexchars := "0123456789ABCDEFabcdef"
	for i := 0; i < 100; i++ {
		id := string(NewID())
		if !strings.HasPrefix(id, "0x") {
			t.Fatalf("invalid ID prefix, want '0x...', got %s", id)
		}

		id = id[2:]
		if len(id) == 0 || len(id) > 32 {
			t.Fatalf("invalid ID length, want len(id) > 0 && len(id) <= 32), got %d", len(id))
		}

		for i := 0; i < len(id); i++ {
			if strings.IndexByte(hexchars, id[i]) == -1 {
				t.Fatalf("unexpected byte, want any valid hex char, got %c", id[i])
			}
		}
	}
}

func TestSubscriptions(t *testing.T) {
	t.Parallel()

	var (
		namespaces        = []string{"eth"}
		service           = &notificationTestService{}
		subCount          = len(namespaces)
		notificationCount = 3

		server                 = NewServer()
		clientConn, serverConn = net.Pipe()
		out                    = json.NewEncoder(clientConn)
		in                     = json.NewDecoder(clientConn)
		successes              = make(chan subConfirmation)
		notifications          = make(chan subscriptionResult)
		errors                 = make(chan error, subCount*notificationCount+1)
	)

	// setup and start server
	for _, namespace := range namespaces {
		if err := server.RegisterName(namespace, service); err != nil {
			t.Fatalf("unable to register test service %v", err)
		}
	}
	go server.ServeCodec(NewCodec(serverConn), 0)
	defer server.Stop()

	// wait for message and write them to the given channels
	go waitForMessages(in, successes, notifications, errors)

	// create subscriptions one by one
	for i, namespace := range namespaces {
		request := map[string]interface{}{
			"id":      i,
			"method":  fmt.Sprintf("%s_subscribe", namespace),
			"jsonrpc": "2.0",
			"params":  []interface{}{"someSubscription", notificationCount, i},
		}
		if err := out.Encode(&request); err != nil {
			t.Fatalf("Could not create subscription: %v", err)
		}
	}

	timeout := time.After(30 * time.Second)
	subids := make(map[string]string, subCount)
	count := make(map[string]int, subCount)
	allReceived := func() bool {
		done := len(count) == subCount
		for _, c := range count {
			if c < notificationCount {
				done = false
			}
		}
		return done
	}
	for !allReceived() {
		select {
		case confirmation := <-successes: // subscription created
			subids[namespaces[confirmation.reqid]] = string(confirmation.subid)
		case notification := <-notifications:
			count[notification.ID]++
		case err := <-errors:
			t.Fatal(err)
		case <-timeout:
			for _, namespace := range namespaces {
				subid, found := subids[namespace]
				if !found {
					t.Errorf("subscription for %q not created", namespace)
					continue
				}
				if count, found := count[subid]; !found || count < notificationCount {
					t.Errorf("didn't receive all notifications (%d<%d) in time for namespace %q", count, notificationCount, namespace)
				}
			}
			t.Fatal("timed out")
		}
	}
}

func TestSubscriptionBuffersNotificationsThroughCodec(t *testing.T) {
	t.Parallel()

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	server := newTestServer()
	go server.ServeCodec(NewCodec(serverConn), 0)
	defer server.Stop()

	if err := clientConn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	request := map[string]interface{}{
		"id":      1,
		"method":  "nftest_subscribe",
		"jsonrpc": "2.0",
		"params":  []interface{}{"bufferedSubscription", 3, 40},
	}
	if err := json.NewEncoder(clientConn).Encode(&request); err != nil {
		t.Fatalf("Could not create subscription: %v", err)
	}
	dec := json.NewDecoder(clientConn)
	confirmation, notification, err := readAndValidateMessage(dec)
	if err != nil {
		t.Fatal(err)
	}
	if confirmation == nil || confirmation.reqid != 1 {
		t.Fatalf("first message was not the subscribe response: %+v", confirmation)
	}
	for i := 0; i < 3; i++ {
		_, notification, err = readAndValidateMessage(dec)
		if err != nil {
			t.Fatal(err)
		}
		if notification == nil {
			t.Fatal("expected a buffered notification")
		}
		if notification.ID != string(confirmation.subid) {
			t.Fatalf("notification subscription = %q, want %q", notification.ID, confirmation.subid)
		}
		want := fmt.Sprintf("%d", 40+i)
		if string(notification.Result) != want {
			t.Fatalf("notification %d result = %s, want %s", i, notification.Result, want)
		}
	}
}

// This test checks that a failed subscribe response does not register the
// subscription or flush notifications buffered before the failure.
func TestFailedSubscriptionDiscardsBufferedNotifications(t *testing.T) {
	t.Parallel()

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	server := newTestServer()
	go server.ServeCodec(NewCodec(serverConn), 0)
	defer server.Stop()

	if err := clientConn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	request := map[string]interface{}{
		"id":      1,
		"method":  "nftest_subscribe",
		"jsonrpc": "2.0",
		"params":  []interface{}{"failingSubscription"},
	}
	if err := json.NewEncoder(clientConn).Encode(&request); err != nil {
		t.Fatalf("Could not create subscription: %v", err)
	}
	dec := json.NewDecoder(clientConn)
	var resp jsonrpcMessage
	if err := dec.Decode(&resp); err != nil {
		t.Fatalf("failed to decode subscribe response: %v", err)
	}
	if resp.Error == nil {
		t.Fatal("subscribe succeeded despite callback error")
	}

	if err := json.NewEncoder(clientConn).Encode(map[string]interface{}{
		"id":      2,
		"method":  "nftest_unsubscribe",
		"jsonrpc": "2.0",
		"params":  []interface{}{"0x1"},
	}); err != nil {
		t.Fatalf("Could not send unsubscribe: %v", err)
	}
	var unsub jsonrpcMessage
	if err := dec.Decode(&unsub); err != nil {
		t.Fatalf("failed to decode unsubscribe response: %v", err)
	}
	if unsub.Error == nil {
		var unsubscribed bool
		if err := json.Unmarshal(unsub.Result, &unsubscribed); err != nil {
			t.Fatalf("invalid unsubscribe result: %v", err)
		}
		if unsubscribed {
			t.Fatal("failed subscription was registered on the server")
		}
	}

	if err := clientConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var extra jsonrpcMessage
	if err := dec.Decode(&extra); err == nil {
		t.Fatalf("unexpected message after failed subscription: %+v", extra)
	}
}

// This test checks that unsubscribing works.
func TestServerUnsubscribe(t *testing.T) {
	t.Parallel()

	p1, p2 := net.Pipe()
	defer p2.Close()

	// Start the server.
	server := newTestServer()
	service := &notificationTestService{unsubscribed: make(chan string, 1)}
	server.RegisterName("nftest2", service)
	go server.ServeCodec(NewCodec(p1), 0)

	// Subscribe.
	p2.SetDeadline(time.Now().Add(10 * time.Second))
	p2.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"nftest2_subscribe","params":["someSubscription",0,10]}`))

	// Handle received messages.
	var (
		resps         = make(chan subConfirmation)
		notifications = make(chan subscriptionResult)
		errors        = make(chan error, 1)
	)
	go waitForMessages(json.NewDecoder(p2), resps, notifications, errors)

	// Receive the subscription ID.
	var sub subConfirmation
	select {
	case sub = <-resps:
	case err := <-errors:
		t.Fatal(err)
	}

	// Unsubscribe and check that it is handled on the server side.
	p2.Write([]byte(`{"jsonrpc":"2.0","method":"nftest2_unsubscribe","params":["` + sub.subid + `"]}`))
	for {
		select {
		case id := <-service.unsubscribed:
			if id != string(sub.subid) {
				t.Errorf("wrong subscription ID unsubscribed")
			}
			return
		case err := <-errors:
			t.Fatal(err)
		case <-notifications:
			// drop notifications
		}
	}
}

type subConfirmation struct {
	reqid int
	subid ID
}

// waitForMessages reads RPC messages from 'in' and dispatches them into the given channels.
// It stops if there is an error.
func waitForMessages(in *json.Decoder, successes chan subConfirmation, notifications chan subscriptionResult, errors chan error) {
	for {
		resp, notification, err := readAndValidateMessage(in)
		if err != nil {
			errors <- err
			return
		} else if resp != nil {
			successes <- *resp
		} else {
			notifications <- *notification
		}
	}
}

func readAndValidateMessage(in *json.Decoder) (*subConfirmation, *subscriptionResult, error) {
	var msg jsonrpcMessage
	if err := in.Decode(&msg); err != nil {
		return nil, nil, fmt.Errorf("decode error: %v", err)
	}
	switch {
	case msg.isNotification():
		var res subscriptionResult
		if err := json.Unmarshal(msg.Params, &res); err != nil {
			return nil, nil, fmt.Errorf("invalid subscription result: %v", err)
		}
		return nil, &res, nil
	case msg.isResponse():
		var c subConfirmation
		if msg.Error != nil {
			return nil, nil, msg.Error
		} else if err := json.Unmarshal(msg.Result, &c.subid); err != nil {
			return nil, nil, fmt.Errorf("invalid response: %v", err)
		} else {
			json.Unmarshal(msg.ID, &c.reqid)
			return &c, nil, nil
		}
	default:
		return nil, nil, fmt.Errorf("unrecognized message: %v", msg)
	}
}

type mockConn struct {
	enc *json.Encoder
}

// writeJSON writes a message to the connection.
func (c *mockConn) writeJSON(ctx context.Context, msg interface{}, isError bool) error {
	return c.enc.Encode(msg)
}

// closed returns a channel which is closed when the connection is closed.
func (c *mockConn) closed() <-chan interface{} { return nil }

// remoteAddr returns the peer address of the connection.
func (c *mockConn) remoteAddr() string { return "" }

func (c *mockConn) close() {}

type failingNotifyConn struct {
	mockConn
	closeCalled bool
}

func (c *failingNotifyConn) writeJSON(context.Context, interface{}, bool) error {
	return fmt.Errorf("write failed")
}

func (c *failingNotifyConn) close() { c.closeCalled = true }

type closeTrackingNotifyConn struct {
	mockConn
	closeCalled bool
}

func (c *closeTrackingNotifyConn) close() { c.closeCalled = true }

// BenchmarkNotify benchmarks the performance of notifying a subscription.
func BenchmarkNotify(b *testing.B) {
	id := ID("test")
	notifier := &Notifier{
		h:         &handler{conn: &mockConn{json.NewEncoder(io.Discard)}},
		sub:       &Subscription{ID: id},
		activated: true,
	}
	msg := &types.Header{
		ParentHash: common.HexToHash("0x01"),
		Number:     big.NewInt(100),
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		notifier.Notify(id, msg)
	}
}

func TestNotify(t *testing.T) {
	t.Parallel()

	out := new(bytes.Buffer)
	id := ID("test")
	notifier := &Notifier{
		h:         &handler{conn: &mockConn{json.NewEncoder(out)}},
		sub:       &Subscription{ID: id},
		activated: true,
	}
	notifier.Notify(id, "hello")
	have := strings.TrimSpace(out.String())
	want := `{"jsonrpc":"2.0","method":"_subscription","params":{"subscription":"test","result":"hello"}}`
	if have != want {
		t.Errorf("have:\n%v\nwant:\n%v\n", have, want)
	}
}

func TestNotifyClosesConnectionOnWriteError(t *testing.T) {
	id := ID("test")
	conn := new(failingNotifyConn)
	notifier := &Notifier{
		h:         &handler{conn: conn},
		sub:       &Subscription{ID: id},
		activated: true,
	}
	if err := notifier.Notify(id, "hello"); err == nil {
		t.Fatal("Notify succeeded despite a write error")
	}
	if !conn.closeCalled {
		t.Fatal("Notify did not close the connection after a write error")
	}
}

func TestNotifyBeforeActivationRejectsUnencodablePayload(t *testing.T) {
	t.Parallel()

	out := new(bytes.Buffer)
	id := ID("test")
	notifier := &Notifier{
		h:   &handler{conn: &mockConn{json.NewEncoder(out)}},
		sub: &Subscription{ID: id},
	}
	if err := notifier.Notify(id, make(chan int)); err == nil {
		t.Fatal("Notify succeeded despite an encode error before activation")
	}
	if err := notifier.Notify(id, "hello"); err != nil {
		t.Fatalf("Notify rejected a valid payload before activation: %v", err)
	}
	if err := notifier.activate(); err != nil {
		t.Fatalf("activate failed: %v", err)
	}
	want := `{"jsonrpc":"2.0","method":"_subscription","params":{"subscription":"test","result":"hello"}}`
	if have := strings.TrimSpace(out.String()); have != want {
		t.Fatalf("have:\n%v\nwant:\n%v", have, want)
	}
	if err := notifier.Notify(id, "world"); err != nil {
		t.Fatalf("Notify after activation failed: %v", err)
	}
}

func TestNotifyBeforeActivationBoundsBuffer(t *testing.T) {
	t.Parallel()

	out := new(bytes.Buffer)
	id := ID("test")
	conn := &closeTrackingNotifyConn{mockConn: mockConn{json.NewEncoder(out)}}
	notifier := &Notifier{
		h:   &handler{conn: conn},
		sub: &Subscription{ID: id},
	}
	payload := strings.Repeat("a", maxInactiveNotificationBytes/2)
	if err := notifier.Notify(id, payload); err != nil {
		t.Fatalf("Notify within buffer limit failed: %v", err)
	}
	if err := notifier.Notify(id, payload); err == nil {
		t.Fatal("Notify succeeded after exceeding the inactive buffer limit")
	}
	if !conn.closeCalled {
		t.Fatal("Notify did not close the connection after exceeding the inactive buffer limit")
	}
	if got := notifier.h.inactiveNotifyBytes.Load(); got != 0 {
		t.Fatalf("connection budget retained %d bytes after overflow, want 0", got)
	}
	if err := notifier.activate(); err == nil {
		t.Fatal("activate succeeded after the inactive buffer overflowed")
	}
	if out.Len() != 0 {
		t.Fatalf("activate wrote %d bytes after buffer overflow, want 0", out.Len())
	}
	if err := notifier.Notify(id, "after overflow"); err == nil {
		t.Fatal("Notify succeeded after buffer overflow")
	}
}

func TestNotifyBeforeActivationChargesEncodedNotification(t *testing.T) {
	t.Parallel()

	out := new(bytes.Buffer)
	id := ID("test")
	h := &handler{conn: &mockConn{enc: json.NewEncoder(out)}}
	notifier := &Notifier{h: h, namespace: "ns", sub: &Subscription{ID: id}}
	if err := notifier.Notify(id, "hello"); err != nil {
		t.Fatalf("Notify failed: %v", err)
	}
	encoded, err := json.Marshal(&jsonrpcNotification{
		Version: vsn,
		Method:  "ns_subscription",
		Params:  &subscriptionResultEnc{ID: string(id), Result: "hello"},
	})
	if err != nil {
		t.Fatalf("failed to encode notification: %v", err)
	}
	if notifier.bufferBytes != len(encoded) {
		t.Fatalf("notifier buffered %d bytes, want %d", notifier.bufferBytes, len(encoded))
	}
	if got := h.inactiveNotifyBytes.Load(); got != int64(len(encoded)) {
		t.Fatalf("connection budget = %d, want %d", got, len(encoded))
	}
}

func TestNotifyBeforeActivationBoundsConnectionBudget(t *testing.T) {
	out := new(bytes.Buffer)
	conn := &closeTrackingNotifyConn{mockConn: mockConn{json.NewEncoder(out)}}
	h := &handler{conn: conn}
	payload := strings.Repeat("a", maxInactiveNotificationBytes/2-100)

	n1 := &Notifier{h: h, namespace: "a", sub: &Subscription{ID: ID("1")}}
	n2 := &Notifier{h: h, namespace: "b", sub: &Subscription{ID: ID("2")}}
	n3 := &Notifier{h: h, namespace: "c", sub: &Subscription{ID: ID("3")}}

	if err := n1.Notify(ID("1"), payload); err != nil {
		t.Fatalf("first notifier rejected within budget: %v", err)
	}
	if err := n2.Notify(ID("2"), payload); err != nil {
		t.Fatalf("second notifier rejected within budget: %v", err)
	}
	if got, want := h.inactiveNotifyBytes.Load(), int64(n1.bufferBytes+n2.bufferBytes); got != want {
		t.Fatalf("connection budget = %d, want %d", got, want)
	}
	if err := n3.Notify(ID("3"), "x"); err == nil {
		t.Fatal("third notifier exceeded the shared connection budget without an error")
	}
	if !conn.closeCalled {
		t.Fatal("shared budget overflow did not close the connection")
	}
	if got, want := h.inactiveNotifyBytes.Load(), int64(n1.bufferBytes+n2.bufferBytes); got != want {
		t.Fatalf("connection budget after overflow = %d, want %d", got, want)
	}
	if err := n1.activate(); err != nil {
		t.Fatalf("activate of the first notifier failed: %v", err)
	}
	if got, want := h.inactiveNotifyBytes.Load(), int64(n2.bufferBytes); got != want {
		t.Fatalf("connection budget after flush = %d, want %d", got, want)
	}
	if err := n3.Notify(ID("3"), "y"); err == nil {
		t.Fatal("overflowed notifier succeeded after another notifier was flushed")
	}
}

func TestActivateClearsBufferOnWriteError(t *testing.T) {
	id := ID("test")
	conn := new(failingNotifyConn)
	h := &handler{conn: conn}
	notifier := &Notifier{h: h, sub: &Subscription{ID: id}}
	if err := notifier.Notify(id, "hello"); err != nil {
		t.Fatalf("Notify before activation failed: %v", err)
	}
	if err := notifier.activate(); err == nil {
		t.Fatal("activate succeeded despite a write error")
	}
	if !conn.closeCalled {
		t.Fatal("activate did not close the connection after a write error")
	}
	if !notifier.activated {
		t.Fatal("notifier stayed inactive after a failed activation")
	}
	if notifier.buffer != nil || notifier.bufferBytes != 0 {
		t.Fatalf("buffer retained after failed activation: %d messages, %d bytes", len(notifier.buffer), notifier.bufferBytes)
	}
	if got := h.inactiveNotifyBytes.Load(); got != 0 {
		t.Fatalf("connection budget retained %d bytes after failed activation, want 0", got)
	}
	if err := notifier.Notify(id, "world"); err == nil {
		t.Fatal("Notify after a failed activation reported success")
	}
}

func TestNotifyCodecRecoversAfterEncodeError(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	codec := NewCodec(server)
	defer codec.close()
	id := ID("test")
	notifier := &Notifier{
		h:         &handler{conn: codec},
		sub:       &Subscription{ID: id},
		activated: true,
	}
	if err := notifier.Notify(id, make(chan int)); err == nil {
		t.Fatal("Notify succeeded despite an encode error")
	}
	select {
	case <-codec.closed():
		t.Fatal("codec closed the connection after an encode error")
	default:
	}
	done := make(chan error, 1)
	go func() {
		done <- notifier.Notify(id, "hello")
	}()
	if err := client.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var got jsonrpcNotification
	if err := json.NewDecoder(client).Decode(&got); err != nil {
		t.Fatalf("failed to decode notification after encode error: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("Notify after encode error failed: %v", err)
	}
	if got.Version != vsn || got.Method != notificationMethodSuffix || got.Params == nil ||
		got.Params.ID != string(id) || got.Params.Result != "hello" {
		t.Fatalf("unexpected notification after encode error: %+v", got)
	}
}

func TestNotifyDoesNotCloseConnectionOnEncodeError(t *testing.T) {
	id := ID("test")
	conn := new(failingNotifyConn)
	notifier := &Notifier{
		h:         &handler{conn: conn},
		sub:       &Subscription{ID: id},
		activated: true,
	}
	if err := notifier.Notify(id, make(chan int)); err == nil {
		t.Fatal("Notify succeeded despite an encode error")
	}
	if conn.closeCalled {
		t.Fatal("Notify closed the connection after an encode error")
	}
}

type blockingNotificationPayload struct {
	started chan struct{}
	release chan struct{}
}

func (p *blockingNotificationPayload) MarshalJSON() ([]byte, error) {
	close(p.started)
	<-p.release
	return []byte(`"encoded"`), nil
}

func TestNotifyEncodingDoesNotBlockCancel(t *testing.T) {
	t.Parallel()
	for _, activated := range []bool{false, true} {
		name := "inactive"
		if activated {
			name = "active"
		}
		t.Run(name, func(t *testing.T) {
			out := new(bytes.Buffer)
			id := ID("test")
			notifier := &Notifier{
				h:         &handler{conn: &mockConn{enc: json.NewEncoder(out)}},
				namespace: "test",
				sub:       &Subscription{ID: id, err: make(chan error, 1)},
				activated: activated,
			}
			payload := &blockingNotificationPayload{started: make(chan struct{}), release: make(chan struct{})}
			released := false
			defer func() {
				if !released {
					close(payload.release)
				}
			}()
			notifyDone := make(chan error, 1)
			go func() {
				notifyDone <- notifier.Notify(id, payload)
			}()
			select {
			case <-payload.started:
			case <-time.After(5 * time.Second):
				t.Fatal("Notify did not start encoding")
			}
			failDone := make(chan struct{})
			go func() {
				notifier.fail(io.EOF)
				close(failDone)
			}()
			select {
			case <-failDone:
			case <-time.After(time.Second):
				t.Fatal("fail blocked on notification encoding")
			}
			close(payload.release)
			released = true
			select {
			case err := <-notifyDone:
				if !errors.Is(err, errSubscriptionCanceled) {
					t.Fatalf("Notify returned %v, want %v", err, errSubscriptionCanceled)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Notify did not return after encoding")
			}
			if len(notifier.buffer) != 0 || notifier.bufferBytes != 0 {
				t.Fatalf("notifier retained %d buffered messages, %d bytes after cancellation", len(notifier.buffer), notifier.bufferBytes)
			}
			if got := notifier.h.inactiveNotifyBytes.Load(); got != 0 {
				t.Fatalf("connection budget retained %d bytes after cancellation, want 0", got)
			}
			if out.Len() != 0 {
				t.Fatalf("notifier wrote %d bytes after cancellation, want 0", out.Len())
			}
		})
	}
}

func TestWaitActivation(t *testing.T) {
	t.Parallel()
	newNotifier := func() *Notifier {
		return &Notifier{
			h:         &handler{conn: &mockConn{enc: json.NewEncoder(io.Discard)}},
			namespace: "test",
			sub:       &Subscription{ID: ID("test"), err: make(chan error, 1)},
		}
	}

	notifier := newNotifier()
	done := make(chan error, 1)
	go func() { done <- notifier.WaitActivation() }()
	select {
	case err := <-done:
		t.Fatalf("WaitActivation returned %v before activation", err)
	case <-time.After(20 * time.Millisecond):
	}
	if err := notifier.activate(); err != nil {
		t.Fatalf("activate failed: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("WaitActivation after activation returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("WaitActivation did not return after activation")
	}

	notifier = newNotifier()
	done = make(chan error, 1)
	go func() { done <- notifier.WaitActivation() }()
	select {
	case err := <-done:
		t.Fatalf("WaitActivation returned %v before cancellation", err)
	case <-time.After(20 * time.Millisecond):
	}
	notifier.cancel(io.EOF)
	select {
	case err := <-done:
		if !errors.Is(err, errSubscriptionCanceled) {
			t.Fatalf("WaitActivation after cancellation returned %v, want %v", err, errSubscriptionCanceled)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("WaitActivation did not return after cancellation")
	}
	if err := notifier.WaitActivation(); !errors.Is(err, errSubscriptionCanceled) {
		t.Fatalf("WaitActivation on a canceled notifier returned %v, want %v", err, errSubscriptionCanceled)
	}
}

func TestTeardownCancelsActiveNotifierDuringEncoding(t *testing.T) {
	t.Parallel()

	out := new(bytes.Buffer)
	h := newHandler(context.Background(), &mockConn{enc: json.NewEncoder(out)}, sequentialIDGenerator(), new(serviceRegistry), 0, 0)
	notifier := &Notifier{h: h, namespace: "test"}
	sub := notifier.CreateSubscription()
	cp := &callProc{notifiers: []*Notifier{notifier}}
	h.addSubscriptions(cp.notifiers)
	h.activateSubscriptions(cp.notifiers)

	payload := &blockingNotificationPayload{started: make(chan struct{}), release: make(chan struct{})}
	released := false
	defer func() {
		if !released {
			close(payload.release)
		}
	}()
	notifyDone := make(chan error, 1)
	go func() {
		notifyDone <- notifier.Notify(sub.ID, payload)
	}()
	select {
	case <-payload.started:
	case <-time.After(5 * time.Second):
		t.Fatal("Notify did not start encoding")
	}
	closed := make(chan struct{})
	go func() {
		h.cancelServerSubscriptions(io.EOF)
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(drainTestBound):
		t.Fatal("teardown waited for notification encoding")
	}
	select {
	case err := <-sub.Err():
		if !errors.Is(err, io.EOF) {
			t.Fatalf("subscription failed with %v, want %v", err, io.EOF)
		}
	default:
		t.Fatal("active subscription was not cancelled on teardown")
	}
	close(payload.release)
	released = true
	select {
	case err := <-notifyDone:
		if !errors.Is(err, errSubscriptionCanceled) {
			t.Fatalf("Notify returned %v, want %v", err, errSubscriptionCanceled)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Notify did not return after encoding")
	}
	if out.Len() != 0 {
		t.Fatalf("active notifier wrote %d bytes after teardown, want 0", out.Len())
	}
	if err := notifier.Notify(sub.ID, "late"); !errors.Is(err, errSubscriptionCanceled) {
		t.Fatalf("Notify after teardown returned %v, want %v", err, errSubscriptionCanceled)
	}
}

func TestActivateKeepsInFlightNotificationCharged(t *testing.T) {
	t.Parallel()

	conn := newGatedWriteConn()
	h := newHandler(context.Background(), conn, sequentialIDGenerator(), new(serviceRegistry), 0, 0)
	notifier := &Notifier{h: h, namespace: "test"}
	sub := notifier.CreateSubscription()
	for _, value := range []string{"one", "two"} {
		if err := notifier.Notify(sub.ID, value); err != nil {
			t.Fatalf("Notify(%q) failed: %v", value, err)
		}
	}
	firstLen := len(notifier.buffer[0])
	total := h.inactiveNotifyBytes.Load()
	h.subLock.Lock()
	h.serverSubs[sub.ID] = sub
	h.subLock.Unlock()

	activateDone := make(chan error, 1)
	go func() {
		activateDone <- notifier.activate()
	}()
	select {
	case <-conn.started:
	case <-time.After(5 * time.Second):
		t.Fatal("activation write did not start")
	}
	if got := h.inactiveNotifyBytes.Load(); got != total {
		t.Fatalf("connection budget = %d while the first notification is in flight, want %d", got, total)
	}

	closed := make(chan struct{})
	go func() {
		h.cancelServerSubscriptions(io.EOF)
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(drainTestBound):
		t.Fatal("teardown waited for the in-flight notification write")
	}
	if got, want := h.inactiveNotifyBytes.Load(), int64(firstLen); got != want {
		t.Fatalf("connection budget after teardown = %d, want in-flight %d", got, want)
	}
	if notifier.buffer != nil || notifier.bufferBytes != 0 {
		t.Fatalf("notifier retained %d queued notifications, %d bytes after teardown", len(notifier.buffer), notifier.bufferBytes)
	}
	close(conn.release)
	select {
	case err := <-activateDone:
		if !errors.Is(err, errSubscriptionCanceled) {
			t.Fatalf("activate returned %v, want %v", err, errSubscriptionCanceled)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("activate did not return after the in-flight write was released")
	}
	if got := h.inactiveNotifyBytes.Load(); got != 0 {
		t.Fatalf("connection budget retained %d bytes after the in-flight write returned, want 0", got)
	}
}

func TestUnsubscribeCancelsNotifierDuringEncoding(t *testing.T) {
	t.Parallel()

	out := new(bytes.Buffer)
	h := newHandler(context.Background(), &mockConn{enc: json.NewEncoder(out)}, sequentialIDGenerator(), new(serviceRegistry), 0, 0)
	notifier := &Notifier{h: h, namespace: "test"}
	sub := notifier.CreateSubscription()
	h.subLock.Lock()
	h.serverSubs[sub.ID] = sub
	h.subLock.Unlock()
	if err := notifier.activate(); err != nil {
		t.Fatal(err)
	}
	payload := &blockingNotificationPayload{started: make(chan struct{}), release: make(chan struct{})}
	released := false
	defer func() {
		if !released {
			close(payload.release)
		}
	}()
	notifyDone := make(chan error, 1)
	go func() {
		notifyDone <- notifier.Notify(sub.ID, payload)
	}()
	select {
	case <-payload.started:
	case <-time.After(5 * time.Second):
		t.Fatal("Notify did not start encoding")
	}
	ok, err := h.unsubscribe(context.Background(), sub.ID)
	if !ok || err != nil {
		t.Fatalf("unsubscribe failed: ok=%v err=%v", ok, err)
	}
	if _, open := <-sub.Err(); open {
		t.Fatal("subscription error channel was not closed")
	}
	close(payload.release)
	released = true
	select {
	case err := <-notifyDone:
		if !errors.Is(err, errSubscriptionCanceled) {
			t.Fatalf("Notify returned %v, want %v", err, errSubscriptionCanceled)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Notify did not return after encoding")
	}
	if out.Len() != 0 {
		t.Fatalf("notifier wrote %d bytes after unsubscribe", out.Len())
	}
	if got := h.inactiveNotifyBytes.Load(); got != 0 {
		t.Fatalf("connection budget retained %d bytes after unsubscribe", got)
	}
}

func TestSubscribeAfterTeardownRejected(t *testing.T) {
	t.Parallel()

	server := NewServer()
	service := new(countingSubscriptionService)
	if err := server.RegisterName("count", service); err != nil {
		t.Fatal(err)
	}
	h := newHandler(context.Background(), &mockConn{enc: json.NewEncoder(io.Discard)}, sequentialIDGenerator(), &server.services, 0, 0)
	h.cancelServerSubscriptions(io.EOF)

	var msg jsonrpcMessage
	if err := json.Unmarshal([]byte(`{"jsonrpc":"2.0","id":1,"method":"count_subscribe","params":["watch"]}`), &msg); err != nil {
		t.Fatal(err)
	}
	cp := &callProc{ctx: context.Background()}
	resp := h.handleSubscribe(cp, &msg)
	if resp == nil || resp.Error == nil {
		t.Fatalf("subscribe after teardown returned %+v, want an error", resp)
	}
	if called := service.called.Load(); called != 0 {
		t.Fatalf("subscribe callback called %d times after teardown, want 0", called)
	}
	if len(cp.notifiers) != 0 {
		t.Fatalf("subscribe after teardown created %d notifiers, want 0", len(cp.notifiers))
	}
}

func TestCreateSubscriptionAfterCancelClosesSubscription(t *testing.T) {
	t.Parallel()

	h := newHandler(context.Background(), &mockConn{enc: json.NewEncoder(io.Discard)}, sequentialIDGenerator(), new(serviceRegistry), 0, 0)
	notifier := &Notifier{h: h, namespace: "test"}
	h.subLock.Lock()
	h.pendingSubs[notifier] = struct{}{}
	h.subLock.Unlock()
	h.cancelServerSubscriptions(io.EOF)

	sub := notifier.CreateSubscription()
	select {
	case err := <-sub.Err():
		if !errors.Is(err, io.EOF) {
			t.Fatalf("late subscription failed with %v, want %v", err, io.EOF)
		}
	default:
		t.Fatal("subscription created after cancellation was not closed")
	}
	if _, ok := <-sub.Err(); ok {
		t.Fatal("subscription error channel was not closed")
	}
}

type countingSubscriptionService struct {
	called atomic.Int32
}

func (s *countingSubscriptionService) Watch(ctx context.Context) (*Subscription, error) {
	s.called.Add(1)
	notifier, ok := NotifierFromContext(ctx)
	if !ok {
		return nil, ErrNotificationsUnsupported
	}
	return notifier.CreateSubscription(), nil
}

type writeFailConn struct {
	mockConn
	closeCalled bool
	writes      int
}

func (c *writeFailConn) writeJSON(context.Context, interface{}, bool) error {
	c.writes++
	return errors.New("write failed")
}

func (c *writeFailConn) close() { c.closeCalled = true }

func TestNotificationSubscribeIgnored(t *testing.T) {
	t.Parallel()

	server := NewServer()
	service := new(countingSubscriptionService)
	if err := server.RegisterName("count", service); err != nil {
		t.Fatal(err)
	}
	h := newHandler(context.Background(), &mockConn{enc: json.NewEncoder(io.Discard)}, sequentialIDGenerator(), &server.services, 0, 0)

	var msg jsonrpcMessage
	if err := json.Unmarshal([]byte(`{"jsonrpc":"2.0","method":"count_subscribe","params":["watch"]}`), &msg); err != nil {
		t.Fatal(err)
	}
	cp := &callProc{ctx: context.Background()}
	if resp := h.handleCallMsg(cp, &msg); resp != nil {
		t.Fatalf("notification subscribe returned a response: %+v", resp)
	}
	if called := service.called.Load(); called != 0 {
		t.Fatalf("subscribe callback called %d times for a notification, want 0", called)
	}
	if len(cp.notifiers) != 0 {
		t.Fatalf("notification subscribe created %d notifiers, want 0", len(cp.notifiers))
	}
	if len(h.serverSubs) != 0 {
		t.Fatalf("notification subscribe registered %d subscriptions, want 0", len(h.serverSubs))
	}
}

func TestFailedConfirmationCancelsSubscription(t *testing.T) {
	t.Parallel()

	server := NewServer()
	if err := server.RegisterName("nftest", new(notificationTestService)); err != nil {
		t.Fatal(err)
	}
	conn := &writeFailConn{mockConn: mockConn{enc: json.NewEncoder(io.Discard)}}
	h := newHandler(context.Background(), conn, sequentialIDGenerator(), &server.services, 0, 0)

	var msg jsonrpcMessage
	if err := json.Unmarshal([]byte(`{"jsonrpc":"2.0","id":1,"method":"nftest_subscribe","params":["bufferedSubscription",3,40]}`), &msg); err != nil {
		t.Fatal(err)
	}
	h.handleNonBatchCall(&callProc{ctx: context.Background()}, &msg)

	if !conn.closeCalled {
		t.Fatal("failed confirmation did not close the connection")
	}
	if conn.writes != 1 {
		t.Fatalf("connection wrote %d messages, want only the failed confirmation", conn.writes)
	}
	if len(h.serverSubs) != 0 {
		t.Fatalf("failed subscription remained registered: %d subscriptions", len(h.serverSubs))
	}
	if got := h.inactiveNotifyBytes.Load(); got != 0 {
		t.Fatalf("connection budget retained %d bytes after failed confirmation, want 0", got)
	}
}

func TestFailedBatchConfirmationCancelsSubscription(t *testing.T) {
	t.Parallel()

	server := NewServer()
	if err := server.RegisterName("nftest", new(notificationTestService)); err != nil {
		t.Fatal(err)
	}
	conn := &writeFailConn{mockConn: mockConn{enc: json.NewEncoder(io.Discard)}}
	h := newHandler(context.Background(), conn, sequentialIDGenerator(), &server.services, 0, 0)

	msgs, batch := parseMessage(json.RawMessage(`[{"jsonrpc":"2.0","id":1,"method":"nftest_subscribe","params":["bufferedSubscription",3,40]}]`))
	if !batch {
		t.Fatal("message was not parsed as a batch")
	}
	h.handleBatch(msgs)
	h.callWG.Wait()

	if !conn.closeCalled {
		t.Fatal("failed batch confirmation did not close the connection")
	}
	if conn.writes != 1 {
		t.Fatalf("connection wrote %d messages, want only the failed confirmation", conn.writes)
	}
	if len(h.serverSubs) != 0 {
		t.Fatalf("failed batch subscription remained registered: %d subscriptions", len(h.serverSubs))
	}
	if got := h.inactiveNotifyBytes.Load(); got != 0 {
		t.Fatalf("connection budget retained %d bytes after failed confirmation, want 0", got)
	}
}

type blockingSubscriptionService struct {
	started chan struct{}
	release chan struct{}
	sub     chan *Subscription
}

func (s *blockingSubscriptionService) Watch(ctx context.Context) (*Subscription, error) {
	notifier, ok := NotifierFromContext(ctx)
	if !ok {
		return nil, ErrNotificationsUnsupported
	}
	sub := notifier.CreateSubscription()
	if err := notifier.Notify(sub.ID, "buffered"); err != nil {
		return nil, err
	}
	s.sub <- sub
	close(s.started)
	<-s.release
	return sub, nil
}

type timeoutWriteConn struct {
	mockConn
	errWrites   chan struct{}
	writes      int
	closeCalled bool
}

func (c *timeoutWriteConn) writeJSON(_ context.Context, _ interface{}, isError bool) error {
	if isError {
		select {
		case c.errWrites <- struct{}{}:
		default:
		}
		return nil
	}
	c.writes++
	return nil
}

func (c *timeoutWriteConn) close() { c.closeCalled = true }

func TestTimeoutConfirmationCancelsSubscription(t *testing.T) {
	t.Parallel()

	server := NewServer()
	service := &blockingSubscriptionService{
		started: make(chan struct{}),
		release: make(chan struct{}),
		sub:     make(chan *Subscription, 1),
	}
	if err := server.RegisterName("blocking", service); err != nil {
		t.Fatal(err)
	}
	conn := &timeoutWriteConn{
		mockConn:  mockConn{enc: json.NewEncoder(io.Discard)},
		errWrites: make(chan struct{}, 1),
	}
	h := newHandler(context.Background(), conn, sequentialIDGenerator(), &server.services, 0, 0)

	var msg jsonrpcMessage
	if err := json.Unmarshal([]byte(`{"jsonrpc":"2.0","id":1,"method":"blocking_subscribe","params":["watch"]}`), &msg); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.handleNonBatchCall(&callProc{ctx: ctx}, &msg)
	}()
	<-service.started
	select {
	case <-conn.errWrites:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout response was not written")
	}
	close(service.release)
	<-done

	sub := <-service.sub
	select {
	case <-sub.Err():
	default:
		t.Fatal("timed out subscription was not cancelled")
	}
	if conn.closeCalled {
		t.Fatal("timeout cancelled the subscription by closing a healthy connection")
	}
	if conn.writes != 0 {
		t.Fatalf("connection wrote %d non-error messages, want 0", conn.writes)
	}
	if len(h.serverSubs) != 0 {
		t.Fatalf("timed out subscription remained registered: %d subscriptions", len(h.serverSubs))
	}
	if got := h.inactiveNotifyBytes.Load(); got != 0 {
		t.Fatalf("connection budget retained %d bytes after timeout, want 0", got)
	}
}

type quickSubscriptionService struct {
	sub chan *Subscription
}

func (s *quickSubscriptionService) Watch(ctx context.Context) (*Subscription, error) {
	notifier, ok := NotifierFromContext(ctx)
	if !ok {
		return nil, ErrNotificationsUnsupported
	}
	sub := notifier.CreateSubscription()
	if err := notifier.Notify(sub.ID, "buffered"); err != nil {
		return nil, err
	}
	s.sub <- sub
	return sub, nil
}

type observeWriteConn struct {
	mockConn
	writes  chan interface{}
	onWrite func()
}

func (c *observeWriteConn) writeJSON(_ context.Context, msg interface{}, _ bool) error {
	if c.onWrite != nil {
		c.onWrite()
	}
	c.writes <- msg
	return nil
}

func TestSubscriptionCloseIsIdempotent(t *testing.T) {
	t.Parallel()

	h := newHandler(context.Background(), &mockConn{enc: json.NewEncoder(io.Discard)}, sequentialIDGenerator(), new(serviceRegistry), 0, 0)
	notifier := &Notifier{h: h, namespace: "test"}
	sub := notifier.CreateSubscription()
	cp := &callProc{notifiers: []*Notifier{notifier}}
	h.addSubscriptions(cp.notifiers)
	h.cancelServerSubscriptions(io.EOF)
	h.cancelSubscriptions(cp.notifiers)

	select {
	case err := <-sub.Err():
		if !errors.Is(err, io.EOF) {
			t.Fatalf("subscription failed with %v, want %v", err, io.EOF)
		}
	default:
		t.Fatal("subscription was not failed on teardown")
	}
	if _, ok := <-sub.Err(); ok {
		t.Fatal("subscription error channel was not closed")
	}
}

func TestBatchTimeoutKeepsWrittenSubscription(t *testing.T) {
	t.Parallel()

	server := NewServer()
	quick := &quickSubscriptionService{sub: make(chan *Subscription, 1)}
	blocking := &blockingSubscriptionService{
		started: make(chan struct{}),
		release: make(chan struct{}),
		sub:     make(chan *Subscription, 1),
	}
	if err := server.RegisterName("quick", quick); err != nil {
		t.Fatal(err)
	}
	if err := server.RegisterName("blocking", blocking); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	conn := &observeWriteConn{writes: make(chan interface{}, 16)}
	h := newHandler(ctx, conn, sequentialIDGenerator(), &server.services, 0, 0)

	snapshots := make(chan []ID, 16)
	conn.onWrite = func() {
		h.subLock.Lock()
		ids := make([]ID, 0, len(h.serverSubs))
		for id := range h.serverSubs {
			ids = append(ids, id)
		}
		h.subLock.Unlock()
		snapshots <- ids
	}

	msgs, batch := parseMessage(json.RawMessage(`[{"jsonrpc":"2.0","id":1,"method":"quick_subscribe","params":["watch"]},{"jsonrpc":"2.0","id":2,"method":"blocking_subscribe","params":["watch"]}]`))
	if !batch {
		t.Fatal("message was not parsed as a batch")
	}
	h.handleBatch(msgs)
	select {
	case <-blocking.started:
	case <-time.After(5 * time.Second):
		t.Fatal("blocking subscription did not start")
	}
	quickSub := <-quick.sub
	select {
	case <-conn.writes:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout response was not written")
	}
	var snapshot []ID
	select {
	case snapshot = <-snapshots:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout response snapshot was not captured")
	}
	registered := false
	for _, id := range snapshot {
		if id == quickSub.ID {
			registered = true
			break
		}
	}
	if !registered {
		t.Fatal("subscription was not registered before the timeout response was written")
	}
	blockingSub := <-blocking.sub
	close(blocking.release)
	h.callWG.Wait()

	select {
	case <-quickSub.Err():
		t.Fatal("subscription whose ID was written on timeout was cancelled")
	default:
	}
	h.subLock.Lock()
	_, kept := h.serverSubs[quickSub.ID]
	h.subLock.Unlock()
	if !kept {
		t.Fatal("subscription whose ID was written on timeout is not registered")
	}
	select {
	case <-blockingSub.Err():
	case <-time.After(5 * time.Second):
		t.Fatal("timed out subscription was not cancelled")
	}
	if len(h.serverSubs) != 1 {
		t.Fatalf("handler kept %d subscriptions, want 1", len(h.serverSubs))
	}
	if got := h.inactiveNotifyBytes.Load(); got != 0 {
		t.Fatalf("connection budget retained %d bytes after timeout, want 0", got)
	}
	if ok, err := h.unsubscribe(context.Background(), quickSub.ID); !ok || err != nil {
		t.Fatalf("unsubscribe of written subscription failed: ok=%v err=%v", ok, err)
	}
	if _, ok := <-quickSub.Err(); ok {
		t.Fatal("unsubscribed subscription error channel was not closed")
	}
}

func TestBatchTeardownCancelsPendingSubscription(t *testing.T) {
	t.Parallel()

	server := NewServer()
	quick := &quickSubscriptionService{sub: make(chan *Subscription, 1)}
	blocking := &blockingSubscriptionService{
		started: make(chan struct{}),
		release: make(chan struct{}),
		sub:     make(chan *Subscription, 1),
	}
	if err := server.RegisterName("quick", quick); err != nil {
		t.Fatal(err)
	}
	if err := server.RegisterName("blocking", blocking); err != nil {
		t.Fatal(err)
	}
	conn := &observeWriteConn{writes: make(chan interface{}, 16)}
	h := newHandler(context.Background(), conn, sequentialIDGenerator(), &server.services, 0, 0)

	msgs, batch := parseMessage(json.RawMessage(`[{"jsonrpc":"2.0","id":1,"method":"quick_subscribe","params":["watch"]},{"jsonrpc":"2.0","id":2,"method":"blocking_subscribe","params":["watch"]}]`))
	if !batch {
		t.Fatal("message was not parsed as a batch")
	}
	h.handleBatch(msgs)
	select {
	case <-blocking.started:
	case <-time.After(5 * time.Second):
		t.Fatal("blocking subscription did not start")
	}
	quickSub := <-quick.sub
	blockingSub := <-blocking.sub

	if ok, err := h.unsubscribe(context.Background(), quickSub.ID); ok || !errors.Is(err, ErrSubscriptionNotFound) {
		t.Fatalf("unconfirmed subscription was exposed to unsubscribe: ok=%v err=%v", ok, err)
	}

	h.closeAbort(io.EOF, nil, 0, nil, nil)
	for _, sub := range []*Subscription{quickSub, blockingSub} {
		select {
		case err := <-sub.Err():
			if !errors.Is(err, io.EOF) {
				t.Fatalf("pending subscription failed with %v, want %v", err, io.EOF)
			}
		default:
			t.Fatal("pending subscription was not cancelled on teardown")
		}
	}
	close(blocking.release)
	h.callWG.Wait()

	h.subLock.Lock()
	pending := len(h.pendingSubs)
	h.subLock.Unlock()
	if pending != 0 {
		t.Fatalf("%d pending notifiers remained after teardown", pending)
	}
	if got := h.inactiveNotifyBytes.Load(); got != 0 {
		t.Fatalf("connection budget retained %d bytes after teardown, want 0", got)
	}
}

type activationBlockingConn struct {
	mockConn
	writes      atomic.Int32
	started     chan struct{}
	release     chan struct{}
	closeOnce   sync.Once
	closeCalled atomic.Bool
}

func newActivationBlockingConn() *activationBlockingConn {
	return &activationBlockingConn{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (c *activationBlockingConn) writeJSON(context.Context, interface{}, bool) error {
	if c.writes.Add(1) == 1 {
		return nil
	}
	close(c.started)
	<-c.release
	return errors.New("connection closed")
}

func (c *activationBlockingConn) close() {
	c.closeCalled.Store(true)
	c.closeOnce.Do(func() { close(c.release) })
}

func TestCloseAbortClosesConnectionDuringBlockedNotificationWrite(t *testing.T) {
	t.Parallel()

	server := NewServer()
	service := &quickSubscriptionService{sub: make(chan *Subscription, 1)}
	if err := server.RegisterName("quick", service); err != nil {
		t.Fatal(err)
	}
	conn := newActivationBlockingConn()
	defer conn.close()
	h := newHandler(context.Background(), conn, sequentialIDGenerator(), &server.services, 0, 0)

	var msg jsonrpcMessage
	if err := json.Unmarshal([]byte(`{"jsonrpc":"2.0","id":1,"method":"quick_subscribe","params":["watch"]}`), &msg); err != nil {
		t.Fatal(err)
	}
	callDone := make(chan struct{})
	go func() {
		defer close(callDone)
		h.handleNonBatchCall(&callProc{ctx: context.Background()}, &msg)
	}()
	select {
	case <-conn.started:
	case <-time.After(teardownTestTimeout):
		t.Fatal("notification write did not start")
	}
	sub := <-service.sub

	closed := make(chan struct{})
	go func() {
		h.closeAbort(io.EOF, nil, 0, nil, nil)
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(drainTestBound):
		t.Fatal("closeAbort waited for the blocked notification write")
	}
	if !conn.closeCalled.Load() {
		t.Fatal("closeAbort did not close the connection")
	}
	waitForCallSignal(t, callDone, "notification activation to return after closeAbort")
	select {
	case err := <-sub.Err():
		if !errors.Is(err, io.EOF) {
			t.Fatalf("subscription failed with %v, want %v", err, io.EOF)
		}
	default:
		t.Fatal("subscription was not cancelled on teardown")
	}

	h.subLock.Lock()
	pending := len(h.pendingSubs)
	h.subLock.Unlock()
	if pending != 0 {
		t.Fatalf("%d pending notifiers remained after teardown", pending)
	}
	if got := h.inactiveNotifyBytes.Load(); got != 0 {
		t.Fatalf("connection budget retained %d bytes after teardown, want 0", got)
	}
}

type uninterruptibleWriteConn struct {
	mockConn
	writes      atomic.Int32
	started     chan struct{}
	release     chan struct{}
	closeCalled atomic.Bool
}

func newUninterruptibleWriteConn() *uninterruptibleWriteConn {
	return &uninterruptibleWriteConn{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (c *uninterruptibleWriteConn) writeJSON(context.Context, interface{}, bool) error {
	if c.writes.Add(1) == 1 {
		return nil
	}
	close(c.started)
	<-c.release
	return errors.New("connection closed")
}

func (c *uninterruptibleWriteConn) close() {
	c.closeCalled.Store(true)
}

func TestCloseAbortCancelsSubscriptionDuringUninterruptibleNotificationWrite(t *testing.T) {
	t.Parallel()

	server := NewServer()
	service := &quickSubscriptionService{sub: make(chan *Subscription, 1)}
	if err := server.RegisterName("quick", service); err != nil {
		t.Fatal(err)
	}
	conn := newUninterruptibleWriteConn()
	h := newHandler(context.Background(), conn, sequentialIDGenerator(), &server.services, 0, 0)

	var msg jsonrpcMessage
	if err := json.Unmarshal([]byte(`{"jsonrpc":"2.0","id":1,"method":"quick_subscribe","params":["watch"]}`), &msg); err != nil {
		t.Fatal(err)
	}
	callDone := make(chan struct{})
	go func() {
		defer close(callDone)
		h.handleNonBatchCall(&callProc{ctx: context.Background()}, &msg)
	}()
	select {
	case <-conn.started:
	case <-time.After(teardownTestTimeout):
		t.Fatal("notification write did not start")
	}
	sub := <-service.sub

	closed := make(chan struct{})
	go func() {
		h.closeAbort(io.EOF, nil, 0, nil, nil)
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(drainTestBound):
		t.Fatal("closeAbort waited for the uninterruptible notification write")
	}
	if !conn.closeCalled.Load() {
		t.Fatal("closeAbort did not close the connection")
	}
	select {
	case err := <-sub.Err():
		if !errors.Is(err, io.EOF) {
			t.Fatalf("subscription failed with %v, want %v", err, io.EOF)
		}
	default:
		t.Fatal("subscription was not cancelled while the notification write was blocked")
	}
	h.subLock.Lock()
	pending := len(h.pendingSubs)
	h.subLock.Unlock()
	if pending != 0 {
		t.Fatalf("%d pending notifiers remained after teardown", pending)
	}
	if got := h.inactiveNotifyBytes.Load(); got == 0 {
		t.Fatal("connection budget released an in-flight notification before the write returned")
	}
	close(conn.release)
	waitForCallSignal(t, callDone, "notification activation to return after the blocked write was released")
	if got := h.inactiveNotifyBytes.Load(); got != 0 {
		t.Fatalf("connection budget retained %d bytes after the blocked write returned, want 0", got)
	}
}

func TestBatchSizeLimitWriteFailureCancelsSubscription(t *testing.T) {
	t.Parallel()

	server := NewServer()
	quick := &quickSubscriptionService{sub: make(chan *Subscription, 1)}
	if err := server.RegisterName("quick", quick); err != nil {
		t.Fatal(err)
	}
	conn := &writeFailConn{mockConn: mockConn{enc: json.NewEncoder(io.Discard)}}
	h := newHandler(context.Background(), conn, sequentialIDGenerator(), &server.services, 0, 1)

	msgs, batch := parseMessage(json.RawMessage(`[{"jsonrpc":"2.0","id":1,"method":"quick_subscribe","params":["watch"]},{"jsonrpc":"2.0","id":2,"method":"quick_subscribe","params":["watch"]}]`))
	if !batch {
		t.Fatal("message was not parsed as a batch")
	}
	h.handleBatch(msgs)
	h.callWG.Wait()

	sub := <-quick.sub
	select {
	case <-sub.Err():
	default:
		t.Fatal("subscription was not cancelled after failed size-limit write")
	}
	if len(h.serverSubs) != 0 {
		t.Fatalf("failed subscription remained registered: %d subscriptions", len(h.serverSubs))
	}
	if !conn.closeCalled {
		t.Fatal("failed size-limit write did not close the connection")
	}
	if got := h.inactiveNotifyBytes.Load(); got != 0 {
		t.Fatalf("connection budget retained %d bytes after failed size-limit write, want 0", got)
	}
}

type gatedWriteConn struct {
	mockConn
	started chan struct{}
	release chan struct{}
	gate    sync.Once
	writes  atomic.Int32
}

func newGatedWriteConn() *gatedWriteConn {
	return &gatedWriteConn{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (c *gatedWriteConn) writeJSON(context.Context, interface{}, bool) error {
	c.writes.Add(1)
	blocked := false
	c.gate.Do(func() {
		blocked = true
		close(c.started)
	})
	if blocked {
		<-c.release
	}
	return nil
}

func TestTeardownDuringConfirmationSkipsBufferedNotifications(t *testing.T) {
	t.Parallel()

	server := NewServer()
	service := &quickSubscriptionService{sub: make(chan *Subscription, 1)}
	if err := server.RegisterName("quick", service); err != nil {
		t.Fatal(err)
	}
	conn := newGatedWriteConn()
	h := newHandler(context.Background(), conn, sequentialIDGenerator(), &server.services, 0, 0)

	var msg jsonrpcMessage
	if err := json.Unmarshal([]byte(`{"jsonrpc":"2.0","id":1,"method":"quick_subscribe","params":["watch"]}`), &msg); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.handleNonBatchCall(&callProc{ctx: context.Background()}, &msg)
	}()
	select {
	case <-conn.started:
	case <-time.After(5 * time.Second):
		t.Fatal("confirmation write did not start")
	}
	sub := <-service.sub
	h.cancelServerSubscriptions(io.EOF)
	close(conn.release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("subscribe call did not finish")
	}
	if got := conn.writes.Load(); got != 1 {
		t.Fatalf("connection wrote %d messages, want only the confirmation", got)
	}
	select {
	case err := <-sub.Err():
		if !errors.Is(err, io.EOF) {
			t.Fatalf("subscription failed with %v, want %v", err, io.EOF)
		}
	default:
		t.Fatal("subscription was not failed on teardown")
	}
	if _, ok := <-sub.Err(); ok {
		t.Fatal("subscription error channel was not closed")
	}
	h.subLock.Lock()
	pending := len(h.pendingSubs)
	registered := len(h.serverSubs)
	h.subLock.Unlock()
	if pending != 0 || registered != 0 {
		t.Fatalf("handler retained %d pending and %d registered subscriptions", pending, registered)
	}
	if got := h.inactiveNotifyBytes.Load(); got != 0 {
		t.Fatalf("connection budget retained %d bytes after teardown", got)
	}
}

func TestBatchTeardownDuringConfirmationSkipsBufferedNotifications(t *testing.T) {
	t.Parallel()

	server := NewServer()
	service := &quickSubscriptionService{sub: make(chan *Subscription, 1)}
	if err := server.RegisterName("quick", service); err != nil {
		t.Fatal(err)
	}
	conn := newGatedWriteConn()
	h := newHandler(context.Background(), conn, sequentialIDGenerator(), &server.services, 0, 0)

	msgs, batch := parseMessage(json.RawMessage(`[{"jsonrpc":"2.0","id":1,"method":"quick_subscribe","params":["watch"]}]`))
	if !batch {
		t.Fatal("message was not parsed as a batch")
	}
	h.handleBatch(msgs)
	select {
	case <-conn.started:
	case <-time.After(5 * time.Second):
		t.Fatal("batch confirmation write did not start")
	}
	sub := <-service.sub
	h.cancelServerSubscriptions(io.EOF)
	close(conn.release)
	h.callWG.Wait()
	if got := conn.writes.Load(); got != 1 {
		t.Fatalf("connection wrote %d messages, want only the batch confirmation", got)
	}
	select {
	case err := <-sub.Err():
		if !errors.Is(err, io.EOF) {
			t.Fatalf("subscription failed with %v, want %v", err, io.EOF)
		}
	default:
		t.Fatal("subscription was not failed on teardown")
	}
	if _, ok := <-sub.Err(); ok {
		t.Fatal("subscription error channel was not closed")
	}
	h.subLock.Lock()
	pending := len(h.pendingSubs)
	registered := len(h.serverSubs)
	h.subLock.Unlock()
	if pending != 0 || registered != 0 {
		t.Fatalf("handler retained %d pending and %d registered subscriptions", pending, registered)
	}
	if got := h.inactiveNotifyBytes.Load(); got != 0 {
		t.Fatalf("connection budget retained %d bytes after teardown", got)
	}
}

func TestUnsubscribeDuringActivationStopsBacklog(t *testing.T) {
	t.Parallel()

	conn := newGatedWriteConn()
	h := newHandler(context.Background(), conn, sequentialIDGenerator(), new(serviceRegistry), 0, 0)
	notifier := &Notifier{h: h, namespace: "test"}
	sub := notifier.CreateSubscription()
	for _, value := range []string{"one", "two", "three"} {
		if err := notifier.Notify(sub.ID, value); err != nil {
			t.Fatalf("Notify(%q) failed: %v", value, err)
		}
	}
	h.subLock.Lock()
	h.serverSubs[sub.ID] = sub
	h.subLock.Unlock()

	activateDone := make(chan error, 1)
	go func() {
		activateDone <- notifier.activate()
	}()
	select {
	case <-conn.started:
	case <-time.After(5 * time.Second):
		t.Fatal("activation write did not start")
	}
	type unsubscribeResult struct {
		ok  bool
		err error
	}
	unsubscribeDone := make(chan unsubscribeResult, 1)
	go func() {
		ok, err := h.unsubscribe(context.Background(), sub.ID)
		unsubscribeDone <- unsubscribeResult{ok: ok, err: err}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !notifier.cancelRequested.Load() {
		if time.Now().After(deadline) {
			t.Fatal("unsubscribe did not signal cancellation before waiting for activation")
		}
		time.Sleep(time.Millisecond)
	}
	notifyDone := make(chan error, 1)
	go func() {
		notifyDone <- notifier.Notify(sub.ID, "late")
	}()
	select {
	case result := <-unsubscribeDone:
		t.Fatalf("unsubscribe returned before the in-flight write completed: %+v", result)
	case <-time.After(20 * time.Millisecond):
	}
	close(conn.release)
	select {
	case result := <-unsubscribeDone:
		if !result.ok || result.err != nil {
			t.Fatalf("unsubscribe failed: ok=%v err=%v", result.ok, result.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("unsubscribe did not return after the in-flight write completed")
	}
	select {
	case err := <-activateDone:
		if !errors.Is(err, errSubscriptionCanceled) {
			t.Fatalf("activate returned %v, want %v", err, errSubscriptionCanceled)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("activate did not stop after cancellation")
	}
	select {
	case err := <-notifyDone:
		if !errors.Is(err, errSubscriptionCanceled) {
			t.Fatalf("Notify after cancellation returned %v, want %v", err, errSubscriptionCanceled)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Notify did not return after cancellation")
	}
	if got := conn.writes.Load(); got != 1 {
		t.Fatalf("activation wrote %d buffered notifications, want only the in-flight one", got)
	}
	if notifier.buffer != nil || notifier.bufferBytes != 0 {
		t.Fatalf("notifier retained %d buffered notifications, %d bytes", len(notifier.buffer), notifier.bufferBytes)
	}
	if got := h.inactiveNotifyBytes.Load(); got != 0 {
		t.Fatalf("connection budget retained %d bytes after cancellation", got)
	}
	if _, ok := <-sub.Err(); ok {
		t.Fatal("subscription error channel was not closed")
	}
}

func TestWaitActivationAfterActivationFailure(t *testing.T) {
	t.Run("buffer overflow", func(t *testing.T) {
		id := ID("test")
		notifier := &Notifier{
			h:   &handler{conn: &mockConn{enc: json.NewEncoder(io.Discard)}},
			sub: &Subscription{ID: id},
		}
		done := make(chan error, 1)
		go func() { done <- notifier.WaitActivation() }()
		if err := notifier.Notify(id, strings.Repeat("a", maxInactiveNotificationBytes+1)); err == nil {
			t.Fatal("Notify succeeded after exceeding the inactive buffer limit")
		}
		if err := notifier.activate(); err == nil {
			t.Fatal("activate succeeded after the inactive buffer overflowed")
		}
		select {
		case err := <-done:
			if !errors.Is(err, errSubscriptionCanceled) {
				t.Fatalf("WaitActivation returned %v, want %v", err, errSubscriptionCanceled)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("WaitActivation did not return after buffer overflow")
		}
	})

	t.Run("buffered write failure", func(t *testing.T) {
		id := ID("test")
		notifier := &Notifier{
			h:   &handler{conn: new(failingNotifyConn)},
			sub: &Subscription{ID: id},
		}
		if err := notifier.Notify(id, "hello"); err != nil {
			t.Fatalf("Notify before activation failed: %v", err)
		}
		done := make(chan error, 1)
		go func() { done <- notifier.WaitActivation() }()
		if err := notifier.activate(); err == nil {
			t.Fatal("activate succeeded despite a write error")
		}
		select {
		case err := <-done:
			if !errors.Is(err, errSubscriptionCanceled) {
				t.Fatalf("WaitActivation returned %v, want %v", err, errSubscriptionCanceled)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("WaitActivation did not return after write failure")
		}
	})
}
