// Copyright 2018 The go-ethereum Authors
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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestWebsocketClientHeaders(t *testing.T) {
	t.Parallel()

	endpoint, header, err := wsClientHeaders("wss://testuser:test-PASS_01@example.com:1234", "https://example.com")
	if err != nil {
		t.Fatalf("wsGetConfig failed: %s", err)
	}
	if endpoint != "wss://example.com:1234" {
		t.Fatal("User should have been stripped from the URL")
	}
	if header.Get("authorization") != "Basic dGVzdHVzZXI6dGVzdC1QQVNTXzAx" {
		t.Fatal("Basic auth header is incorrect")
	}
	if header.Get("origin") != "https://example.com" {
		t.Fatal("Origin not set")
	}
}

// This test checks that the server rejects connections from disallowed origins.
func TestWebsocketOriginCheck(t *testing.T) {
	t.Parallel()

	var (
		srv     = newTestServer()
		httpsrv = httptest.NewServer(srv.WebsocketHandler([]string{"http://example.com"}))
		wsURL   = "ws:" + strings.TrimPrefix(httpsrv.URL, "http:")
	)
	defer srv.Stop()
	defer httpsrv.Close()

	client, err := DialWebsocket(context.Background(), wsURL, "http://ekzample.com")
	if err == nil {
		client.Close()
		t.Fatal("no error for wrong origin")
	}
	wantErr := wsHandshakeError{websocket.ErrBadHandshake, "403 Forbidden"}
	if !errors.Is(err, wantErr) {
		t.Fatalf("wrong error for wrong origin: %q", err)
	}

	// Connections without origin header should work.
	client, err = DialWebsocket(context.Background(), wsURL, "")
	if err != nil {
		t.Fatalf("error for empty origin: %v", err)
	}
	client.Close()
}

// This test checks whether calls exceeding the request size limit are rejected.
func TestWebsocketLargeCall(t *testing.T) {
	t.Parallel()

	var (
		srv     = newTestServer()
		httpsrv = httptest.NewServer(srv.WebsocketHandler([]string{"*"}))
		wsURL   = "ws:" + strings.TrimPrefix(httpsrv.URL, "http:")
	)
	defer srv.Stop()
	defer httpsrv.Close()

	client, err := DialWebsocket(context.Background(), wsURL, "")
	if err != nil {
		t.Fatalf("can't dial: %v", err)
	}
	defer client.Close()

	// This call sends slightly less than the limit and should work.
	var result echoResult
	arg := strings.Repeat("x", defaultBodyLimit-200)
	if err := client.Call(&result, "test_echo", arg, 1); err != nil {
		t.Fatalf("valid call didn't work: %v", err)
	}
	if result.String != arg {
		t.Fatal("wrong string echoed")
	}

	// This call sends twice the allowed size and shouldn't work.
	arg = strings.Repeat("x", defaultBodyLimit*2)
	err = client.Call(&result, "test_echo", arg)
	if err == nil {
		t.Fatal("no error for too large call")
	}
}

// This test checks whether the wsMessageSizeLimit option is obeyed.
func TestWebsocketLargeRead(t *testing.T) {
	t.Parallel()

	var (
		srv     = newTestServer()
		httpsrv = httptest.NewServer(srv.WebsocketHandler([]string{"*"}))
		wsURL   = "ws:" + strings.TrimPrefix(httpsrv.URL, "http:")
		buffer  = 64
	)
	defer srv.Stop()
	defer httpsrv.Close()

	for _, tt := range []struct {
		size  int
		limit int
		err   bool
	}{
		{200, 200, false},                       // Small, successful request and limit
		{2048, 1024, true},                      // Normal, failed request
		{wsDefaultReadLimit + buffer, 0, false}, // Large, successful request, infinite limit
	} {
		func() {
			if tt.limit != 0 {
				// Some buffer is added to the limit to account for JSON encoding. It's
				// skipped when the limit is zero since the intention is for the limit
				// to be infinite.
				tt.limit += buffer
			}
			opts := []ClientOption{WithWebsocketMessageSizeLimit(int64(tt.limit))}
			client, err := DialOptions(context.Background(), wsURL, opts...)
			if err != nil {
				t.Fatalf("failed to dial test server: %v", err)
			}
			defer client.Close()

			var res string
			err = client.Call(&res, "test_repeat", "A", tt.size)
			if tt.err && err == nil {
				t.Fatalf("expected error, got none")
			}
			if !tt.err {
				if err != nil {
					t.Fatalf("unexpected error with limit %d: %v", tt.limit, err)
				}
				if strings.Count(res, "A") != tt.size {
					t.Fatal("incorrect data")
				}
			}
		}()
	}
}

func TestWebsocketPeerInfo(t *testing.T) {
	t.Parallel()

	var (
		s     = newTestServer()
		ts    = httptest.NewServer(s.WebsocketHandler([]string{"origin.example.com"}))
		tsurl = "ws:" + strings.TrimPrefix(ts.URL, "http:")
	)
	defer s.Stop()
	defer ts.Close()

	ctx := context.Background()
	c, err := DialWebsocket(ctx, tsurl, "origin.example.com")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// Request peer information.
	var connInfo PeerInfo
	if err := c.Call(&connInfo, "test_peerInfo"); err != nil {
		t.Fatal(err)
	}

	if connInfo.RemoteAddr == "" {
		t.Error("RemoteAddr not set")
	}
	if connInfo.Transport != "ws" {
		t.Errorf("wrong Transport %q", connInfo.Transport)
	}
	if connInfo.HTTP.UserAgent != "Go-http-client/1.1" {
		t.Errorf("wrong HTTP.UserAgent %q", connInfo.HTTP.UserAgent)
	}
	if connInfo.HTTP.Origin != "origin.example.com" {
		t.Errorf("wrong HTTP.Origin %q", connInfo.HTTP.UserAgent)
	}
}

// This test checks that client handles WebSocket ping frames correctly.
func TestClientWebsocketPing(t *testing.T) {
	t.Parallel()

	var (
		sendPing = make(chan struct{})
		server   = wsPingTestServer(t, sendPing)
	)
	// Shutdown waits for the server's connections to become idle, so it needs a
	// bound of its own as well.
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelShutdown()
	defer server.Shutdown(shutdownCtx)

	// The handshake gets a bound of its own: it must not eat into the budget that
	// has to expire before the ping below, but a hung server should fail the test
	// instead of blocking it until the go test timeout.
	dialCtx, cancelDial := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelDial()
	client, err := DialContext(dialCtx, "ws://"+server.Addr)
	if err != nil {
		t.Fatalf("client dial error: %v", err)
	}
	defer client.Close()

	resultChan := make(chan int)
	// The subscribe request gets a bound of its own, like the handshake above:
	// 5s leaves room for a slow round trip on a loaded CI runner while a hung
	// server still fails the test instead of blocking until the go test timeout.
	subCtx, cancelSub := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelSub()
	sub, err := client.EthSubscribe(subCtx, resultChan, "foo")
	if err != nil {
		t.Fatalf("client subscribe error: %v", err)
	}
	// Note: Unsubscribe is not called on this subscription because the mockup
	// server can't handle the request.

	wc, ok := client.writeConn.(*websocketCodec)
	if !ok {
		t.Fatalf("client writeConn has type %T, want *websocketCodec", client.writeConn)
	}
	expired := time.Now().Add(-time.Second)
	wc.jsonCodec.encMu.Lock()
	err = wc.conn.SetWriteDeadline(expired)
	if err == nil {
		err = wc.conn.UnderlyingConn().SetWriteDeadline(expired)
	}
	wc.jsonCodec.encMu.Unlock()
	if err != nil {
		t.Fatalf("failed to expire write deadline: %v", err)
	}

	// The ping arrives after the request write deadline has expired, as in
	// https://github.com/ethereum/go-ethereum/issues/19798.
	close(sendPing)

	// Wait for the subscription result.
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	for {
		select {
		case err := <-sub.Err():
			t.Error("client subscription error:", err)
		case result := <-resultChan:
			t.Log("client got result:", result)
			return
		case <-timeout.C:
			t.Error("didn't get any result within the test timeout")
			return
		}
	}
}

// This checks that the websocket transport can deal with large messages.
func TestClientWebsocketLargeMessage(t *testing.T) {
	t.Parallel()

	var (
		srv     = NewServer()
		httpsrv = httptest.NewServer(srv.WebsocketHandler(nil))
		wsURL   = "ws:" + strings.TrimPrefix(httpsrv.URL, "http:")
	)
	defer srv.Stop()
	defer httpsrv.Close()

	respLength := wsDefaultReadLimit - 50
	srv.RegisterName("test", largeRespService{respLength})

	c, err := DialWebsocket(context.Background(), wsURL, "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	var r string
	if err := c.Call(&r, "test_largeResp"); err != nil {
		t.Fatal("call failed:", err)
	}
	if len(r) != respLength {
		t.Fatalf("response has wrong length %d, want %d", len(r), respLength)
	}
}

// wsPingTestServer runs a WebSocket server which accepts a single subscription request.
// When a value arrives on sendPing, the server sends a ping frame, waits for a matching
// pong and finally delivers a single subscription result.
func wsPingTestServer(t *testing.T, sendPing <-chan struct{}) *http.Server {
	var srv http.Server
	shutdown := make(chan struct{})
	srv.RegisterOnShutdown(func() {
		close(shutdown)
	})
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Upgrade to WebSocket.
		upgrader := websocket.Upgrader{
			CheckOrigin: func(r *http.Request) bool { return true },
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("server WS upgrade error: %v", err)
			return
		}
		defer conn.Close()

		// Handle the connection.
		wsPingTestHandler(t, conn, shutdown, sendPing)
	})

	// Start the server.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("can't listen:", err)
	}
	srv.Addr = listener.Addr().String()
	go srv.Serve(listener)
	return &srv
}

func wsPingTestHandler(t *testing.T, conn *websocket.Conn, shutdown, sendPing <-chan struct{}) {
	// Canned responses for the eth_subscribe call in TestClientWebsocketPing.
	const (
		subResp   = `{"jsonrpc":"2.0","id":1,"result":"0x00"}`
		subNotify = `{"jsonrpc":"2.0","method":"eth_subscription","params":{"subscription":"0x00","result":1}}`
	)

	// Handle subscribe request.
	if _, _, err := conn.ReadMessage(); err != nil {
		t.Errorf("server read error: %v", err)
		return
	}
	if err := conn.WriteMessage(websocket.TextMessage, []byte(subResp)); err != nil {
		t.Errorf("server write error: %v", err)
		return
	}

	// Read from the connection to process control messages.
	var pongCh = make(chan string)
	conn.SetPongHandler(func(d string) error {
		t.Logf("server got pong: %q", d)
		pongCh <- d
		return nil
	})
	go func() {
		for {
			typ, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			t.Logf("server got message (%d): %q", typ, msg)
		}
	}()

	// Write messages.
	var (
		wantPong string
		timer    = time.NewTimer(0)
	)
	defer timer.Stop()
	<-timer.C
	for {
		select {
		case _, open := <-sendPing:
			if !open {
				sendPing = nil
			}
			t.Logf("server sending ping")
			conn.WriteMessage(websocket.PingMessage, []byte("ping"))
			wantPong = "ping"
		case data := <-pongCh:
			if wantPong == "" {
				t.Errorf("unexpected pong")
			} else if data != wantPong {
				t.Errorf("got pong with wrong data %q", data)
			}
			wantPong = ""
			timer.Reset(200 * time.Millisecond)
		case <-timer.C:
			t.Logf("server sending response")
			conn.WriteMessage(websocket.TextMessage, []byte(subNotify))
		case <-shutdown:
			conn.Close()
			return
		}
	}
}

func TestWebsocketMethodNameLengthLimit(t *testing.T) {
	t.Parallel()

	var (
		srv     = newTestServer()
		httpsrv = httptest.NewServer(srv.WebsocketHandler([]string{"*"}))
		wsURL   = "ws:" + strings.TrimPrefix(httpsrv.URL, "http:")
	)
	defer srv.Stop()
	defer httpsrv.Close()

	client, err := DialWebsocket(context.Background(), wsURL, "")
	if err != nil {
		t.Fatalf("can't dial: %v", err)
	}
	defer client.Close()

	// Test cases
	tests := []struct {
		name           string
		method         string
		params         []interface{}
		expectedError  string
		isSubscription bool
	}{
		{
			name:           "valid method name",
			method:         "test_echo",
			params:         []interface{}{"test", 1},
			expectedError:  "",
			isSubscription: false,
		},
		{
			name:           "method name too long",
			method:         "test_" + string(make([]byte, maxMethodNameLength+1)),
			params:         []interface{}{"test", 1},
			expectedError:  "method name too long",
			isSubscription: false,
		},
		{
			name:           "valid subscription",
			method:         "nftest_subscribe",
			params:         []interface{}{"someSubscription", 1, 2},
			expectedError:  "",
			isSubscription: true,
		},
		{
			name:           "subscription name too long",
			method:         string(make([]byte, maxMethodNameLength+1)) + "_subscribe",
			params:         []interface{}{"newHeads"},
			expectedError:  "subscription name too long",
			isSubscription: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var result interface{}
			err := client.Call(&result, tt.method, tt.params...)
			if tt.expectedError == "" {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
			} else {
				if err == nil {
					t.Error("expected error, got nil")
				} else if !strings.Contains(err.Error(), tt.expectedError) {
					t.Errorf("expected error containing %q, got %q", tt.expectedError, err.Error())
				}
			}
		})
	}
}

func TestWebsocketBufferedSubscription(t *testing.T) {
	t.Parallel()

	var (
		srv     = newTestServer()
		httpsrv = httptest.NewServer(srv.WebsocketHandler([]string{"*"}))
		wsURL   = "ws:" + strings.TrimPrefix(httpsrv.URL, "http:")
	)
	defer srv.Stop()
	defer httpsrv.Close()

	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("can't dial: %v", err)
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}

	request := map[string]interface{}{
		"id":      1,
		"method":  "nftest_subscribe",
		"jsonrpc": "2.0",
		"params":  []interface{}{"bufferedSubscription", 3, 40},
	}
	if err := conn.WriteJSON(request); err != nil {
		t.Fatalf("could not create subscription: %v", err)
	}
	readMessage := func() jsonrpcMessage {
		t.Helper()
		typ, data, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read message failed: %v", err)
		}
		if typ != websocket.TextMessage {
			t.Fatalf("message type = %d, want %d", typ, websocket.TextMessage)
		}
		var msg jsonrpcMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			t.Fatalf("invalid JSON message %q: %v", data, err)
		}
		return msg
	}

	resp := readMessage()
	if !resp.isResponse() || string(resp.ID) != "1" || resp.Error != nil {
		t.Fatalf("first message was not the subscribe response: %+v", resp)
	}
	var subID string
	if err := json.Unmarshal(resp.Result, &subID); err != nil {
		t.Fatalf("invalid subscribe result: %v", err)
	}
	for i := 0; i < 3; i++ {
		msg := readMessage()
		if !msg.isNotification() {
			t.Fatalf("message %d was not a notification: %+v", i, msg)
		}
		var res subscriptionResult
		if err := json.Unmarshal(msg.Params, &res); err != nil {
			t.Fatalf("invalid notification params: %v", err)
		}
		if res.ID != subID {
			t.Fatalf("notification subscription = %q, want %q", res.ID, subID)
		}
		want := fmt.Sprintf("%d", 40+i)
		if string(res.Result) != want {
			t.Fatalf("notification %d result = %s, want %s", i, res.Result, want)
		}
	}
}

func TestWebsocketNotificationEncodeErrorDoesNotSendEmptyFrame(t *testing.T) {
	t.Parallel()

	connCh := make(chan *websocket.Conn, 1)
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		connCh <- conn
	}))
	defer srv.Close()

	url := "ws:" + strings.TrimPrefix(srv.URL, "http:")
	clientConn, _, err := websocket.DefaultDialer.Dial(url, nil)
	if err != nil {
		t.Fatalf("can't dial: %v", err)
	}
	defer clientConn.Close()
	serverConn := <-connCh
	codec := newWebsocketCodec(serverConn, url, nil, wsDefaultReadLimit)
	defer codec.close()

	id := ID("test")
	notifier := &Notifier{
		h:         &handler{conn: codec},
		namespace: "test",
		sub:       &Subscription{ID: id},
		activated: true,
	}
	if err := notifier.Notify(id, make(chan int)); err == nil {
		t.Fatal("Notify succeeded despite an encode error")
	}
	if err := notifier.Notify(id, "hello"); err != nil {
		t.Fatalf("Notify after encode error failed: %v", err)
	}
	if err := clientConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, data, err := clientConn.ReadMessage()
	if err != nil {
		t.Fatalf("read message failed: %v", err)
	}
	var got jsonrpcNotification
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("first frame after encode error was not valid JSON: %q: %v", data, err)
	}
	if got.Version != vsn || got.Method != "test_subscription" || got.Params == nil ||
		got.Params.ID != string(id) || got.Params.Result != "hello" {
		t.Fatalf("unexpected notification: %+v", got)
	}
}
