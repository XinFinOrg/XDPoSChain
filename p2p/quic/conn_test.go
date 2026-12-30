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

package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/log"
	quicgo "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
)

type requestTrackingReader struct {
	data    []byte
	maxRead int
}

func (r *requestTrackingReader) Read(p []byte) (int, error) {
	if len(p) > r.maxRead {
		r.maxRead = len(p)
	}
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func TestReadFramePayloadChunked(t *testing.T) {
	payload := bytes.Repeat([]byte{0x5a}, 3*frameReadChunk+17)
	r := &requestTrackingReader{data: payload}
	got, err := readFramePayload(r, uint32(len(payload)))
	if err != nil {
		t.Fatal(err)
	}
	if r.maxRead > frameReadChunk {
		t.Fatalf("read requested %d bytes at once, want <= %d", r.maxRead, frameReadChunk)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch")
	}
	if _, err := readFramePayload(r, 1); err == nil {
		t.Fatal("short payload read succeeded")
	}
}

func TestWaitSessionAlreadyAttached(t *testing.T) {
	session := &webtransport.Session{}
	str := &webtransport.Stream{}
	conn := NewConn(nil, session, str, nil)
	if err := conn.WaitSession(); err != nil {
		t.Fatalf("WaitSession on attached connection: %v", err)
	}
}

func TestServeWebTransportClosesOnServeError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	serverConf := BaseConfig()
	serverConf.EnableDatagrams = false
	sconn, _ := newRawQUICPair(t, serverConf)

	ServeWebTransport(ctx, sconn)
	select {
	case <-sconn.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("connection remained open after ServeWebTransport returned")
	}
}

func newRawQUICPair(t *testing.T, serverConf quicgo.Config) (*quicgo.Conn, *quicgo.Conn) {
	t.Helper()
	rot, err := NewCertRotator(log.Root())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ln, err := quicgo.ListenAddr("127.0.0.1:0", NewTLSConfig(rot), &serverConf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	clientConf := BaseConfig()
	client, err := quicgo.DialAddr(ctx, ln.Addr().String(), NewTLSConfig(rot), &clientConf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.CloseWithError(0, "") })
	server, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.CloseWithError(0, "") })
	return server, client
}

func TestWTRejectsInvalidConnect(t *testing.T) {
	for _, tc := range []struct {
		name      string
		stopTimer bool
		req       *http.Request
		want      string
	}{
		{
			name: "wrong path",
			req:  &http.Request{URL: &url.URL{Path: "/other"}},
			want: "invalid CONNECT request",
		},
		{
			name:      "second CONNECT",
			stopTimer: true,
			want:      "multiple CONNECT requests",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sconn, _ := newRawQUICPair(t, BaseConfig())
			h := &wtHandler{conn: newConn(sconn), timer: time.NewTimer(time.Hour)}
			defer h.timer.Stop()
			if tc.stopTimer {
				h.timer.Stop()
			}
			h.handleSession(nil, tc.req)

			select {
			case <-sconn.Context().Done():
			case <-time.After(time.Second):
				t.Fatal("connection was not closed")
			}
			var appErr *quicgo.ApplicationError
			if err := context.Cause(sconn.Context()); !errors.As(err, &appErr) {
				t.Fatalf("close cause = %v, want *quic.ApplicationError", err)
			} else if appErr.ErrorCode != quicgo.ApplicationErrorCode(http3.ErrCodeGeneralProtocolError) {
				t.Fatalf("close code = %v, want %v", appErr.ErrorCode, http3.ErrCodeGeneralProtocolError)
			} else if !strings.Contains(appErr.ErrorMessage, tc.want) {
				t.Fatalf("close reason = %q, want %q", appErr.ErrorMessage, tc.want)
			}
		})
	}
}

func newWebTransportPair(t *testing.T) (*Conn, *quicgo.Conn) {
	t.Helper()
	rot, err := NewCertRotator(log.Root())
	if err != nil {
		t.Fatal(err)
	}
	serverConf := BaseConfig()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	t.Cleanup(dialCancel)
	ln, err := quicgo.ListenAddr("127.0.0.1:0", NewTLSConfig(rot), &serverConf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	accepted := make(chan *Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		qconn, err := ln.Accept(dialCtx)
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- ServeWebTransport(ctx, qconn)
	}()

	clientConf := BaseConfig()
	qconnCh := make(chan *quicgo.Conn, 1)
	wd := &webtransport.Dialer{
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true,
			NextProtos:         []string{ALPN},
		},
		QUICConfig: &clientConf,
		DialAddr: func(ctx context.Context, addr string, tlsConf *tls.Config, conf *quicgo.Config) (*quicgo.Conn, error) {
			qconn, err := quicgo.DialAddrEarly(ctx, addr, tlsConf, conf)
			if err == nil {
				qconnCh <- qconn
			}
			return qconn, err
		},
	}
	go func() {
		hdr := http.Header{}
		hdr.Set("WT-Available-Protocols", `"p2p/1"`)
		_, _, _ = wd.Dial(dialCtx, "https://"+ln.Addr().String()+wtPath, hdr)
	}()

	var server *Conn
	select {
	case server = <-accepted:
	case err := <-acceptErr:
		t.Fatal(err)
	case <-dialCtx.Done():
		t.Fatal("timeout waiting for WebTransport accept")
	}
	var clientQConn *quicgo.Conn
	select {
	case clientQConn = <-qconnCh:
	case <-dialCtx.Done():
		t.Fatal("timeout waiting for QUIC dial")
	}
	t.Cleanup(func() { clientQConn.CloseWithError(0, "") })
	t.Cleanup(func() { server.CloseWithError(0, "") })

	deadline := time.Now().Add(time.Second)
	for len(server.pending) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("pending session was not delivered")
		}
		time.Sleep(time.Millisecond)
	}
	return server, clientQConn
}

func TestWaitSessionConcurrentCallers(t *testing.T) {
	server, _ := newWebTransportPair(t)
	start := make(chan struct{})
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			errs <- server.WaitSession()
		}()
	}
	close(start)
	for range 2 {
		select {
		case err := <-errs:
			if err != nil {
				t.Fatalf("WaitSession: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("concurrent WaitSession caller remained blocked")
		}
	}
}

func TestConnCloseConcurrentWaitSession(t *testing.T) {
	for range 10 {
		server, client := newWebTransportPair(t)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			server.Close()
		}()
		go func() {
			defer wg.Done()
			<-start
			server.WaitSession()
		}()
		close(start)
		go func() {
			time.Sleep(10 * time.Millisecond)
			client.CloseWithError(0, "")
		}()
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			client.CloseWithError(0, "")
			t.Fatal("Close and WaitSession did not finish")
		}
	}
}
