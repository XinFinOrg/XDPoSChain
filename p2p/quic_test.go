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

package p2p

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common/mclock"
	"github.com/XinFinOrg/XDPoSChain/internal/testlog"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
	"github.com/XinFinOrg/XDPoSChain/p2p/enr"
	p2pnat "github.com/XinFinOrg/XDPoSChain/p2p/nat"
	"github.com/XinFinOrg/XDPoSChain/p2p/netutil"
	"github.com/XinFinOrg/XDPoSChain/p2p/quic"
	"github.com/XinFinOrg/XDPoSChain/rlp"
	quicgo "github.com/quic-go/quic-go"
)

func newTestQUICListener(t *testing.T) *quicListener {
	t.Helper()

	rot, err := quic.NewCertRotator(testlog.Logger(t, log.LvlDebug))
	if err != nil {
		t.Fatal(err)
	}
	limits := quicListenerLimits{maxPeers: 100, maxPending: 50, maxPerIP: 8}
	ln, err := newQUICListener("127.0.0.1:0", quic.NewTLSConfig(rot), limits)
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// dialQUICBrowser opens a WebTransport session like a browser, announcing the
// capabilities in the CONNECT request.
func dialQUICBrowser(ctx context.Context, ln *quicListener, caps ...string) (*quic.Conn, error) {
	conn, err := quic.DialWebTransport(ctx, ln.Addr().String(), caps)
	if err != nil {
		return nil, err
	}
	return conn, conn.WaitSession()
}

// acceptQUIC waits for ln.Accept while observing the dial error and test
// deadline, closing the listener on failure so a failed dial reports its cause
// instead of hanging until the package timeout.
func acceptQUIC(t *testing.T, ln *quicListener, ctx context.Context, dialErr <-chan error) net.Conn {
	t.Helper()
	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()
	select {
	case conn := <-accepted:
		return conn
	case err := <-dialErr:
		ln.Close()
		t.Fatal(err)
	case <-ctx.Done():
		ln.Close()
		t.Fatal("timeout waiting for listener to accept")
	case err := <-acceptErr:
		ln.Close()
		t.Fatal(err)
	}
	return nil
}

func TestQUICListenerAccept(t *testing.T) {
	ln := newTestQUICListener(t)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// The server opens the stream and writes first; the dialer reads.
	readCh := make(chan string, 1)
	go func() {
		conn, err := dialQUICBrowser(ctx, ln)
		if err != nil {
			t.Error(err)
			ln.Close()
			return
		}
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 5)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Error(err)
			ln.Close()
			return
		}
		readCh <- string(buf)
	}()

	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, ok := conn.RemoteAddr().(*net.UDPAddr); !ok {
		t.Fatalf("remote addr is %T, want *net.UDPAddr", conn.RemoteAddr())
	}
	if err := conn.(*quic.Conn).WaitSession(); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-readCh:
		if got != "hello" {
			t.Fatalf("read %q, want %q", got, "hello")
		}
	case <-ctx.Done():
		t.Fatal("timeout waiting for dialer to read")
	}
}

func TestQUICListenerWaitSessionIdempotent(t *testing.T) {
	srvConn, _ := newQUICConnPair(t)
	done := make(chan error, 1)
	go func() {
		done <- srvConn.WaitSession()
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("second WaitSession: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("second WaitSession blocked after the session was consumed")
	}
}

func TestQUICListenerCloseReleasesSlot(t *testing.T) {
	for _, tc := range []struct {
		name  string
		close func(net.Conn) error
	}{
		{
			name:  "Close",
			close: func(conn net.Conn) error { return conn.Close() },
		},
		{
			name: "CloseWithError",
			close: func(conn net.Conn) error {
				return conn.(*quic.Conn).CloseWithError(0, "rejected")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rot, err := quic.NewCertRotator(testlog.Logger(t, log.LvlDebug))
			if err != nil {
				t.Fatal(err)
			}
			ln, err := newQUICListener("127.0.0.1:0", quic.NewTLSConfig(rot), quicListenerLimits{
				maxPeers: 1,
				maxPerIP: 1,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			dialed := make(chan *quic.Conn, 1)
			dialErr := make(chan error, 1)
			go func() {
				conn, err := dialQUICBrowser(ctx, ln)
				if err != nil {
					dialErr <- err
					return
				}
				dialed <- conn
			}()
			srvConn := acceptQUIC(t, ln, ctx, dialErr)
			if err := srvConn.(*quic.Conn).WaitSession(); err != nil {
				t.Fatal(err)
			}
			// The server opens the stream first; writing unblocks the client's AcceptStream.
			if _, err := srvConn.Write([]byte{0}); err != nil {
				t.Fatal(err)
			}
			var clientConn *quic.Conn
			select {
			case clientConn = <-dialed:
			case err := <-dialErr:
				t.Fatal(err)
			case <-ctx.Done():
				t.Fatal("timeout waiting for dialer")
			}
			defer clientConn.CloseWithError(0, "")

			// Close the underlying QUIC connection. The single listener slot must
			// become available for a new connection even if the client kept its
			// connection open.
			if err := tc.close(srvConn); err != nil {
				t.Fatal(err)
			}

			ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel2()
			secondDial := make(chan *quic.Conn, 1)
			secondDialErr := make(chan error, 1)
			go func() {
				deadline := time.Now().Add(3 * time.Second)
				var (
					conn *quic.Conn
					err  error
				)
				for {
					conn, err = dialQUICBrowser(ctx2, ln)
					if err == nil {
						break
					}
					if time.Now().After(deadline) {
						secondDialErr <- err
						return
					}
					time.Sleep(10 * time.Millisecond)
				}
				secondDial <- conn
			}()
			acceptCh := make(chan net.Conn, 1)
			acceptErr := make(chan error, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					acceptErr <- err
					return
				}
				acceptCh <- conn
			}()
			select {
			case conn := <-acceptCh:
				if err := conn.(*quic.Conn).WaitSession(); err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Write([]byte{0}); err != nil {
					t.Fatal(err)
				}
				select {
				case clientConn := <-secondDial:
					clientConn.CloseWithError(0, "")
				case err := <-secondDialErr:
					t.Fatal(err)
				case <-ctx2.Done():
					t.Fatal("timeout waiting for second dialer")
				}
				conn.(*quic.Conn).CloseWithError(0, "")
			case err := <-acceptErr:
				t.Fatal(err)
			case err := <-secondDialErr:
				t.Fatal(err)
			case <-ctx2.Done():
				t.Fatal("listener slot not released after closing the QUIC connection")
			}
		})
	}
}

func TestQUICListenerOversizedCapsRejected(t *testing.T) {
	ln := newTestQUICListener(t)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// A valid connection must complete a session, otherwise a dial timeout
	// would also satisfy the rejection assertion below.
	validCh := make(chan *quic.Conn, 1)
	validErr := make(chan error, 1)
	go func() {
		conn, err := dialQUICBrowser(ctx, ln)
		if err != nil {
			validErr <- err
			return
		}
		validCh <- conn
	}()
	srvConn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if err := srvConn.(*quic.Conn).WaitSession(); err != nil {
		srvConn.Close()
		t.Fatal(err)
	}
	if _, err := srvConn.Write([]byte{0}); err != nil {
		srvConn.Close()
		t.Fatal(err)
	}
	select {
	case err := <-validErr:
		srvConn.Close()
		t.Fatal(err)
	case conn := <-validCh:
		conn.Close()
		srvConn.Close()
	case <-ctx.Done():
		srvConn.Close()
		t.Fatal("timeout waiting for valid WebTransport session")
	}

	caps := make([]string, 33)
	for i := range caps {
		caps[i] = fmt.Sprintf("proto%d/1", i)
	}
	dialErr := make(chan error, 1)
	go func() {
		conn, err := dialQUICBrowser(ctx, ln, caps...)
		if err == nil {
			conn.Close()
		}
		dialErr <- err
	}()
	srvConn, err = ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	if err := srvConn.(*quic.Conn).WaitSession(); err == nil {
		t.Fatal("oversized WT-Available-Protocols header was accepted")
	}
	select {
	case err := <-dialErr:
		if err == nil {
			t.Fatal("oversized WT-Available-Protocols header was accepted")
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("oversized WT-Available-Protocols test timed out")
		}
	case <-ctx.Done():
		t.Fatal("timeout waiting for oversized capabilities rejection")
	}
}

func TestQUICListenerPerIPLimitPredicate(t *testing.T) {
	publicIP := netip.MustParseAddr("203.0.113.7")
	limited := quicListenerLimits{maxPerIP: 1}
	if !limited.perIPLimit(publicIP, true) {
		t.Fatal("verified public address was not limited")
	}
	if limited.perIPLimit(publicIP, false) {
		t.Fatal("unverified address was limited")
	}
	if limited.perIPLimit(netip.MustParseAddr("10.0.0.1"), true) {
		t.Fatal("LAN address was limited")
	}
	if limited.perIPLimit(netip.MustParseAddr("127.0.0.1"), true) {
		t.Fatal("loopback address was limited")
	}
	unlimited := quicListenerLimits{}
	if unlimited.perIPLimit(publicIP, true) {
		t.Fatal("zero per-IP limit rejected a verified public address")
	}
}

func TestQUICListenerVerifySourceAddress(t *testing.T) {
	rot, err := quic.NewCertRotator(testlog.Logger(t, log.LevelError))
	if err != nil {
		t.Fatal(err)
	}
	newListener := func(t *testing.T, limits quicListenerLimits) *quicListener {
		t.Helper()
		ln, err := newQUICListener("127.0.0.1:0", quic.NewTLSConfig(rot), limits)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln
	}
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 30303}

	t.Run("below thresholds", func(t *testing.T) {
		ln := newListener(t, quicListenerLimits{maxPeers: 4, maxPending: 4, maxUnverifiedRate: 4})
		if ln.tr.VerifySourceAddress(addr) {
			t.Fatal("source verification requested below both thresholds")
		}
	})
	t.Run("rate limit exhausted", func(t *testing.T) {
		ln := newListener(t, quicListenerLimits{maxPeers: 100, maxPending: 10, maxUnverifiedRate: 1})
		if ln.tr.VerifySourceAddress(addr) {
			t.Fatal("first request exceeded a fresh rate limit")
		}
		if !ln.tr.VerifySourceAddress(addr) {
			t.Fatal("exhausted rate limit did not request source verification")
		}
	})
	t.Run("peer slots full", func(t *testing.T) {
		ln := newListener(t, quicListenerLimits{maxPeers: 1, maxPending: 1, maxUnverifiedRate: 4})
		if ln.tr.VerifySourceAddress(addr) {
			t.Fatal("source verification requested before peer slots were full")
		}
		ln.conns.Store(1)
		if !ln.tr.VerifySourceAddress(addr) {
			t.Fatal("full peer slots did not request source verification")
		}
	})
}

func TestQUICListenerCheckRejectsConnection(t *testing.T) {
	rot, err := quic.NewCertRotator(log.Root())
	if err != nil {
		t.Fatal(err)
	}
	checked := make(chan netip.Addr, 1)
	ln, err := newQUICListener("127.0.0.1:0", quic.NewTLSConfig(rot), quicListenerLimits{
		check: func(ip netip.Addr) error {
			select {
			case checked <- ip:
			default:
			}
			return errors.New("blocked")
		},
		maxPeers:   4,
		maxPending: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cfg := quic.BaseConfig()
	conn, err := quicgo.DialAddr(ctx, ln.Addr().String(), quic.NewTLSConfig(rot), &cfg)
	if err == nil {
		conn.CloseWithError(0, "")
		t.Fatal("connection was accepted despite ConnContext rejection")
	}
	if ctx.Err() != nil {
		t.Fatalf("dial failed by timeout instead of ConnContext rejection: %v", err)
	}
	select {
	case ip := <-checked:
		if !ip.IsLoopback() {
			t.Fatalf("ConnContext checked IP %v, want loopback", ip)
		}
	case <-time.After(time.Second):
		t.Fatal("ConnContext check was not called")
	}
}

func TestQUICListenerZeroPerIPLimitAdmits(t *testing.T) {
	rot, err := quic.NewCertRotator(log.Root())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := newQUICListener("127.0.0.1:0", quic.NewTLSConfig(rot), quicListenerLimits{
		maxPeers:   1,
		maxPending: 1,
		maxPerIP:   0,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cfg := quic.BaseConfig()
	client, err := quicgo.DialAddr(ctx, ln.Addr().String(), quic.NewTLSConfig(rot), &cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "")
	srvConn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.(*quic.Conn).CloseWithError(0, "")
}

func TestQUICListenerPerIPLimit(t *testing.T) {
	rot, err := quic.NewCertRotator(log.Root())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := newQUICListener("127.0.0.1:0", quic.NewTLSConfig(rot), quicListenerLimits{
		maxPeers:   1,
		maxPending: 0,
		maxPerIP:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ip := netip.MustParseAddr("203.0.113.7")
	if !ln.addIP(ip, 1) {
		t.Fatal("first connection from IP was rejected")
	}
	if ln.addIP(ip, 1) {
		t.Fatal("connection over the per-IP limit was accepted")
	}
	ln.removeIP(ip)
	if !ln.addIP(ip, 1) {
		t.Fatal("connection from IP was rejected after release")
	}
	ln.removeIP(ip)

	dialRaw := func() (*quicgo.Conn, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cfg := quic.BaseConfig()
		return quicgo.DialAddr(ctx, ln.Addr().String(), quic.NewTLSConfig(rot), &cfg)
	}

	first, err := dialRaw()
	if err != nil {
		t.Fatal(err)
	}
	defer first.CloseWithError(0, "")
	srvConn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()

	first.CloseWithError(0, "")
	srvConn.Close()
	deadline := time.Now().Add(3 * time.Second)
	var released *quicgo.Conn
	for {
		released, err = dialRaw()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("connection rejected after the connection slot was released: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer released.CloseWithError(0, "")

	second, err := dialRaw()
	if err == nil {
		select {
		case <-second.Context().Done():
			second.CloseWithError(0, "")
			t.Fatal("connection over the total limit was accepted")
		case <-time.After(2 * time.Second):
			second.CloseWithError(0, "")
			t.Fatal("connection over the total limit was not rejected")
		}
	}
}

func TestQUICListenerConnContextPerIPLimit(t *testing.T) {
	rot, err := quic.NewCertRotator(log.Root())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := newQUICListener("127.0.0.1:0", quic.NewTLSConfig(rot), quicListenerLimits{
		maxPeers:   2,
		maxPending: 2,
		maxPerIP:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	info := &quicgo.ClientInfo{
		RemoteAddr:   &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 30303},
		AddrVerified: true,
	}
	ctx, cancel := context.WithCancel(context.Background())
	if _, err := ln.tr.ConnContext(ctx, info); err != nil {
		t.Fatalf("verified connection rejected: %v", err)
	}
	if _, err := ln.tr.ConnContext(context.Background(), info); err == nil {
		t.Fatal("connection over the per-IP limit was accepted")
	}
	waitConns := func(want int32) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for ln.conns.Load() != want {
			if time.Now().After(deadline) {
				t.Fatalf("connection count is %d, want %d", ln.conns.Load(), want)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitConns(1)

	cancel()
	waitConns(0)

	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	if _, err := ln.tr.ConnContext(ctx, info); err != nil {
		t.Fatalf("connection rejected after the per-IP slot was released: %v", err)
	}
	waitConns(1)
}

func TestBrowserPeerTrustedFlagDoesNotBypassLimits(t *testing.T) {
	node, err := signBrowser(&enr.Record{}, enode.ID{1})
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Config: Config{
		MaxPeers:             10,
		MaxBrowserPeers:      1,
		MaxBrowserPeersPerIP: 1,
	}}
	ip := netip.MustParseAddr("95.33.21.2")
	c := &conn{flags: inboundConn | trustedConn, node: node, admittedIP: ip}
	if err := srv.postHandshakeChecks(nil, 0, 1, nil, c); err != DiscTooManyPeers {
		t.Fatalf("browser trusted peer bypassed MaxBrowserPeers: got %v", err)
	}
	if err := srv.postHandshakeChecks(nil, 0, 0, map[netip.Addr]int{ip: 1}, c); err != DiscTooManyPeers {
		t.Fatalf("browser trusted peer bypassed per-IP limit: got %v", err)
	}
}

// byteReader adapts an io.Reader to rlp.ByteReader without read-ahead so
// bytes following the RLP value remain available on the stream.
type byteReader struct{ io.Reader }

func (r byteReader) ReadByte() (byte, error) {
	var b [1]byte
	_, err := io.ReadFull(r.Reader, b[:])
	return b[0], err
}

func TestQUICBrowserPeerRejectedByAllowlist(t *testing.T) {
	allowed := enode.ID{1}
	srv := &Server{Config: Config{
		PrivateKey:      newkey(),
		MaxPeers:        10,
		MaxBrowserPeers: 4,
		NoDial:          true,
		NoDiscovery:     true,
		ListenQUICAddr:  "127.0.0.1:0",
		AllowPeers:      map[enode.ID]struct{}{allowed: {}},
		Protocols:       []Protocol{drainProtocol("browserproto", true)},
		Logger:          testlog.Logger(t, log.LevelError),
	}}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialQUICBrowser(ctx, srv.quicListener, "browserproto/1")
	if err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var caps []string
	if err := rlp.NewStream(byteReader{conn}, 0).Decode(&caps); err != nil {
		conn.Close()
		t.Fatalf("decode capability preface: %v", err)
	}
	conn.SetSnappy(true)
	code, data, _, err := conn.ReadFrame()
	conn.Close()
	if err != nil {
		t.Fatalf("read disconnect frame: %v", err)
	}
	if code != discMsg {
		t.Fatalf("browser peer rejected by allowlist: message code = %d, want %d", code, discMsg)
	}
	if reason := decodeDisconnectMessage(bytes.NewReader(data)); reason != DiscNonAllowlistedPeer {
		t.Fatalf("browser peer rejected by allowlist: reason = %v, want %v", reason, DiscNonAllowlistedPeer)
	}
	if got := srv.PeerCount(); got != 0 {
		t.Fatalf("browser peer rejected by allowlist: peer count = %d, want 0", got)
	}
}

func TestAddPeerChecksRejectsBrowserWithoutProtocol(t *testing.T) {
	srv := &Server{Config: Config{Protocols: []Protocol{{Name: "nodeproto", Version: 1}}}}
	var r enr.Record
	node, err := signBrowser(&r, enode.ID{1})
	if err != nil {
		t.Fatal(err)
	}
	c := &conn{node: node, caps: []Cap{{Name: "nodeproto", Version: 1}}}
	if err := srv.addPeerChecks(nil, 0, 0, nil, c); err != DiscUselessPeer {
		t.Fatalf("addPeerChecks error = %v, want %v", err, DiscUselessPeer)
	}
}

func TestFilterProtocols(t *testing.T) {
	protos := []Protocol{
		{Name: "nodeproto"},
		{Name: "browserproto", AllowBrowser: true},
		{Name: "browseronly", AllowBrowser: true, BrowserOnly: true},
	}
	got := filterProtocols(protos, false)
	if len(got) != 2 || got[0].Name != "nodeproto" || got[1].Name != "browserproto" {
		t.Fatalf("TCP protocols = %v, want [nodeproto browserproto]", got)
	}
	got = filterProtocols(protos, true)
	if len(got) != 2 || got[0].Name != "browserproto" || got[1].Name != "browseronly" {
		t.Fatalf("browser protocols = %v, want [browserproto browseronly]", got)
	}
}

func TestSetupLocalNodeSkipsBrowserOnlyCaps(t *testing.T) {
	srv := &Server{Config: Config{
		PrivateKey: newkey(),
		Protocols: []Protocol{
			{Name: "eth", Version: 68},
			{Name: "webtx", Version: 1, AllowBrowser: true, BrowserOnly: true},
		},
	}}
	if err := srv.setupLocalNode(); err != nil {
		t.Fatal(err)
	}
	defer srv.nodedb.Close()
	want := []Cap{{Name: "eth", Version: 68}}
	if len(srv.ourHandshake.Caps) != len(want) || srv.ourHandshake.Caps[0] != want[0] {
		t.Fatalf("handshake caps = %v, want %v", srv.ourHandshake.Caps, want)
	}
}

func TestQUICListenerConnectTimeout(t *testing.T) {
	rot, err := quic.NewCertRotator(log.Root())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := newQUICListener("127.0.0.1:0", quic.NewTLSConfig(rot), quicListenerLimits{
		maxPeers:   4,
		maxPending: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cfg := quic.BaseConfig()
	raw, err := quicgo.DialAddr(ctx, ln.Addr().String(), quic.NewTLSConfig(rot), &cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.CloseWithError(0, "")
	srvRaw, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer srvRaw.Close()

	select {
	case <-raw.Context().Done():
	case <-time.After(3 * time.Second):
		t.Fatal("connection without CONNECT was not closed after the deadline")
	}

	type dialResult struct {
		conn *quic.Conn
		err  error
	}
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()
	dialed := make(chan dialResult, 1)
	go func() {
		conn, err := dialQUICBrowser(dialCtx, ln, "browserproto/1")
		dialed <- dialResult{conn, err}
	}()
	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	select {
	case conn := <-accepted:
		if err := conn.(*quic.Conn).WaitSession(); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte{0}); err != nil {
			t.Fatal(err)
		}
		res := <-dialed
		if res.err != nil {
			t.Fatalf("valid browser connection was not admitted: %v", res.err)
		}
		defer res.conn.Close()
		defer conn.Close()

		buf := make([]byte, 1)
		res.conn.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := io.ReadFull(res.conn, buf); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2500 * time.Millisecond)
		if _, err := conn.Write([]byte{1}); err != nil {
			t.Fatalf("admitted connection closed after CONNECT timeout: %v", err)
		}
		res.conn.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := io.ReadFull(res.conn, buf); err != nil {
			t.Fatalf("admitted connection closed after CONNECT timeout: %v", err)
		}
	case err := <-acceptErr:
		t.Fatal(err)
	case <-time.After(2 * time.Second):
		t.Fatal("listener did not accept the browser connection")
	}
}

func TestServerQUICListenIPv6(t *testing.T) {
	probe, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	probe.Close()

	clock := new(mclock.Simulated)
	mockNAT := &mockNAT{mappedPort: 30000}
	srv := &Server{
		Config: Config{
			PrivateKey:     newkey(),
			MaxPeers:       10,
			NoDial:         true,
			NoDiscovery:    true,
			ListenQUICAddr: "[::1]:0",
			NAT:            mockNAT,
			Logger:         testlog.Logger(t, log.LvlTrace),
			clock:          clock,
		},
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	var port enr.QUIC6
	if err := srv.LocalNode().Node().Load(&port); err != nil || port == 0 {
		t.Fatalf("quic6 port in node record = %d, err %v", port, err)
	}
	var port4 enr.QUIC
	if err := srv.LocalNode().Node().Load(&port4); err == nil {
		t.Fatalf("unexpected IPv4 quic port %d on IPv6 listener", port4)
	}
	ep, ok := srv.LocalNode().Node().QUICEndpoint()
	if !ok || ep.Addr() != netip.MustParseAddr("::1") || ep.Port() != uint16(port) {
		t.Fatalf("QUIC endpoint = %v (ok=%v), want [::1]:%d", ep, ok, port)
	}
	// An IPv6-only listener must not request an IPv4 QUIC NAT mapping.
	for i := 0; i < 20 && mockNAT.ipRequests.Load() == 0; i++ {
		time.Sleep(10 * time.Millisecond)
		clock.Run(time.Second)
	}
	clock.Run(time.Second)
	time.Sleep(50 * time.Millisecond)
	if n := mockNAT.mapRequests.Load(); n != 0 {
		t.Fatalf("IPv6-only listener queued %d IPv4 NAT mappings", n)
	}
}

func TestServerQUICNonLoopbackIPv6(t *testing.T) {
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := &Server{
		localnode:           enode.NewLocalNode(db, newkey()),
		portMappingRegister: make(chan *portMapping, 1),
	}
	// A non-loopback IPv6 address must not queue an IPv4 NAT mapping, even
	// though the loopback guard would not filter it.
	if err := srv.setupQUICAddr(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 4242}); err != nil {
		t.Fatal(err)
	}

	var port enr.QUIC6
	if err := srv.LocalNode().Node().Load(&port); err != nil || port != 4242 {
		t.Fatalf("quic6 port in node record = %d, err %v", port, err)
	}
	var port4 enr.QUIC
	if err := srv.LocalNode().Node().Load(&port4); err == nil {
		t.Fatalf("unexpected IPv4 quic port %d on IPv6 listener", port4)
	}
	ep, ok := srv.LocalNode().Node().QUICEndpoint()
	if !ok || ep.Addr() != netip.MustParseAddr("2001:db8::1") || ep.Port() != 4242 {
		t.Fatalf("QUIC endpoint = %v (ok=%v), want [2001:db8::1]:4242", ep, ok)
	}
	select {
	case m := <-srv.portMappingRegister:
		t.Fatalf("IPv6-only listener queued NAT mapping %+v", m)
	default:
	}
}

func TestServerMixedFamilyQUICRejected(t *testing.T) {
	probe, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	probe.Close()

	srv := &Server{Config: Config{
		PrivateKey:     newkey(),
		MaxPeers:       10,
		NoDial:         true,
		NoDiscovery:    true,
		ListenAddr:     "127.0.0.1:0",
		ListenQUICAddr: "[::1]:0",
		Logger:         testlog.Logger(t, log.LevelError),
	}}
	if err := srv.Start(); err == nil {
		srv.Stop()
		t.Fatal("Start accepted a concrete IPv6 QUIC listener with an IPv4-only TCP listener")
	}
	var quic6 enr.QUIC6
	if err := srv.LocalNode().Node().Load(&quic6); err == nil {
		t.Fatalf("rejected configuration published quic6 port %d", quic6)
	}
}

func TestServerQUICIPv6WithNATStaticIPv4Rejected(t *testing.T) {
	probe, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	probe.Close()

	natIP := net.ParseIP("203.0.113.10")
	srv := &Server{Config: Config{
		PrivateKey:     newkey(),
		MaxPeers:       10,
		NoDial:         true,
		NoDiscovery:    true,
		ListenAddr:     "127.0.0.1:0",
		ListenQUICAddr: "[::1]:0",
		NAT:            p2pnat.ExtIP(natIP),
		Logger:         testlog.Logger(t, log.LevelError),
	}}
	if err := srv.Start(); err == nil {
		srv.Stop()
		t.Fatal("Start accepted a concrete IPv6 QUIC listener with an IPv4-only TCP listener despite NAT")
	}
	node := srv.LocalNode().Node()
	if got, want := node.IPAddr(), netip.MustParseAddr("203.0.113.10"); got != want {
		t.Fatalf("node IP = %v, want NAT static IPv4 %v", got, want)
	}
	var quic6 enr.QUIC6
	if err := node.Load(&quic6); err == nil {
		t.Fatalf("rejected configuration published quic6 port %d", quic6)
	}
}

func TestServerQUICAddrPreservesConfiguredIPv6(t *testing.T) {
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	extIP := net.ParseIP("2001:db8::10")
	setup := func() *Server {
		srv := &Server{
			localnode:           enode.NewLocalNode(db, newkey()),
			portMappingRegister: make(chan *portMapping, 1),
		}
		srv.localnode.SetStaticIP(extIP)
		return srv
	}
	checkAdvertised := func(srv *Server) {
		t.Helper()
		var got net.IP
		if err := srv.localnode.Node().Load((*enr.IPv6)(&got)); err != nil || !got.Equal(extIP) {
			t.Fatalf("advertised IPv6 = %v, err %v, want %v", got, err, extIP)
		}
	}
	for _, addr := range []net.IP{net.IPv6unspecified, extIP} {
		srv := setup()
		if err := srv.setupQUICAddr(&net.UDPAddr{IP: addr, Port: 4242}); err != nil {
			t.Fatalf("setupQUICAddr(%v): %v", addr, err)
		}
		checkAdvertised(srv)
	}
	srv := setup()
	if err := srv.setupQUICAddr(&net.UDPAddr{IP: net.ParseIP("fd00::1"), Port: 4242}); err == nil {
		t.Fatal("setupQUICAddr accepted a conflicting IPv6 address")
	}
	checkAdvertised(srv)
	var port enr.QUIC6
	if err := srv.localnode.Node().Load(&port); err == nil {
		t.Fatalf("rejected configuration published quic6 port %d", port)
	}
}

func TestServerQUICIPv6RejectsMismatchedNATStaticIPv6(t *testing.T) {
	probe, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	probe.Close()

	natIP := net.ParseIP("2001:db8::10")
	srv := &Server{Config: Config{
		PrivateKey:     newkey(),
		MaxPeers:       10,
		NoDial:         true,
		NoDiscovery:    true,
		ListenQUICAddr: "[::1]:0",
		NAT:            p2pnat.ExtIP(natIP),
		Logger:         testlog.Logger(t, log.LevelError),
	}}
	if err := srv.Start(); err == nil {
		srv.Stop()
		t.Fatal("Start accepted a QUIC listener incompatible with the configured IPv6 address")
	}
	var got net.IP
	if err := srv.LocalNode().Node().Load((*enr.IPv6)(&got)); err != nil || !got.Equal(natIP) {
		t.Fatalf("configured IPv6 address changed after rejected start: %v, err %v", got, err)
	}
}

func TestServerTCPOnlyIPv6NAT(t *testing.T) {
	natIP := net.ParseIP("2001:db8::10")
	srv := &Server{Config: Config{
		PrivateKey:  newkey(),
		MaxPeers:    10,
		NoDial:      true,
		NoDiscovery: true,
		ListenAddr:  "127.0.0.1:0",
		NAT:         p2pnat.ExtIP(natIP),
		Logger:      testlog.Logger(t, log.LevelError),
	}}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	node := srv.LocalNode().Node()
	tcpAddr, err := netip.ParseAddrPort(srv.ListenAddr)
	if err != nil {
		t.Fatal(err)
	}
	wantTCP := netip.AddrPortFrom(netip.MustParseAddr("2001:db8::10"), tcpAddr.Port())
	if tcp, ok := node.TCPEndpoint(); !ok || tcp != wantTCP {
		t.Fatalf("TCP endpoint = %v (ok=%v), want %v", tcp, ok, wantTCP)
	}
	if got := node.URLv4(); !strings.Contains(got, "@[2001:db8::10]:") {
		t.Fatalf("URLv4 = %q, want public IPv6 TCP endpoint", got)
	}
}

func TestServerQUICIPv6ConflictsWithDiscovery(t *testing.T) {
	probe, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	probe.Close()

	srv := &Server{Config: Config{
		PrivateKey:     newkey(),
		MaxPeers:       10,
		NoDial:         true,
		NoDiscovery:    false,
		ListenAddr:     "127.0.0.1:0",
		ListenQUICAddr: "[::1]:0",
		Logger:         testlog.Logger(t, log.LevelError),
	}}
	if err := srv.Start(); err == nil {
		srv.Stop()
		t.Fatal("Start accepted an IPv6 QUIC listener with IPv4 discovery")
	}
	var quic6 enr.QUIC6
	if err := srv.LocalNode().Node().Load(&quic6); err == nil {
		t.Fatalf("rejected configuration published quic6 port %d", quic6)
	}
}

func TestServerQUICIPv6ConflictsWithTCPListener(t *testing.T) {
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	srv := &Server{
		localnode:           enode.NewLocalNode(db, newkey()),
		listener:            tcp,
		portMappingRegister: make(chan *portMapping, 1),
	}
	if err := srv.setupQUICAddr(&net.UDPAddr{IP: net.ParseIP("fd00::1"), Port: 4242}); err == nil {
		t.Fatal("setupQUICAddr accepted an IPv6 address with an IPv4-only TCP listener")
	}
	node := srv.localnode.Node()
	var quic6 enr.QUIC6
	if err := node.Load(&quic6); err == nil {
		t.Fatalf("rejected configuration published quic6 port %d", quic6)
	}
	var got net.IP
	if err := node.Load((*enr.IPv6)(&got)); err == nil && !got.IsUnspecified() {
		t.Fatalf("rejected configuration published ip6 %v", got)
	}
}

func TestServerQUICIPv6ConflictsWithTCP6Listener(t *testing.T) {
	probe, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer probe.Close()
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := &Server{
		localnode:           enode.NewLocalNode(db, newkey()),
		listener:            probe,
		portMappingRegister: make(chan *portMapping, 1),
	}
	if err := srv.setupQUICAddr(&net.UDPAddr{IP: net.ParseIP("fd00::1"), Port: 4242}); err == nil {
		t.Fatal("setupQUICAddr accepted a conflicting concrete IPv6 TCP listener address")
	}
	var quic6 enr.QUIC6
	if err := srv.localnode.Node().Load(&quic6); err == nil {
		t.Fatalf("rejected configuration published quic6 port %d", quic6)
	}
}

func TestServerQUICIPv6AcceptsWildcardTCP6Listener(t *testing.T) {
	tcp, err := net.Listen("tcp6", "[::]:0")
	if err != nil {
		t.Skipf("IPv6 wildcard listener unavailable: %v", err)
	}
	defer tcp.Close()
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := &Server{
		localnode:           enode.NewLocalNode(db, newkey()),
		listener:            tcp,
		portMappingRegister: make(chan *portMapping, 1),
	}
	if err := srv.setupQUICAddr(&net.UDPAddr{IP: net.ParseIP("fd00::1"), Port: 4242}); err != nil {
		t.Fatal(err)
	}
	node := srv.localnode.Node()
	var port enr.QUIC6
	if err := node.Load(&port); err != nil || port != 4242 {
		t.Fatalf("quic6 port = %d, err %v, want 4242", port, err)
	}
	var got net.IP
	if err := node.Load((*enr.IPv6)(&got)); err != nil || !got.Equal(net.ParseIP("fd00::1")) {
		t.Fatalf("published ip6 = %v, err %v, want fd00::1", got, err)
	}
}

func TestServerQUICIPv6ConflictsWithIPv4Discovery(t *testing.T) {
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := &Server{
		Config:              Config{DiscAddr: "127.0.0.1:0"},
		localnode:           enode.NewLocalNode(db, newkey()),
		portMappingRegister: make(chan *portMapping, 1),
	}
	if err := srv.setupQUICAddr(&net.UDPAddr{IP: net.ParseIP("fd00::1"), Port: 4242}); err == nil {
		t.Fatal("setupQUICAddr accepted an IPv6 address with an IPv4 discovery listener")
	}
}

func TestServerQUICIPv6AcceptsWildcardIPv6Discovery(t *testing.T) {
	for _, discAddr := range []string{"[::]:0", ":30304"} {
		t.Run(discAddr, func(t *testing.T) {
			db, err := enode.OpenDB("")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			srv := &Server{
				Config:              Config{DiscAddr: discAddr},
				localnode:           enode.NewLocalNode(db, newkey()),
				portMappingRegister: make(chan *portMapping, 1),
			}
			if err := srv.setupQUICAddr(&net.UDPAddr{IP: net.ParseIP("fd00::1"), Port: 4242}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestServerQUICConcreteIPv4Fallback(t *testing.T) {
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, test := range []struct {
		name     string
		natIP    net.IP
		wantIPv4 netip.Addr
	}{
		{name: "no-nat", wantIPv4: netip.MustParseAddr("127.0.0.2")},
		{name: "configured-nat", natIP: net.ParseIP("203.0.113.10"), wantIPv4: netip.MustParseAddr("203.0.113.10")},
	} {
		t.Run(test.name, func(t *testing.T) {
			srv := &Server{
				localnode:           enode.NewLocalNode(db, newkey()),
				portMappingRegister: make(chan *portMapping, 1),
			}
			srv.localnode.SetFallbackIP(net.IP{127, 0, 0, 1})
			if test.natIP != nil {
				srv.localnode.SetStaticIP(test.natIP)
			}
			if err := srv.setupQUICAddr(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 4242}); err != nil {
				t.Fatal(err)
			}
			node := srv.localnode.Node()
			if got := node.IPAddr(); got != test.wantIPv4 {
				t.Fatalf("node IP = %v, want %v", got, test.wantIPv4)
			}
			want := netip.AddrPortFrom(test.wantIPv4, 4242)
			if got, ok := node.QUICEndpoint(); !ok || got != want {
				t.Fatalf("QUIC endpoint = %v (ok=%v), want %v", got, ok, want)
			}
		})
	}
}

func TestServerQUICIPv4ConflictsWithTCP(t *testing.T) {
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	srv := &Server{
		localnode:           enode.NewLocalNode(db, newkey()),
		listener:            tcp,
		portMappingRegister: make(chan *portMapping, 1),
	}
	srv.localnode.SetFallbackIP(net.IP{127, 0, 0, 1})
	if err := srv.setupQUICAddr(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 4242}); err == nil {
		t.Fatal("setupQUICAddr accepted an IPv4 conflict with the TCP listener")
	}
	if got := srv.localnode.Node().IPAddr(); got != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("node IP changed after rejected setup: %v", got)
	}
}

func TestServerQUICListen(t *testing.T) {
	srv := &Server{
		Config: Config{
			PrivateKey:     newkey(),
			MaxPeers:       10,
			NoDial:         true,
			NoDiscovery:    true,
			ListenQUICAddr: "127.0.0.1:0",
			Logger:         testlog.Logger(t, log.LvlTrace),
		},
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	if srv.ListenQUICAddr == "127.0.0.1:0" {
		t.Fatal("ListenQUICAddr not updated with actual port")
	}
	var port enr.QUIC
	if err := srv.LocalNode().Node().Load(&port); err != nil {
		t.Fatal(err)
	}
	if port == 0 {
		t.Fatal("quic port in node record is zero")
	}
	var qh quic.CertHashEntry
	if err := srv.LocalNode().Node().Load(&qh); err != nil {
		t.Fatal(err)
	}
	if len(qh) != 2*sha256.Size {
		t.Fatalf("qh length %d, want %d", len(qh), 2*sha256.Size)
	}
}

// This test checks the browser side of the QUIC transport against a running
// Server. The server must offer its browser protocols in the encryption
// handshake, i.e. before the peer identity is known, because the chosen
// capabilities are reported to the browser in it.
func TestQUICTransport(t *testing.T) {
	// webtx forwards the payload of every message it receives.
	msgCh := make(chan []string, 1)
	webtx := Protocol{
		Name:         "browserproto",
		Version:      1,
		Length:       2,
		AllowBrowser: true,
		Run: func(p *Peer, rw MsgReadWriter) error {
			for {
				msg, err := rw.ReadMsg()
				if err != nil {
					return err
				}
				var payload []string
				if err := msg.Decode(&payload); err != nil {
					return err
				}
				msgCh <- payload
			}
		},
	}
	srv := &Server{
		Config: Config{
			PrivateKey:      newkey(),
			MaxPeers:        10,
			MaxBrowserPeers: 4,
			NoDial:          true,
			NoDiscovery:     true,
			ListenQUICAddr:  "127.0.0.1:0",
			Protocols: []Protocol{
				drainProtocol("nodeproto", false),
				webtx,
			},
			Logger: testlog.Logger(t, log.LevelError),
		},
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// The dialer acts as a browser, announcing both protocols. Only the browser
	// protocol may be chosen by the server.
	conn, err := dialQUICBrowser(ctx, srv.quicListener, "browserproto/1", "nodeproto/1")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// The server sends the chosen capabilities in the encryption handshake.
	var caps []string
	if err := rlp.NewStream(conn, 0).Decode(&caps); err != nil {
		t.Fatal(err)
	}
	if len(caps) != 1 || caps[0] != "browserproto/1" {
		t.Fatalf("chosen caps = %v, want [browserproto/1]", caps)
	}

	// Send a message to the browser protocol. QUIC always uses snappy, and the
	// single chosen protocol starts right after the base protocol messages.
	conn.SetSnappy(true)
	if err := Send(newQUICTransport(conn, nil, netutil.AddrAddr(conn.RemoteAddr())), baseProtocolLength, []string{"hello", "quic"}); err != nil {
		t.Fatal(err)
	}
	select {
	case payload := <-msgCh:
		if len(payload) != 2 || payload[0] != "hello" || payload[1] != "quic" {
			t.Fatalf("payload mismatch: %v", payload)
		}
	case <-ctx.Done():
		t.Fatal("timeout waiting for browserproto to receive the message")
	}
	if c := srv.PeerCount(); c != 1 {
		t.Fatalf("peer count = %d, want 1", c)
	}
}

func TestENRBrowserID(t *testing.T) {
	var r enr.Record
	r.Set(enr.QUIC(3333))
	id := enode.ID{8, 8, 4, 4, 2, 2, 5, 5}
	n, err := signBrowser(&r, id)
	if err != nil {
		t.Fatal("error signing record:", err)
	}
	if n.ID() != id {
		t.Fatal("ID not stored on record")
	}
	if !bytes.Equal(n.Record().Signature(), id[:]) {
		t.Fatal("signature is not equal to ID")
	}
	var qp enr.QUIC
	if err := n.Load(&qp); err != nil || qp != 3333 {
		t.Fatal("QUIC port not stored on signed record:", err)
	}
	t.Log(n.String())
}

func TestPenalizeBrowser(t *testing.T) {
	writeErr := errors.New("write failed")
	tests := []struct {
		name            string
		remoteRequested bool
		reason          DiscReason
		err             error
		want            bool
	}{
		{"invalid message", false, DiscProtocolError, nil, true},
		{"explicit local read timeout", false, DiscReadTimeout, nil, true},
		{"frame read timeout", false, DiscReadTimeout, os.ErrDeadlineExceeded, false},
		{"network frame timeout", false, DiscReadTimeout, &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}, false},
		{"invalid subprotocol input", false, DiscSubprotocolError, DiscSubprotocolError, true},
		{"wrapped invalid subprotocol input", false, DiscSubprotocolError, fmt.Errorf("reject: %w", DiscSubprotocolError), true},
		{"unclassified subprotocol error", false, DiscSubprotocolError, errors.New("protocol failed"), false},
		{"protocol write error via writeErr", false, DiscNetworkError, writeErr, false},
		{"protocol write error via protoErr", false, DiscSubprotocolError, writeErr, false},
		{"remote invalid message", true, DiscProtocolError, nil, false},
		{"remote invalid subprotocol input", true, DiscSubprotocolError, DiscSubprotocolError, false},
		{"remote idle timeout", true, DiscReadTimeout, os.ErrDeadlineExceeded, false},
		{"quitting", false, DiscQuitting, nil, false},
		{"remote requested", false, DiscRequested, nil, false},
		{"network error reason", false, DiscNetworkError, nil, false},
	}
	for _, tt := range tests {
		if got := penalizeBrowser(tt.remoteRequested, tt.reason, tt.err); got != tt.want {
			t.Errorf("penalizeBrowser(%v, %s) = %v, want %v", tt.remoteRequested, tt.name, got, tt.want)
		}
	}
}

func TestBrowserPenaltyIncludesMarkedViolation(t *testing.T) {
	node, err := signBrowser(&enr.Record{}, enode.ID{1})
	if err != nil {
		t.Fatal(err)
	}
	newBrowserPeer := func() *Peer {
		return newPeer(log.Root(), &conn{node: node}, nil)
	}
	writeErr := errors.New("write failed")
	if browserPenalty(newBrowserPeer(), false, DiscSubprotocolError, writeErr) {
		t.Fatal("unmarked browser peer with a write error was penalized")
	}
	marked := newBrowserPeer()
	marked.MarkBrowserViolation()
	tests := []struct {
		name            string
		remoteRequested bool
		reason          DiscReason
		err             error
	}{
		{"competing read failure", false, DiscNetworkError, writeErr},
		{"competing subprotocol failure", false, DiscSubprotocolError, writeErr},
		{"remote disconnect", true, DiscQuitting, nil},
	}
	for _, tt := range tests {
		if !browserPenalty(marked, tt.remoteRequested, tt.reason, tt.err) {
			t.Errorf("%s: marked browser peer was not penalized", tt.name)
		}
	}
	plain := newPeer(log.Root(), &conn{node: newNode(enode.ID{2}, "")}, nil)
	plain.MarkBrowserViolation()
	if browserPenalty(plain, false, DiscProtocolError, nil) {
		t.Fatal("non-browser peer was penalized")
	}
}

func TestBrowserViolationSurvivesTeardown(t *testing.T) {
	node, err := signBrowser(&enr.Record{}, enode.ID{1})
	if err != nil {
		t.Fatal(err)
	}
	fd1, fd2 := net.Pipe()
	key := newkey()
	proto := Protocol{
		Name:    "violate",
		Version: 1,
		Length:  2,
		Run: func(p *Peer, rw MsgReadWriter) error {
			p.MarkBrowserViolation()
			return Send(rw, 1, uint(1))
		},
	}
	c := &conn{fd: fd1, node: node, transport: newTestTransport(&key.PublicKey, fd1, nil)}
	c.caps = []Cap{proto.cap()}
	peer := newPeer(log.Root(), c, []Protocol{proto})
	fd2.Close()
	remoteRequested, err, reason := peer.run()
	if !browserPenalty(peer, remoteRequested, reason, err) {
		t.Fatalf("marked browser violation lost after teardown: remote=%v reason=%v err=%v", remoteRequested, reason, err)
	}
}

func TestClassifyReadError(t *testing.T) {
	tests := []struct {
		name       string
		browser    bool
		err        error
		wantReason DiscReason
		wantRemote bool
	}{
		{"browser remote disconnect", true, DiscQuitting, DiscQuitting, true},
		{"browser remote subprotocol error", true, DiscSubprotocolError, DiscSubprotocolError, true},
		{"browser malformed disconnect", true, DiscReason(DiscInvalid), DiscProtocolError, false},
		{"browser invalid message code", true, newPeerError(errInvalidMsgCode, "%d", 18), DiscProtocolError, false},
		{"browser invalid quic message", true, fmt.Errorf("%w: corrupt snappy block", quic.ErrInvalidMessage), DiscProtocolError, false},
		{"browser read deadline", true, os.ErrDeadlineExceeded, DiscReadTimeout, false},
		{"browser network timeout", true, &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}, DiscReadTimeout, false},
		{"browser network failure", true, io.EOF, DiscNetworkError, false},
		{"network remote disconnect", false, DiscQuitting, DiscQuitting, true},
		{"network malformed disconnect", false, DiscReason(DiscInvalid), DiscInvalid, true},
		{"network invalid message code", false, newPeerError(errInvalidMsgCode, "%d", 18), DiscNetworkError, false},
		{"network invalid quic message", false, fmt.Errorf("%w: corrupt snappy block", quic.ErrInvalidMessage), DiscNetworkError, false},
		{"network read deadline", false, os.ErrDeadlineExceeded, DiscNetworkError, false},
		{"network timeout", false, &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}, DiscNetworkError, false},
		{"network failure", false, io.EOF, DiscNetworkError, false},
	}
	for _, tt := range tests {
		reason, remote := classifyReadError(tt.err, tt.browser)
		if reason != tt.wantReason || remote != tt.wantRemote {
			t.Errorf("%s: classifyReadError(%v, %v) = (%v, %v), want (%v, %v)", tt.name, tt.err, tt.browser, reason, remote, tt.wantReason, tt.wantRemote)
		}
	}
}

func TestCheckInboundConnRecording(t *testing.T) {
	srv := &Server{Config: Config{clock: mclock.System{}}}
	ip := netip.MustParseAddr("95.33.21.2")
	if err := srv.checkInboundConnNoRecord(ip, true); err != nil {
		t.Fatalf("non-recording check failed: %v", err)
	}
	if srv.inboundHistory.contains(ip.String()) {
		t.Fatal("non-recording check recorded the attempt")
	}
	if err := srv.checkInboundConn(ip, true); err != nil {
		t.Fatalf("recording check failed: %v", err)
	}
	if !srv.inboundHistory.contains(ip.String()) {
		t.Fatal("recording check did not record the attempt")
	}
}

func TestBrowserPenaltyScopedToQUIC(t *testing.T) {
	srv := &Server{Config: Config{PrivateKey: newkey(), clock: mclock.System{}}}
	ip := netip.MustParseAddr("95.33.21.2")
	srv.penalizeBrowserIP(&conn{admittedIP: ip})
	if !srv.browserHistory.contains(ip.String()) {
		t.Fatal("browser penalty was not recorded")
	}
	if srv.inboundHistory.contains(ip.String()) {
		t.Fatal("browser penalty leaked into the shared inbound history")
	}
	if err := srv.checkInboundConn(ip, true); err == nil || err.Error() != "browser peer penalized" {
		t.Fatalf("QUIC admission error = %v, want browser peer penalized", err)
	}
	// The penalty must not affect TCP admission for the same IP.
	if err := srv.checkInboundConn(ip, false); err != nil {
		t.Fatalf("TCP admission affected by browser penalty: %v", err)
	}
}

func TestQUICTransportPathChange(t *testing.T) {
	ln := newTestQUICListener(t)
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	dialErr := make(chan error, 1)
	dialDone := make(chan struct{})
	go func() {
		defer close(dialDone)
		if _, err := dialQUICBrowser(ctx, ln); err != nil {
			dialErr <- err
		}
	}()
	srvConn := acceptQUIC(t, ln, ctx, dialErr)
	defer srvConn.Close()

	tr := newQUICTransport(srvConn.(*quic.Conn), nil, netip.MustParseAddr("203.0.113.7"))
	if _, err := tr.ReadMsg(); !errors.Is(err, errQUICPathChanged) {
		t.Fatalf("ReadMsg error = %v, want %v", err, errQUICPathChanged)
	}
	if err := tr.WriteMsg(Msg{}); !errors.Is(err, errQUICPathChanged) {
		t.Fatalf("WriteMsg error = %v, want %v", err, errQUICPathChanged)
	}
	srvConn.Close()
	cancel()
	select {
	case <-dialDone:
	case <-time.After(time.Second):
		t.Fatal("dialer goroutine did not finish")
	}
}

// drainProtocol returns a subprotocol which reads and discards all messages.
func drainProtocol(name string, browser bool) Protocol {
	return Protocol{
		Name:         name,
		Version:      1,
		Length:       2,
		AllowBrowser: browser,
		Run: func(p *Peer, rw MsgReadWriter) error {
			for {
				if _, err := rw.ReadMsg(); err != nil {
					return err
				}
			}
		},
	}
}

func newQUICConnPair(t *testing.T) (*quic.Conn, *quic.Conn) {
	t.Helper()
	ln := newTestQUICListener(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dialed := make(chan *quic.Conn, 1)
	dialErr := make(chan error, 1)
	go func() {
		conn, err := dialQUICBrowser(ctx, ln)
		if err != nil {
			dialErr <- err
			return
		}
		dialed <- conn
	}()
	srvConn := acceptQUIC(t, ln, ctx, dialErr)
	serverConn := srvConn.(*quic.Conn)
	if err := serverConn.WaitSession(); err != nil {
		serverConn.CloseWithError(0, "")
		ln.Close()
		t.Fatal(err)
	}
	// The client's AcceptStream is unblocked once the server writes.
	if _, err := serverConn.Write([]byte{0}); err != nil {
		serverConn.CloseWithError(0, "")
		ln.Close()
		t.Fatal(err)
	}
	select {
	case client := <-dialed:
		if _, err := io.ReadFull(client, make([]byte, 1)); err != nil {
			serverConn.CloseWithError(0, "")
			client.CloseWithError(0, "")
			ln.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() {
			client.CloseWithError(0, "")
			serverConn.CloseWithError(0, "")
			ln.Close()
		})
		return serverConn, client
	case err := <-dialErr:
		serverConn.CloseWithError(0, "")
		ln.Close()
		t.Fatal(err)
	case <-ctx.Done():
		serverConn.CloseWithError(0, "")
		ln.Close()
		t.Fatal("timeout waiting for dialer")
	}
	return nil, nil
}

func TestQUICReadFrameLimitRejectsOversizedBaseFrame(t *testing.T) {
	t.Run("wire size", func(t *testing.T) {
		srvConn, clientConn := newQUICConnPair(t)
		if _, err := clientConn.WriteFrame(pingMsg, make([]byte, baseProtocolMaxMsgSize+1)); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := srvConn.ReadFrameLimit(baseProtocolLength, baseProtocolMaxMsgSize); !errors.Is(err, quic.ErrInvalidMessage) {
			t.Fatalf("ReadFrameLimit error = %v, want %v", err, quic.ErrInvalidMessage)
		}
	})
	t.Run("decoded size", func(t *testing.T) {
		srvConn, clientConn := newQUICConnPair(t)
		srvConn.SetSnappy(true)
		clientConn.SetSnappy(true)
		if _, err := clientConn.WriteFrame(pingMsg, make([]byte, 4096)); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := srvConn.ReadFrameLimit(baseProtocolLength, baseProtocolMaxMsgSize); !errors.Is(err, quic.ErrInvalidMessage) {
			t.Fatalf("ReadFrameLimit error = %v, want %v", err, quic.ErrInvalidMessage)
		}
	})
}

func TestQUICReadFrameLargePayload(t *testing.T) {
	srvConn, clientConn := newQUICConnPair(t)
	payload := bytes.Repeat([]byte{0x5a}, 100*1024)
	writeErr := make(chan error, 1)
	go func() {
		_, err := clientConn.WriteFrame(0x10, payload)
		writeErr <- err
	}()
	code, data, _, err := srvConn.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if err := <-writeErr; err != nil {
		t.Fatal(err)
	}
	if code != 0x10 || !bytes.Equal(data, payload) {
		t.Fatalf("ReadFrame code=%d len=%d, want code=0x10 len=%d", code, len(data), len(payload))
	}
}

func TestServerStartDiscoveryV5FailureUnwindsDiscovery(t *testing.T) {
	badNode := enode.NewV4(&newkey().PublicKey, net.IPv4(127, 0, 0, 1), 0, 0)
	srv := &Server{Config: Config{
		PrivateKey:       newkey(),
		MaxPeers:         10,
		NoDial:           true,
		DiscoveryV5:      true,
		ListenAddr:       "127.0.0.1:0",
		BootstrapNodesV5: []*enode.Node{badNode},
		Logger:           testlog.Logger(t, log.LevelError),
	}}
	if err := srv.Start(); err == nil {
		srv.Stop()
		t.Fatal("expected Start to fail with invalid discovery v5 bootstrap node")
	}
	if srv.running {
		t.Error("server still marked running")
	}
	done := make(chan struct{})
	go func() {
		srv.loopWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("server loops still running after failed start")
	}
	if srv.localnode != nil {
		port := srv.localnode.Node().UDP()
		if port != 0 {
			conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
			if err != nil {
				t.Fatalf("discovery UDP socket was not released: %v", err)
			}
			conn.Close()
		}
	}
	srv.Stop()
}

func TestServerStartWithNegativeBrowserPeers(t *testing.T) {
	srv := &Server{Config: Config{
		PrivateKey:      newkey(),
		MaxPeers:        0,
		MaxBrowserPeers: -100,
		NoDial:          true,
		NoDiscovery:     true,
		ListenQUICAddr:  "127.0.0.1:0",
		Logger:          testlog.Logger(t, log.LevelError),
	}}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
}

func TestQUICTransportCloseWithoutDiscIsImmediate(t *testing.T) {
	srvConn, _ := newQUICConnPair(t)
	tr := newQUICTransport(srvConn, nil, netutil.AddrAddr(srvConn.RemoteAddr()))
	start := time.Now()
	tr.close(errors.New("network failure"))
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("close without disconnect message took %v, want immediate", elapsed)
	}
}

func TestBrowserNodeUsesAdmittedIP(t *testing.T) {
	srvConn, _ := newQUICConnPair(t)
	admitted := netip.MustParseAddr("203.0.113.9")
	node, err := browserNodeFromConn(srvConn, admitted)
	if err != nil {
		t.Fatal(err)
	}
	if got := netutil.IPToAddr(node.IP()); got != admitted {
		t.Fatalf("browser node IP = %v, want admitted IP %v", got, admitted)
	}
}

func TestServerQUICIPv4ConflictWithDiscovery(t *testing.T) {
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := &Server{
		Config: Config{
			NoDiscovery: false,
			DiscAddr:    "127.0.0.1:0",
		},
		localnode:           enode.NewLocalNode(db, newkey()),
		portMappingRegister: make(chan *portMapping, 1),
	}
	srv.localnode.SetFallbackIP(net.IP{127, 0, 0, 1})
	if err := srv.setupQUICAddr(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 4242}); err == nil {
		t.Fatal("setupQUICAddr accepted a QUIC address conflicting with the discovery listener")
	}
	if got := srv.localnode.Node().IPAddr(); got != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("node IP changed after rejected setup: %v", got)
	}
}

func TestServerQUICIPv4MismatchWithNATPreservesFallback(t *testing.T) {
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	srv := &Server{
		Config: Config{
			NoDiscovery: true,
			NAT:         &mockNAT{mappedPort: 30000},
		},
		localnode:           enode.NewLocalNode(db, newkey()),
		listener:            tcp,
		portMappingRegister: make(chan *portMapping, 1),
	}
	srv.localnode.SetFallbackIP(net.IP{127, 0, 0, 1})
	if err := srv.setupQUICAddr(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 4242}); err == nil {
		t.Fatal("setupQUICAddr accepted conflicting loopback listeners with NAT configured")
	}
	if got := srv.localnode.Node().IPAddr(); got != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("node IP = %v, want preserved TCP fallback 127.0.0.1", got)
	}
}

func TestServerQUICIPv4ConflictsWithIPv6TCPListener(t *testing.T) {
	tcp, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer tcp.Close()
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := &Server{
		localnode:           enode.NewLocalNode(db, newkey()),
		listener:            tcp,
		portMappingRegister: make(chan *portMapping, 1),
	}
	if err := srv.setupQUICAddr(&net.UDPAddr{IP: net.IPv4(192, 168, 1, 10), Port: 4242}); err == nil {
		t.Fatal("setupQUICAddr accepted an IPv4 fallback with an IPv6-only TCP listener")
	}
}

func TestServerQUICIPv4ConflictsWithIPv6Discovery(t *testing.T) {
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := &Server{
		Config:              Config{DiscAddr: "[::1]:0"},
		localnode:           enode.NewLocalNode(db, newkey()),
		portMappingRegister: make(chan *portMapping, 1),
	}
	if err := srv.setupQUICAddr(&net.UDPAddr{IP: net.IPv4(192, 168, 1, 10), Port: 4242}); err == nil {
		t.Fatal("setupQUICAddr accepted an IPv4 fallback with an IPv6-only discovery listener")
	}
}
