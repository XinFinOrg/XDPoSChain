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
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dunglas/httpsfv"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"

	"github.com/XinFinOrg/XDPoSChain/p2p/netutil"
	p2pquic "github.com/XinFinOrg/XDPoSChain/p2p/quic"
)

// quicWTPath is the HTTP path browsers and nodes use to open a WebTransport
// session to a devp2p node.
const quicWTPath = "/devp2p"

// maxQUICProtocols bounds the capabilities an unauthenticated CONNECT request
// may advertise.
const maxQUICProtocols = 32

// quicConfig is the QUIC config shared by the listener and dialer.
// Both are required by WebTransport.
var quicConfig = &quic.Config{
	EnableDatagrams:                  true,
	EnableStreamResetPartialDelivery: true,
}

type quicConnContextKey struct{}

// quicListener is a QUIC listener which implements net.Listener
type quicListener struct {
	conn    *net.UDPConn
	tr      *quic.Transport
	ln      *quic.Listener
	wt      *webtransport.Server
	tlsConf *tls.Config

	sem               chan struct{} // bounds concurrently served connections
	maxPendingPerIP   int
	conns             chan *p2pquic.Conn
	ctx               context.Context
	cancel            context.CancelFunc
	preSessionTimeout time.Duration

	mu        sync.Mutex
	admitted  map[*quic.Conn]chan struct{}
	pendingIP map[*quic.Conn]netip.Addr
	ipPending map[netip.Addr]int
}

func newQUICListener(addr string, tlsConf *tls.Config, maxConns, maxPendingPerIP int) (*quicListener, error) {
	return newQUICListenerWithTimeout(addr, tlsConf, maxConns, maxPendingPerIP, handshakeTimeout)
}

func newQUICListenerWithTimeout(addr string, tlsConf *tls.Config, maxConns, maxPendingPerIP int, preSessionTimeout time.Duration) (*quicListener, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	udp, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: udp}
	ln, err := tr.Listen(tlsConf, quicConfig)
	if err != nil {
		tr.Close()
		udp.Close()
		return nil, err
	}
	l := &quicListener{
		conn:              udp,
		tr:                tr,
		ln:                ln,
		tlsConf:           tlsConf,
		conns:             make(chan *p2pquic.Conn),
		sem:               make(chan struct{}, maxConns),
		maxPendingPerIP:   maxPendingPerIP,
		preSessionTimeout: preSessionTimeout,
		admitted:          make(map[*quic.Conn]chan struct{}),
		pendingIP:         make(map[*quic.Conn]netip.Addr),
		ipPending:         make(map[netip.Addr]int),
	}
	l.ctx, l.cancel = context.WithCancel(context.Background())

	mux := http.NewServeMux()
	mux.HandleFunc(quicWTPath, l.handleSession)
	h3 := &http3.Server{TLSConfig: tlsConf, QUICConfig: quicConfig, Handler: mux}
	h3.ConnContext = func(ctx context.Context, conn *quic.Conn) context.Context {
		return context.WithValue(ctx, quicConnContextKey{}, conn)
	}

	webtransport.ConfigureHTTP3Server(h3)
	// Browsers do not send ambient credentials on this transport, so any origin
	// is accepted.
	l.wt = &webtransport.Server{
		H3:          h3,
		CheckOrigin: func(*http.Request) bool { return true },
	}

	go l.acceptLoop()
	return l, nil
}

// acquirePendingIP reserves a pre-session slot for qc's source address. It
// reports false when that address already holds maxPendingPerIP connections.
func (l *quicListener) acquirePendingIP(qc *quic.Conn) bool {
	ip := netutil.AddrAddr(qc.RemoteAddr())
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.maxPendingPerIP > 0 && l.ipPending[ip] >= l.maxPendingPerIP {
		return false
	}
	l.pendingIP[qc] = ip
	l.ipPending[ip]++
	return true
}

func (l *quicListener) releasePendingIP(qc *quic.Conn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ip, ok := l.pendingIP[qc]
	if !ok {
		return
	}
	delete(l.pendingIP, qc)
	l.ipPending[ip]--
	if l.ipPending[ip] <= 0 {
		delete(l.ipPending, ip)
	}
}

func (l *quicListener) acceptLoop() {
	for {
		// Acquire a slot before accepting so the number of connections we serve
		// is bounded. When full, we stop accepting and QUIC refuses new
		// connections, throttling handshakes before they reach the peer checks.
		select {
		case l.sem <- struct{}{}:
		case <-l.ctx.Done():
			return
		}
		qc, err := l.ln.Accept(l.ctx)
		if err != nil {
			<-l.sem
			return
		}
		if !l.acquirePendingIP(qc) {
			qc.CloseWithError(0, "too many pending connections")
			<-l.sem
			continue
		}
		admitted := make(chan struct{})
		l.mu.Lock()
		l.admitted[qc] = admitted
		l.mu.Unlock()
		go func() {
			defer func() { <-l.sem }()
			l.serveConn(qc, admitted)
		}()
	}
}

// serveConn serves one accepted QUIC connection. The connection must produce
// an admitted WebTransport session within preSessionTimeout; otherwise it is
// closed so pre-session connections cannot hold all listener slots.
func (l *quicListener) serveConn(qc *quic.Conn, admitted <-chan struct{}) {
	done := make(chan struct{})
	timer := time.NewTimer(l.preSessionTimeout)
	defer func() {
		timer.Stop()
		close(done)
		l.mu.Lock()
		delete(l.admitted, qc)
		l.mu.Unlock()
		l.releasePendingIP(qc)
	}()
	go func() {
		select {
		case <-admitted:
		case <-timer.C:
			qc.CloseWithError(0, "no WebTransport session")
		case <-qc.Context().Done():
		case <-done:
		}
	}()
	l.wt.ServeQUICConn(qc)
	qc.CloseWithError(0, "")
}

// markAdmitted records that qc has produced a WebTransport session, so its
// lifetime is no longer bounded by the pre-session deadline.
func (l *quicListener) markAdmitted(qc *quic.Conn) {
	l.mu.Lock()
	admitted, ok := l.admitted[qc]
	if ok {
		delete(l.admitted, qc)
		close(admitted)
	}
	l.mu.Unlock()
	l.releasePendingIP(qc)
}

// handleSession upgrades an HTTP/3 request to a WebTransport session and opens
// the message stream.
func (l *quicListener) handleSession(w http.ResponseWriter, r *http.Request) {
	caps, err := readConnect(r)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	sess, err := l.wt.Upgrade(w, r)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(l.ctx, handshakeTimeout)
	defer cancel()
	str, err := sess.OpenStreamSync(ctx)
	if err != nil {
		sess.CloseWithError(0, "")
		return
	}
	qc, _ := r.Context().Value(quicConnContextKey{}).(*quic.Conn)
	if qc == nil {
		sess.CloseWithError(0, "")
		return
	}
	select {
	case l.conns <- p2pquic.NewConn(qc, sess, str, caps):
		l.markAdmitted(qc)
	case <-ctx.Done():
		sess.CloseWithError(0, "")
	}
}

// readConnect parses the WT-Available-Protocols header of the CONNECT request.
// A browser lists its advertised capabilities.
func readConnect(r *http.Request) (caps []string, err error) {
	hdr := r.Header.Values("WT-Available-Protocols")
	if len(hdr) == 0 {
		return nil, errors.New("quic: missing WT-Available-Protocols")
	}
	list, err := httpsfv.UnmarshalList(hdr)
	if err != nil {
		return nil, errors.New("quic: invalid WT-Available-Protocols")
	}
	if len(list) > maxQUICProtocols {
		return nil, errors.New("quic: too many WT-Available-Protocols")
	}
	for _, member := range list {
		item, ok := member.(httpsfv.Item)
		if !ok {
			return nil, errors.New("quic: invalid WT-Available-Protocols")
		}
		s, ok := item.Value.(string)
		if !ok {
			return nil, errors.New("quic: invalid WT-Available-Protocols")
		}
		caps = append(caps, s)
	}
	return caps, nil
}

// parseCap parses a "name/version" capability entry, e.g. "eth/70".
func parseCap(s string) (Cap, bool) {
	i := strings.LastIndexByte(s, '/')
	if i <= 0 {
		return Cap{}, false
	}
	version, err := strconv.ParseUint(s[i+1:], 10, 0)
	if err != nil {
		return Cap{}, false
	}
	return Cap{Name: s[:i], Version: uint(version)}, true
}

func (l *quicListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (l *quicListener) Addr() net.Addr {
	return l.ln.Addr()
}

func (l *quicListener) Close() error {
	l.cancel()
	l.wt.Close()
	l.ln.Close()
	l.tr.Close()
	return l.conn.Close()
}
