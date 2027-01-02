// Copyright 2014 The go-ethereum Authors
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
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/internal/testlog"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/metrics"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
	"github.com/XinFinOrg/XDPoSChain/p2p/enr"
	"github.com/XinFinOrg/XDPoSChain/p2p/rlpx"
)

type testTransport struct {
	*rlpxTransport
	rpub     *ecdsa.PublicKey
	closeErr error
}

func newTestTransport(rpub *ecdsa.PublicKey, fd net.Conn, dialDest *ecdsa.PublicKey) transport {
	wrapped := newRLPX(fd, dialDest).(*rlpxTransport)
	wrapped.conn.InitWithSecrets(rlpx.Secrets{
		AES:        make([]byte, 16),
		MAC:        make([]byte, 16),
		EgressMAC:  sha256.New(),
		IngressMAC: sha256.New(),
	})
	return &testTransport{rpub: rpub, rlpxTransport: wrapped}
}

func (c *testTransport) doEncHandshake(prv *ecdsa.PrivateKey) (*enode.Node, error) {
	return enode.NewV4(c.rpub, nil, 0, 0), nil
}

func (c *testTransport) doProtoHandshake(our *devp2pProtocolHandshake) (transportHello, error) {
	return transportHello{NodeID: hashPublicKeyV4(c.rpub), Name: "test"}, nil
}

func (c *testTransport) close(err error) {
	c.conn.Close()
	c.closeErr = err
}

func startTestServer(t *testing.T, remoteKey *ecdsa.PublicKey, pf func(*Peer)) *Server {
	config := Config{
		Name:        "test",
		MaxPeers:    10,
		ListenAddr:  "127.0.0.1:0",
		NoDiscovery: true,
		PrivateKey:  newkey(),
		Logger:      testlog.Logger(t, log.LvlTrace),
	}
	server := &Server{
		Config:      config,
		newPeerHook: pf,
		newTransport: func(fd net.Conn, dialDest *ecdsa.PublicKey) transport {
			return newTestTransport(remoteKey, fd, dialDest)
		},
	}
	if err := server.Start(); err != nil {
		t.Fatalf("Could not start server: %v", err)
	}
	return server
}

func TestServerDiscoveryUDPPort(t *testing.T) {
	// Probe one TCP and one UDP port and start the server on both explicitly.
	// Fixed ports are required to verify that DiscAddr selects the UDP port:
	// when it is ignored, the UDP listener follows the TCP port instead. Each
	// probe releases its socket before the server binds the port, so another
	// process can still take it in between; retry with fresh ports rather than
	// fail the test on that race.
	var (
		srv      *Server
		tcpPort  int
		discPort int
	)
	for attempt := 0; ; attempt++ {
		tcpPort = probePort(t, "tcp")
		// The assertions below can only distinguish DiscAddr from ListenAddr
		// when the ports differ: if they match, a server that ignores DiscAddr
		// still passes. Re-probe UDP until the numbers differ.
		discPort = probePort(t, "udp")
		for discPort == tcpPort {
			discPort = probePort(t, "udp")
		}
		srv = &Server{Config: Config{
			Name:       "test",
			MaxPeers:   10,
			ListenAddr: fmt.Sprintf("127.0.0.1:%d", tcpPort),
			DiscAddr:   fmt.Sprintf("127.0.0.1:%d", discPort),
			NoDial:     true,
			PrivateKey: newkey(),
			Logger:     testlog.Logger(t, log.LvlTrace),
		}}
		err := srv.Start()
		if err == nil {
			break
		}
		// Start leaves behind whatever it opened before the failing step, and
		// run (which normally closes it) never starts. Stop releases the
		// listener and listenLoop, then close the node database by hand, since
		// Stop alone leaves it open in this case.
		srv.Stop()
		if srv.nodedb != nil {
			srv.nodedb.Close()
		}
		if attempt >= 4 {
			t.Fatalf("could not start server: %v", err)
		}
		t.Logf("start attempt %d failed, retrying with fresh ports: %v", attempt+1, err)
	}
	defer srv.Stop()

	if got := srv.localnode.Node().UDP(); got != discPort {
		t.Fatalf("discovery UDP port = %d, want %d (DiscAddr was ignored)", got, discPort)
	}
	if got := srv.localnode.Node().TCP(); got != tcpPort {
		t.Fatalf("TCP port = %d, want %d (ListenAddr was overridden)", got, tcpPort)
	}
	if want := fmt.Sprintf("127.0.0.1:%d", tcpPort); srv.ListenAddr != want {
		t.Fatalf("srv.ListenAddr = %q, want %q", srv.ListenAddr, want)
	}
}

// probePort finds a free port for the given network and releases it.
func probePort(t *testing.T, network string) int {
	t.Helper()
	if network == "tcp" {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to find a free tcp port: %v", err)
		}
		defer ln.Close()
		return ln.Addr().(*net.TCPAddr).Port
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("failed to find a free udp port: %v", err)
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

func TestServerListen(t *testing.T) {
	// start the test server
	connected := make(chan *Peer)
	remid := &newkey().PublicKey
	srv := startTestServer(t, remid, func(p *Peer) {
		if p.ID() != enode.PubkeyToIDV4(remid) {
			t.Error("peer func called with wrong node id")
		}
		connected <- p
	})
	defer close(connected)
	defer srv.Stop()

	// dial the test server
	conn, err := net.DialTimeout("tcp", srv.ListenAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("could not dial: %v", err)
	}
	defer conn.Close()

	select {
	case peer := <-connected:
		if peer.LocalAddr().String() != conn.RemoteAddr().String() {
			t.Errorf("peer started with wrong conn: got %v, want %v",
				peer.LocalAddr(), conn.RemoteAddr())
		}
		peers := srv.Peers()
		if !reflect.DeepEqual(peers, []*Peer{peer}) {
			t.Errorf("Peers mismatch: got %v, want %v", peers, []*Peer{peer})
		}
	case <-time.After(1 * time.Second):
		t.Error("server did not accept within one second")
	}
}

func TestServerDial(t *testing.T) {
	// run a one-shot TCP server to handle the connection.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("could not setup listener: %v", err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		accepted <- conn
	}()

	// start the server
	connected := make(chan *Peer, 2)
	remid := &newkey().PublicKey
	srv := startTestServer(t, remid, func(p *Peer) { connected <- p })
	defer close(connected)
	defer srv.Stop()

	// tell the server to connect
	tcpAddr := listener.Addr().(*net.TCPAddr)
	node := enode.NewV4(remid, tcpAddr.IP, tcpAddr.Port, 0)
	srv.AddPeer(node)

	select {
	case conn := <-accepted:
		defer conn.Close()

		select {
		case peer := <-connected:
			if peer.ID() != enode.PubkeyToIDV4(remid) {
				t.Errorf("peer has wrong id")
			}
			if peer.Name() != "test" {
				t.Errorf("peer has wrong name")
			}
			if peer.RemoteAddr().String() != conn.LocalAddr().String() {
				t.Errorf("peer started with wrong conn: got %v, want %v",
					peer.RemoteAddr(), conn.LocalAddr())
			}
			peers := srv.Peers()
			if !reflect.DeepEqual(peers, []*Peer{peer}) {
				t.Errorf("Peers mismatch: got %v, want %v", peers, []*Peer{peer})
			}

			// Test AddTrustedPeer/RemoveTrustedPeer and changing Trusted flags
			// Particularly for race conditions on changing the flag state.
			if peer := srv.Peers()[0]; peer.Info().Network.Trusted {
				t.Errorf("peer is trusted prematurely: %v", peer)
			}
			done := make(chan bool)
			go func() {
				srv.AddTrustedPeer(node)
				if peer := srv.Peers()[0]; !peer.Info().Network.Trusted {
					t.Errorf("peer is not trusted after AddTrustedPeer: %v", peer)
				}
				srv.RemoveTrustedPeer(node)
				if peer := srv.Peers()[0]; peer.Info().Network.Trusted {
					t.Errorf("peer is trusted after RemoveTrustedPeer: %v", peer)
				}
				done <- true
			}()
			// Trigger potential race conditions
			peer = srv.Peers()[0]
			_ = peer.Inbound()
			_ = peer.Info()
			<-done
		case <-time.After(1 * time.Second):
			t.Error("server did not launch peer within one second")
		}

	case <-time.After(1 * time.Second):
		t.Error("server did not connect within one second")
	}
}

// This test checks that RemovePeer disconnects the peer if it is connected.
func TestServerRemovePeerDisconnect(t *testing.T) {
	srv1 := &Server{Config: Config{
		PrivateKey:  newkey(),
		MaxPeers:    1,
		NoDiscovery: true,
		Logger:      testlog.Logger(t, log.LvlTrace).New("server", "1"),
	}}
	srv2 := &Server{Config: Config{
		PrivateKey:  newkey(),
		MaxPeers:    1,
		NoDiscovery: true,
		NoDial:      true,
		ListenAddr:  "127.0.0.1:0",
		Logger:      testlog.Logger(t, log.LvlTrace).New("server", "2"),
	}}
	srv1.Start()
	defer srv1.Stop()
	srv2.Start()
	defer srv2.Stop()

	s := strings.Split(srv2.ListenAddr, ":")
	if len(s) != 2 {
		t.Fatal("invalid ListenAddr")
	}
	if port, err := strconv.Atoi(s[1]); err == nil {
		srv2.localnode.Set(enr.TCP(uint16(port)))
	}

	if !syncAddPeer(srv1, srv2.Self()) {
		t.Fatal("peer not connected")
	}
	srv1.RemovePeer(srv2.Self())
	if srv1.PeerCount() > 0 {
		t.Fatal("removed peer still connected")
	}
}

// This test checks that connections are disconnected just after the encryption handshake
// when the server is at capacity. Trusted connections should still be accepted.
func TestServerAtCap(t *testing.T) {
	trustedNode := newkey()
	trustedID := enode.PubkeyToIDV4(&trustedNode.PublicKey)
	srv := &Server{
		Config: Config{
			PrivateKey:   newkey(),
			MaxPeers:     10,
			NoDial:       true,
			NoDiscovery:  true,
			TrustedNodes: []*enode.Node{newNode(trustedID, "")},
			Logger:       testlog.Logger(t, log.LvlTrace),
		},
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("could not start: %v", err)
	}
	defer srv.Stop()

	newconn := func(id enode.ID) *conn {
		fd, _ := net.Pipe()
		tx := newTestTransport(&trustedNode.PublicKey, fd, nil)
		node := enode.SignNull(new(enr.Record), id)
		return &conn{fd: fd, transport: tx, flags: inboundConn, node: node, cont: make(chan error)}
	}

	// Inject a few connections to fill up the peer set.
	for i := 0; i < 10; i++ {
		c := newconn(randomID())
		if err := srv.checkpoint(c, srv.checkpointAddPeer); err != nil {
			t.Fatalf("could not add conn %d: %v", i, err)
		}
	}
	// Try inserting a non-trusted connection.
	anotherID := randomID()
	c := newconn(anotherID)
	if err := srv.checkpoint(c, srv.checkpointPostHandshake); err != DiscTooManyPeers {
		t.Error("wrong error for insert:", err)
	}
	// Try inserting a trusted connection.
	c = newconn(trustedID)
	if err := srv.checkpoint(c, srv.checkpointPostHandshake); err != nil {
		t.Error("unexpected error for trusted conn @posthandshake:", err)
	}
	if !c.is(trustedConn) {
		t.Error("Server did not set trusted flag")
	}

	// Remove from trusted set and try again
	srv.RemoveTrustedPeer(newNode(trustedID, ""))
	c = newconn(trustedID)
	if err := srv.checkpoint(c, srv.checkpointPostHandshake); err != DiscTooManyPeers {
		t.Error("wrong error for insert:", err)
	}

	// Add anotherID to trusted set and try again
	srv.AddTrustedPeer(newNode(anotherID, ""))
	c = newconn(anotherID)
	if err := srv.checkpoint(c, srv.checkpointPostHandshake); err != nil {
		t.Error("unexpected error for trusted conn @posthandshake:", err)
	}
	if !c.is(trustedConn) {
		t.Error("Server did not set trusted flag")
	}
}

func TestPostHandshakeChecksRejectsDuplicateNodeID(t *testing.T) {
	id := randomID()
	srv := &Server{Config: Config{MaxPeers: 10}}
	peers := map[enode.ID]*Peer{id: {}}

	tests := []struct {
		name  string
		flags connFlag
	}{
		{name: "inbound", flags: inboundConn},
		{name: "trusted inbound", flags: inboundConn | trustedConn},
		{name: "dialed", flags: dynDialedConn},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := &conn{node: newNode(id, ""), flags: tc.flags}
			if err := srv.postHandshakeChecks(peers, 0, 0, nil, c); err != DiscAlreadyConnected {
				t.Fatalf("unexpected error: got %v want %v", err, DiscAlreadyConnected)
			}
		})
	}
}

func TestServerPeerLimits(t *testing.T) {
	srvkey := newkey()
	clientkey := newkey()
	clientnode := enode.NewV4(&clientkey.PublicKey, nil, 0, 0)

	var tp = &setupTransport{
		pubkey: &clientkey.PublicKey,
		phs: transportHello{
			NodeID: hashPublicKeyV4(&clientkey.PublicKey),
			// Force "DiscUselessPeer" due to unmatching caps
			// Caps: []Cap{discard.cap()},
		},
	}

	srv := &Server{
		Config: Config{
			PrivateKey:  srvkey,
			MaxPeers:    0,
			NoDial:      true,
			NoDiscovery: true,
			Protocols:   []Protocol{discard},
			Logger:      testlog.Logger(t, log.LvlTrace),
		},
		newTransport: func(fd net.Conn, dialDest *ecdsa.PublicKey) transport { return tp },
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("couldn't start server: %v", err)
	}
	defer srv.Stop()

	// Check that server is full (MaxPeers=0)
	flags := dynDialedConn
	dialDest := clientnode
	conn, _ := net.Pipe()
	srv.SetupConn(conn, flags, dialDest)
	if tp.closeErr != DiscTooManyPeers {
		t.Errorf("unexpected close error: %q", tp.closeErr)
	}
	conn.Close()

	srv.AddTrustedPeer(clientnode)

	// Check that server allows a trusted peer despite being full.
	conn, _ = net.Pipe()
	srv.SetupConn(conn, flags, dialDest)
	if tp.closeErr == DiscTooManyPeers {
		t.Errorf("failed to bypass MaxPeers with trusted node: %q", tp.closeErr)
	}

	if tp.closeErr != DiscUselessPeer {
		t.Errorf("unexpected close error: %q", tp.closeErr)
	}
	conn.Close()

	srv.RemoveTrustedPeer(clientnode)

	// Check that server is full again.
	conn, _ = net.Pipe()
	srv.SetupConn(conn, flags, dialDest)
	if tp.closeErr != DiscTooManyPeers {
		t.Errorf("unexpected close error: %q", tp.closeErr)
	}
	conn.Close()
}

func removePeerTracking(peers map[enode.ID]*Peer, pd peerDrop, connCount int) int {
	if _, exists := peers[pd.ID()]; exists {
		delete(peers, pd.ID())
		connCount--
	}
	return connCount
}

func TestRemovePeerTracking(t *testing.T) {
	id := randomID()
	primary := newPeer(log.Root(), &conn{node: newNode(id, "")}, nil)

	peers := map[enode.ID]*Peer{id: primary}
	connCount := removePeerTracking(peers, peerDrop{Peer: primary}, 1)

	if connCount != 0 {
		t.Fatalf("unexpected connection count: got %d want %d", connCount, 0)
	}
	if _, exists := peers[id]; exists {
		t.Fatal("primary peer was not removed on drop")
	}
}

func TestServerSetupConn(t *testing.T) {
	var (
		clientkey, srvkey = newkey(), newkey()
		clientpub         = &clientkey.PublicKey
		srvpub            = &srvkey.PublicKey
		fooErr            = errors.New("foo")
		readErr           = errors.New("read error")
	)
	tests := []struct {
		dontstart  bool
		tt         *setupTransport
		flags      connFlag
		dialDest   *enode.Node
		allowPeers map[enode.ID]struct{}
		denyPeers  map[enode.ID]struct{}

		wantCloseErr error
		wantCalls    string
	}{
		{
			dontstart:    true,
			tt:           &setupTransport{pubkey: clientpub},
			wantCalls:    "close,",
			wantCloseErr: errServerStopped,
		},
		{
			tt:           &setupTransport{pubkey: clientpub, encHandshakeErr: readErr},
			flags:        inboundConn,
			wantCalls:    "doEncHandshake,close,",
			wantCloseErr: readErr,
		},
		{
			tt:           &setupTransport{pubkey: clientpub, phs: transportHello{NodeID: randomID()}},
			dialDest:     enode.NewV4(clientpub, nil, 0, 0),
			flags:        dynDialedConn,
			wantCalls:    "doEncHandshake,doProtoHandshake,close,",
			wantCloseErr: DiscUnexpectedIdentity,
		},
		{
			tt:           &setupTransport{pubkey: clientpub, protoHandshakeErr: fooErr},
			dialDest:     enode.NewV4(clientpub, nil, 0, 0),
			flags:        dynDialedConn,
			wantCalls:    "doEncHandshake,doProtoHandshake,close,",
			wantCloseErr: fooErr,
		},
		{
			tt:           &setupTransport{pubkey: srvpub, phs: transportHello{NodeID: hashPublicKeyV4(srvpub)}},
			flags:        inboundConn,
			wantCalls:    "doEncHandshake,close,",
			wantCloseErr: DiscSelf,
		},
		{
			tt:           &setupTransport{pubkey: clientpub, phs: transportHello{NodeID: hashPublicKeyV4(clientpub)}},
			flags:        inboundConn,
			wantCalls:    "doEncHandshake,doProtoHandshake,close,",
			wantCloseErr: DiscUselessPeer,
		},
		{
			tt:           &setupTransport{pubkey: clientpub, phs: transportHello{NodeID: hashPublicKeyV4(clientpub)}},
			flags:        inboundConn,
			denyPeers:    map[enode.ID]struct{}{enode.PubkeyToIDV4(clientpub): {}},
			wantCalls:    "doEncHandshake,close,",
			wantCloseErr: DiscDenylistedPeer,
		},
		{
			tt:           &setupTransport{pubkey: clientpub, phs: transportHello{NodeID: hashPublicKeyV4(clientpub)}},
			flags:        inboundConn,
			allowPeers:   map[enode.ID]struct{}{randomID(): {}},
			wantCalls:    "doEncHandshake,close,",
			wantCloseErr: DiscNonAllowlistedPeer,
		},
	}

	for i, test := range tests {
		t.Run(test.wantCalls, func(t *testing.T) {
			cfg := Config{
				PrivateKey:  srvkey,
				MaxPeers:    10,
				NoDial:      true,
				NoDiscovery: true,
				Protocols:   []Protocol{discard},
				Logger:      testlog.Logger(t, log.LvlTrace),
				AllowPeers:  test.allowPeers,
				DenyPeers:   test.denyPeers,
			}
			srv := &Server{
				Config:       cfg,
				newTransport: func(fd net.Conn, dialDest *ecdsa.PublicKey) transport { return test.tt },
				log:          cfg.Logger,
			}
			if !test.dontstart {
				if err := srv.Start(); err != nil {
					t.Fatalf("couldn't start server: %v", err)
				}
				defer srv.Stop()
			}
			p1, _ := net.Pipe()
			srv.SetupConn(p1, test.flags, test.dialDest)
			if !errors.Is(test.tt.closeErr, test.wantCloseErr) {
				t.Errorf("test %d: close error mismatch: got %q, want %q", i, test.tt.closeErr, test.wantCloseErr)
			}
			if test.tt.encHandshakeErr != nil && !errors.Is(test.tt.closeErr, errEncHandshakeError) {
				t.Errorf("test %d: close error %q does not wrap %q", i, test.tt.closeErr, errEncHandshakeError)
			}
			if test.tt.calls != test.wantCalls {
				t.Errorf("test %d: calls mismatch: got %q, want %q", i, test.tt.calls, test.wantCalls)
			}
		})
	}
}

type setupTransport struct {
	pubkey            *ecdsa.PublicKey
	encHandshakeErr   error
	phs               transportHello
	protoHandshakeErr error

	calls    string
	closeErr error
}

func (c *setupTransport) doEncHandshake(prv *ecdsa.PrivateKey) (*enode.Node, error) {
	c.calls += "doEncHandshake,"
	if c.encHandshakeErr != nil {
		return nil, c.encHandshakeErr
	}
	return enode.NewV4(c.pubkey, nil, 0, 0), nil
}

func (c *setupTransport) doProtoHandshake(our *devp2pProtocolHandshake) (transportHello, error) {
	c.calls += "doProtoHandshake,"
	if c.protoHandshakeErr != nil {
		return transportHello{}, c.protoHandshakeErr
	}
	return c.phs, nil
}
func (c *setupTransport) close(err error) {
	c.calls += "close,"
	c.closeErr = err
}

// setupConn shouldn't write to/read from the connection.
func (c *setupTransport) WriteMsg(Msg) error {
	panic("WriteMsg called on setupTransport")
}
func (c *setupTransport) ReadMsg() (Msg, error) {
	panic("ReadMsg called on setupTransport")
}

func newkey() *ecdsa.PrivateKey {
	key, err := crypto.GenerateKey()
	if err != nil {
		panic("couldn't generate key: " + err.Error())
	}
	return key
}

func randomID() (id enode.ID) {
	for i := range id {
		id[i] = byte(rand.Intn(255))
	}
	return id
}

func TestRemovePeerTrackingDeletesPrimaryPeer(t *testing.T) {
	id := randomID()
	primary := &Peer{rw: &conn{node: newNode(id, "")}}
	peers := map[enode.ID]*Peer{id: primary}

	remaining := removePeerTracking(peers, peerDrop{Peer: primary}, 1)
	if remaining != 0 {
		t.Fatalf("unexpected connection count: got %d want 0", remaining)
	}
	if peers[id] != nil {
		t.Fatal("expected primary peer to be removed from tracking")
	}
}

// This test checks that inbound connections are throttled by IP.
func TestServerInboundThrottle(t *testing.T) {
	const timeout = 5 * time.Second
	newTransportCalled := make(chan struct{})
	srv := &Server{
		Config: Config{
			PrivateKey:  newkey(),
			ListenAddr:  "127.0.0.1:0",
			MaxPeers:    10,
			NoDial:      true,
			NoDiscovery: true,
			Protocols:   []Protocol{discard},
			Logger:      testlog.Logger(t, log.LvlTrace),
		},
		newTransport: func(fd net.Conn, dialDest *ecdsa.PublicKey) transport {
			newTransportCalled <- struct{}{}
			return newRLPX(fd, dialDest)
		},
		listenFunc: func(network, laddr string) (net.Listener, error) {
			fakeAddr := &net.TCPAddr{IP: net.IP{95, 33, 21, 2}, Port: 4444}
			return listenFakeAddr(network, laddr, fakeAddr)
		},
	}
	if err := srv.Start(); err != nil {
		t.Fatal("can't start: ", err)
	}
	defer srv.Stop()

	// Dial the test server.
	conn, err := net.DialTimeout("tcp", srv.ListenAddr, timeout)
	if err != nil {
		t.Fatalf("could not dial: %v", err)
	}
	select {
	case <-newTransportCalled:
		// OK
	case <-time.After(timeout):
		t.Error("newTransport not called")
	}
	conn.Close()

	// Dial again. This time the server should close the connection immediately.
	connClosed := make(chan struct{}, 1)
	conn, err = net.DialTimeout("tcp", srv.ListenAddr, timeout)
	if err != nil {
		t.Fatalf("could not dial: %v", err)
	}
	defer conn.Close()
	go func() {
		conn.SetDeadline(time.Now().Add(timeout))
		buf := make([]byte, 10)
		if n, err := conn.Read(buf); err != io.EOF || n != 0 {
			t.Errorf("expected io.EOF and n == 0, got error %q and n == %d", err, n)
		}
		connClosed <- struct{}{}
	}()
	select {
	case <-connClosed:
		// OK
	case <-newTransportCalled:
		t.Error("newTransport called for second attempt")
	case <-time.After(timeout):
		t.Error("connection not closed within timeout")
	}
}

func listenFakeAddr(network, laddr string, remoteAddr net.Addr) (net.Listener, error) {
	l, err := net.Listen(network, laddr)
	if err == nil {
		l = &fakeAddrListener{l, remoteAddr}
	}
	return l, err
}

// fakeAddrListener is a listener that creates connections with a mocked remote address.
type fakeAddrListener struct {
	net.Listener
	remoteAddr net.Addr
}

type fakeAddrConn struct {
	net.Conn
	remoteAddr net.Addr
}

func (l *fakeAddrListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &fakeAddrConn{c, l.remoteAddr}, nil
}

func (c *fakeAddrConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func syncAddPeer(srv *Server, node *enode.Node) bool {
	var (
		ch      = make(chan *PeerEvent)
		sub     = srv.SubscribeEvents(ch)
		timeout = time.After(2 * time.Second)
	)
	defer sub.Unsubscribe()
	srv.AddPeer(node)
	for {
		select {
		case ev := <-ch:
			if ev.Type == PeerEventTypeAdd && ev.Peer == node.ID() {
				return true
			}
		case <-timeout:
			return false
		}
	}
}

// This test checks that CheckPeerID applies the configured lists and treats
// empty lists as "accept everything".
func TestCheckPeerID(t *testing.T) {
	t.Parallel()

	var (
		id    = uintID(0x01)
		other = uintID(0x02)
		allow = map[enode.ID]struct{}{id: {}}
		deny  = map[enode.ID]struct{}{id: {}}
	)
	tests := []struct {
		name string
		cfg  Config
		id   enode.ID
		want error
	}{
		{"no lists", Config{}, id, nil},
		{"allowlisted", Config{AllowPeers: allow}, id, nil},
		{"not allowlisted", Config{AllowPeers: allow}, other, errNotAllowlisted},
		{"denylisted", Config{DenyPeers: deny}, id, errDenylisted},
		{"not denylisted", Config{DenyPeers: deny}, other, nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.cfg.CheckPeerID(test.id); err != test.want {
				t.Fatalf("CheckPeerID = %v, want %v", err, test.want)
			}
		})
	}
}

// This test checks that the configured peer ID lists reach the dial scheduler.
func TestServerDialSchedulerPeerLists(t *testing.T) {
	t.Parallel()

	allow := map[enode.ID]struct{}{uintID(0x01): {}}
	deny := map[enode.ID]struct{}{uintID(0x02): {}}
	srv := &Server{Config: Config{
		Name:        "test",
		MaxPeers:    10,
		ListenAddr:  "127.0.0.1:0",
		NoDiscovery: true,
		PrivateKey:  newkey(),
		Logger:      testlog.Logger(t, log.LvlTrace),
		AllowPeers:  allow,
		DenyPeers:   deny,
	}}
	if err := srv.Start(); err != nil {
		t.Fatalf("couldn't start server: %v", err)
	}
	defer srv.Stop()

	if !reflect.DeepEqual(srv.dialsched.allowPeers, allow) || !reflect.DeepEqual(srv.dialsched.denyPeers, deny) {
		t.Fatalf("dial scheduler lists = %v/%v, want %v/%v",
			srv.dialsched.allowPeers, srv.dialsched.denyPeers, allow, deny)
	}
}

func TestServerStartQUICBindFailure(t *testing.T) {
	// Occupy a UDP port so the QUIC listener cannot bind.
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()

	srv := &Server{Config: Config{
		PrivateKey:     newkey(),
		MaxPeers:       10,
		NoDial:         true,
		NoDiscovery:    true,
		ListenAddr:     "127.0.0.1:0",
		ListenQUICAddr: udp.LocalAddr().String(),
		Logger:         testlog.Logger(t, log.LvlTrace),
	}}
	if err := srv.Start(); err == nil {
		t.Fatal("expected Start to fail")
	}
	if srv.running {
		t.Error("server still marked running")
	}
	// The TCP port bound by the failed start must be free again.
	l, err := net.Listen("tcp", srv.ListenAddr)
	if err != nil {
		t.Fatalf("TCP listener not released: %v", err)
	}
	l.Close()
	// Loops (listenLoop, port mapping) must exit on their own.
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
	// Stop must be a safe no-op.
	srv.Stop()
}

func TestMain(m *testing.M) {
	metrics.Enable()
	os.Exit(m.Run())
}

func TestServerSetupConnDialEncHandshakeMetric(t *testing.T) {
	srvkey := newkey()
	clientpub := &newkey().PublicKey
	encErr := errors.New("read error")

	newServer := func(t *testing.T, tt *setupTransport) *Server {
		t.Helper()
		cfg := Config{
			PrivateKey:  srvkey,
			MaxPeers:    10,
			NoDial:      true,
			NoDiscovery: true,
			Protocols:   []Protocol{discard},
			Logger:      testlog.Logger(t, log.LvlTrace),
		}
		srv := &Server{
			Config:       cfg,
			newTransport: func(fd net.Conn, dialDest *ecdsa.PublicKey) transport { return tt },
			log:          cfg.Logger,
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("couldn't start server: %v", err)
		}
		t.Cleanup(srv.Stop)
		return srv
	}

	t.Run("doEncHandshake error increments dialEncHandshakeError", func(t *testing.T) {
		tt := &setupTransport{pubkey: clientpub, encHandshakeErr: encErr}
		srv := newServer(t, tt)
		p1, p2 := net.Pipe()
		defer p1.Close()
		defer p2.Close()

		before := dialEncHandshakeError.Snapshot().Count()
		err := srv.SetupConn(p1, dynDialedConn, enode.NewV4(clientpub, nil, 0, 0))
		if !errors.Is(err, errEncHandshakeError) {
			t.Fatalf("SetupConn error %q does not wrap errEncHandshakeError", err)
		}
		if !errors.Is(err, encErr) {
			t.Fatalf("SetupConn error %q does not preserve underlying error %q", err, encErr)
		}
		if got := dialEncHandshakeError.Snapshot().Count(); got != before+1 {
			t.Fatalf("dialEncHandshakeError count = %d, want %d", got, before+1)
		}
	})

	t.Run("inbound doEncHandshake error does not increment dialEncHandshakeError", func(t *testing.T) {
		tt := &setupTransport{pubkey: clientpub, encHandshakeErr: encErr}
		srv := newServer(t, tt)
		p1, p2 := net.Pipe()
		defer p1.Close()
		defer p2.Close()

		before := dialEncHandshakeError.Snapshot().Count()
		err := srv.SetupConn(p1, inboundConn, nil)
		if !errors.Is(err, errEncHandshakeError) {
			t.Fatalf("SetupConn error %q does not wrap errEncHandshakeError", err)
		}
		if got := dialEncHandshakeError.Snapshot().Count(); got != before {
			t.Fatalf("dialEncHandshakeError count = %d, want %d for inbound conn", got, before)
		}
	})

	t.Run("doEncHandshake DiscReason stays extractable via errors.As", func(t *testing.T) {
		tt := &setupTransport{pubkey: clientpub, encHandshakeErr: DiscTooManyPeers}
		srv := newServer(t, tt)
		p1, p2 := net.Pipe()
		defer p1.Close()
		defer p2.Close()

		beforeTooMany := dialTooManyPeers.Snapshot().Count()
		beforeEnc := dialEncHandshakeError.Snapshot().Count()
		err := srv.SetupConn(p1, dynDialedConn, enode.NewV4(clientpub, nil, 0, 0))
		var reason DiscReason
		if !errors.As(err, &reason) || reason != DiscTooManyPeers {
			t.Fatalf("SetupConn error %q did not preserve DiscTooManyPeers", err)
		}
		if !errors.Is(err, errEncHandshakeError) {
			t.Fatalf("SetupConn error %q does not wrap errEncHandshakeError", err)
		}
		if got := dialTooManyPeers.Snapshot().Count(); got != beforeTooMany+1 {
			t.Fatalf("dialTooManyPeers count = %d, want %d", got, beforeTooMany+1)
		}
		if got := dialEncHandshakeError.Snapshot().Count(); got != beforeEnc {
			t.Fatalf("dialEncHandshakeError count = %d, want %d (DiscReason takes precedence)", got, beforeEnc)
		}
	})

	t.Run("missing secp256k1 pubkey increments dialEncHandshakeError", func(t *testing.T) {
		tt := &setupTransport{pubkey: clientpub}
		srv := newServer(t, tt)
		p1, p2 := net.Pipe()
		defer p1.Close()
		defer p2.Close()

		var rec enr.Record
		noKeyNode := enode.SignNull(&rec, randomID())
		before := dialEncHandshakeError.Snapshot().Count()
		err := srv.SetupConn(p1, dynDialedConn, noKeyNode)
		if !errors.Is(err, errEncHandshakeError) {
			t.Fatalf("SetupConn error %q does not wrap errEncHandshakeError", err)
		}
		if got := dialEncHandshakeError.Snapshot().Count(); got != before+1 {
			t.Fatalf("dialEncHandshakeError count = %d, want %d", got, before+1)
		}
	})
}
