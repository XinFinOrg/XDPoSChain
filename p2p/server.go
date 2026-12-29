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

// Package p2p implements the Ethereum p2p network protocols.
package p2p

import (
	"cmp"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/mclock"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/p2p/discover"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
	"github.com/XinFinOrg/XDPoSChain/p2p/enr"
	"github.com/XinFinOrg/XDPoSChain/p2p/nat"
	"github.com/XinFinOrg/XDPoSChain/p2p/netutil"
	p2pquic "github.com/XinFinOrg/XDPoSChain/p2p/quic"
)

const (
	defaultDialTimeout = 15 * time.Second

	// Connectivity defaults.
	defaultMaxPendingPeers = 50
	defaultDialRatio       = 3

	// This time limits inbound connection attempts per source IP.
	inboundThrottleTime = 30 * time.Second

	// This is the reconnection cooldown applied to a browser peer's source IP
	// after it disconnects due to an invalid message.
	browserInvalidThrottleTime = 5 * time.Minute

	// Maximum time allowed for reading a complete message.
	// This is effectively the amount of time a connection can be idle.
	frameReadTimeout = 30 * time.Second

	// Maximum amount of time allowed for writing a complete message.
	frameWriteTimeout = 20 * time.Second
)

var (
	errServerStopped     = errors.New("server stopped")
	errEncHandshakeError = errors.New("rlpx enc error")
)

type protoHandshakeError struct{ err error }

func (e *protoHandshakeError) Error() string { return fmt.Sprintf("rlpx proto error: %v", e.err) }
func (e *protoHandshakeError) Unwrap() error { return e.err }

// Config holds Server options.
type Config struct {
	// This field must be set to a valid secp256k1 private key.
	PrivateKey *ecdsa.PrivateKey `toml:"-"`

	// MaxPeers is the maximum number of peers that can be
	// connected. It must be greater than zero.
	MaxPeers int

	// MaxPendingPeers is the maximum number of peers that can be pending in the
	// handshake phase, counted separately for inbound and outbound connections.
	// Zero defaults to preset values.
	MaxPendingPeers int `toml:",omitempty"`

	// DialRatio controls the ratio of inbound to dialed connections.
	// Example: a DialRatio of 2 allows 1/2 of connections to be dialed.
	// Setting DialRatio to zero defaults it to 3.
	DialRatio int `toml:",omitempty"`

	// NoDiscovery can be used to disable the peer discovery mechanism.
	// Disabling is useful for protocol debugging (manual topology).
	NoDiscovery bool

	// DiscoveryV5 specifies whether the new topic-discovery based V5 discovery
	// protocol should be started or not.
	DiscoveryV5 bool `toml:",omitempty"`

	// Name sets the node name of this server.
	// Use common.MakeName to create a name that follows existing conventions.
	Name string `toml:"-"`

	// Allowlist for peers
	AllowPeers map[enode.ID]struct{}

	// Denylist for peers.
	DenyPeers map[enode.ID]struct{}

	// BootstrapNodes are used to establish connectivity
	// with the rest of the network.
	BootstrapNodes []*enode.Node

	// BootstrapNodesV5 are used to establish connectivity
	// with the rest of the network using the V5 discovery
	// protocol.
	BootstrapNodesV5 []*enode.Node `toml:",omitempty"`

	// Static nodes are used as pre-configured connections which are always
	// maintained and re-connected on disconnects.
	StaticNodes []*enode.Node

	// Trusted nodes are used as pre-configured connections which are always
	// allowed to connect, even above the peer limit.
	TrustedNodes []*enode.Node

	// Connectivity can be restricted to certain IP networks.
	// If this option is set to a non-nil value, only hosts which match one of the
	// IP networks contained in the list are considered.
	NetRestrict *netutil.Netlist `toml:",omitempty"`

	// NodeDatabase is the path to the database containing the previously seen
	// live nodes in the network.
	NodeDatabase string `toml:",omitempty"`

	// Protocols should contain the protocols supported
	// by the server. Matching protocols are launched for
	// each peer.
	Protocols []Protocol `toml:"-"`

	// If ListenAddr is set to a non-nil address, the server
	// will listen for incoming connections.
	//
	// If the port is zero, the operating system will pick a port. The
	// ListenAddr field will be updated with the actual address when
	// the server is started.
	ListenAddr     string
	ListenQUICAddr string

	// MaxBrowserPeers is the maximum number of browser peers, connected over
	// QUIC. They are budgeted separately from MaxPeers. Zero disables them.
	MaxBrowserPeers int

	// MaxBrowserPeersPerIP limits how many browser peers a single remote IP may
	// hold, so one source cannot fill the browser budget. Zero means no limit.
	// LAN and loopback addresses are exempt.
	MaxBrowserPeersPerIP int

	// If DiscAddr is set to a non-nil value, the server will use ListenAddr
	// for TCP and DiscAddr for the UDP discovery protocol.
	DiscAddr string

	// If set to a non-nil value, the given NAT port mapper
	// is used to make the listening port available to the
	// Internet.
	NAT nat.Interface `toml:",omitempty"`

	// If Dialer is set to a non-nil value, the given Dialer
	// is used to dial outbound peer connections.
	Dialer NodeDialer `toml:"-"`

	// If NoDial is true, the server will not dial any peers.
	NoDial bool `toml:",omitempty"`

	// If EnableMsgEvents is set then the server will emit PeerEvents
	// whenever a message is sent to or received from a peer
	EnableMsgEvents bool

	// Logger is a custom logger to use with the p2p.Server.
	Logger log.Logger `toml:",omitempty"`

	clock mclock.Clock
}

// checkPeerID returns nil when the peer with the given ID is accepted by the
// allowlist and denylist. Empty lists accept every peer.
func checkPeerID(allow, deny map[enode.ID]struct{}, id enode.ID) error {
	if len(allow) > 0 {
		if _, ok := allow[id]; !ok {
			return errNotAllowlisted
		}
	}
	if _, ok := deny[id]; ok {
		return errDenylisted
	}
	return nil
}

// CheckPeerID reports why the peer with the given ID is refused by the
// configured allowlist and denylist. It returns nil if the peer is acceptable.
func (cfg *Config) CheckPeerID(id enode.ID) error {
	return checkPeerID(cfg.AllowPeers, cfg.DenyPeers, id)
}

// Server manages all peer connections.
type Server struct {
	// Config fields may not be modified while the server is running.
	Config

	// Hooks for testing. These are useful because we can inhibit
	// the whole protocol stack.
	newTransport func(net.Conn, *ecdsa.PublicKey) transport
	newPeerHook  func(*Peer)
	listenFunc   func(network, addr string) (net.Listener, error)

	lock    sync.Mutex // protects running
	running bool

	listener     net.Listener
	quicListener *quicListener
	quicRotator  *p2pquic.CertRotator
	ourHandshake *devp2pProtocolHandshake
	loopWG       sync.WaitGroup // loop, listenLoop
	peerFeed     event.Feed
	log          log.Logger

	nodedb    *enode.DB
	localnode *enode.LocalNode
	discv4    *discover.UDPv4
	discv5    *discover.UDPv5
	discmix   *enode.FairMix
	dialsched *dialScheduler

	// This is read by the NAT port mapping loop.
	portMappingRegister chan *portMapping

	// Channels into the run loop.
	quit                    chan struct{}
	addtrusted              chan *enode.Node
	removetrusted           chan *enode.Node
	peerOp                  chan peerOpFunc
	peerOpDone              chan struct{}
	delpeer                 chan peerDrop
	checkpointPostHandshake chan *conn
	checkpointAddPeer       chan *conn

	// State of run loop and listenLoop.
	inboundLock    sync.Mutex
	inboundHistory expHeap // 30s attempt throttle, shared by all listeners
	browserHistory expHeap // longer cooldown for penalized browser peers
}

type peerOpFunc func(map[enode.ID]*Peer)

type peerDrop struct {
	*Peer
	err       error
	requested bool // true if signaled by the peer
}

type connFlag int32

const (
	dynDialedConn connFlag = 1 << iota
	staticDialedConn
	inboundConn
	trustedConn
)

// conn wraps a network connection with information gathered
// during the two handshakes.
type conn struct {
	fd net.Conn
	transport
	node  *enode.Node
	flags connFlag
	cont  chan error // The run loop uses cont to signal errors to SetupConn.
	caps  []Cap      // valid after the protocol handshake
	name  string     // valid after the protocol handshake

	// admittedIP is the remote IP the server authorized for this connection.
	// QUIC peers can move to a new path later; quicTransport terminates them
	// when they do, so all IP-keyed accounting uses this value.
	admittedIP netip.Addr
}

// transportHello is the information returned by devp2p handshake.
type transportHello struct {
	NodeID enode.ID
	Name   string
	Caps   []Cap
}

type transport interface {
	// The two handshakes.
	doEncHandshake(prv *ecdsa.PrivateKey) (*enode.Node, error)
	doProtoHandshake(our *devp2pProtocolHandshake) (transportHello, error)
	// The MsgReadWriter can only be used after the encryption
	// handshake has completed. The code uses conn.id to track this
	// by setting it to a non-nil value after the encryption handshake.
	MsgReadWriter
	// transports must provide Close because we use MsgPipe in some of
	// the tests. Closing the actual network connection doesn't do
	// anything in those tests because MsgPipe doesn't use it.
	close(err error)
}

func (c *conn) String() string {
	s := c.flags.String()
	if (c.node.ID() != enode.ID{}) {
		s += " " + c.node.ID().String()
	}
	s += " " + c.fd.RemoteAddr().String()
	return s
}

func (f connFlag) String() string {
	s := ""
	if f&trustedConn != 0 {
		s += "-trusted"
	}
	if f&dynDialedConn != 0 {
		s += "-dyndial"
	}
	if f&staticDialedConn != 0 {
		s += "-staticdial"
	}
	if f&inboundConn != 0 {
		s += "-inbound"
	}
	if s != "" {
		s = s[1:]
	}
	return s
}

func (c *conn) is(f connFlag) bool {
	flags := connFlag(atomic.LoadInt32((*int32)(&c.flags)))
	return flags&f != 0
}

func (c *conn) set(f connFlag, val bool) {
	for {
		oldFlags := connFlag(atomic.LoadInt32((*int32)(&c.flags)))
		flags := oldFlags
		if val {
			flags |= f
		} else {
			flags &= ^f
		}
		if atomic.CompareAndSwapInt32((*int32)(&c.flags), int32(oldFlags), int32(flags)) {
			return
		}
	}
}

// LocalNode returns the local node record.
func (srv *Server) LocalNode() *enode.LocalNode {
	return srv.localnode
}

// Peers returns the public view of connected remote nodes.
//
// The returned slice contains one entry per remote NodeID, so multiple physical
// connections associated with the same node are represented by a single entry.
func (srv *Server) Peers() []*Peer {
	var ps []*Peer
	srv.doPeerOp(func(peers map[enode.ID]*Peer) {
		for _, p := range peers {
			ps = append(ps, p)
		}
	})
	return ps
}

// PeerCount returns the number of connected remote nodes.
//
// Multiple physical connections associated with the same remote NodeID
// (for example pair peers) are counted once because the public peer view is
// keyed by NodeID.
func (srv *Server) PeerCount() int {
	var count int
	srv.doPeerOp(func(ps map[enode.ID]*Peer) {
		count = len(ps)
	})
	return count
}

// AddPeer adds the given node to the static node set. When there is room in the peer set,
// the server will connect to the node. If the connection fails for any reason, the server
// will attempt to reconnect the peer.
func (srv *Server) AddPeer(node *enode.Node) {
	srv.dialsched.addStatic(node)
}

// RemovePeer removes a node from the static node set. It also disconnects from the given
// node if it is currently connected as a peer.
//
// This method blocks until all protocols have exited and the peer is removed. Do not use
// RemovePeer in protocol implementations, call Disconnect on the Peer instead.
func (srv *Server) RemovePeer(node *enode.Node) {
	var (
		ch  chan *PeerEvent
		sub event.Subscription
	)
	// Disconnect the peer on the main loop.
	srv.doPeerOp(func(peers map[enode.ID]*Peer) {
		srv.dialsched.removeStatic(node)
		if peer := peers[node.ID()]; peer != nil {
			ch = make(chan *PeerEvent, 1)
			sub = srv.peerFeed.Subscribe(ch)
			peer.Disconnect(DiscRequested)
		}
	})
	// Wait for the peer connection to end.
	if ch != nil {
		defer sub.Unsubscribe()
		for ev := range ch {
			if ev.Peer == node.ID() && ev.Type == PeerEventTypeDrop {
				return
			}
		}
	}
}

// AddTrustedPeer adds the given node to a reserved trusted list which allows the
// node to always connect, even if the slot are full.
func (srv *Server) AddTrustedPeer(node *enode.Node) {
	select {
	case srv.addtrusted <- node:
	case <-srv.quit:
	}
}

// RemoveTrustedPeer removes the given node from the trusted peer set.
func (srv *Server) RemoveTrustedPeer(node *enode.Node) {
	select {
	case srv.removetrusted <- node:
	case <-srv.quit:
	}
}

// SubscribeEvents subscribes the given channel to peer events
func (srv *Server) SubscribeEvents(ch chan *PeerEvent) event.Subscription {
	return srv.peerFeed.Subscribe(ch)
}

// Self returns the local node's endpoint information.
func (srv *Server) Self() *enode.Node {
	srv.lock.Lock()
	ln := srv.localnode
	srv.lock.Unlock()

	if ln == nil {
		return enode.NewV4(&srv.PrivateKey.PublicKey, net.ParseIP("0.0.0.0"), 0, 0)
	}
	return ln.Node()
}

// DiscoveryV4 returns the discovery v4 instance, if configured.
func (srv *Server) DiscoveryV4() *discover.UDPv4 {
	return srv.discv4
}

// DiscoveryV5 returns the discovery v5 instance, if configured.
func (srv *Server) DiscoveryV5() *discover.UDPv5 {
	return srv.discv5
}

// Stop terminates the server and all active peer connections.
// It blocks until all active connections have been closed.
func (srv *Server) Stop() {
	srv.lock.Lock()
	if !srv.running {
		srv.lock.Unlock()
		return
	}
	srv.stopLocked()
	srv.lock.Unlock()
	srv.loopWG.Wait()
}

// stopLocked closes the listeners and signals the server loops to quit. It
// must be called with srv.lock held and must not wait for the loops: a
// connection goroutine started by listenLoop needs srv.lock to exit.
func (srv *Server) stopLocked() {
	srv.running = false
	if srv.listener != nil {
		// this unblocks listener Accept
		srv.listener.Close()
	}
	if srv.quicListener != nil {
		srv.quicListener.Close()
	}
	if srv.quicRotator != nil {
		srv.quicRotator.Stop()
	}
	if srv.quit != nil {
		close(srv.quit)
	}
}

// Start starts running the server.
// Servers can not be re-used after stopping.
func (srv *Server) Start() (err error) {
	srv.lock.Lock()
	if srv.running {
		srv.lock.Unlock()
		return errors.New("server already running")
	}
	srv.running = true
	// A failure below can leave a bound listener, a running NAT loop and an
	// open node database behind, and there is no run loop to clean them up.
	// Unwind here so a failed Start leaves nothing running and Stop stays a
	// no-op afterwards. Signal shutdown under the lock, then release it before
	// waiting for workers because connection setup needs the lock to exit.
	defer func() {
		if err == nil {
			srv.lock.Unlock()
			return
		}
		srv.stopLocked()
		srv.lock.Unlock()
		if srv.discv4 != nil {
			srv.discv4.Close()
		}
		if srv.discv5 != nil {
			srv.discv5.Close()
		}
		srv.loopWG.Wait()
		if srv.discmix != nil {
			srv.discmix.Close()
		}
		if srv.nodedb != nil {
			srv.nodedb.Close()
		}
	}()
	srv.log = srv.Logger
	if srv.log == nil {
		srv.log = log.Root()
	}
	if srv.clock == nil {
		srv.clock = mclock.System{}
	}
	if srv.NoDial && srv.ListenAddr == "" && srv.ListenQUICAddr == "" {
		srv.log.Warn("P2P server will be useless, neither dialing nor listening")
	}

	// static fields
	if srv.PrivateKey == nil {
		return errors.New("Server.PrivateKey must be set to a non-nil key")
	}
	if srv.newTransport == nil {
		srv.newTransport = newRLPX
	}
	if srv.listenFunc == nil {
		srv.listenFunc = net.Listen
	}
	srv.quit = make(chan struct{})
	srv.delpeer = make(chan peerDrop)
	srv.checkpointPostHandshake = make(chan *conn)
	srv.checkpointAddPeer = make(chan *conn)
	srv.addtrusted = make(chan *enode.Node)
	srv.removetrusted = make(chan *enode.Node)
	srv.peerOp = make(chan peerOpFunc)
	srv.peerOpDone = make(chan struct{})

	if err := srv.setupLocalNode(); err != nil {
		return err
	}
	srv.setupPortMapping()

	if err := srv.setupListening(); err != nil {
		return err
	}
	if err := srv.setupDiscovery(); err != nil {
		return err
	}
	srv.setupDialScheduler()

	srv.loopWG.Add(1)
	go srv.run()
	return nil
}

func (srv *Server) setupLocalNode() error {
	// Create the devp2p handshake.
	pubkey := crypto.FromECDSAPub(&srv.PrivateKey.PublicKey)
	srv.ourHandshake = &devp2pProtocolHandshake{Version: baseProtocolVersion, Name: srv.Name, ID: pubkey[1:]}
	for _, p := range srv.Protocols {
		if p.BrowserOnly {
			continue
		}
		srv.ourHandshake.Caps = append(srv.ourHandshake.Caps, p.cap())
	}
	sort.Sort(capsByNameAndVersion(srv.ourHandshake.Caps))

	// Create the local node.
	db, err := enode.OpenDB(srv.NodeDatabase)
	if err != nil {
		return err
	}
	srv.nodedb = db
	srv.localnode = enode.NewLocalNode(db, srv.PrivateKey)
	srv.localnode.SetFallbackIP(net.IP{127, 0, 0, 1})
	// TODO: check conflicts
	for _, p := range srv.Protocols {
		for _, e := range p.Attributes {
			srv.localnode.Set(e)
		}
	}
	return nil
}

func (srv *Server) setupDiscovery() error {
	// Set up the discovery source mixer. Here, we don't care about the
	// fairness of the mix, it's just for putting the sources together.
	srv.discmix = enode.NewFairMix(0)

	// Add protocol-specific discovery sources.
	added := make(map[string]bool)
	for _, proto := range srv.Protocols {
		if proto.DialCandidates != nil && !added[proto.Name] {
			srv.discmix.AddSource(proto.DialCandidates)
			added[proto.Name] = true
		}
	}

	// Don't listen on UDP endpoint if discovery is disabled.
	if srv.NoDiscovery {
		return nil
	}

	listenAddr := srv.ListenAddr

	// Use an alternate listening address for UDP if
	// a custom discovery address is configured.
	if srv.DiscAddr != "" {
		listenAddr = srv.DiscAddr
	}

	addr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	laddr := conn.LocalAddr().(*net.UDPAddr)
	srv.localnode.SetFallbackUDP(laddr.Port)
	srv.log.Debug("UDP listener up", "addr", laddr)
	if !laddr.IP.IsLoopback() {
		srv.portMappingRegister <- &portMapping{
			protocol: "UDP",
			name:     "ethereum peer discovery",
			kind:     portMappingDiscovery,
			port:     laddr.Port,
		}
	}

	// Discovery V4
	var unhandled chan discover.ReadPacket
	var sconn *discover.SharedUDPConn
	if !srv.NoDiscovery {
		if srv.Config.DiscoveryV5 {
			unhandled = make(chan discover.ReadPacket, 100)
			sconn = &discover.SharedUDPConn{UDPConn: conn, Unhandled: unhandled}
		}
		cfg := discover.Config{
			PrivateKey:  srv.PrivateKey,
			NetRestrict: srv.NetRestrict,
			Bootnodes:   srv.BootstrapNodes,
			Unhandled:   unhandled,
			Log:         srv.log,
		}
		ntab, err := discover.ListenV4(conn, srv.localnode, cfg)
		if err != nil {
			conn.Close()
			return err
		}
		srv.discv4 = ntab
	}
	// Discovery V5
	if srv.Config.DiscoveryV5 {
		cfg := discover.Config{
			PrivateKey:  srv.PrivateKey,
			NetRestrict: srv.NetRestrict,
			Bootnodes:   srv.BootstrapNodesV5,
			Log:         srv.log,
		}
		var err error
		if sconn != nil {
			srv.discv5, err = discover.ListenV5(sconn, srv.localnode, cfg)
		} else {
			srv.discv5, err = discover.ListenV5(conn, srv.localnode, cfg)
		}
		if err != nil {
			return err
		}
	}

	// Set up default non-protocol-specific discovery feeds if no protocol
	// has configured discovery.
	if len(added) == 0 {
		if srv.discv4 != nil {
			it := srv.discv4.RandomNodes()
			srv.discmix.AddSource(enode.WithSourceName("discv4-default", it))
		}
		if srv.discv5 != nil {
			it := srv.discv5.RandomNodes()
			srv.discmix.AddSource(enode.WithSourceName("discv5-default", it))
		}
	}
	return nil
}

func (srv *Server) setupDialScheduler() {
	config := dialConfig{
		self:           srv.localnode.ID(),
		maxDialPeers:   srv.maxDialedConns(),
		maxActiveDials: srv.MaxPendingPeers,
		log:            srv.Logger,
		netRestrict:    srv.NetRestrict,
		allowPeers:     srv.AllowPeers,
		denyPeers:      srv.DenyPeers,
		dialer:         srv.Dialer,
		clock:          srv.clock,
	}
	if srv.discv4 != nil {
		config.resolver = srv.discv4
	}
	if config.dialer == nil {
		config.dialer = tcpDialer{&net.Dialer{Timeout: defaultDialTimeout}}
	}
	srv.dialsched = newDialScheduler(config, srv.discmix, srv.SetupConn)
	for _, n := range srv.StaticNodes {
		srv.dialsched.addStatic(n)
	}
}

func (srv *Server) maxInboundConns() int {
	return srv.MaxPeers - srv.maxDialedConns()
}

func (srv *Server) maxDialedConns() (limit int) {
	if srv.NoDial || srv.MaxPeers == 0 {
		return 0
	}
	if srv.DialRatio == 0 {
		limit = srv.MaxPeers / defaultDialRatio
	} else {
		limit = srv.MaxPeers / srv.DialRatio
	}
	if limit == 0 {
		limit = 1
	}
	return limit
}

func (srv *Server) setupListening() error {
	if srv.ListenAddr != "" {
		if err := srv.setupTCP(); err != nil {
			return err
		}
	}
	if srv.ListenQUICAddr != "" {
		if err := srv.setupQUIC(); err != nil {
			return err
		}
	}
	return nil
}

func (srv *Server) setupTCP() error {
	// Launch the listener.
	listener, err := srv.listenFunc("tcp", srv.ListenAddr)
	if err != nil {
		return err
	}
	srv.listener = listener
	srv.ListenAddr = listener.Addr().String()

	// Update the local node record and map the TCP listening port if NAT is configured.
	tcp, isTCP := listener.Addr().(*net.TCPAddr)
	if isTCP {
		srv.localnode.Set(enr.TCP(tcp.Port))
		if tcp.IP.To4() == nil {
			srv.localnode.Set(enr.TCP6(tcp.Port))
		}
		if !tcp.IP.IsLoopback() {
			srv.portMappingRegister <- &portMapping{
				protocol: "TCP",
				name:     "ethereum p2p",
				kind:     portMappingTCP,
				port:     tcp.Port,
			}
		}
	}

	srv.loopWG.Add(1)
	go srv.listenLoop("tcp", listener)
	return nil
}

func (srv *Server) setupQUIC() error {
	rot, err := p2pquic.NewCertRotator(srv.log)
	if err != nil {
		return err
	}

	// Configuring the handshake limits.
	// The remote address is not verified before the TLS handshake.
	//   - check does not record the result, so fake address cannot be used
	//     to block its owner. If it was not fake, it is recorded after
	//     the handshake.
	//   - Fake address requests are stopped by requiring address verification
	//     once all peer slots are in use.
	pending := defaultMaxPendingPeers
	if srv.MaxPendingPeers > 0 {
		pending = srv.MaxPendingPeers
	}
	limits := quicListenerLimits{
		check:      func(ip netip.Addr) error { return srv.checkInboundConnNoRecord(ip, true) },
		maxPeers:   srv.MaxBrowserPeers,
		maxPending: pending,
		maxPerIP:   srv.MaxBrowserPeersPerIP,
	}
	listener, err := newQUICListener(srv.ListenQUICAddr, p2pquic.NewTLSConfig(rot), limits)
	if err != nil {
		return err
	}
	srv.quicListener = listener
	srv.ListenQUICAddr = listener.Addr().String()
	srv.log.Info("QUIC/WebTransport listener enabled", "addr", srv.ListenQUICAddr)

	if udp, ok := listener.Addr().(*net.UDPAddr); ok {
		if err := srv.setupQUICAddr(udp); err != nil {
			return err
		}
	}

	// Enable certificate updates. This is done after setting up the listener
	// so the ENR is not modified when the listener fails.
	rot.Start(srv.localnode)
	srv.quicRotator = rot
	srv.localnode.Set(rot.QHEntry())

	srv.loopWG.Add(1)
	go srv.listenLoop("quic", listener)
	return nil
}

// setupQUICAddr publishes the QUIC port for each address family the listener
// serves and queues an IPv4 NAT mapping when the listener can accept IPv4.
func (srv *Server) setupQUICAddr(udp *net.UDPAddr) error {
	if udp.IP.To4() != nil && !udp.IP.IsUnspecified() {
		conflict, loopback := false, false
		if srv.listener != nil {
			if tcp, ok := srv.listener.Addr().(*net.TCPAddr); ok && !servesIPv4(tcp.IP, udp.IP) {
				conflict = true
				loopback = tcp.IP.IsLoopback()
			}
		}
		if !srv.NoDiscovery {
			discAddr := srv.ListenAddr
			if srv.DiscAddr != "" {
				discAddr = srv.DiscAddr
			}
			if discAddr != "" {
				if addr, err := net.ResolveUDPAddr("udp", discAddr); err == nil && !servesIPv4(addr.IP, udp.IP) {
					conflict = true
					loopback = loopback || addr.IP.IsLoopback()
				}
			}
		}
		if conflict {
			if srv.NAT == nil || loopback || udp.IP.IsLoopback() {
				return fmt.Errorf("QUIC listener address %s conflicts with TCP or discovery listener address", udp.IP)
			}
			// Configured NAT may publish one external IP for both listeners, so
			// keep the TCP/discovery fallback until it does.
		} else {
			// A concrete IPv4 binding is a better fallback than 127.0.0.1; NAT
			// addresses still take precedence over the fallback.
			srv.localnode.SetFallbackIP(udp.IP)
		}
	}
	if udp.IP.To4() != nil || udp.IP.IsUnspecified() {
		srv.localnode.Set(enr.QUIC(udp.Port))
	}
	if udp.IP.To4() == nil {
		if !udp.IP.IsUnspecified() {
			if srv.listener != nil {
				if tcp, ok := srv.listener.Addr().(*net.TCPAddr); ok && !servesIPv6(tcp.IP, udp.IP) {
					return fmt.Errorf("QUIC listener address %s conflicts with TCP listener address %s", udp.IP, tcp.IP)
				}
			}
			if !srv.NoDiscovery {
				discAddr := srv.ListenAddr
				if srv.DiscAddr != "" {
					discAddr = srv.DiscAddr
				}
				if discAddr != "" {
					if addr, err := net.ResolveUDPAddr("udp", discAddr); err == nil && !servesIPv6(addr.IP, udp.IP) {
						return fmt.Errorf("QUIC listener address %s conflicts with discovery listener address %s", udp.IP, addr.IP)
					}
				}
			}
		}
		var advertised net.IP
		hasAdvertised := srv.localnode.Node().Load((*enr.IPv6)(&advertised)) == nil && !advertised.IsUnspecified()
		if hasAdvertised {
			if !udp.IP.IsUnspecified() && !udp.IP.Equal(advertised) {
				return fmt.Errorf("QUIC listener address %s conflicts with configured IPv6 address %s", udp.IP, advertised)
			}
		} else if !udp.IP.IsUnspecified() {
			srv.localnode.SetStaticIP(udp.IP)
		}
		srv.localnode.Set(enr.QUIC6(udp.Port))
	}
	// NAT mappings are IPv4-only, so do not queue one for an IPv6-only listener.
	if (udp.IP.To4() != nil || udp.IP.IsUnspecified()) && !udp.IP.IsLoopback() {
		srv.portMappingRegister <- &portMapping{
			protocol: "UDP",
			name:     "ethereum quic",
			kind:     portMappingQUIC,
			port:     udp.Port,
		}
	}
	return nil
}

// servesIPv4 reports whether a listener bound to bindIP can accept traffic on
// the given IPv4 address.
func servesIPv4(bindIP, ip net.IP) bool {
	if len(bindIP) == 0 {
		return true // empty host is a wildcard bind
	}
	if bindIP.To4() == nil {
		return bindIP.IsUnspecified() // "::" wildcard may be dual-stack
	}
	return bindIP.IsUnspecified() || bindIP.Equal(ip)
}

// servesIPv6 reports whether a listener bound to bindIP can accept traffic on ip.
func servesIPv6(bindIP, ip net.IP) bool {
	if bindIP.To4() != nil {
		return false // IPv4 binding never serves the QUIC IPv6 address
	}
	if len(bindIP) == 0 || bindIP.IsUnspecified() {
		return true // wildcard or empty host covers every local IPv6 address
	}
	return bindIP.Equal(ip)
}

// doPeerOp runs fn on the main loop.
func (srv *Server) doPeerOp(fn peerOpFunc) {
	select {
	case srv.peerOp <- fn:
		<-srv.peerOpDone
	case <-srv.quit:
	}
}

// run is the main loop of the server.
func (srv *Server) run() {
	srv.log.Info("Started P2P networking", "self", srv.localnode.Node().URLv4())
	defer srv.loopWG.Done()
	defer srv.nodedb.Close()
	defer srv.discmix.Close()
	defer srv.dialsched.stop()

	var (
		peers        = make(map[enode.ID]*Peer)
		inboundCount = 0
		browserCount = 0
		browserIPs   = make(map[netip.Addr]int)
		trusted      = make(map[enode.ID]bool, len(srv.TrustedNodes))
		tick         = time.NewTicker(30 * time.Second)
	)
	defer tick.Stop()

	// Put trusted nodes into a map to speed up checks.
	// Trusted peers are loaded on startup or added via AddTrustedPeer RPC.
	for _, n := range srv.TrustedNodes {
		trusted[n.ID()] = true
	}

running:
	for {
		select {
		case <-tick.C:
			// This is just here to ensure the dial scheduler runs occasionally.

		case <-srv.quit:
			// The server was stopped. Run the cleanup logic.
			break running

		case n := <-srv.addtrusted:
			// This channel is used by AddTrustedPeer to add a node
			// to the trusted node set.
			srv.log.Trace("Adding trusted node", "node", n)
			trusted[n.ID()] = true
			if p, ok := peers[n.ID()]; ok {
				p.rw.set(trustedConn, true)
			}

		case n := <-srv.removetrusted:
			// This channel is used by RemoveTrustedPeer to remove a node
			// from the trusted node set.
			srv.log.Trace("Removing trusted node", "node", n)
			delete(trusted, n.ID())
			if p, ok := peers[n.ID()]; ok {
				p.rw.set(trustedConn, false)
			}

		case op := <-srv.peerOp:
			// This channel is used by Peers and PeerCount.
			op(peers)
			srv.peerOpDone <- struct{}{}

		case c := <-srv.checkpointPostHandshake:
			// A connection has passed the encryption handshake so
			// the remote identity is known (but hasn't been verified yet).
			if trusted[c.node.ID()] {
				// Ensure that the trusted flag is set before checking against MaxPeers.
				c.flags |= trustedConn
			}
			// TODO: track in-progress inbound node IDs (pre-Peer) to avoid dialing them.
			c.cont <- srv.postHandshakeChecks(peers, inboundCount, browserCount, browserIPs, c)

		case c := <-srv.checkpointAddPeer:
			// At this point the connection is past the protocol handshake.
			// Its capabilities are known and the remote identity is verified.
			err := srv.addPeerChecks(peers, inboundCount, browserCount, browserIPs, c)
			if err == nil {
				// The handshakes are done and it passed all checks.
				p := srv.launchPeer(c)
				peers[c.node.ID()] = p
				srv.log.Debug("Adding p2p peer", "peercount", len(peers), "id", p.ID(), "conn", c.flags, "addr", p.RemoteAddr(), "name", p.Name())
				srv.dialsched.peerAdded(c)
				if p.Inbound() {
					if c.isBrowser() {
						browserCount++
						if ip := connIP(c); !netutil.AddrIsLAN(ip) {
							browserIPs[ip]++
						}
					} else {
						inboundCount++
					}
					serveSuccessMeter.Mark(1)
					activeInboundPeerGauge.Inc(1)
				} else {
					dialSuccessMeter.Mark(1)
					activeOutboundPeerGauge.Inc(1)
				}
				activePeerGauge.Inc(1)
			}
			c.cont <- err

		case pd := <-srv.delpeer:
			// A peer disconnected.
			d := common.PrettyDuration(mclock.Now() - pd.created)
			delete(peers, pd.ID())
			srv.log.Debug("Removing p2p peer", "peercount", len(peers), "id", pd.ID(), "duration", d, "req", pd.requested, "err", pd.err)
			srv.dialsched.peerRemoved(pd.rw)
			if pd.Inbound() {
				if pd.rw.isBrowser() {
					browserCount--
					if ip := connIP(pd.rw); !netutil.AddrIsLAN(ip) {
						if browserIPs[ip]--; browserIPs[ip] <= 0 {
							delete(browserIPs, ip)
						}
					}
				} else {
					inboundCount--
				}
				activeInboundPeerGauge.Dec(1)
			} else {
				activeOutboundPeerGauge.Dec(1)
			}
			activePeerGauge.Dec(1)
		}
	}

	srv.log.Trace("P2P networking is spinning down")

	// Terminate discovery. If there is a running lookup it will terminate soon.
	if srv.discv4 != nil {
		srv.discv4.Close()
	}
	if srv.discv5 != nil {
		srv.discv5.Close()
	}
	// Disconnect all peers.
	for _, p := range peers {
		p.Disconnect(DiscQuitting)
	}
	// Wait for peers to shut down. Pending connections and tasks are
	// not handled here and will terminate soon-ish because srv.quit
	// is closed.
	for len(peers) > 0 {
		p := <-srv.delpeer
		p.log.Trace("<-delpeer (spindown)")
		delete(peers, p.ID())
		if p.Inbound() {
			activeInboundPeerGauge.Dec(1)
		} else {
			activeOutboundPeerGauge.Dec(1)
		}
		activePeerGauge.Dec(1)
	}
}

// connIP returns the remote IP admitted for a connection.
func connIP(c *conn) netip.Addr {
	return c.admittedIP
}

func (srv *Server) postHandshakeChecks(peers map[enode.ID]*Peer, inboundCount, browserCount int, browserIPs map[netip.Addr]int, c *conn) error {
	// Browsers are limited by a separate MaxBrowserPeers budget and do not count
	// against MaxPeers or MaxInboundConns.
	switch {
	case c.isBrowser() && browserCount >= srv.MaxBrowserPeers:
		return DiscTooManyPeers
	case c.isBrowser() && srv.MaxBrowserPeersPerIP > 0 && perIPBrowserExceeded(c, browserIPs, srv.MaxBrowserPeersPerIP):
		return DiscTooManyPeers
	case !c.isBrowser() && !c.is(trustedConn) && len(peers)-browserCount >= srv.MaxPeers:
		return DiscTooManyPeers
	case !c.isBrowser() && !c.is(trustedConn) && c.is(inboundConn) && inboundCount >= srv.maxInboundConns():
		return DiscTooManyPeers
	case peers[c.node.ID()] != nil:
		return DiscAlreadyConnected
	case c.node.ID() == srv.localnode.ID():
		return DiscSelf
	default:
		return nil
	}
}

// perIPBrowserExceeded reports whether the connection's IP already holds the
// maximum number of browser peers. LAN and loopback addresses are exempt.
func perIPBrowserExceeded(c *conn, browserIPs map[netip.Addr]int, limit int) bool {
	ip := connIP(c)
	return !netutil.AddrIsLAN(ip) && browserIPs[ip] >= limit
}

func (srv *Server) addPeerChecks(peers map[enode.ID]*Peer, inboundCount, browserCount int, browserIPs map[netip.Addr]int, c *conn) error {
	// Drop connections with no matching protocols.
	if len(srv.Protocols) > 0 && countMatchingProtocols(srv.protocolsFor(c), c.caps) == 0 {
		return DiscUselessPeer
	}
	// Repeat the post-handshake checks because the
	// peer set might have changed since those checks were performed.
	return srv.postHandshakeChecks(peers, inboundCount, browserCount, browserIPs, c)
}

// protocolsFor returns the subprotocols a connection may run.
func (srv *Server) protocolsFor(c *conn) []Protocol {
	return filterProtocols(srv.Protocols, c.isBrowser())
}

// listenLoop runs in its own goroutine and accepts
// inbound connections.
func (srv *Server) listenLoop(protocol string, ln net.Listener) {
	srv.log.Debug("Listener up", "protocol", protocol, "addr", ln.Addr())

	// The slots channel limits accepts of new connections.
	tokens := defaultMaxPendingPeers
	if srv.MaxPendingPeers > 0 {
		tokens = srv.MaxPendingPeers
	}
	slots := make(chan struct{}, tokens)
	for i := 0; i < tokens; i++ {
		slots <- struct{}{}
	}

	// Wait for slots to be returned on exit. This ensures all connection goroutines
	// are down before listenLoop returns.
	defer srv.loopWG.Done()
	defer func() {
		for i := 0; i < cap(slots); i++ {
			<-slots
		}
	}()

	for {
		// Wait for a free slot before accepting.
		<-slots

		var (
			fd      net.Conn
			err     error
			lastLog time.Time
		)
		for {
			fd, err = ln.Accept()
			if netutil.IsTemporaryError(err) {
				if time.Since(lastLog) > 1*time.Second {
					srv.log.Debug("Temporary read error", "err", err)
					lastLog = time.Now()
				}
				time.Sleep(time.Millisecond * 200)
				continue
			} else if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					srv.log.Debug("Read error", "err", err)
				}
				slots <- struct{}{}
				return
			}
			break
		}

		remoteIP := netutil.AddrAddr(fd.RemoteAddr())
		if err := srv.checkInboundConn(remoteIP, protocol == "quic"); err != nil {
			srv.log.Debug("Rejected inbound connection", "addr", fd.RemoteAddr(), "err", err)
			if qc, ok := fd.(*p2pquic.Conn); ok {
				qc.CloseWithError(0, "rejected")
			} else {
				fd.Close()
			}
			slots <- struct{}{}
			continue
		}
		if remoteIP.IsValid() {
			// QUIC connections are not metered yet
			if _, isQUIC := fd.(*p2pquic.Conn); !isQUIC {
				fd = newMeteredConn(fd)
			}
			serveMeter.Mark(1)
			srv.log.Trace("Accepted connection", "addr", fd.RemoteAddr())
		}
		go func() {
			srv.setupConnWithIP(fd, inboundConn, nil, remoteIP)
			slots <- struct{}{}
		}()
	}
}

// checkNetRestrict reports whether ip may be used by a connection.
func (srv *Server) checkNetRestrict(ip netip.Addr) error {
	if srv.NetRestrict != nil && !srv.NetRestrict.ContainsAddr(ip) {
		return errors.New("not in netrestrict list")
	}
	return nil
}

// checkInboundConn authorizes and records the address of a new inbound
// connection.
func (srv *Server) checkInboundConn(remoteIP netip.Addr, browser bool) error {
	return srv.checkInboundConnWithRecord(remoteIP, browser, true)
}

// checkInboundConnNoRecord authorizes the address of a new inbound connection
// without recording the attempt. For QUIC this check runs before the TLS
// handshake, where the address may be spoofed.
func (srv *Server) checkInboundConnNoRecord(remoteIP netip.Addr, browser bool) error {
	return srv.checkInboundConnWithRecord(remoteIP, browser, false)
}

func (srv *Server) checkInboundConnWithRecord(remoteIP netip.Addr, browser bool, record bool) error {
	if !remoteIP.IsValid() {
		// This case happens for internal test connections without remote address.
		return nil
	}
	// Reject connections that do not match NetRestrict.
	if err := srv.checkNetRestrict(remoteIP); err != nil {
		return err
	}
	// Reject Internet peers that try too often.
	srv.inboundLock.Lock()
	defer srv.inboundLock.Unlock()
	now := srv.clock.Now()
	srv.inboundHistory.expire(now, nil)
	srv.browserHistory.expire(now, nil)
	if !netutil.AddrIsLAN(remoteIP) {
		if srv.inboundHistory.contains(remoteIP.String()) {
			return errors.New("too many attempts")
		}
		// A browser peer's own violation must not affect TCP admission for
		// other peers behind the same address.
		if browser && srv.browserHistory.contains(remoteIP.String()) {
			return errors.New("browser peer penalized")
		}
	}
	if record {
		srv.inboundHistory.add(remoteIP.String(), now.Add(inboundThrottleTime))
	}
	return nil
}

// penalizeBrowser reports whether a browser peer's disconnect requires a longer
// reconnection cooldown. A reason supplied by the peer is never a locally
// established violation. Ordinary frame read timeouts only end the idle
// connection and are not penalized; an explicitly selected local
// DiscReadTimeout is still a violation. DiscSubprotocolError can also stand for
// generic protocol, transport or internal failures, so it is penalized only
// when the error explicitly carries that input-violation classification.
// Exempting ordinary timeouts is intentional: the per-IP pending cap and read
// timeouts bound how long a stalling source can occupy resources.
func penalizeBrowser(remoteRequested bool, reason DiscReason, err error) bool {
	if remoteRequested {
		return false
	}
	switch reason {
	case DiscProtocolError:
		return true
	case DiscReadTimeout:
		return !isTimeoutError(err)
	case DiscSubprotocolError:
		var explicit DiscReason
		return errors.As(err, &explicit) && explicit == DiscSubprotocolError
	default:
		return false
	}
}

// browserPenalty reports whether a browser peer's disconnect requires the
// reconnection cooldown, including violations recorded before teardown.
func browserPenalty(p *Peer, remoteRequested bool, reason DiscReason, err error) bool {
	if !p.rw.isBrowser() {
		return false
	}
	return p.browserViolation.Load() || penalizeBrowser(remoteRequested, reason, err)
}

// penalizeBrowserIP records a longer reconnection cooldown for a browser peer's
// source IP. Only the QUIC listener consults it. LAN and loopback addresses are
// exempt.
func (srv *Server) penalizeBrowserIP(c *conn) {
	ip := connIP(c) // admitted IP, not the current path
	if !ip.IsValid() || netutil.AddrIsLAN(ip) {
		return
	}
	srv.inboundLock.Lock()
	defer srv.inboundLock.Unlock()
	srv.browserHistory.add(ip.String(), srv.clock.Now().Add(browserInvalidThrottleTime))
}

// SetupConn runs the handshakes and attempts to add the connection
// as a peer. It returns when the connection has been added as a peer
// or the handshakes have failed.
func (srv *Server) SetupConn(fd net.Conn, flags connFlag, dialDest *enode.Node) error {
	return srv.setupConnWithIP(fd, flags, dialDest, netutil.AddrAddr(fd.RemoteAddr()))
}

func (srv *Server) setupConnWithIP(fd net.Conn, flags connFlag, dialDest *enode.Node, admittedIP netip.Addr) error {
	c := &conn{
		fd:         fd,
		flags:      flags,
		cont:       make(chan error),
		admittedIP: admittedIP,
	}
	var dialPub *ecdsa.PublicKey
	if dialDest != nil {
		dialPub = dialDest.Pubkey()
	}
	if qc, ok := fd.(*p2pquic.Conn); ok {
		// Keep the address authorized at accept time for the lifetime of the
		// connection and verify it against NetRestrict.
		if err := srv.checkNetRestrict(c.admittedIP); err != nil {
			qc.CloseWithError(0, "rejected")
			return err
		}
		c.transport = newQUICTransport(qc, filterProtocols(srv.Protocols, true), c.admittedIP)
	} else {
		c.transport = srv.newTransport(fd, dialPub)
	}

	err := srv.setupConn(c, dialDest)
	if err != nil {
		if !c.is(inboundConn) {
			markDialError(err)
		} else {
			markServeError(err)
		}
		c.close(err)
	}
	return err
}

func (srv *Server) setupConn(c *conn, dialDest *enode.Node) error {
	// Prevent leftover pending conns from entering the handshake.
	srv.lock.Lock()
	running := srv.running
	srv.lock.Unlock()
	if !running {
		return errServerStopped
	}

	// If dialing, figure out the remote public key.
	if dialDest != nil {
		dialPubkey := new(ecdsa.PublicKey)
		if err := dialDest.Load((*enode.Secp256k1)(dialPubkey)); err != nil {
			err = fmt.Errorf("%w: dial destination doesn't have a secp256k1 public key", errEncHandshakeError)
			srv.log.Trace("Setting up connection failed", "addr", c.fd.RemoteAddr(), "conn", c.flags, "err", err)
			return err
		}
	}

	// Run the RLPx handshake.
	remoteNode, err := c.doEncHandshake(srv.PrivateKey)
	if err != nil {
		srv.log.Trace("Failed RLPx handshake", "addr", c.fd.RemoteAddr(), "conn", c.flags, "err", err)
		return fmt.Errorf("%w: %w", errEncHandshakeError, err)
	}
	if dialDest != nil {
		c.node = dialDest
	} else {
		c.node = remoteNode
	}
	clog := srv.log.New("id", c.node.ID(), "addr", c.fd.RemoteAddr(), "conn", c.flags)
	// Enforce the peer allowlist/denylist. Outbound dials are already
	// filtered in checkDial; inbound connections only learn the remote ID
	// after the RLPx handshake, so this is their only enforcement point.
	if err := srv.CheckPeerID(c.node.ID()); err != nil {
		clog.Debug("Reject peer", "reason", err)
		if err == errDenylisted {
			return DiscDenylistedPeer
		}
		return DiscNonAllowlistedPeer
	}
	err = srv.checkpoint(c, srv.checkpointPostHandshake)
	if err != nil {
		clog.Trace("Rejected peer", "err", err)
		return err
	}

	// Run the capability negotiation handshake.
	theirHello, err := c.doProtoHandshake(srv.ourHandshake)
	if err != nil {
		clog.Trace("Failed p2p handshake", "err", err)
		return &protoHandshakeError{err: err}
	}
	if theirHello.NodeID != c.node.ID() {
		clog.Error("Wrong devp2p handshake identity", "phsid", theirHello.NodeID)
		return DiscUnexpectedIdentity
	}
	c.caps, c.name = theirHello.Caps, theirHello.Name
	err = srv.checkpoint(c, srv.checkpointAddPeer)
	if err != nil {
		clog.Trace("Rejected peer", "err", err)
		return err
	}

	return nil
}

// checkpoint sends the conn to run, which performs the
// post-handshake checks for the stage (posthandshake, addpeer).
func (srv *Server) checkpoint(c *conn, stage chan<- *conn) error {
	select {
	case stage <- c:
	case <-srv.quit:
		return errServerStopped
	}
	return <-c.cont
}

func (srv *Server) launchPeer(c *conn) *Peer {
	p := newPeer(srv.log, c, srv.protocolsFor(c))
	if srv.EnableMsgEvents {
		// If message events are enabled, pass the peerFeed
		// to the peer.
		p.events = &srv.peerFeed
	}
	go srv.runPeer(p)
	return p
}

// runPeer runs in its own goroutine for each peer.
func (srv *Server) runPeer(p *Peer) {
	if srv.newPeerHook != nil {
		srv.newPeerHook(p)
	}
	srv.peerFeed.Send(&PeerEvent{
		Type:          PeerEventTypeAdd,
		Peer:          p.ID(),
		RemoteAddress: p.RemoteAddr().String(),
		LocalAddress:  p.LocalAddr().String(),
	})

	// Run the per-peer main loop.
	remoteRequested, err, reason := p.run()

	// A browser that disconnects due to an invalid message or a locally
	// recorded violation gets a longer reconnection cooldown on its source IP,
	// applied to QUIC admissions only.
	if browserPenalty(p, remoteRequested, reason, err) {
		srv.penalizeBrowserIP(p.rw)
	}

	// Announce disconnect on the main loop to update the peer set.
	// The main loop waits for existing peers to be sent on srv.delpeer
	// before returning, so this send should not select on srv.quit.
	srv.delpeer <- peerDrop{p, err, remoteRequested}

	// Broadcast peer drop to external subscribers. This needs to be
	// after the send to delpeer so subscribers have a consistent view of
	// the peer set (i.e. Server.Peers() doesn't include the peer when the
	// event is received).
	srv.peerFeed.Send(&PeerEvent{
		Type:          PeerEventTypeDrop,
		Peer:          p.ID(),
		Error:         err.Error(),
		RemoteAddress: p.RemoteAddr().String(),
		LocalAddress:  p.LocalAddr().String(),
	})
}

// NodeInfo represents a short summary of the information known about the host.
type NodeInfo struct {
	ID    string `json:"id"`    // Unique node identifier (also the encryption key)
	Name  string `json:"name"`  // Name of the node, including client type, version, OS, custom data
	Enode string `json:"enode"` // Enode URL for adding this peer from remote peers
	ENR   string `json:"enr"`   // Ethereum Node Record
	IP    string `json:"ip"`    // IP address of the node
	Ports struct {
		Discovery int `json:"discovery"` // UDP listening port for discovery protocol
		Listener  int `json:"listener"`  // TCP listening port for RLPx
	} `json:"ports"`
	ListenAddr string                 `json:"listenAddr"`
	Protocols  map[string]interface{} `json:"protocols"`
}

// NodeInfo gathers and returns a collection of metadata known about the host.
func (srv *Server) NodeInfo() *NodeInfo {
	// Gather and assemble the generic node infos
	node := srv.Self()
	info := &NodeInfo{
		Name:       srv.Name,
		Enode:      node.URLv4(),
		ID:         node.ID().String(),
		IP:         node.IPAddr().String(),
		ListenAddr: srv.ListenAddr,
		Protocols:  make(map[string]interface{}),
	}
	info.Ports.Discovery = node.UDP()
	info.Ports.Listener = node.TCP()
	info.ENR = node.String()

	// Gather all the running protocol infos (only once per protocol type)
	for _, proto := range srv.Protocols {
		if _, ok := info.Protocols[proto.Name]; !ok {
			nodeInfo := interface{}("unknown")
			if query := proto.NodeInfo; query != nil {
				nodeInfo = proto.NodeInfo()
			}
			info.Protocols[proto.Name] = nodeInfo
		}
	}
	return info
}

// PeersInfo returns an array of metadata objects describing connected peers.
func (srv *Server) PeersInfo() []*PeerInfo {
	// Gather all the generic and sub-protocol specific infos
	infos := make([]*PeerInfo, 0, srv.PeerCount())
	for _, peer := range srv.Peers() {
		if peer != nil {
			infos = append(infos, peer.Info())
		}
	}
	// Sort the result array alphabetically by node identifier
	slices.SortFunc(infos, func(a, b *PeerInfo) int {
		return cmp.Compare(a.ID, b.ID)
	})

	return infos
}
