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

package webtx

import (
	"context"
	"crypto/tls"
	"math/big"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/internal/testlog"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/p2p"
	p2pquic "github.com/XinFinOrg/XDPoSChain/p2p/quic"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
	quicgo "github.com/quic-go/quic-go"
	"github.com/quic-go/webtransport-go"
)

func drainTestProtocol(name string, version uint) p2p.Protocol {
	return p2p.Protocol{
		Name:    name,
		Version: version,
		Length:  2,
		Run: func(_ *p2p.Peer, rw p2p.MsgReadWriter) error {
			for {
				msg, err := rw.ReadMsg()
				if err != nil {
					return err
				}
				msg.Discard()
			}
		},
	}
}

func startWebtxServer(t *testing.T, protocols []p2p.Protocol, listenTCP, listenQUIC string, noDial bool) *p2p.Server {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	srv := &p2p.Server{Config: p2p.Config{
		PrivateKey:      key,
		MaxPeers:        10,
		MaxBrowserPeers: 4,
		NoDiscovery:     true,
		NoDial:          noDial,
		ListenAddr:      listenTCP,
		ListenQUICAddr:  listenQUIC,
		Protocols:       protocols,
		Logger:          testlog.Logger(t, log.LevelError),
	}}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	return srv
}

func waitForPeers(t *testing.T, servers ...*p2p.Server) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		ok := true
		for _, srv := range servers {
			if srv.PeerCount() != 1 {
				ok = false
			}
		}
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("peers did not connect: counts %v", peerCounts(servers...))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func peerCounts(servers ...*p2p.Server) []int {
	counts := make([]int, len(servers))
	for i, srv := range servers {
		counts[i] = srv.PeerCount()
	}
	return counts
}

func hasCap(caps []string, want string) bool {
	for _, c := range caps {
		if c == want {
			return true
		}
	}
	return false
}

// TestP2PServerTCPAndBrowserTransport starts a real p2p.Server with both TCP
// and QUIC/WebTransport listeners. A TCP peer advertising eth and webtx must
// not negotiate webtx and must stay connected past txTimeout, while a browser
// connection can negotiate webtx and submit a transaction.
func TestP2PServerTCPAndBrowserTransport(t *testing.T) {
	pool := &stubTxPool{}
	base := NewProtocol(pool)
	var browserRuns atomic.Bool
	proto := base
	proto.Run = func(peer *p2p.Peer, rw p2p.MsgReadWriter) error {
		browserRuns.Store(true)
		return base.Run(peer, rw)
	}
	ethProto := drainTestProtocol("eth", 68)

	server := startWebtxServer(t, []p2p.Protocol{ethProto, proto}, "127.0.0.1:0", "127.0.0.1:0", true)
	defer server.Stop()
	dialer := startWebtxServer(t, []p2p.Protocol{ethProto, proto}, "", "", false)
	defer dialer.Stop()

	dialer.AddPeer(server.Self())
	waitForPeers(t, server, dialer)

	for _, srv := range []*p2p.Server{server, dialer} {
		for _, peer := range srv.Peers() {
			if caps := peer.Info().Caps; hasCap(caps, "webtx/1") {
				t.Fatalf("TCP peer caps = %v, must not include webtx/1", caps)
			}
		}
	}
	if browserRuns.Load() {
		t.Fatal("webtx protocol ran on a TCP connection")
	}

	// A TCP peer must survive beyond webtx's TxSubmit timeout.
	time.Sleep(txTimeout + 250*time.Millisecond)
	if server.PeerCount() != 1 || dialer.PeerCount() != 1 {
		t.Fatalf("TCP peer disconnected after %v: counts %v", txTimeout, peerCounts(server, dialer))
	}
	if browserRuns.Load() {
		t.Fatal("webtx protocol ran on a TCP connection")
	}

	// Browser path: negotiate webtx over WebTransport and submit a transaction.
	key, _ := crypto.GenerateKey()
	signer := types.LatestSignerForChainID(big.NewInt(1))
	tx, err := types.SignTx(types.NewTransaction(0, common.Address{1}, big.NewInt(0), params.TxGas, big.NewInt(1), nil), signer, key)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := dialBrowser(ctx, server.ListenQUICAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var caps []string
	if err := rlp.NewStream(conn, 0).Decode(&caps); err != nil {
		t.Fatal(err)
	}
	if len(caps) != 1 || caps[0] != "webtx/1" {
		t.Fatalf("browser caps = %v, want [webtx/1]", caps)
	}
	conn.SetSnappy(true)

	var packet TxSubmit
	if err := packet.Append(tx); err != nil {
		t.Fatal(err)
	}
	payload, err := rlp.EncodeToBytes(packet)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.WriteFrame(16+txSubmitMsg, payload); err != nil {
		t.Fatal(err)
	}
	code, data, _, err := conn.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if code != 16+txResultMsg {
		t.Fatalf("reply code = %d, want %d", code, 16+txResultMsg)
	}
	var results []TxResult
	if err := rlp.DecodeBytes(data, &results); err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Result != txResultOK {
		t.Fatalf("results = %v, want [%d]", results, txResultOK)
	}
	added := pool.addedTxs()
	if len(added) != 1 || added[0].Hash() != tx.Hash() {
		t.Fatal("browser transaction was not added to the pool")
	}
}

func dialBrowser(ctx context.Context, addr string) (*p2pquic.Conn, error) {
	rot, err := p2pquic.NewCertRotator(log.Root())
	if err != nil {
		return nil, err
	}
	var qconn *quicgo.Conn
	wd := &webtransport.Dialer{
		TLSClientConfig: p2pquic.NewTLSConfig(rot),
		QUICConfig: &quicgo.Config{
			EnableDatagrams:                  true,
			EnableStreamResetPartialDelivery: true,
		},
		DialAddr: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quicgo.Config) (*quicgo.Conn, error) {
			var err error
			qconn, err = quicgo.DialAddrEarly(ctx, addr, tlsCfg, cfg)
			return qconn, err
		},
	}
	hdr := http.Header{}
	hdr.Set("WT-Available-Protocols", `"webtx/1"`)
	_, sess, err := wd.Dial(ctx, "https://"+addr+"/devp2p", hdr)
	if err != nil {
		return nil, err
	}
	str, err := sess.AcceptStream(ctx)
	if err != nil {
		sess.CloseWithError(0, "")
		return nil, err
	}
	return p2pquic.NewConn(qconn, sess, str, []string{"webtx/1"}), nil
}
