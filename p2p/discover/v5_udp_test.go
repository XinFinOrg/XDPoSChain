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

package discover

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common/mclock"
	"github.com/XinFinOrg/XDPoSChain/internal/testlog"
	"github.com/XinFinOrg/XDPoSChain/internal/testshort"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/p2p/discover/v4wire"
	"github.com/XinFinOrg/XDPoSChain/p2p/discover/v5wire"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
	"github.com/XinFinOrg/XDPoSChain/p2p/enr"
	"github.com/XinFinOrg/XDPoSChain/p2p/netutil"
	"github.com/XinFinOrg/XDPoSChain/rlp"
	"github.com/stretchr/testify/require"
)

// Real sockets, real crypto: this test checks end-to-end connectivity for UDPv5.
func TestUDPv5_lookupE2E(t *testing.T) {
	t.Parallel()

	const N = 5
	var nodes []*UDPv5
	for i := 0; i < N; i++ {
		var cfg Config
		if len(nodes) > 0 {
			bn := nodes[0].Self()
			cfg.Bootnodes = []*enode.Node{bn}
		}
		node := startLocalhostV5(t, cfg)
		nodes = append(nodes, node)
		defer node.Close()
	}
	// Wait for initial discovery to finish so handshakes between nodes have
	// completed before marking table entries live.
	for _, n := range nodes {
		<-n.tab.initDone
	}
	// Mark known table entries live so FINDNODE returns them without waiting
	// for the periodic revalidation loop.
	for _, n := range nodes {
		n.tab.mutex.Lock()
		for _, b := range n.tab.buckets {
			for _, entry := range b.entries {
				entry.livenessChecks = 1
				entry.isValidatedLive = true
			}
		}
		n.tab.mutex.Unlock()
	}
	last := nodes[N-1]
	target := nodes[rand.Intn(N-2)].Self()

	// Do lookups until the target is discovered.
	var results []*enode.Node
	deadline := time.Now().Add(3 * time.Second)
	for {
		results = last.Lookup(target.ID())
		found := false
		for _, n := range results {
			if n.ID() == target.ID() {
				found = true
				break
			}
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("lookup failed to discover target %v, got %d nodes", target.ID(), len(results))
		}
		time.Sleep(50 * time.Millisecond)
	}

	if !sort.SliceIsSorted(results, func(i, j int) bool {
		return enode.DistCmp(target.ID(), results[i].ID(), results[j].ID()) < 0
	}) {
		t.Fatalf("lookup returned nodes out of distance order")
	}
}

func startLocalhostV5(t *testing.T, cfg Config) *UDPv5 {
	cfg.PrivateKey = newkey()
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	ln := enode.NewLocalNode(db, cfg.PrivateKey)

	// Prefix logs with node ID.
	lprefix := fmt.Sprintf("(%s)", ln.ID().TerminalString())
	cfg.Log = testlog.Logger(t, log.LevelTrace).With("node-id", lprefix)

	// Listen.
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IP{127, 0, 0, 1}})
	if err != nil {
		t.Fatal(err)
	}
	realaddr := socket.LocalAddr().(*net.UDPAddr)
	ln.SetStaticIP(realaddr.IP)
	ln.SetFallbackUDP(realaddr.Port)
	udp, err := ListenV5(socket, ln, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return udp
}

// This test checks that incoming PING calls are handled correctly.
func TestUDPv5_pingHandling(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	test.packetIn(&v5wire.Ping{ReqID: []byte("foo")})
	test.waitPacketOut(func(p *v5wire.Pong, addr *net.UDPAddr, _ v5wire.Nonce) {
		if !bytes.Equal(p.ReqID, []byte("foo")) {
			t.Error("wrong request ID in response:", p.ReqID)
		}
		if p.ENRSeq != test.table.self().Seq() {
			t.Error("wrong ENR sequence number in response:", p.ENRSeq)
		}
	})
}

// This test checks that incoming 'unknown' packets trigger the handshake.
func TestUDPv5_unknownPacket(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	nonce := v5wire.Nonce{1, 2, 3}
	check := func(p *v5wire.Whoareyou, wantSeq uint64) {
		t.Helper()
		if p.Nonce != nonce {
			t.Error("wrong nonce in WHOAREYOU:", p.Nonce, nonce)
		}
		if p.IDNonce == ([16]byte{}) {
			t.Error("all zero ID nonce")
		}
		if p.RecordSeq != wantSeq {
			t.Errorf("wrong record seq %d in WHOAREYOU, want %d", p.RecordSeq, wantSeq)
		}
	}

	// Unknown packet from unknown node.
	test.packetIn(&v5wire.Unknown{Nonce: nonce})
	test.waitPacketOut(func(p *v5wire.Whoareyou, addr *net.UDPAddr, _ v5wire.Nonce) {
		check(p, 0)
	})
}

func TestUDPv5_unknownPacketKnownNode(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	nonce := v5wire.Nonce{1, 2, 3}
	check := func(p *v5wire.Whoareyou, wantSeq uint64) {
		t.Helper()
		if p.Nonce != nonce {
			t.Error("wrong nonce in WHOAREYOU:", p.Nonce, nonce)
		}
		if p.IDNonce == ([16]byte{}) {
			t.Error("all zero ID nonce")
		}
		if p.RecordSeq != wantSeq {
			t.Errorf("wrong record seq %d in WHOAREYOU, want %d", p.RecordSeq, wantSeq)
		}
	}

	// Make node known.
	n := test.getNode(test.remotekey, test.remoteaddr).Node()
	test.table.addFoundNode(wrapNode(n))

	test.packetIn(&v5wire.Unknown{Nonce: nonce})
	test.waitPacketOut(func(p *v5wire.Whoareyou, addr *net.UDPAddr, _ v5wire.Nonce) {
		check(p, n.Seq())
	})
}

// This test checks that, when multiple 'unknown' packets are received during a handshake,
// the node sticks to the first handshake attempt.
func TestUDPv5_handshakeRepeatChallenge(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	nonce1 := v5wire.Nonce{1}
	nonce2 := v5wire.Nonce{2}
	nonce3 := v5wire.Nonce{3}
	var firstAuthTag *v5wire.Nonce
	check := func(p *v5wire.Whoareyou, authTag, wantNonce v5wire.Nonce) {
		t.Helper()
		if p.Nonce != wantNonce {
			t.Error("wrong nonce in WHOAREYOU:", p.Nonce, "want:", wantNonce)
		}
		if firstAuthTag == nil {
			firstAuthTag = &authTag
		} else if authTag != *firstAuthTag {
			t.Error("wrong auth tag in WHOAREYOU header:", authTag, "want:", *firstAuthTag)
		}
	}

	// Unknown packet from unknown node.
	test.packetIn(&v5wire.Unknown{Nonce: nonce1})
	test.waitPacketOut(func(p *v5wire.Whoareyou, addr *net.UDPAddr, authTag v5wire.Nonce) {
		check(p, authTag, nonce1)
	})

	// Second unknown packet. Here we expect the response to reference the
	// first unknown packet.
	test.packetIn(&v5wire.Unknown{Nonce: nonce2})
	test.waitPacketOut(func(p *v5wire.Whoareyou, addr *net.UDPAddr, authTag v5wire.Nonce) {
		check(p, authTag, nonce1)
	})
	// Third unknown packet. This should still return the first nonce.
	test.packetIn(&v5wire.Unknown{Nonce: nonce3})
	test.waitPacketOut(func(p *v5wire.Whoareyou, addr *net.UDPAddr, authTag v5wire.Nonce) {
		check(p, authTag, nonce1)
	})
}

// This test checks that invalid discv5 packets are forwarded to the Unhandled
// channel without blocking and that the forwarded packet keeps its bytes.
func TestUDPv5_unhandledPacket(t *testing.T) {
	key := newkey()
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ln := enode.NewLocalNode(db, key)
	udp := &UDPv5{
		localNode: ln,
		codec:     v5wire.NewCodec(ln, key, mclock.System{}, nil),
	}
	addr := &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 30303}

	// A full Unhandled channel without a receiver must not block dispatch.
	full := make(chan ReadPacket, 1)
	full <- ReadPacket{}
	udp.unhandled = full
	if err := udp.handlePacket([]byte{0x00}, addr); err != nil {
		t.Fatalf("handlePacket error with full unhandled channel: %v", err)
	}

	// The forwarded packet must retain its original bytes after the input buffer changes.
	unhandled := make(chan ReadPacket, 1)
	udp.unhandled = unhandled
	raw := []byte{0x01, 0x02, 0x03}
	if err := udp.handlePacket(raw, addr); err != nil {
		t.Fatalf("handlePacket error for invalid packet: %v", err)
	}
	clear(raw)
	select {
	case packet := <-unhandled:
		if !bytes.Equal(packet.Data, []byte{0x01, 0x02, 0x03}) {
			t.Fatalf("forwarded packet data = %x, want 010203", packet.Data)
		}
		if packet.Addr != addr {
			t.Fatalf("forwarded packet addr = %v, want %v", packet.Addr, addr)
		}
	default:
		t.Fatal("invalid packet was not forwarded to the Unhandled channel")
	}

	// A full-length packet with a protocol ID mismatch reaches header unmasking.
	customID := [6]byte{'x', 'd', 'c', '5', 't', 's'}
	other := v5wire.NewCodec(ln, key, mclock.System{}, &customID)
	long, _, err := other.Encode(ln.ID(), addr.String(), &v5wire.Findnode{}, nil)
	if err != nil {
		t.Fatalf("encode packet error: %v", err)
	}
	if len(long) < 63 {
		t.Fatalf("test packet too short for header unmasking: %d bytes", len(long))
	}
	original := bytes.Clone(long)
	unhandled = make(chan ReadPacket, 1)
	udp.unhandled = unhandled
	if err := udp.handlePacket(long, addr); err != nil {
		t.Fatalf("handlePacket error for mismatched protocol ID: %v", err)
	}
	if !bytes.Equal(long, original) {
		t.Fatalf("Decode modified its input: got %x, want %x", long, original)
	}
	select {
	case packet := <-unhandled:
		if !bytes.Equal(packet.Data, original) {
			t.Fatalf("forwarded packet data = %x, want %x", packet.Data, original)
		}
	default:
		t.Fatal("mismatched protocol ID packet was not forwarded to the Unhandled channel")
	}
}

// This test checks that incoming FINDNODE calls are handled correctly.
func TestUDPv5_findnodeHandling(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	// Create test nodes and insert them into the table.
	nodes253 := nodesAtDistance(test.table.self().ID(), 253, 16)
	nodes249 := nodesAtDistance(test.table.self().ID(), 249, 4)
	nodes248 := nodesAtDistance(test.table.self().ID(), 248, 10)
	fillTable(test.table, wrapNodes(nodes253), true)
	fillTable(test.table, wrapNodes(nodes249), true)
	fillTable(test.table, wrapNodes(nodes248), true)

	// Requesting with distance zero should return the node's own record.
	test.packetIn(&v5wire.Findnode{ReqID: []byte{0}, Distances: []uint{0}})
	test.expectNodes([]byte{0}, 1, []*enode.Node{test.udp.Self()})

	// Requesting with distance > 256 shouldn't crash.
	test.packetIn(&v5wire.Findnode{ReqID: []byte{1}, Distances: []uint{4234098}})
	test.expectNodes([]byte{1}, 1, nil)

	// Requesting with empty distance list shouldn't crash either.
	test.packetIn(&v5wire.Findnode{ReqID: []byte{2}, Distances: []uint{}})
	test.expectNodes([]byte{2}, 1, nil)

	// This request gets no nodes because the corresponding bucket is empty.
	test.packetIn(&v5wire.Findnode{ReqID: []byte{3}, Distances: []uint{254}})
	test.expectNodes([]byte{3}, 1, nil)

	// This request gets all the distance-253 nodes.
	test.packetIn(&v5wire.Findnode{ReqID: []byte{4}, Distances: []uint{253}})
	test.expectNodes([]byte{4}, 2, nodes253)

	// This request gets all the distance-249 nodes and some more at 248 because
	// the bucket at 249 is not full.
	test.packetIn(&v5wire.Findnode{ReqID: []byte{5}, Distances: []uint{249, 248}})
	var nodes []*enode.Node
	nodes = append(nodes, nodes249...)
	nodes = append(nodes, nodes248[:10]...)
	test.expectNodes([]byte{5}, 1, nodes)

	// Nodes that have not passed a liveness check must not be returned.
	deadNode := nodesAtDistance(test.table.self().ID(), 252, 1)[0]
	fillTable(test.table, []*node{wrapNode(deadNode)}, false)
	test.packetIn(&v5wire.Findnode{ReqID: []byte{6}, Distances: []uint{252}})
	test.expectNodes([]byte{6}, 1, nil)
}

func (test *udpV5Test) expectNodes(wantReqID []byte, wantTotal uint8, wantNodes []*enode.Node) {
	nodeSet := make(map[enode.ID]*enr.Record, len(wantNodes))
	for _, n := range wantNodes {
		nodeSet[n.ID()] = n.Record()
	}

	for {
		test.waitPacketOut(func(p *v5wire.Nodes, addr *net.UDPAddr, _ v5wire.Nonce) {
			if !bytes.Equal(p.ReqID, wantReqID) {
				test.t.Fatalf("wrong request ID %v in response, want %v", p.ReqID, wantReqID)
			}
			if p.RespCount != wantTotal {
				test.t.Fatalf("wrong total response count %d, want %d", p.RespCount, wantTotal)
			}
			for _, record := range p.Nodes {
				n, _ := enode.New(enode.ValidSchemesForTesting, record)
				want := nodeSet[n.ID()]
				if want == nil {
					test.t.Fatalf("unexpected node in response: %v", n)
				}
				if !reflect.DeepEqual(record, want) {
					test.t.Fatalf("wrong record in response: %v", n)
				}
				delete(nodeSet, n.ID())
			}
		})
		if len(nodeSet) == 0 {
			return
		}
	}
}

// This test checks that packNodes splits the response into multiple packets
// based on the encoded record size and fills a packet up to the size limit.
func TestUDPv5_packNodes(t *testing.T) {
	t.Parallel()

	const (
		sizeLimit = 1000 // mirrors the limit in packNodes
		small     = sizeLimit - 3*enr.SizeLimit
	)
	reqid := []byte{1}

	// Three full-size records plus a small one exactly fill the first packet,
	// which also holds more than three records. The last record must start a
	// new packet.
	nodes := []*enode.Node{
		nodeWithRecordSize(t, enode.ID{1}, enr.SizeLimit),
		nodeWithRecordSize(t, enode.ID{2}, enr.SizeLimit),
		nodeWithRecordSize(t, enode.ID{3}, enr.SizeLimit),
		nodeWithRecordSize(t, enode.ID{4}, small),
		nodeWithRecordSize(t, enode.ID{5}, small),
	}
	resp := packNodes(reqid, nodes)
	if len(resp) != 2 {
		t.Fatalf("wrong number of response packets %d, want 2", len(resp))
	}
	if want := []int{4, 1}; len(resp[0].Nodes) != want[0] || len(resp[1].Nodes) != want[1] {
		t.Fatalf("wrong nodes per packet [%d %d], want %d", len(resp[0].Nodes), len(resp[1].Nodes), want)
	}
	for i, p := range resp {
		if !bytes.Equal(p.ReqID, reqid) {
			t.Errorf("packet %d has wrong request ID %v, want %v", i, p.ReqID, reqid)
		}
		if p.RespCount != uint8(len(resp)) {
			t.Errorf("packet %d has wrong total %d, want %d", i, p.RespCount, len(resp))
		}
	}
}

// nodeWithRecordSize creates a node whose ENR record encodes to exactly size bytes.
func nodeWithRecordSize(t *testing.T, id enode.ID, size uint64) *enode.Node {
	t.Helper()

	// SignNull panics once the record grows past enr.SizeLimit, which happens while
	// searching for a size the RLP headers skip over. Turn that panic into a failure.
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("can't create record of size %d: %v", size, r)
		}
	}()

	for padding := 0; padding < int(size); padding++ {
		var r enr.Record
		r.Set(enr.IP{10, 0, 0, 1})
		r.Set(enr.WithEntry("padding", make([]byte, padding)))
		n := enode.SignNull(&r, id)
		if n.Record().Size() == size {
			return n
		}
	}
	t.Fatalf("can't create record of size %d", size)
	return nil
}

// This test checks that outgoing PING calls work.
func TestUDPv5_pingCall(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	remote := test.getNode(test.remotekey, test.remoteaddr).Node()
	done := make(chan error, 1)

	// This ping times out.
	go func() {
		_, err := test.udp.ping(remote)
		done <- err
	}()
	test.waitPacketOut(func(p *v5wire.Ping, addr *net.UDPAddr, _ v5wire.Nonce) {})
	if err := <-done; err != errTimeout {
		t.Fatalf("want errTimeout, got %q", err)
	}

	// This ping works.
	go func() {
		_, err := test.udp.ping(remote)
		done <- err
	}()
	test.waitPacketOut(func(p *v5wire.Ping, addr *net.UDPAddr, _ v5wire.Nonce) {
		test.packetInFrom(test.remotekey, test.remoteaddr, &v5wire.Pong{ReqID: p.ReqID})
	})
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// This ping gets a reply from the wrong endpoint.
	go func() {
		_, err := test.udp.ping(remote)
		done <- err
	}()
	test.waitPacketOut(func(p *v5wire.Ping, addr *net.UDPAddr, _ v5wire.Nonce) {
		wrongAddr := &net.UDPAddr{IP: net.IP{33, 44, 55, 22}, Port: 10101}
		test.packetInFrom(test.remotekey, wrongAddr, &v5wire.Pong{ReqID: p.ReqID})
	})
	if err := <-done; err != errTimeout {
		t.Fatalf("want errTimeout for reply from wrong IP, got %q", err)
	}
}

// This test checks that outgoing FINDNODE calls work and multiple NODES
// replies are aggregated.
func TestUDPv5_findnodeCall(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()
	test := newUDPV5Test(t)
	defer test.close()

	// Launch the request:
	var (
		distances = []uint{230}
		remote    = test.getNode(test.remotekey, test.remoteaddr).Node()
		nodes     = nodesAtDistance(remote.ID(), int(distances[0]), 8)
		done      = make(chan error, 1)
		response  []*enode.Node
	)
	go func() {
		var err error
		response, err = test.udp.findnode(remote, distances)
		done <- err
	}()

	// Serve the responses:
	test.waitPacketOut(func(p *v5wire.Findnode, addr *net.UDPAddr, _ v5wire.Nonce) {
		if !reflect.DeepEqual(p.Distances, distances) {
			t.Fatalf("wrong distances in request: %v", p.Distances)
		}
		test.packetIn(&v5wire.Nodes{
			ReqID:     p.ReqID,
			RespCount: 2,
			Nodes:     nodesToRecords(nodes[:4]),
		})
		test.packetIn(&v5wire.Nodes{
			ReqID:     p.ReqID,
			RespCount: 2,
			Nodes:     nodesToRecords(nodes[4:]),
		})
	})

	// Check results:
	if err := <-done; err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(response, nodes) {
		t.Fatalf("wrong nodes in response")
	}
}

func TestUDPv5_requestENRWithoutAddress(t *testing.T) {
	testshort.Skip(t)
	test := newUDPV5Test(t)
	defer test.close()

	test.pipe.mu.Lock()
	queued := len(test.pipe.queue)
	test.pipe.mu.Unlock()

	node := enode.NewV4(&newkey().PublicKey, nil, 30303, 30303).WithHostname("bootnode.example")
	if _, err := test.udp.RequestENR(node); !errors.Is(err, errNoAddress) {
		t.Fatalf("RequestENR error: have %v, want %v", err, errNoAddress)
	}

	test.pipe.mu.Lock()
	sent := len(test.pipe.queue) - queued
	test.pipe.mu.Unlock()
	if sent != 0 {
		t.Fatalf("%d packets were sent to a node without an address", sent)
	}
}

// BadIdentityScheme mocks an identity scheme not supported by the test node.
type BadIdentityScheme struct{}

func (s BadIdentityScheme) Verify(r *enr.Record, sig []byte) error { return nil }
func (s BadIdentityScheme) NodeAddr(r *enr.Record) []byte {
	var id enode.ID
	r.Load(enr.WithEntry("badaddr", &id))
	return id[:]
}

// This test covers invalid NODES responses for the FINDNODE call in a single table-driven test.
func TestUDPv5_findnodeCall_InvalidNodes(t *testing.T) {
	t.Parallel()
	test := newUDPV5Test(t)
	defer test.close()

	// Build a v4 record with an empty signature, a valid endpoint and the
	// requested distance matching its ID.
	var signedV4 enr.Record
	signedV4.Set(enr.IP(intIP(1)))
	signedV4.Set(enr.UDP(30303))
	if err := enode.SignV4(&signedV4, test.localkey); err != nil {
		t.Fatal(err)
	}
	raw, err := rlp.EncodeToBytes(&signedV4)
	if err != nil {
		t.Fatal(err)
	}
	var elems []rlp.RawValue
	if err := rlp.DecodeBytes(raw, &elems); err != nil {
		t.Fatal(err)
	}
	emptySig, err := rlp.EncodeToBytes([]byte{})
	if err != nil {
		t.Fatal(err)
	}
	elems[0] = emptySig
	raw, err = rlp.EncodeToBytes(elems)
	if err != nil {
		t.Fatal(err)
	}
	var unsignedV4 enr.Record
	if err := rlp.DecodeBytes(raw, &unsignedV4); err != nil {
		t.Fatal(err)
	}

	remote := test.getNode(test.remotekey, test.remoteaddr).Node()
	for i, tt := range []struct {
		name     string
		ip       enr.Entry
		port     enr.Entry
		sign     func(r *enr.Record, id enode.ID) *enode.Node
		record   *enr.Record
		distance int
	}{
		{
			name: "invalid ip (unspecified 0.0.0.0)",
			ip:   enr.IP(net.IPv4zero),
		},
		{
			name: "invalid udp port (<=1024)",
			port: enr.UDP(1024),
		},
		{
			name: "invalid record, unsupported identity scheme",
			sign: func(r *enr.Record, id enode.ID) *enode.Node {
				r.Set(enr.ID("bad"))
				r.Set(enr.WithEntry("badaddr", id))
				r.SetSig(BadIdentityScheme{}, []byte{})
				n, _ := enode.New(BadIdentityScheme{}, r)
				return n
			},
		},
		{
			name:     "invalid record, empty v4 signature",
			record:   &unsignedV4,
			distance: enode.LogDist(remote.ID(), enode.PubkeyToIDV4(&test.localkey.PublicKey)),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Build ENR node for test.
			var (
				distance = 230
				id       = idAtDistance(remote.ID(), distance)
				r        enr.Record
			)
			if tt.record != nil {
				distance = tt.distance
				r = *tt.record
			} else {
				r.Set(enr.IP(intIP(i)))
				if tt.ip != nil {
					r.Set(tt.ip)
				}
				r.Set(enr.UDP(30303))
				if tt.port != nil {
					r.Set(tt.port)
				}
				r = *enode.SignNull(&r, id).Record()
				if tt.sign != nil {
					r = *tt.sign(&r, id).Record()
				}
			}

			// Launch findnode request.
			var (
				done = make(chan error, 1)
				got  []*enode.Node
			)
			go func() {
				var err error
				got, err = test.udp.findnode(remote, []uint{uint(distance)})
				done <- err
			}()

			// Handle request.
			test.waitPacketOut(func(p *v5wire.Findnode, _ *net.UDPAddr, _ v5wire.Nonce) {
				test.packetIn(&v5wire.Nodes{ReqID: p.ReqID, RespCount: 1, Nodes: []*enr.Record{&r}})
			})
			if err := <-done; err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != 0 {
				t.Fatalf("expected 0 nodes, got %d", len(got))
			}
		})
	}
}

// This test checks that pending calls are re-sent when a handshake happens.
func TestUDPv5_callResend(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()
	test := newUDPV5Test(t)
	defer test.close()

	remote := test.getNode(test.remotekey, test.remoteaddr).Node()
	done := make(chan error, 2)
	go func() {
		_, err := test.udp.ping(remote)
		done <- err
	}()
	go func() {
		_, err := test.udp.ping(remote)
		done <- err
	}()

	// Ping answered by WHOAREYOU.
	test.waitPacketOut(func(p *v5wire.Ping, addr *net.UDPAddr, nonce v5wire.Nonce) {
		test.packetIn(&v5wire.Whoareyou{Nonce: nonce})
	})
	// Ping should be re-sent.
	test.waitPacketOut(func(p *v5wire.Ping, addr *net.UDPAddr, _ v5wire.Nonce) {
		test.packetIn(&v5wire.Pong{ReqID: p.ReqID})
	})
	// Answer the other ping.
	test.waitPacketOut(func(p *v5wire.Ping, addr *net.UDPAddr, _ v5wire.Nonce) {
		test.packetIn(&v5wire.Pong{ReqID: p.ReqID})
	})
	if err := <-done; err != nil {
		t.Fatalf("unexpected ping error: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("unexpected ping error: %v", err)
	}
}

// This test ensures we don't allow multiple rounds of WHOAREYOU for a single call.
func TestUDPv5_multipleHandshakeRounds(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	remote := test.getNode(test.remotekey, test.remoteaddr).Node()
	done := make(chan error, 1)
	go func() {
		_, err := test.udp.ping(remote)
		done <- err
	}()

	// Ping answered by WHOAREYOU.
	test.waitPacketOut(func(p *v5wire.Ping, addr *net.UDPAddr, nonce v5wire.Nonce) {
		test.packetIn(&v5wire.Whoareyou{Nonce: nonce})
	})
	// Ping answered by WHOAREYOU again.
	test.waitPacketOut(func(p *v5wire.Ping, addr *net.UDPAddr, nonce v5wire.Nonce) {
		test.packetIn(&v5wire.Whoareyou{Nonce: nonce})
	})
	if err := <-done; err != errTimeout {
		t.Fatalf("unexpected ping error: %q", err)
	}
}

// This test checks that calls with n replies may take up to n * respTimeout.
func TestUDPv5_callTimeoutReset(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	// Launch the request:
	var (
		distance = uint(230)
		remote   = test.getNode(test.remotekey, test.remoteaddr).Node()
		nodes    = nodesAtDistance(remote.ID(), int(distance), 8)
		done     = make(chan error, 1)
	)
	go func() {
		_, err := test.udp.findnode(remote, []uint{distance})
		done <- err
	}()

	// Serve two responses, slowly.
	test.waitPacketOut(func(p *v5wire.Findnode, addr *net.UDPAddr, _ v5wire.Nonce) {
		time.Sleep(respTimeout - 50*time.Millisecond)
		test.packetIn(&v5wire.Nodes{
			ReqID:     p.ReqID,
			RespCount: 2,
			Nodes:     nodesToRecords(nodes[:4]),
		})

		time.Sleep(respTimeout - 50*time.Millisecond)
		test.packetIn(&v5wire.Nodes{
			ReqID:     p.ReqID,
			RespCount: 2,
			Nodes:     nodesToRecords(nodes[4:]),
		})
	})
	if err := <-done; err != nil {
		t.Fatalf("unexpected error: %q", err)
	}
}

// This test checks that TALKREQ calls the registered handler function.
func TestUDPv5_talkHandling(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()
	test := newUDPV5Test(t)
	defer test.close()

	var recvMessage []byte
	test.udp.RegisterTalkHandler("test", func(id enode.ID, addr *net.UDPAddr, message []byte) []byte {
		recvMessage = message
		return []byte("test response")
	})

	// Successful case:
	test.packetIn(&v5wire.TalkRequest{
		ReqID:    []byte("foo"),
		Protocol: "test",
		Message:  []byte("test request"),
	})
	test.waitPacketOut(func(p *v5wire.TalkResponse, addr *net.UDPAddr, _ v5wire.Nonce) {
		if !bytes.Equal(p.ReqID, []byte("foo")) {
			t.Error("wrong request ID in response:", p.ReqID)
		}
		if string(p.Message) != "test response" {
			t.Errorf("wrong talk response message: %q", p.Message)
		}
		if string(recvMessage) != "test request" {
			t.Errorf("wrong message received in handler: %q", recvMessage)
		}
	})

	// Check that empty response is returned for unregistered protocols.
	recvMessage = nil
	test.packetIn(&v5wire.TalkRequest{
		ReqID:    []byte("2"),
		Protocol: "wrong",
		Message:  []byte("test request"),
	})
	test.waitPacketOut(func(p *v5wire.TalkResponse, addr *net.UDPAddr, _ v5wire.Nonce) {
		if !bytes.Equal(p.ReqID, []byte("2")) {
			t.Error("wrong request ID in response:", p.ReqID)
		}
		if string(p.Message) != "" {
			t.Errorf("wrong talk response message: %q", p.Message)
		}
		if recvMessage != nil {
			t.Errorf("handler was called for wrong protocol: %q", recvMessage)
		}
	})

	// Check that empty response is returned for protocols with a nil handler.
	test.udp.RegisterTalkHandler("nil", nil)
	test.packetIn(&v5wire.TalkRequest{
		ReqID:    []byte("3"),
		Protocol: "nil",
		Message:  []byte("test request"),
	})
	test.waitPacketOut(func(p *v5wire.TalkResponse, addr *net.UDPAddr, _ v5wire.Nonce) {
		if !bytes.Equal(p.ReqID, []byte("3")) {
			t.Error("wrong request ID in response:", p.ReqID)
		}
		if string(p.Message) != "" {
			t.Errorf("wrong talk response message: %q", p.Message)
		}
	})
}

// This test checks that outgoing TALKREQ calls work.
func TestUDPv5_talkRequest(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	remote := test.getNode(test.remotekey, test.remoteaddr).Node()
	done := make(chan error, 1)

	// This request times out.
	go func() {
		_, err := test.udp.TalkRequest(remote, "test", []byte("test request"))
		done <- err
	}()
	test.waitPacketOut(func(p *v5wire.TalkRequest, addr *net.UDPAddr, _ v5wire.Nonce) {})
	if err := <-done; err != errTimeout {
		t.Fatalf("want errTimeout, got %q", err)
	}

	// This request works.
	go func() {
		_, err := test.udp.TalkRequest(remote, "test", []byte("test request"))
		done <- err
	}()
	test.waitPacketOut(func(p *v5wire.TalkRequest, addr *net.UDPAddr, _ v5wire.Nonce) {
		if p.Protocol != "test" {
			t.Errorf("wrong protocol ID in talk request: %q", p.Protocol)
		}
		if string(p.Message) != "test request" {
			t.Errorf("wrong message talk request: %q", p.Message)
		}
		test.packetInFrom(test.remotekey, test.remoteaddr, &v5wire.TalkResponse{
			ReqID:   p.ReqID,
			Message: []byte("test response"),
		})
	})
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// Also check requesting without ENR.
	go func() {
		_, err := test.udp.TalkRequestToID(remote.ID(), test.remoteaddr, "test", []byte("test request 2"))
		done <- err
	}()
	test.waitPacketOut(func(p *v5wire.TalkRequest, addr *net.UDPAddr, _ v5wire.Nonce) {
		if p.Protocol != "test" {
			t.Errorf("wrong protocol ID in talk request: %q", p.Protocol)
		}
		if string(p.Message) != "test request 2" {
			t.Errorf("wrong message talk request: %q", p.Message)
		}
		test.packetInFrom(test.remotekey, test.remoteaddr, &v5wire.TalkResponse{
			ReqID:   p.ReqID,
			Message: []byte("test response 2"),
		})
	})
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// This test checks that TalkRequestToID reuses an established session.
func TestUDPv5_talkRequestToIDWithSession(t *testing.T) {
	t.Parallel()

	server := startLocalhostV5(t, Config{})
	defer server.Close()
	client := startLocalhostV5(t, Config{})
	defer client.Close()

	client.RegisterTalkHandler("test", func(id enode.ID, addr *net.UDPAddr, message []byte) []byte {
		return append([]byte("callback: "), message...)
	})

	callbacks := make(chan string, 2)
	server.RegisterTalkHandler("test", func(id enode.ID, addr *net.UDPAddr, message []byte) []byte {
		reply, err := server.TalkRequestToID(id, addr, "test", []byte("callback"))
		if err != nil {
			t.Error(err)
		} else {
			callbacks <- string(reply)
		}
		return append([]byte("echo: "), message...)
	})

	expectCallback := func(want string) {
		t.Helper()
		select {
		case got := <-callbacks:
			if got != want {
				t.Fatalf("wrong callback reply: %q, want %q", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no callback reply")
		}
	}

	// Establish the session using the server's node record.
	reply, err := client.TalkRequest(server.Self(), "test", []byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	if string(reply) != "echo: first" {
		t.Fatalf("wrong first talk response: %q", reply)
	}
	expectCallback("callback: callback")

	// Send a second request by ID and address only.
	addr := &net.UDPAddr{IP: server.Self().IP(), Port: server.Self().UDP()}
	reply, err = client.TalkRequestToID(server.Self().ID(), addr, "test", []byte("second"))
	if err != nil {
		t.Fatal(err)
	}
	if string(reply) != "echo: second" {
		t.Fatalf("wrong second talk response: %q", reply)
	}
	expectCallback("callback: callback")
}

// This test checks that TalkRequestToID fails without sending when no session exists.
func TestUDPv5_talkRequestToIDWithoutSession(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	remote := test.getNode(test.remotekey, test.remoteaddr).Node()
	_, err := test.udp.TalkRequestToID(remote.ID(), test.remoteaddr, "test", []byte("request"))
	if !errors.Is(err, ErrNoSession) {
		t.Fatalf("TalkRequestToID without session error = %v, want ErrNoSession", err)
	}
	// The failed call must not leave the per-node call slot occupied: a second
	// request should fail with the same error instead of timing out.
	_, err = test.udp.TalkRequestToID(remote.ID(), test.remoteaddr, "test", []byte("request 2"))
	if !errors.Is(err, ErrNoSession) {
		t.Fatalf("second TalkRequestToID without session error = %v, want ErrNoSession", err)
	}
}

// This test checks that TalkRequestToID rejects multicast and broadcast destinations.
func TestUDPv5_talkRequestToIDRejectsMulticast(t *testing.T) {
	t.Parallel()

	udp := startLocalhostV5(t, Config{})
	defer udp.Close()

	for _, ip := range []net.IP{{224, 0, 0, 1}, net.ParseIP("ff02::1"), net.IPv4bcast} {
		addr := &net.UDPAddr{IP: ip, Port: 30303}
		if _, err := udp.TalkRequestToID(enode.ID{1}, addr, "test", []byte("request")); err == nil || err.Error() != "invalid address" {
			t.Errorf("TalkRequestToID(%v) error = %v, want invalid address", ip, err)
		}
	}
}

// startLocalhostV5WithCodec is like startLocalhostV5, but wraps the v5wire codec
// before the transport goroutines are started.
func startLocalhostV5WithCodec(t *testing.T, wrap func(*v5wire.Codec) codecV5) *UDPv5 {
	cfg := Config{PrivateKey: newkey()}
	db, err := enode.OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	ln := enode.NewLocalNode(db, cfg.PrivateKey)
	cfg.Log = testlog.Logger(t, log.LevelTrace).With("node-id", ln.ID().TerminalString())

	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IP{127, 0, 0, 1}})
	if err != nil {
		t.Fatal(err)
	}
	realaddr := socket.LocalAddr().(*net.UDPAddr)
	ln.SetStaticIP(realaddr.IP)
	ln.SetFallbackUDP(realaddr.Port)
	udp, err := newUDPv5(socket, ln, cfg)
	if err != nil {
		t.Fatal(err)
	}
	udp.codec = wrap(udp.codec.(*v5wire.Codec))
	go udp.tab.loop()
	udp.wg.Add(2)
	go udp.readLoop()
	go udp.dispatch()
	return udp
}

// switchableCodec wraps a real codec and allows replacing it with a fresh codec
// that has no cached sessions, simulating session eviction on a live transport.
type switchableCodec struct {
	codec     atomic.Pointer[v5wire.Codec]
	localNode *enode.LocalNode
	priv      *ecdsa.PrivateKey
	clock     mclock.Clock
}

func (c *switchableCodec) setResources(node *enode.LocalNode, key *ecdsa.PrivateKey, clock mclock.Clock) {
	c.localNode = node
	c.priv = key
	c.clock = clock
}

func (c *switchableCodec) reset() {
	c.codec.Store(v5wire.NewCodec(c.localNode, c.priv, c.clock, nil))
}

func (c *switchableCodec) Encode(id enode.ID, addr string, p v5wire.Packet, challenge *v5wire.Whoareyou) ([]byte, v5wire.Nonce, error) {
	return c.codec.Load().Encode(id, addr, p, challenge)
}

func (c *switchableCodec) EncodeWithSession(id enode.ID, addr string, p v5wire.Packet, session *v5wire.Session) ([]byte, v5wire.Nonce, error) {
	return c.codec.Load().EncodeWithSession(id, addr, p, session)
}

func (c *switchableCodec) EncodeHandshake(id enode.ID, addr string, p v5wire.Packet, challenge *v5wire.Whoareyou) ([]byte, v5wire.Nonce, *v5wire.Session, error) {
	return c.codec.Load().EncodeHandshake(id, addr, p, challenge)
}

func (c *switchableCodec) Session(id enode.ID, addr string) *v5wire.Session {
	return c.codec.Load().Session(id, addr)
}

func (c *switchableCodec) CachedSession(id enode.ID, addr string) *v5wire.Session {
	return c.codec.Load().CachedSession(id, addr)
}

func (c *switchableCodec) StoreSession(id enode.ID, addr string, session *v5wire.Session) {
	c.codec.Load().StoreSession(id, addr, session)
}

func (c *switchableCodec) Decode(input []byte, addr string) (enode.ID, *enode.Node, v5wire.Packet, error) {
	return c.codec.Load().Decode(input, addr)
}

func (c *switchableCodec) CurrentChallenge(id enode.ID, addr string) *v5wire.Whoareyou {
	return c.codec.Load().CurrentChallenge(id, addr)
}

// This test checks that a TALK reply still uses the session captured when the
// request arrived after that session is evicted from the responder's cache.
func TestUDPv5_talkReplyAfterSessionEviction(t *testing.T) {
	t.Parallel()

	var codec *switchableCodec
	server := startLocalhostV5WithCodec(t, func(base *v5wire.Codec) codecV5 {
		codec = &switchableCodec{}
		codec.codec.Store(base)
		return codec
	})
	defer server.Close()
	codec.setResources(server.localNode, server.priv, server.clock)
	client := startLocalhostV5(t, Config{})
	defer client.Close()

	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseHandler := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseHandler()
	server.RegisterTalkHandler("test", func(id enode.ID, addr *net.UDPAddr, message []byte) []byte {
		if string(message) == "block" {
			close(started)
			<-release
		}
		return append([]byte("echo: "), message...)
	})

	// Establish the session using the server's node record.
	reply, err := client.TalkRequest(server.Self(), "test", []byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	if string(reply) != "echo: first" {
		t.Fatalf("wrong first talk response: %q", reply)
	}

	// Send a request that blocks inside the responder's handler.
	serverAddr := &net.UDPAddr{IP: server.Self().IP(), Port: server.Self().UDP()}
	type talkResult struct {
		reply []byte
		err   error
	}
	done := make(chan talkResult, 1)
	go func() {
		reply, err := client.TalkRequestToID(server.Self().ID(), serverAddr, "test", []byte("block"))
		done <- talkResult{reply, err}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("talk handler did not start")
	}

	// Remove the responder's cached session keys while the requester keeps its session.
	codec.reset()
	releaseHandler()

	select {
	case res := <-done:
		if res.err != nil {
			t.Fatal(res.err)
		}
		if string(res.reply) != "echo: block" {
			t.Fatalf("wrong talk response after session eviction: %q", res.reply)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("talk request timed out after responder session eviction")
	}
}

// This test checks that the requester can decrypt a delayed TALK reply after
// a real replacement handshake with the same peer while its handler was open.
func TestUDPv5_talkReplyAfterReplacementHandshake(t *testing.T) {
	t.Parallel()

	var codec *switchableCodec
	server := startLocalhostV5WithCodec(t, func(base *v5wire.Codec) codecV5 {
		codec = &switchableCodec{}
		codec.codec.Store(base)
		return codec
	})
	defer server.Close()
	codec.setResources(server.localNode, server.priv, server.clock)
	client := startLocalhostV5(t, Config{})
	defer client.Close()

	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseHandler := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseHandler()
	server.RegisterTalkHandler("test", func(id enode.ID, addr *net.UDPAddr, message []byte) []byte {
		if string(message) == "block" {
			close(started)
			<-release
		}
		return append([]byte("echo: "), message...)
	})

	// Establish the initial session using the server's node record.
	reply, err := client.TalkRequest(server.Self(), "test", []byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	if string(reply) != "echo: first" {
		t.Fatalf("wrong first talk response: %q", reply)
	}

	// Send a request that blocks inside the responder's handler.
	serverAddr := &net.UDPAddr{IP: server.Self().IP(), Port: server.Self().UDP()}
	type talkResult struct {
		reply []byte
		err   error
	}
	done := make(chan talkResult, 1)
	go func() {
		reply, err := client.TalkRequestToID(server.Self().ID(), serverAddr, "test", []byte("block"))
		done <- talkResult{reply, err}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("talk handler did not start")
	}

	// Drop the server's cached session and complete a replacement handshake
	// with the same peer while the original TALKREQ handler is still running.
	codec.reset()
	pingDone := make(chan error, 1)
	go func() {
		_, err := server.ping(client.Self())
		pingDone <- err
	}()
	select {
	case err := <-pingDone:
		if err != nil {
			t.Fatalf("replacement handshake ping failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("replacement handshake did not complete")
	}
	releaseHandler()

	select {
	case res := <-done:
		if res.err != nil {
			t.Fatal(res.err)
		}
		if string(res.reply) != "echo: block" {
			t.Fatalf("wrong talk response after replacement handshake: %q", res.reply)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("talk request timed out after replacement handshake")
	}
}

// recordingSessionCodec wraps testCodec and records the session used for replies.
type recordingSessionCodec struct {
	*testCodec

	mu      sync.Mutex
	session *v5wire.Session
	used    *v5wire.Session
}

func (c *recordingSessionCodec) Session(enode.ID, string) *v5wire.Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session
}

func (c *recordingSessionCodec) CachedSession(id enode.ID, addr string) *v5wire.Session {
	return c.Session(id, addr)
}

func (c *recordingSessionCodec) setSession(s *v5wire.Session) {
	c.mu.Lock()
	c.session = s
	c.mu.Unlock()
}

func (c *recordingSessionCodec) lastUsed() *v5wire.Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.used
}

func (c *recordingSessionCodec) EncodeWithSession(toID enode.ID, addr string, p v5wire.Packet, session *v5wire.Session) ([]byte, v5wire.Nonce, error) {
	c.mu.Lock()
	c.used = session
	c.mu.Unlock()
	return c.testCodec.EncodeWithSession(toID, addr, p, session)
}

// This test checks that a TALK reply uses a session refreshed while the handler
// was running instead of the session captured with the request.
func TestUDPv5_talkReplyUsesNewSession(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	codec := &recordingSessionCodec{testCodec: test.udp.codec.(*testCodec)}
	test.udp.codec = codec
	oldSession := &v5wire.Session{}
	newSession := &v5wire.Session{}
	codec.setSession(oldSession)

	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseHandler := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseHandler()
	test.udp.RegisterTalkHandler("blocked", func(id enode.ID, addr *net.UDPAddr, message []byte) []byte {
		close(started)
		<-release
		return []byte("response")
	})

	go func() {
		test.packetIn(&v5wire.TalkRequest{
			ReqID:    []byte("blocked"),
			Protocol: "blocked",
			Message:  []byte("request"),
		})
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("talk handler did not start")
	}

	// A new handshake completes while the handler is running.
	codec.setSession(newSession)
	releaseHandler()

	test.waitPacketOut(func(p *v5wire.TalkResponse, addr *net.UDPAddr, _ v5wire.Nonce) {
		if string(p.Message) != "response" {
			t.Errorf("wrong talk response message: %q", p.Message)
		}
	})
	if got := codec.lastUsed(); got != newSession {
		t.Errorf("talk reply used session %p, want refreshed session %p", got, newSession)
	}
}

// replacingSessionCodec wraps testCodec and can switch the cached session or hide it.
type replacingSessionCodec struct {
	*testCodec

	mu        sync.Mutex
	session   *v5wire.Session
	evicted   bool
	confirmed bool
	used      *v5wire.Session
}

func (c *replacingSessionCodec) Session(enode.ID, string) *v5wire.Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.evicted || !c.confirmed {
		return nil
	}
	return c.session
}

func (c *replacingSessionCodec) CachedSession(enode.ID, string) *v5wire.Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.evicted {
		return nil
	}
	return c.session
}

func (c *replacingSessionCodec) setSession(s *v5wire.Session) {
	c.mu.Lock()
	c.session = s
	c.evicted = false
	c.confirmed = true
	c.mu.Unlock()
}

func (c *replacingSessionCodec) setUnconfirmedSession(s *v5wire.Session) {
	c.mu.Lock()
	c.session = s
	c.evicted = false
	c.confirmed = false
	c.mu.Unlock()
}

func (c *replacingSessionCodec) evict() {
	c.mu.Lock()
	c.evicted = true
	c.mu.Unlock()
}

func (c *replacingSessionCodec) lastUsed() *v5wire.Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.used
}

func (c *replacingSessionCodec) EncodeWithSession(toID enode.ID, addr string, p v5wire.Packet, session *v5wire.Session) ([]byte, v5wire.Nonce, error) {
	c.mu.Lock()
	c.used = session
	c.mu.Unlock()
	return c.testCodec.EncodeWithSession(toID, addr, p, session)
}

// This test checks that a TALK reply keeps using the replacement session after
// it has been confirmed and then evicted from the cache while the handler runs.
func TestUDPv5_talkReplyUsesConfirmedSessionAfterEviction(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	codec := &replacingSessionCodec{testCodec: test.udp.codec.(*testCodec)}
	test.udp.codec = codec
	oldSession := &v5wire.Session{}
	newSession := &v5wire.Session{}
	codec.setSession(oldSession)

	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseHandler := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseHandler()
	test.udp.RegisterTalkHandler("blocked", func(id enode.ID, addr *net.UDPAddr, message []byte) []byte {
		close(started)
		<-release
		return []byte("response")
	})

	go func() {
		test.packetIn(&v5wire.TalkRequest{
			ReqID:    []byte("blocked"),
			Protocol: "blocked",
			Message:  []byte("request"),
		})
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("talk handler did not start")
	}

	// A replacement session is confirmed by an inbound packet while the
	// handler is running, then evicted before the handler returns.
	codec.setSession(newSession)
	test.packetIn(&v5wire.Ping{ReqID: []byte("refresh")})
	test.waitPacketOut(func(p *v5wire.Pong, addr *net.UDPAddr, _ v5wire.Nonce) {
		if !bytes.Equal(p.ReqID, []byte("refresh")) {
			t.Errorf("wrong PONG request ID: %q", p.ReqID)
		}
	})
	codec.evict()
	releaseHandler()

	test.waitPacketOut(func(p *v5wire.TalkResponse, addr *net.UDPAddr, _ v5wire.Nonce) {
		if !bytes.Equal(p.ReqID, []byte("blocked")) {
			t.Errorf("wrong TALKRESP request ID: %q", p.ReqID)
		}
		if string(p.Message) != "response" {
			t.Errorf("wrong talk response message: %q", p.Message)
		}
	})
	if got := codec.lastUsed(); got != newSession {
		t.Errorf("talk reply used session %p, want confirmed replacement session %p", got, newSession)
	}
}

// This test checks that a TALK reply uses an unconfirmed cached session (e.g.
// after our outgoing rehandshake) instead of the retained old keys.
func TestUDPv5_talkReplyUsesUnconfirmedCachedSession(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	codec := &replacingSessionCodec{testCodec: test.udp.codec.(*testCodec)}
	test.udp.codec = codec
	oldSession := &v5wire.Session{}
	newSession := &v5wire.Session{}
	codec.setSession(oldSession)

	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseHandler := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseHandler()
	test.udp.RegisterTalkHandler("blocked", func(id enode.ID, addr *net.UDPAddr, message []byte) []byte {
		close(started)
		<-release
		return []byte("response")
	})

	go func() {
		test.packetIn(&v5wire.TalkRequest{
			ReqID:    []byte("blocked"),
			Protocol: "blocked",
			Message:  []byte("request"),
		})
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("talk handler did not start")
	}

	// A rehandshake creates a new cached session that has not been confirmed
	// by an inbound authenticated packet yet.
	codec.setUnconfirmedSession(newSession)
	releaseHandler()

	test.waitPacketOut(func(p *v5wire.TalkResponse, addr *net.UDPAddr, _ v5wire.Nonce) {
		if string(p.Message) != "response" {
			t.Errorf("wrong talk response message: %q", p.Message)
		}
	})
	if got := codec.lastUsed(); got != newSession {
		t.Errorf("talk reply used session %p, want current cached session %p", got, newSession)
	}
}

// This test checks that a TALK reply uses the session from a sent outgoing
// handshake even after that unconfirmed session is evicted from the codec.
func TestUDPv5_talkReplyUsesHandshakeSessionAfterEviction(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	codec := &replacingSessionCodec{testCodec: test.udp.codec.(*testCodec)}
	test.udp.codec = codec
	oldSession := &v5wire.Session{}
	newSession := &v5wire.Session{}
	codec.setSession(oldSession)

	started := make(chan struct{})
	talkDone := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseHandler := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseHandler()
	test.udp.RegisterTalkHandler("blocked", func(id enode.ID, addr *net.UDPAddr, message []byte) []byte {
		close(started)
		<-release
		return []byte("response")
	})

	go func() {
		test.packetIn(&v5wire.TalkRequest{
			ReqID:    []byte("blocked"),
			Protocol: "blocked",
			Message:  []byte("request"),
		})
		close(talkDone)
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("talk handler did not start")
	}
	// Wait for the TalkRequest packet to finish dispatching so its read token
	// cannot complete the later Whoareyou packetIn early.
	<-talkDone

	// Start an outgoing call so a WHOAREYOU triggers a handshake while the
	// talk handler is still pending.
	remote := test.getNode(test.remotekey, test.remoteaddr).Node()
	pingDone := make(chan error, 1)
	go func() {
		_, err := test.udp.ping(remote)
		pingDone <- err
	}()
	var (
		nonce v5wire.Nonce
		reqID []byte
	)
	test.waitPacketOut(func(p *v5wire.Ping, addr *net.UDPAddr, n v5wire.Nonce) {
		nonce = n
		reqID = p.ReqID
	})

	// The handshake creates an unconfirmed session that is evicted before the
	// remote side's reply confirms it.
	codec.setUnconfirmedSession(newSession)
	test.packetIn(&v5wire.Whoareyou{Nonce: nonce})
	test.waitPacketOut(func(p *v5wire.Ping, addr *net.UDPAddr, _ v5wire.Nonce) {})
	codec.evict()
	releaseHandler()

	test.waitPacketOut(func(p *v5wire.TalkResponse, addr *net.UDPAddr, _ v5wire.Nonce) {
		if string(p.Message) != "response" {
			t.Errorf("wrong talk response message: %q", p.Message)
		}
	})
	if got := codec.lastUsed(); got != newSession {
		t.Errorf("talk reply used session %p, want handshake session %p", got, newSession)
	}
	test.packetIn(&v5wire.Pong{ReqID: reqID})
	select {
	case err := <-pingDone:
		if err != nil {
			t.Fatalf("ping failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ping did not finish")
	}
}

// errInjectedWrite is returned by failWriteConn when write failures are enabled.
var errInjectedWrite = errors.New("injected write failure")

// failWriteConn injects UDP write failures.
type failWriteConn struct {
	UDPConn
	fail atomic.Bool
}

func (c *failWriteConn) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	if c.fail.Load() {
		return 0, errInjectedWrite
	}
	return c.UDPConn.WriteToUDP(b, addr)
}

// handshakeStoreCodec simulates a codec with a single-slot session cache. It
// caches a handshake session only when StoreSession is called after a
// successful write.
type handshakeStoreCodec struct {
	*testCodec

	mu        sync.Mutex
	sessions  map[testSessionID]*v5wire.Session
	handshake *v5wire.Session
	used      *v5wire.Session
}

func (c *handshakeStoreCodec) Session(id enode.ID, addr string) *v5wire.Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessions[testSessionID{id: id, addr: addr}]
}

func (c *handshakeStoreCodec) CachedSession(id enode.ID, addr string) *v5wire.Session {
	return c.Session(id, addr)
}

func (c *handshakeStoreCodec) EncodeHandshake(toID enode.ID, addr string, p v5wire.Packet, challenge *v5wire.Whoareyou) ([]byte, v5wire.Nonce, *v5wire.Session, error) {
	enc, nonce, err := c.testCodec.Encode(toID, addr, p, challenge)
	if err != nil {
		return nil, v5wire.Nonce{}, nil, err
	}
	c.mu.Lock()
	s := c.handshake
	c.mu.Unlock()
	return enc, nonce, s, nil
}

func (c *handshakeStoreCodec) StoreSession(id enode.ID, addr string, s *v5wire.Session) {
	c.mu.Lock()
	c.sessions = map[testSessionID]*v5wire.Session{{id: id, addr: addr}: s}
	c.mu.Unlock()
}

func (c *handshakeStoreCodec) EncodeWithSession(toID enode.ID, addr string, p v5wire.Packet, s *v5wire.Session) ([]byte, v5wire.Nonce, error) {
	c.mu.Lock()
	c.used = s
	c.mu.Unlock()
	return c.testCodec.EncodeWithSession(toID, addr, p, s)
}

func (c *handshakeStoreCodec) lastUsed() *v5wire.Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.used
}

// This test checks that a TALK reply keeps using the previous session when an
// outgoing handshake write fails.
func TestUDPv5_talkReplyAfterFailedHandshakeWrite(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	var conn *failWriteConn
	test := newUDPV5TestWithClock(t, mclock.System{}, func(c UDPConn) UDPConn {
		conn = &failWriteConn{UDPConn: c}
		return conn
	})
	defer test.close()

	remote := test.getNode(test.remotekey, test.remoteaddr).Node()
	oldSession := &v5wire.Session{}
	newSession := &v5wire.Session{}
	codec := &handshakeStoreCodec{
		testCodec: test.udp.codec.(*testCodec),
		sessions: map[testSessionID]*v5wire.Session{
			{id: remote.ID(), addr: endpointString(test.remoteaddr)}: oldSession,
		},
		handshake: newSession,
	}
	test.udp.codec = codec

	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseHandler := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseHandler()
	test.udp.RegisterTalkHandler("blocked", func(id enode.ID, addr *net.UDPAddr, message []byte) []byte {
		close(started)
		<-release
		return []byte("response")
	})

	go func() {
		test.packetIn(&v5wire.TalkRequest{
			ReqID:    []byte("blocked"),
			Protocol: "blocked",
			Message:  []byte("request"),
		})
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("talk handler did not start")
	}

	// Start an outgoing call so a WHOAREYOU triggers a failing handshake while
	// the talk handler is still pending.
	pingDone := make(chan error, 1)
	go func() {
		_, err := test.udp.ping(remote)
		pingDone <- err
	}()
	var nonce v5wire.Nonce
	test.waitPacketOut(func(p *v5wire.Ping, addr *net.UDPAddr, n v5wire.Nonce) {
		nonce = n
	})

	conn.fail.Store(true)
	test.packetIn(&v5wire.Whoareyou{Nonce: nonce})
	select {
	case err := <-pingDone:
		if !errors.Is(err, errInjectedWrite) {
			t.Fatalf("ping error = %v, want %v", err, errInjectedWrite)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ping did not finish")
	}
	conn.fail.Store(false)

	releaseHandler()
	test.waitPacketOut(func(p *v5wire.TalkResponse, addr *net.UDPAddr, _ v5wire.Nonce) {
		if string(p.Message) != "response" {
			t.Errorf("wrong talk response message: %q", p.Message)
		}
	})
	if got := codec.lastUsed(); got != oldSession {
		t.Errorf("talk reply used session %p, want previous session %p", got, oldSession)
	}
}

// This test checks that a failed handshake write does not evict the cached
// session of another peer when the session cache is full.
func TestUDPv5_failedHandshakeWriteKeepsCachedSession(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	var conn *failWriteConn
	test := newUDPV5TestWithClock(t, mclock.System{}, func(c UDPConn) UDPConn {
		conn = &failWriteConn{UDPConn: c}
		return conn
	})
	defer test.close()

	remote := test.getNode(test.remotekey, test.remoteaddr).Node()
	otherID := enode.ID{0x01}
	otherAddr := "127.0.0.1:30303"
	otherSession := &v5wire.Session{}
	newSession := &v5wire.Session{}
	codec := &handshakeStoreCodec{
		testCodec: test.udp.codec.(*testCodec),
		sessions: map[testSessionID]*v5wire.Session{
			{id: otherID, addr: otherAddr}: otherSession,
		},
		handshake: newSession,
	}
	test.udp.codec = codec

	pingDone := make(chan error, 1)
	go func() {
		_, err := test.udp.ping(remote)
		pingDone <- err
	}()
	var nonce v5wire.Nonce
	test.waitPacketOut(func(p *v5wire.Ping, addr *net.UDPAddr, n v5wire.Nonce) {
		nonce = n
	})

	conn.fail.Store(true)
	test.packetIn(&v5wire.Whoareyou{Nonce: nonce})
	select {
	case err := <-pingDone:
		if !errors.Is(err, errInjectedWrite) {
			t.Fatalf("ping error = %v, want %v", err, errInjectedWrite)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ping did not finish")
	}
	conn.fail.Store(false)

	if got := codec.CachedSession(remote.ID(), endpointString(test.remoteaddr)); got != nil {
		t.Fatalf("failed handshake cached session for target: %p", got)
	}
	if got := codec.CachedSession(otherID, otherAddr); got != otherSession {
		t.Fatalf("failed handshake evicted other session: got %p, want %p", got, otherSession)
	}
}

// This test checks that shutdown does not block on a call with a queued error.
func TestUDPv5_closePendingCallError(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	// Keep the response timeout paused so it cannot race the queued handshake
	// error and fill call.err with errTimeout on a slow runner.
	test := newUDPV5TestWithClock(t, new(mclock.Simulated))
	defer test.close()

	remote := test.getNode(test.remotekey, test.remoteaddr).Node()
	test.udp.codec.(*testCodec).setSession(remote.ID(), endpointString(test.remoteaddr))
	call := test.udp.callToID(remote.ID(), test.remoteaddr, v5wire.TalkResponseMsg, &v5wire.TalkRequest{
		Protocol: "test",
		Message:  []byte("test request"),
	})
	test.waitPacketOut(func(p *v5wire.TalkRequest, addr *net.UDPAddr, nonce v5wire.Nonce) {
		test.packetIn(&v5wire.Whoareyou{Nonce: nonce})
	})

	// The call has no ENR, so handleWhoareyou queues an error in call.err. Verify the
	// error is queued before closing, and put it back, so that Close runs while the
	// error channel is full. Without this check, a regression that drops the challenge
	// silently would still pass.
	var pending error
	deadline := time.Now().Add(5 * time.Second)
	for pending == nil && time.Now().Before(deadline) {
		select {
		case pending = <-call.err:
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}
	if pending == nil {
		t.Fatal("handleWhoareyou did not queue an error for the call")
	}
	if !strings.Contains(pending.Error(), "call has no ENR") || !errors.Is(pending, ErrNoSession) {
		t.Fatalf("wrong pending error in call.err: %v", pending)
	}
	select {
	case call.err <- pending:
	default:
	}

	// Closing must complete even though the error is not consumed.
	closed := make(chan struct{})
	go func() {
		test.udp.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		<-call.err // Unblock dispatch's shutdown send.
		<-closed
		t.Fatal("Close blocked on a call with a pending error")
	}
}

// This test checks that a blocked TALKREQ handler does not stall packet dispatch.
func TestUDPv5_talkHandlerDoesNotBlockDispatch(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	// Register a handler that blocks until the test releases it.
	started := make(chan struct{})
	release := make(chan struct{})
	test.udp.RegisterTalkHandler("blocked", func(id enode.ID, addr *net.UDPAddr, message []byte) []byte {
		close(started)
		<-release
		return []byte("test response")
	})
	released := false
	releaseHandler := func() {
		if !released {
			released = true
			close(release)
		}
	}
	defer releaseHandler()

	// Start the blocked request without waiting for the handler to finish.
	talkDone := make(chan struct{})
	go func() {
		test.packetIn(&v5wire.TalkRequest{
			ReqID:    []byte("blocked"),
			Protocol: "blocked",
			Message:  []byte("test request"),
		})
		close(talkDone)
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("talk handler did not start")
	}
	select {
	case <-talkDone:
	case <-time.After(5 * time.Second):
		t.Fatal("dispatch blocked while starting talk handler")
	}

	// While the handler is blocked, another peer's PING must still be answered.
	otherKey := newkey()
	otherAddr := &net.UDPAddr{IP: net.IP{10, 0, 1, 100}, Port: 30304}
	pingDone := make(chan struct{})
	go func() {
		test.packetInFrom(otherKey, otherAddr, &v5wire.Ping{ReqID: []byte("ping")})
		close(pingDone)
	}()
	select {
	case <-pingDone:
	case <-time.After(5 * time.Second):
		t.Fatal("dispatch blocked by talk handler")
	}
	test.waitPacketOut(func(p *v5wire.Pong, addr *net.UDPAddr, _ v5wire.Nonce) {
		if !bytes.Equal(p.ReqID, []byte("ping")) {
			t.Errorf("wrong request ID in PONG: %q", p.ReqID)
		}
	})

	// The handler can complete and send its response after being released.
	releaseHandler()
	test.waitPacketOut(func(p *v5wire.TalkResponse, addr *net.UDPAddr, _ v5wire.Nonce) {
		if !bytes.Equal(p.ReqID, []byte("blocked")) {
			t.Errorf("wrong request ID in TALKRESP: %q", p.ReqID)
		}
		if string(p.Message) != "test response" {
			t.Errorf("wrong talk response message: %q", p.Message)
		}
	})
}

// This test checks that TALK handlers for concurrent requests run in parallel.
func TestUDPv5_talkHandlersRunConcurrently(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	firstStarted := make(chan struct{})
	secondStarted := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseHandler := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseHandler()

	test.udp.RegisterTalkHandler("test", func(id enode.ID, addr *net.UDPAddr, message []byte) []byte {
		switch string(message) {
		case "first":
			close(firstStarted)
			<-release
			return []byte("first response")
		case "second":
			close(secondStarted)
			return []byte("second response")
		}
		return nil
	})

	firstDone := make(chan struct{})
	go func() {
		test.packetIn(&v5wire.TalkRequest{
			ReqID:    []byte("first"),
			Protocol: "test",
			Message:  []byte("first"),
		})
		close(firstDone)
	}()
	select {
	case <-firstStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("first talk handler did not start")
	}

	otherKey := newkey()
	otherAddr := &net.UDPAddr{IP: net.IP{10, 0, 1, 100}, Port: 30304}
	secondDone := make(chan struct{})
	go func() {
		test.packetInFrom(otherKey, otherAddr, &v5wire.TalkRequest{
			ReqID:    []byte("second"),
			Protocol: "test",
			Message:  []byte("second"),
		})
		close(secondDone)
	}()
	select {
	case <-secondStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("second talk handler did not start while the first was blocked")
	}
	test.waitPacketOut(func(p *v5wire.TalkResponse, addr *net.UDPAddr, _ v5wire.Nonce) {
		if !bytes.Equal(p.ReqID, []byte("second")) {
			t.Errorf("wrong request ID in second TALKRESP: %q", p.ReqID)
		}
		if string(p.Message) != "second response" {
			t.Errorf("wrong second talk response message: %q", p.Message)
		}
	})

	releaseHandler()
	test.waitPacketOut(func(p *v5wire.TalkResponse, addr *net.UDPAddr, _ v5wire.Nonce) {
		if !bytes.Equal(p.ReqID, []byte("first")) {
			t.Errorf("wrong request ID in first TALKRESP: %q", p.ReqID)
		}
		if string(p.Message) != "first response" {
			t.Errorf("wrong first talk response message: %q", p.Message)
		}
	})

	for _, done := range []chan struct{}{firstDone, secondDone} {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("talk dispatch did not return")
		}
	}
}

// This test checks that Close waits for an in-flight TALK handler to return.
func TestUDPv5_closeWaitsForTalkHandler(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	started := make(chan struct{})
	release := make(chan struct{})
	released := false
	releaseHandler := func() {
		if !released {
			released = true
			close(release)
		}
	}
	defer releaseHandler()

	test.udp.RegisterTalkHandler("blocked", func(id enode.ID, addr *net.UDPAddr, message []byte) []byte {
		close(started)
		<-release
		return []byte("test response")
	})

	packetDone := make(chan struct{})
	go func() {
		test.packetIn(&v5wire.TalkRequest{
			ReqID:    []byte("blocked"),
			Protocol: "blocked",
			Message:  []byte("test request"),
		})
		close(packetDone)
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("talk handler did not start")
	}
	select {
	case <-packetDone:
	case <-time.After(5 * time.Second):
		t.Fatal("dispatch blocked while starting talk handler")
	}

	closed := make(chan struct{})
	go func() {
		test.udp.Close()
		close(closed)
	}()
	select {
	case <-test.udp.closeCtx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not begin")
	}
	select {
	case <-closed:
		t.Fatal("Close returned while talk handler was blocked")
	case <-time.After(100 * time.Millisecond):
	}

	releaseHandler()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after talk handler was released")
	}
}

// This test checks that the reply address and handler address are snapshotted
// before the talk handler goroutine starts.
func TestUDPv5_talkResponseAddrSnapshot(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	started := make(chan struct{})
	release := make(chan struct{})
	released := false
	releaseHandler := func() {
		if !released {
			released = true
			close(release)
		}
	}
	defer releaseHandler()

	test.udp.RegisterTalkHandler("test", func(id enode.ID, addr *net.UDPAddr, message []byte) []byte {
		close(started)
		<-release
		// Mutating the handler's copy in place must not affect the reply destination.
		addr.IP[0] = 127
		addr.IP[1] = 0
		addr.IP[2] = 0
		addr.IP[3] = 1
		addr.Port = 1
		addr.Zone = "handler"
		return []byte("test response")
	})

	test.packetIn(&v5wire.TalkRequest{
		ReqID:    []byte("snapshot"),
		Protocol: "test",
		Message:  []byte("test request"),
	})
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("talk handler did not start")
	}

	// Reusing the socket's receive address after dispatch armed the next read
	// must not change the destination of the TALKRESP.
	test.remoteaddr.IP[0] = 10
	test.remoteaddr.IP[1] = 0
	test.remoteaddr.IP[2] = 1
	test.remoteaddr.IP[3] = 100
	test.remoteaddr.Port = 30304
	releaseHandler()

	test.waitPacketOut(func(p *v5wire.TalkResponse, addr *net.UDPAddr, _ v5wire.Nonce) {
		if !addr.IP.Equal(net.IP{10, 0, 1, 99}) || addr.Port != 30303 {
			t.Errorf("wrong TALKRESP destination: %v", addr)
		}
		if string(p.Message) != "test response" {
			t.Errorf("wrong talk response message: %q", p.Message)
		}
	})
}

// TestTalkSystemPendingReplyKey checks that the pending entry key captured at
// request admission is the one released by the TALK reply.
func TestTalkSystemPendingReplyKey(t *testing.T) {
	ts := newTalkSystem(nil)
	id := enode.ID{0x01}
	session := &v5wire.Session{}
	addr := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 30303, Zone: "1"}
	key := ts.addPendingReply(id, addr, session)
	if !ts.hasPendingReply(id, key.addr) {
		t.Fatal("pending entry was not recorded under the captured key")
	}
	if got := ts.replySession(key); got != session {
		t.Fatalf("replySession returned session %p, want %p", got, session)
	}
	if ts.hasPendingReply(id, key.addr) {
		t.Fatal("replySession did not release the captured pending entry")
	}
}

// localZoneConn returns a fixed local UDP address.
type localZoneConn struct {
	UDPConn
	local *net.UDPAddr
}

func (c *localZoneConn) LocalAddr() net.Addr { return c.local }

// This test checks that ENR-based link-local calls inherit the socket's bound
// IPv6 zone so inbound endpoint comparisons match.
func TestUDPv5_callToNodeUsesLocalIPv6Zone(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	const zone = "eth0"
	test := newUDPV5TestWithClock(t, mclock.System{}, func(conn UDPConn) UDPConn {
		return &localZoneConn{
			UDPConn: conn,
			local:   &net.UDPAddr{IP: net.ParseIP("fe80::2"), Port: 30303, Zone: zone},
		}
	})
	defer test.close()

	remoteAddr := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 30303, Zone: zone}
	remote := test.getNode(test.remotekey, remoteAddr).Node()

	call := test.udp.callToNode(remote, v5wire.PongMsg, &v5wire.Ping{ENRSeq: 1})
	if call.addr.Zone != zone {
		t.Fatalf("link-local call zone = %q, want %q", call.addr.Zone, zone)
	}
	if !sameUDPAddr(call.addr, remoteAddr) {
		t.Fatalf("link-local call address %v does not match %v", call.addr, remoteAddr)
	}
	test.waitPacketOut(func(p *v5wire.Ping, addr *net.UDPAddr, _ v5wire.Nonce) {
		if addr.Zone != zone {
			t.Errorf("outgoing packet zone = %q, want %q", addr.Zone, zone)
		}
	})
	test.udp.callDone(call)

	globalAddr := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 30303}
	global := test.getNode(newkey(), globalAddr).Node()
	globalCall := test.udp.callToNode(global, v5wire.PongMsg, &v5wire.Ping{ENRSeq: 1})
	if globalCall.addr.Zone != "" {
		t.Fatalf("global IPv6 call zone = %q, want empty", globalCall.addr.Zone)
	}
	test.waitPacketOut(func(p *v5wire.Ping, addr *net.UDPAddr, _ v5wire.Nonce) {})
	test.udp.callDone(globalCall)
}

// This test checks that equivalent IPv6 zone spellings are normalized for
// endpoint comparisons and session keys.
func TestUDPv5_normalizeIPv6Zone(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) == 0 {
		t.Skip("no network interfaces")
	}
	ifi := ifaces[0]
	name := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 30303, Zone: ifi.Name}
	index := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 30303, Zone: fmt.Sprint(ifi.Index)}
	if !sameUDPAddr(name, index) {
		t.Fatalf("same interface name %q and index %q should compare equal", name.Zone, index.Zone)
	}
	if got, want := endpointString(index), endpointString(name); got != want {
		t.Fatalf("endpointString(index) = %q, want %q", got, want)
	}
	other := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 30303, Zone: "other-interface"}
	if sameUDPAddr(name, other) {
		t.Fatal("different interface zones should not compare equal")
	}
	for _, ip := range []string{"127.0.0.1", "::1", "2001:db8::1"} {
		plain := &net.UDPAddr{IP: net.ParseIP(ip), Port: 30303}
		zoned := &net.UDPAddr{IP: net.ParseIP(ip), Port: 30303, Zone: "ignored"}
		if !sameUDPAddr(plain, zoned) {
			t.Fatalf("zone on %s should be ignored", ip)
		}
		if got, want := endpointString(zoned), endpointString(plain); got != want {
			t.Fatalf("endpointString(%s with zone) = %q, want %q", ip, got, want)
		}
	}
}

// This test checks that lookupDistances works.
func TestUDPv5_lookupDistances(t *testing.T) {
	test := newUDPV5Test(t)
	defer test.close()
	lnID := test.table.self().ID()

	t.Run("target distance of 1", func(t *testing.T) {
		node := nodeAtDistance(lnID, 1, intIP(0))
		dists := lookupDistances(lnID, node.ID())
		require.Equal(t, []uint{1, 2, 3}, dists)
	})

	t.Run("target distance of 2", func(t *testing.T) {
		node := nodeAtDistance(lnID, 2, intIP(0))
		dists := lookupDistances(lnID, node.ID())
		require.Equal(t, []uint{2, 3, 1}, dists)
	})

	t.Run("target distance of 128", func(t *testing.T) {
		node := nodeAtDistance(lnID, 128, intIP(0))
		dists := lookupDistances(lnID, node.ID())
		require.Equal(t, []uint{128, 129, 127}, dists)
	})

	t.Run("target distance of 255", func(t *testing.T) {
		node := nodeAtDistance(lnID, 255, intIP(0))
		dists := lookupDistances(lnID, node.ID())
		require.Equal(t, []uint{255, 256, 254}, dists)
	})

	t.Run("target distance of 256", func(t *testing.T) {
		node := nodeAtDistance(lnID, 256, intIP(0))
		dists := lookupDistances(lnID, node.ID())
		require.Equal(t, []uint{256, 255, 254}, dists)
	})
}

// This test checks that lookup works.
func TestUDPv5_lookup(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)

	// Lookup on empty table returns no nodes.
	if results := test.udp.Lookup(lookupTestnet.target.ID()); len(results) > 0 {
		t.Fatalf("lookup on empty table returned %d results: %#v", len(results), results)
	}

	// Ensure the tester knows all nodes in lookupTestnet by IP.
	for d, nn := range lookupTestnet.dists {
		for i, key := range nn {
			n := lookupTestnet.node(d, i)
			test.getNode(key, &net.UDPAddr{IP: n.IP(), Port: n.UDP()})
		}
	}

	// Seed table with initial node.
	initialNode := lookupTestnet.node(256, 0)
	fillTable(test.table, []*node{wrapNode(initialNode)}, true)

	// Start the lookup.
	resultC := make(chan []*enode.Node, 1)
	go func() {
		resultC <- test.udp.Lookup(lookupTestnet.target.ID())
		test.close()
	}()

	// Answer lookup packets.
	asked := make(map[enode.ID]bool)
	for done := false; !done; {
		done = test.waitPacketOut(func(p v5wire.Packet, to *net.UDPAddr, _ v5wire.Nonce) {
			recipient, key := lookupTestnet.nodeByAddr(to)
			switch p := p.(type) {
			case *v5wire.Ping:
				test.packetInFrom(key, to, &v5wire.Pong{ReqID: p.ReqID})
			case *v5wire.Findnode:
				if asked[recipient.ID()] {
					t.Error("Asked node", recipient.ID(), "twice")
				}
				asked[recipient.ID()] = true
				nodes := lookupTestnet.neighborsAtDistances(recipient, p.Distances, 16)
				t.Logf("Got FINDNODE for %v, returning %d nodes", p.Distances, len(nodes))
				for _, resp := range packNodes(p.ReqID, nodes) {
					test.packetInFrom(key, to, resp)
				}
			}
		})
	}

	// Verify result nodes.
	results := <-resultC
	checkLookupResults(t, lookupTestnet, results)
}

// This test checks the local node can be utilised to set key-values.
func TestUDPv5_LocalNode(t *testing.T) {
	t.Parallel()
	var cfg Config
	node := startLocalhostV5(t, cfg)
	defer node.Close()
	localNd := node.LocalNode()

	// set value in node's local record
	testVal := [4]byte{'A', 'B', 'C', 'D'}
	localNd.Set(enr.WithEntry("testing", &testVal))

	// retrieve the value from self to make sure it matches.
	outputVal := [4]byte{}
	if err := node.Self().Load(enr.WithEntry("testing", &outputVal)); err != nil {
		t.Errorf("Could not load value from record: %v", err)
	}
	if testVal != outputVal {
		t.Errorf("Wanted %#x to be retrieved from the record but instead got %#x", testVal, outputVal)
	}
}

func TestUDPv5_PingWithIPV4MappedAddress(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()

	test := newUDPV5Test(t)
	defer test.close()

	rawIP := net.IPv4(0xFF, 0x12, 0x33, 0xE5)
	test.remoteaddr = &net.UDPAddr{
		IP:   rawIP.To16(),
		Port: 0,
	}
	remote := test.getNode(test.remotekey, test.remoteaddr).Node()
	done := make(chan struct{}, 1)

	// This handler will truncate the ipv4-mapped in ipv6 address.
	go func() {
		test.udp.handlePing(&v5wire.Ping{ENRSeq: 1}, remote.ID(), test.remoteaddr)
		done <- struct{}{}
	}()
	test.waitPacketOut(func(p *v5wire.Pong, addr *net.UDPAddr, _ v5wire.Nonce) {
		if len(p.ToIP) == net.IPv6len {
			t.Error("Received untruncated ip address")
		}
		if len(p.ToIP) != net.IPv4len {
			t.Errorf("Received ip address with incorrect length: %d", len(p.ToIP))
		}
		if !p.ToIP.Equal(rawIP) {
			t.Errorf("Received incorrect ip address: wanted %s but received %s", rawIP.String(), p.ToIP.String())
		}
	})
	<-done
}

// udpV5Test is the framework for all tests above.
// It runs the UDPv5 transport on a virtual socket and allows testing outgoing packets.
type udpV5Test struct {
	t                   *testing.T
	pipe                *dgramPipe
	table               *Table
	db                  *enode.DB
	udp                 *UDPv5
	localkey, remotekey *ecdsa.PrivateKey
	remoteaddr          *net.UDPAddr
	nodesByID           map[enode.ID]*enode.LocalNode
	nodesByIP           map[string]*enode.LocalNode
}

// testCodec is the packet encoding used by protocol tests. This codec does not perform encryption.
type testCodec struct {
	test     *udpV5Test
	id       enode.ID
	ctr      uint64
	sessions map[testSessionID]*v5wire.Session

	sentChallenges map[testSessionID]*v5wire.Whoareyou
}

type testSessionID struct {
	id   enode.ID
	addr string
}

type testCodecFrame struct {
	NodeID  enode.ID
	AuthTag v5wire.Nonce
	Ptype   byte
	Packet  rlp.RawValue
}

func (c *testCodec) Encode(toID enode.ID, addr string, p v5wire.Packet, _ *v5wire.Whoareyou) ([]byte, v5wire.Nonce, error) {
	// To match the behavior of v5wire.Codec, we return the cached encoding of
	// WHOAREYOU challenges.
	if wp, ok := p.(*v5wire.Whoareyou); ok && len(wp.Encoded) > 0 {
		return wp.Encoded, wp.Nonce, nil
	}

	c.ctr++
	var authTag v5wire.Nonce
	binary.BigEndian.PutUint64(authTag[:], c.ctr)
	penc, _ := rlp.EncodeToBytes(p)
	frame, err := rlp.EncodeToBytes(testCodecFrame{c.id, authTag, p.Kind(), penc})
	if err != nil {
		return frame, authTag, err
	}

	// Store recently sent challenges.
	if w, ok := p.(*v5wire.Whoareyou); ok {
		w.Nonce = authTag
		w.Encoded = frame
		if c.sentChallenges == nil {
			c.sentChallenges = make(map[testSessionID]*v5wire.Whoareyou)
		}
		c.sentChallenges[testSessionID{id: toID, addr: addr}] = w
	}
	return frame, authTag, nil
}

func (c *testCodec) CurrentChallenge(id enode.ID, addr string) *v5wire.Whoareyou {
	return c.sentChallenges[testSessionID{id: id, addr: addr}]
}

func (c *testCodec) EncodeWithSession(toID enode.ID, addr string, p v5wire.Packet, _ *v5wire.Session) ([]byte, v5wire.Nonce, error) {
	return c.Encode(toID, addr, p, nil)
}

func (c *testCodec) EncodeHandshake(toID enode.ID, addr string, p v5wire.Packet, challenge *v5wire.Whoareyou) ([]byte, v5wire.Nonce, *v5wire.Session, error) {
	enc, nonce, err := c.Encode(toID, addr, p, challenge)
	return enc, nonce, nil, err
}

func (c *testCodec) Session(id enode.ID, addr string) *v5wire.Session {
	return c.sessions[testSessionID{id: id, addr: addr}]
}

func (c *testCodec) CachedSession(id enode.ID, addr string) *v5wire.Session {
	return c.Session(id, addr)
}

func (c *testCodec) StoreSession(enode.ID, string, *v5wire.Session) {}

func (c *testCodec) setSession(id enode.ID, addr string) {
	if c.sessions == nil {
		c.sessions = make(map[testSessionID]*v5wire.Session)
	}
	c.sessions[testSessionID{id: id, addr: addr}] = &v5wire.Session{}
}

func (c *testCodec) Decode(input []byte, addr string) (enode.ID, *enode.Node, v5wire.Packet, error) {
	frame, p, err := c.decodeFrame(input)
	if err != nil {
		return enode.ID{}, nil, nil, err
	}
	if p.Kind() != v5wire.WhoareyouPacket && p.Kind() != v5wire.UnknownPacket {
		c.setSession(frame.NodeID, addr)
	}
	return frame.NodeID, nil, p, nil
}

func (c *testCodec) decodeFrame(input []byte) (frame testCodecFrame, p v5wire.Packet, err error) {
	if err = rlp.DecodeBytes(input, &frame); err != nil {
		return frame, nil, fmt.Errorf("invalid frame: %v", err)
	}
	switch frame.Ptype {
	case v5wire.UnknownPacket:
		dec := new(v5wire.Unknown)
		err = rlp.DecodeBytes(frame.Packet, &dec)
		p = dec
	case v5wire.WhoareyouPacket:
		dec := new(v5wire.Whoareyou)
		err = rlp.DecodeBytes(frame.Packet, &dec)
		p = dec
	default:
		p, err = v5wire.DecodeMessage(frame.Ptype, frame.Packet)
	}
	return frame, p, err
}

func newUDPV5Test(t *testing.T) *udpV5Test {
	return newUDPV5TestWithClock(t, mclock.System{})
}

func newUDPV5TestWithClock(t *testing.T, clock mclock.Clock, connFn ...func(UDPConn) UDPConn) *udpV5Test {
	test := &udpV5Test{
		t:          t,
		pipe:       newpipe(),
		localkey:   newkey(),
		remotekey:  newkey(),
		remoteaddr: &net.UDPAddr{IP: net.IP{10, 0, 1, 99}, Port: 30303},
		nodesByID:  make(map[enode.ID]*enode.LocalNode),
		nodesByIP:  make(map[string]*enode.LocalNode),
	}
	test.db, _ = enode.OpenDB("")
	ln := enode.NewLocalNode(test.db, test.localkey)
	ln.SetStaticIP(net.IP{10, 0, 0, 1})
	ln.Set(enr.UDP(30303))
	var conn UDPConn = test.pipe
	if len(connFn) > 0 {
		conn = connFn[0](conn)
	}
	test.udp, _ = ListenV5(conn, ln, Config{
		PrivateKey:   test.localkey,
		Log:          testlog.Logger(t, log.LvlTrace),
		ValidSchemes: enode.ValidSchemesForTesting,
		Clock:        clock,
		// Keep table revalidation out of the test: the first revalidation is
		// scheduled at a random point within this interval, so it effectively
		// never fires while the test runs. Background pings would otherwise be
		// written to the test pipe and fail tests expecting other packets.
		PingInterval: 1000 * time.Hour,
	})
	test.udp.codec = &testCodec{test: test, id: ln.ID()}
	test.table = test.udp.tab
	test.nodesByID[ln.ID()] = ln
	// Wait for initial refresh so the table doesn't send unexpected findnode.
	<-test.table.initDone
	return test
}

// handles a packet as if it had been sent to the transport.
func (test *udpV5Test) packetIn(packet v5wire.Packet) {
	test.t.Helper()
	test.packetInFrom(test.remotekey, test.remoteaddr, packet)
}

// handles a packet as if it had been sent to the transport by the key/endpoint.
func (test *udpV5Test) packetInFrom(key *ecdsa.PrivateKey, addr *net.UDPAddr, packet v5wire.Packet) {
	test.t.Helper()

	ln := test.getNode(key, addr)
	codec := &testCodec{test: test, id: ln.ID()}
	enc, _, err := codec.Encode(test.udp.Self().ID(), addr.String(), packet, nil)
	if err != nil {
		test.t.Errorf("%s encode error: %v", packet.Name(), err)
	}
	if test.udp.dispatchReadPacket(addr, enc) {
		<-test.udp.readNextCh // unblock UDPv5.dispatch
	}
}

// getNode ensures the test knows about a node at the given endpoint.
func (test *udpV5Test) getNode(key *ecdsa.PrivateKey, addr *net.UDPAddr) *enode.LocalNode {
	id := v4wire.EncodePubkey(&key.PublicKey).ID()
	ln := test.nodesByID[id]
	if ln == nil {
		db, _ := enode.OpenDB("")
		ln = enode.NewLocalNode(db, key)
		ln.SetStaticIP(addr.IP)
		ln.Set(enr.UDP(addr.Port))
		test.nodesByID[id] = ln
	}
	test.nodesByIP[string(addr.IP)] = ln
	return ln
}

// waitPacketOut waits for the next output packet and handles it using the given 'validate'
// function. The function must be of type func (X, *net.UDPAddr, v5wire.Nonce) where X is
// assignable to packetV5.
func (test *udpV5Test) waitPacketOut(validate interface{}) (closed bool) {
	test.t.Helper()

	fn := reflect.ValueOf(validate)
	exptype := fn.Type().In(0)

	dgram, err := test.pipe.receive()
	if err == errClosed {
		return true
	}
	if err == errTimeout {
		test.t.Fatalf("timed out waiting for %v", exptype)
		return false
	}
	ln := test.nodesByIP[string(dgram.to.IP)]
	if ln == nil {
		test.t.Fatalf("attempt to send to non-existing node %v", &dgram.to)
		return false
	}
	codec := &testCodec{test: test, id: ln.ID()}
	frame, p, err := codec.decodeFrame(dgram.data)
	if err != nil {
		test.t.Errorf("sent packet decode error: %v", err)
		return false
	}
	if !reflect.TypeOf(p).AssignableTo(exptype) {
		test.t.Errorf("sent packet type mismatch, got: %v, want: %v", reflect.TypeOf(p), exptype)
		return false
	}
	fn.Call([]reflect.Value{reflect.ValueOf(p), reflect.ValueOf(&dgram.to), reflect.ValueOf(frame.AuthTag)})
	return false
}

func (test *udpV5Test) close() {
	test.t.Helper()

	test.udp.Close()
	test.db.Close()
	for id, n := range test.nodesByID {
		if id != test.udp.Self().ID() {
			n.Database().Close()
		}
	}
	if len(test.pipe.queue) != 0 {
		test.t.Fatalf("%d unmatched UDP packets in queue", len(test.pipe.queue))
	}
}

// This test checks that verifyResponseNode validates the advertised UDP port
// against the responder's port.
func TestUDPv5_verifyResponseNodeUDPPort(t *testing.T) {
	udp := startLocalhostV5(t, Config{})
	defer udp.Close()

	call := &callV5{
		id:   udp.Self().ID(),
		addr: &net.UDPAddr{IP: udp.Self().IP(), Port: udp.Self().UDP()},
		node: udp.Self(),
	}
	for _, tt := range []struct {
		responderPort int
		recordPort    int
		wantErr       error
	}{
		{responderPort: 1025, recordPort: 1024, wantErr: errLowPort},
		{responderPort: 1024, recordPort: 1025},
	} {
		call.addr.Port = tt.responderPort
		var rec enr.Record
		rec.Set(enr.IP(net.IP{10, 1, 2, 3}))
		rec.Set(enr.UDP(tt.recordPort))
		if err := enode.SignV4(&rec, newkey()); err != nil {
			t.Fatal(err)
		}
		got, err := udp.verifyResponseNode(call, &rec, nil, make(map[enode.ID]struct{}))
		if tt.wantErr != nil {
			if err != tt.wantErr {
				t.Errorf("responder port %d, record port %d: error = %v, want %v", tt.responderPort, tt.recordPort, err, tt.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("responder port %d, record port %d: unexpected error: %v", tt.responderPort, tt.recordPort, err)
		} else if got == nil {
			t.Errorf("responder port %d, record port %d: expected node", tt.responderPort, tt.recordPort)
		}
	}
}

// This test checks that node records in discovery responses are rejected
// when they fall outside the netrestrict list.
func TestUDPv5_verifyResponseNodeNetRestrict(t *testing.T) {
	restrict, err := netutil.ParseNetlist("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	udp := startLocalhostV5(t, Config{NetRestrict: restrict})
	defer udp.Close()

	call := &callV5{
		id:   udp.Self().ID(),
		addr: &net.UDPAddr{IP: udp.Self().IP(), Port: udp.Self().UDP()},
		node: udp.Self(),
	}
	for _, tt := range []struct {
		ip      net.IP
		wantErr bool
	}{
		{net.IP{10, 1, 2, 3}, false},
		{net.IP{192, 168, 1, 1}, true},
	} {
		var rec enr.Record
		rec.Set(enr.IP(tt.ip))
		rec.Set(enr.UDP(30303))
		if err := enode.SignV4(&rec, newkey()); err != nil {
			t.Fatal(err)
		}
		got, err := udp.verifyResponseNode(call, &rec, nil, make(map[enode.ID]struct{}))
		if tt.wantErr {
			if err == nil {
				t.Errorf("IP %v: expected netrestrict error, got node %v", tt.ip, got.ID())
			} else if !strings.Contains(err.Error(), "netrestrict") {
				t.Errorf("IP %v: unexpected error: %v", tt.ip, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("IP %v: unexpected error: %v", tt.ip, err)
		}
	}
}
