package ethtest

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/p2p"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
)

var matrixLookupNetIP = net.DefaultResolver.LookupNetIP

func resolveMatrixNode(t *testing.T, n *enode.Node) *enode.Node {
	t.Helper()
	if n.Hostname() == "" || n.IPAddr().IsValid() {
		return n
	}
	key := n.Pubkey()
	if key == nil {
		t.Fatalf("MATRIX_ENODE has no secp256k1 key: %v", n)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := matrixLookupNetIP(ctx, "ip", n.Hostname())
	if err != nil {
		t.Fatalf("can't resolve MATRIX_ENODE hostname %q: %v", n.Hostname(), err)
	}
	var ip netip.Addr
	for _, candidate := range ips {
		candidate = candidate.Unmap()
		if !candidate.IsValid() || candidate.IsUnspecified() || candidate.IsMulticast() || candidate.Zone() != "" {
			continue
		}
		ip = candidate
		break
	}
	if !ip.IsValid() {
		t.Fatalf("no IP address found for MATRIX_ENODE hostname %q", n.Hostname())
	}
	return enode.NewV4(key, net.IP(ip.AsSlice()), n.TCP(), n.UDP()).WithHostname(n.Hostname())
}

func TestResolveMatrixNode(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hostnameNode := enode.NewV4(&key.PublicKey, nil, 30303, 30304).WithHostname("node.example")
	origLookup := matrixLookupNetIP
	defer func() { matrixLookupNetIP = origLookup }()
	var gotNetwork, gotName string
	matrixLookupNetIP = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		gotNetwork, gotName = network, name
		return []netip.Addr{netip.MustParseAddr("2001:db8::1")}, nil
	}
	resolved := resolveMatrixNode(t, hostnameNode)
	if gotNetwork != "ip" || gotName != "node.example" {
		t.Fatalf("unexpected lookup: %s %s", gotNetwork, gotName)
	}
	if resolved.ID() != hostnameNode.ID() || resolved.IP().String() != "2001:db8::1" || resolved.TCP() != 30303 || resolved.UDP() != 30304 {
		t.Fatalf("resolved node: id %v ip %v tcp %d udp %d", resolved.ID(), resolved.IP(), resolved.TCP(), resolved.UDP())
	}
	ipNode := enode.NewV4(&key.PublicKey, net.IP{192, 0, 2, 7}, 30303, 30303)
	if got := resolveMatrixNode(t, ipNode); got != ipNode {
		t.Fatalf("IP node was modified: have %v, want %v", got, ipNode)
	}
}

// Real node pairs cannot negotiate xdc/164 or xdc/100 against an XDC166 peer,
// so the pinned dial is the honest coverage; skips without MATRIX_ENODE and
// MATRIX_CHAINDIR
func TestMatrixPinnedVersionHandshake(t *testing.T) {
	enodeStr := os.Getenv("MATRIX_ENODE")
	chainDir := os.Getenv("MATRIX_CHAINDIR")
	if enodeStr == "" || chainDir == "" {
		t.Skip("MATRIX_ENODE/MATRIX_CHAINDIR not set (devnet matrix only)")
	}
	node, err := enode.Parse(enode.ValidSchemes, enodeStr)
	if err != nil {
		t.Fatalf("bad MATRIX_ENODE: %v", err)
	}
	node = resolveMatrixNode(t, node)
	suite, err := NewSuite(node, chainDir, "", "")
	if err != nil {
		t.Fatalf("failed to load chain dir %s: %v", chainDir, err)
	}
	for _, version := range []uint{ethProtoVersionXDpos164, ethProtoVersionXDpos2, ethProtoVersionXDpos166} {
		t.Run(fmt.Sprintf("xdc%d", version), func(t *testing.T) {
			key, err := crypto.GenerateKey()
			if err != nil {
				t.Fatalf("generate key: %v", err)
			}
			conn, err := suite.dialAs(key)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer conn.Close()
			// Pin the advertised caps so negotiation cannot settle higher
			conn.caps = []p2p.Cap{{Name: "eth", Version: version}}
			conn.ourHighestProtoVersion = version
			if err := conn.handshake(); err != nil {
				t.Fatalf("devp2p handshake at pinned xdc/%d failed: %v", version, err)
			}
			if err := conn.statusExchange(suite.chain, nil); err != nil {
				t.Fatalf("status exchange at pinned xdc/%d failed: %v", version, err)
			}
			if conn.negotiatedProtoVersion != version {
				t.Fatalf("negotiated xdc/%d, want xdc/%d", conn.negotiatedProtoVersion, version)
			}
		})
	}
}
