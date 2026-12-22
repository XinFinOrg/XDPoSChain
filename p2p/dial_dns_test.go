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
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/internal/testlog"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
	"github.com/XinFinOrg/XDPoSChain/p2p/enr"
	"github.com/XinFinOrg/XDPoSChain/p2p/netutil"
)

type logLevelRecorder struct {
	levels []slog.Level
}

func (h *logLevelRecorder) Enabled(context.Context, slog.Level) bool { return true }
func (h *logLevelRecorder) Handle(_ context.Context, r slog.Record) error {
	h.levels = append(h.levels, r.Level)
	return nil
}
func (h *logLevelRecorder) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *logLevelRecorder) WithGroup(string) slog.Handler      { return h }

func TestDialTaskDNSFailureLoggedOnce(t *testing.T) {
	type lookupResult struct {
		ips []netip.Addr
		err error
	}
	dnsErr := errors.New("DNS unavailable")
	resolved := netip.MustParseAddr("192.0.2.1")
	tests := []struct {
		name    string
		lookups []lookupResult
		want    []slog.Level
	}{
		{
			name:    "repeated failures",
			lookups: []lookupResult{{err: dnsErr}, {err: dnsErr}, {err: dnsErr}},
			want:    []slog.Level{slog.LevelWarn, slog.LevelDebug, slog.LevelDebug},
		},
		{
			name:    "failure after recovery",
			lookups: []lookupResult{{err: dnsErr}, {ips: []netip.Addr{resolved}}, {err: dnsErr}},
			want:    []slog.Level{slog.LevelWarn, slog.LevelDebug, slog.LevelWarn},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var rec logLevelRecorder
			next := 0
			d := &dialScheduler{
				dialConfig: dialConfig{log: log.NewLogger(&rec)},
				ctx:        context.Background(),
				dnsLookupFunc: func(context.Context, string, string) ([]netip.Addr, error) {
					result := tt.lookups[next]
					next++
					return result.ips, result.err
				},
			}
			task := newDialTask(newNode(uintID(0x01), ":0").WithHostname("node-hostname"), staticDialedConn)
			for range tt.lookups {
				task.run(d)
			}
			if len(rec.levels) != len(tt.want) {
				t.Fatalf("log levels: have %v, want %v", rec.levels, tt.want)
			}
			for i := range tt.want {
				if rec.levels[i] != tt.want[i] {
					t.Fatalf("log level %d: have %v, want %v", i, rec.levels[i], tt.want[i])
				}
			}
		})
	}
}

func TestDialDNSAddressUpdates(t *testing.T) {
	ip4 := netip.MustParseAddr("192.0.2.1")
	ip6 := netip.MustParseAddr("2001:db8::1")
	lookupErr := errors.New("DNS lookup failed")
	tests := []struct {
		name                     string
		old4, old6, want4, want6 netip.Addr
		prefer                   netip.Addr
		answers                  []netip.Addr
		lookupErr, wantErr       error
		unchanged                bool
	}{
		{name: "IPv4 to IPv6", old4: ip4, answers: []netip.Addr{ip6}, want6: ip6},
		{name: "IPv6 to IPv4", old6: ip6, answers: []netip.Addr{ip4}, want4: ip4},
		{name: "IPv6 to IPv4-mapped IPv4", old6: ip6, answers: []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.1")}, want4: ip4},
		{name: "IPv6 to IPv4-mapped dual stack", old6: ip6, answers: []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.1"), ip6}, want4: ip4, want6: ip6},
		{name: "dual stack to IPv6", old4: ip4, old6: ip6, answers: []netip.Addr{ip6}, want6: ip6},
		{name: "dual stack to IPv4", old4: ip4, old6: ip6, answers: []netip.Addr{ip4}, want4: ip4},
		{name: "IPv4 to dual stack", old4: ip4, answers: []netip.Addr{ip4, ip6}, want4: ip4, want6: ip6},
		{name: "IPv6 to dual stack", old6: ip6, answers: []netip.Addr{ip4, ip6}, want4: ip4, want6: ip6},
		{name: "IPv4 to IPv6 preferred dual stack", old4: ip4, answers: []netip.Addr{ip6, ip4}, want4: ip4, want6: ip6, prefer: ip6},
		{name: "dual stack order change", old4: ip4, old6: ip6, answers: []netip.Addr{ip6, ip4}, want4: ip4, want6: ip6, prefer: ip6},
		{name: "unspecified IPv6 ignored", old4: ip4, answers: []netip.Addr{netip.MustParseAddr("::"), ip4}, want4: ip4, unchanged: true},
		{name: "unspecified IPv4 ignored", old4: ip4, answers: []netip.Addr{netip.MustParseAddr("0.0.0.0"), ip6}, want6: ip6, prefer: ip6},
		{name: "multicast ignored", old4: ip4, answers: []netip.Addr{netip.MustParseAddr("224.0.0.1"), ip6}, want6: ip6, prefer: ip6},
		{name: "zoned IPv6 ignored", old4: ip4, answers: []netip.Addr{netip.MustParseAddr("fe80::1%eth0"), ip6}, want6: ip6, prefer: ip6},
		{name: "only unusable answers", old4: ip4, answers: []netip.Addr{netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("224.0.0.1"), netip.MustParseAddr("fe80::1%eth0")}, wantErr: errNoResolvedIP, want4: ip4, unchanged: true},
		{name: "unchanged", old4: ip4, old6: ip6, answers: []netip.Addr{ip4, ip6}, want4: ip4, want6: ip6, unchanged: true},
		{name: "lookup error", old4: ip4, old6: ip6, lookupErr: lookupErr, wantErr: lookupErr, want4: ip4, want6: ip6, unchanged: true},
		{name: "empty answer", old4: ip4, old6: ip6, wantErr: errNoResolvedIP, want4: ip4, want6: ip6, unchanged: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var rec enr.Record
			rec.Set(enr.TCP(30303))
			rec.Set(enr.UDP(30301))
			rec.Set(enr.WithEntry("metadata", "preserved"))
			if tt.old4.IsValid() {
				rec.Set(enr.IPv4Addr(tt.old4))
			}
			if tt.old6.IsValid() {
				rec.Set(enr.IPv6Addr(tt.old6))
			}
			rec.SetSeq(42)
			node := enode.SignNull(&rec, uintID(1)).WithHostname("peer.example")
			d := &dialScheduler{
				dialConfig: dialConfig{log: testlog.Logger(t, log.LvlTrace)},
				ctx:        context.Background(),
				dnsLookupFunc: func(_ context.Context, network, name string) ([]netip.Addr, error) {
					if network != "ip" || name != node.Hostname() {
						t.Fatalf("unexpected lookup: %s %s", network, name)
					}
					return tt.answers, tt.lookupErr
				},
			}
			resolved, err := d.dnsResolveHostname(node)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error: have %v, want %v", err, tt.wantErr)
			}
			if tt.unchanged && resolved != node {
				t.Fatal("unchanged lookup replaced the original node")
			}
			checkIPs := func(n *enode.Node, want4, want6 netip.Addr) {
				t.Helper()
				var got4, got6 netip.Addr
				err4 := n.Load((*enr.IPv4Addr)(&got4))
				err6 := n.Load((*enr.IPv6Addr)(&got6))
				if got4 != want4 || got6 != want6 || (!want4.IsValid() && !enr.IsNotFound(err4)) || (!want6.IsValid() && !enr.IsNotFound(err6)) {
					t.Errorf("IP entries: have %v/%v, want %v/%v", got4, got6, want4, want6)
				}
			}
			checkIPs(resolved, tt.want4, tt.want6)
			checkIPs(node, tt.old4, tt.old6)
			wantIP := tt.want4
			if !wantIP.IsValid() {
				wantIP = tt.want6
			}
			if tt.prefer.IsValid() {
				wantIP = tt.prefer
			}
			endpoint, ok := resolved.TCPEndpoint()
			if !ok || endpoint != netip.AddrPortFrom(wantIP, 30303) {
				t.Errorf("TCP endpoint: have %v, want %v:30303", endpoint, wantIP)
			}
			var metadata string
			if err := resolved.Load(enr.WithEntry("metadata", &metadata)); err != nil || metadata != "preserved" {
				t.Errorf("metadata was not preserved: %q, %v", metadata, err)
			}
			if resolved.ID() != node.ID() || resolved.Seq() != node.Seq() || resolved.Hostname() != node.Hostname() || resolved.UDP() != 30301 {
				t.Fatal("node identity, sequence, hostname or UDP port changed")
			}
		})
	}
}

func TestDialDNSPreferredAddressUsesUsableTCPEndpoint(t *testing.T) {
	ip4 := netip.MustParseAddr("192.0.2.1")
	ip6 := netip.MustParseAddr("2001:db8::1")
	tests := []struct {
		name     string
		setTCP6  bool
		tcp6     uint16
		wantIP   netip.Addr
		wantPort uint16
	}{
		{
			name:     "explicit zero tcp6 skips unusable IPv6 answer",
			setTCP6:  true,
			tcp6:     0,
			wantIP:   ip4,
			wantPort: 30303,
		},
		{
			name:     "resolver order kept when both endpoints are usable",
			setTCP6:  true,
			tcp6:     30304,
			wantIP:   ip6,
			wantPort: 30304,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var rec enr.Record
			rec.Set(enr.IPv4Addr(ip4))
			rec.Set(enr.TCP(30303))
			if tt.setTCP6 {
				rec.Set(enr.TCP6(tt.tcp6))
			}
			rec.Set(enr.UDP(30301))
			node := enode.SignNull(&rec, uintID(1)).WithHostname("peer.example")
			dialer := &dialRecordDialer{calls: make(chan *enode.Node, 1)}
			d := &dialScheduler{
				dialConfig: dialConfig{
					log:    testlog.Logger(t, log.LvlTrace),
					dialer: dialer,
				},
				ctx: context.Background(),
				dnsLookupFunc: func(context.Context, string, string) ([]netip.Addr, error) {
					return []netip.Addr{ip6, ip4}, nil
				},
			}
			resolved, err := d.dnsResolveHostname(node)
			if err != nil {
				t.Fatalf("DNS lookup failed: %v", err)
			}
			if resolved.IPAddr() != tt.wantIP {
				t.Fatalf("preferred IP: have %v, want %v", resolved.IPAddr(), tt.wantIP)
			}
			want := netip.AddrPortFrom(tt.wantIP, tt.wantPort)
			if endpoint, ok := resolved.TCPEndpoint(); !ok || endpoint != want {
				t.Fatalf("TCP endpoint: have %v (ok=%v), want %v", endpoint, ok, want)
			}

			task := newDialTask(node, staticDialedConn)
			task.run(d)
			select {
			case got := <-dialer.calls:
				if ep, ok := got.TCPEndpoint(); !ok || ep != want {
					t.Fatalf("dialed TCP endpoint: have %v (ok=%v), want %v", ep, ok, want)
				}
			case <-time.After(time.Second):
				t.Fatal("dial was not attempted")
			}
		})
	}
}

func TestDialDNSNetRestrict(t *testing.T) {
	ip4 := netip.MustParseAddr("192.0.2.1")
	denied := netip.MustParseAddr("198.51.100.1")
	var restrict netutil.Netlist
	restrict.Add("192.0.2.0/24")
	newScheduler := func(answers []netip.Addr) *dialScheduler {
		return &dialScheduler{
			dialConfig: dialConfig{
				netRestrict: &restrict,
				log:         testlog.Logger(t, log.LvlTrace),
			},
			ctx: context.Background(),
			dnsLookupFunc: func(context.Context, string, string) ([]netip.Addr, error) {
				return answers, nil
			},
		}
	}
	newHost := func() *enode.Node {
		var rec enr.Record
		rec.Set(enr.IPv4Addr(ip4))
		rec.Set(enr.TCP(30303))
		rec.Set(enr.UDP(30301))
		return enode.SignNull(&rec, uintID(1)).WithHostname("peer.example")
	}

	if _, err := newScheduler([]netip.Addr{denied}).dnsResolveHostname(newHost()); !errors.Is(err, errNetRestrict) {
		t.Fatalf("restricted answer error: have %v, want %v", err, errNetRestrict)
	}
	if _, err := newScheduler([]netip.Addr{netip.MustParseAddr("0.0.0.0")}).dnsResolveHostname(newHost()); !errors.Is(err, errNoResolvedIP) {
		t.Fatalf("unusable answer error: have %v, want %v", err, errNoResolvedIP)
	}
	resolved, err := newScheduler([]netip.Addr{denied, ip4}).dnsResolveHostname(newHost())
	if err != nil {
		t.Fatalf("mixed answer lookup failed: %v", err)
	}
	if endpoint, ok := resolved.TCPEndpoint(); !ok || endpoint != netip.AddrPortFrom(ip4, 30303) {
		t.Fatalf("TCP endpoint: have %v (ok=%v), want %v:30303", endpoint, ok, ip4)
	}
}

func TestDialTaskRejectsUnresolvedDestination(t *testing.T) {
	t.Parallel()

	node := newNode(uintID(0x01), ":30303").WithHostname("node-hostname")
	dialer := newDialTestDialer()
	d := &dialScheduler{
		dialConfig: dialConfig{
			log:    testlog.Logger(t, log.LvlTrace),
			dialer: dialer,
		},
		ctx: context.Background(),
		dnsLookupFunc: func(ctx context.Context, network, name string) ([]netip.Addr, error) {
			t.Error("unexpected DNS lookup for dynamic dial task")
			return nil, nil
		},
	}
	task := newDialTask(node, dynDialedConn)
	if err := task.dial(d, task.dest()); !errors.Is(err, errNoResolvedIP) {
		t.Fatalf("dial error: have %v, want %v", err, errNoResolvedIP)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		task.run(d)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("dial task did not finish")
	}
	select {
	case req := <-dialer.init:
		t.Fatalf("unexpected dial to %v", req.n)
	default:
	}
}

type dialRecordDialer struct {
	calls chan *enode.Node
}

func (d *dialRecordDialer) Dial(ctx context.Context, n *enode.Node) (net.Conn, error) {
	d.calls <- n
	return nil, errors.New("unexpected dial")
}

func TestDialSchedRemoveStaticDuringDNSLookup(t *testing.T) {
	t.Parallel()

	node := newNode(uintID(0x01), ":30303").WithHostname("node-hostname")
	dialer := &dialRecordDialer{calls: make(chan *enode.Node, 1)}
	lookupStarted := make(chan struct{})
	releaseLookup := make(chan struct{})
	dialDone := make(chan struct{})
	d := newDialScheduler(dialConfig{
		maxActiveDials: 1,
		maxDialPeers:   1,
		log:            testlog.Logger(t, log.LvlTrace),
		dialer:         dialer,
		dialDone: func(*dialTask) {
			close(dialDone)
		},
	}, newDialTestIterator(), nil)
	t.Cleanup(d.stop)
	d.dnsLookupFunc = func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		close(lookupStarted)
		select {
		case <-releaseLookup:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return []netip.Addr{netip.MustParseAddr("1.2.3.4")}, nil
	}
	d.addStatic(node)
	select {
	case <-lookupStarted:
	case <-time.After(time.Second):
		t.Fatal("DNS lookup did not start")
	}
	d.removeStatic(node)
	d.removeStatic(node)
	close(releaseLookup)
	select {
	case <-dialDone:
	case <-time.After(time.Second):
		t.Fatal("dial task did not finish")
	}
	select {
	case n := <-dialer.calls:
		t.Fatalf("dialed removed static node %v", n)
	default:
	}
}

func TestDialDNSContextDerivedFromScheduler(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var rec enr.Record
	rec.Set(enr.TCP(30303))
	rec.Set(enr.UDP(30303))
	node := enode.SignNull(&rec, uintID(1)).WithHostname("peer.example")
	lookupCalled := false
	d := &dialScheduler{
		dialConfig: dialConfig{log: testlog.Logger(t, log.LvlTrace)},
		ctx:        ctx,
		dnsLookupFunc: func(ctx context.Context, network, name string) ([]netip.Addr, error) {
			lookupCalled = true
			return nil, ctx.Err()
		},
	}
	if _, err := d.dnsResolveHostname(node); !errors.Is(err, context.Canceled) {
		t.Fatalf("error: have %v, want %v", err, context.Canceled)
	}
	if !lookupCalled {
		t.Fatal("DNS lookup was not called")
	}
}

func TestDialDNSRejectsOversizedRecord(t *testing.T) {
	var rec enr.Record
	rec.Set(enr.WithEntry("pad", make([]byte, 220)))
	rec.Set(enr.TCP(30303))
	rec.Set(enr.UDP(30301))
	node := enode.SignNull(&rec, uintID(1)).WithHostname("peer.example")
	d := &dialScheduler{
		dialConfig: dialConfig{log: testlog.Logger(t, log.LvlTrace)},
		ctx:        context.Background(),
		dnsLookupFunc: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("192.0.2.1"),
				netip.MustParseAddr("2001:db8::1"),
			}, nil
		},
	}
	resolved, err := d.dnsResolveHostname(node)
	if err == nil {
		t.Fatal("dnsResolveHostname succeeded for an oversized record")
	}
	if resolved != node {
		t.Fatal("failed DNS reconstruction replaced the original node")
	}
}
