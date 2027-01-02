package p2p

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/metrics"
)

var enableTestMetricsOnce sync.Once

func enableTestMetrics(t *testing.T) {
	t.Helper()
	enableTestMetricsOnce.Do(metrics.Enable)
	if !metrics.Enabled() {
		t.Fatal("metrics are not enabled")
	}
}

func isolateMeters(t *testing.T, targets ...**metrics.Meter) {
	t.Helper()
	for _, target := range targets {
		orig := *target
		*target = metrics.NewInactiveMeter()
		t.Cleanup(func() { *target = orig })
	}
}

type namedMeter struct {
	name  string
	meter *metrics.Meter
}

func snapshotMeters(meters []namedMeter) []int64 {
	counts := make([]int64, len(meters))
	for i, m := range meters {
		counts[i] = m.meter.Snapshot().Count()
	}
	return counts
}

func checkMeterDelta(t *testing.T, meters []namedMeter, before []int64, want *metrics.Meter) {
	t.Helper()
	for i, m := range meters {
		wantDelta := int64(0)
		if m.meter == want {
			wantDelta = 1
		}
		if got := m.meter.Snapshot().Count() - before[i]; got != wantDelta {
			t.Errorf("%s meter count delta = %d, want %d", m.name, got, wantDelta)
		}
	}
}

func TestMarkDialErrorMetrics(t *testing.T) {
	enableTestMetrics(t)
	isolateMeters(t,
		&dialTooManyPeers,
		&dialAlreadyConnected,
		&dialSelf,
		&dialUselessPeer,
		&dialUnexpectedIdentity,
		&dialProtoHandshakeError,
		&dialEncHandshakeError,
		&dialOtherError,
		&dialConnectionError,
	)

	meters := []namedMeter{
		{"saturated", dialTooManyPeers},
		{"known", dialAlreadyConnected},
		{"self", dialSelf},
		{"useless", dialUselessPeer},
		{"id/unexpected", dialUnexpectedIdentity},
		{"rlpx/proto", dialProtoHandshakeError},
		{"rlpx/enc", dialEncHandshakeError},
		{"other", dialOtherError},
		{"connection", dialConnectionError},
	}
	tests := []struct {
		name string
		err  error
		want *metrics.Meter
	}{
		{"too many peers", fmt.Errorf("handshake failed: %w", DiscTooManyPeers), dialTooManyPeers},
		{"already connected", fmt.Errorf("handshake failed: %w", DiscAlreadyConnected), dialAlreadyConnected},
		{"self", fmt.Errorf("handshake failed: %w", DiscSelf), dialSelf},
		{"useless peer", fmt.Errorf("handshake failed: %w", DiscUselessPeer), dialUselessPeer},
		{"unexpected identity", fmt.Errorf("handshake failed: %w", DiscUnexpectedIdentity), dialUnexpectedIdentity},
		{"wrapped protocol error", fmt.Errorf("setup failed: %w", &protoHandshakeError{err: errors.New("bad handshake")}), dialProtoHandshakeError},
		{"wrapped enc error", fmt.Errorf("handshake failed: %w", errEncHandshakeError), dialEncHandshakeError},
		{"other fallback", errors.New("unexpected failure"), dialOtherError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := snapshotMeters(meters)
			markDialError(tt.err)
			checkMeterDelta(t, meters, before, tt.want)
		})
	}
}

func TestMarkServeErrorMetrics(t *testing.T) {
	enableTestMetrics(t)
	isolateMeters(t,
		&serveTooManyPeers,
		&serveAlreadyConnected,
		&serveSelf,
		&serveUselessPeer,
		&serveUnexpectedIdentity,
		&serveProtoHandshakeError,
		&serveEncHandshakeError,
		&serveOtherError,
	)

	meters := []namedMeter{
		{"saturated", serveTooManyPeers},
		{"known", serveAlreadyConnected},
		{"self", serveSelf},
		{"useless", serveUselessPeer},
		{"id/unexpected", serveUnexpectedIdentity},
		{"rlpx/proto", serveProtoHandshakeError},
		{"rlpx/enc", serveEncHandshakeError},
		{"other", serveOtherError},
	}
	tests := []struct {
		name string
		err  error
		want *metrics.Meter
	}{
		{"too many peers", fmt.Errorf("handshake failed: %w", DiscTooManyPeers), serveTooManyPeers},
		{"already connected", fmt.Errorf("handshake failed: %w", DiscAlreadyConnected), serveAlreadyConnected},
		{"self", fmt.Errorf("handshake failed: %w", DiscSelf), serveSelf},
		{"useless peer", fmt.Errorf("handshake failed: %w", DiscUselessPeer), serveUselessPeer},
		{"unexpected identity", fmt.Errorf("handshake failed: %w", DiscUnexpectedIdentity), serveUnexpectedIdentity},
		{"wrapped protocol error", fmt.Errorf("setup failed: %w", &protoHandshakeError{err: errors.New("bad handshake")}), serveProtoHandshakeError},
		{"wrapped enc error", fmt.Errorf("handshake failed: %w", errEncHandshakeError), serveEncHandshakeError},
		{"other disc reason", fmt.Errorf("handshake failed: %w", DiscNetworkError), serveOtherError},
		{"other fallback", errors.New("unexpected failure"), serveOtherError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := snapshotMeters(meters)
			markServeError(tt.err)
			checkMeterDelta(t, meters, before, tt.want)
		})
	}
}
