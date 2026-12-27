package eth

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/filtermaps"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

func finalizedValue(value uint64) func(*filtermaps.ChainView) (uint64, common.Hash) {
	return func(*filtermaps.ChainView) (uint64, common.Hash) {
		return value, common.Hash{}
	}
}

func TestFilterMapsHeadTrackerRefreshesFinalized(t *testing.T) {
	h1 := &types.Header{Number: big.NewInt(1), Extra: []byte("one")}
	h2 := &types.Header{Number: big.NewInt(2), Extra: []byte("two")}
	h3 := &types.Header{Number: big.NewInt(3), Extra: []byte("three")}

	type targetCall struct {
		view          *filtermaps.ChainView
		finalized     uint64
		finalizedHash common.Hash
	}
	var (
		tracker  filterMapsHeadTracker
		calls    []targetCall
		views    = make(map[*types.Header]*filtermaps.ChainView)
		viewCall int
	)
	makeView := func(h *types.Header) *filtermaps.ChainView {
		viewCall++
		if h == h3 {
			return nil
		}
		view := new(filtermaps.ChainView)
		views[h] = view
		return view
	}
	setTarget := func(view *filtermaps.ChainView, finalized uint64, finalizedHash common.Hash) {
		calls = append(calls, targetCall{view: view, finalized: finalized, finalizedHash: finalizedHash})
	}

	tracker.update(h1, makeView, finalizedValue(5), setTarget)
	tracker.update(h1, makeView, finalizedValue(5), setTarget)
	if len(calls) != 1 || calls[0].view != views[h1] || calls[0].finalized != 5 {
		t.Fatalf("unexpected initial target updates: %+v", calls)
	}

	// A finalized block advance on the same head must refresh the target.
	tracker.update(h1, makeView, finalizedValue(9), setTarget)
	if len(calls) != 2 || calls[1].view != views[h1] || calls[1].finalized != 9 {
		t.Fatalf("finalized advance did not refresh target: %+v", calls)
	}

	tracker.update(h2, makeView, finalizedValue(9), setTarget)
	if len(calls) != 3 || calls[2].view != views[h2] || calls[2].finalized != 9 {
		t.Fatalf("new head did not refresh target: %+v", calls)
	}

	// A failed view creation must leave the previous target untouched.
	tracker.update(h3, makeView, finalizedValue(12), setTarget)
	if len(calls) != 3 {
		t.Fatalf("failed view creation updated the target: %+v", calls)
	}

	tracker.update(h2, makeView, finalizedValue(12), setTarget)
	if len(calls) != 4 || calls[3].view != views[h2] || calls[3].finalized != 12 {
		t.Fatalf("finalized advance after failed view did not refresh target: %+v", calls)
	}
	if viewCall != 3 {
		t.Fatalf("view created %d times, want 3", viewCall)
	}

	// A replaced finalized block at the same height must refresh the target.
	hashValue := func(value uint64, hash common.Hash) func(*filtermaps.ChainView) (uint64, common.Hash) {
		return func(*filtermaps.ChainView) (uint64, common.Hash) { return value, hash }
	}
	hash := common.HexToHash("0xabc")
	tracker.update(h2, makeView, hashValue(12, hash), setTarget)
	if len(calls) != 5 || calls[4].view != views[h2] || calls[4].finalized != 12 || calls[4].finalizedHash != hash {
		t.Fatalf("finalized hash change did not refresh target: %+v", calls)
	}
	tracker.update(h2, makeView, hashValue(12, hash), setTarget)
	if len(calls) != 5 {
		t.Fatalf("unchanged finalized hash refreshed target again: %+v", calls)
	}
}

type staticChainViewBackend struct {
	hashes map[uint64]common.Hash
}

func (b staticChainViewBackend) GetHeader(common.Hash, uint64) *types.Header {
	return nil
}

func (b staticChainViewBackend) GetCanonicalHash(number uint64) common.Hash {
	return b.hashes[number]
}

func (b staticChainViewBackend) GetReceiptsByHash(common.Hash) types.Receipts {
	return nil
}

func (b staticChainViewBackend) GetRawReceipts(common.Hash, uint64) types.Receipts {
	return nil
}

type snapshotChainViewBackend struct {
	staticChainViewBackend
	snapshot []common.Hash
}

func (b snapshotChainViewBackend) CanonicalHashSnapshot([]uint64) []common.Hash {
	return b.snapshot
}

func TestCommittedBlockInViewRequiresConsistentSnapshot(t *testing.T) {
	h1 := common.HexToHash("0x01")
	h2 := common.HexToHash("0x02")
	other := common.HexToHash("0x03")
	newView := func(snapshot []common.Hash) *filtermaps.ChainView {
		view := filtermaps.NewChainView(snapshotChainViewBackend{
			staticChainViewBackend: staticChainViewBackend{hashes: map[uint64]common.Hash{1: h1, 2: h2}},
			snapshot:               snapshot,
		}, 2, h2)
		if view == nil {
			t.Fatal("failed to create chain view")
		}
		return view
	}
	info := &types.BlockInfo{Number: big.NewInt(1), Hash: h1}
	if got := committedBlockInView(newView([]common.Hash{h2, h1}), info, nil); got != 1 {
		t.Fatalf("consistent snapshot committedBlockInView = %d, want 1", got)
	}
	if got := committedBlockInView(newView([]common.Hash{other, h1}), info, nil); got != 0 {
		t.Fatalf("reorged view head committedBlockInView = %d, want 0", got)
	}
	if got := committedBlockInView(newView([]common.Hash{h2, other}), info, nil); got != 0 {
		t.Fatalf("off-branch commit committedBlockInView = %d, want 0", got)
	}
	if got := committedBlockInView(newView(nil), info, nil); got != 0 {
		t.Fatalf("unavailable snapshot committedBlockInView = %d, want 0", got)
	}
}

func TestCommittedBlockInView(t *testing.T) {
	h1 := common.HexToHash("0x01")
	h2 := common.HexToHash("0x02")
	other := common.HexToHash("0x03")
	view := filtermaps.NewChainView(staticChainViewBackend{hashes: map[uint64]common.Hash{1: h1, 2: h2}}, 2, h2)
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	tests := []struct {
		name string
		view *filtermaps.ChainView
		info *types.BlockInfo
		want uint64
	}{
		{"canonical", view, &types.BlockInfo{Number: big.NewInt(1), Hash: h1}, 1},
		{"head", view, &types.BlockInfo{Number: big.NewInt(2), Hash: h2}, 2},
		{"off-canonical", view, &types.BlockInfo{Number: big.NewInt(1), Hash: other}, 0},
		{"above head", view, &types.BlockInfo{Number: big.NewInt(3), Hash: h2}, 0},
		{"nil view", nil, &types.BlockInfo{Number: big.NewInt(1), Hash: h1}, 0},
		{"nil info", view, nil, 0},
		{"nil number", view, &types.BlockInfo{Hash: h1}, 0},
	}
	for _, tt := range tests {
		if got := committedBlockInView(tt.view, tt.info, nil); got != tt.want {
			t.Errorf("%s: committedBlockInView = %d, want %d", tt.name, got, tt.want)
		}
	}
	if got := committedBlockInView(view, &types.BlockInfo{Number: big.NewInt(1), Hash: h1}, func() bool { return true }); got != 0 {
		t.Errorf("stopped committedBlockInView = %d, want 0", got)
	}
}
