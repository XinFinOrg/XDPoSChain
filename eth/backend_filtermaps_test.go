package eth

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/core/filtermaps"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

func TestFilterMapsHeadTrackerRefreshesFinalized(t *testing.T) {
	h1 := &types.Header{Number: big.NewInt(1), Extra: []byte("one")}
	h2 := &types.Header{Number: big.NewInt(2), Extra: []byte("two")}
	h3 := &types.Header{Number: big.NewInt(3), Extra: []byte("three")}

	type targetCall struct {
		view      *filtermaps.ChainView
		finalized uint64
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
	setTarget := func(view *filtermaps.ChainView, finalized uint64) {
		calls = append(calls, targetCall{view: view, finalized: finalized})
	}

	tracker.update(h1, makeView, 5, setTarget)
	tracker.update(h1, makeView, 5, setTarget)
	if len(calls) != 1 || calls[0].view != views[h1] || calls[0].finalized != 5 {
		t.Fatalf("unexpected initial target updates: %+v", calls)
	}

	// A finalized block advance on the same head must refresh the target.
	tracker.update(h1, makeView, 9, setTarget)
	if len(calls) != 2 || calls[1].view != views[h1] || calls[1].finalized != 9 {
		t.Fatalf("finalized advance did not refresh target: %+v", calls)
	}

	tracker.update(h2, makeView, 9, setTarget)
	if len(calls) != 3 || calls[2].view != views[h2] || calls[2].finalized != 9 {
		t.Fatalf("new head did not refresh target: %+v", calls)
	}

	// A failed view creation must leave the previous target untouched.
	tracker.update(h3, makeView, 12, setTarget)
	if len(calls) != 3 {
		t.Fatalf("failed view creation updated the target: %+v", calls)
	}

	tracker.update(h2, makeView, 12, setTarget)
	if len(calls) != 4 || calls[3].view != views[h2] || calls[3].finalized != 12 {
		t.Fatalf("finalized advance after failed view did not refresh target: %+v", calls)
	}
	if viewCall != 3 {
		t.Fatalf("view created %d times, want 3", viewCall)
	}
}
