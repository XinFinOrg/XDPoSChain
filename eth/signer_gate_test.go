// Copyright 2026 The XDPoSChain Authors
// This file is part of the XDPoSChain library.
//
// The XDPoSChain library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The XDPoSChain library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the XDPoSChain library. If not, see <http://www.gnu.org/licenses/>.

package eth

import (
	"errors"
	"math/big"
	"sync/atomic"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

func TestSignerGateFor(t *testing.T) {
	noEtherbase := errors.New("etherbase must be explicitly specified")

	tests := []struct {
		name     string
		etherErr error
		signer   bool
		want     bool
	}{
		{"no etherbase", noEtherbase, true, false},
		{"steady state, not a signer", nil, false, false},
		{"steady state, signer", nil, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gate := signerGateFor(
				func() (common.Address, error) { return common.Address{}, tt.etherErr },
				func(common.Address) bool { return tt.signer },
			)
			if got := gate(); got != tt.want {
				t.Fatalf("gate() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSignerStatusFor(t *testing.T) {
	syncing := false
	checked := 0
	authorised := true
	status := signerStatusFor(func() bool { return syncing }, func(*types.Header, common.Address) (bool, error) {
		checked++
		return authorised, nil
	})

	syncing = true
	if ok, known := status(common.Address{}); ok || known {
		t.Fatalf("status during a sync = (%v, %v), want (false, false)", ok, known)
	}
	if checked != 0 {
		t.Fatalf("authorised check ran %d times during a sync, want 0", checked)
	}

	syncing = false
	if ok, known := status(common.Address{}); !ok || !known {
		t.Fatalf("status after the sync = (%v, %v), want (true, true)", ok, known)
	}
	if checked != 1 {
		t.Fatalf("authorised check ran %d times after the sync, want 1", checked)
	}

	authorised = false
	if ok, known := status(common.Address{}); ok || !known {
		t.Fatalf("status of an unauthorised address = (%v, %v), want (false, true)", ok, known)
	}
}

// TestSignerChecksAdmitIgnoresSync pins the #3057 fix: the txpool's admission
// test answers for the sender, so a syncing node still admits a candidate's
// special transaction, while this node's own status stays unknown.
func TestSignerChecksAdmitIgnoresSync(t *testing.T) {
	candidate := common.HexToAddress("0x01")
	stranger := common.HexToAddress("0x02")
	isAuthorised := func(_ *types.Header, a common.Address) (bool, error) { return a == candidate, nil }

	admit, status := signerChecks(func() bool { return true }, isAuthorised)

	if ok, err := admit(nil, candidate); err != nil || !ok {
		t.Fatalf("a syncing node rejected a candidate's special transaction: ok=%v err=%v", ok, err)
	}
	if ok, err := admit(nil, stranger); err != nil || ok {
		t.Fatalf("a syncing node admitted a special transaction from a non-candidate: ok=%v err=%v", ok, err)
	}
	if ok, known := status(candidate); ok || known {
		t.Fatalf("own status during a sync = (%v, %v), want (false, false)", ok, known)
	}
}

func TestCanSign(t *testing.T) {
	tests := []struct {
		name   string
		status func(common.Address) (bool, bool)
		want   bool
	}{
		{"no XDPoS", nil, false},
		{"syncing", func(common.Address) (bool, bool) { return false, false }, false},
		{"not a signer", func(common.Address) (bool, bool) { return false, true }, false},
		{"signer", func(common.Address) (bool, bool) { return true, true }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := &Ethereum{signerStatus: tt.status}
			if got := e.canSign(common.Address{}); got != tt.want {
				t.Fatalf("canSign() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestValidateMasternode(t *testing.T) {
	etherbase := common.HexToAddress("0xb8e36187c560bd9c26272c2fcd9a603fe56d5514")

	tests := []struct {
		name           string
		status         func(common.Address) (bool, bool)
		wantAuthorised bool
		wantKnown      bool
		wantErr        bool
	}{
		{"no XDPoS", nil, false, false, true},
		{"syncing", func(common.Address) (bool, bool) { return false, false }, false, false, false},
		{"not a masternode", func(common.Address) (bool, bool) { return false, true }, false, true, false},
		{"masternode", func(common.Address) (bool, bool) { return true, true }, true, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var asked common.Address
			e := &Ethereum{etherbase: etherbase}
			if tt.status != nil {
				e.signerStatus = func(a common.Address) (bool, bool) {
					asked = a
					return tt.status(a)
				}
			}
			authorised, known, err := e.ValidateMasternode()
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if authorised != tt.wantAuthorised || known != tt.wantKnown {
				t.Fatalf("ValidateMasternode() = (%v, %v), want (%v, %v)", authorised, known, tt.wantAuthorised, tt.wantKnown)
			}
			if tt.status != nil && asked != etherbase {
				t.Fatalf("status asked about %s, want the etherbase %s", asked, etherbase)
			}
		})
	}
}

func TestSignerCheckForHeaderScopedAndCached(t *testing.T) {
	signerA := common.HexToAddress("0x01")
	signerB := common.HexToAddress("0x02")
	stranger := common.HexToAddress("0x03")

	hdr1 := &types.Header{Number: big.NewInt(10), Extra: []byte("h1")}
	hdr2 := &types.Header{Number: big.NewInt(11), Extra: []byte("h2")}
	hdr3 := &types.Header{Number: big.NewInt(12), Extra: []byte("h3")}

	var (
		calls       atomic.Int64
		curHdr      *types.Header = hdr1
		lastQueried *types.Header
	)
	check := signerCheckFor(
		func() bool { return false },
		func(h *types.Header) ([]common.Address, error) {
			calls.Add(1)
			lastQueried = h
			switch h.Hash() {
			case hdr1.Hash():
				return []common.Address{signerA}, nil
			case hdr2.Hash():
				return []common.Address{signerB}, nil
			default:
				return []common.Address{signerA, signerB}, nil
			}
		},
		func() *types.Header { return curHdr },
	)

	// Nil header falls back to currentHeader() (hdr1).
	if ok, err := check(nil, signerA); err != nil || !ok {
		t.Fatalf("check(nil, signerA) = (%v, %v), want (true, nil)", ok, err)
	}
	if lastQueried.Hash() != hdr1.Hash() || calls.Load() != 1 {
		t.Fatalf("after first lookup: hash=%s calls=%d, want hdr1 and 1", lastQueried.Hash(), calls.Load())
	}

	// Subsequent lookups at the same header hash hit the cache (even for different addresses).
	if ok, err := check(hdr1, signerB); err != nil || ok {
		t.Fatalf("check(hdr1, signerB) = (%v, %v), want (false, nil)", ok, err)
	}
	if ok, err := check(hdr1, stranger); err != nil || ok {
		t.Fatalf("check(hdr1, stranger) = (%v, %v), want (false, nil)", ok, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("cache miss on same header hash: calls = %d, want 1", calls.Load())
	}

	// Querying a second header populates the second cache slot without evicting hdr1.
	if ok, err := check(hdr2, signerB); err != nil || !ok {
		t.Fatalf("check(hdr2, signerB) = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := check(hdr2, signerA); err != nil || ok {
		t.Fatalf("check(hdr2, signerA) = (%v, %v), want (false, nil)", ok, err)
	}
	if lastQueried.Hash() != hdr2.Hash() || calls.Load() != 2 {
		t.Fatalf("after hdr2 lookup: hash=%s calls=%d, want hdr2 and 2", lastQueried.Hash(), calls.Load())
	}

	// Alternating between hdr1 (lagging pool head) and hdr2 (CurrentHeader) hits both slots.
	curHdr = hdr2
	if ok, err := check(hdr1, signerA); err != nil || !ok {
		t.Fatalf("cached check(hdr1, signerA) = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := check(nil, signerB); err != nil || !ok {
		t.Fatalf("cached check(nil->hdr2, signerB) = (%v, %v), want (true, nil)", ok, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("2-entry cache thrashed while alternating hdr1/hdr2: calls = %d, want 2", calls.Load())
	}

	// A third header evicts hdr1 while keeping hdr2 cached.
	if ok, err := check(hdr3, signerA); err != nil || !ok {
		t.Fatalf("check(hdr3, signerA) = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := check(hdr2, signerB); err != nil || !ok {
		t.Fatalf("cached check(hdr2, signerB) after hdr3 = (%v, %v), want (true, nil)", ok, err)
	}
	if calls.Load() != 3 {
		t.Fatalf("after hdr3 + hdr2 lookup: calls = %d, want 3", calls.Load())
	}
	if ok, err := check(hdr1, signerA); err != nil || !ok {
		t.Fatalf("evicted check(hdr1, signerA) = (%v, %v), want (true, nil)", ok, err)
	}
	if calls.Load() != 4 {
		t.Fatalf("expected hdr1 to be evicted after hdr3: calls = %d, want 4", calls.Load())
	}

	// Nil header with nil currentHeader() returns an error without calling getSigners.
	curHdr = nil
	if ok, err := check(nil, signerA); err == nil || ok {
		t.Fatalf("check(nil, signerA) with nil head = (%v, %v), want (false, error)", ok, err)
	}
	if calls.Load() != 4 {
		t.Fatalf("getSigners should not be called on nil head: calls = %d, want 4", calls.Load())
	}
}

func TestSignerCheckForDoesNotCacheErrors(t *testing.T) {
	signerA := common.HexToAddress("0x01")
	hdr := &types.Header{Number: big.NewInt(20), Extra: []byte("transient")}
	wantErr := errors.New("snapshot unavailable")

	var (
		fail  atomic.Bool
		calls atomic.Int64
	)
	fail.Store(true)

	check := signerCheckFor(
		func() bool { return true },
		func(h *types.Header) ([]common.Address, error) {
			calls.Add(1)
			if fail.Load() {
				return nil, wantErr
			}
			return []common.Address{signerA}, nil
		},
		func() *types.Header { return hdr },
	)

	// First call returns error and must NOT cache it.
	if ok, err := check(hdr, signerA); !errors.Is(err, wantErr) || ok {
		t.Fatalf("first check = (%v, %v), want (false, %v)", ok, err, wantErr)
	}

	// Once snapshot recovers, calling again on the SAME header hash retries and succeeds.
	fail.Store(false)
	if ok, err := check(hdr, signerA); err != nil || !ok {
		t.Fatalf("retry after error = (%v, %v), want (true, nil)", ok, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected error not to be cached (2 calls), got %d", calls.Load())
	}

	// Successful lookup IS cached.
	if ok, err := check(hdr, signerA); err != nil || !ok {
		t.Fatalf("cached check = (%v, %v), want (true, nil)", ok, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected cached hit after success (2 calls), got %d", calls.Load())
	}
}

func TestSignerStatusAndAdmitOnSnapshotError(t *testing.T) {
	candidate := common.HexToAddress("0x01")
	snapErr := errors.New("missing snapshot")

	for _, syncing := range []bool{false, true} {
		admit, status := signerChecks(
			func() bool { return syncing },
			func(*types.Header, common.Address) (bool, error) { return false, snapErr },
		)
		if ok, err := admit(nil, candidate); !errors.Is(err, snapErr) || ok {
			t.Fatalf("syncing=%v admit = (%v, %v), want (false, %v)", syncing, ok, err, snapErr)
		}
		if ok, known := status(candidate); ok || known {
			t.Fatalf("syncing=%v status on snapshot error = (%v, %v), want (false, false)", syncing, ok, known)
		}
	}
}

// TestNoteUnknownSignerSkip checks that a sign slot skipped for an unknown
// signer status counts as a syncing skip only while the node is syncing, so a
// snapshot failure on a synced node does not show up as a sync.
func TestNoteUnknownSignerSkip(t *testing.T) {
	block := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(900)})

	before := skippedSignatureSyncing.Snapshot().Count()
	noteUnknownSignerSkip(func() bool { return false }, block)
	if got := skippedSignatureSyncing.Snapshot().Count(); got != before {
		t.Fatalf("snapshot failure on a synced node counted as syncing: count %d -> %d", before, got)
	}
	noteUnknownSignerSkip(func() bool { return true }, block)
	if got := skippedSignatureSyncing.Snapshot().Count(); got != before+1 {
		t.Fatalf("skip while syncing not counted: count %d -> %d, want %d", before, got, before+1)
	}
}
