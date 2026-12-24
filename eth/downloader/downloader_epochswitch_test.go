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

package downloader

import (
	"errors"
	"math/big"
	"slices"
	"sync"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// Chain layout shared by most tests below (Epoch=900, Gap=450, V2 from genesis):
//
//	chain:  1200 blocks, automatic pivot = 1200-1-64 = 1135
//	gaps:   gapPivotNumbers(1135) = [450], the gap block of every block in 900-1799, and the
//	        bootstrap gap block 0 of every block in 1-899
//	window: the V2 headers 1-1135, cut at TIPValidatorOrderBlock
const epochSwitchChainLen = 1200

var epochSwitchPivot = uint64(epochSwitchChainLen - 1 - fsMinFullBlocks)

// epochSwitchRecorder stands in for the engine's full check: it records the headers the
// downloader asks about and answers with fail for the numbers listed there.
type epochSwitchRecorder struct {
	lock    sync.Mutex
	visited []uint64
	fail    map[uint64]error
}

func (r *epochSwitchRecorder) verify(header *types.Header) (bool, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	number := header.Number.Uint64()
	r.visited = append(r.visited, number)
	if err, ok := r.fail[number]; ok {
		return true, err
	}
	return number == 901, nil
}

func (r *epochSwitchRecorder) numbers() []uint64 {
	r.lock.Lock()
	defer r.lock.Unlock()
	return slices.Clone(r.visited)
}

// descending lists hi, hi-1, ..., lo.
func descending(hi, lo uint64) []uint64 {
	var out []uint64
	for n := hi; n >= lo; n-- {
		out = append(out, n)
	}
	return out
}

// newEpochSwitchTester syncs from a chain of chainLen blocks; a nil switchBlock keeps the mock
// config's V2 switch block, 900.
func newEpochSwitchTester(t *testing.T, forkBlock, switchBlock *big.Int, chainLen int, fail map[uint64]error) (*downloadTester, *testChain, *epochSwitchRecorder) {
	t.Helper()
	tester := newTester()
	cfg := params.TestXDPoSMockChainConfig.Clone()
	cfg.TIPValidatorOrderBlock = forkBlock
	if switchBlock != nil {
		cfg.XDPoS.V2.SwitchBlock = switchBlock
	}
	tester.configOverride = cfg
	recorder := &epochSwitchRecorder{fail: fail}
	tester.verifyEpochSwitch = recorder.verify
	tester.retainRolledBack = true

	chain := testChainBase.shorten(chainLen)
	tester.newPeer("peer", xdc166, chain)
	return tester, chain, recorder
}

// TestFastSyncVerifiesEpochSwitchesBelowPivot checks which headers below the pivot fast
// sync hands to the full check before it commits the pivot: none while the fork is
// unscheduled or above the pivot, otherwise every V2 header from the fork, or from the
// window start, up to the pivot.
func TestFastSyncVerifiesEpochSwitchesBelowPivot(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		forkBlock *big.Int
		want      []uint64
	}{
		{name: "fork not scheduled", forkBlock: nil, want: nil},
		{name: "fork above the pivot", forkBlock: new(big.Int).SetUint64(epochSwitchPivot + 1), want: nil},
		{name: "fork at the pivot", forkBlock: new(big.Int).SetUint64(epochSwitchPivot), want: []uint64{epochSwitchPivot}},
		{name: "fork inside the window", forkBlock: big.NewInt(1100), want: descending(epochSwitchPivot, 1100)},
		// From genesis the walk starts at the window and stops above the genesis block.
		{name: "fork from genesis", forkBlock: big.NewInt(0), want: descending(epochSwitchPivot, 1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			tester, chain, recorder := newEpochSwitchTester(t, test.forkBlock, big.NewInt(0), epochSwitchChainLen, nil)
			defer tester.terminate()

			if err := tester.sync("peer", nil, FastSync); err != nil {
				t.Fatalf("fast sync failed: %v", err)
			}
			assertOwnChain(t, tester, epochSwitchChainLen)
			if have := recorder.numbers(); !slices.Equal(have, test.want) {
				t.Fatalf("verified headers = %v, want %v", have, test.want)
			}
			pivotHash := chain.headerm[chain.chain[epochSwitchPivot]].Hash()
			if _, ok := tester.ownBlocks[pivotHash]; !ok {
				t.Fatalf("pivot %d not committed", epochSwitchPivot)
			}
		})
	}
}

// TestFastSyncVerifiesBootstrapEpochSwitch covers a chain whose V2 starts in epoch 0, as
// localnet's does. Its first epoch switch is block 1, and every header of that epoch reads
// the bootstrap snapshot, gap block 0, which gapPivotNumbers never lists. The walk has to
// reach block 1 both when gap block 450 is synced (pivot 535) and when no gap block is
// (pivot 235).
func TestFastSyncVerifiesBootstrapEpochSwitch(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		chainLen int
	}{
		{name: "pivot after the first gap block", chainLen: 600},
		{name: "pivot before the first gap block", chainLen: 300},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			tester, _, recorder := newEpochSwitchTester(t, big.NewInt(1), big.NewInt(0), test.chainLen, nil)
			defer tester.terminate()

			if err := tester.sync("peer", nil, FastSync); err != nil {
				t.Fatalf("fast sync failed: %v", err)
			}
			assertOwnChain(t, tester, test.chainLen)
			pivot := uint64(test.chainLen - 1 - fsMinFullBlocks)
			if have, want := recorder.numbers(), descending(pivot, 1); !slices.Equal(have, want) {
				t.Fatalf("verified headers = %v, want %v", have, want)
			}
		})
	}
}

// TestFastSyncSkipsFirstV2EpochAfterV1 covers a chain that switches from V1 to V2 at block 900.
// Every header of its first V2 epoch reads gap block 450, a V1 block: fast sync derives that
// snapshot from state, while full sync rebuilds it from the V2 switch header, so none of those
// headers is checked.
func TestFastSyncSkipsFirstV2EpochAfterV1(t *testing.T) {
	t.Parallel()
	tester, _, recorder := newEpochSwitchTester(t, big.NewInt(901), nil, epochSwitchChainLen, nil)
	defer tester.terminate()

	if err := tester.sync("peer", nil, FastSync); err != nil {
		t.Fatalf("fast sync failed: %v", err)
	}
	assertOwnChain(t, tester, epochSwitchChainLen)
	if have := recorder.numbers(); len(have) != 0 {
		t.Fatalf("verified headers = %v, want none", have)
	}
}

// TestFastSyncRejectsBadEpochSwitchBelowPivot checks the verdict of the full check on an
// epoch switch below the pivot: a header the engine rejects ends the cycle as an invalid
// chain, Synchronise drops the peer, the rejection is recorded, and the head markers are rolled
// back below the rejected header. A local condition of this node ends the cycle, keeps the
// peer and records nothing. Neither commits the pivot.
func TestFastSyncRejectsBadEpochSwitchBelowPivot(t *testing.T) {
	t.Parallel()

	errOrder := errors.New("validators not legit")
	tests := []struct {
		name         string
		err          error
		wantErr      error
		wantLocal    bool
		wantDrop     bool
		wantRejected bool
	}{
		{name: "rejected header", err: errOrder, wantErr: errInvalidChain, wantLocal: false, wantDrop: true, wantRejected: true},
		{name: "local condition", err: consensus.ErrMissingCanonicalGapHeader, wantErr: errLocalInsertFailure, wantLocal: true, wantDrop: false, wantRejected: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			tester, chain, _ := newEpochSwitchTester(t, big.NewInt(901), big.NewInt(0), epochSwitchChainLen, map[uint64]error{901: test.err})
			defer tester.terminate()

			// Synchronise rather than tester.sync: the peer drop is decided there.
			head := chain.headBlock()
			err := tester.downloader.Synchronise("peer", head.Hash(), chain.td(head.Hash()), FastSync)
			if !errors.Is(err, test.wantErr) || !errors.Is(err, test.err) {
				t.Fatalf("fast sync error = %v, want %v wrapping %v", err, test.wantErr, test.err)
			}
			if have := tester.IsLocalInsertError(err); have != test.wantLocal {
				t.Fatalf("IsLocalInsertError(%v) = %v, want %v", err, have, test.wantLocal)
			}
			tester.lock.RLock()
			_, kept := tester.peers["peer"]
			tester.lock.RUnlock()
			if dropped := !kept; dropped != test.wantDrop {
				t.Fatalf("peer dropped = %v, want %v", dropped, test.wantDrop)
			}
			pivotHash := chain.headerm[chain.chain[epochSwitchPivot]].Hash()
			if _, ok := tester.ownBlocks[pivotHash]; ok {
				t.Fatalf("pivot %d committed despite a failed epoch switch below it", epochSwitchPivot)
			}
			tester.lock.RLock()
			_, recorded := tester.rejectedEpochSwitches[chain.headerm[chain.chain[901]].Hash()]
			tester.lock.RUnlock()
			if recorded != test.wantRejected {
				t.Fatalf("epoch switch 901 recorded as rejected = %v, want %v", recorded, test.wantRejected)
			}
			// The header worker may roll back its own unverified headers when any cycle fails,
			// so only the rejection is held to moving the markers below 901.
			if test.wantRejected {
				if head := tester.CurrentHeader().Number.Uint64(); head >= 901 {
					t.Fatalf("head header after the rollback = %d, want below 901", head)
				}
				if head := tester.CurrentSnapBlock().Number.Uint64(); head >= 901 {
					t.Fatalf("head snap block after the rollback = %d, want below 901", head)
				}
			}
		})
	}
}

// TestFastSyncRefusesPivotAboveRejectedEpochSwitch checks that a rejection outlives its cycle:
// once epoch switch 901 is rejected, a later sync of the same chain from another peer is
// refused before the pivot is committed, although the full check passes 901 on that sync,
// as it would for a switch outside a later window.
func TestFastSyncRefusesPivotAboveRejectedEpochSwitch(t *testing.T) {
	t.Parallel()
	errOrder := errors.New("validators not legit")
	tester, chain, recorder := newEpochSwitchTester(t, big.NewInt(901), big.NewInt(0), epochSwitchChainLen, map[uint64]error{901: errOrder})
	defer tester.terminate()

	head := chain.headBlock()
	if err := tester.downloader.Synchronise("peer", head.Hash(), chain.td(head.Hash()), FastSync); !errors.Is(err, errOrder) {
		t.Fatalf("first fast sync error = %v, want %v", err, errOrder)
	}
	recorder.lock.Lock()
	recorder.fail = nil
	visited := len(recorder.visited)
	recorder.lock.Unlock()

	tester.newPeer("peer2", xdc166, chain)
	err := tester.downloader.Synchronise("peer2", head.Hash(), chain.td(head.Hash()), FastSync)
	if !errors.Is(err, errInvalidChain) {
		t.Fatalf("second fast sync error = %v, want %v", err, errInvalidChain)
	}
	if have := len(recorder.numbers()); have != visited {
		t.Fatalf("second fast sync checked %d more headers, want the recorded rejection to refuse it first", have-visited)
	}
	pivotHash := chain.headerm[chain.chain[epochSwitchPivot]].Hash()
	if _, ok := tester.ownBlocks[pivotHash]; ok {
		t.Fatalf("pivot %d committed above a rejected epoch switch", epochSwitchPivot)
	}
}
