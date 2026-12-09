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

package subnet_tests

import (
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// TestSubnetForkAcrossGapAndEpochSwitch builds two competing branches from
// before epoch 1's gap block where different masternodes go offline on each
// branch, and verifies that a heavier fork spanning both its own gap block and
// epoch switch reorgs cleanly with its own Validators and Penalties.
func TestSubnetForkAcrossGapAndEpochSwitch(t *testing.T) {
	// Common prefix through epoch 1 switch (block 20); both branches diverge in
	// epoch 1 before gap block 30, with a different masternode offline on each
	// branch, producing different epoch 2 (block 40) Validators & Penalties.
	branchA := newSubnetHarness(t, 4, []int64{50, 40, 30, 20, 10}, 4)
	branchA.extend(testEpoch-1, nil) // block 19 (right before epoch 1 switch)
	forkPoint := branchA.head()

	branchB := branchA.replica()
	var prefix types.Blocks
	for n := uint64(1); n <= forkPoint.NumberU64(); n++ {
		prefix = append(prefix, branchA.bc.GetBlockByNumber(n))
	}
	if _, err := branchB.bc.InsertChain(prefix); err != nil {
		t.Fatalf("seed branchB prefix: %v", err)
	}

	// Diverge on branch A: node[3] offline across epoch 1 -> penalized at epoch 2 switch (block 40).
	branchA.offline[branchA.nodes[3].addr] = true
	branchA.extend(2*testEpoch, nil)
	swA := branchA.bc.GetHeaderByNumber(2 * testEpoch)
	if !slices.Equal(common.ExtractAddressFromBytes(swA.Penalties), []common.Address{branchA.nodes[3].addr}) {
		t.Fatalf("branchA epoch 2 penalties = %v, want [%s]", common.ExtractAddressFromBytes(swA.Penalties), branchA.nodes[3].addr.Hex())
	}

	// Diverge on branch B: node[2] offline instead, advancing the round on block 20
	// so branch B blocks differ from branch A, and extending to block 42 (heavier).
	branchB.offline = map[common.Address]bool{branchB.nodes[2].addr: true}
	branchB.round = map[common.Hash]types.Round{forkPoint.Hash(): branchA.round[forkPoint.Hash()]}
	branchB.extend(2*testEpoch+2, func(n uint64) blockOpts {
		if n == forkPoint.NumberU64()+1 {
			return blockOpts{round: branchA.round[forkPoint.Hash()] + 4}
		}
		return blockOpts{}
	})
	swB := branchB.bc.GetHeaderByNumber(2 * testEpoch)
	if !slices.Equal(common.ExtractAddressFromBytes(swB.Penalties), []common.Address{branchB.nodes[2].addr}) {
		t.Fatalf("branchB epoch 2 penalties = %v, want [%s]", common.ExtractAddressFromBytes(swB.Penalties), branchB.nodes[2].addr.Hex())
	}

	// Import branch B's diverging blocks into branch A; branch A must reorg onto
	// branch B, deriving branch B's non-canonical gap snapshot along the way.
	var forkBlocks types.Blocks
	for n := forkPoint.NumberU64() + 1; n <= branchB.head().NumberU64(); n++ {
		forkBlocks = append(forkBlocks, branchB.bc.GetBlockByNumber(n))
	}
	for len(forkBlocks) > 0 {
		n, err := branchA.bc.InsertChain(forkBlocks)
		if err == nil {
			break
		}
		if n == 0 {
			t.Fatalf("reorg onto heavier branch B stalled: %v", err)
		}
		forkBlocks = forkBlocks[n:]
	}

	if branchA.head().Hash() != branchB.head().Hash() {
		t.Fatalf("branchA head = %d (%s), want branchB %d (%s)", branchA.head().NumberU64(), branchA.head().Hash(), branchB.head().NumberU64(), branchB.head().Hash())
	}
	reorgedSw := branchA.bc.GetHeaderByNumber(2 * testEpoch)
	if !slices.Equal(common.ExtractAddressFromBytes(reorgedSw.Penalties), []common.Address{branchB.nodes[2].addr}) {
		t.Fatalf("reorged epoch 2 penalties = %v, want [%s]", common.ExtractAddressFromBytes(reorgedSw.Penalties), branchB.nodes[2].addr.Hex())
	}
}

// TestSubnetFastSyncReceiptChainAndBuildGapSnapshot verifies both fast-sync
// subnet gap-snapshot derivation cases under Option B:
//  1. When pivot >= gap+Gap (epoch switch at or below pivot): penalties come
//     directly from the epoch switch header.
//  2. When gap < pivot < gap+Gap (pivot sits between gap and epoch switch):
//     InsertReceiptChain has already committed blocks & receipts below pivot,
//     so engine.BuildGapSnapshot derives the exact penalties without state
//     execution of earlier blocks.
func TestSubnetFastSyncReceiptChainAndBuildGapSnapshot(t *testing.T) {
	src := newSubnetHarness(t, 4, []int64{50, 40, 30, 20, 10}, 4)
	offline := src.nodes[3].addr
	src.offline[offline] = true
	src.extend(testEpoch+2, nil) // through block 22 (gap=10, switch=20)

	gapNum := uint64(testEpoch - testGap)
	gapBlk := src.bc.GetBlockByNumber(gapNum)
	swHdr := src.bc.GetHeaderByNumber(testEpoch)

	// Case 1: epoch switch (block 20) already at/below pivot -> penalties in swHdr.Penalties.
	if pens := common.ExtractAddressFromBytes(swHdr.Penalties); !slices.Equal(pens, []common.Address{offline}) {
		t.Fatalf("epoch switch penalties = %v, want [%s]", pens, offline.Hex())
	}

	// Case 2: simulate a fast-sync node whose pivot is block 15 (gap=10 < pivot=15 < switch=20).
	// Insert headers + receipt chain for blocks 1..14 (no state execution!), then sync
	// gap block 10's state and call engine.BuildGapSnapshot.
	dst := src.replica()
	var (
		headers  []*types.Header
		blocks   types.Blocks
		receipts []types.Receipts
	)
	for n := uint64(1); n < gapNum+5; n++ {
		blk := src.bc.GetBlockByNumber(n)
		headers = append(headers, blk.Header())
		blocks = append(blocks, blk)
		receipts = append(receipts, src.bc.GetReceiptsByHash(blk.Hash()))
	}
	if _, err := dst.bc.InsertHeaderChain(headers, 0); err != nil {
		t.Fatalf("InsertHeaderChain: %v", err)
	}
	if _, err := dst.bc.InsertReceiptChain(blocks, receipts); err != nil {
		t.Fatalf("InsertReceiptChain: %v", err)
	}

	// Use gap block 10's state (as synced via stateSync during fast sync).
	gapState, err := src.bc.StateAt(gapBlk.Root())
	if err != nil {
		t.Fatalf("StateAt(gap): %v", err)
	}
	snap, err := dst.engine.BuildGapSnapshot(dst.bc, gapState, gapBlk.Header())
	if err != nil {
		t.Fatalf("BuildGapSnapshot on fast-sync receipt chain: %v", err)
	}
	if !slices.Equal(snap.NextEpochPenalties, []common.Address{offline}) {
		t.Fatalf("derived fast-sync penalties = %v, want [%s]", snap.NextEpochPenalties, offline.Hex())
	}
}
