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
	"errors"
	"math/big"
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/eth/hooks"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// TestSubnetForkAcrossGapAndEpochSwitch verifies that a competing sidechain
// fork spanning BOTH a gap block and an epoch switch validates and caches
// against its own gap block snapshot (via parent-hash ancestry) rather than the
// canonical chain's gap snapshot.
func TestSubnetForkAcrossGapAndEpochSwitch(t *testing.T) {
	// Two independent chains sharing genesis:
	//   - canon: node 1 goes offline from block 20 -> penalized at gap block 30
	//   - fork:  node 2 goes offline from block 20 -> penalized at gap block 30
	// Both chains extend through epoch switch 40 (and fork reaches 42 so it is heavier).
	canon := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	canon.extend(testEpoch-1, nil) // blocks 1..19 shared prefix

	// Build a replica sharing blocks 1..19 to construct the competing fork.
	fork := canon.replica()
	fork.offline = make(map[common.Address]bool)
	for n := uint64(1); n < testEpoch; n++ {
		fork.insert(canon.bc.GetBlockByNumber(n))
	}

	// Canonical branch: node 1 offline from block 20..40 (height 40).
	canonOffline := canon.nodes[1].addr
	canon.offline[canonOffline] = true
	canon.extend(2*testEpoch, nil)

	// Fork branch: node 2 offline from block 20..42 (height 42, heavier).
	forkOffline := fork.nodes[2].addr
	fork.offline[forkOffline] = true
	fork.extend(2*testEpoch+2, nil)

	// Confirm the two branches have different penalties at gap block 30 and
	// different validators at epoch switch 40.
	canonPen, err := canon.engine.EngineV2.GetPenalties(canon.bc, canon.bc.GetHeaderByNumber(2*testEpoch))
	if err != nil || !slices.Equal(canonPen, []common.Address{canonOffline}) {
		t.Fatalf("canon epoch 2 penalties = %v (err %v), want [%v]", canonPen, err, canonOffline)
	}
	forkPen, err := fork.engine.EngineV2.GetPenalties(fork.bc, fork.bc.GetHeaderByNumber(2*testEpoch))
	if err != nil || !slices.Equal(forkPen, []common.Address{forkOffline}) {
		t.Fatalf("fork epoch 2 penalties = %v (err %v), want [%v]", forkPen, err, forkOffline)
	}

	// Feed fork blocks 20..40 into canon one by one while canon stays canonical
	// at height 40 (equal TD): block 40 on the fork is an epoch switch whose
	// Validators match fork gap block 30 (NOT canonical gap block 30).
	for n := uint64(testEpoch); n <= 2*testEpoch; n++ {
		blk := fork.bc.GetBlockByNumber(n)
		if _, err := canon.bc.InsertChain(types.Blocks{blk}); err != nil {
			t.Fatalf("canon failed to import fork block %d: %v", n, err)
		}
	}
	// While still non-canonical, querying GetPenalties on the fork's epoch switch
	// header must return the fork's penalties (NOT canonical penalties).
	forkSwitchHeader := fork.bc.GetHeaderByNumber(2 * testEpoch)
	gotForkPen, err := canon.engine.EngineV2.GetPenalties(canon.bc, forkSwitchHeader)
	if err != nil || !slices.Equal(gotForkPen, []common.Address{forkOffline}) {
		t.Fatalf("non-canonical fork epoch switch penalties = %v (err %v), want [%v]", gotForkPen, err, forkOffline)
	}

	// Now extend canon with fork blocks 41..42 so the heavier fork reorgs canon.
	for n := uint64(2*testEpoch + 1); n <= 2*testEpoch+2; n++ {
		blk := fork.bc.GetBlockByNumber(n)
		if _, err := canon.bc.InsertChain(types.Blocks{blk}); err != nil {
			t.Fatalf("canon failed to reorg onto fork block %d: %v", n, err)
		}
	}
	if canon.head().Hash() != fork.head().Hash() {
		t.Fatalf("canon head = %s, want fork head %s", canon.head().Hash().Hex(), fork.head().Hash().Hex())
	}
	gotHeadPen, err := canon.engine.EngineV2.GetPenalties(canon.bc, canon.head().Header())
	if err != nil || !slices.Equal(gotHeadPen, []common.Address{forkOffline}) {
		t.Fatalf("post-reorg head penalties = %v (err %v), want [%v]", gotHeadPen, err, forkOffline)
	}
}

// TestSubnetMissingGapSnapshotNotCachedAndPropagatesError verifies that when a
// subnet gap snapshot cannot be read:
//  1. GetPenalties returns an error instead of an empty list.
//  2. Masternode lookups still succeed and are cached.
//  3. Once the gap snapshot is restored, GetPenalties immediately returns the
//     real penalties without needing cache eviction.
func TestSubnetMissingGapSnapshotNotCachedAndPropagatesError(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	offline := h.nodes[1].addr
	h.extend(testEpoch-1, nil)
	h.offline[offline] = true
	h.extend(2*testEpoch+2, nil)

	gapHeader := h.bc.GetHeaderByNumber(2*testEpoch - testGap)
	epoch2Header := h.bc.GetHeaderByNumber(2*testEpoch + 1)

	// Open a fresh engine on the same DB with the gap snapshot deleted AND pass
	// a header-only chain reader (no StateAt) so snapshot derivation fails.
	freshEngine, err := XDPoS.New(h.config, h.db)
	if err != nil {
		t.Fatalf("XDPoS.New: %v", err)
	}
	savedBlob, err := rawdb.ReadXdposV2Snapshot(h.db, gapHeader.Hash())
	if err != nil {
		t.Fatalf("read gap snapshot: %v", err)
	}
	rawdb.DeleteXdposSnapshot(h.db, gapHeader.Hash())

	noStateReader := headerOnlyReader{h.bc}

	// Masternode lookup still works during sync even without the gap snapshot.
	if mns := freshEngine.EngineV2.GetMasternodes(noStateReader, epoch2Header); len(mns) != 4 {
		t.Fatalf("GetMasternodes without snapshot = %d, want 4", len(mns))
	}
	// It needs no penalties, so it is cached and walks no ancestors again.
	if mns := freshEngine.EngineV2.GetMasternodes(noHeaderReader{h.bc}, epoch2Header); len(mns) != 4 {
		t.Fatalf("repeated GetMasternodes without snapshot = %d, want 4 from the cache", len(mns))
	}
	// Penalty lookup must fail closed instead of returning an empty slice.
	if pens, err := freshEngine.EngineV2.GetPenalties(noStateReader, epoch2Header); err == nil {
		t.Fatalf("expected error from GetPenalties when gap snapshot unavailable, got penalties=%v", pens)
	}

	// Restore the gap snapshot on disk: GetPenalties must now succeed
	// immediately, although the masternodes of the epoch are cached.
	if err := rawdb.WriteXdposV2Snapshot(h.db, gapHeader.Hash(), savedBlob); err != nil {
		t.Fatalf("restore gap snapshot: %v", err)
	}
	gotPens, err := freshEngine.EngineV2.GetPenalties(noStateReader, epoch2Header)
	if err != nil {
		t.Fatalf("GetPenalties after restoring snapshot failed: %v", err)
	}
	if !slices.Equal(gotPens, []common.Address{offline}) {
		t.Fatalf("GetPenalties after restore = %v, want [%v]", gotPens, offline)
	}
}

// TestSubnetMissingLocalAncestorReturnsGapSnapshotUnavailable verifies that
// missing ancestor headers or bodies in the subnet penalty hook are classified
// with consensus.ErrGapSnapshotUnavailable (a local condition) so batch sync
// preserves its executed prefix instead of dropping a healthy peer.
func TestSubnetMissingLocalAncestorReturnsGapSnapshotUnavailable(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	// Take one masternode offline so the gap block has a pending penalty and
	// enters the comeback block-body scan.
	h.offline[h.nodes[1].addr] = true
	h.extend(testEpoch-testGap, nil)
	gap := h.bc.GetHeaderByNumber(testEpoch - testGap)

	// Missing header case: wrap ChainReader to return nil for block 5.
	mr := &omitHeaderChain{ChainReader: h.bc, omitNum: 5}
	_, err := h.engine.EngineV2.HookPenalty(mr, gap.Number, gap.ParentHash, nil)
	if !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
		t.Fatalf("missing ancestor header error = %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
	}

	// Missing block body case: fresh engine with empty signing-tx cache and a
	// reader returning nil for block 5's body.
	coldEngine, err := XDPoS.New(h.config, h.db)
	if err != nil {
		t.Fatalf("XDPoS.New: %v", err)
	}
	hooks.AttachConsensusV2Hooks(coldEngine, h.bc, h.config)
	mb := &omitBlockChain{ChainReader: h.bc, omitNum: 5}
	_, err = coldEngine.EngineV2.HookPenalty(mb, gap.Number, gap.ParentHash, nil)
	if !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
		t.Fatalf("missing ancestor block body error = %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
	}
}

type headerOnlyReader struct {
	consensus.ChainReader
}

type noHeaderReader struct {
	consensus.ChainReader
}

func (noHeaderReader) GetHeader(common.Hash, uint64) *types.Header { return nil }
func (noHeaderReader) GetHeaderByHash(common.Hash) *types.Header   { return nil }
func (noHeaderReader) GetHeaderByNumber(uint64) *types.Header      { return nil }

type omitHeaderChain struct {
	consensus.ChainReader
	omitNum uint64
}

func (o *omitHeaderChain) GetHeader(hash common.Hash, number uint64) *types.Header {
	if number == o.omitNum {
		return nil
	}
	return o.ChainReader.GetHeader(hash, number)
}

type omitBlockChain struct {
	consensus.ChainReader
	omitNum uint64
}

func (o *omitBlockChain) GetBlock(hash common.Hash, number uint64) *types.Block {
	if number == o.omitNum {
		return nil
	}
	return o.ChainReader.GetBlock(hash, number)
}

// TestSubnetHeavierForkUnblocksPastGapPlusOne verifies that a heavier sidechain
// fork whose blocks up to a gap block were previously written without state
// (because the fork was still lighter than canonical head when those blocks
// arrived) is not permanently stuck at its first gap+1 block when a heavier
// batch arrives: insertChain compares the batch tip TD against canonical head
// TD, rebuilds pruned ancestors, verifies gap+1, and switches to the heavier fork.
func TestSubnetHeavierForkUnblocksPastGapPlusOne(t *testing.T) {
	gapNum := uint64(2*testEpoch - testGap) // 30
	canon := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	canon.extend(testEpoch+5, nil)

	fork := canon.replica()
	fork.offline = make(map[common.Address]bool)
	for n := uint64(1); n <= testEpoch+5; n++ {
		fork.insert(canon.bc.GetBlockByNumber(n))
	}
	canon.offline[canon.nodes[1].addr] = true
	canon.extend(testEpoch+16, nil) // height 36

	fork.offline[fork.nodes[2].addr] = true
	fork.extend(testEpoch+18, func(n uint64) blockOpts {
		if n != gapNum {
			return blockOpts{}
		}
		target := fork.head()
		return blockOpts{txs: func(*types.Header) []*types.Transaction {
			sender := fork.nodes[0]
			return []*types.Transaction{fork.signingTx(sender, fork.stateAtHead().GetNonce(sender.addr), target.NumberU64(), target.Hash())}
		}}
	})

	forkGap := fork.bc.GetHeaderByNumber(gapNum)
	if canon.bc.HasState(forkGap.Root) {
		t.Fatalf("expected fork gap block 30 to have a state root unknown to canon")
	}
	// Step 1: Write fork blocks 26..30 without state (simulating insertSideChain
	// when TD(30) < TD(36)).
	batch := canon.db.NewBatch()
	for n := uint64(testEpoch + 6); n <= gapNum; n++ {
		blk := fork.bc.GetBlockByNumber(n)
		rawdb.WriteBlock(batch, blk)
		rawdb.WriteTd(batch, blk.Hash(), n, new(big.Int).SetUint64(n+1))
	}
	if err := batch.Write(); err != nil {
		t.Fatalf("write stateless sidechain segment: %v", err)
	}

	// Step 2: Deliver the heavier continuation batch 31..38 (starting at gap+1).
	var cont types.Blocks
	for n := gapNum + 1; n <= testEpoch+18; n++ {
		cont = append(cont, fork.bc.GetBlockByNumber(n))
	}
	if _, err := canon.bc.InsertChain(cont); err != nil {
		t.Fatalf("heavier fork batch starting at gap+1 failed: %v", err)
	}
	if canon.head().Hash() != fork.head().Hash() {
		t.Fatalf("canon head = %d (%s), want heavier fork head %d (%s)",
			canon.head().NumberU64(), canon.head().Hash().Hex(),
			fork.head().NumberU64(), fork.head().Hash().Hex())
	}
}

// TestSubnetHeavierForkUnblocksSplitSegments is TestSubnetHeavierForkUnblocksPastGapPlusOne
// with the fork delivered the way full sync hands it over: the downloader cuts a batch right
// after every gap block and right before every epoch switch (splitBlocksForVerification), so
// the first segment above the stateless gap block 30 ends at 39 and its tip (TD 40) is lighter
// than the canonical head 40 (TD 41). The ancestors still have to be rebuilt for gap+1 to
// verify, otherwise the same segment fails on every retry and sync never reaches the heavier
// fork tip in the next segment.
func TestSubnetHeavierForkUnblocksSplitSegments(t *testing.T) {
	gapNum := uint64(2*testEpoch - testGap)    // 30
	switchNum := uint64(2 * testEpoch)         // 40
	forkTip := uint64(2*testEpoch + testGap/2) // 45
	canon := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	canon.extend(testEpoch+5, nil)

	fork := canon.replica()
	fork.offline = make(map[common.Address]bool)
	for n := uint64(1); n <= testEpoch+5; n++ {
		fork.insert(canon.bc.GetBlockByNumber(n))
	}
	canon.offline[canon.nodes[1].addr] = true
	canon.extend(switchNum, nil)

	fork.offline[fork.nodes[2].addr] = true
	fork.extend(forkTip, func(n uint64) blockOpts {
		if n != gapNum {
			return blockOpts{}
		}
		target := fork.head()
		return blockOpts{txs: func(*types.Header) []*types.Transaction {
			sender := fork.nodes[0]
			return []*types.Transaction{fork.signingTx(sender, fork.stateAtHead().GetNonce(sender.addr), target.NumberU64(), target.Hash())}
		}}
	})

	forkGap := fork.bc.GetHeaderByNumber(gapNum)
	if canon.bc.HasState(forkGap.Root) {
		t.Fatalf("expected fork gap block 30 to have a state root unknown to canon")
	}
	// Fork blocks 26..30 stored without state, as insertSideChain leaves a lighter segment.
	batch := canon.db.NewBatch()
	for n := uint64(testEpoch + 6); n <= gapNum; n++ {
		blk := fork.bc.GetBlockByNumber(n)
		rawdb.WriteBlock(batch, blk)
		rawdb.WriteTd(batch, blk.Hash(), n, new(big.Int).SetUint64(n+1))
	}
	if err := batch.Write(); err != nil {
		t.Fatalf("write stateless sidechain segment: %v", err)
	}

	segment := func(from, to uint64) types.Blocks {
		var blocks types.Blocks
		for n := from; n <= to; n++ {
			blocks = append(blocks, fork.bc.GetBlockByNumber(n))
		}
		return blocks
	}
	// Segment 31..39: lighter than the canonical head, but gap+1 needs gap block 30's state.
	if _, err := canon.bc.InsertChain(segment(gapNum+1, switchNum-1)); err != nil {
		t.Fatalf("fork segment 31..39 (lighter than the canonical head) failed: %v", err)
	}
	if canon.head().NumberU64() != switchNum {
		t.Fatalf("canon head moved to %d on a lighter segment, want %d", canon.head().NumberU64(), switchNum)
	}
	// Segment 40..45: the heavier fork tip.
	if _, err := canon.bc.InsertChain(segment(switchNum, forkTip)); err != nil {
		t.Fatalf("fork segment 40..45 failed: %v", err)
	}
	if canon.head().Hash() != fork.head().Hash() {
		t.Fatalf("canon head = %d (%s), want heavier fork head %d (%s)",
			canon.head().NumberU64(), canon.head().Hash().Hex(),
			fork.head().NumberU64(), fork.head().Hash().Hex())
	}
}

// TestSubnetRebuildAcrossGapBlockAndEpochSwitch stores a fork without state from
// before gap block 30 to past epoch switch 40. The switch is checked against the
// snapshot of that gap block, which only exists once the block is executed, so
// the rebuild has to execute up to the gap block before it checks the switch.
func TestSubnetRebuildAcrossGapBlockAndEpochSwitch(t *testing.T) {
	gapNum := uint64(2*testEpoch - testGap) // 30
	sideTip := uint64(2*testEpoch + 1)      // 41
	forkTip := uint64(2*testEpoch + 8)      // 48
	canon := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	canon.extend(testEpoch+5, nil)

	fork := canon.replica()
	fork.offline = make(map[common.Address]bool)
	for n := uint64(1); n <= testEpoch+5; n++ {
		fork.insert(canon.bc.GetBlockByNumber(n))
	}
	canon.offline[canon.nodes[1].addr] = true
	canon.extend(sideTip+1, nil)

	fork.offline[fork.nodes[2].addr] = true
	fork.extend(forkTip, func(n uint64) blockOpts {
		if n != testEpoch+6 {
			return blockOpts{}
		}
		target := fork.head()
		return blockOpts{txs: func(*types.Header) []*types.Transaction {
			sender := fork.nodes[0]
			return []*types.Transaction{fork.signingTx(sender, fork.stateAtHead().GetNonce(sender.addr), target.NumberU64(), target.Hash())}
		}}
	})
	if canon.bc.HasState(fork.bc.GetHeaderByNumber(gapNum).Root) {
		t.Fatalf("expected fork gap block %d to have a state root unknown to canon", gapNum)
	}
	batch := canon.db.NewBatch()
	for n := uint64(testEpoch + 6); n <= sideTip; n++ {
		blk := fork.bc.GetBlockByNumber(n)
		rawdb.WriteBlock(batch, blk)
		rawdb.WriteTd(batch, blk.Hash(), n, new(big.Int).SetUint64(n+1))
	}
	if err := batch.Write(); err != nil {
		t.Fatalf("write stateless sidechain segment: %v", err)
	}

	var blocks types.Blocks
	for n := sideTip + 1; n <= forkTip; n++ {
		blocks = append(blocks, fork.bc.GetBlockByNumber(n))
	}
	if _, err := canon.bc.InsertChain(blocks); err != nil {
		t.Fatalf("import fork blocks %d..%d: %v", sideTip+1, forkTip, err)
	}
	if canon.head().Hash() != fork.head().Hash() {
		t.Fatalf("canon head = %d (%s), want heavier fork head %d (%s)",
			canon.head().NumberU64(), canon.head().Hash().Hex(),
			fork.head().NumberU64(), fork.head().Hash().Hex())
	}
}

// TestSubnetRebuildRaisesSingleHeadEvent checks that an import which rebuilds
// stored ancestors across several gap blocks announces only the final head.
func TestSubnetRebuildRaisesSingleHeadEvent(t *testing.T) {
	const start, stored, tip = 5, 2*testEpoch + 6, 2*testEpoch + 8
	source := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	// A transaction right above start changes the state root, so none of the
	// stored blocks has its state on the importing node.
	source.extend(tip, func(n uint64) blockOpts {
		if n != start+1 {
			return blockOpts{}
		}
		target := source.head()
		return blockOpts{txs: func(*types.Header) []*types.Transaction {
			sender := source.nodes[0]
			return []*types.Transaction{source.signingTx(sender, source.stateAtHead().GetNonce(sender.addr), target.NumberU64(), target.Hash())}
		}}
	})

	r := source.replica()
	for n := uint64(1); n <= start; n++ {
		r.insert(source.bc.GetBlockByNumber(n))
	}
	batch := r.db.NewBatch()
	for n := uint64(start + 1); n <= stored; n++ {
		blk := source.bc.GetBlockByNumber(n)
		rawdb.WriteBlock(batch, blk)
		rawdb.WriteTd(batch, blk.Hash(), n, new(big.Int).SetUint64(n+1))
	}
	if err := batch.Write(); err != nil {
		t.Fatalf("write stateless segment: %v", err)
	}
	if r.bc.HasState(source.bc.GetHeaderByNumber(stored).Root) {
		t.Fatalf("expected stored block %d to have no state", stored)
	}

	heads := make(chan core.ChainHeadEvent, tip)
	sub := r.bc.SubscribeChainHeadEvent(heads)
	defer sub.Unsubscribe()
	if _, err := r.bc.InsertChain(types.Blocks{source.bc.GetBlockByNumber(tip - 1), source.bc.GetBlockByNumber(tip)}); err != nil {
		t.Fatalf("import blocks %d..%d: %v", tip-1, tip, err)
	}
	if r.head().Hash() != source.head().Hash() {
		t.Fatalf("head = %d, want %d", r.head().NumberU64(), tip)
	}
	var got []uint64
	for len(heads) > 0 {
		got = append(got, (<-heads).Block.NumberU64())
	}
	if !slices.Equal(got, []uint64{tip}) {
		t.Fatalf("head events = %v, want [%d]", got, tip)
	}
}

// TestSubnetUnauthenticatedGapPlusOneDoesNotRebuildAncestors verifies that an
// unauthenticated or off-turn gap+1 header built on top of a stateless
// sidechain gap block fails authentication before gap-snapshot verification and
// does not trigger pruned-ancestor rebuilds.
func TestSubnetUnauthenticatedGapPlusOneDoesNotRebuildAncestors(t *testing.T) {
	gapNum := uint64(2*testEpoch - testGap) // 30
	canon := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	canon.extend(testEpoch+5, nil)

	fork := canon.replica()
	fork.offline = make(map[common.Address]bool)
	for n := uint64(1); n <= testEpoch+5; n++ {
		fork.insert(canon.bc.GetBlockByNumber(n))
	}
	canon.offline[canon.nodes[1].addr] = true
	canon.extend(testEpoch+16, nil)

	fork.offline[fork.nodes[2].addr] = true
	fork.extend(gapNum+1, func(n uint64) blockOpts {
		if n != gapNum {
			return blockOpts{}
		}
		target := fork.head()
		return blockOpts{txs: func(*types.Header) []*types.Transaction {
			sender := fork.nodes[0]
			return []*types.Transaction{fork.signingTx(sender, fork.stateAtHead().GetNonce(sender.addr), target.NumberU64(), target.Hash())}
		}}
	})

	forkGap := fork.bc.GetHeaderByNumber(gapNum)
	if canon.bc.HasState(forkGap.Root) {
		t.Fatalf("expected fork gap block %d to have a state root unknown to canon", gapNum)
	}
	batch := canon.db.NewBatch()
	for n := uint64(testEpoch + 6); n <= gapNum; n++ {
		blk := fork.bc.GetBlockByNumber(n)
		rawdb.WriteBlock(batch, blk)
		rawdb.WriteTd(batch, blk.Hash(), n, new(big.Int).SetUint64(n+1))
	}
	if err := batch.Write(); err != nil {
		t.Fatalf("write stateless sidechain segment: %v", err)
	}
	if canon.bc.GetTd(forkGap.Hash(), gapNum) == nil {
		t.Fatalf("expected stored TD for stateless fork gap block %d", gapNum)
	}

	validGapPlusOne := fork.bc.GetBlockByNumber(gapNum + 1)

	zeroSealHdr := types.CopyHeader(validGapPlusOne.Header())
	zeroSealHdr.Coinbase = common.Address{}
	zeroSealHdr.Validator = make([]byte, utils.ExtraSeal)
	zeroSealBlk := validGapPlusOne.WithSeal(zeroSealHdr)

	if err := canon.engine.VerifyHeader(canon.bc, zeroSealBlk.Header(), true); err == nil || errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
		t.Fatalf("VerifyHeader(zero seal) = %v, want non-nil seal error (not ErrGapSnapshotUnavailable)", err)
	}
	if _, err := canon.bc.InsertChain(types.Blocks{zeroSealBlk}); err == nil || errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
		t.Fatalf("InsertChain(zero seal) = %v, want non-nil seal error (not ErrGapSnapshotUnavailable)", err)
	}
	if canon.bc.HasState(forkGap.Root) {
		t.Fatalf("zero-seal gap+1 block rebuilt stateless fork gap block %d", gapNum)
	}

	outsider := fork.nodes[4]
	outsiderHdr := types.CopyHeader(validGapPlusOne.Header())
	outsiderHdr.Coinbase = outsider.addr
	fork.seal(outsiderHdr, outsider.key)
	outsiderBlk := validGapPlusOne.WithSeal(outsiderHdr)

	if err := canon.engine.VerifyHeader(canon.bc, outsiderBlk.Header(), true); !errors.Is(err, utils.ErrValidatorNotWithinMasternodes) {
		t.Fatalf("VerifyHeader(outsider seal) = %v, want %v", err, utils.ErrValidatorNotWithinMasternodes)
	}
	if _, err := canon.bc.InsertChain(types.Blocks{outsiderBlk}); !errors.Is(err, utils.ErrValidatorNotWithinMasternodes) {
		t.Fatalf("InsertChain(outsider seal) = %v, want %v", err, utils.ErrValidatorNotWithinMasternodes)
	}
	if canon.bc.HasState(forkGap.Root) {
		t.Fatalf("outsider-signed gap+1 block rebuilt stateless fork gap block %d", gapNum)
	}

	var offTurn *testNode
	for _, mn := range fork.nodes[:4] {
		if mn.addr != validGapPlusOne.Coinbase() {
			offTurn = mn
			break
		}
	}
	offTurnHdr := types.CopyHeader(validGapPlusOne.Header())
	offTurnHdr.Coinbase = offTurn.addr
	fork.seal(offTurnHdr, offTurn.key)
	offTurnBlk := validGapPlusOne.WithSeal(offTurnHdr)

	if err := canon.engine.VerifyHeader(canon.bc, offTurnBlk.Header(), true); !errors.Is(err, utils.ErrNotItsTurn) {
		t.Fatalf("VerifyHeader(off-turn seal) = %v, want %v", err, utils.ErrNotItsTurn)
	}
	if _, err := canon.bc.InsertChain(types.Blocks{offTurnBlk}); !errors.Is(err, utils.ErrNotItsTurn) {
		t.Fatalf("InsertChain(off-turn seal) = %v, want %v", err, utils.ErrNotItsTurn)
	}
	if canon.bc.HasState(forkGap.Root) {
		t.Fatalf("off-turn gap+1 block rebuilt stateless fork gap block %d", gapNum)
	}

	// Positive contrast: the genuinely signed gap+1 block triggers the rebuild.
	if _, err := canon.bc.InsertChain(types.Blocks{validGapPlusOne}); err != nil {
		t.Fatalf("InsertChain(valid gap+1) failed: %v", err)
	}
	if !canon.bc.HasState(forkGap.Root) {
		t.Fatalf("expected valid gap+1 block to rebuild stateless fork gap block %d", gapNum)
	}
}

// TestSubnetFinalizedForkGapPlusOneDoesNotRebuildAncestors verifies that a
// validly signed gap+1 block on a stateless non-canonical gap block at or below
// the canonical committed block height does not trigger pruned-ancestor rebuilds
// or move the canonical head.
func TestSubnetFinalizedForkGapPlusOneDoesNotRebuildAncestors(t *testing.T) {
	gapNum := uint64(2*testEpoch - testGap) // 30
	canon := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	canon.extend(testEpoch+5, nil)

	fork := canon.replica()
	fork.offline = make(map[common.Address]bool)
	for n := uint64(1); n <= testEpoch+5; n++ {
		fork.insert(canon.bc.GetBlockByNumber(n))
	}
	// Keep all canonical masternodes online so consecutive canonical blocks have
	// continuous rounds and a single QC commits the grandparent under the 3-chain rule.
	canon.extend(testEpoch+16, nil)

	fork.offline[fork.nodes[2].addr] = true
	fork.extend(testEpoch+18, func(n uint64) blockOpts {
		if n != gapNum {
			return blockOpts{}
		}
		target := fork.head()
		return blockOpts{txs: func(*types.Header) []*types.Transaction {
			sender := fork.nodes[0]
			return []*types.Transaction{fork.signingTx(sender, fork.stateAtHead().GetNonce(sender.addr), target.NumberU64(), target.Hash())}
		}}
	})

	forkGap := fork.bc.GetHeaderByNumber(gapNum)
	if canon.bc.GetCanonicalHash(gapNum) == forkGap.Hash() {
		t.Fatalf("expected fork gap block %d to be non-canonical", gapNum)
	}
	if canon.bc.HasState(forkGap.Root) {
		t.Fatalf("expected fork gap block %d to have a state root unknown to canon", gapNum)
	}
	batch := canon.db.NewBatch()
	for n := uint64(testEpoch + 6); n <= gapNum; n++ {
		blk := fork.bc.GetBlockByNumber(n)
		rawdb.WriteBlock(batch, blk)
		rawdb.WriteTd(batch, blk.Hash(), n, new(big.Int).SetUint64(n+1))
	}
	if err := batch.Write(); err != nil {
		t.Fatalf("write stateless sidechain segment: %v", err)
	}
	if canon.bc.GetTd(forkGap.Hash(), gapNum) == nil {
		t.Fatalf("expected stored TD for stateless fork gap block %d", gapNum)
	}

	var cont types.Blocks
	for n := gapNum + 1; n <= testEpoch+18; n++ {
		cont = append(cont, fork.bc.GetBlockByNumber(n))
	}
	// Confirm the gap+1 block passes seal/leader verification and reaches
	// ErrGapSnapshotUnavailable so insertChain enters the finality gate.
	if err := canon.engine.VerifyHeader(canon.bc, cont[0].Header(), true); !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
		t.Fatalf("VerifyHeader(valid gap+1 on stateless fork) = %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
	}

	canonHeadBefore := canon.head()
	for _, qcBlockNum := range []uint64{gapNum + 2, gapNum + 4} {
		wantCommitted := qcBlockNum - 2
		qc := canon.quorumCert(canon.bc.GetBlockByNumber(qcBlockNum))
		if err := canon.engine.EngineV2.SyncInfoHandler(canon.bc, &types.SyncInfo{
			HighestQuorumCert:  qc,
			HighestTimeoutCert: &types.TimeoutCert{},
		}); err != nil {
			t.Fatalf("SyncInfoHandler(block %d): %v", qcBlockNum, err)
		}
		committed := canon.engine.EngineV2.GetLatestCommittedBlockInfo()
		if committed == nil || committed.Number.Uint64() != wantCommitted || canon.bc.GetCanonicalHash(wantCommitted) != committed.Hash {
			t.Fatalf("committed block = %+v, want canonical block %d", committed, wantCommitted)
		}

		if _, err := canon.bc.InsertChain(cont); !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
			t.Fatalf("InsertChain(finalized-away fork, committed=%d) = %v, want %v", wantCommitted, err, consensus.ErrGapSnapshotUnavailable)
		}
		if canon.bc.HasState(forkGap.Root) {
			t.Fatalf("finalized-away fork gap block %d was rebuilt when canonical committed=%d", gapNum, wantCommitted)
		}
		if canon.head().Hash() != canonHeadBefore.Hash() {
			t.Fatalf("canon head = %d (%s), want unchanged %d (%s)",
				canon.head().NumberU64(), canon.head().Hash().Hex(),
				canonHeadBefore.NumberU64(), canonHeadBefore.Hash().Hex())
		}
	}
}

// TestV1VerifierRejectsSubnetHeader verifies that XDPoS_v1 rejects a
// subnet-layout header (Subnet=true) before cascading v1 checks.
func TestV1VerifierRejectsSubnetHeader(t *testing.T) {
	cfg := params.LocalnetChainConfig.Clone()
	cfg.XDPoS.IsSubnet = false
	cfg.XDPoS.V2.SwitchBlock = big.NewInt(int64(cfg.XDPoS.Epoch))
	engine, err := XDPoS.New(cfg, rawdb.NewMemoryDatabase())
	if err != nil {
		t.Fatalf("XDPoS.New: %v", err)
	}
	hdr := &types.Header{
		Number:     big.NewInt(5),
		Difficulty: big.NewInt(1),
		Subnet:     true,
	}
	if err := engine.VerifyHeader(nil, hdr, false); !errors.Is(err, utils.ErrInvalidHeaderLayout) {
		t.Fatalf("v1 VerifyHeader(subnet header) = %v, want %v", err, utils.ErrInvalidHeaderLayout)
	}
}

// TestSubnetForgedEpochSwitchBelowFinalityDoesNotRebuildAncestors covers a node
// whose old canonical blocks carry neither state nor a stored gap snapshot, as
// after fast sync. A forged epoch-switch header on such a canonical parent below
// the committed block reaches ErrGapSnapshotUnavailable through calcMasternodes
// before its seal is checked at all, and its seal would pass anyway, since it
// lists its own signer as the only validator. insertChain must not rebuild the
// canonical history behind that parent: no child of a block below the committed
// block can be adopted.
func TestSubnetForgedEpochSwitchBelowFinalityDoesNotRebuildAncestors(t *testing.T) {
	const (
		switchNum = 2 * testEpoch       // 40
		gapNum    = switchNum - testGap // 30
		headNum   = switchNum + 160     // well past the 128 in-memory states
		parentNum = uint64(switchNum - 1)
	)
	canon := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	// A transfer per block gives every block its own state root, so the old
	// states are really gone once they leave memory.
	sender := canon.nodes[4]
	canon.extend(headNum, func(uint64) blockOpts {
		return blockOpts{txs: func(*types.Header) []*types.Transaction {
			tx := types.NewTransaction(canon.stateAtHead().GetNonce(sender.addr), sender.addr, big.NewInt(0), 21000, big.NewInt(0), nil)
			signed, err := types.SignTx(tx, types.LatestSignerForChainID(canon.config.ChainID), sender.key)
			if err != nil {
				t.Fatal(err)
			}
			return []*types.Transaction{signed}
		}}
	})
	parent := canon.bc.GetHeaderByNumber(parentNum)
	gap := canon.bc.GetHeaderByNumber(gapNum)
	switchBlock := canon.bc.GetBlockByNumber(switchNum)

	// Reopen the node on the same database so only the persisted states remain,
	// and drop the stored snapshot of the old gap block.
	canon.bc.Stop()
	rawdb.DeleteXdposSnapshot(canon.db, gap.Hash())
	node := &subnetHarness{
		t: t, config: canon.config, db: canon.db, genesis: canon.genesis,
		nodes: canon.nodes, byAddr: canon.byAddr, genesisMNs: canon.genesisMNs,
		offline: canon.offline, round: canon.round,
	}
	node.start()
	if node.head().NumberU64() != headNum {
		t.Fatalf("head after restart = %d, want %d", node.head().NumberU64(), headNum)
	}
	if node.bc.HasState(parent.Root) || node.bc.HasState(gap.Root) {
		t.Fatalf("expected no state for canonical blocks %d and %d after restart", parentNum, gapNum)
	}
	if has, _ := rawdb.HasXdposV2Snapshot(node.db, gap.Hash()); has {
		t.Fatalf("expected no stored snapshot for gap block %d", gapNum)
	}

	// Commit a recent canonical block so the finality gate is armed.
	qc := node.quorumCert(node.head())
	if err := node.engine.EngineV2.SyncInfoHandler(node.bc, &types.SyncInfo{HighestQuorumCert: qc, HighestTimeoutCert: &types.TimeoutCert{}}); err != nil {
		t.Fatalf("SyncInfoHandler: %v", err)
	}
	committed := node.engine.EngineV2.GetLatestCommittedBlockInfo()
	if committed == nil || committed.Number.Uint64() <= parentNum || node.bc.GetCanonicalHash(committed.Number.Uint64()) != committed.Hash {
		t.Fatalf("committed block = %+v, want a canonical block above %d", committed, parentNum)
	}

	// Forge the epoch switch: same parent, round and QC as the canonical one, but
	// signed by an outsider that lists itself as the whole validator set.
	attackerKey, _ := crypto.GenerateKey()
	attacker := crypto.PubkeyToAddress(attackerKey.PublicKey)
	forgedHeader := types.CopyHeader(switchBlock.Header())
	forgedHeader.Validators = types.PackAddresses([]common.Address{attacker})
	forgedHeader.Coinbase = attacker
	node.seal(forgedHeader, attackerKey)
	forged := types.NewBlockWithHeader(forgedHeader).WithBody(*switchBlock.Body())

	if err := node.engine.VerifyHeader(node.bc, forgedHeader, true); !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
		t.Fatalf("VerifyHeader(forged epoch switch) = %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
	}
	if _, err := node.bc.InsertChain(types.Blocks{forged}); err == nil {
		t.Fatal("InsertChain accepted a forged epoch-switch block")
	}
	if node.bc.HasState(parent.Root) || node.bc.HasState(gap.Root) {
		t.Fatalf("forged epoch switch on canonical parent %d below committed block %d rebuilt its ancestors", parentNum, committed.Number.Uint64())
	}
	if node.head().NumberU64() != headNum {
		t.Fatalf("head = %d, want unchanged %d", node.head().NumberU64(), headNum)
	}
}
