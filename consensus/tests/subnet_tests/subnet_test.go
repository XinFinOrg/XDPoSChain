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
	"bytes"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/engines/engine_v2"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

func assertAddresses(t *testing.T, what string, got []byte, want []common.Address) {
	t.Helper()
	if !bytes.Equal(got, types.PackAddresses(want)) {
		t.Fatalf("%s: got %x (%v), want %x (%v)", what, got, common.ExtractAddressFromBytes(got), types.PackAddresses(want), want)
	}
}

// A subnet with all masternodes online: the subnet fields appear exactly on
// the blocks the specification names, with the expected contents, and the
// masternode cap applies at the epoch switch.
func TestSubnetHappyPath(t *testing.T) {
	// Five candidates with decreasing stakes, four of them masternodes at
	// genesis, a cap of four.
	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	candidates := h.addrs(h.nodes)
	h.extend(3*testEpoch+testEpoch/2, nil)

	for n := uint64(1); n <= h.head().NumberU64(); n++ {
		header := h.bc.GetHeaderByNumber(n)
		if !header.Subnet {
			t.Fatalf("block %d does not use the subnet layout", n)
		}
		switch {
		case n == 1:
			// Block 1 publishes the genesis snapshot.
			assertAddresses(t, "block 1 next validators", header.NextValidators, h.genesisMNs)
			assertAddresses(t, "block 1 penalties", header.Penalties, nil)
		case n%testEpoch == testEpoch-testGap+1:
			assertAddresses(t, "gap+1 next validators", header.NextValidators, candidates)
			assertAddresses(t, "gap+1 penalties", header.Penalties, nil)
		default:
			if len(header.NextValidators) != 0 || len(header.Penalties) != 0 {
				t.Fatalf("block %d carries next validators or penalties", n)
			}
		}
		if n%testEpoch == 0 {
			assertAddresses(t, "epoch switch validators", header.Validators, candidates[:4])
		} else if len(header.Validators) != 0 {
			t.Fatalf("block %d carries validators", n)
		}
	}

	// The gap blocks stored the stake-sorted candidates and no penalties.
	for gap := uint64(testEpoch - testGap); gap < h.head().NumberU64(); gap += testEpoch {
		snap := h.storedSnapshot(h.bc.GetHeaderByNumber(gap).Hash())
		if !slices.Equal(snap.NextEpochCandidates, candidates) || len(snap.NextEpochPenalties) != 0 {
			t.Fatalf("gap block %d snapshot: candidates %v penalties %v", gap, snap.NextEpochCandidates, snap.NextEpochPenalties)
		}
	}

	// Epoch numbering and lookups follow block numbers.
	v2 := h.engine.EngineV2
	for _, n := range []uint64{0, 1, testEpoch - 1, testEpoch, 2*testEpoch + 3} {
		header := h.bc.GetHeaderByNumber(n)
		isSwitch, epoch, err := v2.IsEpochSwitch(header)
		if err != nil || isSwitch != (n%testEpoch == 0) || epoch != n/testEpoch {
			t.Fatalf("IsEpochSwitch(%d) = %v, %d, %v", n, isSwitch, epoch, err)
		}
		switchNum, epochNum, err := v2.GetCurrentEpochSwitchBlock(h.bc, header.Number)
		if err != nil || switchNum != n-n%testEpoch || epochNum != n/testEpoch {
			t.Fatalf("GetCurrentEpochSwitchBlock(%d) = %d, %d, %v", n, switchNum, epochNum, err)
		}
	}
	for epoch := uint64(0); epoch <= 3; epoch++ {
		info, err := v2.GetBlockByEpochNumber(h.bc, epoch)
		if err != nil || info.Number.Uint64() != epoch*testEpoch {
			t.Fatalf("GetBlockByEpochNumber(%d) = %v, %v", epoch, info, err)
		}
	}
	if mns := v2.GetMasternodes(h.bc, h.head().Header()); !slices.Equal(mns, candidates[:4]) {
		t.Fatalf("GetMasternodes = %v", mns)
	}
	if standby, err := v2.GetStandbynodes(h.bc, h.head().Header()); err != nil || !slices.Equal(standby, candidates[4:]) {
		t.Fatalf("GetStandbynodes = %v, err = %v", standby, err)
	}

	// Stored headers keep the subnet layout and hash.
	head := h.head()
	enc, err := rlp.EncodeToBytes(head.Header())
	if err != nil {
		t.Fatal(err)
	}
	var dec types.Header
	if err := rlp.DecodeBytes(enc, &dec); err != nil || !dec.Subnet || dec.Hash() != head.Hash() {
		t.Fatalf("head header round trip: subnet %v, hash %v, err %v", dec.Subnet, dec.Hash() == head.Hash(), err)
	}
}

// Headers that break the subnet rules are rejected with the matching error.
func TestSubnetHeaderVerification(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	candidates := h.addrs(h.nodes)

	verify := func(block *types.Block) error {
		return h.engine.VerifyHeader(h.bc, block.Header(), true)
	}
	expect := func(name string, block *types.Block, want error) {
		t.Helper()
		if err := verify(block); !errors.Is(err, want) {
			t.Fatalf("%s: got %v, want %v", name, err, want)
		}
	}

	// Block 1 must publish the genesis snapshot.
	expect("block 1 without next validators", h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		hd.NextValidators = nil
	}}), utils.ErrNextEpochValidatorsNotLegit)
	expect("block 1 with penalties", h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		hd.Penalties = types.PackAddresses(candidates[:1])
	}}), utils.ErrPenaltiesNotLegit)
	h.extend(1, nil)

	expect("next validators on an ordinary block", h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		hd.NextValidators = types.PackAddresses(candidates)
	}}), utils.ErrInvalidFieldInNonGapPlusOneBlock)
	expect("penalties on an ordinary block", h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		hd.Penalties = types.PackAddresses(candidates[:1])
	}}), utils.ErrInvalidFieldInNonGapPlusOneBlock)
	expect("validators on an ordinary block", h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		hd.Validators = types.PackAddresses(candidates)
	}}), utils.ErrInvalidFieldInNonEpochSwitch)

	// A legacy-layout header is refused even when it is otherwise valid.
	legacy := h.buildBlock(h.head(), blockOpts{})
	legacyHeader := legacy.Header()
	legacyHeader.Subnet = false
	expect("legacy layout", types.NewBlockWithHeader(legacyHeader), utils.ErrInvalidHeaderLayout)

	// The block after the gap block must publish the stored snapshot.
	h.extend(testEpoch-testGap, nil)
	expect("gap+1 without next validators", h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		hd.NextValidators = nil
	}}), utils.ErrNextEpochValidatorsNotLegit)
	expect("gap+1 with an extra candidate", h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		hd.NextValidators = append(hd.NextValidators, common.HexToAddress("0x1234").Bytes()...)
	}}), utils.ErrNextEpochValidatorsNotLegit)
	expect("gap+1 with a made-up penalty", h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		hd.Penalties = types.PackAddresses(candidates[1:2])
	}}), utils.ErrPenaltiesNotLegit)
	// The published candidates are compared as a set.
	reordered := h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		addrs := common.ExtractAddressFromBytes(hd.NextValidators)
		slices.Reverse(addrs)
		hd.NextValidators = types.PackAddresses(addrs)
	}})
	if err := verify(reordered); err != nil {
		t.Fatalf("gap+1 with reordered candidates: %v", err)
	}

	// Epoch switch masternodes must match the computed candidate order exactly
	// (TIPValidatorOrderBlock = 0), matching Nethermind's XdcSubnetSealValidator.
	// Any permutation is rejected on both full and reduced verification, including
	// when a non-leader places itself at leaderIndex and seals the header.
	h.extend(testEpoch-1, nil)
	reorderedWrongLeader := h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		addrs := common.ExtractAddressFromBytes(hd.Validators)
		addrs[0], addrs[1] = addrs[1], addrs[0]
		hd.Validators = types.PackAddresses(addrs)
	}})
	expect("epoch switch with reordered validators (0,1 swap)", reorderedWrongLeader, utils.ErrValidatorsNotLegit)
	if err := h.engine.VerifyHeader(h.bc, reorderedWrongLeader.Header(), false); !errors.Is(err, utils.ErrValidatorsNotLegit) {
		t.Fatalf("fullVerify=false on reordered (0,1 swap): got %v, want %v", err, utils.ErrValidatorsNotLegit)
	}
	reorderedSwitch := h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		addrs := common.ExtractAddressFromBytes(hd.Validators)
		addrs[2], addrs[3] = addrs[3], addrs[2]
		hd.Validators = types.PackAddresses(addrs)
	}})
	expect("epoch switch with reordered validators (2,3 swap)", reorderedSwitch, utils.ErrValidatorsNotLegit)
	if err := h.engine.VerifyHeader(h.bc, reorderedSwitch.Header(), false); !errors.Is(err, utils.ErrValidatorsNotLegit) {
		t.Fatalf("fullVerify=false on reordered (2,3 swap): got %v, want %v", err, utils.ErrValidatorsNotLegit)
	}
	// Adversarial case: a non-leader swaps itself into leaderIndex and seals
	// the epoch switch with its own key.
	selfPromoted := h.buildBlock(h.head(), blockOpts{})
	selfHdr := selfPromoted.Header()
	addrs := common.ExtractAddressFromBytes(selfHdr.Validators)
	round := h.round[selfPromoted.Hash()]
	leaderIdx := int(uint64(round) % testEpoch % uint64(len(addrs)))
	otherIdx := (leaderIdx + 1) % len(addrs)
	nonLeader := h.byAddr[addrs[otherIdx]]
	addrs[leaderIdx], addrs[otherIdx] = addrs[otherIdx], addrs[leaderIdx]
	selfHdr.Validators = types.PackAddresses(addrs)
	selfHdr.Coinbase = nonLeader.addr
	h.seal(selfHdr, nonLeader.key)
	expect("epoch switch with non-leader self-promotion", types.NewBlockWithHeader(selfHdr), utils.ErrValidatorsNotLegit)
	if err := h.engine.VerifyHeader(h.bc, selfHdr, false); !errors.Is(err, utils.ErrValidatorsNotLegit) {
		t.Fatalf("fullVerify=false on non-leader self-promotion: got %v, want %v", err, utils.ErrValidatorsNotLegit)
	}
	expect("epoch switch missing a masternode", h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		hd.Validators = types.PackAddresses(candidates[:3])
	}}), utils.ErrValidatorsNotLegit)
	expect("epoch switch over the cap", h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		hd.Validators = types.PackAddresses(candidates)
	}}), utils.ErrValidatorsNotLegit)
	expect("epoch switch with penalties", h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		hd.Penalties = types.PackAddresses(candidates[4:])
	}}), utils.ErrInvalidFieldInNonGapPlusOneBlock)
	good := h.buildBlock(h.head(), blockOpts{})
	if err := verify(good); err != nil {
		t.Fatalf("valid epoch switch block: %v", err)
	}
	h.insert(good)
	if !bytes.Equal(h.head().Header().Validators, types.PackAddresses(candidates[:4])) {
		t.Fatal("epoch switch block did not keep its validators")
	}
}

// The engine's own Prepare, the miner path, fills the subnet fields exactly as
// the specification-built blocks of the harness carry them.
func TestSubnetPrepareMatchesSpecification(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	v2 := h.engine.EngineV2
	for _, target := range []uint64{1, 2, testEpoch - testGap, testEpoch - testGap + 1, testEpoch, testEpoch + 1, 2*testEpoch - testGap + 1, 2 * testEpoch} {
		h.extend(target-1, nil)
		parent := h.head()
		qc := h.quorumCert(parent)
		if err := v2.SyncInfoHandler(h.bc, &types.SyncInfo{HighestQuorumCert: qc, HighestTimeoutCert: &types.TimeoutCert{}}); err != nil {
			t.Fatalf("block %d: sync info: %v", target, err)
		}
		want := h.buildBlock(parent, blockOpts{})
		leader := h.byAddr[want.Coinbase()]
		h.engine.Authorize(leader.addr, func(_ accounts.Account, hash []byte) ([]byte, error) {
			return crypto.Sign(hash, leader.key)
		})

		header := &types.Header{
			ParentHash: parent.Hash(),
			Number:     new(big.Int).SetUint64(target),
			GasLimit:   testGasLimit,
			Coinbase:   leader.addr,
		}
		if err := h.engine.Prepare(h.bc, header); err != nil {
			t.Fatalf("block %d: prepare: %v", target, err)
		}
		if !header.Subnet {
			t.Fatalf("block %d: prepared header does not use the subnet layout", target)
		}
		wantHeader := want.Header()
		for _, field := range []struct {
			name      string
			got, want []byte
		}{
			{"validators", header.Validators, wantHeader.Validators},
			{"nextValidators", header.NextValidators, wantHeader.NextValidators},
			{"penalties", header.Penalties, wantHeader.Penalties},
		} {
			if !bytes.Equal(field.got, field.want) {
				t.Fatalf("block %d: prepared %s %x, want %x", target, field.name, field.got, field.want)
			}
		}
		h.insert(want)
	}
}

// A masternode that stops mining is penalized at the next gap block, the
// block after it publishes the penalty, the next epoch switch drops it and the
// penalty carries over while the node stays away.
func TestSubnetPenaltyLifecycle(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	candidates := h.addrs(h.nodes)
	offline := candidates[1]

	// Everyone mines through the first epoch, then the second masternode goes
	// offline from the epoch switch block on: its rounds are skipped and it
	// signs nothing.
	h.extend(testEpoch-1, nil)
	h.offline[offline] = true
	h.extend(4*testEpoch+testEpoch/2, nil)

	header := func(n uint64) *types.Header { return h.bc.GetHeaderByNumber(n) }
	// Gap block 30: the walk covers blocks 29 down to 10, the second segment
	// (10..19) has everyone mining but the epoch starting at 20 does not.
	snap := h.storedSnapshot(header(testEpoch + testEpoch - testGap).Hash())
	if !slices.Equal(snap.NextEpochPenalties, []common.Address{offline}) {
		t.Fatalf("gap block %d penalties %v, want [%v]", 2*testEpoch-testGap, snap.NextEpochPenalties, offline)
	}
	assertAddresses(t, "gap+1 penalties", header(2*testEpoch-testGap+1).Penalties, []common.Address{offline})
	assertAddresses(t, "gap+1 candidates", header(2*testEpoch-testGap+1).NextValidators, candidates)

	// The epoch switch drops the offline node and promotes the standby one.
	without := slices.DeleteFunc(slices.Clone(candidates), func(a common.Address) bool { return a == offline })
	assertAddresses(t, "epoch 2 validators", header(2*testEpoch).Validators, without[:4])
	if pens, err := h.engine.EngineV2.GetPenalties(h.bc, header(2*testEpoch+1)); err != nil || !slices.Equal(pens, []common.Address{offline}) {
		t.Fatalf("epoch 2 penalties: got %v, err %v", pens, err)
	}

	// It is no longer a masternode, so only the carry-over keeps it penalized.
	for _, epoch := range []uint64{3, 4} {
		assertAddresses(t, "carried penalties", header(epoch*testEpoch-testGap+1).Penalties, []common.Address{offline})
		assertAddresses(t, "validators while penalized", header(epoch*testEpoch).Validators, without[:4])
	}
}

// A penalized node comes back once it sends a signing transaction for one of
// the MergeSignRange blocks of the range the gap block looks at.
func TestSubnetPenaltyComeback(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	candidates := h.addrs(h.nodes)
	offline := h.byAddr[candidates[1]]

	h.extend(testEpoch-1, nil)
	h.offline[offline.addr] = true
	h.extend(2*testEpoch+1, nil)
	header := func(n uint64) *types.Header { return h.bc.GetHeaderByNumber(n) }
	assertAddresses(t, "first penalty", header(2*testEpoch-testGap+1).Penalties, []common.Address{offline.addr})

	// Block 45 is a MergeSignRange block before gap block 50; a signing
	// transaction for it in block 46 brings the node back.
	const signed = 3 * common.MergeSignRange
	h.extend(signed, nil)
	signedHash := h.head().Hash()
	h.extend(signed+1, func(n uint64) blockOpts {
		return blockOpts{txs: func(*types.Header) []*types.Transaction {
			return []*types.Transaction{h.signingTx(offline, h.stateAtHead().GetNonce(offline.addr), signed, signedHash)}
		}}
	})
	h.extend(3*testEpoch-testGap+1, nil)
	if p := header(3*testEpoch - testGap + 1).Penalties; len(p) != 0 {
		t.Fatalf("penalties after comeback: %v", common.ExtractAddressFromBytes(p))
	}

	// A signing transaction for a block that is not a MergeSignRange block
	// does not count.
	h.extend(4*testEpoch+1, nil)
	h.extend(5*testEpoch-testGap-3, func(n uint64) blockOpts {
		if n != 5*testEpoch-testGap-3 {
			return blockOpts{}
		}
		target := h.head()
		return blockOpts{txs: func(*types.Header) []*types.Transaction {
			return []*types.Transaction{h.signingTx(offline, h.stateAtHead().GetNonce(offline.addr), target.NumberU64(), target.Hash())}
		}}
	})
	h.extend(5*testEpoch-testGap+1, nil)
	assertAddresses(t, "penalty without a valid comeback", header(5*testEpoch-testGap+1).Penalties, []common.Address{offline.addr})
}

// The cap bounds the masternodes and duplicates in the contract never count
// twice.
func TestSubnetMasternodeCap(t *testing.T) {
	h := newSubnetHarness(t, 2, []int64{50_000, 40_000, 30_000, 20_000}, 3)
	candidates := h.addrs(h.nodes)
	h.extend(2*testEpoch, nil)
	assertAddresses(t, "capped validators", h.bc.GetHeaderByNumber(testEpoch).Validators, candidates[:2])
	assertAddresses(t, "capped validators", h.bc.GetHeaderByNumber(2*testEpoch).Validators, candidates[:2])
	// Genesis listed three masternodes; the cap only applies from epoch 1.
	if mns := h.engine.EngineV2.GetMasternodes(h.bc, h.bc.GetHeaderByNumber(1)); !slices.Equal(mns, candidates[:3]) {
		t.Fatalf("epoch 0 masternodes %v", mns)
	}
}

// A gap block snapshot missing from the database is rebuilt at startup with
// the same candidates and penalties.
func TestSubnetRepairGapSnapshot(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	offline := h.nodes[1].addr
	h.extend(testEpoch-1, nil)
	h.offline[offline] = true
	h.extend(2*testEpoch+testGap/2, nil)

	gap := h.bc.GetHeaderByNumber(2*testEpoch - testGap)
	want := h.storedSnapshot(gap.Hash())
	if len(want.NextEpochPenalties) != 1 {
		t.Fatalf("expected one penalty, got %v", want.NextEpochPenalties)
	}
	rawdb.DeleteXdposSnapshot(h.db, gap.Hash())
	h.engine.EngineV2.RepairGapSnapshots(h.bc)
	got := h.storedSnapshot(gap.Hash())
	if !slices.Equal(got.NextEpochCandidates, want.NextEpochCandidates) || !slices.Equal(got.NextEpochPenalties, want.NextEpochPenalties) {
		t.Fatalf("repaired snapshot %+v, want %+v", got, want)
	}
}

// A fork right at the gap block: the block after a gap block that is not
// canonical yet is verified against the snapshot derived from that gap block,
// and the longer fork wins.
func TestSubnetForkAtGapBlock(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	h.extend(2*testEpoch-testGap-1, nil)
	parent := h.head()

	canonical := h.buildBlock(parent, blockOpts{})
	h.insert(canonical)
	// A competing gap block from a later round, built on the same parent.
	sibling := h.buildBlock(parent, blockOpts{round: h.round[canonical.Hash()] + 1})
	if sibling.Hash() == canonical.Hash() {
		t.Fatal("sibling equals the canonical block")
	}
	h.insert(sibling)
	child := h.buildBlock(sibling, blockOpts{})
	h.insert(child)
	if h.head().Hash() != child.Hash() {
		t.Fatalf("head %d %s, want the child of the sibling gap block", h.head().NumberU64(), h.head().Hash().Hex())
	}
	// Once canonical, the sibling's snapshot is stored with the chain, and it
	// holds what the replaced gap block held: both sample the same parent.
	got, want := h.storedSnapshot(sibling.Hash()), h.storedSnapshot(canonical.Hash())
	if !slices.Equal(got.NextEpochCandidates, want.NextEpochCandidates) || !slices.Equal(got.NextEpochPenalties, want.NextEpochPenalties) {
		t.Fatalf("sibling snapshot %+v, want %+v", got, want)
	}
	h.extend(3*testEpoch, nil)
}

// Rewards are paid at the epoch switch for the epoch two switches back, to the
// owners (90%) and the foundation (10%) of the masternodes listed in the
// epoch switch header that signed its MergeSignRange blocks. The genesis epoch,
// whose header lists no masternodes, pays nothing.
func TestSubnetRewards(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	signers := h.nodes[:3]
	// signBlock makes the signers sign the MergeSignRange block just mined, in
	// the next block.
	signBlock := func(n uint64) blockOpts {
		if (n-1)%common.MergeSignRange != 0 || n == 1 {
			return blockOpts{}
		}
		target := h.head()
		return blockOpts{txs: func(*types.Header) []*types.Transaction {
			state := h.stateAtHead()
			var txs []*types.Transaction
			for _, s := range signers {
				txs = append(txs, h.signingTx(s, state.GetNonce(s.addr), target.NumberU64(), target.Hash()))
			}
			return txs
		}}
	}
	h.extend(2*testEpoch-1, signBlock)
	before := h.stateAtHead()
	h.extend(2*testEpoch, signBlock)
	after := h.stateAtHead()
	for _, n := range h.nodes {
		if before.GetBalance(n.addr).Cmp(after.GetBalance(n.addr)) != 0 {
			t.Fatalf("the genesis epoch paid %v", n.addr)
		}
	}

	h.extend(3*testEpoch-1, signBlock)
	before = h.stateAtHead()
	foundationBefore := before.GetBalance(testFoundation)
	h.extend(3*testEpoch, signBlock)
	after = h.stateAtHead()

	// Epoch 1 (blocks 21..39) holds one MergeSignRange block, 30, signed by
	// three masternodes: each gets a third of the reward.
	reward := new(big.Int).Mul(big.NewInt(int64(h.config.XDPoS.Reward)), big.NewInt(1e18))
	perSigner := new(big.Int).Div(reward, big.NewInt(int64(len(signers))))
	ownerShare := new(big.Int).Div(new(big.Int).Mul(perSigner, big.NewInt(90)), big.NewInt(100))
	foundationShare := new(big.Int).Div(perSigner, big.NewInt(10))
	for i, n := range h.nodes {
		got := new(big.Int).Sub(after.GetBalance(n.addr), before.GetBalance(n.addr))
		want := new(big.Int)
		if i < len(signers) {
			want = ownerShare
		}
		if got.Cmp(want) != 0 {
			t.Fatalf("node %d reward %v, want %v", i, got, want)
		}
	}
	gotFoundation := new(big.Int).Sub(after.GetBalance(testFoundation), foundationBefore)
	if want := new(big.Int).Mul(foundationShare, big.NewInt(int64(len(signers)))); gotFoundation.Cmp(want) != 0 {
		t.Fatalf("foundation reward %v, want %v", gotFoundation, want)
	}
}

// A node syncing the subnet imports it in batches. A batch holding both a gap
// block and the block after it cannot verify the latter before the gap block
// is processed, so the import stops there with a local error and the next one
// resumes, as the downloader does; the replica ends with the same chain.
func TestSubnetBatchSync(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	// A transaction in every gap block gives it a state of its own, which the
	// replica only has once it has processed the block.
	withTx := func(n uint64) blockOpts {
		if n%testEpoch != testEpoch-testGap {
			return blockOpts{}
		}
		parent := h.head()
		return blockOpts{txs: func(*types.Header) []*types.Transaction {
			sender := h.nodes[0]
			return []*types.Transaction{h.signingTx(sender, h.stateAtHead().GetNonce(sender.addr), parent.NumberU64(), parent.Hash())}
		}}
	}
	h.extend(testEpoch-1, withTx)
	h.offline[h.nodes[2].addr] = true
	h.extend(4*testEpoch+3, withTx)

	var blocks types.Blocks
	for n := uint64(1); n <= h.head().NumberU64(); n++ {
		blocks = append(blocks, h.bc.GetBlockByNumber(n))
	}
	r := h.replica()
	for rounds := 0; len(blocks) > 0; rounds++ {
		if rounds > 20 {
			t.Fatal("the batch import makes no progress")
		}
		n, err := r.bc.InsertChain(blocks)
		if err == nil {
			t.Logf("synced in %d imports", rounds+1)
			break
		}
		if n == 0 {
			t.Fatalf("no block of the batch imported: %v", err)
		}
		if !errors.Is(err, consensus.ErrGapSnapshotUnavailable) || blocks[n].NumberU64()%testEpoch != testEpoch-testGap+1 {
			t.Fatalf("unexpected import error at %d: %v", blocks[n].NumberU64(), err)
		}
		blocks = blocks[n:]
	}
	if r.head().Hash() != h.head().Hash() {
		t.Fatalf("replica head %d, want %d", r.head().NumberU64(), h.head().NumberU64())
	}
	for gap := uint64(testEpoch - testGap); gap < h.head().NumberU64(); gap += testEpoch {
		hash := h.bc.GetHeaderByNumber(gap).Hash()
		got, want := r.storedSnapshot(hash), h.storedSnapshot(hash)
		if !slices.Equal(got.NextEpochCandidates, want.NextEpochCandidates) || !slices.Equal(got.NextEpochPenalties, want.NextEpochPenalties) {
			t.Fatalf("replica snapshot of gap block %d differs", gap)
		}
	}
}

// TestSubnetGetStandbynodes verifies that GetStandbynodes on a subnet reads the
// epoch's gap snapshot (excluding subnet NextEpochPenalties) and surfaces an
// error rather than an empty pool when that snapshot cannot be read.
func TestSubnetGetStandbynodes(t *testing.T) {
	// 6 candidates, MaxMasternodes=4: node[1] goes offline and is penalized, so
	// epoch 2 masternodes are [0, 2, 3, 4], penalties are [1], and standby is [5].
	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000, 5_000}, 4)
	offline := h.nodes[1]
	h.offline[offline.addr] = true
	h.extend(2*testEpoch+1, nil)

	v2 := h.engine.EngineV2
	head := h.head().Header()
	standby, err := v2.GetStandbynodes(h.bc, head)
	if err != nil {
		t.Fatalf("GetStandbynodes failed: %v", err)
	}
	wantStandby := []common.Address{h.nodes[5].addr}
	if !slices.Equal(standby, wantStandby) {
		t.Fatalf("GetStandbynodes = %v, want %v", standby, wantStandby)
	}

	// Missing gap snapshot must fail with ErrGapSnapshotUnavailable (not return
	// an empty pool) when the engine is cold and cannot read the gap block state.
	gapHeader := h.bc.GetHeaderByNumber(2*testEpoch - testGap)
	coldDB := rawdb.NewMemoryDatabase()
	coldEngine, err := XDPoS.New(h.config, coldDB)
	if err != nil {
		t.Fatalf("XDPoS.New failed: %v", err)
	}
	defer coldEngine.Close()
	if _, err := coldEngine.EngineV2.GetStandbynodes(headerOnlyReader{h.bc}, head); !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
		t.Fatalf("GetStandbynodes with missing snapshot = %v, want %v (gap %d)", err, consensus.ErrGapSnapshotUnavailable, gapHeader.Number)
	}
}

// TestSubnetReducedVerifyEpochSwitchWithPenalties verifies that reduced header
// verification (fullVerify=false) on a subnet derives the expected epoch-switch
// masternode list from the gap snapshot's NextEpochCandidates minus
// NextEpochPenalties in exact order, rather than reading header.Penalties.
func TestSubnetReducedVerifyEpochSwitchWithPenalties(t *testing.T) {
	// 5 candidates, cap 4. Node 1 goes offline so epoch 2 penalizes node 1 and
	// promotes node 4 -> expected masternodes [0, 2, 3, 4].
	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	h.offline[h.nodes[1].addr] = true
	h.extend(2*testEpoch-1, nil)

	good := h.buildBlock(h.head(), blockOpts{})
	if err := h.engine.VerifyHeader(h.bc, good.Header(), false); err != nil {
		t.Fatalf("fullVerify=false rejected honest penalized epoch switch: %v", err)
	}

	// Including the penalized node instead of promoted node 4 must be rejected.
	withPenalized := h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		hd.Validators = types.PackAddresses([]common.Address{
			h.nodes[0].addr, h.nodes[1].addr, h.nodes[2].addr, h.nodes[3].addr,
		})
	}})
	if err := h.engine.VerifyHeader(h.bc, withPenalized.Header(), false); !errors.Is(err, utils.ErrValidatorsNotLegit) {
		t.Fatalf("fullVerify=false with penalized node = %v, want %v", err, utils.ErrValidatorsNotLegit)
	}

	// Permuting the valid masternode order must also be rejected on reduced verify.
	reordered := h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		addrs := common.ExtractAddressFromBytes(hd.Validators)
		addrs[2], addrs[3] = addrs[3], addrs[2]
		hd.Validators = types.PackAddresses(addrs)
	}})
	if err := h.engine.VerifyHeader(h.bc, reordered.Header(), false); !errors.Is(err, utils.ErrValidatorsNotLegit) {
		t.Fatalf("fullVerify=false with reordered validators = %v, want %v", err, utils.ErrValidatorsNotLegit)
	}

	// On a cold engine without a stored gap snapshot, reduced verify must never
	// open state or invoke HookPenalty on either an epoch switch or a regular
	// block (via verifyQC / GetMasternodes), and must succeed even when
	// HookPenalty is nil (e.g. a readonly/unwired engine).
	h.insert(good)
	afterSwitch := h.buildBlock(h.head(), blockOpts{})

	unwired, err := XDPoS.New(h.config, rawdb.NewMemoryDatabase())
	if err != nil {
		t.Fatalf("XDPoS.New(unwired) failed: %v", err)
	}
	defer unwired.Close()
	if err := unwired.VerifyHeader(h.bc, good.Header(), false); err != nil {
		t.Fatalf("fullVerify=false(switch) with unwired HookPenalty = %v, want nil", err)
	}
	if err := unwired.VerifyHeader(h.bc, afterSwitch.Header(), false); err != nil {
		t.Fatalf("fullVerify=false(switch+1) with unwired HookPenalty = %v, want nil", err)
	}

	hookCalls := 0
	coldWired, err := XDPoS.New(h.config, rawdb.NewMemoryDatabase())
	if err != nil {
		t.Fatalf("XDPoS.New(coldWired) failed: %v", err)
	}
	defer coldWired.Close()
	coldWired.EngineV2.HookPenalty = func(consensus.ChainReader, *big.Int, common.Hash, []common.Address) ([]common.Address, error) {
		hookCalls++
		return nil, errors.New("HookPenalty must not run during reduced verification")
	}
	if err := coldWired.VerifyHeader(h.bc, good.Header(), false); err != nil {
		t.Fatalf("fullVerify=false(switch) with counting HookPenalty = %v, want nil", err)
	}
	if err := coldWired.VerifyHeader(h.bc, afterSwitch.Header(), false); err != nil {
		t.Fatalf("fullVerify=false(switch+1) with counting HookPenalty = %v, want nil", err)
	}
	if hookCalls != 0 {
		t.Fatalf("HookPenalty called %d times during reduced verification, want 0", hookCalls)
	}
}

// TestSubnetFastSyncPivotGapSnapshotAndEpochSwitchGuards exercises the merged
// fast-sync guards on a real subnet chain:
//  1. On a fresh fast-synced node holding only receipt-only history 1..P-1 and
//     no stored snapshot for gap pivot P, BuildPivotGapSnapshot derives P's
//     snapshot from 1..P-1 and rejects a forged P+1 with fabricated penalties.
//  2. VerifyFastSyncEpochSwitch verifies an uncached penalized epoch switch,
//     rejects permuted validator order as a non-local verdict, and skips
//     non-switches (even with a future timestamp).
//  3. CheckEpochSwitchMasternodes / TrustFastSyncPivot enforces the pinned pivot
//     boundary on canonical vs side-chain switches when the gap snapshot is absent.
func TestSubnetFastSyncPivotGapSnapshotAndEpochSwitchGuards(t *testing.T) {
	// 5 candidates, cap 4. Node 1 goes offline from block 1 so gap block
	// (2*testEpoch - testGap) penalizes node 1 for epoch 2.
	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	offline := h.nodes[1].addr
	h.offline[offline] = true

	gapNum := uint64(2*testEpoch - testGap)
	h.extend(gapNum, nil)
	gapHeader := h.bc.GetHeaderByNumber(gapNum)
	forgedGapPlusOne := h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		hd.Penalties = nil
	}})
	honestGapPlusOne := h.buildBlock(h.head(), blockOpts{})

	// 1. Seed a fresh fast-sync replica with headers 1..gapNum and receipt-only
	//    blocks/receipts 1..gapNum-1 (no execution state below gapNum, no stored
	//    snapshot for gapNum, cold caches).
	fast := h.replica()
	var (
		headers  []*types.Header
		blocks   types.Blocks
		receipts []types.Receipts
	)
	for n := uint64(1); n <= gapNum; n++ {
		blk := h.bc.GetBlockByNumber(n)
		headers = append(headers, blk.Header())
		if n < gapNum {
			blocks = append(blocks, blk)
			receipts = append(receipts, h.bc.GetReceiptsByHash(blk.Hash()))
		}
	}
	if _, err := fast.bc.InsertHeaderChain(headers, 0); err != nil {
		t.Fatalf("fast InsertHeaderChain: %v", err)
	}
	if _, err := fast.bc.InsertReceiptChain(blocks, receipts); err != nil {
		t.Fatalf("fast InsertReceiptChain: %v", err)
	}
	if has, err := rawdb.HasXdposV2Snapshot(fast.db, gapHeader.Hash()); err != nil || has {
		t.Fatalf("fast db unexpectedly has gap snapshot before BuildPivotGapSnapshot: has=%v err=%v", has, err)
	}
	statedb, err := h.bc.StateAt(gapHeader.Root)
	if err != nil {
		t.Fatalf("StateAt(gap %d): %v", gapNum, err)
	}
	snap, err := fast.bc.BuildPivotGapSnapshot(statedb, gapHeader)
	if err != nil {
		t.Fatalf("fast BuildPivotGapSnapshot(%d): %v", gapNum, err)
	}
	if !slices.Equal(snap.NextEpochPenalties, []common.Address{offline}) {
		t.Fatalf("BuildPivotGapSnapshot penalties = %v, want [%v]", snap.NextEpochPenalties, offline)
	}
	if err := engine_v2.StoreSnapshot(snap, fast.db); err != nil {
		t.Fatalf("StoreSnapshot: %v", err)
	}
	// Verify gap+1 against fast.engine via headerOnlyReader so VerifyHeader
	// exclusively reads the snapshot just persisted from BuildPivotGapSnapshot.
	if err := fast.engine.VerifyHeader(headerOnlyReader{fast.bc}, forgedGapPlusOne.Header(), true); !errors.Is(err, utils.ErrPenaltiesNotLegit) {
		t.Fatalf("VerifyHeader(forged gap+1) = %v, want %v", err, utils.ErrPenaltiesNotLegit)
	}
	if err := fast.engine.VerifyHeader(headerOnlyReader{fast.bc}, honestGapPlusOne.Header(), true); err != nil {
		t.Fatalf("VerifyHeader(honest gap+1) = %v, want nil", err)
	}

	// 2. Advance h to 2*testEpoch-1 and test VerifyFastSyncEpochSwitch on an
	//    uncached honest switch (verifiedHeaders miss), a permuted switch, and a
	//    future-timestamped non-switch (proving non-switches skip full verify).
	h.insert(honestGapPlusOne)
	h.extend(2*testEpoch-1, nil)
	honestSwitch := h.buildBlock(h.head(), blockOpts{})
	if isSwitch, err := h.bc.VerifyFastSyncEpochSwitch(honestSwitch.Header()); !isSwitch || err != nil {
		t.Fatalf("VerifyFastSyncEpochSwitch(uncached honest switch) = (%v, %v), want (true, nil)", isSwitch, err)
	}
	permutedSwitch := h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		addrs := common.ExtractAddressFromBytes(hd.Validators)
		addrs[2], addrs[3] = addrs[3], addrs[2]
		hd.Validators = types.PackAddresses(addrs)
	}})
	isSwitch, err := h.bc.VerifyFastSyncEpochSwitch(permutedSwitch.Header())
	if !isSwitch || !errors.Is(err, utils.ErrValidatorsNotLegit) {
		t.Fatalf("VerifyFastSyncEpochSwitch(permuted) = (%v, %v), want (true, %v)", isSwitch, err, utils.ErrValidatorsNotLegit)
	}
	if h.bc.IsLocalInsertError(err) {
		t.Fatalf("VerifyFastSyncEpochSwitch(permuted) classified %v as local insert error", err)
	}

	h.insert(honestSwitch)
	futureNonSwitch := h.buildBlock(h.head(), blockOpts{mutate: func(hd *types.Header) {
		hd.Time = uint64(time.Now().Unix()) + 3600
	}})
	if isSwitch, err := h.bc.VerifyFastSyncEpochSwitch(futureNonSwitch.Header()); isSwitch || err != nil {
		t.Fatalf("VerifyFastSyncEpochSwitch(future non-switch) = (%v, %v), want (false, nil)", isSwitch, err)
	}

	h.extend(2*testEpoch+1, nil)
	switchHeader := h.bc.GetHeaderByNumber(2 * testEpoch)
	pivotHeader := h.bc.GetHeaderByNumber(2*testEpoch + 1)

	// 3. CheckEpochSwitchMasternodes + TrustFastSyncPivot on a subnet with no
	//    stored gap snapshot (headerOnlyReader): unanchored fails, anchored
	//    canonical switch passes, and a side switch at the same height is refused.
	if err := h.engine.EngineV2.CheckEpochSwitchMasternodes(h.bc, switchHeader); err != nil {
		t.Fatalf("CheckEpochSwitchMasternodes(honest) = %v, want nil", err)
	}
	if err := h.engine.EngineV2.CheckEpochSwitchMasternodes(h.bc, permutedSwitch.Header()); !errors.Is(err, utils.ErrValidatorsNotLegit) {
		t.Fatalf("CheckEpochSwitchMasternodes(permuted) = %v, want %v", err, utils.ErrValidatorsNotLegit)
	}

	coldDB := rawdb.NewMemoryDatabase()
	for n := uint64(0); n <= pivotHeader.Number.Uint64(); n++ {
		hdr := h.bc.GetHeaderByNumber(n)
		rawdb.WriteCanonicalHash(coldDB, hdr.Hash(), n)
	}
	coldEngine, err := XDPoS.New(h.config, coldDB)
	if err != nil {
		t.Fatalf("XDPoS.New(cold) failed: %v", err)
	}
	defer coldEngine.Close()

	if err := coldEngine.EngineV2.CheckEpochSwitchMasternodes(headerOnlyReader{h.bc}, switchHeader); !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
		t.Fatalf("unanchored CheckEpochSwitchMasternodes = %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
	}
	if err := coldEngine.EngineV2.TrustFastSyncPivot(pivotHeader); err != nil {
		t.Fatalf("TrustFastSyncPivot: %v", err)
	}
	if err := coldEngine.EngineV2.CheckEpochSwitchMasternodes(headerOnlyReader{h.bc}, switchHeader); err != nil {
		t.Fatalf("anchored canonical CheckEpochSwitchMasternodes = %v, want nil", err)
	}
	sideSwitch := h.buildBlock(h.bc.GetBlockByNumber(2*testEpoch-1), blockOpts{round: h.round[switchHeader.Hash()] + 4})
	if err := coldEngine.EngineV2.CheckEpochSwitchMasternodes(headerOnlyReader{h.bc}, sideSwitch.Header()); !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
		t.Fatalf("anchored side-chain CheckEpochSwitchMasternodes = %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
	}
}
