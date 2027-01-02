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

	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// TestSubnetModernEVMHappyPath exercises multi-epoch subnet consensus with
// EIP-1559, TIPBaseFeeBurn, Cancun, Prague, Osaka, and Amsterdam active from
// genesis: verifying BaseFee preservation & burning, modern opcodes (PUSH0,
// TSTORE/TLOAD, MCOPY, Amsterdam SLOTNUM 0x4b), standard mainnet RLP encoding,
// block-numbered epochs, and XDPoS_networkInformation metadata.
func TestSubnetModernEVMHappyPath(t *testing.T) {
	// Deploy a tiny contract at 0x...c0de that executes:
	//   PUSH0 (0x5f) -> Shanghai
	//   SLOTNUM (0x4b) -> Amsterdam (EIP-7843, slot == block.number)
	//   PUSH1 0x00; TSTORE (0x5d) -> Cancun transient storage
	//   PUSH1 0x00; TLOAD (0x5c)  -> Cancun transient storage
	//   PUSH1 0x00; MSTORE (0x52)
	//   PUSH1 0x20; PUSH1 0x00; PUSH1 0x20; MCOPY (0x5e) -> Cancun MCOPY
	//   PUSH1 0x20; MLOAD (0x51)
	//   PUSH1 0x00; SSTORE (0x55) -> store recovered SLOTNUM in slot 0
	//   STOP (0x00)
	modernContract := common.HexToAddress("0x000000000000000000000000000000000000c0de")
	modernCode := []byte{
		0x5f,             // PUSH0 (leaves 0 on stack, harmless; popped below or ignored)
		0x50,             // POP
		0x4b,             // SLOTNUM
		0x60, 0x00, 0x5d, // PUSH1 0; TSTORE
		0x60, 0x00, 0x5c, // PUSH1 0; TLOAD
		0x60, 0x00, 0x52, // PUSH1 0; MSTORE
		0x60, 0x20, 0x60, 0x00, 0x60, 0x20, 0x5e, // PUSH1 32; PUSH1 0; PUSH1 32; MCOPY
		0x60, 0x20, 0x51, // PUSH1 32; MLOAD
		0x60, 0x00, 0x55, // PUSH1 0; SSTORE
		0x00, // STOP
	}

	h := newSubnetHarnessWithConfig(t, subnetTestConfig(4), []int64{40, 30, 20, 10}, 4, func(g *core.Genesis) {
		g.Alloc[modernContract] = types.Account{
			Balance: big.NewInt(0),
			Code:    modernCode,
		}
	})

	// Genesis keeps BaseFee when EIP-1559 is active at block 0.
	genesisHdr := h.bc.Genesis().Header()
	if genesisHdr.BaseFee == nil || genesisHdr.BaseFee.Sign() <= 0 {
		t.Fatalf("genesis BaseFee = %v, want positive EIP-1559 initial base fee", genesisHdr.BaseFee)
	}

	// Verify modern EIP-1559 DynamicFeeTx + modern opcodes on block 5.
	sender := h.nodes[0]
	var coinbaseBefore, senderBefore *big.Int
	var txBlockNumber uint64 = 5
	h.extend(2*testEpoch+5, func(n uint64) blockOpts {
		if n != txBlockNumber {
			return blockOpts{}
		}
		return blockOpts{
			txs: func(hdr *types.Header) []*types.Transaction {
				st := h.stateAtHead()
				coinbaseBefore = new(big.Int).Set(st.GetBalance(hdr.Coinbase))
				senderBefore = new(big.Int).Set(st.GetBalance(sender.addr))
				tip := big.NewInt(1_000_000_000) // 1 gwei priority fee
				feeCap := new(big.Int).Add(new(big.Int).Mul(hdr.BaseFee, big.NewInt(2)), tip)
				tx := types.NewTx(&types.DynamicFeeTx{
					ChainID:   h.config.ChainID,
					Nonce:     st.GetNonce(sender.addr),
					GasTipCap: tip,
					GasFeeCap: feeCap,
					Gas:       1_000_000,
					To:        &modernContract,
				})
				signed, err := types.SignTx(tx, types.LatestSignerForChainID(h.config.ChainID), sender.key)
				if err != nil {
					t.Fatal(err)
				}
				return []*types.Transaction{signed}
			},
		}
	})

	// Verify EIP-1559 receipt succeeded and SLOTNUM == 5 was stored in slot 0
	// via PUSH0 + SLOTNUM + TSTORE/TLOAD + MCOPY.
	txBlock := h.bc.GetBlockByNumber(txBlockNumber)
	receipts := h.bc.GetReceiptsByHash(txBlock.Hash())
	if len(receipts) != 1 || receipts[0].Status != types.ReceiptStatusSuccessful {
		t.Fatalf("modern EVM tx receipt failed: %+v", receipts)
	}
	st := h.stateAtHead()
	gotSlot := st.GetState(modernContract, common.Hash{}).Big().Uint64()
	if gotSlot != txBlockNumber {
		t.Fatalf("SLOTNUM stored in contract = %d, want %d", gotSlot, txBlockNumber)
	}

	// Verify EIP-1559 base fee was burned (coinbase only received priority tip, not base fee).
	stAfterTx, err := h.bc.StateAt(txBlock.Root())
	if err != nil {
		t.Fatal(err)
	}
	coinbaseAfter := stAfterTx.GetBalance(txBlock.Coinbase())
	senderAfter := stAfterTx.GetBalance(sender.addr)
	gasUsed := new(big.Int).SetUint64(receipts[0].GasUsed)
	expectedTip := new(big.Int).Mul(gasUsed, big.NewInt(1_000_000_000))
	expectedBaseBurn := new(big.Int).Mul(gasUsed, txBlock.BaseFee())
	expectedTotalCost := new(big.Int).Add(expectedTip, expectedBaseBurn)
	if txBlock.Coinbase() != sender.addr {
		if gotTip := new(big.Int).Sub(coinbaseAfter, coinbaseBefore); gotTip.Cmp(expectedTip) != 0 {
			t.Fatalf("coinbase gain = %s, want tip %s (base fee %s must be burned)", gotTip, expectedTip, expectedBaseBurn)
		}
		if gotCost := new(big.Int).Sub(senderBefore, senderAfter); gotCost.Cmp(expectedTotalCost) != 0 {
			t.Fatalf("sender spent = %s, want %s", gotCost, expectedTotalCost)
		}
	}

	// Verify standard mainnet RLP round-trip on epoch switch header (including BaseFee).
	switchHdr := h.bc.GetHeaderByNumber(testEpoch)
	if switchHdr.BaseFee == nil {
		t.Fatal("epoch switch header has nil BaseFee")
	}
	raw, err := rlp.EncodeToBytes(switchHdr)
	if err != nil {
		t.Fatalf("rlp encode switch header: %v", err)
	}
	var decoded types.Header
	if err := rlp.DecodeBytes(raw, &decoded); err != nil {
		t.Fatalf("rlp decode switch header: %v", err)
	}
	if decoded.Hash() != switchHdr.Hash() {
		t.Fatalf("RLP round-trip hash mismatch: got %s, want %s", decoded.Hash(), switchHdr.Hash())
	}

	// Non-epoch-switch blocks (including gap+1) must carry empty Validators and Penalties.
	for _, n := range []uint64{1, testEpoch - testGap, testEpoch - testGap + 1, testEpoch + 1} {
		hdr := h.bc.GetHeaderByNumber(n)
		if len(hdr.Validators) != 0 || len(hdr.Penalties) != 0 {
			t.Fatalf("non-epoch-switch block %d has validators=%d penalties=%d", n, len(hdr.Validators), len(hdr.Penalties))
		}
	}

	// Epoch switch blocks carry all 4 masternodes and no penalties.
	wantMNs := h.addrs(h.nodes)
	for _, ep := range []uint64{1, 2} {
		hdr := h.bc.GetHeaderByNumber(ep * testEpoch)
		if got := common.ExtractAddressFromBytes(hdr.Validators); !slices.Equal(got, wantMNs) {
			t.Fatalf("epoch %d validators = %v, want %v", ep, got, wantMNs)
		}
		if len(hdr.Penalties) != 0 {
			t.Fatalf("epoch %d unexpected penalties: %x", ep, hdr.Penalties)
		}
		if ok, num, err := h.engine.IsEpochSwitch(hdr); err != nil || !ok || num != ep {
			t.Fatalf("IsEpochSwitch(%d) = (%v, %d, %v), want (true, %d, nil)", ep*testEpoch, ok, num, err, ep)
		}
	}

	// XDPoS_networkInformation exposes subnet metadata.
	api := h.engine.APIs(h.bc)[0].Service.(*XDPoS.API)
	info := api.NetworkInformation()
	if info.NetworkName != "unified-test-subnet" || info.Denom != "USUB" {
		t.Fatalf("NetworkInformation = (%q, %q), want (unified-test-subnet, USUB)", info.NetworkName, info.Denom)
	}
}

func TestSubnetHeaderVerification(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{40, 30, 20, 10}, 4)
	// Make node[3] offline so epoch 1 switch has a non-empty penalty set.
	h.offline[h.nodes[3].addr] = true
	h.extend(testEpoch-1, nil)

	cases := []struct {
		name    string
		build   func() *types.Block
		wantErr error
	}{
		{
			name: "wrong validators on epoch switch",
			build: func() *types.Block {
				return h.buildBlock(h.head(), blockOpts{
					mutate: func(hdr *types.Header) {
						hdr.Validators = packAddresses(h.addrs(h.nodes[:2]))
					},
				})
			},
			wantErr: utils.ErrValidatorsNotLegit,
		},
		{
			name: "wrong penalties on epoch switch",
			build: func() *types.Block {
				return h.buildBlock(h.head(), blockOpts{
					mutate: func(hdr *types.Header) {
						hdr.Penalties = nil
					},
				})
			},
			wantErr: utils.ErrPenaltiesNotLegit,
		},
		{
			name: "malformed penalties length on epoch switch",
			build: func() *types.Block {
				return h.buildBlock(h.head(), blockOpts{
					mutate: func(hdr *types.Header) {
						hdr.Penalties = []byte{0x01, 0x02, 0x03}
					},
				})
			},
			wantErr: utils.ErrInvalidCheckpointSigners,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			blk := tc.build()
			if _, err := h.bc.InsertChain(types.Blocks{blk}); !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err %v, want %v", err, tc.wantErr)
			}
		})
	}

	// Import valid epoch switch block, then verify non-epoch-switch rejects Validators & Penalties.
	h.extend(testEpoch, nil)
	for _, tc := range []struct {
		name   string
		mutate func(*types.Header)
	}{
		{"validators on non-epoch-switch", func(hdr *types.Header) { hdr.Validators = packAddresses(h.addrs(h.nodes[:1])) }},
		{"penalties on non-epoch-switch", func(hdr *types.Header) { hdr.Penalties = packAddresses(h.addrs(h.nodes[:1])) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			blk := h.buildBlock(h.head(), blockOpts{mutate: tc.mutate})
			if _, err := h.bc.InsertChain(types.Blocks{blk}); !errors.Is(err, utils.ErrInvalidFieldInNonEpochSwitch) {
				t.Fatalf("got err %v, want %v", err, utils.ErrInvalidFieldInNonEpochSwitch)
			}
		})
	}
}

// TestSubnetEpochSwitchValidatorOrderIsEnforced checks that an epoch switch
// header cannot reorder its validators to make a non-leader the leader of its
// round: the set matches the computed one, but the order does not.
func TestSubnetEpochSwitchValidatorOrderIsEnforced(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{40, 30, 20, 10}, 4)
	h.extend(testEpoch-1, nil)

	parent := h.head()
	honest := h.buildBlock(parent, blockOpts{})
	mns := common.ExtractAddressFromBytes(honest.Header().Validators)
	if len(mns) < 2 {
		t.Fatalf("epoch switch has %d validators, need at least 2", len(mns))
	}
	round := h.round[honest.Hash()]
	leaderIndex := int(uint64(round) % testEpoch % uint64(len(mns)))
	otherIndex := (leaderIndex + 1) % len(mns)
	impostor := h.byAddr[mns[otherIndex]]

	reordered := slices.Clone(mns)
	reordered[leaderIndex], reordered[otherIndex] = reordered[otherIndex], reordered[leaderIndex]
	header := honest.Header()
	header.Validators = packAddresses(reordered)
	header.Coinbase = impostor.addr
	h.seal(header, impostor.key)
	forged := honest.WithSeal(header)

	if _, err := h.bc.InsertChain(types.Blocks{forged}); !errors.Is(err, utils.ErrValidatorsNotLegit) {
		t.Fatalf("reordered epoch switch: got err %v, want %v", err, utils.ErrValidatorsNotLegit)
	}

	// The rightful leader keeps its slot but reorders the others, which would
	// set the leader order of the rest of the epoch.
	if len(mns) < 3 {
		t.Fatalf("epoch switch has %d validators, need at least 3", len(mns))
	}
	a, b := (leaderIndex+1)%len(mns), (leaderIndex+2)%len(mns)
	reordered = slices.Clone(mns)
	reordered[a], reordered[b] = reordered[b], reordered[a]
	leader := h.byAddr[mns[leaderIndex]]
	header = honest.Header()
	header.Validators = packAddresses(reordered)
	h.seal(header, leader.key)
	if _, err := h.bc.InsertChain(types.Blocks{honest.WithSeal(header)}); !errors.Is(err, utils.ErrValidatorsNotLegit) {
		t.Fatalf("leader-kept reordered epoch switch: got err %v, want %v", err, utils.ErrValidatorsNotLegit)
	}
	h.insert(honest)
}

func TestSubnetPrepareMatchesSpecification(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	h.offline[h.nodes[3].addr] = true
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
		wantHeader := want.Header()
		for _, field := range []struct {
			name      string
			got, want []byte
		}{
			{"validators", header.Validators, wantHeader.Validators},
			{"penalties", header.Penalties, wantHeader.Penalties},
		} {
			if !bytes.Equal(field.got, field.want) {
				t.Fatalf("block %d: prepared %s %x, want %x", target, field.name, field.got, field.want)
			}
		}
		h.insert(want)
	}
}

func TestSubnetPenaltyLifecycle(t *testing.T) {
	// 5 candidates, cap 4, genesis MNs are nodes[0..3], node[4] is standby.
	h := newSubnetHarness(t, 4, []int64{50, 40, 30, 20, 10}, 4)
	penalized := h.nodes[3].addr
	standby := h.nodes[4].addr
	h.offline[penalized] = true

	// Epoch 1 switch (block 20): node[3] mined 0 blocks before gap 10 -> penalized;
	// standby node[4] takes its seat!
	h.extend(testEpoch, nil)
	sw1 := h.bc.GetHeaderByNumber(testEpoch)
	gotMNs1 := common.ExtractAddressFromBytes(sw1.Validators)
	gotPens1 := common.ExtractAddressFromBytes(sw1.Penalties)
	if !slices.Equal(gotPens1, []common.Address{penalized}) {
		t.Fatalf("epoch 1 penalties = %v, want [%s]", gotPens1, penalized.Hex())
	}
	if slices.Contains(gotMNs1, penalized) || !slices.Contains(gotMNs1, standby) {
		t.Fatalf("epoch 1 masternodes = %v, want standby %s replacing %s", gotMNs1, standby.Hex(), penalized.Hex())
	}

	// Epoch 2 switch (block 40): node[3] sent no comeback signing tx -> penalty
	// carried over from epoch 1 switch header (sw1.Penalties)!
	h.extend(2*testEpoch, nil)
	sw2 := h.bc.GetHeaderByNumber(2 * testEpoch)
	gotPens2 := common.ExtractAddressFromBytes(sw2.Penalties)
	if !slices.Equal(gotPens2, []common.Address{penalized}) {
		t.Fatalf("epoch 2 penalties (carry-over) = %v, want [%s]", gotPens2, penalized.Hex())
	}
	if gotPrev, err := h.engine.EngineV2.GetPreviousPenaltyByHash(h.bc, sw2.Hash(), 1); err != nil || !slices.Equal(gotPrev, []common.Address{penalized}) {
		t.Fatalf("GetPreviousPenaltyByHash(limit=1) = %v, %v, want [%s]", gotPrev, err, penalized.Hex())
	}
}

func TestSubnetPenaltyComeback(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{50, 40, 30, 20, 10}, 4)
	penalized := h.nodes[3]
	h.offline[penalized.addr] = true

	// Reach epoch 1 switch: node[3] is penalized.
	h.extend(testEpoch, nil)
	sw1 := h.bc.GetHeaderByNumber(testEpoch)
	if !slices.Equal(common.ExtractAddressFromBytes(sw1.Penalties), []common.Address{penalized.addr}) {
		t.Fatalf("expected node[3] penalized at epoch 1, got %v", common.ExtractAddressFromBytes(sw1.Penalties))
	}

	// Bring node[3] online and have it sign MergeSignRange block 15 (included in block 25,
	// before epoch 1's gap block 30).
	h.offline[penalized.addr] = false
	targetNum := uint64(common.MergeSignRange) // block 15
	targetHash := h.bc.GetHeaderByNumber(targetNum).Hash()
	h.extend(2*testEpoch, func(n uint64) blockOpts {
		if n != testEpoch+5 {
			return blockOpts{}
		}
		return blockOpts{
			txs: func(*types.Header) []*types.Transaction {
				nonce := h.stateAtHead().GetNonce(penalized.addr)
				return []*types.Transaction{h.signingTx(penalized, nonce, targetNum, targetHash)}
			},
		}
	})

	sw2 := h.bc.GetHeaderByNumber(2 * testEpoch)
	if pens := common.ExtractAddressFromBytes(sw2.Penalties); len(pens) != 0 {
		t.Fatalf("expected comeback to clear penalties at epoch 2, got %v", pens)
	}
	if mns := common.ExtractAddressFromBytes(sw2.Validators); !slices.Contains(mns, penalized.addr) {
		t.Fatalf("expected %s to rejoin masternodes at epoch 2, got %v", penalized.addr.Hex(), mns)
	}
}

func TestSubnetMasternodeCap(t *testing.T) {
	// 5 candidates with descending stakes, cap 3.
	h := newSubnetHarness(t, 3, []int64{100, 80, 60, 40, 20}, 3)
	h.extend(testEpoch, nil)
	sw := h.bc.GetHeaderByNumber(testEpoch)
	got := common.ExtractAddressFromBytes(sw.Validators)
	want := h.addrs(h.nodes[:3])
	if !slices.Equal(got, want) {
		t.Fatalf("capped masternodes = %v, want %v", got, want)
	}
	standby, err := h.engine.EngineV2.GetStandbynodes(h.bc, sw)
	if err != nil {
		t.Fatalf("GetStandbynodes: %v", err)
	}
	wantStandby := h.addrs(h.nodes[3:])
	if !slices.Equal(standby, wantStandby) {
		t.Fatalf("standbynodes = %v, want %v", standby, wantStandby)
	}
}

func TestSubnetRepairGapSnapshot(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{40, 30, 20, 10}, 4)
	h.offline[h.nodes[3].addr] = true
	h.extend(testEpoch-testGap, nil)

	gapHdr := h.bc.GetHeaderByNumber(testEpoch - testGap)
	rawdb.DeleteXdposSnapshot(h.db, gapHdr.Hash())
	if has, _ := rawdb.HasXdposV2Snapshot(h.db, gapHdr.Hash()); has {
		t.Fatal("failed to delete gap snapshot")
	}

	h.engine.EngineV2.RepairGapSnapshots(h.bc)
	snap := h.storedSnapshot(gapHdr.Hash())
	if !slices.Equal(snap.NextEpochPenalties, []common.Address{h.nodes[3].addr}) {
		t.Fatalf("repaired snapshot penalties = %v, want [%s]", snap.NextEpochPenalties, h.nodes[3].addr.Hex())
	}
}

func TestSubnetRewards(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{40, 30, 20, 10}, 4)
	// Epoch 0 is unpaid (genesis Validators is empty).
	// Epoch 1 has signing txs for MergeSignRange block 30 (in epoch 1), included at block 35,
	// and paid at epoch 3 switch (block 60 = 3 * testEpoch, since rewards pay 2 epochs back).
	h.extend(3*testEpoch, func(n uint64) blockOpts {
		if n != testEpoch+15 {
			return blockOpts{}
		}
		targetNum := uint64(30) // MergeSignRange (15) * 2, inside epoch 1 [20..39]
		targetHash := h.bc.GetHeaderByNumber(targetNum).Hash()
		return blockOpts{
			txs: func(*types.Header) []*types.Transaction {
				st := h.stateAtHead()
				var txs []*types.Transaction
				for _, node := range h.nodes {
					txs = append(txs, h.signingTx(node, st.GetNonce(node.addr), targetNum, targetHash))
				}
				return txs
			},
		}
	})

	// Compare balances before vs at epoch 3 switch (block 60).
	stBefore, err := h.bc.StateAt(h.bc.GetHeaderByNumber(3*testEpoch - 1).Root)
	if err != nil {
		t.Fatal(err)
	}
	stAfter := h.stateAtHead()
	// Foundation gets 10% of Reward (10 XDC -> 1 XDC).
	wantFoundation := new(big.Int).Mul(big.NewInt(1), big.NewInt(params.Ether))
	gotFoundation := new(big.Int).Sub(stAfter.GetBalance(testFoundation), stBefore.GetBalance(testFoundation))
	if gotFoundation.Cmp(wantFoundation) != 0 {
		t.Fatalf("foundation reward = %s, want %s", gotFoundation, wantFoundation)
	}
}

func TestSubnetBatchSync(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{40, 30, 20, 10}, 4)
	h.offline[h.nodes[3].addr] = true
	h.extend(2*testEpoch+3, nil)

	// Collect blocks 1..head and import them into a fresh replica in chunks that
	// intentionally span gap blocks and epoch switch blocks.
	replica := h.replica()
	var all types.Blocks
	for n := uint64(1); n <= h.head().NumberU64(); n++ {
		all = append(all, h.bc.GetBlockByNumber(n))
	}
	for len(all) > 0 {
		n, err := replica.bc.InsertChain(all)
		if err == nil {
			break
		}
		// Unsplit batch holding gap + epoch switch stops locally when the gap
		// snapshot is not yet stored, keeping the blocks before it.
		if !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
			t.Fatalf("batch sync stopped at block %d with an unexpected error: %v", all[n].NumberU64(), err)
		}
		if n == 0 {
			t.Fatalf("batch sync made no progress: %v", err)
		}
		all = all[n:]
	}
	if replica.head().Hash() != h.head().Hash() {
		t.Fatalf("replica head = %d (%s), want %d (%s)", replica.head().NumberU64(), replica.head().Hash(), h.head().NumberU64(), h.head().Hash())
	}
}

// Keep crypto import used even if test helpers are refactored.
var _ = crypto.Keccak256
