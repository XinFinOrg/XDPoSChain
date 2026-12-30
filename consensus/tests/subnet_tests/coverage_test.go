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
	"context"
	"errors"
	"math/big"
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/eth/hooks"
	"github.com/XinFinOrg/XDPoSChain/internal/ethapi"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rpc"
)

// TestSubnetComebackWindowBoundaryLargeEpoch exercises RangeReturnSigner = 150
// with epoch = 200, gap = 100 (where epoch > RangeReturnSigner):
//   - gap block 300 has comeback startRange = 300 - 150 + 1 = 151.
//   - A signing tx for MergeSignRange block 150 (outside the window, < 151)
//     must NOT clear the penalty at gap block 300.
//   - At gap block 500 (startRange = 351), a signing tx for MergeSignRange
//     block 360 (inside the window, >= 351) MUST clear the penalty.
func TestSubnetComebackWindowBoundaryLargeEpoch(t *testing.T) {
	const (
		epoch = 200
		gap   = 100
	)
	cfg := subnetTestConfig(4)
	cfg.XDPoS.Epoch = epoch
	cfg.XDPoS.RewardCheckpoint = epoch
	cfg.XDPoS.Gap = gap
	h := newSubnetHarnessWithConfig(t, cfg, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4, nil)
	offline := h.nodes[1]

	// Put node 1 offline from block 1 so it misses all of blocks 1..99 and is
	// penalized at gap block 100.
	h.offline[offline.addr] = true
	h.extend(101, nil)
	assertAddresses(t, "gap 100+1 initial penalty", h.bc.GetHeaderByNumber(101).Penalties, []common.Address{offline.addr})

	// Advance to block 150 (MergeSignRange block OUTSIDE gap 300's comeback window [151..299]).
	// Include offline's signing tx for block 150 in block 151.
	h.extend(150, nil)
	hash150 := h.head().Hash()
	h.extend(151, func(n uint64) blockOpts {
		return blockOpts{txs: func(*types.Header) []*types.Transaction {
			return []*types.Transaction{h.signingTx(offline, h.stateAtHead().GetNonce(offline.addr), 150, hash150)}
		}}
	})

	// Reach gap+1 block 301: signing block 150 (< startRange 151) must NOT clear the penalty.
	h.extend(301, nil)
	assertAddresses(t, "gap 300+1 penalty must remain (signed block 150 < startRange 151)",
		h.bc.GetHeaderByNumber(301).Penalties, []common.Address{offline.addr})

	// Advance to block 360 (MergeSignRange block INSIDE gap 500's comeback window [351..499])
	// and sign block 360 in block 361.
	h.extend(360, nil)
	hash360 := h.head().Hash()
	h.extend(361, func(n uint64) blockOpts {
		return blockOpts{txs: func(*types.Header) []*types.Transaction {
			return []*types.Transaction{h.signingTx(offline, h.stateAtHead().GetNonce(offline.addr), 360, hash360)}
		}}
	})

	// Reach gap+1 block 501: signing block 360 (>= startRange 351) MUST clear the penalty.
	h.extend(501, nil)
	assertAddresses(t, "gap 500+1 penalty cleared (signed block 360 >= startRange 351)",
		h.bc.GetHeaderByNumber(501).Penalties, nil)
}

// TestSubnetPreTIPSigningCacheParity verifies that when TIPSigning is NOT active,
// warm-cache (CacheNoneTIPSigningTxs) and cold-cache (cache miss fallback in
// newSubnetPenaltyHook) apply the same receipt filter so a failed signing tx
// never clears a penalty on either path.
func TestSubnetPreTIPSigningCacheParity(t *testing.T) {
	cfg := subnetTestConfig(4)
	cfg.TIPSigningBlock = nil // pre-TIPSigning
	// Put a contract that always REVERTs at BlockSignersBinary so signing txs fail
	// execution (ReceiptStatusFailed) before TIPSigning.
	h := newSubnetHarnessWithConfig(t, cfg, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4, func(g *core.Genesis) {
		g.Alloc[common.BlockSignersBinary] = types.Account{
			Balance: big.NewInt(0),
			// PUSH1 0x00 PUSH1 0x00 REVERT
			Code: []byte{0x60, 0x00, 0x60, 0x00, 0xfd},
		}
	})
	offline := h.nodes[1]

	h.extend(testEpoch-1, nil)
	h.offline[offline.addr] = true
	h.extend(2*testEpoch+1, nil)
	assertAddresses(t, "initial penalty before comeback attempt",
		h.bc.GetHeaderByNumber(2*testEpoch-testGap+1).Penalties, []common.Address{offline.addr})

	// Block 45 is a MergeSignRange block before gap block 50.
	const signed = 3 * common.MergeSignRange
	h.extend(signed, nil)
	signedHash := h.head().Hash()
	h.extend(signed+1, func(n uint64) blockOpts {
		return blockOpts{txs: func(*types.Header) []*types.Transaction {
			return []*types.Transaction{h.signingTx(offline, h.stateAtHead().GetNonce(offline.addr), signed, signedHash)}
		}}
	})

	// Confirm the signing tx actually produced a FAILED receipt.
	receipts := h.bc.GetReceiptsByHash(h.head().Hash())
	if len(receipts) != 1 || receipts[0].Status != types.ReceiptStatusFailed {
		t.Fatalf("expected 1 failed signing tx receipt, got %+v", receipts)
	}

	h.extend(3*testEpoch-testGap, nil)
	gap50 := h.bc.GetHeaderByNumber(3*testEpoch - testGap)

	// Warm-cache path (used when importing gap block 50): failed tx must NOT clear penalty.
	warmSnap := h.storedSnapshot(gap50.Hash())
	if !slices.Equal(warmSnap.NextEpochPenalties, []common.Address{offline.addr}) {
		t.Fatalf("warm cache penalties = %v, want [%v]", warmSnap.NextEpochPenalties, offline.addr)
	}

	// Cold-cache path (fresh engine with empty signingTxsCache): must produce the
	// exact same penalty list.
	coldEngine, err := XDPoS.New(h.config, h.db)
	if err != nil {
		t.Fatalf("XDPoS.New: %v", err)
	}
	hooks.AttachConsensusV2Hooks(coldEngine, h.bc, h.config)
	coldPens, err := coldEngine.EngineV2.HookPenalty(h.bc, gap50.Number, gap50.ParentHash, nil)
	if err != nil {
		t.Fatalf("cold HookPenalty: %v", err)
	}
	if !slices.Equal(coldPens, warmSnap.NextEpochPenalties) {
		t.Fatalf("warm vs cold cache penalty mismatch: warm=%v cold=%v", warmSnap.NextEpochPenalties, coldPens)
	}
}

// TestSubnetDynamicValidatorMutationsAndRewards exercises mid-epoch mutations
// of the subnet validator contract (proposing a new candidate, increasing stake
// above maxMasternodes cutoff, resigning an existing candidate) and verifies
// slot-7 snapshots, gap+1 publication, epoch-switch validators, and 90/10 rewards.
func TestSubnetDynamicValidatorMutationsAndRewards(t *testing.T) {
	// Give MasternodeVotingSMCBinary a tiny SSTORE harness bytecode:
	//   PUSH1 0x20 CALLDATALOAD PUSH1 0x00 CALLDATALOAD SSTORE STOP
	// so mid-epoch transactions genuinely mutate validator contract storage in EVM.
	h := newSubnetHarnessWithConfig(t, subnetTestConfig(4), []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4, func(g *core.Genesis) {
		acc := g.Alloc[common.MasternodeVotingSMCBinary]
		acc.Code = []byte{0x60, 0x20, 0x35, 0x60, 0x00, 0x35, 0x55, 0x00}
		g.Alloc[common.MasternodeVotingSMCBinary] = acc
	})

	// Create a new candidate (node 5) with 60,000 stake (highest stake) and
	// resign node 3 (20,000 stake) at block 5 (before gap block 10).
	newKey, _ := crypto.GenerateKey()
	newNode := &testNode{
		key:   newKey,
		addr:  crypto.PubkeyToAddress(newKey.PublicKey),
		stake: new(big.Int).Mul(big.NewInt(60_000), big.NewInt(1e18)),
	}
	h.byAddr[newNode.addr] = newNode
	resigned := h.nodes[3]

	updatedNodes := []*testNode{newNode, h.nodes[0], h.nodes[1], h.nodes[2], h.nodes[4]}
	expectedOrder := h.addrs(updatedNodes)

	// Build EVM transactions mutating MasternodeVotingSMCBinary storage in block 5
	// before gap block 10 snapshots slot 7.
	sstoreTx := func(sender *testNode, nonce uint64, key, val common.Hash) *types.Transaction {
		data := append(key.Bytes(), val.Bytes()...)
		tx := types.NewTransaction(nonce, common.MasternodeVotingSMCBinary, big.NewInt(0), 200000, big.NewInt(0), data)
		signed, err := types.SignTx(tx, types.LatestSignerForChainID(h.config.ChainID), sender.key)
		if err != nil {
			t.Fatalf("sign sstore tx: %v", err)
		}
		return signed
	}
	h.extend(testEpoch-testGap+1, func(n uint64) blockOpts {
		if n != 5 {
			return blockOpts{}
		}
		return blockOpts{txs: func(*types.Header) []*types.Transaction {
			sender := h.nodes[0]
			nonce := h.stateAtHead().GetNonce(sender.addr)
			var txs []*types.Transaction
			// Fund newNode with balance so it can later send a signing tx in block 31.
			fundTx := types.NewTransaction(nonce, newNode.addr, new(big.Int).Mul(big.NewInt(10), big.NewInt(1e18)), 21000, big.NewInt(0), nil)
			signedFund, err := types.SignTx(fundTx, types.LatestSignerForChainID(h.config.ChainID), sender.key)
			if err != nil {
				t.Fatalf("sign fund tx: %v", err)
			}
			txs = append(txs, signedFund)
			nonce++

			for k, v := range subnetValidatorStorage(updatedNodes) {
				txs = append(txs, sstoreTx(sender, nonce, k, v))
				nonce++
			}
			resignedSlot := new(big.Int).SetBytes(crypto.Keccak256(common.BytesToHash(resigned.addr.Bytes()).Bytes(), common.BigToHash(big.NewInt(1)).Bytes()))
			txs = append(txs, sstoreTx(sender, nonce, common.BigToHash(resignedSlot), common.Hash{}))
			nonce++
			txs = append(txs, sstoreTx(sender, nonce, common.BigToHash(new(big.Int).Add(resignedSlot, big.NewInt(1))), common.Hash{}))
			return txs
		}}
	})

	// Gap block 10 and gap+1 block 11 must publish the mutated stake-sorted candidates.
	gap10 := h.bc.GetHeaderByNumber(testEpoch - testGap)
	snap10 := h.storedSnapshot(gap10.Hash())
	if !slices.Equal(snap10.NextEpochCandidates, expectedOrder) {
		t.Fatalf("gap 10 snapshot candidates = %v, want %v", snap10.NextEpochCandidates, expectedOrder)
	}
	assertAddresses(t, "gap+1 nextValidators after mutation", h.bc.GetHeaderByNumber(testEpoch-testGap+1).NextValidators, expectedOrder)

	// Advance through epoch 1 (block 20), signing block 30 with the newly promoted
	// candidate + node 0, then verify epoch 1 validators and epoch 3 reward payout
	// (90% owner / 10% foundation for epoch 1 paid at epoch switch 60).
	signers := []*testNode{newNode, h.nodes[0]}
	signAt30 := func(n uint64) blockOpts {
		if n != 31 {
			return blockOpts{}
		}
		target := h.head() // block 30
		return blockOpts{txs: func(*types.Header) []*types.Transaction {
			st := h.stateAtHead()
			var txs []*types.Transaction
			for _, s := range signers {
				txs = append(txs, h.signingTx(s, st.GetNonce(s.addr), target.NumberU64(), target.Hash()))
			}
			return txs
		}}
	}
	h.extend(3*testEpoch-1, signAt30)
	assertAddresses(t, "epoch 1 validators promoted newNode and dropped resigned",
		h.bc.GetHeaderByNumber(testEpoch).Validators, expectedOrder[:4])

	before := h.stateAtHead()
	newBefore := before.GetBalance(newNode.addr)
	foundBefore := before.GetBalance(testFoundation)
	h.extend(3*testEpoch, signAt30)
	after := h.stateAtHead()

	reward := new(big.Int).Mul(big.NewInt(int64(h.config.XDPoS.Reward)), big.NewInt(1e18))
	perSigner := new(big.Int).Div(reward, big.NewInt(int64(len(signers))))
	wantOwner := new(big.Int).Div(new(big.Int).Mul(perSigner, big.NewInt(90)), big.NewInt(100))
	wantFound := new(big.Int).Mul(new(big.Int).Div(perSigner, big.NewInt(10)), big.NewInt(int64(len(signers))))

	if got := new(big.Int).Sub(after.GetBalance(newNode.addr), newBefore); got.Cmp(wantOwner) != 0 {
		t.Fatalf("newNode reward = %v, want %v", got, wantOwner)
	}
	if got := new(big.Int).Sub(after.GetBalance(testFoundation), foundBefore); got.Cmp(wantFound) != 0 {
		t.Fatalf("foundation reward = %v, want %v", got, wantFound)
	}
}

// TestSubnetRPCCandidatesAndHistoricalPenalties verifies all SUB-09 RPC & engine
// fixes end-to-end against a real subnet chain:
//  1. Epoch 0 genesis masternodes read from Extra (success=true, status=MASTERNODE).
//  2. Numeric epoch queries are 0-based (epoch 2 -> block 40, matching "latest").
//  3. Top-ranked penalized candidate is reported as SLASHED even when all
//     MaxMasternodes seats are filled by lower-ranked candidates.
//  4. GetPreviousPenaltyByHash with skipped rounds and limit >= 1 uses height
//     lookup and returns snapshot-backed penalties.
func TestSubnetRPCCandidatesAndHistoricalPenalties(t *testing.T) {
	// 5 candidates, cap 4. Node 0 (highest stake) goes offline at epoch 1 so at
	// epoch 2 nodes [1,2,3,4] occupy ALL 4 MaxMasternodes seats while node 0 is SLASHED.
	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	slashedNode := h.nodes[0].addr

	h.extend(testEpoch-1, nil)
	h.offline[slashedNode] = true
	// Extend into epoch 3 (block 62) with extra skipped rounds so round >> block number.
	h.extend(3*testEpoch+2, func(n uint64) blockOpts {
		if n == 2*testEpoch+1 {
			// Skip 12 rounds to verify GetPreviousPenaltyByHash doesn't break on round drift.
			return blockOpts{round: h.round[h.head().Hash()] + 13}
		}
		return blockOpts{}
	})

	// 1. Verify GetPreviousPenaltyByHash(head, limit=1) finds epoch 2's snapshot penalty
	//    even after skipped rounds.
	headHash := h.head().Hash()
	if prev, err := h.engine.EngineV2.GetPreviousPenaltyByHash(h.bc, headHash, 1); err != nil || !slices.Equal(prev, []common.Address{slashedNode}) {
		t.Fatalf("GetPreviousPenaltyByHash(limit=1) = %v, err=%v, want [%v]", prev, err, slashedNode)
	}
	if prev0, err := h.engine.EngineV2.GetPreviousPenaltyByHash(h.bc, headHash, 3); err != nil || len(prev0) != 0 {
		t.Fatalf("GetPreviousPenaltyByHash(limit=3 -> epoch 0) = %v, err=%v, want empty", prev0, err)
	}
	// Missing subnet gap snapshot on limit=0 must return an error, not empty penalties.
	coldEngine, err := XDPoS.New(h.config, rawdb.NewMemoryDatabase())
	if err != nil {
		t.Fatalf("XDPoS.New failed: %v", err)
	}
	defer coldEngine.Close()
	if _, err := coldEngine.EngineV2.GetPreviousPenaltyByHash(headerOnlyReader{h.bc}, headHash, 0); !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
		t.Fatalf("GetPreviousPenaltyByHash(limit=0, missing snapshot) = %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
	}
	// Missing target epoch switch header must surface ErrMissingHistoryBlock.
	if _, err := h.engine.EngineV2.GetPreviousPenaltyByHash(missingNumberReader{h.bc, 2 * testEpoch}, headHash, 1); !errors.Is(err, consensus.ErrMissingHistoryBlock) {
		t.Fatalf("GetPreviousPenaltyByHash(limit=1, missing target) = %v, want %v", err, consensus.ErrMissingHistoryBlock)
	}

	// 2. Wire a minimal ethapi.BlockChainAPI backed by our real subnet chain.
	api := ethapi.NewBlockChainAPI(&subnetAPIBackend{bc: h.bc, engine: h.engine}, h.bc)
	ctx := context.Background()

	// Epoch 0: genesis signers live in Extra, Validators is empty.
	res0, err := api.GetCandidates(ctx, rpc.EpochNumber(0))
	if err != nil {
		t.Fatalf("GetCandidates(0) error: %v", err)
	}
	if ok, _ := res0["success"].(bool); !ok {
		t.Fatalf("GetCandidates(0) success=false: %+v", res0)
	}
	st0, err := api.GetCandidateStatus(ctx, h.nodes[0].addr, rpc.EpochNumber(0))
	if err != nil || st0["status"] != "MASTERNODE" {
		t.Fatalf("GetCandidateStatus(node0, epoch 0) = %+v, err=%v; want MASTERNODE", st0, err)
	}

	// Epoch 2 (0-based -> block 40): all 4 seats are filled by nodes[1..4],
	// yet top-ranked node[0] MUST be reported as SLASHED (not PROPOSED).
	res2, err := api.GetCandidates(ctx, rpc.EpochNumber(2))
	if err != nil {
		t.Fatalf("GetCandidates(2) error: %v", err)
	}
	if gotEpoch, _ := res2["epoch"].(int64); gotEpoch != 2 {
		t.Fatalf("GetCandidates(2) epoch = %d, want 2", gotEpoch)
	}
	cands2 := res2["candidates"].(map[string]map[string]interface{})
	if gotStatus := cands2[slashedNode.String()]["status"]; gotStatus != "SLASHED" {
		t.Fatalf("GetCandidates(2) status of slashed top candidate = %v, want SLASHED", gotStatus)
	}
	if gotStatus := cands2[h.nodes[4].addr.String()]["status"]; gotStatus != "MASTERNODE" {
		t.Fatalf("GetCandidates(2) status of promoted 5th candidate = %v, want MASTERNODE", gotStatus)
	}

	st2, err := api.GetCandidateStatus(ctx, slashedNode, rpc.EpochNumber(2))
	if err != nil || st2["status"] != "SLASHED" {
		t.Fatalf("GetCandidateStatus(slashed, epoch 2) = %+v, err=%v; want SLASHED", st2, err)
	}

	// Latest epoch (epoch 3 -> block 60) matches explicit numeric epoch 3.
	latestRes, err := api.GetCandidates(ctx, rpc.LatestEpochNumber)
	if err != nil {
		t.Fatalf("GetCandidates(latest) error: %v", err)
	}
	num3Res, err := api.GetCandidates(ctx, rpc.EpochNumber(3))
	if err != nil {
		t.Fatalf("GetCandidates(3) error: %v", err)
	}
	if latestRes["epoch"] != num3Res["epoch"] {
		t.Fatalf("latest epoch %v != numeric epoch 3 %v", latestRes["epoch"], num3Res["epoch"])
	}
}

// subnetAPIBackend adapts *core.BlockChain to the subset of ethapi.Backend
// exercised by GetCandidates and GetCandidateStatus.
type subnetAPIBackend struct {
	ethapi.Backend
	bc     *core.BlockChain
	engine consensus.Engine
}

func (b *subnetAPIBackend) ChainConfig() *params.ChainConfig { return b.bc.Config() }
func (b *subnetAPIBackend) Engine() consensus.Engine         { return b.engine }
func (b *subnetAPIBackend) CurrentBlock() *types.Header      { return b.bc.CurrentBlock() }
func (b *subnetAPIBackend) HeaderByNumber(_ context.Context, num rpc.BlockNumber) (*types.Header, error) {
	if num == rpc.LatestBlockNumber {
		return b.bc.CurrentBlock(), nil
	}
	return b.bc.GetHeaderByNumber(uint64(num)), nil
}
func (b *subnetAPIBackend) BlockByNumber(_ context.Context, num rpc.BlockNumber) (*types.Block, error) {
	if num == rpc.LatestBlockNumber {
		return b.bc.GetBlockByHash(b.bc.CurrentBlock().Hash()), nil
	}
	return b.bc.GetBlockByNumber(uint64(num)), nil
}
func (b *subnetAPIBackend) StateAndHeaderByNumber(_ context.Context, num rpc.BlockNumber) (*state.StateDB, *types.Header, error) {
	hdr, _ := b.HeaderByNumber(context.Background(), num)
	if hdr == nil {
		return nil, nil, nil
	}
	st, err := b.bc.StateAt(hdr.Root)
	return st, hdr, err
}

type missingNumberReader struct {
	consensus.ChainReader
	missing uint64
}

func (r missingNumberReader) GetHeaderByNumber(number uint64) *types.Header {
	if number == r.missing {
		return nil
	}
	return r.ChainReader.GetHeaderByNumber(number)
}
