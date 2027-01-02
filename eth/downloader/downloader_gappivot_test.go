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
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/engines/engine_v2"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// TestFastSyncGapPivotResumesAfterInterruption guards the gap pivots of a resumed fast
// sync: once a cycle has committed every block below the configured pivot and then
// failed, the next cycle starts at the pivot, so the gap pivot blocks are never
// downloaded again. They must be read back from the local chain instead of failing
// every later cycle with "gap pivot block not found in downloaded results".
//
// Chain layout (Epoch=900, Gap=450, pivot=535, gap pivot=[450]):
//
//	local:  blocks 1-534 stored as fast blocks, head block still genesis
//	resume: sync starts at block 535, gap pivot 450 comes from the local chain
func TestFastSyncGapPivotResumesAfterInterruption(t *testing.T) {
	testFastSyncGapPivotResumesAfterInterruption(t, xdc100)
}

func TestFastSyncGapPivotResumesAfterInterruption166(t *testing.T) {
	testFastSyncGapPivotResumesAfterInterruption(t, xdc166)
}

func testFastSyncGapPivotResumesAfterInterruption(t *testing.T, protocol uint) {
	t.Parallel()

	tester := newTester()
	// TestXDPoSMockChainConfig has Epoch=900, Gap=450.
	tester.configOverride = params.TestXDPoSMockChainConfig
	defer tester.terminate()

	// 600 blocks: natural pivot = 600-1-64 = 535, gap pivot = 450.
	chainLen := 600
	chain := testChainBase.shorten(chainLen)
	tester.newPeer("peer", protocol, chain)

	pivotNum := uint64(chainLen - 1 - fsMinFullBlocks) // = 535
	pivotHash := chain.headerm[chain.chain[pivotNum]].Hash()
	pivotRoot := chain.headerm[chain.chain[pivotNum]].Root
	gapHash := chain.headerm[chain.chain[450]].Hash()

	// Leave the local chain where an interrupted cycle does: every block below the
	// pivot committed with its receipts, but neither the pivot nor any state. Seeding
	// it directly keeps the processHeaders safety-net rollback, which covers this
	// whole short chain, from rewinding the snap head below the gap pivot.
	for _, hash := range chain.chain[1:pivotNum] {
		tester.ownHashes = append(tester.ownHashes, hash)
		tester.ownHeaders[hash] = chain.headerm[hash]
		tester.ownBlocks[hash] = chain.blockm[hash]
		tester.ownReceipts[hash] = chain.receiptm[hash]
		tester.ownChainTd[hash] = chain.tdm[hash]
	}
	if have := tester.CurrentSnapBlock().Number.Uint64(); have != pivotNum-1 {
		t.Fatalf("seeded snap head = %d, want %d", have, pivotNum-1)
	}

	tester.downloader.SetPivotBlock(pivotNum, pivotHash, pivotRoot)
	if err := tester.sync("peer", nil, FastSync); err != nil {
		t.Fatalf("resumed fast sync failed: %v", err)
	}
	assertOwnChain(t, tester, chainLen)

	assertGapSnapshot(t, tester, 450, gapHash)
}

// TestFastSyncAutoPivotRefused guards a fast sync without a configured pivot on an
// XDPoS chain. The blocks below the automatically chosen pivot are not fully verified,
// so their validator lists, and the gap snapshots derived from the pivot's state, would
// be the sync peer's. The sync is refused before anything is downloaded, and no gap
// snapshot is derived. A cycle resumed over the blocks an interrupted one committed
// drops them, so they cannot feed a later rebuild or keep the node in fast sync.
//
// Chain layout (Epoch=900, Gap=450, automatic pivot=600-1-64=535, gap pivot=[450]):
//
//	fresh:  nothing is stored locally
//	resume: blocks 1-534 are already stored as fast blocks, head block still genesis
func TestFastSyncAutoPivotRefused(t *testing.T) {
	testFastSyncAutoPivotRefused(t, xdc100)
}

func TestFastSyncAutoPivotRefused166(t *testing.T) {
	testFastSyncAutoPivotRefused(t, xdc166)
}

func testFastSyncAutoPivotRefused(t *testing.T, protocol uint) {
	t.Parallel()

	for _, resume := range []bool{false, true} {
		name := "fresh"
		if resume {
			name = "resume"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			tester := newTester()
			// TestXDPoSMockChainConfig has Epoch=900, Gap=450.
			tester.configOverride = params.TestXDPoSMockChainConfig
			defer tester.terminate()

			chainLen := 600
			chain := testChainBase.shorten(chainLen)
			tester.newPeer("peer", protocol, chain)

			pivotNum := uint64(chainLen - 1 - fsMinFullBlocks) // = 535, chosen by the downloader
			if resume {
				for _, hash := range chain.chain[1:pivotNum] {
					tester.ownHashes = append(tester.ownHashes, hash)
					tester.ownHeaders[hash] = chain.headerm[hash]
					tester.ownBlocks[hash] = chain.blockm[hash]
					tester.ownReceipts[hash] = chain.receiptm[hash]
					tester.ownChainTd[hash] = chain.tdm[hash]
				}
			}
			// No SetPivotBlock: the pivot is the downloader's own choice.
			err := tester.sync("peer", nil, FastSync)
			if !errors.Is(err, ErrFastSyncUntrustedEpochSwitch) {
				t.Fatalf("fast sync error = %v, want %v", err, ErrFastSyncUntrustedEpochSwitch)
			}
			assertOwnChain(t, tester, 1)
			wantHeads := 0
			if resume {
				wantHeads = 1
			}
			if len(tester.setHeadCalls) != wantHeads {
				t.Fatalf("SetHead calls = %v, want %d", tester.setHeadCalls, wantHeads)
			}
			gapHash := chain.headerm[chain.chain[450]].Hash()
			if has, err := rawdb.HasXdposV2Snapshot(tester.downloader.stateDB, gapHash); err != nil || has {
				t.Fatalf("gap snapshot after a refused sync: has %v, err %v; want none", has, err)
			}
		})
	}
}

// TestGapPivotNumbersWithoutXDPoS checks that a chain without XDPoS schedules no gap
// pivots, so an automatic-pivot fast sync there is unchanged.
func TestGapPivotNumbersWithoutXDPoS(t *testing.T) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()
	if gaps := tester.downloader.gapPivotNumbers(2251); gaps != nil {
		t.Fatalf("gap pivots without XDPoS = %v, want none", gaps)
	}
}

// TestGapPivotNumbersWithoutEpoch pins the other schedule a running chain cannot hold: a
// config with no epoch length makes the lookup's modulo undefined, so it must report no
// pivots instead of dividing by zero. Only a test can install the shape; the startup gate
// refuses it.
func TestGapPivotNumbersWithoutEpoch(t *testing.T) {
	t.Parallel()

	tester := newTester()
	defer tester.terminate()
	cfg := params.TestXDPoSMockChainConfig.Clone()
	cfg.XDPoS.Epoch = 0
	tester.configOverride = cfg
	if gaps := tester.downloader.gapPivotNumbers(2251); gaps != nil {
		t.Fatalf("gap pivots without an epoch = %v, want none", gaps)
	}
}

// TestGapPivotNumbersWithoutGapBlock pins every shape GapTrigger refuses: none of
// them designates a gap pivot.
func TestGapPivotNumbersWithoutGapBlock(t *testing.T) {
	t.Parallel()

	for _, schedule := range []*params.XDPoSConfig{
		{Epoch: 900, Gap: 0},
		{Epoch: 900, Gap: 900},
		{Epoch: 900, Gap: 1200},
	} {
		t.Run(fmt.Sprintf("epoch_%d_gap_%d", schedule.Epoch, schedule.Gap), func(t *testing.T) {
			t.Parallel()

			tester := newTester()
			tester.configOverride = &params.ChainConfig{XDPoS: schedule}
			defer tester.terminate()
			if gaps := tester.downloader.gapPivotNumbers(2251); gaps != nil {
				t.Fatalf("gap pivots = %v, want none", gaps)
			}
		})
	}
}

// assertGapSnapshot checks that the snapshot of gap block number is stored under hash
// and names that block and the test masternodes.
func assertGapSnapshot(t *testing.T, tester *downloadTester, number uint64, hash common.Hash) {
	t.Helper()
	blob, err := rawdb.ReadXdposV2Snapshot(tester.downloader.stateDB, hash)
	if err != nil || len(blob) == 0 {
		t.Fatalf("snapshot for gap block %d not stored: %v", number, err)
	}
	var snap engine_v2.SnapshotV2
	if err := json.Unmarshal(blob, &snap); err != nil {
		t.Fatalf("snapshot for gap block %d undecodable: %v", number, err)
	}
	if snap.Number != number || snap.Hash != hash {
		t.Errorf("snapshot names block %d %v, want %d %v", snap.Number, snap.Hash, number, hash)
	}
	if !slices.Equal(snap.NextEpochCandidates, testMasternodes) {
		t.Errorf("snapshot candidates = %v, want %v", snap.NextEpochCandidates, testMasternodes)
	}
}

// TestFastSyncPivotOnV2GapBlock guards fast sync when the pivot block itself
// lands directly on a V2 gap block (P % Epoch == Epoch - Gap and P > SwitchBlock).
// commitPivotBlock does not execute P, and gapPivotNumbers only lists gap blocks
// strictly below P, so the downloader must derive P's snapshot from P's
// already-synced state trie before committing P.
func TestFastSyncPivotOnV2GapBlock(t *testing.T) {
	testFastSyncPivotOnV2GapBlock(t, xdc100)
}

func TestFastSyncPivotOnV2GapBlock166(t *testing.T) {
	testFastSyncPivotOnV2GapBlock(t, xdc166)
}

func testFastSyncPivotOnV2GapBlock(t *testing.T, protocol uint) {
	t.Parallel()

	// Chain of 515 blocks, pinned at 515 - 1 - 64 = 450.
	const chainLen = 515
	pivotNum := uint64(chainLen - 1 - fsMinFullBlocks) // 450

	v2MultiGapCfg := func() *params.ChainConfig {
		cfg := params.TestXDPoSMockChainConfig.Clone()
		cfg.XDPoS.Epoch = 300
		cfg.XDPoS.Gap = 150
		cfg.XDPoS.V2.SwitchBlock = big.NewInt(0)
		return cfg
	}
	v2GenesisCfg := func() *params.ChainConfig {
		cfg := params.TestXDPoSMockChainConfig.Clone()
		cfg.XDPoS.Epoch = 900
		cfg.XDPoS.Gap = 450
		cfg.XDPoS.V2.SwitchBlock = big.NewInt(0)
		return cfg
	}

	cases := []struct {
		name     string
		cfg      func() *params.ChainConfig
		resume   bool
		wantGaps []uint64
	}{
		{
			name:     "fresh_with_prior_gap",
			cfg:      v2MultiGapCfg,
			wantGaps: []uint64{150, 450},
		},
		{
			name:     "resume_with_prior_gap",
			cfg:      v2MultiGapCfg,
			resume:   true,
			wantGaps: []uint64{150, 450},
		},
		{
			name:     "first_gap_no_prior_gaps",
			cfg:      v2GenesisCfg,
			wantGaps: []uint64{450},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tester := newTester()
			tester.configOverride = tc.cfg()
			defer tester.terminate()

			chain := testChainBase.shorten(chainLen)
			tester.newPeer("peer", protocol, chain)

			if tc.resume {
				for _, hash := range chain.chain[1:pivotNum] {
					tester.ownHashes = append(tester.ownHashes, hash)
					tester.ownHeaders[hash] = chain.headerm[hash]
					tester.ownBlocks[hash] = chain.blockm[hash]
					tester.ownReceipts[hash] = chain.receiptm[hash]
					tester.ownChainTd[hash] = chain.tdm[hash]
				}
			}
			// XDPoS refuses a fast sync without a pinned pivot.
			pivotHeader := chain.headerm[chain.chain[pivotNum]]
			tester.downloader.SetPivotBlock(pivotNum, pivotHeader.Hash(), pivotHeader.Root)

			if err := tester.sync("peer", nil, FastSync); err != nil {
				t.Fatalf("fast sync failed: %v", err)
			}
			assertOwnChain(t, tester, chainLen)
			for _, gapNum := range tc.wantGaps {
				assertGapSnapshot(t, tester, gapNum, chain.headerm[chain.chain[gapNum]].Hash())
			}
		})
	}
}

// TestFastSyncPivotOnV1GapBlockSkipsSnapshot verifies that when the fast-sync
// pivot lands on a gap block at or below V2.SwitchBlock (such as the V2
// bootstrap gap block owned by engine_v2.initial()), fast sync does not write a
// V2 snapshot for the pivot.
func TestFastSyncPivotOnV1GapBlockSkipsSnapshot(t *testing.T) {
	t.Parallel()

	tester := newTester()
	// Epoch=900, Gap=450, V2.SwitchBlock=900 -> block 450 is below SwitchBlock.
	tester.configOverride = params.TestXDPoSMockChainConfig
	defer tester.terminate()

	const chainLen = 515 // pinned pivot = 450
	chain := testChainBase.shorten(chainLen)
	tester.newPeer("peer", xdc166, chain)
	pivotHeader := chain.headerm[chain.chain[450]]
	pivotHash := pivotHeader.Hash()
	tester.downloader.SetPivotBlock(450, pivotHash, pivotHeader.Root)

	if err := tester.sync("peer", nil, FastSync); err != nil {
		t.Fatalf("fast sync failed: %v", err)
	}
	assertOwnChain(t, tester, chainLen)

	if has, err := rawdb.HasXdposV2Snapshot(tester.downloader.stateDB, pivotHash); err != nil || has {
		t.Fatalf("V1/bootstrap gap pivot 450 snapshot: has=%v err=%v, want not stored", has, err)
	}
}

// TestFastSyncPivotOnV2GapBlockEmptyCandidatesAborts verifies that if the
// fast-sync pivot lands directly on a V2 gap block whose voting-contract state
// holds no candidates, fast sync aborts with ErrNoCandidates before committing
// the pivot block or persisting any snapshot.
func TestFastSyncPivotOnV2GapBlockEmptyCandidatesAborts(t *testing.T) {
	t.Parallel()

	gspec := &core.Genesis{
		Alloc:   types.GenesisAlloc{testAddress: {Balance: big.NewInt(1000000000000000000)}},
		BaseFee: big.NewInt(params.InitialBaseFee),
		Config:  testChainConfig,
	}
	peerDb := rawdb.NewMemoryDatabase()
	genesis := gspec.MustCommit(peerDb)

	tester := newTesterWithGenesis(genesis, peerDb)
	cfg := params.TestXDPoSMockChainConfig.Clone()
	cfg.XDPoS.V2.SwitchBlock = big.NewInt(0) // block 450 is a V2 gap block with no prior gaps
	tester.configOverride = cfg
	defer tester.terminate()

	const chainLen = 515 // pinned pivot = 450
	chain := newTestChainWithDB(chainLen, genesis, peerDb)
	tester.newPeer("peer", xdc166, chain)

	pivotHeader := chain.headerm[chain.chain[450]]
	pivotHash := pivotHeader.Hash()
	tester.downloader.SetPivotBlock(450, pivotHash, pivotHeader.Root)
	if err := tester.sync("peer", nil, FastSync); !errors.Is(err, engine_v2.ErrNoCandidates) {
		t.Fatalf("fast sync error = %v, want %v", err, engine_v2.ErrNoCandidates)
	}
	if _, ok := tester.ownBlocks[pivotHash]; ok {
		t.Errorf("pivot block 450 committed despite ErrNoCandidates")
	}
	if len(tester.trustedPivots) != 0 {
		t.Errorf("trusted pivots = %v, want none recorded before the gap snapshot", tester.trustedPivots)
	}
	if has, err := rawdb.HasXdposV2Snapshot(tester.downloader.stateDB, pivotHash); err != nil || has {
		t.Fatalf("snapshot for pivot 450: has=%v err=%v, want not stored", has, err)
	}
}

// TestGeneratePivotGapSnapshotSubnet verifies that when fast sync lands on a
// subnet V2 gap block pivot P, generatePivotGapSnapshot derives P's snapshot
// from P's synced state and pinned local history via BuildPivotGapSnapshot
// rather than trusting an unpinned P+1 header, and fails cleanly on builder error.
func TestGeneratePivotGapSnapshotSubnet(t *testing.T) {
	t.Parallel()

	const subnetCandidatesSlot, validatorsStateSlot = 7, 1
	slotHash := common.BigToHash(new(big.Int).SetUint64(subnetCandidatesSlot))
	subnetStorage := map[common.Hash]common.Hash{
		slotHash: common.BigToHash(new(big.Int).SetUint64(uint64(len(testMasternodes)))),
	}
	for i, candidate := range testMasternodes {
		subnetStorage[state.GetLocDynamicArrAtElement(slotHash, uint64(i), 1)] = candidate.Hash()
		capLoc := new(big.Int).Add(state.GetLocMappingAtKey(candidate.Hash(), validatorsStateSlot), common.Big1)
		subnetStorage[common.BigToHash(capLoc)] = common.BigToHash(big.NewInt(int64(len(testMasternodes)-i) * 1000))
	}

	localPenalties := []common.Address{testMasternodes[2]}
	forgedPenalties := []common.Address{testMasternodes[0], testMasternodes[1]}

	setup := func(t *testing.T) (*downloadTester, *types.Header, *types.Header) {
		t.Helper()
		gspec := &core.Genesis{
			Alloc: types.GenesisAlloc{
				testAddress:                      {Balance: big.NewInt(1000000000000000000)},
				common.MasternodeVotingSMCBinary: {Balance: new(big.Int), Storage: subnetStorage},
			},
			Config: testChainConfig,
		}
		db := rawdb.NewMemoryDatabase()
		genesis := gspec.MustCommit(db)

		tester := newTesterWithGenesis(genesis, db)
		cfg := params.TestXDPoSMockChainConfig.Clone()
		cfg.XDPoS.Epoch = 900
		cfg.XDPoS.Gap = 450
		cfg.XDPoS.IsSubnet = true
		cfg.XDPoS.V2.SwitchBlock = big.NewInt(0)
		cfg.TIPValidatorOrderBlock = big.NewInt(0)
		tester.configOverride = cfg

		// Seed the synced pivot state trie into the tester's stateDB.
		gspec.MustCommit(tester.downloader.stateDB)

		pivotHeader := &types.Header{
			ParentHash: genesis.Hash(),
			Number:     big.NewInt(450),
			Root:       genesis.Root(),
			Subnet:     true,
		}
		forgedNext := &types.Header{
			ParentHash: pivotHeader.Hash(),
			Number:     big.NewInt(451),
			Penalties:  types.PackAddresses(forgedPenalties),
			Subnet:     true,
		}
		tester.ownHashes = append(tester.ownHashes, pivotHeader.Hash(), forgedNext.Hash())
		tester.ownHeaders[pivotHeader.Hash()] = pivotHeader
		tester.ownHeaders[forgedNext.Hash()] = forgedNext
		return tester, pivotHeader, forgedNext
	}

	t.Run("derives_from_local_history_ignoring_unpinned_next_header", func(t *testing.T) {
		t.Parallel()
		tester, pivotHeader, _ := setup(t)
		defer tester.terminate()

		tester.buildPivotGapSnapshot = func(statedb *state.StateDB, header *types.Header) (*engine_v2.SnapshotV2, error) {
			return engine_v2.BuildSubnetSnapshotFromState(statedb, header.Number.Uint64(), header.Hash(), localPenalties)
		}
		if err := tester.downloader.generatePivotGapSnapshot(pivotHeader); err != nil {
			t.Fatalf("generatePivotGapSnapshot failed: %v", err)
		}
		blob, err := rawdb.ReadXdposV2Snapshot(tester.downloader.stateDB, pivotHeader.Hash())
		if err != nil || len(blob) == 0 {
			t.Fatalf("subnet gap pivot snapshot not stored: %v", err)
		}
		var snap engine_v2.SnapshotV2
		if err := json.Unmarshal(blob, &snap); err != nil {
			t.Fatalf("decode subnet snapshot: %v", err)
		}
		if !slices.Equal(snap.NextEpochCandidates, testMasternodes) {
			t.Errorf("candidates = %v, want %v", snap.NextEpochCandidates, testMasternodes)
		}
		if !slices.Equal(snap.NextEpochPenalties, localPenalties) {
			t.Errorf("penalties = %v, want %v (must ignore forged P+1 %v)", snap.NextEpochPenalties, localPenalties, forgedPenalties)
		}
	})

	t.Run("gap_block_below_pivot_reads_penalties_from_its_child", func(t *testing.T) {
		t.Parallel()
		tester, gapHeader, next := setup(t)
		defer tester.terminate()

		// The child is not an ancestor of this pivot, so nothing authenticates its penalties.
		unrelated := &types.Header{ParentHash: common.HexToHash("0xdead"), Number: big.NewInt(452), Subnet: true}
		if err := tester.downloader.storeGapSnapshot(450, gapHeader.Hash(), gapHeader.Root, unrelated); err == nil {
			t.Fatal("storeGapSnapshot accepted a pivot that does not descend from the gap block")
		}
		if has, err := rawdb.HasXdposV2Snapshot(tester.downloader.stateDB, gapHeader.Hash()); err != nil || has {
			t.Fatalf("snapshot for gap block 450: has=%v err=%v, want not stored", has, err)
		}

		pivot := &types.Header{ParentHash: next.Hash(), Number: big.NewInt(452), Subnet: true}
		if err := tester.downloader.storeGapSnapshot(450, gapHeader.Hash(), gapHeader.Root, pivot); err != nil {
			t.Fatalf("storeGapSnapshot failed: %v", err)
		}
		blob, err := rawdb.ReadXdposV2Snapshot(tester.downloader.stateDB, gapHeader.Hash())
		if err != nil {
			t.Fatalf("read subnet snapshot: %v", err)
		}
		var snap engine_v2.SnapshotV2
		if err := json.Unmarshal(blob, &snap); err != nil {
			t.Fatalf("decode subnet snapshot: %v", err)
		}
		if want := common.ExtractAddressFromBytes(next.Penalties); !slices.Equal(snap.NextEpochPenalties, want) {
			t.Errorf("penalties = %v, want %v", snap.NextEpochPenalties, want)
		}
		if !slices.Equal(snap.NextEpochCandidates, testMasternodes) {
			t.Errorf("candidates = %v, want %v", snap.NextEpochCandidates, testMasternodes)
		}
	})

	t.Run("builder_error_aborts_without_storing", func(t *testing.T) {
		t.Parallel()
		tester, pivotHeader, _ := setup(t)
		defer tester.terminate()

		wantErr := errors.New("missing local history below pivot")
		tester.buildPivotGapSnapshot = func(_ *state.StateDB, _ *types.Header) (*engine_v2.SnapshotV2, error) {
			return nil, wantErr
		}
		if err := tester.downloader.generatePivotGapSnapshot(pivotHeader); !errors.Is(err, wantErr) {
			t.Fatalf("generatePivotGapSnapshot error = %v, want %v", err, wantErr)
		}
		if has, err := rawdb.HasXdposV2Snapshot(tester.downloader.stateDB, pivotHeader.Hash()); err != nil || has {
			t.Fatalf("snapshot for pivot 450: has=%v err=%v, want not stored", has, err)
		}
	})
}

// TestFastSyncResumesWithStoredGapSnapshots interrupts a pinned fast sync between
// deriving its gap snapshots and committing the pivot, by failing the write of
// the anchor. The next cycle has to complete over the snapshots that are already
// stored, in the same process and after a restart, which schedules the gap
// pivots again.
func TestFastSyncResumesWithStoredGapSnapshots(t *testing.T) {
	t.Parallel()

	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart %v", restart), func(t *testing.T) {
			tester := newTester()
			cfg := params.TestXDPoSMockChainConfig.Clone()
			cfg.XDPoS.Epoch = 300
			cfg.XDPoS.Gap = 150
			cfg.XDPoS.V2.SwitchBlock = big.NewInt(0)
			tester.configOverride = cfg
			defer tester.terminate()

			const chainLen, pivotNum = 515, 450 // gap blocks 150 and 450, the pivot itself
			chain := testChainBase.shorten(chainLen)
			tester.newPeer("peer", xdc166, chain)
			pivot := chain.headerm[chain.chain[pivotNum]]
			tester.downloader.SetPivotBlock(pivotNum, pivot.Hash(), pivot.Root)
			assertSnapshots := func() {
				t.Helper()
				for _, number := range []uint64{150, 450} {
					assertGapSnapshot(t, tester, number, chain.headerm[chain.chain[number]].Hash())
				}
			}

			tester.trustPivotErr = errors.New("anchor write failed")
			if err := tester.sync("peer", nil, FastSync); !errors.Is(err, tester.trustPivotErr) {
				t.Fatalf("interrupted fast sync error = %v, want %v", err, tester.trustPivotErr)
			}
			if tester.HasFastBlock(pivot.Hash(), pivotNum) {
				t.Fatal("pivot committed although its anchor was not recorded")
			}
			assertSnapshots()

			tester.trustPivotErr = nil
			if restart {
				tester.downloader.SetPivotBlock(pivotNum, pivot.Hash(), pivot.Root)
			}
			if err := tester.sync("peer", nil, FastSync); err != nil {
				t.Fatalf("resumed fast sync failed: %v", err)
			}
			assertOwnChain(t, tester, chainLen)
			assertSnapshots()
		})
	}
}

type nilConfigChain struct {
	BlockChain
}

func (nilConfigChain) Config() *params.ChainConfig { return nil }

func TestStoreGapSnapshotAttachesChainConfig(t *testing.T) {
	t.Parallel()

	tester := newTester()
	tester.configOverride = params.TestXDPoSMockChainConfig
	defer tester.terminate()

	statedb, err := state.NewWithChainConfig(types.EmptyRootHash, state.NewDatabase(tester.downloader.stateDB), params.TestXDPoSMockChainConfig)
	if err != nil {
		t.Fatalf("create state: %v", err)
	}
	slotHash := common.BigToHash(new(big.Int).SetUint64(8))
	statedb.SetState(common.MasternodeVotingSMCBinary, slotHash, common.BigToHash(big.NewInt(int64(len(testMasternodes)))))
	for i, candidate := range testMasternodes {
		statedb.SetState(common.MasternodeVotingSMCBinary, state.GetLocDynamicArrAtElement(slotHash, uint64(i), 1), candidate.Hash())
		locCap := new(big.Int).Add(state.GetLocMappingAtKey(candidate.Hash(), 1), big.NewInt(1))
		statedb.SetState(common.MasternodeVotingSMCBinary, common.BigToHash(locCap), common.BigToHash(big.NewInt(int64(len(testMasternodes)-i))))
	}
	root, err := statedb.Commit(0, false)
	if err != nil {
		t.Fatalf("commit state: %v", err)
	}
	if err := statedb.Database().TrieDB().Commit(root, false); err != nil {
		t.Fatalf("persist state: %v", err)
	}

	gapHash := common.HexToHash("0x4500")
	unconfigured, err := state.New(root, state.NewDatabase(tester.downloader.stateDB))
	if err != nil {
		t.Fatalf("reopen unconfigured state: %v", err)
	}
	if _, err := tester.downloader.generateSnapshot(unconfigured, 450, gapHash, nil); !errors.Is(err, engine_v2.ErrMissingChainConfig) {
		t.Fatalf("generateSnapshot without chain config = %v, want %v", err, engine_v2.ErrMissingChainConfig)
	}

	if err := tester.downloader.storeGapSnapshot(450, gapHash, root, nil); err != nil {
		t.Fatalf("storeGapSnapshot with chain config failed: %v", err)
	}
	assertGapSnapshot(t, tester, 450, gapHash)

	otherHash := common.HexToHash("0x4501")
	tester.downloader.blockchain = nilConfigChain{BlockChain: tester.downloader.blockchain}
	if err := tester.downloader.storeGapSnapshot(450, otherHash, root, nil); err == nil || !strings.Contains(err.Error(), "missing chain config") {
		t.Fatalf("storeGapSnapshot with nil chain config = %v, want missing chain config error", err)
	}
	if has, err := rawdb.HasXdposV2Snapshot(tester.downloader.stateDB, otherHash); err != nil || has {
		t.Fatalf("snapshot for nil chain config: has=%v err=%v, want not stored", has, err)
	}
}
