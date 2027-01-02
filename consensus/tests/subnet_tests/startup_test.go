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
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/XDCx"
	"github.com/XinFinOrg/XDPoSChain/XDCxlending"
	"github.com/XinFinOrg/XDPoSChain/cmd/utils"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/engines/engine_v2"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/eth"
	"github.com/XinFinOrg/XDPoSChain/eth/ethconfig"
	"github.com/XinFinOrg/XDPoSChain/eth/hooks"
	"github.com/XinFinOrg/XDPoSChain/node"
	"github.com/XinFinOrg/XDPoSChain/p2p"
	"github.com/urfave/cli/v2"
)

// TestSubnetBuildGapSnapshotFailsWithoutPenaltyHook verifies that subnet
// gap-snapshot derivation fails closed when HookPenalty is not attached rather
// than silently persisting an empty penalty list.
func TestSubnetBuildGapSnapshotFailsWithoutPenaltyHook(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	h.extend(testEpoch-testGap, nil)

	gapHeader := h.bc.GetHeaderByNumber(testEpoch - testGap)
	statedb, err := h.bc.StateAt(gapHeader.Root)
	if err != nil {
		t.Fatalf("StateAt(gap): %v", err)
	}

	unwired, err := XDPoS.New(h.config, rawdb.NewMemoryDatabase())
	if err != nil {
		t.Fatalf("XDPoS.New: %v", err)
	}
	if unwired.EngineV2.HookPenalty != nil {
		t.Fatal("expected fresh engine to start without HookPenalty")
	}
	if _, err := unwired.EngineV2.BuildGapSnapshot(h.bc, statedb, gapHeader); err == nil {
		t.Fatal("expected BuildGapSnapshot to fail when HookPenalty is nil on a subnet")
	} else if !strings.Contains(err.Error(), "penalty hook is not attached") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func newDiskSubnetFixture(t *testing.T) (string, *subnetHarness, common.Hash, *engine_v2.SnapshotV2) {
	t.Helper()
	dir := t.TempDir()

	stack, err := node.New(&node.Config{
		Name:    "XDC",
		DataDir: dir,
		P2P:     p2p.Config{NoDiscovery: true, NoDial: true},
	})
	if err != nil {
		t.Fatalf("node.New: %v", err)
	}
	db, err := stack.OpenDatabase("chaindata", 16, 16, "", false)
	if err != nil {
		stack.Close()
		t.Fatalf("open chaindata: %v", err)
	}

	// Seed a subnet harness backed by the on-disk LevelDB with archive mode
	// (TrieDirtyDisabled) so historical gap-block states remain available on disk.
	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	offline := h.nodes[1].addr
	h.extend(testEpoch-1, nil)
	h.offline[offline] = true
	h.extend(2*testEpoch+testGap/2, nil)

	// Replay the generated chain into the on-disk DB.
	engine, err := XDPoS.New(h.config, db)
	if err != nil {
		db.Close()
		stack.Close()
		t.Fatalf("XDPoS.New: %v", err)
	}
	cacheCfg := &core.CacheConfig{TrieDirtyDisabled: true}
	bc, err := core.NewBlockChain(db, cacheCfg, h.genesis, engine, vm.Config{})
	if err != nil {
		db.Close()
		stack.Close()
		t.Fatalf("NewBlockChain: %v", err)
	}
	hooks.AttachConsensusV2Hooks(engine, bc, h.config)
	if err := engine.Initial(bc, bc.CurrentBlock()); err != nil {
		bc.Stop()
		db.Close()
		stack.Close()
		t.Fatalf("engine.Initial: %v", err)
	}
	for n := uint64(1); n <= h.head().NumberU64(); n++ {
		if _, err := bc.InsertChain(h.bc.GetBlocksFromHash(h.bc.GetHeaderByNumber(n).Hash(), 1)); err != nil {
			bc.Stop()
			db.Close()
			stack.Close()
			t.Fatalf("insert block %d: %v", n, err)
		}
	}

	gapHeader := bc.GetHeaderByNumber(2*testEpoch - testGap)
	blob, err := rawdb.ReadXdposV2Snapshot(db, gapHeader.Hash())
	if err != nil {
		bc.Stop()
		db.Close()
		stack.Close()
		t.Fatalf("read stored gap snapshot: %v", err)
	}
	want := new(engine_v2.SnapshotV2)
	if err := json.Unmarshal(blob, want); err != nil {
		bc.Stop()
		db.Close()
		stack.Close()
		t.Fatalf("unmarshal gap snapshot: %v", err)
	}
	if !slices.Equal(want.NextEpochPenalties, []common.Address{offline}) {
		bc.Stop()
		db.Close()
		stack.Close()
		t.Fatalf("expected penalty [%v] at gap block %d, got %v", offline, gapHeader.Number.Uint64(), want.NextEpochPenalties)
	}

	bc.Stop()
	db.Close()
	stack.Close()
	return dir, h, gapHeader.Hash(), want
}

func openEthNode(t *testing.T, dir string, genesis *core.Genesis) (*node.Node, *eth.Ethereum) {
	t.Helper()
	stack, err := node.New(&node.Config{
		Name:    "XDC",
		DataDir: dir,
		P2P:     p2p.Config{NoDiscovery: true, NoDial: true},
	})
	if err != nil {
		t.Fatalf("node.New: %v", err)
	}
	cfg := ethconfig.Defaults
	cfg.Genesis = genesis
	cfg.NetworkId = genesis.Config.ChainID.Uint64()
	cfg.NoPruning = true
	cfg.TxPool.NoLocals = true

	xdcx, err := XDCx.New(stack, &XDCx.Config{DataDir: filepath.Join(dir, "XDCx")})
	if err != nil {
		stack.Close()
		t.Fatalf("XDCx.New: %v", err)
	}
	lending := XDCxlending.New(stack, xdcx)

	backend, err := eth.New(stack, &cfg, xdcx, lending)
	if err != nil {
		stack.Close()
		t.Fatalf("eth.New: %v", err)
	}
	t.Cleanup(func() {
		backend.BlockChain().Stop()
		stack.Close()
	})
	return stack, backend
}

// TestSubnetEthNewStartupGapSnapshotRepair exercises the real eth.New boot path:
// deleting a penalized gap snapshot from disk and reopening via eth.New must
// repair the snapshot with its exact NextEpochPenalties (hooks attached before
// engine.Initial -> RepairGapSnapshots).
func TestSubnetEthNewStartupGapSnapshotRepair(t *testing.T) {
	dir, h, gapHash, want := newDiskSubnetFixture(t)

	// Delete the penalized gap snapshot from LevelDB before restarting.
	stackDel, err := node.New(&node.Config{
		Name:    "XDC",
		DataDir: dir,
		P2P:     p2p.Config{NoDiscovery: true, NoDial: true},
	})
	if err != nil {
		t.Fatalf("node.New(delete): %v", err)
	}
	dbDel, err := stackDel.OpenDatabase("chaindata", 16, 16, "", false)
	if err != nil {
		stackDel.Close()
		t.Fatalf("open chaindata(delete): %v", err)
	}
	rawdb.DeleteXdposSnapshot(dbDel, gapHash)
	dbDel.Close()
	stackDel.Close()

	_, backend := openEthNode(t, dir, h.genesis)

	blob, err := rawdb.ReadXdposV2Snapshot(backend.ChainDb(), gapHash)
	if err != nil {
		t.Fatalf("gap snapshot was not repaired by eth.New: %v", err)
	}
	got := new(engine_v2.SnapshotV2)
	if err := json.Unmarshal(blob, got); err != nil {
		t.Fatalf("unmarshal repaired snapshot: %v", err)
	}
	if !slices.Equal(got.NextEpochCandidates, want.NextEpochCandidates) || !slices.Equal(got.NextEpochPenalties, want.NextEpochPenalties) {
		t.Fatalf("repaired snapshot mismatch:\n got=%+v\nwant=%+v", got, want)
	}

	// The subnet validator contract keeps its candidates in another slot.
	caps := backend.APIBackend.GetMasternodesCap(0)
	if len(caps) != len(h.nodes) {
		t.Fatalf("GetMasternodesCap(0) = %v, want the %d subnet candidates", caps, len(h.nodes))
	}
	for _, n := range h.nodes {
		if c := caps[n.addr]; c == nil || c.Sign() <= 0 {
			t.Errorf("GetMasternodesCap(0)[%s] = %v, want its stake", n.addr.Hex(), c)
		}
	}
}

// TestSubnetEthNewSetHeadRollbackAcrossGapBlock exercises --set-head rollback
// through eth.New across a penalized gap block and verifies the gap snapshot
// remains intact with exact penalties after restart.
func TestSubnetEthNewSetHeadRollbackAcrossGapBlock(t *testing.T) {
	dir, h, gapHash, want := newDiskSubnetFixture(t)

	// Delete the gap snapshot AND ask eth.New to roll back from 2*testEpoch+5
	// right onto the penalized gap block (2*testEpoch-testGap).
	stackDel, err := node.New(&node.Config{
		Name:    "XDC",
		DataDir: dir,
		P2P:     p2p.Config{NoDiscovery: true, NoDial: true},
	})
	if err != nil {
		t.Fatalf("node.New(delete): %v", err)
	}
	dbDel, err := stackDel.OpenDatabase("chaindata", 16, 16, "", false)
	if err != nil {
		stackDel.Close()
		t.Fatalf("open chaindata(delete): %v", err)
	}
	rawdb.DeleteXdposSnapshot(dbDel, gapHash)
	dbDel.Close()
	stackDel.Close()

	prevRollback := common.RollbackNumber
	t.Cleanup(func() { common.RollbackNumber = prevRollback })
	target := uint64(2*testEpoch - testGap)
	common.RollbackNumber = int64(target)

	_, backend := openEthNode(t, dir, h.genesis)

	if head := backend.BlockChain().CurrentBlock().Number.Uint64(); head != target {
		t.Fatalf("rollback head = %d, want %d", head, target)
	}
	blob, err := rawdb.ReadXdposV2Snapshot(backend.ChainDb(), gapHash)
	if err != nil {
		t.Fatalf("gap snapshot missing after --set-head rollback: %v", err)
	}
	got := new(engine_v2.SnapshotV2)
	if err := json.Unmarshal(blob, got); err != nil {
		t.Fatalf("unmarshal snapshot after rollback: %v", err)
	}
	if !slices.Equal(got.NextEpochCandidates, want.NextEpochCandidates) || !slices.Equal(got.NextEpochPenalties, want.NextEpochPenalties) {
		t.Fatalf("snapshot mismatch after rollback:\n got=%+v\nwant=%+v", got, want)
	}
}

// TestSubnetMakeChainWiresPenaltyHook verifies that writable CLI chains opened
// through cmd/utils.MakeChain (as `XDC import` does) attach the subnet penalty
// hook so importing a subnet gap block persists computed NextEpochPenalties.
func TestSubnetMakeChainWiresPenaltyHook(t *testing.T) {
	dir, h, gapHash, want := newDiskSubnetFixture(t)

	// Export blocks 0..gap from the source harness into an RLP file, then
	// open a fresh writable datadir seeded with the same genesis via MakeChain
	// and import through block 2*testEpoch-testGap (the penalized gap block).
	importDir := t.TempDir()
	stackInit, err := node.New(&node.Config{
		Name:    "XDC",
		DataDir: importDir,
		P2P:     p2p.Config{NoDiscovery: true, NoDial: true},
	})
	if err != nil {
		t.Fatalf("node.New(init): %v", err)
	}
	dbInit, err := stackInit.OpenDatabase("chaindata", 16, 16, "", false)
	if err != nil {
		stackInit.Close()
		t.Fatalf("OpenDatabase(init): %v", err)
	}
	if _, err := h.genesis.Commit(dbInit); err != nil {
		dbInit.Close()
		stackInit.Close()
		t.Fatalf("genesis.Commit: %v", err)
	}
	dbInit.Close()
	stackInit.Close()

	// Export from the on-disk source chain up to the penalized gap block.
	srcStack, srcBackend := openEthNode(t, dir, h.genesis)
	exportPath := filepath.Join(t.TempDir(), "subnet.rlp")
	f, err := os.Create(exportPath)
	if err != nil {
		t.Fatalf("create export file: %v", err)
	}
	gapNum := uint64(2*testEpoch - testGap)
	if err := srcBackend.BlockChain().ExportN(f, 0, gapNum); err != nil {
		f.Close()
		t.Fatalf("ExportN: %v", err)
	}
	f.Close()
	srcBackend.BlockChain().Stop()
	srcStack.Close()

	// Open the fresh target datadir through cmd/utils.MakeChain(readonly=false).
	targetStack, err := node.New(&node.Config{
		Name:    "XDC",
		DataDir: importDir,
		P2P:     p2p.Config{NoDiscovery: true, NoDial: true},
	})
	if err != nil {
		t.Fatalf("node.New(target): %v", err)
	}
	t.Cleanup(func() { targetStack.Close() })

	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.String(utils.GCModeFlag.Name, "archive", "")
	cliCtx := cli.NewContext(cli.NewApp(), fs, nil)
	chain, db := utils.MakeChain(cliCtx, targetStack, false, "")
	t.Cleanup(func() {
		chain.Stop()
		db.Close()
	})

	xdpos, ok := chain.Engine().(*XDPoS.XDPoS)
	if !ok || xdpos.EngineV2.HookPenalty == nil {
		t.Fatal("expected MakeChain(readonly=false) to attach HookPenalty")
	}
	if err := utils.ImportChain(chain, exportPath); err != nil {
		t.Fatalf("ImportChain: %v", err)
	}

	blob, err := rawdb.ReadXdposV2Snapshot(db, gapHash)
	if err != nil {
		t.Fatalf("gap snapshot missing after ImportChain: %v", err)
	}
	got := new(engine_v2.SnapshotV2)
	if err := json.Unmarshal(blob, got); err != nil {
		t.Fatalf("unmarshal imported gap snapshot: %v", err)
	}
	if !slices.Equal(got.NextEpochCandidates, want.NextEpochCandidates) || !slices.Equal(got.NextEpochPenalties, want.NextEpochPenalties) {
		t.Fatalf("imported gap snapshot mismatch:\n got=%+v\nwant=%+v", got, want)
	}
}
