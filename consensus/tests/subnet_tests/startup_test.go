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
	"math/big"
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
	"github.com/XinFinOrg/XDPoSChain/params"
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

// TestSubnetGenesisNoLocalnetBackfillAndKeepsBaseFee verifies that custom
// subnet genesis configs are never backfilled from Localnet defaults (even if
// they reuse Localnet's chain ID) and preserve EIP-1559 BaseFee at genesis.
func TestSubnetGenesisNoLocalnetBackfillAndKeepsBaseFee(t *testing.T) {
	cfg := subnetTestConfig(4)
	// Reuse Localnet's chain ID and intentionally leave Cancun/Prague/Osaka/Amsterdam nil.
	cfg.ChainID = new(big.Int).Set(params.LocalnetChainConfig.ChainID)
	cfg.CancunBlock = nil
	cfg.PragueBlock = nil
	cfg.OsakaBlock = nil
	cfg.AmsterdamBlock = nil

	db := rawdb.NewMemoryDatabase()
	gspec := &core.Genesis{
		Config:     cfg,
		ExtraData:  genesisExtra([]common.Address{common.HexToAddress("0x01")}),
		GasLimit:   testGasLimit,
		Difficulty: big.NewInt(1),
	}
	resolved, _, _, err := core.SetupGenesisBlock(db, gspec)
	if err != nil {
		t.Fatalf("SetupGenesisBlock: %v", err)
	}
	if resolved.CancunBlock != nil || resolved.PragueBlock != nil {
		t.Fatalf("subnet config was backfilled from Localnet: cancun=%v prague=%v", resolved.CancunBlock, resolved.PragueBlock)
	}
	genesisBlk := gspec.ToBlock()
	if genesisBlk.BaseFee() == nil || genesisBlk.BaseFee().Sign() <= 0 {
		t.Fatalf("subnet genesis BaseFee = %v, want positive initial EIP-1559 base fee", genesisBlk.BaseFee())
	}
}

func newDiskSubnetFixture(t *testing.T) (string, *subnetHarness, common.Hash, *engine_v2.SnapshotV2) {
	t.Helper()
	dir := t.TempDir()

	// Every resource is released by a defer registered as it is acquired, so a
	// failure anywhere below releases the database and the datadir lock too.
	// The defers run in reverse: the chain stops before the engine,
	// the database and the stack.
	stack, err := node.New(&node.Config{
		Name:    "XDC",
		DataDir: dir,
		P2P:     p2p.Config{NoDiscovery: true, NoDial: true},
	})
	if err != nil {
		t.Fatalf("node.New: %v", err)
	}
	defer stack.Close()
	db, err := stack.OpenDatabase("chaindata", 16, 16, "", false)
	if err != nil {
		t.Fatalf("open chaindata: %v", err)
	}
	defer db.Close()

	h := newSubnetHarness(t, 4, []int64{50_000, 40_000, 30_000, 20_000, 10_000}, 4)
	offline := h.nodes[1].addr
	h.extend(testEpoch-1, nil)
	h.offline[offline] = true
	h.extend(2*testEpoch+testGap/2, nil)

	engine, err := XDPoS.New(h.config, db)
	if err != nil {
		t.Fatalf("XDPoS.New: %v", err)
	}
	// Receives the miner wait period engine.Initial sends below.
	defer drainEngine(engine)()
	cacheCfg := &core.CacheConfig{TrieDirtyDisabled: true}
	bc, err := core.NewBlockChain(db, cacheCfg, h.genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer bc.Stop()
	hooks.AttachConsensusV2Hooks(engine, bc, h.config)
	if err := engine.Initial(bc, bc.CurrentBlock()); err != nil {
		t.Fatalf("engine.Initial: %v", err)
	}
	for n := uint64(1); n <= h.head().NumberU64(); n++ {
		if _, err := bc.InsertChain(h.bc.GetBlocksFromHash(h.bc.GetHeaderByNumber(n).Hash(), 1)); err != nil {
			t.Fatalf("insert block %d: %v", n, err)
		}
	}

	gapHeader := bc.GetHeaderByNumber(2*testEpoch - testGap)
	blob, err := rawdb.ReadXdposV2Snapshot(db, gapHeader.Hash())
	if err != nil {
		t.Fatalf("read stored gap snapshot: %v", err)
	}
	want := new(engine_v2.SnapshotV2)
	if err := json.Unmarshal(blob, want); err != nil {
		t.Fatalf("unmarshal gap snapshot: %v", err)
	}
	if !slices.Equal(want.NextEpochPenalties, []common.Address{offline}) {
		t.Fatalf("expected penalty [%v] at gap block %d, got %v", offline, gapHeader.Number.Uint64(), want.NextEpochPenalties)
	}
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

func TestSubnetEthNewStartupGapSnapshotRepair(t *testing.T) {
	dir, h, gapHash, want := newDiskSubnetFixture(t)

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
}

func TestSubnetEthNewSetHeadRollbackAcrossGapBlock(t *testing.T) {
	dir, h, gapHash, want := newDiskSubnetFixture(t)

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

func TestSubnetMakeChainWiresPenaltyHook(t *testing.T) {
	dir, h, gapHash, want := newDiskSubnetFixture(t)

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

// TestSubnetMasternodesCap checks that the staker ROI input is read from the
// candidates of the subnet validator contract.
func TestSubnetMasternodesCap(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{50, 40, 30, 20, 10}, 4)
	_, backend := openEthNode(t, t.TempDir(), h.genesis)
	caps := backend.APIBackend.GetMasternodesCap(0)
	if len(caps) != len(h.nodes) {
		t.Fatalf("caps of %d candidates, want %d", len(caps), len(h.nodes))
	}
	for _, n := range h.nodes {
		if got := caps[n.addr]; got == nil || got.Cmp(n.stake) != 0 {
			t.Fatalf("cap of %s = %v, want %v", n.addr.Hex(), got, n.stake)
		}
	}
}
