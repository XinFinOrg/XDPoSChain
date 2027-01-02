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
	"context"
	"errors"
	"math/big"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/XDCx"
	"github.com/XinFinOrg/XDPoSChain/XDCxlending"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/eth/ethconfig"
	"github.com/XinFinOrg/XDPoSChain/eth/filters"
	"github.com/XinFinOrg/XDPoSChain/metrics"
	"github.com/XinFinOrg/XDPoSChain/node"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rpc"
)

// newSetHeadGenesis returns a genesis whose startup repair is decided by state
// availability alone: without the XDPoS engine the XDCX and lending state
// checks in loadLastState and repair are skipped.
func newSetHeadGenesis() *core.Genesis {
	key, _ := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	return &core.Genesis{
		Alloc:   types.GenesisAlloc{crypto.PubkeyToAddress(key.PublicKey): {Balance: big.NewInt(1000000000000000)}},
		BaseFee: big.NewInt(params.InitialBaseFee),
		Config:  params.TestChainConfig,
	}
}

// bootSetHeadNode starts a node carrying an eth service on dataDir. The caller
// closes the returned node to release the chaindata lock.
func bootSetHeadNode(t *testing.T, dataDir string, gspec *core.Genesis, opts ...func(*ethconfig.Config)) (*node.Node, *Ethereum, error) {
	t.Helper()

	n, err := node.New(&node.Config{Name: "geth", DataDir: dataDir})
	if err != nil {
		t.Fatalf("can't create node: %v", err)
	}
	xdcx, err := XDCx.New(n, &XDCx.Config{DataDir: filepath.Join(dataDir, "XDCx")})
	if err != nil {
		n.Close()
		return nil, nil, err
	}
	lending := XDCxlending.New(n, xdcx)
	cfg := &ethconfig.Config{Genesis: gspec}
	for _, opt := range opts {
		opt(cfg)
	}
	ethservice, err := New(n, cfg, xdcx, lending)
	if err != nil {
		n.Close()
		return nil, nil, err
	}
	if err := n.Start(); err != nil {
		n.Close()
		return nil, nil, err
	}
	return n, ethservice, nil
}

func TestNewRejectsNegativeLogQueryLimit(t *testing.T) {
	n, err := node.New(&node.Config{Name: "geth", DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("can't create node: %v", err)
	}
	defer n.Close()
	_, err = New(n, &ethconfig.Config{LogQueryLimit: -1}, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "use 0 for unlimited") {
		t.Fatalf("New with negative LogQueryLimit returned %v, want unlimited-usage error", err)
	}
}

func TestGetLogsRPCEnforcesFilterLimits(t *testing.T) {
	n, _, err := bootSetHeadNode(t, t.TempDir(), newSetHeadGenesis(), func(cfg *ethconfig.Config) {
		cfg.LogQueryLimit = 1
		cfg.RangeLimit = 1
	})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	client := n.Attach()
	defer client.Close()

	checkErr := func(err error, want string) {
		t.Helper()
		if err == nil {
			t.Fatalf("eth_getLogs returned no error, want %q", want)
		}
		var rpcErr rpc.Error
		if !errors.As(err, &rpcErr) || rpcErr.ErrorCode() != -32602 {
			t.Fatalf("eth_getLogs error %v does not carry -32602", err)
		}
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("eth_getLogs error %q does not contain %q", err.Error(), want)
		}
	}

	var result []*types.Log
	err = client.Call(&result, "eth_getLogs", map[string]any{
		"fromBlock": "0x0",
		"toBlock":   "0x0",
		"address":   []string{"0x0000000000000000000000000000000000000001", "0x0000000000000000000000000000000000000002"},
	})
	checkErr(err, "exceed max addresses or topics per search position")

	err = client.Call(&result, "eth_getLogs", map[string]any{
		"fromBlock": "0x0",
		"toBlock":   "0x2",
	})
	checkErr(err, "exceed maximum block range 1")
}

// TestNewResolvesSetHeadAgainstTheHeadRecordedOnDisk pins the startup ordering
// that eth.New depends on: a relative --set-head request is counted from the
// head recorded on disk, and it is resolved before core.NewBlockChainResolved
// opens the chain, which runs repair and may rewind a head whose state is
// missing. TestResolveRollbackTarget covers the arithmetic; what these cases add
// is that the order of the two steps in eth.New is observable. Moving the
// resolution below the chain construction keeps every helper test green, but the
// request is then counted from the repaired head, which both cases reject.
//
// Every case persists a six block chain and deletes the state of its head, so
// that reopening has to repair. A clean shutdown writes the state of the head
// and of its parent, so the repair falls back to block five, and block four and
// below carry no state at all: the recorded head six is the only base a relative
// request can be counted from.
func TestNewResolvesSetHeadAgainstTheHeadRecordedOnDisk(t *testing.T) {
	tests := []struct {
		name     string
		request  int64
		wantHead uint64
		wantErr  string
	}{
		{
			// The request means 6-1=5, which is where repair already landed.
			// Counted from the repaired head it would mean 5-1=4, rewind one
			// block too far.
			name:     "offset counts from the recorded head, not the repaired one",
			request:  -1,
			wantHead: 5,
		},
		{
			// The request means 6-2=4, a block without state. Repair, bounded by
			// that resolved target, cannot stop there and ends up at the genesis
			// block, so the rollback is refused. Losing the resolved target would
			// leave repair unbounded, land it on block five instead, and turn the
			// same request into a silent rollback to genesis.
			name:    "the resolved target bounds the repair and is enforced",
			request: -2,
			wantErr: "can't rollback to 4 which is greater than current 0",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// RollbackNumber is a package level global; keep the subtests
			// sequential and restore it for the rest of the package.
			prev := common.RollbackNumber
			common.RollbackNumber = 0
			t.Cleanup(func() { common.RollbackNumber = prev })

			dataDir := t.TempDir()
			gspec := newSetHeadGenesis()
			_, blocks, _ := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), 6, nil)

			// Persist a full chain first, then delete the state of its head so
			// that reopening the datadir has to repair.
			n1, ethservice, err := bootSetHeadNode(t, dataDir, gspec)
			if err != nil {
				t.Fatalf("can't boot the preparing node: %v", err)
			}
			if _, err := ethservice.BlockChain().InsertChain(blocks); err != nil {
				n1.Close()
				t.Fatalf("can't insert the test chain: %v", err)
			}
			dbPath := n1.ResolvePath("chaindata")
			if err := n1.Close(); err != nil {
				t.Fatalf("can't close the preparing node: %v", err)
			}
			db, err := rawdb.NewLevelDBDatabase(dbPath, 0, 0, "", false)
			if err != nil {
				t.Fatalf("can't open the persisted chaindata: %v", err)
			}
			rawdb.DeleteLegacyTrieNode(db, blocks[len(blocks)-1].Root())
			if err := db.Close(); err != nil {
				t.Fatalf("can't close the persisted chaindata: %v", err)
			}

			common.RollbackNumber = tt.request
			n2, ethservice, err := bootSetHeadNode(t, dataDir, gspec)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("New() error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("can't boot the reopening node: %v", err)
			}
			defer n2.Close()

			if got := ethservice.BlockChain().CurrentBlock().Number.Uint64(); got != tt.wantHead {
				t.Fatalf("head after rollback = %d, want %d", got, tt.wantHead)
			}
		})
	}
}

func waitFilterMapsHead(t *testing.T, ethservice *Ethereum, head uint64, hash common.Hash) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	mb := ethservice.filterMaps.NewMatcherBackend()
	defer mb.Close()
	for {
		syncRange, err := mb.SyncLogIndex(ctx)
		if err == nil && syncRange.IndexedView != nil &&
			syncRange.IndexedView.HeadNumber() == head &&
			syncRange.IndexedView.BlockId(head) == hash &&
			!syncRange.IndexedBlocks.IsEmpty() && syncRange.IndexedBlocks.Last() == head {
			return
		}
		if ctx.Err() != nil {
			t.Fatalf("log index did not cover head #%d %s: err=%v range=%+v", head, hash, err, syncRange)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("log index did not cover head #%d %s: %v", head, hash, ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// TestFilterMapsFollowsExecutedHead checks that the node wiring keeps matcher
// coverage on the canonical executed head across imports and a rewind.
func TestFilterMapsFollowsExecutedHead(t *testing.T) {
	gspec := newSetHeadGenesis()
	_, chainA, _ := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), 4, func(i int, gen *core.BlockGen) {
		gen.SetCoinbase(common.Address{byte(i + 1)})
	})
	_, chainB, _ := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), 5, func(i int, gen *core.BlockGen) {
		gen.SetCoinbase(common.Address{byte(0x80 + i + 1)})
	})
	n, ethservice, err := bootSetHeadNode(t, t.TempDir(), gspec, func(cfg *ethconfig.Config) {
		cfg.LogHistory = 100
	})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()

	if _, err := ethservice.BlockChain().InsertChain(chainA[:2]); err != nil {
		t.Fatal(err)
	}
	waitFilterMapsHead(t, ethservice, 2, chainA[1].Hash())

	if _, err := ethservice.BlockChain().InsertChain(chainA[2:]); err != nil {
		t.Fatal(err)
	}
	waitFilterMapsHead(t, ethservice, 4, chainA[3].Hash())

	if err := ethservice.BlockChain().SetHead(2); err != nil {
		t.Fatal(err)
	}
	waitFilterMapsHead(t, ethservice, 2, chainA[1].Hash())

	if _, err := ethservice.BlockChain().InsertChain(chainB); err != nil {
		t.Fatal(err)
	}
	waitFilterMapsHead(t, ethservice, 5, chainB[4].Hash())
}

type unindexedScanProbe struct {
	filters.Backend
	unindexed atomic.Int32
}

func (b *unindexedScanProbe) HeaderByNumberWithHash(ctx context.Context, number rpc.BlockNumber) (*types.Header, common.Hash, error) {
	b.unindexed.Add(1)
	return b.Backend.HeaderByNumberWithHash(ctx, number)
}

func (b *unindexedScanProbe) GetLogs(ctx context.Context, blockHash common.Hash, number uint64) ([][]*types.Log, error) {
	b.unindexed.Add(1)
	return b.Backend.GetLogs(ctx, blockHash, number)
}

// TestGetLogsRPCWithIndexingEnabledAndDisabled checks that the registered
// eth_getLogs endpoint returns a mined log while the filter-map index covers
// the chain and after restarting with indexing disabled.
func TestGetLogsRPCWithIndexingEnabledAndDisabled(t *testing.T) {
	dataDir := t.TempDir()
	gspec := newSetHeadGenesis()
	logAddr := common.HexToAddress("0x1000")
	// Runtime code: LOG0(0, 0); STOP.
	gspec.Alloc[logAddr] = types.Account{Code: []byte{0x60, 0x00, 0x60, 0x00, 0xa0, 0x00}}
	var logTxHash common.Hash
	_, blocks, _ := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), 3, func(i int, gen *core.BlockGen) {
		if i != 1 {
			return
		}
		tx, err := types.SignTx(types.NewTransaction(0, logAddr, big.NewInt(0), 30000, gen.BaseFee(), nil), types.HomesteadSigner{}, testBankKey)
		if err != nil {
			t.Fatalf("failed to sign log transaction: %v", err)
		}
		gen.AddTx(tx)
		logTxHash = tx.Hash()
	})
	checkLogs := func(t *testing.T, logs []*types.Log) {
		t.Helper()
		if len(logs) != 1 {
			t.Fatalf("eth_getLogs returned %d logs, want 1", len(logs))
		}
		log := logs[0]
		if log.Address != logAddr {
			t.Fatalf("unexpected log address: %x", log.Address)
		}
		if log.BlockNumber != 2 || log.BlockHash != blocks[1].Hash() || log.TxHash != logTxHash {
			t.Fatalf("unexpected log location: block %d %x tx %x", log.BlockNumber, log.BlockHash, log.TxHash)
		}
	}
	queryLogs := func(t *testing.T, client *rpc.Client) {
		t.Helper()
		var logs []*types.Log
		err := client.Call(&logs, "eth_getLogs", map[string]any{
			"fromBlock": "0x2",
			"toBlock":   "0x2",
			"address":   []string{logAddr.Hex()},
		})
		if err != nil {
			t.Fatalf("eth_getLogs error: %v", err)
		}
		checkLogs(t, logs)
	}

	lookupMeter := metrics.GetOrRegisterMeter("filtermaps/match/loglookup", nil)
	t.Run("indexed", func(t *testing.T) {
		n1, ethservice, err := bootSetHeadNode(t, dataDir, gspec, func(cfg *ethconfig.Config) {
			cfg.LogHistory = 100
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := n1.Close(); err != nil {
				t.Errorf("close indexed node: %v", err)
			}
		})
		if _, err := ethservice.BlockChain().InsertChain(blocks); err != nil {
			t.Fatal(err)
		}
		waitFilterMapsHead(t, ethservice, 3, blocks[2].Hash())
		client1 := n1.Attach()
		t.Cleanup(client1.Close)
		lookupsBefore := lookupMeter.Snapshot().Count()
		queryLogs(t, client1)
		if lookupsAfter := lookupMeter.Snapshot().Count(); lookupsAfter <= lookupsBefore {
			t.Fatalf("indexed eth_getLogs used %d filter-map log lookups, want at least 1", lookupsAfter-lookupsBefore)
		}
		probe := &unindexedScanProbe{Backend: ethservice.APIBackend}
		probeLogs, err := filters.NewFilterSystem(probe, filters.Config{}).
			NewRangeFilter(2, 2, []common.Address{logAddr}, nil, 0).Logs(context.Background())
		if err != nil {
			t.Fatalf("probed indexed eth_getLogs error: %v", err)
		}
		checkLogs(t, probeLogs)
		if scans := probe.unindexed.Load(); scans != 0 {
			t.Fatalf("indexed eth_getLogs fell back to %d unindexed scan calls, want 0", scans)
		}
	})

	t.Run("disabled", func(t *testing.T) {
		n2, ethservice, err := bootSetHeadNode(t, dataDir, gspec, func(cfg *ethconfig.Config) {
			cfg.LogHistory = 100
			cfg.LogNoHistory = true
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n2.Close() })
		if ethservice.filterMapsIndexing {
			t.Fatal("log index indexing enabled despite LogNoHistory")
		}
		client2 := n2.Attach()
		t.Cleanup(client2.Close)
		lookupsBefore := lookupMeter.Snapshot().Count()
		queryLogs(t, client2)
		if lookupsAfter := lookupMeter.Snapshot().Count(); lookupsAfter != lookupsBefore {
			t.Fatalf("disabled eth_getLogs used %d filter-map log lookups, want 0", lookupsAfter-lookupsBefore)
		}
	})
}

// TestFilterMapsCleanupLegacyIndexOnDefaultStartup checks that an on-disk node
// started with default history settings removes legacy bloom bits keys while
// keeping unrelated data and mined logs readable.
func TestFilterMapsCleanupLegacyIndexOnDefaultStartup(t *testing.T) {
	dataDir := t.TempDir()
	gspec := newSetHeadGenesis()
	logAddr := common.HexToAddress("0x1000")
	// Runtime code: LOG0(0, 0); STOP.
	gspec.Alloc[logAddr] = types.Account{Code: []byte{0x60, 0x00, 0x60, 0x00, 0xa0, 0x00}}
	var logTxHash common.Hash
	_, blocks, _ := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), 3, func(i int, gen *core.BlockGen) {
		if i != 1 {
			return
		}
		tx, err := types.SignTx(types.NewTransaction(0, logAddr, big.NewInt(0), 30000, gen.BaseFee(), nil), types.HomesteadSigner{}, testBankKey)
		if err != nil {
			t.Fatalf("failed to sign log transaction: %v", err)
		}
		gen.AddTx(tx)
		logTxHash = tx.Hash()
	})
	n1, eth1, err := bootSetHeadNode(t, dataDir, gspec, func(cfg *ethconfig.Config) {
		cfg.LogHistory = 100
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n1.Close() })
	if _, err := eth1.BlockChain().InsertChain(blocks); err != nil {
		n1.Close()
		t.Fatal(err)
	}
	waitFilterMapsHead(t, eth1, 3, blocks[2].Hash())
	dbPath := n1.ResolvePath("chaindata")
	if err := n1.Close(); err != nil {
		t.Fatalf("close preparing node: %v", err)
	}

	db, err := rawdb.NewLevelDBDatabase(dbPath, 0, 0, "", false)
	if err != nil {
		t.Fatalf("open chaindata: %v", err)
	}
	legacyMetadataKey := append(append([]byte{}, rawdb.BloomBitsIndexPrefix...), []byte("count")...)
	unrelatedKey := []byte("test-unrelated-key")
	if err := db.Put(legacyMetadataKey, []byte("meta")); err != nil {
		db.Close()
		t.Fatalf("seed legacy metadata: %v", err)
	}
	rawdb.WriteBloomBits(db, 0, 0, blocks[1].Hash(), []byte{1, 2, 3})
	if err := db.Put(unrelatedKey, []byte("keep")); err != nil {
		db.Close()
		t.Fatalf("seed unrelated key: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close seeded chaindata: %v", err)
	}

	n2, eth2, err := bootSetHeadNode(t, dataDir, gspec)
	if err != nil {
		t.Fatal(err)
	}
	client := n2.Attach()
	var logs []*types.Log
	err = client.Call(&logs, "eth_getLogs", map[string]any{
		"fromBlock": "0x2",
		"toBlock":   "0x2",
		"address":   []string{logAddr.Hex()},
	})
	client.Close()
	if err != nil {
		n2.Close()
		t.Fatalf("eth_getLogs error: %v", err)
	}
	if len(logs) != 1 || logs[0].TxHash != logTxHash || logs[0].BlockHash != blocks[1].Hash() {
		n2.Close()
		t.Fatalf("eth_getLogs returned %+v, want log from block 2 tx %x", logs, logTxHash)
	}
	if eth2.filterMapsIndexing {
		n2.Close()
		t.Fatal("log index indexing enabled with default history settings")
	}
	if err := n2.Close(); err != nil {
		t.Fatalf("close cleaned node: %v", err)
	}

	db2, err := rawdb.NewLevelDBDatabase(dbPath, 0, 0, "", true)
	if err != nil {
		t.Fatalf("reopen chaindata: %v", err)
	}
	defer db2.Close()
	if has, err := db2.Has(legacyMetadataKey); err != nil || has {
		t.Fatalf("legacy metadata key present after cleanup: has=%v err=%v", has, err)
	}
	if bits, err := rawdb.ReadBloomBits(db2, 0, 0, blocks[1].Hash()); err == nil {
		t.Fatalf("legacy bloom bits vector present after cleanup: %v", bits)
	}
	if val, err := db2.Get(unrelatedKey); err != nil || string(val) != "keep" {
		t.Fatalf("unrelated key after cleanup = %q, %v; want %q", val, err, "keep")
	}
}
