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

package engine_v2_tests

import (
	"crypto/ecdsa"
	"errors"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/engines/engine_v2"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/contracts"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/trie"
)

// XDPoS keeps the candidate list sign transactions are checked against. The
// sign transaction rules find it through a type assertion, so losing the
// method would silently turn the sender rule off; this fails the build instead.
// It lives here because package XDPoS cannot import core without a cycle.
var _ core.SignerSource = (*XDPoS.XDPoS)(nil)

// TestProcessSignTxRulesWithXDPoS checks that block processing with the XDPoS
// engine rejects a block holding a sign transaction from a non-candidate once
// TIPSignTxRules is active, and lets one from a candidate through.
func TestProcessSignTxRulesWithXDPoS(t *testing.T) {
	t.Parallel()
	blockchain, _, parent, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, int(params.TestXDPoSMockChainConfig.XDPoS.Epoch)+10, params.TestXDPoSMockChainConfig, nil)
	if core.SignerSourceOf(blockchain.Engine()) == nil {
		t.Fatal("the XDPoS engine is not a SignerSource")
	}

	// The shared helper keeps TIPSigning in the future; the processor here
	// routes sign transactions and applies the rules from genesis.
	config := blockchain.Config().Clone()
	config.TIPSigningBlock = big.NewInt(0)
	config.TIPSignTxRulesBlock = big.NewInt(0)
	processor := core.NewStateProcessor(config, blockchain, blockchain.Engine())

	number := parent.NumberU64() + 1
	signed := blockchain.GetHeaderByNumber(parent.NumberU64() - parent.NumberU64()%common.MergeSignRange)
	outsiderKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	for _, tt := range []struct {
		name string
		tx   func() (*types.Transaction, error)
		want error
	}{
		// The header carries no V2 extra, so a block that passes every
		// transaction fails only at Finalize.
		{"candidate", func() (*types.Transaction, error) { return signingTxWithKey(signed, 0, acc1Key) }, core.ErrFinalize},
		{"non-candidate", func() (*types.Transaction, error) { return signingTxWithKey(signed, 0, outsiderKey) }, core.ErrSignTxNotCandidate},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tx, err := tt.tx()
			if err != nil {
				t.Fatalf("sign tx: %v", err)
			}
			header := &types.Header{
				ParentHash: parent.Hash(),
				Number:     new(big.Int).SetUint64(number),
				GasLimit:   testGasLimit,
				Time:       parent.Time() + 2,
				Difficulty: big.NewInt(1),
			}
			block := types.NewBlock(header, &types.Body{Transactions: types.Transactions{tx}}, nil, trie.NewStackTrie(nil))
			statedb, err := blockchain.StateAt(parent.Root())
			if err != nil {
				t.Fatalf("parent state: %v", err)
			}
			_, _, _, err = processor.Process(block, statedb, nil, vm.Config{}, map[common.Address]*big.Int{})
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

// TestProcessSignTxRulesDivergentV2Branches checks that two competing V2
// branches at the same height with divergent gap snapshots validate sign
// transactions strictly against their own branch's parent-hash ancestry,
// regardless of which branch is currently canonical.
func TestProcessSignTxRulesDivergentV2Branches(t *testing.T) {
	t.Parallel()

	// Epoch=900, Gap=450, SwitchBlock=900.
	// At height 1810, GapBlockNumber(1810) == 1350. Forking the last 465 blocks
	// diverges at height 1346 (before gap block 1350), producing two distinct
	// gap headers at height 1350 and two competing tips at height 1810.
	numOfForks := 465
	blockchain, _, canonTip, signer, signFn, forkTip := PrepareXDCTestBlockChainForV2Engine(
		t,
		int(2*params.TestXDPoSMockChainConfig.XDPoS.Epoch)+10,
		params.TestXDPoSMockChainConfig,
		&ForkedBlockOptions{numOfForkedBlocks: &numOfForks},
	)

	if canonTip.NumberU64() != forkTip.NumberU64() || canonTip.Hash() == forkTip.Hash() {
		t.Fatalf("expected distinct competing tips at same height: canon=(%d,%s) fork=(%d,%s)",
			canonTip.NumberU64(), canonTip.Hash().Hex(), forkTip.NumberU64(), forkTip.Hash().Hex())
	}

	// Walk back along each branch to locate its own gap block 1350 header.
	walkTo := func(tip *types.Block, target uint64) *types.Header {
		cur := tip.Header()
		for cur.Number.Uint64() > target {
			parent := blockchain.GetHeader(cur.ParentHash, cur.Number.Uint64()-1)
			if parent == nil {
				t.Fatalf("missing ancestor below %d (%s)", cur.Number.Uint64(), cur.Hash().Hex())
			}
			cur = parent
		}
		return cur
	}
	gapNum, ok := blockchain.Config().XDPoS.GapBlockNumber(canonTip.NumberU64())
	if !ok {
		t.Fatal("failed to resolve gap block number")
	}
	canonGap := walkTo(canonTip, gapNum)
	forkGap := walkTo(forkTip, gapNum)
	if canonGap.Hash() == forkGap.Hash() {
		t.Fatalf("expected divergent gap headers at %d, got identical %s", gapNum, canonGap.Hash().Hex())
	}
	if gotCanon := blockchain.GetHeaderByNumber(gapNum); gotCanon == nil || gotCanon.Hash() != canonGap.Hash() {
		t.Fatalf("expected canonical gap %d to be %s, got %v", gapNum, canonGap.Hash().Hex(), gotCanon)
	}

	// Persist divergent candidate snapshots for the two gap hashes.
	canonKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate canonKey: %v", err)
	}
	forkKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate forkKey: %v", err)
	}
	canonAddr := crypto.PubkeyToAddress(canonKey.PublicKey)
	forkAddr := crypto.PubkeyToAddress(forkKey.PublicKey)

	if err := engine_v2.StoreSnapshot(engine_v2.NewSnapshot(gapNum, canonGap.Hash(), []common.Address{canonAddr}), blockchain.ChainDb()); err != nil {
		t.Fatalf("store canon gap snapshot: %v", err)
	}
	if err := engine_v2.StoreSnapshot(engine_v2.NewSnapshot(gapNum, forkGap.Hash(), []common.Address{forkAddr}), blockchain.ChainDb()); err != nil {
		t.Fatalf("store fork gap snapshot: %v", err)
	}

	config := blockchain.Config().Clone()
	config.TIPSigningBlock = big.NewInt(0)
	config.TIPSignTxRulesBlock = big.NewInt(0)

	signed := blockchain.GetHeaderByNumber(canonTip.NumberU64() - canonTip.NumberU64()%common.MergeSignRange)
	canonTx, err := signingTxWithKey(signed, 0, canonKey)
	if err != nil {
		t.Fatalf("sign canonTx: %v", err)
	}
	forkTx, err := signingTxWithKey(signed, 0, forkKey)
	if err != nil {
		t.Fatalf("sign forkTx: %v", err)
	}

	verifyBothBranches := func(phase string) {
		t.Helper()
		// Fresh XDPoS instance sharing ChainDb so LRU cache starts cold and reads
		// our divergent stored snapshots.
		engine, err := XDPoS.New(config, blockchain.ChainDb())
		if err != nil {
			t.Fatalf("create XDPoS engine: %v", err)
		}
		processor := core.NewStateProcessor(config, blockchain, engine)

		for _, tc := range []struct {
			name   string
			parent *types.Block
			tx     *types.Transaction
			want   error
		}{
			{"canon branch accepts canon candidate", canonTip, canonTx, core.ErrFinalize},
			{"canon branch rejects fork candidate", canonTip, forkTx, core.ErrSignTxNotCandidate},
			{"fork branch accepts fork candidate", forkTip, forkTx, core.ErrFinalize},
			{"fork branch rejects canon candidate", forkTip, canonTx, core.ErrSignTxNotCandidate},
		} {
			t.Run(phase+"/"+tc.name, func(t *testing.T) {
				header := &types.Header{
					ParentHash: tc.parent.Hash(),
					Number:     new(big.Int).SetUint64(tc.parent.NumberU64() + 1),
					GasLimit:   testGasLimit,
					Time:       tc.parent.Time() + 2,
					Difficulty: big.NewInt(1),
				}
				block := types.NewBlock(header, &types.Body{Transactions: types.Transactions{tc.tx}}, nil, trie.NewStackTrie(nil))
				statedb, err := blockchain.StateAt(tc.parent.Root())
				if err != nil {
					t.Fatalf("parent state: %v", err)
				}
				_, _, _, err = processor.Process(block, statedb, nil, vm.Config{}, map[common.Address]*big.Int{})
				if !errors.Is(err, tc.want) {
					t.Fatalf("err = %v, want %v", err, tc.want)
				}
			})
		}
	}

	// Phase 1: canonTip's branch is canonical.
	verifyBothBranches("canon-is-canonical")

	// Phase 2: extend forkTip so the fork branch becomes canonical, then re-verify
	// that BOTH branches still validate deterministically against their own gap snapshot.
	nextNum := int(forkTip.NumberU64()) + 1
	nextRound := int64(nextNum) - blockchain.Config().XDPoS.V2.SwitchBlock.Int64() + int64(numOfForks)
	ext1 := CreateBlock(blockchain, blockchain.Config(), forkTip, nextNum, nextRound, signer.Hex(), signer, signFn, nil, nil, "")
	if err := blockchain.InsertBlock(ext1); err != nil {
		t.Fatalf("insert fork extension 1: %v", err)
	}
	ext2 := CreateBlock(blockchain, blockchain.Config(), ext1, nextNum+1, nextRound+1, signer.Hex(), signer, signFn, nil, nil, "")
	if err := blockchain.InsertBlock(ext2); err != nil {
		t.Fatalf("insert fork extension 2: %v", err)
	}
	if gotCanon := blockchain.GetHeaderByNumber(gapNum); gotCanon == nil || gotCanon.Hash() != forkGap.Hash() {
		t.Fatalf("expected reorged canonical gap %d to be %s, got %v", gapNum, forkGap.Hash().Hex(), gotCanon)
	}

	verifyBothBranches("fork-is-canonical")
}

// xdposSignerFaker uses ethash.NewFaker for fast block generation and sealing
// while delegating SignerSource.GetAuthorisedSignersFromSnapshot to the real
// XDPoS engine under test.
type xdposSignerFaker struct {
	consensus.Engine
	xdpos *XDPoS.XDPoS
}

func (e *xdposSignerFaker) GetAuthorisedSignersFromSnapshot(chain consensus.ChainReader, header *types.Header) ([]common.Address, error) {
	return e.xdpos.GetAuthorisedSignersFromSnapshot(chain, header)
}

var _ core.SignerSource = (*xdposSignerFaker)(nil)

// TestInsertChainV2SidechainReorgSignTxRules verifies that full
// BlockChain.InsertChain can validate and reorg onto a longer XDPoS v2
// sidechain that forks before a gap block (with no manual StoreSnapshot) and
// carries valid sign transactions after TIPSignTxRules, while keeping
// non-canonical sidechain validation read-only (not persisting the sidechain
// gap snapshot before reorg) and still rejecting invalid sign transactions on
// that sidechain.
func TestInsertChainV2SidechainReorgSignTxRules(t *testing.T) {
	t.Parallel()

	type fixture struct {
		cfg         *params.ChainConfig
		genesis     *core.Genesis
		genBlock    *types.Block
		db          ethdb.Database
		bc          *core.BlockChain
		faker       consensus.Engine
		candKey     *ecdsa.PrivateKey
		outsiderKey *ecdsa.PrivateKey
		canonBlocks []*types.Block
	}

	newFixture := func(t *testing.T) *fixture {
		t.Helper()
		candKey, err := crypto.GenerateKey()
		if err != nil {
			t.Fatalf("generate candKey: %v", err)
		}
		outsiderKey, err := crypto.GenerateKey()
		if err != nil {
			t.Fatalf("generate outsiderKey: %v", err)
		}
		candAddr := crypto.PubkeyToAddress(candKey.PublicKey)
		outsiderAddr := crypto.PubkeyToAddress(outsiderKey.PublicKey)

		// Schedule: Epoch=10, Gap=5, SwitchBlock=0 -> V2 from block 1, gap
		// block = 5, epoch 1 starts at block 10 with GapBlockNumber(10..19) == 5.
		cfg := params.AllEthashProtocolChanges.Clone()
		cfg.ChainID = big.NewInt(1337)
		cfg.TIP2019Block = big.NewInt(0)
		cfg.TIPSigningBlock = big.NewInt(0)
		cfg.TIPSignTxRulesBlock = big.NewInt(0)
		v2Cfg := &params.V2Config{
			SwitchRound:          0,
			MinePeriod:           2,
			TimeoutPeriod:        10,
			TimeoutSyncThreshold: 2,
			CertThreshold:        0.667,
			MaxMasternodes:       108,
		}
		cfg.XDPoS = &params.XDPoSConfig{
			Epoch:                10,
			Gap:                  5,
			MaxMasternodesV2:     108,
			FoundationWalletAddr: common.HexToAddress("0x0000000000000000000000000000000000000068"),
			V2: &params.V2{
				SwitchBlock:   big.NewInt(0),
				CurrentConfig: v2Cfg,
				AllConfigs:    map[uint64]*params.V2Config{0: v2Cfg},
			},
		}
		cfg.XDPoS.V2.BuildConfigIndex()

		// Seed masternode voting contract storage in genesis so
		// BuildSnapshotFromState derives [candAddr] at gap block 5 on both branches.
		slotHash := common.BigToHash(big.NewInt(8)) // slotValidatorMapping["candidates"]
		locCap := new(big.Int).Add(state.GetLocMappingAtKey(candAddr.Hash(), 1), big.NewInt(1))
		extra := make([]byte, 32+common.AddressLength+65)
		copy(extra[32:], candAddr.Bytes())
		genesis := &core.Genesis{
			Config:    cfg,
			GasLimit:  8_000_000,
			ExtraData: extra,
			Alloc: core.GenesisAlloc{
				candAddr:     {Balance: new(big.Int).Mul(big.NewInt(100), big.NewInt(params.Ether))},
				outsiderAddr: {Balance: new(big.Int).Mul(big.NewInt(100), big.NewInt(params.Ether))},
				common.MasternodeVotingSMCBinary: {
					Balance: big.NewInt(0),
					Storage: map[common.Hash]common.Hash{
						slotHash: common.BigToHash(big.NewInt(1)),
						state.GetLocDynamicArrAtElement(slotHash, 0, 1): candAddr.Hash(),
						common.BigToHash(locCap):                        common.BigToHash(big.NewInt(1000)),
					},
				},
			},
		}

		db := rawdb.NewMemoryDatabase()
		genBlock := genesis.MustCommit(db)

		xdposEngine, err := XDPoS.New(cfg, db)
		if err != nil {
			t.Fatalf("XDPoS.New: %v", err)
		}
		faker := ethash.NewFaker()
		engine := &xdposSignerFaker{Engine: faker, xdpos: xdposEngine}

		bc, err := core.NewBlockChain(db, nil, genesis, engine, vm.Config{})
		if err != nil {
			t.Fatalf("NewBlockChain: %v", err)
		}
		t.Cleanup(bc.Stop)

		// Build and insert canonical chain 1..12 (includes canonical gap block 5).
		canonGenDB := rawdb.NewMemoryDatabase()
		genBlockCanon := genesis.MustCommit(canonGenDB)
		canonBlocks, _ := core.GenerateChain(cfg, genBlockCanon, faker, canonGenDB, 12, func(i int, b *core.BlockGen) {
			b.SetExtra([]byte("canon"))
		})
		if n, err := bc.InsertChain(canonBlocks); err != nil {
			t.Fatalf("insert canonical chain failed at %d: %v", n, err)
		}

		// Canonical gap block 5 must have its V2 snapshot stored in db.
		canonGap := canonBlocks[4] // height 5
		if has, err := rawdb.HasXdposV2Snapshot(db, canonGap.Hash()); err != nil || !has {
			t.Fatalf("canonical gap block 5 snapshot missing: has=%v err=%v", has, err)
		}

		return &fixture{
			cfg:         cfg,
			genesis:     genesis,
			genBlock:    genBlock,
			db:          db,
			bc:          bc,
			faker:       faker,
			candKey:     candKey,
			outsiderKey: outsiderKey,
			canonBlocks: canonBlocks,
		}
	}

	makeSignTx := func(t *testing.T, cfg *params.ChainConfig, blockNum uint64, signed *types.Block, nonce uint64, key *ecdsa.PrivateKey) *types.Transaction {
		t.Helper()
		signer := types.MakeSigner(cfg, new(big.Int).SetUint64(blockNum))
		tx, err := types.SignTx(
			contracts.CreateTxSign(signed.Number(), signed.Hash(), nonce, common.BlockSignersBinary),
			signer,
			key,
		)
		if err != nil {
			t.Fatalf("sign tx: %v", err)
		}
		return tx
	}

	t.Run("reorgs onto longer sidechain with valid sign tx in a single InsertChain batch", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)

		// Diverge at block 4 (before gap block 5) and run to block 13 with a
		// valid sign tx in block 13 (the reorg-triggering tip), without ever
		// manually calling StoreSnapshot.
		signTx13 := makeSignTx(t, f.cfg, 13, f.genBlock, 0, f.candKey)
		sideDB := rawdb.NewMemoryDatabase()
		genBlock2 := f.genesis.MustCommit(sideDB)
		trunk, _ := core.GenerateChain(f.cfg, genBlock2, f.faker, sideDB, 4, func(i int, b *core.BlockGen) {
			b.SetExtra([]byte("canon"))
		})
		if trunk[3].Hash() != f.canonBlocks[3].Hash() {
			t.Fatal("shared trunk mismatch at height 4")
		}
		sideBlocks, _ := core.GenerateChain(f.cfg, trunk[3], f.faker, sideDB, 9, func(i int, b *core.BlockGen) {
			b.SetExtra([]byte("side"))
			if 5+i == 13 {
				b.AddTx(signTx13)
			}
		})

		sideGap := sideBlocks[0] // height 5
		if sideGap.Hash() == f.canonBlocks[4].Hash() {
			t.Fatal("sidechain gap block 5 must differ from canonical gap block 5")
		}
		if has, err := rawdb.HasXdposV2Snapshot(f.db, sideGap.Hash()); err != nil || has {
			t.Fatalf("precondition failed: sidechain gap snapshot already in db: has=%v err=%v", has, err)
		}

		n, err := f.bc.InsertChain(sideBlocks)
		if err != nil {
			t.Fatalf("InsertChain(sideBlocks 5..13) failed at %d/%d: %v", n, len(sideBlocks), err)
		}
		if n != len(sideBlocks) {
			t.Fatalf("InsertChain inserted %d blocks, want %d", n, len(sideBlocks))
		}
		head := f.bc.CurrentBlock()
		if head.Number.Uint64() != 13 || head.Hash() != sideBlocks[8].Hash() {
			t.Fatalf("canonical head = (%d, %s), want (13, %s)", head.Number.Uint64(), head.Hash().Hex(), sideBlocks[8].Hash().Hex())
		}
		if has, err := rawdb.HasXdposV2Snapshot(f.db, sideGap.Hash()); err != nil || !has {
			t.Fatalf("reorg did not persist sidechain gap snapshot: has=%v err=%v", has, err)
		}
	})

	t.Run("validates non-canonical sidechain read-only, rejects invalid sign tx, and reorgs on valid tip", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)

		signTx11 := makeSignTx(t, f.cfg, 11, f.genBlock, 0, f.candKey)
		signTx13 := makeSignTx(t, f.cfg, 13, f.genBlock, 1, f.candKey)
		badSignTx12 := makeSignTx(t, f.cfg, 12, f.genBlock, 0, f.outsiderKey)

		sideDB := rawdb.NewMemoryDatabase()
		genBlock2 := f.genesis.MustCommit(sideDB)
		trunk, _ := core.GenerateChain(f.cfg, genBlock2, f.faker, sideDB, 4, func(i int, b *core.BlockGen) {
			b.SetExtra([]byte("canon"))
		})
		if trunk[3].Hash() != f.canonBlocks[3].Hash() {
			t.Fatal("shared trunk mismatch at height 4")
		}
		sideBlocks, _ := core.GenerateChain(f.cfg, trunk[3], f.faker, sideDB, 9, func(i int, b *core.BlockGen) {
			b.SetExtra([]byte("side"))
			switch 5 + i {
			case 11:
				b.AddTx(signTx11)
			case 13:
				b.AddTx(signTx13)
			}
		})
		// Build an invalid block 12 on top of sidechain block 11 carrying a
		// non-candidate sign transaction.
		badBlocks, _ := core.GenerateChain(f.cfg, sideBlocks[6], f.faker, sideDB, 1, func(i int, b *core.BlockGen) {
			b.SetExtra([]byte("side-bad-12"))
			b.AddTx(badSignTx12)
		})
		badBlock12 := badBlocks[0]
		sideGap := sideBlocks[0] // height 5

		// Step 1: Insert non-canonical sidechain blocks 5..11 (including valid
		// sign tx at height 11). Must succeed without reorging or persisting
		// the sidechain gap snapshot in db.
		n, err := f.bc.InsertChain(sideBlocks[:7])
		if err != nil {
			t.Fatalf("InsertChain(sideBlocks 5..11) failed at %d/7: %v", n, err)
		}
		if head := f.bc.CurrentBlock(); head.Number.Uint64() != 12 || head.Hash() != f.canonBlocks[11].Hash() {
			t.Fatalf("canonical head changed unexpectedly to (%d, %s), want (12, %s)",
				head.Number.Uint64(), head.Hash().Hex(), f.canonBlocks[11].Hash().Hex())
		}
		if has, err := rawdb.HasXdposV2Snapshot(f.db, sideGap.Hash()); err != nil || has {
			t.Fatalf("non-canonical sidechain validation persisted gap snapshot before reorg: has=%v err=%v", has, err)
		}

		// Step 2: Insert invalid sidechain block 12 (non-candidate sign tx).
		// Must be rejected with ErrSignTxNotCandidate and leave canonical head
		// and db snapshot state unchanged.
		if _, err := f.bc.InsertChain([]*types.Block{badBlock12}); !errors.Is(err, core.ErrSignTxNotCandidate) {
			t.Fatalf("InsertChain(badBlock12) = %v, want %v", err, core.ErrSignTxNotCandidate)
		}
		if head := f.bc.CurrentBlock(); head.Number.Uint64() != 12 || head.Hash() != f.canonBlocks[11].Hash() {
			t.Fatalf("canonical head changed after rejected block: (%d, %s)", head.Number.Uint64(), head.Hash().Hex())
		}
		if has, err := rawdb.HasXdposV2Snapshot(f.db, sideGap.Hash()); err != nil || has {
			t.Fatalf("rejected sidechain block persisted gap snapshot: has=%v err=%v", has, err)
		}

		// Step 3: Insert valid sidechain blocks 12..13 (with valid sign tx at
		// height 13). Must cleanly reorg canonical head to height 13 and
		// persist the sidechain gap snapshot.
		n, err = f.bc.InsertChain(sideBlocks[7:])
		if err != nil {
			t.Fatalf("InsertChain(sideBlocks 12..13) failed at %d/2: %v", n, err)
		}
		if head := f.bc.CurrentBlock(); head.Number.Uint64() != 13 || head.Hash() != sideBlocks[8].Hash() {
			t.Fatalf("canonical head after reorg = (%d, %s), want (13, %s)",
				head.Number.Uint64(), head.Hash().Hex(), sideBlocks[8].Hash().Hex())
		}
		if has, err := rawdb.HasXdposV2Snapshot(f.db, sideGap.Hash()); err != nil || !has {
			t.Fatalf("reorg did not persist sidechain gap snapshot: has=%v err=%v", has, err)
		}
	})
}
