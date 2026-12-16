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
	"errors"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/engines/engine_v2"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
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
