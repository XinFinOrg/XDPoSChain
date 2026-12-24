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

package core

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// signerSourceEngine is a no-op engine that reports a fixed candidate list.
type signerSourceEngine struct {
	noopConsensusEngine
	signers []common.Address
}

func (e *signerSourceEngine) GetAuthorisedSignersFromSnapshot(consensus.ChainReader, *types.Header) ([]common.Address, error) {
	return e.signers, nil
}

// signRuleTx signs a transaction to BlockSigners from key with the given data.
func signRuleTx(t *testing.T, config *params.ChainConfig, key *ecdsa.PrivateKey, nonce uint64, data []byte) *types.Transaction {
	t.Helper()
	tx := types.NewTransaction(nonce, common.BlockSignersBinary, big.NewInt(0), 200000, big.NewInt(0), data)
	signed, err := types.SignTx(tx, types.MakeSigner(config, big.NewInt(1)), key)
	if err != nil {
		t.Fatalf("sign tx: %v", err)
	}
	return signed
}

// signCallData is a sign(number, hash) call.
func signCallData(number uint64, hash common.Hash) []byte {
	data := common.Hex2Bytes(common.HexSignMethod)
	data = append(data, common.LeftPadBytes(new(big.Int).SetUint64(number).Bytes(), 32)...)
	return append(data, hash.Bytes()...)
}

// TestProcessAppliesSignTxRulesFromFork checks that block processing rejects a
// block whose sign transactions break the rules from TIPSignTxRules on, on
// both processing paths, and accepts it before the fork.
func TestProcessAppliesSignTxRulesFromFork(t *testing.T) {
	t.Parallel()

	candidateKey, _ := crypto.GenerateKey()
	outsiderKey, _ := crypto.GenerateKey()
	candidate := crypto.PubkeyToAddress(candidateKey.PublicKey)

	newConfig := func(forkBlock *big.Int) *params.ChainConfig {
		// Every fork is active from genesis, so TIPSignTxRules at block 1 is in
		// order; TIPSigning is active, so BlockSigners txs take the sign route.
		config := params.TestChainConfig.Clone()
		config.TIPSignTxRulesBlock = forkBlock
		return config
	}
	honest := func(c *params.ChainConfig) types.Transactions {
		return types.Transactions{signRuleTx(t, c, candidateKey, 0, signCallData(0, common.Hash{1}))}
	}
	tests := []struct {
		name string
		txs  func(*params.ChainConfig) types.Transactions
		// want is the error once the fork is active; before it every block passes.
		want error
	}{
		{"honest", honest, nil},
		{"malformed data", func(c *params.ChainConfig) types.Transactions {
			return types.Transactions{signRuleTx(t, c, candidateKey, 0, make([]byte, 100))}
		}, ErrSignTxData},
		{"non-candidate sender", func(c *params.ChainConfig) types.Transactions {
			return types.Transactions{signRuleTx(t, c, outsiderKey, 0, signCallData(0, common.Hash{1}))}
		}, ErrSignTxNotCandidate},
		{"two from one sender", func(c *params.ChainConfig) types.Transactions {
			return types.Transactions{
				signRuleTx(t, c, candidateKey, 0, signCallData(0, common.Hash{1})),
				signRuleTx(t, c, candidateKey, 1, signCallData(0, common.Hash{2})),
			}
		}, ErrSignTxDuplicateSender},
	}
	for _, tt := range tests {
		for _, fork := range []struct {
			name  string
			block *big.Int
		}{{"before fork", nil}, {"after fork", big.NewInt(1)}} {
			t.Run(tt.name+"/"+fork.name, func(t *testing.T) {
				config := newConfig(fork.block)
				gspec := &Genesis{Config: config, Alloc: types.GenesisAlloc{common.BlockSignersBinary: {Balance: big.NewInt(1)}}}
				blockchain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, noopConsensusEngine{}, vm.Config{})
				if err != nil {
					t.Fatalf("failed to create blockchain: %v", err)
				}
				defer blockchain.Stop()

				block := GenerateBadBlock(t, gspec.ToBlock(), noopConsensusEngine{}, tt.txs(config), config)
				processor := NewStateProcessor(config, blockchain, &signerSourceEngine{signers: []common.Address{candidate}})
				want := tt.want
				if fork.block == nil {
					want = nil
				}

				statedb, err := blockchain.State()
				if err != nil {
					t.Fatalf("state: %v", err)
				}
				_, _, _, err = processor.Process(block, statedb, nil, vm.Config{}, map[common.Address]*big.Int{})
				if !errors.Is(err, want) || (want == nil && err != nil) {
					t.Fatalf("Process: err = %v, want %v", err, want)
				}

				statedb, err = blockchain.State()
				if err != nil {
					t.Fatalf("state: %v", err)
				}
				_, _, _, err = processor.ProcessBlockNoValidator(&CalculatedBlock{block: block}, statedb, nil, vm.Config{}, map[common.Address]*big.Int{})
				if !errors.Is(err, want) || (want == nil && err != nil) {
					t.Fatalf("ProcessBlockNoValidator: err = %v, want %v", err, want)
				}
			})
		}
	}
}

// TestSignTxRulesUnknownParentIsLocal checks that a sign transaction checked
// against a parent this node does not have fails as a local condition, not as
// a bad block: the missing header is this node's state, not the block's fault.
func TestSignTxRulesUnknownParentIsLocal(t *testing.T) {
	t.Parallel()

	key, _ := crypto.GenerateKey()
	candidate := crypto.PubkeyToAddress(key.PublicKey)
	config := params.TestChainConfig.Clone()
	config.TIPSignTxRulesBlock = big.NewInt(1)
	rules := NewSignTxRules(config, big.NewInt(1), &signerSourceEngine{signers: []common.Address{candidate}}, nil, nil)

	err := rules.Check(signRuleTx(t, config, key, 0, signCallData(0, common.Hash{1})), candidate)
	if err == nil {
		t.Fatal("Check passed without a parent header")
	}
	if errors.Is(err, ErrSignTxNotCandidate) {
		t.Fatalf("err = %v, the sender is blamed for a missing parent", err)
	}
	if !IsLocalInsertError(err) || classifyInsertErr(err).badBlock {
		t.Fatalf("err = %v: local = %v, badBlock = %v, want a local condition that is not a bad block", err, IsLocalInsertError(err), classifyInsertErr(err).badBlock)
	}
}

// failingSignerSource is a no-op engine whose candidate list cannot be read.
type failingSignerSource struct {
	noopConsensusEngine
	err error
}

func (e *failingSignerSource) GetAuthorisedSignersFromSnapshot(consensus.ChainReader, *types.Header) ([]common.Address, error) {
	return nil, e.err
}

// TestProcessSignTxSnapshotFailureIsLocal checks that a candidate list the
// engine cannot read fails block processing as a local condition, not as a
// bad block.
func TestProcessSignTxSnapshotFailureIsLocal(t *testing.T) {
	t.Parallel()

	key, _ := crypto.GenerateKey()
	config := params.TestChainConfig.Clone()
	config.TIPSignTxRulesBlock = big.NewInt(1)
	gspec := &Genesis{Config: config, Alloc: types.GenesisAlloc{common.BlockSignersBinary: {Balance: big.NewInt(1)}}}
	blockchain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, noopConsensusEngine{}, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer blockchain.Stop()

	block := GenerateBadBlock(t, gspec.ToBlock(), noopConsensusEngine{}, types.Transactions{signRuleTx(t, config, key, 0, signCallData(0, common.Hash{1}))}, config)
	engine := &failingSignerSource{err: fmt.Errorf("%w", consensus.ErrGapSnapshotUnavailable)}
	processor := NewStateProcessor(config, blockchain, engine)
	statedb, err := blockchain.State()
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	_, _, _, err = processor.Process(block, statedb, nil, vm.Config{}, map[common.Address]*big.Int{})
	if !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
		t.Fatalf("err = %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
	}
	if !IsLocalInsertError(err) || classifyInsertErr(err).badBlock {
		t.Fatalf("err = %v: local = %v, badBlock = %v, want a local condition that is not a bad block", err, IsLocalInsertError(err), classifyInsertErr(err).badBlock)
	}
}

// TestProcessAppliesSignTxRulesAtExactForkBoundary verifies the exact height
// transition TIPSignTxRulesBlock-1 -> TIPSignTxRulesBlock across both Process
// and ProcessBlockNoValidator, including pre-TIPSigning pass-through.
func TestProcessAppliesSignTxRulesAtExactForkBoundary(t *testing.T) {
	t.Parallel()

	candidateKey, _ := crypto.GenerateKey()
	outsiderKey, _ := crypto.GenerateKey()
	candidate := crypto.PubkeyToAddress(candidateKey.PublicKey)

	newConfig := func(forkBlock, signingBlock *big.Int) *params.ChainConfig {
		cfg := params.TestChainConfig.Clone()
		cfg.TIPSigningBlock = signingBlock
		cfg.TIP2019Block = big.NewInt(0)
		cfg.TIPSignTxRulesBlock = forkBlock
		return cfg
	}

	signTxAt := func(cfg *params.ChainConfig, key *ecdsa.PrivateKey, nonce uint64, blockNum *big.Int, value *big.Int, data []byte) *types.Transaction {
		tx := types.NewTransaction(nonce, common.BlockSignersBinary, value, 200000, big.NewInt(0), data)
		signed, err := types.SignTx(tx, types.MakeSigner(cfg, blockNum), key)
		if err != nil {
			t.Fatalf("sign tx: %v", err)
		}
		return signed
	}

	violations := []struct {
		name string
		txs  func(cfg *params.ChainConfig, blockNum *big.Int) types.Transactions
		want error
	}{
		{"malformed data", func(cfg *params.ChainConfig, bn *big.Int) types.Transactions {
			return types.Transactions{signTxAt(cfg, candidateKey, 0, bn, big.NewInt(0), make([]byte, 100))}
		}, ErrSignTxData},
		{"non-zero value", func(cfg *params.ChainConfig, bn *big.Int) types.Transactions {
			return types.Transactions{signTxAt(cfg, candidateKey, 0, bn, big.NewInt(1), signCallData(0, common.Hash{1}))}
		}, ErrSignTxValue},
		{"non-merge signed block", func(cfg *params.ChainConfig, bn *big.Int) types.Transactions {
			return types.Transactions{signTxAt(cfg, candidateKey, 0, bn, big.NewInt(0), signCallData(1, common.Hash{1}))}
		}, ErrSignTxNotMergeBlock},
		{"future signed block", func(cfg *params.ChainConfig, bn *big.Int) types.Transactions {
			return types.Transactions{signTxAt(cfg, candidateKey, 0, bn, big.NewInt(0), signCallData(15, common.Hash{1}))}
		}, ErrSignTxFutureBlock},
		{"non-candidate sender", func(cfg *params.ChainConfig, bn *big.Int) types.Transactions {
			return types.Transactions{signTxAt(cfg, outsiderKey, 0, bn, big.NewInt(0), signCallData(0, common.Hash{1}))}
		}, ErrSignTxNotCandidate},
		{"duplicate sender", func(cfg *params.ChainConfig, bn *big.Int) types.Transactions {
			return types.Transactions{
				signTxAt(cfg, candidateKey, 0, bn, big.NewInt(0), signCallData(0, common.Hash{1})),
				signTxAt(cfg, candidateKey, 1, bn, big.NewInt(0), signCallData(0, common.Hash{2})),
			}
		}, ErrSignTxDuplicateSender},
	}

	// Fork at block 2: block 1 (fork-1) must accept all pre-fork txs, while
	// block 2 (fork) must reject every violation as a bad block (not local).
	for _, tc := range violations {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := newConfig(big.NewInt(2), big.NewInt(0))
			gspec := &Genesis{
				Config: cfg,
				Alloc: types.GenesisAlloc{
					common.BlockSignersBinary: {Balance: big.NewInt(1)},
					candidate:                 {Balance: big.NewInt(params.Ether)},
				},
			}
			db := rawdb.NewMemoryDatabase()
			faker := ethash.NewFaker()
			blockchain, err := NewBlockChain(db, nil, gspec, faker, vm.Config{})
			if err != nil {
				t.Fatalf("failed to create blockchain: %v", err)
			}
			defer blockchain.Stop()

			// Advance canonical chain to block 1 so block 2 has a valid parent in bc.
			blocks, _ := GenerateChain(cfg, gspec.ToBlock(), faker, db, 1, nil)
			if _, err := blockchain.InsertChain(blocks); err != nil {
				t.Fatalf("insert block 1: %v", err)
			}

			processor := NewStateProcessor(cfg, blockchain, &signerSourceEngine{signers: []common.Address{candidate}})

			// Block 1 (height == fork - 1): must pass both Process and ProcessBlockNoValidator.
			b1 := GenerateBadBlock(t, gspec.ToBlock(), noopConsensusEngine{}, tc.txs(cfg, big.NewInt(1)), cfg)
			statedb, err := blockchain.StateAt(gspec.ToBlock().Root())
			if err != nil {
				t.Fatalf("genesis state: %v", err)
			}
			if _, _, _, err = processor.Process(b1, statedb, nil, vm.Config{}, map[common.Address]*big.Int{}); err != nil {
				t.Fatalf("block 1 (fork-1) Process: err = %v, want nil", err)
			}
			statedb, _ = blockchain.StateAt(gspec.ToBlock().Root())
			if _, _, _, err = processor.ProcessBlockNoValidator(&CalculatedBlock{block: b1}, statedb, nil, vm.Config{}, map[common.Address]*big.Int{}); err != nil {
				t.Fatalf("block 1 (fork-1) ProcessBlockNoValidator: err = %v, want nil", err)
			}

			// Block 2 (height == fork): must fail with tc.want as a bad block on both paths.
			parent1 := blocks[0]
			b2 := GenerateBadBlock(t, parent1, noopConsensusEngine{}, tc.txs(cfg, big.NewInt(2)), cfg)
			statedb, err = blockchain.StateAt(parent1.Root())
			if err != nil {
				t.Fatalf("block 1 state: %v", err)
			}
			_, _, _, err = processor.Process(b2, statedb, nil, vm.Config{}, map[common.Address]*big.Int{})
			if !errors.Is(err, tc.want) {
				t.Fatalf("block 2 (fork) Process: err = %v, want %v", err, tc.want)
			}
			if IsLocalInsertError(err) || !classifyInsertErr(err).badBlock {
				t.Fatalf("block 2 (fork) Process: local=%v badBlock=%v, want bad block (not local)", IsLocalInsertError(err), classifyInsertErr(err).badBlock)
			}

			statedb, _ = blockchain.StateAt(parent1.Root())
			_, _, _, err = processor.ProcessBlockNoValidator(&CalculatedBlock{block: b2}, statedb, nil, vm.Config{}, map[common.Address]*big.Int{})
			if !errors.Is(err, tc.want) {
				t.Fatalf("block 2 (fork) ProcessBlockNoValidator: err = %v, want %v", err, tc.want)
			}
			if IsLocalInsertError(err) || !classifyInsertErr(err).badBlock {
				t.Fatalf("block 2 (fork) ProcessBlockNoValidator: local=%v badBlock=%v, want bad block", IsLocalInsertError(err), classifyInsertErr(err).badBlock)
			}
		})
	}

	// Pre-TIPSigning even when TIPSignTxRules is active: BlockSigners tx executes via EVM, not sign rules.
	t.Run("pre-TIPSigning bypasses sign rules", func(t *testing.T) {
		t.Parallel()
		cfg := params.XDCMainnetChainConfig.Clone()
		cfg.XDPoS = nil
		cfg.Ethash = new(params.EthashConfig)
		cfg.TIPSignTxRulesBlock = big.NewInt(1) // TIPSigningBlock is 3_000_000 > 1
		gspec := &Genesis{
			Config: cfg,
			Alloc: types.GenesisAlloc{
				common.BlockSignersBinary:    {Balance: big.NewInt(1)},
				outsiderKeyAddr(outsiderKey): {Balance: big.NewInt(params.Ether)},
			},
		}
		blockchain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, noopConsensusEngine{}, vm.Config{})
		if err != nil {
			t.Fatalf("failed to create blockchain: %v", err)
		}
		defer blockchain.Stop()

		tx := signTxAt(cfg, outsiderKey, 0, big.NewInt(1), big.NewInt(0), make([]byte, 100))
		block := GenerateBadBlock(t, gspec.ToBlock(), noopConsensusEngine{}, types.Transactions{tx}, cfg)
		processor := NewStateProcessor(cfg, blockchain, &signerSourceEngine{signers: []common.Address{candidate}})

		statedb, _ := blockchain.State()
		if _, _, _, err = processor.Process(block, statedb, nil, vm.Config{}, map[common.Address]*big.Int{}); err != nil {
			t.Fatalf("pre-TIPSigning Process: err = %v, want nil", err)
		}
	})
}

func outsiderKeyAddr(key *ecdsa.PrivateKey) common.Address {
	return crypto.PubkeyToAddress(key.PublicKey)
}

// TestProcessSignTxCandidateFailureClassification verifies that ALL candidate
// lookup failures (bare V1 DB errors, V2 unset-epoch config errors, missing
// ancestors, unavailable gap snapshots) are classified as local insert
// conditions (never bad blocks) while preserving errors.Is on the cause.
func TestProcessSignTxCandidateFailureClassification(t *testing.T) {
	t.Parallel()

	bareDBErr := errors.New("leveldb: I/O error")
	unsetEpochErr := errors.New("[getSnapshotForHeader] XDPoS.Epoch is unset, so no gap block backs number 1")
	unknownAncestorErr := fmt.Errorf("%w: ancestor 0", consensus.ErrUnknownAncestor)
	gapUnavailableErr := fmt.Errorf("%w: gap block 0", consensus.ErrGapSnapshotUnavailable)

	cases := []struct {
		name  string
		err   error
		cause error
	}{
		{"bare V1 storage error", bareDBErr, bareDBErr},
		{"V2 unset epoch error", unsetEpochErr, unsetEpochErr},
		{"missing ancestor error", unknownAncestorErr, consensus.ErrUnknownAncestor},
		{"gap snapshot unavailable", gapUnavailableErr, consensus.ErrGapSnapshotUnavailable},
	}

	key, _ := crypto.GenerateKey()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			config := params.TestChainConfig.Clone()
			config.TIPSignTxRulesBlock = big.NewInt(1)
			gspec := &Genesis{Config: config, Alloc: types.GenesisAlloc{common.BlockSignersBinary: {Balance: big.NewInt(1)}}}
			blockchain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, noopConsensusEngine{}, vm.Config{})
			if err != nil {
				t.Fatalf("failed to create blockchain: %v", err)
			}
			defer blockchain.Stop()

			block := GenerateBadBlock(t, gspec.ToBlock(), noopConsensusEngine{}, types.Transactions{
				signRuleTx(t, config, key, 0, signCallData(0, common.Hash{1})),
			}, config)
			processor := NewStateProcessor(config, blockchain, &failingSignerSource{err: tc.err})

			for _, path := range []string{"Process", "ProcessBlockNoValidator"} {
				statedb, err := blockchain.State()
				if err != nil {
					t.Fatalf("state: %v", err)
				}
				if path == "Process" {
					_, _, _, err = processor.Process(block, statedb, nil, vm.Config{}, map[common.Address]*big.Int{})
				} else {
					_, _, _, err = processor.ProcessBlockNoValidator(&CalculatedBlock{block: block}, statedb, nil, vm.Config{}, map[common.Address]*big.Int{})
				}
				if !errors.Is(err, tc.cause) {
					t.Fatalf("%s: err = %v, want cause %v", path, err, tc.cause)
				}
				if !IsLocalInsertError(err) {
					t.Fatalf("%s: err = %v, IsLocalInsertError = false, want true", path, err)
				}
				if cls := classifyInsertErr(err); cls.badBlock {
					t.Fatalf("%s: err = %v classified as badBlock=true, want local (badBlock=false)", path, err)
				}
			}
		})
	}
}

// TestSignTxRulesForBlockZeroNoUnderflow checks that building rules for block 0
// when TIPSignTxRules activates at genesis does not underflow uint64(0)-1 when
// looking up the parent header.
func TestSignTxRulesForBlockZeroNoUnderflow(t *testing.T) {
	t.Parallel()

	key, _ := crypto.GenerateKey()
	candidate := crypto.PubkeyToAddress(key.PublicKey)
	config := params.TestChainConfig.Clone()
	config.TIPSignTxRulesBlock = big.NewInt(0)
	gspec := &Genesis{Config: config}
	blockchain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, noopConsensusEngine{}, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer blockchain.Stop()

	rules := SignTxRulesFor(config, blockchain, &signerSourceEngine{signers: []common.Address{candidate}}, gspec.ToBlock().Header())
	if rules == nil {
		t.Fatal("SignTxRulesFor(block 0) returned nil when TIPSignTxRulesBlock=0")
	}
	// Block 0 has no parent; checking a sign tx must report a future block
	// (since signed >= 0) or local error cleanly without panicking or underflowing.
	err = rules.Check(signRuleTx(t, config, key, 0, signCallData(0, common.Hash{1})), candidate)
	if !errors.Is(err, ErrSignTxFutureBlock) {
		t.Fatalf("block 0 Check(signed=0) = %v, want %v", err, ErrSignTxFutureBlock)
	}
}

// stoppingSignerSource is a no-op engine that stops cBlock while it loads the
// candidate list, as a committed insertion does to a speculative calculation
// in flight, and then reports candidates as the candidate list.
type stoppingSignerSource struct {
	noopConsensusEngine
	cBlock     *CalculatedBlock
	candidates []common.Address
}

func (e *stoppingSignerSource) GetAuthorisedSignersFromSnapshot(consensus.ChainReader, *types.Header) ([]common.Address, error) {
	if e.cBlock != nil {
		e.cBlock.stop.Store(true)
	}
	return e.candidates, nil
}

// TestProcessBlockNoValidatorStopWinsOverSignTxVerdict checks that a
// calculation stopped during the sign transaction candidate lookup returns
// ErrStopPreparingBlock instead of the rule's verdict, so getResultBlock does
// not record a bad block for an abandoned calculation.
func TestProcessBlockNoValidatorStopWinsOverSignTxVerdict(t *testing.T) {
	t.Parallel()

	key, _ := crypto.GenerateKey()
	config := params.TestChainConfig.Clone()
	config.TIPSignTxRulesBlock = big.NewInt(1)
	gspec := &Genesis{Config: config, Alloc: types.GenesisAlloc{common.BlockSignersBinary: {Balance: big.NewInt(1)}}}
	blockchain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, noopConsensusEngine{}, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer blockchain.Stop()

	block := GenerateBadBlock(t, gspec.ToBlock(), noopConsensusEngine{}, types.Transactions{signRuleTx(t, config, key, 0, signCallData(0, common.Hash{1}))}, config)

	for _, stop := range []bool{false, true} {
		cBlock := &CalculatedBlock{block: block}
		engine := &stoppingSignerSource{}
		if stop {
			engine.cBlock = cBlock
		}
		processor := NewStateProcessor(config, blockchain, engine)
		statedb, err := blockchain.State()
		if err != nil {
			t.Fatalf("state: %v", err)
		}
		_, _, _, err = processor.ProcessBlockNoValidator(cBlock, statedb, nil, vm.Config{}, map[common.Address]*big.Int{})
		want := ErrSignTxNotCandidate
		if stop {
			want = ErrStopPreparingBlock
		}
		if !errors.Is(err, want) {
			t.Fatalf("stop=%v: err = %v, want %v", stop, err, want)
		}
	}
}

// TestProcessBlockNoValidatorStopWinsOverApplyAfterSignTxLookup checks that a
// calculation stopped during a candidate lookup that admits the sender returns
// ErrStopPreparingBlock before applying the transaction, so an apply error
// (here a nonce gap) is not recorded as a bad block for an abandoned
// calculation.
func TestProcessBlockNoValidatorStopWinsOverApplyAfterSignTxLookup(t *testing.T) {
	t.Parallel()

	key, _ := crypto.GenerateKey()
	sender := crypto.PubkeyToAddress(key.PublicKey)
	config := params.TestChainConfig.Clone()
	config.TIPSignTxRulesBlock = big.NewInt(1)
	gspec := &Genesis{Config: config, Alloc: types.GenesisAlloc{common.BlockSignersBinary: {Balance: big.NewInt(1)}}}
	blockchain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, noopConsensusEngine{}, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer blockchain.Stop()

	// The sender's state nonce is 0, so nonce 5 fails when the tx is applied.
	block := GenerateBadBlock(t, gspec.ToBlock(), noopConsensusEngine{}, types.Transactions{signRuleTx(t, config, key, 5, signCallData(0, common.Hash{1}))}, config)

	for _, stop := range []bool{false, true} {
		cBlock := &CalculatedBlock{block: block}
		engine := &stoppingSignerSource{candidates: []common.Address{sender}}
		if stop {
			engine.cBlock = cBlock
		}
		processor := NewStateProcessor(config, blockchain, engine)
		statedb, err := blockchain.State()
		if err != nil {
			t.Fatalf("state: %v", err)
		}
		_, _, _, err = processor.ProcessBlockNoValidator(cBlock, statedb, nil, vm.Config{}, map[common.Address]*big.Int{})
		want := ErrNonceTooHigh
		if stop {
			want = ErrStopPreparingBlock
		}
		if !errors.Is(err, want) {
			t.Fatalf("stop=%v: err = %v, want %v", stop, err, want)
		}
	}
}
