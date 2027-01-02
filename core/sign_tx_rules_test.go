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

package core_test

import (
	"errors"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/contracts"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// signTxRulesConfig has TIPSigning, TIP2019, and TIPSignTxRules active from
// genesis and a 900 block epoch, so the window is 1800 blocks.
func signTxRulesConfig() *params.ChainConfig {
	cfg := params.TestXDPoSMockChainConfig.Clone()
	cfg.TIPSigningBlock = big.NewInt(0)
	cfg.TIP2019Block = big.NewInt(0)
	cfg.TIPSignTxRulesBlock = big.NewInt(0)
	cfg.XDPoS.Epoch = 900
	return cfg
}

// signData is the call data of a sign(number, hash) call.
func signData(number uint64, hash common.Hash) []byte {
	return signDataBig(new(big.Int).SetUint64(number), hash)
}

// signDataBig is signData for a number that may not fit in uint64.
func signDataBig(number *big.Int, hash common.Hash) []byte {
	data := common.Hex2Bytes(common.HexSignMethod)
	data = append(data, common.LeftPadBytes(number.Bytes(), 32)...)
	return append(data, hash.Bytes()...)
}

func TestSignTxRulesFutureBlock(t *testing.T) {
	cfg := signTxRulesConfig()
	rules := core.NewSignTxRules(cfg, big.NewInt(2010), nil, nil, nil)
	for _, tt := range []struct {
		name   string
		signed int64
		want   error
	}{
		{"below the block", 1995, nil},
		{"the block itself", 2010, core.ErrSignTxFutureBlock},
		{"a later block", 2025, core.ErrSignTxFutureBlock},
	} {
		tx := contracts.CreateTxSign(big.NewInt(tt.signed), common.Hash{1}, 0, common.BlockSignersBinary)
		if err := rules.Check(tx, common.HexToAddress("0xa1")); !errors.Is(err, tt.want) || (tt.want == nil && err != nil) {
			t.Fatalf("%s: err = %v, want %v", tt.name, err, tt.want)
		}
	}
}

// staticSigners is a SignerSource with a fixed candidate list.
type staticSigners struct {
	signers []common.Address
	err     error
	calls   int
}

func (s *staticSigners) GetAuthorisedSignersFromSnapshot(consensus.ChainReader, *types.Header) ([]common.Address, error) {
	s.calls++
	return s.signers, s.err
}

func TestCheckSignTxFields(t *testing.T) {
	cfg := signTxRulesConfig()
	block := big.NewInt(2010)
	honest := contracts.CreateTxSign(big.NewInt(1995), common.HexToHash("0x01"), 7, common.BlockSignersBinary)
	legacy := func(to common.Address, value *big.Int, data []byte) *types.Transaction {
		return types.NewTransaction(0, to, value, 200000, big.NewInt(0), data)
	}
	tests := []struct {
		name string
		tx   *types.Transaction
		want error
	}{
		{"honest CreateTxSign", honest, nil},
		{"window edge, 1800 blocks back", legacy(common.BlockSignersBinary, big.NewInt(0), signData(210, common.Hash{1})), nil},
		{"not a sign transaction", legacy(common.HexToAddress("0x1234"), big.NewInt(5), []byte{1, 2, 3}), nil},
		{"access list tx", types.NewTx(&types.AccessListTx{ChainID: cfg.ChainID, To: &common.BlockSignersBinary, Gas: 200000, GasPrice: big.NewInt(0), Data: signData(1995, common.Hash{1})}), core.ErrSignTxType},
		{"dynamic fee tx", types.NewTx(&types.DynamicFeeTx{ChainID: cfg.ChainID, To: &common.BlockSignersBinary, Gas: 200000, GasFeeCap: big.NewInt(0), GasTipCap: big.NewInt(0), Data: signData(1995, common.Hash{1})}), core.ErrSignTxType},
		{"short data", legacy(common.BlockSignersBinary, big.NewInt(0), signData(1995, common.Hash{1})[:67]), core.ErrSignTxData},
		{"long data", legacy(common.BlockSignersBinary, big.NewInt(0), append(signData(1995, common.Hash{1}), 0)), core.ErrSignTxData},
		{"wrong selector", legacy(common.BlockSignersBinary, big.NewInt(0), append([]byte{1, 2, 3, 4}, signData(1995, common.Hash{1})[4:]...)), core.ErrSignTxData},
		{"value", legacy(common.BlockSignersBinary, big.NewInt(1), signData(1995, common.Hash{1})), core.ErrSignTxValue},
		// The pool's view of the next block can lag the block a node signs, so
		// the field rules leave "below the including block" to SignTxRules and
		// only cap the signed block at 14 blocks above the including block.
		{"signs the including block", legacy(common.BlockSignersBinary, big.NewInt(0), signData(2010, common.Hash{1})), nil},
		{"signs past the lookahead", legacy(common.BlockSignersBinary, big.NewInt(0), signData(2025, common.Hash{1})), core.ErrSignTxFutureBlock},
		{"signed number beyond uint64", legacy(common.BlockSignersBinary, big.NewInt(0), signDataBig(new(big.Int).Lsh(big.NewInt(1), 64), common.Hash{1})), core.ErrSignTxFutureBlock},
		{"not a merge block", legacy(common.BlockSignersBinary, big.NewInt(0), signData(1996, common.Hash{1})), core.ErrSignTxNotMergeBlock},
		{"out of window", legacy(common.BlockSignersBinary, big.NewInt(0), signData(195, common.Hash{1})), core.ErrSignTxOutOfWindow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := core.CheckSignTxFields(cfg, block, tt.tx)
			if !errors.Is(err, tt.want) || (tt.want == nil && err != nil) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			// Only a signed number beyond uint64 is out of range; a block past
			// the lookahead may still become valid as the head advances.
			if outOfRange := errors.Is(err, core.ErrSignTxBlockOutOfRange); outOfRange != (tt.name == "signed number beyond uint64") {
				t.Fatalf("errors.Is(err, ErrSignTxBlockOutOfRange) = %v for %q (err %v)", outOfRange, tt.name, err)
			}
		})
	}
}

// TestCheckSignTxFieldsLookahead pins the cap on how far ahead a sign
// transaction may sign: up to one merge range past the pool head, which is the
// block before the one the transaction is judged for.
func TestCheckSignTxFieldsLookahead(t *testing.T) {
	cfg := signTxRulesConfig()
	block := big.NewInt(2011) // the pool head is 2010
	// The cap is block + MergeSignRange - 1, which is a merge block here.
	limit := block.Int64() + common.MergeSignRange - 1
	tests := []struct {
		name   string
		signed int64
		want   error
	}{
		{"head + 15, the last allowed", limit, nil},
		// One past the cap is not a merge block either; the lookahead check
		// runs first, so the error pins the cap itself.
		{"one past the cap", limit + 1, core.ErrSignTxFutureBlock},
		{"head + 30, beyond the cap", limit + common.MergeSignRange, core.ErrSignTxFutureBlock},
		{"far future", 1_000_005, core.ErrSignTxFutureBlock},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tx := contracts.CreateTxSign(big.NewInt(tt.signed), common.Hash{1}, 0, common.BlockSignersBinary)
			err := core.CheckSignTxFields(cfg, block, tx)
			if !errors.Is(err, tt.want) || (tt.want == nil && err != nil) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestCheckSignTxFieldsBeforeTIPSigning(t *testing.T) {
	cfg := signTxRulesConfig()
	cfg.TIPSigningBlock = big.NewInt(5000)
	// Before TIPSigning a BlockSigners transaction runs in the EVM and is not
	// a sign transaction, so the rules do not apply.
	tx := types.NewTransaction(0, common.BlockSignersBinary, big.NewInt(1), 200000, big.NewInt(0), []byte{1})
	if err := core.CheckSignTxFields(cfg, big.NewInt(2000), tx); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}

func TestCheckSignTxFieldsBeforeTIP2019(t *testing.T) {
	cfg := signTxRulesConfig()
	cfg.TIP2019Block = big.NewInt(5000)
	// Before TIP2019 every block is signed, not only merge blocks.
	tx := types.NewTransaction(0, common.BlockSignersBinary, big.NewInt(0), 200000, big.NewInt(0), signData(1996, common.Hash{1}))
	if err := core.CheckSignTxFields(cfg, big.NewInt(2000), tx); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}

func TestSignTxRulesSenderAndDuplicates(t *testing.T) {
	cfg := signTxRulesConfig()
	alice, bob, mallory := common.HexToAddress("0xa1"), common.HexToAddress("0xb0"), common.HexToAddress("0xbad")
	source := &staticSigners{signers: []common.Address{alice, bob}}
	rules := core.NewSignTxRules(cfg, big.NewInt(2000), source, nil, &types.Header{Number: big.NewInt(1999)})

	sign := func(nonce uint64, number uint64) *types.Transaction {
		return contracts.CreateTxSign(new(big.Int).SetUint64(number), common.Hash{byte(number)}, nonce, common.BlockSignersBinary)
	}
	other := types.NewTransaction(0, common.HexToAddress("0x1234"), big.NewInt(1), 21000, big.NewInt(1), nil)

	// A regular transaction neither loads the candidates nor counts.
	if err := rules.Check(other, mallory); err != nil {
		t.Fatalf("regular tx: %v", err)
	}
	rules.Record(other, mallory)
	if source.calls != 0 {
		t.Fatalf("candidates loaded for a block without sign transactions")
	}
	if err := rules.Check(sign(0, 1995), mallory); !errors.Is(err, core.ErrSignTxNotCandidate) {
		t.Fatalf("non-candidate: err = %v, want %v", err, core.ErrSignTxNotCandidate)
	}
	first := sign(0, 1995)
	if err := rules.Check(first, alice); err != nil {
		t.Fatalf("first from alice: %v", err)
	}
	// Check alone does not count: the same transaction still passes.
	if err := rules.Check(sign(1, 1980), alice); err != nil {
		t.Fatalf("unrecorded second from alice: %v", err)
	}
	rules.Record(first, alice)
	if err := rules.Check(sign(1, 1980), alice); !errors.Is(err, core.ErrSignTxDuplicateSender) {
		t.Fatalf("second from alice: err = %v, want %v", err, core.ErrSignTxDuplicateSender)
	}
	if err := rules.Check(sign(0, 1995), bob); err != nil {
		t.Fatalf("first from bob: %v", err)
	}
	if err := rules.Check(types.NewTransaction(0, common.BlockSignersBinary, big.NewInt(0), 0, big.NewInt(0), []byte{1}), bob); !errors.Is(err, core.ErrSignTxData) {
		t.Fatalf("field rules not applied: err = %v", err)
	}
	if source.calls != 1 {
		t.Fatalf("candidates loaded %d times, want 1", source.calls)
	}
}

func TestSignTxRulesCandidateLoadError(t *testing.T) {
	cfg := signTxRulesConfig()
	loadErr := errors.New("snapshot unavailable")
	rules := core.NewSignTxRules(cfg, big.NewInt(2000), &staticSigners{err: loadErr}, nil, &types.Header{Number: big.NewInt(1999)})
	if err := rules.Check(contracts.CreateTxSign(big.NewInt(1995), common.Hash{1}, 0, common.BlockSignersBinary), common.HexToAddress("0xa1")); !errors.Is(err, loadErr) {
		t.Fatalf("err = %v, want %v", err, loadErr)
	}
}

func TestSignTxRulesWithoutSignerSource(t *testing.T) {
	cfg := signTxRulesConfig()
	if core.SignerSourceOf(nil) != nil {
		t.Fatalf("SignerSourceOf(nil) is not nil")
	}
	rules := core.NewSignTxRules(cfg, big.NewInt(2000), nil, nil, nil)
	if err := rules.Check(contracts.CreateTxSign(big.NewInt(1995), common.Hash{1}, 0, common.BlockSignersBinary), common.HexToAddress("0xa1")); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}

func TestCheckSignTxFieldsForkBoundary(t *testing.T) {
	t.Parallel()

	legacy := func(value *big.Int, data []byte) *types.Transaction {
		return types.NewTransaction(0, common.BlockSignersBinary, value, 200000, big.NewInt(0), data)
	}
	invalidCases := []struct {
		name string
		tx   func(chainID *big.Int) *types.Transaction
		want error
	}{
		{"typed tx", func(chainID *big.Int) *types.Transaction {
			return types.NewTx(&types.DynamicFeeTx{
				ChainID: chainID, To: &common.BlockSignersBinary, Gas: 200000,
				GasFeeCap: big.NewInt(0), GasTipCap: big.NewInt(0), Data: signData(1995, common.Hash{1}),
			})
		}, core.ErrSignTxType},
		{"malformed data", func(*big.Int) *types.Transaction { return legacy(big.NewInt(0), make([]byte, 100)) }, core.ErrSignTxData},
		{"non-zero value", func(*big.Int) *types.Transaction { return legacy(big.NewInt(1), signData(1995, common.Hash{1})) }, core.ErrSignTxValue},
		{"future past lookahead", func(*big.Int) *types.Transaction { return legacy(big.NewInt(0), signData(2040, common.Hash{1})) }, core.ErrSignTxFutureBlock},
		{"non-merge block", func(*big.Int) *types.Transaction { return legacy(big.NewInt(0), signData(1996, common.Hash{1})) }, core.ErrSignTxNotMergeBlock},
		{"out of window", func(*big.Int) *types.Transaction { return legacy(big.NewInt(0), signData(195, common.Hash{1})) }, core.ErrSignTxOutOfWindow},
	}

	// Nil guards must never panic or reject.
	cfg := signTxRulesConfig()
	sampleTx := legacy(big.NewInt(0), make([]byte, 100))
	if err := core.CheckSignTxFields(nil, big.NewInt(2010), sampleTx); err != nil {
		t.Fatalf("nil config: err = %v, want nil", err)
	}
	if err := core.CheckSignTxFields(cfg, nil, sampleTx); err != nil {
		t.Fatalf("nil number: err = %v, want nil", err)
	}
	if err := core.CheckSignTxFields(cfg, big.NewInt(2010), nil); err != nil {
		t.Fatalf("nil tx: err = %v, want nil", err)
	}

	for _, stage := range []struct {
		name      string
		forkBlock *big.Int
		block     int64
		enforced  bool
	}{
		{"nil fork", nil, 2010, false},
		{"fork minus one", big.NewInt(2010), 2009, false},
		{"exact fork block", big.NewInt(2010), 2010, true},
		{"post-fork", big.NewInt(2010), 2011, true},
	} {
		t.Run(stage.name, func(t *testing.T) {
			t.Parallel()
			c := signTxRulesConfig()
			c.TIPSignTxRulesBlock = stage.forkBlock
			for _, tc := range invalidCases {
				err := core.CheckSignTxFields(c, big.NewInt(stage.block), tc.tx(c.ChainID))
				if stage.enforced {
					if !errors.Is(err, tc.want) {
						t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
					}
				} else if err != nil {
					t.Errorf("%s: pre-fork err = %v, want nil", tc.name, err)
				}
			}
		})
	}
}

func TestNewSignTxRulesForkBoundaryAndGuards(t *testing.T) {
	t.Parallel()

	alice := common.HexToAddress("0xa1")
	mallory := common.HexToAddress("0xbad")
	parent := &types.Header{Number: big.NewInt(2009)}
	malformed := types.NewTransaction(0, common.BlockSignersBinary, big.NewInt(1), 200000, big.NewInt(0), make([]byte, 100))

	// Nil config / nil number / nil fork / fork-1 all yield nil rules.
	unsetCfg := signTxRulesConfig()
	unsetCfg.TIPSignTxRulesBlock = nil
	forkCfg := signTxRulesConfig()
	forkCfg.TIPSignTxRulesBlock = big.NewInt(2010)

	for _, tc := range []struct {
		name   string
		cfg    *params.ChainConfig
		number *big.Int
	}{
		{"nil config", nil, big.NewInt(2010)},
		{"nil number", forkCfg, nil},
		{"unset fork", unsetCfg, big.NewInt(2010)},
		{"fork minus one", forkCfg, big.NewInt(2009)},
	} {
		source := &staticSigners{signers: []common.Address{alice}}
		rules := core.NewSignTxRules(tc.cfg, tc.number, source, nil, parent)
		if rules != nil {
			t.Fatalf("%s: NewSignTxRules returned non-nil pre-fork", tc.name)
		}
		if err := rules.Check(malformed, mallory); err != nil {
			t.Fatalf("%s: nil SignTxRules.Check = %v, want nil", tc.name, err)
		}
		rules.Record(malformed, mallory)
		if source.calls != 0 {
			t.Fatalf("%s: candidate source called %d times pre-fork, want 0", tc.name, source.calls)
		}
	}

	// Post-TIPSignTxRules but pre-TIPSigning: BlockSigners txs do not take the
	// sign route, so rules must pass them through without loading candidates.
	preSigningCfg := signTxRulesConfig()
	preSigningCfg.TIPSignTxRulesBlock = big.NewInt(2010)
	preSigningCfg.TIPSigningBlock = big.NewInt(2020)
	source := &staticSigners{signers: []common.Address{alice}}
	preSigningRules := core.NewSignTxRules(preSigningCfg, big.NewInt(2010), source, nil, parent)
	if preSigningRules == nil {
		t.Fatal("expected non-nil rules at TIPSignTxRulesBlock")
	}
	if err := preSigningRules.Check(malformed, mallory); err != nil {
		t.Fatalf("pre-TIPSigning Check = %v, want nil", err)
	}
	preSigningRules.Record(malformed, mallory)
	if source.calls != 0 {
		t.Fatalf("pre-TIPSigning loaded candidates %d times, want 0", source.calls)
	}

	// At exact TIPSignTxRulesBlock with TIPSigning active, rules enforce.
	atFork := core.NewSignTxRules(forkCfg, big.NewInt(2010), source, nil, parent)
	if atFork == nil {
		t.Fatal("expected non-nil rules at TIPSignTxRulesBlock")
	}
	if err := atFork.Check(malformed, mallory); !errors.Is(err, core.ErrSignTxData) {
		t.Fatalf("at fork malformed Check = %v, want %v", err, core.ErrSignTxData)
	}
}

// TestCheckSignTxFieldsTIP2019KeyedOnSignedBlock verifies that the merge-block
// requirement (signed % MergeSignRange == 0) is gated on IsTIP2019(signed)
// rather than IsTIP2019(includingBlock), matching miner, backend, and hooks.
func TestCheckSignTxFieldsTIP2019KeyedOnSignedBlock(t *testing.T) {
	t.Parallel()

	cfg := signTxRulesConfig()
	cfg.TIP2019Block = big.NewInt(2000) // 2000 % 15 == 5 (not a merge block)

	tests := []struct {
		name        string
		including   int64
		signed      int64
		wantFields  error
		wantInBlock error
	}{
		{
			name:        "post-TIP2019 block signing pre-TIP2019 non-merge block is accepted",
			including:   2010,
			signed:      1999,
			wantFields:  nil,
			wantInBlock: nil,
		},
		{
			name:        "post-TIP2019 block signing exact TIP2019 non-merge block is rejected",
			including:   2010,
			signed:      2000,
			wantFields:  core.ErrSignTxNotMergeBlock,
			wantInBlock: core.ErrSignTxNotMergeBlock,
		},
		{
			name:        "post-TIP2019 block signing post-TIP2019 non-merge block is rejected",
			including:   2010,
			signed:      2001,
			wantFields:  core.ErrSignTxNotMergeBlock,
			wantInBlock: core.ErrSignTxNotMergeBlock,
		},
		{
			name:        "post-TIP2019 block signing post-TIP2019 merge block is accepted",
			including:   2025,
			signed:      2010,
			wantFields:  nil,
			wantInBlock: nil,
		},
		{
			name:        "pre-TIP2019 pool lookahead signing post-TIP2019 non-merge block is rejected",
			including:   1995, // lookahead cap is 1995 + 14 = 2009
			signed:      2000,
			wantFields:  core.ErrSignTxNotMergeBlock,
			wantInBlock: core.ErrSignTxNotMergeBlock,
		},
		{
			name:        "pre-TIP2019 pool lookahead signing pre-TIP2019 non-merge block is accepted",
			including:   1995,
			signed:      1999,
			wantFields:  nil,
			wantInBlock: core.ErrSignTxFutureBlock,
		},
		{
			name:        "pre-TIP2019 pool lookahead signing post-TIP2019 merge block is accepted",
			including:   1996, // lookahead cap is 1996 + 14 = 2010
			signed:      2010,
			wantFields:  nil,
			wantInBlock: core.ErrSignTxFutureBlock,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tx := contracts.CreateTxSign(big.NewInt(tt.signed), common.Hash{1}, 0, common.BlockSignersBinary)
			if err := core.CheckSignTxFields(cfg, big.NewInt(tt.including), tx); !errors.Is(err, tt.wantFields) || (tt.wantFields == nil && err != nil) {
				t.Fatalf("CheckSignTxFields = %v, want %v", err, tt.wantFields)
			}
			rules := core.NewSignTxRules(cfg, big.NewInt(tt.including), nil, nil, nil)
			if err := rules.Check(tx, common.HexToAddress("0xa1")); !errors.Is(err, tt.wantInBlock) || (tt.wantInBlock == nil && err != nil) {
				t.Fatalf("SignTxRules.Check = %v, want %v", err, tt.wantInBlock)
			}
		})
	}
}

// TestSignTxRulesCandidateLoadErrorMemoized checks that a candidate load error
// is classified as a local insert condition, preserves the underlying cause,
// and is memoized so repeated Check calls in the same block do not re-walk.
func TestSignTxRulesCandidateLoadErrorMemoized(t *testing.T) {
	t.Parallel()

	cfg := signTxRulesConfig()
	loadErr := errors.New("leveldb: I/O error")
	source := &staticSigners{err: loadErr}
	rules := core.NewSignTxRules(cfg, big.NewInt(2000), source, nil, &types.Header{Number: big.NewInt(1999)})

	for i := range 3 {
		tx := contracts.CreateTxSign(big.NewInt(1995), common.Hash{byte(i + 1)}, uint64(i), common.BlockSignersBinary)
		err := rules.Check(tx, common.Address{byte(i + 1)})
		if !errors.Is(err, loadErr) {
			t.Fatalf("call %d: err = %v, want cause %v", i, err, loadErr)
		}
		if !core.IsLocalInsertError(err) {
			t.Fatalf("call %d: err = %v, want local insert error", i, err)
		}
	}
	if source.calls != 1 {
		t.Fatalf("GetAuthorisedSignersFromSnapshot called %d times, want 1 (memoized)", source.calls)
	}
}

// flakySigners is a SignerSource whose candidate list fails to load until
// healed.
type flakySigners struct {
	signers []common.Address
	err     error
	calls   int
}

func (s *flakySigners) GetAuthorisedSignersFromSnapshot(consensus.ChainReader, *types.Header) ([]common.Address, error) {
	s.calls++
	if s.err != nil {
		return nil, s.err
	}
	return s.signers, nil
}

// TestSignTxRulesRetryCandidates checks that RetryCandidates drops a cached
// lookup error so a later Check reloads the candidates, while it keeps a
// loaded candidate set and the senders already recorded.
func TestSignTxRulesRetryCandidates(t *testing.T) {
	t.Parallel()

	// A nil SignTxRules (before TIPSignTxRules) accepts the call.
	var none *core.SignTxRules
	none.RetryCandidates()

	cfg := signTxRulesConfig()
	a, b := common.HexToAddress("0xa1"), common.HexToAddress("0xb2")
	loadErr := errors.New("snapshot unavailable")
	source := &flakySigners{signers: []common.Address{a, b}, err: loadErr}
	rules := core.NewSignTxRules(cfg, big.NewInt(2000), source, nil, &types.Header{Number: big.NewInt(1999)})

	txA := contracts.CreateTxSign(big.NewInt(1995), common.Hash{1}, 0, common.BlockSignersBinary)
	txB := contracts.CreateTxSign(big.NewInt(1995), common.Hash{2}, 0, common.BlockSignersBinary)
	if err := rules.Check(txA, a); !errors.Is(err, loadErr) {
		t.Fatalf("err = %v, want %v", err, loadErr)
	}
	// Without a retry the error stays cached for the block.
	if err := rules.Check(txA, a); !errors.Is(err, loadErr) || source.calls != 1 {
		t.Fatalf("err = %v, calls = %d, want cached %v after 1 call", err, source.calls, loadErr)
	}

	// The snapshot heals and the next batch retries.
	source.err = nil
	rules.RetryCandidates()
	if err := rules.Check(txA, a); err != nil {
		t.Fatalf("after retry: err = %v, want nil", err)
	}
	if source.calls != 2 {
		t.Fatalf("calls = %d, want 2", source.calls)
	}
	rules.Record(txA, a)

	// A retry after a successful load keeps the candidates and the recorded
	// senders.
	rules.RetryCandidates()
	if err := rules.Check(txA, a); !errors.Is(err, core.ErrSignTxDuplicateSender) {
		t.Fatalf("err = %v, want %v", err, core.ErrSignTxDuplicateSender)
	}
	if err := rules.Check(txB, b); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if source.calls != 2 {
		t.Fatalf("calls = %d, want 2 (successful load kept)", source.calls)
	}
}
