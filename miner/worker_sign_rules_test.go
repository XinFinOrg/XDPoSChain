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

package miner

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"log/slog"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/txpool"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/trie"
	"github.com/holiman/uint256"
)

// signerSourceFaker is the ethash faker with a fixed candidate list.
type signerSourceFaker struct {
	consensus.Engine
	signers []common.Address
	err     error
	calls   int
}

func (e *signerSourceFaker) GetAuthorisedSignersFromSnapshot(consensus.ChainReader, *types.Header) ([]common.Address, error) {
	e.calls++
	if e.err != nil {
		return nil, e.err
	}
	return e.signers, nil
}

// signRulesFixture is a worker on top of a genesis-only chain whose engine
// reports two candidates, A and B. C is not a candidate and D only pays.
type signRulesFixture struct {
	t      *testing.T
	config *params.ChainConfig
	engine *signerSourceFaker
	chain  *core.BlockChain
	worker *worker
	parent *types.Block

	keyA, keyB, keyC, keyD *ecdsa.PrivateKey
	candidateA, candidateB common.Address
	outsider, payer        common.Address
}

// newSignRulesFixture builds the fixture with TIPSigning and TIP2019 active
// and TIPSignTxRules at forkBlock, nil for not scheduled.
func newSignRulesFixture(t *testing.T, forkBlock *big.Int) *signRulesFixture {
	t.Helper()
	newKey := func() (*ecdsa.PrivateKey, common.Address) {
		key, err := crypto.GenerateKey()
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		return key, crypto.PubkeyToAddress(key.PublicKey)
	}
	f := &signRulesFixture{t: t}
	f.keyA, f.candidateA = newKey()
	f.keyB, f.candidateB = newKey()
	f.keyC, f.outsider = newKey()
	f.keyD, f.payer = newKey()

	f.config = &params.ChainConfig{
		ChainID:                big.NewInt(1338),
		HomesteadBlock:         new(big.Int),
		TIP2019Block:           new(big.Int),
		TIPSigningBlock:        new(big.Int),
		TIPXDCXBlock:           big.NewInt(0),
		TIPTRC21FeeBlock:       big.NewInt(0),
		Gas50xBlock:            big.NewInt(0),
		TIPSignTxRulesBlock:    forkBlock,
		TRC21IssuerSMC:         params.TestnetChainConfig.TRC21IssuerSMC,
		XDCXListingSMC:         params.TestnetChainConfig.XDCXListingSMC,
		RelayerRegistrationSMC: params.TestnetChainConfig.RelayerRegistrationSMC,
		LendingRegistrationSMC: params.TestnetChainConfig.LendingRegistrationSMC,
		Ethash:                 new(params.EthashConfig),
	}
	genesis := &core.Genesis{
		Config:     f.config,
		Alloc:      types.GenesisAlloc{f.payer: {Balance: big.NewInt(params.Ether)}},
		Difficulty: big.NewInt(1),
		GasLimit:   params.XDCGenesisGasLimit,
	}
	f.engine = &signerSourceFaker{Engine: ethash.NewFaker(), signers: []common.Address{f.candidateA, f.candidateB}}
	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, genesis, f.engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	t.Cleanup(chain.Stop)
	f.chain = chain

	f.parent = chain.GetBlockByNumber(0)
	header := &types.Header{
		ParentHash: f.parent.Hash(),
		Difficulty: big.NewInt(1),
		Number:     big.NewInt(1),
		Time:       f.parent.Time() + 1,
		GasLimit:   params.XDCGenesisGasLimit,
	}
	f.worker = &worker{
		config:      &Config{GasCeil: params.XDCGenesisGasLimit, GasPrice: big.NewInt(1)},
		chainConfig: f.config,
		engine:      f.engine,
		chain:       chain,
	}
	if err := f.worker.makeCurrent(f.parent, header); err != nil {
		t.Fatalf("failed to create current work: %v", err)
	}
	return f
}

// sign signs tx with key.
func (f *signRulesFixture) sign(key *ecdsa.PrivateKey, tx *types.Transaction) *types.Transaction {
	signed, err := types.SignTx(tx, types.HomesteadSigner{}, key)
	if err != nil {
		f.t.Fatalf("sign tx: %v", err)
	}
	return signed
}

// signTx is a sign transaction from key at nonce with the given call data.
func (f *signRulesFixture) signTx(key *ecdsa.PrivateKey, nonce uint64, data []byte) *types.Transaction {
	return f.sign(key, types.NewTransaction(nonce, common.BlockSignersBinary, new(big.Int), 200000, new(big.Int), data))
}

// commit offers txs, keyed by sender, to the current work in one
// commitTransactions call.
func (f *signRulesFixture) commit(txs map[common.Address][]*types.Transaction) {
	lazy := make(map[common.Address][]*txpool.LazyTransaction, len(txs))
	for from, list := range txs {
		for _, tx := range list {
			fee := uint256.MustFromBig(tx.GasPrice())
			lazy[from] = append(lazy[from], &txpool.LazyTransaction{Hash: tx.Hash(), Tx: tx, Time: time.Now(), GasFeeCap: fee, GasTipCap: fee, Gas: tx.Gas()})
		}
	}
	set, specialTxs := newTransactionsByPriceAndNonce(f.worker.current.signer, lazy, nil, nil, f.config, f.worker.current.header.Number)
	f.worker.current.commitTransactions(new(event.TypeMux), map[common.Address]*big.Int{}, set, specialTxs, f.chain, &event.Feed{})
}

// committed reports which transactions the current work holds.
func (f *signRulesFixture) committed() map[common.Hash]bool {
	committed := make(map[common.Hash]bool)
	for _, tx := range f.worker.current.txs {
		committed[tx.Hash()] = true
	}
	return committed
}

// TestWorkerCommitTransactionsAppliesSignTxRules checks that the miner packs
// only sign transactions that pass the sign transaction rules, at most one per
// signer, once TIPSignTxRules is active, while other transactions are packed
// as usual.
func TestWorkerCommitTransactionsAppliesSignTxRules(t *testing.T) {
	f := newSignRulesFixture(t, big.NewInt(1))

	// Block 1 can only sign block 0.
	honestA := f.signTx(f.keyA, 0, signTxData(0))
	secondA := f.signTx(f.keyA, 1, signTxData(0))
	malformedB := f.signTx(f.keyB, 0, make([]byte, 100))
	outsiderC := f.signTx(f.keyC, 0, signTxData(0))
	transfer := f.sign(f.keyD, types.NewTransaction(0, common.HexToAddress("0xaa"), big.NewInt(1), params.TxGas, big.NewInt(1), nil))

	f.commit(map[common.Address][]*types.Transaction{
		f.candidateA: {honestA, secondA},
		f.candidateB: {malformedB},
		f.outsider:   {outsiderC},
		f.payer:      {transfer},
	})

	committed := f.committed()
	for _, want := range []struct {
		name string
		tx   *types.Transaction
		in   bool
	}{
		{"honest sign tx", honestA, true},
		{"second sign tx from the same signer", secondA, false},
		{"malformed sign tx", malformedB, false},
		{"sign tx from a non-candidate", outsiderC, false},
		{"regular transfer", transfer, true},
	} {
		if committed[want.tx.Hash()] != want.in {
			t.Errorf("%s: committed = %v, want %v", want.name, committed[want.tx.Hash()], want.in)
		}
	}
	if len(f.worker.current.txs) != 2 {
		t.Fatalf("committed %d transactions, want 2", len(f.worker.current.txs))
	}
}

// TestWorkerSignTxRulesSpanCommitCalls checks that the one sign transaction
// per sender rule holds across commitTransactions calls on the same work, as
// in the non-mining path that adds new pool transactions to the pending block.
func TestWorkerSignTxRulesSpanCommitCalls(t *testing.T) {
	f := newSignRulesFixture(t, big.NewInt(1))

	first := f.signTx(f.keyA, 0, signTxData(0))
	second := f.signTx(f.keyA, 1, signTxData(0))
	f.commit(map[common.Address][]*types.Transaction{f.candidateA: {first}})
	f.commit(map[common.Address][]*types.Transaction{f.candidateA: {second}})

	committed := f.committed()
	if !committed[first.Hash()] {
		t.Fatalf("first sign tx not committed")
	}
	if committed[second.Hash()] {
		t.Fatalf("second sign tx from the same sender committed in a later call")
	}
}

// TestWorkerBlockPassesProcessAfterFork builds a block with the worker while
// TIPSignTxRules is active and runs it through block processing: a block the
// miner builds must pass the rules consensus applies.
func TestWorkerBlockPassesProcessAfterFork(t *testing.T) {
	f := newSignRulesFixture(t, big.NewInt(1))

	honestA := f.signTx(f.keyA, 0, signTxData(0))
	f.commit(map[common.Address][]*types.Transaction{
		f.candidateA: {honestA, f.signTx(f.keyA, 1, signTxData(0))},
		f.candidateB: {f.signTx(f.keyB, 0, make([]byte, 100))},
		f.outsider:   {f.signTx(f.keyC, 0, signTxData(0))},
		f.payer:      {f.sign(f.keyD, types.NewTransaction(0, common.HexToAddress("0xaa"), big.NewInt(1), params.TxGas, big.NewInt(1), nil))},
	})
	work := f.worker.current
	if len(work.txs) != 2 || !f.committed()[honestA.Hash()] {
		t.Fatalf("committed %d transactions, want the honest sign tx and the transfer", len(work.txs))
	}

	block := types.NewBlock(work.header, &types.Body{Transactions: work.txs}, work.receipts, trie.NewStackTrie(nil))
	statedb, err := f.chain.StateAt(f.parent.Root())
	if err != nil {
		t.Fatalf("parent state: %v", err)
	}
	processor := core.NewStateProcessor(f.config, f.chain, f.engine)
	if _, _, _, err := processor.Process(block, statedb, nil, vm.Config{}, map[common.Address]*big.Int{}); err != nil {
		t.Fatalf("Process rejected the block the miner built: %v", err)
	}
}

// signTxData is a sign(number, hash) call.
func signTxData(number uint64) []byte {
	data := common.Hex2Bytes(common.HexSignMethod)
	data = append(data, common.LeftPadBytes(new(big.Int).SetUint64(number).Bytes(), 32)...)
	return append(data, common.Hash{1}.Bytes()...)
}

type minerLogEntry struct {
	level slog.Level
	msg   string
}

type minerLogCapture struct {
	mu      sync.Mutex
	entries []minerLogEntry
}

func (c *minerLogCapture) Enabled(context.Context, slog.Level) bool { return true }
func (c *minerLogCapture) Handle(_ context.Context, r slog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = append(c.entries, minerLogEntry{level: r.Level, msg: r.Message})
	return nil
}
func (c *minerLogCapture) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *minerLogCapture) WithGroup(string) slog.Handler      { return c }

func (c *minerLogCapture) count(level slog.Level, substr string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, e := range c.entries {
		if e.level == level && strings.Contains(e.msg, substr) {
			n++
		}
	}
	return n
}

func captureMinerLogs(t *testing.T) *minerLogCapture {
	t.Helper()
	prev := log.Root()
	c := &minerLogCapture{}
	log.SetDefault(log.NewLogger(c))
	t.Cleanup(func() { log.SetDefault(prev) })
	return c
}

// TestWorkerPreForkPreservesLegacySignTxHandling verifies that when
// TIPSignTxRules is nil or strictly above header.Number (height == fork - 1),
// the worker leaves work.signRules nil and preserves pre-fork BlockSigners
// behavior (packing 100-byte data, non-candidate, and duplicate-sender sign txs
// while still skipping <68-byte and future-block txs).
func TestWorkerPreForkPreservesLegacySignTxHandling(t *testing.T) {
	for _, tc := range []struct {
		name      string
		forkBlock *big.Int
	}{
		{"nil TIPSignTxRulesBlock", nil},
		{"fork minus one", big.NewInt(2)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSignRulesFixture(t, tc.forkBlock)
			if f.worker.current.signRules != nil {
				t.Fatalf("expected nil work.signRules pre-fork, got non-nil")
			}

			honestA := f.signTx(f.keyA, 0, signTxData(0))
			secondA := f.signTx(f.keyA, 1, signTxData(0))
			malformed100B := f.signTx(f.keyB, 0, make([]byte, 100)) // len >= 68, blkNumber == 0 < 1
			outsiderC := f.signTx(f.keyC, 0, signTxData(0))
			shortData := f.signTx(f.keyB, 1, make([]byte, 67)) // len < 68 -> legacy skip
			futureSign := f.signTx(f.keyC, 1, signTxData(1))   // blkNumber == 1 >= 1 -> legacy skip
			transfer := f.sign(f.keyD, types.NewTransaction(0, common.HexToAddress("0xaa"), big.NewInt(1), params.TxGas, big.NewInt(1), nil))

			f.commit(map[common.Address][]*types.Transaction{
				f.candidateA: {honestA, secondA},
				f.candidateB: {malformed100B, shortData},
				f.outsider:   {outsiderC, futureSign},
				f.payer:      {transfer},
			})

			committed := f.committed()
			for _, want := range []struct {
				name string
				tx   *types.Transaction
				in   bool
			}{
				{"honest sign tx", honestA, true},
				{"second sign tx from same sender (pre-fork allowed)", secondA, true},
				{"100-byte sign tx (pre-fork allowed)", malformed100B, true},
				{"non-candidate sign tx (pre-fork allowed)", outsiderC, true},
				{"short <68-byte sign tx (legacy skipped)", shortData, false},
				{"future block sign tx (legacy skipped)", futureSign, false},
				{"regular transfer", transfer, true},
			} {
				if committed[want.tx.Hash()] != want.in {
					t.Errorf("%s: committed = %v, want %v", want.name, committed[want.tx.Hash()], want.in)
				}
			}
			if f.engine.calls != 0 {
				t.Fatalf("candidate lookup called %d times pre-fork, want 0", f.engine.calls)
			}
		})
	}
}

// TestWorkerPostForkLocalSnapshotFailureLogsWarnAndPacksRegularTxs checks that
// when candidate lookup fails post-fork in the miner, sign txs are skipped
// cleanly, a Warn log is emitted once per commitTransactions call (not silent
// Trace and not N× spam), candidate lookup is memoized to 1 call, and regular
// and non-sign special transactions are still packed without starving the block.
func TestWorkerPostForkLocalSnapshotFailureLogsWarnAndPacksRegularTxs(t *testing.T) {
	logs := captureMinerLogs(t)
	f := newSignRulesFixture(t, big.NewInt(1))
	f.engine.err = errors.New("leveldb: I/O error")

	signA := f.signTx(f.keyA, 0, signTxData(0))
	signB := f.signTx(f.keyB, 0, signTxData(0))
	signC := f.signTx(f.keyC, 0, signTxData(0))
	secretData := append(common.Hex2Bytes(common.HexSetSecret), make([]byte, 96)...)
	randomizeTx := f.sign(f.keyD, types.NewTransaction(0, common.RandomizeSMCBinary, new(big.Int), 200000, new(big.Int), secretData))
	transfer := f.sign(f.keyD, types.NewTransaction(1, common.HexToAddress("0xaa"), big.NewInt(1), params.TxGas, big.NewInt(1), nil))

	f.commit(map[common.Address][]*types.Transaction{
		f.candidateA: {signA},
		f.candidateB: {signB},
		f.outsider:   {signC},
		f.payer:      {randomizeTx, transfer},
	})

	committed := f.committed()
	if committed[signA.Hash()] || committed[signB.Hash()] || committed[signC.Hash()] {
		t.Fatalf("sign transactions must be skipped when candidate snapshot lookup fails")
	}
	if !committed[randomizeTx.Hash()] || !committed[transfer.Hash()] || len(f.worker.current.txs) != 2 {
		t.Fatalf("non-sign special tx and regular transfer must still be packed; got %d committed txs", len(f.worker.current.txs))
	}
	if f.engine.calls != 1 {
		t.Fatalf("candidate lookup called %d times, want 1 (memoized failure)", f.engine.calls)
	}
	if warns := logs.count(slog.LevelWarn, "Skipping sign transaction due to local candidate lookup error"); warns != 1 {
		t.Fatalf("Warn log count = %d, want 1", warns)
	}

	// Contrast: a non-local invalid sign tx (e.g. malformed data) must not log at Warn.
	logs2 := captureMinerLogs(t)
	f2 := newSignRulesFixture(t, big.NewInt(1))
	f2.commit(map[common.Address][]*types.Transaction{
		f2.candidateA: {f2.signTx(f2.keyA, 0, make([]byte, 100))},
	})
	if warns := logs2.count(slog.LevelWarn, "Skipping sign transaction"); warns != 0 {
		t.Fatalf("non-local invalid sign tx logged %d Warn(s), want 0", warns)
	}
}

// TestWorkerPostForkBeforeTIPSigningPreservesLegacyBranch verifies that if
// TIPSignTxRules activates before TIPSigning, BlockSigners txs do not take the
// sign route and the legacy BlockSignersBinary length/future check still runs.
func TestWorkerPostForkBeforeTIPSigningPreservesLegacyBranch(t *testing.T) {
	f := newSignRulesFixture(t, big.NewInt(1))
	// Reconfigure TIPSigning in the future and rebuild current work for block 1.
	f.config.TIPSigningBlock = big.NewInt(10)
	header := &types.Header{
		ParentHash: f.parent.Hash(),
		Difficulty: big.NewInt(1),
		Number:     big.NewInt(1),
		Time:       f.parent.Time() + 1,
		GasLimit:   params.XDCGenesisGasLimit,
	}
	if err := f.worker.makeCurrent(f.parent, header); err != nil {
		t.Fatalf("makeCurrent: %v", err)
	}
	if f.worker.current.signRules == nil {
		t.Fatal("expected non-nil signRules when TIPSignTxRulesBlock == 1")
	}

	shortData := f.signTx(f.keyA, 0, make([]byte, 67))
	futureSign := f.signTx(f.keyB, 0, signTxData(1))
	transfer := f.sign(f.keyD, types.NewTransaction(0, common.HexToAddress("0xaa"), big.NewInt(1), params.TxGas, big.NewInt(1), nil))

	f.commit(map[common.Address][]*types.Transaction{
		f.candidateA: {shortData},
		f.candidateB: {futureSign},
		f.payer:      {transfer},
	})

	committed := f.committed()
	if committed[shortData.Hash()] {
		t.Error("expected <68-byte tx to be skipped by legacy branch before TIPSigning")
	}
	if committed[futureSign.Hash()] {
		t.Error("expected future-block tx to be skipped by legacy branch before TIPSigning")
	}
	if !committed[transfer.Hash()] {
		t.Error("expected regular transfer to be committed")
	}
	if f.engine.calls != 0 {
		t.Fatalf("candidate lookup called %d times before TIPSigning, want 0", f.engine.calls)
	}
}

// TestWorkerRetriesCandidateLookupAcrossCommitCalls checks that a candidate
// lookup error is cached for one commitTransactions call only: once the
// snapshot heals, a later batch on the same work reloads the candidates and
// packs a valid sign transaction.
func TestWorkerRetriesCandidateLookupAcrossCommitCalls(t *testing.T) {
	f := newSignRulesFixture(t, big.NewInt(1))
	f.engine.err = errors.New("leveldb: I/O error")

	signA := f.signTx(f.keyA, 0, signTxData(0))
	f.commit(map[common.Address][]*types.Transaction{f.candidateA: {signA}})
	if f.committed()[signA.Hash()] {
		t.Fatalf("sign tx committed while the candidate lookup fails")
	}

	f.engine.err = nil
	signB := f.signTx(f.keyB, 0, signTxData(0))
	f.commit(map[common.Address][]*types.Transaction{f.candidateB: {signB}})
	if !f.committed()[signB.Hash()] {
		t.Fatalf("sign tx not committed after the candidate lookup recovered")
	}
	if f.engine.calls != 2 {
		t.Fatalf("candidate lookup called %d times, want 2", f.engine.calls)
	}
}
