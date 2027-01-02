package fetcher

import (
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/log"
)

func assertLoggedAtLevel(t *testing.T, capture *logCapture, wantMessage string, wantLevel slog.Level) {
	t.Helper()
	for _, record := range capture.snapshot() {
		if record.Message != wantMessage {
			continue
		}
		if record.Level != wantLevel {
			t.Fatalf("message %q logged at %s, want %s", wantMessage, record.Level, wantLevel)
		}
		return
	}
	t.Fatalf("expected log message %q at %s", wantMessage, wantLevel)
}

func waitForImportDone(t *testing.T, doneCh <-chan common.Hash, want common.Hash) {
	t.Helper()
	select {
	case got := <-doneCh:
		if got != want {
			t.Fatalf("dequeued hash = %s, want %s", got.Hex(), want.Hex())
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for block %s import attempt to finish", want.Hex())
	}
}

func TestBlockFetcherLocalVerifyErrorDoesNotDropPeerAndAllowsRetry(t *testing.T) {
	tester := newIdleTester()
	hashes, blocks := makeChain(1, 0, genesis)
	block := blocks[hashes[0]]

	var verifyCalls atomic.Int32
	tester.fetcher.verifyHeader = func(*types.Header) error {
		if verifyCalls.Add(1) == 1 {
			return fmt.Errorf("missing snapshot: %w", consensus.ErrGapSnapshotUnavailable)
		}
		return nil
	}

	released := make(chan common.Hash, 4)
	tester.fetcher.queueReleaseHook = func(hash common.Hash) {
		released <- hash
	}

	capture := &logCapture{}
	prevLog := log.Root()
	log.SetDefault(log.NewLogger(capture))
	t.Cleanup(func() { log.SetDefault(prevLog) })

	tester.fetcher.Start()
	t.Cleanup(tester.fetcher.Stop)

	if err := tester.fetcher.Enqueue("peer-a", block); err != nil {
		t.Fatalf("first Enqueue failed: %v", err)
	}
	waitForImportDone(t, released, block.Hash())
	assertLoggedAtLevel(t, capture, "Propagated block verification skipped on local condition", slog.LevelWarn)

	tester.lock.RLock()
	dropped := tester.drops["peer-a"]
	_, imported := tester.blocks[block.Hash()]
	tester.lock.RUnlock()
	if dropped {
		t.Fatal("peer-a was dropped on local verifyHeader error")
	}
	if imported {
		t.Fatal("block should not be imported after local verifyHeader error")
	}
	if tester.fetcher.knowns.Contains(block.Hash()) {
		t.Fatal("local verifyHeader error should evict block hash from knowns cache")
	}

	// Re-deliver the same block after local recovery: it must not be suppressed as known.
	if err := tester.fetcher.Enqueue("peer-a", block); err != nil {
		t.Fatalf("second Enqueue failed: %v", err)
	}
	waitForImportDone(t, released, block.Hash())

	if got := verifyCalls.Load(); got != 2 {
		t.Fatalf("verifyHeader calls = %d, want 2", got)
	}
	tester.lock.RLock()
	_, imported = tester.blocks[block.Hash()]
	dropped = tester.drops["peer-a"]
	tester.lock.RUnlock()
	if !imported {
		t.Fatal("block was not imported on retry after local recovery")
	}
	if dropped {
		t.Fatal("peer-a should not be dropped")
	}
}

func TestBlockFetcherNonLocalVerifyErrorStillDropsPeer(t *testing.T) {
	tester := newIdleTester()
	hashes, blocks := makeChain(1, 0, genesis)
	block := blocks[hashes[0]]

	tester.fetcher.verifyHeader = func(*types.Header) error {
		return errors.New("invalid seal")
	}

	released := make(chan common.Hash, 2)
	tester.fetcher.queueReleaseHook = func(hash common.Hash) {
		released <- hash
	}

	tester.fetcher.Start()
	t.Cleanup(tester.fetcher.Stop)

	if err := tester.fetcher.Enqueue("peer-bad", block); err != nil {
		t.Fatalf("Enqueue failed: %v", err)
	}
	waitForImportDone(t, released, block.Hash())

	tester.lock.RLock()
	dropped := tester.drops["peer-bad"]
	tester.lock.RUnlock()
	if !dropped {
		t.Fatal("peer-bad was not dropped on non-local verifyHeader error")
	}
	if !tester.fetcher.knowns.Contains(block.Hash()) {
		t.Fatal("non-local verifyHeader error should keep block hash in knowns cache")
	}
}

func TestBlockFetcherLocalInsertErrorEvictsKnownsAndAllowsRetry(t *testing.T) {
	tester := newIdleTester()
	hashes, blocks := makeChain(1, 0, genesis)
	block := blocks[hashes[0]]

	var insertCalls atomic.Int32
	origInsert := tester.fetcher.insertBlock
	tester.fetcher.insertBlock = func(b *types.Block) error {
		if insertCalls.Add(1) == 1 {
			return fmt.Errorf("local state failure: %w", core.ErrLocalInsertCondition)
		}
		return origInsert(b)
	}

	released := make(chan common.Hash, 4)
	tester.fetcher.queueReleaseHook = func(hash common.Hash) {
		released <- hash
	}

	capture := &logCapture{}
	prevLog := log.Root()
	log.SetDefault(log.NewLogger(capture))
	t.Cleanup(func() { log.SetDefault(prevLog) })

	tester.fetcher.Start()
	t.Cleanup(tester.fetcher.Stop)

	if err := tester.fetcher.Enqueue("peer-a", block); err != nil {
		t.Fatalf("first Enqueue failed: %v", err)
	}
	waitForImportDone(t, released, block.Hash())
	assertLoggedAtLevel(t, capture, "Propagated block import skipped on local condition", slog.LevelWarn)

	tester.lock.RLock()
	dropped := tester.drops["peer-a"]
	_, imported := tester.blocks[block.Hash()]
	tester.lock.RUnlock()
	if dropped {
		t.Fatal("peer-a was dropped on local insertBlock error")
	}
	if imported {
		t.Fatal("block should not be imported after local insertBlock error")
	}
	if tester.fetcher.knowns.Contains(block.Hash()) {
		t.Fatal("local insertBlock error should evict block hash from knowns cache")
	}

	// Re-deliver after local recovery: must pass knowns check and succeed.
	if err := tester.fetcher.Enqueue("peer-a", block); err != nil {
		t.Fatalf("second Enqueue failed: %v", err)
	}
	waitForImportDone(t, released, block.Hash())

	if got := insertCalls.Load(); got != 2 {
		t.Fatalf("insertBlock calls = %d, want 2", got)
	}
	tester.lock.RLock()
	_, imported = tester.blocks[block.Hash()]
	tester.lock.RUnlock()
	if !imported {
		t.Fatal("block was not imported on retry after local insert error")
	}
}

func TestBlockFetcherNonLocalInsertErrorRetainsKnowns(t *testing.T) {
	tester := newIdleTester()
	hashes, blocks := makeChain(1, 0, genesis)
	block := blocks[hashes[0]]

	var insertCalls atomic.Int32
	tester.fetcher.insertBlock = func(*types.Block) error {
		insertCalls.Add(1)
		return errors.New("invalid state root")
	}

	released := make(chan common.Hash, 2)
	tester.fetcher.queueReleaseHook = func(hash common.Hash) {
		released <- hash
	}
	knownDrop := make(chan common.Hash, 2)
	tester.fetcher.queueDropHook = func(hash common.Hash, _ string, reason string, _, _ int) {
		if reason == dropReasonKnown {
			knownDrop <- hash
		}
	}

	tester.fetcher.Start()
	t.Cleanup(tester.fetcher.Stop)

	if err := tester.fetcher.Enqueue("peer-a", block); err != nil {
		t.Fatalf("first Enqueue failed: %v", err)
	}
	waitForImportDone(t, released, block.Hash())

	if err := tester.fetcher.Enqueue("peer-a", block); err != nil {
		t.Fatalf("second Enqueue failed: %v", err)
	}
	select {
	case got := <-knownDrop:
		if got != block.Hash() {
			t.Fatalf("known drop hash = %s, want %s", got.Hex(), block.Hash().Hex())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected second delivery after non-local insertBlock error to be dropped as known")
	}
	if got := insertCalls.Load(); got != 1 {
		t.Fatalf("insertBlock calls = %d, want 1", got)
	}
}
