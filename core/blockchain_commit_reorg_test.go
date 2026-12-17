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

package core

import (
	"math/big"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// TestCommitWaitsForReorgHeadWrite covers a commit published while a reorg runs. The reorg
// checks the committed block and then rewrites the canonical chain; a QC processed in between
// used to publish a commit on the branch being dropped mid-rewrite, and the reorg went on to
// drop it. The chain now holds the committed block from the check to the head write, so the
// commit is published only once the head is written. It is still the block commitBlocks
// chose, on the dropped branch: TestForkChoicePrefersCommittedBranch covers the head moving
// back onto that branch.
func TestCommitWaitsForReorgHeadWrite(t *testing.T) {
	chain, genesis, cfg, engine := newShortEpochXDPoSChain(t)
	t.Cleanup(chain.Stop)

	// main is #1..#3 and canonical; fork is #2'..#4' off #1. #2' and #3' are executed as side
	// blocks, equal total difficulty keeping the head, and #4' then reorganises onto the fork.
	main, fork := makeSealedPrefixAndFork(t, cfg, genesis, engine, 3, 1, 3)
	if n, err := chain.InsertChain(main); err != nil {
		t.Fatalf("block %d: failed to insert the main chain: %v", n, err)
	}
	if n, err := chain.InsertChain(fork[:2]); err != nil {
		t.Fatalf("block %d: failed to insert the side blocks: %v", n, err)
	}
	if head := chain.CurrentBlock(); head.Hash() != main[2].Hash() {
		t.Fatalf("precondition: head is #%d %x, want main #3", head.Number.Uint64(), head.Hash())
	}
	// The commit a QC for main #4 would produce: main #2, on the branch the reorg drops.
	dropped := &types.BlockInfo{Number: main[1].Number(), Hash: main[1].Hash(), Round: 2}

	var (
		published = make(chan struct{})
		hookErr   = make(chan string, 2) // one slot per check below, so a failure never blocks the reorg
	)
	hook := func() {
		// The reorg has checked the committed block and rewritten the canonical markers; the
		// head write is next. Publish a commit from the engine side, as processQC does under
		// x.lock, and make sure it cannot land before the head is written.
		started := make(chan struct{})
		go func() {
			close(started)
			engine.EngineV2.SetHighestCommitBlockFaker(dropped)
			close(published)
		}()
		<-started
		select {
		case <-published:
			hookErr <- "a commit was published between the reorg check and the head write"
		case <-time.After(100 * time.Millisecond):
		}
		// Readers outside the engine must not wait on the held commit.
		if info := engine.EngineV2.GetLatestCommittedBlockInfo(); info != nil {
			hookErr <- "the committed block changed while the reorg held it"
		}
	}
	testHookAfterReorg.Store(&hook)
	defer testHookAfterReorg.Store(nil)

	insertErr := make(chan error, 1)
	go func() {
		_, err := chain.InsertChain(fork[2:])
		insertErr <- err
	}()
	select {
	case err := <-insertErr:
		if err != nil {
			t.Fatalf("failed to reorganise onto the fork: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the reorg and the commit deadlocked")
	}
	select {
	case msg := <-hookErr:
		t.Fatal(msg)
	default:
	}
	select {
	case <-published:
	case <-time.After(5 * time.Second):
		t.Fatal("the commit was never published after the reorg released it")
	}
	if head := chain.CurrentBlock(); head.Hash() != fork[2].Hash() {
		t.Fatalf("unexpected head: have #%d %x, want the fork's #4", head.Number.Uint64(), head.Hash())
	}
	if info := engine.EngineV2.GetLatestCommittedBlockInfo(); info == nil || info.Hash != dropped.Hash {
		t.Fatalf("unexpected committed block: have %v, want main #2", info)
	}
}

// TestForkChoicePrefersCommittedBranch covers the head left on a branch that does not carry
// the committed block, which a commit after a reorg (see TestCommitWaitsForReorgHeadWrite) or
// a QC for another fork leaves behind. v2 blocks all have difficulty 1, so plain fork choice
// keeps a longer branch however long the committed branch goes on: the first block on the
// committed branch has to move the head back onto it.
func TestForkChoicePrefersCommittedBranch(t *testing.T) {
	chain, genesis, cfg, engine := newShortEpochXDPoSChain(t)
	t.Cleanup(chain.Stop)

	// main is #1..#4, fork is #2'..#5' off #1. main #1..#3 go in first, then the longer fork
	// takes the head.
	main, fork := makeSealedPrefixAndFork(t, cfg, genesis, engine, 4, 1, 4)
	if n, err := chain.InsertChain(main[:3]); err != nil {
		t.Fatalf("block %d: failed to insert the main chain: %v", n, err)
	}
	if n, err := chain.InsertChain(fork); err != nil {
		t.Fatalf("block %d: failed to insert the fork: %v", n, err)
	}
	head := chain.CurrentBlock()
	if head.Hash() != fork[3].Hash() {
		t.Fatalf("precondition: head is #%d %x, want the fork's #5", head.Number.Uint64(), head.Hash())
	}

	// Without a committed block, nothing puts main #4 ahead of the longer head.
	if chain.committedBranchBeatsHead(main[3].Header(), head) {
		t.Fatal("main #4 beat the head with no committed block")
	}

	// The engine commits main #2, off the canonical chain.
	engine.EngineV2.SetHighestCommitBlockFaker(&types.BlockInfo{Number: main[1].Number(), Hash: main[1].Hash(), Round: 2})
	if chain.committedBranchBeatsHead(fork[3].Header(), head) {
		t.Fatal("a block off the committed branch beat the head")
	}
	// The head's own blocks and a direct extension of the head are answered from the
	// canonical index without walking to the committed height; the answer must not change.
	if chain.committedBranchBeatsHead(fork[1].Header(), head) {
		t.Fatal("a canonical block below the head beat the head")
	}
	child := &types.Header{ParentHash: head.Hash(), Number: new(big.Int).Add(head.Number, common.Big1)}
	if chain.committedBranchBeatsHead(child, head) {
		t.Fatal("a direct extension of the head beat the head")
	}
	if !chain.committedBranchBeatsHead(main[3].Header(), head) {
		t.Fatal("main #4 on the committed branch did not beat the head")
	}

	if n, err := chain.InsertChain(main[3:]); err != nil {
		t.Fatalf("block %d: failed to insert main #4: %v", n, err)
	}
	if h := chain.CurrentBlock(); h.Hash() != main[3].Hash() {
		t.Fatalf("unexpected head: have #%d %x, want main #4 on the committed branch", h.Number.Uint64(), h.Hash())
	}
	if hash := chain.GetCanonicalHash(main[1].NumberU64()); hash != main[1].Hash() {
		t.Fatalf("the committed block is not canonical: have %x want %x", hash, main[1].Hash())
	}
}

// TestInsertBlockRebuildsLighterCommittedBranch is TestForkChoicePrefersCommittedBranch on the
// single-block path, with the committed branch stored without state. The block's parent is a
// pruned ancestor, and the single-block path used to compare total difficulty alone there: a
// lighter block on the committed branch got ErrPrunedAncestor back, its ancestors were never
// rebuilt, and the head stayed off the commit.
func TestInsertBlockRebuildsLighterCommittedBranch(t *testing.T) {
	chain, genesis, cfg, engine := newShortEpochXDPoSChain(t)
	t.Cleanup(chain.Stop)

	// main is #1..#4, fork is #2'..#5' off #1. main #2 and #3 are stored without state, the
	// way a side chain is, and the longer fork holds the head.
	main, fork := makeSealedPrefixAndFork(t, cfg, genesis, engine, 4, 1, 4)
	if n, err := chain.InsertChain(main[:1]); err != nil {
		t.Fatalf("block %d: failed to insert main #1: %v", n, err)
	}
	if n, err := chain.InsertChain(fork); err != nil {
		t.Fatalf("block %d: failed to insert the fork: %v", n, err)
	}
	writeStateless(t, chain, main[1:3])
	if chain.HasFullState(main[2]) {
		t.Fatal("precondition: main #3 is stored without state")
	}
	if head := chain.CurrentBlock(); head.Hash() != fork[3].Hash() {
		t.Fatalf("precondition: head is #%d %x, want the fork's #5", head.Number.Uint64(), head.Hash())
	}

	// The engine commits main #2, off the canonical chain.
	engine.EngineV2.SetHighestCommitBlockFaker(&types.BlockInfo{Number: main[1].Number(), Hash: main[1].Hash(), Round: 2})

	if err := chain.InsertBlock(main[3]); err != nil {
		t.Fatalf("failed to insert main #4: %v", err)
	}
	if h := chain.CurrentBlock(); h.Hash() != main[3].Hash() {
		t.Fatalf("unexpected head: have #%d %x, want main #4 on the committed branch", h.Number.Uint64(), h.Hash())
	}
	if hash := chain.GetCanonicalHash(main[1].NumberU64()); hash != main[1].Hash() {
		t.Fatalf("the committed block is not canonical: have %x want %x", hash, main[1].Hash())
	}
}
