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
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// TestCommitWaitsForReorgHeadWrite covers a commit chosen while a reorg runs. The chain holds
// the committed block from the reorg check to the head write, so a QC processed in between
// publishes its commit only once the head is written. The commit is still the block
// commitBlocks chose, on the dropped branch.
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
