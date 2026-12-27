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
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// TestCommitWaitsForReorgHeadWrite covers a commit chosen while a reorg runs. The chain holds
// the committed block from the reorg check to the head write, so a QC processed in between
// publishes its commit only once the head is written. The commit is still the block
// commitBlocks chose, on the dropped branch: TestForkChoicePrefersCommittedBranch covers the
// head moving back onto that branch.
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
	// The head's own blocks and a direct extension of the head are answered by a short walk
	// (or the cache); the answer must not change.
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
// pruned ancestor; a lighter block on the committed branch has its ancestors rebuilt and moves
// the head back onto the commit.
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

func headersOf(blocks []*types.Block) []*types.Header {
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}
	return headers
}

// restoreCanonicalIndex points the canonical index back at the full-block head's ancestry and
// drops it above the head. Stop's saveData reads the blocks at the head's height and below
// through the index, and a header-only rewrite leaves blocks there it holds no body for. The
// whole ancestry is checked, not only up to the first height that matches: a block that
// extends the head after the rewrite writes its own height and leaves the ones below stale.
func restoreCanonicalIndex(chain *BlockChain) {
	head := chain.CurrentBlock()
	for n := head.Number.Uint64() + 1; rawdb.ReadCanonicalHash(chain.db, n) != (common.Hash{}); n++ {
		rawdb.DeleteCanonicalHash(chain.db, n)
	}
	for h := head; h != nil && h.Number.Sign() > 0; h = chain.GetHeader(h.ParentHash, h.Number.Uint64()-1) {
		if rawdb.ReadCanonicalHash(chain.db, h.Number.Uint64()) != h.Hash() {
			rawdb.WriteCanonicalHash(chain.db, h.Hash(), h.Number.Uint64())
		}
	}
}

// TestCommittedBranchIgnoresHeaderOnlyIndex covers a canonical index that no longer describes
// the full-block head. InsertHeaderChain holds the chain mutex but rewrites the index without
// moving the head, the way fast sync writes headers ahead of the blocks it imports, so reading
// the head's ancestry from the index would read another branch's. A block that then extends
// the head maps the head's own height back to the head and leaves the heights below stale, so
// an index that matches at the head's height proves nothing either.
func TestCommittedBranchIgnoresHeaderOnlyIndex(t *testing.T) {
	// The head carries the commit, a header-only fork rewrites the index below it: the
	// committed block itself must not beat the head, which would roll the head back.
	t.Run("head on the committed branch", func(t *testing.T) {
		chain, genesis, cfg, engine := newShortEpochXDPoSChain(t)
		t.Cleanup(chain.Stop)

		// main is #1..#3, fork is #2'..#5' off #1.
		main, fork := makeSealedPrefixAndFork(t, cfg, genesis, engine, 3, 1, 4)
		if n, err := chain.InsertChain(main); err != nil {
			t.Fatalf("block %d: failed to insert the main chain: %v", n, err)
		}
		engine.EngineV2.SetHighestCommitBlockFaker(&types.BlockInfo{Number: main[1].Number(), Hash: main[1].Hash(), Round: 2})
		// Runs before chain.Stop: cleanups run last registered first.
		t.Cleanup(func() { restoreCanonicalIndex(chain) })
		if n, err := chain.InsertHeaderChain(headersOf(fork), 1); err != nil {
			t.Fatalf("header %d: failed to insert the fork's headers: %v", n, err)
		}
		head := chain.CurrentBlock()
		if head.Hash() != main[2].Hash() {
			t.Fatalf("precondition: head is #%d %x, want main #3", head.Number.Uint64(), head.Hash())
		}
		if hash := chain.GetCanonicalHash(main[1].NumberU64()); hash != fork[0].Hash() {
			t.Fatalf("precondition: the index at #2 is %x, want the fork's #2'", hash)
		}

		if chain.committedBranchBeatsHead(main[1].Header(), head) {
			t.Fatal("the committed block beat a head that carries it")
		}
		td, headTd := chain.GetTd(main[1].Hash(), main[1].NumberU64()), chain.GetTd(head.Hash(), head.Number.Uint64())
		if chain.forkChoiceBeatsHead(main[1].Header(), td, headTd, head) {
			t.Fatal("fork choice would roll the head back to the committed block")
		}
	})

	// As above, then a full block extends the head: the index maps the new head's height to it,
	// while #2 and #3 still name the fork. The committed block must still not beat the head.
	t.Run("head extended after the header-only reorg", func(t *testing.T) {
		chain, genesis, cfg, engine := newShortEpochXDPoSChain(t)
		t.Cleanup(chain.Stop)

		// main is #1..#4, fork is #2'..#5' off #1.
		main, fork := makeSealedPrefixAndFork(t, cfg, genesis, engine, 4, 1, 4)
		if n, err := chain.InsertChain(main[:3]); err != nil {
			t.Fatalf("block %d: failed to insert the main chain: %v", n, err)
		}
		engine.EngineV2.SetHighestCommitBlockFaker(&types.BlockInfo{Number: main[1].Number(), Hash: main[1].Hash(), Round: 2})
		// Runs before chain.Stop: cleanups run last registered first.
		t.Cleanup(func() { restoreCanonicalIndex(chain) })
		if n, err := chain.InsertHeaderChain(headersOf(fork), 1); err != nil {
			t.Fatalf("header %d: failed to insert the fork's headers: %v", n, err)
		}
		if n, err := chain.InsertChain(main[3:]); err != nil {
			t.Fatalf("block %d: failed to insert main #4: %v", n, err)
		}
		head := chain.CurrentBlock()
		if head.Hash() != main[3].Hash() {
			t.Fatalf("precondition: head is #%d %x, want main #4", head.Number.Uint64(), head.Hash())
		}
		if hash := chain.GetCanonicalHash(head.Number.Uint64()); hash != head.Hash() {
			t.Fatalf("precondition: the index at #4 is %x, want the head", hash)
		}
		if hash := chain.GetCanonicalHash(main[1].NumberU64()); hash != fork[0].Hash() {
			t.Fatalf("precondition: the index at #2 is %x, want the fork's #2'", hash)
		}

		if chain.committedBranchBeatsHead(main[1].Header(), head) {
			t.Fatal("the committed block beat a head that carries it")
		}
		td, headTd := chain.GetTd(main[1].Hash(), main[1].NumberU64()), chain.GetTd(head.Hash(), head.Number.Uint64())
		if chain.forkChoiceBeatsHead(main[1].Header(), td, headTd, head) {
			t.Fatal("fork choice would roll the head back to the committed block")
		}
		if chain.committedBranchBeatsHead(fork[3].Header(), head) {
			t.Fatal("the fork's #5' beat the head")
		}
	})

	// The head is off the committed branch, a header-only extension of the committed branch
	// rewrites the index onto it: the next committed-branch block must still take the head.
	t.Run("head off the committed branch", func(t *testing.T) {
		chain, genesis, cfg, engine := newShortEpochXDPoSChain(t)
		t.Cleanup(chain.Stop)

		// main is #1..#7, fork is #2'..#5' off #1. main #1..#3 go in first, then the longer
		// fork takes the head, then main #4..#7 go in as headers only.
		main, fork := makeSealedPrefixAndFork(t, cfg, genesis, engine, 7, 1, 4)
		if n, err := chain.InsertChain(main[:3]); err != nil {
			t.Fatalf("block %d: failed to insert the main chain: %v", n, err)
		}
		if n, err := chain.InsertChain(fork); err != nil {
			t.Fatalf("block %d: failed to insert the fork: %v", n, err)
		}
		engine.EngineV2.SetHighestCommitBlockFaker(&types.BlockInfo{Number: main[1].Number(), Hash: main[1].Hash(), Round: 2})
		// Runs before chain.Stop: cleanups run last registered first.
		t.Cleanup(func() { restoreCanonicalIndex(chain) })
		if n, err := chain.InsertHeaderChain(headersOf(main[3:]), 1); err != nil {
			t.Fatalf("header %d: failed to insert main's headers: %v", n, err)
		}
		head := chain.CurrentBlock()
		if head.Hash() != fork[3].Hash() {
			t.Fatalf("precondition: head is #%d %x, want the fork's #5", head.Number.Uint64(), head.Hash())
		}
		if hash := chain.GetCanonicalHash(main[1].NumberU64()); hash != main[1].Hash() {
			t.Fatalf("precondition: the index at #2 is %x, want the committed main #2", hash)
		}

		if !chain.committedBranchBeatsHead(main[3].Header(), head) {
			t.Fatal("main #4 on the committed branch did not beat a head off it")
		}
		if n, err := chain.InsertChain(main[3:4]); err != nil {
			t.Fatalf("block %d: failed to insert main #4: %v", n, err)
		}
		if h := chain.CurrentBlock(); h.Hash() != main[3].Hash() {
			t.Fatalf("unexpected head: have #%d %x, want main #4 on the committed branch", h.Number.Uint64(), h.Hash())
		}
	})
}

// TestCommittedBranchCachesProvenAncestry covers the committedAncestry cache. A batch of known
// blocks from a third fork, off both the head's branch and the committed one, is walked down to
// the committed height block by block in insertChain's skip loop; each walk has to stop at the
// cached answer of the block's parent, or the replay is quadratic under the chain mutex. A walk
// that stops at a missing header proves nothing and must cache nothing.
func TestCommittedBranchCachesProvenAncestry(t *testing.T) {
	chain, genesis, cfg, engine := newShortEpochXDPoSChain(t)
	t.Cleanup(chain.Stop)

	// main is #1..#6 and holds the head. committed is #2'..#4' off #1 and carries the commit.
	// third is #4''..#5'' off main #3, off the committed branch and off the head's.
	main, committedFork := makeSealedPrefixAndFork(t, cfg, genesis, engine, 6, 1, 3)
	main2, third := makeSealedPrefixAndFork(t, cfg, genesis, engine, 6, 3, 2)
	for i := range main {
		if main[i].Hash() != main2[i].Hash() {
			t.Fatalf("precondition: the two fixtures disagree on main #%d", i+1)
		}
	}
	if n, err := chain.InsertChain(main[:1]); err != nil {
		t.Fatalf("block %d: failed to insert main #1: %v", n, err)
	}
	if n, err := chain.InsertChain(committedFork); err != nil {
		t.Fatalf("block %d: failed to insert the committed fork: %v", n, err)
	}
	if n, err := chain.InsertChain(main[1:]); err != nil {
		t.Fatalf("block %d: failed to insert the main chain: %v", n, err)
	}
	writeStateless(t, chain, third)
	head := chain.CurrentBlock()
	if head.Hash() != main[5].Hash() {
		t.Fatalf("precondition: head is #%d %x, want main #6", head.Number.Uint64(), head.Hash())
	}
	committed := &types.BlockInfo{Number: committedFork[0].Number(), Hash: committedFork[0].Hash(), Round: 2}
	engine.EngineV2.SetHighestCommitBlockFaker(committed)
	key := func(block *types.Block) committedAncestryKey {
		return committedAncestryKey{block: block.Hash(), committed: committed.Hash}
	}

	// A proven conflict is cached for every block the walk passed.
	if chain.committedBranchBeatsHead(third[1].Header(), head) {
		t.Fatal("a block of the third fork beat the head")
	}
	for _, block := range []*types.Block{third[1], third[0], main[2]} {
		if onBranch, ok := chain.committedAncestry.Peek(key(block)); !ok || onBranch {
			t.Fatalf("block #%d %x: have cached %v (present %v), want a cached conflict", block.NumberU64(), block.Hash(), onBranch, ok)
		}
	}
	// A proven match is cached too.
	if !chain.committedBranchBeatsHead(committedFork[2].Header(), head) {
		t.Fatal("#4' on the committed branch did not beat the head")
	}
	if onBranch, ok := chain.committedAncestry.Peek(key(committedFork[2])); !ok || !onBranch {
		t.Fatalf("#4': have cached %v (present %v), want a cached match", onBranch, ok)
	}

	// A walk stops at the first cached block. The answer planted for #4'' is false, so a walk
	// that went past it would answer false; reading true shows it stopped there.
	chain.committedAncestry.Purge()
	chain.committedAncestry.Add(key(third[0]), true)
	if onBranch, ok := chain.onCommittedBranch(third[1].Header(), committed); !ok || !onBranch {
		t.Fatalf("#5'': have %v (ok %v), want the answer cached for its parent", onBranch, ok)
	}
	if onBranch, ok := chain.committedAncestry.Peek(key(third[1])); !ok || !onBranch {
		t.Fatalf("#5'': have cached %v (present %v), want the answer it read from its parent", onBranch, ok)
	}

	// A missing ancestor leaves the answer unknown and caches nothing.
	chain.committedAncestry.Purge()
	orphan := &types.Header{ParentHash: common.Hash{0xde, 0xad}, Number: big.NewInt(7)}
	if onBranch, ok := chain.onCommittedBranch(orphan, committed); ok || onBranch {
		t.Fatalf("orphan: have %v (ok %v), want an unknown answer", onBranch, ok)
	}
	if n := chain.committedAncestry.Len(); n != 0 {
		t.Fatalf("a walk that stopped at a missing header cached %d answers", n)
	}
}

// TestCommittedBranchKeepsCandidateCachedPastCapacity covers a walk longer than the
// committedAncestry cache. The walk has to add its answers from the lowest header up, so the
// cache keeps the header it was asked about and the next block stops at its parent; added from
// the top down, the header asked about is the first evicted and every next block walks again.
// The cache is shrunk to a few entries so that a short chain exceeds it.
func TestCommittedBranchKeepsCandidateCachedPastCapacity(t *testing.T) {
	const capacity = 3

	chain, genesis, cfg, engine := newShortEpochXDPoSChain(t)
	t.Cleanup(chain.Stop)
	chain.committedAncestry = lru.NewCache[committedAncestryKey, bool](capacity)

	// main is #1..#10, the commit is #2: asking about #9 walks #9..#3, seven headers.
	main, _ := makeSealedPrefixAndFork(t, cfg, genesis, engine, 10, 9, 1)
	if n, err := chain.InsertChain(main); err != nil {
		t.Fatalf("block %d: failed to insert the main chain: %v", n, err)
	}
	committed := &types.BlockInfo{Number: main[1].Number(), Hash: main[1].Hash(), Round: 2}
	key := func(block *types.Block) committedAncestryKey {
		return committedAncestryKey{block: block.Hash(), committed: committed.Hash}
	}

	chain.committedAncestry.Purge()
	if onBranch, ok := chain.onCommittedBranch(main[8].Header(), committed); !ok || !onBranch {
		t.Fatalf("#9: have %v (ok %v), want on the committed branch", onBranch, ok)
	}
	for _, block := range main[8-capacity+1 : 9] {
		if _, ok := chain.committedAncestry.Peek(key(block)); !ok {
			t.Fatalf("#%d: evicted, want the top %d headers of the walk cached", block.NumberU64(), capacity)
		}
	}
	if _, ok := chain.committedAncestry.Peek(key(main[2])); ok {
		t.Fatal("#3, the lowest header of the walk, is cached in place of a higher one")
	}

	// The next block stops at its parent. The answer planted for #9 is false, so a walk that
	// went past it would answer true; reading false shows it stopped there.
	chain.committedAncestry.Add(key(main[8]), false)
	if onBranch, ok := chain.onCommittedBranch(main[9].Header(), committed); !ok || onBranch {
		t.Fatalf("#10: have %v (ok %v), want the answer cached for its parent", onBranch, ok)
	}
}

// TestInsertChainRebuildsLighterCommittedSideChain is TestInsertBlockRebuildsLighterCommittedBranch
// on the batch path: a batch whose parent is stored without state verifies, fails its body check
// on the pruned ancestor and is taken as a side chain. insertSideChain has to rebuild the segment
// although it is lighter than the head, because it is on the committed branch and the head is not.
func TestInsertChainRebuildsLighterCommittedSideChain(t *testing.T) {
	chain, genesis, cfg, engine := newShortEpochXDPoSChain(t)
	t.Cleanup(chain.Stop)

	// main is #1..#4, fork is #2'..#5' off #1. main #2 and #3 are stored without state and the
	// longer fork holds the head.
	main, fork := makeSealedPrefixAndFork(t, cfg, genesis, engine, 4, 1, 4)
	if n, err := chain.InsertChain(main[:1]); err != nil {
		t.Fatalf("block %d: failed to insert main #1: %v", n, err)
	}
	if n, err := chain.InsertChain(fork); err != nil {
		t.Fatalf("block %d: failed to insert the fork: %v", n, err)
	}
	writeStateless(t, chain, main[1:3])
	if head := chain.CurrentBlock(); head.Hash() != fork[3].Hash() {
		t.Fatalf("precondition: head is #%d %x, want the fork's #5", head.Number.Uint64(), head.Hash())
	}

	// The engine commits main #2, off the canonical chain.
	engine.EngineV2.SetHighestCommitBlockFaker(&types.BlockInfo{Number: main[1].Number(), Hash: main[1].Hash(), Round: 2})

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

// TestCommittedBranchKeepsHeadWithUnwalkableAncestry covers a head whose ancestry cannot be
// walked down to the committed height. Whether the head carries the commit is then unknown, not
// "off the branch", so a block on the committed branch must not beat it on that ground: fork
// choice falls back to total difficulty, which the longer head wins.
func TestCommittedBranchKeepsHeadWithUnwalkableAncestry(t *testing.T) {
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

	// The engine commits main #2. The fork's #3' is dropped from the database and the header
	// cache, so the walk from the head stops above the committed height.
	committed := &types.BlockInfo{Number: main[1].Number(), Hash: main[1].Hash(), Round: 2}
	engine.EngineV2.SetHighestCommitBlockFaker(committed)
	missing := fork[1].Header()
	rawdb.DeleteHeader(chain.db, missing.Hash(), missing.Number.Uint64())
	chain.hc.headerCache.Remove(missing.Hash())
	chain.committedAncestry.Purge()
	// Runs before chain.Stop: cleanups run last registered first.
	t.Cleanup(func() { rawdb.WriteHeader(chain.db, missing) })
	if _, ok := chain.onCommittedBranch(head, committed); ok {
		t.Fatal("precondition: the head's ancestry can still be walked")
	}

	if chain.committedBranchBeatsHead(main[3].Header(), head) {
		t.Fatal("main #4 on the committed branch beat a head whose ancestry is unknown")
	}
	td, headTd := chain.GetTd(main[2].Hash(), main[2].NumberU64()), chain.GetTd(head.Hash(), head.Number.Uint64())
	td = new(big.Int).Add(td, main[3].Difficulty())
	if chain.forkChoiceBeatsHead(main[3].Header(), td, headTd, head) {
		t.Fatal("fork choice took main #4 over a longer head whose ancestry is unknown")
	}
}

// TestInsertChainRebuildsLighterCommittedAncestorsBeforeVerifying covers the rebuild insertChain
// runs before verifying a batch whose parent is stored without state. On XDPoS such a batch fails
// verification when it opens an epoch whose gap block it reads by canonical number and the gap
// block is off the canonical chain: it fails the same way in the verification that follows, so
// it never reaches insertSideChain. The ancestors have to be rebuilt here, although they are
// lighter than the head, because they are on the committed branch and the head is not.
//
// The XDPoS faker never fails that way, so testHookVerifyHeaders stands in for it: the batch
// opening with main #4 fails while its parent is not canonical. The hook leaves the rebuild's own
// batches alone: main #2 has the state root of the fork's #2', which is executed, so the rebuild
// stops there and re-imports #3 alone, on a parent that is not canonical yet either.
func TestInsertChainRebuildsLighterCommittedAncestorsBeforeVerifying(t *testing.T) {
	chain, genesis, cfg, engine := newShortEpochXDPoSChain(t)
	t.Cleanup(chain.Stop)

	// main is #1..#4, fork is #2'..#5' off #1. main #2 and #3 are written without executing
	// them and the longer fork holds the head. #3 is left without state, which is what the probe
	// needs; #2 has the state root of the executed #2', so its state is there anyway.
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

	errParentNotCanonical := errors.New("parent of batch is not canonical")
	var failed int
	hook := func(bc *BlockChain, headers []*types.Header) error {
		if bc != chain {
			return nil
		}
		first := headers[0]
		if first.Hash() == main[3].Hash() && bc.GetCanonicalHash(first.Number.Uint64()-1) != first.ParentHash {
			failed++
			return errParentNotCanonical
		}
		return nil
	}
	testHookVerifyHeaders.Store(&hook)
	t.Cleanup(func() { testHookVerifyHeaders.Store(nil) })

	if n, err := chain.InsertChain(main[3:]); err != nil {
		t.Fatalf("block %d: failed to insert main #4: %v", n, err)
	}
	if failed == 0 {
		t.Fatal("precondition: the batch never failed verification, so the probe did not run")
	}
	if h := chain.CurrentBlock(); h.Hash() != main[3].Hash() {
		t.Fatalf("unexpected head: have #%d %x, want main #4 on the committed branch", h.Number.Uint64(), h.Hash())
	}
	if hash := chain.GetCanonicalHash(main[1].NumberU64()); hash != main[1].Hash() {
		t.Fatalf("the committed block is not canonical: have %x want %x", hash, main[1].Hash())
	}
}

// The fork the head left still wins fork choice on total difficulty, so only refuseCommittedReorg
// keeps the head from going back and forth. The refusal has to be local on every path that adopts
// a block, or the downloader drops the peer that served the fork.
func TestCommittedBranchKeepsHeadAgainstHeavierFork(t *testing.T) {
	// fork[3] is stored and executed before the first delivery, fork[4] is not.
	tests := []struct {
		name   string
		insert func(chain *BlockChain, fork []*types.Block) error
	}{
		{"fresh block in a batch", func(chain *BlockChain, fork []*types.Block) error {
			_, err := chain.InsertChain(fork[4:])
			return err
		}},
		{"fresh single block", func(chain *BlockChain, fork []*types.Block) error {
			return chain.InsertBlock(fork[4])
		}},
		{"known block in a batch", func(chain *BlockChain, fork []*types.Block) error {
			_, err := chain.InsertChain(fork[3:4])
			return err
		}},
		{"known single block", func(chain *BlockChain, fork []*types.Block) error {
			return chain.InsertBlock(fork[3])
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chain, genesis, cfg, engine := newShortEpochXDPoSChain(t)
			t.Cleanup(chain.Stop)

			// main is #1..#5, fork is #2'..#6' off #1. The fork's #5' takes the head from main
			// #3, the engine commits main #2, and main #4 moves the head back.
			main, fork := makeSealedPrefixAndFork(t, cfg, genesis, engine, 5, 1, 5)
			if n, err := chain.InsertChain(main[:3]); err != nil {
				t.Fatalf("block %d: failed to insert the main chain: %v", n, err)
			}
			if n, err := chain.InsertChain(fork[:4]); err != nil {
				t.Fatalf("block %d: failed to insert the fork: %v", n, err)
			}
			if head := chain.CurrentBlock(); head.Hash() != fork[3].Hash() {
				t.Fatalf("precondition: head is #%d %x, want the fork's #5", head.Number.Uint64(), head.Hash())
			}
			engine.EngineV2.SetHighestCommitBlockFaker(&types.BlockInfo{Number: main[1].Number(), Hash: main[1].Hash(), Round: 2})
			if n, err := chain.InsertChain(main[3:4]); err != nil {
				t.Fatalf("block %d: failed to insert main #4: %v", n, err)
			}
			if head := chain.CurrentBlock(); head.Hash() != main[3].Hash() {
				t.Fatalf("precondition: head is #%d %x, want main #4 on the committed branch", head.Number.Uint64(), head.Hash())
			}

			// The second delivery finds the block stored by the first one.
			for i := 1; i <= 2; i++ {
				err := tt.insert(chain, fork)
				if !errors.Is(err, errCommittedReorg) {
					t.Fatalf("delivery %d: unexpected error: have %v want %v", i, err, errCommittedReorg)
				}
				if !errors.Is(err, ErrLocalInsertRefused) || !chain.IsLocalInsertError(err) {
					t.Fatalf("delivery %d: the refusal is not a local insert error: %v", i, err)
				}
				if head := chain.CurrentBlock(); head.Hash() != main[3].Hash() {
					t.Fatalf("delivery %d: unexpected head: have #%d %x, want the unchanged main #4", i, head.Number.Uint64(), head.Hash())
				}
			}
			for _, block := range fork[3:] {
				if rawdb.ReadBadBlock(chain.db, block.Hash()) != nil {
					t.Fatalf("the refused block #%d was recorded as a bad block", block.NumberU64())
				}
			}

			if n, err := chain.InsertChain(main[4:]); err != nil {
				t.Fatalf("block %d: failed to insert main #5: %v", n, err)
			}
			assertCanonical(t, chain, main)
		})
	}
}

// The committed block itself, delivered again, is the furthest the committed-branch rule can lower
// the head.
func TestCommittedBlockLowersHead(t *testing.T) {
	chain, genesis, cfg, engine := newShortEpochXDPoSChain(t)
	t.Cleanup(chain.Stop)

	// main is #1..#4, fork is #2'..#5' off #1. main #1..#3 go in first, then the longer fork
	// takes the head.
	main, fork := makeSealedPrefixAndFork(t, cfg, genesis, engine, 4, 1, 4)
	before := blockReorgCommittedMeter.Snapshot().Count()
	if n, err := chain.InsertChain(main[:3]); err != nil {
		t.Fatalf("block %d: failed to insert the main chain: %v", n, err)
	}
	if n, err := chain.InsertChain(fork); err != nil {
		t.Fatalf("block %d: failed to insert the fork: %v", n, err)
	}
	if head := chain.CurrentBlock(); head.Hash() != fork[3].Hash() {
		t.Fatalf("precondition: head is #%d %x, want the fork's #5", head.Number.Uint64(), head.Hash())
	}
	if after := blockReorgCommittedMeter.Snapshot().Count(); after != before {
		t.Fatalf("a reorg without a committed block was counted: %d -> %d", before, after)
	}

	engine.EngineV2.SetHighestCommitBlockFaker(&types.BlockInfo{Number: main[1].Number(), Hash: main[1].Hash(), Round: 2})
	if n, err := chain.InsertChain(main[1:2]); err != nil {
		t.Fatalf("block %d: failed to insert the committed main #2: %v", n, err)
	}
	assertCanonical(t, chain, main[:2])
	for n := uint64(3); n <= 5; n++ {
		if hash := chain.GetCanonicalHash(n); hash != (common.Hash{}) {
			t.Fatalf("#%d %x is still canonical above the head", n, hash)
		}
	}
	if after := blockReorgCommittedMeter.Snapshot().Count(); after != before+1 {
		t.Fatalf("the reorg onto the committed branch was not counted once: %d -> %d", before, after)
	}

	if n, err := chain.InsertChain(main[2:]); err != nil {
		t.Fatalf("block %d: failed to insert the rest of the main chain: %v", n, err)
	}
	assertCanonical(t, chain, main)
	if after := blockReorgCommittedMeter.Snapshot().Count(); after != before+1 {
		t.Fatalf("a block extending the committed branch was counted: %d -> %d", before+1, after)
	}
}

// Without the committed block's header, a descendant cannot be shown to be on its branch, and fork
// choice falls back to total difficulty. The engine only commits blocks it can read, so this takes
// a header lost after the commit.
func TestCommittedBranchWithoutStoredCommit(t *testing.T) {
	chain, genesis, cfg, engine := newShortEpochXDPoSChain(t)
	t.Cleanup(chain.Stop)

	// main is #1..#4, fork is #2'..#5' off #1. Only main #1 and the fork are stored.
	main, fork := makeSealedPrefixAndFork(t, cfg, genesis, engine, 4, 1, 4)
	if n, err := chain.InsertChain(main[:1]); err != nil {
		t.Fatalf("block %d: failed to insert main #1: %v", n, err)
	}
	if n, err := chain.InsertChain(fork); err != nil {
		t.Fatalf("block %d: failed to insert the fork: %v", n, err)
	}
	head := chain.CurrentBlock()
	committed := &types.BlockInfo{Number: main[1].Number(), Hash: main[1].Hash(), Round: 2}
	engine.EngineV2.SetHighestCommitBlockFaker(committed)

	if onBranch, ok := chain.onCommittedBranch(main[2].Header(), committed); onBranch || ok {
		t.Fatalf("main #3 on a commit that is not stored: have %v (ok %v), want unknown", onBranch, ok)
	}
	headTd := chain.GetTd(head.Hash(), head.Number.Uint64())
	if chain.forkChoiceBeatsHead(main[2].Header(), new(big.Int).Sub(headTd, common.Big1), headTd, head) {
		t.Fatal("a lighter block beat the head on a commit that is not stored")
	}
	if !chain.forkChoiceBeatsHead(main[2].Header(), new(big.Int).Add(headTd, common.Big1), headTd, head) {
		t.Fatal("a heavier block did not beat the head on total difficulty")
	}

	if n, err := chain.InsertChain(main[1:2]); err != nil {
		t.Fatalf("block %d: failed to insert the committed main #2: %v", n, err)
	}
	assertCanonical(t, chain, main[:2])
}

// A rewind to the last block with state can leave the head below the committed height. Such a head
// cannot carry the commit, so a block that does beats it.
func TestCommittedBranchWithHeadBelowCommit(t *testing.T) {
	chain, genesis, cfg, engine := newShortEpochXDPoSChain(t)
	t.Cleanup(chain.Stop)

	// main is #1..#3, fork is #2'..#4' off #1. The head is main #2, and the engine commits the
	// fork's #3', stored without state.
	main, fork := makeSealedPrefixAndFork(t, cfg, genesis, engine, 3, 1, 3)
	if n, err := chain.InsertChain(main[:2]); err != nil {
		t.Fatalf("block %d: failed to insert the main chain: %v", n, err)
	}
	writeStateless(t, chain, fork[:2])
	head := chain.CurrentBlock()
	if head.Hash() != main[1].Hash() {
		t.Fatalf("precondition: head is #%d %x, want main #2", head.Number.Uint64(), head.Hash())
	}
	engine.EngineV2.SetHighestCommitBlockFaker(&types.BlockInfo{Number: fork[1].Number(), Hash: fork[1].Hash(), Round: 3})

	for _, tt := range []struct {
		name  string
		block *types.Block
		want  bool
	}{
		{"the committed block", fork[1], true},
		{"its child", fork[2], true},
		{"its parent, below the committed height", fork[0], false},
		{"another block at the committed height", main[2], false},
	} {
		if have := chain.committedBranchBeatsHead(tt.block.Header(), head); have != tt.want {
			t.Fatalf("%s beats the head: have %v, want %v", tt.name, have, tt.want)
		}
	}

	before := blockReorgCommittedMeter.Snapshot().Count()
	if n, err := chain.InsertChain(fork[2:]); err != nil {
		t.Fatalf("block %d: failed to insert the fork's #4': %v", n, err)
	}
	assertCanonical(t, chain, append([]*types.Block{main[0]}, fork...))
	if after := blockReorgCommittedMeter.Snapshot().Count(); after != before+1 {
		t.Fatalf("the reorg from below the committed height was not counted once: %d -> %d", before, after)
	}
}
