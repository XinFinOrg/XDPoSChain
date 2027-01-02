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
	"fmt"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/types/bal"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// TestClassifyInsertErr pins the whole classification table. The insertion paths read flags
// from this one table, so a sentinel added for any of them has to be added here, and moving one
// between classes is a deliberate edit to this test rather than a silent drift.
func TestClassifyInsertErr(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want insertErrClass
	}{
		{
			name: "interrupted import",
			err:  ErrInsertionInterrupted,
			want: insertErrClass{retryable: true, local: true},
		},
		{
			name: "stopped chain",
			err:  ErrChainStopped,
			want: insertErrClass{retryable: true, local: true},
		},
		{
			// Local but not retryable: every condition it carries is read the same way on the
			// next attempt, so keeping the block parked would re-verify it on every
			// futureBlocksLoop tick.
			name: "local insert condition",
			err:  ErrLocalInsertCondition,
			want: insertErrClass{local: true},
		},
		{
			// The one local condition that heals: the clock catches up, and the block that
			// could not be queued is queued then.
			name: "block ahead of the local clock",
			err:  ErrLocalInsertAheadOfClock,
			want: insertErrClass{retryable: true, local: true},
		},
		{
			// Local but not retryable: a refused reorg is refused again on every retry, so the
			// parked block has to be evicted rather than re-verified.
			name: "refused reorg",
			err:  ErrLocalInsertRefused,
			want: insertErrClass{local: true},
		},
		{
			name: "known block",
			err:  ErrKnownBlock,
			want: insertErrClass{local: true},
		},
		{
			name: "pruned ancestor",
			err:  consensus.ErrPrunedAncestor,
			want: insertErrClass{local: true},
		},
		{
			// What reorg reports when it reads a record of the chain and does not find it.
			// The production path cannot be built in a unit test, so the table pins the class
			// and the two flags that matter: the peer must not be blamed, and a retry cannot
			// repair it.
			name: "old chain inconsistent",
			err:  errInvalidOldChain,
			want: insertErrClass{local: true},
		},
		{
			name: "new chain inconsistent",
			err:  errInvalidNewChain,
			want: insertErrClass{local: true},
		},
		{
			// Retryable but not local: a block dated ahead of this node's clock is parked,
			// while a peer serving it is not at fault. See IsLocalInsertError.
			name: "future block",
			err:  consensus.ErrFutureBlock,
			want: insertErrClass{retryable: true},
		},
		{
			// Local but not retryable: the gap block of an epoch switch is read by canonical
			// number, and it is not there until the sidechain it sits on is imported, so a
			// parked batch would be re-verified on every futureBlocksLoop tick for nothing.
			name: "missing canonical gap header",
			err:  consensus.ErrMissingCanonicalGapHeader,
			want: insertErrClass{local: true},
		},
		{
			// Local but not retryable, for the reason next to it: the stored set of that gap
			// block is this node's own record, and a missing or unreadable one is read the same
			// way on the next attempt.
			name: "gap snapshot unavailable",
			err:  consensus.ErrGapSnapshotUnavailable,
			want: insertErrClass{local: true},
		},
		{
			// Local but not retryable: a historical epoch block this node does not hold is not
			// there on the next attempt either.
			name: "missing penalty block",
			err:  consensus.ErrMissingPenaltyBlock,
			want: insertErrClass{local: true},
		},
		{
			// Local, not a bad block, even under ErrFinalize: the reward and v2 penalty hooks
			// fail inside Finalize when this node does not hold an earlier header or body.
			name: "missing history block under finalize",
			err:  fmt.Errorf("%w: %w", ErrFinalize, fmt.Errorf("%w: block 1", consensus.ErrMissingHistoryBlock)),
			want: insertErrClass{local: true},
		},
		{
			name: "a block the engine refused to finalize",
			err:  ErrFinalize,
			want: insertErrClass{badBlock: true},
		},
		{
			name: "unknown ancestor",
			err:  consensus.ErrUnknownAncestor,
			want: insertErrClass{badBlock: true},
		},
		{
			name: "unrecognised error",
			err:  errors.New("derived state root mismatch"),
			want: insertErrClass{badBlock: true},
		},
		{
			// engine_v1 refusing a v2 switch header that fails the pin: the header came
			// from the batch, so the batch is at fault.
			name: "v2 switch header that fails the pin",
			err:  utils.ErrV2SwitchBlockMismatch,
			want: insertErrClass{badBlock: true},
		},
		{
			// The first v2 snapshot lookup finding a switch header that fails the pin. A
			// batch switch header is verified by engine_v1 and reported before any v2 header
			// of that batch, so this error decides the class only for a switch header this
			// node already stored: a condition of its database.
			name: "bootstrap snapshot from a switch header that fails the pin",
			err:  fmt.Errorf("%w: bootstrap gap block 450: %w", consensus.ErrGapSnapshotUnavailable, utils.ErrV2SwitchBlockMismatch),
			want: insertErrClass{local: true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyInsertErr(tt.err); got != tt.want {
				t.Errorf("classifyInsertErr(%v) = %+v, want %+v", tt.err, got, tt.want)
			}
		})
	}
}

// TestClassifyInsertErrUnwraps pins that the table keeps matching through the wrapping the
// insertion paths do: writeKnownBlock reports a refused reorg and insertSideChain a block dated
// ahead of the local clock as "%w: %w", and the downloader wraps whatever InsertChain returned
// into errInvalidChain before anyone looks at it again.
func TestClassifyInsertErrUnwraps(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want insertErrClass
	}{
		{
			// What writeKnownBlock returns for a reorg this node refuses. Retrying cannot help,
			// so procFutureBlocks has to evict the block rather than re-run the refusal every
			// tick.
			name: "refused reorg",
			err:  fmt.Errorf("download: %w", fmt.Errorf("%w: %w", ErrLocalInsertRefused, errCommittedReorg)),
			want: insertErrClass{local: true},
		},
		{
			// What insertSideChain returns for a block dated ahead of the local clock, which
			// heals once the clock catches up.
			name: "clock skew",
			err:  fmt.Errorf("download: %w", fmt.Errorf("%w: %w", ErrLocalInsertAheadOfClock, consensus.ErrFutureBlock)),
			want: insertErrClass{retryable: true, local: true},
		},
		{
			// What localConditionf produces when an engine calls its own Finalize
			// failure local.
			name: "a finalize failure an engine calls local",
			err:  fmt.Errorf("download: %w", fmt.Errorf("%w: %w", ErrLocalInsertCondition, ErrFinalize)),
			want: insertErrClass{local: true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyInsertErr(tt.err); got != tt.want {
				t.Errorf("classifyInsertErr(%v) = %+v, want %+v", tt.err, got, tt.want)
			}
			if !IsLocalInsertError(tt.err) {
				t.Error("IsLocalInsertError must keep matching through wrapping")
			}
		})
	}
}

// TestIsLocalInsertErrorIsTheLocalFlag pins the local flag the table gives each sentinel, so one
// marked the wrong way is caught here rather than in the peer-blame path the flag feeds. Every
// sentinel the table carries has to be named below: the table is the source of truth for the
// class, this list for the flag read off it, and an entry missing here fails the coverage check
// at the end instead of going in unpinned.
func TestIsLocalInsertErrorIsTheLocalFlag(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"the peer can be held to an unknown ancestor", consensus.ErrUnknownAncestor, false},
		{"a future block is queued, not failed", consensus.ErrFutureBlock, false},
		{"a block the engine refused to finalize", ErrFinalize, false},
		{"a failure this fork has not classified", errors.New("boom"), false},
		{"an interrupted import", ErrInsertionInterrupted, true},
		{"a stopped chain", ErrChainStopped, true},
		{"a block dated ahead of this node's clock", ErrLocalInsertAheadOfClock, true},
		{"a condition of this node with no sentinel of its own", ErrLocalInsertCondition, true},
		{"a reorg this node refuses", ErrLocalInsertRefused, true},
		{"the old side of an inconsistent local chain", errInvalidOldChain, true},
		{"the new side of an inconsistent local chain", errInvalidNewChain, true},
		{"a block this node already executed", ErrKnownBlock, true},
		{"an ancestor state this node no longer holds", consensus.ErrPrunedAncestor, true},
		{"an epoch gap block that is not canonical", consensus.ErrMissingCanonicalGapHeader, true},
		{"a gap block snapshot this node cannot read", consensus.ErrGapSnapshotUnavailable, true},
		{"an epoch penalty block this node does not hold", consensus.ErrMissingPenaltyBlock, true},
		{"an earlier block the reward or penalty hooks need and this node does not hold", consensus.ErrMissingHistoryBlock, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsLocalInsertError(tt.err); got != tt.want {
				t.Errorf("IsLocalInsertError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
	named := make(map[error]bool, len(tests))
	for _, tt := range tests {
		named[tt.err] = true
	}
	for _, entry := range insertErrClasses {
		if !named[entry.err] {
			t.Errorf("sentinel %v carries a class in the table but its local flag is not pinned here", entry.err)
		}
	}
}

// TestDescribeLocalInsertFailure pins the reason each local sentinel reports, and that a failure
// the blocks are to blame for stays with the caller. The file importers take their message from
// here, so a sentinel whose reason is missing would be reported as "invalid block <n>".
//
// The reason is deliberately not a claim about a retry: ErrLocalInsertCondition and
// ErrLocalInsertAheadOfClock differ in classifyInsertErr, and both only say that this very input
// cannot be imported now.
func TestDescribeLocalInsertFailure(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"refused reorg", ErrLocalInsertRefused, "cannot be imported"},
		{"local condition", ErrLocalInsertCondition, "cannot be imported"},
		{"ahead of the local clock", ErrLocalInsertAheadOfClock, "cannot be imported"},
		{"known block", ErrKnownBlock, "already imported"},
		{"pruned ancestor", consensus.ErrPrunedAncestor, "ancestor state is pruned"},
		{"missing canonical gap header", consensus.ErrMissingCanonicalGapHeader, "the epoch gap block is not canonical"},
		{"gap snapshot unavailable", consensus.ErrGapSnapshotUnavailable, "the epoch gap block snapshot is unavailable"},
		{"missing penalty block", consensus.ErrMissingPenaltyBlock, "the epoch penalty block is unavailable"},
		{"missing history block", consensus.ErrMissingHistoryBlock, "a history block is unavailable"},
		{"interrupted import", ErrInsertionInterrupted, "interrupted during import"},
		{"stopped chain", ErrChainStopped, "interrupted during import"},
		// Not "interrupted during import": an inconsistent local chain is not a state a file or
		// a retry can get past.
		{"old chain inconsistent", errInvalidOldChain, "the local chain is inconsistent"},
		{"new chain inconsistent", errInvalidNewChain, "the local chain is inconsistent"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reason, ok := DescribeLocalInsertFailure(tt.err)
			if !ok {
				t.Fatalf("DescribeLocalInsertFailure(%v) must report a local failure", tt.err)
			}
			if reason != tt.want {
				t.Errorf("DescribeLocalInsertFailure(%v) = %q, want %q", tt.err, reason, tt.want)
			}
		})
	}
	// A future block is retryable but not local, and an unknown ancestor is the peer's: the
	// caller words both itself.
	for _, err := range []error{
		consensus.ErrFutureBlock,
		consensus.ErrUnknownAncestor,
		ErrFinalize,
		errors.New("derived state root mismatch"),
		nil,
	} {
		if reason, ok := DescribeLocalInsertFailure(err); ok {
			t.Errorf("DescribeLocalInsertFailure(%v) = %q, want it left to the caller", err, reason)
		}
	}
}

// TestDescribeLocalInsertFailurePrefersTheNamedEntry pins the one case that tells the two
// questions of the table apart: the class comes from the first entry the error matches, the
// wording from the first matching entry that carries one. An error matching an unnamed local
// sentinel first and a named one after it is the only shape that can separate them, and a
// single scan answering both questions from its first hit would silently change the wording.
func TestDescribeLocalInsertFailurePrefersTheNamedEntry(t *testing.T) {
	// ErrInsertionInterrupted comes first in the table and carries no wording of its own;
	// ErrKnownBlock comes after it and is named.
	err := fmt.Errorf("%w: %w", ErrInsertionInterrupted, ErrKnownBlock)

	// The class stays the first matching entry's, so the block may stay parked.
	if got, want := classifyInsertErr(err), (insertErrClass{retryable: true, local: true}); got != want {
		t.Errorf("classifyInsertErr(%v) = %+v, want the class of the first matching entry %+v", err, got, want)
	}
	reason, ok := DescribeLocalInsertFailure(err)
	if !ok {
		t.Fatalf("DescribeLocalInsertFailure(%v) must report a local failure", err)
	}
	if want := "already imported"; reason != want {
		t.Errorf("DescribeLocalInsertFailure(%v) = %q, want the named entry's wording %q", err, reason, want)
	}
}

// A finalize failure caused by a local condition must not be written to the bad
// block database; a failure that is the block's fault still is.
func TestReportBlockIfFaultSkipsLocalConditions(t *testing.T) {
	_, _, blockchain, err := newCanonical(ethash.NewFaker(), 1, true)
	if err != nil {
		t.Fatalf("canonical chain: %v", err)
	}
	t.Cleanup(blockchain.Stop)
	block := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(1), GasLimit: 8_000_000})

	local := fmt.Errorf("%w: %w", ErrFinalize, fmt.Errorf("%w: gap block 1", consensus.ErrGapSnapshotUnavailable))
	blockchain.reportBlockIfFault(block, local)
	if bad := rawdb.ReadBadBlock(blockchain.db, block.Hash()); bad != nil {
		t.Fatalf("local condition was recorded as a bad block: %v", local)
	}

	fault := fmt.Errorf("%w: %w", ErrFinalize, errors.New("engine refused the block"))
	blockchain.reportBlockIfFault(block, fault)
	if bad := rawdb.ReadBadBlock(blockchain.db, block.Hash()); bad == nil {
		t.Fatalf("block fault was not recorded as a bad block: %v", fault)
	}
}

// gapFinalizeEngine answers Finalize with a local sentinel, the shape the v2
// epoch-switch replay produces when it cannot read the epoch gap snapshot.
type gapFinalizeEngine struct{ consensus.Engine }

func (e *gapFinalizeEngine) Finalize(chain consensus.ChainReader, header *types.Header, state vm.StateDB, parentState *state.StateDB, txs []*types.Transaction, uncles []*types.Header, receipts []*types.Receipt, blockAccessList *bal.ConstructionBlockAccessList) (*types.Block, error) {
	return nil, fmt.Errorf("%w: gap block 1", consensus.ErrGapSnapshotUnavailable)
}

// A finalize failure whose cause is this node's own condition (a gap snapshot it
// cannot read) must come back as an error without entering the bad block database:
// the block is not at fault and must stay importable once the condition heals.
func TestProcessBlockDoesNotRecordLocalFinalizeFailure(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	gspec := &Genesis{Config: params.TestChainConfig, GasLimit: 8_000_000}
	blockchain, err := NewBlockChain(db, nil, gspec, &gapFinalizeEngine{Engine: ethash.NewFaker()}, vm.Config{})
	if err != nil {
		t.Fatalf("blockchain: %v", err)
	}
	t.Cleanup(blockchain.Stop)
	genesis := blockchain.Genesis().Header()
	block := types.NewBlockWithHeader(&types.Header{
		ParentHash: genesis.Hash(), Number: big.NewInt(1), GasLimit: genesis.GasLimit,
		Time: genesis.Time + 10, Difficulty: big.NewInt(1),
	})
	statedb, err := state.New(genesis.Root, state.NewDatabase(db))
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	if _, err := blockchain.processBlock(block, genesis, statedb); err == nil {
		t.Fatal("processBlock accepted a block whose finalize failed")
	} else if !IsLocalInsertError(err) {
		t.Fatalf("processBlock error %v is not classified local", err)
	}
	if bad := rawdb.ReadBadBlock(db, block.Hash()); bad != nil {
		t.Fatal("local finalize failure was recorded as a bad block")
	}
}
