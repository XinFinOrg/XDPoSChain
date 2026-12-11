package core_test

import (
	"errors"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/consensus/tests/engine_v2_tests"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGuardUnanchoredEpochSwitches covers the check that runs before a batch is
// re-executed with seal verification off (rebuilding pruned state in
// reimportPrunedAncestors and getResultBlock). That re-execution is how a
// validator list a fast-sync peer stored would otherwise be executed.
// The guard has to refuse an epoch switch whose list contradicts the gap
// snapshot, and one whose snapshot is missing unless it sits on the canonical
// chain under a pinned fast-sync pivot. Batches without such a switch pass.
func TestGuardUnanchoredEpochSwitches(t *testing.T) {
	t.Parallel()
	blockchain, _, _, _, _, _ := engine_v2_tests.PrepareXDCTestBlockChainForV2Engine(t, 1810, params.TestXDPoSMockChainConfig, nil)
	engine := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	firstV2 := blockchain.Config().XDPoS.V2.SwitchBlock.Uint64() + 1

	isUnavailable := func(err error) bool {
		return errors.Is(err, consensus.ErrGapSnapshotUnavailable) || errors.Is(err, consensus.ErrMissingCanonicalGapHeader)
	}
	blockRange := func(from, to uint64) types.Blocks {
		var blocks types.Blocks
		for n := from; n <= to; n++ {
			block := blockchain.GetBlockByNumber(n)
			require.NotNil(t, block, "block %d", n)
			blocks = append(blocks, block)
		}
		return blocks
	}

	// With the snapshot: the canonical list passes, a contradicting one is refused.
	// The first v2 block is the switch whose list this test chain derives from
	// its snapshot, which it rebuilds on demand.
	first := blockchain.GetBlockByNumber(firstV2)
	assert.NoError(t, blockchain.GuardUnanchoredEpochSwitches(types.Blocks{first}))
	forged := types.CopyHeader(first.Header())
	forged.Validators = append(forged.Validators, common.Address{0xaa}.Bytes()...)
	err := blockchain.GuardUnanchoredEpochSwitches(types.Blocks{types.NewBlockWithHeader(forged)})
	assert.ErrorIs(t, err, utils.ErrValidatorsNotLegit, "a list the snapshot contradicts")

	// The missing-snapshot cases use the second epoch switch.
	var epochSwitch *types.Header
	for n := blockchain.CurrentHeader().Number.Uint64(); n > firstV2; n-- {
		header := blockchain.GetHeaderByNumber(n)
		isSwitch, _, err := engine.IsEpochSwitch(header)
		require.NoError(t, err)
		if isSwitch {
			epochSwitch = header
			break
		}
	}
	require.NotNil(t, epochSwitch, "the test chain needs a second v2 epoch switch")
	switchNumber := epochSwitch.Number.Uint64()
	gapNumber, ok := blockchain.Config().XDPoS.GapBlockNumber(switchNumber)
	require.True(t, ok)

	// A side block at the switch height whose list names only an attacker. The
	// guard runs before any seal check, so the header needs no valid seal.
	side := types.CopyHeader(epochSwitch)
	side.Validators = common.Address{0xbb}.Bytes()
	side.Coinbase = common.Address{0xbb}
	sideBlock := types.NewBlockWithHeader(side)
	require.NotEqual(t, epochSwitch.Hash(), side.Hash())

	// The engine caches snapshots in memory, so the snapshot is made unreadable
	// by dropping the canonical mapping of the gap block it is read through. That
	// stands for a node holding no snapshot for the gap, as below a fast-sync pivot.
	rawdb.DeleteCanonicalHash(blockchain.ChainDb(), gapNumber)

	batch := blockRange(switchNumber-2, switchNumber+2)
	withoutSwitch := blockRange(switchNumber+1, switchNumber+4)

	// Without a pinned pivot nothing authenticates the list, not even on the
	// canonical chain. A batch without an epoch switch is not affected.
	err = blockchain.GuardUnanchoredEpochSwitches(batch)
	assert.True(t, isUnavailable(err), "unanchored canonical switch: have %v", err)
	assert.NoError(t, blockchain.GuardUnanchoredEpochSwitches(withoutSwitch))
	err = blockchain.GuardUnanchoredEpochSwitches(types.Blocks{sideBlock})
	assert.True(t, isUnavailable(err), "unanchored side switch: have %v", err)

	// A pivot pinned below the switch does not cover it.
	require.NoError(t, engine.TrustFastSyncPivot(blockchain.GetHeaderByNumber(switchNumber-1)))
	err = blockchain.GuardUnanchoredEpochSwitches(batch)
	assert.True(t, isUnavailable(err), "switch above the pinned pivot: have %v", err)

	// A pinned pivot above the switch authenticates the canonical switch, and
	// only that one: the side block at the same height is still refused.
	pivot := blockchain.GetHeaderByNumber(switchNumber + 5)
	require.NotNil(t, pivot)
	require.NoError(t, engine.TrustFastSyncPivot(pivot))
	assert.NoError(t, blockchain.GuardUnanchoredEpochSwitches(batch))
	err = blockchain.GuardUnanchoredEpochSwitches(types.Blocks{sideBlock})
	assert.True(t, isUnavailable(err), "side switch under a pinned pivot: have %v", err)
	err = blockchain.GuardUnanchoredEpochSwitches(append(batch, sideBlock))
	assert.True(t, isUnavailable(err), "batch carrying a side switch: have %v", err)

	// Pinning a pivot the anchor already covers keeps the anchor, so the
	// switch stays covered.
	require.NoError(t, engine.TrustFastSyncPivot(blockchain.GetHeaderByNumber(switchNumber-1)))
	assert.NoError(t, blockchain.GuardUnanchoredEpochSwitches(batch))
}

// TestGuardRefusesSwitchWithOffCanonicalGap checks that the guard checks an
// epoch switch only against the snapshot of its own gap block. The engine finds
// that snapshot by canonical number, so a switch whose own gap block is not the
// canonical one (its branch diverges at or below the gap height, here a fork of
// the gap block itself) would be checked against the canonical branch's
// snapshot. The guard refuses it instead, while a branch that forked above the
// gap block, which shares that snapshot, is still checked against it.
func TestGuardRefusesSwitchWithOffCanonicalGap(t *testing.T) {
	t.Parallel()
	blockchain, _, _, _, _, _ := engine_v2_tests.PrepareXDCTestBlockChainForV2Engine(t, 1810, params.TestXDPoSMockChainConfig, nil)
	engine := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	firstV2 := blockchain.Config().XDPoS.V2.SwitchBlock.Uint64() + 1

	var epochSwitch *types.Header
	for n := blockchain.CurrentHeader().Number.Uint64(); n > firstV2; n-- {
		header := blockchain.GetHeaderByNumber(n)
		isSwitch, _, err := engine.IsEpochSwitch(header)
		require.NoError(t, err)
		if isSwitch {
			epochSwitch = header
			break
		}
	}
	require.NotNil(t, epochSwitch, "the test chain needs a second v2 epoch switch")
	switchNumber := epochSwitch.Number.Uint64()
	gapNumber, ok := blockchain.Config().XDPoS.GapBlockNumber(switchNumber)
	require.True(t, ok)

	// The mock chain seals its switch headers with a fixed list rather than the
	// one its snapshot derives. The branches below carry the list the canonical
	// gap snapshot derives when the hook penalizes all but three candidates.
	snap, err := engine.GetSnapshot(blockchain, epochSwitch)
	require.NoError(t, err)
	candidates := snap.NextEpochCandidates
	require.Greater(t, len(candidates), 3)
	penalties := candidates[3:]
	var validatorBytes, penaltyBytes []byte
	for _, addr := range candidates[:3] {
		validatorBytes = append(validatorBytes, addr.Bytes()...)
	}
	for _, addr := range penalties {
		penaltyBytes = append(penaltyBytes, addr.Bytes()...)
	}
	original := engine.HookPenalty
	engine.HookPenalty = func(consensus.ChainReader, *big.Int, common.Hash, []common.Address) ([]common.Address, error) {
		return penalties, nil
	}
	t.Cleanup(func() { engine.HookPenalty = original })

	// branch copies the canonical headers from fork to the switch, changes the
	// first one and links the rest to it. The switch carries the lists the
	// canonical gap snapshot derives.
	branch := func(fork uint64) types.Blocks {
		var blocks types.Blocks
		var parent *types.Header
		for n := fork; n <= switchNumber; n++ {
			header := types.CopyHeader(blockchain.GetHeaderByNumber(n))
			if parent == nil {
				header.Time++
			} else {
				header.ParentHash = parent.Hash()
			}
			if n == switchNumber {
				header.Validators = validatorBytes
				header.Penalties = penaltyBytes
			}
			blocks = append(blocks, types.NewBlockWithHeader(header))
			parent = header
		}
		return blocks
	}

	// Forked above the gap block: the switch shares the canonical snapshot and
	// its list matches it.
	above := branch(gapNumber + 1)
	assert.NoError(t, blockchain.GuardUnanchoredEpochSwitches(above), "branch forked above the gap block")

	// Forked at the gap block: the same list would match the canonical
	// snapshot, but that is not the snapshot of this switch's gap block.
	below := branch(gapNumber)
	sideSwitch := below[len(below)-1].Header()
	require.NoError(t, engine.CheckEpochSwitchMasternodes(blockchain, sideSwitch), "the canonical snapshot alone accepts the side switch")
	err = blockchain.GuardUnanchoredEpochSwitches(below)
	assert.ErrorIs(t, err, consensus.ErrGapSnapshotUnavailable, "branch forked at the gap block")

	// The ancestry is resolved from the database as well as from the batch.
	err = blockchain.GuardUnanchoredEpochSwitches(below[len(below)-1:])
	assert.ErrorIs(t, err, consensus.ErrUnknownAncestor, "switch whose branch is neither stored nor in the batch")
}

// TestTrustFastSyncPivotFailureIsLocal checks that a failure to record the pinned
// pivot is classified as this node's condition. The pivot hash already matched
// the operator's pin, so the downloader must not back off the peer that served it.
func TestTrustFastSyncPivotFailureIsLocal(t *testing.T) {
	t.Parallel()
	blockchain, _, _, _, _, _ := engine_v2_tests.PrepareXDCTestBlockChainForV2Engine(t, 910, params.TestXDPoSMockChainConfig, nil)

	err := blockchain.TrustFastSyncPivot(nil)
	require.Error(t, err)
	assert.True(t, core.IsLocalInsertError(err), "anchor failure must be local: %v", err)
	assert.True(t, blockchain.IsLocalInsertError(err))
}
