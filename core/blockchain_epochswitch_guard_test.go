package core_test

import (
	"errors"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/consensus/tests/engine_v2_tests"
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

	// A pivot pinned below the switch does not cover it.
	require.NoError(t, engine.TrustFastSyncPivot(blockchain.GetHeaderByNumber(switchNumber-1)))
	err = blockchain.GuardUnanchoredEpochSwitches(batch)
	assert.True(t, isUnavailable(err), "switch above the pinned pivot: have %v", err)
}
