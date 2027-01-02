package engine_v2_tests

import (
	"errors"
	"sync"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFastSyncAnchorRejectsSideHeaders covers the trust anchor. Only
// the pinned pivot and its canonical ancestors may keep the validator list in
// their header when the gap snapshot is missing, as it is below a fast-sync
// pivot. A side header at the same height may not, including inside a
// VerifyHeaders batch, whose chain reader returns the batch's own headers by
// number.
func TestFastSyncAnchorRejectsSideHeaders(t *testing.T) {
	t.Parallel()
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 1810, params.TestXDPoSMockChainConfig, nil)
	adaptor := blockchain.Engine().(*XDPoS.XDPoS)
	engine := adaptor.EngineV2
	firstV2 := blockchain.Config().XDPoS.V2.SwitchBlock.Uint64() + 1

	// With the snapshot, the header list is checked against it. The first v2
	// block is the switch whose list this test chain derives from its snapshot.
	firstSwitch := blockchain.GetHeaderByNumber(firstV2)
	forgedFirst := types.CopyHeader(firstSwitch)
	forgedFirst.Validators = append(forgedFirst.Validators, acc1Addr[:]...)
	assert.NoError(t, engine.CheckEpochSwitchMasternodes(blockchain, firstSwitch))
	assert.ErrorIs(t, engine.CheckEpochSwitchMasternodes(blockchain, forgedFirst), utils.ErrValidatorsNotLegit)

	// The first v2 block rebuilds its bootstrap snapshot on demand, so the
	// missing-snapshot cases use the second epoch switch.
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
	gapNumber, ok := blockchain.Config().XDPoS.GapBlockNumber(epochSwitch.Number.Uint64())
	require.True(t, ok)

	// A side header at the switch height whose list names only the attacker,
	// who is then the leader of every round and seals the header itself.
	attackerKey, err := crypto.GenerateKey()
	require.NoError(t, err)
	attacker, attackerSignFn, err := getSignerAndSignFn(attackerKey)
	require.NoError(t, err)
	side := types.CopyHeader(epochSwitch)
	side.Validators = attacker.Bytes()
	side.Coinbase = attacker
	sealHeader(blockchain, side, attacker, attackerSignFn)
	require.NotEqual(t, epochSwitch.Hash(), side.Hash())

	// Another header at the gap height has no snapshot, so a reader that
	// returns it stands for a node that never executed the gap block.
	otherGap := types.CopyHeader(blockchain.GetHeaderByNumber(gapNumber))
	otherGap.Time++
	snapshotHidden := func(headers ...*types.Header) consensus.ChainReader {
		return XDPoS.NewVerifyHeadersChainReader(blockchain, append([]*types.Header{otherGap}, headers...), nil)
	}
	isUnavailable := func(err error) bool {
		return errors.Is(err, consensus.ErrGapSnapshotUnavailable) || errors.Is(err, consensus.ErrMissingCanonicalGapHeader)
	}

	// Without the snapshot and without a pinned pivot, nothing authenticates
	// the list, not even on the canonical chain.
	assert.False(t, engine.HeaderOnFastSyncAnchor(epochSwitch))
	err = engine.CheckEpochSwitchMasternodes(snapshotHidden(), epochSwitch)
	assert.True(t, isUnavailable(err), "unanchored canonical switch: have %v", err)

	pivot := blockchain.GetHeaderByNumber(epochSwitch.Number.Uint64() + 5)
	require.NotNil(t, pivot)
	require.NoError(t, engine.TrustFastSyncPivot(pivot))

	// The pivot and its canonical ancestors are on the anchor. A side header at
	// the same height and a header above the pivot are not.
	assert.True(t, engine.HeaderOnFastSyncAnchor(pivot))
	assert.True(t, engine.HeaderOnFastSyncAnchor(epochSwitch))
	assert.False(t, engine.HeaderOnFastSyncAnchor(side))
	assert.False(t, engine.HeaderOnFastSyncAnchor(blockchain.CurrentHeader()))

	// The execution-time check accepts the anchored canonical switch and
	// still refuses the side header.
	assert.NoError(t, engine.CheckEpochSwitchMasternodes(snapshotHidden(), epochSwitch))
	err = engine.CheckEpochSwitchMasternodes(snapshotHidden(side), side)
	assert.True(t, isUnavailable(err), "side switch through the batch reader: have %v", err)

	// Full verification of the side header in a batch: the reader returns the
	// side header for its own height, and it must not count as anchored.
	// Taking it for anchored accepts the header, attacker list and seal alike.
	err = adaptor.VerifyHeader(snapshotHidden(side), side, true)
	assert.True(t, isUnavailable(err), "side switch in a VerifyHeaders batch: have %v", err)
}

// TestTrustFastSyncPivotKeepsCoveringAnchor checks that recording a pivot the
// anchor already covers leaves the anchor in place. A fast sync that resumes
// above a pivot the operator has since moved lower records that lower pivot.
// Lowering the anchor would stop covering the blocks between the two pivots. A
// pivot above the anchor still raises it.
func TestTrustFastSyncPivotKeepsCoveringAnchor(t *testing.T) {
	t.Parallel()
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 930, params.TestXDPoSMockChainConfig, nil)
	engine := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	header := func(n uint64) *types.Header {
		h := blockchain.GetHeaderByNumber(n)
		require.NotNil(t, h, "header %d", n)
		return h
	}

	require.NoError(t, engine.TrustFastSyncPivot(header(920)))
	require.NoError(t, engine.TrustFastSyncPivot(header(910)))
	assert.True(t, engine.HeaderOnFastSyncAnchor(header(920)), "a covered pivot lowered the anchor")
	assert.True(t, engine.HeaderOnFastSyncAnchor(header(915)))
	assert.False(t, engine.HeaderOnFastSyncAnchor(header(925)))

	require.NoError(t, engine.TrustFastSyncPivot(header(925)))
	assert.True(t, engine.HeaderOnFastSyncAnchor(header(925)), "a higher pivot did not raise the anchor")
}

// TestFastSyncAnchorConcurrentAccess records pivots while header verification
// reads the anchor. Whatever the order of the calls, the highest pivot has to
// remain: a lower one stored last would stop covering the blocks above it.
func TestFastSyncAnchorConcurrentAccess(t *testing.T) {
	t.Parallel()
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 930, params.TestXDPoSMockChainConfig, nil)
	const lowest, highest = uint64(905), uint64(925)

	for round := 0; round < 20; round++ {
		// A new engine on another database starts without an anchor.
		db := rawdb.NewMemoryDatabase()
		for n := lowest; n <= highest; n++ {
			rawdb.WriteCanonicalHash(db, blockchain.GetCanonicalHash(n), n)
		}
		adaptor, err := XDPoS.New(blockchain.Config(), db)
		require.NoError(t, err)
		engine := adaptor.EngineV2

		var wg sync.WaitGroup
		start := make(chan struct{})
		for n := lowest; n <= highest; n++ {
			header := blockchain.GetHeaderByNumber(n)
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				assert.NoError(t, engine.TrustFastSyncPivot(header))
			}()
			go func() {
				defer wg.Done()
				<-start
				engine.HeaderOnFastSyncAnchor(header)
			}()
		}
		close(start)
		wg.Wait()

		assert.True(t, engine.HeaderOnFastSyncAnchor(blockchain.GetHeaderByNumber(highest)))
		number, _, ok := rawdb.ReadFastSyncEpochAnchor(db)
		assert.True(t, ok)
		assert.Equal(t, highest, number, "stored anchor")
		require.NoError(t, adaptor.Close())
	}
}
