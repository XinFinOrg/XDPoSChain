package engine_v2_tests

import (
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/engines/engine_v2"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestReducedFirstV2SwitchIgnoresBootstrapSnapshot covers a fast sync peer that
// keeps the honest gap header but replaces the v2 switch header S, which a
// reduced v1 check accepts. The bootstrap snapshot is keyed by the gap hash and
// derived from S, and the reduced pass can store it from the batch's S
// (initial(), and the bootstrap rebuild behind verifyQC's epoch info lookup).
// Once the pinned pivot refused the forged branch, whatever that pass left
// behind must not make the reduced check reject the honest first v2 switch, and
// every honest peer with it. Whether such a snapshot is stored at all is the
// bootstrap snapshot's own rule, not this check's, so it is not asserted here.
// Full verification on import still checks the list against the snapshot
// derived from the canonical switch header.
func TestReducedFirstV2SwitchIgnoresBootstrapSnapshot(t *testing.T) {
	t.Parallel()
	blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 910, params.TestXDPoSMockChainConfig, nil)
	adaptor := blockchain.Engine().(*XDPoS.XDPoS)
	engine := adaptor.EngineV2
	db := blockchain.ChainDb()
	switchNumber := blockchain.Config().XDPoS.V2.SwitchBlock.Uint64()

	switchHeader := blockchain.GetHeaderByNumber(switchNumber)
	firstSwitch := blockchain.GetHeaderByNumber(switchNumber + 1)
	require.NotNil(t, firstSwitch)
	gapNumber, ok := blockchain.Config().XDPoS.GapBlockNumber(switchNumber)
	require.True(t, ok)
	gapHash := blockchain.GetHeaderByNumber(gapNumber).Hash()

	honestSnap, err := engine_v2.LoadSnapshot(db, gapHash)
	require.NoError(t, err, "initial() stores the bootstrap snapshot")
	honestCandidates := honestSnap.NextEpochCandidates

	attackerKey, err := crypto.GenerateKey()
	require.NoError(t, err)
	attacker := crypto.PubkeyToAddress(attackerKey.PublicKey)

	// The forged S keeps the vanity and seal layout and names only the attacker.
	forgedSwitch := types.CopyHeader(switchHeader)
	extra := make([]byte, utils.ExtraVanity+common.AddressLength+utils.ExtraSeal)
	copy(extra, switchHeader.Extra[:utils.ExtraVanity])
	copy(extra[utils.ExtraVanity:], attacker[:])
	forgedSwitch.Extra = extra
	require.NotEqual(t, switchHeader.Hash(), forgedSwitch.Hash())
	forgedBatch := XDPoS.NewVerifyHeadersChainReader(blockchain, []*types.Header{forgedSwitch}, nil)

	assertHonestFirstSwitchPasses := func(t *testing.T) {
		t.Helper()
		engine.PurgeCachesFaker()
		assert.NoError(t, adaptor.VerifyHeader(blockchain, firstSwitch, false), "honest first v2 switch on a reduced check")
	}

	t.Run("honest retry after a forged switch header in the batch", func(t *testing.T) {
		rawdb.DeleteXdposSnapshot(db, gapHash)
		engine.PurgeCachesFaker()

		// The forged batch: the reader returns the forged S for the switch height.
		// A reduced check records no verdict, so the honest header is checked
		// again below.
		_ = adaptor.VerifyHeader(forgedBatch, firstSwitch, false)

		// The retry with an honest peer in the same run, with whatever the forged
		// pass cached, then after a restart, with only what it stored.
		assert.NoError(t, adaptor.VerifyHeader(blockchain, firstSwitch, false), "honest first v2 switch, forged snapshot cached")
		assertHonestFirstSwitchPasses(t)
	})

	t.Run("reduced check ignores a stored bootstrap snapshot", func(t *testing.T) {
		poisoned := engine_v2.NewSnapshot(gapNumber, gapHash, []common.Address{attacker})
		require.NoError(t, engine_v2.StoreSnapshot(poisoned, db))
		assertHonestFirstSwitchPasses(t)
	})

	t.Run("full verification still checks the first v2 switch", func(t *testing.T) {
		rawdb.DeleteXdposSnapshot(db, gapHash)
		engine.PurgeCachesFaker()

		// The full check rebuilds the snapshot from the canonical switch header.
		assert.NoError(t, adaptor.VerifyHeader(blockchain, firstSwitch, true))
		rebuilt, err := engine_v2.LoadSnapshot(db, gapHash)
		require.NoError(t, err)
		assert.Equal(t, honestCandidates, rebuilt.NextEpochCandidates)

		forgedFirst := types.CopyHeader(firstSwitch)
		forgedFirst.Validators = append(forgedFirst.Validators, attacker[:]...)
		assert.ErrorIs(t, adaptor.VerifyHeader(blockchain, forgedFirst, true), utils.ErrValidatorsNotLegit)
	})
}
