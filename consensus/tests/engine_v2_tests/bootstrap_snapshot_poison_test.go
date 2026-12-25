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

	forgedBatch := XDPoS.NewVerifyHeadersChainReader(blockchain, []*types.Header{forgeSwitchHeader(switchHeader, attacker)}, nil)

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

	t.Run("full verification and the re-execution guard replace a stored forged snapshot", func(t *testing.T) {
		for name, check := range map[string]func() error{
			"full verification":  func() error { return adaptor.VerifyHeader(blockchain, firstSwitch, true) },
			"re-execution guard": func() error { return engine.CheckEpochSwitchMasternodes(blockchain, firstSwitch) },
		} {
			poisoned := engine_v2.NewSnapshot(gapNumber, gapHash, []common.Address{attacker})
			require.NoError(t, engine_v2.StoreSnapshot(poisoned, db))
			engine.PurgeCachesFaker()
			assert.NoError(t, check(), name)
			rebuilt, err := engine_v2.LoadSnapshot(db, gapHash)
			require.NoError(t, err)
			assert.Equal(t, honestCandidates, rebuilt.NextEpochCandidates, name)
		}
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

// forgeSwitchHeader returns the v2 switch header with only the attacker in its
// masternode list. It keeps the vanity and seal layout.
func forgeSwitchHeader(switchHeader *types.Header, attacker common.Address) *types.Header {
	forged := types.CopyHeader(switchHeader)
	extra := make([]byte, utils.ExtraVanity+common.AddressLength+utils.ExtraSeal)
	copy(extra, switchHeader.Extra[:utils.ExtraVanity])
	copy(extra[utils.ExtraVanity:], attacker[:])
	forged.Extra = extra
	return forged
}

// TestReducedSecondV2SwitchIgnoresBootstrapSnapshot covers a first v2 epoch that
// skipped a round. The second v2 switch then sits below SwitchBlock+Epoch and
// reads the bootstrap snapshot too. While a forged v2 switch header is still the
// one the chain reader returns, the reduced check must not judge the honest
// second switch by it.
func TestReducedSecondV2SwitchIgnoresBootstrapSnapshot(t *testing.T) {
	t.Parallel()
	blockchain, _, parent, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 1798, params.TestXDPoSMockChainConfig, nil)
	adaptor := blockchain.Engine().(*XDPoS.XDPoS)
	config := blockchain.Config()
	switchNumber := config.XDPoS.V2.SwitchBlock.Uint64()

	// The parent has round 898. Skipping round 899 makes block 1799 the switch.
	secondSwitch := CreateBlock(blockchain, config, parent, 1799, 900, signer.Hex(), signer, signFn, nil, nil, parent.Root().Hex()).Header()
	isSwitch, _, err := adaptor.EngineV2.IsEpochSwitch(secondSwitch)
	require.NoError(t, err)
	require.True(t, isSwitch)
	bootstrapGap, _ := config.XDPoS.GapBlockNumber(switchNumber)
	gap, _ := config.XDPoS.GapBlockNumber(secondSwitch.Number.Uint64())
	require.Equal(t, bootstrapGap, gap)

	forged := forgeSwitchHeader(blockchain.GetHeaderByNumber(switchNumber), common.HexToAddress("0xbad"))
	forgedStored := XDPoS.NewVerifyHeadersChainReader(blockchain, []*types.Header{forged}, nil)
	assert.NoError(t, adaptor.VerifyHeader(forgedStored, secondSwitch, false))
}
