package engine_v2_tests

import (
	"encoding/json"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/internal/testshort"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGetRewardStandbynodesFailsWithoutGapSnapshot covers a fast-synced node that
// lacks the gap snapshot of the epoch a reward checkpoint pays. GetStandbynodes then
// answers with an empty pool, and paying protectors and observers from it computes a
// state root the network does not agree with. GetRewardStandbynodes, which the
// reward checkpoint uses, must fail instead.
func TestGetRewardStandbynodesFailsWithoutGapSnapshot(t *testing.T) {
	t.Parallel()
	testshort.Skip(t)
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	require.NoError(t, err)
	var config params.ChainConfig
	require.NoError(t, json.Unmarshal(b, &config))
	config.XDPoS.V2.SwitchBlock.SetUint64(1800)
	config.XDPoS.V2.SwitchEpoch = 2

	blockchain, _, _, _, _ := PrepareXDCTestBlockChainWithProtectorObserver(t, 2999, &config)
	epoch := config.XDPoS.Epoch
	header2700 := blockchain.GetHeaderByNumber(epoch * 3)
	require.NotNil(t, header2700)

	adaptor := blockchain.Engine().(*XDPoS.XDPoS)
	want := adaptor.EngineV2.GetStandbynodes(blockchain, header2700)
	require.NotEmpty(t, want, "the test chain must have standby nodes for the epoch of 2700")
	got, err := adaptor.GetRewardStandbynodes(blockchain, header2700)
	require.NoError(t, err)
	assert.Equal(t, want, got)

	// Drop the snapshot of gap block 2250, which backs the epoch of 2700, as a fast
	// sync below its pivot leaves it, and read through an engine with cold caches.
	gapHeader := blockchain.GetHeaderByNumber(epoch*3 - config.XDPoS.Gap)
	require.NotNil(t, gapHeader)
	rawdb.DeleteXdposSnapshot(blockchain.ChainDb(), gapHeader.Hash())
	fresh, err := XDPoS.New(blockchain.Config(), blockchain.ChainDb())
	require.NoError(t, err)

	assert.Empty(t, fresh.GetStandbynodes(blockchain, header2700), "GetStandbynodes falls back to an empty pool")
	_, err = fresh.GetRewardStandbynodes(blockchain, header2700)
	assert.Error(t, err, "the reward path must not pay from an empty pool standing in for a missing snapshot")
}
