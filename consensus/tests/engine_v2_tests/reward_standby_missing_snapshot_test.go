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

// TestGetStandbynodesFailsWithoutGapSnapshot covers a fast-synced node that lacks
// the gap snapshot of the epoch a reward checkpoint pays. Answering with an empty
// pool there would pay protectors and observers nothing and compute a state root
// the network does not agree with, so GetStandbynodes must fail instead, even
// when the epoch switch info it reads was cached with an empty pool.
func TestGetStandbynodesFailsWithoutGapSnapshot(t *testing.T) {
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
	pool, err := adaptor.GetStandbynodes(blockchain, header2700)
	require.NoError(t, err)
	require.NotEmpty(t, pool, "the test chain must have standby nodes for the epoch of 2700")

	// Drop the snapshot of gap block 2250, which backs the epoch of 2700, as a fast
	// sync below its pivot leaves it, and read through an engine with cold caches.
	gapHeader := blockchain.GetHeaderByNumber(epoch*3 - config.XDPoS.Gap)
	require.NotNil(t, gapHeader)
	rawdb.DeleteXdposSnapshot(blockchain.ChainDb(), gapHeader.Hash())
	fresh, err := XDPoS.New(blockchain.Config(), blockchain.ChainDb())
	require.NoError(t, err)

	// Building the epoch switch info caches it with an empty pool, as header
	// verification below the pivot does; that cached pool must not be trusted.
	require.NotEmpty(t, fresh.EngineV2.GetMasternodes(blockchain, header2700))
	_, err = fresh.GetStandbynodes(blockchain, header2700)
	assert.Error(t, err, "a missing snapshot must not read as an empty standby pool")
}
