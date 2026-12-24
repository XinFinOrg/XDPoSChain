package engine_v2_tests

import (
	"encoding/json"
	"fmt"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/eth/hooks"
	"github.com/XinFinOrg/XDPoSChain/internal/testshort"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rpc"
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
	epoch := config.XDPoS.Epoch

	// Reach the epoch switch at 4500, whose reward checkpoint is 2700.
	blockchain, _, currentBlock, signer, signFn := PrepareXDCTestBlockChainWithProtectorObserver(t, 2999, &config)
	for i := 3000; i <= int(epoch)*5; i++ {
		roundNumber := int64(i) - config.XDPoS.V2.SwitchBlock.Int64()
		// Empty blocks with zero rewards leave the state, and so the root, unchanged.
		block := CreateBlock(blockchain, &config, currentBlock, i, roundNumber, signer.Hex(), signer, signFn, nil, nil, currentBlock.Root().Hex())
		require.NoError(t, blockchain.InsertBlock(block))
		currentBlock = block
	}
	header2700 := blockchain.GetHeaderByNumber(epoch * 3)
	header4500 := blockchain.GetHeaderByNumber(epoch * 5)
	require.NotNil(t, header2700)
	require.NotNil(t, header4500)

	adaptor := blockchain.Engine().(*XDPoS.XDPoS)
	pool, err := adaptor.GetStandbynodes(blockchain, header2700)
	require.NoError(t, err)
	require.NotEmpty(t, pool, "the test chain must have standby nodes for the epoch of 2700")

	// A fast sync below its pivot leaves no gap snapshot; a fresh engine has cold caches.
	gapHeader := blockchain.GetHeaderByNumber(epoch*3 - config.XDPoS.Gap)
	require.NotNil(t, gapHeader)
	rawdb.DeleteXdposSnapshot(blockchain.ChainDb(), gapHeader.Hash())
	fresh, err := XDPoS.New(blockchain.Config(), blockchain.ChainDb())
	require.NoError(t, err)

	// Building the epoch switch info caches it with an empty pool, as header
	// verification below the pivot does; that cached pool must not be trusted.
	require.NotEmpty(t, fresh.EngineV2.GetMasternodes(blockchain, header2700))
	_, err = fresh.GetStandbynodes(blockchain, header2700)
	require.ErrorIs(t, err, consensus.ErrGapSnapshotUnavailable, "a missing snapshot must not read as an empty standby pool")

	// The failure is this node's, not the block's: it must not mark the block bad
	// nor drop the peer, whether bare or wrapped as a Finalize failure.
	require.True(t, core.IsLocalInsertError(err))
	require.True(t, core.IsLocalInsertError(fmt.Errorf("%w: %w", core.ErrFinalize, err)))

	// The reward hook propagates the error unchanged instead of paying no one.
	// The test helper keeps the tiered reward off; turn it on so the hook reads the pool.
	blockchain.Config().TIPFixedRewardBlock = big.NewInt(0)
	round, err := fresh.EngineV2.GetRoundNumber(header4500)
	require.NoError(t, err)
	_, _, _, err = hooks.GetSigningTxCount(fresh, blockchain, header4500, fresh.EngineV2.Config(uint64(round)))
	require.ErrorIs(t, err, consensus.ErrGapSnapshotUnavailable)

	// XDPoS_getMasternodesByNumber reports it as readable text.
	number := rpc.BlockNumber(header2700.Number.Int64())
	status := fresh.APIs(blockchain)[0].Service.(*XDPoS.API).GetMasternodesByNumber(&number)
	require.Contains(t, status.Error, consensus.ErrGapSnapshotUnavailable.Error())
	require.Empty(t, status.Masternodes)
}
