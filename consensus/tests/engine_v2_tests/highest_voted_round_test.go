package engine_v2_tests

import (
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/engines/engine_v2"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

// A vote records its round in the database before it is sent, and a new
// engine on the same database starts from that round instead of 0, so a
// restarted masternode cannot vote twice in one round.
func TestHighestVotedRoundSurvivesRestart(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 901, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	db := blockchain.ChainDb()

	if _, ok := rawdb.ReadXdposV2HighestVotedRound(db); ok {
		t.Fatal("highest voted round recorded before any vote")
	}
	if err := engineV2.ProposedBlockHandler(blockchain, currentBlock.Header()); err != nil {
		t.Fatal(err)
	}
	vote := expectVote(t, engineV2.BroadcastCh, 5*time.Second)
	assert.Equal(t, types.Round(1), vote.ProposedBlockInfo.Round)

	stored, ok := rawdb.ReadXdposV2HighestVotedRound(db)
	assert.True(t, ok)
	assert.Equal(t, uint64(1), stored)

	restarted, err := engine_v2.New(params.TestXDPoSMockChainConfig, db, make(chan int, 1), make(chan types.Round, 1))
	assert.NoError(t, err)
	_, _, _, _, highestVotedRound, _ := restarted.GetPropertiesFaker()
	assert.Equal(t, types.Round(1), highestVotedRound)
}
