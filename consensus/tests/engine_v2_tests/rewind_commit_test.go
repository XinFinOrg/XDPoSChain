package engine_v2_tests

import (
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/engines/engine_v2"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// committedChain builds blocks up to 908, where 901..908 carry rounds 1..8, and processes the
// QC of 908, which certifies 907 and commits 905.
func committedChain(t *testing.T) (*core.BlockChain, *engine_v2.XDPoS_v2, common.Address, func(accounts.Account, []byte) ([]byte, error)) {
	t.Helper()
	blockchain, _, head, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 908, params.TestXDPoSMockChainConfig, nil)
	engine := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	require.NoError(t, engine.ProcessQCFaker(blockchain, embeddedQC(t, head)))
	require.Equal(t, blockchain.GetHeaderByNumber(905).Hash(), engine.GetLatestCommittedBlockInfo().Hash)
	return blockchain, engine, signer, signFn
}

func extendWithFork(t *testing.T, blockchain *core.BlockChain, engine *engine_v2.XDPoS_v2, parent *types.Block, rounds []int64, signer common.Address, signFn func(accounts.Account, []byte) ([]byte, error)) []*types.Block {
	t.Helper()
	fork := make([]*types.Block, 0, len(rounds))
	for _, round := range rounds {
		parent = CreateBlock(blockchain, params.TestXDPoSMockChainConfig, parent, int(parent.NumberU64())+1, round, "0x222000000000000000000000000000000123", signer, signFn, nil, nil, "")
		require.NoError(t, blockchain.InsertBlock(parent), "block %d", parent.NumberU64())
		require.Equal(t, parent.Hash(), blockchain.CurrentBlock().Hash(), "block %d is not the head", parent.NumberU64())
		require.NoError(t, engine.ProcessQCFaker(blockchain, embeddedQC(t, parent)), "QC of block %d", parent.NumberU64())
		fork = append(fork, parent)
	}
	return fork
}

func TestSetHeadBelowCommitFollowsNewBranch(t *testing.T) {
	t.Parallel()
	blockchain, engine, signer, signFn := committedChain(t)
	oldCommit := blockchain.GetHeaderByNumber(905).Hash()
	roundBefore, _, _, _, _, _ := engine.GetPropertiesFaker()

	require.NoError(t, blockchain.SetHead(904))
	require.Equal(t, uint64(904), blockchain.CurrentBlock().Number.Uint64())

	// 904's QC certifies 903, whose 3-chain 901, 902, 903 commits 901.
	round, lock, highestQC, _, _, committed := engine.GetPropertiesFaker()
	require.NotNil(t, committed)
	assert.Equal(t, blockchain.GetHeaderByNumber(901).Hash(), committed.Hash)
	assert.Equal(t, types.Round(1), committed.Round)
	assert.Equal(t, blockchain.GetHeaderByNumber(903).Hash(), highestQC.ProposedBlockInfo.Hash)
	require.NotNil(t, lock)
	assert.Equal(t, blockchain.GetHeaderByNumber(902).Hash(), lock.ProposedBlockInfo.Hash)
	assert.Equal(t, roundBefore, round)
	timerRound, timerHighestRound := engine.TimeoutRoundsFaker()
	assert.Equal(t, round, timerRound)
	assert.Equal(t, highestQC.ProposedBlockInfo.Round, timerHighestRound)

	// The QC of 908' certifies 907' and commits 905'.
	fork := extendWithFork(t, blockchain, engine, blockchain.GetBlockByNumber(904), []int64{9, 10, 11, 12}, signer, signFn)
	assert.NotEqual(t, oldCommit, fork[0].Hash())
	assert.Equal(t, fork[0].Hash(), engine.GetLatestCommittedBlockInfo().Hash)
}

func TestSetHeadBelowCommitReimportsSameChain(t *testing.T) {
	t.Parallel()
	blockchain, engine, _, _ := committedChain(t)
	oldCommit := engine.GetLatestCommittedBlockInfo()
	var removed []*types.Block
	for number := uint64(905); number <= 908; number++ {
		removed = append(removed, blockchain.GetBlockByNumber(number))
	}

	require.NoError(t, blockchain.SetHead(904))
	require.NotEqual(t, oldCommit.Hash, engine.GetLatestCommittedBlockInfo().Hash)

	for _, block := range removed {
		require.NoError(t, blockchain.InsertBlock(block))
		require.NoError(t, engine.ProcessQCFaker(blockchain, embeddedQC(t, block)))
	}
	assert.Equal(t, removed[3].Hash(), blockchain.CurrentBlock().Hash())
	assert.Equal(t, oldCommit, engine.GetLatestCommittedBlockInfo())
}

func TestSetHeadAtOrAboveCommitKeepsIt(t *testing.T) {
	t.Parallel()
	for _, target := range []uint64{906, 905} {
		blockchain, engine, _, _ := committedChain(t)
		committed := engine.GetLatestCommittedBlockInfo()
		require.NoError(t, blockchain.SetHead(target))
		assert.Same(t, committed, engine.GetLatestCommittedBlockInfo(), "rewind to %d", target)
	}
}

func TestSetHeadToFirstV2BlocksClearsCommit(t *testing.T) {
	t.Parallel()
	blockchain, engine, signer, signFn := committedChain(t)

	require.NoError(t, blockchain.SetHead(902))
	_, _, highestQC, _, _, committed := engine.GetPropertiesFaker()
	// No 3-chain ends at or below 902.
	assert.Nil(t, committed)
	assert.Equal(t, blockchain.GetHeaderByNumber(901).Hash(), highestQC.ProposedBlockInfo.Hash)

	fork := extendWithFork(t, blockchain, engine, blockchain.GetBlockByNumber(902), []int64{9, 10, 11, 12}, signer, signFn)
	assert.Equal(t, fork[0].Hash(), engine.GetLatestCommittedBlockInfo().Hash)
}

func TestSetHeadBelowV2SwitchReinitialises(t *testing.T) {
	t.Parallel()
	for _, target := range []uint64{900, 899} {
		blockchain, engine, signer, signFn := committedChain(t)
		switchBlock := blockchain.GetBlockByNumber(900)
		roundBefore := engine.GetCurrentRoundFaker()

		require.NoError(t, blockchain.SetHead(target))
		_, lock, highestQC, _, _, committed := engine.GetPropertiesFaker()
		assert.Nil(t, committed, "rewind to %d", target)
		assert.Nil(t, lock, "rewind to %d", target)
		assert.Equal(t, common.Hash{}, highestQC.ProposedBlockInfo.Hash, "rewind to %d", target)

		if target < 900 {
			require.NoError(t, blockchain.InsertBlock(switchBlock))
		}
		// A masternode asks for its turn on the switch block and needs its QC to propose 901.
		_, err := engine.YourTurn(blockchain, switchBlock.Header(), signer)
		require.NoError(t, err)
		round, _, highestQC, _, _, _ := engine.GetPropertiesFaker()
		assert.Equal(t, switchBlock.Hash(), highestQC.ProposedBlockInfo.Hash, "rewind to %d", target)
		assert.Equal(t, roundBefore, round, "rewind to %d", target)
		timerRound, timerHighestRound := engine.TimeoutRoundsFaker()
		assert.Equal(t, round, timerRound, "rewind to %d", target)
		assert.Equal(t, types.Round(0), timerHighestRound, "rewind to %d", target)

		// 901'..904': the QC of 904' certifies 903' and commits 901'.
		fork := extendWithFork(t, blockchain, engine, switchBlock, []int64{9, 10, 11, 12}, signer, signFn)
		assert.Equal(t, fork[0].Hash(), engine.GetLatestCommittedBlockInfo().Hash, "rewind to %d", target)
	}
}

// Block 901 carries the switch block's QC, whose round 0 does not exceed the blank QC's.
func TestSwitchBlockQCReplacesBlankQC(t *testing.T) {
	t.Parallel()
	for name, setup := range map[string]func(t *testing.T) (*core.BlockChain, *engine_v2.XDPoS_v2){
		"rewind to 901": func(t *testing.T) (*core.BlockChain, *engine_v2.XDPoS_v2) {
			blockchain, engine, _, _ := committedChain(t)
			require.NoError(t, blockchain.SetHead(901))
			return blockchain, engine
		},
		"rewind to 900, import 901": func(t *testing.T) (*core.BlockChain, *engine_v2.XDPoS_v2) {
			blockchain, engine, signer, signFn := committedChain(t)
			require.NoError(t, blockchain.SetHead(900))
			block := CreateBlock(blockchain, params.TestXDPoSMockChainConfig, blockchain.GetBlockByNumber(900), 901, 9, "0x222000000000000000000000000000000123", signer, signFn, nil, nil, "")
			require.NoError(t, blockchain.InsertBlock(block))
			_, err := engine.YourTurn(blockchain, block.Header(), signer)
			require.NoError(t, err)
			return blockchain, engine
		},
		"restart at 901": func(t *testing.T) (*core.BlockChain, *engine_v2.XDPoS_v2) {
			blockchain, _, _, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 901, params.TestXDPoSMockChainConfig, nil)
			return blockchain, restartEngine(t, blockchain)
		},
	} {
		t.Run(name, func(t *testing.T) {
			blockchain, engine := setup(t)
			_, _, highestQC, _, _, _ := engine.GetPropertiesFaker()
			switchHash := blockchain.GetHeaderByNumber(900).Hash()
			assert.Equal(t, switchHash, highestQC.ProposedBlockInfo.Hash)
			parent := engine.FindParentBlockToAssign(blockchain)
			require.NotNil(t, parent)
			assert.Equal(t, switchHash, parent.Hash())
		})
	}
}

func TestTimeoutIsSilentUntilReinitialised(t *testing.T) {
	t.Parallel()
	blockchain, engine, signer, signFn := committedChain(t)
	engine.Authorize(signer, signFn)
	switchHeader := blockchain.GetHeaderByNumber(900)
	require.NoError(t, blockchain.SetHead(900))

	for i := 0; i < engine.GetCurrentConfigFaker().TimeoutSyncThreshold; i++ {
		require.NoError(t, engine.OnCountdownTimeout(time.Now(), blockchain))
	}
	select {
	case msg := <-engine.BroadcastCh:
		t.Fatalf("broadcast %T before the engine is initialised again", msg)
	case <-time.After(200 * time.Millisecond):
	}

	_, err := engine.YourTurn(blockchain, switchHeader, signer)
	require.NoError(t, err)
	require.NoError(t, engine.OnCountdownTimeout(time.Now(), blockchain))
	select {
	case msg := <-engine.BroadcastCh:
		timeout, ok := msg.(*types.Timeout)
		require.True(t, ok, "broadcast %T, want a timeout", msg)
		assert.Equal(t, engine.GetCurrentRoundFaker(), timeout.Round)
	case <-time.After(5 * time.Second):
		t.Fatal("no timeout is sent after the engine is initialised again")
	}
}

func TestReorgAcrossV2SwitchUntilFirstCommit(t *testing.T) {
	t.Parallel()
	blockchain, _, _, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 902, params.TestXDPoSMockChainConfig, nil)
	engine := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	switchBlock := blockchain.GetBlockByNumber(900)
	old := blockchain.GetBlockByNumber(902)
	require.NoError(t, engine.ProcessQCFaker(blockchain, embeddedQC(t, old)))
	require.Nil(t, engine.GetLatestCommittedBlockInfo())

	// 901'..904' off the switch block; 903' overtakes 902.
	var fork []*types.Block
	parent := switchBlock
	for i, round := range []int64{3, 4, 5, 6} {
		parent = CreateBlock(blockchain, params.TestXDPoSMockChainConfig, parent, 901+i, round, "0x222000000000000000000000000000000123", signer, signFn, nil, nil, "")
		require.NoError(t, blockchain.InsertBlock(parent))
		require.NoError(t, engine.ProcessQCFaker(blockchain, embeddedQC(t, parent)))
		fork = append(fork, parent)
	}
	require.Equal(t, fork[3].Hash(), blockchain.CurrentBlock().Hash())
	require.Equal(t, fork[0].Hash(), engine.GetLatestCommittedBlockInfo().Hash)

	// The old branch overtakes the fork again, but would drop the committed 901'.
	parent = old
	for i, round := range []int64{7, 8} {
		parent = CreateBlock(blockchain, params.TestXDPoSMockChainConfig, parent, 903+i, round, "0x111000000000000000000000000000000123", signer, signFn, nil, nil, "")
		require.NoError(t, blockchain.InsertBlock(parent))
	}
	parent = CreateBlock(blockchain, params.TestXDPoSMockChainConfig, parent, 905, 9, "0x111000000000000000000000000000000123", signer, signFn, nil, nil, "")
	err := blockchain.InsertBlock(parent)
	require.ErrorIs(t, err, core.ErrLocalInsertRefused)
	assert.Equal(t, fork[3].Hash(), blockchain.CurrentBlock().Hash())
}
