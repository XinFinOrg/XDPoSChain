package engine_v2_tests

import (
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

func TestNormalReorgWhenNotInvolveCommittedBlock(t *testing.T) {
	t.Parallel()
	// create 3 forking blockss, so the committed block is not in the forking numbers
	var numOfForks = new(int)
	*numOfForks = 3
	blockchain, _, currentBlock, signer, signFn, forkedBlock := PrepareXDCTestBlockChainForV2Engine(t, 906, params.TestXDPoSMockChainConfig, &ForkedBlockOptions{numOfForkedBlocks: numOfForks})
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var extraField types.ExtraFields_v2
	err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &extraField)
	if err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	engineV2.ProcessQCFaker(blockchain, extraField.QuorumCert)
	assert.Equal(t, uint64(903), engineV2.GetLatestCommittedBlockInfo().Number.Uint64())
	blockCoinBase := "0x111000000000000000000000000000000123"
	newBlock := CreateBlock(blockchain, params.TestXDPoSMockChainConfig, forkedBlock, int(forkedBlock.NumberU64())+1, int64(extraField.Round)+10, blockCoinBase, signer, signFn, nil, nil, forkedBlock.Header().Root.Hex())
	err = blockchain.InsertBlock(newBlock)
	assert.Nil(t, err)
}

func TestShouldNotReorgCommittedBlock(t *testing.T) {
	t.Parallel()
	// create 4 forking blocks, so the committed block is in the forking numbers
	var numOfForks = new(int)
	*numOfForks = 4
	blockchain, _, currentBlock, signer, signFn, forkedBlock := PrepareXDCTestBlockChainForV2Engine(t, 906, params.TestXDPoSMockChainConfig, &ForkedBlockOptions{numOfForkedBlocks: numOfForks})
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var extraField types.ExtraFields_v2
	err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &extraField)
	if err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	engineV2.ProcessQCFaker(blockchain, extraField.QuorumCert)
	assert.Equal(t, uint64(903), engineV2.GetLatestCommittedBlockInfo().Number.Uint64())
	blockCoinBase := "0x111000000000000000000000000000000123"
	newBlock := CreateBlock(blockchain, params.TestXDPoSMockChainConfig, forkedBlock, int(forkedBlock.NumberU64())+1, int64(extraField.Round)+10, blockCoinBase, signer, signFn, nil, nil, forkedBlock.Header().Root.Hex())
	err = blockchain.InsertBlock(newBlock)
	assert.NotNil(t, err)
	assert.True(t, strings.Contains(err.Error(), "reorg"))
	assert.True(t, strings.Contains(err.Error(), "attack"))
}

// TestReorgOntoCommittedBlock covers a node whose commit moved onto a branch
// that is not canonical yet: the engine commits from QCs on any stored branch.
// Extending that branch past the canonical one must reorg onto the committed
// block, not refuse because the old chain has another block at its height.
func TestReorgOntoCommittedBlock(t *testing.T) {
	t.Parallel()
	// 903'..906' fork from 902, so the fork commits 903' while 903 is canonical.
	numOfForks := 4
	blockchain, _, currentBlock, signer, signFn, forkedBlock := PrepareXDCTestBlockChainForV2Engine(t, 906, params.TestXDPoSMockChainConfig, &ForkedBlockOptions{numOfForkedBlocks: &numOfForks})
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	assert.Equal(t, currentBlock.Hash(), blockchain.CurrentBlock().Hash())

	var forkExtra types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(forkedBlock.Extra(), &forkExtra); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	assert.NoError(t, engineV2.ProcessQCFaker(blockchain, forkExtra.QuorumCert))
	committed := engineV2.GetLatestCommittedBlockInfo()
	assert.Equal(t, uint64(903), committed.Number.Uint64())
	assert.NotEqual(t, blockchain.GetHeaderByNumber(903).Hash(), committed.Hash, "the commit must sit on the fork")

	blockCoinBase := "0x111000000000000000000000000000000123"
	newBlock := CreateBlock(blockchain, params.TestXDPoSMockChainConfig, forkedBlock, int(forkedBlock.NumberU64())+1, int64(forkExtra.Round)+1, blockCoinBase, signer, signFn, nil, nil, forkedBlock.Header().Root.Hex())
	assert.NoError(t, blockchain.InsertBlock(newBlock))
	assert.Equal(t, newBlock.Hash(), blockchain.CurrentBlock().Hash())
	assert.Equal(t, committed.Hash, blockchain.GetHeaderByNumber(903).Hash())
}

// TestProcessQCRefusesConflictWithCommit checks that a QC above the committed
// round for a block off the committed chain is refused before it moves
// highestQC or the commit, while a QC that extends the commit is processed.
func TestProcessQCRefusesConflictWithCommit(t *testing.T) {
	t.Parallel()
	numOfForks := 4
	blockchain, _, currentBlock, signer, signFn, forkedBlock := PrepareXDCTestBlockChainForV2Engine(t, 906, params.TestXDPoSMockChainConfig, &ForkedBlockOptions{numOfForkedBlocks: &numOfForks})
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var mainExtra, forkExtra types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &mainExtra); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	if err := utils.DecodeBytesExtraFields(forkedBlock.Extra(), &forkExtra); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	assert.NoError(t, engineV2.ProcessQCFaker(blockchain, mainExtra.QuorumCert))
	assert.Equal(t, blockchain.GetHeaderByNumber(903).Hash(), engineV2.GetLatestCommittedBlockInfo().Hash)

	// A QC on the committed chain still moves the commit.
	blockCoinBase := "0x111000000000000000000000000000000123"
	next := CreateBlock(blockchain, params.TestXDPoSMockChainConfig, currentBlock, int(currentBlock.NumberU64())+1, int64(mainExtra.Round)+2, blockCoinBase, signer, signFn, nil, nil, currentBlock.Header().Root.Hex())
	assert.NoError(t, blockchain.InsertBlock(next))
	var nextExtra types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(next.Extra(), &nextExtra); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	assert.NoError(t, engineV2.ProcessQCFaker(blockchain, nextExtra.QuorumCert))
	committed := engineV2.GetLatestCommittedBlockInfo()
	assert.Equal(t, blockchain.GetHeaderByNumber(904).Hash(), committed.Hash)

	// The fork's QC has a higher round than the commit but certifies 905'.
	assert.Greater(t, forkExtra.QuorumCert.ProposedBlockInfo.Round, committed.Round)
	_, lockBefore, highestQCBefore, _, _, _ := engineV2.GetPropertiesFaker()
	err := engineV2.ProcessQCFaker(blockchain, forkExtra.QuorumCert)
	assert.ErrorIs(t, err, utils.ErrQCConflictsWithCommit)
	_, lockAfter, highestQCAfter, _, _, commitAfter := engineV2.GetPropertiesFaker()
	assert.Equal(t, committed.Hash, commitAfter.Hash)
	assert.Equal(t, highestQCBefore.ProposedBlockInfo.Hash, highestQCAfter.ProposedBlockInfo.Hash)
	assert.Equal(t, lockBefore.ProposedBlockInfo.Hash, lockAfter.ProposedBlockInfo.Hash)
}
