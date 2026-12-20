package engine_v2_tests

import (
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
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

// TestSyncInfoConflictingQCStillAppliesTC covers a SyncInfo whose QC conflicts with the
// committed block and whose TC is valid. The QC is refused and leaves highestQC, the lock and
// the commit in place; the TC is processed on its own and advances the round.
func TestSyncInfoConflictingQCStillAppliesTC(t *testing.T) {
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
	// Move the commit to 904 so the fork's QC, which certifies 905', is above it.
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
	assert.Greater(t, forkExtra.QuorumCert.ProposedBlockInfo.Round, committed.Round)

	timeoutForSign := &types.TimeoutForSign{Round: types.Round(900), GapNumber: 450}
	sigHash := types.TimeoutSigHash(timeoutForSign).Bytes()
	tc := &types.TimeoutCert{
		Round: timeoutForSign.Round,
		Signatures: []types.Signature{
			SignHashByPK(acc1Key, sigHash),
			SignHashByPK(acc2Key, sigHash),
			SignHashByPK(acc3Key, sigHash),
			SignHashByPK(voterKey, sigHash),
		},
		GapNumber: timeoutForSign.GapNumber,
	}

	_, lockBefore, highestQCBefore, _, _, _ := engineV2.GetPropertiesFaker()
	err := engineV2.SyncInfoHandler(blockchain, &types.SyncInfo{HighestQuorumCert: forkExtra.QuorumCert, HighestTimeoutCert: tc})
	assert.ErrorIs(t, err, utils.ErrQCConflictsWithCommit)
	round, lockAfter, highestQCAfter, highestTC, _, commitAfter := engineV2.GetPropertiesFaker()
	assert.Equal(t, committed.Hash, commitAfter.Hash)
	assert.Equal(t, highestQCBefore.ProposedBlockInfo.Hash, highestQCAfter.ProposedBlockInfo.Hash)
	assert.Equal(t, lockBefore.ProposedBlockInfo.Hash, lockAfter.ProposedBlockInfo.Hash)
	assert.Equal(t, types.Round(900), highestTC.Round)
	assert.Equal(t, types.Round(901), round)
}

// TestProcessQCRefusesConflictDuringPartialReorg covers a canonical index caught
// mid-reorg. reorgLocked writes one marker per height and deletes the stale ones
// above the new head only at the end, so while it moves onto the committed
// branch the committed height can already name the commit while higher heights
// still name blocks of the branch being left. A QC for one of those blocks must
// still be refused: its ancestry, not the canonical index, decides.
func TestProcessQCRefusesConflictDuringPartialReorg(t *testing.T) {
	t.Parallel()
	// 903'..906' fork from 902, so the fork commits 903' while 903 is canonical.
	numOfForks := 4
	blockchain, _, currentBlock, signer, signFn, forkedBlock := PrepareXDCTestBlockChainForV2Engine(t, 906, params.TestXDPoSMockChainConfig, &ForkedBlockOptions{numOfForkedBlocks: &numOfForks})
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	var forkExtra types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(forkedBlock.Extra(), &forkExtra); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}

	// Extend the canonical branch with 907, whose round is above every fork
	// round, and 908, which carries the QC certifying 907.
	blockCoinBase := "0x111000000000000000000000000000000123"
	b907 := CreateBlock(blockchain, params.TestXDPoSMockChainConfig, currentBlock, int(currentBlock.NumberU64())+1, int64(forkExtra.Round)+10, blockCoinBase, signer, signFn, nil, nil, currentBlock.Header().Root.Hex())
	assert.NoError(t, blockchain.InsertBlock(b907))
	b908 := CreateBlock(blockchain, params.TestXDPoSMockChainConfig, b907, int(b907.NumberU64())+1, int64(forkExtra.Round)+11, blockCoinBase, signer, signFn, nil, nil, b907.Header().Root.Hex())
	assert.NoError(t, blockchain.InsertBlock(b908))
	var extra908 types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(b908.Extra(), &extra908); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	assert.Equal(t, b907.Hash(), extra908.QuorumCert.ProposedBlockInfo.Hash)

	// Commit 903' from the fork's QC.
	assert.NoError(t, engineV2.ProcessQCFaker(blockchain, forkExtra.QuorumCert))
	committed := engineV2.GetLatestCommittedBlockInfo()
	assert.Equal(t, uint64(903), committed.Number.Uint64())
	assert.NotEqual(t, blockchain.GetHeaderByNumber(903).Hash(), committed.Hash, "the commit must sit on the fork")
	assert.Greater(t, extra908.QuorumCert.ProposedBlockInfo.Round, committed.Round)

	// Freeze the index where a reorg onto 903' has written the committed height
	// but not yet removed the old branch's markers above it.
	rawdb.WriteCanonicalHash(blockchain.ChainDb(), committed.Hash, committed.Number.Uint64())
	assert.Equal(t, b907.Hash(), rawdb.ReadCanonicalHash(blockchain.ChainDb(), b907.NumberU64()))

	_, lockBefore, highestQCBefore, _, _, _ := engineV2.GetPropertiesFaker()
	err := engineV2.ProcessQCFaker(blockchain, extra908.QuorumCert)
	assert.ErrorIs(t, err, utils.ErrQCConflictsWithCommit)
	_, lockAfter, highestQCAfter, _, _, commitAfter := engineV2.GetPropertiesFaker()
	assert.Equal(t, committed.Hash, commitAfter.Hash)
	assert.Equal(t, highestQCBefore.ProposedBlockInfo.Hash, highestQCAfter.ProposedBlockInfo.Hash)
	assert.Equal(t, lockBefore.ProposedBlockInfo.Hash, lockAfter.ProposedBlockInfo.Hash)
}
