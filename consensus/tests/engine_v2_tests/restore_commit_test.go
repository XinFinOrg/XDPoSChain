package engine_v2_tests

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/engines/engine_v2"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// restartEngine starts a fresh v2 engine over the chain and initialises it from the head, the
// way a restarted node does: nothing it committed before survives in memory.
func restartEngine(t *testing.T, blockchain *core.BlockChain) *engine_v2.XDPoS_v2 {
	t.Helper()
	engine, err := engine_v2.NewFaker(blockchain.Config(), blockchain.ChainDb(), make(chan int, 1), make(chan types.Round, 1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := engine.Close(); err != nil {
			t.Errorf("closing restarted engine: %v", err)
		}
	})
	if err := engine.Initial(blockchain, blockchain.CurrentBlock()); err != nil {
		t.Fatal(err)
	}
	return engine
}

// TestInitialRestoresCommittedBlockAfterTimeout covers a restart right after timeouts: the
// head's QC alone does not complete a 3-chain, so the committed block has to be recovered
// from the most recent 3-chain below the head.
func TestInitialRestoresCommittedBlockAfterTimeout(t *testing.T) {
	t.Parallel()
	// Blocks 901..906 carry rounds 1..6, so the QC of 906 commits 904.
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 906, params.TestXDPoSMockChainConfig, nil)

	// Timeouts above 906: rounds 8 and 10 leave no 3-chain among the top blocks.
	blockCoinBase := "0x111000000000000000000000000000000123"
	for i, round := range []int64{8, 10} {
		currentBlock = CreateBlock(blockchain, params.TestXDPoSMockChainConfig, currentBlock, 907+i, round, blockCoinBase, signer, signFn, nil, nil, "")
		if err := blockchain.InsertBlock(currentBlock); err != nil {
			t.Fatal(err)
		}
	}

	engine := restartEngine(t, blockchain)
	committed := engine.GetLatestCommittedBlockInfo()
	if assert.NotNil(t, committed) {
		assert.Equal(t, uint64(904), committed.Number.Uint64())
		assert.Equal(t, blockchain.GetHeaderByNumber(904).Hash(), committed.Hash)
		assert.Equal(t, types.Round(4), committed.Round)
	}
}

// TestLatestCommittedBlockInfoIsSynchronised reads the committed block while the engine writes it
// under its lock, as commitBlocks does. The chain reads it on every side-chain import, so the read
// has to take the lock too; the race detector reports it otherwise.
func TestLatestCommittedBlockInfoIsSynchronised(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 901, params.TestXDPoSMockChainConfig, nil)
	engine := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 1000; i++ {
			engine.SetHighestCommitBlockFaker(&types.BlockInfo{Number: currentBlock.Number(), Hash: currentBlock.Hash(), Round: types.Round(i)})
		}
	}()
	for i := 0; i < 1000; i++ {
		_ = engine.GetLatestCommittedBlockInfo()
	}
	<-done
}

// TestInitialDoesNotCommitWithoutThreeChain covers a chain whose stored headers hold no 3-chain:
// nothing may be marked final early, so the committed block stays unknown.
func TestInitialDoesNotCommitWithoutThreeChain(t *testing.T) {
	t.Parallel()
	// Blocks 901 and 902 carry rounds 1 and 2; every block above skips a round.
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 902, params.TestXDPoSMockChainConfig, nil)

	blockCoinBase := "0x111000000000000000000000000000000123"
	for i, round := range []int64{4, 6, 8} {
		currentBlock = CreateBlock(blockchain, params.TestXDPoSMockChainConfig, currentBlock, 903+i, round, blockCoinBase, signer, signFn, nil, nil, "")
		if err := blockchain.InsertBlock(currentBlock); err != nil {
			t.Fatal(err)
		}
	}

	engine := restartEngine(t, blockchain)
	assert.Nil(t, engine.GetLatestCommittedBlockInfo())
}

// TestInitialDoesNotCommitOnUncertifiedParent covers a head that carries a valid QC for an older
// block instead of its parent. Verified on its own, such a header passes, so the walk must not
// take ParentHash as proof that the head's parent is certified.
func TestInitialDoesNotCommitOnUncertifiedParent(t *testing.T) {
	t.Parallel()
	// Blocks 901 and 902 carry rounds 1 and 2.
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 902, params.TestXDPoSMockChainConfig, nil)

	// 903..906 carry rounds 4, 6, 7, 8: rounds 6, 7, 8 are consecutive, but no QC certifies 906.
	blockCoinBase := "0x111000000000000000000000000000000123"
	for i, round := range []int64{4, 6, 7, 8} {
		currentBlock = CreateBlock(blockchain, params.TestXDPoSMockChainConfig, currentBlock, 903+i, round, blockCoinBase, signer, signFn, nil, nil, "")
		if err := blockchain.InsertBlock(currentBlock); err != nil {
			t.Fatal(err)
		}
	}

	// The head 907 is a child of 906 but carries the QC of 904.
	header := &types.Header{
		Root:       common.HexToHash("35999dded35e8db12de7e6c1471eb9670c162eec616ecebbaf4fddd4676fb930"),
		Number:     big.NewInt(907),
		ParentHash: currentBlock.Hash(),
		Coinbase:   common.HexToAddress(blockCoinBase),
		Extra:      generateV2Extra(9, blockchain.GetBlockByNumber(904), signer, signFn, nil),
	}
	head, err := createBlockFromHeader(blockchain, header, nil, signer, signFn, params.TestXDPoSMockChainConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := blockchain.InsertBlock(head); err != nil {
		t.Fatal(err)
	}
	if blockchain.CurrentBlock().Hash() != head.Hash() {
		t.Fatal("precondition: the head carries the QC of 904")
	}

	// A running node never sees a QC for 906, and no QC'd block below it completes a 3-chain.
	engine := restartEngine(t, blockchain)
	assert.Nil(t, engine.GetLatestCommittedBlockInfo())
}

// embeddedQC returns the QC a v2 block carries.
func embeddedQC(t *testing.T, block *types.Block) *types.QuorumCert {
	t.Helper()
	var extra types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(block.Extra(), &extra); err != nil {
		t.Fatal("Fail to decode extra data", err)
	}
	return extra.QuorumCert
}

// staleForkChain builds main blocks 901..906 at rounds 1..6 and a fork 902'..906' off 901 at
// rounds 3..7. It returns the QC that 903' carries: it certifies 902' at round 3, a block that
// no commit on the main chain at or above 902 descends from.
func staleForkChain(t *testing.T) (*core.BlockChain, *types.Block, common.Address, func(accounts.Account, []byte) ([]byte, error), *types.QuorumCert) {
	t.Helper()
	numOfForks, roundDifference := 5, 1
	blockchain, _, currentBlock, signer, signFn, forkHead := PrepareXDCTestBlockChainForV2Engine(t, 906, params.TestXDPoSMockChainConfig, &ForkedBlockOptions{numOfForkedBlocks: &numOfForks, forkedRoundDifference: &roundDifference})
	fork := forkHead
	for fork.NumberU64() > 903 {
		fork = blockchain.GetBlock(fork.ParentHash(), fork.NumberU64()-1)
	}
	staleQC := embeddedQC(t, fork)
	assert.Equal(t, uint64(902), staleQC.ProposedBlockInfo.Number.Uint64())
	assert.Equal(t, types.Round(3), staleQC.ProposedBlockInfo.Round)
	assert.NotEqual(t, blockchain.GetHeaderByNumber(902).Hash(), staleQC.ProposedBlockInfo.Hash, "the stale QC must certify the fork")
	return blockchain, currentBlock, signer, signFn, staleQC
}

// TestRestartRaisesHighestQCToRestoredCommit covers a head whose QC certifies an old block
// rather than its parent, which single-header verification lets through. initial takes
// highestQC from that QC, below the commit the restore walk then finds. The restore raises
// highestQC and the lock to the commit's 3-chain, and a later QC for a fork block between the
// two rounds leaves them there.
func TestRestartRaisesHighestQCToRestoredCommit(t *testing.T) {
	t.Parallel()
	blockchain, currentBlock, signer, signFn, staleQC := staleForkChain(t)

	// 907 extends 906 but carries the QC from 902, which certifies 901 at round 1.
	oldQC := embeddedQC(t, blockchain.GetBlockByNumber(902))
	assert.Equal(t, types.Round(1), oldQC.ProposedBlockInfo.Round)
	base := CreateBlock(blockchain, params.TestXDPoSMockChainConfig, currentBlock, 907, 8, "0x111000000000000000000000000000000123", signer, signFn, nil, nil, "")
	header := base.Header()
	extra := types.ExtraFields_v2{Round: 8, QuorumCert: oldQC}
	extraBytes, err := extra.EncodeToBytes()
	if err != nil {
		t.Fatal(err)
	}
	header.Extra = extraBytes
	leader, leaderSignFn := findSignerAndSignFn(blockchain, header, signer, signFn, params.TestXDPoSMockChainConfig)
	sealHeader(blockchain, header, leader, leaderSignFn)
	if err := blockchain.InsertBlock(types.NewBlockWithHeader(header)); err != nil {
		t.Fatal(err)
	}

	engine := restartEngine(t, blockchain)
	round, lock, highestQC, _, _, committed := engine.GetPropertiesFaker()
	if !assert.NotNil(t, committed) {
		return
	}
	// The restore walk commits 903 from the 3-chain 903, 904, 905 that 906's QC certifies.
	assert.Equal(t, blockchain.GetHeaderByNumber(903).Hash(), committed.Hash)
	assert.Equal(t, blockchain.GetHeaderByNumber(905).Hash(), highestQC.ProposedBlockInfo.Hash)
	assert.Equal(t, blockchain.GetHeaderByNumber(904).Hash(), lock.ProposedBlockInfo.Hash)
	assert.Greater(t, round, highestQC.ProposedBlockInfo.Round)

	assert.NoError(t, engine.ProcessQCFaker(blockchain, staleQC))
	_, lockAfter, highestQCAfter, _, _, commitAfter := engine.GetPropertiesFaker()
	assert.Equal(t, highestQC.ProposedBlockInfo.Hash, highestQCAfter.ProposedBlockInfo.Hash)
	assert.Equal(t, lock.ProposedBlockInfo.Hash, lockAfter.ProposedBlockInfo.Hash)
	assert.Equal(t, committed.Hash, commitAfter.Hash)
}

// TestProcessQCSkipsQCAtOrBelowCommit pins the processQC side on its own: with highestQC
// below the commit, a QC at or below the committed round for a branch off the commit must
// leave highestQC, the lock and the commit where they are.
func TestProcessQCSkipsQCAtOrBelowCommit(t *testing.T) {
	t.Parallel()
	blockchain, currentBlock, _, _, staleQC := staleForkChain(t)
	engine := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	// 906's QC certifies 905 and commits 903 at round 3.
	assert.NoError(t, engine.ProcessQCFaker(blockchain, embeddedQC(t, currentBlock)))
	_, lock, _, highestTC, _, committed := engine.GetPropertiesFaker()
	assert.Equal(t, blockchain.GetHeaderByNumber(903).Hash(), committed.Hash)
	assert.Equal(t, types.Round(3), committed.Round)

	// Put highestQC below the commit, where a restart onto a head with an old QC left it.
	lowQC := embeddedQC(t, blockchain.GetBlockByNumber(902))
	engine.SetPropertiesFaker(lowQC, highestTC)

	assert.NoError(t, engine.ProcessQCFaker(blockchain, staleQC))
	_, lockAfter, highestQCAfter, _, _, commitAfter := engine.GetPropertiesFaker()
	assert.Equal(t, lowQC.ProposedBlockInfo.Hash, highestQCAfter.ProposedBlockInfo.Hash)
	assert.Equal(t, lock.ProposedBlockInfo.Hash, lockAfter.ProposedBlockInfo.Hash)
	assert.Equal(t, committed.Hash, commitAfter.Hash)
}

// TestRestartReplacesQCOffRestoredCommit covers a head whose QC certifies a block of another
// fork at a higher round than the 3-chain the restore walk finds, and commits nothing itself.
// initial takes highestQC and the lock from that fork; the restore replaces both with the
// certificates of the commit's 3-chain, despite their lower rounds, and keeps the round.
func TestRestartReplacesQCOffRestoredCommit(t *testing.T) {
	t.Parallel()
	// Blocks 901..906 carry rounds 1..6, so the QC of 906 commits 903.
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 906, params.TestXDPoSMockChainConfig, nil)

	// A fork 902'..904' off 901 at rounds 10, 12, 14: no consecutive rounds, so no 3-chain.
	// 904' carries the QC for 903' at round 12, above every round of the main chain.
	forkCoinBase := "0x222000000000000000000000000000000123"
	fork := blockchain.GetBlockByNumber(901)
	for i, round := range []int64{10, 12, 14} {
		fork = CreateBlock(blockchain, params.TestXDPoSMockChainConfig, fork, 902+i, round, forkCoinBase, signer, signFn, nil, nil, "")
		if err := blockchain.InsertBlock(fork); err != nil {
			t.Fatal(err)
		}
	}
	forkQC := embeddedQC(t, fork)
	assert.Equal(t, uint64(903), forkQC.ProposedBlockInfo.Number.Uint64())
	assert.Equal(t, types.Round(12), forkQC.ProposedBlockInfo.Round)

	// 907 extends 906 but carries the fork's QC.
	base := CreateBlock(blockchain, params.TestXDPoSMockChainConfig, currentBlock, 907, 15, "0x111000000000000000000000000000000123", signer, signFn, nil, nil, "")
	header := base.Header()
	extra := types.ExtraFields_v2{Round: 15, QuorumCert: forkQC}
	extraBytes, err := extra.EncodeToBytes()
	if err != nil {
		t.Fatal(err)
	}
	header.Extra = extraBytes
	leader, leaderSignFn := findSignerAndSignFn(blockchain, header, signer, signFn, params.TestXDPoSMockChainConfig)
	sealHeader(blockchain, header, leader, leaderSignFn)
	if err := blockchain.InsertBlock(types.NewBlockWithHeader(header)); err != nil {
		t.Fatal(err)
	}
	if blockchain.CurrentBlock().Hash() != header.Hash() {
		t.Fatal("precondition: the head carries the fork's QC")
	}

	engine := restartEngine(t, blockchain)
	round, lock, highestQC, _, _, committed := engine.GetPropertiesFaker()
	if !assert.NotNil(t, committed) {
		return
	}
	// The restore walk commits 903 from the 3-chain 903, 904, 905 that 906's QC certifies.
	assert.Equal(t, blockchain.GetHeaderByNumber(903).Hash(), committed.Hash)
	assert.Equal(t, blockchain.GetHeaderByNumber(905).Hash(), highestQC.ProposedBlockInfo.Hash)
	assert.Equal(t, blockchain.GetHeaderByNumber(904).Hash(), lock.ProposedBlockInfo.Hash)
	// The round the fork's QC raised is kept, and the timeout backoff is re-armed for the
	// replacement highestQC.
	assert.Greater(t, round, forkQC.ProposedBlockInfo.Round)
	timerRound, timerHighestRound := engine.TimeoutRoundsFaker()
	assert.Equal(t, round, timerRound)
	assert.Equal(t, highestQC.ProposedBlockInfo.Round, timerHighestRound)
}

// offParentQCChain builds main blocks 901..905 at rounds 1..5, a fork block 905' off 904 at
// round 5, then 906 on 905 at round 6 carrying the QC for 905' instead of for 905, which
// single-header verification lets through, and 907 at round 7 certifying 906. The QC of 907
// commits 904 from the 3-chain 904, 905, 906; the QC 906 carries certifies 905', a child of
// that commit but not the parent of 906. It returns the chain, 905', 906 and 907.
func offParentQCChain(t *testing.T) (*core.BlockChain, *types.Block, *types.Block, *types.Block, common.Address, func(accounts.Account, []byte) ([]byte, error)) {
	t.Helper()
	blockchain, _, block905, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	blockCoinBase := "0x111000000000000000000000000000000123"

	fork := CreateBlock(blockchain, params.TestXDPoSMockChainConfig, blockchain.GetBlockByNumber(904), 905, 5, "0x222000000000000000000000000000000123", signer, signFn, nil, nil, "")
	if err := blockchain.InsertBlock(fork); err != nil {
		t.Fatal(err)
	}
	header := &types.Header{
		Root:       common.HexToHash("35999dded35e8db12de7e6c1471eb9670c162eec616ecebbaf4fddd4676fb930"),
		Number:     big.NewInt(906),
		ParentHash: block905.Hash(),
		Coinbase:   common.HexToAddress(blockCoinBase),
		Extra:      generateV2Extra(6, fork, signer, signFn, nil),
	}
	block906, err := createBlockFromHeader(blockchain, header, nil, signer, signFn, params.TestXDPoSMockChainConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := blockchain.InsertBlock(block906); err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, fork.Hash(), embeddedQC(t, block906).ProposedBlockInfo.Hash)

	block907 := CreateBlock(blockchain, params.TestXDPoSMockChainConfig, block906, 907, 7, blockCoinBase, signer, signFn, nil, nil, "")
	if err := blockchain.InsertBlock(block907); err != nil {
		t.Fatal(err)
	}
	return blockchain, fork, block906, block907, signer, signFn
}

// TestRestartDoesNotLockOnQCOffParent covers a restart onto a head whose QC certifies a block
// that carries a QC for a fork block rather than for its parent. processQC commits from the
// head's QC, so the restore walk does not run, and that QC must not become the lock.
func TestRestartDoesNotLockOnQCOffParent(t *testing.T) {
	t.Parallel()
	blockchain, fork, block906, block907, _, _ := offParentQCChain(t)
	if blockchain.CurrentBlock().Hash() != block907.Hash() {
		t.Fatal("precondition: 907 is the head")
	}

	engine := restartEngine(t, blockchain)
	_, lock, highestQC, _, _, committed := engine.GetPropertiesFaker()
	if !assert.NotNil(t, committed) {
		return
	}
	assert.Equal(t, blockchain.GetHeaderByNumber(904).Hash(), committed.Hash)
	assert.Equal(t, block906.Hash(), highestQC.ProposedBlockInfo.Hash)
	if lock != nil {
		assert.NotEqual(t, fork.Hash(), lock.ProposedBlockInfo.Hash)
	}
}

// TestRestartDoesNotLockOnQCOffRestoredCommit covers the restore walk over the same chain: the
// head carries an old QC, so the walk finds the commit, and the QC on the 3-chain's top block
// must not become the lock. The commit stands, since it follows ParentHash as commitBlocks does.
func TestRestartDoesNotLockOnQCOffRestoredCommit(t *testing.T) {
	t.Parallel()
	blockchain, fork, block906, block907, signer, signFn := offParentQCChain(t)

	// 908 extends 907 but carries the QC from 902, so initial commits nothing from it and the
	// restore walk runs.
	base := CreateBlock(blockchain, params.TestXDPoSMockChainConfig, block907, 908, 8, "0x111000000000000000000000000000000123", signer, signFn, nil, nil, "")
	head := base.Header()
	extra := types.ExtraFields_v2{Round: 8, QuorumCert: embeddedQC(t, blockchain.GetBlockByNumber(902))}
	extraBytes, err := extra.EncodeToBytes()
	if err != nil {
		t.Fatal(err)
	}
	head.Extra = extraBytes
	leader, leaderSignFn := findSignerAndSignFn(blockchain, head, signer, signFn, params.TestXDPoSMockChainConfig)
	sealHeader(blockchain, head, leader, leaderSignFn)
	if err := blockchain.InsertBlock(types.NewBlockWithHeader(head)); err != nil {
		t.Fatal(err)
	}
	if blockchain.CurrentBlock().Hash() != head.Hash() {
		t.Fatal("precondition: the head carries the QC from 902")
	}

	engine := restartEngine(t, blockchain)
	_, lock, highestQC, _, _, committed := engine.GetPropertiesFaker()
	if !assert.NotNil(t, committed) {
		return
	}
	assert.Equal(t, blockchain.GetHeaderByNumber(904).Hash(), committed.Hash)
	assert.Equal(t, block906.Hash(), highestQC.ProposedBlockInfo.Hash)
	if lock != nil {
		assert.NotEqual(t, fork.Hash(), lock.ProposedBlockInfo.Hash)
	}
}

func TestOffCommitLockIsClearedWithoutReplacement(t *testing.T) {
	t.Parallel()
	blockchain, _, block906, block907, signer, signFn := offParentQCChain(t)

	// 902'' and 903'' fork off 901 at rounds 10 and 12, so the QC 903'' carries is at round 10.
	blockCoinBase := "0x111000000000000000000000000000000123"
	fork := blockchain.GetBlockByNumber(901)
	for i, round := range []int64{10, 12} {
		fork = CreateBlock(blockchain, params.TestXDPoSMockChainConfig, fork, 902+i, round, blockCoinBase, signer, signFn, nil, nil, "")
		require.NoError(t, blockchain.InsertBlock(fork))
	}

	// 908 extends 907 but carries a QC for 903''.
	head, err := createBlockFromHeader(blockchain, &types.Header{
		Root:       block907.Root(),
		Number:     big.NewInt(908),
		ParentHash: block907.Hash(),
		Coinbase:   common.HexToAddress(blockCoinBase),
		Extra:      generateV2Extra(15, fork, signer, signFn, nil),
	}, nil, signer, signFn, params.TestXDPoSMockChainConfig)
	require.NoError(t, err)
	require.NoError(t, blockchain.InsertBlock(head))
	require.Equal(t, head.Hash(), blockchain.CurrentBlock().Hash())

	check := func(name string, engine *engine_v2.XDPoS_v2) {
		_, lock, highestQC, _, _, committed := engine.GetPropertiesFaker()
		require.NotNil(t, committed, name)
		assert.Equal(t, blockchain.GetHeaderByNumber(904).Hash(), committed.Hash, name)
		assert.Equal(t, block906.Hash(), highestQC.ProposedBlockInfo.Hash, name)
		assert.Nil(t, lock, name)
	}
	check("restart", restartEngine(t, blockchain))

	block909 := CreateBlock(blockchain, params.TestXDPoSMockChainConfig, head, 909, 16, blockCoinBase, signer, signFn, nil, nil, "")
	require.NoError(t, blockchain.InsertBlock(block909))
	engine := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	engine.SetHighestCommitBlockFaker(&types.BlockInfo{Number: block909.Number(), Hash: block909.Hash(), Round: 16})
	require.NoError(t, blockchain.SetHead(908))
	check("rewind", engine)
}
