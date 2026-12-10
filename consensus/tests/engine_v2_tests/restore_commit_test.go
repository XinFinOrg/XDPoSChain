package engine_v2_tests

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/engines/engine_v2"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

// restartEngine starts a fresh v2 engine over the chain and initialises it from the head, the
// way a restarted node does: nothing it committed before survives in memory.
func restartEngine(t *testing.T, blockchain *core.BlockChain) *engine_v2.XDPoS_v2 {
	t.Helper()
	engine, err := engine_v2.NewFaker(blockchain.Config(), blockchain.ChainDb(), make(chan int, 1), make(chan types.Round, 1))
	if err != nil {
		t.Fatal(err)
	}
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
