package engine_v2_tests

import (
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countingChainReader counts the parent lookups the committed-ancestry walk makes.
type countingChainReader struct {
	consensus.ChainReader
	headers int
}

func (c *countingChainReader) GetHeader(hash common.Hash, number uint64) *types.Header {
	c.headers++
	return c.ChainReader.GetHeader(hash, number)
}

// committedInfo returns the BlockInfo of a stored v2 header, as the engine records a commit.
func committedInfo(t *testing.T, header *types.Header) *types.BlockInfo {
	t.Helper()
	var extra types.ExtraFields_v2
	require.NoError(t, utils.DecodeBytesExtraFields(header.Extra, &extra))
	return &types.BlockInfo{Number: header.Number, Hash: header.Hash(), Round: extra.Round}
}

// TestConflictCheckWorkStaysBoundedWhileCommitStalls covers a commit that stops moving while
// blocks keep being certified, which timeouts breaking every 3-chain cause. The ancestry check
// used to walk the whole gap down to the committed height for every QC, under the engine lock,
// so the work grew with the length of the stall. Each QC now walks only to the last block
// already proven to descend from the commit.
func TestConflictCheckWorkStaysBoundedWhileCommitStalls(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 950, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	committed := committedInfo(t, blockchain.GetHeaderByNumber(902))
	engineV2.SetHighestCommitBlockFaker(committed)

	reader := &countingChainReader{ChainReader: blockchain}
	var first, last int
	for number := uint64(903); number <= currentBlock.NumberU64(); number++ {
		header := blockchain.GetHeaderByNumber(number)
		qc := &types.QuorumCert{ProposedBlockInfo: committedInfo(t, header)}
		require.Greater(t, qc.ProposedBlockInfo.Round, committed.Round)

		reader.headers = 0
		require.False(t, engineV2.ConflictsWithCommittedBlockFaker(reader, qc, header), "block %d descends from the commit", number)
		if number == 903 {
			first = reader.headers
		}
		last = reader.headers
	}
	// 903 sits right above the commit and walks one step. 950 is 48 blocks above it: without
	// the cache it walked all of them, with it the walk stops at 949, proven by the QC before.
	assert.Equal(t, 1, first)
	assert.Equal(t, 1, last)

	// The same QC again, as ProposedBlockHandler, VoteHandler and SyncInfoHandler each deliver
	// it, is answered without a lookup.
	reader.headers = 0
	qc := &types.QuorumCert{ProposedBlockInfo: committedInfo(t, currentBlock.Header())}
	assert.False(t, engineV2.ConflictsWithCommittedBlockFaker(reader, qc, currentBlock.Header()))
	assert.Equal(t, 0, reader.headers)
}

// TestConflictCheckCacheResetsWhenCommitMoves covers the cache across a commit change. The
// commit moves to a descendant of the old one, and a block proven to descend from the old
// commit can sit on a branch off the new one, so the proofs must not outlive the commit they
// were made against.
func TestConflictCheckCacheResetsWhenCommitMoves(t *testing.T) {
	t.Parallel()
	// 903'..906' fork from 902.
	numOfForks := 4
	blockchain, _, _, _, _, forkedBlock := PrepareXDCTestBlockChainForV2Engine(t, 906, params.TestXDPoSMockChainConfig, &ForkedBlockOptions{numOfForkedBlocks: &numOfForks})
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	fork := forkedBlock.Header()
	qc := &types.QuorumCert{ProposedBlockInfo: committedInfo(t, fork)}

	// Committed at 902, the fork point: the fork block descends from it and is cached.
	engineV2.SetHighestCommitBlockFaker(committedInfo(t, blockchain.GetHeaderByNumber(902)))
	require.False(t, engineV2.ConflictsWithCommittedBlockFaker(blockchain, qc, fork))

	// The commit moves to the canonical 903, which the fork does not carry.
	moved := committedInfo(t, blockchain.GetHeaderByNumber(903))
	require.Greater(t, qc.ProposedBlockInfo.Round, moved.Round)
	engineV2.SetHighestCommitBlockFaker(moved)
	assert.True(t, engineV2.ConflictsWithCommittedBlockFaker(blockchain, qc, fork), "a proof against the old commit was reused")

	// A conflict is not cached: asking again still refuses.
	assert.True(t, engineV2.ConflictsWithCommittedBlockFaker(blockchain, qc, fork))
}
