package engine_v2_tests

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/metrics"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestVotedRoundSurvivesRestart checks that the highest round a node voted in
// is kept across a restart: an engine rebuilt on the same database must not
// vote again in that round, and must still vote in later rounds.
func TestVotedRoundSurvivesRestart(t *testing.T) {
	t.Parallel()
	config := params.TestXDPoSMockChainConfig
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 906, config, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2

	// Vote for block 906 in round 6.
	engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)
	require.NoError(t, engineV2.ProposedBlockHandler(blockchain, currentBlock.Header()))
	vote := expectVote(t, engineV2.BroadcastCh, 5*time.Second)
	require.Equal(t, types.Round(6), vote.ProposedBlockInfo.Round)

	// Restart: a fresh engine on the same database, same signer.
	restarted := XDPoS.NewFaker(blockchain.ChainDb(), config)
	restarted.Authorize(signer, signFn)
	restartedV2 := restarted.EngineV2
	_, _, _, _, highestVotedRound, _ := restartedV2.GetPropertiesFaker()
	assert.Equal(t, types.Round(6), highestVotedRound, "restarted engine must load the voted round")

	// The same proposal in the same round must not get a second vote.
	restartedV2.SetNewRoundFaker(blockchain, types.Round(5), false)
	require.NoError(t, restartedV2.ProposedBlockHandler(blockchain, currentBlock.Header()))
	expectNoVote(t, restartedV2.BroadcastCh, time.Second)

	// A proposal in the next round is voted for as usual.
	blockNum := 907
	block907 := CreateBlock(blockchain, config, currentBlock, blockNum, 7, fmt.Sprintf("0x111000000000000000000000000000000%03d", blockNum), signer, signFn, nil, nil, "")
	require.NoError(t, blockchain.InsertBlock(block907))
	require.NoError(t, restartedV2.ProposedBlockHandler(blockchain, block907.Header()))
	vote = expectVote(t, restartedV2.BroadcastCh, 5*time.Second)
	require.Equal(t, types.Round(7), vote.ProposedBlockInfo.Round)
	require.Equal(t, block907.Hash(), vote.ProposedBlockInfo.Hash)
}

// keyRecorder captures the key of a single write.
type keyRecorder struct{ key []byte }

func (r *keyRecorder) Put(key []byte, value []byte) error {
	r.key = common.CopyBytes(key)
	return nil
}

func (r *keyRecorder) Delete(key []byte) error { return nil }

// votedRoundDB fails every write of the voted round with putErr, and every
// lookup of it with hasErr, if set.
type votedRoundDB struct {
	ethdb.Database
	key    []byte
	putErr error
	hasErr error
}

func (db *votedRoundDB) Put(key []byte, value []byte) error {
	if db.putErr != nil && bytes.Equal(key, db.key) {
		return db.putErr
	}
	return db.Database.Put(key, value)
}

func (db *votedRoundDB) Has(key []byte) (bool, error) {
	if db.hasErr != nil && bytes.Equal(key, db.key) {
		return false, db.hasErr
	}
	return db.Database.Has(key)
}

// votedRoundKey returns the database key of the highest voted round.
func votedRoundKey(t *testing.T) []byte {
	t.Helper()
	rec := &keyRecorder{}
	require.NoError(t, rawdb.WriteXdposV2HighestVotedRound(rec, 0))
	require.NotEmpty(t, rec.key)
	return rec.key
}

// votedRoundUnavailableCount reads the counter of votes dropped because the
// voted round could not be read or recorded. Tests that compare it must not
// run in parallel with each other.
func votedRoundUnavailableCount(t *testing.T) int64 {
	t.Helper()
	counter, ok := metrics.Get("consensus/voted-round-unavailable").(*metrics.Counter)
	if !ok {
		t.Fatal("consensus/voted-round-unavailable is not registered in the metrics registry")
	}
	return counter.Snapshot().Count()
}

// TestUnknownVotedRoundRefusesToVote checks that an engine whose persisted
// voted round cannot be read, or is malformed, refuses to vote in any round
// instead of reading the record as "never voted": neither in the round the
// node voted in before the restart, nor in a later one. The proposal is still
// handled without an error, so the block keeps being relayed, and the record
// is left as it is for the operator to clear.
func TestUnknownVotedRoundRefusesToVote(t *testing.T) {
	config := params.TestXDPoSMockChainConfig
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 906, config, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	key := votedRoundKey(t)

	// Vote for block 906 in round 6, which records round 6.
	engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)
	require.NoError(t, engineV2.ProposedBlockHandler(blockchain, currentBlock.Header()))
	vote := expectVote(t, engineV2.BroadcastCh, 5*time.Second)
	require.Equal(t, types.Round(6), vote.ProposedBlockInfo.Round)

	blockNum := 907
	block907 := CreateBlock(blockchain, config, currentBlock, blockNum, 7, fmt.Sprintf("0x111000000000000000000000000000000%03d", blockNum), signer, signFn, nil, nil, "")
	require.NoError(t, blockchain.InsertBlock(block907))

	// expectRefusal restarts an engine on db and checks it votes in neither
	// round 6 nor round 7.
	expectRefusal := func(t *testing.T, db ethdb.Database) {
		restarted := XDPoS.NewFaker(db, config)
		restarted.Authorize(signer, signFn)
		restartedV2 := restarted.EngineV2
		before := votedRoundUnavailableCount(t)

		restartedV2.SetNewRoundFaker(blockchain, types.Round(5), false)
		require.NoError(t, restartedV2.ProposedBlockHandler(blockchain, currentBlock.Header()), "a refused vote must not fail the handler")
		expectNoVote(t, restartedV2.BroadcastCh, time.Second)

		require.NoError(t, restartedV2.ProposedBlockHandler(blockchain, block907.Header()), "a refused vote must not fail the handler")
		expectNoVote(t, restartedV2.BroadcastCh, time.Second)

		_, _, _, _, highestVotedRound, _ := restartedV2.GetPropertiesFaker()
		assert.Equal(t, types.Round(0), highestVotedRound, "a refused vote must not advance the voted round")
		assert.Equal(t, before+2, votedRoundUnavailableCount(t), "each refused vote must be counted")
	}

	t.Run("unreadable", func(t *testing.T) {
		expectRefusal(t, &votedRoundDB{Database: blockchain.ChainDb(), key: key, hasErr: errors.New("io error")})
		round, err := rawdb.ReadXdposV2HighestVotedRound(blockchain.ChainDb())
		require.NoError(t, err)
		assert.Equal(t, uint64(6), round, "the record must be left as it is")
	})

	t.Run("malformed", func(t *testing.T) {
		malformed := []byte{0, 0, 0, 6}
		require.NoError(t, blockchain.ChainDb().Put(key, malformed))
		expectRefusal(t, blockchain.ChainDb())
		stored, err := blockchain.ChainDb().Get(key)
		require.NoError(t, err)
		assert.Equal(t, malformed, stored, "the record must be left as it is")
	})
}

// TestVotedRoundWrittenBeforeVote checks that sendVote stores the voted round
// before it signs the vote, and that a node whose write fails neither signs,
// keeps nor broadcasts a vote, yet handles the proposal without an error so
// that the block is still relayed. The failing case runs first, while the
// shared chain database holds no voted round. Not parallel: it compares the
// consensus/voted-round-unavailable counter.
func TestVotedRoundWrittenBeforeVote(t *testing.T) {
	config := params.TestXDPoSMockChainConfig
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 906, config, nil)

	key := votedRoundKey(t)

	// newEngine builds an engine on db whose signer records, per signed hash,
	// the voted round stored in db at the time of signing.
	newEngine := func(db *votedRoundDB) (*XDPoS.XDPoS, map[common.Hash]uint64, *sync.Mutex) {
		var mu sync.Mutex
		storedAtSign := map[common.Hash]uint64{}
		engine := XDPoS.NewFaker(db, config)
		engine.Authorize(signer, func(account accounts.Account, hash []byte) ([]byte, error) {
			mu.Lock()
			// A read error leaves 0, which no assertion below accepts.
			storedAtSign[common.BytesToHash(hash)], _ = rawdb.ReadXdposV2HighestVotedRound(db)
			mu.Unlock()
			return signFn(account, hash)
		})
		return engine, storedAtSign, &mu
	}

	t.Run("write fails", func(t *testing.T) {
		db := &votedRoundDB{Database: blockchain.ChainDb(), key: key, putErr: errors.New("disk full")}
		engine, storedAtSign, mu := newEngine(db)
		engineV2 := engine.EngineV2
		engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)
		before := votedRoundUnavailableCount(t)
		require.NoError(t, engineV2.ProposedBlockHandler(blockchain, currentBlock.Header()), "a failed write must not fail the handler, or the block is not relayed")
		expectNoVote(t, engineV2.BroadcastCh, time.Second)
		assert.Equal(t, before+1, votedRoundUnavailableCount(t), "a failed write must be counted")
		_, _, _, _, highestVotedRound, _ := engineV2.GetPropertiesFaker()
		assert.Equal(t, types.Round(0), highestVotedRound, "a failed vote must not advance the voted round")
		mu.Lock()
		signed := len(storedAtSign)
		mu.Unlock()
		assert.Zero(t, signed, "a vote whose round cannot be stored must not be signed")
	})

	t.Run("write succeeds", func(t *testing.T) {
		db := &votedRoundDB{Database: blockchain.ChainDb(), key: key}
		engine, storedAtSign, mu := newEngine(db)
		engineV2 := engine.EngineV2
		engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)
		require.NoError(t, engineV2.ProposedBlockHandler(blockchain, currentBlock.Header()))
		vote := expectVote(t, engineV2.BroadcastCh, 5*time.Second)
		require.Equal(t, types.Round(6), vote.ProposedBlockInfo.Round)
		voteHash := types.VoteSigHash(&types.VoteForSign{ProposedBlockInfo: vote.ProposedBlockInfo, GapNumber: vote.GapNumber})
		mu.Lock()
		stored, signed := storedAtSign[voteHash]
		mu.Unlock()
		require.True(t, signed, "the vote must be signed by the engine's signer")
		assert.Equal(t, uint64(6), stored, "the voted round must be stored before the vote is signed")
	})
}

// TestVotedRoundKeptWhenSigningFails checks that once the voted round is
// recorded, the in-memory round advances with it even if signing the vote then
// fails: memory and disk agree, and the node forfeits its vote in that round
// rather than signing in it later.
func TestVotedRoundKeptWhenSigningFails(t *testing.T) {
	t.Parallel()
	config := params.TestXDPoSMockChainConfig
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 906, config, nil)

	engine := XDPoS.NewFaker(blockchain.ChainDb(), config)
	signErr := errors.New("signer unavailable")
	var failSigning sync.Mutex // guards failing
	failing := true
	engine.Authorize(signer, func(account accounts.Account, hash []byte) ([]byte, error) {
		failSigning.Lock()
		defer failSigning.Unlock()
		if failing {
			return nil, signErr
		}
		return signFn(account, hash)
	})
	engineV2 := engine.EngineV2

	engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)
	require.ErrorContains(t, engineV2.ProposedBlockHandler(blockchain, currentBlock.Header()), signErr.Error())
	expectNoVote(t, engineV2.BroadcastCh, time.Second)

	round, err := rawdb.ReadXdposV2HighestVotedRound(blockchain.ChainDb())
	require.NoError(t, err)
	assert.Equal(t, uint64(6), round, "the round is recorded before signing")
	_, _, _, _, highestVotedRound, _ := engineV2.GetPropertiesFaker()
	assert.Equal(t, types.Round(6), highestVotedRound, "memory must agree with the record")

	// With the signer back, the same round still gets no vote.
	failSigning.Lock()
	failing = false
	failSigning.Unlock()
	require.NoError(t, engineV2.ProposedBlockHandler(blockchain, currentBlock.Header()))
	expectNoVote(t, engineV2.BroadcastCh, time.Second)
}

// TestResetHighestVotedRound checks that ResetHighestVotedRound, which the
// --set-head rollback calls, forgets the voted round on disk and in memory,
// including a record the engine could not read, so the node votes again in a
// round it voted in before.
func TestResetHighestVotedRound(t *testing.T) {
	t.Parallel()
	config := params.TestXDPoSMockChainConfig
	blockchain, _, currentBlock, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 906, config, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	key := votedRoundKey(t)

	// Vote for block 906 in round 6, which records round 6.
	engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)
	require.NoError(t, engineV2.ProposedBlockHandler(blockchain, currentBlock.Header()))
	vote := expectVote(t, engineV2.BroadcastCh, 5*time.Second)
	require.Equal(t, types.Round(6), vote.ProposedBlockInfo.Round)

	// expectVoteAfterReset restarts an engine on the chain database, resets
	// it, and checks that it votes in round 6 again.
	expectVoteAfterReset := func(t *testing.T) {
		restarted := XDPoS.NewFaker(blockchain.ChainDb(), config)
		restarted.Authorize(signer, signFn)
		restartedV2 := restarted.EngineV2

		require.NoError(t, restartedV2.ResetHighestVotedRound())
		has, err := blockchain.ChainDb().Has(key)
		require.NoError(t, err)
		assert.False(t, has, "the record must be removed")
		_, _, _, _, highestVotedRound, _ := restartedV2.GetPropertiesFaker()
		assert.Equal(t, types.Round(0), highestVotedRound, "the in-memory round must be cleared")

		restartedV2.SetNewRoundFaker(blockchain, types.Round(5), false)
		require.NoError(t, restartedV2.ProposedBlockHandler(blockchain, currentBlock.Header()))
		vote := expectVote(t, restartedV2.BroadcastCh, 5*time.Second)
		require.Equal(t, types.Round(6), vote.ProposedBlockInfo.Round)
	}

	t.Run("readable record", func(t *testing.T) {
		round, err := rawdb.ReadXdposV2HighestVotedRound(blockchain.ChainDb())
		require.NoError(t, err)
		require.Equal(t, uint64(6), round)
		expectVoteAfterReset(t)
	})

	t.Run("malformed record", func(t *testing.T) {
		require.NoError(t, blockchain.ChainDb().Put(key, []byte{1, 2, 3}))
		expectVoteAfterReset(t)
	})
}
