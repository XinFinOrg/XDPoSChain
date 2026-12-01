package engine_v2_tests

import (
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/eth/bft"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

// TestBfterRelaysOneCopyPerSigner sends many re-signed copies of the same vote
// and of the same timeout from one masternode through the real BFT handler and
// engine, all at once, as eth hands each message to its own goroutine. Each
// copy verifies, but only one vote and one timeout are pooled and relayed.
func TestBfterRelaysOneCopyPerSigner(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)

	var relayedVotes, relayedTimeouts atomic.Int32
	bfter := bft.New(bft.BroadcastFns{
		Vote: func(v *types.Vote) {
			if v.GetSigner() == acc1Addr {
				relayedVotes.Add(1)
			}
		},
		// The engine's own countdown timeouts also pass through here.
		Timeout: func(to *types.Timeout) {
			if to.GetSigner() == acc1Addr {
				relayedTimeouts.Add(1)
			}
		},
		SyncInfo: func(*types.SyncInfo) {},
	}, blockchain, func() uint64 { return 905 })
	bfter.InitEpochNumber()
	bfter.SetConsensusFuns(blockchain.Engine())
	bfter.Start()
	defer bfter.Stop()

	const n = 100
	blockInfo := &types.BlockInfo{Hash: currentBlock.Hash(), Round: types.Round(5), Number: big.NewInt(905)}
	voteSigningHash := types.VoteSigHash(&types.VoteForSign{ProposedBlockInfo: blockInfo, GapNumber: 450}).Bytes()
	timeoutSigningHash := types.TimeoutSigHash(&types.TimeoutForSign{Round: types.Round(5), GapNumber: 450}).Bytes()

	votes := make([]*types.Vote, n)
	timeouts := make([]*types.Timeout, n)
	for i := 0; i < n; i++ {
		votes[i] = &types.Vote{ProposedBlockInfo: blockInfo, Signature: signVariant(t, acc1Key, voteSigningHash), GapNumber: 450}
		timeouts[i] = &types.Timeout{Round: types.Round(5), GapNumber: 450, Signature: signVariant(t, acc1Key, timeoutSigningHash)}
	}

	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Go(func() { _ = bfter.Vote("peer", votes[i]) })
		wg.Go(func() { _ = bfter.Timeout("peer", timeouts[i]) })
	}
	wg.Wait()

	// Relays run on goroutines started by the bft loop: wait for the first,
	// then give any extra ones time to show up.
	assert.Eventually(t, func() bool {
		return relayedVotes.Load() >= 1 && relayedTimeouts.Load() >= 1
	}, 5*time.Second, 10*time.Millisecond)
	time.Sleep(200 * time.Millisecond)

	assert.Equal(t, int32(1), relayedVotes.Load(), "relayed copies of one vote")
	assert.Equal(t, int32(1), relayedTimeouts.Load(), "relayed copies of one timeout")
	assert.Equal(t, 1, engineV2.GetVotePoolSizeFaker(votes[0]))
	assert.Equal(t, 1, pooledTimeoutsBy(engineV2.ReceivedTimeouts(), acc1Addr))
}

// TestBfterDoesNotRelayFutureRounds checks that one masternode cannot use
// rounds the pools do not hold to get copies relayed. VerifyVoteMessage and
// VerifyTimeoutMessage accept any round from the current one up, but the vote
// pool holds only the current and next round and the timeout pool only the
// current one: anything further ahead is not pooled, so it is not relayed.
func TestBfterDoesNotRelayFutureRounds(t *testing.T) {
	t.Parallel()
	blockchain, _, currentBlock, _, _, _ := PrepareXDCTestBlockChainForV2Engine(t, 905, params.TestXDPoSMockChainConfig, nil)
	engineV2 := blockchain.Engine().(*XDPoS.XDPoS).EngineV2
	engineV2.SetNewRoundFaker(blockchain, types.Round(5), false)

	var relayedVotes, relayedTimeouts atomic.Int32
	bfter := bft.New(bft.BroadcastFns{
		Vote: func(v *types.Vote) {
			if v.GetSigner() == acc1Addr {
				relayedVotes.Add(1)
			}
		},
		Timeout: func(to *types.Timeout) {
			if to.GetSigner() == acc1Addr {
				relayedTimeouts.Add(1)
			}
		},
		SyncInfo: func(*types.SyncInfo) {},
	}, blockchain, func() uint64 { return 905 })
	bfter.InitEpochNumber()
	bfter.SetConsensusFuns(blockchain.Engine())
	bfter.Start()
	defer bfter.Stop()

	voteFor := func(round types.Round, sig func([]byte) []byte) *types.Vote {
		blockInfo := &types.BlockInfo{Hash: currentBlock.Hash(), Round: round, Number: big.NewInt(905)}
		hash := types.VoteSigHash(&types.VoteForSign{ProposedBlockInfo: blockInfo, GapNumber: 450}).Bytes()
		return &types.Vote{ProposedBlockInfo: blockInfo, Signature: sig(hash), GapNumber: 450}
	}
	timeoutFor := func(round types.Round, sig func([]byte) []byte) *types.Timeout {
		hash := types.TimeoutSigHash(&types.TimeoutForSign{Round: round, GapNumber: 450}).Bytes()
		return &types.Timeout{Round: round, GapNumber: 450, Signature: sig(hash)}
	}
	variant := func(hash []byte) []byte { return signVariant(t, acc1Key, hash) }

	// Future rounds: votes from currentRound+2 and timeouts from currentRound+1,
	// each round several times over with fresh signatures. All verify.
	for round := types.Round(6); round < 26; round++ {
		for i := 0; i < 5; i++ {
			if round >= 7 {
				vote := voteFor(round, variant)
				ok, err := engineV2.VerifyVoteMessage(blockchain, vote)
				assert.True(t, ok)
				assert.Nil(t, err)
				assert.Error(t, bfter.Vote("peer", vote))
			}
			timeout := timeoutFor(round, variant)
			ok, err := engineV2.VerifyTimeoutMessage(blockchain, timeout)
			assert.True(t, ok)
			assert.Nil(t, err)
			assert.Error(t, bfter.Timeout("peer", timeout))
		}
	}
	time.Sleep(200 * time.Millisecond)
	assert.Equal(t, int32(0), relayedVotes.Load(), "future-round votes relayed")
	assert.Equal(t, int32(0), relayedTimeouts.Load(), "future-round timeouts relayed")
	assert.Equal(t, 0, len(engineV2.ReceivedVotes()))

	// Control: rounds the pools hold are still relayed, once per signer.
	signed := func(hash []byte) []byte { return SignHashByPK(acc1Key, hash) }
	assert.Nil(t, bfter.Vote("peer", voteFor(6, signed)))
	assert.Nil(t, bfter.Timeout("peer", timeoutFor(5, signed)))
	assert.Eventually(t, func() bool {
		return relayedVotes.Load() == 1 && relayedTimeouts.Load() == 1
	}, 5*time.Second, 10*time.Millisecond)
}
