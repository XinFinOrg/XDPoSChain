package engine_v2_tests

import (
	"math/big"
	"strings"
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

// TestBfterRelaysFutureRoundsInWindow checks how far ahead a node relays.
// VerifyVoteMessage and VerifyTimeoutMessage accept any round from the current
// one up. A node behind its peers relays their votes and timeouts for up to 10
// rounds ahead, once per signer and round, even for rounds its pools do not
// hold; beyond that it relays nothing, so one masternode cannot get a message
// for every round it cares to sign relayed.
func TestBfterRelaysFutureRoundsInWindow(t *testing.T) {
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

	voteFor := func(round types.Round) *types.Vote {
		blockInfo := &types.BlockInfo{Hash: currentBlock.Hash(), Round: round, Number: big.NewInt(905)}
		hash := types.VoteSigHash(&types.VoteForSign{ProposedBlockInfo: blockInfo, GapNumber: 450}).Bytes()
		return &types.Vote{ProposedBlockInfo: blockInfo, Signature: signVariant(t, acc1Key, hash), GapNumber: 450}
	}
	timeoutFor := func(round types.Round) *types.Timeout {
		hash := types.TimeoutSigHash(&types.TimeoutForSign{Round: round, GapNumber: 450}).Bytes()
		return &types.Timeout{Round: round, GapNumber: 450, Signature: signVariant(t, acc1Key, hash)}
	}

	// Rounds 5 to 15: each signed three times over, each copy verifies; one
	// vote and one timeout per round is relayed. Rounds 16 to 25: none.
	for round := types.Round(5); round < 26; round++ {
		for i := 0; i < 3; i++ {
			vote := voteFor(round)
			ok, err := engineV2.VerifyVoteMessage(blockchain, vote)
			assert.True(t, ok)
			assert.Nil(t, err)
			_ = bfter.Vote("peer", vote)
			timeout := timeoutFor(round)
			ok, err = engineV2.VerifyTimeoutMessage(blockchain, timeout)
			assert.True(t, ok)
			assert.Nil(t, err)
			_ = bfter.Timeout("peer", timeout)
		}
	}
	assert.Eventually(t, func() bool {
		return relayedVotes.Load() == 11 && relayedTimeouts.Load() == 11
	}, 5*time.Second, 10*time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	assert.Equal(t, int32(11), relayedVotes.Load(), "relayed votes, one per round 5..15")
	assert.Equal(t, int32(11), relayedTimeouts.Load(), "relayed timeouts, one per round 5..15")

	// Relaying does not pool: the vote pool holds rounds 5 and 6 only, the
	// timeout pool round 5 only.
	for key := range engineV2.ReceivedVotes() {
		assert.True(t, strings.HasPrefix(key, "5:") || strings.HasPrefix(key, "6:"), "vote pool key %s", key)
	}
	assert.Equal(t, 1, pooledTimeoutsBy(engineV2.ReceivedTimeouts(), acc1Addr))

	// The window moves with the round: at round 10, round 20 is relayed.
	engineV2.SetNewRoundFaker(blockchain, types.Round(10), false)
	_ = bfter.Vote("peer", voteFor(20))
	_ = bfter.Timeout("peer", timeoutFor(20))
	assert.Eventually(t, func() bool {
		return relayedVotes.Load() == 12 && relayedTimeouts.Load() == 12
	}, 5*time.Second, 10*time.Millisecond)
}
