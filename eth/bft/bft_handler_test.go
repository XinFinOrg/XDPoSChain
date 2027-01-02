package bft

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/engines/engine_v2"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

const peerID = "abc"

// make different votes based on Signatures
func makeVotes(n int) []types.Vote {
	var votes []types.Vote
	for i := 0; i < n; i++ {
		votes = append(votes, types.Vote{
			ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(1350)},
			Signature:         []byte{byte(i)},
			GapNumber:         450,
		})
	}
	return votes
}

// bfterTester is a test simulator for mocking out bfter worker.
type bfterTester struct {
	bfter *Bfter
}

// newTester creates a new bft fetcher test mocker.
func newTester() *bfterTester {
	testConsensus := &XDPoS.XDPoS{EngineV2: &engine_v2.XDPoS_v2{}}
	broadcasts := BroadcastFns{}
	blockChain := &core.BlockChain{}
	blockChain.SetChainConfig(params.TestXDPoSMockChainConfig)
	chainHeight := func() uint64 {
		return 1351
	}

	tester := &bfterTester{}
	tester.bfter = New(broadcasts, blockChain, chainHeight)
	tester.bfter.InitEpochNumber()
	tester.bfter.SetConsensusFuns(testConsensus)
	// The engine here is empty: relay every verified message unless a test
	// sets its own relay check.
	tester.bfter.consensus.relayVote = func(*types.Vote) bool { return true }
	tester.bfter.consensus.relayTimeout = func(*types.Timeout) bool { return true }
	tester.bfter.broadcastCh = make(chan interface{})
	tester.bfter.Start()

	return tester
}

// Tests that a bfter accepts vote and process verfiy and broadcast
func TestSequentialVotes(t *testing.T) {
	tester := newTester()
	verifyCounter := uint32(0)
	handlerCounter := uint32(0)
	broadcastCounter := uint32(0)
	targetVotes := 10

	tester.bfter.consensus.verifyVote = func(chain consensus.ChainReader, vote *types.Vote) (bool, error) {
		atomic.AddUint32(&verifyCounter, 1)
		return true, nil
	}

	tester.bfter.consensus.voteHandler = func(chain consensus.ChainReader, vote *types.Vote) error {
		atomic.AddUint32(&handlerCounter, 1)
		return nil
	}

	tester.bfter.broadcast.Vote = func(*types.Vote) {
		atomic.AddUint32(&broadcastCounter, 1)
	}

	votes := makeVotes(targetVotes)
	for _, vote := range votes {
		err := tester.bfter.Vote(peerID, &vote)
		if err != nil {
			t.Fatal(err)
		}
	}

	time.Sleep(100 * time.Millisecond)

	if int(atomic.LoadUint32(&verifyCounter)) != targetVotes || int(atomic.LoadUint32(&handlerCounter)) != targetVotes || int(atomic.LoadUint32(&broadcastCounter)) != targetVotes {
		t.Fatalf("count mismatch: have %v on verify, %v on handler, %v on broadcast, want %v", atomic.LoadUint32(&verifyCounter), atomic.LoadUint32(&handlerCounter), atomic.LoadUint32(&broadcastCounter), targetVotes)
	}
}

// Test that avoid broadcast if there is bad vote
func TestNotBoardcastInvalidVote(t *testing.T) {
	tester := newTester()
	handlerCounter := uint32(0)
	broadcastCounter := uint32(0)
	targetVotes := 0

	tester.bfter.consensus.verifyVote = func(chain consensus.ChainReader, vote *types.Vote) (bool, error) {
		return false, errors.New("This is invalid vote")
	}

	tester.bfter.consensus.voteHandler = func(chain consensus.ChainReader, vote *types.Vote) error {
		atomic.AddUint32(&handlerCounter, 1)
		return nil
	}
	tester.bfter.broadcast.Vote = func(*types.Vote) {
		atomic.AddUint32(&broadcastCounter, 1)
	}

	vote := types.Vote{ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(1)}}
	tester.bfter.Vote(peerID, &vote)

	time.Sleep(50 * time.Millisecond)
	if int(atomic.LoadUint32(&handlerCounter)) != targetVotes || int(atomic.LoadUint32(&broadcastCounter)) != targetVotes {
		t.Fatalf("count mismatch: have %v on handler, %v on broadcast, want %v", atomic.LoadUint32(&handlerCounter), atomic.LoadUint32(&broadcastCounter), targetVotes)
	}
}

func TestBoardcastButNotProcessDisqualifiedVotes(t *testing.T) {
	tester := newTester()
	handlerCounter := uint32(0)
	broadcastCounter := uint32(0)
	targetVotes := 0

	tester.bfter.consensus.verifyVote = func(chain consensus.ChainReader, vote *types.Vote) (bool, error) {
		return false, nil // return false but with nil in error means the message is valid but disqualified
	}

	tester.bfter.consensus.voteHandler = func(chain consensus.ChainReader, vote *types.Vote) error {
		atomic.AddUint32(&handlerCounter, 1)
		return nil
	}
	tester.bfter.broadcast.Vote = func(*types.Vote) {
		atomic.AddUint32(&broadcastCounter, 1)
	}

	vote := types.Vote{ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(1350)}}
	tester.bfter.Vote(peerID, &vote)

	time.Sleep(50 * time.Millisecond)
	if int(atomic.LoadUint32(&handlerCounter)) != targetVotes || int(atomic.LoadUint32(&broadcastCounter)) != 0 {
		t.Fatalf("count mismatch: have %v on handler, %v on broadcast, want %v", atomic.LoadUint32(&handlerCounter), atomic.LoadUint32(&broadcastCounter), targetVotes)
	}
}

func TestBoardcastButNotProcessDisqualifiedTimeout(t *testing.T) {
	tester := newTester()
	handlerCounter := uint32(0)
	broadcastCounter := uint32(0)
	targetTimeout := 0

	tester.bfter.consensus.verifyTimeout = func(chain consensus.ChainReader, timeout *types.Timeout) (bool, error) {
		return false, nil // return false but with nil in error means the message is valid but disqualified
	}

	tester.bfter.consensus.timeoutHandler = func(chain consensus.ChainReader, timeout *types.Timeout) error {
		atomic.AddUint32(&handlerCounter, 1)
		return nil
	}
	tester.bfter.broadcast.Timeout = func(*types.Timeout) {
		atomic.AddUint32(&broadcastCounter, 1)
	}

	timeout := types.Timeout{GapNumber: 450}
	tester.bfter.Timeout(peerID, &timeout)

	time.Sleep(50 * time.Millisecond)
	if int(atomic.LoadUint32(&handlerCounter)) != targetTimeout || int(atomic.LoadUint32(&broadcastCounter)) != 0 {
		t.Fatalf("count mismatch: have %v on handler, %v on broadcast, want %v", atomic.LoadUint32(&handlerCounter), atomic.LoadUint32(&broadcastCounter), targetTimeout)
	}
}

func TestBoardcastButNotProcessDisqualifiedSyncInfo(t *testing.T) {
	tester := newTester()
	handlerCounter := uint32(0)
	broadcastCounter := uint32(0)
	targetSyncInfo := 0

	tester.bfter.consensus.verifySyncInfo = func(chain consensus.ChainReader, syncInfo *types.SyncInfo) (bool, error) {
		return false, nil // return false but with nil in error means the message is valid but disqualified
	}

	tester.bfter.consensus.syncInfoHandler = func(chain consensus.ChainReader, syncInfo *types.SyncInfo) error {
		atomic.AddUint32(&handlerCounter, 1)
		return nil
	}
	tester.bfter.broadcast.SyncInfo = func(*types.SyncInfo) {
		atomic.AddUint32(&broadcastCounter, 1)
	}

	syncInfo := types.SyncInfo{HighestQuorumCert: &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(1350)}}}
	tester.bfter.SyncInfo(peerID, &syncInfo)

	time.Sleep(50 * time.Millisecond)
	if int(atomic.LoadUint32(&handlerCounter)) != targetSyncInfo || int(atomic.LoadUint32(&broadcastCounter)) != 0 {
		t.Fatalf("count mismatch: have %v on handler, %v on broadcast, want %v", atomic.LoadUint32(&handlerCounter), atomic.LoadUint32(&broadcastCounter), targetSyncInfo)
	}
}

func TestTimeoutHandler(t *testing.T) {
	tester := newTester()
	verifyCounter := uint32(0)
	handlerCounter := uint32(0)
	broadcastCounter := uint32(0)
	targetVotes := 1

	tester.bfter.consensus.verifyTimeout = func(consensus.ChainReader, *types.Timeout) (bool, error) {
		atomic.AddUint32(&verifyCounter, 1)
		return true, nil
	}

	tester.bfter.consensus.timeoutHandler = func(chain consensus.ChainReader, timeout *types.Timeout) error {
		atomic.AddUint32(&handlerCounter, 1)
		return nil
	}

	tester.bfter.broadcast.Timeout = func(*types.Timeout) {
		atomic.AddUint32(&broadcastCounter, 1)
	}

	timeoutMsg := &types.Timeout{GapNumber: 450}

	err := tester.bfter.Timeout(peerID, timeoutMsg)
	if err != nil {
		t.Fatal(err)
	}

	time.Sleep(100 * time.Millisecond)

	if int(atomic.LoadUint32(&verifyCounter)) != targetVotes || int(atomic.LoadUint32(&handlerCounter)) != targetVotes || int(atomic.LoadUint32(&broadcastCounter)) != targetVotes {
		t.Fatalf("count mismatch: have %v on verify, %v on handler, %v on broadcast, want %v", atomic.LoadUint32(&verifyCounter), atomic.LoadUint32(&handlerCounter), atomic.LoadUint32(&broadcastCounter), targetVotes)
	}
}

func TestTimeoutHandlerRoundNotEqual(t *testing.T) {
	tester := newTester()

	tester.bfter.consensus.verifyTimeout = func(consensus.ChainReader, *types.Timeout) (bool, error) {
		return true, nil
	}

	tester.bfter.consensus.timeoutHandler = func(chain consensus.ChainReader, timeout *types.Timeout) error {
		return &utils.ErrIncomingMessageRoundNotEqualCurrentRound{
			Type:          "timeout",
			IncomingRound: types.Round(1),
			CurrentRound:  types.Round(2),
		}
	}

	tester.bfter.broadcast.Timeout = func(*types.Timeout) {}

	timeoutMsg := &types.Timeout{}

	err := tester.bfter.Timeout(peerID, timeoutMsg)
	assert.Equal(t, "timeout message round number: 1 does not match currentRound: 2", err.Error())
}

func TestSyncInfoHandler(t *testing.T) {
	tester := newTester()
	verifyCounter := uint32(0)
	handlerCounter := uint32(0)
	broadcastCounter := uint32(0)
	targetSyncInfo := 1

	tester.bfter.consensus.verifySyncInfo = func(chain consensus.ChainReader, syncInfo *types.SyncInfo) (bool, error) {
		atomic.AddUint32(&verifyCounter, 1)
		return true, nil // return false but with nil in error means the message is valid but disqualified
	}

	tester.bfter.consensus.syncInfoHandler = func(chain consensus.ChainReader, syncInfo *types.SyncInfo) error {
		atomic.AddUint32(&handlerCounter, 1)
		return nil
	}
	tester.bfter.broadcast.SyncInfo = func(*types.SyncInfo) {
		atomic.AddUint32(&broadcastCounter, 1)
	}

	syncInfo := types.SyncInfo{HighestQuorumCert: &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(1350)}}}
	tester.bfter.SyncInfo(peerID, &syncInfo)

	time.Sleep(50 * time.Millisecond)
	if int(atomic.LoadUint32(&verifyCounter)) != targetSyncInfo || int(atomic.LoadUint32(&handlerCounter)) != targetSyncInfo || int(atomic.LoadUint32(&broadcastCounter)) != 1 {
		t.Fatalf("count mismatch: have %v on verify, have %v on handler, %v on broadcast, want %v", atomic.LoadUint32(&verifyCounter), atomic.LoadUint32(&handlerCounter), atomic.LoadUint32(&broadcastCounter), targetSyncInfo)
	}
}

func TestTooFarVotes(t *testing.T) {
	tester := newTester()
	verifyCounter := uint32(0)
	handlerCounter := uint32(0)
	broadcastCounter := uint32(0)
	numberVotes := 10
	targetVotes := 0

	tester.bfter.consensus.verifyVote = func(chain consensus.ChainReader, vote *types.Vote) (bool, error) {
		atomic.AddUint32(&verifyCounter, 1)
		return true, nil
	}

	tester.bfter.consensus.voteHandler = func(chain consensus.ChainReader, vote *types.Vote) error {
		atomic.AddUint32(&handlerCounter, 1)
		return nil
	}

	tester.bfter.broadcast.Vote = func(*types.Vote) {
		atomic.AddUint32(&broadcastCounter, 1)
	}

	tester.bfter.chainHeight = func() uint64 { return 10000 }

	votes := makeVotes(numberVotes)
	for _, vote := range votes {
		err := tester.bfter.Vote(peerID, &vote)
		if err != nil {
			t.Fatal(err)
		}
	}

	time.Sleep(100 * time.Millisecond)
	if int(atomic.LoadUint32(&verifyCounter)) != targetVotes || int(atomic.LoadUint32(&handlerCounter)) != targetVotes || int(atomic.LoadUint32(&broadcastCounter)) != targetVotes {
		t.Fatalf("count mismatch: have %v on verify, %v on handler, %v on broadcast, want %v", atomic.LoadUint32(&verifyCounter), atomic.LoadUint32(&handlerCounter), atomic.LoadUint32(&broadcastCounter), targetVotes)
	}
}

func TestTooFarTimeout(t *testing.T) {
	tester := newTester()
	verifyCounter := uint32(0)
	handlerCounter := uint32(0)
	broadcastCounter := uint32(0)
	targetTimeout := 1

	tester.bfter.consensus.verifyTimeout = func(consensus.ChainReader, *types.Timeout) (bool, error) {
		atomic.AddUint32(&verifyCounter, 1)
		return true, nil
	}

	tester.bfter.consensus.timeoutHandler = func(chain consensus.ChainReader, timeout *types.Timeout) error {
		atomic.AddUint32(&handlerCounter, 1)
		return nil
	}

	tester.bfter.broadcast.Timeout = func(*types.Timeout) {
		atomic.AddUint32(&broadcastCounter, 1)
	}

	tester.bfter.chainHeight = func() uint64 { return 7175258 }

	timeoutMsg := &types.Timeout{GapNumber: 7173450}

	err := tester.bfter.Timeout(peerID, timeoutMsg)
	if err != nil {
		t.Fatal(err)
	}

	time.Sleep(100 * time.Millisecond)

	if int(atomic.LoadUint32(&verifyCounter)) != targetTimeout || int(atomic.LoadUint32(&handlerCounter)) != targetTimeout || int(atomic.LoadUint32(&broadcastCounter)) != targetTimeout {
		t.Fatalf("count mismatch: have %v on verify, %v on handler, %v on broadcast, want %v", atomic.LoadUint32(&verifyCounter), atomic.LoadUint32(&handlerCounter), atomic.LoadUint32(&broadcastCounter), targetTimeout)
	}
}

func TestTooFarSyncInfo(t *testing.T) {
	tester := newTester()
	verifyCounter := uint32(0)
	handlerCounter := uint32(0)
	broadcastCounter := uint32(0)
	targetSyncInfo := 0

	tester.bfter.consensus.verifySyncInfo = func(chain consensus.ChainReader, syncInfo *types.SyncInfo) (bool, error) {
		atomic.AddUint32(&verifyCounter, 1)
		return true, nil // return false but with nil in error means the message is valid but disqualified
	}

	tester.bfter.consensus.syncInfoHandler = func(chain consensus.ChainReader, syncInfo *types.SyncInfo) error {
		atomic.AddUint32(&handlerCounter, 1)
		return nil
	}
	tester.bfter.broadcast.SyncInfo = func(*types.SyncInfo) {
		atomic.AddUint32(&broadcastCounter, 1)
	}

	syncInfo := types.SyncInfo{HighestQuorumCert: &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(100)}}}
	tester.bfter.SyncInfo(peerID, &syncInfo)

	time.Sleep(50 * time.Millisecond)
	if int(atomic.LoadUint32(&verifyCounter)) != targetSyncInfo || int(atomic.LoadUint32(&handlerCounter)) != targetSyncInfo || int(atomic.LoadUint32(&broadcastCounter)) != targetSyncInfo {
		t.Fatalf("count mismatch: have %v on verify, have %v on handler, %v on broadcast, want %v", atomic.LoadUint32(&verifyCounter), atomic.LoadUint32(&handlerCounter), atomic.LoadUint32(&broadcastCounter), targetSyncInfo)
	}
}

func TestVoteReturnsAfterBftStop(t *testing.T) {
	tester := newTester()
	tester.bfter.consensus.verifyVote = func(chain consensus.ChainReader, vote *types.Vote) (bool, error) {
		return true, nil
	}
	tester.bfter.consensus.voteHandler = func(chain consensus.ChainReader, vote *types.Vote) error {
		return nil
	}

	tester.bfter.Stop()

	vote := types.Vote{ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(1350)}}
	done := make(chan struct{})
	go func() {
		_ = tester.bfter.Vote(peerID, &vote)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(300 * time.Millisecond):
		t.Fatal("Vote blocks after bft loop is stopped")
	}
}

// TestVoteRejectsGapNumberOutsideWindow pins the DB-free gap gate: a vote whose
// GapNumber is far from the head must not reach verification, which would read
// a canonical header for that height.
func TestVoteRejectsGapNumberOutsideWindow(t *testing.T) {
	tester := newTester()
	verifyCounter := uint32(0)
	tester.bfter.consensus.verifyVote = func(chain consensus.ChainReader, vote *types.Vote) (bool, error) {
		atomic.AddUint32(&verifyCounter, 1)
		return true, nil
	}
	tester.bfter.consensus.voteHandler = func(chain consensus.ChainReader, vote *types.Vote) error {
		return nil
	}
	tester.bfter.broadcast.Vote = func(*types.Vote) {}

	vote := types.Vote{
		ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(1350)},
		Signature:         []byte{1},
		// newTester reports head 1351 and the configured epoch is 900, so this
		// is 1 past the epoch*3 window.
		GapNumber: 1351 + 2700 + 1,
	}
	if err := tester.bfter.Vote(peerID, &vote); err != nil {
		t.Fatal(err)
	}
	if n := atomic.LoadUint32(&verifyCounter); n != 0 {
		t.Fatalf("verifyVote called %d times for an out-of-window gap number, want 0", n)
	}
}

// TestVoteRejectsOversizedBlockNumber covers the Int64 truncation: 2^64+1350
// used to compare as 1350 and pass the head±7 gate.
func TestVoteRejectsOversizedBlockNumber(t *testing.T) {
	tester := newTester()
	verifyCounter := uint32(0)
	tester.bfter.consensus.verifyVote = func(chain consensus.ChainReader, vote *types.Vote) (bool, error) {
		atomic.AddUint32(&verifyCounter, 1)
		return true, nil
	}
	tester.bfter.consensus.voteHandler = func(chain consensus.ChainReader, vote *types.Vote) error {
		return nil
	}
	tester.bfter.broadcast.Vote = func(*types.Vote) {}

	number := new(big.Int).Lsh(big.NewInt(1), 64)
	number.Add(number, big.NewInt(1350))
	vote := types.Vote{
		ProposedBlockInfo: &types.BlockInfo{Number: number},
		Signature:         []byte{1},
		GapNumber:         450,
	}
	if err := tester.bfter.Vote(peerID, &vote); err != nil {
		t.Fatal(err)
	}
	if n := atomic.LoadUint32(&verifyCounter); n != 0 {
		t.Fatalf("verifyVote called %d times for a 2^64+1350 block number, want 0", n)
	}
}

// TestVoteGapNumberWindowLowerBound covers the lower half of the window: a gap
// number far below the head. newTester reports head 1351, which is inside the
// 2700 window, so the head has to be raised to reach the bound. Without this
// half, a peer could drive getSnapshot for gap blocks of long finished epochs
// and evict the live snapshot from the 128-entry LRU.
func TestVoteGapNumberWindowLowerBound(t *testing.T) {
	tester := newTester()
	tester.bfter.chainHeight = func() uint64 { return 100000 }

	for _, tc := range []struct {
		name string
		gap  uint64
		want uint32
	}{
		{"boundary inside", 100000 - 2700, 1},
		{"one past the boundary", 100000 - 2700 - 1, 0},
		{"gap block of a finished epoch", 450, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifyCounter := uint32(0)
			tester.bfter.consensus.verifyVote = func(chain consensus.ChainReader, vote *types.Vote) (bool, error) {
				atomic.AddUint32(&verifyCounter, 1)
				return false, nil
			}

			vote := types.Vote{
				ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(100000)},
				Signature:         []byte{1},
				GapNumber:         tc.gap,
			}
			if err := tester.bfter.Vote(peerID, &vote); err != nil {
				t.Fatal(err)
			}
			if n := atomic.LoadUint32(&verifyCounter); n != tc.want {
				t.Fatalf("verifyVote called %d times, want %d", n, tc.want)
			}
		})
	}
}

// TestSyncInfoRejectsOversizedBlockNumber covers the same Int64 truncation on
// the QC block number: 2^64+1350 used to compare as 1350 and pass the head±7 gate.
func TestSyncInfoRejectsOversizedBlockNumber(t *testing.T) {
	tester := newTester()
	verifyCounter := uint32(0)
	tester.bfter.consensus.verifySyncInfo = func(chain consensus.ChainReader, syncInfo *types.SyncInfo) (bool, error) {
		atomic.AddUint32(&verifyCounter, 1)
		return false, nil
	}

	number := new(big.Int).Lsh(big.NewInt(1), 64)
	number.Add(number, big.NewInt(1350))
	syncInfo := types.SyncInfo{
		HighestQuorumCert: &types.QuorumCert{
			ProposedBlockInfo: &types.BlockInfo{Number: number},
		},
	}
	if err := tester.bfter.SyncInfo(peerID, &syncInfo); err != nil {
		t.Fatal(err)
	}
	if n := atomic.LoadUint32(&verifyCounter); n != 0 {
		t.Fatalf("verifySyncInfo called %d times for a 2^64+1350 QC block number, want 0", n)
	}
}

// TestVoteNotForwardedWhenRelayRefuses checks that relay follows the relay
// check, not the handler: a vote the check refuses (a repeat signer, or a
// round out of relay range) is still handled but not relayed, and a
// duplicate-signer result from the handler is not an error.
func TestVoteNotForwardedWhenRelayRefuses(t *testing.T) {
	tester := newTester()
	handlerCounter := uint32(0)
	broadcastCounter := uint32(0)

	tester.bfter.consensus.verifyVote = func(chain consensus.ChainReader, vote *types.Vote) (bool, error) {
		return true, nil
	}
	tester.bfter.consensus.relayVote = func(*types.Vote) bool { return false }
	tester.bfter.consensus.voteHandler = func(chain consensus.ChainReader, vote *types.Vote) error {
		atomic.AddUint32(&handlerCounter, 1)
		return utils.ErrDuplicatePoolSigner
	}
	tester.bfter.broadcast.Vote = func(*types.Vote) {
		atomic.AddUint32(&broadcastCounter, 1)
	}

	vote := types.Vote{
		ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(1350)},
		Signature:         []byte{1},
		GapNumber:         450,
	}
	if err := tester.bfter.Vote(peerID, &vote); err != nil {
		t.Fatal(err)
	}

	time.Sleep(50 * time.Millisecond)
	if atomic.LoadUint32(&handlerCounter) != 1 {
		t.Fatalf("vote handler calls: have %d, want 1", handlerCounter)
	}
	if atomic.LoadUint32(&broadcastCounter) != 0 {
		t.Fatalf("refused vote was broadcast %d times", broadcastCounter)
	}
}

// TestTimeoutNotForwardedWhenRelayRefuses is TestVoteNotForwardedWhenRelayRefuses
// for timeouts.
func TestTimeoutNotForwardedWhenRelayRefuses(t *testing.T) {
	tester := newTester()
	handlerCounter := uint32(0)
	broadcastCounter := uint32(0)

	tester.bfter.consensus.verifyTimeout = func(chain consensus.ChainReader, timeout *types.Timeout) (bool, error) {
		return true, nil
	}
	tester.bfter.consensus.relayTimeout = func(*types.Timeout) bool { return false }
	tester.bfter.consensus.timeoutHandler = func(chain consensus.ChainReader, timeout *types.Timeout) error {
		atomic.AddUint32(&handlerCounter, 1)
		return utils.ErrDuplicatePoolSigner
	}
	tester.bfter.broadcast.Timeout = func(*types.Timeout) {
		atomic.AddUint32(&broadcastCounter, 1)
	}

	timeout := types.Timeout{Round: 1, Signature: []byte{1}, GapNumber: 450}
	if err := tester.bfter.Timeout(peerID, &timeout); err != nil {
		t.Fatal(err)
	}

	time.Sleep(50 * time.Millisecond)
	if atomic.LoadUint32(&handlerCounter) != 1 {
		t.Fatalf("timeout handler calls: have %d, want 1", handlerCounter)
	}
	if atomic.LoadUint32(&broadcastCounter) != 0 {
		t.Fatalf("refused timeout was broadcast %d times", broadcastCounter)
	}
}

// TestVoteForwardedWhenPoolRefusesRound checks that a vote the relay check
// admits is relayed even when the handler does not pool its round, and that
// the handler's round error is still returned. A node behind its peers keeps
// relaying their votes this way.
func TestVoteForwardedWhenPoolRefusesRound(t *testing.T) {
	tester := newTester()
	broadcastCounter := uint32(0)

	tester.bfter.consensus.verifyVote = func(chain consensus.ChainReader, vote *types.Vote) (bool, error) {
		return true, nil
	}
	tester.bfter.consensus.voteHandler = func(chain consensus.ChainReader, vote *types.Vote) error {
		return &utils.ErrIncomingMessageRoundTooFarFromCurrentRound{Type: "vote", IncomingRound: 9, CurrentRound: 5}
	}
	tester.bfter.broadcast.Vote = func(*types.Vote) {
		atomic.AddUint32(&broadcastCounter, 1)
	}

	vote := types.Vote{
		ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(1350), Round: 9},
		Signature:         []byte{1},
		GapNumber:         450,
	}
	var roundErr *utils.ErrIncomingMessageRoundTooFarFromCurrentRound
	assert.ErrorAs(t, tester.bfter.Vote(peerID, &vote), &roundErr)

	assert.Eventually(t, func() bool { return atomic.LoadUint32(&broadcastCounter) == 1 }, time.Second, 5*time.Millisecond)
}

// TestTimeoutForwardedWhenPoolRefusesRound is TestVoteForwardedWhenPoolRefusesRound
// for timeouts.
func TestTimeoutForwardedWhenPoolRefusesRound(t *testing.T) {
	tester := newTester()
	broadcastCounter := uint32(0)

	tester.bfter.consensus.verifyTimeout = func(chain consensus.ChainReader, timeout *types.Timeout) (bool, error) {
		return true, nil
	}
	tester.bfter.consensus.timeoutHandler = func(chain consensus.ChainReader, timeout *types.Timeout) error {
		return &utils.ErrIncomingMessageRoundNotEqualCurrentRound{Type: "timeout", IncomingRound: 9, CurrentRound: 5}
	}
	tester.bfter.broadcast.Timeout = func(*types.Timeout) {
		atomic.AddUint32(&broadcastCounter, 1)
	}

	timeout := types.Timeout{Round: 9, Signature: []byte{1}, GapNumber: 450}
	var roundErr *utils.ErrIncomingMessageRoundNotEqualCurrentRound
	assert.ErrorAs(t, tester.bfter.Timeout(peerID, &timeout), &roundErr)

	assert.Eventually(t, func() bool { return atomic.LoadUint32(&broadcastCounter) == 1 }, time.Second, 5*time.Millisecond)
}

// TestRelayDoesNotWaitForHandler checks that a vote and a timeout are relayed
// while their handlers are still blocked, as they are while the engine lock is
// held for block or QC processing.
func TestRelayDoesNotWaitForHandler(t *testing.T) {
	tester := newTester()
	release := make(chan struct{})
	defer close(release)
	var relayedVotes, relayedTimeouts atomic.Int32

	tester.bfter.consensus.verifyVote = func(consensus.ChainReader, *types.Vote) (bool, error) { return true, nil }
	tester.bfter.consensus.verifyTimeout = func(consensus.ChainReader, *types.Timeout) (bool, error) { return true, nil }
	tester.bfter.consensus.voteHandler = func(consensus.ChainReader, *types.Vote) error {
		<-release
		return nil
	}
	tester.bfter.consensus.timeoutHandler = func(consensus.ChainReader, *types.Timeout) error {
		<-release
		return nil
	}
	tester.bfter.broadcast.Vote = func(*types.Vote) { relayedVotes.Add(1) }
	tester.bfter.broadcast.Timeout = func(*types.Timeout) { relayedTimeouts.Add(1) }

	vote := types.Vote{ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(1350)}, Signature: []byte{1}, GapNumber: 450}
	timeout := types.Timeout{Round: 1, Signature: []byte{1}, GapNumber: 450}
	go tester.bfter.Vote(peerID, &vote)
	go tester.bfter.Timeout(peerID, &timeout)

	assert.Eventually(t, func() bool {
		return relayedVotes.Load() == 1 && relayedTimeouts.Load() == 1
	}, time.Second, 5*time.Millisecond, "relay waited for the handler")
}

// A direct SyncInfo call with no QC block info must not crash the log line
func TestSyncInfoToleratesMissingProposedBlockInfo(t *testing.T) {
	tester := newTester()
	defer tester.bfter.Stop()

	if err := tester.bfter.SyncInfo(peerID, &types.SyncInfo{HighestQuorumCert: &types.QuorumCert{}}); err != nil {
		t.Fatal(err)
	}
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// TestStopWaitsForLoopExit checks that Stop returns only after the loop has
// finished logging its exit.
func TestStopWaitsForLoopExit(t *testing.T) {
	prev := log.Root()
	defer log.SetDefault(prev)

	logging, release := make(chan struct{}), make(chan struct{})
	var once, releaseOnce sync.Once
	releaseLogs := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseLogs()
	log.SetDefault(log.NewLogger(log.NewTerminalHandler(writerFunc(func(p []byte) (int, error) {
		if bytes.Contains(p, []byte("BFT Loop Close")) {
			once.Do(func() { close(logging) })
			<-release
		}
		return len(p), nil
	}), false)))

	tester := newTester()
	stopped := make(chan struct{})
	go func() {
		tester.bfter.Stop()
		close(stopped)
	}()

	select {
	case <-logging:
	case <-time.After(5 * time.Second):
		t.Fatal("BFT loop did not log its exit")
	}
	select {
	case <-stopped:
		t.Fatal("Stop returned before the loop finished its exit log")
	case <-time.After(50 * time.Millisecond):
	}
	releaseLogs()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return after the loop exited")
	}
}

// TestStopWaitsForBroadcasts checks that Stop returns only after broadcasts
// already handed to the loop finish.
func TestStopWaitsForBroadcasts(t *testing.T) {
	tester := newTester()
	started, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	releaseBroadcast := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseBroadcast()
	tester.bfter.broadcast.Vote = func(*types.Vote) {
		close(started)
		<-release
	}
	select {
	case tester.bfter.broadcastCh <- &types.Vote{}:
	case <-time.After(5 * time.Second):
		t.Fatal("loop did not accept the broadcast")
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("broadcast did not start")
	}

	stopped := make(chan struct{})
	go func() {
		tester.bfter.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("Stop returned while a broadcast was still running")
	case <-time.After(50 * time.Millisecond):
	}
	releaseBroadcast()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return after the broadcast finished")
	}
}

type levelLogCapture struct {
	mu      sync.Mutex
	records []slog.Record
}

func (c *levelLogCapture) Enabled(context.Context, slog.Level) bool { return true }

func (c *levelLogCapture) Handle(_ context.Context, r slog.Record) error {
	c.mu.Lock()
	c.records = append(c.records, r.Clone())
	c.mu.Unlock()
	return nil
}

func (c *levelLogCapture) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *levelLogCapture) WithGroup(string) slog.Handler      { return c }

func (c *levelLogCapture) levelFor(msg string) (slog.Level, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range c.records {
		if r.Message == msg {
			return r.Level, true
		}
	}
	return 0, false
}

func TestSyncInfoUnderThresholdLogsDebug(t *testing.T) {
	prev := log.Root()
	t.Cleanup(func() { log.SetDefault(prev) })

	for _, tt := range []struct {
		name      string
		verifyErr error
		wantLevel slog.Level
	}{
		{name: "under-threshold QC", verifyErr: utils.ErrInvalidQCSignatures, wantLevel: slog.LevelDebug},
		{name: "under-threshold TC", verifyErr: utils.ErrInvalidTCSignatures, wantLevel: slog.LevelDebug},
		{name: "local failure keeps Error", verifyErr: errors.New("snapshot not found"), wantLevel: slog.LevelError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tester := newTester()
			defer tester.bfter.Stop()
			tester.bfter.consensus.verifySyncInfo = func(consensus.ChainReader, *types.SyncInfo) (bool, error) {
				return false, tt.verifyErr
			}

			capture := &levelLogCapture{}
			log.SetDefault(log.NewLogger(capture))

			si := &types.SyncInfo{
				HighestQuorumCert: &types.QuorumCert{
					ProposedBlockInfo: &types.BlockInfo{
						Hash:   common.HexToHash("0x1"),
						Round:  types.Round(2),
						Number: big.NewInt(1350),
					},
				},
			}
			err := tester.bfter.SyncInfo(peerID, si)
			assert.ErrorIs(t, err, tt.verifyErr)
			gotLevel, found := capture.levelFor("[SyncInfo] Verify BFT SyncInfo")
			assert.True(t, found, "expected [SyncInfo] Verify BFT SyncInfo log record")
			assert.Equal(t, tt.wantLevel, gotLevel)
		})
	}
}
