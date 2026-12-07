package engine_v2

import (
	"sync"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// relayRoundsAhead bounds how far above the current round a verified vote or
// timeout is still relayed. A node a few rounds behind its peers keeps passing
// their messages on, and one signer can get at most one message per round in
// this window relayed, however many rounds or signature variants it signs.
const relayRoundsAhead = 10

// relaySlot is what one relayed message holds within a round: its signer and
// its scope there. Votes use scope 0; timeouts use their gap number, as the
// timeout pool admits one timeout per signer for each round and gap number.
type relaySlot struct {
	signer common.Address
	scope  uint64
}

// relaySeen remembers, per round, the one message relayed for each slot.
// It has its own lock so that relaying never waits on the engine lock.
type relaySeen struct {
	mu     sync.Mutex
	rounds map[types.Round]map[relaySlot]common.Hash
}

// admit reports whether a message from signer for round and scope, with
// hash, is to be relayed while the node is at current. The first message per
// signer, round and scope is admitted, and so is the same message again; a
// different one is not. Rounds below current are forgotten.
func (s *relaySeen) admit(current, round types.Round, signer common.Address, scope uint64, hash common.Hash) bool {
	if signer == (common.Address{}) || round < current || round-current > relayRoundsAhead {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rounds == nil {
		s.rounds = make(map[types.Round]map[relaySlot]common.Hash)
	}
	for r := range s.rounds {
		if r < current {
			delete(s.rounds, r)
		}
	}
	slots := s.rounds[round]
	if slots == nil {
		slots = make(map[relaySlot]common.Hash)
		s.rounds[round] = slots
	}
	slot := relaySlot{signer: signer, scope: scope}
	if held, ok := slots[slot]; ok {
		return held == hash
	}
	slots[slot] = hash
	return true
}

// RelayVote reports whether a vote that passed VerifyVoteMessage is to be
// relayed. It takes no engine lock, so the BFT handler can relay before
// VoteHandler waits for block or QC processing. Pooling is decided apart, by
// VoteHandler. A signer gets one vote per round, as in the vote pool.
func (x *XDPoS_v2) RelayVote(vote *types.Vote) bool {
	if vote == nil || vote.ProposedBlockInfo == nil {
		return false
	}
	return x.voteRelay.admit(types.Round(x.relayRound.Load()), vote.ProposedBlockInfo.Round, vote.GetSigner(), 0, vote.Hash())
}

// RelayTimeout reports whether a timeout that passed VerifyTimeoutMessage is
// to be relayed; see RelayVote. A signer gets one timeout per round and gap
// number, as in the timeout pool. Gap numbers are bounded by the BFT handler's
// epoch-distance check and by VerifyTimeoutMessage, which needs the snapshot
// at the gap block.
func (x *XDPoS_v2) RelayTimeout(timeout *types.Timeout) bool {
	if timeout == nil {
		return false
	}
	return x.timeoutRelay.admit(types.Round(x.relayRound.Load()), timeout.Round, timeout.GetSigner(), timeout.GapNumber, timeout.Hash())
}
