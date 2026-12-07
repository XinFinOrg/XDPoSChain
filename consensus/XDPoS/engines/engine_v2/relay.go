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

// relaySeen remembers, per round, the one message relayed for each signer.
// It has its own lock so that relaying never waits on the engine lock.
type relaySeen struct {
	mu     sync.Mutex
	rounds map[types.Round]map[common.Address]common.Hash
}

// admit reports whether a message from signer for round, with hash, is to be
// relayed while the node is at current. The first message per signer and
// round is admitted, and so is the same message again; a different one is
// not. Rounds below current are forgotten.
func (s *relaySeen) admit(current, round types.Round, signer common.Address, hash common.Hash) bool {
	if signer == (common.Address{}) || round < current || round-current > relayRoundsAhead {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rounds == nil {
		s.rounds = make(map[types.Round]map[common.Address]common.Hash)
	}
	for r := range s.rounds {
		if r < current {
			delete(s.rounds, r)
		}
	}
	signers := s.rounds[round]
	if signers == nil {
		signers = make(map[common.Address]common.Hash)
		s.rounds[round] = signers
	}
	if held, ok := signers[signer]; ok {
		return held == hash
	}
	signers[signer] = hash
	return true
}

// RelayVote reports whether a vote that passed VerifyVoteMessage is to be
// relayed. It takes no engine lock, so the BFT handler can relay before
// VoteHandler waits for block or QC processing. Pooling is decided apart, by
// VoteHandler.
func (x *XDPoS_v2) RelayVote(vote *types.Vote) bool {
	if vote == nil || vote.ProposedBlockInfo == nil {
		return false
	}
	return x.voteRelay.admit(types.Round(x.relayRound.Load()), vote.ProposedBlockInfo.Round, vote.GetSigner(), vote.Hash())
}

// RelayTimeout reports whether a timeout that passed VerifyTimeoutMessage is
// to be relayed; see RelayVote.
func (x *XDPoS_v2) RelayTimeout(timeout *types.Timeout) bool {
	if timeout == nil {
		return false
	}
	return x.timeoutRelay.admit(types.Round(x.relayRound.Load()), timeout.Round, timeout.GetSigner(), timeout.Hash())
}
