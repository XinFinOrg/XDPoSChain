package engine_v2

import (
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/stretchr/testify/assert"
)

func TestRelaySeenAdmit(t *testing.T) {
	var s relaySeen
	a, b := common.Address{1}, common.Address{2}
	h1, h2 := common.Hash{1}, common.Hash{2}
	const cur = types.Round(100)

	// Window is [current, current+relayRoundsAhead]; no signer, no relay.
	assert.False(t, s.admit(cur, cur-1, a, 0, h1), "round below current")
	assert.True(t, s.admit(cur, cur, a, 0, h1))
	assert.True(t, s.admit(cur, cur+relayRoundsAhead, a, 0, h1))
	assert.False(t, s.admit(cur, cur+relayRoundsAhead+1, a, 0, h1), "round past the window")
	assert.False(t, s.admit(cur, ^types.Round(0), a, 0, h1), "round at the top of the range")
	assert.False(t, s.admit(cur, cur+1, common.Address{}, 0, h1), "no signer")

	// One message per signer and round: the same again passes, a variant does not.
	assert.True(t, s.admit(cur, cur+1, a, 0, h1))
	assert.True(t, s.admit(cur, cur+1, a, 0, h1))
	assert.False(t, s.admit(cur, cur+1, a, 0, h2))
	assert.True(t, s.admit(cur, cur+1, b, 0, h2), "another signer has its own slot")

	// Rounds below current are forgotten once the round moves on.
	assert.True(t, s.admit(cur+2, cur+2, a, 0, h1))
	s.mu.Lock()
	_, kept := s.rounds[cur+1]
	s.mu.Unlock()
	assert.False(t, kept)
}

// TestRelaySeenAdmitScopes checks that a signer gets a relay slot per scope in
// a round, as the timeout pool gives one per gap number, and that each scope
// still admits the same message again and refuses a variant.
func TestRelaySeenAdmitScopes(t *testing.T) {
	var s relaySeen
	a := common.Address{1}
	h1, h2, h3 := common.Hash{1}, common.Hash{2}, common.Hash{3}
	const cur = types.Round(100)

	assert.True(t, s.admit(cur, cur, a, 450, h1))
	assert.True(t, s.admit(cur, cur, a, 1350, h2), "another gap has its own slot")
	assert.True(t, s.admit(cur, cur, a, 450, h1))
	assert.True(t, s.admit(cur, cur, a, 1350, h2))
	assert.False(t, s.admit(cur, cur, a, 450, h3))
	assert.False(t, s.admit(cur, cur, a, 1350, h3))
}

// TestRelayTimeoutScopedByGap checks RelayTimeout end to end: one signer's
// timeouts for two gaps in a round are both relayed, a variant is not.
func TestRelayTimeoutScopedByGap(t *testing.T) {
	x := &XDPoS_v2{}
	x.relayRound.Store(5)
	signer := common.Address{1}
	timeout := func(gap uint64, sig byte) *types.Timeout {
		tm := &types.Timeout{Round: 5, GapNumber: gap, Signature: types.Signature{sig}}
		tm.SetSigner(signer)
		return tm
	}
	assert.True(t, x.RelayTimeout(timeout(450, 1)))
	assert.True(t, x.RelayTimeout(timeout(1350, 2)))
	assert.True(t, x.RelayTimeout(timeout(1350, 2)), "the same message again")
	assert.False(t, x.RelayTimeout(timeout(1350, 3)), "a variant for the same gap")
}
