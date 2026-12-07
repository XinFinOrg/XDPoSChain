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
	assert.False(t, s.admit(cur, cur-1, a, h1), "round below current")
	assert.True(t, s.admit(cur, cur, a, h1))
	assert.True(t, s.admit(cur, cur+relayRoundsAhead, a, h1))
	assert.False(t, s.admit(cur, cur+relayRoundsAhead+1, a, h1), "round past the window")
	assert.False(t, s.admit(cur, ^types.Round(0), a, h1), "round at the top of the range")
	assert.False(t, s.admit(cur, cur+1, common.Address{}, h1), "no signer")

	// One message per signer and round: the same again passes, a variant does not.
	assert.True(t, s.admit(cur, cur+1, a, h1))
	assert.True(t, s.admit(cur, cur+1, a, h1))
	assert.False(t, s.admit(cur, cur+1, a, h2))
	assert.True(t, s.admit(cur, cur+1, b, h2), "another signer has its own slot")

	// Rounds below current are forgotten once the round moves on.
	assert.True(t, s.admit(cur+2, cur+2, a, h1))
	s.mu.Lock()
	_, kept := s.rounds[cur+1]
	s.mu.Unlock()
	assert.False(t, kept)
}
