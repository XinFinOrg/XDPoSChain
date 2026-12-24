package XDPoS

import (
	"testing"

	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/require"
)

// TestCloseLeavesMinerChannelsOpen pins the channel half of shutdown: Close
// stops the v2 engine but must leave MinePeriodCh and NewRoundCh open, or the
// miner's next send panics on a closed channel.
func TestCloseLeavesMinerChannelsOpen(t *testing.T) {
	engine := NewFaker(rawdb.NewMemoryDatabase(), params.TestXDPoSMockChainConfig)
	require.NotNil(t, engine, "NewFaker failed to build an engine")

	require.NoError(t, engine.Close())
	require.NoError(t, engine.Close())

	select {
	case _, ok := <-engine.MinePeriodCh:
		require.True(t, ok, "Close closed MinePeriodCh")
	default:
	}
	select {
	case _, ok := <-engine.NewRoundCh:
		require.True(t, ok, "Close closed NewRoundCh")
	default:
	}
}

// TestCloseOnUnbuiltEngineIsANoop covers the adaptor that never got an
// EngineV2: the chain stop paths now call Close unconditionally, so it has to
// tolerate an engine that New and NewFaker did not build.
func TestCloseOnUnbuiltEngineIsANoop(t *testing.T) {
	require.NoError(t, (&XDPoS{}).Close())
}
