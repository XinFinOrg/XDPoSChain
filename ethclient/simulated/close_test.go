package simulated

import (
	"testing"

	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/internal/testutil"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/require"
)

// periodicJobFrame names the goroutine the v2 engine starts in newEngine and
// stops in Close, so counting it shows whether the shutdown reached the engine.
const periodicJobFrame = "engine_v2.(*XDPoS_v2).periodicJob.func1"

// TestCloseStopsTheConsensusEngine pins the simulated shutdown path: an XDC
// backend builds an XDPoS engine with its own background goroutines, and Close
// has to stop them, not only the chain.
func TestCloseStopsTheConsensusEngine(t *testing.T) {
	baseline := testutil.CountStackFrames(periodicJobFrame)
	backend := New(types.GenesisAlloc{}, 10000000, params.TestXDPoSMockChainConfig)
	require.NotNil(t, backend)
	t.Cleanup(func() {
		if err := backend.Close(); err != nil {
			t.Errorf("closing the backend: %v", err)
		}
		// The engine's database is not owned by the node, so release it too.
		if err := backend.database.Close(); err != nil {
			t.Errorf("closing the database: %v", err)
		}
	})
	testutil.WaitForStackFrames(t, periodicJobFrame, baseline+1)

	require.NoError(t, backend.Close())
	testutil.WaitForStackFrames(t, periodicJobFrame, baseline)
}
