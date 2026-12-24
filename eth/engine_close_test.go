package eth

import (
	"testing"

	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/internal/testutil"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/require"
)

// periodicJobFrame names the goroutine the v2 engine starts in newEngine and
// stops in Close, so counting it shows whether the shutdown reached the engine.
const periodicJobFrame = "engine_v2.(*XDPoS_v2).periodicJob.func1"

// TestStopClosesTheConsensusEngine pins the node shutdown path end to end:
// node.Close reaches Ethereum.Stop, which has to close the engine the service
// holds. The chain here is built from an XDPoS-free genesis, so the engine is
// swapped for a faker through the same field the query API tests use.
func TestStopClosesTheConsensusEngine(t *testing.T) {
	baseline := testutil.CountStackFrames(periodicJobFrame)
	n, ethservice, err := bootSetHeadNode(t, t.TempDir(), newSetHeadGenesis())
	require.NoError(t, err)
	t.Cleanup(func() {
		// Close is only a no-op on the success path: node.Close returns
		// ErrNodeStopped once the test closed the node itself.
		n.Close()
	})

	db := rawdb.NewMemoryDatabase()
	faker := XDPoS.NewFaker(db, params.TestXDPoSMockChainConfig)
	require.NotNil(t, faker)
	t.Cleanup(func() {
		require.NoError(t, faker.Close())
		require.NoError(t, db.Close())
	})
	ethservice.engine = faker
	testutil.WaitForStackFrames(t, periodicJobFrame, baseline+1)

	// node.Close runs the lifecycle Stop, which is the path under test. Calling
	// Ethereum.Stop directly after this would close shutdownChan a second time.
	require.NoError(t, n.Close())
	testutil.WaitForStackFrames(t, periodicJobFrame, baseline)
}
