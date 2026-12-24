package engine_v2

import (
	"math/big"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/internal/testutil"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/require"
)

const (
	closeWait = 5 * time.Second

	periodicJobFrame      = "engine_v2.(*XDPoS_v2).periodicJob.func1"
	startTimerFrame       = "countdown.(*CountdownTimer).startTimer"
	updateParamsSendFrame = "engine_v2.(*XDPoS_v2).UpdateParams.func1"
	initialSendFrame      = "engine_v2.(*XDPoS_v2).initial.func1"
	broadcastSendFrame    = "engine_v2.(*XDPoS_v2).broadcastToBftChannel.func1"
	timeoutCallbackFrame  = "engine_v2.(*XDPoS_v2).OnCountdownTimeout"
)

// requireNoNewFrames watches name over a window, so a goroutine that appears
// after the first snapshot is still caught. The baseline keeps a callback
// leaked by an earlier test from failing this one.
func requireNoNewFrames(t *testing.T, name string, baseline int, window time.Duration) {
	t.Helper()
	deadline := time.Now().Add(window)
	for time.Now().Before(deadline) {
		if n := testutil.CountStackFrames(name); n > baseline {
			t.Fatalf("%s running %d times, want at most %d", name, n, baseline)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// requireNoSendGoroutine gives a post-Close send goroutine time to run: a
// quit-aware send returns at once and a bare send stays parked with its frame
// visible. Polling afterwards keeps a late schedule under CI load from looking
// like a leak.
func requireNoSendGoroutine(t *testing.T, name string, baseline int) {
	t.Helper()
	time.Sleep(200 * time.Millisecond)
	testutil.WaitForStackFrames(t, name, baseline)
}

func newCloseTestEngine(t *testing.T) *XDPoS_v2 {
	t.Helper()
	engine, err := NewFaker(params.TestXDPoSMockChainConfig.Clone(), rawdb.NewMemoryDatabase(), make(chan int), make(chan types.Round, 1))
	require.NoError(t, err)
	return engine
}

// TestCloseStopsPeriodicJob bounds Close from the caller, because Close itself
// waits for the job: a regression there fails this test instead of hanging the
// package, and the periodicDone read afterwards is the same assertion.
func TestCloseStopsPeriodicJob(t *testing.T) {
	baseline := testutil.CountStackFrames(periodicJobFrame)
	engine := newCloseTestEngine(t)
	testutil.WaitForStackFrames(t, periodicJobFrame, baseline+1)

	closed := make(chan struct{})
	go func() {
		engine.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(closeWait):
		t.Fatal("Close did not return")
	}
	select {
	case <-engine.periodicDone:
	default:
		t.Fatal("periodicJob is still running after Close returned")
	}
	testutil.WaitForStackFrames(t, periodicJobFrame, baseline)

	// Close is idempotent.
	require.NoError(t, engine.Close())

	// The timer never started here, so a Reset after Close must not arm it.
	timerBaseline := testutil.CountStackFrames(startTimerFrame)
	engine.timeoutWorker.Reset(nil, 0, 0)
	requireNoNewFrames(t, startTimerFrame, timerBaseline, 200*time.Millisecond)
}

func TestCloseStopsTimeoutTimer(t *testing.T) {
	baseline := testutil.CountStackFrames(startTimerFrame)
	engine := newCloseTestEngine(t)

	// A minute keeps the first deadline far past the assertions: only a real
	// startTimer goroutine can make the frame appear.
	cfg := engine.config.V2.GetCurrentConfig()
	require.NoError(t, engine.timeoutWorker.SetParams(time.Minute, cfg.ExpTimeoutConfig.Base, cfg.ExpTimeoutConfig.MaxExponent))
	engine.timeoutWorker.Reset(nil, 0, 0)
	testutil.WaitForStackFrames(t, startTimerFrame, baseline+1)

	require.NoError(t, engine.Close())
	testutil.WaitForStackFrames(t, startTimerFrame, baseline)
}

// TestCloseReleasesStrandedSends triggers each quit-aware send after Close:
// with nobody reading the channel, only the quit arm can end the goroutine.
func TestCloseReleasesStrandedSends(t *testing.T) {
	engine := newCloseTestEngine(t)
	require.NoError(t, engine.Close())

	extra, err := (&types.ExtraFields_v2{Round: types.Round(0)}).EncodeToBytes()
	require.NoError(t, err)
	updateBaseline := testutil.CountStackFrames(updateParamsSendFrame)
	engine.UpdateParams(&types.Header{Number: big.NewInt(901), Extra: extra})
	requireNoSendGoroutine(t, updateParamsSendFrame, updateBaseline)

	broadcastBaseline := testutil.CountStackFrames(broadcastSendFrame)
	engine.broadcastToBftChannel(&types.SyncInfo{})
	requireNoSendGoroutine(t, broadcastSendFrame, broadcastBaseline)
}

// TestInitialAfterCloseSendsOnQuitPath drives the exported Initial, which owns
// x.lock, on a minimal chain: a stored gap snapshot keeps it off the
// checkpoint branch, the bootstrapped gap header keeps it off a nil deref, and
// the switch header carries the masternodes that snapshot is checked against.
func TestInitialAfterCloseSendsOnQuitPath(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	chainConfig := params.TestXDPoSMockChainConfig.Clone()
	engine, err := New(chainConfig, db, make(chan int), make(chan types.Round, 1))
	require.NoError(t, err)

	switchBlock := chainConfig.XDPoS.V2.SwitchBlock.Uint64()
	gapNumber, ok := chainConfig.XDPoS.GapBlockNumber(switchBlock)
	require.True(t, ok)
	gapHeader := &types.Header{Number: new(big.Int).SetUint64(gapNumber)}
	chain := NewMockChainReader()
	chain.AddHeader(gapHeader)
	// The bootstrap snapshot is checked against the masternodes in the switch
	// header, so the chain needs one.
	chain.AddHeader(&types.Header{Number: new(big.Int).SetUint64(switchBlock), Extra: bootstrapExtra([]common.Address{{0x1}})})
	require.NoError(t, StoreSnapshot(NewSnapshot(gapNumber, gapHeader.Hash(), []common.Address{{0x1}}), db))

	require.NoError(t, engine.Close())
	initialBaseline := testutil.CountStackFrames(initialSendFrame)
	require.NoError(t, engine.Initial(chain, &types.Header{Number: new(big.Int).SetUint64(switchBlock)}))
	requireNoSendGoroutine(t, initialSendFrame, initialBaseline)
}

// TestOnCountdownTimeoutAfterClose is the callback-side guard: a timer callback
// that starts after Close gets a nil chain from the stopped node, so the guard
// has to run before the cast.
func TestOnCountdownTimeoutAfterClose(t *testing.T) {
	engine := newCloseTestEngine(t)
	require.NoError(t, engine.Close())
	require.NoError(t, engine.OnCountdownTimeout(time.Now(), nil))
}

// TestCloseWaitsForAdmittedTimeoutCallback pins both halves of the callback
// shutdown contract. A callback that already passed the early quit check waits
// for x.lock, so Close has to wait for that lock before returning; the callback
// then has to recheck quit under the lock, or it would touch the stopped chain
// handed over during shutdown (the string here makes that cast panic).
func TestCloseWaitsForAdmittedTimeoutCallback(t *testing.T) {
	baseline := testutil.CountStackFrames(timeoutCallbackFrame)
	engine := newCloseTestEngine(t)

	// Hold the lock to stand in for a callback that passed the early check and
	// is about to read the chain.
	engine.lock.Lock()
	callback := make(chan error, 1)
	go func() { callback <- engine.OnCountdownTimeout(time.Now(), "not a chain reader") }()
	testutil.WaitForStackFrames(t, timeoutCallbackFrame, baseline+1)

	closed := make(chan struct{})
	go func() {
		engine.Close()
		close(closed)
	}()
	// Wait for shutdown to start before releasing the lock: quitting makes the
	// callback return at its recheck, so the string above can no longer panic.
	select {
	case <-engine.quit:
	case <-time.After(closeWait):
		// Close must signal quit before it takes the lock this test holds.
		t.Fatal("Close did not start shutting down")
	}
	// quit is closed, so the callback cannot touch the chain. Close still has
	// to wait for the lock held here.
	select {
	case <-closed:
		engine.lock.Unlock()
		t.Fatal("Close returned while an admitted timeout callback was still running")
	case <-time.After(200 * time.Millisecond):
	}
	engine.lock.Unlock()

	require.NoError(t, <-callback)
	select {
	case <-closed:
	case <-time.After(closeWait):
		t.Fatal("Close did not return after the timeout callback finished")
	}
}

// TestCloseOnUnbuiltEngineIsANoop covers the bare literal engine tests build
// directly: nothing was started, so Close has nothing to wait for and must not
// close a nil quit. The bounded call turns a regression that waits instead of
// returning into a test failure rather than a wedged package.
func TestCloseOnUnbuiltEngineIsANoop(t *testing.T) {
	done := make(chan error, 1)
	go func() { done <- (&XDPoS_v2{}).Close() }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(closeWait):
		t.Fatal("Close did not return on an engine that never started")
	}
}
