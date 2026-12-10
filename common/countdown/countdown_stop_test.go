package countdown

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// StopTimer must be callable on a timer that never started, safe to call twice,
// and terminal: a stopped timer never restarts, so a Reset racing in during
// shutdown cannot revive the loop.

func TestStopTimerReturns(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name  string
		start bool
	}{
		{"never started", false},
		{"started", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			countdown, err := NewExpCountDown(interval, 0, 0)
			require.NoError(t, err)
			countdown.OnTimeoutFn = func(time.Time, interface{}) error { return nil }
			if test.start {
				countdown.Reset(nil, 0, 0)
				require.True(t, countdown.isInitilised())
			}

			// Both calls must return: the completing stop closes donec, so the
			// second call waits on an already closed channel.
			stopCountdown(t, countdown)
			stopCountdown(t, countdown)
			require.False(t, countdown.isInitilised())
		})
	}
}

func TestResetAfterStopTimerDoesNotRestart(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name  string
		start bool
	}{
		{"never started", false},
		{"started", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Carry the Reset argument through the callback: the timer that was
			// running before the stop calls back with the nil argument, so a
			// callback from it cannot be mistaken for a restarted timer, no
			// matter when it lands.
			type callback struct{ arg interface{} }
			called := make(chan callback, 1)
			countdown, err := NewExpCountDown(interval, 0, 0)
			require.NoError(t, err)
			countdown.OnTimeoutFn = func(_ time.Time, arg interface{}) error {
				called <- callback{arg: arg}
				return nil
			}
			if test.start {
				countdown.Reset(nil, 0, 0)
				require.True(t, countdown.isInitilised())
			}
			stopCountdown(t, countdown)
			require.False(t, countdown.isInitilised())

			revived := new(int)
			countdown.Reset(revived, 0, 0)
			require.False(t, countdown.isInitilised(), "Reset revived a stopped timer")
			deadline := time.After(callbackGrace)
			for {
				select {
				case cb := <-called:
					if cb.arg == revived {
						t.Fatal("callback fired after Reset on a stopped timer")
					}
				case <-deadline:
					return
				}
			}
		})
	}
}

// TestStopTimerWaitsForStopInProgress pins the branch only a concurrent second
// stop reaches: the timer is already marked stopped but the loop has not
// finished, so StopTimer has to wait for donec. The state is set directly to
// make the branch deterministic, covering both sides of the loop's exit: while
// initilised is still true the loop runs, and once it is false the loop has
// made its last state update and only close(donec) remains.
func TestStopTimerWaitsForStopInProgress(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name       string
		initilised bool
	}{
		{"loop still marked initilised", true},
		{"loop already cleared initilised", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			countdown, err := NewExpCountDown(interval, 0, 0)
			require.NoError(t, err)

			const delay = 100 * time.Millisecond
			countdown.lock.Lock()
			countdown.stopped = true
			countdown.initilised = test.initilised
			countdown.lock.Unlock()

			// The helper must not close donec until the early-return assertion
			// below has run: a sleep would let a starved test goroutine reach
			// the assertion after donec is closed, which looks like a premature
			// return.
			release := make(chan struct{})
			closedAt := make(chan time.Time, 1)
			go func() {
				<-release
				at := time.Now()
				close(countdown.donec)
				closedAt <- at
			}()

			returnedAt := make(chan time.Time, 1)
			go func() {
				countdown.StopTimer()
				returnedAt <- time.Now()
			}()

			select {
			case <-returnedAt:
				t.Fatal("StopTimer returned while a stop was still in progress")
			case <-time.After(delay / 2):
			}

			close(release)
			var closed time.Time
			select {
			case closed = <-closedAt:
			case <-time.After(callbackGrace):
				t.Fatal("helper goroutine did not close donec")
			}
			select {
			case at := <-returnedAt:
				if at.Before(closed) {
					t.Fatal("StopTimer returned before donec was closed")
				}
			case <-time.After(callbackGrace):
				t.Fatal("StopTimer did not return after the stop in progress finished")
			}
		})
	}
}

// TestStopTimerConcurrentCalls is a smoke test for the real race, not a
// mutation guard: whichever call arrives first owns the stop, so a missing wait
// in the second call still ends with the timer stopped.
func TestStopTimerConcurrentCalls(t *testing.T) {
	t.Parallel()

	countdown, err := NewExpCountDown(interval, 0, 0)
	require.NoError(t, err)
	countdown.OnTimeoutFn = func(time.Time, interface{}) error { return nil }
	countdown.Reset(nil, 0, 0)
	require.True(t, countdown.isInitilised())

	var wg sync.WaitGroup
	wg.Add(2)
	for range 2 {
		go func() {
			defer wg.Done()
			countdown.StopTimer()
		}()
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(callbackGrace):
		t.Fatal("concurrent StopTimer calls did not both return")
	}
	require.False(t, countdown.isInitilised())
}
