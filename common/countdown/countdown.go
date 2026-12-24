// A countdown timer that will mostly be used by XDPoS v2 consensus engine
package countdown

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/log"
)

type TimeoutDurationHelper interface {
	GetTimeoutDuration(types.Round, types.Round) time.Duration
	SetParams(time.Duration, float64, uint8) error
}

type CountdownTimer struct {
	lock           sync.RWMutex // Protects the Initilised, stopped and lastReset fields
	lastReset      ResetInfo
	resetc         chan ResetInfo
	quitc          chan struct{} // Closed by StopTimer to stop the running loop
	donec          chan struct{} // Closed once the stopping timer is fully stopped
	initilised     bool
	stopped        bool // Set by StopTimer: the timer never starts again
	durationHelper TimeoutDurationHelper
	// timeoutInFlight is set while OnTimeoutFn is running. A new expiry does not
	// start another callback until this one returns, so a stalled signer cannot
	// pile callbacks up.
	timeoutInFlight atomic.Bool
	// Triggered when the countdown timer timeout for the `timeoutDuration` period, it will pass current timestamp to the callback function
	OnTimeoutFn func(time time.Time, i interface{}) error
}

type ResetInfo struct {
	currentRound, highestRound types.Round
}

func NewExpCountDown(duration time.Duration, base float64, max_exponent uint8) (*CountdownTimer, error) {
	durationHelper, err := NewExpTimeoutDuration(duration, base, max_exponent)
	if err != nil {
		return nil, err
	}
	return &CountdownTimer{
		resetc:         make(chan ResetInfo),
		quitc:          make(chan struct{}),
		donec:          make(chan struct{}),
		initilised:     false,
		durationHelper: durationHelper,
	}, nil
}

// Completely stop the countdown timer from running. It is safe to call more
// than once, and a stopped timer stays stopped: Reset after this is a no-op.
func (t *CountdownTimer) StopTimer() {
	t.lock.Lock()
	if t.stopped {
		t.lock.Unlock()
		// A stop already marked the timer: donec is closed once that stop
		// finishes, whether the loop ran or not, so every caller returns only
		// after the timer is fully stopped.
		<-t.donec
		return
	}
	t.stopped = true
	started := t.initilised
	t.lock.Unlock()
	if !started {
		// No loop is running to close donec, so the completing stop closes it
		// here to give concurrent callers the same completion signal.
		close(t.donec)
		return
	}
	// Waiting on donec must happen outside the lock: the loop takes it on the
	// way out.
	close(t.quitc)
	<-t.donec
}

func (t *CountdownTimer) SetParams(duration time.Duration, base float64, maxExponent uint8) error {
	return t.durationHelper.SetParams(duration, base, maxExponent)
}

// Reset will start the countdown timer if it has not started yet, or simply
// reset the countdown time back to the defual `duration`. Once StopTimer ran it
// is a no-op.
func (t *CountdownTimer) Reset(i interface{}, currentRound, highestRound types.Round) {
	t.lock.Lock()
	if t.stopped {
		t.lock.Unlock()
		return
	}
	t.lastReset = ResetInfo{currentRound, highestRound}
	if !t.initilised {
		t.initilised = true
		t.lock.Unlock()
		go t.startTimer(i, currentRound, highestRound)
		return
	}
	t.lock.Unlock()
	// Never park for good: a stop that lands after the unlock closes quitc and
	// this select leaves with it. Sending holds no lock, so the loop can take it.
	select {
	case t.resetc <- ResetInfo{currentRound, highestRound}:
	case <-t.quitc:
	}
}

// LastReset returns the rounds of the last Reset call, the ones the timeout duration is
// computed from.
func (t *CountdownTimer) LastReset() (currentRound, highestRound types.Round) {
	t.lock.RLock()
	defer t.lock.RUnlock()
	return t.lastReset.currentRound, t.lastReset.highestRound
}

// A long running process that
func (t *CountdownTimer) startTimer(i interface{}, currentRound, highestRound types.Round) {
	timer := time.NewTimer(t.durationHelper.GetTimeoutDuration(currentRound, highestRound))
	defer timer.Stop()
	// We start with a inf loop
	for {
		select {
		case <-t.quitc:
			log.Debug("Quit countdown timer")
			// Set initilised to false before signaling completion
			// This ensures the state is updated before StopTimer() returns
			t.setInitilised(false)
			close(t.donec)
			return
		case <-timer.C:
			duration := t.durationHelper.GetTimeoutDuration(currentRound, highestRound)
			if t.timeoutInFlight.CompareAndSwap(false, true) {
				log.Debug("Countdown time reached!")
				go func() {
					defer t.timeoutInFlight.Store(false)
					err := t.OnTimeoutFn(time.Now(), i)
					if err != nil {
						log.Error("OnTimeoutFn error", "error", err)
					}
					log.Debug("OnTimeoutFn processed")
				}()
			} else {
				log.Debug("Countdown timeout skipped, callback already in flight")
			}
			timer.Reset(duration)
		case info := <-t.resetc:
			currentRound = info.currentRound
			highestRound = info.highestRound
			duration := t.durationHelper.GetTimeoutDuration(currentRound, highestRound)
			log.Debug("Reset countdown timer", "duration", duration, "currentRound", currentRound, "highestRound", highestRound)
			// Reset stops and re-arms the timer in one step. Draining timer.C
			// after Stop reports false blocks forever once the select above has
			// taken the value: Go 1.23+ timer channels are unbuffered.
			timer.Reset(duration)
		}
	}
}

// Set the desired value to Initilised with lock to avoid race condition
func (t *CountdownTimer) setInitilised(value bool) {
	t.lock.Lock()
	defer t.lock.Unlock()
	t.initilised = value
}

func (t *CountdownTimer) isInitilised() bool {
	t.lock.RLock()
	defer t.lock.RUnlock()
	return t.initilised
}
