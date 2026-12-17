package engine_v2

import (
	"sync"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// SetPropertiesFaker must take the engine lock: the countdown timer reads the
// two certificates through getSyncInfo while holding it. Without the lock the
// detector only reports a race when a tick happens to land in the window; this
// test keeps a reader running next to the faker so the regression fails
// deterministically under -race.
func TestSetPropertiesFakerLocksOutTimerRead(t *testing.T) {
	x := &XDPoS_v2{}
	qc := &types.QuorumCert{}
	tc := &types.TimeoutCert{}

	var wg sync.WaitGroup
	start := make(chan struct{})
	wg.Add(3)
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < 1000; i++ {
			x.SetPropertiesFaker(qc, tc)
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < 1000; i++ {
			x.GetPropertiesFaker()
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < 1000; i++ {
			// OnCountdownTimeout reads through getSyncInfo with x.lock held.
			x.lock.RLock()
			_ = x.getSyncInfo()
			x.lock.RUnlock()
		}
	}()
	close(start)
	wg.Wait()
}
