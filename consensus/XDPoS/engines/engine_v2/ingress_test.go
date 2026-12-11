package engine_v2

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

// TestVerifyMsgSignature_MarksUnrecoverableSignature checks that a signature
// no key can be recovered from carries ErrUnrecoverableSignature, which the
// eth handler disconnects a peer for, and that a high-S signature does not:
// a node without the low-S check relays one honestly.
func TestVerifyMsgSignature_MarksUnrecoverableSignature(t *testing.T) {
	x := &XDPoS_v2{}
	msg := common.HexToHash("0xabc2")
	k, _ := crypto.GenerateKey()
	masternodes := []common.Address{addrOf(k)}

	verified, _, err := x.verifyMsgSignature(msg, make(types.Signature, 65), masternodes)
	assert.False(t, verified)
	assert.ErrorIs(t, err, utils.ErrUnrecoverableSignature)

	verified, _, err = x.verifyMsgSignature(msg, types.Signature{1, 2, 3}, masternodes)
	assert.False(t, verified)
	assert.ErrorIs(t, err, utils.ErrUnrecoverableSignature, "wrong length")

	_, _, err = x.verifyMsgSignature(msg, flipSignature(signMsg(t, k, msg)), masternodes)
	assert.ErrorIs(t, err, utils.ErrInvalidSignature)
	assert.NotErrorIs(t, err, utils.ErrUnrecoverableSignature, "a high-S signature is not the sender's fault")

	verified, _, err = x.verifyMsgSignature(msg, signMsg(t, k, msg), masternodes)
	assert.True(t, verified)
	assert.NoError(t, err)
}

func TestWarnThrottle(t *testing.T) {
	w := &warnThrottle{interval: time.Minute}
	start := time.Unix(1_000_000, 0)

	ok, suppressed := w.allow(start)
	assert.True(t, ok, "the first warning passes")
	assert.Zero(t, suppressed)

	for i := 0; i < 5; i++ {
		ok, _ = w.allow(start.Add(time.Duration(i) * time.Second))
		assert.False(t, ok, "held back inside the interval")
	}

	ok, suppressed = w.allow(start.Add(time.Minute))
	assert.True(t, ok, "passes once the interval is over")
	assert.Equal(t, uint64(5), suppressed, "and reports what was held back")

	ok, _ = w.allow(start.Add(time.Minute + time.Second))
	assert.False(t, ok)
}

// TestRecoverUniqueSigners_MarksUnrecoverableSignature checks that a
// certificate carrying a signature no key recovers from fails with
// ErrUnrecoverableSignature, so the eth handler disconnects the syncInfo's
// sender, and that a high-S one still does not.
func TestRecoverUniqueSigners_MarksUnrecoverableSignature(t *testing.T) {
	msg := common.HexToHash("0xabc3")
	k, _ := crypto.GenerateKey()
	good := signMsg(t, k, msg)

	_, _, err := RecoverUniqueSigners(msg, []types.Signature{good, make(types.Signature, 65)})
	assert.ErrorIs(t, err, utils.ErrUnrecoverableSignature)

	_, _, err = RecoverUniqueSigners(msg, []types.Signature{good, flipSignature(good)})
	assert.ErrorIs(t, err, utils.ErrInvalidSignature)
	assert.NotErrorIs(t, err, utils.ErrUnrecoverableSignature)
}

// TestRecoverUniqueSigners_BoundsGoroutines checks that recovering a large
// certificate runs on at most NumCPU goroutines. Before, it started one per
// signature, and a peer's syncInfo could carry about 10^5 of them.
func TestRecoverUniqueSigners_BoundsGoroutines(t *testing.T) {
	msg := common.HexToHash("0xabc4")
	k, _ := crypto.GenerateKey()
	sig := signMsg(t, k, msg)
	sigs := make([]types.Signature, 5000)
	for i := range sigs {
		sigs[i] = sig
	}

	base := runtime.NumGoroutine()
	var peak atomic.Int64
	stop := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		for {
			select {
			case <-stop:
				return
			default:
				if n := int64(runtime.NumGoroutine()); n > peak.Load() {
					peak.Store(n)
				}
				runtime.Gosched()
			}
		}
	}()
	unique, dups, err := RecoverUniqueSigners(msg, sigs)
	close(stop)
	<-sampled

	assert.NoError(t, err)
	assert.Len(t, unique, 1)
	assert.Len(t, dups, len(sigs)-1)
	// errgroup frees a slot just before the goroutine holding it exits, so
	// the sampler can see a few more than NumCPU at once. One goroutine per
	// signature would show thousands.
	if grown, limit := int(peak.Load())-base-1, 8*runtime.NumCPU(); grown > limit {
		t.Fatalf("peak goroutines grew by %d for %d signatures, want at most %d", grown, len(sigs), limit)
	}
}

// TestCertSignatureCapCoversPreviousCommittee checks that the cap for a round
// after a config lowers MaxMasternodes still admits a certificate from the
// committee chosen under the previous config. Testnet lowers it from 108 to
// 25 at round 27360000; until the next epoch switch, a TC for those rounds is
// verified against the 108-member committee and needs 73 signatures.
func TestCertSignatureCapCoversPreviousCommittee(t *testing.T) {
	v2 := &params.V2{AllConfigs: map[uint64]*params.V2Config{
		0:    {MaxMasternodes: 18, SwitchRound: 0},
		100:  {MaxMasternodes: 108, SwitchRound: 100},
		1000: {MaxMasternodes: 25, SwitchRound: 1000},
	}}
	v2.BuildConfigIndex()
	x := &XDPoS_v2{config: &params.XDPoSConfig{V2: v2}}

	assert.Equal(t, 36, x.certSignatureCap(50), "only the first config is in force")
	assert.Equal(t, 216, x.certSignatureCap(100))
	assert.Equal(t, 216, x.certSignatureCap(1000), "the 108-member committee still signs after the switch")
	assert.Equal(t, 216, x.certSignatureCap(5000))

	noLimit := &XDPoS_v2{config: &params.XDPoSConfig{V2: &params.V2{AllConfigs: map[uint64]*params.V2Config{0: {}}}}}
	assert.Equal(t, math.MaxInt, noLimit.certSignatureCap(1), "no limit configured")
}

// TestSigFaultLog checks that certificate failures a peer causes with its
// signatures log at Debug, wrapped or not, and that this node's own failures
// keep the caller's level.
func TestSigFaultLog(t *testing.T) {
	ptr := func(f func(string, ...interface{})) uintptr { return reflect.ValueOf(f).Pointer() }
	for _, err := range []error{
		utils.ErrUnrecoverableSignature,
		utils.ErrInvalidSignature,
		fmt.Errorf("fail to verify TC due to signature mis-match: %w", utils.ErrSignerNotMasternode),
	} {
		assert.Equal(t, ptr(log.Debug), ptr(sigFaultLog(err, log.Warn)), err.Error())
	}
	assert.Equal(t, ptr(log.Error), ptr(sigFaultLog(errors.New("snapshot not found"), log.Error)))
}
