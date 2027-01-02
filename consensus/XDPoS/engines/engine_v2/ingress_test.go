package engine_v2

import (
	"context"
	"math/big"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

// TestVerifyMsgSignature_MarksUnrecoverableSignature checks that a signature
// the format check rejects carries ErrUnrecoverableSignature, which the eth
// handler disconnects a peer for, and that one an honest node may relay does
// not: a high S (a node without the low-S check accepts it) or recovery ids 4
// to 7 (the pure-Go backend recovers them). An r that recovers no key fails
// Ecrecover in every build, so no node relays it, but it passes the format
// check and is rejected as ErrInvalidSignature too: only the format check
// decides a disconnect.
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

	// A recovery id above 7 is refused by every backend.
	over := signMsg(t, k, msg)
	over[64] = 8
	verified, _, err = x.verifyMsgSignature(msg, over, masternodes)
	assert.False(t, verified)
	assert.ErrorIs(t, err, utils.ErrUnrecoverableSignature, "recovery id 8")

	// The pure-Go backend recovers the signer from recovery ids 4 to 7 and
	// the cgo one does not, so a pure-Go node relays such a vote honestly: it
	// never costs the sender its connection. A cgo build rejects it, a
	// pure-Go one accepts it.
	bumped := signMsg(t, k, msg)
	bumped[64] += 4
	verified, _, err = x.verifyMsgSignature(msg, bumped, masternodes)
	assert.NotErrorIs(t, err, utils.ErrUnrecoverableSignature, "recovery id 4")
	if err != nil {
		assert.False(t, verified)
		assert.ErrorIs(t, err, utils.ErrInvalidSignature, "recovery id 4, cgo build")
	} else {
		assert.True(t, verified, "recovery id 4, pure-Go build")
	}

	_, _, err = x.verifyMsgSignature(msg, flipSignature(signMsg(t, k, msg)), masternodes)
	assert.ErrorIs(t, err, utils.ErrInvalidSignature)
	assert.NotErrorIs(t, err, utils.ErrUnrecoverableSignature, "a high-S signature is not the sender's fault")

	verified, _, err = x.verifyMsgSignature(msg, offCurveSignature(t, msg), masternodes)
	assert.False(t, verified)
	assert.ErrorIs(t, err, utils.ErrInvalidSignature)
	assert.NotErrorIs(t, err, utils.ErrUnrecoverableSignature, "a recovery failure past the format check is not grounds to disconnect")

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
// certificate carrying a signature every build rejects fails with
// ErrUnrecoverableSignature, so the eth handler disconnects the syncInfo's
// sender, and that a high-S one, recovery ids 4 to 7, or an r that recovers no
// key still does not.
func TestRecoverUniqueSigners_MarksUnrecoverableSignature(t *testing.T) {
	msg := common.HexToHash("0xabc3")
	k, _ := crypto.GenerateKey()
	good := signMsg(t, k, msg)

	_, _, err := RecoverUniqueSigners(msg, []types.Signature{good, make(types.Signature, 65)})
	assert.ErrorIs(t, err, utils.ErrUnrecoverableSignature)

	over := append(types.Signature(nil), good...)
	over[64] = 8
	_, _, err = RecoverUniqueSigners(msg, []types.Signature{good, over})
	assert.ErrorIs(t, err, utils.ErrUnrecoverableSignature, "recovery id 8")

	// Recovery ids 4 to 7: rejected by a cgo build, recovered to the same
	// signer by a pure-Go one, never grounds to disconnect.
	bumped := append(types.Signature(nil), good...)
	bumped[64] += 4
	_, _, err = RecoverUniqueSigners(msg, []types.Signature{good, bumped})
	assert.NotErrorIs(t, err, utils.ErrUnrecoverableSignature, "recovery id 4")
	if err != nil {
		assert.ErrorIs(t, err, utils.ErrInvalidSignature, "recovery id 4, cgo build")
	}

	_, _, err = RecoverUniqueSigners(msg, []types.Signature{good, flipSignature(good)})
	assert.ErrorIs(t, err, utils.ErrInvalidSignature)
	assert.NotErrorIs(t, err, utils.ErrUnrecoverableSignature)

	_, _, err = RecoverUniqueSigners(msg, []types.Signature{good, offCurveSignature(t, msg)})
	assert.ErrorIs(t, err, utils.ErrInvalidSignature)
	assert.NotErrorIs(t, err, utils.ErrUnrecoverableSignature)
}

// offCurveSignature returns a signature over msg that passes
// utils.CheckSignatureFormat but recovers no key: r is not the x coordinate
// of any curve point.
func offCurveSignature(t *testing.T, msg common.Hash) types.Signature {
	t.Helper()
	for r := int64(1); r < 1000; r++ {
		sig := make(types.Signature, 65)
		big.NewInt(r).FillBytes(sig[:32])
		sig[63] = 1
		if utils.CheckSignatureFormat(sig) != nil {
			t.Fatal("constructed signature fails the format check")
		}
		if _, err := crypto.Ecrecover(msg.Bytes(), sig); err != nil {
			return sig
		}
	}
	t.Fatal("no off-curve r found")
	return nil
}

// TestRecoverUniqueSigners_StopsFeedingAfterError checks that a bad signature
// stops the feeder and the worker pool instead of draining the rest of a
// certificate larger than NumCPU, and that the canceled feeder does not block.
func TestRecoverUniqueSigners_StopsFeedingAfterError(t *testing.T) {
	msg := common.HexToHash("0xabc5")
	k, _ := crypto.GenerateKey()
	good := signMsg(t, k, msg)
	sigs := make([]types.Signature, max(64, 4*runtime.NumCPU()))
	for i := range sigs {
		sigs[i] = good
	}
	sigs[0] = make(types.Signature, 65)

	// The feeder and the workers race on the cancellation, so repeat a few
	// times to exercise both the sender and receiver cancellation paths.
	for range 16 {
		var calls atomic.Int64
		recoverFn := func(ctx context.Context, hash common.Hash, sig types.Signature) (common.Address, error) {
			calls.Add(1)
			if utils.CheckSignatureFormat(sig) != nil {
				return recoverSigner(hash, sig)
			}
			// Hold the in-flight recoveries until the bad signature cancels
			// the context, so none of them starts a second one.
			<-ctx.Done()
			return recoverSigner(hash, sig)
		}

		done := make(chan error, 1)
		go func() {
			_, _, err := recoverUniqueSigners(msg, sigs, recoverFn)
			done <- err
		}()
		select {
		case err := <-done:
			assert.ErrorIs(t, err, utils.ErrUnrecoverableSignature)
		case <-time.After(10 * time.Second):
			t.Fatal("recoverUniqueSigners blocked after a bad signature")
		}
		assert.LessOrEqual(t, calls.Load(), int64(min(runtime.NumCPU(), len(sigs))), "processed %d signatures after a bad one", calls.Load())
	}
}

// TestRecoverUniqueSigners_BoundsGoroutines checks that recovering a large
// certificate keeps the worker pool bounded by NumCPU instead of spawning one
// goroutine per signature: a peer's syncInfo can carry thousands of them.
func TestRecoverUniqueSigners_BoundsGoroutines(t *testing.T) {
	msg := common.HexToHash("0xabc4")
	k, _ := crypto.GenerateKey()
	sig := signMsg(t, k, msg)
	numCPU := runtime.NumCPU()
	sigs := make([]types.Signature, max(5000, 32*numCPU))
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
	// The worker pool keeps concurrent recoveries at NumCPU, but sampling
	// runtime.NumGoroutine() can briefly overcount goroutines that are being
	// scheduled or recycled, so allow a margin below the fixture size; one
	// goroutine per signature would show the whole fixture.
	if grown, limit := int(peak.Load())-base-1, max(128, 8*numCPU); grown > limit {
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

	// No V2 config sets a limit (a V2 MaxMasternodes of 0 empties the
	// committee, it does not lift the limit): the last V1 committee's limit
	// still bounds the certificate.
	unset := &XDPoS_v2{config: &params.XDPoSConfig{V2: &params.V2{AllConfigs: map[uint64]*params.V2Config{0: {}}}}}
	assert.Equal(t, 2*common.MaxMasternodes, unset.certSignatureCap(1))
}

// TestCertSignatureCapCoversBootstrapCommittee checks that the cap admits a
// certificate from the switch block's committee when the V2 configs set a
// lower MaxMasternodes: before the first V2 epoch switch, a TC is verified
// against that committee. V1 capped it at MaxMasternodesV2 after
// TIPIncreaseMasternodesBlock, and at common.MaxMasternodes before it.
func TestCertSignatureCapCoversBootstrapCommittee(t *testing.T) {
	v2 := &params.V2{AllConfigs: map[uint64]*params.V2Config{
		0: {MaxMasternodes: 10, SwitchRound: 0},
	}}
	v2.BuildConfigIndex()

	x := &XDPoS_v2{config: &params.XDPoSConfig{MaxMasternodesV2: 108, V2: v2}}
	assert.Equal(t, 216, x.certSignatureCap(1), "108 switch-block signers need 73 signatures")
	assert.Equal(t, 216, x.certSignatureCap(5000))

	// A chain that never reached TIPIncreaseMasternodesBlock: the switch
	// block's committee is capped at common.MaxMasternodes, above
	// MaxMasternodesV2.
	noTIP := &XDPoS_v2{config: &params.XDPoSConfig{MaxMasternodesV2: 5, V2: v2}}
	assert.Equal(t, 2*common.MaxMasternodes, noTIP.certSignatureCap(1))
}
