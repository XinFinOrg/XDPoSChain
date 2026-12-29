package engine_v2

import (
	"context"
	"crypto/ecdsa"
	"log/slog"
	"math/big"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/consensus/misc/eip1559"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/log"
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

type levelLogCapture struct {
	mu      sync.Mutex
	records []slog.Record
}

func (c *levelLogCapture) Enabled(context.Context, slog.Level) bool { return true }

func (c *levelLogCapture) Handle(_ context.Context, r slog.Record) error {
	c.mu.Lock()
	c.records = append(c.records, r.Clone())
	c.mu.Unlock()
	return nil
}

func (c *levelLogCapture) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *levelLogCapture) WithGroup(string) slog.Handler      { return c }

func (c *levelLogCapture) atOrAbove(minLevel slog.Level) []slog.Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []slog.Record
	for _, r := range c.records {
		if r.Level >= minLevel {
			out = append(out, r)
		}
	}
	return out
}

func (c *levelLogCapture) hasRecord(level slog.Level, msg string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.ContainsFunc(c.records, func(r slog.Record) bool {
		return r.Level == level && r.Message == msg
	})
}

type syncInfoLogChain struct {
	config   *params.ChainConfig
	byHash   map[common.Hash]*types.Header
	byNumber map[uint64]*types.Header
	current  *types.Header
}

func (c *syncInfoLogChain) Config() *params.ChainConfig  { return c.config }
func (c *syncInfoLogChain) CurrentHeader() *types.Header { return c.current }
func (c *syncInfoLogChain) GetHeader(hash common.Hash, number uint64) *types.Header {
	if h := c.byHash[hash]; h != nil && h.Number.Uint64() == number {
		return h
	}
	return nil
}
func (c *syncInfoLogChain) GetHeaderByNumber(number uint64) *types.Header  { return c.byNumber[number] }
func (c *syncInfoLogChain) GetHeaderByHash(hash common.Hash) *types.Header { return c.byHash[hash] }
func (c *syncInfoLogChain) GetBlock(common.Hash, uint64) *types.Block      { return nil }

// TestVerifyErrorLog checks that relayed syncInfo messages with under-threshold
// QC or TC signatures log only at Debug, while block header verification keeps
// logging at Warn.
func TestVerifyErrorLog(t *testing.T) {
	prev := log.Root()
	t.Cleanup(func() { log.SetDefault(prev) })

	cfg := params.TestXDPoSMockChainConfig.Clone()
	db := rawdb.NewMemoryDatabase()
	x, err := New(cfg, db, make(chan int), make(chan types.Round, 1))
	assert.NoError(t, err)
	t.Cleanup(func() { _ = x.Close() })
	x.isInitilised = true

	keys := make([]*ecdsa.PrivateKey, 3)
	addrs := make([]common.Address, 3)
	for i := range 3 {
		k, err := crypto.GenerateKey()
		assert.NoError(t, err)
		keys[i] = k
		addrs[i] = addrOf(k)
	}
	valBytes := make([]byte, 0, len(addrs)*common.AddressLength)
	for _, a := range addrs {
		valBytes = append(valBytes, a.Bytes()...)
	}

	switchNum := cfg.XDPoS.V2.SwitchBlock.Uint64()
	gapNum := switchNum - cfg.XDPoS.Gap
	gapHeader := &types.Header{Number: new(big.Int).SetUint64(gapNum), GasLimit: 8_000_000}
	switchHeader := &types.Header{
		Number:   new(big.Int).SetUint64(switchNum),
		Time:     1000,
		GasLimit: 8_000_000,
		BaseFee:  big.NewInt(params.InitialBaseFee),
		Extra:    bootstrapExtra(addrs),
	}
	err = StoreSnapshot(NewSnapshot(gapNum, gapHeader.Hash(), addrs), db)
	assert.NoError(t, err)

	h901Extra, err := (&types.ExtraFields_v2{
		Round: 1,
		QuorumCert: &types.QuorumCert{
			ProposedBlockInfo: &types.BlockInfo{
				Hash:   switchHeader.Hash(),
				Round:  0,
				Number: new(big.Int).Set(switchHeader.Number),
			},
			GapNumber: gapNum,
		},
	}).EncodeToBytes()
	assert.NoError(t, err)
	h901 := &types.Header{
		ParentHash: switchHeader.Hash(),
		UncleHash:  utils.UncleHash,
		Coinbase:   addrs[1],
		Difficulty: big.NewInt(1),
		Number:     new(big.Int).SetUint64(switchNum + 1),
		GasLimit:   switchHeader.GasLimit,
		BaseFee:    eip1559.CalcBaseFee(cfg, switchHeader),
		Time:       switchHeader.Time + uint64(cfg.XDPoS.V2.Config(1).MinePeriod),
		Extra:      h901Extra,
		Validators: valBytes,
	}
	h901Sig, err := crypto.Sign(sigHash(h901).Bytes(), keys[1])
	assert.NoError(t, err)
	h901.Validator = h901Sig

	chain := &syncInfoLogChain{
		config: cfg,
		byHash: map[common.Hash]*types.Header{
			gapHeader.Hash():    gapHeader,
			switchHeader.Hash(): switchHeader,
			h901.Hash():         h901,
		},
		byNumber: map[uint64]*types.Header{
			gapNum:        gapHeader,
			switchNum:     switchHeader,
			switchNum + 1: h901,
		},
		current: h901,
	}

	proposed := &types.BlockInfo{Hash: h901.Hash(), Round: 1, Number: new(big.Int).Set(h901.Number)}
	voteHash := types.VoteSigHash(&types.VoteForSign{ProposedBlockInfo: proposed, GapNumber: gapNum})
	validQCSigs := make([]types.Signature, 0, len(keys))
	for _, k := range keys {
		validQCSigs = append(validQCSigs, signMsg(t, k, voteHash))
	}
	validQC := &types.QuorumCert{ProposedBlockInfo: proposed, Signatures: validQCSigs, GapNumber: gapNum}

	tcHash := types.TimeoutSigHash(&types.TimeoutForSign{Round: 5, GapNumber: gapNum})
	validTCSigs := make([]types.Signature, 0, len(keys))
	for _, k := range keys {
		validTCSigs = append(validTCSigs, signMsg(t, k, tcHash))
	}
	oneTCSig := validTCSigs[0]

	qcDebugMsgs := []string{
		"[verifyQC] Invalid QC Signature is nil or less then config",
		"[VerifySyncInfoMessage] SyncInfo message verification failed due to QC",
	}
	tcDebugMsgs := []string{
		"[verifyTC] Invalid TC Signature is less or empty",
		"[VerifySyncInfoMessage] SyncInfo message verification failed due to TC",
	}

	for _, tc := range []struct {
		name          string
		syncInfo      *types.SyncInfo
		wantErr       error
		wantDebugMsgs []string
	}{
		{
			name: "under-threshold QC with 0 sigs",
			syncInfo: &types.SyncInfo{
				HighestQuorumCert:  &types.QuorumCert{ProposedBlockInfo: proposed, Signatures: nil, GapNumber: gapNum},
				HighestTimeoutCert: &types.TimeoutCert{},
			},
			wantErr:       utils.ErrInvalidQCSignatures,
			wantDebugMsgs: qcDebugMsgs,
		},
		{
			name: "under-threshold QC with 1 sig",
			syncInfo: &types.SyncInfo{
				HighestQuorumCert:  &types.QuorumCert{ProposedBlockInfo: proposed, Signatures: validQCSigs[:1], GapNumber: gapNum},
				HighestTimeoutCert: &types.TimeoutCert{},
			},
			wantErr:       utils.ErrInvalidQCSignatures,
			wantDebugMsgs: qcDebugMsgs,
		},
		{
			name: "under-threshold QC with repeated sig",
			syncInfo: &types.SyncInfo{
				HighestQuorumCert:  &types.QuorumCert{ProposedBlockInfo: proposed, Signatures: []types.Signature{validQCSigs[0], validQCSigs[0]}, GapNumber: gapNum},
				HighestTimeoutCert: &types.TimeoutCert{},
			},
			wantErr:       utils.ErrInvalidQCSignatures,
			wantDebugMsgs: qcDebugMsgs,
		},
		{
			name: "under-threshold TC with nil sigs",
			syncInfo: &types.SyncInfo{
				HighestQuorumCert:  validQC,
				HighestTimeoutCert: &types.TimeoutCert{Round: 5, Signatures: nil, GapNumber: gapNum},
			},
			wantErr:       utils.ErrInvalidTCSignatures,
			wantDebugMsgs: tcDebugMsgs,
		},
		{
			name: "under-threshold TC with empty sigs",
			syncInfo: &types.SyncInfo{
				HighestQuorumCert:  validQC,
				HighestTimeoutCert: &types.TimeoutCert{Round: 5, Signatures: []types.Signature{}, GapNumber: gapNum},
			},
			wantErr:       utils.ErrInvalidTCSignatures,
			wantDebugMsgs: tcDebugMsgs,
		},
		{
			name: "under-threshold TC with 1 sig",
			syncInfo: &types.SyncInfo{
				HighestQuorumCert:  validQC,
				HighestTimeoutCert: &types.TimeoutCert{Round: 5, Signatures: []types.Signature{oneTCSig}, GapNumber: gapNum},
			},
			wantErr:       utils.ErrInvalidTCSignatures,
			wantDebugMsgs: tcDebugMsgs,
		},
		{
			name: "under-threshold TC with repeated sig",
			syncInfo: &types.SyncInfo{
				HighestQuorumCert:  validQC,
				HighestTimeoutCert: &types.TimeoutCert{Round: 5, Signatures: []types.Signature{oneTCSig, oneTCSig}, GapNumber: gapNum},
			},
			wantErr:       utils.ErrInvalidTCSignatures,
			wantDebugMsgs: tcDebugMsgs,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			capture := &levelLogCapture{}
			log.SetDefault(log.NewLogger(capture))

			verified, err := x.VerifySyncInfoMessage(chain, tc.syncInfo)
			assert.False(t, verified)
			assert.ErrorIs(t, err, tc.wantErr)
			assert.Empty(t, capture.atOrAbove(slog.LevelWarn), "relayed syncInfo must not log at Warn/Error")
			for _, msg := range tc.wantDebugMsgs {
				assert.True(t, capture.hasRecord(slog.LevelDebug, msg), "expected Debug log %q", msg)
			}
		})
	}

	t.Run("non-masternode QC and TC with duplicate sigs skip duplicate Warn", func(t *testing.T) {
		nonMasternodeQCSigs := make([]types.Signature, 0, len(keys)+1)
		nonMasternodeTCSigs := make([]types.Signature, 0, len(keys)+1)
		for range len(keys) {
			k, err := crypto.GenerateKey()
			assert.NoError(t, err)
			nonMasternodeQCSigs = append(nonMasternodeQCSigs, signMsg(t, k, voteHash))
			nonMasternodeTCSigs = append(nonMasternodeTCSigs, signMsg(t, k, tcHash))
		}
		nonMasternodeQCSigs = append(nonMasternodeQCSigs, nonMasternodeQCSigs[0])
		nonMasternodeTCSigs = append(nonMasternodeTCSigs, nonMasternodeTCSigs[0])

		qcCapture := &levelLogCapture{}
		log.SetDefault(log.NewLogger(qcCapture))
		verified, err := x.VerifySyncInfoMessage(chain, &types.SyncInfo{
			HighestQuorumCert:  &types.QuorumCert{ProposedBlockInfo: proposed, Signatures: nonMasternodeQCSigs, GapNumber: gapNum},
			HighestTimeoutCert: &types.TimeoutCert{},
		})
		assert.False(t, verified)
		assert.ErrorIs(t, err, utils.ErrSignerNotMasternode)
		assert.False(t, qcCapture.hasRecord(slog.LevelWarn, "[verifyQC] duplicated signatures in QC"))
		assert.True(t, qcCapture.hasRecord(slog.LevelDebug, "[VerifySyncInfoMessage] SyncInfo message verification failed due to QC"))

		tcCapture := &levelLogCapture{}
		log.SetDefault(log.NewLogger(tcCapture))
		verified, err = x.VerifySyncInfoMessage(chain, &types.SyncInfo{
			HighestQuorumCert:  validQC,
			HighestTimeoutCert: &types.TimeoutCert{Round: 5, Signatures: nonMasternodeTCSigs, GapNumber: gapNum},
		})
		assert.False(t, verified)
		assert.ErrorIs(t, err, utils.ErrSignerNotMasternode)
		assert.False(t, tcCapture.hasRecord(slog.LevelWarn, "[verifyTC] duplicated signatures in TC"))
		assert.True(t, tcCapture.hasRecord(slog.LevelDebug, "[VerifySyncInfoMessage] SyncInfo message verification failed due to TC"))
	})

	t.Run("threshold-satisfying QC and TC with duplicate sigs retain Warn", func(t *testing.T) {
		capture := &levelLogCapture{}
		log.SetDefault(log.NewLogger(capture))

		dupQCSigs := append(slices.Clone(validQCSigs), validQCSigs[0])
		dupTCSigs := append(slices.Clone(validTCSigs), validTCSigs[0])
		syncInfo := &types.SyncInfo{
			HighestQuorumCert:  &types.QuorumCert{ProposedBlockInfo: proposed, Signatures: dupQCSigs, GapNumber: gapNum},
			HighestTimeoutCert: &types.TimeoutCert{Round: 5, Signatures: dupTCSigs, GapNumber: gapNum},
		}
		verified, err := x.VerifySyncInfoMessage(chain, syncInfo)
		assert.True(t, verified)
		assert.NoError(t, err)
		assert.True(t, capture.hasRecord(slog.LevelWarn, "[verifyQC] duplicated signatures in QC"))
		assert.True(t, capture.hasRecord(slog.LevelWarn, "[verifyTC] duplicated signatures in TC"))
	})

	t.Run("out-of-window TC with empty non-nil sigs preserves valid newer QC", func(t *testing.T) {
		capture := &levelLogCapture{}
		log.SetDefault(log.NewLogger(capture))

		outOfWindowGap := gapNum + cfg.XDPoS.Epoch
		syncInfo := &types.SyncInfo{
			HighestQuorumCert: validQC,
			HighestTimeoutCert: &types.TimeoutCert{
				Round:      5,
				Signatures: []types.Signature{},
				GapNumber:  outOfWindowGap,
			},
		}
		verified, err := x.VerifySyncInfoMessage(chain, syncInfo)
		assert.True(t, verified)
		assert.NoError(t, err)
		assert.True(t, isBlankTC(syncInfo.HighestTimeoutCert), "out-of-window TC must be stripped while retaining the QC")
		assert.Empty(t, capture.atOrAbove(slog.LevelWarn), "out-of-window TC fallback must not log at Warn/Error")
		assert.True(t, capture.hasRecord(slog.LevelDebug, "[verifyTC] Disqualified TC, gap number is not a gap block within reach of the head"))
	})

	t.Run("header verification keeps Warn level", func(t *testing.T) {
		capture := &levelLogCapture{}
		log.SetDefault(log.NewLogger(capture))

		badHeaderExtra, err := (&types.ExtraFields_v2{
			Round: 2,
			QuorumCert: &types.QuorumCert{
				ProposedBlockInfo: proposed,
				Signatures:        validQCSigs[:1],
				GapNumber:         gapNum,
			},
		}).EncodeToBytes()
		assert.NoError(t, err)
		badHeader := &types.Header{
			ParentHash: h901.Hash(),
			UncleHash:  utils.UncleHash,
			Coinbase:   addrs[2],
			Difficulty: big.NewInt(1),
			Number:     new(big.Int).SetUint64(switchNum + 2),
			GasLimit:   h901.GasLimit,
			BaseFee:    eip1559.CalcBaseFee(cfg, h901),
			Time:       h901.Time + uint64(cfg.XDPoS.V2.Config(2).MinePeriod),
			Extra:      badHeaderExtra,
		}
		badSig, err := crypto.Sign(sigHash(badHeader).Bytes(), keys[2])
		assert.NoError(t, err)
		badHeader.Validator = badSig

		err = x.verifyHeader(chain, badHeader, []*types.Header{h901}, false)
		assert.ErrorIs(t, err, utils.ErrInvalidQCSignatures)
		warns := capture.atOrAbove(slog.LevelWarn)
		assert.NotEmpty(t, warns, "header verification failure must keep Warn log level")
		if len(warns) > 0 {
			assert.Equal(t, "[verifyHeader] fail to verify QC", warns[0].Message)
		}
	})
}
