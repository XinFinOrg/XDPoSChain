package engine_v2

import (
	"crypto/ecdsa"
	"errors"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/consensus/misc/eip1559"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
)

type verifyHeaderTestChain struct {
	config   *params.ChainConfig
	byHash   map[common.Hash]*types.Header
	byNumber map[uint64]*types.Header
	current  *types.Header
	onConfig func()
}

func (c *verifyHeaderTestChain) Config() *params.ChainConfig {
	if c.onConfig != nil {
		c.onConfig()
	}
	return c.config
}
func (c *verifyHeaderTestChain) CurrentHeader() *types.Header { return c.current }
func (c *verifyHeaderTestChain) GetHeader(hash common.Hash, number uint64) *types.Header {
	h := c.byHash[hash]
	if h != nil && h.Number.Uint64() == number {
		return h
	}
	return nil
}
func (c *verifyHeaderTestChain) GetHeaderByNumber(number uint64) *types.Header {
	return c.byNumber[number]
}
func (c *verifyHeaderTestChain) GetHeaderByHash(hash common.Hash) *types.Header {
	return c.byHash[hash]
}
func (c *verifyHeaderTestChain) GetBlock(common.Hash, uint64) *types.Block { return nil }

func newVerifyHeaderSideBranchFixture(t *testing.T) (*XDPoS_v2, *verifyHeaderTestChain, []*types.Header, []*ecdsa.PrivateKey, []common.Address) {
	t.Helper()

	cfg := params.TestXDPoSMockChainConfig.Clone()
	db := rawdb.NewMemoryDatabase()
	x, err := New(cfg, db, make(chan int), make(chan types.Round, 1))
	if err != nil {
		t.Fatalf("New engine_v2: %v", err)
	}
	t.Cleanup(func() { _ = x.Close() })
	x.isInitilised = true

	const numSigners = 3
	keys := make([]*ecdsa.PrivateKey, numSigners)
	addrs := make([]common.Address, numSigners)
	for i := range numSigners {
		k, err := crypto.GenerateKey()
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		keys[i] = k
		addrs[i] = crypto.PubkeyToAddress(k.PublicKey)
	}

	switchNum := cfg.XDPoS.V2.SwitchBlock.Uint64()
	gapNum := switchNum - cfg.XDPoS.Gap
	gapHeader := &types.Header{
		Number:   new(big.Int).SetUint64(gapNum),
		GasLimit: 8_000_000,
	}
	switchHeader := &types.Header{
		Number:   new(big.Int).SetUint64(switchNum),
		Time:     1000,
		GasLimit: 8_000_000,
		BaseFee:  big.NewInt(params.InitialBaseFee),
		Extra:    bootstrapExtra(addrs),
	}

	chain := &verifyHeaderTestChain{
		config: cfg,
		byHash: map[common.Hash]*types.Header{
			gapHeader.Hash():    gapHeader,
			switchHeader.Hash(): switchHeader,
		},
		byNumber: map[uint64]*types.Header{
			gapNum:    gapHeader,
			switchNum: switchHeader,
		},
		current: switchHeader,
	}

	signHeader := func(h *types.Header, key *ecdsa.PrivateKey) {
		sig, err := crypto.Sign(sigHash(h).Bytes(), key)
		if err != nil {
			t.Fatalf("sign header: %v", err)
		}
		h.Validator = sig
	}

	makeQC := func(target *types.Header, targetRound types.Round, qcGap uint64) *types.QuorumCert {
		proposed := &types.BlockInfo{
			Hash:   target.Hash(),
			Round:  targetRound,
			Number: new(big.Int).Set(target.Number),
		}
		var sigs []types.Signature
		if targetRound > 0 {
			voteHash := types.VoteSigHash(&types.VoteForSign{
				ProposedBlockInfo: proposed,
				GapNumber:         qcGap,
			})
			for _, k := range keys {
				sig, err := crypto.Sign(voteHash.Bytes(), k)
				if err != nil {
					t.Fatalf("sign vote: %v", err)
				}
				sigs = append(sigs, sig)
			}
		}
		return &types.QuorumCert{
			ProposedBlockInfo: proposed,
			Signatures:        sigs,
			GapNumber:         qcGap,
		}
	}

	valBytes := make([]byte, 0, len(addrs)*common.AddressLength)
	for _, a := range addrs {
		valBytes = append(valBytes, a.Bytes()...)
	}

	// Build a 3-header side branch [901 (epoch switch), 902, 903] that is NOT in chain DB.
	makeV2Header := func(parent *types.Header, round types.Round, parentRound types.Round, epochSwitch bool) *types.Header {
		leaderIdx := uint64(round) % cfg.XDPoS.Epoch % uint64(len(addrs))
		extra, err := (&types.ExtraFields_v2{
			Round:      round,
			QuorumCert: makeQC(parent, parentRound, gapNum),
		}).EncodeToBytes()
		if err != nil {
			t.Fatalf("encode extra: %v", err)
		}
		h := &types.Header{
			ParentHash:          parent.Hash(),
			UncleHash:           utils.UncleHash,
			Coinbase:            addrs[leaderIdx],
			Difficulty:          big.NewInt(1),
			Number:              new(big.Int).Add(parent.Number, big.NewInt(1)),
			GasLimit:            parent.GasLimit,
			BaseFee:             eip1559.CalcBaseFee(cfg, parent),
			Time:                parent.Time + uint64(cfg.XDPoS.V2.Config(uint64(round)).MinePeriod),
			Extra:               extra,
			Nonce:               types.BlockNonce{},
			BlockAccessListHash: &types.EmptyBlockAccessListHash,
		}
		if epochSwitch {
			h.Validators = valBytes
		}
		signHeader(h, keys[leaderIdx])
		return h
	}

	h901 := makeV2Header(switchHeader, 1, 0, true)
	h902 := makeV2Header(h901, 2, 1, false)
	h903 := makeV2Header(h902, 3, 2, false)

	return x, chain, []*types.Header{h901, h902, h903}, keys, addrs
}

func TestVerifyHeaderNonEpochSwitchUsesParentsWithoutCacheOrDB(t *testing.T) {
	t.Parallel()

	x, chain, headers, _, _ := newVerifyHeaderSideBranchFixture(t)
	h901, h902, h903 := headers[0], headers[1], headers[2]

	// Simulate epochSwitches cache eviction between verifyQC and proposer masternode lookup:
	// h901 and h902 are only in parents, never in chain DB.
	purges := 0
	chain.onConfig = func() {
		purges++
		x.epochSwitches.Purge()
	}

	if err := x.verifyHeader(chain, h902, []*types.Header{h901}, false); err != nil {
		t.Fatalf("verifyHeader(h902) failed on side-branch parents without epochSwitches cache: %v", err)
	}
	if purges == 0 {
		t.Fatal("expected cache purge hook to fire during verifyHeader(h902)")
	}
	purgesBefore := purges
	if err := x.verifyHeader(chain, h903, []*types.Header{h901, h902}, false); err != nil {
		t.Fatalf("verifyHeader(h903) failed on multi-hop side-branch parents without epochSwitches cache: %v", err)
	}
	if purges <= purgesBefore {
		t.Fatal("expected cache purge hook to fire during verifyHeader(h903)")
	}
}

func TestVerifyHeadersSideBranchBatch(t *testing.T) {
	t.Parallel()

	x, chain, headers, _, _ := newVerifyHeaderSideBranchFixture(t)
	abort := make(chan struct{})
	defer close(abort)
	results := make(chan error, len(headers))

	x.VerifyHeaders(chain, headers, []bool{false, false, false}, abort, results)
	for i := range headers {
		if err := <-results; err != nil {
			t.Fatalf("VerifyHeaders[%d] (block %d) failed: %v", i, headers[i].Number.Uint64(), err)
		}
	}
}

func TestVerifyHeaderInvalidProposerDoesNotCacheHeaderEpochSwitch(t *testing.T) {
	t.Parallel()

	x, chain, headers, keys, _ := newVerifyHeaderSideBranchFixture(t)
	h901, h902 := headers[0], headers[1]

	// Forge h902 with a wrong signer key (not its leader, or unknown key).
	bad := types.CopyHeader(h902)
	wrongKey := keys[0]
	if crypto.PubkeyToAddress(wrongKey.PublicKey) == bad.Coinbase {
		wrongKey = keys[1]
	}
	sig, err := crypto.Sign(sigHash(bad).Bytes(), wrongKey)
	if err != nil {
		t.Fatalf("sign bad header: %v", err)
	}
	bad.Validator = sig

	err = x.verifyHeader(chain, bad, []*types.Header{h901}, false)
	if !errors.Is(err, utils.ErrCoinbaseAndValidatorMismatch) {
		t.Fatalf("verifyHeader(bad) = %v, want %v", err, utils.ErrCoinbaseAndValidatorMismatch)
	}
	if x.epochSwitches.Contains(bad.Hash()) {
		t.Fatal("invalid non-epoch-switch header was cached in epochSwitches")
	}
}
