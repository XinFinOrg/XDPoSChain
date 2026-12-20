package engine_v1

import (
	"math/big"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

// futureTestChainReader mimics a chain that holds no verifiable ancestors: it
// hands out no headers, so any parent lookup has to fall back to the batch of
// headers passed to the engine.
type futureTestChainReader struct {
	consensus.ChainReader // nil; methods other than the overrides below are only reachable under a regressed engine ordering
	config                *params.ChainConfig
}

func (r *futureTestChainReader) Config() *params.ChainConfig {
	return r.config
}

func (r *futureTestChainReader) GetHeader(common.Hash, uint64) *types.Header {
	return nil
}

func (r *futureTestChainReader) GetHeaderByNumber(uint64) *types.Header {
	return nil
}

func (r *futureTestChainReader) GetHeaderByHash(common.Hash) *types.Header {
	return nil
}

func (r *futureTestChainReader) GetBlock(common.Hash, uint64) *types.Block {
	return nil
}

func (r *futureTestChainReader) GetBlockByNumber(uint64) *types.Block {
	return nil
}

func (r *futureTestChainReader) CurrentHeader() *types.Header {
	return nil
}

// futureTestHeader builds a header that passes all standalone v1 checks so that
// only the timestamp/parent ordering decides its fate.
func futureTestHeader(config *params.ChainConfig, number int64, parentHash common.Hash, timestamp uint64) *types.Header {
	header := &types.Header{
		Number:     big.NewInt(number),
		ParentHash: parentHash,
		Difficulty: big.NewInt(1),
		GasLimit:   1200000000,
		Time:       timestamp,
		Extra:      make([]byte, utils.ExtraVanity+utils.ExtraSeal),
		UncleHash:  utils.UncleHash,
	}
	if config.IsEIP1559(header.Number) {
		header.BaseFee = params.BaseFeeForBlock(config, header.Number)
	}
	return header
}

// TestVerifiedHeadersOnlyRemembersFullVerification pins what the verified-header cache may
// store: a header admitted by a reduced check has to stay uncached, because a hit is treated
// as a pass by every caller and the cache does not record the level a header was checked at.
// Remembering the reduced result would let a later full verification answer nil for a header
// whose validator signature, double validation or checkpoint signer set was never looked at -
// the shape a sidechain import of a reduced batch leaves behind.
//
// SkipV1Validation makes both levels succeed without a chain to read, so the level is the
// only difference between the two calls below.
func TestVerifiedHeadersOnlyRemembersFullVerification(t *testing.T) {
	config := *params.TestXDPoSMockChainConfig
	xdpos := *config.XDPoS
	xdpos.SkipV1Validation = true
	config.XDPoS = &xdpos

	engine := New(&config, nil)
	header := futureTestHeader(&config, 1, common.Hash{}, uint64(time.Now().Unix()))

	if err := engine.verifyHeaderWithCache(nil, header, nil, false); err != nil {
		t.Fatalf("reduced verification failed: %v", err)
	}
	if engine.verifiedHeaders.Contains(header.Hash()) {
		t.Fatal("a reduced verification must not be remembered as a full one")
	}

	if err := engine.verifyHeaderWithCache(nil, header, nil, true); err != nil {
		t.Fatalf("full verification failed: %v", err)
	}
	if !engine.verifiedHeaders.Contains(header.Hash()) {
		t.Fatal("a full verification must be remembered")
	}
}

// TestVerifiedHeadersSkipCachingWhenFullVerifyIsDowngraded pins the other half of the
// verified-header cache contract: on a reduced-verification network (the testnet chain config)
// verifyHeader lowers a requested full verification before running, so the result has to stay
// uncached even though the caller asked for full verification. Caching it would record a
// verdict the flag never stood for, and the cache cannot tell the two apart on a later hit.
//
// SkipV1Validation keeps the call chain-free while still reaching the cache decision: it makes
// verifyHeader return nil early, and the guard evaluated afterwards is what is under test.
func TestVerifiedHeadersSkipCachingWhenFullVerifyIsDowngraded(t *testing.T) {
	config := *params.TestnetChainConfig
	xdpos := *config.XDPoS
	xdpos.SkipV1Validation = true
	config.XDPoS = &xdpos

	engine := New(&config, nil)
	if !engine.shouldDisableFullVerify() {
		t.Fatal("testnet chain config must be recognised as a reduced-verification network")
	}
	header := futureTestHeader(&config, 1, common.Hash{}, uint64(time.Now().Unix()))

	if err := engine.verifyHeaderWithCache(nil, header, nil, true); err != nil {
		t.Fatalf("verification failed: %v", err)
	}
	if engine.verifiedHeaders.Contains(header.Hash()) {
		t.Fatal("a verification downgraded by the testnet config must not be remembered as a full one")
	}
}

// TestFutureTimestampCheckPrecedesParentLookup pins the engine premise that the
// insertChain future-batch handling relies on: the timestamp check runs before
// the parent lookup, so a header whose parent is in the same batch and whose
// timestamp is in the future surfaces as ErrFutureBlock, never as
// ErrUnknownAncestor. If the checks are ever reordered, children of a future
// block stop being classified as future blocks and insertChain treats a valid
// delivery as an invalid chain, which makes the downloader drop the peer.
func TestFutureTimestampCheckPrecedesParentLookup(t *testing.T) {
	config := *params.TestXDPoSMockChainConfig
	xdpos := *config.XDPoS
	xdpos.SkipV1Validation = false // the timestamp check is part of full v1 validation
	config.XDPoS = &xdpos

	engine := New(&config, nil)
	reader := &futureTestChainReader{config: &config}

	now := uint64(time.Now().Unix())
	block1 := futureTestHeader(&config, 1, common.Hash{}, now)
	// Timestamp in the future and parent not resolvable from the reader: with
	// the checks in the wrong order this header would answer ErrUnknownAncestor.
	block2 := futureTestHeader(&config, 2, block1.Hash(), now+10000)

	// Single-header path: the parent (block1) is neither in a batch nor in the
	// database, so the parent lookup fails unless the timestamp check wins.
	err := engine.VerifyHeader(reader, block2, true)
	assert.Equal(t, consensus.ErrFutureBlock, err)

	// Batch path: the parent (block1) is in the same batch, so the parent
	// lookup can always succeed and must not mask the future classification.
	headers := []*types.Header{block1, block2}
	abort := make(chan struct{})
	results := make(chan error, len(headers))
	engine.VerifyHeaders(reader, headers, []bool{true, true}, abort, results)
	for i := 0; i < len(headers); i++ {
		select {
		case result := <-results:
			if i == 0 {
				// block1 has no verifiable ancestor on the stub reader and no
				// seal to recover; only the future classification of block2 is
				// under test.
				continue
			}
			assert.Equal(t, consensus.ErrFutureBlock, result)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for verify result %d", i)
		}
	}
}

// TestVerifyHeaderEnforcesV2SwitchPin checks that v1 header verification
// refuses a v2 switch header whose hash differs from the pinned one, at either
// verification level. Apothem skips full v1 verification, so this check is
// all that authenticates the masternode list the first v2 epoch reads. Other
// heights are not affected. The XDC mainnet and Apothem configs set the pin.
func TestVerifyHeaderEnforcesV2SwitchPin(t *testing.T) {
	config := *params.TestXDPoSMockChainConfig
	engine := New(&config, nil)
	if engine.switchPin.Set {
		t.Fatal("the mock config pins a v2 switch block")
	}
	switchBlock := config.XDPoS.V2.SwitchBlock.Int64()
	now := uint64(time.Now().Unix())
	pinned := futureTestHeader(&config, switchBlock, common.Hash{}, now)
	forged := types.CopyHeader(pinned)
	forged.Extra = append(make([]byte, utils.ExtraVanity), append(common.Address{0xbb}.Bytes(), make([]byte, utils.ExtraSeal)...)...)
	engine.switchPin = utils.SwitchBlockPin{Number: uint64(switchBlock), Hash: pinned.Hash(), Set: true}
	chain := &futureTestChainReader{config: &config}

	for _, full := range []bool{false, true} {
		err := engine.verifyHeader(chain, forged, nil, full)
		assert.ErrorIs(t, err, utils.ErrV2SwitchBlockMismatch, "forged switch header, fullVerify=%v", full)
		err = engine.verifyHeader(chain, pinned, nil, full)
		assert.NotErrorIs(t, err, utils.ErrV2SwitchBlockMismatch, "pinned switch header, fullVerify=%v", full)
	}
	other := futureTestHeader(&config, switchBlock-1, common.Hash{}, now)
	assert.NotErrorIs(t, engine.verifyHeader(chain, other, nil, false), utils.ErrV2SwitchBlockMismatch)

	for cfg, hash := range map[*params.ChainConfig]common.Hash{
		params.XDCMainnetChainConfig: params.MainnetV2SwitchBlockHash,
		params.TestnetChainConfig:    params.TestnetV2SwitchBlockHash,
	} {
		want := utils.SwitchBlockPin{Number: cfg.XDPoS.V2.SwitchBlock.Uint64(), Hash: hash, Set: true}
		assert.Equal(t, want, New(cfg, nil).switchPin, "chain ID %v", cfg.ChainID)
	}
}
