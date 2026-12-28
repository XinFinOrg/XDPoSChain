package engine_v2_tests

import (
	"crypto/ecdsa"
	"math/big"
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// bodylessReader stands for the header chain that fast sync verifies headers
// through: it serves headers but no block bodies, as HeaderChain.GetBlock does.
type bodylessReader struct {
	consensus.ChainReader
}

func (bodylessReader) GetBlock(common.Hash, uint64) *types.Block { return nil }

// TestReducedEpochSwitchCheckWithoutBodies checks that the reduced header check
// of an epoch switch does not depend on block bodies. The penalty hook reads
// signing transactions from them; through a header chain it cannot, so a node
// due to return from a penalty looks silent and stays penalized. An honest
// switch whose gap snapshot exists must still pass the reduced check, while
// full verification keeps comparing the penalties exactly. The reduced check
// must still refuse lists the snapshot candidates do not support.
func TestReducedEpochSwitchCheckWithoutBodies(t *testing.T) {
	t.Parallel()
	blockchain, _, _, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, 1810, params.TestXDPoSMockChainConfig, nil)
	adaptor := blockchain.Engine().(*XDPoS.XDPoS)
	engine := adaptor.EngineV2
	config := blockchain.Config()
	firstV2 := config.XDPoS.V2.SwitchBlock.Uint64() + 1

	// The first v2 block assigns no penalties, so the hook only runs from the
	// second epoch switch on.
	var epochSwitch *types.Header
	for n := blockchain.CurrentHeader().Number.Uint64(); n > firstV2; n-- {
		header := blockchain.GetHeaderByNumber(n)
		isSwitch, _, err := engine.IsEpochSwitch(header)
		require.NoError(t, err)
		if isSwitch {
			epochSwitch = header
			break
		}
	}
	require.NotNil(t, epochSwitch, "the test chain needs a second v2 epoch switch")
	snap, err := engine.GetSnapshot(blockchain, epochSwitch)
	require.NoError(t, err)
	candidates := snap.NextEpochCandidates

	// The mock chain seals its switch headers with a fixed list of the five
	// nodes the test holds keys for, not with the list the snapshot derives.
	// The test takes that set as the honest outcome: every other candidate is
	// penalized, and the switch carries exactly those lists.
	signFns := map[common.Address]func(accounts.Account, []byte) ([]byte, error){signer: signFn}
	for _, key := range []*ecdsa.PrivateKey{acc1Key, acc2Key, acc3Key, voterKey} {
		addr, fn, err := getSignerAndSignFn(key)
		require.NoError(t, err)
		signFns[addr] = fn
	}
	var masternodes, penalties []common.Address
	for _, candidate := range candidates {
		if _, ok := signFns[candidate]; ok {
			masternodes = append(masternodes, candidate)
		} else {
			penalties = append(penalties, candidate)
		}
	}
	require.GreaterOrEqual(t, len(masternodes), 2)
	returning := masternodes[0]

	// With the parent body the hook returns the honest penalties. Without it,
	// it keeps one more node penalized, as the real hook does for a returning
	// node whose signing transactions it cannot read.
	original := engine.HookPenalty
	engine.HookPenalty = func(chain consensus.ChainReader, number *big.Int, parentHash common.Hash, candidates []common.Address) ([]common.Address, error) {
		result := slices.Clone(penalties)
		if chain.GetBlock(parentHash, number.Uint64()-1) == nil {
			result = append(result, returning)
		}
		return result, nil
	}
	t.Cleanup(func() { engine.HookPenalty = original })

	var extra types.ExtraFields_v2
	require.NoError(t, utils.DecodeBytesExtraFields(epochSwitch.Extra, &extra))
	// switchHeader builds a switch with these lists, sealed by the leader that
	// the derived list (snapshot candidates without the penalties, in candidate
	// order) gives for its round. The new timestamp gives it a hash the
	// verified-header cache has not seen.
	switchHeader := func(validators, penalized []common.Address) *types.Header {
		header := types.CopyHeader(epochSwitch)
		header.Time++
		header.Validators = addressBytes(validators)
		header.Penalties = addressBytes(penalized)
		derived := common.RemoveItemFromArray(candidates, penalized)
		leader := derived[uint64(extra.Round)%config.XDPoS.Epoch%uint64(len(derived))]
		fn, ok := signFns[leader]
		require.True(t, ok, "no key for leader %s", leader.Hex())
		header.Coinbase = leader
		sealHeader(blockchain, header, leader, fn)
		return header
	}

	headerChain := bodylessReader{blockchain}
	honest := switchHeader(masternodes, penalties)

	assert.NoError(t, adaptor.VerifyHeader(headerChain, honest, false), "honest switch on a reduced check without bodies")
	// This runs before the passing full check below, which caches the header.
	hook := engine.HookPenalty
	engine.HookPenalty = nil
	assert.NoError(t, adaptor.VerifyHeader(headerChain, honest, false), "honest switch on a reduced check without a penalty hook")
	engine.HookPenalty = hook
	// Full verification recomputes the penalties, so it needs the bodies. This
	// one runs before the passing full check below, which caches the header.
	assert.ErrorIs(t, adaptor.VerifyHeader(headerChain, honest, true), utils.ErrValidatorsNotLegit, "full check without bodies")
	assert.NoError(t, adaptor.VerifyHeader(blockchain, honest, true), "full check with bodies")

	// The reduced check binds the list to the snapshot candidates.
	outsider := switchHeader(masternodes, penalties)
	outsider.Validators = append(outsider.Validators, common.Address{0xaa}.Bytes()...)
	assert.ErrorIs(t, adaptor.VerifyHeader(headerChain, outsider, false), utils.ErrValidatorsNotLegit, "validator the snapshot does not name")

	dropped := switchHeader(masternodes, penalties)
	dropped.Validators = addressBytes(masternodes[:len(masternodes)-1])
	assert.ErrorIs(t, adaptor.VerifyHeader(headerChain, dropped, false), utils.ErrValidatorsNotLegit, "candidate dropped without a penalty")

	kept := switchHeader(masternodes, penalties)
	kept.Penalties = addressBytes(append(slices.Clone(penalties), returning))
	assert.ErrorIs(t, adaptor.VerifyHeader(headerChain, kept, false), utils.ErrValidatorsNotLegit, "penalized candidate kept in the list")

	firstPenalized := types.CopyHeader(blockchain.GetHeaderByNumber(firstV2))
	firstPenalized.Penalties = addressBytes([]common.Address{returning})
	assert.ErrorIs(t, adaptor.VerifyHeader(headerChain, firstPenalized, false), utils.ErrPenaltiesNotLegit, "penalties on the first v2 block")

	// A penalty list that is consistent with the validator list but wrong is
	// what the reduced check leaves to full verification: it can only drop
	// candidates, and the import recomputes the penalties.
	wrongPenalty := switchHeader(masternodes[1:], append(slices.Clone(penalties), returning))
	assert.NoError(t, adaptor.VerifyHeader(headerChain, wrongPenalty, false), "consistent lists on a reduced check")
	assert.ErrorIs(t, adaptor.VerifyHeader(blockchain, wrongPenalty, true), utils.ErrValidatorsNotLegit, "wrong penalty on a full check")
}

func addressBytes(addrs []common.Address) []byte {
	var out []byte
	for _, addr := range addrs {
		out = append(out, addr.Bytes()...)
	}
	return out
}
