package engine_v2

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

const searchBase = 100

// epoch1 is ten blocks at rounds 10-19, blocks 101-110: all of epoch 1, block 101 its switch.
var epoch1 = []types.Round{10, 11, 12, 13, 14, 15, 16, 17, 18, 19}

func withEpoch1(rounds ...types.Round) []types.Round {
	return append(append([]types.Round{}, epoch1...), rounds...)
}

// numberChain serves headers by number only.
type numberChain struct {
	headers map[uint64]*types.Header
}

func (c *numberChain) Config() *params.ChainConfig                 { return params.TestXDPoSMockChainConfig }
func (c *numberChain) CurrentHeader() *types.Header                { return nil }
func (c *numberChain) GetHeader(common.Hash, uint64) *types.Header { return nil }
func (c *numberChain) GetHeaderByNumber(n uint64) *types.Header    { return c.headers[n] }
func (c *numberChain) GetHeaderByHash(common.Hash) *types.Header   { return nil }
func (c *numberChain) GetBlock(common.Hash, uint64) *types.Block   { return nil }

// newPenaltySearchFixture builds blocks 101..100+len(rounds) on top of the V2 switch block 100,
// block 100+n at rounds[n-1], with Epoch 10. Every scenario opens with epoch1, a full epoch of
// blocks, so the search's lower bound (current number - Epoch) lands on a block this chain holds. It caches the epoch switch info of the last block, which must be
// an epoch switch, so GetPreviousPenaltyByHash resolves it without a snapshot.
func newPenaltySearchFixture(t *testing.T, rounds []types.Round) (*XDPoS_v2, *numberChain, common.Hash) {
	t.Helper()
	x := &XDPoS_v2{
		config: &params.XDPoSConfig{
			Epoch: 10,
			V2:    &params.V2{SwitchBlock: big.NewInt(searchBase)},
		},
		epochSwitches:        lru.NewCache[common.Hash, *types.EpochSwitchInfo](int(utils.InMemoryEpochs)),
		round2epochBlockInfo: lru.NewCache[types.Round, *types.BlockInfo](utils.InMemoryRound2Epochs),
	}
	chain := &numberChain{headers: map[uint64]*types.Header{}}
	parentInfo := &types.BlockInfo{Number: big.NewInt(searchBase), Round: 0}
	var last *types.Header
	for i, round := range rounds {
		extra, err := (&types.ExtraFields_v2{
			Round:      round,
			QuorumCert: &types.QuorumCert{ProposedBlockInfo: parentInfo},
		}).EncodeToBytes()
		if err != nil {
			t.Fatalf("encode extra: %v", err)
		}
		h := &types.Header{Number: big.NewInt(searchBase + int64(i+1)), Extra: extra, Penalties: common.Address{byte(i + 1)}.Bytes()}
		chain.headers[h.Number.Uint64()] = h
		parentInfo = &types.BlockInfo{Hash: h.Hash(), Number: h.Number, Round: round}
		last = h
	}
	lastRound := rounds[len(rounds)-1]
	prev := chain.headers[last.Number.Uint64()-1]
	x.epochSwitches.Add(last.Hash(), &types.EpochSwitchInfo{
		EpochSwitchBlockInfo:       &types.BlockInfo{Hash: last.Hash(), Number: last.Number, Round: lastRound},
		EpochSwitchParentBlockInfo: &types.BlockInfo{Hash: prev.Hash(), Number: prev.Number, Round: rounds[len(rounds)-2]},
	})
	return x, chain, last.Hash()
}

// An epoch whose rounds were all missed has no switch block. Every header the search reads is
// present, so the lookup keeps the empty list the chain was built with instead of failing.
func TestGetPreviousPenaltyByHashSkippedEpoch(t *testing.T) {
	// Epoch 2 (rounds 20-29) has no block; block 111 opens epoch 3.
	x, chain, hash := newPenaltySearchFixture(t, withEpoch1(35))
	pens, err := x.GetPreviousPenaltyByHash(chain, hash, 1)
	assert.NoError(t, err)
	assert.Empty(t, pens)
}

// When the previous epoch's only block is its switch block, the search does not probe it and
// finds no switch block. The empty list is the answer the chain was built with.
func TestGetPreviousPenaltyByHashParentIsPreviousSwitch(t *testing.T) {
	// Block 111 (round 20) opens epoch 2 and is its only block; block 112 opens epoch 3.
	x, chain, hash := newPenaltySearchFixture(t, withEpoch1(20, 30))
	pens, err := x.GetPreviousPenaltyByHash(chain, hash, 1)
	assert.NoError(t, err)
	assert.Empty(t, pens)
}

// A header the search needs and this node does not hold fails the lookup as missing history.
func TestGetPreviousPenaltyByHashMissingHeader(t *testing.T) {
	x, chain, hash := newPenaltySearchFixture(t, withEpoch1(35))
	delete(chain.headers, searchBase+5)
	pens, err := x.GetPreviousPenaltyByHash(chain, hash, 1)
	assert.ErrorIs(t, err, consensus.ErrMissingHistoryBlock)
	assert.Nil(t, pens)
}

// A normal lookup still returns the penalties of the previous epoch switch block.
func TestGetPreviousPenaltyByHashFindsPreviousSwitch(t *testing.T) {
	// Block 111 (round 20) opens epoch 2; block 114 (round 30) opens epoch 3.
	x, chain, hash := newPenaltySearchFixture(t, withEpoch1(20, 21, 22, 30))
	pens, err := x.GetPreviousPenaltyByHash(chain, hash, 1)
	assert.NoError(t, err)
	assert.Equal(t, []common.Address{{11}}, pens)
}

// An epoch switch header this node cannot read by hash fails the lookup as missing history.
func TestGetPreviousPenaltyByHashMissingEpochSwitchHeader(t *testing.T) {
	x, chain, _ := newPenaltySearchFixture(t, withEpoch1(35))
	pens, err := x.GetPreviousPenaltyByHash(chain, common.Hash{0xff}, 1)
	assert.ErrorIs(t, err, consensus.ErrMissingHistoryBlock)
	assert.Nil(t, pens)
}
