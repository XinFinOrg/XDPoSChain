package engine_v2_tests

import (
	"encoding/json"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/eth/hooks"
	"github.com/XinFinOrg/XDPoSChain/internal/testshort"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

// numberGapChain hides every header below below from lookups by number, the reads the
// previous-penalty search makes, while the hook's walk by hash still finds its headers.
type numberGapChain struct {
	*core.BlockChain
	below uint64
}

func (c *numberGapChain) GetHeaderByNumber(number uint64) *types.Header {
	if number < c.below {
		return nil
	}
	return c.BlockChain.GetHeaderByNumber(number)
}

// TestHookPenaltyFailsOnMissingPreviousPenaltyHeader pins the consumer side: when the
// previous-penalty search cannot read a header, HookPenalty returns the error as missing
// history instead of answering with an empty comeback list.
func TestHookPenaltyFailsOnMissingPreviousPenaltyHeader(t *testing.T) {
	testshort.Skip(t)
	t.Parallel()
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	assert.Nil(t, err)
	var config params.ChainConfig
	assert.Nil(t, json.Unmarshal(b, &config))

	epoch := config.XDPoS.Epoch
	number := epoch * 4
	blockchain, backend, _, _, _ := PrepareXDCTestBlockChainWithPenaltyCustomized(t, int(number), &config, nil)
	t.Cleanup(func() { backend.Close() })
	// After TIPUpgradePenalty the comeback window is the config's LimitPenaltyEpoch (2 here), so
	// the hook searches the epoch before the current one; before it the window is 0.
	blockchain.Config().TIPUpgradePenaltyBlock = big.NewInt(0)
	adaptor := blockchain.Engine().(*XDPoS.XDPoS)
	hooks.AttachConsensusV2Hooks(adaptor, blockchain, blockchain.Config())

	masternodes := adaptor.GetMasternodesFromCheckpointHeader(blockchain.GetHeaderByNumber(epoch + 1))
	checkpoint := blockchain.GetHeaderByNumber(number)
	// The search reads the earlier epochs by number; hide them.
	chain := &numberGapChain{BlockChain: blockchain, below: number - epoch}

	penalty, err := adaptor.EngineV2.HookPenalty(chain, new(big.Int).SetUint64(number), checkpoint.ParentHash, masternodes)
	assert.ErrorIs(t, err, consensus.ErrMissingHistoryBlock)
	assert.Nil(t, penalty)
}
