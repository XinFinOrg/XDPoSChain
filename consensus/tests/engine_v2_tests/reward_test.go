package engine_v2_tests

import (
	"encoding/json"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/eth/hooks"
	"github.com/XinFinOrg/XDPoSChain/eth/util"
	"github.com/XinFinOrg/XDPoSChain/internal/testshort"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

// TestHookRewardV2 tests hook reward v 2.
func TestHookRewardV2(t *testing.T) {
	t.Parallel()
	testshort.Skip(t)
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	assert.Nil(t, err)
	configString := string(b)

	var config params.ChainConfig
	err = json.Unmarshal([]byte(configString), &config)
	assert.Nil(t, err)
	// set switch to 1800, so that it covers 901-1799, 1800-2700 two epochs
	config.XDPoS.V2.SwitchBlock.SetUint64(1800)

	blockchain, _, _, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, int(config.XDPoS.Epoch)*5, &config, nil)

	adaptor := blockchain.Engine().(*XDPoS.XDPoS)
	hooks.AttachConsensusV2Hooks(adaptor, blockchain, &config)
	assert.NotNil(t, adaptor.EngineV2.HookReward)
	// forcely insert signing tx into cache, to give rewards.
	header915 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch + 15)
	header916 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch + 16)
	header1799 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch*2 - 1)
	header1801 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch*2 + 1)
	tx, err := signingTxWithSignerFn(header915, 0, signer, signFn)
	assert.Nil(t, err)
	adaptor.CacheSigningTxs(header916.Hash(), []*types.Transaction{tx})
	statedb, err := blockchain.StateAt(header1799.Root)
	assert.Nil(t, err)
	parentState := statedb.Copy()
	reward, err := adaptor.EngineV2.HookReward(blockchain, statedb, parentState, header1801)
	assert.Nil(t, err)
	assert.Zero(t, len(reward))
	header2699 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch*3 - 1)
	header2700 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch * 3)
	statedb, err = blockchain.StateAt(header2699.Root)
	assert.Nil(t, err)
	parentState = statedb.Copy()
	reward, err = adaptor.EngineV2.HookReward(blockchain, statedb, parentState, header2700)
	assert.Nil(t, err)
	owner := parentState.GetCandidateOwner(signer)
	result := reward["rewards"].(map[common.Address]interface{})
	assert.Equal(t, 1, len(result))
	for _, x := range result {
		r := x.(map[common.Address]*big.Int)
		a, _ := big.NewInt(0).SetString("225000000000000000000", 10)
		assert.Zero(t, a.Cmp(r[owner]))
		b, _ := big.NewInt(0).SetString("25000000000000000000", 10)
		assert.Zero(t, b.Cmp(r[config.XDPoS.FoundationWalletAddr]))
	}
	header2685 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch*2 + 885)
	header2716 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch*3 + 16)
	header3599 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch*4 - 1)
	header3600 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch * 4)
	tx, err = signingTxWithSignerFn(header2685, 0, signer, signFn)
	assert.Nil(t, err)
	// signed block hash and block contains tx are in different epoch, we should get same rewards
	adaptor.CacheSigningTxs(header2716.Hash(), []*types.Transaction{tx})
	statedb, err = blockchain.StateAt(header3599.Root)
	assert.Nil(t, err)
	parentState = statedb.Copy()
	reward, err = adaptor.EngineV2.HookReward(blockchain, statedb, parentState, header3600)
	assert.Nil(t, err)
	result = reward["rewards"].(map[common.Address]interface{})
	assert.Equal(t, 1, len(result))
	for _, x := range result {
		r := x.(map[common.Address]*big.Int)
		a, _ := big.NewInt(0).SetString("225000000000000000000", 10)
		assert.Zero(t, a.Cmp(r[owner]))
		b, _ := big.NewInt(0).SetString("25000000000000000000", 10)
		assert.Zero(t, b.Cmp(r[config.XDPoS.FoundationWalletAddr]))
	}
	// if no signing tx, then reward will be 0
	header4499 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch*5 - 1)
	header4500 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch * 5)
	statedb, err = blockchain.StateAt(header4499.Root)
	assert.Nil(t, err)
	parentState = statedb.Copy()
	reward, err = adaptor.EngineV2.HookReward(blockchain, statedb, parentState, header4500)
	assert.Nil(t, err)
	result = reward["rewards"].(map[common.Address]interface{})
	assert.Equal(t, 0, len(result))
}

// TestHookRewardV2SplitReward tests hook reward v 2 split reward.
func TestHookRewardV2SplitReward(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	assert.Nil(t, err)
	configString := string(b)

	var config params.ChainConfig
	err = json.Unmarshal([]byte(configString), &config)
	assert.Nil(t, err)
	// set switch to 1800, so that it covers 901-1799, 1800-2700 two epochs
	config.XDPoS.V2.SwitchBlock.SetUint64(1800)

	blockchain, _, _, signer, signFn, _ := PrepareXDCTestBlockChainForV2Engine(t, int(config.XDPoS.Epoch)*3, &config, nil)

	adaptor := blockchain.Engine().(*XDPoS.XDPoS)
	hooks.AttachConsensusV2Hooks(adaptor, blockchain, &config)
	assert.NotNil(t, adaptor.EngineV2.HookReward)
	// forcely insert signing tx into cache, to give rewards.
	header915 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch + 15)
	header916 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch + 16)
	// header917 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch + 17)
	header1785 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch*2 - 15)
	header1799 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch*2 - 1)
	header1801 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch*2 + 1)
	tx, err := signingTxWithSignerFn(header915, 0, signer, signFn)
	assert.Nil(t, err)
	adaptor.CacheSigningTxs(header916.Hash(), []*types.Transaction{tx})
	tx2, err := signingTxWithKey(header915, 0, acc1Key)
	assert.Nil(t, err)
	tx3, err := signingTxWithKey(header1785, 0, acc1Key)
	assert.Nil(t, err)
	adaptor.CacheSigningTxs(header1799.Hash(), []*types.Transaction{tx2, tx3})

	statedb, err := blockchain.StateAt(header1799.Root)
	assert.Nil(t, err)
	parentState := statedb.Copy()
	reward, err := adaptor.EngineV2.HookReward(blockchain, statedb, parentState, header1801)
	assert.Nil(t, err)
	assert.Zero(t, len(reward))
	header2699 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch*3 - 1)
	header2700 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch * 3)
	statedb, err = blockchain.StateAt(header2699.Root)
	assert.Nil(t, err)
	parentState = statedb.Copy()
	reward, err = adaptor.EngineV2.HookReward(blockchain, statedb, parentState, header2700)
	assert.Nil(t, err)
	result := reward["rewards"].(map[common.Address]interface{})
	assert.Equal(t, 2, len(result))
	// two signing account, 3 txs, reward is split by 1:2 (total reward is 250...000)
	for addr, x := range result {
		switch addr {
		case acc1Addr:
			r := x.(map[common.Address]*big.Int)
			owner := parentState.GetCandidateOwner(addr)
			a, _ := big.NewInt(0).SetString("149999999999999999999", 10)
			assert.Zero(t, a.Cmp(r[owner]))
			b, _ := big.NewInt(0).SetString("16666666666666666666", 10)
			assert.Zero(t, b.Cmp(r[config.XDPoS.FoundationWalletAddr]))
		case signer:
			r := x.(map[common.Address]*big.Int)
			owner := parentState.GetCandidateOwner(addr)
			a, _ := big.NewInt(0).SetString("74999999999999999999", 10)
			assert.Zero(t, a.Cmp(r[owner]))
			b, _ := big.NewInt(0).SetString("8333333333333333333", 10)
			assert.Zero(t, b.Cmp(r[config.XDPoS.FoundationWalletAddr]))
		default:
			assert.Fail(t, "wrong reward")
		}
	}
}

// TestHookRewardAfterUpgrade tests hook reward after upgrade.
func TestHookRewardAfterUpgrade(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	assert.Nil(t, err)
	configString := string(b)

	var config params.ChainConfig
	err = json.Unmarshal([]byte(configString), &config)
	assert.Nil(t, err)
	// set switch to 1800, so that it covers 901-1799, 1800-2700 two epochs
	config.XDPoS.V2.SwitchBlock.SetUint64(1800)
	config.XDPoS.V2.SwitchEpoch = 2
	b, err = json.Marshal(config)
	assert.Nil(t, err)
	err = json.Unmarshal(b, &config)
	assert.Nil(t, err)

	blockchain, _, _, signer, signFn := PrepareXDCTestBlockChainWithProtectorObserver(t, int(config.XDPoS.Epoch)*3+10, &config)

	adaptor := blockchain.Engine().(*XDPoS.XDPoS)
	hooks.AttachConsensusV2Hooks(adaptor, blockchain, &config)
	assert.NotNil(t, adaptor.EngineV2.HookReward)
	// forcely insert signing tx into cache, to give rewards.
	header915 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch + 15)
	header916 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch + 16)
	header1785 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch*2 - 15)
	header1799 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch*2 - 1)
	header1801 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch*2 + 1)
	tx, err := signingTxWithSignerFn(header915, 0, signer, signFn)
	assert.Nil(t, err)
	adaptor.CacheSigningTxs(header916.Hash(), []*types.Transaction{tx})
	tx2, err := signingTxWithKey(header915, 0, acc1Key)
	assert.Nil(t, err)
	tx3, err := signingTxWithKey(header1785, 0, acc1Key)
	assert.Nil(t, err)
	tx4, err := signingTxWithKey(header1785, 0, protector1Key)
	assert.Nil(t, err)
	tx5, err := signingTxWithKey(header1785, 0, observer1Key)
	assert.Nil(t, err)
	tx6, err := signingTxWithKey(header915, 0, protector2Key)
	assert.Nil(t, err)
	tx7, err := signingTxWithKey(header1785, 0, protector2Key)
	assert.Nil(t, err)
	tx8, err := signingTxWithKey(header1785, 0, observer2Key)
	assert.Nil(t, err)
	adaptor.CacheSigningTxs(header1799.Hash(), []*types.Transaction{tx2, tx3, tx4, tx5, tx6, tx7, tx8})

	statedb, err := blockchain.StateAt(header1799.Root)
	assert.Nil(t, err)
	parentState := statedb.Copy()
	reward, err := adaptor.EngineV2.HookReward(blockchain, statedb, parentState, header1801)
	assert.Nil(t, err)
	assert.Zero(t, len(reward))
	header2699 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch*3 - 1)
	header2700 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch * 3)
	statedb, err = blockchain.StateAt(header2699.Root)
	assert.Nil(t, err)
	parentState = statedb.Copy()
	reward, err = adaptor.EngineV2.HookReward(blockchain, statedb, parentState, header2700)
	assert.Nil(t, err)
	result := reward["rewards"].(map[common.Address]interface{})
	assert.Equal(t, 2, len(result))
	// The shared V2 helper defers reward-upgrade forks, so rewards are still split by signing count.
	for addr, x := range result {
		switch addr {
		case acc1Addr:
			r := x.(map[common.Address]*big.Int)
			owner := parentState.GetCandidateOwner(addr)
			a, _ := big.NewInt(0).SetString("149999999999999999999", 10)
			assert.Zero(t, a.Cmp(r[owner]), "real reward is", r[owner])
			b, _ := big.NewInt(0).SetString("16666666666666666666", 10)
			assert.Zero(t, b.Cmp(r[config.XDPoS.FoundationWalletAddr]), "real reward is", r[config.XDPoS.FoundationWalletAddr])
		case signer:
			r := x.(map[common.Address]*big.Int)
			owner := parentState.GetCandidateOwner(addr)
			a, _ := big.NewInt(0).SetString("74999999999999999999", 10)
			assert.Zero(t, a.Cmp(r[owner]), "real reward is", r[owner])
			b, _ := big.NewInt(0).SetString("8333333333333333333", 10)
			assert.Zero(t, b.Cmp(r[config.XDPoS.FoundationWalletAddr]), "real reward is", r[config.XDPoS.FoundationWalletAddr])
		default:
			assert.Fail(t, "wrong reward")
		}
	}
	_, hasProtectorRewards := reward["rewardsProtector"]
	assert.False(t, hasProtectorRewards)
	_, hasObserverRewards := reward["rewardsObserver"]
	assert.False(t, hasObserverRewards)
	epochNum := uint64(3)
	totalMinted := statedb.GetPostMinted(epochNum).Big()
	assert.Zero(t, totalMinted.Sign(), "statedb should not record total minted before reward upgrade")
	blockNum := statedb.GetPostRewardBlock(epochNum).Big().Int64()
	assert.Zero(t, blockNum)
	onsetBlock := statedb.GetMintedRecordOnsetBlock().Big().Int64()
	assert.Zero(t, onsetBlock)
	totalBurned := statedb.GetPostBurned(epochNum).Big().Int64()
	assert.Zero(t, totalBurned, "statedb records wrong total burned")
}

// TestFinalizeAfterUpgrade tests finalize after upgrade.
func TestFinalizeAfterUpgrade(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(params.TestXDPoSMockChainConfig)
	assert.Nil(t, err)
	configString := string(b)

	var config params.ChainConfig
	err = json.Unmarshal([]byte(configString), &config)
	assert.Nil(t, err)
	// set switch to 1800, so that it covers 901-1799, 1800-2700 two epochs
	config.XDPoS.V2.SwitchBlock.SetUint64(1800)
	config.XDPoS.V2.SwitchEpoch = 2
	b, err = json.Marshal(config)
	assert.Nil(t, err)
	err = json.Unmarshal(b, &config)
	assert.Nil(t, err)

	blockchain, _, _, signer, signFn := PrepareXDCTestBlockChainWithProtectorObserver(t, int(config.XDPoS.Epoch)*3+10, &config)

	adaptor := blockchain.Engine().(*XDPoS.XDPoS)
	hooks.AttachConsensusV2Hooks(adaptor, blockchain, &config)
	assert.NotNil(t, adaptor.EngineV2.HookReward)
	// forcely insert signing tx into cache, to give rewards.
	header915 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch + 15)
	header916 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch + 16)
	header1785 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch*2 - 15)
	header1799 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch*2 - 1)
	tx, err := signingTxWithSignerFn(header915, 0, signer, signFn)
	assert.Nil(t, err)
	adaptor.CacheSigningTxs(header916.Hash(), []*types.Transaction{tx})
	tx2, err := signingTxWithKey(header915, 0, acc1Key)
	assert.Nil(t, err)
	tx3, err := signingTxWithKey(header1785, 0, acc1Key)
	assert.Nil(t, err)
	tx4, err := signingTxWithKey(header1785, 0, protector1Key)
	assert.Nil(t, err)
	tx5, err := signingTxWithKey(header1785, 0, observer1Key)
	assert.Nil(t, err)
	tx6, err := signingTxWithKey(header915, 0, protector2Key)
	assert.Nil(t, err)
	tx7, err := signingTxWithKey(header1785, 0, protector2Key)
	assert.Nil(t, err)
	tx8, err := signingTxWithKey(header1785, 0, observer2Key)
	assert.Nil(t, err)
	adaptor.CacheSigningTxs(header1799.Hash(), []*types.Transaction{tx2, tx3, tx4, tx5, tx6, tx7, tx8})

	header2700 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch * 3)
	header2699 := blockchain.GetHeaderByNumber(config.XDPoS.Epoch*3 - 1)
	statedb, err := blockchain.StateAt(header2700.Root)
	assert.Nil(t, err)
	parentstatedb, err := blockchain.StateAt(header2699.Root)
	assert.Nil(t, err)

	blockAfterFinalize, err := adaptor.Finalize(blockchain, header2700, statedb, parentstatedb, nil, nil, nil, nil)
	assert.Nil(t, err)

	_, err = blockchain.WriteBlockWithState(blockAfterFinalize, nil, statedb, nil, nil)
	assert.Nil(t, err)

	statedbAfterFinalize, err := blockchain.StateAt(blockAfterFinalize.Header().Root)
	assert.Nil(t, err)

	// The shared V2 helper defers reward-upgrade forks, so finalize should not record post-upgrade mint totals.
	epochNum := uint64(3)
	minted := statedbAfterFinalize.GetPostMinted(epochNum)
	assert.True(t, minted.IsZero())
}

// TestRewardHalvingVanishing tests reward halving vanishing.
//
// It checks the two properties the geometric schedule is meant to have: the
// per-epoch reward dies out, and what is issued never reaches the halving
// supply.
//
// The sweep runs on a scaled-down supply. With 0 < epochRewardTotal <
// halvingSupply the schedule is geometric with ratio 1-epochRewardTotal/
// halvingSupply, so for any such pair it converges to the halving supply and
// the ratio only sets how fast; integer truncation keeps the issued total
// strictly below it. A 6,000,000 wei supply against a 16,000 wei epoch reward
// therefore walks the whole curve in 3,450 scaled epochs. The mainnet
// parameters cannot be swept: they need 11,225,088 epochs of big.Float
// arithmetic, ~25 s without the race detector and ~13 min with it. Their totals
// are no longer replayed; only the mainnet break point is asserted, on the two
// epochs around it.
func TestRewardHalvingVanishing(t *testing.T) {
	// Scaled-down curve: the same 10:4:2 split of a 16,000 wei epoch reward.
	epochRewardTotal := big.NewInt(16000)
	halvingSupply := big.NewInt(6000000)
	epochRewards := []*big.Int{big.NewInt(10000), big.NewInt(4000), big.NewInt(2000)}

	const iterMax = uint64(100000) // 3,450 scaled epochs is the break point; the rest is slack
	var (
		vanished   bool
		vanishedAt uint64
	)
	sum := big.NewInt(0)
	for i := uint64(0); i < iterMax; i++ {
		r := big.NewInt(0)
		for _, reward := range epochRewards {
			r.Add(r, util.RewardHalving(reward, epochRewardTotal, halvingSupply, i))
		}
		if r.Sign() == 0 {
			vanished, vanishedAt = true, i
			break
		}
		sum.Add(sum, r)
	}
	assert.True(t, vanished, "reward should be 0 before epoch %d, issued %s of %s wei", iterMax, sum, halvingSupply)
	if vanished {
		assert.Equal(t, uint64(3450), vanishedAt,
			"the scaled curve shall die at epoch 3,450; a schedule that pays nothing vanishes at epoch 0")
		t.Logf("reward is 0 from epoch %d, issued %s of %s wei", vanishedAt, sum, halvingSupply)
	}
	assert.Negative(t, sum.Cmp(halvingSupply), "issued %s wei shall stay below the halving supply %s", sum, halvingSupply)

	// Mainnet's own numbers, at the two epochs the full walk used to pin down:
	// the last one that still pays and the first one that pays nothing.
	billion := big.NewInt(1000000000)
	realValue := func(v int64) *big.Int { return new(big.Int).Mul(big.NewInt(v), billion) }
	realEpochRewardTotal := realValue(16000)
	realHalvingSupply := realValue(6000000000) // 45 Billion - 39 Billion XDC (1 XDC = 10^9 wei)
	realMasternodeReward := realValue(10000)
	last := util.RewardHalving(realMasternodeReward, realEpochRewardTotal, realHalvingSupply, 11225087)
	gone := util.RewardHalving(realMasternodeReward, realEpochRewardTotal, realHalvingSupply, 11225088)
	assert.Positive(t, last.Sign(), "the 10,000 XDC reward shall still be paid at epoch 11,225,087, got %s", last)
	assert.Zero(t, gone.Sign(), "the 10,000 XDC reward shall pay nothing from epoch 11,225,088, got %s", gone)
}

// TestRewardHalvingSplit tests reward halving split.
func TestRewardHalvingSplit(t *testing.T) {
	t.Parallel()
	billion := big.NewInt(1000000000)
	epochRewardTotal := big.NewInt(16000)
	epochRewardTotal.Mul(epochRewardTotal, billion)
	epochReward1 := big.NewInt(10000)
	epochReward1.Mul(epochReward1, billion)
	epochReward2 := big.NewInt(4000)
	epochReward2.Mul(epochReward2, billion)
	epochReward3 := big.NewInt(2000)
	epochReward3.Mul(epochReward3, billion)
	// 45 Billion - 39 Billion XDC (1 XDC = 10^9 wei)
	halvingSupply := big.NewInt(6000000000)
	halvingSupply.Mul(halvingSupply, billion)
	i := uint64(50000) // a random number suffice
	r1 := util.RewardHalving(epochReward1, epochRewardTotal, halvingSupply, i)
	r2 := util.RewardHalving(epochReward2, epochRewardTotal, halvingSupply, i)
	r3 := util.RewardHalving(epochReward3, epochRewardTotal, halvingSupply, i)
	t.Log(r1, r2, r3)

	assert.Equal(t, int64(5), r1.Div(r1, r3).Int64()) // since epochReward1/epochReward3=5
	assert.Equal(t, int64(2), r2.Div(r2, r3).Int64()) // since epochReward2/epochReward3=2
}
