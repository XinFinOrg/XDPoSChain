package hooks

import (
	"errors"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
)

type fakeReceiptsReader map[common.Hash]types.Receipts

func (r fakeReceiptsReader) GetReceiptsByHash(hash common.Hash) types.Receipts {
	return r[hash]
}

// TestBlockBurnUsesReceiptGas pins that the epoch burn follows the gas the
// transactions paid for, which the receipts keep. Before Amsterdam the header
// already records that gas, so the receipts are not loaded; from Amsterdam on
// they are required and must fail when missing, so two nodes with different
// receipt availability cannot record different burn totals.
func TestBlockBurnUsesReceiptGas(t *testing.T) {
	header := &types.Header{Number: big.NewInt(1), GasUsed: 130_000, BaseFee: big.NewInt(12)}
	receipts := fakeReceiptsReader{
		header.Hash(): {
			{GasUsed: 50_000},
			{GasUsed: 50_000},
		},
	}
	if have, err := blockBurn(false, header, receipts); err != nil || have.Cmp(new(big.Int).Mul(big.NewInt(12), big.NewInt(130_000))) != 0 {
		t.Fatalf("pre-Amsterdam burn from header: have %v, err %v, want %v", have, err, new(big.Int).Mul(big.NewInt(12), big.NewInt(130_000)))
	}
	if have, err := blockBurn(false, header, nil); err != nil || have.Cmp(new(big.Int).Mul(big.NewInt(12), big.NewInt(130_000))) != 0 {
		t.Fatalf("pre-Amsterdam header burn: have %v, err %v, want %v", have, err, new(big.Int).Mul(big.NewInt(12), big.NewInt(130_000)))
	}
	if have, err := blockBurn(false, header, fakeReceiptsReader{}); err != nil || have.Cmp(new(big.Int).Mul(big.NewInt(12), big.NewInt(130_000))) != 0 {
		t.Fatalf("pre-Amsterdam burn without stored receipts: have %v, err %v, want %v", have, err, new(big.Int).Mul(big.NewInt(12), big.NewInt(130_000)))
	}
	// A missing receipt store is this node's own condition: the block may be
	// valid, so the failure must stay local instead of being classified as a
	// bad block.
	if _, err := blockBurn(true, header, nil); !errors.Is(err, core.ErrLocalInsertCondition) {
		t.Fatalf("Amsterdam burn without a receipt reader: err %v, want %v", err, core.ErrLocalInsertCondition)
	}
	if _, err := blockBurn(true, header, fakeReceiptsReader{}); !errors.Is(err, core.ErrLocalInsertCondition) {
		t.Fatalf("Amsterdam burn without stored receipts: err %v, want %v", err, core.ErrLocalInsertCondition)
	}
	if have, err := blockBurn(true, header, receipts); err != nil || have.Cmp(new(big.Int).Mul(big.NewInt(12), big.NewInt(100_000))) != 0 {
		t.Fatalf("Amsterdam burn from receipts: have %v, err %v, want %v", have, err, new(big.Int).Mul(big.NewInt(12), big.NewInt(100_000)))
	}
}

// TestResolvePreUpgradeLimitPenaltyEpochUsesHistoricalValue tests the
// pre-upgrade path stays pinned to the historical V2 constant.
func TestResolvePreUpgradeLimitPenaltyEpochUsesHistoricalValue(t *testing.T) {
	if got := resolvePreUpgradeLimitPenaltyEpoch(); got != common.LimitPenaltyEpochV2 {
		t.Fatalf("unexpected pre-upgrade limit penalty epoch: have %d want %d", got, common.LimitPenaltyEpochV2)
	}
}

// TestResolvePostUpgradeLimitPenaltyEpochDefaultsToOne tests the post-upgrade
// path preserves the legacy fallback of one epoch when config is unset.
func TestResolvePostUpgradeLimitPenaltyEpochDefaultsToOne(t *testing.T) {
	if got := resolvePostUpgradeLimitPenaltyEpoch(nil); got != 1 {
		t.Fatalf("unexpected nil-config post-upgrade limit penalty epoch: have %d want %d", got, 1)
	}

	if got := resolvePostUpgradeLimitPenaltyEpoch(&params.V2Config{}); got != 1 {
		t.Fatalf("unexpected zero-value post-upgrade limit penalty epoch: have %d want %d", got, 1)
	}
}

// TestResolvePostUpgradeLimitPenaltyEpochUsesConfiguredValue tests the
// post-upgrade path still honors an explicit configuration value.
func TestResolvePostUpgradeLimitPenaltyEpochUsesConfiguredValue(t *testing.T) {
	cfg := &params.V2Config{LimitPenaltyEpoch: 2}
	if got := resolvePostUpgradeLimitPenaltyEpoch(cfg); got != 2 {
		t.Fatalf("unexpected configured post-upgrade limit penalty epoch: have %d want %d", got, 2)
	}
}

// TestCalculateRewardForSignerProportional tests that each signer is paid
// chainReward * sign / signSlots, rounded down, and never more than chainReward.
func TestCalculateRewardForSignerProportional(t *testing.T) {
	chainReward := new(big.Int).Mul(big.NewInt(6342), big.NewInt(1e16)) // 63.42 XDC
	tests := []struct {
		name        string
		chainReward *big.Int
		sign        uint64
		signSlots   uint64
		want        *big.Int
	}{
		{name: "full", chainReward: chainReward, sign: 60, signSlots: 60, want: chainReward},
		{name: "half", chainReward: chainReward, sign: 30, signSlots: 60, want: new(big.Int).Div(chainReward, big.NewInt(2))},
		{name: "one slot", chainReward: chainReward, sign: 1, signSlots: 60, want: new(big.Int).Div(chainReward, big.NewInt(60))},
		{name: "rounds down", chainReward: big.NewInt(100), sign: 1, signSlots: 3, want: big.NewInt(33)},
		{name: "multiplies before dividing", chainReward: big.NewInt(100), sign: 2, signSlots: 3, want: big.NewInt(66)},
		{name: "sign above slots is capped", chainReward: chainReward, sign: 61, signSlots: 60, want: chainReward},
		{name: "no sign slots", chainReward: chainReward, sign: 1, signSlots: 0, want: big.NewInt(0)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			addr := common.HexToAddress("0x1")
			signers := map[common.Address]*RewardLog{addr: {Sign: test.sign, Reward: new(big.Int)}}
			got, err := CalculateRewardForSignerProportional(test.chainReward, signers, test.signSlots)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			reward, ok := got[addr]
			if !ok {
				t.Fatal("signer missing from result")
			}
			if reward.Cmp(test.want) != 0 {
				t.Fatalf("unexpected reward: have %v want %v", reward, test.want)
			}
			if signers[addr].Reward.Cmp(test.want) != 0 {
				t.Fatalf("unexpected RewardLog.Reward: have %v want %v", signers[addr].Reward, test.want)
			}
		})
	}
}

// missingBodyChain serves headers but no block bodies.
type missingBodyChain struct {
	config  *params.ChainConfig
	headers map[common.Hash]*types.Header
}

func (c *missingBodyChain) Config() *params.ChainConfig  { return c.config }
func (c *missingBodyChain) CurrentHeader() *types.Header { return nil }
func (c *missingBodyChain) GetHeader(hash common.Hash, number uint64) *types.Header {
	if h, ok := c.headers[hash]; ok && h.Number.Uint64() == number {
		return h
	}
	return nil
}
func (c *missingBodyChain) GetHeaderByNumber(number uint64) *types.Header { return nil }
func (c *missingBodyChain) GetHeaderByHash(hash common.Hash) *types.Header {
	return c.headers[hash]
}
func (c *missingBodyChain) GetBlock(hash common.Hash, number uint64) *types.Block { return nil }

// TestGetSigningTxCountFailsOnMissingBlock pins that a block the reward walk cannot
// read fails the count. Skipping it would drop its signing txs and pay its signers less.
func TestGetSigningTxCountFailsOnMissingBlock(t *testing.T) {
	config := params.TestXDPoSMockChainConfig.Clone()
	engine, err := XDPoS.New(config, rawdb.NewMemoryDatabase())
	if err != nil {
		t.Fatalf("failed to create XDPoS engine: %v", err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	// Every header down to genesis is served, so the walk itself completes and
	// only the missing bodies can fail it.
	genesis := &types.Header{Number: big.NewInt(0)}
	parent := &types.Header{Number: big.NewInt(1), ParentHash: genesis.Hash()}
	header := &types.Header{Number: big.NewInt(2), ParentHash: parent.Hash()}
	chain := &missingBodyChain{config: config, headers: map[common.Hash]*types.Header{
		genesis.Hash(): genesis,
		parent.Hash():  parent,
	}}

	_, _, _, err = GetSigningTxCount(engine, chain, header, nil)
	if err == nil {
		t.Fatal("GetSigningTxCount succeeded without the block body of the parent")
	}
	if !errors.Is(err, consensus.ErrMissingHistoryBlock) {
		t.Fatalf("err = %v, want %v", err, consensus.ErrMissingHistoryBlock)
	}
}

// TestGetSigningTxCountFailsOnMissingHeader pins that a header the reward walk cannot read
// fails the count as missing history, like a missing block body.
func TestGetSigningTxCountFailsOnMissingHeader(t *testing.T) {
	config := params.TestXDPoSMockChainConfig.Clone()
	engine, err := XDPoS.New(config, rawdb.NewMemoryDatabase())
	if err != nil {
		t.Fatalf("failed to create XDPoS engine: %v", err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	parent := &types.Header{Number: big.NewInt(1)}
	header := &types.Header{Number: big.NewInt(2), ParentHash: parent.Hash()}
	chain := &missingBodyChain{config: config, headers: map[common.Hash]*types.Header{}}

	_, _, _, err = GetSigningTxCount(engine, chain, header, nil)
	if !errors.Is(err, consensus.ErrMissingHistoryBlock) {
		t.Fatalf("err = %v, want %v", err, consensus.ErrMissingHistoryBlock)
	}
}

func TestGetSigningTxCountSkipsUnsignedSigningTx(t *testing.T) {
	config := params.TestXDPoSMockChainConfig.Clone()
	config.XDPoS.Epoch = 30
	config.XDPoS.Gap = 15
	config.XDPoS.V2.SwitchEpoch = 30
	config.XDPoS.V2.SwitchBlock = big.NewInt(900)

	engine, err := XDPoS.New(config, rawdb.NewMemoryDatabase())
	if err != nil {
		t.Fatalf("failed to create XDPoS engine: %v", err)
	}
	t.Cleanup(func() { _ = engine.Close() })

	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate signer key: %v", err)
	}
	validSigner := crypto.PubkeyToAddress(key.PublicKey)
	var zeroAddr common.Address

	// Build headers 30..90 so GetSigningTxCount walks two epoch switches (60 and 30)
	// and reaches the signer aggregation loop over rewarded epoch [31, 59], which
	// contains one MergeSignRange slot at block 45. Include the zero address in the
	// checkpoint masternode set so an unsigned tx falling back to common.Address{}
	// would be credited if SigningTxInfo did not skip it.
	checkpointExtra := make([]byte, 0, utils.ExtraVanity+2*common.AddressLength+utils.ExtraSeal)
	checkpointExtra = append(checkpointExtra, make([]byte, utils.ExtraVanity)...)
	checkpointExtra = append(checkpointExtra, validSigner[:]...)
	checkpointExtra = append(checkpointExtra, zeroAddr[:]...)
	checkpointExtra = append(checkpointExtra, make([]byte, utils.ExtraSeal)...)

	headersByNum := make(map[uint64]*types.Header, 61)
	headersByHash := make(map[common.Hash]*types.Header, 61)
	var parentHash common.Hash
	for n := uint64(30); n <= 90; n++ {
		h := &types.Header{
			Number:     new(big.Int).SetUint64(n),
			ParentHash: parentHash,
		}
		if n == 30 {
			h.Extra = checkpointExtra
		}
		headersByNum[n] = h
		headersByHash[h.Hash()] = h
		parentHash = h.Hash()
	}

	chain := &missingBodyChain{config: config, headers: headersByHash}
	target := headersByNum[45]
	signData := append([]byte{}, common.FromHex(common.SignMethod)...)
	signData = append(signData, common.LeftPadBytes(target.Number.Bytes(), 32)...)
	signData = append(signData, common.LeftPadBytes(target.Hash().Bytes(), 32)...)

	unsigned := types.NewTransaction(0, common.BlockSignersBinary, big.NewInt(0), 200_000, big.NewInt(0), signData)
	validUnsigned := types.NewTransaction(1, common.BlockSignersBinary, big.NewInt(0), 200_000, big.NewInt(0), signData)
	validSigned, err := types.SignTx(validUnsigned, types.NewEIP155Signer(config.ChainID), key)
	if err != nil {
		t.Fatalf("failed to sign tx: %v", err)
	}

	for n := uint64(31); n <= 89; n++ {
		if n == 46 {
			cached := engine.CacheSigningTxs(headersByNum[n].Hash(), []*types.Transaction{unsigned, validSigned})
			if len(cached) != 2 {
				t.Fatalf("precondition: expected 2 cached signing txs, got %d", len(cached))
			}
			continue
		}
		engine.CacheSigningTxs(headersByNum[n].Hash(), nil)
	}

	signers, signSlots, _, err := GetSigningTxCount(engine, chain, headersByNum[90], nil)
	if err != nil {
		t.Fatalf("GetSigningTxCount returned unexpected error on unsigned cached sign tx: %v", err)
	}
	if signSlots != 1 {
		t.Fatalf("signSlots = %d, want 1", signSlots)
	}
	mnSigners := signers[MasterNodeBeneficiary]
	if len(mnSigners) != 1 {
		t.Fatalf("expected 1 credited masternode signer, got %d (%v)", len(mnSigners), mnSigners)
	}
	if got := mnSigners[validSigner]; got == nil || got.Sign != 1 {
		t.Fatalf("valid signer %s credit = %+v, want Sign=1", validSigner.Hex(), got)
	}
	if _, credited := mnSigners[zeroAddr]; credited {
		t.Fatal("unsigned signing tx unexpectedly credited zero address")
	}
	for _, beneficiary := range []Beneficiary{ProtectorNodeBeneficiary, ObserverNodeBeneficiary} {
		if len(signers[beneficiary]) != 0 {
			t.Fatalf("expected 0 credited signers for beneficiary %v, got %d", beneficiary, len(signers[beneficiary]))
		}
	}
}
