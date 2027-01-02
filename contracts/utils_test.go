// Copyright (c) 2018 XDPoSChain
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with this program. If not, see <http://www.gnu.org/licenses/>.

package contracts

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"math/big"
	"math/rand"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/accounts/abi/bind"
	"github.com/XinFinOrg/XDPoSChain/accounts/abi/bind/backends"
	"github.com/XinFinOrg/XDPoSChain/accounts/keystore"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/contracts/blocksigner"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/txpool"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/trie"
)

var (
	acc1Key, _ = crypto.HexToECDSA("8a1f9a8f95be41cd7ccb6168179afb4504aefe388d1e14474d32c45c72ce7b7a")
	acc2Key, _ = crypto.HexToECDSA("49a7b37aa6f6645917e7b807e9d1c00d4fa71f18343b0d4122a4d2df64dd6fee")
	acc3Key, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	acc4Key, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee04aefe388d1e14474d32c45c72ce7b7a")
	acc1Addr   = crypto.PubkeyToAddress(acc1Key.PublicKey)
	acc2Addr   = crypto.PubkeyToAddress(acc2Key.PublicKey)
	acc3Addr   = crypto.PubkeyToAddress(acc3Key.PublicKey)
	acc4Addr   = crypto.PubkeyToAddress(acc4Key.PublicKey)
)

func getCommonBackend() *backends.SimulatedBackend {
	legacyConfig := *params.TestXDPoSMockChainConfig
	futureForkBlock := big.NewInt(1_000_000_000)
	legacyConfig.TIPSigningBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.TIPRandomizeBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.TIPIncreaseMasternodesBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.DenylistBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.TIPNoHalvingMNRewardBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.TIPXDCXBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.TIPXDCXLendingBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.TIPXDCXCancellationFeeBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.ConstantinopleBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.PetersburgBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.IstanbulBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.TIPTRC21FeeBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.Gas50xBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.BerlinBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.LondonBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.MergeBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.ShanghaiBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.TIPXDCXMinerDisableBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.TIPXDCXReceiverDisableBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.EIP1559Block = new(big.Int).Set(futureForkBlock)
	legacyConfig.TIPBaseFeeBurnBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.CancunBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.PragueBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.OsakaBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.AmsterdamBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.DynamicGasLimitBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.TIPFixedRewardBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.TIPUpgradePenaltyBlock = new(big.Int).Set(futureForkBlock)
	legacyConfig.TIPEpochHalvingBlock = new(big.Int).Set(futureForkBlock)

	blob, err := json.Marshal(&legacyConfig)
	if err != nil {
		panic(err)
	}
	if err := json.Unmarshal(blob, &legacyConfig); err != nil {
		panic(err)
	}

	genesis := types.GenesisAlloc{acc1Addr: {Balance: big.NewInt(1000000000000000000)}}
	backend := backends.NewXDCSimulatedBackend(genesis, 10000000, &legacyConfig)
	backend.Commit()

	return backend
}

type rewardReplayChain struct {
	config  *params.ChainConfig
	current *types.Header
	headers map[uint64]*types.Header
	blocks  map[uint64]*types.Block
}

func (c *rewardReplayChain) Config() *params.ChainConfig {
	return c.config
}

func (c *rewardReplayChain) CurrentHeader() *types.Header {
	return c.current
}

func (c *rewardReplayChain) GetHeader(hash common.Hash, number uint64) *types.Header {
	header := c.headers[number]
	if header == nil || header.Hash() != hash {
		return nil
	}
	return header
}

func (c *rewardReplayChain) GetHeaderByNumber(number uint64) *types.Header {
	return c.headers[number]
}

func (c *rewardReplayChain) GetHeaderByHash(hash common.Hash) *types.Header {
	for _, header := range c.headers {
		if header.Hash() == hash {
			return header
		}
	}
	return nil
}

func (c *rewardReplayChain) GetBlock(hash common.Hash, number uint64) *types.Block {
	block := c.blocks[number]
	if block == nil || block.Hash() != hash {
		return nil
	}
	return block
}

// TestSendTxSign tests send tx sign.
func TestSendTxSign(t *testing.T) {
	accounts := []common.Address{acc2Addr, acc3Addr, acc4Addr}
	keys := []*ecdsa.PrivateKey{acc2Key, acc3Key, acc4Key}
	backend := getCommonBackend()
	signer := types.LatestSigner(backend.BlockChain().Config())
	ctx := context.Background()

	transactOpts, err := bind.NewKeyedTransactorWithChainID(acc1Key, backend.BlockChain().Config().ChainID)
	if err != nil {
		t.Fatalf("can't create transactor: %v", err)
	}
	blockSignerAddr, blockSigner, err := blocksigner.DeployBlockSigner(transactOpts, backend, big.NewInt(99))
	if err != nil {
		t.Fatalf("Can't get block signer: %v", err)
	}
	backend.Commit()

	nonces := make(map[*ecdsa.PrivateKey]int)
	oldBlocks := make(map[common.Hash]common.Address)

	signTx := func(ctx context.Context, backend *backends.SimulatedBackend, signer types.Signer, nonces map[*ecdsa.PrivateKey]int, accKey *ecdsa.PrivateKey, blockNumber *big.Int, blockHash common.Hash) *types.Transaction {
		tx, _ := types.SignTx(CreateTxSign(blockNumber, blockHash, uint64(nonces[accKey]), blockSignerAddr), signer, accKey)
		backend.SendTransaction(ctx, tx)
		backend.Commit()
		nonces[accKey]++

		return tx
	}

	// Tx sign for signer.
	signCount := int64(0)
	blockHashes := make([]common.Hash, 10)
	for i := int64(0); i < 10; i++ {
		blockHash := randomHash()
		blockHashes[i] = blockHash
		randIndex := rand.Intn(len(keys))
		accKey := keys[randIndex]
		signTx(ctx, backend, signer, nonces, accKey, new(big.Int).SetInt64(i), blockHash)
		oldBlocks[blockHash] = accounts[randIndex]
		signCount++

		// Tx sign for validators.
		for _, key := range keys {
			if key != accKey {
				signTx(ctx, backend, signer, nonces, key, new(big.Int).SetInt64(i), blockHash)
				signCount++
			}
		}
	}

	for _, blockHash := range blockHashes {
		signers, err := blockSigner.GetSigners(blockHash)
		if err != nil {
			t.Fatalf("Can't get signers: %v", err)
		}

		if signers[0] != oldBlocks[blockHash] {
			t.Errorf("Tx sign for block signer not match %v - %v", signers[0], oldBlocks[blockHash])
		}

		if len(signers) != len(keys) {
			t.Error("Tx sign for block validators not match")
		}
	}
}

// TestGetRewardForCheckpointReplaysSigningTxsFromRawReceipts tests get reward for checkpoint replays signing txs from raw receipts.
func TestGetRewardForCheckpointReplaysSigningTxsFromRawReceipts(t *testing.T) {
	database := rawdb.NewMemoryDatabase()
	config := params.TestXDPoSMockChainConfig
	engine, err := XDPoS.New(config, database)
	if err != nil {
		t.Fatalf("failed to create XDPoS engine: %v", err)
	}

	checkpointExtra := append(bytes.Repeat([]byte{0x00}, utils.ExtraVanity), acc1Addr.Bytes()...)
	checkpointExtra = append(checkpointExtra, make([]byte, utils.ExtraSeal)...)

	checkpointHeader := types.NewBlock(&types.Header{
		Number: big.NewInt(14),
		Extra:  checkpointExtra,
	}, nil, nil, trie.NewStackTrie(nil))
	block15 := types.NewBlock(&types.Header{
		Number:     big.NewInt(15),
		ParentHash: checkpointHeader.Hash(),
	}, nil, nil, trie.NewStackTrie(nil))
	block16 := types.NewBlock(&types.Header{
		Number:     big.NewInt(16),
		ParentHash: block15.Hash(),
	}, nil, nil, trie.NewStackTrie(nil))

	signer := types.MakeSigner(config, big.NewInt(17))
	signingTx, err := types.SignTx(CreateTxSign(big.NewInt(15), block15.Hash(), 0, common.BlockSignersBinary), signer, acc1Key)
	if err != nil {
		t.Fatalf("failed to sign replay tx: %v", err)
	}
	receipts := []*types.Receipt{{
		Status:            types.ReceiptStatusSuccessful,
		CumulativeGasUsed: 200000,
		TxHash:            signingTx.Hash(),
	}}
	replayBlock := types.NewBlock(&types.Header{
		Number:     big.NewInt(17),
		ParentHash: block16.Hash(),
	}, &types.Body{Transactions: []*types.Transaction{signingTx}}, receipts, trie.NewStackTrie(nil))
	rawdb.WriteReceipts(database, replayBlock.Hash(), replayBlock.NumberU64(), receipts)

	rawReceipts := rawdb.ReadRawReceipts(database, replayBlock.Hash(), replayBlock.NumberU64())
	if len(rawReceipts) != 1 {
		t.Fatalf("unexpected raw receipt count: have %d want 1", len(rawReceipts))
	}
	if rawReceipts[0].TxHash != (common.Hash{}) {
		t.Fatalf("expected raw receipt without TxHash metadata, got %s", rawReceipts[0].TxHash)
	}
	precheckCached := engine.CacheNoneTIPSigningTxs(replayBlock.Header(), replayBlock.Transactions(), rawReceipts)
	if len(precheckCached) != 1 {
		t.Fatalf("unexpected cached signing tx count from raw receipts: have %d want 1", len(precheckCached))
	}
	if from := precheckCached[0].From(); from == nil || *from != acc1Addr {
		t.Fatalf("unexpected signer recovered from replay tx: have %v want %s", from, acc1Addr)
	}
	if got := common.BytesToHash(precheckCached[0].Data()[len(precheckCached[0].Data())-32:]); got != block15.Hash() {
		t.Fatalf("unexpected replay target hash: have %s want %s", got, block15.Hash())
	}
	masternodes := engine.GetMasternodesFromCheckpointHeader(checkpointHeader.Header())
	if len(masternodes) != 1 || masternodes[0] != acc1Addr {
		t.Fatalf("unexpected checkpoint masternodes: have %v want [%s]", masternodes, acc1Addr)
	}

	checkpointBlock := types.NewBlock(&types.Header{
		Number:     big.NewInt(18),
		ParentHash: replayBlock.Hash(),
	}, nil, nil, trie.NewStackTrie(nil))
	engine, err = XDPoS.New(config, database)
	if err != nil {
		t.Fatalf("failed to recreate XDPoS engine: %v", err)
	}
	chain := &rewardReplayChain{
		config:  config,
		current: checkpointBlock.Header(),
		headers: map[uint64]*types.Header{
			14: checkpointHeader.Header(),
			15: block15.Header(),
			16: block16.Header(),
			17: replayBlock.Header(),
			18: checkpointBlock.Header(),
		},
		blocks: map[uint64]*types.Block{
			15: block15,
			16: block16,
			17: replayBlock,
			18: checkpointBlock,
		},
	}
	if _, ok := engine.GetCachedSigningTxs(replayBlock.Hash()); ok {
		t.Fatal("expected empty signing cache before restart replay")
	}

	totalSigner := uint64(0)
	signers, err := GetRewardForCheckpoint(engine, chain, checkpointBlock.Header(), 2, &totalSigner)
	if err != nil {
		t.Fatalf("GetRewardForCheckpoint returned error: %v", err)
	}
	if cached, ok := engine.GetCachedSigningTxs(replayBlock.Hash()); !ok || len(cached) != 1 {
		t.Fatalf("expected replay block signing txs to be cached during reward replay, got ok=%v len=%d", ok, len(cached))
	}
	if totalSigner != 1 {
		t.Fatalf("unexpected total signer count: have %d want 1", totalSigner)
	}
	rewardLog := signers[acc1Addr]
	if rewardLog == nil {
		t.Fatalf("expected signer %s to be reconstructed from replay", acc1Addr)
	}
	if rewardLog.Sign != 1 {
		t.Fatalf("unexpected signer count for %s: have %d want 1", acc1Addr, rewardLog.Sign)
	}
}

// Generate random string.
func randomHash() common.Hash {
	letterBytes := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ123456789"
	var b common.Hash
	for i := range b {
		b[i] = letterBytes[rand.Intn(len(letterBytes))]
	}
	return b
}

// Unit test for get random position of masternodes.
func TestRandomMasterNode(t *testing.T) {
	oldSlice := NewSlice(0, 10, 1)
	newSlice := Shuffle(oldSlice)
	for _, newNumber := range newSlice {
		for i, oldNumber := range oldSlice {
			if oldNumber == newNumber {
				// Delete find element.
				oldSlice = append(oldSlice[:i], oldSlice[i+1:]...)
			}
		}
	}
	if len(oldSlice) != 0 {
		t.Errorf("Test generate random masternode fail %v - %v", oldSlice, newSlice)
	}
}

// TestEncryptDecrypt tests encrypt decrypt.
func TestEncryptDecrypt(t *testing.T) {
	//byteInteger := common.LeftPadBytes([]byte(new(big.Int).SetInt64(4).String()), 32)
	randomByte := RandStringByte(32)
	encrypt := Encrypt(randomByte, new(big.Int).SetInt64(4).String())
	decrypt := Decrypt(randomByte, encrypt)
	t.Log("Encrypt", encrypt, "Test", string(randomByte), "Decrypt", decrypt, "trim", string(bytes.TrimLeft([]byte(decrypt), "\x00")))
}

func isArrayEqual(a [][]int64, b [][]int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i, vs := range a {
		for j, v := range vs {
			if v != b[i][j] {
				return false
			}
		}
	}
	return true
}

// Unit test for
func TestGenM2FromRandomize(t *testing.T) {
	a := make([]int64, 0, 11)
	for i := 0; i <= 10; i++ {
		a = append(a, int64(rand.Intn(9999)))
	}
	b, err := GenM2FromRandomize(a, common.MaxMasternodes)
	t.Log("randomize", b, "len", len(b))
	if err != nil {
		t.Error("Fail to test gen m2 for randomize.", err)
	}
	// Test Permutation Without Fixed-point.
	M1List := NewSlice(int64(0), common.MaxMasternodes, 1)
	for i, m1 := range M1List {
		if m1 == b[i] {
			t.Errorf("Error check Permutation Without Fixed-point %v - %v - %v", i, b[i], a)
		}
	}
}

// Unit test for validator m2.
func TestBuildValidatorFromM2(t *testing.T) {
	a := []int64{84, 58, 27, 96, 127, 60, 136, 20, 121, 31, 87, 85, 40, 120, 149, 109, 141, 145, 11, 110, 147, 35, 76, 46, 34, 108, 72, 103, 102, 12, 23, 47, 70, 86, 125, 112, 128, 13, 130, 98, 126, 62, 132, 111, 134, 6, 106, 67, 24, 91, 101, 50, 94, 43, 77, 73, 129, 71, 51, 10, 92, 29, 80, 95, 33, 100, 124, 75, 38, 133, 79, 83, 61, 36, 122, 99, 16, 28, 18, 116, 140, 97, 119, 82, 148, 48, 56, 32, 93, 107, 69, 68, 123, 81, 22, 137, 25, 115, 44, 8, 42, 131, 143, 17, 55, 89, 9, 15, 19, 59, 146, 54, 5, 30, 41, 144, 117, 1, 104, 49, 105, 45, 88, 78, 74, 135, 0, 21, 57, 3, 66, 52, 63, 138, 4, 114, 37, 118, 14, 2, 26, 7, 65, 139, 39, 64, 90, 142, 53, 113}
	b := BuildValidatorFromM2(a)
	c, _ := utils.ExtractValidatorsFromBytes(b)
	if !isArrayEqual([][]int64{a}, [][]int64{c}) {
		t.Errorf("Fail to get m2 result %v", b)
	}
}

// Unit test for decode validator string data.
func TestDecodeValidatorsHexData(t *testing.T) {
	a := "0x000000310000003000000032000000310000003000000032000000310000003000000032000000310000003000000031000000320000003000000031000000320000003000000031000000320000003000000030000000310000003200000030000000310000003200000030000000310000003200000030000000300000003100000032000000300000003100000032000000300000003100000032000000300000003200000030000000310000003200000030000000310000003200000030000000310000003000000030"
	b, err := DecodeValidatorsHexData(a)
	if err != nil {
		t.Error("Fail to decode validator from hex string", err)
	}
	c := []int64{1, 0, 2, 1, 0, 2, 1, 0, 2, 1, 0, 1, 2, 0, 1, 2, 0, 1, 2, 0, 0, 1, 2, 0, 1, 2, 0, 1, 2, 0, 0, 1, 2, 0, 1, 2, 0, 1, 2, 0, 2, 0, 1, 2, 0, 1, 2, 0, 1, 0, 0}
	if !isArrayEqual([][]int64{b}, [][]int64{c}) {
		t.Errorf("Fail to get m2 result %v", b)
	}
	t.Log("b", b)
}

type createTxSignTestChain struct{}

func (createTxSignTestChain) Config() *params.ChainConfig { return params.TestChainConfig }

func (createTxSignTestChain) CurrentBlock() *types.Header {
	return &types.Header{Number: big.NewInt(0)}
}

func (createTxSignTestChain) StateAt(common.Hash) (*state.StateDB, error) {
	return state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
}

func (createTxSignTestChain) SubscribeChainHeadEvent(ch chan<- core.ChainHeadEvent) event.Subscription {
	return event.NewSubscription(func(quit <-chan struct{}) error {
		<-quit
		return nil
	})
}

// recordingSubPool accepts every transaction and records it, and reports a fixed
// pending nonce, so a test can tell which nonce source CreateTransactionSign uses.
type recordingSubPool struct {
	pendingNonce uint64
	added        []*types.Transaction
}

func (s *recordingSubPool) Filter(tx *types.Transaction) bool { return true }

func (s *recordingSubPool) Init(gasTip uint64, head *types.Header, reserver txpool.Reserver) error {
	return nil
}

func (s *recordingSubPool) Close() error { return nil }

func (s *recordingSubPool) Reset(oldHead, newHead *types.Header) {}

func (s *recordingSubPool) SetGasTip(tip *big.Int) error { return nil }

func (s *recordingSubPool) Has(hash common.Hash) bool { return false }

func (s *recordingSubPool) Get(hash common.Hash) *types.Transaction { return nil }

func (s *recordingSubPool) ValidateTxBasics(tx *types.Transaction) error { return nil }

func (s *recordingSubPool) Add(txs []*types.Transaction, sync bool) []error {
	s.added = append(s.added, txs...)
	return make([]error, len(txs))
}

func (s *recordingSubPool) Pending(filter txpool.PendingFilter) map[common.Address][]*txpool.LazyTransaction {
	return map[common.Address][]*txpool.LazyTransaction{}
}

func (s *recordingSubPool) SubscribeTransactions(ch chan<- core.NewTxsEvent, reorgs bool) event.Subscription {
	return event.NewSubscription(func(quit <-chan struct{}) error {
		<-quit
		return nil
	})
}

func (s *recordingSubPool) Nonce(addr common.Address) uint64 { return s.pendingNonce }

func (s *recordingSubPool) Stats() (int, int) { return 0, 0 }

func (s *recordingSubPool) Content() (map[common.Address][]*types.Transaction, map[common.Address][]*types.Transaction) {
	return map[common.Address][]*types.Transaction{}, map[common.Address][]*types.Transaction{}
}

func (s *recordingSubPool) ContentFrom(addr common.Address) ([]*types.Transaction, []*types.Transaction) {
	return nil, nil
}

func (s *recordingSubPool) Status(hash common.Hash) txpool.TxStatus { return txpool.TxStatusUnknown }

func (s *recordingSubPool) SetSigner(f func(address common.Address) bool) {}

func (s *recordingSubPool) IsSigner(addr common.Address) bool { return false }

// createTxSignWithPendingNonce runs CreateTransactionSign for a block at the given
// height against a pool whose pending nonce is pendingNonce, while the on-chain
// nonce is 0 (createTxSignTestChain starts from an empty state). It returns the
// transactions the pool received.
func createTxSignWithPendingNonce(t *testing.T, pendingNonce uint64, number int64) []*types.Transaction {
	t.Helper()

	password := "test-pass"
	ks := keystore.NewKeyStore(t.TempDir(), keystore.LightScryptN, keystore.LightScryptP)
	account, err := ks.ImportECDSA(acc1Key, password)
	if err != nil {
		t.Fatalf("failed to import signer account: %v", err)
	}
	if err := ks.Unlock(account, password); err != nil {
		t.Fatalf("failed to unlock signer account: %v", err)
	}
	manager := accounts.NewManager(nil, ks)
	t.Cleanup(func() { manager.Close() })

	subpool := &recordingSubPool{pendingNonce: pendingNonce}
	pool, err := txpool.New(0, createTxSignTestChain{}, []txpool.SubPool{subpool})
	if err != nil {
		t.Fatalf("failed to create txpool: %v", err)
	}
	t.Cleanup(func() { pool.Close() })

	chainConfig := params.TestXDPoSMockChainConfig
	if chainConfig == nil || chainConfig.XDPoS == nil {
		t.Fatal("test requires XDPoS chain config")
	}
	if got := pool.Nonce(account.Address); got != 0 {
		t.Fatalf("test setup: on-chain nonce = %d, want 0", got)
	}
	if got := pool.PoolNonce(account.Address); got != pendingNonce {
		t.Fatalf("test setup: pending nonce = %d, want %d", got, pendingNonce)
	}

	block := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(number)})
	if err := CreateTransactionSign(chainConfig, pool, manager, block, rawdb.NewMemoryDatabase(), account.Address); err != nil {
		t.Fatalf("CreateTransactionSign returned error: %v", err)
	}
	return subpool.added
}

// TestCreateTransactionSignUsesOnchainNonce pins #3056: the sign tx takes the
// on-chain nonce, so it replaces a stuck sign tx at that nonce instead of being
// appended behind a backlog the receivers will never admit.
func TestCreateTransactionSignUsesOnchainNonce(t *testing.T) {
	// A pending nonce of 5 over an on-chain nonce of 0 models a node whose sign tx
	// at nonce 0 never got mined and that has queued four more behind it.
	added := createTxSignWithPendingNonce(t, 5, 0)

	if len(added) != 1 {
		t.Fatalf("pool received %d txs, want the sign tx only", len(added))
	}
	if to := added[0].To(); to == nil || *to != common.BlockSignersBinary {
		t.Fatalf("tx goes to %v, want the BlockSigners contract", to)
	}
	if got := added[0].Nonce(); got != 0 {
		t.Fatalf("sign tx used nonce %d, want the on-chain nonce 0 (not the pending nonce 5)", got)
	}
}

// TestCreateTransactionSignRandomizeFollowsOnchainNonce checks that the randomize
// tx created in the same pass takes the nonce right after the sign tx's, so both
// replace stuck txs rather than being appended to a backlog.
func TestCreateTransactionSignRandomizeFollowsOnchainNonce(t *testing.T) {
	// Block 810 of a 900-block epoch is inside the secret window [800, 850), so
	// the pass creates a sign tx and a setSecret tx.
	number := int64(common.EpocBlockSecret + 10)
	added := createTxSignWithPendingNonce(t, 5, number)

	if len(added) != 2 {
		t.Fatalf("pool received %d txs, want a sign tx and a secret tx", len(added))
	}
	if to := added[0].To(); to == nil || *to != common.BlockSignersBinary {
		t.Fatalf("first tx goes to %v, want the BlockSigners contract", to)
	}
	if to := added[1].To(); to == nil || *to != common.RandomizeSMCBinary {
		t.Fatalf("second tx goes to %v, want the randomize contract", to)
	}
	if got := added[0].Nonce(); got != 0 {
		t.Fatalf("sign tx used nonce %d, want the on-chain nonce 0", got)
	}
	if got := added[1].Nonce(); got != 1 {
		t.Fatalf("secret tx used nonce %d, want on-chain nonce + 1 = 1", got)
	}
}

// TestGetRewardForCheckpointFailsOnMissingData pins that a header or block the V1 reward
// walk cannot read is reported as an error instead of a nil dereference.
func TestGetRewardForCheckpointFailsOnMissingData(t *testing.T) {
	config := params.TestXDPoSMockChainConfig
	engine, err := XDPoS.New(config, rawdb.NewMemoryDatabase())
	if err != nil {
		t.Fatalf("failed to create XDPoS engine: %v", err)
	}
	block15 := types.NewBlock(&types.Header{Number: big.NewInt(15)}, nil, nil, trie.NewStackTrie(nil))
	block16 := types.NewBlock(&types.Header{Number: big.NewInt(16), ParentHash: block15.Hash()}, nil, nil, trie.NewStackTrie(nil))
	block17 := types.NewBlock(&types.Header{Number: big.NewInt(17), ParentHash: block16.Hash()}, nil, nil, trie.NewStackTrie(nil))
	checkpoint := types.NewBlock(&types.Header{Number: big.NewInt(18), ParentHash: block17.Hash()}, nil, nil, trie.NewStackTrie(nil))

	tests := []struct {
		name    string
		headers map[uint64]*types.Header
		blocks  map[uint64]*types.Block
	}{
		{
			name:    "missing header",
			headers: map[uint64]*types.Header{17: block17.Header(), 18: checkpoint.Header()},
			blocks:  map[uint64]*types.Block{17: block17},
		},
		{
			name:    "missing block",
			headers: map[uint64]*types.Header{15: block15.Header(), 16: block16.Header(), 17: block17.Header(), 18: checkpoint.Header()},
			blocks:  map[uint64]*types.Block{17: block17},
		},
		{
			name:    "missing checkpoint header",
			headers: map[uint64]*types.Header{15: block15.Header(), 16: block16.Header(), 17: block17.Header(), 18: checkpoint.Header()},
			blocks:  map[uint64]*types.Block{15: block15, 16: block16, 17: block17},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chain := &rewardReplayChain{config: config, current: checkpoint.Header(), headers: tt.headers, blocks: tt.blocks}
			totalSigner := uint64(0)
			_, err := GetRewardForCheckpoint(engine, chain, checkpoint.Header(), 2, &totalSigner)
			if err == nil {
				t.Fatal("GetRewardForCheckpoint succeeded with missing chain data")
			}
			if !errors.Is(err, consensus.ErrMissingHistoryBlock) {
				t.Fatalf("err = %v, want %v", err, consensus.ErrMissingHistoryBlock)
			}
		})
	}
}

// TestCreateTransactionSignStopsRandomizeBeforeTIPRandomizeDisable checks that a
// node derives the randomize cutoff from the consuming checkpoint
// (block + (Epoch - checkNumber)) so secret and opening always run as a complete
// pair or not at all, keeps an outstanding randomize key until the fork is reached,
// and handles checkNumber == 0 and Epoch == 0 without panicking.
func TestCreateTransactionSignStopsRandomizeBeforeTIPRandomizeDisable(t *testing.T) {
	ks := keystore.NewKeyStore(t.TempDir(), keystore.LightScryptN, keystore.LightScryptP)
	account, err := ks.ImportECDSA(acc1Key, "")
	if err != nil {
		t.Fatalf("failed to import signer account: %v", err)
	}
	if err := ks.Unlock(account, ""); err != nil {
		t.Fatalf("failed to unlock signer account: %v", err)
	}
	manager := accounts.NewManager(nil, ks)
	t.Cleanup(func() { manager.Close() })

	newHarness := func(t *testing.T, fork *big.Int, epoch uint64) (*params.ChainConfig, *txpool.TxPool, *recordingSubPool, *accounts.Manager, common.Address) {
		t.Helper()
		subpool := &recordingSubPool{}
		pool, err := txpool.New(0, createTxSignTestChain{}, []txpool.SubPool{subpool})
		if err != nil {
			t.Fatalf("failed to create txpool: %v", err)
		}
		t.Cleanup(func() { pool.Close() })

		chainConfig := params.TestXDPoSMockChainConfig.Clone()
		chainConfig.TIPRandomizeDisableBlock = fork
		chainConfig.XDPoS.Epoch = epoch
		return chainConfig, pool, subpool, manager, account.Address
	}

	const epoch = uint64(900)
	const checkpoint = int64(900)
	secretBlock := int64(common.EpocBlockSecret + 10) // 810: consuming checkpoint 900
	openingBlock := int64(common.EpocBlockOpening)    // 850: consuming checkpoint 900

	for _, tt := range []struct {
		name           string
		fork           *big.Int
		secretWantTxs  int
		openingWantTxs int
	}{
		// Fork unscheduled: both setSecret (810) and setOpening (850) run as a pair.
		{"fork unscheduled", nil, 2, 2},
		// Mid-epoch fork AFTER consuming checkpoint (1711 > 900):
		// Previously `block + Epoch` allowed 810 (1710 < 1711) and skipped 850 (1750 >= 1711);
		// with consuming-checkpoint cutoff both 810 and 850 run as a complete pair for checkpoint 900.
		{"mid-epoch fork after consuming checkpoint (1711)", big.NewInt(1711), 2, 2},
		// Fork right after consuming checkpoint (901 > 900): both run.
		{"fork just after consuming checkpoint (901)", big.NewInt(checkpoint + 1), 2, 2},
		// Fork AT consuming checkpoint (900): neither runs.
		{"fork at consuming checkpoint (900)", big.NewInt(checkpoint), 1, 1},
		// Mid-epoch fork BEFORE consuming checkpoint (860 < 900): neither runs.
		{"mid-epoch fork before consuming checkpoint (860)", big.NewInt(860), 1, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			chainConfig, pool, subpool, manager, addr := newHarness(t, tt.fork, epoch)
			db := rawdb.NewMemoryDatabase()

			// Phase 1: secret window (block 810)
			if err := CreateTransactionSign(chainConfig, pool, manager, types.NewBlockWithHeader(&types.Header{Number: big.NewInt(secretBlock)}), db, addr); err != nil {
				t.Fatalf("CreateTransactionSign(secret block %d) returned error: %v", secretBlock, err)
			}
			if len(subpool.added) != tt.secretWantTxs {
				t.Fatalf("secret pass: pool received %d txs, want %d", len(subpool.added), tt.secretWantTxs)
			}
			if to := subpool.added[0].To(); to == nil || *to != common.BlockSignersBinary {
				t.Fatalf("secret pass: first tx goes to %v, want BlockSigners", to)
			}
			if tt.secretWantTxs == 2 {
				if to := subpool.added[1].To(); to == nil || *to != common.RandomizeSMCBinary {
					t.Fatalf("secret pass: second tx goes to %v, want RandomizeSMC", to)
				}
				if !rawdb.HasRandomize(db) {
					t.Fatal("secret pass: expected randomize key written to chainDb")
				}
			} else if rawdb.HasRandomize(db) {
				t.Fatal("secret pass: unexpected randomize key written when disabled")
			}

			// Phase 2: opening window (block 850) sharing the same chainDb
			subpool.added = nil
			if err := CreateTransactionSign(chainConfig, pool, manager, types.NewBlockWithHeader(&types.Header{Number: big.NewInt(openingBlock)}), db, addr); err != nil {
				t.Fatalf("CreateTransactionSign(opening block %d) returned error: %v", openingBlock, err)
			}
			if len(subpool.added) != tt.openingWantTxs {
				t.Fatalf("opening pass: pool received %d txs, want %d", len(subpool.added), tt.openingWantTxs)
			}
			if to := subpool.added[0].To(); to == nil || *to != common.BlockSignersBinary {
				t.Fatalf("opening pass: first tx goes to %v, want BlockSigners", to)
			}
			if tt.openingWantTxs == 2 {
				if to := subpool.added[1].To(); to == nil || *to != common.RandomizeSMCBinary {
					t.Fatalf("opening pass: second tx goes to %v, want RandomizeSMC", to)
				}
			}
		})
	}

	t.Run("next epoch after mid-epoch fork 1711 suppresses both secret and opening", func(t *testing.T) {
		chainConfig, pool, subpool, manager, addr := newHarness(t, big.NewInt(1711), epoch)
		db := rawdb.NewMemoryDatabase()

		// Epoch 2 blocks: 1710 (checkNumber=810, checkpoint=1800) and 1750 (checkNumber=850, checkpoint=1800).
		for _, num := range []int64{int64(epoch) + secretBlock, int64(epoch) + openingBlock} {
			subpool.added = nil
			if err := CreateTransactionSign(chainConfig, pool, manager, types.NewBlockWithHeader(&types.Header{Number: big.NewInt(num)}), db, addr); err != nil {
				t.Fatalf("CreateTransactionSign(block %d) returned error: %v", num, err)
			}
			if len(subpool.added) != 1 {
				t.Fatalf("block %d: pool received %d txs, want 1 (BlockSigners only)", num, len(subpool.added))
			}
			if to := subpool.added[0].To(); to == nil || *to != common.BlockSignersBinary {
				t.Fatalf("block %d: tx goes to %v, want BlockSigners", num, to)
			}
		}
	})

	t.Run("outstanding randomize key is kept until the fork is reached", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			fork     int64
			number   int64
			wantKept bool
		}{
			{"fork ahead at checkpoint, secret window", checkpoint, secretBlock, true},
			{"fork ahead mid-epoch, opening window", 860, openingBlock, true},
			{"fork reached mid-epoch", 860, 870, false},
			{"fork reached in a later epoch", checkpoint, int64(epoch) + secretBlock, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				chainConfig, pool, subpool, manager, addr := newHarness(t, big.NewInt(tc.fork), epoch)
				db := rawdb.NewMemoryDatabase()
				rawdb.WriteRandomize(db, []byte("stale-randomize-key-0123456789ab"))
				if !rawdb.HasRandomize(db) {
					t.Fatal("test setup: randomize key was not written")
				}

				if err := CreateTransactionSign(chainConfig, pool, manager, types.NewBlockWithHeader(&types.Header{Number: big.NewInt(tc.number)}), db, addr); err != nil {
					t.Fatalf("CreateTransactionSign returned error: %v", err)
				}
				if got := rawdb.HasRandomize(db); got != tc.wantKept {
					t.Fatalf("randomize key kept = %v, want %v", got, tc.wantKept)
				}
				if len(subpool.added) != 1 {
					t.Fatalf("pool received %d txs, want 1 (BlockSigners only)", len(subpool.added))
				}
				if to := subpool.added[0].To(); to == nil || *to != common.BlockSignersBinary {
					t.Fatalf("tx goes to %v, want BlockSigners", to)
				}
			})
		}
	})

	// A still-future fork may be rescheduled. Suppressing randomize while the
	// fork is ahead must not lose the key an already-submitted secret needs.
	t.Run("postponing a future fork still opens the submitted secret", func(t *testing.T) {
		chainConfig, pool, subpool, manager, addr := newHarness(t, nil, epoch)
		db := rawdb.NewMemoryDatabase()

		// Secret at 810 with no fork scheduled.
		if err := CreateTransactionSign(chainConfig, pool, manager, types.NewBlockWithHeader(&types.Header{Number: big.NewInt(secretBlock)}), db, addr); err != nil {
			t.Fatalf("CreateTransactionSign(secret block %d) returned error: %v", secretBlock, err)
		}
		if len(subpool.added) != 2 || !rawdb.HasRandomize(db) {
			t.Fatalf("test setup: secret not submitted (txs=%d, key=%v)", len(subpool.added), rawdb.HasRandomize(db))
		}

		// Fork scheduled at 860 while the head is below it: block 840 suppresses.
		chainConfig.TIPRandomizeDisableBlock = big.NewInt(860)
		subpool.added = nil
		if err := CreateTransactionSign(chainConfig, pool, manager, types.NewBlockWithHeader(&types.Header{Number: big.NewInt(840)}), db, addr); err != nil {
			t.Fatalf("CreateTransactionSign(block 840) returned error: %v", err)
		}
		if len(subpool.added) != 1 {
			t.Fatalf("block 840: pool received %d txs, want 1 (BlockSigners only)", len(subpool.added))
		}

		// The fork is postponed to 2000 before it is reached: the opening at 850
		// must still go out with the kept key.
		chainConfig.TIPRandomizeDisableBlock = big.NewInt(2000)
		subpool.added = nil
		if err := CreateTransactionSign(chainConfig, pool, manager, types.NewBlockWithHeader(&types.Header{Number: big.NewInt(openingBlock)}), db, addr); err != nil {
			t.Fatalf("CreateTransactionSign(opening block %d) returned error: %v", openingBlock, err)
		}
		if len(subpool.added) != 2 {
			t.Fatalf("opening pass: pool received %d txs, want 2", len(subpool.added))
		}
		if to := subpool.added[1].To(); to == nil || *to != common.RandomizeSMCBinary {
			t.Fatalf("opening pass: second tx goes to %v, want RandomizeSMC", to)
		}
	})

	t.Run("checkNumber == 0 does not emit randomize tx or panic", func(t *testing.T) {
		for _, num := range []int64{0, checkpoint} {
			chainConfig, pool, subpool, manager, addr := newHarness(t, big.NewInt(checkpoint), epoch)
			db := rawdb.NewMemoryDatabase()
			if err := CreateTransactionSign(chainConfig, pool, manager, types.NewBlockWithHeader(&types.Header{Number: big.NewInt(num)}), db, addr); err != nil {
				t.Fatalf("block %d: CreateTransactionSign returned error: %v", num, err)
			}
			if len(subpool.added) != 1 {
				t.Fatalf("block %d: pool received %d txs, want 1 (BlockSigners only)", num, len(subpool.added))
			}
			if to := subpool.added[0].To(); to == nil || *to != common.BlockSignersBinary {
				t.Fatalf("block %d: tx goes to %v, want BlockSigners", num, to)
			}
		}
	})

	t.Run("Epoch == 0 does not panic", func(t *testing.T) {
		for _, fork := range []*big.Int{nil, big.NewInt(checkpoint)} {
			chainConfig, pool, subpool, manager, addr := newHarness(t, fork, 0)
			db := rawdb.NewMemoryDatabase()
			if err := CreateTransactionSign(chainConfig, pool, manager, types.NewBlockWithHeader(&types.Header{Number: big.NewInt(secretBlock)}), db, addr); err != nil {
				t.Fatalf("fork=%v: CreateTransactionSign returned error: %v", fork, err)
			}
			if len(subpool.added) != 1 {
				t.Fatalf("fork=%v: pool received %d txs, want 1 (BlockSigners only)", fork, len(subpool.added))
			}
			if to := subpool.added[0].To(); to == nil || *to != common.BlockSignersBinary {
				t.Fatalf("fork=%v: tx goes to %v, want BlockSigners", fork, to)
			}
		}
	})
}
