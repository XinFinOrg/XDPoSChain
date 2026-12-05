package engine_v2_tests

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"math/rand"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/accounts/abi/bind"
	"github.com/XinFinOrg/XDPoSChain/accounts/abi/bind/backends"
	"github.com/XinFinOrg/XDPoSChain/accounts/keystore"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/contracts"
	contractValidator "github.com/XinFinOrg/XDPoSChain/contracts/validator/contract"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/trie"
	"github.com/stretchr/testify/assert"
)

const GAP = int(450)

const testGasLimit uint64 = 1200000000 // The gas limit used in the v2 consensus tests

var (
	acc1Key, _  = crypto.HexToECDSA("8a1f9a8f95be41cd7ccb6168179afb4504aefe388d1e14474d32c45c72ce7b7a")
	acc2Key, _  = crypto.HexToECDSA("49a7b37aa6f6645917e7b807e9d1c00d4fa71f18343b0d4122a4d2df64dd6fee")
	acc3Key, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	voterKey, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee04aefe388d1e14474d32c45c72ce7b7a")
	acc1Addr    = crypto.PubkeyToAddress(acc1Key.PublicKey)  //xdc703c4b2bD70c169f5717101CaeE543299Fc946C7
	acc2Addr    = crypto.PubkeyToAddress(acc2Key.PublicKey)  //xdc0D3ab14BBaD3D99F4203bd7a11aCB94882050E7e
	acc3Addr    = crypto.PubkeyToAddress(acc3Key.PublicKey)  //xdc71562b71999873DB5b286dF957af199Ec94617F7
	voterAddr   = crypto.PubkeyToAddress(voterKey.PublicKey) //xdc5F74529C0338546f82389402a01c31fB52c6f434
	chainID     = int64(1337)

	protector1Key, _ = crypto.HexToECDSA("071c71a67e127fad4e901695e1b4b9ee04ae0e301d1e14474d32c45c72ce7b70")
	protector1Addr   = crypto.PubkeyToAddress(protector1Key.PublicKey)
	protector2Key, _ = crypto.HexToECDSA("1d1e144127fad4e9016a977b97b0c89921839df052d7adc2f789034678902378")
	protector2Addr   = crypto.PubkeyToAddress(protector2Key.PublicKey)
	observer1Key, _  = crypto.HexToECDSA("71a67e127fad4e9016a977b97b0c89921839df052d7adc2f7890346789023789")
	observer1Addr    = crypto.PubkeyToAddress(observer1Key.PublicKey)
	observer2Key, _  = crypto.HexToECDSA("789034678902378971a67e127fad4e9016a977b97b0c89921839df052d7adc2f")
	observer2Addr    = crypto.PubkeyToAddress(observer2Key.PublicKey)
)

func SignHashByPK(pk *ecdsa.PrivateKey, itemToSign []byte) []byte {
	signer, signFn, err := getSignerAndSignFn(pk)
	if err != nil {
		panic(err)
	}
	signedHash, err := signFn(accounts.Account{Address: signer}, itemToSign)
	if err != nil {
		panic(err)
	}
	return signedHash
}

// signVariant signs hash with a fresh random nonce, so repeated calls return
// distinct valid low-S 65-byte signatures by the same key. crypto.Sign is
// deterministic (RFC 6979), but any nonce gives a valid signature: this is how
// one masternode makes many copies of the same vote or timeout.
func signVariant(t *testing.T, key *ecdsa.PrivateKey, hash []byte) []byte {
	t.Helper()
	n := crypto.S256().Params().N
	halfN := new(big.Int).Rsh(n, 1)
	want := crypto.PubkeyToAddress(key.PublicKey)
	z := new(big.Int).SetBytes(hash)
	for {
		k, err := crand.Int(crand.Reader, n)
		if err != nil || k.Sign() == 0 {
			continue
		}
		// R = k*G: the public key of k taken as a private key.
		nonceKey, err := crypto.ToECDSA(k.FillBytes(make([]byte, 32)))
		if err != nil {
			continue
		}
		r := new(big.Int).Mod(nonceKey.PublicKey.X, n)
		if r.Sign() == 0 {
			continue
		}
		// s = k^-1 * (z + r*d) mod n
		s := new(big.Int).Mul(r, key.D)
		s.Add(s, z)
		s.Mul(s, new(big.Int).ModInverse(k, n))
		s.Mod(s, n)
		if s.Sign() == 0 {
			continue
		}
		if s.Cmp(halfN) > 0 {
			s.Sub(n, s) // low-S, or verifyMsgSignature rejects it
		}
		sig := make([]byte, 65)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:64])
		for v := byte(0); v < 2; v++ { // find the recovery id
			sig[64] = v
			pub, err := crypto.Ecrecover(hash, sig)
			if err != nil {
				continue
			}
			var addr common.Address
			copy(addr[:], crypto.Keccak256(pub[1:])[12:])
			if addr == want {
				return sig
			}
		}
	}
}

// drainBroadcast drops everything already pending on ch without blocking.
func drainBroadcast(ch chan interface{}) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

// expectVote waits for the next vote on ch, skipping countdown broadcasts.
func expectVote(t *testing.T, ch chan interface{}, window time.Duration) *types.Vote {
	t.Helper()
	timer := time.NewTimer(window)
	defer timer.Stop()
	for {
		select {
		case msg := <-ch:
			if vote, ok := msg.(*types.Vote); ok {
				return vote
			}
		case <-timer.C:
			t.Fatalf("no vote within %v", window)
			return nil
		}
	}
}

// expectNoVote fails the test if a vote arrives on ch within window.
func expectNoVote(t *testing.T, ch chan interface{}, window time.Duration) {
	t.Helper()
	check := func(msg interface{}) {
		if _, ok := msg.(*types.Vote); ok {
			t.Fatalf("should not broadcast a vote, got %T", msg)
		}
	}
	timer := time.NewTimer(window)
	defer timer.Stop()
	for {
		select {
		case msg := <-ch:
			check(msg)
		case <-timer.C:
			// BroadcastCh is unbuffered: a sender may be parked here, and its
			// message would otherwise turn up in the next read.
			for {
				select {
				case msg := <-ch:
					check(msg)
				default:
					return
				}
			}
		}
	}
}

const letterBytes = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

func RandStringBytes(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = letterBytes[rand.Intn(len(letterBytes))]
	}
	return string(b)
}

// getSignerAndSignFn returns pk's address and a sign function that behaves like
// an unlocked keystore's SignHash: it signs with pk and refuses other accounts.
//
// It signs directly instead of importing pk into a throwaway keystore. Every
// keystore starts a filesystem watcher that nothing here closes, and on macOS
// (kqueue) each watcher goroutine blocks in a syscall and holds an OS thread
// until the test binary exits. This helper runs hundreds of times per package
// run, which drove the binary into macOS's 4096 threads-per-process limit
// (runtime/cgo: pthread_create failed).
func getSignerAndSignFn(pk *ecdsa.PrivateKey) (common.Address, func(account accounts.Account, hash []byte) ([]byte, error), error) {
	signer := crypto.PubkeyToAddress(pk.PublicKey)
	signFn := func(account accounts.Account, hash []byte) ([]byte, error) {
		if account.Address != signer {
			return nil, keystore.ErrLocked
		}
		return crypto.Sign(hash, pk)
	}
	return signer, signFn, nil
}

func voteTX(gasLimit uint64, nonce uint64, addr string) (*types.Transaction, error) {
	vote := "6dd7d8ea" // VoteMethod = "0x6dd7d8ea"
	action := fmt.Sprintf("%s%s%s", vote, "000000000000000000000000", addr[3:])
	data := common.Hex2Bytes(action)
	gasPrice := big.NewInt(int64(0))
	amountInt := new(big.Int)
	amount, ok := amountInt.SetString("60000", 10)
	if !ok {
		return nil, errors.New("big int init failed")
	}
	to := common.MasternodeVotingSMCBinary
	tx := types.NewTransaction(nonce, to, amount, gasLimit, gasPrice, data)

	signedTX, err := types.SignTx(tx, types.LatestSignerForChainID(big.NewInt(chainID)), voterKey)
	if err != nil {
		return nil, err
	}

	return signedTX, nil
}

func getCommonBackend(t *testing.T, chainConfig *params.ChainConfig) *backends.SimulatedBackend {
	// initial helper backend
	contractBackendForSC := backends.NewXDCSimulatedBackend(types.GenesisAlloc{
		voterAddr: {Balance: new(big.Int).SetUint64(1000000000000000000)},
	}, 10000000, chainConfig)

	transactOpts, err := bind.NewKeyedTransactorWithChainID(voterKey, chainConfig.ChainID)
	if err != nil {
		t.Fatalf("can't create transactor: %v", err)
	}

	var candidates []common.Address
	var caps []*big.Int
	defalutCap := new(big.Int)
	defalutCap.SetString("1000000000", 10)

	for i := 1; i <= 16; i++ {
		addr := fmt.Sprintf("%02d", i)
		candidates = append(candidates, common.StringToAddress(addr)) // StringToAddress does not exist
		caps = append(caps, defalutCap)
	}

	acc1Cap, acc2Cap, acc3Cap, voterCap := new(big.Int), new(big.Int), new(big.Int), new(big.Int)

	acc1Cap.SetString("10000001", 10)
	acc2Cap.SetString("10000002", 10)
	acc3Cap.SetString("10000003", 10)
	voterCap.SetString("1000000000", 10)

	caps = append(caps, voterCap, acc1Cap, acc2Cap, acc3Cap)
	candidates = append(candidates, voterAddr, acc1Addr, acc2Addr, acc3Addr)
	// create validator smart contract
	validatorSCAddr, _, _, err := contractValidator.DeployXDCValidator(
		transactOpts,
		contractBackendForSC,
		candidates,
		caps,
		voterAddr, // first owner, not used
		big.NewInt(50000),
		big.NewInt(1),
		big.NewInt(99),
		big.NewInt(100),
		big.NewInt(100),
	)
	if err != nil {
		t.Fatalf("can't deploy root registry: %v", err)
	}

	contractBackendForSC.Commit() // Write into database(state)

	// Prepare Code and Storage
	d := time.Now().Add(1000 * time.Millisecond)
	ctx, cancel := context.WithDeadline(context.Background(), d)
	defer cancel()

	code, _ := contractBackendForSC.CodeAt(ctx, validatorSCAddr, nil)
	storage := make(map[common.Hash]common.Hash)
	f := func(key, val common.Hash) bool {
		storage[key] = val
		return true
	}
	err = contractBackendForSC.ForEachStorageAt(ctx, validatorSCAddr, nil, f)
	if err != nil {
		t.Fatalf("Failed while trying to read all keys from SC")
	}

	// create test backend with smart contract in it
	contractBackend2 := backends.NewXDCSimulatedBackend(types.GenesisAlloc{
		acc1Addr:                         {Balance: new(big.Int).SetUint64(10000000000)},
		acc2Addr:                         {Balance: new(big.Int).SetUint64(10000000000)},
		acc3Addr:                         {Balance: new(big.Int).SetUint64(10000000000)},
		voterAddr:                        {Balance: new(big.Int).SetUint64(10000000000)},
		common.MasternodeVotingSMCBinary: {Balance: new(big.Int).SetUint64(1), Code: code, Storage: storage}, // Binding the MasternodeVotingSMC with newly created 'code' for SC execution
	}, 10000000, chainConfig)

	return contractBackend2
}

func getMultiCandidatesBackend(t *testing.T, chainConfig *params.ChainConfig, n int) *backends.SimulatedBackend {
	assert.GreaterOrEqual(t, n, 4)
	// initial helper backend, give a very large gas limit
	contractBackendForSC := backends.NewXDCSimulatedBackend(types.GenesisAlloc{
		voterAddr: {Balance: new(big.Int).SetUint64(1000000000000000000)},
	}, 1000000000, chainConfig)

	transactOpts, err := bind.NewKeyedTransactorWithChainID(voterKey, chainConfig.ChainID)
	if err != nil {
		t.Fatalf("can't create transactor: %v", err)
	}

	var candidates []common.Address
	var caps []*big.Int
	defalutCap := new(big.Int)
	defalutCap.SetString("1000000000", 10)

	for i := 1; i <= n-4; i++ {
		addr := fmt.Sprintf("%04d", i)
		candidates = append(candidates, common.StringToAddress(addr))
		caps = append(caps, defalutCap)
	}

	acc1Cap, acc2Cap, acc3Cap, voterCap := new(big.Int), new(big.Int), new(big.Int), new(big.Int)

	acc1Cap.SetString("10000001", 10)
	acc2Cap.SetString("10000002", 10)
	acc3Cap.SetString("10000003", 10)
	voterCap.SetString("2000000000", 10) // give voter the highest cap to make it win the masternode selection

	caps = append(caps, voterCap, acc1Cap, acc2Cap, acc3Cap)
	candidates = append(candidates, voterAddr, acc1Addr, acc2Addr, acc3Addr)

	// create validator smart contract
	validatorSCAddr, _, _, err := contractValidator.DeployXDCValidator(
		transactOpts,
		contractBackendForSC,
		candidates,
		caps,
		voterAddr, // first owner, not used
		big.NewInt(50000),
		big.NewInt(1),
		big.NewInt(99),
		big.NewInt(100),
		big.NewInt(100),
	)
	if err != nil {
		t.Fatalf("can't deploy root registry: %v", err)
	}

	contractBackendForSC.Commit() // Write into database(state)

	// Prepare Code and Storage
	d := time.Now().Add(3000 * time.Millisecond)
	ctx, cancel := context.WithDeadline(context.Background(), d)
	defer cancel()

	code, _ := contractBackendForSC.CodeAt(ctx, validatorSCAddr, nil)
	storage := make(map[common.Hash]common.Hash)
	f := func(key, val common.Hash) bool {
		storage[key] = val
		return true
	}
	err = contractBackendForSC.ForEachStorageAt(ctx, validatorSCAddr, nil, f)
	if err != nil {
		t.Fatalf("Failed while trying to read all keys from SC")
	}

	// create test backend with smart contract in it
	contractBackend2 := backends.NewXDCSimulatedBackend(types.GenesisAlloc{
		acc1Addr:                         {Balance: new(big.Int).SetUint64(10000000000)},
		acc2Addr:                         {Balance: new(big.Int).SetUint64(10000000000)},
		acc3Addr:                         {Balance: new(big.Int).SetUint64(10000000000)},
		voterAddr:                        {Balance: new(big.Int).SetUint64(10000000000)},
		common.MasternodeVotingSMCBinary: {Balance: new(big.Int).SetUint64(1), Code: code, Storage: storage}, // Binding the MasternodeVotingSMC with newly created 'code' for SC execution
	}, 10000000, chainConfig)

	return contractBackend2
}

func getProtectorObserverBackend(t *testing.T, chainConfig *params.ChainConfig) *backends.SimulatedBackend {
	// initial helper backend
	contractBackendForSC := backends.NewXDCSimulatedBackend(types.GenesisAlloc{
		voterAddr: {Balance: new(big.Int).SetUint64(1000000000000000000)},
	}, 10000000, chainConfig)

	transactOpts, err := bind.NewKeyedTransactorWithChainID(voterKey, chainConfig.ChainID)
	if err != nil {
		t.Fatalf("can't create transactor: %v", err)
	}

	var candidates []common.Address
	var caps []*big.Int
	defalutCap := new(big.Int)
	defalutCap.SetString("1000000000", 10)

	for i := 1; i <= 15; i++ {
		addr := fmt.Sprintf("%02d", i)
		candidates = append(candidates, common.StringToAddress(addr)) // StringToAddress does not exist
		caps = append(caps, defalutCap)
	}
	candidates = append(candidates, protector1Addr, protector2Addr, observer1Addr, observer2Addr)
	caps = append(caps, defalutCap, defalutCap, big.NewInt(999999), big.NewInt(999999)) // 99..9 is a small cap

	acc1Cap, acc2Cap, acc3Cap, voterCap := new(big.Int), new(big.Int), new(big.Int), new(big.Int)

	acc1Cap.SetString("10000001", 10)
	acc2Cap.SetString("10000002", 10)
	acc3Cap.SetString("10000003", 10)
	voterCap.SetString("1000000000", 10)

	caps = append(caps, voterCap, acc1Cap, acc2Cap, acc3Cap)
	candidates = append(candidates, voterAddr, acc1Addr, acc2Addr, acc3Addr)
	// create validator smart contract
	validatorSCAddr, _, _, err := contractValidator.DeployXDCValidator(
		transactOpts,
		contractBackendForSC,
		candidates,
		caps,
		voterAddr, // first owner, not used
		big.NewInt(50000),
		big.NewInt(1),
		big.NewInt(99),
		big.NewInt(100),
		big.NewInt(100),
	)
	if err != nil {
		t.Fatalf("can't deploy root registry: %v", err)
	}

	contractBackendForSC.Commit() // Write into database(state)

	// Prepare Code and Storage
	d := time.Now().Add(1000 * time.Millisecond)
	ctx, cancel := context.WithDeadline(context.Background(), d)
	defer cancel()

	code, _ := contractBackendForSC.CodeAt(ctx, validatorSCAddr, nil)
	storage := make(map[common.Hash]common.Hash)
	f := func(key, val common.Hash) bool {
		storage[key] = val
		return true
	}
	err = contractBackendForSC.ForEachStorageAt(ctx, validatorSCAddr, nil, f)
	if err != nil {
		t.Fatalf("Failed while trying to read all keys from SC")
	}

	// create test backend with smart contract in it
	contractBackend2 := backends.NewXDCSimulatedBackend(types.GenesisAlloc{
		acc1Addr:                         {Balance: new(big.Int).SetUint64(10000000000)},
		acc2Addr:                         {Balance: new(big.Int).SetUint64(10000000000)},
		acc3Addr:                         {Balance: new(big.Int).SetUint64(10000000000)},
		voterAddr:                        {Balance: new(big.Int).SetUint64(10000000000)},
		common.MasternodeVotingSMCBinary: {Balance: new(big.Int).SetUint64(1), Code: code, Storage: storage}, // Binding the MasternodeVotingSMC with newly created 'code' for SC execution
	}, 10000000, chainConfig)

	return contractBackend2
}

func signingTxWithKey(header *types.Header, nonce uint64, privateKey *ecdsa.PrivateKey) (*types.Transaction, error) {
	tx := contracts.CreateTxSign(header.Number, header.Hash(), nonce, common.BlockSignersBinary)
	s := types.LatestSignerForChainID(big.NewInt(chainID))
	h := s.Hash(tx)
	sig, err := crypto.Sign(h[:], privateKey)
	if err != nil {
		return nil, err
	}
	signedTx, err := tx.WithSignature(s, sig)
	if err != nil {
		return nil, err
	}
	return signedTx, nil
}

func signingTxWithSignerFn(header *types.Header, nonce uint64, signer common.Address, signFn func(account accounts.Account, hash []byte) ([]byte, error)) (*types.Transaction, error) {
	tx := contracts.CreateTxSign(header.Number, header.Hash(), nonce, common.BlockSignersBinary)
	s := types.LatestSignerForChainID(big.NewInt(chainID))
	h := s.Hash(tx)
	sig, err := signFn(accounts.Account{Address: signer}, h[:])
	if err != nil {
		return nil, err
	}
	signedTx, err := tx.WithSignature(s, sig)
	if err != nil {
		return nil, err
	}
	return signedTx, nil
}

// v2TestTimings shortens the V2 periods for this package. Round 10 needs a
// larger period than round 0 for TestIsYourTurnConsensusV2CrossConfig.
var v2TestTimings = map[uint64]struct {
	timeoutPeriod int
	minePeriod    int
}{
	0:   {timeoutPeriod: 1, minePeriod: 1},
	10:  {timeoutPeriod: 1, minePeriod: 2},
	900: {timeoutPeriod: 2, minePeriod: 2},
}

// shortenV2Timings rewrites the V2 timing knobs of cfg, which must be a clone.
func shortenV2Timings(cfg *params.ChainConfig) {
	if cfg == nil || cfg.XDPoS == nil || cfg.XDPoS.V2 == nil {
		return
	}
	v2 := cfg.XDPoS.V2
	for round, timing := range v2TestTimings {
		if c, ok := v2.AllConfigs[round]; ok && c != nil {
			c.TimeoutPeriod = timing.timeoutPeriod
			c.MinePeriod = timing.minePeriod
		}
	}
	if c := v2.CurrentConfig; c != nil {
		if timing, ok := v2TestTimings[c.SwitchRound]; ok {
			c.TimeoutPeriod = timing.timeoutPeriod
			c.MinePeriod = timing.minePeriod
		}
	}
}

// legacyExecutionConfigForV2Tests shifts execution-layer forks far into the
// future so V2 tests isolate consensus behavior from execution fork changes.
func legacyExecutionConfigForV2Tests(chainConfig *params.ChainConfig) *params.ChainConfig {
	if chainConfig == nil {
		return nil
	}
	// Clone so the timing rewrite cannot leak into the shared test config.
	legacy := chainConfig.Clone()
	shortenV2Timings(legacy)
	futureForkBlock := big.NewInt(1_000_000_000)
	legacy.ConstantinopleBlock = new(big.Int).Set(futureForkBlock)
	legacy.PetersburgBlock = new(big.Int).Set(futureForkBlock)
	legacy.IstanbulBlock = new(big.Int).Set(futureForkBlock)
	legacy.TIPSigningBlock = new(big.Int).Set(futureForkBlock)
	legacy.TIPRandomizeBlock = new(big.Int).Set(futureForkBlock)
	legacy.TIPIncreaseMasternodesBlock = new(big.Int).Set(futureForkBlock)
	legacy.DenylistBlock = new(big.Int).Set(futureForkBlock)
	legacy.TIPNoHalvingMNRewardBlock = new(big.Int).Set(futureForkBlock)
	legacy.TIPXDCXBlock = new(big.Int).Set(futureForkBlock)
	legacy.TIPXDCXLendingBlock = new(big.Int).Set(futureForkBlock)
	legacy.TIPXDCXCancellationFeeBlock = new(big.Int).Set(futureForkBlock)
	legacy.TIPTRC21FeeBlock = new(big.Int).Set(futureForkBlock)
	legacy.Gas50xBlock = new(big.Int).Set(futureForkBlock)
	legacy.TIPXDCXMinerDisableBlock = new(big.Int).Set(futureForkBlock)
	legacy.TIPXDCXReceiverDisableBlock = new(big.Int).Set(futureForkBlock)
	legacy.BerlinBlock = new(big.Int).Set(futureForkBlock)
	legacy.LondonBlock = new(big.Int).Set(futureForkBlock)
	legacy.MergeBlock = new(big.Int).Set(futureForkBlock)
	legacy.ShanghaiBlock = new(big.Int).Set(futureForkBlock)
	legacy.EIP1559Block = new(big.Int).Set(futureForkBlock)
	legacy.CancunBlock = new(big.Int).Set(futureForkBlock)
	legacy.PragueBlock = new(big.Int).Set(futureForkBlock)
	legacy.OsakaBlock = new(big.Int).Set(futureForkBlock)
	legacy.AmsterdamBlock = new(big.Int).Set(futureForkBlock)
	legacy.DynamicGasLimitBlock = new(big.Int).Set(futureForkBlock)
	legacy.TIPFixedRewardBlock = new(big.Int).Set(futureForkBlock)
	legacy.TIPUpgradePenaltyBlock = new(big.Int).Set(futureForkBlock)
	legacy.TIPEpochHalvingBlock = new(big.Int).Set(futureForkBlock)
	return refreshChainConfigPresence(legacy)
}

// refreshChainConfigPresence round-trips a chain config through JSON so tests
// preserve inferred field-presence metadata.
func refreshChainConfigPresence(config *params.ChainConfig) *params.ChainConfig {
	if config == nil {
		return nil
	}
	blob, err := json.Marshal(config)
	if err != nil {
		panic(fmt.Errorf("failed to marshal chain config: %w", err))
	}
	var refreshed params.ChainConfig
	if err := json.Unmarshal(blob, &refreshed); err != nil {
		panic(fmt.Errorf("failed to unmarshal chain config: %w", err))
	}
	return &refreshed
}

type ForkedBlockOptions struct {
	numOfForkedBlocks     *int
	forkedRoundDifference *int // Minimum is 1
	signersKey            []*ecdsa.PrivateKey
}

// V2 consensus engine
func PrepareXDCTestBlockChainForV2Engine(t *testing.T, numOfBlocks int, chainConfig *params.ChainConfig, forkedBlockOptions *ForkedBlockOptions) (*core.BlockChain, *backends.SimulatedBackend, *types.Block, common.Address, func(account accounts.Account, hash []byte) ([]byte, error), *types.Block) {
	chainConfig = legacyExecutionConfigForV2Tests(chainConfig)
	// Preparation
	var err error
	signer, signFn, err := backends.SimulateWalletAddressAndSignFn()
	if err != nil {
		panic(fmt.Errorf("error while creating simulated wallet for generating singer address and signer fn: %v", err))
	}
	backend := getCommonBackend(t, chainConfig)
	blockchain := backend.BlockChain()
	blockchain.Client = backend

	engine := blockchain.Engine().(*XDPoS.XDPoS)

	// Authorise
	engine.Authorize(signer, signFn)

	currentBlock := blockchain.Genesis()

	var currentForkBlock *types.Block

	go func() {
		for checkpointChanMsg := range core.CheckpointCh {
			log.Info("[V2] Got a message from core CheckpointChan!", "msg", checkpointChanMsg)
		}
	}()

	// Insert initial blocks
	for i := 1; i <= numOfBlocks; i++ {
		blockCoinBase := fmt.Sprintf("0x111000000000000000000000000000000%03d", i)
		// for v2 blocks, fill in correct coinbase
		if int64(i) > chainConfig.XDPoS.V2.SwitchBlock.Int64() {
			blockCoinBase = signer.Hex()
		}
		roundNumber := int64(i) - chainConfig.XDPoS.V2.SwitchBlock.Int64()
		block := CreateBlock(blockchain, chainConfig, currentBlock, i, roundNumber, blockCoinBase, signer, signFn, nil, nil, "")

		err = blockchain.InsertBlock(block)
		if err != nil {
			t.Fatal(err)
		}
		// Produce forked block for the last numOfForkedBlocks'th blocks
		if forkedBlockOptions != nil && forkedBlockOptions.numOfForkedBlocks != nil && i > numOfBlocks-*forkedBlockOptions.numOfForkedBlocks {
			if currentForkBlock == nil {
				currentForkBlock = currentBlock
			}
			forkedBlockCoinBase := fmt.Sprintf("0x222000000000000000000000000000000%03d", i)
			var forkedBlockRoundNumber int64
			if forkedBlockOptions.forkedRoundDifference != nil {
				if *forkedBlockOptions.forkedRoundDifference == 0 {
					t.Fatal("forkedRoundDifference minimum is 1")
				}
				forkedBlockRoundNumber = roundNumber + int64(*forkedBlockOptions.forkedRoundDifference)
			} else {
				forkedBlockRoundNumber = roundNumber + int64(*forkedBlockOptions.numOfForkedBlocks)
			}

			forkedBlock := CreateBlock(blockchain, chainConfig, currentForkBlock, i, forkedBlockRoundNumber, forkedBlockCoinBase, signer, signFn, nil, forkedBlockOptions.signersKey, "")

			err = blockchain.InsertBlock(forkedBlock)
			if err != nil {
				panic(err)
			}
			currentForkBlock = forkedBlock
		}

		// First v2 block
		if (int64(i) - chainConfig.XDPoS.V2.SwitchBlock.Int64()) == 1 {
			lastv1BlockNumber := block.Header().Number.Uint64() - 1
			checkpointBlockNumber := lastv1BlockNumber - lastv1BlockNumber%chainConfig.XDPoS.Epoch
			checkpointHeader := blockchain.GetHeaderByNumber(checkpointBlockNumber)
			err := engine.EngineV2.Initial(blockchain, checkpointHeader)
			if err != nil {
				panic(err)
			}
		}

		currentBlock = block
	}

	return blockchain, backend, currentBlock, signer, signFn, currentForkBlock
}

// V2 consensus engine, compared to PrepareXDCTestBlockChainForV2Engine: (1) no forking (2) add penalty
func PrepareXDCTestBlockChainWithPenaltyForV2Engine(t *testing.T, numOfBlocks int, chainConfig *params.ChainConfig) (*core.BlockChain, *backends.SimulatedBackend, *types.Block, common.Address, func(account accounts.Account, hash []byte) ([]byte, error)) {
	chainConfig = legacyExecutionConfigForV2Tests(chainConfig)
	// Preparation
	var err error
	signer, signFn, err := backends.SimulateWalletAddressAndSignFn()
	if err != nil {
		t.Fatal("Error while creating simulated wallet for generating singer address and signer fn: ", err)
	}
	backend := getCommonBackend(t, chainConfig)
	blockchain := backend.BlockChain()
	blockchain.Client = backend

	// Authorise
	blockchain.Engine().(*XDPoS.XDPoS).Authorize(signer, signFn)

	currentBlock := blockchain.Genesis()

	go func() {
		for checkpointChanMsg := range core.CheckpointCh {
			log.Info("[V2] Got a message from core CheckpointChan!", "msg", checkpointChanMsg)
		}
	}()

	// Insert initial blocks
	for i := 1; i <= numOfBlocks; i++ {
		blockCoinBase := fmt.Sprintf("0x111000000000000000000000000000000%03d", i)
		// for v2 blocks, fill in correct coinbase
		if int64(i) > chainConfig.XDPoS.V2.SwitchBlock.Int64() {
			blockCoinBase = signer.Hex()
		}
		roundNumber := int64(i) - chainConfig.XDPoS.V2.SwitchBlock.Int64()
		// use signer itself as penalty
		penalty := signer[:]
		if roundNumber%int64(chainConfig.XDPoS.Epoch) != 0 {
			penalty = nil
		}
		block := CreateBlock(blockchain, chainConfig, currentBlock, i, roundNumber, blockCoinBase, signer, signFn, penalty, nil, "")

		err = blockchain.InsertBlock(block)
		if err != nil {
			t.Fatal(err)
		}
		currentBlock = block
	}

	return blockchain, backend, currentBlock, signer, signFn
}

// V2 consensus engine, compared to PrepareXDCTestBlockChainForV2Engine: (1) no forking (2) add penalty
func PrepareXDCTestBlockChainWithPenaltyCustomized(t *testing.T, numOfBlocks int, chainConfig *params.ChainConfig, penaltyOrNot []bool) (*core.BlockChain, *backends.SimulatedBackend, *types.Block, common.Address, func(account accounts.Account, hash []byte) ([]byte, error)) {
	chainConfig = legacyExecutionConfigForV2Tests(chainConfig)
	// Preparation
	var err error
	signer, signFn, err := backends.SimulateWalletAddressAndSignFn()
	if err != nil {
		t.Fatal("Error while creating simulated wallet for generating singer address and signer fn: ", err)
	}
	backend := getCommonBackend(t, chainConfig)
	blockchain := backend.BlockChain()
	blockchain.Client = backend

	// Authorise
	blockchain.Engine().(*XDPoS.XDPoS).Authorize(signer, signFn)

	currentBlock := blockchain.Genesis()

	go func() {
		for checkpointChanMsg := range core.CheckpointCh {
			log.Info("[V2] Got a message from core CheckpointChan!", "msg", checkpointChanMsg)
		}
	}()

	penaltyCnt := 0
	// Insert initial blocks
	for i := 1; i <= numOfBlocks; i++ {
		blockCoinBase := fmt.Sprintf("0x111000000000000000000000000000000%03d", i)
		// for v2 blocks, fill in correct coinbase
		if int64(i) > chainConfig.XDPoS.V2.SwitchBlock.Int64() {
			blockCoinBase = signer.Hex()
		}
		roundNumber := int64(i) - chainConfig.XDPoS.V2.SwitchBlock.Int64()
		// use signer itself as penalty
		penalty := signer[:]
		if roundNumber%int64(chainConfig.XDPoS.Epoch) != 0 {
			penalty = nil
		} else {
			if len(penaltyOrNot) > penaltyCnt && !penaltyOrNot[penaltyCnt] {
				penalty = nil
				t.Log("nilnil penalty for block", i)
			}
			penaltyCnt++
		}
		block := CreateBlock(blockchain, chainConfig, currentBlock, i, roundNumber, blockCoinBase, signer, signFn, penalty, nil, "")

		err = blockchain.InsertBlock(block)
		if err != nil {
			t.Fatal(err)
		}
		currentBlock = block
	}

	return blockchain, backend, currentBlock, signer, signFn
}

// V2 consensus engine, compared to PrepareXDCTestBlockChainForV2Engine: (1) no forking (2) 128 masternode candidates
func PrepareXDCTestBlockChainWith128Candidates(t *testing.T, numOfBlocks int, chainConfig *params.ChainConfig) (*core.BlockChain, *backends.SimulatedBackend, *types.Block, common.Address, func(account accounts.Account, hash []byte) ([]byte, error)) {
	chainConfig = legacyExecutionConfigForV2Tests(chainConfig)
	// Preparation
	var err error
	signer, signFn, err := backends.SimulateWalletAddressAndSignFn()
	if err != nil {
		t.Fatal("Error while creating simulated wallet for generating singer address and signer fn: ", err)
	}
	backend := getMultiCandidatesBackend(t, chainConfig, 128)
	blockchain := backend.BlockChain()
	blockchain.Client = backend

	engine := blockchain.Engine().(*XDPoS.XDPoS)

	// Authorise
	engine.Authorize(signer, signFn)

	currentBlock := blockchain.Genesis()

	go func() {
		for checkpointChanMsg := range core.CheckpointCh {
			log.Info("[V2] Got a message from core CheckpointChan!", "msg", checkpointChanMsg)
		}
	}()

	// Insert initial blocks
	for i := 1; i <= numOfBlocks; i++ {
		blockCoinBase := fmt.Sprintf("0x111000000000000000000000000000000%03d", i)
		// for v2 blocks, fill in correct coinbase
		if int64(i) > chainConfig.XDPoS.V2.SwitchBlock.Int64() {
			blockCoinBase = signer.Hex()
		}
		roundNumber := int64(i) - chainConfig.XDPoS.V2.SwitchBlock.Int64()
		block := CreateBlock(blockchain, chainConfig, currentBlock, i, roundNumber, blockCoinBase, signer, signFn, nil, nil, "b345a8560bd51926803dd17677c9f0751193914a851a4ec13063d6bf50220b53")
		err = blockchain.InsertBlock(block)
		if err != nil {
			t.Fatal(err)
		}

		// First v2 block
		if (int64(i) - chainConfig.XDPoS.V2.SwitchBlock.Int64()) == 1 {
			lastv1BlockNumber := block.Header().Number.Uint64() - 1
			checkpointBlockNumber := lastv1BlockNumber - lastv1BlockNumber%chainConfig.XDPoS.Epoch
			checkpointHeader := blockchain.GetHeaderByNumber(checkpointBlockNumber)
			err := engine.EngineV2.Initial(blockchain, checkpointHeader)
			if err != nil {
				panic(err)
			}
		}

		currentBlock = block
	}

	return blockchain, backend, currentBlock, signer, signFn
}

// V2 consensus engine
func PrepareXDCTestBlockChainWithProtectorObserver(t *testing.T, numOfBlocks int, chainConfig *params.ChainConfig) (*core.BlockChain, *backends.SimulatedBackend, *types.Block, common.Address, func(account accounts.Account, hash []byte) ([]byte, error)) {
	chainConfig = legacyExecutionConfigForV2Tests(chainConfig)
	// Preparation
	var err error
	signer, signFn, err := backends.SimulateWalletAddressAndSignFn()
	if err != nil {
		panic(fmt.Errorf("error while creating simulated wallet for generating singer address and signer fn: %v", err))
	}
	backend := getProtectorObserverBackend(t, chainConfig)
	blockchain := backend.BlockChain()
	blockchain.Client = backend

	engine := blockchain.Engine().(*XDPoS.XDPoS)

	// Authorise
	engine.Authorize(signer, signFn)

	currentBlock := blockchain.Genesis()

	go func() {
		for checkpointChanMsg := range core.CheckpointCh {
			log.Info("[V2] Got a message from core CheckpointChan!", "msg", checkpointChanMsg)
		}
	}()

	// Insert initial blocks
	for i := 1; i <= numOfBlocks; i++ {
		blockCoinBase := fmt.Sprintf("0x111000000000000000000000000000000%03d", i)
		// for v2 blocks, fill in correct coinbase
		if int64(i) > chainConfig.XDPoS.V2.SwitchBlock.Int64() {
			blockCoinBase = signer.Hex()
		}
		roundNumber := int64(i) - chainConfig.XDPoS.V2.SwitchBlock.Int64()
		// use observer2 as penalty and put in checkpoint block
		penalty := observer2Addr[:]
		if i != 900 {
			penalty = nil
		}
		block := CreateBlock(blockchain, chainConfig, currentBlock, i, roundNumber, blockCoinBase, signer, signFn, penalty, nil, "f11ec19df702aa6bd9b3b2186edbc66d6b50b06334455a4a2ae8d166f28a14ff")

		err = blockchain.InsertBlock(block)
		if err != nil {
			t.Fatal(err)
		}

		// First v2 block
		if (int64(i) - chainConfig.XDPoS.V2.SwitchBlock.Int64()) == 1 {
			lastv1BlockNumber := block.Header().Number.Uint64() - 1
			checkpointBlockNumber := lastv1BlockNumber - lastv1BlockNumber%chainConfig.XDPoS.Epoch
			checkpointHeader := blockchain.GetHeaderByNumber(checkpointBlockNumber)
			err := engine.EngineV2.Initial(blockchain, checkpointHeader)
			if err != nil {
				panic(err)
			}
		}

		currentBlock = block
	}

	return blockchain, backend, currentBlock, signer, signFn
}

func CreateBlock(blockchain *core.BlockChain, chainConfig *params.ChainConfig, startingBlock *types.Block, blockNumber int, roundNumber int64, blockCoinBase string, signer common.Address, signFn func(account accounts.Account, hash []byte) ([]byte, error), penalties []byte, signersKey []*ecdsa.PrivateKey, merkleRoot string) *types.Block {
	currentBlock := startingBlock
	if len(merkleRoot) == 0 {
		merkleRoot = "35999dded35e8db12de7e6c1471eb9670c162eec616ecebbaf4fddd4676fb930"
	}
	var header *types.Header

	if big.NewInt(int64(blockNumber)).Cmp(chainConfig.XDPoS.V2.SwitchBlock) == 1 { // Build engine v2 compatible extra data field
		extraInBytes := generateV2Extra(roundNumber, currentBlock, signer, signFn, signersKey)

		header = &types.Header{
			Root:       common.HexToHash(merkleRoot),
			Number:     big.NewInt(int64(blockNumber)),
			ParentHash: currentBlock.Hash(),
			Coinbase:   common.HexToAddress(blockCoinBase),
			Extra:      extraInBytes,
		}
		if int64(blockNumber) == (chainConfig.XDPoS.V2.SwitchBlock.Int64() + 1) { // This is the first v2 block, we need to copy the last v1 epoch master node list and inject into v2 validators
			// Get last master node list from last v1 block
			lastv1Block := blockchain.GetBlockByNumber(chainConfig.XDPoS.V2.SwitchBlock.Uint64())
			masternodesFromV1LastEpoch := decodeMasternodesFromHeaderExtra(lastv1Block.Header())
			for _, v := range masternodesFromV1LastEpoch {
				header.Validators = append(header.Validators, v[:]...)
			}
		} else if roundNumber%int64(chainConfig.XDPoS.Epoch) == 0 {
			// epoch switch blocks, copy the master node list and inject into v2 validators
			// Get last master node list from last v1 block
			lastv1Block := blockchain.GetBlockByNumber(chainConfig.XDPoS.V2.SwitchBlock.Uint64())
			masternodesFromV1LastEpoch := decodeMasternodesFromHeaderExtra(lastv1Block.Header())
			for _, v := range masternodesFromV1LastEpoch {
				header.Validators = append(header.Validators, v[:]...)
			}
		}
	} else {
		// V1 block
		header = &types.Header{
			Root:       common.HexToHash(merkleRoot),
			Number:     big.NewInt(int64(blockNumber)),
			ParentHash: currentBlock.Hash(),
			Coinbase:   common.HexToAddress(blockCoinBase),
		}

		// Inject the hardcoded master node list for the last v1 epoch block and all v1 epoch switch blocks (excluding genesis)
		if big.NewInt(int64(blockNumber)).Cmp(chainConfig.XDPoS.V2.SwitchBlock) == 0 || blockNumber%int(chainConfig.XDPoS.Epoch) == 0 {
			// reset extra
			header.Extra = []byte{}
			if len(header.Extra) < utils.ExtraVanity {
				header.Extra = append(header.Extra, bytes.Repeat([]byte{0x00}, utils.ExtraVanity-len(header.Extra))...)
			}
			header.Extra = header.Extra[:utils.ExtraVanity]
			var masternodes []common.Address
			// Place the test's signer address to the last
			masternodes = append(masternodes, acc1Addr, acc2Addr, acc3Addr, voterAddr, signer)
			// masternodesFromV1LastEpoch = masternodes
			for _, masternode := range masternodes {
				header.Extra = append(header.Extra, masternode[:]...)
			}
			header.Extra = append(header.Extra, make([]byte, utils.ExtraSeal)...)

			// Sign all the things for v1 block use v1 sigHash function
			sighash, err := signFn(accounts.Account{Address: signer}, blockchain.Engine().(*XDPoS.XDPoS).SigHash(header).Bytes())
			if err != nil {
				panic(errors.New("error when sign last v1 block hash during test block creation"))
			}
			copy(header.Extra[len(header.Extra)-utils.ExtraSeal:], sighash)
		}
	}
	if penalties != nil {
		header.Penalties = penalties
	}
	block, err := createBlockFromHeader(blockchain, header, nil, signer, signFn, chainConfig)
	if err != nil {
		panic(fmt.Errorf("fail to create block in test helper, %v", err))
	}
	return block
}

func createBlockFromHeader(bc *core.BlockChain, customHeader *types.Header, txs []*types.Transaction, signer common.Address, signFn func(account accounts.Account, hash []byte) ([]byte, error), config *params.ChainConfig) (*types.Block, error) {
	if customHeader.Extra == nil {
		extraSubstring := "d7830100018358444388676f312e31342e31856c696e75780000000000000000b185dc0d0e917d18e5dbf0746be6597d3331dd27ea0554e6db433feb2e81730b20b2807d33a1527bf43cd3bc057aa7f641609c2551ebe2fd575f4db704fbf38101" // Grabbed from existing mainnet block, it does not have any meaning except for the length validation
		customHeader.Extra, _ = hex.DecodeString(extraSubstring)
	}
	var difficulty *big.Int
	if customHeader.Difficulty == nil {
		difficulty = big.NewInt(1)
	} else {
		difficulty = customHeader.Difficulty
	}

	if len(txs) != 0 {
		customHeader.ReceiptHash = common.HexToHash("0x9319777b782ba2c83a33c995481ff894ac96d9a92a1963091346a3e1e386705c")
	} else {
		customHeader.ReceiptHash = common.HexToHash("0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421")
	}

	header := types.Header{
		ParentHash:  customHeader.ParentHash,
		UncleHash:   types.EmptyUncleHash,
		TxHash:      types.EmptyRootHash,
		ReceiptHash: customHeader.ReceiptHash,
		Root:        customHeader.Root,
		Coinbase:    customHeader.Coinbase,
		Difficulty:  difficulty,
		Number:      customHeader.Number,
		GasLimit:    testGasLimit,
		Time:        uint64(time.Now().Unix() - 1000000 + int64(customHeader.Number.Uint64()*10)),
		Extra:       customHeader.Extra,
		Validator:   customHeader.Validator,
		Validators:  customHeader.Validators,
		Penalties:   customHeader.Penalties,
	}
	if config != nil && config.IsEIP1559(header.Number) {
		header.BaseFee = params.BaseFeeForBlock(config, header.Number)
	}
	var block *types.Block
	if len(txs) == 0 {
		// Sign all the things and seal it
		signerAddress, signerFunction := findSignerAndSignFn(bc, &header, signer, signFn, config)
		header.Coinbase = signerAddress
		sealHeader(bc, &header, signerAddress, signerFunction)

		block = types.NewBlockWithHeader(&header)
	} else {
		// Prepare Receipt
		statedb, err := bc.StateAt(bc.GetBlockByNumber(customHeader.Number.Uint64() - 1).Root()) //Get parent root
		if err != nil {
			return nil, fmt.Errorf("%v when get state", err)
		}
		gp := new(core.GasPool).AddGas(header.GasLimit)

		var gasUsed = new(uint64)
		var receipts types.Receipts
		for i, tx := range txs {
			statedb.SetTxContext(tx.Hash(), i)
			blockContext := core.NewEVMBlockContext(&header, bc, &header.Coinbase)
			evm := vm.NewEVM(blockContext, statedb, nil, bc.Config(), vm.Config{})
			receipt, _, _, err := core.ApplyTransaction(nil, evm, gp, statedb, &header, tx, gasUsed)
			if err != nil {
				return nil, fmt.Errorf("%v when applying transaction", err)
			}
			receipts = append(receipts, receipt)
		}

		header.GasUsed = *gasUsed

		// Sign all the things and seal it
		signerAddress, signerFunction := findSignerAndSignFn(bc, &header, signer, signFn, config)
		header.Coinbase = signerAddress
		sealHeader(bc, &header, signerAddress, signerFunction)

		block = types.NewBlock(&header, &types.Body{Transactions: txs}, receipts, trie.NewStackTrie(nil))
	}

	return block, nil
}

// Get masternodes address from checkpoint Header. Only used for v1 last block
func decodeMasternodesFromHeaderExtra(checkpointHeader *types.Header) []common.Address {
	masternodes := make([]common.Address, (len(checkpointHeader.Extra)-utils.ExtraVanity-utils.ExtraSeal)/common.AddressLength)
	for i := 0; i < len(masternodes); i++ {
		copy(masternodes[i][:], checkpointHeader.Extra[utils.ExtraVanity+i*common.AddressLength:])
	}
	return masternodes
}

func findSignerAndSignFn(bc *core.BlockChain, header *types.Header, signer common.Address, signFn func(account accounts.Account, hash []byte) ([]byte, error), config *params.ChainConfig) (common.Address, func(account accounts.Account, hash []byte) ([]byte, error)) {
	addressToSign := signer
	addressedSignFn := signFn

	// If v2 block, we need to use extra data's round to find who is creating the block in order to verify the validator
	if header.Number.Cmp(config.XDPoS.V2.SwitchBlock) > 0 {
		var decodedExtraField types.ExtraFields_v2
		err := utils.DecodeBytesExtraFields(header.Extra, &decodedExtraField)
		if err != nil {
			panic(errors.New("fail to seal header for v2 block"))
		}
		round := decodedExtraField.Round
		masterNodes := getMasternodesList(signer)

		index := uint64(round) % config.XDPoS.Epoch % uint64(len(masterNodes))
		// index 0 to 2 are acc1Addr, acc2Addr, acc3Addr
		addressToSign = masterNodes[index]
		if index == 0 {
			_, signFn, err = getSignerAndSignFn(acc1Key)
		} else if index == 1 {
			_, signFn, err = getSignerAndSignFn(acc2Key)
		} else if index == 2 {
			_, signFn, err = getSignerAndSignFn(acc3Key)
		} else if index == 3 {
			// Skip signing anything for voterAddress to simulate penalty
			return signer, signFn
		}
		addressedSignFn = signFn
		if err != nil {
			panic(errors.New("error trying to use one of the pre-defined private key to sign"))
		}
	}

	return addressToSign, addressedSignFn
}

func sealHeader(bc *core.BlockChain, header *types.Header, signer common.Address, signFn func(account accounts.Account, hash []byte) ([]byte, error)) {
	// Sign all the things and seal it
	signedBlockHeader := bc.Engine().(*XDPoS.XDPoS).SigHash(header)

	signature, err := signFn(accounts.Account{Address: signer}, signedBlockHeader.Bytes())
	if err != nil {
		panic(err)
	}
	header.Validator = signature
}

func getMasternodesList(signer common.Address) []common.Address {
	var masternodes []common.Address
	// Place the test's signer address to the last
	masternodes = append(masternodes, acc1Addr, acc2Addr, acc3Addr, voterAddr, signer)
	return masternodes
}

func generateV2Extra(roundNumber int64, currentBlock *types.Block, signer common.Address, signFn func(account accounts.Account, hash []byte) ([]byte, error), accKeys []*ecdsa.PrivateKey) []byte {
	var extraField types.ExtraFields_v2
	var round types.Round
	err := utils.DecodeBytesExtraFields(currentBlock.Extra(), &extraField)
	if err != nil {
		round = types.Round(0)
	} else {
		round = extraField.Round
	}

	proposedBlockInfo := &types.BlockInfo{
		Hash:   currentBlock.Hash(),
		Round:  round,
		Number: currentBlock.Number(),
	}
	gapNumber, ok := params.TestXDPoSMockChainConfig.XDPoS.GapBlockNumber(currentBlock.Number().Uint64())
	if !ok {
		panic("TestXDPoSMockChainConfig designates no gap block")
	}
	voteForSign := &types.VoteForSign{
		ProposedBlockInfo: proposedBlockInfo,
		GapNumber:         gapNumber,
	}

	signedHash, err := signFn(accounts.Account{Address: signer}, types.VoteSigHash(voteForSign).Bytes())
	if err != nil {
		panic(fmt.Errorf("error generate QC by creating signedHash: %v", err))
	}
	var signatures []types.Signature
	if len(accKeys) == 0 {
		// Sign from acc 1, 2, 3 by default
		accKeys = append(accKeys, acc1Key, acc2Key, acc3Key, voterKey)
	}
	for _, acc := range accKeys {
		h := SignHashByPK(acc, types.VoteSigHash(voteForSign).Bytes())
		signatures = append(signatures, h)
	}
	signatures = append(signatures, signedHash)

	quorumCert := &types.QuorumCert{
		ProposedBlockInfo: proposedBlockInfo,
		Signatures:        signatures,
		GapNumber:         gapNumber,
	}

	extra := types.ExtraFields_v2{
		Round:      types.Round(roundNumber),
		QuorumCert: quorumCert,
	}
	extraInBytes, err := extra.EncodeToBytes()
	if err != nil {
		panic(fmt.Errorf("error encode extra into bytes: %v", err))
	}
	return extraInBytes
}
