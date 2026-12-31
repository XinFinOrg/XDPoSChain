// Copyright 2026 The XDPoSChain Authors
// This file is part of the XDPoSChain library.
//
// The XDPoSChain library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The XDPoSChain library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the XDPoSChain library. If not, see <http://www.gnu.org/licenses/>.

package miner

import (
	"bytes"
	"crypto/ecdsa"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/consensus/misc/eip1559"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/txpool"
	"github.com/XinFinOrg/XDPoSChain/core/txpool/legacypool"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/types/bal"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

func newBlockingSubscription() event.Subscription {
	return event.NewSubscription(func(unsub <-chan struct{}) error {
		<-unsub
		return nil
	})
}

// TestWorkerUpdateNonXDPoSStaysRunning tests worker update non xd po s stays running.
func TestWorkerUpdateNonXDPoSStaysRunning(t *testing.T) {
	worker := &worker{
		engine:       ethash.NewFaker(),
		chainHeadSub: newBlockingSubscription(),
		chainSideSub: newBlockingSubscription(),
	}

	done := make(chan struct{})
	started := make(chan struct{})
	go func() {
		close(started)
		worker.update()
		close(done)
	}()
	select {
	case <-started:
		// worker.update has started; proceed with timing checks.
	case <-time.After(time.Second):
		t.Fatal("worker.update did not start in time")
	}

	select {
	case <-done:
		t.Fatal("worker.update returned before unsubscribe")
	default:
		// Expected: update is still running until subscription error.
	}
	worker.chainHeadSub.Unsubscribe()

	select {
	case <-done:
		// Expected: update exits after subscription error.
	case <-time.After(time.Second):
		t.Fatal("worker.update did not return after unsubscribe")
	}
}

// TestWorkerUpdateKeepsDrainingChainHead ensures the mining timer never stops
// the update loop from servicing chain events.
//
// The timer used to be owned by a dedicated goroutine that exchanged
// notifications with the update loop over two buffered channels: the loop sent
// the next duration on resetCh and the goroutine reported expiries on c. Once
// both buffers were full the two goroutines blocked on each other forever. The
// worker then stopped draining chainHeadCh, which in turn blocked every
// producer of chain events (block insertion posts them synchronously) and
// wedged the whole node.
func TestWorkerUpdateKeepsDrainingChainHead(t *testing.T) {
	chainConfig := &params.ChainConfig{
		ChainID:        big.NewInt(1338),
		HomesteadBlock: new(big.Int),
		Ethash:         new(params.EthashConfig),
	}
	genesis := &core.Genesis{
		Config: chainConfig,
		// Anchor the genesis at the current time so getResetTime returns a
		// positive duration and the mining timer stays armed throughout the
		// test: block time plus the mine period starts just ahead of "now",
		// letting the timer expiry path run while the loop keeps servicing
		// chain head events.
		Timestamp:  uint64(time.Now().Unix()),
		Difficulty: big.NewInt(1),
		GasLimit:   params.XDCGenesisGasLimit,
	}
	db := rawdb.NewMemoryDatabase()
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(db, nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()

	head := chain.GetBlockByNumber(0)
	if head == nil {
		t.Fatal("expected genesis block")
	}

	// announceTxs is false and mining is 0, so commitNewWork bails out early in
	// checkPreCommit and the loop stays cheap.
	worker := &worker{
		chainConfig:  chainConfig,
		engine:       engine,
		chain:        chain,
		chainHeadCh:  make(chan core.ChainHeadEvent, chainHeadChanSize),
		chainSideCh:  make(chan core.ChainSideEvent, chainSideChanSize),
		chainHeadSub: newBlockingSubscription(),
		chainSideSub: newBlockingSubscription(),
	}

	done := make(chan struct{})
	go func() {
		worker.update()
		close(done)
	}()

	// drainTimeout bounds how long a single send may block before the test
	// concludes that worker.update stopped draining chain events. It is reused
	// across iterations instead of calling time.After per send, which would
	// allocate a fresh timer on every iteration.
	drainTimeout := time.NewTimer(time.Second)
	defer drainTimeout.Stop()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case worker.chainHeadCh <- core.ChainHeadEvent{Block: head}:
			// Rearm the timeout for the next send, draining the channel first
			// if the timer already expired.
			if !drainTimeout.Stop() {
				select {
				case <-drainTimeout.C:
				default:
				}
			}
			drainTimeout.Reset(time.Second)
		case <-drainTimeout.C:
			t.Fatal("worker.update stopped draining chainHeadCh")
		}
	}

	worker.chainHeadSub.Unsubscribe()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("worker.update did not return after unsubscribe")
	}
}

// TestWorkerUpdateNewTxsWithoutTRC21Issuer tests worker update new txs without trc 21 issuer.
func TestWorkerUpdateNewTxsWithoutTRC21Issuer(t *testing.T) {
	key, err := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	if err != nil {
		t.Fatalf("failed to create test key: %v", err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey)
	to := common.HexToAddress("0x00000000000000000000000000000000000000aa")
	chainConfig := &params.ChainConfig{
		ChainID:        big.NewInt(1338),
		HomesteadBlock: new(big.Int),
		Ethash:         new(params.EthashConfig),
	}
	genesis := &core.Genesis{
		Config: chainConfig,
		Alloc: types.GenesisAlloc{
			from: {Balance: big.NewInt(params.Ether)},
			to:   {Balance: big.NewInt(0)},
		},
		Difficulty: big.NewInt(1),
		GasLimit:   params.XDCGenesisGasLimit,
	}
	db := rawdb.NewMemoryDatabase()
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(db, nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()

	parent := chain.GetBlockByNumber(0)
	if parent == nil {
		t.Fatal("expected genesis block")
	}
	header := &types.Header{
		ParentHash: parent.Hash(),
		Difficulty: big.NewInt(1),
		Number:     big.NewInt(1),
		Time:       parent.Time() + 1,
		GasLimit:   params.XDCGenesisGasLimit,
		Extra:      []byte{},
		Validators: []byte{},
		Validator:  []byte{},
		Penalties:  []byte{},
	}

	worker := &worker{
		config:       &Config{GasCeil: params.XDCGenesisGasLimit, GasPrice: big.NewInt(1)},
		chainConfig:  chainConfig,
		engine:       engine,
		mux:          new(event.TypeMux),
		txsCh:        make(chan core.NewTxsEvent, 1),
		chainHeadSub: newBlockingSubscription(),
		chainSideSub: newBlockingSubscription(),
		chain:        chain,
	}
	if err := worker.makeCurrent(parent, header); err != nil {
		t.Fatalf("failed to create current work: %v", err)
	}

	tx, err := types.SignTx(types.NewTransaction(0, to, big.NewInt(1), params.TxGas, big.NewInt(1), nil), types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign tx: %v", err)
	}

	done := make(chan struct{})
	go func() {
		worker.update()
		close(done)
	}()

	worker.txsCh <- core.NewTxsEvent{Txs: []*types.Transaction{tx}}

	deadline := time.Now().Add(time.Second)
	for {
		block, statedb := worker.pending()
		if block != nil && statedb != nil && len(block.Transactions()) == 1 {
			if block.Transactions()[0].Hash() != tx.Hash() {
				t.Fatalf("unexpected pending tx hash: have %s want %s", block.Transactions()[0].Hash(), tx.Hash())
			}
			break
		}
		if time.Now().After(deadline) {
			worker.chainHeadSub.Unsubscribe()
			<-done
			t.Fatal("worker.update did not produce pending snapshot in time")
		}
		time.Sleep(10 * time.Millisecond)
	}

	worker.chainHeadSub.Unsubscribe()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("worker.update did not return after unsubscribe")
	}
}

// TestWorkerCommitTransactionsSkipsInvalidSpecialApplyTx tests worker special
// transaction handling uses the configured system-contract addresses and skips
// invalid XDCX/XDCZ apply transactions.
func TestWorkerCommitTransactionsSkipsInvalidSpecialApplyTx(t *testing.T) {
	key, err := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	if err != nil {
		t.Fatalf("failed to create test key: %v", err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey)
	tokenAddr := common.HexToAddress("0x1234567890123456789012345678901234567890")
	chainConfig := &params.ChainConfig{
		ChainID:                big.NewInt(1338),
		HomesteadBlock:         new(big.Int),
		TIPXDCXBlock:           big.NewInt(0),
		TIPTRC21FeeBlock:       big.NewInt(0),
		Gas50xBlock:            big.NewInt(0),
		TRC21IssuerSMC:         params.TestnetChainConfig.TRC21IssuerSMC,
		XDCXListingSMC:         params.TestnetChainConfig.XDCXListingSMC,
		RelayerRegistrationSMC: params.TestnetChainConfig.RelayerRegistrationSMC,
		LendingRegistrationSMC: params.TestnetChainConfig.LendingRegistrationSMC,
		Ethash:                 new(params.EthashConfig),
	}
	genesis := &core.Genesis{
		Config: chainConfig,
		Alloc: types.GenesisAlloc{
			from: {Balance: big.NewInt(params.Ether)},
		},
		Difficulty: big.NewInt(1),
		GasLimit:   params.XDCGenesisGasLimit,
	}
	db := rawdb.NewMemoryDatabase()
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(db, nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()

	parent := chain.GetBlockByNumber(0)
	if parent == nil {
		t.Fatal("expected genesis block")
	}
	header := &types.Header{
		ParentHash: parent.Hash(),
		Difficulty: big.NewInt(1),
		Number:     big.NewInt(1),
		Time:       parent.Time() + 1,
		GasLimit:   params.XDCGenesisGasLimit,
	}
	worker := &worker{
		config:      &Config{GasCeil: params.XDCGenesisGasLimit, GasPrice: big.NewInt(1)},
		chainConfig: chainConfig,
		engine:      engine,
		chain:       chain,
	}
	if err := worker.makeCurrent(parent, header); err != nil {
		t.Fatalf("failed to create current work: %v", err)
	}

	tests := []struct {
		name   string
		to     common.Address
		method string
	}{
		{name: "XDCX", to: chainConfig.XDCXListingSMC, method: common.XDCXApplyMethod},
		{name: "XDCZ", to: chainConfig.TRC21IssuerSMC, method: common.XDCZApplyMethod},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			worker.current.txs = nil
			worker.current.receipts = nil
			worker.current.tcount = 0
			data := append(common.FromHex(tt.method), common.LeftPadBytes(tokenAddr.Bytes(), 32)...)
			tx, err := types.SignTx(types.NewTransaction(0, tt.to, big.NewInt(0), params.TxGas, big.NewInt(1), data), types.HomesteadSigner{}, key)
			if err != nil {
				t.Fatalf("failed to sign tx: %v", err)
			}
			worker.current.commitTransactions(nil, map[common.Address]*big.Int{}, nil, types.Transactions{tx}, chain, &event.Feed{})
			if worker.current.tcount != 0 {
				t.Fatalf("expected invalid special tx to be skipped, have tcount %d", worker.current.tcount)
			}
			if len(worker.current.txs) != 0 {
				t.Fatalf("expected invalid special tx to not be committed, have %d txs", len(worker.current.txs))
			}
		})
	}
}

// TestWorkerPacksSubLegacyBaseTxAfterAmsterdam checks that the packing loop does
// not stop at the flat 21,000 once EIP-2780 lowers the minimal transaction gas to
// 12,000: with 15,000 gas left in the block, a 15,000-gas call is still packed.
func TestWorkerPacksSubLegacyBaseTxAfterAmsterdam(t *testing.T) {
	key, err := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	if err != nil {
		t.Fatalf("failed to create test key: %v", err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey)
	chainConfig := &params.ChainConfig{
		ChainID:             big.NewInt(1338),
		HomesteadBlock:      new(big.Int),
		EIP150Block:         new(big.Int),
		EIP155Block:         new(big.Int),
		EIP158Block:         new(big.Int),
		ByzantiumBlock:      new(big.Int),
		ConstantinopleBlock: new(big.Int),
		PetersburgBlock:     new(big.Int),
		IstanbulBlock:       new(big.Int),
		BerlinBlock:         new(big.Int),
		LondonBlock:         new(big.Int),
		EIP1559Block:        new(big.Int),
		MergeBlock:          new(big.Int),
		ShanghaiBlock:       new(big.Int),
		CancunBlock:         new(big.Int),
		PragueBlock:         new(big.Int),
		OsakaBlock:          new(big.Int),
		AmsterdamBlock:      new(big.Int),
		Ethash:              new(params.EthashConfig),
	}
	genesis := &core.Genesis{
		Config:     chainConfig,
		Alloc:      types.GenesisAlloc{from: {Balance: big.NewInt(params.Ether)}},
		Difficulty: big.NewInt(1),
		GasLimit:   params.XDCGenesisGasLimit,
	}
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()

	parent := chain.GetBlockByNumber(0)
	if parent == nil {
		t.Fatal("expected genesis block")
	}
	// Room for one 21,000-gas transfer and one 15,000-gas call.
	header := &types.Header{
		ParentHash: parent.Hash(),
		Difficulty: big.NewInt(1),
		Number:     big.NewInt(1),
		Time:       parent.Time() + 1,
		GasLimit:   36_000,
		BaseFee:    new(big.Int),
	}
	worker := &worker{
		config:      &Config{GasCeil: params.XDCGenesisGasLimit, GasPrice: big.NewInt(1)},
		chainConfig: chainConfig,
		engine:      engine,
		chain:       chain,
	}
	if err := worker.makeCurrent(parent, header); err != nil {
		t.Fatalf("failed to create current work: %v", err)
	}

	signer := types.LatestSigner(chainConfig)
	transfer, err := types.SignTx(types.NewTransaction(0, common.HexToAddress("0x00000000000000000000000000000000000000aa"), big.NewInt(1),
		params.TxBaseCost2780+params.ColdAccountAccessAmsterdam+params.TxValueCost2780, big.NewInt(1), nil), signer, key)
	if err != nil {
		t.Fatalf("failed to sign transfer: %v", err)
	}
	call, err := types.SignTx(types.NewTransaction(1, common.HexToAddress("0x00000000000000000000000000000000000000bb"), new(big.Int),
		params.TxBaseCost2780+params.ColdAccountAccessAmsterdam, big.NewInt(1), nil), signer, key)
	if err != nil {
		t.Fatalf("failed to sign call: %v", err)
	}

	lazy := func(tx *types.Transaction) *txpool.LazyTransaction {
		fee := uint256.NewInt(1)
		return &txpool.LazyTransaction{Hash: tx.Hash(), Tx: tx, Time: time.Now(), GasFeeCap: fee, GasTipCap: fee, Gas: tx.Gas()}
	}
	txs, specialTxs := newTransactionsByPriceAndNonce(worker.current.signer, map[common.Address][]*txpool.LazyTransaction{
		from: {lazy(transfer), lazy(call)},
	}, nil, header.BaseFee)

	worker.current.commitTransactions(new(event.TypeMux), map[common.Address]*big.Int{}, txs, specialTxs, chain, &event.Feed{})
	if worker.current.tcount != 2 {
		t.Fatalf("packed %d transactions, want 2: 15,000 gas left must still fit a 15,000-gas call", worker.current.tcount)
	}
	if len(worker.current.txs) != 2 {
		t.Fatalf("committed %d transactions, want 2", len(worker.current.txs))
	}
}

// newGasPoolWorker builds the chain and Work shared by the packing-loop tests.
// Block 1 follows the genesis block with the given gas limit, Amsterdam is
// active, and one account holds the whole balance. configure, when set, adjusts
// the chain config before the chain is created.
func newGasPoolWorker(t *testing.T, gasLimit uint64, configure func(*params.ChainConfig)) (*core.BlockChain, *worker, *ecdsa.PrivateKey, common.Address) {
	t.Helper()

	key, err := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	if err != nil {
		t.Fatalf("failed to create test key: %v", err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey)
	chainConfig := &params.ChainConfig{
		ChainID:             big.NewInt(1338),
		HomesteadBlock:      new(big.Int),
		EIP150Block:         new(big.Int),
		EIP155Block:         new(big.Int),
		EIP158Block:         new(big.Int),
		ByzantiumBlock:      new(big.Int),
		ConstantinopleBlock: new(big.Int),
		PetersburgBlock:     new(big.Int),
		IstanbulBlock:       new(big.Int),
		BerlinBlock:         new(big.Int),
		LondonBlock:         new(big.Int),
		EIP1559Block:        new(big.Int),
		MergeBlock:          new(big.Int),
		ShanghaiBlock:       new(big.Int),
		CancunBlock:         new(big.Int),
		PragueBlock:         new(big.Int),
		OsakaBlock:          new(big.Int),
		AmsterdamBlock:      new(big.Int),
		Ethash:              new(params.EthashConfig),
	}
	if configure != nil {
		configure(chainConfig)
	}
	genesis := &core.Genesis{
		Config:     chainConfig,
		Alloc:      types.GenesisAlloc{from: {Balance: big.NewInt(params.Ether)}},
		Difficulty: big.NewInt(1),
		GasLimit:   params.XDCGenesisGasLimit,
	}
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	t.Cleanup(chain.Stop)

	parent := chain.GetBlockByNumber(0)
	if parent == nil {
		t.Fatal("expected genesis block")
	}
	header := &types.Header{
		ParentHash: parent.Hash(),
		Difficulty: big.NewInt(1),
		Number:     big.NewInt(1),
		Time:       parent.Time() + 1,
		GasLimit:   gasLimit,
		BaseFee:    new(big.Int),
	}
	worker := &worker{
		config:      &Config{GasCeil: params.XDCGenesisGasLimit, GasPrice: big.NewInt(1)},
		chainConfig: chainConfig,
		engine:      engine,
		chain:       chain,
	}
	if err := worker.makeCurrent(parent, header); err != nil {
		t.Fatalf("failed to create current work: %v", err)
	}
	return chain, worker, key, from
}

// TestWorkerSkipsTxBeyondAvailableGas checks that the packing loop drops a
// transaction whose gas limit exceeds the remaining headroom instead of
// handing it to ApplyTransaction. EIP-8037 reserves the whole gas limit in
// both dimensions, so the per-transaction check avoids an execution that is
// bound to fail the state-dimensional inclusion test.
func TestWorkerSkipsTxBeyondAvailableGas(t *testing.T) {
	// Room for the first 21,000-gas transfer; the intrinsic charge leaves less
	// than that for the second one.
	chain, worker, key, from := newGasPoolWorker(t, 34_000, nil)

	var logBuf bytes.Buffer
	prevLog := log.Root()
	glog := log.NewGlogHandler(log.NewTerminalHandlerWithLevel(&logBuf, log.LevelTrace, false))
	glog.Verbosity(log.LevelTrace)
	log.SetDefault(log.NewLogger(glog))
	defer log.SetDefault(prevLog)

	signer := types.LatestSigner(chain.Config())
	first, err := types.SignTx(types.NewTransaction(0, common.HexToAddress("0x00000000000000000000000000000000000000aa"), new(big.Int), 21_000, big.NewInt(1), nil), signer, key)
	if err != nil {
		t.Fatalf("failed to sign first transfer: %v", err)
	}
	second, err := types.SignTx(types.NewTransaction(1, common.HexToAddress("0x00000000000000000000000000000000000000bb"), new(big.Int), 21_000, big.NewInt(1), nil), signer, key)
	if err != nil {
		t.Fatalf("failed to sign second transfer: %v", err)
	}

	lazy := func(tx *types.Transaction) *txpool.LazyTransaction {
		fee := uint256.NewInt(1)
		return &txpool.LazyTransaction{Hash: tx.Hash(), Tx: tx, Time: time.Now(), GasFeeCap: fee, GasTipCap: fee, Gas: tx.Gas()}
	}
	txs, specialTxs := newTransactionsByPriceAndNonce(worker.current.signer, map[common.Address][]*txpool.LazyTransaction{
		from: {lazy(first), lazy(second)},
	}, nil, worker.current.header.BaseFee)

	worker.current.commitTransactions(new(event.TypeMux), map[common.Address]*big.Int{}, txs, specialTxs, chain, &event.Feed{})

	if worker.current.tcount != 1 {
		t.Fatalf("packed %d transactions, want 1: the second 21,000-gas transfer exceeds the remaining headroom", worker.current.tcount)
	}
	if len(worker.current.txs) != 1 {
		t.Fatalf("committed %d transactions, want 1", len(worker.current.txs))
	}
	// The skipped transaction must be dropped by the headroom check, not by a
	// failed ApplyTransaction.
	if !strings.Contains(logBuf.String(), "Not enough gas left for transaction") {
		t.Fatalf("packing loop did not report the headroom skip: %s", logBuf.String())
	}
	if strings.Contains(logBuf.String(), "Gas limit exceeded for current block") {
		t.Fatalf("skipped transaction reached ApplyTransaction: %s", logBuf.String())
	}
}

// TestWorkerKeepsNativeTxBeyondAvailableGas checks that the reservation
// prefilter leaves the XDC native routes alone after an earlier batch consumed
// the shared pending-state pool. A transaction to a system address executes
// without entering the EVM and consumes no gas, so the remaining headroom must
// not keep it out of the next batch.
func TestWorkerKeepsNativeTxBeyondAvailableGas(t *testing.T) {
	chain, worker, key, from := newGasPoolWorker(t, 34_000, func(config *params.ChainConfig) {
		// An XDC-shaped config is all-or-nothing: enabling the trading routes
		// requires the XDC fork blocks and the system contract addresses.
		config.TIPTRC21FeeBlock = new(big.Int)
		config.Gas50xBlock = new(big.Int)
		config.TIPXDCXBlock = new(big.Int)
		config.TRC21IssuerSMC = params.TestnetChainConfig.TRC21IssuerSMC
		config.XDCXListingSMC = params.TestnetChainConfig.XDCXListingSMC
		config.RelayerRegistrationSMC = params.TestnetChainConfig.RelayerRegistrationSMC
		config.LendingRegistrationSMC = params.TestnetChainConfig.LendingRegistrationSMC
	})
	signer := types.LatestSigner(chain.Config())
	// The transfer's 200-byte calldata raises its floor data cost above 22,000 gas,
	// so the shared pool is left below TxBaseCost2780 after the first batch.
	transfer, err := types.SignTx(
		types.NewTransaction(0, common.Address{0x00}, big.NewInt(0), 30_000, big.NewInt(1), make([]byte, 200)),
		signer, key)
	if err != nil {
		t.Fatalf("failed to sign the transfer: %v", err)
	}
	nativeKey, err := crypto.HexToECDSA("8f2a55949011f2f6d5d3c6e2f4f4cbb3a3f6b8a0d7f4c1a3c8c0f0f9e8d7c6b5")
	if err != nil {
		t.Fatalf("failed to create the native sender key: %v", err)
	}
	nativeFrom := crypto.PubkeyToAddress(nativeKey.PublicKey)
	worker.current.state.AddBalance(nativeFrom, big.NewInt(params.Ether), tracing.BalanceChangeUnspecified)
	native, err := types.SignTx(
		types.NewTransaction(0, common.TradingStateAddrBinary, new(big.Int), 100_000, big.NewInt(1), nil),
		signer, nativeKey)
	if err != nil {
		t.Fatalf("failed to sign native transaction: %v", err)
	}
	// The EVM transaction is priced above the native one, so it is the heap head
	// in the second batch. It cannot fit the remaining headroom and must be
	// popped without hiding the native route from another sender.
	evm, err := types.SignTx(
		types.NewTransaction(1, common.Address{0x00}, big.NewInt(0), 21_000, big.NewInt(100_000_000_000), nil),
		signer, key)
	if err != nil {
		t.Fatalf("failed to sign the unaffordable transaction: %v", err)
	}
	lazy := func(tx *types.Transaction, price int64) *txpool.LazyTransaction {
		fee := uint256.NewInt(uint64(price))
		return &txpool.LazyTransaction{Hash: tx.Hash(), Tx: tx, Time: time.Now(), GasFeeCap: fee, GasTipCap: fee, Gas: tx.Gas()}
	}
	// First batch: only the transfer, which leaves the shared pool below minTxGas.
	txs, specialTxs := newTransactionsByPriceAndNonce(worker.current.signer, map[common.Address][]*txpool.LazyTransaction{
		from: {lazy(transfer, 1)},
	}, nil, worker.current.header.BaseFee)
	worker.current.commitTransactions(new(event.TypeMux), map[common.Address]*big.Int{}, txs, specialTxs, chain, &event.Feed{})
	if worker.current.tcount != 1 {
		t.Fatalf("packed %d transactions in the first batch, want 1", worker.current.tcount)
	}
	if available := worker.current.gasPool.Available(true); available >= params.TxBaseCost2780 {
		t.Fatalf("precondition: pool headroom = %d, want below %d", available, params.TxBaseCost2780)
	}
	// Second batch: the EVM transaction is first and unaffordable; the loop must
	// skip its account and still include the native route from the other sender.
	txs, specialTxs = newTransactionsByPriceAndNonce(worker.current.signer, map[common.Address][]*txpool.LazyTransaction{
		from:       {lazy(evm, 100_000_000_000)},
		nativeFrom: {lazy(native, 1)},
	}, nil, worker.current.header.BaseFee)
	if head := txs.Peek(); head == nil || head.Hash != evm.Hash() {
		t.Fatalf("precondition: the unaffordable EVM transaction is not the heap head")
	}
	worker.current.commitTransactions(new(event.TypeMux), map[common.Address]*big.Int{}, txs, specialTxs, chain, &event.Feed{})

	if worker.current.tcount != 2 {
		t.Fatalf("packed %d transactions, want 2: the native route consumes no gas", worker.current.tcount)
	}
	if len(worker.current.txs) != 2 || worker.current.txs[1].Hash() != native.Hash() {
		t.Fatalf("committed %d transactions, want the transfer followed by %s", len(worker.current.txs), native.Hash())
	}
	for _, tx := range worker.current.txs {
		if tx.Hash() == evm.Hash() {
			t.Fatal("the unaffordable EVM transaction was included")
		}
	}
	if got := worker.current.header.GasUsed; got == 0 || got >= 34_000 {
		t.Fatalf("block gas used = %d, want the transfer's gas only", got)
	}
}

// TestWorkerSkipsStaleNonceBeforeGas checks that a pending replacement for an
// already-consumed nonce does not hide the account's next transaction when its
// gas limit exceeds the remaining headroom: the nonce is settled first, so the
// stale entry is shifted past instead of dropping the account with a Pop.
func TestWorkerSkipsStaleNonceBeforeGas(t *testing.T) {
	chain, worker, key, from := newGasPoolWorker(t, 34_000, nil)

	signer := types.LatestSigner(chain.Config())
	stale, err := types.SignTx(types.NewTransaction(0, common.HexToAddress("0x00000000000000000000000000000000000000aa"), new(big.Int), 50_000, big.NewInt(1), nil), signer, key)
	if err != nil {
		t.Fatalf("failed to sign the stale replacement: %v", err)
	}
	next, err := types.SignTx(types.NewTransaction(1, common.HexToAddress("0x00000000000000000000000000000000000000bb"), new(big.Int), 21_000, big.NewInt(1), nil), signer, key)
	if err != nil {
		t.Fatalf("failed to sign the next transaction: %v", err)
	}
	// The pool still holds nonce 0 while the state already moved to nonce 1.
	worker.current.state.SetNonce(from, 1, tracing.NonceChangeEoACall)

	lazy := func(tx *types.Transaction) *txpool.LazyTransaction {
		fee := uint256.NewInt(1)
		return &txpool.LazyTransaction{Hash: tx.Hash(), Tx: tx, Time: time.Now(), GasFeeCap: fee, GasTipCap: fee, Gas: tx.Gas()}
	}
	txs, specialTxs := newTransactionsByPriceAndNonce(worker.current.signer, map[common.Address][]*txpool.LazyTransaction{
		from: {lazy(stale), lazy(next)},
	}, nil, worker.current.header.BaseFee)

	worker.current.commitTransactions(new(event.TypeMux), map[common.Address]*big.Int{}, txs, specialTxs, chain, &event.Feed{})

	if worker.current.tcount != 1 {
		t.Fatalf("packed %d transactions, want 1: nonce 1 fits the headroom", worker.current.tcount)
	}
	if len(worker.current.txs) != 1 || worker.current.txs[0].Hash() != next.Hash() {
		t.Fatalf("committed %d transactions, want only %s", len(worker.current.txs), next.Hash())
	}
}

// TestWorkerCheckPreCommitXDPoSMismatch tests worker check pre commit xd po s mismatch.
func TestWorkerCheckPreCommitXDPoSMismatch(t *testing.T) {
	config := &params.ChainConfig{
		ChainID:                big.NewInt(1),
		HomesteadBlock:         big.NewInt(0),
		EIP150Block:            big.NewInt(0),
		EIP155Block:            big.NewInt(0),
		EIP158Block:            big.NewInt(0),
		ByzantiumBlock:         big.NewInt(0),
		TIPTRC21FeeBlock:       big.NewInt(0),
		Gas50xBlock:            big.NewInt(0),
		TRC21IssuerSMC:         params.TestnetChainConfig.TRC21IssuerSMC,
		XDCXListingSMC:         params.TestnetChainConfig.XDCXListingSMC,
		RelayerRegistrationSMC: params.TestnetChainConfig.RelayerRegistrationSMC,
		LendingRegistrationSMC: params.TestnetChainConfig.LendingRegistrationSMC,
		XDPoS: &params.XDPoSConfig{
			Epoch:                900,
			Gap:                  450,
			FoundationWalletAddr: common.HexToAddress("0x0000000000000000000000000000000000000068"),
			MaxMasternodesV2:     1, // required to avoid missing fork switch error
			V2: &params.V2{
				SwitchBlock:   big.NewInt(0),
				CurrentConfig: &params.V2Config{MinePeriod: 2, TimeoutPeriod: 10, ExpTimeoutConfig: params.ExpTimeoutConfig{Base: 1}},
				AllConfigs: map[uint64]*params.V2Config{
					0: {MinePeriod: 2, TimeoutPeriod: 10, ExpTimeoutConfig: params.ExpTimeoutConfig{Base: 1}},
				},
			},
		},
	}
	signer := common.HexToAddress("0x0000000000000000000000000000000000000001")
	extraData := make([]byte, 0, utils.ExtraVanity+common.AddressLength+utils.ExtraSeal)
	extraData = append(extraData, make([]byte, utils.ExtraVanity)...)
	extraData = append(extraData, signer.Bytes()...)
	extraData = append(extraData, make([]byte, utils.ExtraSeal)...)
	genesis := &core.Genesis{
		Config:     config,
		GasLimit:   params.XDCGenesisGasLimit,
		Difficulty: big.NewInt(1),
		Alloc:      types.GenesisAlloc{},
		ExtraData:  extraData,
	}
	db := rawdb.NewMemoryDatabase()
	if _, err := genesis.Commit(db); err != nil {
		t.Fatalf("failed to commit genesis: %v", err)
	}
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(db, nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()

	worker := &worker{
		chainConfig: config,
		engine:      engine,
		chain:       chain,
		announceTxs: true,
	}

	parent, shouldReturn := worker.checkPreCommitWithLock()
	if parent == nil {
		t.Fatal("expected parent block, got nil")
	}
	if !shouldReturn {
		t.Fatal("expected checkPreCommitWithLock to skip when XDPoS config is enabled but engine is not XDPoS")
	}
	if parent.Number().Sign() != 0 {
		t.Fatalf("expected genesis parent, got number %v", parent.Number())
	}
}

// TestWorkerSetGasTipValidation tests worker set gas tip validation.
func TestWorkerSetGasTipValidation(t *testing.T) {
	w := &worker{tip: uint256.NewInt(1)}
	old := new(uint256.Int).Set(w.tip)

	tests := []struct {
		name string
		tip  *big.Int
	}{
		{name: "nil", tip: nil},
		{name: "negative", tip: big.NewInt(-1)},
		{name: "too high", tip: new(big.Int).Add(maxGasTip, big.NewInt(1))},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := w.setGasTip(tc.tip); err == nil {
				t.Fatalf("expected error for %s tip", tc.name)
			}
			if w.tip.Cmp(old) != 0 {
				t.Fatalf("tip changed on invalid input: have %v want %v", w.tip, old)
			}
		})
	}
}

// TestWorkerSetGasTipCopiesValue tests worker set gas tip copies value.
func TestWorkerSetGasTipCopiesValue(t *testing.T) {
	w := &worker{}
	input := big.NewInt(2 * params.GWei)

	if err := w.setGasTip(input); err != nil {
		t.Fatalf("setGasTip failed: %v", err)
	}
	if w.tip == nil {
		t.Fatal("worker tip was not set")
	}

	input.Add(input, big.NewInt(1))
	if w.tip.Cmp(uint256.NewInt(2*params.GWei)) != 0 {
		t.Fatalf("worker tip mutated via input pointer: have %v", w.tip)
	}
}

// TestPendingMinTipForHeaderWithoutBaseFee tests pending min tip for header without base fee.
func TestPendingMinTipForHeaderWithoutBaseFee(t *testing.T) {
	minGasPrice := uint256.NewInt(12_500_000_000)
	got := pendingMinTipForHeader(minGasPrice, nil)

	if got.Cmp(minGasPrice) != 0 {
		t.Fatalf("unexpected min tip without baseFee: have %v want %v", got, minGasPrice)
	}
}

// TestPendingMinTipForHeaderBaseFeeEqualsMinGasPrice tests pending min tip for header base fee equals min gas price.
func TestPendingMinTipForHeaderBaseFeeEqualsMinGasPrice(t *testing.T) {
	minGasPrice := uint256.NewInt(12_500_000_000)
	baseFee := uint256.NewInt(12_500_000_000)

	got := pendingMinTipForHeader(minGasPrice, baseFee)
	want := uint256.NewInt(0)

	if got.Cmp(want) != 0 {
		t.Fatalf("unexpected min tip when baseFee equals min gas price: have %v want %v", got, want)
	}
}

// TestPendingMinTipForHeaderSubtractsBaseFee tests pending min tip for header subtracts base fee.
func TestPendingMinTipForHeaderSubtractsBaseFee(t *testing.T) {
	minGasPrice := uint256.NewInt(12_500_000_001)
	baseFee := uint256.NewInt(12_500_000_000)

	got := pendingMinTipForHeader(minGasPrice, baseFee)
	want := uint256.NewInt(1)

	if got.Cmp(want) != 0 {
		t.Fatalf("unexpected min tip after baseFee subtraction: have %v want %v", got, want)
	}
}

// TestPendingFilterForHeaderBaseFeeBoundary tests pending filter for header base fee boundary.
func TestPendingFilterForHeaderBaseFeeBoundary(t *testing.T) {
	header := &types.Header{
		Number:  big.NewInt(1),
		BaseFee: big.NewInt(12_500_000_000),
	}
	minGasPrice := uint256.NewInt(12_500_000_000)

	filter := pendingFilterForHeader(minGasPrice, header, &params.ChainConfig{})

	if filter.MinTip == nil || filter.MinTip.Cmp(uint256.NewInt(0)) != 0 {
		t.Fatalf("unexpected min tip at boundary: have %v want 0", filter.MinTip)
	}
	if filter.BaseFee == nil || filter.BaseFee.Cmp(uint256.MustFromBig(header.BaseFee)) != 0 {
		t.Fatalf("unexpected base fee in filter: have %v want %v", filter.BaseFee, header.BaseFee)
	}
}

// TestPendingFilterForHeaderWithoutBaseFee tests pending filter for header without base fee.
func TestPendingFilterForHeaderWithoutBaseFee(t *testing.T) {
	header := &types.Header{
		Number: big.NewInt(1),
	}
	minGasPrice := uint256.NewInt(12_500_000_000)

	filter := pendingFilterForHeader(minGasPrice, header, &params.ChainConfig{})

	if filter.MinTip == nil || filter.MinTip.Cmp(minGasPrice) != 0 {
		t.Fatalf("unexpected min tip without baseFee: have %v want %v", filter.MinTip, minGasPrice)
	}
	if filter.BaseFee != nil {
		t.Fatalf("expected nil base fee in filter, have %v", filter.BaseFee)
	}
}

// TestPendingFilterForHeaderGasLimitCapPreOsaka tests pending filter for header gas limit cap pre osaka.
func TestPendingFilterForHeaderGasLimitCapPreOsaka(t *testing.T) {
	header := &types.Header{
		Number:  big.NewInt(1),
		BaseFee: big.NewInt(12_500_000_000),
	}
	minGasPrice := uint256.NewInt(12_500_000_000)
	// With default chain config (Osaka not activated), GasLimitCap should remain zero.
	filter := pendingFilterForHeader(minGasPrice, header, &params.ChainConfig{})
	if filter.GasLimitCap != 0 {
		t.Fatalf("unexpected gas limit cap before Osaka activation: have %v want %v", filter.GasLimitCap, 0)
	}
}

// TestPendingFilterForHeaderGasLimitCapOsaka tests pending filter for header gas limit cap osaka.
func TestPendingFilterForHeaderGasLimitCapOsaka(t *testing.T) {
	header := &types.Header{
		Number:  big.NewInt(1),
		BaseFee: big.NewInt(12_500_000_000),
	}
	minGasPrice := uint256.NewInt(12_500_000_000)
	// Activate Osaka at block 1 so that this header is considered Osaka.
	cfg := &params.ChainConfig{
		OsakaBlock: big.NewInt(1),
	}
	filter := pendingFilterForHeader(minGasPrice, header, cfg)
	if filter.GasLimitCap != params.MaxTxGas {
		t.Fatalf("unexpected gas limit cap after Osaka activation: have %v want %v", filter.GasLimitCap, params.MaxTxGas)
	}
}

// TestPendingFilterForHeaderGasLimitCapAmsterdam tests pending filter for
// header gas limit cap amsterdam.
func TestPendingFilterForHeaderGasLimitCapAmsterdam(t *testing.T) {
	header := &types.Header{
		Number:  big.NewInt(1),
		BaseFee: big.NewInt(12_500_000_000),
	}
	minGasPrice := uint256.NewInt(12_500_000_000)
	// Amsterdam raises the cap to the EIP-8037 total, so no EIP-7825 cap is
	// applied once it activates.
	cfg := &params.ChainConfig{
		OsakaBlock:     big.NewInt(1),
		AmsterdamBlock: big.NewInt(1),
	}
	filter := pendingFilterForHeader(minGasPrice, header, cfg)
	if filter.GasLimitCap != 0 {
		t.Fatalf("unexpected gas limit cap after Amsterdam activation: have %v want %v", filter.GasLimitCap, 0)
	}
}

// TestPendingFilterForHeaderTxPoolBoundarySelection tests pending filter for header tx pool boundary selection.
func TestPendingFilterForHeaderTxPoolBoundarySelection(t *testing.T) {
	key, err := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	if err != nil {
		t.Fatalf("failed to create test key: %v", err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey)
	to := common.HexToAddress("0x0000000000000000000000000000000000000001")

	chainConfig := params.MergedTestChainConfig
	baseFee := big.NewInt(params.InitialBaseFee)
	genesis := &core.Genesis{
		Config: chainConfig,
		Alloc: types.GenesisAlloc{
			from: {Balance: big.NewInt(1_000_000_000_000_000_000)},
		},
		Difficulty: common.Big0,
		BaseFee:    new(big.Int).Set(baseFee),
	}

	db := rawdb.NewMemoryDatabase()
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(db, nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()

	legacyCfg := legacypool.DefaultConfig
	legacyCfg.Journal = ""
	legacyPool := legacypool.New(legacyCfg, chain)
	txPool, err := txpool.New(legacyCfg.PriceLimit, chain, []txpool.SubPool{legacyPool})
	if err != nil {
		t.Fatalf("failed to create txpool: %v", err)
	}
	defer func() {
		if err := txPool.Close(); err != nil {
			t.Errorf("failed to close txpool: %v", err)
		}
	}()

	signer := types.LatestSignerForChainID(chainConfig.ChainID)
	legacyTx := mustSignLegacyTx(t, key, signer, 0, new(big.Int).Set(baseFee), to)
	dynamicTx := mustSignDynamicBoundaryTx(t, key, signer, chainConfig.ChainID, 1, new(big.Int).Set(baseFee), to)

	errs := txPool.Add([]*types.Transaction{legacyTx, dynamicTx}, true)
	for i, addErr := range errs {
		if addErr != nil {
			t.Fatalf("failed to add tx %d: %v", i, addErr)
		}
	}

	pendingAll, _ := txPool.ContentFrom(from)
	if len(pendingAll) != 2 {
		t.Fatalf("unexpected pending tx count after add: have %d want 2", len(pendingAll))
	}

	header := &types.Header{Number: big.NewInt(1), BaseFee: new(big.Int).Set(baseFee)}
	minGasPrice := uint256.MustFromBig(baseFee)

	filter := pendingFilterForHeader(minGasPrice, header, chainConfig)
	selected := txPool.Pending(filter)
	if got := len(selected[from]); got != 2 {
		t.Fatalf("boundary txs should be selected with derived min tip: have %d want 2", got)
	}

	// This mirrors the pre-fix behavior (MinTip=minGasPrice with baseFee present),
	// which over-filters boundary-valid transactions.
	legacyBehaviorFilter := txpool.PendingFilter{MinTip: minGasPrice, BaseFee: uint256.MustFromBig(baseFee)}
	legacySelected := txPool.Pending(legacyBehaviorFilter)
	if got := len(legacySelected[from]); got != 0 {
		t.Fatalf("pre-fix filter unexpectedly selected boundary txs: have %d want 0", got)
	}
}

func mustSignLegacyTx(t *testing.T, key *ecdsa.PrivateKey, signer types.Signer, nonce uint64, gasPrice *big.Int, to common.Address) *types.Transaction {
	t.Helper()
	tx := types.NewTransaction(nonce, to, big.NewInt(1), params.TxGas, gasPrice, nil)
	signed, err := types.SignTx(tx, signer, key)
	if err != nil {
		t.Fatalf("failed to sign legacy tx: %v", err)
	}
	return signed
}

// TestWorkerCheckPreCommitReproposesAfterRoundAdvances covers the timeout recovery
// path: a round that collects no quorum cert leaves the quorum block as the parent,
// so the worker has to build another block on it once the engine moves to a later
// round. The parent memory must still hold the line within a single round.
func TestWorkerCheckPreCommitReproposesAfterRoundAdvances(t *testing.T) {
	config := params.TestXDPoSMockChainConfig
	extraData := make([]byte, 0, utils.ExtraVanity+common.AddressLength+utils.ExtraSeal)
	extraData = append(extraData, make([]byte, utils.ExtraVanity)...)
	extraData = append(extraData, common.HexToAddress("0x0000000000000000000000000000000000000001").Bytes()...)
	extraData = append(extraData, make([]byte, utils.ExtraSeal)...)
	genesis := &core.Genesis{
		Config:     config,
		GasLimit:   params.XDCGenesisGasLimit,
		Difficulty: big.NewInt(1),
		Alloc:      types.GenesisAlloc{},
		ExtraData:  extraData,
	}
	db := rawdb.NewMemoryDatabase()
	if _, err := genesis.Commit(db); err != nil {
		t.Fatalf("failed to commit genesis: %v", err)
	}
	engine := XDPoS.NewFaker(db, nil)
	if engine == nil {
		t.Fatal("failed to create the XDPoS faker engine")
	}
	chain, err := core.NewBlockChain(db, nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()

	parent := chain.GetBlockByNumber(0)
	if parent == nil {
		t.Fatal("expected genesis block")
	}

	const builtRound = types.Round(5)
	engine.EngineV2.SetNewRoundFaker(chain, builtRound, false)
	worker := &worker{
		chainConfig:           config,
		engine:                engine,
		chain:                 chain,
		announceTxs:           true,
		lastParentBlockCommit: parent.Hash().Hex(),
		lastParentBlockRound:  builtRound,
	}

	if _, shouldReturn := worker.checkPreCommitWithLock(); !shouldReturn {
		t.Fatal("expected the worker to skip a parent it already committed for in the current round")
	}

	engine.EngineV2.SetNewRoundFaker(chain, builtRound+1, false)
	gotParent, shouldReturn := worker.checkPreCommitWithLock()
	if shouldReturn {
		t.Fatal("expected the worker to build again on the same parent once the round advanced")
	}
	if gotParent.Hash() != parent.Hash() {
		t.Fatalf("expected parent %s, got %s", parent.Hash(), gotParent.Hash())
	}

	worker.lastParentBlockCommit = common.HexToHash("0xdead").Hex()
	if _, shouldReturn := worker.checkPreCommitWithLock(); shouldReturn {
		t.Fatal("expected the worker to build on a parent it has not committed for")
	}
}

// TestCommittedRoundFromHeader verifies the round recorded for a committed work
// comes from the header the block carries, and that headers without a v2 extra
// field (XDPoS v1 or non-XDPoS) report round 0.
func TestCommittedRoundFromHeader(t *testing.T) {
	v2Extra, err := (&types.ExtraFields_v2{
		Round: 42,
		QuorumCert: &types.QuorumCert{
			ProposedBlockInfo: &types.BlockInfo{Hash: common.HexToHash("0xbeef"), Round: 41, Number: big.NewInt(7)},
			Signatures:        []types.Signature{},
			GapNumber:         0,
		},
	}).EncodeToBytes()
	if err != nil {
		t.Fatalf("failed to encode v2 extra: %v", err)
	}
	if round := committedRound(&types.Header{Extra: v2Extra}); round != 42 {
		t.Fatalf("expected round 42 from a v2 header, got %d", round)
	}

	v1Extra := make([]byte, 0, utils.ExtraVanity+common.AddressLength+utils.ExtraSeal)
	v1Extra = append(v1Extra, make([]byte, utils.ExtraVanity)...)
	v1Extra = append(v1Extra, common.Address{}.Bytes()...)
	v1Extra = append(v1Extra, make([]byte, utils.ExtraSeal)...)
	if round := committedRound(&types.Header{Extra: v1Extra}); round != 0 {
		t.Fatalf("expected round 0 from a v1 header, got %d", round)
	}
	if round := committedRound(&types.Header{}); round != 0 {
		t.Fatalf("expected round 0 from a header without extra data, got %d", round)
	}
}

func mustSignDynamicBoundaryTx(t *testing.T, key *ecdsa.PrivateKey, signer types.Signer, chainID *big.Int, nonce uint64, baseFee *big.Int, to common.Address) *types.Transaction {
	t.Helper()
	tx := types.NewTx(&types.DynamicFeeTx{
		ChainID:   new(big.Int).Set(chainID),
		Nonce:     nonce,
		GasTipCap: big.NewInt(params.GWei),
		GasFeeCap: new(big.Int).Set(baseFee),
		Gas:       params.TxGas,
		To:        &to,
		Value:     big.NewInt(1),
	})
	signed, err := types.SignTx(tx, signer, key)
	if err != nil {
		t.Fatalf("failed to sign dynamic fee tx: %v", err)
	}
	return signed
}

// TestWorkerCommitTransactionsKeepsCumulativeGas checks that the gas pool lives
// for the lifetime of the Work: the pending-state update calls
// commitTransactions once per transaction batch, and the header gas usage and
// the receipt cumulative gas must keep accumulating across batches instead of
// restarting from the last batch.
func TestWorkerCommitTransactionsKeepsCumulativeGas(t *testing.T) {
	key, err := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	if err != nil {
		t.Fatalf("failed to create test key: %v", err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey)
	to := common.HexToAddress("0x00000000000000000000000000000000000000aa")
	chainConfig := &params.ChainConfig{
		ChainID:        big.NewInt(1338),
		HomesteadBlock: new(big.Int),
		Ethash:         new(params.EthashConfig),
	}
	genesis := &core.Genesis{
		Config: chainConfig,
		Alloc: types.GenesisAlloc{
			from: {Balance: big.NewInt(params.Ether)},
			to:   {Balance: big.NewInt(0)},
		},
		Difficulty: big.NewInt(1),
		GasLimit:   params.XDCGenesisGasLimit,
	}
	db := rawdb.NewMemoryDatabase()
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(db, nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()

	parent := chain.GetBlockByNumber(0)
	if parent == nil {
		t.Fatal("expected genesis block")
	}
	header := &types.Header{
		ParentHash: parent.Hash(),
		Difficulty: big.NewInt(1),
		Number:     big.NewInt(1),
		Time:       parent.Time() + 1,
		GasLimit:   params.XDCGenesisGasLimit,
		Extra:      []byte{},
		Validators: []byte{},
		Validator:  []byte{},
		Penalties:  []byte{},
	}
	worker := &worker{
		config:      &Config{GasCeil: params.XDCGenesisGasLimit, GasPrice: big.NewInt(1)},
		chainConfig: chainConfig,
		engine:      engine,
		mux:         new(event.TypeMux),
		chain:       chain,
	}
	if err := worker.makeCurrent(parent, header); err != nil {
		t.Fatalf("failed to create current work: %v", err)
	}
	// Submit one transaction per batch, as the pending-state update does.
	for nonce := uint64(0); nonce < 2; nonce++ {
		tx, err := types.SignTx(types.NewTransaction(nonce, to, big.NewInt(1), params.TxGas, big.NewInt(1), nil), types.HomesteadSigner{}, key)
		if err != nil {
			t.Fatalf("failed to sign tx %d: %v", nonce, err)
		}
		worker.current.commitTransactions(worker.mux, map[common.Address]*big.Int{}, nil, types.Transactions{tx}, chain, &event.Feed{})
		want := (nonce + 1) * params.TxGas
		if got := worker.current.header.GasUsed; got != want {
			t.Fatalf("header gas used after batch %d: have %d, want %d", nonce+1, got, want)
		}
		receipt := worker.current.receipts[len(worker.current.receipts)-1]
		if receipt.CumulativeGasUsed != want {
			t.Fatalf("receipt cumulative gas after batch %d: have %d, want %d", nonce+1, receipt.CumulativeGasUsed, want)
		}
	}
}

// TestWorkerPacksSignTransactionWithoutGas checks that a sign transaction is
// packed even when the pool holds less gas than the transaction declares. The
// sign route finalises the pending state and bumps the nonce without entering
// the EVM, so it takes no gas from the pool; only the EVM route has to fit.
func TestWorkerPacksSignTransactionWithoutGas(t *testing.T) {
	key, err := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	if err != nil {
		t.Fatalf("failed to create test key: %v", err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey)
	// The full fork sequence is required by the config check. Amsterdam is left out
	// so the minimal transaction gas is the legacy one.
	chainConfig := params.TestChainConfig.Clone()
	chainConfig.AmsterdamBlock = nil
	genesis := &core.Genesis{
		Config: chainConfig,
		Alloc: types.GenesisAlloc{
			from: {Balance: big.NewInt(params.Ether)},
		},
		Difficulty: big.NewInt(1),
		GasLimit:   params.XDCGenesisGasLimit,
	}
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()

	parent := chain.GetBlockByNumber(0)
	if parent == nil {
		t.Fatal("expected genesis block")
	}
	header := &types.Header{
		ParentHash: parent.Hash(),
		Difficulty: big.NewInt(1),
		Number:     big.NewInt(1),
		Time:       parent.Time() + 1,
		GasLimit:   params.XDCGenesisGasLimit,
		BaseFee:    new(big.Int),
	}
	worker := &worker{
		config:      &Config{GasCeil: params.XDCGenesisGasLimit, GasPrice: big.NewInt(1)},
		chainConfig: chainConfig,
		engine:      engine,
		mux:         new(event.TypeMux),
		chain:       chain,
	}
	if err := worker.makeCurrent(parent, header); err != nil {
		t.Fatalf("failed to create current work: %v", err)
	}
	// Less than the minimum a transaction needs, so the guard rejects an EVM
	// transaction before execution.
	worker.current.gasPool = core.NewGasPool(params.TxGas - 1)

	// The block-signers payload carries the signed block number in data[4:36].
	data := make([]byte, 68)
	tx, err := types.SignTx(types.NewTransaction(0, common.BlockSignersBinary, big.NewInt(0), 200000, big.NewInt(0), data), types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign the transaction: %v", err)
	}
	worker.current.commitTransactions(new(event.TypeMux), map[common.Address]*big.Int{}, nil, types.Transactions{tx}, chain, &event.Feed{})
	if worker.current.tcount != 1 {
		t.Fatalf("packed %d transactions, want 1: the sign route takes no gas", worker.current.tcount)
	}
	if len(worker.current.txs) != 1 || worker.current.txs[0].Hash() != tx.Hash() {
		t.Fatalf("committed transactions = %v, want the sign transaction", worker.current.txs)
	}
	if got := worker.current.header.GasUsed; got != 0 {
		t.Fatalf("header gas used = %d, want 0", got)
	}
	if got := worker.current.receipts[0].GasUsed; got != 0 {
		t.Fatalf("receipt gas used = %d, want 0", got)
	}
}

// TestWorkerPacksEmptyTransactionWithoutGas checks that an empty-route
// transaction is packed even when the pool holds less gas than the minimum. The
// route finalises the pending state without entering the EVM, so it takes no gas
// from the pool; only the EVM route has to fit.
func TestWorkerPacksEmptyTransactionWithoutGas(t *testing.T) {
	key, err := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	if err != nil {
		t.Fatalf("failed to create test key: %v", err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey)
	// The full fork sequence is required by the config check. Amsterdam is left out
	// so the minimal transaction gas is the legacy one.
	chainConfig := params.TestChainConfig.Clone()
	chainConfig.AmsterdamBlock = nil
	genesis := &core.Genesis{
		Config: chainConfig,
		Alloc: types.GenesisAlloc{
			from: {Balance: big.NewInt(params.Ether)},
		},
		Difficulty: big.NewInt(1),
		GasLimit:   params.XDCGenesisGasLimit,
	}
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()

	parent := chain.GetBlockByNumber(0)
	if parent == nil {
		t.Fatal("expected genesis block")
	}
	header := &types.Header{
		ParentHash: parent.Hash(),
		Difficulty: big.NewInt(1),
		Number:     big.NewInt(1),
		Time:       parent.Time() + 1,
		GasLimit:   params.XDCGenesisGasLimit,
		BaseFee:    new(big.Int),
	}
	worker := &worker{
		config:      &Config{GasCeil: params.XDCGenesisGasLimit, GasPrice: big.NewInt(1)},
		chainConfig: chainConfig,
		engine:      engine,
		mux:         new(event.TypeMux),
		chain:       chain,
	}
	if err := worker.makeCurrent(parent, header); err != nil {
		t.Fatalf("failed to create current work: %v", err)
	}
	// Less than the minimum a transaction needs, so the guard would reject an EVM
	// transaction before execution.
	worker.current.gasPool = core.NewGasPool(params.TxGas - 1)

	tx, err := types.SignTx(types.NewTransaction(0, common.TradingStateAddrBinary, big.NewInt(0), 200000, big.NewInt(0), nil), types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign the transaction: %v", err)
	}
	lazy := &txpool.LazyTransaction{Hash: tx.Hash(), Tx: tx, Time: time.Now(), GasFeeCap: uint256.NewInt(1), GasTipCap: uint256.NewInt(1), Gas: tx.Gas()}
	txs, specialTxs := newTransactionsByPriceAndNonce(worker.current.signer, map[common.Address][]*txpool.LazyTransaction{
		from: {lazy},
	}, nil, header.BaseFee)
	if len(specialTxs) != 0 {
		t.Fatalf("empty-route transaction was classified as special: %v", specialTxs)
	}
	worker.current.commitTransactions(new(event.TypeMux), map[common.Address]*big.Int{}, txs, specialTxs, chain, &event.Feed{})
	if worker.current.tcount != 1 {
		t.Fatalf("packed %d transactions, want 1: the empty route takes no gas", worker.current.tcount)
	}
	if len(worker.current.txs) != 1 || worker.current.txs[0].Hash() != tx.Hash() {
		t.Fatalf("committed transactions = %v, want the empty-route transaction", worker.current.txs)
	}
	if got := worker.current.header.GasUsed; got != 0 {
		t.Fatalf("header gas used = %d, want 0", got)
	}
	if got := len(worker.current.receipts[0].Logs); got != 1 {
		t.Fatalf("synthetic log count = %d, want 1", got)
	}
}

// TestWorkerPacksSignTransactionAfterSkippedSpecial checks that an unaffordable
// special transaction is skipped instead of ending the batch: the sign
// transaction after it takes no pool gas and must still be packed.
func TestWorkerPacksSignTransactionAfterSkippedSpecial(t *testing.T) {
	key, err := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	if err != nil {
		t.Fatalf("failed to create test key: %v", err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey)
	// The full fork sequence is required by the config check. Amsterdam is left out
	// so the minimal transaction gas is the legacy one.
	chainConfig := params.TestChainConfig.Clone()
	chainConfig.AmsterdamBlock = nil
	genesis := &core.Genesis{
		Config:     chainConfig,
		Alloc:      types.GenesisAlloc{from: {Balance: big.NewInt(params.Ether)}},
		Difficulty: big.NewInt(1),
		GasLimit:   params.XDCGenesisGasLimit,
	}
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()

	parent := chain.GetBlockByNumber(0)
	if parent == nil {
		t.Fatal("expected genesis block")
	}
	header := &types.Header{
		ParentHash: parent.Hash(),
		Difficulty: big.NewInt(1),
		Number:     big.NewInt(1),
		Time:       parent.Time() + 1,
		GasLimit:   params.XDCGenesisGasLimit,
		BaseFee:    new(big.Int),
	}
	worker := &worker{
		config:      &Config{GasCeil: params.XDCGenesisGasLimit, GasPrice: big.NewInt(1)},
		chainConfig: chainConfig,
		engine:      engine,
		mux:         new(event.TypeMux),
		chain:       chain,
	}
	if err := worker.makeCurrent(parent, header); err != nil {
		t.Fatalf("failed to create current work: %v", err)
	}
	worker.current.gasPool = core.NewGasPool(params.TxGas - 1)

	// A gas-consuming special transaction first, then a sign transaction. The
	// guard skips the first and must keep looking for the second.
	randomize, err := types.SignTx(types.NewTransaction(0, common.RandomizeSMCBinary, big.NewInt(0), 200000, big.NewInt(0), nil), types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign the randomize transaction: %v", err)
	}
	data := make([]byte, 68)
	sign, err := types.SignTx(types.NewTransaction(0, common.BlockSignersBinary, big.NewInt(0), 200000, big.NewInt(0), data), types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatalf("failed to sign the sign transaction: %v", err)
	}
	worker.current.commitTransactions(new(event.TypeMux), map[common.Address]*big.Int{}, nil, types.Transactions{randomize, sign}, chain, &event.Feed{})
	if worker.current.tcount != 1 {
		t.Fatalf("packed %d transactions, want 1: skipping the randomize transaction must not end the batch", worker.current.tcount)
	}
	if len(worker.current.txs) != 1 || worker.current.txs[0].Hash() != sign.Hash() {
		t.Fatalf("committed transactions = %v, want the sign transaction", worker.current.txs)
	}
	if got := worker.current.header.GasUsed; got != 0 {
		t.Fatalf("header gas used = %d, want 0", got)
	}
}

// restoredGasWorker builds a worker on a fresh chain whose next block holds
// blockGas gas, for the tests that check the gas a failed transaction gives back.
func restoredGasWorker(t *testing.T, chainConfig *params.ChainConfig, alloc types.GenesisAlloc, blockGas uint64, baseFee *big.Int) (*worker, *core.BlockChain) {
	t.Helper()
	genesis := &core.Genesis{
		Config:     chainConfig,
		Alloc:      alloc,
		Difficulty: big.NewInt(1),
		GasLimit:   params.XDCGenesisGasLimit,
	}
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	t.Cleanup(chain.Stop)

	parent := chain.GetBlockByNumber(0)
	if parent == nil {
		t.Fatal("expected genesis block")
	}
	header := &types.Header{
		ParentHash: parent.Hash(),
		Difficulty: big.NewInt(1),
		Number:     big.NewInt(1),
		Time:       parent.Time() + 1,
		GasLimit:   blockGas,
		BaseFee:    baseFee,
	}
	worker := &worker{
		config:      &Config{GasCeil: params.XDCGenesisGasLimit, GasPrice: big.NewInt(1)},
		chainConfig: chainConfig,
		engine:      engine,
		chain:       chain,
	}
	if err := worker.makeCurrent(parent, header); err != nil {
		t.Fatalf("failed to create current work: %v", err)
	}
	return worker, chain
}

// commitFailedThenTransfer packs failing ahead of transfer and checks that only
// the transfer is included and that it found the block gas the failing
// transaction had bought before it failed.
func commitFailedThenTransfer(t *testing.T, worker *worker, chain *core.BlockChain, feeCapacity map[common.Address]*big.Int, failingFrom common.Address, failing *types.Transaction, transferFrom common.Address, transfer *types.Transaction) {
	t.Helper()
	lazy := func(tx *types.Transaction) *txpool.LazyTransaction {
		fee := uint256.MustFromBig(tx.GasPrice())
		return &txpool.LazyTransaction{Hash: tx.Hash(), Tx: tx, Time: time.Now(), GasFeeCap: fee, GasTipCap: fee, Gas: tx.Gas()}
	}
	txs, specialTxs := newTransactionsByPriceAndNonce(worker.current.signer, map[common.Address][]*txpool.LazyTransaction{
		failingFrom:  {lazy(failing)},
		transferFrom: {lazy(transfer)},
	}, nil, worker.current.header.BaseFee)

	worker.current.commitTransactions(new(event.TypeMux), feeCapacity, txs, specialTxs, chain, &event.Feed{})
	if len(worker.current.txs) != 1 || worker.current.txs[0].Hash() != transfer.Hash() {
		t.Fatalf("committed %d transactions, want only the transfer behind the failed one", len(worker.current.txs))
	}
	if have := worker.current.header.GasUsed; have != params.TxGas {
		t.Fatalf("block gas used %d, want %d", have, params.TxGas)
	}
}

// TestWorkerCommitTransactionsRestoresGasOfFailedTx checks that a transaction the
// miner does not include gives back the block gas it bought before failing, so
// the transaction behind it still finds the whole block gas left over. Both
// cases buy their gas and then fail a later execution check.
func TestWorkerCommitTransactionsRestoresGasOfFailedTx(t *testing.T) {
	richKey, err := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	if err != nil {
		t.Fatalf("failed to create test key: %v", err)
	}
	rich := crypto.PubkeyToAddress(richKey.PublicKey)
	recipient := common.HexToAddress("0x00000000000000000000000000000000000000aa")

	// A TRC21-sponsored transaction buys its gas from the issuer's fee capacity,
	// then fails on a value the sender does not hold.
	t.Run("trc21 value above sender balance", func(t *testing.T) {
		poorKey, err := crypto.GenerateKey()
		if err != nil {
			t.Fatalf("failed to create test key: %v", err)
		}
		poor := crypto.PubkeyToAddress(poorKey.PublicKey)
		token := common.HexToAddress("0x00000000000000000000000000000000000000cc")
		chainConfig := &params.ChainConfig{
			ChainID:                big.NewInt(1338),
			HomesteadBlock:         new(big.Int),
			TIPTRC21FeeBlock:       new(big.Int),
			Gas50xBlock:            new(big.Int),
			TRC21IssuerSMC:         params.TestnetChainConfig.TRC21IssuerSMC,
			XDCXListingSMC:         params.TestnetChainConfig.XDCXListingSMC,
			RelayerRegistrationSMC: params.TestnetChainConfig.RelayerRegistrationSMC,
			LendingRegistrationSMC: params.TestnetChainConfig.LendingRegistrationSMC,
			Ethash:                 new(params.EthashConfig),
		}
		const blockGas = 100_000
		worker, chain := restoredGasWorker(t, chainConfig, types.GenesisAlloc{rich: {Balance: big.NewInt(params.Ether)}}, blockGas, nil)

		signer := types.HomesteadSigner{}
		// Buys all but 10,000 gas of the block.
		failing, err := types.SignTx(types.NewTransaction(0, token, big.NewInt(1), blockGas-10_000, big.NewInt(2), nil), signer, poorKey)
		if err != nil {
			t.Fatalf("failed to sign failing tx: %v", err)
		}
		transfer, err := types.SignTx(types.NewTransaction(0, recipient, big.NewInt(1), params.TxGas, big.NewInt(1), nil), signer, richKey)
		if err != nil {
			t.Fatalf("failed to sign transfer: %v", err)
		}
		feeCapacity := map[common.Address]*big.Int{token: new(big.Int).Mul(big.NewInt(params.Ether), big.NewInt(1000))}
		commitFailedThenTransfer(t, worker, chain, feeCapacity, poor, failing, rich, transfer)
	})

	// After Prague a calldata-heavy transaction whose gas limit covers the
	// intrinsic gas but not the calldata floor fails after buying its gas.
	t.Run("prague calldata floor", func(t *testing.T) {
		otherKey, err := crypto.GenerateKey()
		if err != nil {
			t.Fatalf("failed to create test key: %v", err)
		}
		other := crypto.PubkeyToAddress(otherKey.PublicKey)
		chainConfig := &params.ChainConfig{
			ChainID:             big.NewInt(1338),
			HomesteadBlock:      new(big.Int),
			EIP150Block:         new(big.Int),
			EIP155Block:         new(big.Int),
			EIP158Block:         new(big.Int),
			ByzantiumBlock:      new(big.Int),
			ConstantinopleBlock: new(big.Int),
			PetersburgBlock:     new(big.Int),
			IstanbulBlock:       new(big.Int),
			BerlinBlock:         new(big.Int),
			LondonBlock:         new(big.Int),
			EIP1559Block:        new(big.Int),
			MergeBlock:          new(big.Int),
			ShanghaiBlock:       new(big.Int),
			CancunBlock:         new(big.Int),
			PragueBlock:         new(big.Int),
			Ethash:              new(params.EthashConfig),
		}
		alloc := types.GenesisAlloc{
			rich:  {Balance: big.NewInt(params.Ether)},
			other: {Balance: big.NewInt(params.Ether)},
		}
		// 1,000 non-zero bytes: intrinsic 37,000 gas, calldata floor 61,000 gas.
		data := bytes.Repeat([]byte{0xff}, 1000)
		const failingGas = 50_000
		const blockGas = failingGas + 10_000
		worker, chain := restoredGasWorker(t, chainConfig, alloc, blockGas, new(big.Int))

		signer := types.LatestSigner(chainConfig)
		failing, err := types.SignTx(types.NewTransaction(0, recipient, new(big.Int), failingGas, big.NewInt(2), data), signer, otherKey)
		if err != nil {
			t.Fatalf("failed to sign failing tx: %v", err)
		}
		transfer, err := types.SignTx(types.NewTransaction(0, recipient, big.NewInt(1), params.TxGas, big.NewInt(1), nil), signer, richKey)
		if err != nil {
			t.Fatalf("failed to sign transfer: %v", err)
		}
		commitFailedThenTransfer(t, worker, chain, map[common.Address]*big.Int{}, other, failing, rich, transfer)
	})
}

// TestWorkerRejectedTxDoesNotPolluteBlockAccessList checks that a transaction
// rejected at execution does not leave an open access-list scope whose reads
// leak into the mined block's access list and make the block fail on import.
func TestWorkerRejectedTxDoesNotPolluteBlockAccessList(t *testing.T) {
	richKey, err := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	if err != nil {
		t.Fatalf("failed to create test key: %v", err)
	}
	rich := crypto.PubkeyToAddress(richKey.PublicKey)
	poorKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to create poor key: %v", err)
	}
	poor := crypto.PubkeyToAddress(poorKey.PublicKey)
	recipient := common.HexToAddress("0x00000000000000000000000000000000000000dd")

	chainConfig := params.TestChainConfig.Clone()
	genesis := &core.Genesis{
		Config:     chainConfig,
		Alloc:      types.GenesisAlloc{rich: {Balance: big.NewInt(params.Ether)}},
		Difficulty: big.NewInt(1),
		GasLimit:   params.XDCGenesisGasLimit,
		BaseFee:    big.NewInt(params.InitialBaseFee),
	}
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()

	parent := chain.GetBlockByNumber(0)
	header := &types.Header{
		ParentHash: parent.Hash(),
		Number:     big.NewInt(1),
		Time:       parent.Time() + 1,
		GasLimit:   params.XDCGenesisGasLimit,
	}
	header.Difficulty = engine.CalcDifficulty(chain, header.Time, parent.Header())
	header.BaseFee = eip1559.CalcBaseFee(chainConfig, header)
	worker := &worker{
		config:      &Config{GasCeil: params.XDCGenesisGasLimit, GasPrice: big.NewInt(1)},
		chainConfig: chainConfig,
		engine:      engine,
		chain:       chain,
		mux:         new(event.TypeMux),
	}
	if err := worker.makeCurrent(parent, header); err != nil {
		t.Fatalf("failed to create current work: %v", err)
	}
	work := worker.current
	if work.bal == nil {
		t.Fatal("expected Amsterdam block access list")
	}
	work.bal.Merge(core.ApplyBlockLevelHooks(header.ParentHash, work.evm))

	signer := types.LatestSigner(chainConfig)
	rejected, err := types.SignTx(types.NewTransaction(0, recipient, big.NewInt(1), 21_000, new(big.Int).Set(header.BaseFee), nil), signer, poorKey)
	if err != nil {
		t.Fatalf("failed to sign rejected tx: %v", err)
	}
	lazy := &txpool.LazyTransaction{
		Hash: rejected.Hash(), Tx: rejected, Time: time.Now(),
		GasFeeCap: uint256.MustFromBig(header.BaseFee), GasTipCap: uint256.MustFromBig(header.BaseFee), Gas: rejected.Gas(),
	}
	txs, specialTxs := newTransactionsByPriceAndNonce(work.signer, map[common.Address][]*txpool.LazyTransaction{
		poor: {lazy},
	}, nil, header.BaseFee)
	if got := txs.Peek(); got == nil || got.Hash != rejected.Hash() {
		t.Fatalf("candidate transaction was filtered before execution: %v", got)
	}
	work.commitTransactions(new(event.TypeMux), map[common.Address]*big.Int{}, txs, specialTxs, chain, &event.Feed{})
	if work.tcount != 0 {
		t.Fatalf("packed %d transactions, want 0", work.tcount)
	}

	work.state.Prepare(work.config.Rules(header.Number), common.Address{}, common.Address{}, nil, nil, nil)
	work.state.SetTxContext(common.Hash{}, 0, uint32(work.tcount+1))
	block, err := engine.Finalize(chain, header, work.state, work.parentState, work.txs, nil, work.receipts, work.terminalBal)
	if err != nil {
		t.Fatalf("finalize failed: %v", err)
	}
	block = core.WithBlockAccessList(block, work.accessList())
	if _, err := chain.InsertChain(types.Blocks{block}); err != nil {
		t.Fatalf("importing mined block failed: %v", err)
	}
}

// TestWorkerMergedBlockAccessListBudgetCountsDistinctItems checks that the
// transaction budget uses the merged access list item count rather than the
// sum of per-transaction counts, so repeated reads of the same accounts do not
// consume the budget multiple times.
func TestWorkerMergedBlockAccessListBudgetCountsDistinctItems(t *testing.T) {
	const txCount = 8
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to create test key: %v", err)
	}
	sender := crypto.PubkeyToAddress(key.PublicKey)
	recipient := common.HexToAddress("0x00000000000000000000000000000000000000ee")
	chainConfig := params.TestChainConfig.Clone()
	genesis := &core.Genesis{
		Config:     chainConfig,
		Alloc:      types.GenesisAlloc{sender: {Balance: new(big.Int).Mul(big.NewInt(100), big.NewInt(params.Ether))}},
		Difficulty: big.NewInt(1),
		GasLimit:   1_000_000,
		BaseFee:    big.NewInt(params.InitialBaseFee),
	}
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()

	parent := chain.GetBlockByNumber(0)
	if parent == nil {
		t.Fatal("expected genesis block")
	}
	header := &types.Header{
		ParentHash: parent.Hash(),
		Number:     big.NewInt(1),
		Time:       parent.Time() + 1,
		GasLimit:   1_000_000,
	}
	header.Difficulty = engine.CalcDifficulty(chain, header.Time, parent.Header())
	header.BaseFee = eip1559.CalcBaseFee(chainConfig, header)
	signer := types.LatestSigner(chainConfig)
	gasPrice := new(big.Int).Add(header.BaseFee, big.NewInt(1))
	txs := make(map[common.Address][]*txpool.LazyTransaction, 1)
	for i := 0; i < txCount; i++ {
		tx, err := types.SignTx(types.NewTransaction(uint64(i), recipient, big.NewInt(1), params.TxGas, gasPrice, nil), signer, key)
		if err != nil {
			t.Fatalf("failed to sign transaction %d: %v", i, err)
		}
		fee := uint256.MustFromBig(tx.GasPrice())
		txs[sender] = append(txs[sender], &txpool.LazyTransaction{
			Hash: tx.Hash(), Tx: tx, Time: time.Now(), GasFeeCap: fee, GasTipCap: fee, Gas: tx.Gas(),
		})
	}
	newWorker := func() *worker {
		h := *header
		worker := &worker{
			config:      &Config{GasCeil: header.GasLimit, GasPrice: big.NewInt(1)},
			chainConfig: chainConfig,
			engine:      engine,
			chain:       chain,
			mux:         new(event.TypeMux),
		}
		if err := worker.makeCurrent(parent, &h); err != nil {
			t.Fatalf("failed to create current work: %v", err)
		}
		work := worker.current
		if work.bal == nil {
			t.Fatal("expected Amsterdam block access list")
		}
		work.bal.Merge(core.ApplyBlockLevelHooks(header.ParentHash, work.evm))
		return worker
	}
	commit := func(worker *worker) {
		copied := make(map[common.Address][]*txpool.LazyTransaction, len(txs))
		for from, list := range txs {
			copied[from] = append([]*txpool.LazyTransaction(nil), list...)
		}
		txset, specialTxs := newTransactionsByPriceAndNonce(worker.current.signer, copied, nil, header.BaseFee)
		worker.current.commitTransactions(new(event.TypeMux), map[common.Address]*big.Int{}, txset, specialTxs, chain, &event.Feed{})
	}

	unrestricted := newWorker()
	commit(unrestricted)
	if unrestricted.current.tcount != txCount {
		t.Fatalf("unrestricted run packed %d transactions, want %d", unrestricted.current.tcount, txCount)
	}
	merged := unrestricted.current.bal.ItemCount()
	limit := header.GasLimit / params.BALItemCost
	if limit <= merged+10 {
		t.Fatalf("block access list limit %d is too small for merged count %d", limit, merged)
	}

	worker := newWorker()
	worker.current.balItemReserve = limit - (merged + 10)
	commit(worker)
	if worker.current.tcount != txCount {
		t.Fatalf("budgeted run packed %d transactions, want %d", worker.current.tcount, txCount)
	}
	if worker.current.balItems != worker.current.bal.ItemCount() {
		t.Fatalf("balItems = %d, want merged item count %d", worker.current.balItems, worker.current.bal.ItemCount())
	}
}

// TestWorkerRejectedRipemdTouchDoesNotPolluteNextTransaction checks that a
// transaction rejected after reverting leaves no stale RIPEMD160 touch marker
// for the next transaction's Finalise to pick up.
func TestWorkerRejectedRipemdTouchDoesNotPolluteNextTransaction(t *testing.T) {
	rejectedKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to create rejected sender key: %v", err)
	}
	transferKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to create transfer sender key: %v", err)
	}
	rejectedSender := crypto.PubkeyToAddress(rejectedKey.PublicKey)
	transferSender := crypto.PubkeyToAddress(transferKey.PublicKey)
	contract := common.HexToAddress("0x00000000000000000000000000000000000000cc")
	recipient := common.HexToAddress("0x00000000000000000000000000000000000000dd")
	ripemd := common.BytesToAddress([]byte{0x03})
	// CALL 0x03 with zero value and empty input, then CALL 0x04 the same way.
	code := common.FromHex("0x6000600060006000600060035af1506000600060006000600060045af15000")
	chainConfig := params.TestChainConfig.Clone()
	genesis := &core.Genesis{
		Config: chainConfig,
		Alloc: types.GenesisAlloc{
			rejectedSender: {Balance: big.NewInt(params.Ether)},
			transferSender: {Balance: big.NewInt(params.Ether)},
			contract:       {Code: code},
			ripemd:         {},
		},
		Difficulty: big.NewInt(1),
		GasLimit:   params.XDCGenesisGasLimit,
		BaseFee:    big.NewInt(params.InitialBaseFee),
	}
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()

	parent := chain.GetBlockByNumber(0)
	if parent == nil {
		t.Fatal("expected genesis block")
	}
	header := &types.Header{
		ParentHash: parent.Hash(),
		Number:     big.NewInt(1),
		Time:       parent.Time() + 1,
		GasLimit:   params.XDCGenesisGasLimit,
	}
	header.Difficulty = engine.CalcDifficulty(chain, header.Time, parent.Header())
	header.BaseFee = eip1559.CalcBaseFee(chainConfig, header)
	worker := &worker{
		config:      &Config{GasCeil: params.XDCGenesisGasLimit, GasPrice: big.NewInt(1)},
		chainConfig: chainConfig,
		engine:      engine,
		chain:       chain,
		mux:         new(event.TypeMux),
	}
	if err := worker.makeCurrent(parent, header); err != nil {
		t.Fatalf("failed to create current work: %v", err)
	}
	work := worker.current
	if work.bal == nil {
		t.Fatal("expected Amsterdam block access list")
	}
	work.bal.Merge(core.ApplyBlockLevelHooks(header.ParentHash, work.evm))

	signer := types.LatestSigner(chainConfig)
	rejected, err := types.SignTx(types.NewTransaction(0, contract, new(big.Int), 200_000, new(big.Int).Add(header.BaseFee, big.NewInt(2)), nil), signer, rejectedKey)
	if err != nil {
		t.Fatalf("failed to sign rejected transaction: %v", err)
	}
	transfer, err := types.SignTx(types.NewTransaction(0, recipient, big.NewInt(1), params.TxGas, new(big.Int).Add(header.BaseFee, big.NewInt(1)), nil), signer, transferKey)
	if err != nil {
		t.Fatalf("failed to sign transfer: %v", err)
	}
	lazy := func(tx *types.Transaction) *txpool.LazyTransaction {
		fee := uint256.MustFromBig(tx.GasPrice())
		return &txpool.LazyTransaction{Hash: tx.Hash(), Tx: tx, Time: time.Now(), GasFeeCap: fee, GasTipCap: fee, Gas: tx.Gas()}
	}
	txs, specialTxs := newTransactionsByPriceAndNonce(work.signer, map[common.Address][]*txpool.LazyTransaction{
		rejectedSender: {lazy(rejected)},
		transferSender: {lazy(transfer)},
	}, nil, header.BaseFee)
	limit := header.GasLimit / params.BALItemCost
	work.balItemReserve = limit - (work.bal.ItemCount() + 3)
	work.commitTransactions(new(event.TypeMux), map[common.Address]*big.Int{}, txs, specialTxs, chain, &event.Feed{})
	if work.tcount != 1 || len(work.txs) != 1 || work.txs[0].Hash() != transfer.Hash() {
		var packed common.Hash
		if len(work.txs) > 0 {
			packed = work.txs[0].Hash()
		}
		t.Fatalf("packed %d transactions (packed %s, rejected %s, transfer %s), want only the transfer behind the rejected call", work.tcount, packed, rejected.Hash(), transfer.Hash())
	}
	if err := worker.finalizeWork(work, nil); err != nil {
		t.Fatalf("failed to finalize work: %v", err)
	}
	if _, err := chain.InsertChain(types.Blocks{work.Block}); err != nil {
		t.Fatalf("importing mined block failed: %v", err)
	}
}

// TestWorkerSkipsSponsoredTxOverSharedBlockAccessListBudget checks that a failed
// TRC21-sponsored transaction whose execution and fee-payment scopes fit the
// remaining access-list budget separately but exceed it together is skipped
// without changing state, the gas pool or the access list.
func TestWorkerSkipsSponsoredTxOverSharedBlockAccessListBudget(t *testing.T) {
	const (
		gasLimit = 1_000_000
		txGas    = 100_000
		minFee   = 10
		tokenBal = 1000
	)
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to create key: %v", err)
	}
	sender := crypto.PubkeyToAddress(key.PublicKey)
	token := common.HexToAddress("0x00000000000000000000000000000000000000cc")
	issuer := common.HexToAddress("0x00000000000000000000000000000000000000dd")
	senderBalanceSlot := common.BigToHash(state.GetLocMappingAtKey(sender.Hash(), state.SlotTRC21Token["balances"]))

	chainConfig := params.TestChainConfig.Clone()
	genesis := &core.Genesis{
		Config: chainConfig,
		Alloc: types.GenesisAlloc{
			sender: {Balance: big.NewInt(params.Ether)},
			token: {
				Code: []byte{0x60, 0x00, 0x60, 0x00, 0xfd},
				Storage: map[common.Hash]common.Hash{
					senderBalanceSlot: common.BigToHash(big.NewInt(tokenBal)),
					state.GetLocSimpleVariable(state.SlotTRC21Token["minFee"]): common.BigToHash(big.NewInt(minFee)),
					state.GetLocSimpleVariable(state.SlotTRC21Token["issuer"]): common.BytesToHash(issuer.Bytes()),
				},
			},
		},
		Difficulty: big.NewInt(1),
		GasLimit:   params.XDCGenesisGasLimit,
		BaseFee:    big.NewInt(params.InitialBaseFee),
	}
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()
	parent := chain.GetBlockByNumber(0)
	if parent == nil {
		t.Fatal("expected genesis block")
	}
	template := &types.Header{
		ParentHash: parent.Hash(),
		Difficulty: big.NewInt(1),
		Number:     big.NewInt(1),
		Time:       parent.Time() + 1,
		GasLimit:   gasLimit,
	}
	template.Difficulty = engine.CalcDifficulty(chain, template.Time, parent.Header())
	template.BaseFee = eip1559.CalcBaseFee(chainConfig, template)

	tx, err := types.SignTx(types.NewTransaction(0, token, big.NewInt(0), txGas, template.BaseFee, nil), types.LatestSigner(chainConfig), key)
	if err != nil {
		t.Fatalf("failed to sign sponsored tx: %v", err)
	}
	feeCapacity := map[common.Address]*big.Int{token: big.NewInt(1_000_000_000_000_000_000)}
	newWorker := func() *worker {
		header := *template
		worker := &worker{
			config:      &Config{GasCeil: gasLimit, GasPrice: big.NewInt(1)},
			chainConfig: chainConfig,
			engine:      engine,
			chain:       chain,
			mux:         new(event.TypeMux),
		}
		if err := worker.makeCurrent(parent, &header); err != nil {
			t.Fatalf("failed to create current work: %v", err)
		}
		return worker
	}
	commit := func(worker *worker) {
		lazy := &txpool.LazyTransaction{
			Hash:      tx.Hash(),
			Tx:        tx,
			Time:      time.Now(),
			GasFeeCap: uint256.MustFromBig(tx.GasFeeCap()),
			GasTipCap: uint256.MustFromBig(tx.GasTipCap()),
			Gas:       tx.Gas(),
		}
		txs, specialTxs := newTransactionsByPriceAndNonce(worker.current.signer, map[common.Address][]*txpool.LazyTransaction{
			sender: {lazy},
		}, feeCapacity, worker.current.header.BaseFee)
		worker.current.commitTransactions(new(event.TypeMux), feeCapacity, txs, specialTxs, chain, &event.Feed{})
	}

	unrestricted := newWorker()
	commit(unrestricted)
	if unrestricted.current.tcount != 1 {
		t.Fatalf("unrestricted run packed %d transactions, want 1", unrestricted.current.tcount)
	}
	total := unrestricted.current.bal.ItemCount()
	if total < 2 {
		t.Fatalf("unrestricted run recorded %d access-list items, want at least 2", total)
	}

	worker := newWorker()
	work := worker.current
	limit := work.header.GasLimit / params.BALItemCost
	if limit <= total {
		t.Fatalf("block access-list limit %d must exceed the unrestricted item count %d", limit, total)
	}
	// Leave one item less than both scopes together: each scope fits on its
	// own, but the combined list exceeds the remaining budget.
	work.balItemReserve = limit - (total - 1)

	stateBefore := work.state.Copy()
	rootBefore := stateBefore.IntermediateRoot(true)
	gasBefore := *work.gasPool.Snapshot()
	balBefore := work.bal.ToEncodingObj().Hash()
	commit(worker)

	if work.tcount != 0 || len(work.txs) != 0 || len(work.receipts) != 0 || work.header.GasUsed != 0 {
		t.Fatalf("over-budget sponsored tx was not skipped cleanly: tcount %d txs %d receipts %d gasUsed %d",
			work.tcount, len(work.txs), len(work.receipts), work.header.GasUsed)
	}
	if *work.gasPool.Snapshot() != gasBefore {
		t.Fatalf("gas pool changed after skipped tx: %+v, want %+v", *work.gasPool.Snapshot(), gasBefore)
	}
	if got := work.bal.ToEncodingObj().Hash(); got != balBefore {
		t.Fatalf("access list changed after skipped tx: hash %x, want %x", got, balBefore)
	}
	stateAfter := work.state.Copy()
	if got := stateAfter.IntermediateRoot(true); got != rootBefore {
		t.Fatalf("state root changed after skipped tx: %x, want %x", got, rootBefore)
	}
}

// TestWorkerSkipsTransactionsOverBlockAccessListItemLimit checks that signing
// transactions that fit gas and size budgets but push the block access list
// past its item limit are skipped without polluting state or the access list.
func TestWorkerSkipsTransactionsOverBlockAccessListItemLimit(t *testing.T) {
	const gasLimit = 40_000 // 20 BAL items at params.BALItemCost
	keys := make([]*ecdsa.PrivateKey, 32)
	alloc := make(types.GenesisAlloc, len(keys))
	for i := range keys {
		key, err := crypto.GenerateKey()
		if err != nil {
			t.Fatalf("failed to create key %d: %v", i, err)
		}
		keys[i] = key
		alloc[crypto.PubkeyToAddress(key.PublicKey)] = types.Account{Balance: big.NewInt(params.Ether)}
	}
	chainConfig := params.TestChainConfig.Clone()
	genesis := &core.Genesis{
		Config:     chainConfig,
		Alloc:      alloc,
		Difficulty: big.NewInt(1),
		GasLimit:   gasLimit,
		BaseFee:    big.NewInt(params.InitialBaseFee),
	}
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()

	parent := chain.GetBlockByNumber(0)
	header := &types.Header{
		ParentHash: parent.Hash(),
		Number:     big.NewInt(1),
		Time:       parent.Time() + 1,
		GasLimit:   gasLimit,
		Coinbase:   crypto.PubkeyToAddress(keys[0].PublicKey),
	}
	header.Difficulty = engine.CalcDifficulty(chain, header.Time, parent.Header())
	header.BaseFee = eip1559.CalcBaseFee(chainConfig, header)
	worker := &worker{
		config:      &Config{GasCeil: gasLimit, GasPrice: big.NewInt(1)},
		chainConfig: chainConfig,
		engine:      engine,
		chain:       chain,
		mux:         new(event.TypeMux),
	}
	if err := worker.makeCurrent(parent, header); err != nil {
		t.Fatalf("failed to create current work: %v", err)
	}
	work := worker.current
	if work.bal == nil {
		t.Fatal("expected Amsterdam block access list")
	}
	work.bal.Merge(core.ApplyBlockLevelHooks(header.ParentHash, work.evm))

	data := make([]byte, 68)
	specialTxs := make(types.Transactions, 0, len(keys))
	for _, key := range keys {
		tx, err := types.SignTx(types.NewTransaction(0, common.BlockSignersBinary, big.NewInt(0), 200_000, big.NewInt(0), data), types.HomesteadSigner{}, key)
		if err != nil {
			t.Fatalf("failed to sign transaction: %v", err)
		}
		specialTxs = append(specialTxs, tx)
	}
	work.commitTransactions(new(event.TypeMux), map[common.Address]*big.Int{}, nil, specialTxs, chain, &event.Feed{})
	if work.tcount == 0 || work.tcount >= len(keys) {
		t.Fatalf("packed %d scheduling transactions, want between 1 and %d", work.tcount, len(keys)-1)
	}
	if got := len(work.txs); got != work.tcount {
		t.Fatalf("committed %d transactions, want %d", got, work.tcount)
	}
	packed := make(map[common.Address]bool, len(work.txs))
	for _, tx := range work.txs {
		from, _ := types.Sender(work.signer, tx)
		packed[from] = true
	}
	for _, key := range keys {
		addr := crypto.PubkeyToAddress(key.PublicKey)
		if packed[addr] {
			continue
		}
		if _, ok := work.bal.Accounts[addr]; ok {
			t.Fatalf("rejected sender %s leaked into the block access list", addr.Hex())
		}
		if nonce := work.state.GetNonce(addr); nonce != 0 {
			t.Fatalf("rejected sender %s nonce = %d, want 0", addr.Hex(), nonce)
		}
	}
	if err := worker.finalizeWork(work, nil); err != nil {
		t.Fatalf("failed to finalize work: %v", err)
	}
	if work.Block.AccessList() == nil {
		t.Fatal("expected block access list")
	}
	if err := work.Block.AccessList().ValidateSize(work.Block.GasLimit()); err != nil {
		t.Fatalf("produced block exceeds BAL size limit: %v", err)
	}
	if _, err := chain.InsertChain(types.Blocks{work.Block}); err != nil {
		t.Fatalf("importing mined block failed: %v", err)
	}
}

// TestFinalizeWorkRejectsOverLimitAccessList checks that a completed access
// list over the block item limit is rejected before it reaches the sealer.
func TestFinalizeWorkRejectsOverLimitAccessList(t *testing.T) {
	const gasLimit = 10_000 // 5 BAL items
	chainConfig := params.TestChainConfig.Clone()
	genesis := &core.Genesis{
		Config:     chainConfig,
		Alloc:      types.GenesisAlloc{},
		Difficulty: big.NewInt(1),
		GasLimit:   gasLimit,
		BaseFee:    big.NewInt(params.InitialBaseFee),
	}
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()
	parent := chain.GetBlockByNumber(0)
	header := &types.Header{
		ParentHash: parent.Hash(),
		Number:     big.NewInt(1),
		Time:       parent.Time() + 1,
		GasLimit:   gasLimit,
	}
	header.Difficulty = engine.CalcDifficulty(chain, header.Time, parent.Header())
	header.BaseFee = eip1559.CalcBaseFee(chainConfig, header)
	worker := &worker{
		config:      &Config{GasCeil: gasLimit, GasPrice: big.NewInt(1)},
		chainConfig: chainConfig,
		engine:      engine,
		chain:       chain,
	}
	if err := worker.makeCurrent(parent, header); err != nil {
		t.Fatalf("failed to create current work: %v", err)
	}
	for i := byte(1); i <= 8; i++ {
		worker.current.bal.AccountRead(common.BytesToAddress([]byte{i}))
	}
	if err := worker.finalizeWork(worker.current, nil); err == nil {
		t.Fatal("finalizeWork accepted an access list over the item limit")
	}
	if worker.current.Block != nil {
		t.Fatal("finalizeWork set a block despite the over-limit access list")
	}
	reserve := worker.balItemReserve.Load()
	if reserve == 0 {
		t.Fatal("finalizeWork did not raise item headroom after rejecting the list")
	}
	if err := worker.finalizeWork(worker.current, nil); err == nil {
		t.Fatal("finalizeWork accepted an access list over the item limit on retry")
	}
	if got := worker.balItemReserve.Load(); got != reserve {
		t.Fatalf("retrying finalizeWork added the overage again: reserve %d, want %d", got, reserve)
	}
}

// TestWorkAccessListMovesTerminalEntriesToFinalIndex checks that post-transaction
// entries accumulated across pending batches are all re-indexed to the final
// transaction index when the work is read.
func TestWorkAccessListMovesTerminalEntriesToFinalIndex(t *testing.T) {
	t.Parallel()

	issuer := common.HexToAddress("0x0000000000000000000000000000000000000001")
	slot := common.HexToHash("0x01")
	slotOnlyOld := common.HexToHash("0x02")
	work := &Work{
		bal:         bal.NewConstructionBlockAccessList(),
		terminalBal: bal.NewConstructionBlockAccessList(),
		tcount:      1,
	}
	work.bal.BalanceChange(1, issuer, uint256.NewInt(9))
	work.terminalBal.BalanceChange(2, issuer, uint256.NewInt(1))
	work.terminalBal.StorageWrite(2, issuer, slot, common.HexToHash("0x1"))
	work.terminalBal.StorageWrite(2, issuer, slotOnlyOld, common.HexToHash("0x3"))

	work.tcount = 3
	work.terminalBal.BalanceChange(4, issuer, uint256.NewInt(2))
	work.terminalBal.StorageWrite(4, issuer, slot, common.HexToHash("0x2"))

	list := work.accessList()
	if list == nil {
		t.Fatal("access list is nil")
	}
	acc := list.Accounts[issuer]
	if acc == nil {
		t.Fatal("issuer missing from access list")
	}
	if got, ok := acc.BalanceChanges[1]; !ok || got.Uint64() != 9 {
		t.Fatalf("transaction balance change at index 1 = %v (present %v), want 9", got, ok)
	}
	if len(acc.BalanceChanges) != 2 || acc.BalanceChanges[4] == nil || acc.BalanceChanges[4].Uint64() != 2 {
		t.Fatalf("terminal balance changes were not collapsed to index 4: %v", acc.BalanceChanges)
	}
	if len(acc.StorageWrites[slot]) != 1 || acc.StorageWrites[slot][4] != common.HexToHash("0x2") {
		t.Fatalf("terminal storage writes were not collapsed to index 4: %v", acc.StorageWrites[slot])
	}
	if len(acc.StorageWrites[slotOnlyOld]) != 1 || acc.StorageWrites[slotOnlyOld][4] != common.HexToHash("0x3") {
		t.Fatalf("earlier terminal storage write was not moved to index 4: %v", acc.StorageWrites[slotOnlyOld])
	}
	if len(work.bal.Accounts[issuer].BalanceChanges) != 1 {
		t.Fatalf("transaction list was polluted with terminal entries: %v", work.bal.Accounts[issuer].BalanceChanges)
	}
}

// TestWorkerPendingBatchRebuildsTerminalAccessList checks that a pending batch
// added after an Ethash finalization rebuilds the terminal phase from the
// pre-terminal state, so the pending access list reports the same balance as
// the pending state without crediting the block reward twice.
func TestWorkerPendingBatchRebuildsTerminalAccessList(t *testing.T) {
	key, err := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	if err != nil {
		t.Fatalf("failed to create test key: %v", err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey)
	rewardRecipient := common.HexToAddress("0x00000000000000000000000000000000000000c0")
	dest := common.HexToAddress("0x00000000000000000000000000000000000000dd")

	chainConfig := params.TestChainConfig.Clone()
	genesis := &core.Genesis{
		Config:     chainConfig,
		Alloc:      types.GenesisAlloc{from: {Balance: big.NewInt(params.Ether)}},
		Difficulty: big.NewInt(1),
		GasLimit:   params.XDCGenesisGasLimit,
		BaseFee:    big.NewInt(params.InitialBaseFee),
	}
	engine := ethash.NewFaker()
	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create blockchain: %v", err)
	}
	defer chain.Stop()

	parent := chain.GetBlockByNumber(0)
	header := &types.Header{
		ParentHash: parent.Hash(),
		Number:     big.NewInt(1),
		Time:       parent.Time() + 1,
		GasLimit:   params.XDCGenesisGasLimit,
		Coinbase:   rewardRecipient,
	}
	header.Difficulty = engine.CalcDifficulty(chain, header.Time, parent.Header())
	header.BaseFee = eip1559.CalcBaseFee(chainConfig, header)
	worker := &worker{
		config:       &Config{GasCeil: params.XDCGenesisGasLimit, GasPrice: big.NewInt(1)},
		chainConfig:  chainConfig,
		engine:       engine,
		mux:          new(event.TypeMux),
		txsCh:        make(chan core.NewTxsEvent, 1),
		chainHeadSub: newBlockingSubscription(),
		chainSideSub: newBlockingSubscription(),
		chain:        chain,
	}
	if err := worker.makeCurrent(parent, header); err != nil {
		t.Fatalf("failed to create current work: %v", err)
	}
	work := worker.current
	if work.bal == nil {
		t.Fatal("expected Amsterdam block access list")
	}
	work.bal.Merge(core.ApplyBlockLevelHooks(header.ParentHash, work.evm))

	signer := types.LatestSigner(chainConfig)
	baseFee := new(big.Int).Set(header.BaseFee)
	signTx := func(nonce uint64, to common.Address) *types.Transaction {
		tx, err := types.SignTx(types.NewTransaction(nonce, to, big.NewInt(5), 1_000_000, new(big.Int).Set(baseFee), nil), signer, key)
		if err != nil {
			t.Fatalf("failed to sign tx %d: %v", nonce, err)
		}
		return tx
	}
	lazyTx := func(tx *types.Transaction) *txpool.LazyTransaction {
		return &txpool.LazyTransaction{
			Hash: tx.Hash(), Tx: tx, Time: time.Now(),
			GasFeeCap: uint256.MustFromBig(baseFee), GasTipCap: uint256.MustFromBig(baseFee), Gas: tx.Gas(),
		}
	}
	first := signTx(0, dest)
	txs, specialTxs := newTransactionsByPriceAndNonce(work.signer, map[common.Address][]*txpool.LazyTransaction{
		from: {lazyTx(first)},
	}, nil, header.BaseFee)
	work.commitTransactions(new(event.TypeMux), map[common.Address]*big.Int{}, txs, specialTxs, chain, &event.Feed{})
	if work.tcount != 1 {
		t.Fatalf("packed %d transactions in first batch, want 1", work.tcount)
	}
	if err := worker.finalizeWork(work, nil); err != nil {
		t.Fatalf("failed to finalize first batch: %v", err)
	}
	balanceAfterReward := new(big.Int).Set(work.state.GetBalance(rewardRecipient))

	done := make(chan struct{})
	go func() {
		worker.update()
		close(done)
	}()
	second := signTx(1, rewardRecipient)
	worker.txsCh <- core.NewTxsEvent{Txs: []*types.Transaction{second}}

	var (
		pendingBlock *types.Block
		pendingState *state.StateDB
	)
	deadline := time.Now().Add(time.Second)
	for {
		pendingBlock, pendingState = worker.pending()
		if pendingBlock != nil && pendingState != nil && len(pendingBlock.Transactions()) == 2 {
			break
		}
		if time.Now().After(deadline) {
			worker.chainHeadSub.Unsubscribe()
			<-done
			t.Fatal("worker.update did not produce the two-transaction pending snapshot in time")
		}
		time.Sleep(10 * time.Millisecond)
	}
	worker.chainHeadSub.Unsubscribe()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("worker.update did not return after unsubscribe")
	}

	_, receipts := worker.pendingBlockAndReceipts()
	if len(receipts) != 2 || receipts[0].Status != types.ReceiptStatusSuccessful || receipts[1].Status != types.ReceiptStatusSuccessful {
		t.Fatalf("pending receipts = %d, want two successful receipts", len(receipts))
	}
	if got, want := pendingBlock.Transactions()[1].Hash(), second.Hash(); got != want {
		t.Fatalf("second pending transaction hash = %s, want %s", got, want)
	}
	wantBalance := new(big.Int).Add(balanceAfterReward, big.NewInt(5))
	if got := pendingState.GetBalance(rewardRecipient); got.Cmp(wantBalance) != 0 {
		t.Fatalf("pending reward recipient balance = %v, want %v", got, wantBalance)
	}
	list := pendingBlock.AccessList()
	if list == nil {
		t.Fatal("pending block has no access list")
	}
	var finalBalance *uint256.Int
	for _, acc := range *list {
		if acc.Address != rewardRecipient {
			continue
		}
		if len(acc.BalanceChanges) > 0 {
			last := acc.BalanceChanges[len(acc.BalanceChanges)-1]
			finalBalance = last.PostBalance
		}
	}
	if finalBalance == nil || finalBalance.ToBig().Cmp(pendingState.GetBalance(rewardRecipient)) != 0 {
		t.Fatalf("pending BAL final balance = %v, want %v", finalBalance, pendingState.GetBalance(rewardRecipient))
	}
}
