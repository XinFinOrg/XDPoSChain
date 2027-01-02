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

package subnet_tests

import (
	"crypto/ecdsa"
	"encoding/json"
	"math/big"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/engines/engine_v2"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/consensus/misc/eip1559"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/eth/hooks"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/params"
)

const (
	testEpoch    = 20
	testGap      = 10
	testPeriod   = 2
	testGasLimit = 420000000
)

var testFoundation = common.HexToAddress("0x00000000000000000000000000000000000000f0")

type testNode struct {
	key   *ecdsa.PrivateKey
	addr  common.Address
	stake *big.Int
}

type subnetHarness struct {
	t      *testing.T
	config *params.ChainConfig
	db     ethdb.Database
	bc     *core.BlockChain
	engine *XDPoS.XDPoS

	genesis    *core.Genesis
	nodes      []*testNode // candidates of the slot-7 validator contract
	byAddr     map[common.Address]*testNode
	genesisMNs []common.Address

	offline map[common.Address]bool // masternodes whose rounds are skipped
	round   map[common.Hash]types.Round
}

func packAddresses(addrs []common.Address) []byte {
	if len(addrs) == 0 {
		return nil
	}
	out := make([]byte, 0, len(addrs)*common.AddressLength)
	for _, a := range addrs {
		out = append(out, a[:]...)
	}
	return out
}

// subnetTestConfig returns a unified subnet chain config with all modern EVM
// forks (EIP-1559, TIPBaseFeeBurn, Cancun, Prague, Osaka, Amsterdam) active
// from block 0.
func subnetTestConfig(maxMasternodes int) *params.ChainConfig {
	cfg := params.LocalnetChainConfig.Clone()
	cfg.ChainID = big.NewInt(18448)
	cfg.EIP1559Block = big.NewInt(0)
	cfg.TIPBaseFeeBurnBlock = big.NewInt(0)
	cfg.Gas2500xBlock = big.NewInt(0)
	cfg.CancunBlock = big.NewInt(0)
	cfg.PragueBlock = big.NewInt(0)
	cfg.OsakaBlock = big.NewInt(0)
	cfg.AmsterdamBlock = big.NewInt(0)
	cfg.TIPFixedRewardBlock = nil
	cfg.TIPProportionalRewardBlock = nil
	cfg.TIPEpochHalvingBlock = nil
	cfg.TIPUpgradePenaltyBlock = nil
	cfg.TIPNoHalvingMNRewardBlock = big.NewInt(0)
	cfg.TIPValidatorOrderBlock = big.NewInt(0)

	v2cfg := params.LocalnetV2Configs[0].Clone()
	v2cfg.MaxMasternodes = maxMasternodes
	v2cfg.MinePeriod = testPeriod
	v2cfg.CertThreshold = 0.667
	cfg.XDPoS = &params.XDPoSConfig{
		Period:               testPeriod,
		Epoch:                testEpoch,
		Reward:               10,
		RewardCheckpoint:     testEpoch,
		Gap:                  testGap,
		FoundationWalletAddr: testFoundation,
		MaxMasternodesV2:     maxMasternodes,
		IsSubnet:             true,
		NetworkName:          "unified-test-subnet",
		Denom:                "USUB",
		V2: &params.V2{
			SwitchBlock:   big.NewInt(0),
			CurrentConfig: v2cfg,
			AllConfigs:    map[uint64]*params.V2Config{0: v2cfg},
		},
	}
	cfg.XDPoS.V2.BuildConfigIndex()
	return cfg
}

// newSubnetHarness starts a unified subnet chain whose slot-7 validator
// contract holds one candidate per stake and whose genesis lists the first
// genesisMNs candidates as masternodes.
func newSubnetHarness(t *testing.T, maxMasternodes int, stakes []int64, genesisMNs int) *subnetHarness {
	t.Helper()
	return newSubnetHarnessWithConfig(t, subnetTestConfig(maxMasternodes), stakes, genesisMNs, nil)
}

func newSubnetHarnessWithConfig(t *testing.T, cfg *params.ChainConfig, stakes []int64, genesisMNs int, mutateGenesis func(*core.Genesis)) *subnetHarness {
	t.Helper()
	h := &subnetHarness{
		t:       t,
		config:  cfg,
		db:      rawdb.NewMemoryDatabase(),
		byAddr:  make(map[common.Address]*testNode),
		offline: make(map[common.Address]bool),
		round:   make(map[common.Hash]types.Round),
	}
	for _, stake := range stakes {
		key, err := crypto.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		n := &testNode{
			key:   key,
			addr:  crypto.PubkeyToAddress(key.PublicKey),
			stake: new(big.Int).Mul(big.NewInt(stake), big.NewInt(1e18)),
		}
		h.nodes = append(h.nodes, n)
		h.byAddr[n.addr] = n
	}
	for _, n := range h.nodes[:genesisMNs] {
		h.genesisMNs = append(h.genesisMNs, n.addr)
	}

	genesis := &core.Genesis{
		Config:     h.config,
		Timestamp:  uint64(time.Now().Unix()) - 1_000_000,
		ExtraData:  genesisExtra(h.genesisMNs),
		GasLimit:   testGasLimit,
		Difficulty: big.NewInt(1),
		Alloc: types.GenesisAlloc{
			common.MasternodeVotingSMCBinary: {
				Balance: big.NewInt(0),
				Storage: subnetValidatorStorage(h.nodes),
			},
		},
	}
	for _, n := range h.nodes {
		genesis.Alloc[n.addr] = types.Account{Balance: new(big.Int).Mul(big.NewInt(1000), big.NewInt(1e18))}
	}
	if mutateGenesis != nil {
		mutateGenesis(genesis)
	}
	h.genesis = genesis
	h.start()
	return h
}

func (h *subnetHarness) replica() *subnetHarness {
	r := &subnetHarness{
		t:          h.t,
		config:     h.config,
		db:         rawdb.NewMemoryDatabase(),
		genesis:    h.genesis,
		nodes:      h.nodes,
		byAddr:     h.byAddr,
		genesisMNs: h.genesisMNs,
		offline:    h.offline,
		round:      h.round,
	}
	r.start()
	return r
}

func (h *subnetHarness) start() {
	t := h.t
	engine, err := XDPoS.New(h.config, h.db)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	// Cleanups run last-in first-out: the chain stops before the drainers.
	t.Cleanup(drainEngine(engine))
	bc, err := core.NewBlockChain(h.db, nil, h.genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("blockchain: %v", err)
	}
	t.Cleanup(bc.Stop)
	hooks.AttachConsensusV2Hooks(engine, bc, h.config)
	h.bc, h.engine = bc, engine
	if err := engine.Initial(bc, bc.CurrentBlock()); err != nil {
		t.Fatalf("initial: %v", err)
	}
}

// drainEngine receives from the channels the engine sends to, so its senders
// never block, until the returned stop function is called; stop waits for the
// receivers to return. Call stop after the chain that drives the engine has
// stopped. A countdown timeout that fires later, in a test that authorized a
// signer, is sent from its own goroutine and only leaves that goroutine blocked.
func drainEngine(engine *XDPoS.XDPoS) (stop func()) {
	var (
		done = make(chan struct{})
		wg   sync.WaitGroup
	)
	drainChannel(&wg, done, engine.EngineV2.BroadcastCh)
	drainChannel(&wg, done, engine.MinePeriodCh)
	drainChannel(&wg, done, engine.NewRoundCh)
	return func() {
		close(done)
		wg.Wait()
	}
}

func drainChannel[T any](wg *sync.WaitGroup, done <-chan struct{}, ch <-chan T) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case _, ok := <-ch:
				if !ok {
					return
				}
			case <-done:
				return
			}
		}
	}()
}

func genesisExtra(masternodes []common.Address) []byte {
	extra := make([]byte, utils.ExtraVanity)
	for _, mn := range masternodes {
		extra = append(extra, mn[:]...)
	}
	return append(extra, make([]byte, utils.ExtraSeal)...)
}

// subnetValidatorStorage lays out the storage of the slot-7 subnet validator
// contract for the given candidates.
func subnetValidatorStorage(nodes []*testNode) map[common.Hash]common.Hash {
	storage := map[common.Hash]common.Hash{
		common.BigToHash(big.NewInt(7)): common.BigToHash(big.NewInt(int64(len(nodes)))),
	}
	arrayStart := new(big.Int).SetBytes(crypto.Keccak256(common.BigToHash(big.NewInt(7)).Bytes()))
	for i, n := range nodes {
		storage[common.BigToHash(new(big.Int).Add(arrayStart, big.NewInt(int64(i))))] = common.BytesToHash(n.addr.Bytes())
		stateSlot := new(big.Int).SetBytes(crypto.Keccak256(common.BytesToHash(n.addr.Bytes()).Bytes(), common.BigToHash(big.NewInt(1)).Bytes()))
		ownerAndFlag := new(big.Int).SetBytes(n.addr.Bytes())
		ownerAndFlag.SetBit(ownerAndFlag, 160, 1) // isCandidate
		storage[common.BigToHash(stateSlot)] = common.BigToHash(ownerAndFlag)
		storage[common.BigToHash(new(big.Int).Add(stateSlot, big.NewInt(1)))] = common.BigToHash(n.stake)
	}
	return storage
}

func (h *subnetHarness) addrs(nodes []*testNode) []common.Address {
	out := make([]common.Address, len(nodes))
	for i, n := range nodes {
		out[i] = n.addr
	}
	return out
}

func (h *subnetHarness) head() *types.Block {
	return h.bc.GetBlockByHash(h.bc.CurrentBlock().Hash())
}

func (h *subnetHarness) gapSnapshot(gap *types.Header) *engine_v2.SnapshotV2 {
	h.t.Helper()
	if has, _ := rawdb.HasXdposV2Snapshot(h.db, gap.Hash()); has {
		return h.storedSnapshot(gap.Hash())
	}
	statedb, err := h.bc.StateAt(gap.Root)
	if err != nil {
		h.t.Fatal(err)
	}
	snap, err := h.engine.EngineV2.BuildGapSnapshot(h.bc, statedb, gap)
	if err != nil {
		h.t.Fatal(err)
	}
	return snap
}

func (h *subnetHarness) storedSnapshot(gapHash common.Hash) *engine_v2.SnapshotV2 {
	h.t.Helper()
	blob, err := rawdb.ReadXdposV2Snapshot(h.db, gapHash)
	if err != nil {
		h.t.Fatalf("no snapshot stored for gap block %s: %v", gapHash.Hex(), err)
	}
	snap := new(engine_v2.SnapshotV2)
	if err := json.Unmarshal(blob, snap); err != nil {
		h.t.Fatal(err)
	}
	return snap
}

func (h *subnetHarness) masternodesOf(header *types.Header) []common.Address {
	epoch := h.config.XDPoS.Epoch
	for header.Number.Uint64()%epoch != 0 {
		header = h.bc.GetHeader(header.ParentHash, header.Number.Uint64()-1)
	}
	if header.Number.Sign() == 0 {
		return h.genesisMNs
	}
	return common.ExtractAddressFromBytes(header.Validators)
}

func (h *subnetHarness) expectedEpochSwitch(parent *types.Header, number uint64) ([]common.Address, []common.Address) {
	snap := h.gapSnapshot(h.ancestor(parent, number-h.config.XDPoS.Gap))
	var mns []common.Address
	maxMNs := h.config.XDPoS.V2.Config(0).MaxMasternodes
	for _, c := range snap.NextEpochCandidates {
		if !slices.Contains(snap.NextEpochPenalties, c) && len(mns) < maxMNs {
			mns = append(mns, c)
		}
	}
	return mns, snap.NextEpochPenalties
}

func (h *subnetHarness) ancestor(header *types.Header, number uint64) *types.Header {
	for header.Number.Uint64() > number {
		header = h.bc.GetHeader(header.ParentHash, header.Number.Uint64()-1)
	}
	return header
}

type blockOpts struct {
	round  types.Round
	txs    func(header *types.Header) []*types.Transaction
	mutate func(header *types.Header)
}

func (h *subnetHarness) buildBlock(parent *types.Block, opts blockOpts) *types.Block {
	h.t.Helper()
	epoch := h.config.XDPoS.Epoch
	number := parent.NumberU64() + 1
	parentRound := h.round[parent.Hash()]

	var (
		masternodes []common.Address
		penalties   []common.Address
	)
	if number%epoch == 0 {
		masternodes, penalties = h.expectedEpochSwitch(parent.Header(), number)
	} else {
		masternodes = h.masternodesOf(parent.Header())
	}
	round := opts.round
	if round == 0 {
		round = parentRound + 1
		for h.offline[masternodes[uint64(round)%epoch%uint64(len(masternodes))]] {
			round++
		}
	}
	leader := h.byAddr[masternodes[uint64(round)%epoch%uint64(len(masternodes))]]

	header := &types.Header{
		ParentHash: parent.Hash(),
		UncleHash:  types.EmptyUncleHash,
		Coinbase:   leader.addr,
		Difficulty: big.NewInt(1),
		Number:     new(big.Int).SetUint64(number),
		GasLimit:   testGasLimit,
		Time:       parent.Time() + testPeriod,
		Extra:      h.extra(parent, round),
	}
	header.BaseFee = eip1559.CalcBaseFee(h.config, header)
	if number%epoch == 0 {
		header.Validators = packAddresses(masternodes)
		header.Penalties = packAddresses(penalties)
	}

	statedb, err := h.bc.StateAt(parent.Root())
	if err != nil {
		h.t.Fatal(err)
	}
	parentState := statedb.Copy()
	blockCtx := core.NewEVMBlockContext(header, h.bc, &header.Coinbase)
	core.ApplyBlockLevelHooks(header.ParentHash, vm.NewEVM(blockCtx, statedb, nil, h.config, vm.Config{}))
	var (
		txs      []*types.Transaction
		receipts []*types.Receipt
	)
	if opts.txs != nil {
		txs = opts.txs(header)
		gp := core.NewGasPool(header.GasLimit)
		for i, tx := range txs {
			statedb.SetTxContext(tx.Hash(), i)
			evm := vm.NewEVM(blockCtx, statedb, nil, h.config, vm.Config{})
			receipt, _, _, err := core.ApplyTransaction(nil, evm, gp, statedb, header, tx)
			if err != nil {
				h.t.Fatalf("apply tx: %v", err)
			}
			receipts = append(receipts, receipt)
		}
		header.GasUsed = gp.Used()
	}
	if opts.mutate != nil {
		opts.mutate(header)
	}
	block, err := h.engine.Finalize(h.bc, header, statedb, parentState, txs, nil, receipts)
	if err != nil {
		h.t.Fatalf("finalize block %d: %v", number, err)
	}
	header = block.Header()
	h.seal(header, leader.key)
	block = block.WithSeal(header)
	h.round[block.Hash()] = round
	return block
}

func (h *subnetHarness) extra(parent *types.Block, round types.Round) []byte {
	h.t.Helper()
	extra, err := (&types.ExtraFields_v2{Round: round, QuorumCert: h.quorumCert(parent)}).EncodeToBytes()
	if err != nil {
		h.t.Fatal(err)
	}
	return extra
}

func (h *subnetHarness) quorumCert(parent *types.Block) *types.QuorumCert {
	h.t.Helper()
	epoch := h.config.XDPoS.Epoch
	gap := h.config.XDPoS.Gap
	parentNumber := parent.NumberU64()
	gapNumber := uint64(0)
	if switchNumber := parentNumber - parentNumber%epoch; switchNumber > gap {
		gapNumber = switchNumber - gap
	}
	info := &types.BlockInfo{Hash: parent.Hash(), Round: h.round[parent.Hash()], Number: parent.Number()}
	signHash := types.VoteSigHash(&types.VoteForSign{ProposedBlockInfo: info, GapNumber: gapNumber})
	var signatures []types.Signature
	for _, mn := range h.masternodesOf(parent.Header()) {
		if h.offline[mn] {
			continue
		}
		sig, err := crypto.Sign(signHash.Bytes(), h.byAddr[mn].key)
		if err != nil {
			h.t.Fatal(err)
		}
		signatures = append(signatures, sig)
	}
	qc := &types.QuorumCert{ProposedBlockInfo: info, Signatures: signatures, GapNumber: gapNumber}
	if parentNumber == 0 {
		qc.Signatures = nil
	}
	return qc
}

func (h *subnetHarness) seal(header *types.Header, key *ecdsa.PrivateKey) {
	h.t.Helper()
	sealHash := h.engine.SigHash(header)
	sig, err := crypto.Sign(sealHash.Bytes(), key)
	if err != nil {
		h.t.Fatal(err)
	}
	header.Validator = sig
}

func (h *subnetHarness) insert(block *types.Block) {
	h.t.Helper()
	if _, err := h.bc.InsertChain(types.Blocks{block}); err != nil {
		h.t.Fatalf("insert block %d: %v", block.NumberU64(), err)
	}
}

func (h *subnetHarness) extend(number uint64, opts func(n uint64) blockOpts) {
	h.t.Helper()
	for h.head().NumberU64() < number {
		var o blockOpts
		if opts != nil {
			o = opts(h.head().NumberU64() + 1)
		}
		h.insert(h.buildBlock(h.head(), o))
	}
}

func (h *subnetHarness) signingTx(node *testNode, nonce uint64, number uint64, hash common.Hash) *types.Transaction {
	h.t.Helper()
	data := common.Hex2Bytes(common.HexSignMethod)
	data = append(data, common.LeftPadBytes(new(big.Int).SetUint64(number).Bytes(), 32)...)
	data = append(data, hash.Bytes()...)
	tx := types.NewTransaction(nonce, common.BlockSignersBinary, big.NewInt(0), 200000, big.NewInt(0), data)
	signed, err := types.SignTx(tx, types.LatestSignerForChainID(h.config.ChainID), node.key)
	if err != nil {
		h.t.Fatal(err)
	}
	return signed
}

func (h *subnetHarness) stateAtHead() *state.StateDB {
	h.t.Helper()
	statedb, err := h.bc.StateAt(h.head().Root())
	if err != nil {
		h.t.Fatal(err)
	}
	return statedb
}
