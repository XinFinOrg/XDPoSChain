package engine_v2_tests

import (
	"crypto/ecdsa"
	"fmt"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/engines/engine_v2"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/eth/downloader"
	"github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// verifiableV2Genesis is a genesis that is itself the v2 switch block. Its
// header and the voting contract storage name the same masternodes in the same
// order, so every epoch switch a chain on top of it carries passes full
// verification. The chains of PrepareXDCTestBlockChainForV2Engine do not: their
// later switches name a fixed list that differs from the snapshot's.
func verifiableV2Genesis(masternodes []common.Address) *core.Genesis {
	config := legacyExecutionConfigForV2Tests(params.TestXDPoSMockChainConfig)
	config.XDPoS.V2.SwitchBlock = big.NewInt(0)
	config.XDPoS.V2.SwitchEpoch = 0

	// The slots StateDB.GetCandidates and GetCandidateCap read: "candidates" is
	// slot 8, "validatorsState" slot 1 with the stake one word into the struct.
	// Stakes decrease with the index, so sorting by stake keeps the order.
	candidatesSlot := common.BigToHash(big.NewInt(8))
	storage := map[common.Hash]common.Hash{
		candidatesSlot: common.BigToHash(big.NewInt(int64(len(masternodes)))),
	}
	extra := make([]byte, utils.ExtraVanity)
	for i, masternode := range masternodes {
		storage[state.GetLocDynamicArrAtElement(candidatesSlot, uint64(i), 1)] = masternode.Hash()
		stake := new(big.Int).Add(state.GetLocMappingAtKey(masternode.Hash(), 1), common.Big1)
		storage[common.BigToHash(stake)] = common.BigToHash(big.NewInt(int64(len(masternodes)-i) * 1000))
		extra = append(extra, masternode[:]...)
	}
	return &core.Genesis{
		Config:     config,
		ExtraData:  append(extra, make([]byte, utils.ExtraSeal)...),
		GasLimit:   testGasLimit,
		Difficulty: common.Big1,
		Alloc: types.GenesisAlloc{
			common.MasternodeVotingSMCBinary: {Balance: common.Big1, Storage: storage},
		},
	}
}

func openV2Chain(t *testing.T, db ethdb.Database, genesis *core.Genesis) *core.BlockChain {
	t.Helper()
	engine, err := XDPoS.New(genesis.Config, db)
	require.NoError(t, err)
	chain, err := core.NewBlockChain(db, nil, genesis, engine, vm.Config{})
	require.NoError(t, err)
	t.Cleanup(func() {
		chain.Stop()
		assert.NoError(t, engine.Close())
	})
	return chain
}

// chainPeer serves a BlockChain to the downloader over the legacy protocol. The
// blocks of these tests are empty, so no body or receipt is ever requested.
type chainPeer struct {
	id    string
	chain *core.BlockChain
	d     *downloader.Downloader
}

func (p *chainPeer) Head() (common.Hash, *big.Int) {
	head := p.chain.CurrentBlock()
	return head.Hash(), p.chain.GetTd(head.Hash(), head.Number.Uint64())
}

func (p *chainPeer) RequestHeadersByHash(origin common.Hash, amount, skip int, reverse bool, sink chan *eth.Response) (*eth.Request, error) {
	return p.RequestHeadersByNumber(p.chain.GetHeaderByHash(origin).Number.Uint64(), amount, skip, reverse, sink)
}

func (p *chainPeer) RequestHeadersByNumber(origin uint64, amount, skip int, reverse bool, _ chan *eth.Response) (*eth.Request, error) {
	if reverse {
		return nil, fmt.Errorf("unexpected reverse header request at %d", origin)
	}
	var headers []*types.Header
	for ; len(headers) < amount; origin += uint64(skip) + 1 {
		header := p.chain.GetHeaderByNumber(origin)
		if header == nil {
			break
		}
		headers = append(headers, header)
	}
	go p.d.DeliverHeaders(p.id, headers)
	return nil, eth.ErrLegacyRequest
}

func (p *chainPeer) RequestBodies(hashes []common.Hash, _ chan *eth.Response) (*eth.Request, error) {
	return nil, fmt.Errorf("unexpected request for %d bodies", len(hashes))
}

func (p *chainPeer) RequestReceipts(hashes []common.Hash, _ chan *eth.Response) (*eth.Request, error) {
	return nil, fmt.Errorf("unexpected request for %d receipts", len(hashes))
}

func (p *chainPeer) RequestNodeData(hashes []common.Hash, _ chan *eth.Response) (*eth.Request, error) {
	var nodes [][]byte
	for _, hash := range hashes {
		if node, err := p.chain.TrieNode(hash); err == nil {
			nodes = append(nodes, node)
		}
	}
	go p.d.DeliverNodeData(p.id, nodes)
	return nil, eth.ErrLegacyRequest
}

// TestFastSyncPinnedPivotOnRealChain runs a pinned fast sync between two real
// chains, across two epoch switches, and then offers the synced node a heavier
// branch. The branch replaces the epoch switch below the pivot with one that
// names only the attacker, who certifies every block on top of it.
//
//	honest:   0 (v2 switch) ... 900 (epoch switch) ... 1800 (epoch switch) ... 1810 (pivot) ... 1880
//	attacker:                                    1799 - 1800' ... 1900'
func TestFastSyncPinnedPivotOnRealChain(t *testing.T) {
	t.Parallel()
	const (
		switchNumber = uint64(1800)
		gapNumber    = uint64(1350)
		pivotNumber  = uint64(1810)
		headNumber   = uint64(1880)
		sideNumber   = uint64(1900)
	)
	newSigner := func(key *ecdsa.PrivateKey) (common.Address, func(accounts.Account, []byte) ([]byte, error)) {
		addr, signFn, err := getSignerAndSignFn(key)
		require.NoError(t, err)
		return addr, signFn
	}
	signerKey, err := crypto.GenerateKey()
	require.NoError(t, err)
	signer, signFn := newSigner(signerKey)
	voter, voterSignFn := newSigner(voterKey)
	attackerKey, err := crypto.GenerateKey()
	require.NoError(t, err)
	attacker, attackerSignFn := newSigner(attackerKey)

	masternodes := getMasternodesList(signer)
	genesis := verifiableV2Genesis(masternodes)
	source := openV2Chain(t, rawdb.NewMemoryDatabase(), genesis)
	root := source.Genesis().Root().Hex() // no block changes the state

	var honest types.Blocks
	parent := source.Genesis()
	for n := uint64(1); n <= headNumber; n++ {
		block := CreateBlock(source, genesis.Config, parent, int(n), int64(n), signer.Hex(), signer, signFn, nil, nil, root)
		if masternodes[n%genesis.Config.XDPoS.Epoch%uint64(len(masternodes))] == voter {
			// CreateBlock seals the voter's rounds with another key, to make it
			// look penalized.
			header := block.Header()
			header.Coinbase = voter
			sealHeader(source, header, voter, voterSignFn)
			block = types.NewBlockWithHeader(header)
		}
		honest = append(honest, block)
		parent = block
	}
	_, err = source.InsertChain(honest)
	require.NoError(t, err, "the honest chain passes full verification")
	pivot := source.GetHeaderByNumber(pivotNumber)

	db := rawdb.NewMemoryDatabase()
	synced := openV2Chain(t, db, genesis)
	d := downloader.New(db, new(event.TypeMux), synced, nil, func(id string, _ downloader.Peer) {
		t.Errorf("honest peer %s dropped", id)
	}, func(*types.Header) error { return nil })
	defer d.Terminate()
	d.SetPivotBlock(pivotNumber, pivot.Hash(), pivot.Root)
	peer := &chainPeer{id: "honest", chain: source, d: d}
	require.NoError(t, d.RegisterPeer(peer.id, 100, peer))
	head, td := peer.Head()
	require.NoError(t, d.Synchronise(peer.id, head, td, downloader.FastSync))

	require.Equal(t, head, synced.CurrentBlock().Hash())
	anchorNumber, anchorHash, ok := rawdb.ReadFastSyncEpochAnchor(db)
	require.True(t, ok, "the pinned pivot is recorded")
	assert.Equal(t, pivotNumber, anchorNumber)
	assert.Equal(t, pivot.Hash(), anchorHash)
	gapHash := source.GetCanonicalHash(gapNumber)
	snap, err := engine_v2.LoadSnapshot(db, gapHash)
	require.NoError(t, err, "the snapshot of a gap block below the pivot is derived from its state")
	assert.Equal(t, masternodes, snap.NextEpochCandidates)

	// The attacker's switch keeps the honest certificate for its parent.
	forgedSwitch := source.GetHeaderByNumber(switchNumber)
	forgedSwitch.Validators = attacker.Bytes()
	forgedSwitch.Coinbase = attacker
	sealHeader(source, forgedSwitch, attacker, attackerSignFn)
	side := types.Blocks{types.NewBlockWithHeader(forgedSwitch)}
	for n := switchNumber + 1; n <= sideNumber; n++ {
		parent := side[len(side)-1]
		header := types.CopyHeader(forgedSwitch)
		header.Number = new(big.Int).SetUint64(n)
		header.ParentHash = parent.Hash()
		header.Time = parent.Time() + 10
		header.Validators = nil
		header.Extra = generateV2Extra(int64(n), parent, attacker, attackerSignFn, []*ecdsa.PrivateKey{attackerKey})
		sealHeader(source, header, attacker, attackerSignFn)
		side = append(side, types.NewBlockWithHeader(header))
	}
	assertSideRefused := func(t *testing.T, chain *core.BlockChain, want error) {
		t.Helper()
		_, err := chain.InsertChain(side)
		assert.ErrorIs(t, err, want)
		assert.Equal(t, head, chain.CurrentBlock().Hash(), "the forged branch moved the head")
		assert.Equal(t, honest[switchNumber-1].Hash(), chain.GetCanonicalHash(switchNumber))
	}

	t.Run("heavier forged branch", func(t *testing.T) {
		assertSideRefused(t, synced, utils.ErrValidatorsNotLegit)
	})

	t.Run("after a restart without the gap snapshot", func(t *testing.T) {
		restarted := openV2Chain(t, db, genesis)
		adaptor := restarted.Engine().(*XDPoS.XDPoS)
		engine := adaptor.EngineV2
		epochSwitch := restarted.GetHeaderByNumber(switchNumber)
		assert.True(t, engine.HeaderOnFastSyncAnchor(epochSwitch), "the anchor is loaded from the database")
		assert.False(t, engine.HeaderOnFastSyncAnchor(restarted.GetHeaderByNumber(pivotNumber+1)))
		assert.False(t, engine.HeaderOnFastSyncAnchor(forgedSwitch))

		rawdb.DeleteXdposSnapshot(db, gapHash)

		// The reduced pass a resumed fast sync runs over the headers below its pivot.
		var headers []*types.Header
		for n := switchNumber - 5; n <= pivotNumber; n++ {
			headers = append(headers, restarted.GetHeaderByNumber(n))
		}
		_, results := adaptor.VerifyHeaders(restarted, headers, make([]bool, len(headers)))
		for _, header := range headers {
			assert.NoError(t, <-results, "header %d", header.Number)
		}
		_, err := engine.GetSnapshot(restarted, epochSwitch)
		require.ErrorIs(t, err, consensus.ErrGapSnapshotUnavailable, "nothing may have restored the snapshot")

		assert.NoError(t, engine.CheckEpochSwitchMasternodes(restarted, epochSwitch))
		assert.NoError(t, adaptor.VerifyHeader(restarted, epochSwitch, true))
		assertSideRefused(t, restarted, consensus.ErrGapSnapshotUnavailable)
	})
}
