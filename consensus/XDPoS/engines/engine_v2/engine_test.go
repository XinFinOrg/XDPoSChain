package engine_v2

import (
	"math/big"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/countdown"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
)

func TestNewRequiresStartupValidatedV2Config(t *testing.T) {
	chainConfig := params.TestnetChainConfig.Clone()
	chainConfig.XDPoS = chainConfig.XDPoS.Clone()
	chainConfig.XDPoS.V2 = nil

	engine, err := New(chainConfig, rawdb.NewMemoryDatabase(), make(chan int), make(chan types.Round, 1))
	assert.Nil(t, engine)
	assert.EqualError(t, err, "engine_v2.New requires startup-validated XDPoS V2 config")
}

func TestNewRejectsInvalidSchedule(t *testing.T) {
	chainConfig := params.TestXDPoSMockChainConfig.Clone()
	chainConfig.XDPoS.Gap = chainConfig.XDPoS.Epoch

	engine, err := New(chainConfig, rawdb.NewMemoryDatabase(), make(chan int), make(chan types.Round, 1))
	assert.Nil(t, engine)
	assert.ErrorIs(t, err, params.ErrInvalidEpochGap)
}

// After a head rewind the stored highestQuorumCert can still name a block the
// chain reader no longer holds. The lookup must then return nil, leaving the
// caller (XDPoS.FindParentBlockToAssign) to fall back to the current head, and
// must not panic or fabricate a parent.
func TestFindParentBlockToAssignStaleQC(t *testing.T) {
	x, chain, _ := newRepairFixture(t, 1350, []common.Address{{0x1}}, []*big.Int{big.NewInt(10)})
	x.highestQuorumCert = &types.QuorumCert{
		ProposedBlockInfo: &types.BlockInfo{
			Hash:   common.Hash{0x1},
			Round:  types.Round(1),
			Number: big.NewInt(1349),
		},
		Signatures: []types.Signature{},
	}

	assert.Nil(t, x.FindParentBlockToAssign(chain))
}

// finalizeTestChain answers the chain lookups Finalize makes, without a real
// chain behind it.
type finalizeTestChain struct {
	config *params.ChainConfig
	parent *types.Header
}

func (c *finalizeTestChain) Config() *params.ChainConfig                 { return c.config }
func (c *finalizeTestChain) CurrentHeader() *types.Header                { return c.parent }
func (c *finalizeTestChain) GetHeader(common.Hash, uint64) *types.Header { return c.parent }
func (c *finalizeTestChain) GetHeaderByNumber(uint64) *types.Header      { return c.parent }
func (c *finalizeTestChain) GetHeaderByHash(common.Hash) *types.Header   { return c.parent }
func (c *finalizeTestChain) GetBlock(common.Hash, uint64) *types.Block   { return nil }

// A miner that already sealed a block at this or a later round must still be
// able to finalize imported epoch-switch blocks: yourturn reports ErrAlreadyMined
// from local bookkeeping, and Finalize skips the reward-file step instead of
// failing the import.
func TestFinalizeToleratesAlreadyMinedRound(t *testing.T) {
	switchBlock := uint64(30000)
	db := rawdb.NewMemoryDatabase()
	x := &XDPoS_v2{
		config: &params.XDPoSConfig{
			Epoch: 900,
			Gap:   450,
			V2: &params.V2{
				SwitchBlock: new(big.Int).SetUint64(switchBlock),
			},
		},
		db:        db,
		snapshots: lru.NewCache[common.Hash, *SnapshotV2](utils.InMemorySnapshots),
	}
	x.HookReward = func(chain consensus.ChainReader, state vm.StateDB, parentState *state.StateDB, header *types.Header) (map[string]interface{}, error) {
		return map[string]interface{}{}, nil
	}

	// Numbering the block as V2.SwitchBlock makes IsEpochSwitch answer true
	// without decoding a quorum certificate; the empty extra field then leaves
	// the round at zero, which yourturn reports as already mined.
	parent := &types.Header{Number: new(big.Int).SetUint64(switchBlock - 1), GasLimit: 8_000_000}
	header := &types.Header{Number: new(big.Int).SetUint64(switchBlock), ParentHash: parent.Hash(), GasLimit: 8_000_000}
	chain := &finalizeTestChain{config: params.TestChainConfig, parent: parent}

	oldRewardFolder := common.StoreRewardFolder
	common.StoreRewardFolder = t.TempDir()
	defer func() { common.StoreRewardFolder = oldRewardFolder }()

	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(db))
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	if _, err := x.Finalize(chain, header, statedb, statedb, nil, nil, nil); err != nil {
		t.Fatalf("Finalize rejected an already-mined round: %v", err)
	}
	if entries, err := os.ReadDir(common.StoreRewardFolder); err != nil {
		t.Fatalf("read reward folder: %v", err)
	} else if len(entries) != 0 {
		t.Fatalf("Finalize wrote %d reward file(s) for an already-mined round", len(entries))
	}
}

// A yourturn failure that is not ErrAlreadyMined is still this node's bookkeeping:
// the import path must not fail the block for it.
func TestFinalizeToleratesYourturnBookkeepingError(t *testing.T) {
	switchBlock := uint64(30000)
	db := rawdb.NewMemoryDatabase()
	x := &XDPoS_v2{
		config: &params.XDPoSConfig{
			Epoch: 900,
			Gap:   450,
			V2: &params.V2{
				SwitchBlock: new(big.Int).SetUint64(switchBlock),
			},
		},
		db:                   db,
		snapshots:            lru.NewCache[common.Hash, *SnapshotV2](utils.InMemorySnapshots),
		round2epochBlockInfo: lru.NewCache[types.Round, *types.BlockInfo](utils.InMemoryRound2Epochs),
	}
	x.HookReward = func(chain consensus.ChainReader, state vm.StateDB, parentState *state.StateDB, header *types.Header) (map[string]interface{}, error) {
		return map[string]interface{}{}, nil
	}

	// The header carries a decodable epoch-switch certificate, so IsEpochSwitch
	// answers true; the parent is not the switch block and has no decodable extra,
	// so yourturn fails inside isEpochSwitchAtRound instead of ErrAlreadyMined.
	extra, err := (&types.ExtraFields_v2{
		Round: 900,
		QuorumCert: &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{
			Number: new(big.Int).SetUint64(switchBlock + 9),
		}},
	}).EncodeToBytes()
	if err != nil {
		t.Fatalf("encode extra: %v", err)
	}
	parent := &types.Header{Number: new(big.Int).SetUint64(switchBlock + 9), GasLimit: 8_000_000}
	header := &types.Header{
		Number:     new(big.Int).SetUint64(switchBlock + 10),
		ParentHash: parent.Hash(),
		GasLimit:   8_000_000,
		Extra:      extra,
	}
	chain := &finalizeTestChain{config: params.TestChainConfig, parent: parent}

	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(db))
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	if _, err := x.Finalize(chain, header, statedb, statedb, nil, nil, nil); err != nil {
		t.Fatalf("Finalize failed on a yourturn bookkeeping error: %v", err)
	}
}

func TestVerifySyncInfoMessageNilInputs(t *testing.T) {
	x := &XDPoS_v2{
		highestQuorumCert: &types.QuorumCert{
			ProposedBlockInfo: &types.BlockInfo{
				Hash:   common.Hash{0x01},
				Round:  types.Round(1),
				Number: big.NewInt(1),
			},
		},
		highestTimeoutCert: &types.TimeoutCert{Round: types.Round(1)},
	}
	chain := &numberChain{headers: map[uint64]*types.Header{}}

	cases := []struct {
		name     string
		syncInfo *types.SyncInfo
	}{
		{name: "nil syncInfo", syncInfo: nil},
		{
			name: "nil HighestQuorumCert",
			syncInfo: &types.SyncInfo{
				HighestTimeoutCert: &types.TimeoutCert{Round: types.Round(2)},
			},
		},
		{
			name: "nil ProposedBlockInfo",
			syncInfo: &types.SyncInfo{
				HighestQuorumCert:  &types.QuorumCert{},
				HighestTimeoutCert: &types.TimeoutCert{Round: types.Round(2)},
			},
		},
		{
			name: "nil ProposedBlockInfo.Number",
			syncInfo: &types.SyncInfo{
				HighestQuorumCert: &types.QuorumCert{
					ProposedBlockInfo: &types.BlockInfo{
						Hash:  common.Hash{0x02},
						Round: types.Round(2),
					},
				},
				HighestTimeoutCert: &types.TimeoutCert{Round: types.Round(2)},
			},
		},
		{
			name: "nil HighestTimeoutCert",
			syncInfo: &types.SyncInfo{
				HighestQuorumCert: &types.QuorumCert{
					ProposedBlockInfo: &types.BlockInfo{
						Hash:   common.Hash{0x02},
						Round:  types.Round(2),
						Number: big.NewInt(2),
					},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			verified, err := x.VerifySyncInfoMessage(chain, tc.syncInfo)
			assert.False(t, verified)
			assert.Error(t, err)
		})
	}
}

func TestVerifyBlockInfoNilInputs(t *testing.T) {
	x := &XDPoS_v2{
		config: &params.XDPoSConfig{
			Epoch: 900,
			V2:    &params.V2{SwitchBlock: big.NewInt(900)},
		},
	}
	header := &types.Header{Number: big.NewInt(901)}
	nilNumberHeader := &types.Header{}
	chain := &numberChain{headers: map[uint64]*types.Header{901: header}}

	cases := []struct {
		name      string
		blockInfo *types.BlockInfo
		header    *types.Header
	}{
		{name: "nil blockInfo without header", blockInfo: nil, header: nil},
		{name: "nil blockInfo with header", blockInfo: nil, header: header},
		{
			name:      "nil blockInfo.Number with matching header",
			blockInfo: &types.BlockInfo{Hash: header.Hash(), Round: types.Round(1)},
			header:    header,
		},
		{
			name:      "nil blockHeader.Number with matching hash",
			blockInfo: &types.BlockInfo{Hash: nilNumberHeader.Hash(), Number: big.NewInt(901), Round: types.Round(1)},
			header:    nilNumberHeader,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := x.VerifyBlockInfo(chain, tc.blockInfo, tc.header)
			assert.Error(t, err)
		})
	}
}

type pairCheckingChain struct {
	finalizeTestChain
	t *testing.T
}

func (c *pairCheckingChain) GetBlock(hash common.Hash, number uint64) *types.Block {
	want := common.BigToHash(big.NewInt(int64(number - 99)))
	if hash != want {
		c.t.Errorf("FindParentBlockToAssign observed torn QC pair: number=%d hash=%x want=%x", number, hash, want)
		return nil
	}
	return types.NewBlockWithHeader(&types.Header{Number: new(big.Int).SetUint64(number)})
}

func TestVerifySyncInfoAndFindParentConcurrentWithCertUpdates(t *testing.T) {
	x := &XDPoS_v2{
		highestQuorumCert: &types.QuorumCert{
			ProposedBlockInfo: &types.BlockInfo{
				Hash:   common.BigToHash(big.NewInt(1)),
				Round:  types.Round(10),
				Number: big.NewInt(100),
			},
		},
		highestTimeoutCert: &types.TimeoutCert{
			Round: types.Round(10),
		},
	}
	chain := &pairCheckingChain{
		finalizeTestChain: finalizeTestChain{config: params.TestChainConfig},
		t:                 t,
	}
	staleSyncInfo := &types.SyncInfo{
		HighestQuorumCert: &types.QuorumCert{
			ProposedBlockInfo: &types.BlockInfo{
				Hash:   common.Hash{0x2},
				Round:  types.Round(5),
				Number: big.NewInt(95),
			},
		},
		HighestTimeoutCert: &types.TimeoutCert{
			Round: types.Round(5),
		},
	}
	x.syncQCRound.Store(10)
	x.syncTCRound.Store(10)

	x.lock.Lock()
	if verified, err := x.VerifySyncInfoMessage(chain, staleSyncInfo); err != nil || verified {
		x.lock.Unlock()
		t.Fatalf("VerifySyncInfoMessage under write lock = (%v, %v), want (false, nil)", verified, err)
	}
	x.lock.Unlock()

	var wg sync.WaitGroup
	start := make(chan struct{})
	wg.Go(func() {
		<-start
		for i := range 500 {
			round := types.Round(10 + i)
			x.SetPropertiesFaker(
				&types.QuorumCert{
					ProposedBlockInfo: &types.BlockInfo{
						Hash:   common.BigToHash(big.NewInt(int64(i + 1))),
						Round:  round,
						Number: big.NewInt(int64(100 + i)),
					},
				},
				&types.TimeoutCert{Round: round},
			)
		}
	})
	wg.Go(func() {
		<-start
		for range 500 {
			verified, err := x.VerifySyncInfoMessage(chain, staleSyncInfo)
			if err != nil || verified {
				t.Errorf("VerifySyncInfoMessage = (%v, %v), want (false, nil)", verified, err)
				return
			}
		}
	})
	wg.Go(func() {
		<-start
		for range 500 {
			if parent := x.FindParentBlockToAssign(chain); parent == nil {
				t.Errorf("FindParentBlockToAssign returned nil for consistent QC pair")
				return
			}
		}
	})
	close(start)
	wg.Wait()
}

func TestVerifyVoteAndTimeoutConcurrentWithRoundUpdates(t *testing.T) {
	x := &XDPoS_v2{
		currentRound: types.Round(10),
	}
	x.relayRound.Store(10)
	chain := &finalizeTestChain{config: params.TestChainConfig}
	staleVote := &types.Vote{
		ProposedBlockInfo: &types.BlockInfo{
			Hash:   common.Hash{0x1},
			Round:  types.Round(5),
			Number: big.NewInt(95),
		},
	}
	staleTimeout := &types.Timeout{
		Round: types.Round(5),
	}

	x.lock.Lock()
	if verified, err := x.VerifyVoteMessage(chain, staleVote); err != nil || verified {
		x.lock.Unlock()
		t.Fatalf("VerifyVoteMessage under write lock = (%v, %v), want (false, nil)", verified, err)
	}
	if verified, err := x.VerifyTimeoutMessage(chain, staleTimeout); err != nil || verified {
		x.lock.Unlock()
		t.Fatalf("VerifyTimeoutMessage under write lock = (%v, %v), want (false, nil)", verified, err)
	}
	x.lock.Unlock()

	var wg sync.WaitGroup
	start := make(chan struct{})
	wg.Go(func() {
		<-start
		for i := range 500 {
			x.SetNewRoundFaker(chain, types.Round(10+i), false)
		}
	})
	wg.Go(func() {
		<-start
		for range 500 {
			verified, err := x.VerifyVoteMessage(chain, staleVote)
			if err != nil || verified {
				t.Errorf("VerifyVoteMessage = (%v, %v), want (false, nil)", verified, err)
				return
			}
		}
	})
	wg.Go(func() {
		<-start
		for range 500 {
			verified, err := x.VerifyTimeoutMessage(chain, staleTimeout)
			if err != nil || verified {
				t.Errorf("VerifyTimeoutMessage = (%v, %v), want (false, nil)", verified, err)
				return
			}
		}
	})
	close(start)
	wg.Wait()
}

// processQC and processTC must store each new certificate's round in the
// mirror VerifySyncInfoMessage reads without lock.
func TestProcessCertsUpdateSyncRounds(t *testing.T) {
	proposed := &types.Header{Number: big.NewInt(100)}
	x := &XDPoS_v2{
		config: &params.XDPoSConfig{
			V2: &params.V2{SwitchBlock: big.NewInt(1000)},
		},
		currentRound: types.Round(100),
		highestQuorumCert: &types.QuorumCert{
			ProposedBlockInfo: &types.BlockInfo{Round: types.Round(1), Number: big.NewInt(1)},
		},
		highestTimeoutCert: &types.TimeoutCert{Round: types.Round(1)},
	}
	chain := &finalizeTestChain{config: params.TestChainConfig, parent: proposed}

	qc := &types.QuorumCert{
		ProposedBlockInfo: &types.BlockInfo{Hash: proposed.Hash(), Round: types.Round(7), Number: proposed.Number},
	}
	if err := x.processQC(chain, qc); err != nil {
		t.Fatalf("processQC: %v", err)
	}
	if got := x.syncQCRound.Load(); got != 7 {
		t.Errorf("syncQCRound = %d, want 7", got)
	}

	if err := x.processTC(chain, &types.TimeoutCert{Round: types.Round(9)}); err != nil {
		t.Fatalf("processTC: %v", err)
	}
	if got := x.syncTCRound.Load(); got != 9 {
		t.Errorf("syncTCRound = %d, want 9", got)
	}
}

func TestCommitRewindAndRestoreUpdateSyncQCRound(t *testing.T) {
	timer, err := countdown.NewExpCountDown(time.Hour, 0, 0)
	if err != nil {
		t.Fatalf("NewExpCountDown: %v", err)
	}
	t.Cleanup(timer.StopTimer)

	x := &XDPoS_v2{
		config: &params.XDPoSConfig{
			V2: &params.V2{SwitchBlock: big.NewInt(1000)},
		},
		timeoutWorker: timer,
		currentRound:  types.Round(100),
		highestQuorumCert: &types.QuorumCert{
			ProposedBlockInfo: &types.BlockInfo{
				Hash:   common.Hash{0x1},
				Round:  types.Round(55),
				Number: big.NewInt(1055),
			},
		},
		highestTimeoutCert: &types.TimeoutCert{Round: types.Round(1)},
		provenDescendants:  lru.NewCache[common.Hash, struct{}](provenDescendantsLimit),
	}
	x.syncQCRound.Store(55)
	x.highestCommitBlock.Store(&types.BlockInfo{
		Hash:   common.Hash{0x2},
		Round:  types.Round(50),
		Number: big.NewInt(1050),
	})
	chain := &finalizeTestChain{config: params.TestChainConfig}

	x.RewindCommittedBlock(chain, &types.Header{Number: big.NewInt(1000)})
	if got := x.syncQCRound.Load(); got != 0 {
		t.Fatalf("syncQCRound after RewindCommittedBlock = %d, want 0", got)
	}

	restoredQC := &types.QuorumCert{
		ProposedBlockInfo: &types.BlockInfo{
			Hash:   common.Hash{0x3},
			Round:  types.Round(12),
			Number: big.NewInt(1012),
		},
	}
	x.raiseToRestoredCommit(chain, restoredQC, nil)
	if got := x.syncQCRound.Load(); got != 12 {
		t.Fatalf("syncQCRound after raiseToRestoredCommit (raise) = %d, want 12", got)
	}

	x.highestQuorumCert = &types.QuorumCert{
		ProposedBlockInfo: &types.BlockInfo{
			Hash:   common.Hash{0x99},
			Round:  types.Round(25),
			Number: big.NewInt(1025),
		},
	}
	x.syncQCRound.Store(25)
	x.raiseToRestoredCommit(chain, restoredQC, nil)
	if got := x.syncQCRound.Load(); got != 12 {
		t.Fatalf("syncQCRound after raiseToRestoredCommit (off-commit replace) = %d, want 12", got)
	}
}
