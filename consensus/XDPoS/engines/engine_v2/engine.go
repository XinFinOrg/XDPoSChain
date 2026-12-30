package engine_v2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/countdown"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/consensus/clique"
	"github.com/XinFinOrg/XDPoSChain/consensus/misc"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/metrics"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/trie"
	"golang.org/x/sync/errgroup"
)

// skippedProposedBlock counts skips at this engine's two gates, once per
// handler invocation. It is the alert target for reorg-race stalls; the wiring
// bug keeps its own counter (consensus/unjudgeable-proposed-block).
var skippedProposedBlock = metrics.NewRegisteredCounter("consensus/skipped-proposed-block", nil)

type XDPoS_v2 struct {
	config       *params.XDPoSConfig // Consensus engine configuration parameters
	db           ethdb.Database      // Database to store and retrieve snapshot checkpoints
	isInitilised bool                // status of v2 variables
	whosTurn     common.Address      // Record waiting for who to mine

	switchPin *params.V2SwitchBlockPin

	snapshots       *lru.Cache[common.Hash, *SnapshotV2]            // Snapshots for gap block
	signatures      *utils.SigLRU                                   // Signatures of recent blocks to speed up mining
	epochSwitches   *lru.Cache[common.Hash, *types.EpochSwitchInfo] // infos of epoch: master nodes, epoch switch block info, parent of that info
	verifiedHeaders *lru.Cache[common.Hash, struct{}]

	// only contains epoch switch block info
	// input: round, output: infos of epoch switch block and next epoch switch block info
	round2epochBlockInfo *lru.Cache[types.Round, *types.BlockInfo]

	signer   common.Address  // Ethereum address of the signing key
	signFn   clique.SignerFn // Signer function to authorize hashes with
	lock     sync.RWMutex    // Protects the signer fields
	signLock sync.RWMutex    // Protects the signer fields

	BroadcastCh  chan interface{}
	minePeriodCh chan int
	newRoundCh   chan types.Round

	quit         chan struct{} // Closed by Close to stop the background goroutines
	periodicDone chan struct{} // Closed by periodicJob on the way out
	closeOnce    sync.Once

	timeoutWorker *countdown.CountdownTimer // Timer to generate broadcast timeout msg if threashold reached
	timeoutCount  int                       // number of timeout being sent

	timeoutPool *utils.Pool
	// futureTimeouts holds at most one verified timeout per signer and gap
	// number for futureTimeoutRound, which is currentRound+1 when it was
	// filled: the same slots the timeout pool gives. The timeout pool is
	// cleared on every new round, so these are kept apart and moved into it
	// by setNewRound. Protected by lock.
	futureTimeouts     map[futureTimeoutKey]*types.Timeout
	futureTimeoutRound types.Round
	// relayRound mirrors currentRound for RelayVote, RelayTimeout, and
	// tcRoundInWindow, which run without lock. voteRelay and timeoutRelay hold
	// what they relayed.
	relayRound            atomic.Uint64
	voteRelay             relaySeen
	timeoutRelay          relaySeen
	votePool              *utils.Pool
	currentRound          types.Round
	highestSelfMinedRound types.Round
	highestVotedRound     types.Round
	highestQuorumCert     *types.QuorumCert
	// lockQuorumCert in XDPoS Consensus 2.0, used in voting rule
	lockQuorumCert     *types.QuorumCert
	highestTimeoutCert *types.TimeoutCert
	// highestCommitBlock is the committed block. Every write holds x.lock and commitMu, so a
	// read under either lock sees a value that cannot change until the lock is released.
	// GetLatestCommittedBlockInfo loads it without a lock.
	highestCommitBlock atomic.Pointer[types.BlockInfo]
	// commitMu serialises the publication of a new committed block with a chain reorg that
	// checked the committed block and is still rewriting the canonical chain (see
	// HoldCommittedBlock). It is a leaf lock: its holder takes no other lock. Writers take it
	// while holding x.lock, so a holder of commitMu must never wait on x.lock.
	commitMu sync.Mutex
	// provenCommit and provenDescendants cache the ancestry proofs of
	// conflictsWithCommittedBlock: blocks known to descend from the committed
	// block provenCommit. Ancestry is linked by hash, so a proof never goes
	// stale and no reorg touches it. The cache is dropped only when the commit
	// moves, because a block that descends from the old commit may sit on a
	// branch off the new one. Protected by lock.
	provenCommit      common.Hash
	provenDescendants *lru.Cache[common.Hash, struct{}]
	// votedRoundErr is set when the highest voted round persisted by an
	// earlier run cannot be read. The round is then unknown, and sendVote
	// refuses to vote while it is set. Protected by lock.
	votedRoundErr error

	latestReward         map[string]interface{}
	latestRewardBlocknum uint64

	HookReward  func(chain consensus.ChainReader, state vm.StateDB, parentState *state.StateDB, header *types.Header) (map[string]interface{}, error)
	HookPenalty func(chain consensus.ChainReader, number *big.Int, parentHash common.Hash, candidates []common.Address) ([]common.Address, error)

	// HookSyncing reports whether the node is currently downloading the chain.
	// Wired from the eth backend, where the downloader is reachable. May be nil
	// in contexts without a downloader (e.g. unit tests); treat nil as "not syncing".
	HookSyncing func() bool

	ForensicsProcessor *Forensics

	votePoolCollectionTime time.Time

	// fastSyncAnchor is the pivot of a fast sync whose hash the operator pinned.
	// fastSyncAnchorMu guards it. Header verification reads it without holding
	// x.lock, so it has its own mutex.
	fastSyncAnchor   epochAnchor
	fastSyncAnchorMu sync.Mutex
}

func New(chainConfig *params.ChainConfig, db ethdb.Database, minePeriodCh chan int, newRoundCh chan types.Round) (*XDPoS_v2, error) {
	return newEngine(chainConfig, db, minePeriodCh, newRoundCh, true)
}

// NewFaker builds an engine without judging the XDPoS schedule: the faker is
// the declared unvalidated path (#2743).
func NewFaker(chainConfig *params.ChainConfig, db ethdb.Database, minePeriodCh chan int, newRoundCh chan types.Round) (*XDPoS_v2, error) {
	return newEngine(chainConfig, db, minePeriodCh, newRoundCh, false)
}

func newEngine(chainConfig *params.ChainConfig, db ethdb.Database, minePeriodCh chan int, newRoundCh chan types.Round, validateSchedule bool) (*XDPoS_v2, error) {
	if chainConfig == nil {
		return nil, errors.New("engine_v2.New requires startup-validated XDPoS V2 config")
	}
	config := chainConfig.XDPoS
	// Startup paths validate external chain config before constructing engine_v2.
	// Keep this guard for direct internal callers so invalid state fails fast
	// instead of nil-dereferencing deeper in constructor setup.
	if config == nil || config.V2 == nil || config.V2.SwitchBlock == nil || config.V2.CurrentConfig == nil || len(config.V2.AllConfigs) == 0 {
		return nil, errors.New("engine_v2.New requires startup-validated XDPoS V2 config")
	}
	if validateSchedule {
		if err := config.CheckSchedule(); err != nil {
			return nil, err
		}
	}
	// Setup timeoutTimer
	duration := time.Duration(config.V2.CurrentConfig.TimeoutPeriod) * time.Second
	timeoutTimer, err := countdown.NewExpCountDown(duration, config.V2.CurrentConfig.ExpTimeoutConfig.Base, config.V2.CurrentConfig.ExpTimeoutConfig.MaxExponent)
	if err != nil {
		log.Crit("create exp countdown", "err", err)
	}

	timeoutPool := utils.NewPool()
	votePool := utils.NewPool()
	engine := &XDPoS_v2{
		config:       config,
		db:           db,
		isInitilised: false,
		switchPin:    chainConfig.PinnedV2SwitchBlock(),

		fastSyncAnchor: loadEpochAnchor(db),

		signatures: lru.NewCache[common.Hash, common.Address](utils.InMemorySnapshots),

		verifiedHeaders: lru.NewCache[common.Hash, struct{}](utils.InMemorySnapshots),
		snapshots:       lru.NewCache[common.Hash, *SnapshotV2](utils.InMemorySnapshots),
		epochSwitches:   lru.NewCache[common.Hash, *types.EpochSwitchInfo](int(utils.InMemoryEpochs)),
		timeoutWorker:   timeoutTimer,
		BroadcastCh:     make(chan interface{}),
		minePeriodCh:    minePeriodCh,
		newRoundCh:      newRoundCh,
		quit:            make(chan struct{}),
		periodicDone:    make(chan struct{}),

		round2epochBlockInfo: lru.NewCache[types.Round, *types.BlockInfo](utils.InMemoryRound2Epochs),

		timeoutPool: timeoutPool,
		votePool:    votePool,

		highestSelfMinedRound: types.Round(0),

		highestTimeoutCert: &types.TimeoutCert{
			Round:      types.Round(0),
			Signatures: []types.Signature{},
		},
		highestQuorumCert:  blankQuorumCert(),
		highestVotedRound:  types.Round(0),
		ForensicsProcessor: NewForensics(),

		provenDescendants: lru.NewCache[common.Hash, struct{}](provenDescendantsLimit),
	}
	// Resume from the highest round this node voted in before a restart, so
	// that it does not vote in that round again. A record that cannot be read
	// leaves the round unknown: the node keeps running but refuses to vote
	// (see sendVote) rather than reading it as "never voted".
	if round, err := rawdb.ReadXdposV2HighestVotedRound(db); err != nil {
		engine.votedRoundErr = err
		log.Error(votedRoundUnknownMsg, "err", err)
	} else {
		engine.highestVotedRound = types.Round(round)
	}
	// Add callback to the timer
	timeoutTimer.OnTimeoutFn = engine.OnCountdownTimeout

	engine.periodicJob()
	config.V2.BuildConfigIndex()

	return engine, nil
}

// blankQuorumCert certifies no block: initial reads its zero hash as not initialised.
func blankQuorumCert() *types.QuorumCert {
	return &types.QuorumCert{
		ProposedBlockInfo: &types.BlockInfo{
			Hash:   common.Hash{},
			Round:  types.Round(0),
			Number: big.NewInt(0),
		},
		Signatures: []types.Signature{},
		GapNumber:  0,
	}
}

// Close stops the periodic pool hygiene job and the countdown timer, and
// returns once both have exited, including any timeout callback already
// running. It is safe to call more than once.
func (x *XDPoS_v2) Close() error {
	x.closeOnce.Do(func() {
		// newEngine sets quit, periodicDone and timeoutWorker together, so a nil
		// quit means no goroutine was ever started for this engine.
		if x.quit == nil {
			return
		}
		close(x.quit)
		x.timeoutWorker.StopTimer()
		// StopTimer joins the timer loop, not the callback goroutines it
		// spawned. A callback that passed its quit check before the close holds
		// x.lock for the whole timeout, so taking the lock waits it out.
		x.lock.Lock()
		x.lock.Unlock()
		<-x.periodicDone
	})
	return nil
}

// quitClosed reports whether Close has started shutting the engine down.
func (x *XDPoS_v2) quitClosed() bool {
	select {
	case <-x.quit:
		return true
	default:
		return false
	}
}

func (x *XDPoS_v2) UpdateParams(header *types.Header) {
	_, round, _, err := x.getExtraFields(header)
	if err != nil {
		log.Error("[UpdateParams] retrieve round failed", "block", header.Number.Uint64(), "err", err)
	}
	x.config.V2.UpdateConfig(uint64(round))

	// Setup timeoutTimer
	currentConfig := x.config.V2.GetCurrentConfig()
	duration := time.Duration(currentConfig.TimeoutPeriod) * time.Second
	err = x.timeoutWorker.SetParams(duration, currentConfig.ExpTimeoutConfig.Base, currentConfig.ExpTimeoutConfig.MaxExponent)
	if err != nil {
		log.Error("[UpdateParams] set params failed", "err", err)
	}
	// avoid deadlock
	go func() {
		select {
		case x.minePeriodCh <- currentConfig.MinePeriod:
		case <-x.quit:
		}
	}()
}

/*
	V2 Block

SignerFn is a signer callback function to request a hash to be signed by a
backing account.
type SignerFn func(accounts.Account, []byte) ([]byte, error)

sigHash returns the hash which is used as input for the delegated-proof-of-stake
signing. It is the hash of the entire header apart from the 65 byte signature
contained at the end of the extra data.
*/
func (x *XDPoS_v2) SignHash(header *types.Header) (hash common.Hash) {
	return sigHash(header)
}

// Initial V2 related parameters
func (x *XDPoS_v2) Initial(chain consensus.ChainReader, header *types.Header) error {
	x.lock.Lock()
	defer x.lock.Unlock()

	if err := x.initial(chain, header); err != nil {
		return err
	}
	// Startup-only repair, skipped for chain readers that cannot open state.
	// Runs under x.lock, which is safe here: Initial is only reached from the
	// startup path before the protocol starts, and the historical state reads
	// do not take any chain locks.
	if gapChain, ok := chain.(GapStateReader); ok {
		x.RepairGapSnapshots(gapChain)
	}
	return nil
}

// ResetHighestVotedRound forgets the highest round this node has voted in, on
// disk and in memory, including a record that could not be read. Only the
// operator rollback at startup (--set-head) calls it: after a coordinated
// rollback the network votes again in rounds this node may already have voted
// in, and a kept record would refuse those votes until the rounds catch up.
// Automatic rewinds must not call it, since the rounds this node voted in are
// still live for the rest of the network.
func (x *XDPoS_v2) ResetHighestVotedRound() error {
	x.lock.Lock()
	defer x.lock.Unlock()

	if err := rawdb.DeleteXdposV2HighestVotedRound(x.db); err != nil {
		return err
	}
	log.Warn("Cleared the highest voted round", "previous", x.highestVotedRound, "unreadable", x.votedRoundErr != nil)
	x.highestVotedRound = 0
	x.votedRoundErr = nil
	return nil
}

// ensureInitialised runs initial once, for the paths that reach the engine before Initial did:
// a node started below the v2 switch block, or rewound to it or below, meets its first v2 header
// in header verification or in YourTurn. Both run concurrently with each other, so the flag is
// checked again under the write lock that initial requires, and only one of them initialises.
// Must not be called with x.lock held: RWMutex is not reentrant.
func (x *XDPoS_v2) ensureInitialised(chain consensus.ChainReader, header *types.Header) error {
	x.lock.RLock()
	initialised := x.isInitilised
	x.lock.RUnlock()
	if initialised {
		return nil
	}
	x.lock.Lock()
	defer x.lock.Unlock()
	if x.isInitilised {
		return nil
	}
	return x.initial(chain, header)
}

// initial sets the v2 parameters from the chain. It must only be called while
// holding x.lock, from either the startup path (Initial) or header verification.
// The startup-only gap snapshot repair is deliberately kept in Initial, not here.
func (x *XDPoS_v2) initial(chain consensus.ChainReader, header *types.Header) error {
	log.Warn("[initial] initial v2 related parameters")

	if x.highestQuorumCert.ProposedBlockInfo.Hash != (common.Hash{}) { // already initialized
		log.Info("[initial] Already initialized", "x.highestQuorumCert.ProposedBlockInfo.Hash", x.highestQuorumCert.ProposedBlockInfo.Hash)
		x.isInitilised = true
		return nil
	}

	// The first v2 snapshot is prepared before highestQuorumCert is set, which
	// marks initialization done: a failure leaves initial to run again in full.
	if _, err := x.getSnapshot(chain, x.bootstrapGapNumber(), true); err != nil {
		log.Error("[initial] Error while preparing the first v2 snapshot", "v2switch", x.config.V2.SwitchBlock.Uint64(), "error", err)
		return err
	}

	var quorumCert *types.QuorumCert
	var err error

	if header.Number.Cmp(x.config.V2.SwitchBlock) == 0 {
		log.Info("[initial] highest QC for consensus v2 first block")
		blockInfo := &types.BlockInfo{
			Hash:   header.Hash(),
			Round:  types.Round(0),
			Number: header.Number,
		}
		gapNumber, _ := x.config.GapBlockNumber(header.Number.Uint64())
		quorumCert = &types.QuorumCert{
			ProposedBlockInfo: blockInfo,
			Signatures:        nil,
			GapNumber:         gapNumber,
		}
		// After a rewind the round is already higher and still live, so it is not lowered.
		if x.currentRound < 1 {
			x.currentRound = 1
			x.relayRound.Store(1)
		}
		x.highestQuorumCert = quorumCert
	} else {
		log.Info("[initial] highest QC from current header")
		quorumCert, _, _, err = x.getExtraFields(header)
		if err != nil {
			return err
		}
		err = x.processQC(chain, quorumCert)
		if err != nil {
			return err
		}
		x.restoreCommittedBlock(chain, header)
	}

	// Initial timeout
	currentConfig := x.config.V2.GetCurrentConfig()
	log.Warn("[initial] miner wait period", "period", currentConfig.MinePeriod)
	// avoid deadlock
	go func() {
		select {
		case x.minePeriodCh <- currentConfig.MinePeriod:
		case <-x.quit:
		}
	}()

	// Kick-off the countdown timer
	// Only kick-off if it is V2 switch block
	// Otherwise it is a lagging node, already kick-off in `processQC`
	if header.Number.Cmp(x.config.V2.SwitchBlock) == 0 {
		x.timeoutWorker.Reset(chain, x.currentRound, x.highestQuorumCert.ProposedBlockInfo.Round)
	}
	x.isInitilised = true

	log.Warn("[initial] finish initialisation")

	return nil
}

// Check if it's my turn to mine a block. Note: The second return value `preIndex` is useless in V2 engine
func (x *XDPoS_v2) YourTurn(chain consensus.ChainReader, parent *types.Header, signer common.Address) (bool, error) {
	if err := x.ensureInitialised(chain, parent); err != nil {
		log.Error("[YourTurn] Error while initialising last v2 variables", "ParentBlockHash", parent.Hash(), "Error", err)
		return false, err
	}

	x.lock.RLock()
	defer x.lock.RUnlock()

	waitedTime := time.Now().Unix() - int64(parent.Time)
	minePeriod := x.config.V2.Config(uint64(x.currentRound)).MinePeriod
	if waitedTime < int64(minePeriod) {
		log.Trace("[YourTurn] wait after mine period", "minePeriod", minePeriod, "waitedTime", waitedTime)
		return false, nil
	}

	round := x.currentRound
	isMyTurn, err := x.yourturn(chain, round, parent, signer)
	if err != nil {
		log.Warn("[Yourturn] Error while checking if i am qualified to mine", "round", round, "error", err)
	}

	return isMyTurn, err
}

// Prepare implements consensus.Engine, preparing all the consensus fields of the
// header for running the transactions on top.
func (x *XDPoS_v2) Prepare(chain consensus.ChainReader, header *types.Header) error {
	x.lock.RLock()
	currentRound := x.currentRound
	highestQC := x.highestQuorumCert
	x.lock.RUnlock()

	if header.ParentHash != highestQC.ProposedBlockInfo.Hash {
		log.Warn("[Prepare] parent hash and QC hash does not match", "blockNum", header.Number, "QCNumber", highestQC.ProposedBlockInfo.Number, "blockHash", header.ParentHash, "QCHash", highestQC.ProposedBlockInfo.Hash)
		return consensus.ErrNotReadyToPropose
	}

	extra := types.ExtraFields_v2{
		Round:      currentRound,
		QuorumCert: highestQC,
	}

	extraBytes, err := extra.EncodeToBytes()
	if err != nil {
		return err
	}
	header.Extra = extraBytes

	header.Nonce = types.BlockNonce{}

	number := header.Number.Uint64()
	parent := chain.GetHeader(header.ParentHash, number-1)

	if parent == nil {
		return consensus.ErrUnknownAncestor
	}

	// Ensure gas settings are bounded
	err = misc.VerifyGaslimit(parent.GasLimit, header.GasLimit)
	if err != nil && parent.Number.Sign() != 0 { // skip genesis block
		return err
	}

	if header.GasUsed > header.GasLimit {
		return fmt.Errorf("gas used exceeded gaslimit, gas used: %d, gas limit: %d", header.GasUsed, header.GasLimit)
	}

	log.Info("Preparing new block!", "Number", number, "Parent Hash", parent.Hash())
	x.signLock.RLock()
	signer := x.signer
	x.signLock.RUnlock()

	isMyTurn, err := x.yourturn(chain, currentRound, parent, signer)
	if err != nil {
		log.Error("[Prepare] Error while checking if it's still my turn to mine", "currentRound", currentRound, "ParentHash", parent.Hash().Hex(), "ParentNumber", parent.Number.Uint64(), "error", err)
		return err
	}
	if !isMyTurn {
		return consensus.ErrNotReadyToMine
	}
	// Set the correct difficulty
	header.Difficulty = x.calcDifficulty(chain, parent, signer)
	log.Debug("CalcDifficulty ", "number", header.Number, "difficulty", header.Difficulty)

	isEpochSwitchBlock, _, err := x.IsEpochSwitch(header)
	if err != nil {
		log.Error("[Prepare] Error while trying to determine if header is an epoch switch during Prepare", "header", header, "Error", err)
		return err
	}
	if isEpochSwitchBlock {
		masterNodes, penalties, err := x.calcMasternodes(chain, header.Number, header.ParentHash, currentRound)
		if err != nil {
			return err
		}
		for _, v := range masterNodes {
			header.Validators = append(header.Validators, v[:]...)
		}
		// A subnet publishes its penalties with the next-epoch candidates
		// instead, in prepareSubnetHeader below.
		if !x.config.IsSubnet {
			for _, v := range penalties {
				header.Penalties = append(header.Penalties, v[:]...)
			}
		}
	}
	if x.config.IsSubnet {
		if err := x.prepareSubnetHeader(chain, header); err != nil {
			return err
		}
	}

	// Mix digest is reserved for now, set to empty
	header.MixDigest = common.Hash{}

	// Ensure the timestamp has the correct delay
	// TODO: Proper deal with time
	// TODO: if timestamp > current time, how to deal with future timestamp
	header.Time = parent.Time + x.config.Period
	if timeNow := uint64(time.Now().Unix()); header.Time < timeNow {
		header.Time = timeNow
	}

	if header.Coinbase != signer {
		log.Error("[Prepare] The mined blocker header coinbase address mismatch with wallet address", "headerCoinbase", header.Coinbase.Hex(), "WalletAddress", signer.Hex())
		return consensus.ErrCoinbaseMismatch
	}

	return nil
}

// Finalize implements consensus.Engine, ensuring no uncles are set, nor block
// rewards given, and returns the final block.
func (x *XDPoS_v2) Finalize(chain consensus.ChainReader, header *types.Header, state vm.StateDB, parentState *state.StateDB, txs []*types.Transaction, uncles []*types.Header, receipts []*types.Receipt) (*types.Block, error) {
	// set block reward

	isEpochSwitch, _, err := x.IsEpochSwitch(header)
	if err != nil {
		log.Error("[Finalize] IsEpochSwitch bug!", "err", err)
		return nil, err
	}
	if x.HookReward != nil && isEpochSwitch {
		rewards, err := x.HookReward(chain, state, parentState, header)
		if err != nil {
			return nil, err
		}

		x.signLock.RLock()
		signer := x.signer
		x.signLock.RUnlock()
		x.lock.Lock()
		x.latestRewardBlocknum = header.Number.Uint64()
		x.latestReward, err = deepCloneJSON(rewards)
		x.lock.Unlock()
		if err != nil {
			log.Error("[Finalize] Error deep cloning latest reward", "err", err, "rewards", rewards)
			return nil, err
		}

		var decodedExtraField types.ExtraFields_v2
		err = utils.DecodeBytesExtraFields(header.Extra, &decodedExtraField)
		if err != nil {
			log.Error("[Finalize] Error when decode extra field to get the round number", "Hash", header.Hash().Hex(), "Number", header.Number.Uint64(), "Error", err)
		}

		parentHeader := chain.GetHeaderByHash(header.ParentHash)
		isMyTurn, err := x.yourturn(chain, decodedExtraField.Round, parentHeader, signer)
		if err != nil {
			// Bookkeeping of this node rather than a fault of the block: yourturn only
			// decides whether the reward file is written, and the import path replays
			// historical and competing epoch-switch blocks through here, where rounds at
			// or below the highest one this node sealed - or a gap snapshot this node
			// cannot read - are ordinary. The rewards above are already applied; the
			// seal-time check still enforces one block per round.
			log.Warn("[Finalize] Error checking myturn, skipping the reward file", "err", err, "round", decodedExtraField.Round, "signer", signer, "parentHeader", parentHeader)
		} else if !isMyTurn { // if myturn use Seal to save file
			x.saveRewardToFile(header.Hash(), header.Number.Uint64())
		}
	}
	parentHeader := chain.GetHeader(header.ParentHash, header.Number.Uint64()-1)
	if parentHeader == nil {
		return nil, consensus.ErrUnknownAncestor
	}

	// Ensure gas settings are bounded
	err = misc.VerifyGaslimit(parentHeader.GasLimit, header.GasLimit)
	if err != nil && parentHeader.Number.Sign() != 0 { // skip genesis block
		return nil, err
	}

	if header.GasUsed > header.GasLimit {
		return nil, fmt.Errorf("gas used exceeded gaslimit, gas used: %d, gas limit: %d", header.GasUsed, header.GasLimit)
	}

	// the state remains as is and uncles are dropped
	header.Root = state.IntermediateRoot(chain.Config().IsEIP158(header.Number))
	header.UncleHash = types.CalcUncleHash(nil)

	// Assemble and return the final block for sealing
	return types.NewBlock(header, &types.Body{Transactions: txs}, receipts, trie.NewStackTrie(nil)), nil
}

// Authorize injects a private key into the consensus engine to mint new blocks with.
func (x *XDPoS_v2) Authorize(signer common.Address, signFn clique.SignerFn) {
	x.signLock.Lock()
	defer x.signLock.Unlock()

	x.signer = signer
	x.signFn = signFn
}

func (x *XDPoS_v2) Author(header *types.Header) (common.Address, error) {
	return ecrecover(header, x.signatures)
}

// Seal implements consensus.Engine, attempting to create a sealed block using
// the local signing credentials.
func (x *XDPoS_v2) Seal(chain consensus.ChainReader, block *types.Block, stop <-chan struct{}) (*types.Block, error) {
	header := block.Header()

	// Sealing the genesis block is not supported
	number := header.Number.Uint64()
	if number == 0 {
		return nil, utils.ErrUnknownBlock
	}

	// Don't hold the signer fields for the entire sealing procedure
	x.signLock.RLock()
	signer, signFn := x.signer, x.signFn
	x.signLock.RUnlock()

	select {
	case <-stop:
		return nil, nil
	default:
	}

	// Sign all the things!
	signature, err := signFn(accounts.Account{Address: signer}, sigHash(header).Bytes())
	if err != nil {
		return nil, err
	}
	header.Validator = signature

	// Mark the highestSelfMinedRound to make sure we only mine once per round
	var decodedExtraField types.ExtraFields_v2
	err = utils.DecodeBytesExtraFields(header.Extra, &decodedExtraField)
	if err != nil {
		log.Error("[Seal] Error when decode extra field to get the round number from v2 block during sealing", "Hash", header.Hash().Hex(), "Number", header.Number.Uint64(), "Error", err)
		return nil, err
	}

	isEpochSwitch, _, err := x.IsEpochSwitch(header)
	if err != nil {
		log.Error("[Seal] IsEpochSwitch bug!", "err", err)
		return nil, err
	}
	if isEpochSwitch {
		parentHeader := chain.GetHeaderByHash(header.ParentHash)
		isMyTurn, err := x.yourturn(chain, decodedExtraField.Round, parentHeader, signer)

		if err != nil {
			log.Error("[Seal] Error checking myturn", "err", err, "round", decodedExtraField.Round, "signer", signer, "parentHeader", parentHeader)
			return nil, err
		}
		if isMyTurn { // if not myturn use Finalize to save file
			x.saveRewardToFile(header.Hash(), header.Number.Uint64())
		}
	}
	x.highestSelfMinedRound = decodedExtraField.Round

	return block.WithSeal(header), nil
}

// CalcDifficulty is the difficulty adjustment algorithm. It returns the difficulty
// that a new block should have based on the previous blocks in the chain and the
// current signer.
func (x *XDPoS_v2) CalcDifficulty(chain consensus.ChainReader, time uint64, parent *types.Header) *big.Int {
	return x.calcDifficulty(chain, parent, x.signer)
}

func (x *XDPoS_v2) IsAuthorisedAddress(chain consensus.ChainReader, header *types.Header, address common.Address) bool {
	snap, err := x.GetSnapshot(chain, header)
	if err != nil {
		// The txpool asks this for every incoming special transaction, also while
		// the node is syncing, when the head snapshot may not be built yet. That is
		// expected, so log at Debug then and keep Error for a synced head.
		logFn := log.Error
		if x.HookSyncing != nil && x.HookSyncing() {
			logFn = log.Debug
		}
		logFn("[IsAuthorisedAddress] Can't get snapshot with at ", "number", header.Number, "hash", header.Hash().Hex(), "err", err)
		return false
	}
	for _, mn := range snap.NextEpochCandidates {
		if mn == address {
			return true
		}
	}
	return false
}

func (x *XDPoS_v2) GetSnapshot(chain consensus.ChainReader, header *types.Header) (*SnapshotV2, error) {
	number := header.Number.Uint64()
	log.Trace("get snapshot", "number", number)
	snap, err := x.getSnapshot(chain, number, false)
	if err != nil {
		return nil, err
	}
	return snap, nil
}

// UpdateMasternodes stores a gap block snapshot and caches it. The write path no
// longer goes through here: core.BlockChain derives the set with
// BuildSnapshotFromState, stores it in the same batch as the chain markers of the
// gap block and publishes it with CacheSnapshot. The method stays as part of the
// engine contract that the XDPoS adaptor exposes.
func (x *XDPoS_v2) UpdateMasternodes(chain consensus.ChainReader, header *types.Header, ms []utils.Masternode) error {
	number := header.Number.Uint64()
	log.Trace("[UpdateMasternodes]", "number", number, "hash", header.Hash())
	if !x.config.IsGapBlock(number) {
		return fmt.Errorf("[UpdateMasternodes] not gap block, number: %d, epoch: %d,gap: %d", number, x.config.Epoch, x.config.Gap)
	}

	masterNodes := []common.Address{}
	for _, m := range ms {
		masterNodes = append(masterNodes, m.Address)
	}

	x.lock.RLock()
	snap := NewSnapshot(number, header.Hash(), masterNodes)
	log.Info("[UpdateMasternodes] take snapshot", "number", number, "hash", header.Hash())
	x.lock.RUnlock()

	err := StoreSnapshot(snap, x.db)
	if err != nil {
		log.Error("[UpdateMasternodes] Error while store snapshot", "hash", header.Hash(), "currentRound", x.currentRound, "error", err)
		return err
	}
	x.snapshots.Add(snap.Hash, snap)

	log.Info("[UpdateMasternodes] New set of masternodes has been updated to snapshot", "number", snap.Number, "hash", snap.Hash)
	for i, n := range ms {
		log.Info("node", "i", i, "addr", n.Address, "stake", n.Stake)
	}

	return nil
}

// CacheSnapshot publishes a snapshot that the caller has already persisted, so
// that readers do not have to load it back. It must only be called once the
// write is durable: caching a snapshot whose write failed would serve a set the
// database does not have and hide the hole it was meant to close.
func (x *XDPoS_v2) CacheSnapshot(snap *SnapshotV2) {
	x.snapshots.Add(snap.Hash, snap)
}

// VerifyUncles implements consensus.Engine, always returning an error for any
// uncles as this consensus mechanism doesn't permit uncles.
func (x *XDPoS_v2) VerifyUncles(chain consensus.ChainReader, block *types.Block) error {
	if len(block.Uncles()) > 0 {
		return errors.New("uncles not allowed in XDPoS_v2")
	}
	return nil
}

func (x *XDPoS_v2) VerifyHeader(chain consensus.ChainReader, header *types.Header, fullVerify bool) error {
	err := x.verifyHeader(chain, header, nil, fullVerify)
	if err != nil {
		log.Debug("[VerifyHeader] Fail to verify header", "fullVerify", fullVerify, "blockNum", header.Number, "blockHash", header.Hash(), "error", err)
	}
	return err
}

// Verify a list of headers
func (x *XDPoS_v2) VerifyHeaders(chain consensus.ChainReader, headers []*types.Header, fullVerifies []bool, abort <-chan struct{}, results chan<- error) {
	go func() {
		for i, header := range headers {
			err := x.verifyHeader(chain, header, headers[:i], fullVerifies[i])
			if err != nil {
				log.Warn("[VerifyHeaders] Fail to verify header", "fullVerify", fullVerifies[i], "blockNum", header.Number, "blockHash", header.Hash(), "error", err)
			}
			select {
			case <-abort:
				return
			case results <- err:
			}
		}
	}()
}

/*
	SyncInfo workflow
*/
// VerifySyncInfoMessage verifies the QC and TC of a SyncInfo. An out-of-window
// TC is dropped and the message requalifies on its QC; true means relayable.
func (x *XDPoS_v2) VerifySyncInfoMessage(chain consensus.ChainReader, syncInfo *types.SyncInfo) (bool, error) {
	/*
		1. Check QC and TC against highest QC TC. Skip if none of them need to be updated
		2. Verify items including:
				- verifyQC
				- verifyTC
		3. Broadcast(Not part of consensus)
	*/

	if syncInfo == nil || syncInfo.HighestQuorumCert == nil || syncInfo.HighestQuorumCert.ProposedBlockInfo == nil || syncInfo.HighestQuorumCert.ProposedBlockInfo.Number == nil || syncInfo.HighestTimeoutCert == nil {
		log.Warn("[VerifySyncInfoMessage] Received nil SyncInfo or missing QC/TC fields")
		return false, errors.New("[VerifySyncInfoMessage] nil syncInfo or missing QC/TC fields")
	}

	if (x.highestQuorumCert.ProposedBlockInfo.Round >= syncInfo.HighestQuorumCert.ProposedBlockInfo.Round) && (x.highestTimeoutCert.Round >= syncInfo.HighestTimeoutCert.Round) {
		log.Debug("[VerifySyncInfoMessage] Round from incoming syncInfo message is no longer qualified", "Highest QC Round", x.highestQuorumCert.ProposedBlockInfo.Round, "Incoming SyncInfo QC Round", syncInfo.HighestQuorumCert.ProposedBlockInfo.Round, "highestTimeoutCert Round", x.highestTimeoutCert.Round, "Incoming syncInfo TC Round", syncInfo.HighestTimeoutCert.Round)
		return false, nil
	}

	// A syncInfo comes from a peer, and every certificate signature costs a
	// public key recovery, so refuse oversized certificates before any lookup
	// or recovery. This is a relay rule only: verifyQC, which also checks the
	// QC in every block header, keeps accepting what it did.
	qc, tc := syncInfo.HighestQuorumCert, syncInfo.HighestTimeoutCert
	if n, limit := len(qc.Signatures), x.certSignatureCap(qc.ProposedBlockInfo.Round); n > limit {
		log.Debug("[VerifySyncInfoMessage] Disqualified syncInfo, QC has too many signatures", "qcRound", qc.ProposedBlockInfo.Round, "signatures", n, "limit", limit)
		return false, nil
	}
	if n, limit := len(tc.Signatures), x.certSignatureCap(tc.Round); n > limit {
		log.Debug("[VerifySyncInfoMessage] Disqualified syncInfo, TC has too many signatures", "tcRound", tc.Round, "signatures", n, "limit", limit)
		return false, nil
	}
	// verifyQC fails, with an Error log, on a block this node does not have: a
	// peer can name any hash, and an honest syncInfo can outrun its block. The
	// node cannot process the QC before the block arrives either.
	if chain.GetHeaderByHash(qc.ProposedBlockInfo.Hash) == nil {
		log.Debug("[VerifySyncInfoMessage] Disqualified syncInfo, QC block is not known yet", "qcRound", qc.ProposedBlockInfo.Round, "qcNumber", qc.ProposedBlockInfo.Number, "qcHash", qc.ProposedBlockInfo.Hash)
		return false, nil
	}

	err := x.verifyQC(chain, syncInfo.HighestQuorumCert, nil)
	if err != nil {
		utils.SigFaultLog(err, log.Warn)("[VerifySyncInfoMessage] SyncInfo message verification failed due to QC", "blockNum", syncInfo.HighestQuorumCert.ProposedBlockInfo.Number, "round", syncInfo.HighestQuorumCert.ProposedBlockInfo.Round, "error", err)
		return false, err
	}

	if !isBlankTC(syncInfo.HighestTimeoutCert) {
		err = x.verifyTC(chain, syncInfo.HighestTimeoutCert)
		if err != nil {
			// A gap the window or local chain rejects is not an authenticity
			// verdict, so drop the certificate, not the QC. It must be removed
			// before the caller's broadcast: SyncInfo.Hash() covers the TC
			// round, so an attached certificate would be relayed and give each
			// forged round its own relay.
			if isTCOutOfWindow(err) || isLocalTCFailure(err) {
				log.Debug("[VerifySyncInfoMessage] Ignored TC, gap number or round out of window or the gap block is unavailable to this node, requalifying the message on the QC", "gapNum", syncInfo.HighestTimeoutCert.GapNumber, "round", syncInfo.HighestTimeoutCert.Round, "error", err)
				syncInfo.HighestTimeoutCert = &types.TimeoutCert{}
				// The forged round that passed the freshness check is gone, so
				// the message requalifies on its QC: not newer than the highest
				// QC has nothing to relay or process. highestQuorumCert is
				// written under the engine lock, so read it under the lock too.
				x.lock.RLock()
				highestQCRound := x.highestQuorumCert.ProposedBlockInfo.Round
				x.lock.RUnlock()
				if syncInfo.HighestQuorumCert.ProposedBlockInfo.Round <= highestQCRound {
					log.Debug("[VerifySyncInfoMessage] Round from incoming syncInfo message is no longer qualified", "Highest QC Round", highestQCRound, "Incoming SyncInfo QC Round", syncInfo.HighestQuorumCert.ProposedBlockInfo.Round)
					return false, nil
				}
				return true, nil
			}
			utils.SigFaultLog(err, log.Warn)("[VerifySyncInfoMessage] SyncInfo message verification failed due to TC", "gapNum", syncInfo.HighestTimeoutCert.GapNumber, "round", syncInfo.HighestTimeoutCert.Round, "error", err)
			return false, err
		}
	} else {
		log.Debug("[VerifySyncInfoMessage] Detected blank TC, sender has no TC yet (fresh restart or new chain), skipping TC verification", "qcRound", syncInfo.HighestQuorumCert.ProposedBlockInfo.Round, "qcNumber", syncInfo.HighestQuorumCert.ProposedBlockInfo.Number, "qcHash", syncInfo.HighestQuorumCert.ProposedBlockInfo.Hash)
	}

	return true, nil
}

// certSignatureCap is the most signatures a relayed certificate for round may
// carry: twice the largest committee that can sign it. A certificate needs one
// per masternode at most; the rest is room for the duplicates verifyQC
// tolerates. That committee is bounded by:
//   - the largest MaxMasternodes of any config in force at or before round:
//     when a config lowers it, the committee chosen under the previous config
//     signs until the next epoch switch;
//   - the last V1 committee's limit, max(MaxMasternodesV2,
//     common.MaxMasternodes): before the first V2 epoch switch, getTCEpochInfo
//     verifies a TC against the switch block's committee, which V1 capped at
//     MaxMasternodesV2 after TIPIncreaseMasternodesBlock and at
//     common.MaxMasternodes before it.
func (x *XDPoS_v2) certSignatureCap(round types.Round) int {
	maxMasternodes := max(x.config.MaxMasternodesV2, common.MaxMasternodes)
	x.config.V2.WithReadOnlyView(func(_ uint64, _ *big.Int, _ *params.V2Config, allConfigs map[uint64]*params.V2Config, _ []uint64) {
		for switchRound, cfg := range allConfigs {
			if cfg != nil && switchRound <= uint64(round) && cfg.MaxMasternodes > maxMasternodes {
				maxMasternodes = cfg.MaxMasternodes
			}
		}
	})
	return 2 * maxMasternodes
}

func (x *XDPoS_v2) SyncInfoHandler(chain consensus.ChainReader, syncInfo *types.SyncInfo) error {
	x.lock.Lock()
	defer x.lock.Unlock()
	/*
		1. processQC
		2. processTC
	*/
	// A QC that conflicts with the committed block is refused, but the TC is
	// verified and processed on its own: it can still advance the round. The
	// refusal is reported once the TC is handled.
	qcErr := x.processQC(chain, syncInfo.HighestQuorumCert)
	if qcErr != nil && !errors.Is(qcErr, utils.ErrQCConflictsWithCommit) {
		return qcErr
	}
	// The head can move between VerifySyncInfoMessage and this call, so verify
	// the certificate here, where processTC advances the round.
	if tc := syncInfo.HighestTimeoutCert; tc != nil && !isBlankTC(tc) {
		if err := x.verifyTC(chain, tc); err != nil {
			if isTCOutOfWindow(err) || isLocalTCFailure(err) {
				log.Debug("[SyncInfoHandler] Skipped TC, gap number or round out of window or the gap block is unavailable to this node", "gapNum", tc.GapNumber, "round", tc.Round, "error", err)
				return qcErr
			}
			// Report authenticity failures; the QC above stays processed
			return err
		}
	}
	if err := x.processTC(chain, syncInfo.HighestTimeoutCert); err != nil {
		return err
	}
	return qcErr
}

/*
Vote workflow
*/
func (x *XDPoS_v2) VerifyVoteMessage(chain consensus.ChainReader, vote *types.Vote) (bool, error) {
	/*
		  1. Check vote round with current round for fast fail(disqualified)
		  2. Get masterNode list from snapshot by using vote.GapNumber
		  3. Check signature:
					- Use ecRecover to get the public key
					- Use the above public key to find out the xdc address
					- Use the above xdc address to check against the master node list from step 1(For the running epoch)
			4. Broadcast(Not part of consensus)
	*/
	if vote == nil || vote.ProposedBlockInfo == nil || vote.ProposedBlockInfo.Number == nil {
		return false, nil
	}
	if vote.ProposedBlockInfo.Round < x.currentRound {
		log.Debug("[VerifyVoteMessage] Disqualified vote message as the proposed round does not match currentRound", "voteHash", vote.Hash(), "voteProposedBlockInfoRound", vote.ProposedBlockInfo.Round, "currentRound", x.currentRound)
		return false, nil
	}

	// GapNumber is peer-controlled and getSnapshot reads a canonical header at
	// any height. With a gap trigger only gap blocks and GapBlockNumber's
	// chain-start fallback 0 pass, at or below the head and within epoch*3 of
	// it: a gap above the head has no header yet, and getSnapshot would log an
	// Error for each such vote. Without a trigger, any GapNumber passes (faker
	// chains only, since New rejects such a schedule).
	if !x.gapNumberInWindow(chain, vote.GapNumber) {
		log.Debug("[VerifyVoteMessage] Disqualified vote message as the gap number is not a gap block within reach of the head", "voteHash", vote.Hash(), "gapNumber", vote.GapNumber)
		return false, nil
	}

	snapshot, err := x.getSnapshot(chain, vote.GapNumber, true)
	if err != nil {
		log.Error("[VerifyVoteMessage] fail to get snapshot for a vote message", "blockNum", vote.ProposedBlockInfo.Number, "blockHash", vote.ProposedBlockInfo.Hash, "voteHash", vote.Hash(), "error", err.Error())
		return false, err
	}
	verified, signer, err := x.verifyMsgSignature(types.VoteSigHash(&types.VoteForSign{
		ProposedBlockInfo: vote.ProposedBlockInfo,
		GapNumber:         vote.GapNumber,
	}), vote.Signature, snapshot.NextEpochCandidates)
	if err != nil {
		log.Debug("[VerifyVoteMessage] Error while verifying vote message", "votedBlockNum", vote.ProposedBlockInfo.Number.Uint64(), "votedBlockHash", vote.ProposedBlockInfo.Hash.Hex(), "voteHash", vote.Hash(), "candidates", len(snapshot.NextEpochCandidates), "signer", signer, "error", err.Error())
		return false, err
	}
	vote.SetSigner(signer)

	return verified, nil
}

// Consensus entry point for processing vote message to produce QC
func (x *XDPoS_v2) VoteHandler(chain consensus.ChainReader, voteMsg *types.Vote) error {
	x.lock.Lock()
	defer x.lock.Unlock()
	return x.voteHandler(chain, voteMsg)
}

/*
	Timeout workflow
*/
// Verify timeout message type from peers in bft.go
/*
		1. Get master node list by timeout msg round
	  2. Check signature:
				- Use ecRecover to get the public key
				- Use the above public key to find out the xdc address
				- Use the above xdc address to check against the master node list from step 1(For the running epoch)
		3. Broadcast(Not part of consensus)
*/
func (x *XDPoS_v2) VerifyTimeoutMessage(chain consensus.ChainReader, timeoutMsg *types.Timeout) (bool, error) {
	if timeoutMsg.Round < x.currentRound {
		log.Debug("[VerifyTimeoutMessage] Disqualified timeout message as the proposed round does not match currentRound", "timeoutHash", timeoutMsg.Hash(), "timeoutRound", timeoutMsg.Round, "currentRound", x.currentRound)
		return false, nil
	}
	// GapNumber is peer-controlled, and sendTimeout only signs a gap block it
	// has (or the chain-start fallback 0). Anything else would cost a header
	// and snapshot lookup, and a gap above the head an Error log from
	// getSnapshot.
	if !x.gapNumberInWindow(chain, timeoutMsg.GapNumber) {
		log.Debug("[VerifyTimeoutMessage] Disqualified timeout message as the gap number is not a gap block within reach of the head", "timeoutHash", timeoutMsg.Hash(), "gapNumber", timeoutMsg.GapNumber)
		return false, nil
	}
	snap, err := x.getSnapshot(chain, timeoutMsg.GapNumber, true)
	if err != nil || snap == nil {
		log.Error("[VerifyTimeoutMessage] Fail to get snapshot when verifying timeout message!", "messageGapNumber", timeoutMsg.GapNumber, "err", err)
		return false, err
	}
	if len(snap.NextEpochCandidates) == 0 {
		log.Error("[VerifyTimeoutMessage] cannot find NextEpochCandidates from snapshot", "messageGapNumber", timeoutMsg.GapNumber)
		return false, errors.New("empty master node lists from snapshot")
	}

	verified, signer, err := x.verifyMsgSignature(types.TimeoutSigHash(&types.TimeoutForSign{
		Round:     timeoutMsg.Round,
		GapNumber: timeoutMsg.GapNumber,
	}), timeoutMsg.Signature, snap.NextEpochCandidates)

	if err != nil {
		// Debug: the caller gets the error, and a peer can produce it with
		// every message it sends.
		log.Debug("[VerifyTimeoutMessage] cannot verify timeout signature", "err", err)
		return false, err
	}

	timeoutMsg.SetSigner(signer)
	return verified, nil
}

/*
Entry point for handling timeout message to process below:
*/
func (x *XDPoS_v2) TimeoutHandler(blockChainReader consensus.ChainReader, timeout *types.Timeout) error {
	x.lock.Lock()
	defer x.lock.Unlock()
	return x.timeoutHandler(blockChainReader, timeout)
}

/*
Proposed Block workflow
*/
func (x *XDPoS_v2) ProposedBlockHandler(chain consensus.ChainReader, blockHeader *types.Header) error {
	x.lock.Lock()
	defer x.lock.Unlock()

	// Get QC and Round from Extra
	quorumCert, round, _, err := x.getExtraFields(blockHeader)
	if err != nil {
		return err
	}

	// Re-check at two points: x.lock does not serialize InsertChain, so a reorg
	// can land in between. processQC's lookup cannot tell a reorged fork from the
	// canonical block because the fork stays in the database, so this check keeps
	// it out of processQC and the vote path (#2750).
	ok, reason, canonicalHash := consensus.ShouldHandleProposedBlock(chain, blockHeader)
	if !ok {
		skippedProposedBlock.Inc(1)
		consensus.SkipLogLevel(reason)("[ProposedBlockHandler] skip block before processQC", "reason", reason, "hash", blockHeader.Hash(), "number", blockHeader.Number, "canonicalHash", canonicalHash)
		// Return nil, never an error: the fetcher treats a handler error as an
		// import failure and suppresses the block's broadcast.
		return nil
	}

	// Generate blockInfo
	blockInfo := &types.BlockInfo{
		Hash:   blockHeader.Hash(),
		Round:  round,
		Number: blockHeader.Number,
	}
	err = x.processQC(chain, quorumCert)
	if err != nil {
		log.Error("[ProposedBlockHandler] Fail to processQC", "QC proposed blockInfo round number", quorumCert.ProposedBlockInfo.Round, "QC proposed blockInfo hash", quorumCert.ProposedBlockInfo.Hash)
		return err
	}

	allow := x.allowedToSend(chain, blockHeader, "vote")
	if !allow {
		return nil
	}

	verified, err := x.verifyVotingRule(chain, blockInfo, quorumCert)
	if err != nil {
		return err
	}
	if verified {
		// A reorg can still land between the processQC re-check and the
		// broadcast, so drop the vote if the block has been reorged away.
		// processQC's writes stay: the block's embedded QC certifies its parent,
		// so advancing highestQuorumCert, lockQuorumCert and the commit block on
		// it is correct, and BlockChain.reorg refuses any reorg that would drop
		// the committed block. Only the vote for the reorged block must go.
		ok, reason, canonicalHash = consensus.ShouldHandleProposedBlock(chain, blockHeader)
		if !ok {
			skippedProposedBlock.Inc(1)
			consensus.SkipLogLevel(reason)("[ProposedBlockHandler] skip vote for proposed block", "reason", reason, "hash", blockHeader.Hash(), "number", blockHeader.Number, "canonicalHash", canonicalHash)
			return nil
		}
		return x.sendVote(chain, blockInfo)
	}

	return nil
}

/*
	QC & TC Utils
*/

// To be used by different message verification. Verify local DB block info against the received block information(i.e hash, blockNum, round)
func (x *XDPoS_v2) VerifyBlockInfo(blockChainReader consensus.ChainReader, blockInfo *types.BlockInfo, blockHeader *types.Header) error {
	/*
		1. Check if is able to get header by hash from the chain
		2. Check the header from step 1 matches what's in the blockInfo. This includes the block number and the round
	*/
	if blockInfo == nil || blockInfo.Number == nil {
		log.Warn("[VerifyBlockInfo] Received nil blockInfo or blockInfo.Number")
		return errors.New("[VerifyBlockInfo] blockInfo or blockInfo.Number is nil")
	}
	if blockHeader == nil {
		blockHeader = blockChainReader.GetHeaderByHash(blockInfo.Hash)
		if blockHeader == nil {
			log.Warn("[VerifyBlockInfo] No such header in the chain", "BlockInfoHash", blockInfo.Hash.Hex(), "BlockInfoNum", blockInfo.Number, "BlockInfoRound", blockInfo.Round, "currentHeaderNum", blockChainReader.CurrentHeader().Number)
			return fmt.Errorf("[VerifyBlockInfo] header doesn't exist for the received blockInfo at hash: %v", blockInfo.Hash.Hex())
		}
	} else {
		// If blockHeader present, then its value shall consistent with what's provided in the blockInfo
		if blockHeader.Hash() != blockInfo.Hash {
			log.Warn("[VerifyBlockInfo] BlockHeader and blockInfo mismatch", "BlockInfoHash", blockInfo.Hash.Hex(), "BlockHeaderHash", blockHeader.Hash())
			return errors.New("[VerifyBlockInfo] Provided blockheader does not match what's in the blockInfo")
		}
	}

	if blockHeader.Number == nil || blockHeader.Number.Cmp(blockInfo.Number) != 0 {
		log.Warn("[VerifyBlockInfo] Block Number mismatch", "BlockInfoHash", blockInfo.Hash.Hex(), "BlockInfoNum", blockInfo.Number, "BlockInfoRound", blockInfo.Round, "blockHeaderNum", blockHeader.Number)
		return fmt.Errorf("[VerifyBlockInfo] chain header number does not match for the received blockInfo at hash: %v", blockInfo.Hash.Hex())
	}

	// Switch block is a v1 block, there is no valid extra to decode, nor its round
	if blockInfo.Number.Cmp(x.config.V2.SwitchBlock) == 0 {
		if blockInfo.Round != 0 {
			log.Error("[VerifyBlockInfo] Switch block round is not 0", "BlockInfoHash", blockInfo.Hash.Hex(), "BlockInfoNum", blockInfo.Number, "BlockInfoRound", blockInfo.Round, "blockHeaderNum", blockHeader.Number)
			return errors.New("[VerifyBlockInfo] switch block round have to be 0")
		}
		return nil
	}
	// Check round

	_, round, _, err := x.getExtraFields(blockHeader)
	if err != nil {
		log.Error("[VerifyBlockInfo] Fail to decode extra field", "BlockInfoHash", blockInfo.Hash.Hex(), "BlockInfoNum", blockInfo.Number, "BlockInfoRound", blockInfo.Round, "blockHeaderNum", blockHeader.Number)
		return err
	}
	if round != blockInfo.Round {
		log.Warn("[VerifyBlockInfo] Block extra round mismatch with blockInfo", "BlockInfoHash", blockInfo.Hash.Hex(), "BlockInfoNum", blockInfo.Number, "BlockInfoRound", blockInfo.Round, "blockHeaderNum", blockHeader.Number, "blockRound", round)
		return fmt.Errorf("[VerifyBlockInfo] chain block's round does not match from blockInfo at hash: %v and block round: %v, blockInfo Round: %v", blockInfo.Hash.Hex(), round, blockInfo.Round)
	}

	return nil
}

func (x *XDPoS_v2) verifyQC(blockChainReader consensus.ChainReader, quorumCert *types.QuorumCert, parents []*types.Header) error {
	if quorumCert == nil {
		log.Warn("[verifyQC] QC is Nil")
		return utils.ErrInvalidQC
	}

	// Find the parent header from the parents slice if available
	var parentHeader *types.Header
	if len(parents) != 0 {
		parentHeader = parents[len(parents)-1]
	}
	epochInfo, err := x.getEpochSwitchInfo(blockChainReader, parents, quorumCert.ProposedBlockInfo.Hash)
	if err != nil {
		log.Error("[verifyQC] Error when getting epoch switch Info to verify QC", "Error", err)
		return errors.New("fail to verify QC due to failure in getting epoch switch info")
	}

	signedVoteObj := types.VoteSigHash(&types.VoteForSign{
		ProposedBlockInfo: quorumCert.ProposedBlockInfo,
		GapNumber:         quorumCert.GapNumber,
	})

	signatures, duplicates, err := RecoverUniqueSigners(signedVoteObj, quorumCert.Signatures)
	if err != nil {
		utils.SigFaultLog(err, log.Error)("[verifyQC] Error while getting unique signatures from QC", "qcBlockNum", quorumCert.ProposedBlockInfo.Number, "qcRound", quorumCert.ProposedBlockInfo.Round, "qcBlockHash", quorumCert.ProposedBlockInfo.Hash, "qcSignLen", len(quorumCert.Signatures), "error", err)
		return err
	}

	if len(duplicates) != 0 {
		log.Warn("[verifyQC] duplicated signatures in QC", "count", len(duplicates), "qcRound", quorumCert.ProposedBlockInfo.Round)
	}

	qcRound := quorumCert.ProposedBlockInfo.Round
	certThreshold := x.config.V2.Config(uint64(qcRound)).CertThreshold
	if (qcRound > 0) && (signatures == nil || float64(len(signatures)) < float64(epochInfo.MasternodesLen)*certThreshold) {
		//First V2 Block QC, QC Signatures is initial nil
		log.Warn("[verifyHeader] Invalid QC Signature is nil or less then config", "QCNumber", quorumCert.ProposedBlockInfo.Number, "LenSignatures", len(signatures), "CertThreshold", float64(epochInfo.MasternodesLen)*certThreshold)
		return utils.ErrInvalidQCSignatures
	}
	start := time.Now()

	eg, ctx := errgroup.WithContext(context.Background())
	eg.SetLimit(runtime.NumCPU())
	for _, sig := range signatures {
		eg.Go(func() error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
				verified, _, err := x.verifyMsgSignature(types.VoteSigHash(&types.VoteForSign{
					ProposedBlockInfo: quorumCert.ProposedBlockInfo,
					GapNumber:         quorumCert.GapNumber,
				}), sig, epochInfo.Masternodes)
				if err != nil {
					log.Error("[verifyQC] Error while verfying QC message signatures", "Error", err)
					return errors.New("error while verfying QC message signatures")
				}
				if !verified {
					log.Debug("[verifyQC] Signature not verified doing QC verification", "QC", quorumCert)
					return fmt.Errorf("fail to verify QC due to signature mis-match: %w", utils.ErrSignerNotMasternode)
				}
				return nil
			}
		})
	}
	err = eg.Wait()

	elapsed := time.Since(start)
	log.Debug("[verifyQC] time verify message signatures of qc", "elapsed", elapsed)
	if err != nil {
		return err
	}
	epochSwitchNumber := epochInfo.EpochSwitchBlockInfo.Number.Uint64()
	gapNumber, _ := x.config.GapBlockNumber(epochSwitchNumber)
	if gapNumber != quorumCert.GapNumber {
		log.Error("[verifyQC] QC gap number mismatch", "epochSwitchNumber", epochSwitchNumber, "BlockNum", quorumCert.ProposedBlockInfo.Number, "BlockInfoHash", quorumCert.ProposedBlockInfo.Hash, "Gap", quorumCert.GapNumber, "GapShouldBe", gapNumber)
		return fmt.Errorf("gap number mismatch QC Gap %d, shouldBe %d", quorumCert.GapNumber, gapNumber)
	}

	return x.VerifyBlockInfo(blockChainReader, quorumCert.ProposedBlockInfo, parentHeader)
}

// Update local QC variables including highestQC & lockQuorumCert, as well as commit the blocks that satisfy the algorithm requirements
func (x *XDPoS_v2) processQC(blockChainReader consensus.ChainReader, incomingQuorumCert *types.QuorumCert) error {
	log.Trace("[processQC][Before]", "HighQC", x.highestQuorumCert)
	// A QC for a block this node lacks must leave highestQuorumCert alone. Only
	// the existence check moves ahead of the writes; decoding the proposed block's
	// extra and commitBlocks below can still fail after them and do not roll back
	// (#2750).
	proposedBlockHeader := blockChainReader.GetHeaderByHash(incomingQuorumCert.ProposedBlockInfo.Hash)
	if proposedBlockHeader == nil {
		log.Error("[processQC] Block not found using the QC", "quorumCert.ProposedBlockInfo.Hash", incomingQuorumCert.ProposedBlockInfo.Hash, "incomingQuorumCert.ProposedBlockInfo.Number", incomingQuorumCert.ProposedBlockInfo.Number)
		return fmt.Errorf("block not found, number: %v, hash: %v", incomingQuorumCert.ProposedBlockInfo.Number, incomingQuorumCert.ProposedBlockInfo.Hash)
	}
	// 0. A QC above the committed round must certify a block on the committed
	// chain. Refuse it before it moves highestQC, the lock or the commit, so
	// this node neither builds on nor votes for a branch that conflicts with
	// the committed block.
	committed := x.highestCommitBlock.Load()
	if x.conflictsWithCommittedBlock(blockChainReader, incomingQuorumCert, proposedBlockHeader) {
		log.Error("[processQC] Refusing a QC that conflicts with the committed block", "qcNumber", incomingQuorumCert.ProposedBlockInfo.Number, "qcRound", incomingQuorumCert.ProposedBlockInfo.Round, "qcHash", incomingQuorumCert.ProposedBlockInfo.Hash, "committedNumber", committed.Number, "committedRound", committed.Round, "committedHash", committed.Hash)
		return utils.ErrQCConflictsWithCommit
	}
	// A QC at or below the committed round cannot move the commit, and
	// one for a branch off the commit must not move highestQC or the lock onto
	// that branch. processQC and the restore in initial keep both above the
	// commit.
	if committed != nil && incomingQuorumCert.ProposedBlockInfo.Round <= committed.Round {
		log.Debug("[processQC] Skipping a QC at or below the committed round", "qcNumber", incomingQuorumCert.ProposedBlockInfo.Number, "qcRound", incomingQuorumCert.ProposedBlockInfo.Round, "committedRound", committed.Round)
		return nil
	}
	// 1. Update HighestQC. The switch block's QC has round 0, like the blank QC it replaces.
	if x.highestQuorumCert.ProposedBlockInfo.Hash == (common.Hash{}) || incomingQuorumCert.ProposedBlockInfo.Round > x.highestQuorumCert.ProposedBlockInfo.Round {
		log.Debug("[processQC] update x.highestQuorumCert", "blockNum", incomingQuorumCert.ProposedBlockInfo.Number, "round", incomingQuorumCert.ProposedBlockInfo.Round, "hash", incomingQuorumCert.ProposedBlockInfo.Hash)
		x.highestQuorumCert = incomingQuorumCert
	}
	// 2. Update lockQuorumCert from the header's embedded QC(lockQuorumCert is the parent of highestQC)
	if proposedBlockHeader.Number.Cmp(x.config.V2.SwitchBlock) > 0 {
		// Extra field contain parent information
		proposedBlockQuorumCert, round, _, err := x.getExtraFields(proposedBlockHeader)
		if err != nil {
			return err
		}
		// verifyHeader does not tie a header's QC to its parent outside a batch, so the
		// embedded QC is the lock only if it certifies the parent.
		if proposedBlockQuorumCert.ProposedBlockInfo.Hash == proposedBlockHeader.ParentHash &&
			(x.lockQuorumCert == nil || proposedBlockQuorumCert.ProposedBlockInfo.Round > x.lockQuorumCert.ProposedBlockInfo.Round) {
			x.lockQuorumCert = proposedBlockQuorumCert
		}

		proposedBlockRound := &round
		// 3. Update commit block info
		_, err = x.commitBlocks(blockChainReader, proposedBlockHeader, proposedBlockRound, incomingQuorumCert)
		if err != nil {
			log.Error("[processQC] Error while to commitBlocks", "proposedBlockRound", proposedBlockRound)
			return err
		}
	}
	// 4. Set new round
	if incomingQuorumCert.ProposedBlockInfo.Round >= x.currentRound {
		x.setNewRound(blockChainReader, incomingQuorumCert.ProposedBlockInfo.Round+1)
	}
	log.Trace("[processQC][After]", "HighQC", x.highestQuorumCert)
	return nil
}

/*
1. Set currentRound = QC round + 1 (or TC round +1)
2. Reset timer
3. Reset vote and timeout Pools
4. Send signal to miner
*/
func (x *XDPoS_v2) setNewRound(blockChainReader consensus.ChainReader, round types.Round) {
	log.Info("[setNewRound] new round and reset pools and workers", "round", round)
	x.currentRound = round
	x.relayRound.Store(uint64(round))
	x.timeoutCount = 0
	x.timeoutWorker.Reset(blockChainReader, x.currentRound, x.highestQuorumCert.ProposedBlockInfo.Round)
	x.timeoutPool.Clear()
	x.replayFutureTimeouts(blockChainReader, round)
	// don't need to clean vote pool, we have other process to clean and it's not good to clean here, some edge case may break
	// for example round gets bump during collecting vote, so we have to keep vote.

	// send signal to newRoundCh, but if full don't send
	select {
	case x.newRoundCh <- round:
	default:
	}
}

func (x *XDPoS_v2) broadcastToBftChannel(msg interface{}) {
	go func() {
		select {
		case x.BroadcastCh <- msg:
		case <-x.quit:
		}
	}()
}

func (x *XDPoS_v2) getSyncInfo() *types.SyncInfo {
	return &types.SyncInfo{
		HighestQuorumCert:  x.highestQuorumCert,
		HighestTimeoutCert: x.highestTimeoutCert,
	}
}

// Find parent and grandparent, check round number, if so, commit grandparent(grandGrandParent of currentBlock)
func (x *XDPoS_v2) commitBlocks(blockChainReader consensus.ChainReader, proposedBlockHeader *types.Header, proposedBlockRound *types.Round, incomingQc *types.QuorumCert) (bool, error) {
	// XDPoS v1.0 switch to v2.0, skip commit
	if big.NewInt(0).Sub(proposedBlockHeader.Number, big.NewInt(2)).Cmp(x.config.V2.SwitchBlock) <= 0 {
		return false, nil
	}
	// Find the last two parent block and check their rounds are the continuous
	parentBlock := blockChainReader.GetHeaderByHash(proposedBlockHeader.ParentHash)
	if parentBlock == nil {
		log.Error("[commitBlocks] Fail to get header by parent hash", "hash", proposedBlockHeader.ParentHash)
		return false, fmt.Errorf("commitBlocks fail to get header by parent hash: %v", proposedBlockHeader.ParentHash)
	}

	_, round, _, err := x.getExtraFields(parentBlock)
	if err != nil {
		log.Error("Fail to execute first DecodeBytesExtraFields for committing block", "ProposedBlockHash", proposedBlockHeader.Hash())
		return false, err
	}
	if *proposedBlockRound-1 != round {
		log.Info("[commitBlocks] Rounds not continuous(parent) found when committing block", "proposedBlockRound", *proposedBlockRound, "decodedExtraField.Round", round, "proposedBlockHeaderHash", proposedBlockHeader.Hash())
		return false, nil
	}

	// If parent round is continuous, we check grandparent
	grandParentBlock := blockChainReader.GetHeaderByHash(parentBlock.ParentHash)
	if grandParentBlock == nil {
		log.Error("[commitBlocks] Fail to get header by grandparent hash", "hash", parentBlock.ParentHash)
		return false, fmt.Errorf("commitBlocks fail to get header by grandparent hash: %v", parentBlock.ParentHash)
	}
	_, round, _, err = x.getExtraFields(grandParentBlock)
	if err != nil {
		log.Error("Fail to execute second DecodeBytesExtraFields for committing block", "parentBlockHash", parentBlock.Hash())
		return false, err
	}
	if *proposedBlockRound-2 != round {
		log.Info("[commitBlocks] Rounds not continuous(grand parent) found when committing block", "proposedBlockRound", *proposedBlockRound, "decodedExtraField.Round", round, "proposedBlockHeaderHash", proposedBlockHeader.Hash())
		return false, nil
	}

	if committed := x.highestCommitBlock.Load(); committed != nil && (committed.Round >= round || committed.Number.Cmp(grandParentBlock.Number) == 1) {
		return false, nil
	}

	// Process Commit
	committed := &types.BlockInfo{
		Number: grandParentBlock.Number,
		Hash:   grandParentBlock.Hash(),
		Round:  round,
	}
	x.publishCommittedBlock(committed)
	log.Info("Successfully commit and confirm block from continuous 3 blocks", "num", committed.Number, "round", committed.Round, "hash", committed.Hash)
	// Perform forensics related operation
	headerQcToBeCommitted := []types.Header{*parentBlock, *proposedBlockHeader}
	go x.ForensicsProcessor.ForensicsMonitoring(blockChainReader, x, headerQcToBeCommitted, *incomingQc)
	return true, nil
}

// provenDescendantsLimit bounds the blocks conflictsWithCommittedBlock keeps as
// proven descendants of the committed block. QCs mostly arrive in order along
// one chain, so the last proven block is the parent of the next one; the rest
// of the room is for QCs that arrive out of order or on a short fork.
const provenDescendantsLimit = 128

// conflictsWithCommittedBlock reports whether qc, which certifies header, is a
// certificate above the committed round for a block that does not descend from
// the committed block. A QC at or below the committed round cannot move
// highestQC, the lock or the commit, so only higher ones are checked.
//
// The walk stops at the first block already proven to descend from the
// committed block, and the certified block is then recorded as proven. A
// conflict is never cached: a missing ancestor can be stored later.
func (x *XDPoS_v2) conflictsWithCommittedBlock(chain consensus.ChainReader, qc *types.QuorumCert, header *types.Header) bool {
	committed := x.highestCommitBlock.Load()
	if committed == nil || committed.Number == nil || qc.ProposedBlockInfo.Round <= committed.Round {
		return false
	}
	if x.provenCommit != committed.Hash {
		x.provenDescendants.Purge()
		x.provenCommit = committed.Hash
	}
	target := committed.Number.Uint64()
	certified := header.Hash()
	// Walk parent links only. The canonical index is no shortcut: reorgLocked
	// writes one marker per height and drops the stale ones above the new head
	// only at the end, so mid-reorg the committed height and a higher block of
	// the branch being left can both read as canonical.
	for header.Number.Uint64() > target {
		if x.provenDescendants.Contains(header.Hash()) {
			x.provenDescendants.Add(certified, struct{}{})
			return false
		}
		parent := chain.GetHeader(header.ParentHash, header.Number.Uint64()-1)
		if parent == nil {
			// A stored header always has its parent, so an ancestry that stops
			// short of the committed height cannot be shown to extend it.
			log.Warn("[conflictsWithCommittedBlock] Missing an ancestor of the certified block, treating its QC as conflicting", "number", header.Number.Uint64()-1, "hash", header.ParentHash, "qcNumber", qc.ProposedBlockInfo.Number, "qcHash", certified)
			return true
		}
		header = parent
	}
	if header.Hash() != committed.Hash {
		return true
	}
	x.provenDescendants.Add(certified, struct{}{})
	return false
}

// RewindCommittedBlock drops a committed block above head, which would refuse every other branch
// at its height, and recovers the commit, highestQuorumCert and the lock from head. The round and
// the highest voted round are kept: they are still live for the rest of the network.
//
// The rewound blocks must already be deleted, or a QC for one of them can move the commit back.
// The caller must not hold the committed block (see HoldCommittedBlock).
func (x *XDPoS_v2) RewindCommittedBlock(chain consensus.ChainReader, head *types.Header) {
	x.lock.Lock()
	defer x.lock.Unlock()

	dropped := x.highestCommitBlock.Load()
	if dropped == nil || dropped.Number == nil || dropped.Number.Cmp(head.Number) <= 0 {
		return
	}
	x.publishCommittedBlock(nil)
	x.highestQuorumCert = blankQuorumCert()
	x.lockQuorumCert = nil
	x.isInitilised = false
	// At or below the switch block, ensureInitialised runs initial at the next v2 header.
	if head.Number.Cmp(x.config.V2.SwitchBlock) > 0 {
		if err := x.initial(chain, head); err != nil {
			log.Error("[RewindCommittedBlock] Failed to initialise from the new head, retrying at the next v2 header", "head", head.Number, "hash", head.Hash(), "err", err)
		}
		// initial arms the timer only when it raises the round.
		x.timeoutWorker.Reset(chain, x.currentRound, x.highestQuorumCert.ProposedBlockInfo.Round)
	}

	ctx := []any{"droppedNumber", dropped.Number, "droppedRound", dropped.Round, "droppedHash", dropped.Hash, "head", head.Number, "headHash", head.Hash()}
	if committed := x.highestCommitBlock.Load(); committed != nil {
		ctx = append(ctx, "committedNumber", committed.Number, "committedRound", committed.Round, "committedHash", committed.Hash)
	}
	log.Warn("Chain rewound below the committed block, it is no longer enforced", ctx...)
}

// restoreCommittedBlock recovers highestCommitBlock in initial when processing the head's QC
// did not set it. commitBlocks applies the 3-chain rule to that one QC only, so a timeout among
// the three blocks below the head leaves the value nil. Every v2 header carries the QC of its
// parent, so walking down from the head finds the most recent 3-chain on disk.
//
// The walk applies exactly the rule commitBlocks applies: the certified block, its parent and
// its grandparent must have consecutive rounds. Committing on anything weaker would mark a block
// final that is not, and the side-chain gate and reorg would then refuse a legitimate fork.
// A block counts as certified only when its child's QC names it: ParentHash alone is no proof,
// because verifyHeader ties the QC to the parent only within a batch, so a header verified on
// its own may carry a valid QC for another block.
// It walks at most Epoch blocks, a count of blocks rather than rounds; a chain with no 3-chain
// in that many blocks leaves the value nil, and the gate keeps today's behaviour. It does not
// run the forensics monitor that commitBlocks starts, because no new QC is being processed.
// The caller holds x.lock.
func (x *XDPoS_v2) restoreCommittedBlock(chain consensus.ChainReader, head *types.Header) {
	if x.highestCommitBlock.Load() != nil || head.Number.Sign() == 0 {
		return
	}
	// commitBlocks skips a certified block at or below SwitchBlock+2; so does this walk.
	floor := new(big.Int).Add(x.config.V2.SwitchBlock, big.NewInt(2))

	// Each candidate is the parent of child, and is certified only if child's QC names it; each
	// further step moves down one block.
	child := head
	certified := chain.GetHeader(head.ParentHash, head.Number.Uint64()-1)
	for i := uint64(0); certified != nil && certified.Number.Cmp(floor) > 0 && i < x.config.Epoch; i++ {
		parent := chain.GetHeader(certified.ParentHash, certified.Number.Uint64()-1)
		if parent == nil {
			return
		}
		qc, _, _, err := x.getExtraFields(child)
		if err != nil {
			return
		}
		if qc != nil && qc.ProposedBlockInfo != nil && qc.ProposedBlockInfo.Hash == certified.Hash() {
			grand := chain.GetHeader(parent.ParentHash, parent.Number.Uint64()-1)
			if grand == nil {
				return
			}
			certifiedQC, r0, _, err0 := x.getExtraFields(certified)
			_, r1, _, err1 := x.getExtraFields(parent)
			_, r2, _, err2 := x.getExtraFields(grand)
			if err0 != nil || err1 != nil || err2 != nil {
				return
			}
			if r0 >= 2 && r1 == r0-1 && r2 == r0-2 {
				x.publishCommittedBlock(&types.BlockInfo{Number: grand.Number, Hash: grand.Hash(), Round: r2})
				log.Info("[initial] Restored committed block", "number", grand.Number, "round", r2, "hash", grand.Hash())
				// certified's own QC is checked for the same reason child's is: it is the lock
				// only if it names parent.
				if certifiedQC == nil || certifiedQC.ProposedBlockInfo == nil || certifiedQC.ProposedBlockInfo.Hash != parent.Hash() {
					certifiedQC = nil
				}
				x.raiseToRestoredCommit(chain, qc, certifiedQC)
				return
			}
		}
		child, certified = certified, parent
	}
}

// raiseToRestoredCommit sets highestQuorumCert, the lock and the round from the 3-chain that
// restoreCommittedBlock just committed from: qc certifies the 3-chain's top block and
// certifiedQC, the QC that block carries, is its lock, or nil when that QC does not certify
// the block below. A certificate on the committed branch is replaced only by a higher round;
// one off the committed branch is replaced whatever its round, and a lock off it is cleared
// when certifiedQC is nil. The round is never lowered. The caller holds x.lock.
func (x *XDPoS_v2) raiseToRestoredCommit(chain consensus.ChainReader, qc, certifiedQC *types.QuorumCert) {
	replacedHighestQC := false
	if qc.ProposedBlockInfo.Round > x.highestQuorumCert.ProposedBlockInfo.Round || x.certifiesOffCommit(chain, x.highestQuorumCert) {
		x.highestQuorumCert = qc
		replacedHighestQC = true
	}
	// A lock off the commit can be above highestQuorumCert's round, and verifyVotingRule would
	// then refuse the proposals built on highestQuorumCert.
	if x.certifiesOffCommit(chain, x.lockQuorumCert) {
		x.lockQuorumCert = nil
	}
	if certifiedQC != nil && certifiedQC.ProposedBlockInfo != nil &&
		(x.lockQuorumCert == nil || certifiedQC.ProposedBlockInfo.Round > x.lockQuorumCert.ProposedBlockInfo.Round) {
		x.lockQuorumCert = certifiedQC
	}
	if qc.ProposedBlockInfo.Round >= x.currentRound {
		x.setNewRound(chain, qc.ProposedBlockInfo.Round+1)
	} else if replacedHighestQC {
		// The timeout backoff grows with currentRound - highestQC round, so re-arm it for the
		// replacement QC while keeping the round.
		x.timeoutWorker.Reset(chain, x.currentRound, x.highestQuorumCert.ProposedBlockInfo.Round)
	}
}

// certifiesOffCommit reports whether qc certifies a block above the committed round that does
// not descend from the committed block, as conflictsWithCommittedBlock judges it. A block this
// node does not store cannot be shown to descend from the commit, so it counts as off it.
// The caller holds x.lock.
func (x *XDPoS_v2) certifiesOffCommit(chain consensus.ChainReader, qc *types.QuorumCert) bool {
	if qc == nil || qc.ProposedBlockInfo == nil {
		return false
	}
	header := chain.GetHeaderByHash(qc.ProposedBlockInfo.Hash)
	if header == nil {
		return true
	}
	return x.conflictsWithCommittedBlock(chain, qc, header)
}

// Get master nodes over extra data of epoch switch block.
func (x *XDPoS_v2) GetMasternodesFromEpochSwitchHeader(epochSwitchHeader *types.Header) []common.Address {
	if epochSwitchHeader == nil {
		log.Error("[GetMasternodesFromEpochSwitchHeader] use nil epoch switch block to get master nodes")
		return []common.Address{}
	}
	masternodes := make([]common.Address, len(epochSwitchHeader.Validators)/common.AddressLength)
	for i := 0; i < len(masternodes); i++ {
		copy(masternodes[i][:], epochSwitchHeader.Validators[i*common.AddressLength:])
	}

	return masternodes
}

// Given header, get master node from the epoch switch block of that epoch
func (x *XDPoS_v2) GetMasternodes(chain consensus.ChainReader, header *types.Header) []common.Address {
	mns, err := x.GetMasternodesErr(chain, header)
	if err != nil {
		log.Error("[GetMasternodes] Adaptor v2 getEpochSwitchInfo has error", "err", err)
		return []common.Address{}
	}
	return mns
}

// GetMasternodesErr returns the masternodes of the epoch containing header,
// propagating any lookup failure instead of returning an empty slice.
func (x *XDPoS_v2) GetMasternodesErr(chain consensus.ChainReader, header *types.Header) ([]common.Address, error) {
	epochSwitchInfo, err := x.getEpochSwitchInfo(chain, []*types.Header{header}, header.Hash())
	if err != nil {
		return nil, err
	}
	return epochSwitchInfo.Masternodes, nil
}

// Given header, get penalties from the epoch switch block of that epoch.
// On a subnet, penalties live in the epoch's gap snapshot; a snapshot-read
// failure is returned as an error rather than masked as an empty penalty list.
func (x *XDPoS_v2) GetPenalties(chain consensus.ChainReader, header *types.Header) ([]common.Address, error) {
	epochSwitchInfo, snapErr, err := x.getEpochSwitchInfoInternal(chain, []*types.Header{header}, header.Hash(), true)
	if err != nil {
		log.Error("[GetPenalties] Adaptor v2 getEpochSwitchInfo has error", "err", err)
		return nil, err
	}
	if x.config.IsSubnet && snapErr != nil {
		log.Error("[GetPenalties] subnet gap snapshot unavailable", "hash", header.Hash(), "number", header.Number, "err", snapErr)
		return nil, snapErr
	}
	return epochSwitchInfo.Penalties, nil
}

// GetStandbynodes derives the standby pool from the epoch's gap snapshot. A
// missing snapshot is an error, not an empty pool: the reward checkpoint pays
// protectors and observers from it, and paying no one would diverge from the
// network's state root.
func (x *XDPoS_v2) GetStandbynodes(chain consensus.ChainReader, header *types.Header) ([]common.Address, error) {
	epochSwitchInfo, snapErr, err := x.getEpochSwitchInfoInternal(chain, []*types.Header{header}, header.Hash(), true)
	if err != nil {
		return nil, err
	}
	number := epochSwitchInfo.EpochSwitchBlockInfo.Number.Uint64()
	if number == 0 {
		return []common.Address{}, nil
	}
	var snap *SnapshotV2
	if x.config.IsSubnet {
		if snapErr != nil {
			return nil, fmt.Errorf("cannot derive the standby pool of epoch switch block %d: %w", number, snapErr)
		}
		switchHeader := chain.GetHeader(epochSwitchInfo.EpochSwitchBlockInfo.Hash, number)
		if switchHeader == nil && header.Hash() == epochSwitchInfo.EpochSwitchBlockInfo.Hash {
			switchHeader = header
		}
		if switchHeader == nil {
			return nil, fmt.Errorf("cannot derive the standby pool of epoch switch block %d: %w", number, consensus.ErrUnknownAncestor)
		}
		snap, err = x.subnetGapSnapshotForEpochSwitch(chain, number, switchHeader.ParentHash, nil, true)
	} else {
		snap, err = x.getSnapshot(chain, number, false)
	}
	if err != nil {
		return nil, fmt.Errorf("cannot derive the standby pool of epoch switch block %d: %w", number, err)
	}
	return standbynodesFromSnapshot(snap, epochSwitchInfo.Masternodes, epochSwitchInfo.Penalties), nil
}

// Calculate masternodes for a block number and parent hash. In V2, truncating candidates[:MaxMasternodes] is done in this function.
func (x *XDPoS_v2) calcMasternodes(chain consensus.ChainReader, blockNum *big.Int, parentHash common.Hash, round types.Round) ([]common.Address, []common.Address, error) {
	if x.config.IsSubnet {
		return x.calcSubnetMasternodes(chain, blockNum, parentHash, round)
	}
	// using new max masterndoes
	maxMasternodes := x.config.V2.Config(uint64(round)).MaxMasternodes
	snap, err := x.getSnapshot(chain, blockNum.Uint64(), false)
	if err != nil {
		log.Error("[calcMasternodes] Adaptor v2 getSnapshot has error", "err", err)
		return nil, nil, err
	}
	candidates := snap.NextEpochCandidates

	if blockNum.Cmp(new(big.Int).Add(x.config.V2.SwitchBlock, big.NewInt(1))) == 0 {
		log.Info("[calcMasternodes] examing first v2 block")
		if len(candidates) > maxMasternodes {
			candidates = candidates[:maxMasternodes]
		}
		return candidates, []common.Address{}, nil
	}

	if x.HookPenalty == nil {
		log.Info("[calcMasternodes] no hook penalty defined")
		if len(candidates) > maxMasternodes {
			candidates = candidates[:maxMasternodes]
		}
		return candidates, []common.Address{}, nil
	}

	penalties, err := x.HookPenalty(chain, blockNum, parentHash, candidates)
	if err != nil {
		log.Error("[calcMasternodes] Adaptor v2 HookPenalty has error", "err", err)
		return nil, nil, err
	}
	masternodes := common.RemoveItemFromArray(candidates, penalties)
	if len(masternodes) > maxMasternodes {
		masternodes = masternodes[:maxMasternodes]
	}

	return masternodes, penalties, nil
}

// Given hash, get master node from the epoch switch block of the epoch
func (x *XDPoS_v2) GetMasternodesByHash(chain consensus.ChainReader, hash common.Hash) []common.Address {
	epochSwitchInfo, err := x.getEpochSwitchInfo(chain, nil, hash)
	if err != nil {
		log.Error("[GetMasternodes] Adaptor v2 getEpochSwitchInfo has error, potentially bug", "err", err)
		return []common.Address{}
	}
	return epochSwitchInfo.Masternodes
}

// GetPreviousPenaltyByHash returns the penalties recorded at the epoch switch block `limit`
// epochs before the epoch of hash. An epoch switch this node cannot resolve is reported as an
// error: answering it with an empty list would read as "no one was penalised" and release
// nodes that should stay in the penalty list. An epoch the search finds no switch block for,
// with every header it read present, keeps the empty list it always had: that answer is part
// of the blocks already on chain.
func (x *XDPoS_v2) GetPreviousPenaltyByHash(chain consensus.ChainReader, hash common.Hash, limit int) ([]common.Address, error) {
	currentEpochSwitchInfo, snapErr, err := x.getEpochSwitchInfoInternal(chain, nil, hash, true)
	if errors.Is(err, errEpochSwitchHeaderNotFound) {
		// hash is a block of this node's own chain, so a header the walk cannot read is
		// missing history rather than a fault of the block under verification.
		return nil, fmt.Errorf("%w: get epoch switch info of %s: %w", consensus.ErrMissingHistoryBlock, hash.Hex(), err)
	}
	if err != nil {
		return nil, fmt.Errorf("get epoch switch info of %s: %w", hash.Hex(), err)
	}
	if limit == 0 {
		if x.config.IsSubnet && snapErr != nil {
			if errors.Is(snapErr, consensus.ErrUnknownAncestor) {
				return nil, fmt.Errorf("%w: subnet snapshot penalties of %s: %w", consensus.ErrMissingHistoryBlock, hash.Hex(), snapErr)
			}
			return nil, fmt.Errorf("subnet snapshot penalties of %s: %w", hash.Hex(), snapErr)
		}
		return currentEpochSwitchInfo.Penalties, nil
	}
	epochNum := x.EpochNumber(currentEpochSwitchInfo.EpochSwitchBlockInfo.Number.Uint64(), currentEpochSwitchInfo.EpochSwitchBlockInfo.Round)
	if epochNum < uint64(limit) {
		// avoid negative number
		log.Error("[GetPreviousPenaltyByHash] Adaptor v2 getPreviousEpochSwitchInfoByHash has error, too large limit", "limit", limit)
		return []common.Address{}, nil
	}
	if x.config.IsSubnet {
		targetEpoch := epochNum - uint64(limit)
		if targetEpoch == 0 {
			return []common.Address{}, nil
		}
		targetNumber := targetEpoch * x.config.Epoch
		var targetHeader *types.Header
		// Prefer direct canonical lookup only when the database canonical index
		// matches switchHash (not merely a shadowing verifyChainReader);
		// otherwise walk parent links so fork queries stay on their own branch.
		switchNum := currentEpochSwitchInfo.EpochSwitchBlockInfo.Number.Uint64()
		switchHash := currentEpochSwitchInfo.EpochSwitchBlockInfo.Hash
		if rawdb.ReadCanonicalHash(x.db, switchNum) == switchHash {
			targetHeader = chain.GetHeaderByNumber(targetNumber)
		} else {
			curHash := switchHash
			for curNum := switchNum; curNum > targetNumber; curNum-- {
				hdr := chain.GetHeader(curHash, curNum)
				if hdr == nil {
					log.Error("[GetPreviousPenaltyByHash] missing subnet ancestor header", "number", curNum, "hash", curHash)
					return nil, fmt.Errorf("%w: missing subnet ancestor header %d (%s)", consensus.ErrMissingHistoryBlock, curNum, curHash.Hex())
				}
				curHash = hdr.ParentHash
			}
			targetHeader = chain.GetHeader(curHash, targetNumber)
		}
		if targetHeader == nil {
			log.Error("[GetPreviousPenaltyByHash] subnet target epoch switch header not found", "targetEpoch", targetEpoch, "targetNumber", targetNumber)
			return nil, fmt.Errorf("%w: subnet target epoch switch header %d (epoch %d) not found", consensus.ErrMissingHistoryBlock, targetNumber, targetEpoch)
		}
		penalties, err := x.GetPenalties(chain, targetHeader)
		if err != nil {
			log.Error("[GetPreviousPenaltyByHash] failed to get subnet snapshot penalties", "targetEpoch", targetEpoch, "targetNumber", targetNumber, "err", err)
			if errors.Is(err, consensus.ErrUnknownAncestor) {
				return nil, fmt.Errorf("%w: subnet snapshot penalties for epoch %d (block %d): %w", consensus.ErrMissingHistoryBlock, targetEpoch, targetNumber, err)
			}
			return nil, fmt.Errorf("subnet snapshot penalties for epoch %d (block %d): %w", targetEpoch, targetNumber, err)
		}
		return penalties, nil
	}
	_, header, err := x.binarySearchBlockByEpochNumber(chain, epochNum-uint64(limit), currentEpochSwitchInfo.EpochSwitchBlockInfo.Number.Uint64()-x.config.Epoch*uint64(limit), currentEpochSwitchInfo.EpochSwitchParentBlockInfo.Number.Uint64())
	if errors.Is(err, errNoEpochSwitchInSearch) {
		log.Warn("[GetPreviousPenaltyByHash] no epoch switch block in epoch, no penalties", "epoch", epochNum-uint64(limit))
		return []common.Address{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("find the epoch switch block of epoch %d: %w", epochNum-uint64(limit), err)
	}
	return common.ExtractAddressFromBytes(header.Penalties), nil
}

// CurrentRound returns the BFT round the engine is currently in.
func (x *XDPoS_v2) CurrentRound() types.Round {
	x.lock.RLock()
	defer x.lock.RUnlock()
	return x.currentRound
}

func (x *XDPoS_v2) FindParentBlockToAssign(chain consensus.ChainReader) *types.Block {
	parent := chain.GetBlock(x.highestQuorumCert.ProposedBlockInfo.Hash, x.highestQuorumCert.ProposedBlockInfo.Number.Uint64())
	if parent == nil {
		log.Warn("[FindParentBlockToAssign] Can not find parent block from highestQC proposedBlockInfo", "x.highestQuorumCert.ProposedBlockInfo.Hash", x.highestQuorumCert.ProposedBlockInfo.Hash, "x.highestQuorumCert.ProposedBlockInfo.Number", x.highestQuorumCert.ProposedBlockInfo.Number.Uint64())
	}
	return parent
}

func (x *XDPoS_v2) allowedToSend(chain consensus.ChainReader, blockHeader *types.Header, sendType string) bool {
	// Don't hold the signFn for the whole signing operation
	x.signLock.RLock()
	signer := x.signer
	x.signLock.RUnlock()
	// Check if the node can send this sendType
	masterNodes := x.GetMasternodes(chain, blockHeader)
	for i, mn := range masterNodes {
		if signer == mn {
			log.Debug("[allowedToSend] Yes, I'm allowed to send", "sendType", sendType, "MyAddress", signer.Hex(), "Index in master node list", i)
			return true
		}
	}
	for _, mn := range masterNodes {
		log.Debug("[allowedToSend] Master node list", "masterNodeAddress", mn.Hash())
	}
	log.Debug("[allowedToSend] Not in the Masternode list, not suppose to send message", "sendType", sendType, "MyAddress", signer.Hex())
	return false
}

// Periodlly execution(Attached to engine initialisation during "new"). Used for pool cleaning etc
func (x *XDPoS_v2) periodicJob() {
	go func() {
		defer close(x.periodicDone)
		ticker := time.NewTicker(utils.PeriodicJobPeriod * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				x.hygieneVotePool()
				x.hygieneTimeoutPool()
			case <-x.quit:
				return
			}
		}
	}()
}

// GetLatestCommittedBlockInfo returns the highest committed block. It takes no lock, so the
// chain can call it while it holds its own locks, and a reader never waits on consensus work
// or on a reorg. The value can change as soon as it is returned: a caller that must act on
// the committed block before it moves uses HoldCommittedBlock instead.
func (x *XDPoS_v2) GetLatestCommittedBlockInfo() *types.BlockInfo {
	return x.highestCommitBlock.Load()
}

// HoldCommittedBlock returns the committed block and keeps a new one from being published
// until release is called. The chain holds it from the reorg check that reads the committed
// block until the new head is written, so the check never acts on a commit that has already
// moved, and no block is published as committed while the reorg is dropping it from the
// canonical chain. A commit chosen meanwhile waits and is then published as chosen: it may
// be a block on the branch the reorg dropped, and the chain's fork choice moves the head back
// onto that branch with its next block (see core.BlockChain.forkChoiceBeatsHead).
//
// The engine publishes a commit while it holds x.lock, so the caller must not call anything
// that takes x.lock before release, or the two wait on each other. release must be called
// exactly once.
func (x *XDPoS_v2) HoldCommittedBlock() (*types.BlockInfo, func()) {
	x.commitMu.Lock()
	return x.highestCommitBlock.Load(), x.commitMu.Unlock
}

// publishCommittedBlock makes info the committed block. The caller holds x.lock. Taking
// commitMu waits out a reorg that holds the committed block (see HoldCommittedBlock).
func (x *XDPoS_v2) publishCommittedBlock(info *types.BlockInfo) {
	start := time.Now()
	x.commitMu.Lock()
	defer x.commitMu.Unlock()
	if waited := time.Since(start); waited > time.Second {
		log.Warn("[publishCommittedBlock] A reorg held up the commit, votes and timeouts were paused", "waited", waited)
	}
	x.highestCommitBlock.Store(info)
}

func (x *XDPoS_v2) saveRewardToFile(blockHash common.Hash, blockNumber uint64) {
	if len(common.StoreRewardFolder) == 0 {
		log.Info("[saveRewardToFile] Skip saving reward to file", "len(common.StoreRewardFolder)", len(common.StoreRewardFolder))
		return
	}

	x.lock.RLock()
	rewardsBlocknum := x.latestRewardBlocknum
	rewards, err := deepCloneJSON(x.latestReward)
	x.lock.RUnlock()
	if err != nil {
		log.Error("[saveRewardToFile] Error deep cloning latest reward", "err", err)
		return
	}

	if rewardsBlocknum != blockNumber {
		log.Error("[saveRewardToFile] Error blocknumber mismatch with latest reward state, this should not happen!!", "rewardsBlocknum", rewardsBlocknum, "blockNumber", blockNumber)
		return
	}

	data, err := json.MarshalIndent(rewards, "", "  ")
	if err != nil {
		log.Error("[saveRewardToFile] Error Marshalling rewards", "err", err, "rewards", rewards)
		return
	}

	filename := strconv.FormatUint(blockNumber, 10) + "." + blockHash.Hex()
	err = os.WriteFile(filepath.Join(common.StoreRewardFolder, filename), data, 0644)
	if err != nil {
		log.Error("[saveRewardToFile] Error when writing reward info", "filename", filename, "rewards", string(data), "err", err)
		return
	}

	log.Debug("[saveRewardToFile] Saved rewards", "filename", filename)
	log.Debug("[saveRewardToFile] Saved rewards", "rewards", string(data))
}

func deepCloneJSON(original map[string]interface{}) (map[string]interface{}, error) {
	data, err := json.Marshal(original)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal: %w", err)
	}

	var cloned map[string]interface{}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err = dec.Decode(&cloned); err != nil {
		return nil, fmt.Errorf("failed to unmarshal: %w", err)
	}

	return cloned, nil
}

func (x *XDPoS_v2) Config(r uint64) *params.V2Config {
	return x.config.V2.Config(r)
}
