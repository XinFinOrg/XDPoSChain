// Copyright 2014 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

// Package eth implements the Ethereum protocol.
package eth

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/XinFinOrg/XDPoSChain/XDCx"
	"github.com/XinFinOrg/XDPoSChain/XDCxlending"
	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/contracts"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/filtermaps"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/txpool"
	"github.com/XinFinOrg/XDPoSChain/core/txpool/legacypool"
	"github.com/XinFinOrg/XDPoSChain/core/txpool/locals"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/eth/downloader"
	"github.com/XinFinOrg/XDPoSChain/eth/ethconfig"
	"github.com/XinFinOrg/XDPoSChain/eth/fetcher"
	"github.com/XinFinOrg/XDPoSChain/eth/filters"
	"github.com/XinFinOrg/XDPoSChain/eth/gasprice"
	"github.com/XinFinOrg/XDPoSChain/eth/hooks"
	ethproto "github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
	"github.com/XinFinOrg/XDPoSChain/eth/protocols/webtx"
	"github.com/XinFinOrg/XDPoSChain/eth/tracers"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/internal/ethapi"
	"github.com/XinFinOrg/XDPoSChain/internal/version"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/metrics"
	"github.com/XinFinOrg/XDPoSChain/miner"
	"github.com/XinFinOrg/XDPoSChain/node"
	"github.com/XinFinOrg/XDPoSChain/p2p"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
	"github.com/XinFinOrg/XDPoSChain/rpc"
	ver "github.com/XinFinOrg/XDPoSChain/version"
)

// Ethereum implements the Ethereum full node service.
type Ethereum struct {
	// core protocol objects
	config         *ethconfig.Config
	txPool         *txpool.TxPool
	localTxTracker *locals.TxTracker
	blockchain     *core.BlockChain

	// Channel for shutting down the service
	shutdownChan chan bool

	orderPool   *legacypool.OrderPool
	lendingPool *legacypool.LendingPool
	handler     *handler

	// DB interfaces
	chainDb ethdb.Database // Block chain database

	eventMux       *event.TypeMux
	engine         consensus.Engine
	accountManager *accounts.Manager

	filterMaps         *filtermaps.FilterMaps
	filterMapsStarted  atomic.Bool
	filterMapsIndexing bool
	closeFilterMaps    chan chan struct{}
	filterMapsQuit     chan struct{}

	APIBackend *EthAPIBackend

	miner     *miner.Miner
	gasPrice  *big.Int
	etherbase common.Address

	networkId     uint64
	netRPCService *ethapi.NetAPI

	p2pServer *p2p.Server

	lock    sync.RWMutex // Protects the variadic fields (e.g. gas price and etherbase)
	XDCX    *XDCx.XDCX
	Lending *XDCxlending.Lending

	// signerStatus reports whether an address is an authorised signer at the
	// current head, and whether that answer is known. Nil unless the chain runs
	// XDPoS. See signerStatusFor.
	signerStatus func(common.Address) (authorised, known bool)
}

// New creates a new Ethereum object (including the
// initialisation of the common Ethereum object)
func New(stack *node.Node, config *ethconfig.Config, XDCXServ *XDCx.XDCX, lendingServ *XDCxlending.Lending) (*Ethereum, error) {
	// Ensure configuration values are compatible and sane
	if config.SyncMode == downloader.LightSync {
		return nil, errors.New("can't run eth.Ethereum in light sync mode, light mode has been deprecated")
	}
	if !config.SyncMode.IsValid() {
		return nil, fmt.Errorf("invalid sync mode %d", config.SyncMode)
	}
	if config.LogQueryLimit < 0 {
		return nil, fmt.Errorf("invalid LogQueryLimit %d: use 0 for unlimited", config.LogQueryLimit)
	}
	if config.Miner.GasCeil == 0 {
		log.Warn("Sanitizing invalid miner gas limit", "provided", config.Miner.GasCeil, "updated", ethconfig.Defaults.Miner.GasCeil)
		config.Miner.GasCeil = ethconfig.Defaults.Miner.GasCeil
	}
	if config.Miner.GasPrice == nil || config.Miner.GasPrice.Cmp(common.Big0) < 0 {
		log.Warn("Sanitizing invalid miner gas price", "provided", config.Miner.GasPrice, "updated", ethconfig.Defaults.Miner.GasPrice)
		config.Miner.GasPrice = new(big.Int).Set(ethconfig.Defaults.Miner.GasPrice)
	}

	chainDb, err := stack.OpenDatabase("chaindata", config.DatabaseCache, config.DatabaseHandles, "eth/db/chaindata/", false)
	if err != nil {
		return nil, err
	}
	// Resolve the effective chain config before constructing the consensus engine.
	// NewBlockChainResolved reuses the chain config resolved above and applies any
	// required rewind while opening the chain. The mismatch policy is resolved
	// here as well, so it can authorize adopting an updated built-in config
	// before the terminal built-in conflict would otherwise stop startup.
	chainConfig, genesisHash, compatErr, err := core.SetupGenesisBlockWithPolicy(chainDb, config.Genesis, config.AllowBuiltInCustomRecovery, core.ChainConfigMismatchPolicy(config.ChainConfigMismatchPolicy))
	if err != nil {
		return nil, err
	}
	if chainConfig == nil {
		return nil, fmt.Errorf("nil chain config returned from SetupGenesisBlock (err=%v)", err)
	}

	// Set networkID to chainID by default.
	networkID := config.NetworkId
	if networkID == 0 {
		networkID = chainConfig.ChainID.Uint64()
	}
	engine, err := CreateConsensusEngine(stack, chainConfig, chainDb)
	if err != nil {
		return nil, err
	}
	logXDPoSConfig(chainConfig, compatErr)

	// Assemble the Ethereum object.
	eth := &Ethereum{
		config:         config,
		chainDb:        chainDb,
		eventMux:       stack.EventMux(),
		accountManager: stack.AccountManager(),
		engine:         engine,
		shutdownChan:   make(chan bool),
		networkId:      networkID,
		gasPrice:       config.Miner.GasPrice,
		etherbase:      config.Miner.Etherbase,
		p2pServer:      stack.Server(),
	}
	// Inject XDCX Service into main Eth Service.
	if XDCXServ != nil {
		eth.XDCX = XDCXServ
	}
	if lendingServ != nil {
		eth.Lending = lendingServ
	}

	bcVersion := rawdb.ReadDatabaseVersion(chainDb)
	var dbVer = "<nil>"
	if bcVersion != nil {
		dbVer = fmt.Sprintf("%d", *bcVersion)
	}
	log.Info("Initialising Ethereum protocol", "versions", ethproto.ProtocolVersions, "network", networkID, "dbversion", dbVer)

	// Create BlockChain object.
	if !config.SkipBcVersionCheck {
		if bcVersion != nil && *bcVersion > core.BlockChainVersion {
			return nil, fmt.Errorf("database version is v%d, XDC %s only supports v%d", *bcVersion, version.WithMeta, core.BlockChainVersion)
		} else if bcVersion == nil || *bcVersion < core.BlockChainVersion {
			if bcVersion != nil { // only print warning on upgrade, not on init
				log.Warn("Upgrade blockchain database version", "from", dbVer, "to", core.BlockChainVersion)
			}
			rawdb.WriteDatabaseVersion(chainDb, core.BlockChainVersion)
		}
	}

	badBlocks := rawdb.ReadAllBadBlocks(chainDb)
	log.Info("Bad blocks in db", "count", len(badBlocks))
	for i, block := range badBlocks {
		log.Info("Bad block in db", "i", i, "number", block.Number(), "hash", block.Hash().Hex())
	}
	if config.DeleteAllBadBlocks {
		if len(badBlocks) == 0 {
			log.Warn("No bad blocks in db to delete")
		} else {
			rawdb.DeleteBadBlocks(chainDb)
			log.Info(fmt.Sprintf("Deleted %d bad blocks in db", len(badBlocks)))
		}
	}

	var (
		vmConfig    = vm.Config{EnablePreimageRecording: config.EnablePreimageRecording}
		cacheConfig = &core.CacheConfig{
			TrieCleanLimit:    config.TrieCleanCache,
			TrieCleanPrefetch: config.Prefetch,
			TrieDirtyLimit:    config.TrieDirtyCache,
			TrieDirtyDisabled: config.NoPruning,
			TrieTimeLimit:     config.TrieTimeout,
			Preimages:         config.Preimages,
		}
	)
	if config.VMTrace != "" {
		traceConfig := json.RawMessage("{}")
		if config.VMTraceJsonConfig != "" {
			traceConfig = json.RawMessage(config.VMTraceJsonConfig)
		}
		t, err := tracers.LiveDirectory.New(config.VMTrace, traceConfig)
		if err != nil {
			return nil, fmt.Errorf("Failed to create tracer %s: %v", config.VMTrace, err)
		}
		vmConfig.Tracer = t
	}
	if chainConfig.XDPoS != nil {
		c := eth.engine.(*XDPoS.XDPoS)
		c.GetXDCXService = func() utils.TradingService {
			return eth.XDCX
		}
		c.GetLendingService = func() utils.LendingService {
			return eth.Lending
		}
	}
	compatPolicy := core.ChainConfigMismatchPolicy(config.ChainConfigMismatchPolicy)

	// A negative --set-head value is an offset from the current head, but the
	// head is not final until the chain is open: NewBlockChainResolved below
	// runs repair, which rewinds the head on its own when the head state is
	// missing. Resolve the offset against the head recorded on disk first, so
	// that repair and the SetHead call afterwards aim at the same block.
	rollbackRequest := common.RollbackNumber
	rollbackTarget := uint64(0)
	if rollbackRequest != 0 {
		head, recorded := rollbackHeadNumber(chainDb)
		if !recorded && rollbackRequest < 0 {
			return nil, fmt.Errorf("can't roll back %d blocks: the datadir has no head block number recorded", -rollbackRequest)
		}
		rollbackTarget, err = resolveRollbackTarget(rollbackRequest, head)
		if err != nil {
			return nil, err
		}
		// From here on the request is an absolute target, which is the only form
		// repair knows how to bound its rewind with. A target of 0 means the
		// genesis block, and repair cannot rewind past it either way.
		common.RollbackNumber = int64(rollbackTarget)
	}

	eth.blockchain, err = core.NewBlockChainResolved(
		chainDb,
		cacheConfig,
		config.Genesis,
		eth.engine,
		vmConfig,
		chainConfig,
		genesisHash,
		compatErr,
		compatPolicy,
	)
	if err != nil {
		return nil, err
	}

	// Rollback according to SetHeadFlag
	if rollbackRequest != 0 {
		common.RollbackNumber = 0
		currentBlock := eth.blockchain.CurrentBlock()
		if currentBlock == nil {
			return nil, fmt.Errorf("not find current block when rollback to %d", rollbackTarget)
		}
		currentNumber := currentBlock.Number.Uint64()
		if rollbackTarget > currentNumber {
			return nil, fmt.Errorf("can't rollback to %d which is greater than current %d", rollbackTarget, currentNumber)
		}
		log.Warn("Start rollback", "requested", rollbackRequest, "target", rollbackTarget, "current", currentNumber)
		err := eth.blockchain.SetHead(rollbackTarget)
		if err != nil {
			return nil, fmt.Errorf("fail to rollback: target=%d, current=%d, err: %w", rollbackTarget, currentNumber, err)
		}
		log.Warn("Rollback completed", "target", rollbackTarget)
		// An explicit rollback is how the masternodes recover together: each
		// rewinds and votes again in rounds it may already have voted in, so the
		// highest voted round is cleared here. Only here: automatic rewinds
		// (startup repair, config rewinds, debug_setHead) keep it.
		if engine, ok := eth.blockchain.Engine().(*XDPoS.XDPoS); ok {
			if err := engine.EngineV2.ResetHighestVotedRound(); err != nil {
				return nil, fmt.Errorf("fail to clear the highest voted round after rollback to %d: %w", rollbackTarget, err)
			}
		}
	}

	if engine, ok := eth.blockchain.Engine().(*XDPoS.XDPoS); ok {
		err := engine.Initial(eth.blockchain, eth.blockchain.CurrentHeader())
		if err != nil {
			return nil, err
		}
	}

	eth.filterMapsIndexing = eth.filterMapsIndexingEnabled()
	fmConfig := filtermaps.Config{
		History:        config.LogHistory,
		Disabled:       !eth.filterMapsIndexing,
		ExportFileName: config.LogExportCheckpoints,
		// This fork always stores state in the hash scheme, so legacy index
		// cleanup has to skip trie nodes.
		HashScheme: true,
	}
	failLogIndexInit := func(err error) (*Ethereum, error) {
		eth.blockchain.Stop()
		if cerr := eth.engine.Close(); cerr != nil {
			log.Error("Ethereum consensus engine stop failed", "err", cerr)
		}
		return nil, err
	}
	var (
		initView       *filtermaps.ChainView
		finalizedBlock uint64
	)
	if !fmConfig.Disabled {
		head := eth.blockchain.CurrentBlock()
		if head == nil {
			return failLogIndexInit(errors.New("cannot initialize log index without a current block"))
		}
		initView = eth.newChainView(head, nil)
		if initView == nil {
			return failLogIndexInit(fmt.Errorf("failed to create log index chain view at head #%d (%s)", head.Number, head.Hash()))
		}
		finalizedBlock, _ = eth.filterMapsFinalizedBlock(initView, nil)
	}
	eth.filterMaps, err = filtermaps.NewFilterMaps(chainDb, initView, 0, finalizedBlock, filtermaps.DefaultParams, fmConfig)
	if err != nil {
		return failLogIndexInit(err)
	}
	eth.closeFilterMaps = make(chan chan struct{})
	eth.filterMapsQuit = make(chan struct{})

	// TxPool
	if config.TxPool.Journal != "" {
		config.TxPool.Journal = stack.ResolvePath(config.TxPool.Journal)
	}
	legacyPool := legacypool.New(config.TxPool, eth.blockchain)
	eth.orderPool = legacypool.NewOrderPool(eth.blockchain.Config(), eth.blockchain)
	eth.lendingPool = legacypool.NewLendingPool(eth.blockchain.Config(), eth.blockchain)

	eth.txPool, err = txpool.New(config.TxPool.PriceLimit, eth.blockchain, []txpool.SubPool{legacyPool})
	if err != nil {
		return nil, err
	}

	if !config.TxPool.NoLocals {
		rejournal := config.TxPool.Rejournal
		if rejournal < time.Second {
			log.Warn("Sanitizing invalid txpool journal time", "provided", rejournal, "updated", time.Second)
			rejournal = time.Second
		}
		eth.localTxTracker = locals.New(config.TxPool.Journal, rejournal, eth.blockchain.Config(), eth.txPool)
		eth.txPool.SetLocalTracker(eth.localTxTracker)
		stack.RegisterLifecycle(eth.localTxTracker)
	}

	if eth.handler, err = newHandler(&handlerConfig{
		Database:    chainDb,
		Chain:       eth.blockchain,
		TxPool:      eth.txPool,
		Network:     networkID,
		Sync:        config.SyncMode,
		EventMux:    eth.eventMux,
		ChainConfig: eth.blockchain.Config(),
		OrderPool:   eth.orderPool,
		LendingPool: eth.lendingPool,
		Engine:      eth.engine,
	}); err != nil {
		return nil, err
	}
	// Set fast sync pivot block if configured
	if config.FastSyncPivotNumber != 0 {
		eth.handler.downloader.SetPivotBlock(config.FastSyncPivotNumber, config.FastSyncPivotHash, config.FastSyncPivotRoot)
	}
	eth.miner = miner.New(eth, &config.Miner, eth.blockchain.Config(), eth.EventMux(), eth.engine, stack.Config().AnnounceTxs)
	eth.miner.SetExtra(makeExtraData(config.Miner.ExtraData))

	var xdPoS *XDPoS.XDPoS = nil
	if chainConfig.XDPoS != nil {
		xdPoS = eth.engine.(*XDPoS.XDPoS)
	}
	eth.APIBackend = &EthAPIBackend{
		allowUnprotectedTxs: stack.Config().AllowUnprotectedTxs,
		eth:                 eth,
		gpo:                 nil,
		XDPoS:               xdPoS,
	}

	if eth.APIBackend.allowUnprotectedTxs {
		log.Info("Unprotected transactions allowed")
	}
	eth.APIBackend.gpo = gasprice.NewOracle(eth.APIBackend, config.GPO, config.Miner.GasPrice)

	if chainConfig.XDPoS != nil {
		c := eth.engine.(*XDPoS.XDPoS)
		signHook := func(block *types.Block) error {
			eb, err := eth.Etherbase()
			if err != nil {
				log.Error("Cannot get etherbase for append m2 header", "err", err)
				return fmt.Errorf("etherbase missing: %v", err)
			}
			signSlot := block.NumberU64()%common.MergeSignRange == 0 || !chainConfig.IsTIP2019(block.Number())
			if !eth.canSign(eb) {
				if _, known := eth.signerStatus(eb); signSlot && !known {
					skippedSignatureSyncing.Inc(1)
					log.Debug("Skipped block signature: node is syncing", "number", block.Number(), "hash", block.Hash())
				}
				return fetcher.ErrSignatureSkipped
			}
			if signSlot {
				// The state half of the proposed-block gate, shared with the
				// fetcher's consensus callback: a block whose state this node
				// cannot open is not voted for, so no signature may go out for
				// it either. Checked inside the branch so the blocks that sign
				// nothing pay nothing.
				if !eth.handler.proposedBlockStateReady(block.Header()) {
					log.Debug("skipped block signature: state not executed", "hash", block.Hash(), "number", block.Number())
					return fetcher.ErrSignatureSkipped
				}
				if err := contracts.CreateTransactionSign(chainConfig, eth.txPool, eth.accountManager, block, chainDb, eb); err != nil {
					return fmt.Errorf("fail to create tx sign for importing block: %v", err)
				}
			}
			return nil
		}

		appendM2HeaderHook := func(block *types.Block) (*types.Block, bool, error) {
			eb, err := eth.Etherbase()
			if err != nil {
				log.Error("Cannot get etherbase for append m2 header", "err", err)
				return block, false, fmt.Errorf("etherbase missing: %v", err)
			}
			m1, err := c.RecoverSigner(block.Header())
			if err != nil {
				return block, false, fmt.Errorf("can't get block creator: %v", err)
			}
			m2, err := c.GetValidator(m1, eth.blockchain, block.Header())
			if err != nil {
				return block, false, fmt.Errorf("can't get block validator: %v", err)
			}
			if m2 == eb {
				wallet, err := eth.accountManager.Find(accounts.Account{Address: eb})
				if err != nil {
					log.Error("Can't find coinbase account wallet", "err", err)
					return block, false, err
				}
				header := block.Header()
				sighash, err := wallet.SignHash(accounts.Account{Address: eb}, c.SigHash(header).Bytes())
				if err != nil || sighash == nil {
					log.Error("Can't get signature hash of m2", "sighash", sighash, "err", err)
					return block, false, err
				}
				header.Validator = sighash
				return types.NewBlockWithHeader(header).WithBody(*block.Body()), true, nil
			}
			return block, false, nil
		}

		eth.handler.blockFetcher.SetSignHook(signHook)
		eth.handler.blockFetcher.SetAppendM2HeaderHook(appendM2HeaderHook)

		/*
			XDPoS1.0 Specific hooks
		*/
		hooks.AttachConsensusV1Hooks(c, eth.blockchain, chainConfig)
		hooks.AttachConsensusV2Hooks(c, eth.blockchain, chainConfig)

		// Let the consensus engine know when the node is downloading the chain,
		// so it can downgrade otherwise-noisy "missing snapshot" logs to Debug
		// during sync and only Warn when it happens at a synced head.
		c.EngineV2.HookSyncing = func() bool {
			return eth.Downloader().Synchronising()
		}

		admit, status := signerChecks(eth.Downloader().Synchronising, func(address common.Address) bool {
			return c.IsAuthorisedAddress(eth.blockchain, eth.blockchain.CurrentHeader(), address)
		})
		eth.signerStatus = status
		eth.txPool.SetSigner(admit)
		// Gate parking on the same check the sign hook starts with: a node that
		// cannot sign would only build parked entries and report their drops.
		eth.handler.blockFetcher.SetSignerGate(signerGateFor(eth.Etherbase, eth.canSign))
	}
	// Start the RPC service
	eth.netRPCService = ethapi.NewNetAPI(eth.p2pServer, eth.NetVersion())

	// Register the backend on the node
	stack.RegisterAPIs(eth.APIs())
	stack.RegisterProtocols(eth.Protocols())
	stack.RegisterLifecycle(eth)
	return eth, nil
}

// signerChecks splits the signer question by who asks it.
//
// admit is the txpool's test: is the sender of a special transaction a signer?
// That is a fact about the sender, not about this node, so it does not depend on
// this node's sync state. A syncing node that answered false here would reject
// every candidate's sign transaction, and announce-once propagation would never
// offer it again.
//
// status is this node's own question, see signerStatusFor.
func signerChecks(syncing func() bool, isAuthorised func(common.Address) bool) (admit func(common.Address) bool, status func(common.Address) (authorised, known bool)) {
	return isAuthorised, signerStatusFor(syncing, isAuthorised)
}

// signerStatusFor builds the test this node runs on itself before it signs a
// block or decides whether to stake. While the downloader is syncing, the head
// snapshot may not be built yet, so IsAuthorisedAddress would fail and spam the
// log: the answer is unknown and known is false. What an unknown answer means is
// up to the caller: signing and parking treat it as "no", the staking loop keeps
// its current state. It must never be read as "not a signer" by a caller that
// changes state on it.
func signerStatusFor(syncing func() bool, isAuthorised func(common.Address) bool) func(common.Address) (authorised, known bool) {
	return func(address common.Address) (bool, bool) {
		if syncing() {
			return false, false
		}
		return isAuthorised(address), true
	}
}

// canSign reports whether address may sign a block now: it must be an authorised
// signer, and the answer must be known, which it is not during a sync.
func (e *Ethereum) canSign(address common.Address) bool {
	if e.signerStatus == nil {
		return false
	}
	authorised, known := e.signerStatus(address)
	return known && authorised
}

// skippedSignatureSyncing counts sign slots skipped because the node was syncing.
var skippedSignatureSyncing = metrics.NewRegisteredCounter("eth/skipped-signature-syncing", nil)

// signerGateFor reports whether parking is worthwhile for this node: a node that
// cannot sign would only build entries and report their drops. canSign answers
// false for the whole run of a sync, so a syncing node parks nothing:
// the parked deadline is shorter than a full sync, an entry booked now would
// expire before the sync ends, and the sign hook would skip every attempt in
// between. The sign hook re-checks before it signs.
func signerGateFor(etherbase func() (common.Address, error), isSigner func(common.Address) bool) func() bool {
	return func() bool {
		eb, err := etherbase()
		if err != nil {
			return false
		}
		return isSigner(eb)
	}
}

// rollbackHeadNumber reports the head block number recorded on disk, before the
// chain is opened and before any startup repair can rewind it. The second return
// value is false when the datadir carries no head block number at all, which is
// the case a fresh datadir is in; the height is then reported as zero. Nothing is
// logged here, because only the caller knows whether a missing head is fatal: a
// relative request cannot be resolved without one, an absolute one does not need
// it at all.
func rollbackHeadNumber(db ethdb.KeyValueReader) (uint64, bool) {
	head := rawdb.ReadHeadBlockHash(db)
	if number := rawdb.ReadHeaderNumber(db, head); number != nil {
		return *number, true
	}
	// A head hash without a number index means the database has no usable head
	// yet. Report it as height zero and let the caller reject any request that
	// cannot be satisfied from there.
	return 0, false
}

// resolveRollbackTarget turns a --set-head request into an absolute target block
// number. A positive value is the target itself; a negative value is the number
// of blocks to count back from headNumber.
func resolveRollbackTarget(request int64, headNumber uint64) (uint64, error) {
	if request > 0 {
		return uint64(request), nil
	}
	if request == 0 {
		return 0, errors.New("rollback target must not be 0")
	}
	// parseSetHead rejects math.MinInt64 itself, because its magnitude does not
	// fit an int64, so the negation below cannot overflow. Should such a value
	// ever arrive here anyway, uint64(math.MinInt64) is 1<<63, far above any
	// recorded head, and the offset check would reject it.
	offset := uint64(-request)
	if offset > headNumber {
		return 0, fmt.Errorf("can't rollback %d blocks from current %d", offset, headNumber)
	}
	return headNumber - offset, nil
}

func makeExtraData(extra []byte) []byte {
	if len(extra) == 0 {
		// create default extradata
		extra, _ = rlp.EncodeToBytes([]interface{}{
			uint(ver.Major<<16 | ver.Minor<<8 | ver.Patch),
			"XDC",
			runtime.Version(),
			runtime.GOOS,
		})
	}
	if uint64(len(extra)) > params.MaximumExtraDataSize {
		log.Warn("Miner extra data exceed limit", "extra", hexutil.Bytes(extra), "limit", params.MaximumExtraDataSize)
		extra = nil
	}
	return extra
}

// CreateConsensusEngine creates the required type of consensus engine instance for an Ethereum service
func CreateConsensusEngine(stack *node.Node, chainConfig *params.ChainConfig, db ethdb.Database) (consensus.Engine, error) {
	// If delegated-proof-of-stake is requested, set it up
	if chainConfig.XDPoS != nil {
		return XDPoS.New(chainConfig, db)
	}

	return ethash.NewFaker(), nil
}

func filterSystemConfig(cfg *ethconfig.Config) filters.Config {
	return filters.Config{
		LogCacheSize:  cfg.FilterLogCacheSize,
		LogQueryLimit: cfg.LogQueryLimit,
		RangeLimit:    cfg.RangeLimit,
	}
}

// APIs return the collection of RPC services the ethereum package offers.
// NOTE, some of these services probably need to be moved to somewhere else.
func (e *Ethereum) APIs() []rpc.API {
	apis := ethapi.GetAPIs(e.APIBackend, e.BlockChain())

	// Append any APIs exposed explicitly by the consensus engine
	apis = append(apis, e.engine.APIs(e.BlockChain())...)

	// Append all the local APIs and return
	return append(apis, []rpc.API{
		{
			Namespace: "eth",
			Service:   NewEthereumAPI(e),
		}, {
			Namespace: "miner",
			Service:   NewMinerAPI(e),
		}, {
			Namespace: "eth",
			Service:   downloader.NewDownloaderAPI(e.handler.downloader, e.eventMux),
		}, {
			Namespace: "eth",
			Service:   filters.NewFilterAPI(filters.NewFilterSystem(e.APIBackend, filterSystemConfig(e.config))),
		}, {
			Namespace: "admin",
			Service:   NewAdminAPI(e),
		}, {
			Namespace: "debug",
			Service:   NewDebugAPI(e),
		}, {
			Namespace: "net",
			Service:   e.netRPCService,
		},
	}...)
}

func logXDPoSConfig(chainConfig *params.ChainConfig, compatErr *params.ConfigCompatError) {
	if compatErr != nil || chainConfig == nil || chainConfig.XDPoS == nil || chainConfig.XDPoS.V2 == nil {
		return
	}

	log.Info("Load xdc config", "config.V2", chainConfig.XDPoS.V2.StableLogValue())
}

func (e *Ethereum) ResetWithGenesisBlock(gb *types.Block) {
	e.blockchain.ResetWithGenesisBlock(gb)
}

func (e *Ethereum) Etherbase() (eb common.Address, err error) {
	e.lock.RLock()
	etherbase := e.etherbase
	e.lock.RUnlock()

	if etherbase != (common.Address{}) {
		return etherbase, nil
	}
	if wallets := e.AccountManager().Wallets(); len(wallets) > 0 {
		if accounts := wallets[0].Accounts(); len(accounts) > 0 {
			etherbase := accounts[0].Address

			e.lock.Lock()
			e.etherbase = etherbase
			e.lock.Unlock()

			log.Info("Etherbase automatically configured", "address", etherbase)
			return etherbase, nil
		}
	}
	return common.Address{}, errors.New("etherbase must be explicitly specified")
}

// set in js console via admin interface or wrapper from cli flags
func (e *Ethereum) SetEtherbase(etherbase common.Address) {
	e.lock.Lock()
	e.etherbase = etherbase
	e.lock.Unlock()

	e.miner.SetEtherbase(etherbase)
}

// ValidateMasternode reports whether the node's etherbase is an authorised signer
// at the current head. known is false while the downloader is syncing: the
// answer is unknown then, and the caller must not read it as "not a masternode".
func (e *Ethereum) ValidateMasternode() (authorised, known bool, err error) {
	eb, err := e.Etherbase()
	if err != nil {
		return false, false, err
	}
	if e.signerStatus == nil {
		return false, false, errors.New("only verify masternode permission in XDPoS protocol")
	}
	authorised, known = e.signerStatus(eb)
	return authorised, known, nil
}

func (e *Ethereum) StartStaking(local bool) error {
	eb, err := e.Etherbase()
	if err != nil {
		log.Error("Cannot start mining without etherbase", "err", err)
		return fmt.Errorf("etherbase missing: %v", err)
	}
	if XDPoS, ok := e.engine.(*XDPoS.XDPoS); ok {
		wallet, err := e.accountManager.Find(accounts.Account{Address: eb})
		if wallet == nil || err != nil {
			log.Error("Etherbase account unavailable locally", "address", eb, "err", err)
			return fmt.Errorf("signer missing: %v", err)
		}
		XDPoS.Authorize(eb, wallet.SignHash)
	}
	if local {
		// If local (CPU) mining is started, we can disable the transaction rejection
		// mechanism introduced to speed sync times. CPU mining on mainnet is ludicrous
		// so noone will ever hit this path, whereas marking sync done on CPU mining
		// will ensure that private networks work in single miner mode too.
		atomic.StoreUint32(&e.handler.acceptTxs, 1)
	}
	go e.miner.Start(eb)
	return nil
}

func (e *Ethereum) StopStaking() {
	e.miner.Stop()
}

func (e *Ethereum) IsStaking() bool     { return e.miner.Mining() }
func (e *Ethereum) Miner() *miner.Miner { return e.miner }

func (e *Ethereum) AccountManager() *accounts.Manager  { return e.accountManager }
func (e *Ethereum) BlockChain() *core.BlockChain       { return e.blockchain }
func (e *Ethereum) TxPool() *txpool.TxPool             { return e.txPool }
func (e *Ethereum) EventMux() *event.TypeMux           { return e.eventMux }
func (e *Ethereum) Engine() consensus.Engine           { return e.engine }
func (e *Ethereum) ChainDb() ethdb.Database            { return e.chainDb }
func (e *Ethereum) IsListening() bool                  { return true } // Always listening
func (e *Ethereum) EthVersion() int                    { return int(ethproto.ProtocolVersions[0]) }
func (e *Ethereum) NetVersion() uint64                 { return e.networkId }
func (e *Ethereum) Downloader() *downloader.Downloader { return e.handler.downloader }

// Protocols returns all the currently configured
func (e *Ethereum) Protocols() []p2p.Protocol {
	protos := ethproto.MakeProtocols(ethHandler{e.handler})
	protos = append(protos, webtx.NewProtocol(e.handler.txpool))
	return protos
}

// Start implements node.Lifecycle, starting all internal goroutines needed by the
// Ethereum protocol implementation.
func (e *Ethereum) Start() error {
	ethproto.StartENRUpdater(e.blockchain, e.p2pServer.LocalNode())

	// Figure out a max peers count based on the server limits
	maxPeers := e.p2pServer.MaxPeers
	if e.config.LightServ > 0 {
		if e.config.LightPeers >= e.p2pServer.MaxPeers {
			return fmt.Errorf("invalid peer config: light peer count (%d) >= total peer count (%d)", e.config.LightPeers, e.p2pServer.MaxPeers)
		}
		maxPeers -= e.config.LightPeers
	}
	// Start the networking layer and the light server if requested
	e.handler.Start(maxPeers)

	e.filterMapsStarted.Store(true)
	e.filterMaps.Start()
	if e.filterMapsIndexing {
		go e.updateFilterMapsHeads()
	}
	return nil
}

// filterMapsIndexingEnabled reports whether the log index is maintained instead
// of only running its startup cleanup.
func (e *Ethereum) filterMapsIndexingEnabled() bool {
	return !e.config.LogNoHistory && e.config.LogHistory != 0
}

// newChainView returns a chain view anchored at the given head, or nil when the
// head ancestry cannot be resolved or stop interrupted the walk.
func (e *Ethereum) newChainView(head *types.Header, stop func() bool) *filtermaps.ChainView {
	if head == nil {
		return nil
	}
	view, _ := filtermaps.NewChainViewWithStop(e.blockchain, head.Number.Uint64(), head.Hash(), stop)
	return view
}

// filterMapsFinalizedBlock returns the highest finalized block number and hash
// known to the consensus engine, but only when the given chain view contains
// that block. Only XDPoS v2 exposes a committed block; older engines and PoW
// setups have no finality, so zero is reported and checkpoint export stays
// disabled. A commit on another fork is also reported as zero until this node
// adopts that fork.
func (e *Ethereum) filterMapsFinalizedBlock(view *filtermaps.ChainView, stop func() bool) (uint64, common.Hash) {
	if view == nil {
		return 0, common.Hash{}
	}
	config := e.blockchain.Config()
	if config == nil || config.XDPoS == nil {
		return 0, common.Hash{}
	}
	if config.XDPoS.BlockConsensusVersion(new(big.Int).SetUint64(view.HeadNumber())) != params.ConsensusEngineVersion2 {
		return 0, common.Hash{}
	}
	xdcs, ok := e.engine.(*XDPoS.XDPoS)
	if !ok || xdcs.EngineV2 == nil {
		return 0, common.Hash{}
	}
	info := xdcs.EngineV2.GetLatestCommittedBlockInfo()
	number := committedBlockInView(view, info, stop)
	if number == 0 {
		return 0, common.Hash{}
	}
	return number, info.Hash
}

// committedBlockInView returns the committed block number when the view
// contains that block, or zero otherwise.
func committedBlockInView(view *filtermaps.ChainView, info *types.BlockInfo, stop func() bool) uint64 {
	if view == nil || info == nil || info.Number == nil {
		return 0
	}
	number := info.Number.Uint64()
	if view.HeadNumber() < number {
		return 0
	}
	if stop != nil && stop() {
		return 0
	}
	if snapshot, ok := view.CanonicalHashSnapshot([]uint64{view.HeadNumber(), number}); ok {
		if len(snapshot) != 2 || snapshot[0] != view.HeadId() || snapshot[1] != info.Hash {
			return 0
		}
		if stop != nil && stop() {
			return 0
		}
		return number
	}
	id, ok := view.BlockIdWhile(number, stop)
	if !ok || id != info.Hash {
		return 0
	}
	return number
}

// filterMapsHeadTracker tracks the target head and finalized block last passed
// to the filter maps so either change refreshes the target.
type filterMapsHeadTracker struct {
	head          *types.Header
	view          *filtermaps.ChainView
	finalized     uint64
	finalizedHash common.Hash
}

// update refreshes the target when the head or finalized block changes.
func (t *filterMapsHeadTracker) update(newHead *types.Header, makeView func(*types.Header) *filtermaps.ChainView, finalizedFn func(*filtermaps.ChainView) (uint64, common.Hash), setTarget func(*filtermaps.ChainView, uint64, common.Hash)) {
	if newHead == nil {
		return
	}
	if t.head != nil && newHead.Hash() == t.head.Hash() {
		finalized, finalizedHash := finalizedFn(t.view)
		if finalized == t.finalized && finalizedHash == t.finalizedHash {
			return
		}
		setTarget(t.view, finalized, finalizedHash)
		t.finalized = finalized
		t.finalizedHash = finalizedHash
		return
	}
	view := makeView(newHead)
	if view == nil {
		// The head was removed before its view was created, which can happen
		// when a rewind races with head event delivery. Skip the stale view and
		// retry on the next event or tick.
		return
	}
	finalized, finalizedHash := finalizedFn(view)
	t.head = newHead
	t.view = view
	t.finalized = finalized
	t.finalizedHash = finalizedHash
	setTarget(view, finalized, finalizedHash)
}

// updateFilterMapsHeads keeps the log indexer in sync with the chain head and
// finalized block.
func (e *Ethereum) updateFilterMapsHeads() {
	headEventCh := make(chan core.ChainHeadEvent, 10)
	sub := e.blockchain.SubscribeChainHeadEvent(headEventCh)
	blockProcCh := make(chan struct{}, 1)
	blockProcSub := e.blockchain.SubscribeBlockProcessingEvent(blockProcCh)
	defer func() {
		sub.Unsubscribe()
		blockProcSub.Unsubscribe()
		for {
			select {
			case <-headEventCh:
			case <-blockProcCh:
			default:
				return
			}
		}
	}()

	stopped := func() bool {
		select {
		case <-e.filterMapsQuit:
			return true
		default:
			return false
		}
	}
	makeView := func(head *types.Header) *filtermaps.ChainView {
		return e.newChainView(head, stopped)
	}
	finalizedFn := func(view *filtermaps.ChainView) (uint64, common.Hash) {
		return e.filterMapsFinalizedBlock(view, stopped)
	}
	var tracker filterMapsHeadTracker
	setHead := func(newHead *types.Header) {
		if stopped() {
			return
		}
		tracker.update(newHead, makeView, finalizedFn, func(view *filtermaps.ChainView, finalized uint64, finalizedHash common.Hash) {
			e.filterMaps.SetTarget(view, 0, finalized, finalizedHash)
		})
	}
	setHead(e.blockchain.CurrentBlock())
	setBlockProcessing := func() {
		e.filterMaps.SetBlockProcessing(e.blockchain.IsBlockProcessing())
	}
	setBlockProcessing()

	ticker := time.NewTicker(time.Second * 10)
	defer ticker.Stop()
	for {
		select {
		case <-headEventCh:
			setHead(e.blockchain.CurrentBlock())
		case <-blockProcCh:
			setBlockProcessing()
		case <-ticker.C:
			setHead(e.blockchain.CurrentBlock())
		case ch := <-e.closeFilterMaps:
			close(ch)
			return
		}
	}
}

// Stop implements node.Lifecycle, terminating all internal goroutines used by the
// Ethereum protocol.
func (e *Ethereum) Stop() error {
	if e.filterMaps != nil {
		if e.filterMapsStarted.CompareAndSwap(true, false) {
			if e.filterMapsIndexing {
				close(e.filterMapsQuit)
				ch := make(chan struct{})
				e.closeFilterMaps <- ch
				<-ch
			}
		}
		e.filterMaps.Stop()
	}

	log.Info("Stopping Ethereum blockchain start")
	e.blockchain.Stop()
	log.Info("Ethereum blockchain stopped")

	log.Info("Stopping Ethereum protocol handler")
	e.handler.Stop()
	log.Info("Ethereum protocol handler stopped")

	log.Info("Stopping Ethereum txPool start")
	e.txPool.Close()
	log.Info("Ethereum txPool stopped")

	log.Info("Stopping Ethereum shutdownChan start")
	close(e.shutdownChan)
	log.Info("Ethereum shutdownChan stopped")

	log.Info("Stopping Ethereum miner start")
	e.miner.Stop()
	log.Info("Ethereum miner stopped")

	log.Info("Stopping Ethereum consensus engine")
	if err := e.engine.Close(); err != nil {
		log.Error("Ethereum consensus engine stop failed", "err", err)
	}
	log.Info("Ethereum consensus engine stopped")

	log.Info("Stopping Ethereum eventMux start")
	e.eventMux.Stop()
	log.Info("Ethereum eventMux stopped")

	log.Info("Stopping Ethereum chainDb start")
	e.chainDb.Close()
	log.Info("Ethereum chainDb stopped")

	return nil
}

func (e *Ethereum) GetPeer() int {
	return e.handler.peers.Len()
}

func (e *Ethereum) GetXDCX() *XDCx.XDCX {
	return e.XDCX
}

func (e *Ethereum) OrderPool() *legacypool.OrderPool {
	return e.orderPool
}

func (e *Ethereum) GetXDCXLending() *XDCxlending.Lending {
	return e.Lending
}

// LendingPool geth eth lending pool
func (e *Ethereum) LendingPool() *legacypool.LendingPool {
	return e.lendingPool
}
