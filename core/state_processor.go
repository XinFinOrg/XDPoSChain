// Copyright 2015 The go-ethereum Authors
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

package core

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/XinFinOrg/XDPoSChain/XDCx/tradingstate"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/misc"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/types/bal"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// StateProcessor is a basic Processor, which takes care of transitioning
// state from one point to another.
//
// StateProcessor implements Processor.
type StateProcessor struct {
	config *params.ChainConfig // Chain configuration options
	bc     *BlockChain         // Canonical block chain
	engine consensus.Engine    // Consensus engine used for block rewards
}
type CalculatedBlock struct {
	block *types.Block
	// stop is set by the insertion that stops a calculation it found in flight
	// (getResultBlock) and polled by the goroutine running that calculation
	// (ProcessBlockNoValidator), with nothing ordering the two, hence atomic.
	stop atomic.Bool
	// tracing is set under the tracer gate when this calculation commits to the live-tracer
	// lifecycle. A committed calculation must not be canceled: the import that would cancel
	// it is kept untraced by its claim, so canceling would leave the stored block with no
	// lifecycle at all.
	tracing atomic.Bool
	// done is set when this entry's calculation returns, so a reader that already holds the
	// entry cannot take it for one still in flight.
	done atomic.Bool
}

// NewStateProcessor initialises a new StateProcessor.
func NewStateProcessor(config *params.ChainConfig, bc *BlockChain, engine consensus.Engine) *StateProcessor {
	return &StateProcessor{
		config: config,
		bc:     bc,
		engine: engine,
	}
}

// ApplyTIPSigningHardFork clears the legacy block signers account at the block that
// activates TIPSigning, the same way misc.ApplyDAOHardFork mutates the state at the DAO
// fork block. Block processing runs it before the first transaction of the block.
//
// A replay of a block has to run it too: the pre-state of debug_traceTransaction and the
// intermediate roots of debug_intermediateRoots are rebuilt from the parent state, and
// without this call they keep the account canonical execution had already removed. The
// traces and every intermediate root of the activation block would then describe a state
// the chain never had.
//
// The state may be a tracing wrapper: the removal is then reported to the tracer hooks as a
// balance change.
func ApplyTIPSigningHardFork(config *params.ChainConfig, statedb vm.StateDB, blockNumber *big.Int) {
	if blockNumber.Sign() > 0 && config.TIPSigningBlock != nil && config.TIPSigningBlock.Cmp(blockNumber) == 0 {
		statedb.DeleteAddress(common.BlockSignersBinary)
	}
}

// ApplyMulticall3HardFork installs the canonical Multicall3 code into the state of
// a Prague-active block, the way misc.ApplyDAOHardFork mutates the state at the DAO
// fork block. Block processing and every block replay run it before the first
// transaction, so without it a replay lacks the account canonical execution created.
//
// A chain that activates Prague at genesis has no activation block and block zero is
// never processed, so its first processed block installs the code instead, the way
// ProcessParentBlockHash installs the EIP-2935 history contract there.
//
// A chain whose Prague blocks were produced without this account, because it
// activated Prague before the code existed, has to be re-created instead of upgraded
// in place: the install moves the state root of every block it processes.
//
// Like ProcessParentBlockHash the install is not limited to the activation block:
// any Prague-active block re-installs the code when the address has none, so a node
// that lost the account recovers. Neither hook resets an existing account, so the
// balance and the storage stay; this install sets the nonce 1 a CREATE-deployed
// contract carries since EIP-161.
//
// The state may be a tracing wrapper: the install is then reported to the tracer
// hooks as a code change and a nonce change.
func ApplyMulticall3HardFork(config *params.ChainConfig, statedb vm.StateDB, blockNumber *big.Int) {
	if blockNumber.Sign() == 0 || !config.IsPrague(blockNumber) {
		return
	}
	// Refuse code that is not the canonical runtime code, the way
	// ProcessParentBlockHash rejects a history contract whose code does not match.
	if code := statedb.GetCode(params.Multicall3Address); len(code) > 0 {
		if !bytes.Equal(code, params.Multicall3RuntimeCode) {
			log.Error("Multicall3 code mismatch",
				"have", crypto.Keccak256Hash(code),
				"want", crypto.Keccak256Hash(params.Multicall3RuntimeCode),
			)
			panic("Multicall3 code mismatch")
		}
		return
	}
	statedb.SetCode(params.Multicall3Address, params.Multicall3RuntimeCode)
	// A contract created by CREATE carries nonce 1 since EIP-161.
	statedb.SetNonce(params.Multicall3Address, 1, tracing.NonceChangeUnspecified)
}

// ApplyEIP7997HardFork reinstalls the factory on any Amsterdam-active block
// whose address has no code, so a node that lost the account recovers.
func ApplyEIP7997HardFork(config *params.ChainConfig, statedb vm.StateDB, blockNumber *big.Int) {
	if blockNumber.Sign() == 0 || !config.IsAmsterdam(blockNumber) {
		return
	}
	if code := statedb.GetCode(params.DeterministicFactoryAddress); len(code) > 0 {
		if !bytes.Equal(code, params.DeterministicFactoryCode) {
			log.Error("deterministic factory code mismatch",
				"have", crypto.Keccak256Hash(code),
				"want", crypto.Keccak256Hash(params.DeterministicFactoryCode),
			)
			panic("deterministic factory code mismatch")
		}
		return
	}
	statedb.SetCode(params.DeterministicFactoryAddress, params.DeterministicFactoryCode)
	// Preserve a pre-existing nonce; only bump the default zero nonce to 1.
	if statedb.GetNonce(params.DeterministicFactoryAddress) == 0 {
		statedb.SetNonce(params.DeterministicFactoryAddress, 1, tracing.NonceChangeUnspecified)
	}
}

// ApplyBlockLevelHooks applies the block level state changes block processing
// performs before the first transaction: the statedb mutations, then the
// parent hash history write. The caller owns the EVM; the DAO fork stays out,
// as upstream core.PreExecution leaves it out (ethereum/go-ethereum#34812).
//
// Once Amsterdam is active the changes made here are recorded in the block
// access list at block access index 0 and returned; otherwise nil is returned.
func ApplyBlockLevelHooks(parentHash common.Hash, evm *vm.EVM) *bal.ConstructionBlockAccessList {
	config, blockNumber := evm.ChainConfig(), evm.Context.BlockNumber
	var blockAccessList *bal.ConstructionBlockAccessList
	if config.IsAmsterdam(blockNumber) {
		blockAccessList = bal.NewConstructionBlockAccessList()
		evm.StateDB.Prepare(evm.GetRules(), common.Address{}, common.Address{}, nil, nil, nil)
		evm.StateDB.SetTxContext(common.Hash{}, 0, 0)
	}
	ApplyTIPSigningHardFork(config, evm.StateDB, blockNumber)
	ApplyMulticall3HardFork(config, evm.StateDB, blockNumber)
	ApplyEIP7997HardFork(config, evm.StateDB, blockNumber)
	if blockAccessList != nil {
		blockAccessList.Merge(evm.StateDB.Finalise(config.IsEIP158(blockNumber)))
	}
	ProcessParentBlockHash(parentHash, evm, blockAccessList)
	return blockAccessList
}

// RecordBlockLevelChanges closes another block-level scope at index 0 for state
// changes made after ApplyBlockLevelHooks, such as miner-side XDCX settlement,
// so they land at the index the import path records them at.
func RecordBlockLevelChanges(evm *vm.EVM) *bal.ConstructionBlockAccessList {
	config, blockNumber := evm.ChainConfig(), evm.Context.BlockNumber
	if !config.IsAmsterdam(blockNumber) {
		return nil
	}
	evm.StateDB.Prepare(evm.GetRules(), common.Address{}, common.Address{}, nil, nil, nil)
	evm.StateDB.SetTxContext(common.Hash{}, 0, 0)
	return evm.StateDB.Finalise(config.IsEIP158(blockNumber))
}

// Process processes the state changes according to the Ethereum rules by running
// the transaction messages using the statedb and applying any rewards to both
// the processor (coinbase) and any included uncles.
//
// Process returns the receipts and logs accumulated during the process and
// returns the amount of gas that was used in the process. If any of the
// transactions failed to execute due to insufficient gas it will return an error.
// A Finalize failure is returned too, with the receipts, logs and gas discarded.
func (p *StateProcessor) Process(block *types.Block, statedb *state.StateDB, tradingState *tradingstate.TradingStateDB, cfg vm.Config, tokensFee map[common.Address]*big.Int) (types.Receipts, []*types.Log, uint64, *bal.BlockAccessList, error) {
	if err := statedb.EnsureChainConfig(p.config); err != nil {
		return nil, nil, 0, nil, err
	}
	var (
		receipts    = make([]*types.Receipt, 0, len(block.Transactions()))
		header      = block.Header()
		blockHash   = block.Hash()
		blockNumber = block.Number()
		allLogs     []*types.Log
		gp          = NewGasPool(block.GasLimit())
	)
	var blockAccessList *bal.ConstructionBlockAccessList
	if p.config.IsAmsterdam(blockNumber) {
		blockAccessList = bal.NewConstructionBlockAccessList()
	}

	var tracingStateDB = vm.StateDB(statedb)
	if hooks := cfg.Tracer; hooks != nil {
		tracingStateDB = state.NewHookedState(statedb, hooks)
	}

	// Mutate the block and state according to any hard-fork specs
	if p.config.DAOForkSupport && p.config.DAOForkBlock != nil && p.config.DAOForkBlock.Cmp(block.Number()) == 0 {
		misc.ApplyDAOHardFork(tracingStateDB)
	}
	// parentState is the snapshot Finalize hands to HookReward: take it before
	// the block level hooks, as the miner does. HookReward reads only masternode
	// slots, which the hooks do not write, and the root comes from statedb, so
	// output is unchanged; at DAOForkBlock the DAO balances still differ.
	parentState := statedb.Copy()
	// Apply the block level hooks.
	context := NewEVMBlockContext(header, p.bc, nil)
	evm := vm.NewEVM(context, tracingStateDB, tradingState, p.config, cfg)
	signer := types.MakeSigner(p.config, blockNumber)
	blockAccessList.Merge(ApplyBlockLevelHooks(block.ParentHash(), evm))
	InitSignerInTransactions(p.config, header, block.Transactions())
	balanceUpdated := map[common.Address]*big.Int{}
	totalFeeUsed := big.NewInt(0)

	// Iterate over and process the individual transactions
	for i, tx := range block.Transactions() {
		// check denylist txs after hf
		if p.config.IsDenylist(block.Number()) {
			// check if sender is in denylist
			if common.IsInDenylist(tx.From()) {
				return nil, nil, 0, nil, fmt.Errorf("block contains transaction with sender in denylist: %v", tx.From().Hex())
			}
			// check if receiver is in denylist
			if common.IsInDenylist(tx.To()) {
				return nil, nil, 0, nil, fmt.Errorf("block contains transaction with receiver in denylist: %v", tx.To().Hex())
			}
		}
		// validate minFee slot for XDCZ
		if tx.IsXDCZApplyTransaction(p.config) {
			copyState := statedb.Copy()
			if err := ValidateXDCZApplyTransaction(p.bc, block.Number(), copyState, common.BytesToAddress(tx.Data()[4:])); err != nil {
				return nil, nil, 0, nil, err
			}
		}
		// validate balance slot, token decimal for XDCX
		if tx.IsXDCXApplyTransaction(p.config) {
			copyState := statedb.Copy()
			if err := ValidateXDCXApplyTransaction(p.bc, block.Number(), copyState, common.BytesToAddress(tx.Data()[4:])); err != nil {
				return nil, nil, 0, nil, err
			}
		}

		var balanceFee *big.Int
		if tx.To() != nil {
			if value, ok := tokensFee[*tx.To()]; ok {
				balanceFee = value
			}
		}
		msg, err := TransactionToMessage(tx, signer, balanceFee, blockNumber, header.BaseFee, p.config)
		if err != nil {
			return nil, nil, 0, nil, err
		}
		statedb.SetTxContext(tx.Hash(), i, uint32(i+1))

		receipt, gas, tokenFeeUsed, txBal, err := ApplyTransactionWithEVM(msg, gp, statedb, blockNumber, blockHash, tx, evm, balanceFee)
		if err != nil {
			return nil, nil, 0, nil, fmt.Errorf("could not apply tx %d [%v]: %w", i, tx.Hash().Hex(), err)
		}
		receipts = append(receipts, receipt)
		allLogs = append(allLogs, receipt.Logs...)
		blockAccessList.Merge(txBal)
		if tokenFeeUsed {
			fee := params.GetGasFee(block.Header().Number.Uint64(), gas, p.config)
			tokensFee[*tx.To()] = new(big.Int).Sub(tokensFee[*tx.To()], fee)
			balanceUpdated[*tx.To()] = tokensFee[*tx.To()]
			totalFeeUsed = totalFeeUsed.Add(totalFeeUsed, fee)
		}
	}
	if blockAccessList != nil {
		rules := p.config.Rules(blockNumber)
		tracingStateDB.Prepare(rules, common.Address{}, common.Address{}, nil, nil, nil)
		tracingStateDB.SetTxContext(common.Hash{}, 0, uint32(len(block.Transactions())+1))
		tracingStateDB.UpdateTRC21Fee(balanceUpdated, totalFeeUsed)
		blockAccessList.Merge(tracingStateDB.Finalise(true))
		tracingStateDB.Prepare(rules, common.Address{}, common.Address{}, nil, nil, nil)
		tracingStateDB.SetTxContext(common.Hash{}, 0, uint32(len(block.Transactions())+1))
	} else {
		tracingStateDB.UpdateTRC21Fee(balanceUpdated, totalFeeUsed)
	}
	// Finalize the block, applying any consensus engine specific extras (e.g. block rewards)
	if _, err := p.engine.Finalize(p.bc, header, tracingStateDB, parentState, block.Transactions(), block.Uncles(), receipts, blockAccessList); err != nil {
		return nil, nil, 0, nil, fmt.Errorf("%w: %w", ErrFinalize, err)
	}

	var encoded *bal.BlockAccessList
	if blockAccessList != nil {
		encoded = blockAccessList.ToEncodingObj()
	}
	return receipts, allLogs, gp.Used(), encoded, nil
}

func (p *StateProcessor) ProcessBlockNoValidator(cBlock *CalculatedBlock, statedb *state.StateDB, tradingState *tradingstate.TradingStateDB, cfg vm.Config, tokensFee map[common.Address]*big.Int) (types.Receipts, []*types.Log, uint64, *bal.BlockAccessList, error) {
	if err := statedb.EnsureChainConfig(p.config); err != nil {
		return nil, nil, 0, nil, err
	}
	block := cBlock.block
	var (
		receipts    types.Receipts
		header      = block.Header()
		blockHash   = block.Hash()
		blockNumber = block.Number()
		allLogs     []*types.Log
		gp          = NewGasPool(block.GasLimit())
	)
	var blockAccessList *bal.ConstructionBlockAccessList
	if p.config.IsAmsterdam(blockNumber) {
		blockAccessList = bal.NewConstructionBlockAccessList()
	}

	var tracingStateDB = vm.StateDB(statedb)
	if hooks := cfg.Tracer; hooks != nil {
		tracingStateDB = state.NewHookedState(statedb, hooks)
	}

	// Mutate the block and state according to any hard-fork specs
	if p.config.DAOForkSupport && p.config.DAOForkBlock != nil && p.config.DAOForkBlock.Cmp(block.Number()) == 0 {
		misc.ApplyDAOHardFork(tracingStateDB)
	}
	// A stop abandons the block before the snapshot, the EVM and the hooks; the
	// state is discarded. The DAO fork above already ran, as in the baseline; a
	// stop arriving during the hooks is caught below them, so all three run
	// where the baseline ran two and skipped the EIP-2935 write.
	if cBlock.stop.Load() {
		return nil, nil, 0, nil, ErrStopPreparingBlock
	}
	// See Process: the snapshot Finalize hands to HookReward predates the
	// block level hooks, matching the miner's work.parentState.
	parentState := statedb.Copy()
	// Apply the block level hooks.
	context := NewEVMBlockContext(header, p.bc, nil)
	evm := vm.NewEVM(context, tracingStateDB, tradingState, p.config, cfg)
	signer := types.MakeSigner(p.config, blockNumber)
	blockAccessList.Merge(ApplyBlockLevelHooks(block.ParentHash(), evm))
	InitSignerInTransactions(p.config, header, block.Transactions())
	balanceUpdated := map[common.Address]*big.Int{}
	totalFeeUsed := big.NewInt(0)

	if cBlock.stop.Load() {
		return nil, nil, 0, nil, ErrStopPreparingBlock
	}

	// Iterate over and process the individual transactions
	receipts = make([]*types.Receipt, block.Transactions().Len())
	for i, tx := range block.Transactions() {
		// check denylist txs after hf
		if p.config.IsDenylist(block.Number()) {
			// check if sender is in denylist
			if common.IsInDenylist(tx.From()) {
				return nil, nil, 0, nil, fmt.Errorf("block contains transaction with sender in denylist: %v", tx.From().Hex())
			}
			// check if receiver is in denylist
			if common.IsInDenylist(tx.To()) {
				return nil, nil, 0, nil, fmt.Errorf("block contains transaction with receiver in denylist: %v", tx.To().Hex())
			}
		}
		// validate minFee slot for XDCZ
		if tx.IsXDCZApplyTransaction(p.config) {
			copyState := statedb.Copy()
			if err := ValidateXDCZApplyTransaction(p.bc, block.Number(), copyState, common.BytesToAddress(tx.Data()[4:])); err != nil {
				return nil, nil, 0, nil, err
			}
		}
		// validate balance slot, token decimal for XDCX
		if tx.IsXDCXApplyTransaction(p.config) {
			copyState := statedb.Copy()
			if err := ValidateXDCXApplyTransaction(p.bc, block.Number(), copyState, common.BytesToAddress(tx.Data()[4:])); err != nil {
				return nil, nil, 0, nil, err
			}
		}
		var balanceFee *big.Int
		if tx.To() != nil {
			if value, ok := tokensFee[*tx.To()]; ok {
				balanceFee = value
			}
		}
		msg, err := TransactionToMessage(tx, signer, balanceFee, blockNumber, header.BaseFee, p.config)
		if err != nil {
			return nil, nil, 0, nil, err
		}
		statedb.SetTxContext(tx.Hash(), i, uint32(i+1))

		receipt, gas, tokenFeeUsed, txBal, err := ApplyTransactionWithEVM(msg, gp, statedb, blockNumber, blockHash, tx, evm, balanceFee)
		if err != nil {
			return nil, nil, 0, nil, err
		}
		blockAccessList.Merge(txBal)
		if cBlock.stop.Load() {
			return nil, nil, 0, nil, ErrStopPreparingBlock
		}
		receipts[i] = receipt
		allLogs = append(allLogs, receipt.Logs...)
		if tokenFeeUsed {
			fee := params.GetGasFee(block.Header().Number.Uint64(), gas, p.config)
			tokensFee[*tx.To()] = new(big.Int).Sub(tokensFee[*tx.To()], fee)
			balanceUpdated[*tx.To()] = tokensFee[*tx.To()]
			totalFeeUsed = totalFeeUsed.Add(totalFeeUsed, fee)
		}
	}
	if blockAccessList != nil {
		rules := p.config.Rules(blockNumber)
		tracingStateDB.Prepare(rules, common.Address{}, common.Address{}, nil, nil, nil)
		tracingStateDB.SetTxContext(common.Hash{}, 0, uint32(len(block.Transactions())+1))
		tracingStateDB.UpdateTRC21Fee(balanceUpdated, totalFeeUsed)
		blockAccessList.Merge(tracingStateDB.Finalise(true))
		tracingStateDB.Prepare(rules, common.Address{}, common.Address{}, nil, nil, nil)
		tracingStateDB.SetTxContext(common.Hash{}, 0, uint32(len(block.Transactions())+1))
	} else {
		tracingStateDB.UpdateTRC21Fee(balanceUpdated, totalFeeUsed)
	}

	// Finalize the block, applying any consensus engine specific extras (e.g. block rewards)
	if _, err := p.engine.Finalize(p.bc, header, tracingStateDB, parentState, block.Transactions(), block.Uncles(), receipts, blockAccessList); err != nil {
		// A calculation another entry point stopped is abandoned, not failed: the
		// stop must win over the engine's error or getResultBlock records a bad
		// block. A stop raised after Finalize returns is not re-checked.
		if cBlock.stop.Load() {
			return nil, nil, 0, nil, ErrStopPreparingBlock
		}
		return nil, nil, 0, nil, fmt.Errorf("%w: %w", ErrFinalize, err)
	}
	var encoded *bal.BlockAccessList
	if blockAccessList != nil {
		encoded = blockAccessList.ToEncodingObj()
	}
	return receipts, allLogs, gp.Used(), encoded, nil
}

// txRoute describes how a transaction is handled while a block is processed.
type txRoute uint8

const (
	// routeEVM is an ordinary transaction executed by the EVM.
	routeEVM txRoute = iota
	// routeSign is a sign transaction handled by ApplySignTransaction.
	routeSign
	// routeEmpty is a transaction to the XDCX system addresses handled by
	// ApplyEmptyTransaction: no EVM execution, no nonce check, no nonce increment
	// and no state change.
	routeEmpty
)

// routeTransaction is the single place that decides which handler a transaction goes
// through. ApplyTransactionWithEVM and the replay path both call it so state
// replay can never drift from block processing.
func routeTransaction(config *params.ChainConfig, blockNumber *big.Int, tx *types.Transaction) txRoute {
	if IsSignTransactionRoute(config, blockNumber, tx) {
		return routeSign
	}
	to := tx.To()
	if to != nil {
		if *to == common.TradingStateAddrBinary && config.IsTIPXDCXReceiver(blockNumber) {
			return routeEmpty
		}
		if *to == common.XDCXLendingAddressBinary && config.IsTIPXDCXReceiver(blockNumber) {
			return routeEmpty
		}
	}
	if tx.IsTradingTransaction() && config.IsTIPXDCXReceiver(blockNumber) {
		return routeEmpty
	}
	if tx.IsLendingFinalizedTradeTransaction() && config.IsTIPXDCXReceiver(blockNumber) {
		return routeEmpty
	}
	return routeEVM
}

// IsSignTransactionRoute reports whether the execution side routes tx to
// ApplySignTransaction at the given block. The pool shares this predicate and
// passes the earliest block a transaction can be included in.
func IsSignTransactionRoute(config *params.ChainConfig, blockNumber *big.Int, tx *types.Transaction) bool {
	to := tx.To()
	return to != nil && *to == common.BlockSignersBinary && config.IsTIPSigning(blockNumber)
}

// IsEmptyTransactionRoute reports whether the execution side routes tx to
// ApplyEmptyTransaction at the given block. That route takes no gas from the block's
// pool, so mining must not drop the transaction for a pool below the minimum.
func IsEmptyTransactionRoute(config *params.ChainConfig, blockNumber *big.Int, tx *types.Transaction) bool {
	return routeTransaction(config, blockNumber, tx) == routeEmpty
}

// finaliseTxState writes the pending state changes of a single transaction to the trie,
// the same way block processing does before it builds the receipt: the state is finalised
// once per transaction, and the pre-Byzantium root is only kept for the receipt.
//
// Callers must hand it the state the EVM executes against (evm.StateDB), not the
// *state.StateDB behind it. With a tracer configured that state is a hookedStateDB, and
// its Finalise reports the balance burnt by self-destructed accounts to the tracer
// (core/state/statedb_hooked.go); finalising the raw state instead would drop those
// events. hookedStateDB.IntermediateRoot finalises through the hook as well, so the
// pre-Byzantium branch reports the same burn.
//
// The sign and empty routes hand in evm.StateDB as well, even though they never enter the
// EVM: no account self-destructs on those paths, so the hooked state reports no extra event.
func finaliseTxState(config *params.ChainConfig, statedb vm.StateDB, blockNumber *big.Int) ([]byte, *bal.ConstructionBlockAccessList) {
	if config.IsByzantium(blockNumber) {
		return nil, statedb.Finalise(true)
	}
	return statedb.IntermediateRoot(config.IsEIP158(blockNumber)).Bytes(), nil
}

// ApplyTransactionWithEVM attempts to apply a transaction to the given state database
// and uses the input parameters for its environment similar to ApplyTransaction. However,
// this method takes an already created EVM instance as input. A nil gas pool is created
// from msg.GasLimit, the same way ApplyMessage handles single-transaction calls.
func ApplyTransactionWithEVM(msg *Message, gp *GasPool, statedb *state.StateDB, blockNumber *big.Int, blockHash common.Hash, tx *types.Transaction, evm *vm.EVM, balanceFee *big.Int) (receipt *types.Receipt, gasUsed uint64, tokenFeeUsed bool, bal *bal.ConstructionBlockAccessList, err error) {
	// Do not panic if the gas pool is nil. This is allowed when executing
	// a single transaction via RPC invocation.
	if gp == nil {
		gp = NewGasPool(msg.GasLimit)
	}
	if hooks := evm.Config.Tracer; hooks != nil {
		if hooks.OnTxStart != nil {
			// OnTxStart runs before ApplyMessage, so the execution tx context must be visible
			// here too. This is XDPoS-specific because msg.GasPrice can differ from the raw tx.
			evm.SetTxContext(NewEVMTxContext(msg))
			hooks.OnTxStart(evm.GetVMContext(), tx, msg.From)
		}
		if hooks.OnTxEnd != nil {
			defer func() { hooks.OnTxEnd(receipt, err) }()
		}
	}

	to := tx.To()
	config := evm.ChainConfig()
	switch routeTransaction(config, blockNumber, tx) {
	case routeSign:
		return ApplySignTransaction(msg, config, statedb, blockNumber, blockHash, tx, gp.CumulativeUsed(), evm)
	case routeEmpty:
		return ApplyEmptyTransaction(msg, config, statedb, blockNumber, blockHash, tx, gp.CumulativeUsed(), evm)
	}

	applyHistoricalBalanceBypass(statedb, blockNumber, msg.From)

	// Apply the transaction to the current state (included in the env)
	coinbaseOwner := statedb.GetCandidateOwner(evm.Context.Coinbase)
	if evm.GetRules().IsAmsterdam {
		statedb.BeginBlockAccessList()
	}
	result, err := ApplyMessage(evm, msg, gp, coinbaseOwner)
	if err != nil {
		statedb.DiscardBlockAccessList()
		return nil, 0, false, nil, err
	}

	// Finalise the TRC21 fee payment in the transaction's single access-list
	// scope so one item budget covers both scopes and a rejection leaves the
	// journal revertible.
	feeBeforeFinalise := balanceFee != nil && result.Failed() && evm.GetRules().IsAmsterdam && config.IsByzantium(blockNumber)
	if feeBeforeFinalise {
		statedb.PayFeeWithTRC21TxFail(msg.From, *to)
	}
	// Update the state with pending changes. evm.StateDB, not statedb: see finaliseTxState.
	root, txBal := finaliseTxState(config, evm.StateDB, blockNumber)
	if balanceFee != nil && result.Failed() && !feeBeforeFinalise {
		statedb.PayFeeWithTRC21TxFail(msg.From, *to)
	}

	return MakeReceipt(evm, result, statedb, blockNumber, blockHash, tx, gp.CumulativeUsed(), root), result.UsedGas, balanceFee != nil, txBal, nil
}

// MakeReceipt generates the receipt object for a transaction given its execution result.
func MakeReceipt(evm *vm.EVM, result *ExecutionResult, statedb *state.StateDB, blockNumber *big.Int, blockHash common.Hash, tx *types.Transaction, cumulativeGas uint64, root []byte) *types.Receipt {
	// Create a new receipt for the transaction, storing the intermediate root
	// and gas used by the tx.
	//
	// The cumulative gas used equals the sum of gasUsed across all preceding
	// txs with refunded gas deducted.
	receipt := &types.Receipt{Type: tx.Type(), PostState: root, CumulativeGasUsed: cumulativeGas}
	if result.Failed() {
		receipt.Status = types.ReceiptStatusFailed
	} else {
		receipt.Status = types.ReceiptStatusSuccessful
	}
	receipt.TxHash = tx.Hash()
	receipt.GasUsed = result.UsedGas

	// If the transaction created a contract, store the creation address in the receipt.
	if tx.To() == nil {
		receipt.ContractAddress = crypto.CreateAddress(evm.TxContext.Origin, tx.Nonce())
	}

	// Set the receipt logs and create the bloom filter.
	receipt.Logs = statedb.GetLogs(tx.Hash(), blockNumber.Uint64(), blockHash)
	receipt.Bloom = types.CreateBloom(types.Receipts{receipt})
	receipt.BlockHash = blockHash
	receipt.BlockNumber = blockNumber
	receipt.TransactionIndex = uint(statedb.TxIndex())
	return receipt
}

// ApplyTransaction attempts to apply a transaction to the given state database
// and uses the input parameters for its environment. It returns the receipt
// for the transaction, gas used and an error if the transaction failed,
// indicating the block was invalid.
func ApplyTransaction(tokensFee map[common.Address]*big.Int, evm *vm.EVM, gp *GasPool, statedb *state.StateDB, header *types.Header, tx *types.Transaction) (*types.Receipt, uint64, bool, *bal.ConstructionBlockAccessList, error) {
	var balanceFee *big.Int
	if tx.To() != nil {
		if value, ok := tokensFee[*tx.To()]; ok {
			balanceFee = value
		}
	}

	signer := types.MakeSigner(evm.ChainConfig(), header.Number)
	msg, err := TransactionToMessage(tx, signer, balanceFee, header.Number, header.BaseFee, evm.ChainConfig())
	if err != nil {
		return nil, 0, false, nil, err
	}
	return ApplyTransactionWithEVM(msg, gp, statedb, header.Number, header.Hash(), tx, evm, balanceFee)
}

// ApplySignTransaction handles a transaction to the block signers address: it finalises
// the pending state and bumps the sender nonce, without entering the EVM. evm must not
// be nil; the state it finalises is evm.StateDB (see finaliseTxState), while the nonce and
// the log it records go to statedb. statedb therefore has to be the *state.StateDB behind
// evm.StateDB: block processing hands in the pair it built the EVM from, and pairing the
// EVM with a foreign statedb would split those two effects across two states.
func ApplySignTransaction(msg *Message, config *params.ChainConfig, statedb *state.StateDB, blockNumber *big.Int, blockHash common.Hash, tx *types.Transaction, cumulativeGas uint64, evm *vm.EVM) (receipt *types.Receipt, gasUsed uint64, tokenFeeUsed bool, bal *bal.ConstructionBlockAccessList, err error) {
	// Update the state with pending changes
	root, _ := finaliseTxState(config, evm.StateDB, blockNumber)
	rules := evm.GetRules()
	if rules.IsAmsterdam {
		evm.StateDB.Prepare(rules, msg.From, evm.Context.Coinbase, tx.To(), nil, nil)
	}
	if err := applySignTransactionNonce(msg, config, statedb, blockNumber, tx); err != nil {
		statedb.DiscardBlockAccessList()
		return nil, 0, false, nil, err
	}
	// The sign route never enters the EVM, so its nonce journal entry is
	// finalised here to record the change in the transaction's access list.
	if rules.IsAmsterdam {
		bal = evm.StateDB.Finalise(true)
	}
	// Create a new receipt for the transaction, storing the intermediate root and gas used by the tx
	// based on the eip phase, we're passing whether the root touch-delete accounts.
	receipt = types.NewReceipt(root, false, cumulativeGas)
	receipt.TxHash = tx.Hash()
	receipt.GasUsed = 0
	// if the transaction created a contract, store the creation address in the receipt.
	// Set the receipt logs and create a bloom for filtering
	addNonEVMTxLog(statedb, common.BlockSignersBinary, blockNumber)
	receipt.Logs = statedb.GetLogs(tx.Hash(), blockNumber.Uint64(), blockHash)
	receipt.Bloom = types.CreateBloom(types.Receipts{receipt})
	receipt.BlockHash = blockHash
	receipt.BlockNumber = blockNumber
	receipt.TransactionIndex = uint(statedb.TxIndex())
	return receipt, 0, false, bal, nil
}

// ApplyEmptyTransaction handles a transaction to one of the XDCX system addresses: it
// finalises the pending state and builds the receipt, without entering the EVM and
// without touching any account. evm must not be nil; the state it finalises is
// evm.StateDB (see finaliseTxState) and the log it records goes to statedb, so statedb has
// to be the *state.StateDB behind evm.StateDB, the way ApplySignTransaction documents it.
func ApplyEmptyTransaction(msg *Message, config *params.ChainConfig, statedb *state.StateDB, blockNumber *big.Int, blockHash common.Hash, tx *types.Transaction, cumulativeGas uint64, evm *vm.EVM) (receipt *types.Receipt, gasUsed uint64, tokenFeeUsed bool, bal *bal.ConstructionBlockAccessList, err error) {
	// Update the state with pending changes
	root, _ := finaliseTxState(config, evm.StateDB, blockNumber)
	// Create a new receipt for the transaction, storing the intermediate root and gas used by the tx
	// based on the eip phase, we're passing whether the root touch-delete accounts.
	receipt = types.NewReceipt(root, false, cumulativeGas)
	receipt.TxHash = tx.Hash()
	receipt.GasUsed = 0
	// if the transaction created a contract, store the creation address in the receipt.
	// Set the receipt logs and create a bloom for filtering
	addNonEVMTxLog(statedb, *tx.To(), blockNumber)
	receipt.Logs = statedb.GetLogs(tx.Hash(), blockNumber.Uint64(), blockHash)
	receipt.Bloom = types.CreateBloom(types.Receipts{receipt})
	receipt.BlockHash = blockHash
	receipt.BlockNumber = blockNumber
	receipt.TransactionIndex = uint(statedb.TxIndex())
	return receipt, 0, false, nil, nil
}

// Errors a caller of ApplyTransactionForReplay can pick out with errors.Is. Both say how
// the EVM was handed over, not how the transaction went, so a caller must not report them
// as a transaction failure.
var (
	ErrReplayTracingEVM = errors.New("ApplyTransactionForReplay must not be used with a tracing EVM")
	// ErrReplayStateType reports an EVM that carries a wrapped state although no tracer is
	// configured. Such an EVM is buildable: eth/tracers/api.go wraps the state with
	// NewHookedState without checking whether the tracer carries hooks. No caller of
	// ApplyTransactionForReplay hands one over today; the guard is what keeps the type
	// assertion below from replaying on a state its finalisation never reaches.
	ErrReplayStateType = errors.New("ApplyTransactionForReplay requires a *state.StateDB")
)

// addNonEVMTxLog records the log entry block processing stores for a transaction the EVM
// never executes, shared by ApplySignTransaction, ApplyEmptyTransaction and the replay of
// both routes. It is deliberately not a receipt artefact: StateDB.AddLog advances the block
// wide log count, so a caller that skipped it would give every log the following
// transactions emit an index the chain never had.
func addNonEVMTxLog(statedb *state.StateDB, address common.Address, blockNumber *big.Int) {
	log := &types.Log{}
	log.Address = address
	log.BlockNumber = blockNumber.Uint64()
	statedb.AddLog(log)
}

// ApplyTransactionForReplay applies tx to the state the EVM executes against, through
// exactly the same routing as ApplyTransactionWithEVM, including the log it records for a
// transaction the EVM never executes, but without building a receipt or its bloom. That log
// is not a receipt artefact: StateDB.AddLog advances the block wide log count the following
// transactions take their log indexes from, so dropping it would hand out indexes the chain
// never had.
//
// It exists because replaying transactions to rebuild the pre-state of a block must not
// diverge from block processing. A plain ApplyMessage call gets three things wrong: it
// executes transactions to the XDCX system addresses with the EVM, while block
// processing routes them to ApplyEmptyTransaction once the receiver fork is active (no
// nonce check, no nonce increment and no state change); it executes sign transactions
// with the EVM, while block processing routes them to ApplySignTransaction, which only
// bumps the sender nonce; and it is called with the zero address as the coinbase owner,
// so the block gas fee is credited there instead of to the owner of the block's
// coinbase. applyHistoricalBalanceBypass is applied here as well.
//
// balanceFee is the TRC21 fee capacity of tx.To(), the same value ApplyTransactionWithEVM
// receives. A non nil balanceFee implies that tx.To() is non nil: callers only look the
// capacity up by recipient address, so a contract creation never carries one, and the fee
// failure branch below relies on that.
//
// evm must not carry a Tracer and its StateDB must be a *state.StateDB: this function
// never fires OnTxStart/OnTxEnd, it only produces state, and the finalisation, the nonce
// and the TRC21 fee handling below need the concrete state type. Paths that need the
// hooks must go through ApplyTransactionWithEVM.
//
// The caller must set the transaction context with StateDB.SetTxContext first, the way
// block processing does: the log a native route records carries the transaction hash and
// the index the state has at that moment, and only the caller knows the index. Nothing
// checks it here, so forgetting it is not an error: the log then silently takes the hash
// and the index the caller set last.
func ApplyTransactionForReplay(msg *Message, gp *GasPool, blockNumber *big.Int, tx *types.Transaction, evm *vm.EVM, balanceFee *big.Int) error {
	// A tracing EVM would silently lose its hooks here, so refuse it instead of
	// returning a state the caller cannot explain.
	if evm.Config.Tracer != nil {
		return ErrReplayTracingEVM
	}
	// The state to replay on is the one the EVM executes against. Deriving it from the EVM
	// instead of taking it as a second argument makes it impossible for the finalisation,
	// the nonce handling and the TRC21 fee handling below to land on a state other than the
	// one the execution wrote to. A wrapped state (state.NewHookedState) is only ever built
	// when a Tracer is configured, which the guard above already rejected.
	statedb, ok := evm.StateDB.(*state.StateDB)
	if !ok {
		return ErrReplayStateType
	}
	config := evm.ChainConfig()
	switch routeTransaction(config, blockNumber, tx) {
	case routeSign:
		// ApplySignTransaction finalises the pending state, bumps the sender nonce and only
		// then records its log; the receipt and its bloom are block processing artefacts.
		// Keep the same order here so a replay cannot drift from block processing.
		_, _ = finaliseTxState(config, evm.StateDB, blockNumber)
		if err := applySignTransactionNonce(msg, config, statedb, blockNumber, tx); err != nil {
			return err
		}
		if evm.GetRules().IsAmsterdam {
			statedb.Finalise(true)
		}
		addNonEVMTxLog(statedb, common.BlockSignersBinary, blockNumber)
		return nil
	case routeEmpty:
		// ApplyEmptyTransaction changes nothing but the finalisation of the pending state
		// and the log it records for the transaction.
		_, _ = finaliseTxState(config, evm.StateDB, blockNumber)
		addNonEVMTxLog(statedb, *tx.To(), blockNumber)
		return nil
	}

	applyHistoricalBalanceBypass(statedb, blockNumber, msg.From)

	coinbaseOwner := statedb.GetCandidateOwner(evm.Context.Coinbase)
	if evm.GetRules().IsAmsterdam {
		statedb.BeginBlockAccessList()
	}
	result, err := ApplyMessage(evm, msg, gp, coinbaseOwner)
	if err != nil {
		statedb.DiscardBlockAccessList()
		return err
	}

	// Update the state with pending changes, mirroring ApplyTransactionWithEVM.
	feeBeforeFinalise := balanceFee != nil && result.Failed() && evm.GetRules().IsAmsterdam && config.IsByzantium(blockNumber)
	if feeBeforeFinalise {
		statedb.PayFeeWithTRC21TxFail(msg.From, *tx.To())
	}
	_, _ = finaliseTxState(config, evm.StateDB, blockNumber)
	if balanceFee != nil && result.Failed() && !feeBeforeFinalise {
		statedb.PayFeeWithTRC21TxFail(msg.From, *tx.To())
	}
	return nil
}

// applySignTransactionNonce performs the state part of ApplySignTransaction: it recovers
// the sender when the message does not carry it, then enforces and increments the sender
// nonce. It is shared with the replay path so the two cannot drift.
func applySignTransactionNonce(msg *Message, config *params.ChainConfig, statedb *state.StateDB, blockNumber *big.Int, tx *types.Transaction) error {
	// Defensive fallback: msg.From should already be populated by the caller through one of these paths:
	// 1. Normal block processing: TransactionToMessage recovers from via signature (types.Sender)
	// 2. TraceCall/debug_traceCall: args.ToMessage directly uses the provided args.From parameter
	// This zero-check should rarely execute. If it does, signature recovery is attempted as a last resort,
	// which will fail if the transaction lacks a valid signature (e.g., unsigned simulation transactions).
	from := msg.From
	if from.IsZero() {
		var err error
		from, err = types.Sender(types.MakeSigner(config, blockNumber), tx)
		if err != nil {
			return err
		}
	}
	nonce := statedb.GetNonce(from)
	// For tracing/simulation calls (e.g., debug_traceCall), skipNonceCheck is true,
	// so nonce checks and incrementing are skipped, allowing the transaction to be processed
	// regardless of the current account nonce. For regular transactions, nonce checks are enforced.
	if !msg.skipNonceCheck {
		if nonce < tx.Nonce() {
			return ErrNonceTooHigh
		} else if nonce > tx.Nonce() {
			return ErrNonceTooLow
		}
		// Only increment the nonce for real transactions.
		statedb.SetNonce(from, nonce+1, tracing.NonceChangeEoACall)
	}
	return nil
}

func InitSignerInTransactions(config *params.ChainConfig, header *types.Header, txs types.Transactions) {
	if txs.Len() == 0 {
		return
	}
	nWorker := min(runtime.NumCPU(), txs.Len())
	signer := types.MakeSigner(config, header.Number)
	chunkSize := txs.Len() / nWorker
	if txs.Len()%nWorker != 0 {
		chunkSize++
	}
	wg := sync.WaitGroup{}
	for i := 0; i < nWorker; i++ {
		from := i * chunkSize
		to := from + chunkSize
		if to > txs.Len() {
			to = txs.Len()
		}
		wg.Go(func() {
			for j := from; j < to; j++ {
				types.CacheSigner(signer, txs[j])
			}
		})
	}
	wg.Wait()
}

// systemCallGasBudget returns the gas budget for system calls.
func systemCallGasBudget(evm *vm.EVM) (gasLimit uint64, gasBudget vm.GasBudget) {
	if !evm.ChainConfig().IsAmsterdam(evm.Context.BlockNumber) {
		gasLimit = 30_000_000
		gasBudget = vm.NewGasBudget(gasLimit, 0)
	} else {
		// SYSTEM_MAX_SSTORES_PER_CALL = 16 is the upper bound on the number of
		// new storage slots a single system call is expected to write.
		stateBudget := params.SystemMaxSStoresPerCall * evm.Context.CostPerStateByte * params.StorageCreationSize
		gasLimit = 30_000_000
		gasBudget = vm.NewGasBudget(gasLimit, stateBudget)
	}
	return gasLimit, gasBudget
}

// ProcessParentBlockHash writes the parent hash to the EIP-2935 history contract
// and enforces the expected code. When Prague is active and the contract has no
// code, it is deployed and backfilled on the spot: normally that happens once at
// the activation block, but any Prague-active call re-runs the deploy and the
// backfill if the code went missing. It is a no-op unless Prague is active at the
// block being processed.
func ProcessParentBlockHash(prevHash common.Hash, evm *vm.EVM, blockAccessList *bal.ConstructionBlockAccessList) {
	blockNumber := evm.Context.BlockNumber
	if !evm.ChainConfig().IsPrague(blockNumber) {
		return
	}

	// Fail fast if the deployed history contract does not have the expected code:
	// diverging history semantics would fork the chain silently. The panic hits
	// block processing and debug_trace* replay alike, so a restart reaches the same
	// block again and the node stays down until the binary is fixed.
	code := evm.StateDB.GetCode(params.HistoryStorageAddress)
	if len(code) > 0 && !bytes.Equal(code, params.HistoryStorageCode) {
		log.Error("History storage code mismatch",
			"have", crypto.Keccak256Hash(code),
			"want", crypto.Keccak256Hash(params.HistoryStorageCode),
		)
		panic("history storage code mismatch")
	}

	forkBlock := evm.ChainConfig().PragueBlock

	// Only deploy and backfill if the contract is missing at/after Prague activation.
	if len(code) == 0 {
		if !evm.StateDB.Exist(params.HistoryStorageAddress) {
			evm.StateDB.CreateAccount(params.HistoryStorageAddress)
		}
		if evm.StateDB.GetNonce(params.HistoryStorageAddress) == 0 {
			evm.StateDB.SetNonce(params.HistoryStorageAddress, 1, tracing.NonceChangeUnspecified)
		}
		evm.StateDB.SetCode(params.HistoryStorageAddress, params.HistoryStorageCode)

		if blockNumber.Sign() > 0 {
			end := blockNumber.Uint64() - 1
			start := end
			if end+1 > params.HistoryServeWindow {
				start = end + 1 - params.HistoryServeWindow
			}
			// Prague can activate at block zero, where forkBlock-1 would underflow.
			if forkBlock.Sign() > 0 {
				forkStart := forkBlock.Uint64() - 1
				if forkStart > start {
					start = forkStart
				}
			}
			for n := start; n <= end; n++ {
				hash := evm.Context.GetHash(n)
				if hash == (common.Hash{}) {
					log.Debug("History backfill missing hash", "number", n)
					continue
				}
				evm.StateDB.SetState(params.HistoryStorageAddress, historyStorageKey(n), hash)
			}
		}
	}

	if tracer := evm.Config.Tracer; tracer != nil {
		onSystemCallStart(tracer, evm.GetVMContext())
		if tracer.OnSystemCallEnd != nil {
			defer tracer.OnSystemCallEnd()
		}
	}

	gasLimit, gasBudget := systemCallGasBudget(evm)
	msg := &Message{
		From:      params.SystemAddress,
		GasLimit:  gasLimit,
		GasPrice:  common.Big0,
		GasFeeCap: common.Big0,
		GasTipCap: common.Big0,
		To:        &params.HistoryStorageAddress,
		Data:      prevHash.Bytes(),
	}
	evm.SetTxContext(NewEVMTxContext(msg))
	evm.StateDB.Prepare(evm.GetRules(), common.Address{}, common.Address{}, nil, nil, nil)
	evm.StateDB.SetTxContext(common.Hash{}, 0, 0)
	evm.StateDB.AddAddressToAccessList(params.HistoryStorageAddress)
	_, _, err := evm.Call(msg.From, *msg.To, msg.Data, gasBudget, common.U2560)
	if err != nil {
		panic(err)
	}
	sysBal := evm.StateDB.Finalise(true)
	if blockAccessList != nil && evm.GetRules().IsAmsterdam {
		blockAccessList.Merge(sysBal)
	}
}

func historyStorageKey(number uint64) common.Hash {
	ringIndex := number % params.HistoryServeWindow
	var key common.Hash
	binary.BigEndian.PutUint64(key[24:], ringIndex)
	return key
}

func onSystemCallStart(tracer *tracing.Hooks, ctx *tracing.VMContext) {
	if tracer.OnSystemCallStartV2 != nil {
		tracer.OnSystemCallStartV2(ctx)
	} else if tracer.OnSystemCallStart != nil {
		tracer.OnSystemCallStart()
	}
}

// WithBlockAccessList returns a copy of the block carrying list as its block
// access list and its hash in the header. It is used for locally produced
// blocks (mining, chain generation and simulation).
func WithBlockAccessList(block *types.Block, list *bal.ConstructionBlockAccessList) *types.Block {
	if list == nil {
		return block
	}
	enc := list.ToEncodingObj()
	hash := enc.Hash()
	header := block.Header()
	header.BlockAccessListHash = &hash
	return block.WithSeal(header).WithAccessListUnsafe(enc)
}
