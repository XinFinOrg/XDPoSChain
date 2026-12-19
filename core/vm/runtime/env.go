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

package runtime

import (
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// invocationStateDB pins storage originals to the start of an Amsterdam
// runtime invocation.
type invocationStateDB struct {
	vm.StateDB
	slots map[storageSlot]invocationSlot
}

type storageSlot struct {
	address common.Address
	key     common.Hash
}

type invocationSlot struct {
	original common.Hash
	current  common.Hash
}

func newInvocationStateDB(db vm.StateDB) *invocationStateDB {
	return &invocationStateDB{StateDB: db, slots: make(map[storageSlot]invocationSlot)}
}

// ResetInvocationState starts a new invocation storage-original scope.
func (db *invocationStateDB) ResetInvocationState() {
	clear(db.slots)
}

func (db *invocationStateDB) Prepare(rules params.Rules, sender, coinbase common.Address, dest *common.Address, precompiles []common.Address, txAccesses types.AccessList) {
	db.ResetInvocationState()
	db.StateDB.Prepare(rules, sender, coinbase, dest, precompiles, txAccesses)
}

func (db *invocationStateDB) GetStateAndCommittedState(address common.Address, key common.Hash) (common.Hash, common.Hash) {
	current := db.StateDB.GetState(address, key)
	slot := storageSlot{address, key}
	entry, ok := db.slots[slot]
	if !ok || current != entry.current {
		// Pin the first value this invocation observes, or treat a write that
		// bypassed the EVM wrapper (an embedder callback) as the new baseline
		// so the invocation cannot refund state gas it never charged.
		entry = invocationSlot{original: current, current: current}
		db.slots[slot] = entry
	}
	return current, entry.original
}

func (db *invocationStateDB) SetState(address common.Address, key, value common.Hash) common.Hash {
	previous := db.StateDB.SetState(address, key, value)
	slot := storageSlot{address, key}
	entry, ok := db.slots[slot]
	if !ok {
		entry = invocationSlot{original: previous}
	}
	entry.current = value
	db.slots[slot] = entry
	return previous
}

func NewEnv(cfg *Config) *vm.EVM {
	txContext := vm.TxContext{
		Origin:   cfg.Origin,
		GasPrice: cfg.GasPrice,
	}
	blockContext := vm.BlockContext{
		CanTransfer:      core.CanTransfer,
		Transfer:         core.Transfer,
		GetHash:          cfg.GetHashFn,
		Coinbase:         cfg.Coinbase,
		BlockNumber:      cfg.BlockNumber,
		Time:             cfg.Time,
		Difficulty:       cfg.Difficulty,
		GasLimit:         cfg.GasLimit,
		BaseFee:          cfg.BaseFee,
		Random:           cfg.Random,
		CostPerStateByte: params.CostPerStateByte,
	}
	// EIP-7843: a slot is a block on this chain, so the block number is the slot
	// number; a missing block number leaves the slot number at zero.
	if cfg.BlockNumber != nil {
		blockContext.SlotNum = cfg.BlockNumber.Uint64()
	}

	var statedb vm.StateDB
	if cfg.State != nil {
		statedb = cfg.State
		if cfg.ChainConfig.Rules(cfg.BlockNumber).IsAmsterdam {
			statedb = newInvocationStateDB(cfg.State)
		}
	}
	evm := vm.NewEVM(blockContext, statedb, nil, cfg.ChainConfig, cfg.EVMConfig)
	evm.SetTxContext(txContext)
	return evm
}
