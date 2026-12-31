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
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// invocationStateDB pins storage originals to the start of an Amsterdam
// runtime invocation.
type invocationStateDB struct {
	vm.StateDB
	slots     map[storageSlot]invocationSlot
	priced    map[storageSlot]common.Hash
	journal   []slotJournalEntry
	snapshots []invocationSnapshot
}

type invocationSnapshot struct {
	id   int
	mark int
}

type storageSlot struct {
	address common.Address
	key     common.Hash
}

type invocationSlot struct {
	original common.Hash
	current  common.Hash
}

type slotJournalEntry struct {
	slot    storageSlot
	prev    invocationSlot
	existed bool
}

func newInvocationStateDB(db vm.StateDB) *invocationStateDB {
	return &invocationStateDB{
		StateDB: db,
		slots:   make(map[storageSlot]invocationSlot),
		priced:  make(map[storageSlot]common.Hash),
	}
}

// AccessListState exposes the wrapped StateDB to state.NewTracerView.
func (db *invocationStateDB) AccessListState() *state.StateDB {
	s, _ := db.StateDB.(*state.StateDB)
	return s
}

// ResetInvocationState starts a new invocation storage-original scope.
func (db *invocationStateDB) ResetInvocationState() {
	clear(db.slots)
	clear(db.priced)
	db.snapshots = db.snapshots[:0]
	db.journal = db.journal[:0]
}

func (db *invocationStateDB) rememberSlot(slot storageSlot) {
	if len(db.snapshots) == 0 {
		return
	}
	prev, existed := db.slots[slot]
	db.journal = append(db.journal, slotJournalEntry{slot: slot, prev: prev, existed: existed})
}

func (db *invocationStateDB) Snapshot() int {
	id := db.StateDB.Snapshot()
	db.snapshots = append(db.snapshots, invocationSnapshot{id: id, mark: len(db.journal)})
	return id
}

func (db *invocationStateDB) RevertToSnapshot(id int) {
	db.StateDB.RevertToSnapshot(id)
	idx := len(db.snapshots) - 1
	for idx >= 0 && db.snapshots[idx].id != id {
		idx--
	}
	if idx < 0 {
		return
	}
	mark := db.snapshots[idx].mark
	for i := len(db.journal) - 1; i >= mark; i-- {
		entry := db.journal[i]
		if entry.existed {
			db.slots[entry.slot] = entry.prev
		} else {
			delete(db.slots, entry.slot)
		}
	}
	db.journal = db.journal[:mark]
	db.snapshots = db.snapshots[:idx]
}

func (db *invocationStateDB) GetStateAndCommittedState(address common.Address, key common.Hash) (common.Hash, common.Hash) {
	current := db.StateDB.GetState(address, key)
	slot := storageSlot{address, key}
	entry, ok := db.slots[slot]
	if !ok || current != entry.current {
		// Pin the first value this invocation observes, or treat a write that
		// bypassed the EVM wrapper (an embedder callback) as the new baseline
		// so the invocation cannot refund state gas it never charged.
		db.rememberSlot(slot)
		entry = invocationSlot{original: current, current: current}
		db.slots[slot] = entry
	}
	return current, entry.original
}

// GetStateAndCommittedStateMetered pins the original returned to SSTORE
// pricing until SetStateMetered records the write, so a callback read between
// pricing and execution cannot replace the priced baseline.
func (db *invocationStateDB) GetStateAndCommittedStateMetered(address common.Address, key common.Hash) (common.Hash, common.Hash) {
	current, original := db.GetStateAndCommittedState(address, key)
	db.priced[storageSlot{address, key}] = original
	return current, original
}

// SetStateMetered records a gas-metered EVM SSTORE while preserving the
// invocation's pinned original value.
func (db *invocationStateDB) SetStateMetered(address common.Address, key, value common.Hash) common.Hash {
	previous := db.StateDB.SetState(address, key, value)
	slot := storageSlot{address, key}
	entry, ok := db.slots[slot]
	if original, priced := db.priced[slot]; priced {
		if !ok {
			entry = invocationSlot{}
		}
		entry.original = original
		delete(db.priced, slot)
	} else if !ok {
		entry = invocationSlot{original: previous}
	}
	entry.current = value
	db.rememberSlot(slot)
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
