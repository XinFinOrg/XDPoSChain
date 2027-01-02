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

// Package state provides a caching layer atop the Ethereum state trie.
package state

import (
	"bytes"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/types/bal"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
	"github.com/XinFinOrg/XDPoSChain/trie"
	"github.com/XinFinOrg/XDPoSChain/trie/trienode"
	"github.com/XinFinOrg/XDPoSChain/trie/triestate"
	"github.com/holiman/uint256"
)

type mutationType int

const (
	update mutationType = iota
	deletion
)

type mutation struct {
	typ     mutationType
	applied bool
}

func (m *mutation) copy() *mutation {
	return &mutation{typ: m.typ, applied: m.applied}
}

func (m *mutation) isDelete() bool {
	return m.typ == deletion
}

// StateDB structs within the ethereum protocol are used to store anything
// within the merkle trie. StateDBs take care of caching and storing
// nested states. It's the general query interface to retrieve:
//
// * Contracts
// * Accounts
//
// Once the state is committed, tries cached in stateDB (including account
// trie, storage tries) will no longer be functional. A new state instance
// must be created with new root and updated database for accessing post-
// commit states.
type StateDB struct {
	db     Database
	trie   Trie
	hasher crypto.KeccakState

	// originalRoot is the pre-state root, before any changes were made.
	// It will be updated when the Commit is called.
	originalRoot common.Hash

	// These maps hold the state changes (including the corresponding
	// original value) that occurred in this **block**.
	accounts       map[common.Hash][]byte                    // The mutated accounts in 'slim RLP' encoding
	storages       map[common.Hash]map[common.Hash][]byte    // The mutated slots in prefix-zero trimmed rlp format
	accountsOrigin map[common.Address][]byte                 // The original value of mutated accounts in 'slim RLP' encoding
	storagesOrigin map[common.Address]map[common.Hash][]byte // The original value of mutated slots in prefix-zero trimmed rlp format

	// This map holds 'live' objects, which will get modified while
	// processing a state transition.
	stateObjects map[common.Address]*stateObject

	// This map holds 'deleted' objects. An object with the same address
	// might also occur in the 'stateObjects' map due to account
	// resurrection. The account value is tracked as the original value
	// before the transition. This map is populated at the transaction
	// boundaries, and by the block-level DeleteAddress call.
	stateObjectsDestruct map[common.Address]*types.StateAccount

	// This map tracks the account mutations that occurred during the
	// transition. Uncommitted mutations belonging to the same account
	// can be merged into a single one which is equivalent from database's
	// perspective. This map is populated at the transaction boundaries,
	// and by the block-level DeleteAddress call.
	mutations map[common.Address]*mutation

	// DB error.
	// State objects are used by the consensus core and VM which are
	// unable to deal with database-level errors. Any error that occurs
	// during a database read is memoized here and will eventually be
	// returned by StateDB.Commit. Notably, this error is also shared
	// by all cached state objects in case the database failure occurs
	// when accessing state of accounts.
	dbErr error

	chainConfig *params.ChainConfig

	// The refund counter, also used by state transitioning.
	refund uint64

	// The tx context and all occurred logs in the scope of transaction.
	thash   common.Hash
	txIndex int
	logs    map[common.Hash][]*types.Log
	logSize uint

	// Preimages occurred seen by VM in the scope of block.
	preimages map[common.Hash][]byte

	// Per-transaction access list
	accessList *accessList

	// Per-transaction state access footprint for EIP-7928
	stateAccessList *bal.ConstructionBlockAccessList
	// Optional item cap for the open access list scope, enforced by Finalise
	// before it mutates state or clears the journal.
	balItemLimit         *uint64
	balItemLimitExceeded bool

	// Block access index (0 for pre-execution, 1..n for transactions, n+1 for post-execution)
	blockAccessIndex uint32

	// Transient storage
	transientStorage transientStorage

	// Journal of state modifications. This is the backbone of
	// Snapshot and RevertToSnapshot.
	journal *journal

	// Measurements gathered during execution for debugging purposes
	AccountReads   time.Duration
	AccountHashes  time.Duration
	AccountUpdates time.Duration
	AccountCommits time.Duration
	StorageReads   time.Duration
	StorageHashes  time.Duration
	StorageUpdates time.Duration
	StorageCommits time.Duration
	TrieDBCommits  time.Duration

	AccountUpdated int
	StorageUpdated int
	AccountDeleted int
	StorageDeleted int
}

type AccountInfo struct {
	CodeSize    int
	Nonce       uint64
	Balance     *big.Int
	CodeHash    common.Hash
	StorageHash common.Hash
}

// New creates a new state from a given trie.
func New(root common.Hash, db Database) (*StateDB, error) {
	tr, err := db.OpenTrie(root)
	if err != nil {
		return nil, err
	}
	sdb := &StateDB{
		db:                   db,
		trie:                 tr,
		originalRoot:         root,
		accounts:             make(map[common.Hash][]byte),
		storages:             make(map[common.Hash]map[common.Hash][]byte),
		accountsOrigin:       make(map[common.Address][]byte),
		storagesOrigin:       make(map[common.Address]map[common.Hash][]byte),
		stateObjects:         make(map[common.Address]*stateObject),
		stateObjectsDestruct: make(map[common.Address]*types.StateAccount),
		mutations:            make(map[common.Address]*mutation),
		logs:                 make(map[common.Hash][]*types.Log),
		preimages:            make(map[common.Hash][]byte),
		journal:              newJournal(),
		accessList:           newAccessList(),
		transientStorage:     newTransientStorage(),
		hasher:               crypto.NewKeccakState(),
	}
	return sdb, nil
}

// NewWithChainConfig creates a new state from a given trie and attaches the
// active chain config at construction time.
func NewWithChainConfig(root common.Hash, db Database, config *params.ChainConfig) (*StateDB, error) {
	sdb, err := New(root, db)
	if err != nil {
		return nil, err
	}
	if err := sdb.EnsureChainConfig(config); err != nil {
		return nil, err
	}
	return sdb, nil
}

// setError remembers the first non-nil error it is called with.
func (s *StateDB) setError(err error) {
	if s.dbErr == nil {
		s.dbErr = err
	}
}

// Error returns the memorized database failure occurred earlier.
func (s *StateDB) Error() error {
	return s.dbErr
}

// SetChainConfig forcibly overrides the chain config attached to the state db.
//
// Production code should prefer NewWithChainConfig or EnsureChainConfig.
// This setter exists only for tests and low-level mocks that intentionally
// replace an already attached config.
func (s *StateDB) SetChainConfig(config *params.ChainConfig) {
	s.chainConfig = config
}

// EnsureChainConfig establishes the chain config contract for state access.
// It attaches the provided config to a fresh state db and leaves an existing
// attachment untouched.
func (s *StateDB) EnsureChainConfig(config *params.ChainConfig) error {
	if s == nil {
		return fmt.Errorf("state: missing StateDB for chain config attachment")
	}
	if config == nil {
		return fmt.Errorf("state: missing chain config for state access")
	}
	if s.chainConfig == nil {
		s.chainConfig = config
	}
	return nil
}

// ChainConfig returns the chain config attached to the state db.
func (s *StateDB) ChainConfig() *params.ChainConfig {
	return s.chainConfig
}

// RelayerRegistrationSMC returns the relayer registration contract address
// from the attached chain config. It returns an error when the state db,
// chain config, or resolved address is missing.
func (s *StateDB) RelayerRegistrationSMC() (common.Address, error) {
	if s == nil {
		return common.Address{}, fmt.Errorf("state: missing StateDB for relayer state access")
	}
	if s.chainConfig == nil {
		return common.Address{}, fmt.Errorf("state: missing chain config for relayer state access")
	}
	if s.chainConfig.RelayerRegistrationSMC.IsZero() {
		return common.Address{}, fmt.Errorf("state: missing relayer registration address in chain config")
	}
	return s.chainConfig.RelayerRegistrationSMC, nil
}

// LendingRegistrationSMC returns the lending registration contract address
// from the attached chain config. It returns an error when the state db,
// chain config, or resolved address is missing.
func (s *StateDB) LendingRegistrationSMC() (common.Address, error) {
	if s == nil {
		return common.Address{}, fmt.Errorf("state: missing StateDB for lending state access")
	}
	if s.chainConfig == nil {
		return common.Address{}, fmt.Errorf("state: missing chain config for lending state access")
	}
	if s.chainConfig.LendingRegistrationSMC.IsZero() {
		return common.Address{}, fmt.Errorf("state: missing lending registration address in chain config")
	}
	return s.chainConfig.LendingRegistrationSMC, nil
}

// Reset clears out all ephemeral state objects from the state db, but keeps
// the underlying state trie to avoid reloading data for the next operations.
func (s *StateDB) Reset(root common.Hash) error {
	tr, err := s.db.OpenTrie(root)
	if err != nil {
		return err
	}
	s.trie = tr
	s.stateObjects = make(map[common.Address]*stateObject)
	s.thash = common.Hash{}
	s.txIndex = 0
	s.logs = make(map[common.Hash][]*types.Log)
	s.logSize = 0
	s.preimages = make(map[common.Hash][]byte)
	s.clearJournalAndRefund()
	s.accessList = newAccessList()
	s.stateAccessList = nil
	s.blockAccessIndex = 0
	return nil
}

func (s *StateDB) AddLog(log *types.Log) {
	s.journal.logChange(s.thash)

	log.TxHash = s.thash
	log.TxIndex = uint(s.txIndex)
	log.Index = s.logSize
	s.logs[s.thash] = append(s.logs[s.thash], log)
	s.logSize++
}

// GetLogs returns the logs matching the specified transaction hash, and annotates
// them with the given blockNumber and blockHash.
func (s *StateDB) GetLogs(hash common.Hash, blockNumber uint64, blockHash common.Hash) []*types.Log {
	logs := s.logs[hash]
	for _, l := range logs {
		l.BlockNumber = blockNumber
		l.BlockHash = blockHash
	}
	return logs
}

func (s *StateDB) Logs() []*types.Log {
	var logs []*types.Log
	for _, lgs := range s.logs {
		logs = append(logs, lgs...)
	}
	slices.SortFunc(logs, func(a, b *types.Log) int {
		return int(a.Index) - int(b.Index)
	})
	return logs
}

// AddPreimage records a SHA3 preimage seen by the VM.
func (s *StateDB) AddPreimage(hash common.Hash, preimage []byte) {
	if _, ok := s.preimages[hash]; !ok {
		s.preimages[hash] = slices.Clone(preimage)
	}
}

// Preimages returns a list of SHA3 preimages that have been submitted.
func (s *StateDB) Preimages() map[common.Hash][]byte {
	return s.preimages
}

// AddRefund adds gas to the refund counter
func (s *StateDB) AddRefund(gas uint64) {
	s.journal.refundChange(s.refund)
	s.refund += gas
}

// SubRefund removes gas from the refund counter.
// This method will panic if the refund counter goes below zero
func (s *StateDB) SubRefund(gas uint64) {
	s.journal.refundChange(s.refund)
	if gas > s.refund {
		panic(fmt.Sprintf("Refund counter below zero (gas: %d > refund: %d)", gas, s.refund))
	}
	s.refund -= gas
}

// Exist reports whether the given account address exists in the state.
// Notably this also returns true for self-destructed accounts within the current transaction.
func (s *StateDB) Exist(addr common.Address) bool {
	return s.getStateObject(addr) != nil
}

// Empty returns whether the state object is either non-existent
// or empty according to the EIP161 specification (balance = nonce = code = 0)
func (s *StateDB) Empty(addr common.Address) bool {
	so := s.getStateObject(addr)
	return so == nil || so.empty()
}

// Touch accesses the specific account without returning anything.
func (s *StateDB) Touch(addr common.Address) {
	s.getStateObject(addr)
}

// GetBalance retrieves the balance from the given address or 0 if object not found
func (s *StateDB) GetBalance(addr common.Address) *big.Int {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		return stateObject.Balance()
	}
	return common.Big0
}

func (s *StateDB) GetNonce(addr common.Address) uint64 {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		return stateObject.Nonce()
	}

	return 0
}

// GetStorageRoot retrieves the storage root from the given address or empty
// if object not found.
func (s *StateDB) GetStorageRoot(addr common.Address) common.Hash {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		return stateObject.Root()
	}
	return common.Hash{}
}

// TxIndex returns the current transaction index set by Prepare.
func (s *StateDB) TxIndex() int {
	return s.txIndex
}

func (s *StateDB) GetCode(addr common.Address) []byte {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		return stateObject.Code()
	}
	return nil
}

func (s *StateDB) GetCodeSize(addr common.Address) int {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		return stateObject.CodeSize()
	}
	return 0
}

func (s *StateDB) GetCodeHash(addr common.Address) common.Hash {
	stateObject := s.getStateObject(addr)
	if stateObject == nil {
		return common.Hash{}
	}
	return common.BytesToHash(stateObject.CodeHash())
}

func (s *StateDB) GetAccountInfo(addr common.Address) *AccountInfo {
	result := AccountInfo{}

	stateObject := s.getStateObject(addr)
	if stateObject == nil {
		result.Balance = new(big.Int)
		return &result
	}

	if stateObject.code != nil {
		result.CodeSize = len(stateObject.code)
	} else {
		size, err := s.db.ContractCodeSize(stateObject.address, common.BytesToHash(stateObject.CodeHash()))
		if err != nil {
			s.setError(err)
		}
		result.CodeSize = size
	}
	result.Nonce = stateObject.Nonce()
	result.Balance = stateObject.Balance()
	result.CodeHash = common.BytesToHash(stateObject.CodeHash())
	result.StorageHash = stateObject.Root()

	return &result
}

// GetState retrieves a value from the given account's storage trie.
func (s *StateDB) GetState(addr common.Address, hash common.Hash) common.Hash {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		return stateObject.GetState(hash)
	}
	return common.Hash{}
}

// GetCommittedState retrieves a value from the given account's committed storage trie.
func (s *StateDB) GetCommittedState(addr common.Address, hash common.Hash) common.Hash {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		return stateObject.GetCommittedState(hash)
	}
	return common.Hash{}
}

// GetStateAndCommittedState retrieves the current and committed values from the
// given account's storage trie.
func (s *StateDB) GetStateAndCommittedState(addr common.Address, hash common.Hash) (common.Hash, common.Hash) {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		return stateObject.getState(hash)
	}
	return common.Hash{}, common.Hash{}
}

// Database retrieves the low level database supporting the lower level trie ops.
func (s *StateDB) Database() Database {
	return s.db
}

// StorageTrie returns the storage trie of an account. The return value is a copy
// and is nil for non-existent accounts. An error will be returned if storage trie
// is existent but can't be loaded correctly.
func (s *StateDB) StorageTrie(addr common.Address) (Trie, error) {
	stateObject := s.getStateObject(addr)
	if stateObject == nil {
		return nil, nil
	}
	cpy := stateObject.deepCopy(s)
	if _, err := cpy.updateTrie(); err != nil {
		return nil, err
	}
	return cpy.getTrie()
}

func (s *StateDB) HasSelfDestructed(addr common.Address) bool {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		return stateObject.selfDestructed
	}
	return false
}

/*
 * SETTERS
 */

// AddBalance adds amount to the account associated with addr.
func (s *StateDB) AddBalance(addr common.Address, amount *big.Int, _ tracing.BalanceChangeReason) *big.Int {
	stateObject := s.GetOrNewStateObject(addr)
	if stateObject == nil {
		return new(big.Int)
	}
	return stateObject.AddBalance(amount)
}

// SubBalance subtracts amount from the account associated with addr.
func (s *StateDB) SubBalance(addr common.Address, amount *big.Int, _ tracing.BalanceChangeReason) *big.Int {
	stateObject := s.GetOrNewStateObject(addr)
	if stateObject == nil {
		return new(big.Int)
	}
	prev := stateObject.Balance()
	if amount.Sign() == 0 {
		return new(big.Int).Set(prev)
	}
	return stateObject.SetBalance(new(big.Int).Sub(prev, amount))
}

func (s *StateDB) SetBalance(addr common.Address, amount *big.Int, _ tracing.BalanceChangeReason) {
	stateObject := s.GetOrNewStateObject(addr)
	if stateObject != nil {
		stateObject.SetBalance(amount)
	}
}

func (s *StateDB) SetNonce(addr common.Address, nonce uint64, _ tracing.NonceChangeReason) {
	stateObject := s.GetOrNewStateObject(addr)
	if stateObject != nil {
		stateObject.SetNonce(nonce)
	}
}

func (s *StateDB) SetCode(addr common.Address, code []byte) []byte {
	stateObject := s.GetOrNewStateObject(addr)
	if stateObject != nil {
		return stateObject.SetCode(crypto.Keccak256Hash(code), code)
	}
	return nil
}

func (s *StateDB) SetState(addr common.Address, key, value common.Hash) common.Hash {
	if stateObject := s.GetOrNewStateObject(addr); stateObject != nil {
		return stateObject.SetState(key, value)
	}
	return common.Hash{}
}

// SetStorage replaces the entire storage for the specified account with given
// storage. This function should only be used for debugging and the mutations
// must be discarded afterwards.
func (s *StateDB) SetStorage(addr common.Address, storage map[common.Hash]common.Hash) {
	// SetStorage needs to wipe the existing storage. We achieve this by marking
	// the account as self-destructed in this block. The effect is that storage
	// lookups will not hit the disk, as it is assumed that the disk data belongs
	// to a previous incarnation of the object.
	//
	// TODO (rjl493456442): This function should only be supported by 'unwritable'
	// state, and all mutations made should be discarded afterward.
	obj := s.getStateObject(addr)
	if obj != nil {
		if _, ok := s.stateObjectsDestruct[addr]; !ok {
			s.stateObjectsDestruct[addr] = obj.origin
		}
	}
	newObj, _ := s.createObject(addr)
	for k, v := range storage {
		newObj.SetState(k, v)
	}
	// Inherit the metadata of original object if it was existent
	if obj != nil {
		newObj.SetCode(common.BytesToHash(obj.CodeHash()), obj.code)
		newObj.SetNonce(obj.Nonce())
		newObj.SetBalance(obj.Balance())
	}
}

// SelfDestruct marks the given account as selfdestructed.
// This clears the account balance.
//
// The EVM hands the beneficiary its share before calling this, so what is left
// to clear is what the destruction really burns.
//
// This is the pre-EIP-6780 entry point: the balance is always burnt and no
// EIP-8246 handling applies, because the method carries no fork rules. It is
// unreachable on an Amsterdam chain, whose instruction set is built on Cancun
// and therefore routes SELFDESTRUCT to SelfDestruct6780, so a new caller must
// go through SelfDestruct6780 with preserveBalance instead of expecting this
// method to follow the fork.
//
// The account's state object is still available until the state is committed,
// getStateObject will return a non-nil account after SelfDestruct.
func (s *StateDB) SelfDestruct(addr common.Address) *big.Int {
	return s.selfDestruct(addr, false)
}

// selfDestruct marks the given account as selfdestructed. The balance is
// cleared unless preserveBalance is set, which selects the EIP-8246 flavour
// used from Amsterdam onwards: the balance is left in place and the account is
// turned into a balance-only account at transaction finalisation (see Finalise).
func (s *StateDB) selfDestruct(addr common.Address, preserveBalance bool) *big.Int {
	stateObject := s.getStateObject(addr)
	prevBalance := new(big.Int)
	if stateObject == nil {
		return prevBalance
	}
	prevBalance.Set(stateObject.Balance())
	// Regardless of whether it is already destructed or not, we do have to
	// journal the balance-change, if we set it to zero here.
	//
	// The cleared balance is the amount the destruction burns. It is remembered
	// rather than reported right away, because a revert of this destruct has to
	// take it back; hookedStateDB.Finalise reports it once the destruct
	// survives. Successive destructs add up: ether paid into an already
	// destructed account is burnt by the destruction that clears it.
	if !preserveBalance && prevBalance.Sign() != 0 {
		stateObject.SetBalance(new(big.Int))
		s.journal.destructedBalance(addr, stateObject.destructedBalance)
		if stateObject.destructedBalance == nil {
			stateObject.destructedBalance = new(big.Int)
		}
		stateObject.destructedBalance.Add(stateObject.destructedBalance, prevBalance)
	}
	// If it is already marked as self-destructed, we do not need to add it
	// for journalling a second time.
	if !stateObject.selfDestructed {
		s.journal.destruct(addr)
		stateObject.markSelfdestructed(preserveBalance)
	}
	return prevBalance
}

// SelfDestruct6780 is post-EIP-6780 selfdestruct, which means that it's a
// send-all-to-beneficiary, unless the contract was created in this same
// transaction, in which case it will be destructed.
//
// preserveBalance selects the EIP-8246 (Amsterdam) removal: the balance of the
// destructed contract is kept instead of being burnt, and the account survives
// transaction finalisation as a balance-only account (unless its balance is
// zero, in which case EIP-161 deletes it).
//
// This method returns the prior balance, along with a boolean which is
// true iff the object was indeed destructed.
func (s *StateDB) SelfDestruct6780(addr common.Address, preserveBalance bool) (*big.Int, bool) {
	stateObject := s.getStateObject(addr)
	if stateObject == nil {
		return new(big.Int), false
	}
	if stateObject.newContract {
		return s.selfDestruct(addr, preserveBalance), true
	}
	return new(big.Int).Set(stateObject.Balance()), false
}

// SetTransientState sets transient storage for a given account. It
// adds the change to the journal so that it can be rolled back
// to its previous value if there is a revert.
func (s *StateDB) SetTransientState(addr common.Address, key, value common.Hash) {
	prev := s.GetTransientState(addr, key)
	if prev == value {
		return
	}
	s.journal.transientStateChange(addr, key, prev)
	s.setTransientState(addr, key, value)
}

// setTransientState is a lower level setter for transient storage. It
// is called during a revert to prevent modifications to the journal.
func (s *StateDB) setTransientState(addr common.Address, key, value common.Hash) {
	s.transientStorage.Set(addr, key, value)
}

// GetTransientState gets transient storage for a given account.
func (s *StateDB) GetTransientState(addr common.Address, key common.Hash) common.Hash {
	return s.transientStorage.Get(addr, key)
}

//
// Setting, updating & deleting state object methods.
//

// updateStateObject writes the given object to the trie.
func (s *StateDB) updateStateObject(obj *stateObject) {
	// Track the amount of time wasted on updating the account from the trie
	defer func(start time.Time) { s.AccountUpdates += time.Since(start) }(time.Now())

	// Encode the account and update the account trie
	addr := obj.Address()
	if err := s.trie.UpdateAccount(addr, &obj.data); err != nil {
		s.setError(fmt.Errorf("updateStateObject (%x) error: %v", addr[:], err))
	}
	// Cache the data until commit. Note, this update mechanism is not symmetric
	// to the deletion, because whereas it is enough to track account updates
	// at commit time, deletions need tracking at transaction boundary level to
	// ensure we capture state clearing.
	s.accounts[obj.addrHash] = types.SlimAccountRLP(obj.data)

	// Track the original value of mutated account, nil means it was not present.
	// Skip if it has been tracked (because updateStateObject may be called
	// multiple times in a block).
	if _, ok := s.accountsOrigin[obj.address]; !ok {
		if obj.origin == nil {
			s.accountsOrigin[obj.address] = nil
		} else {
			s.accountsOrigin[obj.address] = types.SlimAccountRLP(*obj.origin)
		}
	}
}

// deleteStateObject removes the given object from the state trie.
func (s *StateDB) deleteStateObject(addr common.Address) {
	// Track the amount of time wasted on deleting the account from the trie
	defer func(start time.Time) { s.AccountUpdates += time.Since(start) }(time.Now())

	// Delete the account from the trie
	if err := s.trie.DeleteAccount(addr); err != nil {
		s.setError(fmt.Errorf("deleteStateObject (%x) error: %v", addr[:], err))
	}
}

// DeleteAddress removes the address from the live cache and marks it
// destructed, so the removal is visible to the rest of the session immediately.
// A self-destructed object, in contrast, stays readable until Finalise runs at
// the end of the transaction. Both paths share the destruct bookkeeping, but at
// different times: DeleteAddress runs it immediately, while the self-destruct
// path defers it to Finalise. The account trie entry is deleted by the next
// IntermediateRoot, like the self-destruct path. The removal is journalled:
// reverting to a snapshot taken before the call puts the object, its storage
// trie handle and the block-scoped bookkeeping back.
func (s *StateDB) DeleteAddress(addr common.Address) {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		if s.stateAccessList != nil {
			// Stash the pre-state so Finalise can record the removal even
			// though the object is dropped from s.stateObjects immediately.
			s.journal.stashBalance(addr, stateObject.Balance())
			s.journal.stashNonce(addr, stateObject.Nonce())
			s.journal.stashCode(addr, bytes.Clone(stateObject.Code()))
		}
		s.journal.deleteAddress(stateObject)

		// Mirror the self-destruct path: drop the cached object, replace a
		// pending update with a deletion, and let handleDestruction clear the
		// original storage at commit.
		delete(s.stateObjects, addr)
		s.markDelete(addr)
		// Keep the first origin: a second removal can run for an account that
		// was resurrected in the same block, and its recreated object carries no
		// origin to record.
		if _, ok := s.stateObjectsDestruct[addr]; !ok {
			s.stateObjectsDestruct[addr] = stateObject.origin
		}
		// Clear the per-address diff caches, as Finalise does for a destructed
		// object, so a later resurrect starts from a clean slate.
		delete(s.accounts, stateObject.addrHash)
		delete(s.storages, stateObject.addrHash)
		delete(s.accountsOrigin, addr)
		delete(s.storagesOrigin, addr)
	}
}

// getStateObject retrieves a state object given by the address, returning nil if
// the object is not found or was deleted in this execution context.
func (s *StateDB) getStateObject(addr common.Address) *stateObject {
	// Record state access regardless of whether the account exists.
	if s.stateAccessList != nil {
		s.stateAccessList.AccountRead(addr)
	}
	// Prefer live objects if any is available
	if obj := s.stateObjects[addr]; obj != nil {
		return obj
	}
	// Short circuit if the account is already destructed in this block.
	if _, ok := s.stateObjectsDestruct[addr]; ok {
		return nil
	}
	// Load the object from the database
	start := time.Now()
	data, err := s.trie.GetAccount(addr)
	s.AccountReads += time.Since(start)
	if err != nil {
		s.setError(fmt.Errorf("getDeleteStateObject (%x) error: %w", addr.Bytes(), err))
		return nil
	}
	if data == nil {
		return nil
	}
	// Insert into the live set
	obj := newObject(s, addr, data)
	s.setStateObject(obj)
	return obj
}

func (s *StateDB) setStateObject(object *stateObject) {
	s.stateObjects[object.Address()] = object
}

// GetOrNewStateObject retrieves a state object or create a new state object if nil.
func (s *StateDB) GetOrNewStateObject(addr common.Address) *stateObject {
	obj := s.getStateObject(addr)
	if obj == nil {
		obj, _ = s.createObject(addr)
	}
	return obj
}

// createObject creates a new state object. The assumption is held there is no
// existing account with the given address, otherwise it will be silently overwritten.
func (s *StateDB) createObject(addr common.Address) (obj, prev *stateObject) {
	obj = newObject(s, addr, nil)
	s.journal.createObject(addr)
	s.setStateObject(obj)
	return obj, nil
}

// CreateAccount explicitly creates a new state object, assuming that the
// account did not previously exist in the state. If the account already
// exists, this function will silently overwrite it which might lead to a
// consensus bug eventually.
func (s *StateDB) CreateAccount(addr common.Address) {
	s.createObject(addr)
}

// CreateContract is used whenever a contract is created. This may be preceded
// by CreateAccount, but that is not required if it already existed in the
// state due to funds sent beforehand.
// This operation sets the 'newContract'-flag, which is required in order to
// correctly handle EIP-6780 'delete-in-same-transaction' logic.
func (s *StateDB) CreateContract(addr common.Address) {
	obj := s.getStateObject(addr)
	if obj != nil && !obj.newContract {
		obj.newContract = true
		s.journal.createContract(addr)
	}
}

func (s *StateDB) ForEachStorage(addr common.Address, cb func(key, value common.Hash) bool) error {
	so := s.getStateObject(addr)
	if so == nil {
		return nil
	}
	tr, err := so.getTrie()
	if err != nil {
		return err
	}
	trieIt, err := tr.NodeIterator(nil)
	if err != nil {
		return err
	}
	it := trie.NewIterator(trieIt)

	for it.Next() {
		key := common.BytesToHash(s.trie.GetKey(it.Key))
		if value, dirty := so.dirtyStorage[key]; dirty {
			if !cb(key, value) {
				return nil
			}
			continue
		}

		if len(it.Value) > 0 {
			_, content, _, err := rlp.Split(it.Value)
			if err != nil {
				return err
			}
			if !cb(key, common.BytesToHash(content)) {
				return nil
			}
		}
	}
	return nil
}

// Copy creates a deep, independent copy of the state. The copy carries the journal and its
// revisions, so a snapshot taken before the copy can be reverted on the copy; the two
// journals then evolve independently.
func (s *StateDB) Copy() *StateDB {
	// Copy all the basic fields, initialize the memory ones
	state := &StateDB{
		db:                   s.db,
		trie:                 s.db.CopyTrie(s.trie),
		hasher:               crypto.NewKeccakState(),
		originalRoot:         s.originalRoot,
		accounts:             copySet(s.accounts),
		storages:             copy2DSet(s.storages),
		accountsOrigin:       copySet(s.accountsOrigin),
		storagesOrigin:       copy2DSet(s.storagesOrigin),
		stateObjects:         make(map[common.Address]*stateObject, len(s.stateObjects)),
		stateObjectsDestruct: maps.Clone(s.stateObjectsDestruct),
		mutations:            make(map[common.Address]*mutation, len(s.mutations)),
		dbErr:                s.dbErr,
		chainConfig:          s.chainConfig,
		refund:               s.refund,
		thash:                s.thash,
		txIndex:              s.txIndex,
		blockAccessIndex:     s.blockAccessIndex,
		logs:                 make(map[common.Hash][]*types.Log, len(s.logs)),
		logSize:              s.logSize,
		preimages:            maps.Clone(s.preimages),
		journal:              s.journal.copy(),
	}
	// Deep copy cached state objects.
	for addr, obj := range s.stateObjects {
		state.stateObjects[addr] = obj.deepCopy(state)
	}
	// Deep copy the object state markers.
	for addr, op := range s.mutations {
		state.mutations[addr] = op.copy()
	}
	// Deep copy the logs occurred in the scope of block
	for hash, logs := range s.logs {
		cpy := make([]*types.Log, len(logs))
		for i, l := range logs {
			cpy[i] = new(types.Log)
			*cpy[i] = *l
		}
		state.logs[hash] = cpy
	}
	// Do we need to copy the access list and transient storage?
	// In practice: No. At the start of a transaction, these two lists are empty.
	// In practice, we only ever copy state _between_ transactions/blocks, never
	// in the middle of a transaction. However, it doesn't cost us much to copy
	// empty lists, so we do it anyway to not blow up if we ever decide copy them
	// in the middle of a transaction.
	state.accessList = s.accessList.Copy()
	state.transientStorage = s.transientStorage.Copy()
	if s.stateAccessList != nil {
		state.stateAccessList = s.stateAccessList.Copy()
	}

	return state
}

// Snapshot returns an identifier for the current revision of the state.
func (s *StateDB) Snapshot() int {
	return s.journal.snapshot()
}

// RevertToSnapshot reverts all state changes made since the given revision.
func (s *StateDB) RevertToSnapshot(revid int) {
	s.journal.revertToSnapshot(revid, s)
}

// GetRefund returns the current value of the refund counter.
func (s *StateDB) GetRefund() uint64 {
	return s.refund
}

// Finalise finalises the state by removing the destructed objects and clears
// the journal as well as the refunds. Finalise, however, will not push any updates
// into the tries just yet. Only IntermediateRoot or Commit will do that.
func (s *StateDB) Finalise(deleteEmptyObjects bool) *bal.ConstructionBlockAccessList {
	if s.balItemLimit != nil && s.pendingBlockAccessListItems(deleteEmptyObjects) > *s.balItemLimit {
		s.balItemLimitExceeded = true
		return nil
	}
	var blockAccessList *bal.ConstructionBlockAccessList
	if s.stateAccessList != nil {
		blockAccessList = s.stateAccessList
	}
	for addr, state := range s.journal.mutations {
		obj, exist := s.stateObjects[addr]
		if !exist {
			// RIPEMD160 (0x03) gets an extra dirty marker for a historical
			// mainnet consensus exception (at block 1714175, in tx
			// 0x1237f737031e40bcde4a8b7e717b2d15e3ecadfe49bb1bbc71ee9deb09c6fcf2)
			// around empty-account touch/revert handling. That marker survives
			// journal revert, so the account may remain in s.journal.mutations
			// even though its state object was rolled back and no longer exists.
			//
			// DeleteAddress removes the object before Finalise; its stashed
			// pre-state still records the removal here.
			s.recordAccessListChanges(addr, state)
			continue
		}

		if obj.selfDestructed && obj.selfDestructedPreserveBalance && obj.Balance().Sign() != 0 {
			// EIP-8246: a destructed account that still holds a balance is
			// not deleted. It is reduced to a balance-only account instead:
			// nonce reset to zero, code and storage cleared, balance
			// untouched. A zero balance leaves nothing to preserve, so such an
			// account falls through to the self-destruct branch below and is
			// removed with the rest of the destructed set.
			s.preserveDestructedBalance(obj)
			s.recordAccessListChanges(addr, state)
			continue
		}
		if obj.selfDestructed || (deleteEmptyObjects && obj.empty()) {
			delete(s.stateObjects, obj.address)
			s.markDelete(addr)

			// We need to maintain account deletions explicitly (will remain
			// set indefinitely). Note only the first occurred self-destruct
			// event is tracked.
			if _, ok := s.stateObjectsDestruct[obj.address]; !ok {
				s.stateObjectsDestruct[obj.address] = obj.origin
			}
			// Note, we can't do this only at the end of a block because multiple
			// transactions within the same block might self destruct and then
			// resurrect an account; but the snapshotter needs both events.
			delete(s.accounts, obj.addrHash)      // Clear out any previously updated account data (may be recreated via a resurrect)
			delete(s.storages, obj.addrHash)      // Clear out any previously updated storage data (may be recreated via a resurrect)
			delete(s.accountsOrigin, obj.address) // Clear out any previously updated account data (may be recreated via a resurrect)
			delete(s.storagesOrigin, obj.address) // Clear out any previously updated storage data (may be recreated via a resurrect)
		} else {
			obj.finalise()
			s.markUpdate(addr)
		}
		s.recordAccessListChanges(addr, state)
	}
	// Invalidate journal because reverting across transactions is not allowed.
	s.clearJournalAndRefund()
	// The access list built during this scope has been handed off to the caller,
	// which merges it into the block-level list by adopting the account objects
	// rather than copying them. Dereferencing it explicitly avoids any following
	// mutations affecting the external BAL.
	s.stateAccessList = nil
	return blockAccessList
}

// recordAccessListChanges aggregates the net metadata changes of a touched
// account into the per-transaction block access list.
func (s *StateDB) recordAccessListChanges(addr common.Address, state *journalMutationState) {
	// No list means we are outside a transaction scope (e.g, PostExecution
	// without a preceding Prepare), skip BAL recording.
	if s.stateAccessList == nil {
		return
	}
	var (
		balance = new(big.Int)
		nonce   uint64
	)
	obj := s.stateObjects[addr] // nil when the account was removed
	if obj != nil {
		balance, nonce = obj.Balance(), obj.Nonce()
	}
	if state.balanceSet && balance.Cmp(state.balance) != 0 {
		balance256, overflow := uint256.FromBig(balance)
		if overflow {
			balance256 = new(uint256.Int).SetAllOne()
		}
		s.stateAccessList.BalanceChange(s.blockAccessIndex, addr, balance256)
	}
	if state.nonceSet && nonce != state.nonce {
		s.stateAccessList.NonceChange(addr, s.blockAccessIndex, nonce)
	}
	if state.codeSet {
		var code []byte
		if obj != nil {
			code = obj.Code()
		}
		if !bytes.Equal(code, state.code) {
			s.stateAccessList.CodeChange(addr, s.blockAccessIndex, code)
		}
	}
}

// preserveDestructedBalance implements the EIP-8246 finalisation of an account
// marked for destruction: instead of deleting it, the account keeps its balance
// while its nonce, code and storage are cleared. The previous incarnation is
// tracked as destructed so that handleDestruction wipes its storage at commit
// time, exactly like a delete-and-resurrect sequence within one block.
//
// Upstream rebuilds the object with newObject(s, addr, obj.origin), which
// inherits the origin's fields and relies on its storage root already being
// empty in every reachable case. Here the object is rebuilt from nil instead,
// which guarantees the empty nonce, code and root unconditionally, so the
// storage of the previous incarnation has to be removed explicitly through
// stateObjectsDestruct.
//
// Note that the createObjectChange journal entry does not clear
// stateObjectsDestruct when it is reverted. That is safe today because a
// preserved account stays in stateObjects, so Exist reports true and evm.create
// never calls CreateAccount for it; a register-then-resurrect-then-revert
// sequence is therefore unreachable.
func (s *StateDB) preserveDestructedBalance(obj *stateObject) {
	balance := new(big.Int).Set(obj.Balance())

	// We need to maintain account deletions explicitly (will remain set
	// indefinitely). Note only the first occurred self-destruct event is
	// tracked.
	if _, ok := s.stateObjectsDestruct[obj.address]; !ok {
		s.stateObjectsDestruct[obj.address] = obj.origin
	}
	// Drop the diffs of the destroyed incarnation; the reborn object below
	// starts from an empty account.
	delete(s.accounts, obj.addrHash)
	delete(s.storages, obj.addrHash)
	delete(s.accountsOrigin, obj.address)
	delete(s.storagesOrigin, obj.address)

	// The reborn account starts empty: nonce 0, no code, empty storage root.
	// Its data must not be inherited from the origin, since newObject copies
	// the account it is handed, but the origin itself has to be kept: without
	// it updateStateObject records the account as absent at block start in the
	// block-level diff, and only handleDestruction repairs that at commit time.
	reborn := newObject(s, obj.address, nil)
	reborn.origin = obj.origin
	reborn.setBalance(balance)
	s.setStateObject(reborn)
	s.markUpdate(obj.address)
}

// IntermediateRoot computes the current root hash of the state trie.
// It is called in between transactions to get the root hash that
// goes into transaction receipts.
func (s *StateDB) IntermediateRoot(deleteEmptyObjects bool) common.Hash {
	// Finalise all the dirty storage states and write them into the tries
	s.Finalise(deleteEmptyObjects)

	// Although naively it makes sense to retrieve the account trie and then do
	// the contract storage and account updates sequentially, that short circuits
	// the account prefetcher. Instead, let's process all the storage updates
	// first, giving the account prefetches just a few more milliseconds of time
	// to pull useful data from disk.
	for addr, op := range s.mutations {
		if op.applied {
			continue
		}
		if op.isDelete() {
			continue
		}
		if obj, ok := s.stateObjects[addr]; ok && obj != nil {
			obj.updateRoot()
		}
	}
	// Perform updates before deletions.  This prevents resolution of unnecessary trie nodes
	// in circumstances similar to the following:
	//
	// Consider nodes `A` and `B` who share the same full node parent `P` and have no other siblings.
	// During the execution of a block:
	// - `A` self-destructs,
	// - `C` is created, and also shares the parent `P`.
	// If the self-destruct is handled first, then `P` would be left with only one child, thus collapsed
	// into a shortnode. This requires `B` to be resolved from disk.
	// Whereas if the created node is handled first, then the collapse is avoided, and `B` is not resolved.
	var (
		deletedAddrs []common.Address
	)
	for addr, op := range s.mutations {
		if op.applied {
			continue
		}
		op.applied = true

		if op.isDelete() {
			deletedAddrs = append(deletedAddrs, addr)
		} else {
			s.updateStateObject(s.stateObjects[addr])
			s.AccountUpdated += 1
		}
	}
	for _, deletedAddr := range deletedAddrs {
		s.deleteStateObject(deletedAddr)
		s.AccountDeleted += 1
	}
	// Track the amount of time wasted on hashing the account trie
	defer func(start time.Time) { s.AccountHashes += time.Since(start) }(time.Now())

	return s.trie.Hash()
}

// SetTxContext sets the current transaction hash and index which are
// used when the EVM emits new state logs. It should be invoked before
// transaction execution.
func (s *StateDB) SetTxContext(thash common.Hash, ti int, blockAccessIndex uint32) {
	s.thash = thash
	s.txIndex = ti
	s.blockAccessIndex = blockAccessIndex
}

func (s *StateDB) clearJournalAndRefund() {
	s.journal.reset()
	s.refund = 0
}

// deleteStorage iterates the storage trie belongs to the account and mark all
// slots inside as deleted.
func (s *StateDB) deleteStorage(addr common.Address, addrHash common.Hash, root common.Hash) (bool, map[common.Hash][]byte, *trienode.NodeSet, error) {
	start := time.Now()
	tr, err := s.db.OpenStorageTrie(s.originalRoot, addr, root)
	if err != nil {
		return false, nil, nil, fmt.Errorf("failed to open storage trie, err: %w", err)
	}
	it, err := tr.NodeIterator(nil)
	if err != nil {
		return false, nil, nil, fmt.Errorf("failed to open storage iterator, err: %w", err)
	}
	var (
		set       = trienode.NewNodeSet(addrHash)
		slots     = make(map[common.Hash][]byte)
		stateSize common.StorageSize
		nodeSize  common.StorageSize
	)
	for it.Next(true) {
		// arbitrary stateSize limit, make it configurable
		if stateSize+nodeSize > 512*1024*1024 {
			log.Info("Skip large storage deletion", "address", addr.Hex(), "states", stateSize, "nodes", nodeSize)
			slotDeletionSkip.Inc(1)
			return true, nil, nil, nil
		}
		if it.Leaf() {
			slots[common.BytesToHash(it.LeafKey())] = common.CopyBytes(it.LeafBlob())
			stateSize += common.StorageSize(common.HashLength + len(it.LeafBlob()))
			continue
		}
		if it.Hash() == (common.Hash{}) {
			continue
		}
		nodeSize += common.StorageSize(len(it.Path()) + len(it.NodeBlob()))
		set.AddNode(it.Path(), trienode.NewWithPrev(common.Hash{}, nil, it.NodeBlob()))
	}
	if err := it.Error(); err != nil {
		return false, nil, nil, err
	}

	if int64(len(slots)) > slotDeletionMaxCount.Snapshot().Value() {
		slotDeletionMaxCount.Update(int64(len(slots)))
	}
	if int64(stateSize+nodeSize) > slotDeletionMaxSize.Snapshot().Value() {
		slotDeletionMaxSize.Update(int64(stateSize + nodeSize))
	}
	slotDeletionTimer.UpdateSince(start)
	slotDeletionCount.Mark(int64(len(slots)))
	slotDeletionSize.Mark(int64(stateSize + nodeSize))

	return false, slots, set, nil
}

// handleDestruction processes all destruction markers and deletes the account
// and associated storage slots if necessary. There are four possible situations
// here:
//
//   - the account was not existent and be marked as destructed
//
//   - the account was not existent and be marked as destructed,
//     however, it's resurrected later in the same block.
//
//   - the account was existent and be marked as destructed
//
//   - the account was existent and be marked as destructed,
//     however it's resurrected later in the same block.
//
// In case (a), nothing needs be deleted, nil to nil transition can be ignored.
//
// In case (b), nothing needs be deleted, nil is used as the original value for
// newly created account and storages
//
// In case (c), **original** account along with its storages should be deleted,
// with their values be tracked as original value.
//
// In case (d), **original** account along with its storages should be deleted,
// with their values be tracked as original value.
func (s *StateDB) handleDestruction(nodes *trienode.MergedNodeSet) (map[common.Address]struct{}, error) {
	incomplete := make(map[common.Address]struct{})
	for addr, prev := range s.stateObjectsDestruct {
		// The original account was non-existing, and it's marked as destructed
		// in the scope of block. It can be case (a) or (b).
		// - for (a), skip it without doing anything.
		// - for (b), track account's original value as nil. It may overwrite
		//   the data cached in s.accountsOrigin set by 'updateStateObject'.
		addrHash := crypto.Keccak256Hash(addr[:])
		if prev == nil {
			if _, ok := s.accounts[addrHash]; ok {
				s.accountsOrigin[addr] = nil // case (b)
			}
			continue
		}
		// It can overwrite the data in s.accountsOrigin set by 'updateStateObject'.
		s.accountsOrigin[addr] = types.SlimAccountRLP(*prev) // case (c) or (d)

		// Short circuit if the storage was empty.
		if prev.Root == types.EmptyRootHash {
			continue
		}
		// Remove storage slots belong to the account.
		aborted, slots, set, err := s.deleteStorage(addr, addrHash, prev.Root)
		if err != nil {
			return nil, fmt.Errorf("failed to delete storage, err: %w", err)
		}
		// The storage is too huge to handle, skip it but mark as incomplete.
		// For case (d), the account is resurrected might with a few slots
		// created. In this case, wipe the entire storage state diff because
		// of aborted deletion.
		if aborted {
			incomplete[addr] = struct{}{}
			delete(s.storagesOrigin, addr)
			continue
		}
		if s.storagesOrigin[addr] == nil {
			s.storagesOrigin[addr] = slots
		} else {
			// It can overwrite the data in s.storagesOrigin[addr] set by
			// 'object.updateTrie'.
			for key, val := range slots {
				s.storagesOrigin[addr][key] = val
			}
		}
		if err := nodes.Merge(set); err != nil {
			return nil, err
		}
	}
	return incomplete, nil
}

// Commit writes the state to the underlying in-memory trie database.
// Once the state is committed, tries cached in stateDB (including account
// trie, storage tries) will no longer be functional. A new state instance
// must be created with new root and updated database for accessing post-
// commit states.
//
// The associated block number of the state transition is also provided
// for more chain context.
func (s *StateDB) Commit(block uint64, deleteEmptyObjects bool) (common.Hash, error) {
	// Finalize any pending changes and merge everything into the tries
	s.IntermediateRoot(deleteEmptyObjects)

	// Commit objects to the trie, measuring the elapsed time
	var (
		accountTrieNodesUpdated int
		accountTrieNodesDeleted int
		storageTrieNodesUpdated int
		storageTrieNodesDeleted int
		nodes                   = trienode.NewMergedNodeSet()
		codeWriter              = s.db.DiskDB().NewBatch()
	)
	// Handle all state deletions first
	if _, err := s.handleDestruction(nodes); err != nil {
		return common.Hash{}, err
	}
	// Handle all state updates afterwards
	for addr, op := range s.mutations {
		if op.isDelete() {
			continue
		}
		obj, ok := s.stateObjects[addr]
		if !ok || obj == nil {
			log.Error("State object missing for mutation during commit", "address", addr)
			continue
		}

		// Write any contract code associated with the state object
		if len(obj.code) != 0 && obj.dirtyCode {
			rawdb.WriteCode(codeWriter, common.BytesToHash(obj.CodeHash()), obj.code)
			obj.dirtyCode = false
		}
		// Write any storage changes in the state object to its storage trie
		set, err := obj.commit()
		if err != nil {
			return common.Hash{}, err
		}
		// Merge the dirty nodes of storage trie into global set. It is possible
		// that the account was destructed and then resurrected in the same block.
		// In this case, the node set is shared by both accounts.
		if set != nil {
			if err := nodes.Merge(set); err != nil {
				return common.Hash{}, err
			}
			updates, deleted := set.Size()
			storageTrieNodesUpdated += updates
			storageTrieNodesDeleted += deleted
		}
	}
	if codeWriter.ValueSize() > 0 {
		if err := codeWriter.Write(); err != nil {
			log.Crit("Failed to commit dirty codes", "error", err)
		}
	}
	// Write the account trie changes, measuring the amount of wasted time
	start := time.Now()
	root, set, err := s.trie.Commit(true)
	if err != nil {
		return common.Hash{}, err
	}
	// Merge the dirty nodes of account trie into global set
	if set != nil {
		if err := nodes.Merge(set); err != nil {
			return common.Hash{}, err
		}
		accountTrieNodesUpdated, accountTrieNodesDeleted = set.Size()
	}

	// Report the commit metrics
	s.AccountCommits += time.Since(start)
	accountUpdatedMeter.Mark(int64(s.AccountUpdated))
	storageUpdatedMeter.Mark(int64(s.StorageUpdated))
	accountDeletedMeter.Mark(int64(s.AccountDeleted))
	storageDeletedMeter.Mark(int64(s.StorageDeleted))
	accountTrieUpdatedMeter.Mark(int64(accountTrieNodesUpdated))
	accountTrieDeletedMeter.Mark(int64(accountTrieNodesDeleted))
	storageTriesUpdatedMeter.Mark(int64(storageTrieNodesUpdated))
	storageTriesDeletedMeter.Mark(int64(storageTrieNodesDeleted))
	s.AccountUpdated, s.AccountDeleted = 0, 0
	s.StorageUpdated, s.StorageDeleted = 0, 0

	if root == (common.Hash{}) {
		root = types.EmptyRootHash
	}
	origin := s.originalRoot
	if origin == (common.Hash{}) {
		origin = types.EmptyRootHash
	}
	if root != origin {
		start := time.Now()
		set := triestate.New(s.accountsOrigin, s.storagesOrigin)
		if err := s.db.TrieDB().Update(root, origin, block, nodes, set); err != nil {
			return common.Hash{}, err
		}
		s.originalRoot = root
		s.TrieDBCommits += time.Since(start)
	}
	// Clear all internal flags at the end of commit operation.
	s.accounts = make(map[common.Hash][]byte)
	s.storages = make(map[common.Hash]map[common.Hash][]byte)
	s.accountsOrigin = make(map[common.Address][]byte)
	s.storagesOrigin = make(map[common.Address]map[common.Hash][]byte)
	s.mutations = make(map[common.Address]*mutation)
	s.stateObjectsDestruct = make(map[common.Address]*types.StateAccount)
	return root, nil
}

// BeginBlockAccessList opens the per-transaction block access list. Prepare
// keeps an already open list so reads before it are recorded.
func (s *StateDB) BeginBlockAccessList() {
	s.stateAccessList = bal.NewConstructionBlockAccessList()
}

// DiscardBlockAccessList drops an open per-transaction block access list
// without finalising the state journal.
func (s *StateDB) DiscardBlockAccessList() {
	s.stateAccessList = nil
}

// DiscardRevertedTransaction drops a reverted transaction's block access list
// and journal mutation markers that survive RevertToSnapshot.
func (s *StateDB) DiscardRevertedTransaction() {
	s.stateAccessList = nil
	if len(s.journal.entries) == 0 {
		clear(s.journal.mutations)
	}
}

// SetBlockAccessListLimit caps the item count the next Finalise may record in
// the open block access list. When the open scope exceeds limit, Finalise
// leaves state, journal and access list untouched, returns nil and sets the
// exceeded flag for the caller to check.
func (s *StateDB) SetBlockAccessListLimit(limit uint64) {
	s.balItemLimit = &limit
	s.balItemLimitExceeded = false
}

// ClearBlockAccessListLimit disables the limit and clears the exceeded flag.
func (s *StateDB) ClearBlockAccessListLimit() {
	s.balItemLimit = nil
	s.balItemLimitExceeded = false
}

// BlockAccessListLimitExceeded reports whether the last limited Finalise
// rejected the scope for exceeding its item limit.
func (s *StateDB) BlockAccessListLimitExceeded() bool {
	return s.balItemLimitExceeded
}

// pendingBlockAccessListItems returns an upper bound on the items Finalise
// would record in the open block access list. It overcounts accounts that may
// end up with no recorded change so a rejected scope can never exceed a
// caller's item limit.
func (s *StateDB) pendingBlockAccessListItems(deleteEmptyObjects bool) uint64 {
	if s.stateAccessList == nil {
		return 0
	}
	count := s.stateAccessList.ItemCount()
	for addr := range s.journal.mutations {
		acc, seen := s.stateAccessList.Accounts[addr]
		if !seen {
			count++
		}
		obj := s.stateObjects[addr]
		if obj == nil {
			continue
		}
		if obj.selfDestructed && obj.selfDestructedPreserveBalance && obj.Balance().Sign() != 0 {
			continue
		}
		if obj.selfDestructed || (deleteEmptyObjects && obj.empty()) {
			continue
		}
		for key := range obj.dirtyStorage {
			if acc != nil {
				if _, ok := acc.StorageWrites[key]; ok {
					continue
				}
				if _, ok := acc.StorageReads[key]; ok {
					continue
				}
			}
			count++
		}
	}
	return count
}

// Prepare handles the preparatory steps for executing a state transition with.
// This method must be invoked before state transition.
//
// Berlin fork:
// - Add sender to access list (2929)
// - Add destination to access list (2929)
// - Add precompiles to access list (2929)
// - Add the contents of the optional tx access list (2930)
//
// Potential EIPs:
// - Reset access list (Berlin)
// - Add coinbase to access list (EIP-3651)
// - Reset transient storage (EIP-1153)
func (s *StateDB) Prepare(rules params.Rules, sender, coinbase common.Address, dst *common.Address, precompiles []common.Address, list types.AccessList) {
	if rules.IsEIP1559 || rules.IsAmsterdam {
		// Clear out any leftover from previous executions
		al := newAccessList()
		s.accessList = al

		al.AddAddress(sender)
		if dst != nil {
			al.AddAddress(*dst)
			// If it's a create-tx, the destination will be added inside evm.create
		}
		for _, addr := range precompiles {
			al.AddAddress(addr)
		}
		for _, el := range list {
			al.AddAddress(el.Address)
			for _, key := range el.StorageKeys {
				al.AddSlot(el.Address, key)
			}
		}
		// EIP-3651: warm coinbase
		al.AddAddress(coinbase)
	}
	// Reset transient storage at the beginning of transaction execution
	s.transientStorage = newTransientStorage()

	if rules.IsAmsterdam && s.stateAccessList == nil {
		s.stateAccessList = bal.NewConstructionBlockAccessList()
	}
}

// AddAddressToAccessList adds the given address to the access list
func (s *StateDB) AddAddressToAccessList(addr common.Address) {
	if s.accessList.AddAddress(addr) {
		s.journal.accessListAddAccount(addr)
	}
}

// AddSlotToAccessList adds the given (address, slot)-tuple to the access list
func (s *StateDB) AddSlotToAccessList(addr common.Address, slot common.Hash) {
	addrMod, slotMod := s.accessList.AddSlot(addr, slot)
	if addrMod {
		// In practice, this should not happen, since there is no way to enter the
		// scope of 'address' without having the 'address' become already added
		// to the access list (via call-variant, create, etc).
		// Better safe than sorry, though
		s.journal.accessListAddAccount(addr)
	}
	if slotMod {
		s.journal.accessListAddSlot(addr, slot)
	}
}

// AddressInAccessList returns true if the given address is in the access list.
func (s *StateDB) AddressInAccessList(addr common.Address) bool {
	return s.accessList.ContainsAddress(addr)
}

// SlotInAccessList returns true if the given (address, slot)-tuple is in the access list.
func (s *StateDB) SlotInAccessList(addr common.Address, slot common.Hash) (addressPresent bool, slotPresent bool) {
	return s.accessList.Contains(addr, slot)
}

// copySet returns a deep-copied set.
func copySet[k comparable](set map[k][]byte) map[k][]byte {
	copied := make(map[k][]byte, len(set))
	for key, val := range set {
		copied[key] = common.CopyBytes(val)
	}
	return copied
}

// copy2DSet returns a two-dimensional deep-copied set.
func copy2DSet[k comparable](set map[k]map[common.Hash][]byte) map[k]map[common.Hash][]byte {
	copied := make(map[k]map[common.Hash][]byte, len(set))
	for addr, subset := range set {
		copied[addr] = make(map[common.Hash][]byte, len(subset))
		for key, val := range subset {
			copied[addr][key] = common.CopyBytes(val)
		}
	}
	return copied
}

func (s *StateDB) markDelete(addr common.Address) {
	if _, ok := s.mutations[addr]; !ok {
		s.mutations[addr] = &mutation{}
	}
	s.mutations[addr].applied = false
	s.mutations[addr].typ = deletion
}

func (s *StateDB) markUpdate(addr common.Address) {
	if _, ok := s.mutations[addr]; !ok {
		s.mutations[addr] = &mutation{}
	}
	s.mutations[addr].applied = false
	s.mutations[addr].typ = update
}
