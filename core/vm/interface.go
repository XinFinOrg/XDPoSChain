// Copyright 2016 The go-ethereum Authors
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

package vm

import (
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/types/bal"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// StateDB is an EVM database for full state querying.
type StateDB interface {
	CreateAccount(common.Address)
	CreateContract(common.Address)

	SubBalance(common.Address, *big.Int, tracing.BalanceChangeReason) *big.Int
	AddBalance(common.Address, *big.Int, tracing.BalanceChangeReason) *big.Int
	GetBalance(common.Address) *big.Int

	GetNonce(common.Address) uint64
	SetNonce(common.Address, uint64, tracing.NonceChangeReason)

	GetCodeHash(common.Address) common.Hash
	GetCode(common.Address) []byte

	// SetCode sets the new code for the address, and returns the previous code, if any.
	SetCode(common.Address, []byte) []byte

	GetCodeSize(common.Address) int

	AddRefund(uint64)
	SubRefund(uint64)
	GetRefund() uint64

	GetStateAndCommittedState(common.Address, common.Hash) (common.Hash, common.Hash)
	GetState(common.Address, common.Hash) common.Hash
	SetState(common.Address, common.Hash, common.Hash) common.Hash
	GetStorageRoot(addr common.Address) common.Hash

	GetTransientState(addr common.Address, key common.Hash) common.Hash
	SetTransientState(addr common.Address, key, value common.Hash)

	// SelfDestruct is the pre-EIP-6780 self-destruct: it always burns the
	// balance and carries no fork rules, so it does not implement EIP-8246.
	// The Amsterdam instruction set is built on Cancun and reaches
	// SelfDestruct6780 instead.
	SelfDestruct(common.Address) *big.Int
	HasSelfDestructed(common.Address) bool

	// DeleteAddress removes the account from the live cache and marks it destructed;
	// the account trie entry is deleted by the next IntermediateRoot. Unlike
	// SelfDestruct, the removal is visible to the rest of the session immediately.
	// Both paths share the destruct bookkeeping, but DeleteAddress runs it
	// immediately while the self-destruct path defers it to Finalise.
	DeleteAddress(common.Address)

	// SelfDestruct6780 is post-EIP6780 selfdestruct, which means that it's a
	// send-all-to-beneficiary, unless the contract was created in this same
	// transaction, in which case it will be destructed.
	// This method returns the prior balance, along with a boolean which is
	// true iff the object was indeed destructed.
	//
	// preserveBalance selects the EIP-8246 (Amsterdam) removal: the balance of
	// the destructed contract is kept and the account is left in place as a
	// balance-only account at transaction finalisation.
	SelfDestruct6780(common.Address, bool) (*big.Int, bool)

	// Exist reports whether the given account exists in state.
	// Notably this also returns true for self-destructed accounts within the current transaction.
	Exist(common.Address) bool

	// Touch accesses the state without returning anything.
	Touch(common.Address)

	// Empty returns whether the given account is empty. Empty
	// is defined according to EIP161 (balance = nonce = code = 0).
	Empty(common.Address) bool

	AddressInAccessList(addr common.Address) bool
	SlotInAccessList(addr common.Address, slot common.Hash) (addressOk bool, slotOk bool)

	// AddAddressToAccessList adds the given address to the access list. This operation is safe to perform
	// even if the feature/fork is not active yet
	AddAddressToAccessList(addr common.Address)

	// AddSlotToAccessList adds the given (address,slot) to the access list. This operation is safe to perform
	// even if the feature/fork is not active yet
	AddSlotToAccessList(addr common.Address, slot common.Hash)
	Prepare(rules params.Rules, sender, coinbase common.Address, dest *common.Address, precompiles []common.Address, txAccesses types.AccessList)

	RevertToSnapshot(int)
	Snapshot() int

	AddLog(*types.Log)
	AddPreimage(common.Hash, []byte)

	// Finalise must be invoked at the end of a transaction
	Finalise(bool) *bal.ConstructionBlockAccessList
	SetTxContext(thash common.Hash, ti int, blockAccessIndex uint32)

	IntermediateRoot(deleteEmptyObjects bool) common.Hash

	UpdateTRC21Fee(newBalance map[common.Address]*big.Int, totalFeeUsed *big.Int)

	PutMintedRecordOnsetBlock(value common.Hash)
	PutMintedRecordOnsetEpoch(value common.Hash)

	GetPostBurned(epoch uint64) common.Hash
	PutPostBurned(epoch uint64, value common.Hash)

	GetPostMinted(epoch uint64) common.Hash
	PutPostMinted(epoch uint64, value common.Hash)

	PutPostRewardBlock(epoch uint64, value common.Hash)

	IncrementMintedRecordNonce()
}
