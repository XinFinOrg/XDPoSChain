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

package core

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// Errors returned by the sign transaction rules. A sign transaction is a
// transaction routed to ApplySignTransaction, see IsSignTransactionRoute.
var (
	// ErrSignTxType is returned for a sign transaction that is not a legacy
	// transaction.
	ErrSignTxType = errors.New("sign transaction must be a legacy transaction")
	// ErrSignTxData is returned for a sign transaction whose data is not
	// exactly a sign(uint256,bytes32) call.
	ErrSignTxData = errors.New("sign transaction data must be a sign(uint256,bytes32) call")
	// ErrSignTxValue is returned for a sign transaction with a non-zero value.
	ErrSignTxValue = errors.New("sign transaction must not carry value")
	// ErrSignTxFutureBlock is returned for a sign transaction that signs a block
	// at or above the block it is included in (or past the pool lookahead cap).
	ErrSignTxFutureBlock = errors.New("sign transaction signs a block that is not below the including block")
	// ErrSignTxBlockOutOfRange is wrapped alongside ErrSignTxFutureBlock for a
	// sign transaction whose signed block number does not fit in a uint64. No
	// chain head reaches such a block, so unlike a plain ErrSignTxFutureBlock
	// the transaction can never become valid by waiting.
	ErrSignTxBlockOutOfRange = errors.New("sign transaction signed block number out of range")
	// ErrSignTxNotMergeBlock is returned for a sign transaction that signs a
	// block whose number is not a multiple of common.MergeSignRange.
	ErrSignTxNotMergeBlock = errors.New("sign transaction signs a block outside the merge sign range")
	// ErrSignTxOutOfWindow is returned for a sign transaction that signs a block
	// more than two epochs below the block it is included in.
	ErrSignTxOutOfWindow = errors.New("sign transaction signs a block older than two epochs")
	// ErrSignTxNotCandidate is returned for a sign transaction whose sender is
	// not a candidate in the parent block's snapshot.
	ErrSignTxNotCandidate = errors.New("sign transaction sender is not a candidate")
	// ErrSignTxDuplicateSender is returned for a second sign transaction from
	// the same sender in one block.
	ErrSignTxDuplicateSender = errors.New("more than one sign transaction from the same sender in a block")
)

// signTxWindowEpochs is how many epochs back a sign transaction may sign. It
// matches the reward look-back window (GetSigningTxCount); penalty timeliness
// is enforced separately by the consensus hooks.
const signTxWindowEpochs = 2

// signTxLookahead is how far above the block it is judged for a sign
// transaction may sign. The pool judges against the block after its own head;
// with this lookahead it accepts a signature for any block up to one merge
// range past that head, so an honest sign transaction is not refused while the
// pool head lags behind the block just imported.
const signTxLookahead = common.MergeSignRange - 1

// SignerSource is implemented by a consensus engine that keeps the candidate
// list sign transactions are checked against. XDPoS implements it; the list is
// the same one the transaction pool's signer check reads.
type SignerSource interface {
	GetAuthorisedSignersFromSnapshot(chain consensus.ChainReader, header *types.Header) ([]common.Address, error)
}

// CheckSignTxFields applies the per-transaction sign transaction rules that
// need no chain context: transaction type, call data, value, and that the
// signed block is a merge block no more than two epochs below block number,
// the block the transaction goes into. It returns nil before TIPSignTxRules or
// for a transaction that is not a sign transaction at that block.
//
// Validation intentionally checks the signed block number only and does not
// look up the signed block hash against canonical history, keeping validation
// deterministic across forks and reorgs.
//
// It does not require the signed block to be below number: the pool judges a
// transaction against the block after its own head, which can lag behind the
// block a node has just imported and signs. It only caps the signed block at
// signTxLookahead blocks above number, enough for a pool head that lags up to a
// merge range, so a far-future sign transaction is refused. SignTxRules adds
// the stricter rule, signed block below number, for the block actually being
// built or processed.
func CheckSignTxFields(config *params.ChainConfig, number *big.Int, tx *types.Transaction) error {
	if config == nil || number == nil || tx == nil || !config.IsTIPSignTxRules(number) {
		return nil
	}
	if !IsSignTransactionRoute(config, number, tx) {
		return nil
	}
	return checkSignTxFields(config, number, tx)
}

// checkSignTxFields is CheckSignTxFields for a transaction already known to
// be a sign transaction at number after TIPSignTxRules.
func checkSignTxFields(config *params.ChainConfig, number *big.Int, tx *types.Transaction) error {
	if tx.Type() != types.LegacyTxType {
		return fmt.Errorf("%w: type %d", ErrSignTxType, tx.Type())
	}
	if !tx.IsSigningTransaction() {
		return fmt.Errorf("%w: %d bytes", ErrSignTxData, len(tx.Data()))
	}
	if tx.Value().Sign() != 0 {
		return fmt.Errorf("%w: %v", ErrSignTxValue, tx.Value())
	}
	signed := SignedBlockNumber(tx)
	// No block number reaches 2^64; rejecting such a number here also keeps
	// the merge check below from reading a truncated value.
	if !signed.IsUint64() {
		return fmt.Errorf("%w: %w: signed %v", ErrSignTxFutureBlock, ErrSignTxBlockOutOfRange, signed)
	}
	if limit := new(big.Int).Add(number, big.NewInt(signTxLookahead)); signed.Cmp(limit) > 0 {
		return fmt.Errorf("%w: signed %v, block %v", ErrSignTxFutureBlock, signed, number)
	}
	// Before TIP2019 every block was signed, after it only merge blocks are.
	// Key on the signed block itself so a post-TIP2019 block may still include
	// a sign transaction for a pre-TIP2019 non-merge block, and a pre-TIP2019
	// pool lookahead still enforces the merge-block rule on post-TIP2019 targets.
	if config.IsTIP2019(signed) && signed.Uint64()%common.MergeSignRange != 0 {
		return fmt.Errorf("%w: signed %v", ErrSignTxNotMergeBlock, signed)
	}
	if config.XDPoS != nil && config.XDPoS.Epoch > 0 {
		window := new(big.Int).Mul(big.NewInt(signTxWindowEpochs), new(big.Int).SetUint64(config.XDPoS.Epoch))
		if signed.Cmp(number) < 0 && new(big.Int).Sub(number, signed).Cmp(window) > 0 {
			return fmt.Errorf("%w: signed %v, block %v", ErrSignTxOutOfWindow, signed, number)
		}
	}
	return nil
}

// SignedBlockNumber returns the block number a sign transaction signs. The
// call data must already have passed tx.IsSigningTransaction.
func SignedBlockNumber(tx *types.Transaction) *big.Int {
	return new(big.Int).SetBytes(tx.Data()[4:36])
}

// SignedBlockHash returns the block hash a sign transaction signs. The
// call data must already have passed tx.IsSigningTransaction.
func SignedBlockHash(tx *types.Transaction) common.Hash {
	return common.BytesToHash(tx.Data()[36:68])
}

// SignTxRules checks the sign transactions of one block: the per-transaction
// rules of CheckSignTxFields, that the signed block is below this block, that
// the sender is a candidate in the parent block's snapshot, and that each
// sender has at most one sign transaction in the block. Candidate eligibility
// is evaluated against the parent block's epoch snapshot, so once
// TIPSignTxRules activates a masternode that resigned at the gap block cannot
// include new sign transactions in the following epoch. Block processing and
// the miner both apply these rules from TIPSignTxRules on, so a miner never
// seals a block the rules reject. A SignTxRules is used for one block only.
type SignTxRules struct {
	config *params.ChainConfig
	number *big.Int

	// candidates loads the candidate set the first time a sign transaction is
	// checked, so a block without sign transactions never reads a snapshot.
	// Both the candidate set and any lookup error are cached for the block;
	// RetryCandidates drops a cached error.
	candidates       func() (map[common.Address]struct{}, error)
	candidatesLoaded bool
	loaded           map[common.Address]struct{}
	loadErr          error

	seen map[common.Address]struct{}
}

// SignerSourceOf returns engine as a SignerSource, or nil when engine keeps no
// candidate list.
func SignerSourceOf(engine consensus.Engine) SignerSource {
	source, _ := engine.(SignerSource)
	return source
}

// SignTxRulesFor returns the rules for the block with header, with the
// candidate list of its parent in bc read through engine, or nil before
// TIPSignTxRules. Block processing and the miner both build their rules here,
// so the miner checks a block exactly as consensus does.
func SignTxRulesFor(config *params.ChainConfig, bc *BlockChain, engine consensus.Engine, header *types.Header) *SignTxRules {
	if config == nil || header == nil || header.Number == nil || !config.IsTIPSignTxRules(header.Number) {
		return nil
	}
	var parent *types.Header
	if bc != nil && header.Number.Sign() > 0 && header.Number.IsUint64() {
		parent = bc.GetHeader(header.ParentHash, header.Number.Uint64()-1)
	}
	return NewSignTxRules(config, header.Number, SignerSourceOf(engine), bc, parent)
}

// NewSignTxRules returns the rules for the block numbered number whose parent
// is parent, or nil before TIPSignTxRules. The candidate set comes from source;
// when source is nil the sender rule is not applied.
func NewSignTxRules(config *params.ChainConfig, number *big.Int, source SignerSource, chain consensus.ChainReader, parent *types.Header) *SignTxRules {
	if config == nil || number == nil || !config.IsTIPSignTxRules(number) {
		return nil
	}
	num := new(big.Int).Set(number)
	r := &SignTxRules{
		config: config,
		number: num,
		seen:   make(map[common.Address]struct{}),
	}
	if source != nil {
		r.candidates = func() (map[common.Address]struct{}, error) {
			// The parent and its candidate snapshot belong to this node's
			// local chain state, not the block being verified: any failure to
			// load them must be classified as a local condition, never a bad
			// block.
			if parent == nil {
				return nil, localConditionf("no header for the parent of block %v to load the sign transaction candidates", num)
			}
			signers, err := source.GetAuthorisedSignersFromSnapshot(chain, parent)
			if err != nil {
				return nil, localConditionf("cannot load the candidates for sign transactions at block %v: %w", num, err)
			}
			set := make(map[common.Address]struct{}, len(signers))
			for _, signer := range signers {
				set[signer] = struct{}{}
			}
			return set, nil
		}
	}
	return r
}

// Check applies the rules to tx, sent by from, as the next transaction of the
// block. A transaction that is not a sign transaction passes, and so does every
// transaction for a nil SignTxRules (before TIPSignTxRules). Check does not
// count the transaction against its sender; call Record once it is part of
// the block.
func (r *SignTxRules) Check(tx *types.Transaction, from common.Address) error {
	if r == nil || tx == nil || !r.config.IsTIPSignTxRules(r.number) || !IsSignTransactionRoute(r.config, r.number, tx) {
		return nil
	}
	if err := checkSignTxFields(r.config, r.number, tx); err != nil {
		return err
	}
	if signed := SignedBlockNumber(tx); signed.Cmp(r.number) >= 0 {
		return fmt.Errorf("%w: signed %v, block %v", ErrSignTxFutureBlock, signed, r.number)
	}
	if r.candidates != nil {
		if !r.candidatesLoaded {
			r.loaded, r.loadErr = r.candidates()
			r.candidatesLoaded = true
		}
		if r.loadErr != nil {
			return r.loadErr
		}
		if _, ok := r.loaded[from]; !ok {
			return fmt.Errorf("%w: %s", ErrSignTxNotCandidate, from.Hex())
		}
	}
	if _, ok := r.seen[from]; ok {
		return fmt.Errorf("%w: %s", ErrSignTxDuplicateSender, from.Hex())
	}
	return nil
}

// RetryCandidates forgets a cached candidate lookup error, so the next Check
// reads the candidates again. A successfully loaded candidate set and the
// senders already recorded are kept. The miner calls it once per batch of
// pending transactions, so a transient snapshot error does not keep sign
// transactions out of the pending block until the next block starts; block
// processing never calls it and keeps the error for the whole block.
func (r *SignTxRules) RetryCandidates() {
	if r != nil && r.loadErr != nil {
		r.candidatesLoaded = false
		r.loaded = nil
		r.loadErr = nil
	}
}

// Record counts tx, sent by from, against its sender once it is part of the
// block, so a later sign transaction from the same sender fails Check. It does
// nothing for a nil SignTxRules or a transaction that is not a sign transaction.
func (r *SignTxRules) Record(tx *types.Transaction, from common.Address) {
	if r != nil && tx != nil && r.config.IsTIPSignTxRules(r.number) && IsSignTransactionRoute(r.config, r.number, tx) {
		r.seen[from] = struct{}{}
	}
}
