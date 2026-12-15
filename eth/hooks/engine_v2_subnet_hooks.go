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

package hooks

import (
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/log"
)

type receiptReader interface {
	GetReceiptsByHash(common.Hash) types.Receipts
}

// newSubnetPenaltyHook returns the subnet HookPenalty. The engine calls it when
// it derives the snapshot of a gap block, with number the gap block and
// parentHash its parent; candidates are not used. Under Option B (mainnet
// header layout + subnet block-numbered epochs and gap-block penalties):
//
//  1. Walk back from the parent of the gap block to the previous gap block
//     (block 1 for the first epoch), counting the blocks of each miner. At the
//     current epoch's epoch switch block, and at the end of the walk, the
//     masternodes of that block's epoch that mined fewer than
//     MinimunMinerBlockPerEpoch blocks of the segment just counted are
//     penalized, and the count restarts.
//  2. The penalties published in the current epoch's epoch switch header are
//     carried over to the next epoch.
//  3. A penalized node comes back if it sent a signing transaction for one of
//     the MergeSignRange blocks among the last RangeReturnSigner blocks,
//     scanning upwards so a signing transaction only counts for a block seen
//     before it.
//  4. The result is deduplicated and sorted by EIP-55 hex address.
func newSubnetPenaltyHook(adaptor *XDPoS.XDPoS, bc *core.BlockChain) func(consensus.ChainReader, *big.Int, common.Hash, []common.Address) ([]common.Address, error) {
	return func(chain consensus.ChainReader, number *big.Int, parentHash common.Hash, _ []common.Address) ([]common.Address, error) {
		start := time.Now()
		epoch := chain.Config().XDPoS.Epoch
		gapNumber := number.Uint64()
		if gapNumber == 0 {
			return []common.Address{}, nil
		}
		stopNumber := uint64(1)
		if gapNumber > epoch+1 {
			stopNumber = gapNumber - epoch
		}

		walkLen := 0
		if gapNumber > stopNumber {
			walkLen = int(gapNumber - stopNumber)
		}
		var (
			penalties    = make(map[common.Address]struct{})
			minedBlocks  = make(map[common.Address]int)
			blockHashes  = make([]common.Hash, 0, walkLen)
			blockNumbers = make([]uint64, 0, walkLen)
		)
		for number, hash := gapNumber-1, parentHash; ; number-- {
			header := chain.GetHeader(hash, number)
			if header == nil {
				return nil, fmt.Errorf("%w: subnet penalty: missing header %d (%s)", consensus.ErrGapSnapshotUnavailable, number, hash.Hex())
			}
			blockHashes = append(blockHashes, hash)
			blockNumbers = append(blockNumbers, number)
			minedBlocks[header.Coinbase]++

			isEpochSwitch, _, err := adaptor.EngineV2.IsEpochSwitch(header)
			if err != nil {
				return nil, err
			}
			// Under unified mainnet headers, the epoch switch block publishes
			// the penalties in force for its epoch; carry them over here.
			if isEpochSwitch {
				for _, p := range common.ExtractAddressFromBytes(header.Penalties) {
					penalties[p] = struct{}{}
				}
			}
			if isEpochSwitch || number <= stopNumber {
				masternodes, err := adaptor.EngineV2.GetMasternodesErr(chain, header)
				if err != nil {
					return nil, fmt.Errorf("%w: subnet penalty: masternodes at %d (%s): %v", consensus.ErrGapSnapshotUnavailable, number, hash.Hex(), err)
				}
				for _, masternode := range masternodes {
					if minedBlocks[masternode] < common.MinimunMinerBlockPerEpoch {
						log.Info("[HookPenalty] subnet masternode did not mine enough blocks", "addr", masternode, "mined", minedBlocks[masternode], "segmentEnd", number)
						penalties[masternode] = struct{}{}
					}
				}
				clear(minedBlocks)
				if number <= stopNumber {
					break
				}
			}
			hash = header.ParentHash
		}

		// Comeback: scan the walked blocks upwards from the start of the range
		// only if there is at least one penalized node to clear.
		//
		// Both `gapNumber - RangeReturnSigner + 1` and scanning only the
		// 1-epoch `blockNumbers` slice walked above preserve exact subnet
		// comeback boundary semantics (MergeSignRange=15, RangeReturnSigner=150).
		if len(penalties) > 0 {
			startRange := uint64(1)
			if gapNumber+1 > common.RangeReturnSigner {
				startRange = gapNumber - common.RangeReturnSigner + 1
			}
			signedBlocks := make(map[common.Hash]struct{})
			for i := len(blockNumbers) - 1; i >= 0 && len(penalties) > 0; i-- {
				blockNumber, blockHash := blockNumbers[i], blockHashes[i]
				if blockNumber < startRange {
					continue
				}
				if blockNumber%common.MergeSignRange == 0 {
					signedBlocks[blockHash] = struct{}{}
				}
				// Before TIPSigning only signing transactions with a successful
				// receipt count. The cache cannot tell: other readers fill it with
				// every signing transaction of the block, so such a block is always
				// read from its receipts and never from the cache.
				preTIPSigning := !chain.Config().IsTIPSigning(new(big.Int).SetUint64(blockNumber))
				var (
					signingTxs []*types.Transaction
					ok         bool
				)
				if !preTIPSigning {
					signingTxs, ok = adaptor.GetCachedSigningTxs(blockHash)
				}
				if !ok {
					block := chain.GetBlock(blockHash, blockNumber)
					if block == nil {
						return nil, fmt.Errorf("%w: subnet penalty: missing block %d (%s)", consensus.ErrGapSnapshotUnavailable, blockNumber, blockHash.Hex())
					}
					// If an unexecuted fork block has transactions but no stored
					// receipts yet, fail locally without caching an empty exclusion set.
					if preTIPSigning {
						var receipts types.Receipts
						if rr, ok := chain.(receiptReader); ok {
							receipts = rr.GetReceiptsByHash(blockHash)
						} else if bc != nil {
							receipts = bc.GetReceiptsByHash(blockHash)
						}
						if len(block.Transactions()) > 0 && len(receipts) != len(block.Transactions()) {
							return nil, fmt.Errorf("%w: subnet penalty: missing receipts for block %d (%s)", consensus.ErrGapSnapshotUnavailable, blockNumber, blockHash.Hex())
						}
						signingTxs = adaptor.CacheNoneTIPSigningTxs(block.Header(), block.Transactions(), receipts)
					} else {
						signingTxs = adaptor.CacheSigningTxs(blockHash, block.Transactions())
					}
				}
				for _, tx := range signingTxs {
					if _, ok := signedBlocks[signedBlockHash(tx)]; !ok {
						continue
					}
					if from := tx.From(); from != nil {
						delete(penalties, *from)
					}
				}
			}
		}

		result := make([]common.Address, 0, len(penalties))
		for p := range penalties {
			result = append(result, p)
		}
		slices.SortFunc(result, func(a, b common.Address) int {
			return strings.Compare(a.String0x(), b.String0x())
		})
		for i, p := range result {
			log.Info("[HookPenalty] subnet penalty", "gapNumber", gapNumber, "index", i, "addr", p)
		}
		log.Info("[HookPenalty] subnet penalties calculated", "gapNumber", gapNumber, "count", len(result), "elapsed", common.PrettyDuration(time.Since(start)))
		return result, nil
	}
}

// signedBlockHash returns the block hash a signing transaction signs, which is
// the last 32 bytes of its data.
func signedBlockHash(tx *types.Transaction) common.Hash {
	data := tx.Data()
	return common.BytesToHash(data[len(data)-32:])
}
