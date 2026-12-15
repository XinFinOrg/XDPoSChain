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

package subnet_tests

import (
	"math/big"
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// TestSubnetComebackWindowBoundaryLargeEpoch verifies the exact
// RangeReturnSigner (150) comeback boundary on a large epoch (epoch=300,
// gap=150): a signing tx for a MergeSignRange block strictly below
// gapNumber-149 does NOT clear a penalty, whereas one inside [gapNumber-149 ..
// gapNumber-1] does.
func TestSubnetComebackWindowBoundaryLargeEpoch(t *testing.T) {
	const (
		largeEpoch = 300
		largeGap   = 150
	)
	cfg := subnetTestConfig(4)
	cfg.XDPoS.Epoch = largeEpoch
	cfg.XDPoS.RewardCheckpoint = largeEpoch
	cfg.XDPoS.Gap = largeGap

	h := newSubnetHarnessWithConfig(t, cfg, []int64{50, 40, 30, 20, 10}, 4, nil)
	penalized := h.nodes[3]
	h.offline[penalized.addr] = true

	// Epoch 1 switch (block 300): node[3] penalized.
	h.extend(largeEpoch, nil)
	sw1 := h.bc.GetHeaderByNumber(largeEpoch)
	if !slices.Equal(common.ExtractAddressFromBytes(sw1.Penalties), []common.Address{penalized.addr}) {
		t.Fatalf("epoch 1 penalties = %v, want [%s]", common.ExtractAddressFromBytes(sw1.Penalties), penalized.addr.Hex())
	}

	// Next gap block is 450 (300 + 150). Comeback startRange = 450 - 150 + 1 = 301.
	// Signing block 300 (strictly below 301) must NOT clear the penalty!
	h.offline[penalized.addr] = false
	h.extend(2*largeEpoch, func(n uint64) blockOpts {
		if n != largeEpoch+5 {
			return blockOpts{}
		}
		return blockOpts{
			txs: func(*types.Header) []*types.Transaction {
				nonce := h.stateAtHead().GetNonce(penalized.addr)
				return []*types.Transaction{h.signingTx(penalized, nonce, largeEpoch, sw1.Hash())}
			},
		}
	})
	sw2 := h.bc.GetHeaderByNumber(2 * largeEpoch)
	if !slices.Equal(common.ExtractAddressFromBytes(sw2.Penalties), []common.Address{penalized.addr}) {
		t.Fatalf("signing block %d (below startRange %d) unexpectedly cleared penalty: %v", largeEpoch, largeEpoch+1, common.ExtractAddressFromBytes(sw2.Penalties))
	}

	// Next gap block is 750 (600 + 150). Comeback startRange = 601.
	// Signing MergeSignRange block 615 (inside [601..749]) MUST clear the penalty.
	h.extend(3*largeEpoch, func(n uint64) blockOpts {
		if n != 2*largeEpoch+20 {
			return blockOpts{}
		}
		targetNum := uint64(2*largeEpoch + common.MergeSignRange) // 615
		targetHash := h.bc.GetHeaderByNumber(targetNum).Hash()
		return blockOpts{
			txs: func(*types.Header) []*types.Transaction {
				nonce := h.stateAtHead().GetNonce(penalized.addr)
				return []*types.Transaction{h.signingTx(penalized, nonce, targetNum, targetHash)}
			},
		}
	})
	sw3 := h.bc.GetHeaderByNumber(3 * largeEpoch)
	if pens := common.ExtractAddressFromBytes(sw3.Penalties); len(pens) != 0 {
		t.Fatalf("signing block 615 failed to clear penalty at epoch 3: %v", pens)
	}
}

// TestSubnetPreTIPSigningCacheParity verifies that when TIPSigning is not
// active, a reverted signing tx (ReceiptStatusFailed) does NOT clear a penalty
// on either the producer (warm cache) or a fresh replica (cold cache).
func TestSubnetPreTIPSigningCacheParity(t *testing.T) {
	cfg := subnetTestConfig(4)
	cfg.TIPSigningBlock = nil // pre-TIPSigning

	h := newSubnetHarnessWithConfig(t, cfg, []int64{50, 40, 30, 20, 10}, 4, func(g *core.Genesis) {
		g.Alloc[common.BlockSignersBinary] = types.Account{
			Balance: big.NewInt(0),
			// PUSH1 0x00; PUSH1 0x00; REVERT
			Code: []byte{0x60, 0x00, 0x60, 0x00, 0xfd},
		}
	})
	penalized := h.nodes[3]
	h.offline[penalized.addr] = true
	h.extend(testEpoch, nil)
	sw1 := h.bc.GetHeaderByNumber(testEpoch)
	if !slices.Equal(common.ExtractAddressFromBytes(sw1.Penalties), []common.Address{penalized.addr}) {
		t.Fatalf("epoch 1 penalties = %v, want [%s]", common.ExtractAddressFromBytes(sw1.Penalties), penalized.addr.Hex())
	}

	// Send a signing tx for block 15 at block 25 — the contract reverts it, so
	// before TIPSigning it MUST NOT clear the penalty!
	h.offline[penalized.addr] = false
	targetNum := uint64(common.MergeSignRange)
	targetHash := h.bc.GetHeaderByNumber(targetNum).Hash()
	h.extend(2*testEpoch, func(n uint64) blockOpts {
		if n != testEpoch+5 {
			return blockOpts{}
		}
		return blockOpts{
			txs: func(*types.Header) []*types.Transaction {
				nonce := h.stateAtHead().GetNonce(penalized.addr)
				return []*types.Transaction{h.signingTx(penalized, nonce, targetNum, targetHash)}
			},
		}
	})

	// Confirm the signing tx actually produced a FAILED receipt.
	txBlk := h.bc.GetBlockByNumber(testEpoch + 5)
	rcpts := h.bc.GetReceiptsByHash(txBlk.Hash())
	if len(rcpts) != 1 || rcpts[0].Status != types.ReceiptStatusFailed {
		t.Fatalf("expected failed receipt for pre-TIPSigning reverted signing tx, got %+v", rcpts)
	}
	sw2 := h.bc.GetHeaderByNumber(2 * testEpoch)
	if !slices.Equal(common.ExtractAddressFromBytes(sw2.Penalties), []common.Address{penalized.addr}) {
		t.Fatalf("reverted pre-TIPSigning tx unexpectedly cleared penalty: %v", common.ExtractAddressFromBytes(sw2.Penalties))
	}

	// Replay every block onto a fresh replica (cold signing-tx cache) and assert
	// identical head and epoch 2 switch header.
	replica := h.replica()
	for n := uint64(1); n <= h.head().NumberU64(); n++ {
		replica.insert(h.bc.GetBlockByNumber(n))
	}
	if replica.head().Hash() != h.head().Hash() {
		t.Fatalf("replica head = %s, want %s", replica.head().Hash(), h.head().Hash())
	}
}

// TestSubnetPreTIPSigningIgnoresUnfilteredCache checks that a reverted
// pre-TIPSigning signing tx keeps its sender penalized even when the signing-tx
// cache holds the unfiltered entry that RPC and reward readers store for the
// block, as it would after a restart or an eviction.
func TestSubnetPreTIPSigningIgnoresUnfilteredCache(t *testing.T) {
	cfg := subnetTestConfig(4)
	cfg.TIPSigningBlock = nil // pre-TIPSigning

	h := newSubnetHarnessWithConfig(t, cfg, []int64{50, 40, 30, 20, 10}, 4, func(g *core.Genesis) {
		g.Alloc[common.BlockSignersBinary] = types.Account{
			Balance: big.NewInt(0),
			// PUSH1 0x00; PUSH1 0x00; REVERT
			Code: []byte{0x60, 0x00, 0x60, 0x00, 0xfd},
		}
	})
	penalized := h.nodes[3]
	h.offline[penalized.addr] = true
	h.extend(testEpoch, nil)

	h.offline[penalized.addr] = false
	targetNum := uint64(common.MergeSignRange)
	targetHash := h.bc.GetHeaderByNumber(targetNum).Hash()
	txNum := uint64(testEpoch + 5)
	h.extend(txNum, func(n uint64) blockOpts {
		if n != txNum {
			return blockOpts{}
		}
		return blockOpts{
			txs: func(*types.Header) []*types.Transaction {
				nonce := h.stateAtHead().GetNonce(penalized.addr)
				return []*types.Transaction{h.signingTx(penalized, nonce, targetNum, targetHash)}
			},
		}
	})
	txBlk := h.bc.GetBlockByNumber(txNum)
	if rcpts := h.bc.GetReceiptsByHash(txBlk.Hash()); len(rcpts) != 1 || rcpts[0].Status != types.ReceiptStatusFailed {
		t.Fatalf("expected one failed receipt, got %+v", rcpts)
	}
	// Replace the receipt-filtered entry with the unfiltered one.
	if got := h.engine.CacheSigningTxs(txBlk.Hash(), txBlk.Transactions()); len(got) != 1 {
		t.Fatalf("unfiltered cache entry has %d signing txs, want 1", len(got))
	}

	h.extend(2*testEpoch, nil)
	sw2 := h.bc.GetHeaderByNumber(2 * testEpoch)
	if !slices.Equal(common.ExtractAddressFromBytes(sw2.Penalties), []common.Address{penalized.addr}) {
		t.Fatalf("reverted pre-TIPSigning tx cleared the penalty through the cache: %v", common.ExtractAddressFromBytes(sw2.Penalties))
	}
}
