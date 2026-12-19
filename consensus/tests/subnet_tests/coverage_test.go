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
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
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
