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
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethclient"
	"github.com/XinFinOrg/XDPoSChain/rpc"
)

// TestSubnetEthClientIntegration verifies that Go ethclient works natively
// against a unified modern-EVM subnet: HeaderByNumber, BlockByNumber,
// BlockByHash, and SubscribeNewHead (newHeads) all decode standard mainnet
// headers with non-nil BaseFee, Validators, and Penalties, and compute the
// exact same block hash as the chain.
func TestSubnetEthClientIntegration(t *testing.T) {
	dir, h, _, _ := newDiskSubnetFixture(t)
	stack, backend := openEthNode(t, dir, h.genesis)
	if err := stack.Start(); err != nil {
		t.Fatalf("stack.Start: %v", err)
	}

	rpcClient := stack.Attach()
	defer rpcClient.Close()
	client := ethclient.NewClient(rpcClient)
	ctx := t.Context()

	// Check genesis, regular, gap, and penalized epoch-switch blocks.
	for _, num := range []uint64{0, 1, testEpoch - testGap, testEpoch, 2*testEpoch - testGap, 2 * testEpoch} {
		wantBlk := backend.BlockChain().GetBlockByNumber(num)
		if wantBlk == nil {
			t.Fatalf("missing block %d on backend", num)
		}

		gotHdr, err := client.HeaderByNumber(ctx, new(big.Int).SetUint64(num))
		if err != nil {
			t.Fatalf("HeaderByNumber(%d): %v", num, err)
		}
		if gotHdr.Hash() != wantBlk.Hash() {
			t.Fatalf("block %d HeaderByNumber hash = %s, want %s", num, gotHdr.Hash(), wantBlk.Hash())
		}
		if gotHdr.BaseFee == nil || gotHdr.BaseFee.Cmp(wantBlk.BaseFee()) != 0 {
			t.Fatalf("block %d BaseFee = %v, want %v", num, gotHdr.BaseFee, wantBlk.BaseFee())
		}

		gotBlk, err := client.BlockByNumber(ctx, new(big.Int).SetUint64(num))
		if err != nil {
			t.Fatalf("BlockByNumber(%d): %v", num, err)
		}
		if gotBlk.Hash() != wantBlk.Hash() {
			t.Fatalf("block %d BlockByNumber hash = %s, want %s", num, gotBlk.Hash(), wantBlk.Hash())
		}

		gotByHash, err := client.BlockByHash(ctx, wantBlk.Hash())
		if err != nil {
			t.Fatalf("BlockByHash(%d): %v", num, err)
		}
		if gotByHash.Hash() != wantBlk.Hash() {
			t.Fatalf("block %d BlockByHash hash = %s, want %s", num, gotByHash.Hash(), wantBlk.Hash())
		}
	}

	// Verify penalized epoch switch (block 40) carries the expected penalties via ethclient.
	sw2, err := client.HeaderByNumber(ctx, big.NewInt(2*testEpoch))
	if err != nil {
		t.Fatalf("HeaderByNumber(2*testEpoch): %v", err)
	}
	wantOffline := h.nodes[1].addr
	if gotPens := common.ExtractAddressFromBytes(sw2.Penalties); !slices.Equal(gotPens, []common.Address{wantOffline}) {
		t.Fatalf("ethclient epoch 2 Penalties = %v, want [%s]", gotPens, wantOffline.Hex())
	}

	// Verify SubscribeNewHead (newHeads) emits headers that decode with exact Hash() & BaseFee.
	headCh := make(chan *types.Header, 8)
	sub, err := client.SubscribeNewHead(ctx, headCh)
	if err != nil {
		t.Fatalf("SubscribeNewHead: %v", err)
	}
	defer sub.Unsubscribe()

	// Insert one more block onto the live backend and verify newHeads delivers it.
	nextBlk := h.buildBlock(h.head(), blockOpts{})
	if _, err := backend.BlockChain().InsertChain(types.Blocks{nextBlk}); err != nil {
		t.Fatalf("insert live block: %v", err)
	}

	select {
	case recv := <-headCh:
		if recv.Hash() != nextBlk.Hash() {
			t.Fatalf("newHeads hash = %s, want %s", recv.Hash(), nextBlk.Hash())
		}
		if recv.BaseFee == nil || recv.BaseFee.Cmp(nextBlk.BaseFee()) != 0 {
			t.Fatalf("newHeads BaseFee = %v, want %v", recv.BaseFee, nextBlk.BaseFee())
		}
	case err := <-sub.Err():
		t.Fatalf("newHeads subscription error: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for newHeads event")
	}

	// Also verify XDPoS_networkInformation via raw RPC returns NetworkName & Denom.
	var netInfo struct {
		NetworkName string `json:"NetworkName"`
		Denom       string `json:"Denom"`
	}
	if err := rpcClient.CallContext(ctx, &netInfo, "XDPoS_networkInformation"); err != nil {
		t.Fatalf("XDPoS_networkInformation: %v", err)
	}
	if netInfo.NetworkName != "unified-test-subnet" || netInfo.Denom != "USUB" {
		t.Fatalf("XDPoS_networkInformation = %+v, want (unified-test-subnet, USUB)", netInfo)
	}
	_ = rpc.LatestBlockNumber
}
