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

package ethapi

import (
	"context"
	"encoding/json"
	"math"
	"math/big"
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rpc"
)

func packTestAddresses(addrs ...common.Address) []byte {
	out := make([]byte, 0, len(addrs)*common.AddressLength)
	for _, a := range addrs {
		out = append(out, a[:]...)
	}
	return out
}

// TestRPCMarshalUnifiedSubnetHeader verifies that unified subnets use the
// standard mainnet RPC header schema (hex strings for validators/penalties,
// baseFeePerGas when EIP-1559 is active, no nextValidators) and round-trip
// cleanly through types.Header.UnmarshalJSON with an identical Hash().
func TestRPCMarshalUnifiedSubnetHeader(t *testing.T) {
	a, b := common.HexToAddress("0x01"), common.HexToAddress("0x02")
	header := &types.Header{
		Number:     big.NewInt(900),
		Difficulty: big.NewInt(1),
		GasLimit:   420_000_000,
		Extra:      []byte{0x02},
		Validators: packTestAddresses(a),
		Validator:  []byte{0xab},
		Penalties:  packTestAddresses(b),
		BaseFee:    big.NewInt(12_500_000_000),
	}
	fields := RPCMarshalHeader(header)
	if _, ok := fields["nextValidators"]; ok {
		t.Fatal("unified header must not emit nextValidators")
	}
	if _, ok := fields["validators"].(hexutil.Bytes); !ok {
		t.Fatalf("validators = %T, want hexutil.Bytes", fields["validators"])
	}
	if _, ok := fields["penalties"].(hexutil.Bytes); !ok {
		t.Fatalf("penalties = %T, want hexutil.Bytes", fields["penalties"])
	}
	if _, ok := fields["baseFeePerGas"].(*hexutil.Big); !ok {
		t.Fatalf("baseFeePerGas = %T, want *hexutil.Big", fields["baseFeePerGas"])
	}
	if fields["hash"] != header.Hash() {
		t.Fatalf("RPC hash = %v, want %s", fields["hash"], header.Hash())
	}

	blob, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("marshal RPC header: %v", err)
	}
	var decoded types.Header
	if err := json.Unmarshal(blob, &decoded); err != nil {
		t.Fatalf("unmarshal RPC header into types.Header: %v", err)
	}
	if decoded.Hash() != header.Hash() {
		t.Fatalf("JSON round-trip hash = %s, want %s", decoded.Hash(), header.Hash())
	}
	if decoded.BaseFee == nil || decoded.BaseFee.Cmp(header.BaseFee) != 0 {
		t.Fatalf("JSON round-trip BaseFee = %v, want %v", decoded.BaseFee, header.BaseFee)
	}
}

type subnetMockBackend struct {
	Backend
	cfg     *params.ChainConfig
	engine  consensus.Engine
	headers map[uint64]*types.Header
}

func (b *subnetMockBackend) ChainConfig() *params.ChainConfig { return b.cfg }
func (b *subnetMockBackend) Engine() consensus.Engine         { return b.engine }
func (b *subnetMockBackend) HeaderByNumber(_ context.Context, number rpc.BlockNumber) (*types.Header, error) {
	return b.headers[uint64(number)], nil
}

// TestCheckpointPenalties verifies that on a unified subnet, checkpointPenalties
// returns only the target epoch switch header's Penalties (no 5-epoch walk),
// whereas non-subnet chains still aggregate the last LimitPenaltyEpoch headers.
func TestCheckpointPenalties(t *testing.T) {
	oldPen := common.HexToAddress("0x11")
	curPen := common.HexToAddress("0x22")

	cfg := params.LocalnetChainConfig.Clone()
	cfg.TIPFixedRewardBlock = nil
	cfg.TIPProportionalRewardBlock = nil
	cfg.TIPEpochHalvingBlock = nil
	cfg.TIPNoHalvingMNRewardBlock = big.NewInt(0)
	cfg.TIPValidatorOrderBlock = big.NewInt(0)
	cfg.XDPoS.Epoch = 10
	cfg.XDPoS.Gap = 5
	cfg.XDPoS.IsSubnet = true
	cfg.XDPoS.V2.SwitchBlock = big.NewInt(0)

	engine, err := XDPoS.New(cfg, rawdb.NewMemoryDatabase())
	if err != nil {
		t.Fatal(err)
	}
	headers := map[uint64]*types.Header{
		10: {Number: big.NewInt(10), Penalties: packTestAddresses(oldPen)},
		20: {Number: big.NewInt(20), Penalties: packTestAddresses(curPen)},
	}
	b := &subnetMockBackend{cfg: cfg, engine: engine, headers: headers}
	api := &BlockChainAPI{b: b}

	gotSubnet := api.checkpointPenalties(t.Context(), headers[20])
	if !slices.Equal(gotSubnet, []common.Address{curPen}) {
		t.Fatalf("subnet checkpointPenalties = %v, want [%s]", gotSubnet, curPen.Hex())
	}

	// Non-subnet chain aggregates across LimitPenaltyEpoch epochs.
	cfg.XDPoS.IsSubnet = false
	gotMainnet := api.checkpointPenalties(t.Context(), headers[20])
	if !slices.Contains(gotMainnet, curPen) || !slices.Contains(gotMainnet, oldPen) {
		t.Fatalf("mainnet checkpointPenalties = %v, want both %s and %s", gotMainnet, curPen.Hex(), oldPen.Hex())
	}
}

// TestGetCheckpointFromEpochSubnet verifies 0-based epoch indexing and int64
// overflow protection on subnets.
func TestGetCheckpointFromEpochSubnet(t *testing.T) {
	cfg := params.LocalnetChainConfig.Clone()
	cfg.TIPFixedRewardBlock = nil
	cfg.TIPProportionalRewardBlock = nil
	cfg.TIPEpochHalvingBlock = nil
	cfg.TIPNoHalvingMNRewardBlock = big.NewInt(0)
	cfg.TIPValidatorOrderBlock = big.NewInt(0)
	cfg.XDPoS.Epoch = 900
	cfg.XDPoS.Gap = 450
	cfg.XDPoS.IsSubnet = true
	cfg.XDPoS.V2.SwitchBlock = big.NewInt(0)

	api := &BlockChainAPI{b: &subnetMockBackend{cfg: cfg}}

	for _, tc := range []struct {
		epoch rpc.EpochNumber
		want  rpc.BlockNumber
	}{
		{0, 0},
		{1, 900},
		{2, 1800},
	} {
		got, gotEpoch, err := api.GetCheckpointFromEpoch(t.Context(), tc.epoch)
		if err != nil {
			t.Fatalf("epoch %d: unexpected error %v", tc.epoch, err)
		}
		if got != tc.want || gotEpoch != tc.epoch {
			t.Fatalf("epoch %d: got (%d, %d), want (%d, %d)", tc.epoch, got, gotEpoch, tc.want, tc.epoch)
		}
	}

	overflowEpoch := rpc.EpochNumber(math.MaxInt64/900 + 1)
	if _, _, err := api.GetCheckpointFromEpoch(t.Context(), overflowEpoch); err == nil {
		t.Fatalf("expected overflow error for epoch %d", overflowEpoch)
	}
}
