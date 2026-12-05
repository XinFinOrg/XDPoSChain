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
	"encoding/json"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/internal/ethapi/override"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// Subnet headers report their address fields as address lists, empty ones as
// [], and add nextValidators; legacy headers keep the packed hex form.
func TestRPCMarshalSubnetHeader(t *testing.T) {
	a, b := common.HexToAddress("0x01"), common.HexToAddress("0x02")
	header := &types.Header{
		Number:         big.NewInt(451),
		Difficulty:     big.NewInt(1),
		NextValidators: types.PackAddresses([]common.Address{a, b}),
		Penalties:      types.PackAddresses([]common.Address{b}),
		Subnet:         true,
	}
	fields := RPCMarshalHeader(header)
	blob, err := json.Marshal(map[string]interface{}{
		"validators":     fields["validators"],
		"nextValidators": fields["nextValidators"],
		"penalties":      fields["penalties"],
	})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Validators     []common.Address `json:"validators"`
		NextValidators []common.Address `json:"nextValidators"`
		Penalties      []common.Address `json:"penalties"`
	}
	if err := json.Unmarshal(blob, &got); err != nil {
		t.Fatalf("subnet fields are not address lists: %s: %v", blob, err)
	}
	if got.Validators == nil || len(got.Validators) != 0 || len(got.NextValidators) != 2 || got.NextValidators[1] != b || len(got.Penalties) != 1 || got.Penalties[0] != b {
		t.Fatalf("unexpected subnet fields %s", blob)
	}
	if fields["hash"] != header.Hash() {
		t.Fatal("hash is not the subnet header hash")
	}

	header.Subnet = false
	legacy := RPCMarshalHeader(header)
	if _, ok := legacy["nextValidators"]; ok {
		t.Fatal("legacy header reports nextValidators")
	}
	if _, ok := legacy["penalties"].(hexutil.Bytes); !ok {
		t.Fatalf("legacy penalties are not packed bytes: %T", legacy["penalties"])
	}
}

// TestRPCMarshalSubnetHeaderRoundTripsThroughHeaderJSON verifies that the JSON
// produced by RPCMarshalHeader decodes cleanly into types.Header (as ethclient
// does for BlockByNumber/HeaderByNumber), restoring Subnet=true and matching Hash().
func TestRPCMarshalSubnetHeaderRoundTripsThroughHeaderJSON(t *testing.T) {
	a, b := common.HexToAddress("0x01"), common.HexToAddress("0x02")
	for _, tc := range []struct {
		name   string
		header *types.Header
	}{
		{
			name: "ordinary-empty",
			header: &types.Header{
				Number:     big.NewInt(452),
				Difficulty: big.NewInt(1),
				GasLimit:   420000000,
				Extra:      []byte{0x02},
				Validator:  []byte{0xab},
				Subnet:     true,
			},
		},
		{
			name: "gap-plus-one",
			header: &types.Header{
				Number:         big.NewInt(451),
				Difficulty:     big.NewInt(1),
				GasLimit:       420000000,
				Extra:          []byte{0x02},
				Validator:      []byte{0xab},
				NextValidators: types.PackAddresses([]common.Address{a, b}),
				Penalties:      types.PackAddresses([]common.Address{b}),
				Subnet:         true,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			blob, err := json.Marshal(RPCMarshalHeader(tc.header))
			if err != nil {
				t.Fatalf("marshal RPC header: %v", err)
			}
			var dec types.Header
			if err := json.Unmarshal(blob, &dec); err != nil {
				t.Fatalf("unmarshal into types.Header failed: %v\njson=%s", err, blob)
			}
			if !dec.Subnet {
				t.Fatal("decoded header lost Subnet=true")
			}
			if dec.Hash() != tc.header.Hash() {
				t.Fatalf("decoded hash = %s, want %s", dec.Hash().Hex(), tc.header.Hash().Hex())
			}
		})
	}
}

// TestSimulateRejectsBaseFeeOverrideOnSubnet verifies eth_simulateV1 rejects
// BaseFeePerGas overrides (including zero) on subnet chains before building
// subnet headers whose RLP encoder rejects non-nil BaseFee.
func TestSimulateRejectsBaseFeeOverrideOnSubnet(t *testing.T) {
	cfg := params.LocalnetChainConfig.Clone()
	cfg.XDPoS.IsSubnet = true
	sim := &simulator{
		chainConfig: cfg,
		base: &types.Header{
			Number:     big.NewInt(10),
			Difficulty: big.NewInt(1),
			GasLimit:   420000000,
			Subnet:     true,
		},
	}
	num := hexutil.Big(*big.NewInt(11))
	zeroFee := hexutil.Big(*big.NewInt(0))
	if _, err := sim.makeHeaders([]simBlock{{
		BlockOverrides: &override.BlockOverrides{
			Number:        &num,
			BaseFeePerGas: &zeroFee,
		},
	}}); err == nil {
		t.Fatal("expected subnet simulate with BaseFeePerGas=0 to be rejected")
	}

	hdrs, err := sim.makeHeaders([]simBlock{{
		BlockOverrides: &override.BlockOverrides{
			Number: &num,
		},
	}})
	if err != nil {
		t.Fatalf("expected subnet simulate without BaseFeePerGas to succeed: %v", err)
	}
	if len(hdrs) != 1 || !hdrs[0].Subnet || hdrs[0].BaseFee != nil {
		t.Fatalf("unexpected simulated subnet header: %+v", hdrs)
	}
}
