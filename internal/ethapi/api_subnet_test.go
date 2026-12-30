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
	"errors"
	"math/big"
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/internal/ethapi/override"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rpc"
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

type stubCheckpointBackend struct {
	Backend
	cfg     *params.ChainConfig
	engine  consensus.Engine
	headers map[uint64]*types.Header
}

func (b *stubCheckpointBackend) ChainConfig() *params.ChainConfig { return b.cfg }
func (b *stubCheckpointBackend) Engine() consensus.Engine         { return b.engine }
func (b *stubCheckpointBackend) HeaderByNumber(_ context.Context, num rpc.BlockNumber) (*types.Header, error) {
	return b.headers[uint64(num)], nil
}

type stubChainReader struct {
	consensus.ChainReader
	headers map[uint64]*types.Header
	byHash  map[common.Hash]*types.Header
}

func (r *stubChainReader) GetHeader(hash common.Hash, num uint64) *types.Header {
	if h, ok := r.byHash[hash]; ok {
		return h
	}
	return r.headers[num]
}
func (r *stubChainReader) GetHeaderByNumber(num uint64) *types.Header { return r.headers[num] }
func (r *stubChainReader) GetHeaderByHash(hash common.Hash) *types.Header {
	return r.byHash[hash]
}

// TestCheckpointPenalties verifies both the legacy non-subnet path (gathering
// penalties from the current and prior LimitPenaltyEpoch checkpoint headers)
// and the subnet path (engine type guard + snapshot error propagation).
func TestCheckpointPenalties(t *testing.T) {
	const epoch = uint64(20)
	a1 := common.HexToAddress("0x01")
	a2 := common.HexToAddress("0x02")
	a3 := common.HexToAddress("0x03")

	t.Run("legacy-gathers-last-limit-epochs", func(t *testing.T) {
		cfg := params.LocalnetChainConfig.Clone()
		cfg.XDPoS.Epoch = epoch
		cfg.XDPoS.IsSubnet = false

		// Build headers for epochs 0..6 (blocks 0, 20, 40, 60, 80, 100, 120).
		// Epoch 1 penalty a3 is 5 epochs behind epoch 6 (> LimitPenaltyEpoch=4)
		// and must be excluded; epoch 2 (a2) and epoch 6 (a1) must be included.
		hdrs := map[uint64]*types.Header{
			0:   {Number: big.NewInt(0)},
			20:  {Number: big.NewInt(20), Penalties: a3.Bytes()},
			40:  {Number: big.NewInt(40), Penalties: a2.Bytes()},
			60:  {Number: big.NewInt(60)},
			80:  {Number: big.NewInt(80)},
			100: {Number: big.NewInt(100)},
			120: {Number: big.NewInt(120), Penalties: a1.Bytes()},
		}
		api := NewBlockChainAPI(&stubCheckpointBackend{cfg: cfg, headers: hdrs}, nil)
		got, err := api.checkpointPenalties(context.Background(), hdrs[120])
		if err != nil {
			t.Fatalf("legacy checkpointPenalties error: %v", err)
		}
		want := []common.Address{a1, a2}
		if !slices.Equal(got, want) {
			t.Fatalf("legacy penalties = %v, want %v", got, want)
		}
	})

	t.Run("subnet-missing-engine-errors", func(t *testing.T) {
		cfg := params.LocalnetChainConfig.Clone()
		cfg.XDPoS.IsSubnet = true
		api := NewBlockChainAPI(&stubCheckpointBackend{cfg: cfg, engine: nil}, nil)
		if _, err := api.checkpointPenalties(context.Background(), &types.Header{Number: big.NewInt(20), Subnet: true}); err == nil {
			t.Fatal("expected error when consensus engine is not XDPoS")
		}
	})

	t.Run("subnet-propagates-missing-snapshot-error", func(t *testing.T) {
		cfg := params.LocalnetChainConfig.Clone()
		cfg.XDPoS.Epoch = epoch
		cfg.XDPoS.Gap = 10
		cfg.XDPoS.IsSubnet = true
		cfg.EIP1559Block = nil
		cfg.Gas2500xBlock = nil
		cfg.CancunBlock = nil
		cfg.PragueBlock = nil
		cfg.OsakaBlock = nil
		cfg.AmsterdamBlock = nil
		cfg.TIPFixedRewardBlock = nil
		cfg.TIPProportionalRewardBlock = nil
		cfg.TIPEpochHalvingBlock = nil
		cfg.TIPUpgradePenaltyBlock = nil
		cfg.TIPValidatorOrderBlock = big.NewInt(0)
		cfg.XDPoS.V2.SwitchBlock = big.NewInt(0)
		cfg.XDPoS.V2.AllConfigs = map[uint64]*params.V2Config{0: cfg.XDPoS.V2.Config(0)}
		cfg.XDPoS.V2.BuildConfigIndex()

		db := rawdb.NewMemoryDatabase()
		engine, err := XDPoS.New(cfg, db)
		if err != nil {
			t.Fatalf("XDPoS.New: %v", err)
		}
		defer engine.Close()
		// Build a 21-block linear header chain with NO stored gap snapshot at block 10.
		hdrs := make(map[uint64]*types.Header)
		byHash := make(map[common.Hash]*types.Header)
		var prev common.Hash
		for n := uint64(0); n <= epoch; n++ {
			h := &types.Header{
				ParentHash: prev,
				Number:     new(big.Int).SetUint64(n),
				Difficulty: big.NewInt(1),
				Subnet:     true,
			}
			if n == epoch {
				extra, err := (&types.ExtraFields_v2{
					Round: types.Round(epoch),
					QuorumCert: &types.QuorumCert{
						ProposedBlockInfo: &types.BlockInfo{
							Hash:   prev,
							Round:  types.Round(epoch - 1),
							Number: big.NewInt(int64(epoch - 1)),
						},
					},
				}).EncodeToBytes()
				if err != nil {
					t.Fatalf("encode v2 extra: %v", err)
				}
				h.Extra = extra
				h.Validators = types.PackAddresses([]common.Address{a1})
			}
			hdrs[n] = h
			byHash[h.Hash()] = h
			prev = h.Hash()
		}
		api := NewBlockChainAPI(
			&stubCheckpointBackend{cfg: cfg, engine: engine, headers: hdrs},
			&stubChainReader{headers: hdrs, byHash: byHash},
		)
		if _, err := api.checkpointPenalties(t.Context(), hdrs[epoch]); !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
			t.Fatalf("subnet checkpointPenalties error = %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
		}
	})
}

func TestGetCheckpointFromEpochSubnetOverflow(t *testing.T) {
	cfg := params.LocalnetChainConfig.Clone()
	cfg.XDPoS.Epoch = 20
	cfg.XDPoS.IsSubnet = true
	api := NewBlockChainAPI(&stubCheckpointBackend{cfg: cfg}, nil)

	if blk, ep, err := api.GetCheckpointFromEpoch(context.Background(), rpc.EpochNumber(0)); err != nil || blk != 0 || ep != 0 {
		t.Fatalf("epoch 0 = (%d, %d, %v), want (0, 0, nil)", blk, ep, err)
	}
	if blk, ep, err := api.GetCheckpointFromEpoch(context.Background(), rpc.EpochNumber(3)); err != nil || blk != 60 || ep != 3 {
		t.Fatalf("epoch 3 = (%d, %d, %v), want (60, 3, nil)", blk, ep, err)
	}
	if _, _, err := api.GetCheckpointFromEpoch(context.Background(), rpc.EpochNumber(0x4000000000000000)); err == nil {
		t.Fatal("expected overflowing subnet epoch to be rejected")
	}
}
