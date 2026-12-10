// Copyright 2024 The go-ethereum Authors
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

package ethapi

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/internal/ethapi/override"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/require"
)

func TestSimulateSanitizeBlockOrder(t *testing.T) {
	type result struct {
		number    uint64
		timestamp uint64
	}
	for i, tc := range []struct {
		baseNumber    int
		baseTimestamp uint64
		blocks        []simBlock
		expected      []result
		err           string
	}{
		{
			baseNumber:    10,
			baseTimestamp: 50,
			blocks:        []simBlock{{}, {}, {}},
			expected:      []result{{number: 11, timestamp: 51}, {number: 12, timestamp: 52}, {number: 13, timestamp: 53}},
		},
		{
			baseNumber:    10,
			baseTimestamp: 50,
			blocks:        []simBlock{{BlockOverrides: &override.BlockOverrides{Number: newInt(13), Time: newUint64(70)}}, {}},
			expected:      []result{{number: 11, timestamp: 51}, {number: 12, timestamp: 52}, {number: 13, timestamp: 70}, {number: 14, timestamp: 71}},
		},
		{
			baseNumber:    10,
			baseTimestamp: 50,
			blocks:        []simBlock{{BlockOverrides: &override.BlockOverrides{Number: newInt(11)}}, {BlockOverrides: &override.BlockOverrides{Number: newInt(14)}}, {}},
			expected:      []result{{number: 11, timestamp: 51}, {number: 12, timestamp: 52}, {number: 13, timestamp: 53}, {number: 14, timestamp: 54}, {number: 15, timestamp: 55}},
		},
		{
			baseNumber:    10,
			baseTimestamp: 50,
			blocks:        []simBlock{{BlockOverrides: &override.BlockOverrides{Number: newInt(13)}}, {BlockOverrides: &override.BlockOverrides{Number: newInt(12)}}},
			err:           "block numbers must be in order: 12 <= 13",
		},
		{
			baseNumber:    10,
			baseTimestamp: 50,
			blocks:        []simBlock{{BlockOverrides: &override.BlockOverrides{Number: newInt(13), Time: newUint64(52)}}},
			err:           "block timestamps must be in order: 52 <= 52",
		},
		{
			baseNumber:    10,
			baseTimestamp: 50,
			blocks:        []simBlock{{BlockOverrides: &override.BlockOverrides{Number: newInt(11), Time: newUint64(60)}}, {BlockOverrides: &override.BlockOverrides{Number: newInt(12), Time: newUint64(55)}}},
			err:           "block timestamps must be in order: 55 <= 60",
		},
		{
			baseNumber:    10,
			baseTimestamp: 50,
			blocks:        []simBlock{{BlockOverrides: &override.BlockOverrides{Number: newInt(11), Time: newUint64(60)}}, {BlockOverrides: &override.BlockOverrides{Number: newInt(13), Time: newUint64(61)}}},
			err:           "block timestamps must be in order: 61 <= 61",
		},
	} {
		sim := &simulator{base: &types.Header{Number: big.NewInt(int64(tc.baseNumber)), Time: tc.baseTimestamp}}
		res, err := sim.sanitizeChain(tc.blocks)
		if err != nil {
			if err.Error() == tc.err {
				continue
			} else {
				t.Fatalf("testcase %d: error mismatch. Want '%s', have '%s'", i, tc.err, err.Error())
			}
		}
		if tc.err != "" {
			t.Fatalf("testcase %d: expected err", i)
		}
		if len(res) != len(tc.expected) {
			t.Errorf("testcase %d: mismatch number of blocks. Want %d, have %d", i, len(tc.expected), len(res))
		}
		for bi, b := range res {
			if b.BlockOverrides == nil {
				t.Fatalf("testcase %d: block overrides nil", i)
			}
			if b.BlockOverrides.Number == nil {
				t.Fatalf("testcase %d: block number not set", i)
			}
			if b.BlockOverrides.Time == nil {
				t.Fatalf("testcase %d: block time not set", i)
			}
			if uint64(*b.BlockOverrides.Time) != tc.expected[bi].timestamp {
				t.Errorf("testcase %d: block timestamp mismatch. Want %d, have %d", i, tc.expected[bi].timestamp, uint64(*b.BlockOverrides.Time))
			}
			have := b.BlockOverrides.Number.ToInt().Uint64()
			if have != tc.expected[bi].number {
				t.Errorf("testcase %d: block number mismatch. Want %d, have %d", i, tc.expected[bi].number, have)
			}
		}
	}
}

func newInt(n int64) *hexutil.Big {
	return (*hexutil.Big)(big.NewInt(n))
}

func newUint64(v uint64) *hexutil.Uint64 {
	rpcUint64 := hexutil.Uint64(v)
	return &rpcUint64
}

// TestSanitizeCallClampsToGasBudget checks that a call cannot ask for more gas
// than the request wide RPC gas cap still allows: the call gas is clamped to
// the remaining budget before execution, so the EVM never runs past the cap.
func TestSanitizeCallClampsToGasBudget(t *testing.T) {
	var (
		from  = common.HexToAddress("0x00000000000000000000000000000000000000aa")
		to    = common.HexToAddress("0x00000000000000000000000000000000000000bb")
		nonce = hexutil.Uint64(0)
	)
	// The block pool is larger than every budget below, so only the cross-block
	// budget can be the binding limit.
	gp := core.NewGasPool(30_000_000)
	header := &types.Header{Number: big.NewInt(1), GasLimit: 30_000_000, BaseFee: big.NewInt(0)}
	for _, tc := range []struct {
		name   string
		budget *gasBudget
		gas    *hexutil.Uint64
		want   uint64
	}{
		{name: "omitted gas defaults to the budget", budget: newGasBudget(21_000), want: 21_000},
		{name: "explicit gas above the budget is clamped", budget: newGasBudget(21_000), gas: newUint64(100_000), want: 21_000},
		{name: "exhausted budget clamps to zero", budget: &gasBudget{}, gas: newUint64(21_000), want: 0},
		{name: "explicit gas below the budget is kept", budget: newGasBudget(50_000), gas: newUint64(21_000), want: 21_000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sim := &simulator{budget: tc.budget, chainConfig: &params.ChainConfig{ChainID: big.NewInt(1338)}}
			call := TransactionArgs{From: &from, To: &to, Nonce: &nonce, Gas: tc.gas}
			require.NoError(t, sim.sanitizeCall(&call, nil, header, gp))
			require.Equal(t, tc.want, uint64(*call.Gas))
		})
	}
}

// TestSanitizeCallDefaultsToStateHeadroom checks that under Amsterdam an
// omitted gas defaults to the smaller of the regular and state headroom: a
// call reserving only the regular headroom would be rejected by buyGas once
// the state dimension is tighter.
func TestSanitizeCallDefaultsToStateHeadroom(t *testing.T) {
	var (
		from  = common.HexToAddress("0x00000000000000000000000000000000000000aa")
		to    = common.HexToAddress("0x00000000000000000000000000000000000000bb")
		nonce = hexutil.Uint64(0)
	)
	gp := core.NewGasPool(30_000_000)
	require.NoError(t, gp.ChargeGasAmsterdam(1_000_000, 20_000_000, 0))

	sim := &simulator{
		budget:      newGasBudget(30_000_000),
		chainConfig: &params.ChainConfig{ChainID: big.NewInt(1338), AmsterdamBlock: big.NewInt(0)},
	}
	header := &types.Header{Number: big.NewInt(1), GasLimit: 30_000_000, BaseFee: big.NewInt(0)}
	call := TransactionArgs{From: &from, To: &to, Nonce: &nonce}
	require.NoError(t, sim.sanitizeCall(&call, nil, header, gp))
	require.Equal(t, uint64(10_000_000), uint64(*call.Gas))
}
