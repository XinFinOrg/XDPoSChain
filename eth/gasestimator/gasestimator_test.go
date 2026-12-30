// Copyright 2026 The go-ethereum Authors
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

package gasestimator

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

type testChainContext struct {
	engine consensus.Engine
}

func (c *testChainContext) Engine() consensus.Engine {
	return c.engine
}

func (c *testChainContext) GetHeader(common.Hash, uint64) *types.Header {
	return nil
}

func TestEstimateCapsHiAtMaxTxGasOnOsaka(t *testing.T) {
	t.Parallel()

	from := common.HexToAddress("0x1001")
	to := common.HexToAddress("0x1002")

	// Amsterdam replaces the EIP-7825 cap with the EIP-8037 total cap, so pin
	// the Osaka-only rules this test is about.
	osaka := params.MergedTestChainConfig.Clone()
	osaka.AmsterdamBlock = nil

	genesis := &core.Genesis{
		Config: osaka,
		Alloc: types.GenesisAlloc{
			from: {Balance: big.NewInt(params.Ether)},
		},
	}
	db := rawdb.NewMemoryDatabase()
	block := genesis.MustCommit(db)

	stateDB, err := state.New(block.Root(), state.NewDatabase(db))
	if err != nil {
		t.Fatalf("failed to create state db: %v", err)
	}

	header := types.CopyHeader(block.Header())
	header.GasLimit = params.MaxTxGas + 100000

	opts := &Options{
		Config: osaka,
		Chain:  &testChainContext{engine: ethash.NewFaker()},
		Header: header,
		State:  stateDB,
	}
	msg := &core.Message{
		From:                  from,
		To:                    &to,
		Nonce:                 0,
		Value:                 new(big.Int),
		GasLimit:              header.GasLimit,
		GasPrice:              new(big.Int),
		GasFeeCap:             new(big.Int),
		GasTipCap:             new(big.Int),
		SkipNonceChecks:       false,
		SkipTransactionChecks: false,
	}

	estimate, _, err := Estimate(context.Background(), msg, opts, 0)
	if err != nil {
		t.Fatalf("estimate should not fail when hi is capped at maxTxGas: %v", err)
	}
	if estimate > params.MaxTxGas {
		t.Fatalf("estimate exceeds maxTxGas: got %d, max %d", estimate, params.MaxTxGas)
	}
}

// TestEstimateHonoursBaseGasCap checks that the caller's gas cap is measured
// against the transaction base of the active fork: on Amsterdam a 14,000 cap is
// above the EIP-2780 base and therefore honoured, so a call needing 15,000 fails
// instead of being re-estimated against the header limit; before Amsterdam the
// same cap is below the flat 21,000 and raised to the header limit.
func TestEstimateHonoursBaseGasCap(t *testing.T) {
	t.Parallel()

	from := common.HexToAddress("0x1001")
	to := common.HexToAddress("0x1002")

	preAmsterdam := params.MergedTestChainConfig.Clone()
	preAmsterdam.AmsterdamBlock = nil

	for _, tt := range []struct {
		name    string
		config  *params.ChainConfig
		wantErr string
	}{
		{"amsterdam", params.MergedTestChainConfig, "gas required exceeds allowance (14000)"},
		{"pre-amsterdam", preAmsterdam, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			genesis := &core.Genesis{
				Config: tt.config,
				Alloc:  types.GenesisAlloc{from: {Balance: big.NewInt(params.Ether)}},
			}
			db := rawdb.NewMemoryDatabase()
			block := genesis.MustCommit(db)

			stateDB, err := state.New(block.Root(), state.NewDatabase(db))
			if err != nil {
				t.Fatalf("failed to create state db: %v", err)
			}
			header := types.CopyHeader(block.Header())
			header.GasLimit = 8_000_000

			opts := &Options{
				Config: tt.config,
				Chain:  &testChainContext{engine: ethash.NewFaker()},
				Header: header,
				State:  stateDB,
			}
			msg := &core.Message{
				From:      from,
				To:        &to,
				Value:     new(big.Int),
				GasLimit:  14_000,
				GasPrice:  new(big.Int),
				GasFeeCap: new(big.Int),
				GasTipCap: new(big.Int),
			}
			estimate, _, err := Estimate(context.Background(), msg, opts, 0)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if estimate != params.TxGas {
				t.Fatalf("estimate = %d, want %d", estimate, params.TxGas)
			}
		})
	}
}

// TestEstimateGasCapAcrossAmsterdam checks that Amsterdam lifts the EIP-7825
// cap on the initial high bound. The loop contract below never halts, so the
// error reports the bound the estimator started from: the EIP-7825 cap before
// Amsterdam, the caller's own gas limit after it.
func TestEstimateGasCapAcrossAmsterdam(t *testing.T) {
	t.Parallel()

	var (
		from = common.HexToAddress("0x1001")
		to   = common.HexToAddress("0x1002")
		loop = []byte{0x5b, 0x60, 0x00, 0x56} // JUMPDEST PUSH1 0x00 JUMP
		gas  = params.MaxTxGas + 100000
	)
	osaka := params.MergedTestChainConfig.Clone()
	osaka.AmsterdamBlock = nil
	amsterdam := params.MergedTestChainConfig.Clone()

	for _, tt := range []struct {
		name   string
		config *params.ChainConfig
		want   string
	}{
		{"osaka", osaka, fmt.Sprintf("gas required exceeds allowance (%d)", params.MaxTxGas)},
		{"amsterdam", amsterdam, fmt.Sprintf("gas required exceeds allowance (%d)", gas)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			genesis := &core.Genesis{
				Config: tt.config,
				Alloc: types.GenesisAlloc{
					from: {Balance: big.NewInt(params.Ether)},
					to:   {Code: loop},
				},
			}
			db := rawdb.NewMemoryDatabase()
			block := genesis.MustCommit(db)

			stateDB, err := state.New(block.Root(), state.NewDatabase(db))
			if err != nil {
				t.Fatalf("failed to create state db: %v", err)
			}
			header := types.CopyHeader(block.Header())
			header.GasLimit = gas

			msg := &core.Message{
				From:      from,
				To:        &to,
				GasLimit:  gas,
				GasPrice:  new(big.Int),
				GasFeeCap: new(big.Int),
				GasTipCap: new(big.Int),
				Value:     new(big.Int),
			}
			opts := &Options{
				Config: tt.config,
				Chain:  &testChainContext{engine: ethash.NewFaker()},
				Header: header,
				State:  stateDB,
			}
			_, _, err = Estimate(context.Background(), msg, opts, 0)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

// TestEstimateAboveTotalCap checks that a gas limit above the EIP-8037 total cap
// is still estimated when the transaction checks are skipped, as eth_estimateGas
// does, while the same limit is rejected when the checks run. Amsterdam must not
// clamp the initial high bound to the total cap, otherwise the checks-enabled
// case would silently succeed.
func TestEstimateAboveTotalCap(t *testing.T) {
	t.Parallel()

	var (
		from = common.HexToAddress("0x1001")
		to   = common.HexToAddress("0x1002")
		gas  = params.MaxTxTotalGas + 1
	)
	amsterdam := params.MergedTestChainConfig.Clone()

	for _, tt := range []struct {
		name    string
		skip    bool
		wantErr bool
	}{
		{"checks-skipped", true, false},
		{"checks-enabled", false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			genesis := &core.Genesis{
				Config: amsterdam,
				Alloc:  types.GenesisAlloc{from: {Balance: big.NewInt(params.Ether)}},
			}
			db := rawdb.NewMemoryDatabase()
			block := genesis.MustCommit(db)

			stateDB, err := state.New(block.Root(), state.NewDatabase(db))
			if err != nil {
				t.Fatalf("failed to create state db: %v", err)
			}
			header := types.CopyHeader(block.Header())
			header.GasLimit = 8_000_000

			msg := &core.Message{
				From:                  from,
				To:                    &to,
				GasLimit:              gas,
				GasPrice:              new(big.Int),
				GasFeeCap:             new(big.Int),
				GasTipCap:             new(big.Int),
				Value:                 new(big.Int),
				SkipTransactionChecks: tt.skip,
			}
			opts := &Options{
				Config: amsterdam,
				Chain:  &testChainContext{engine: ethash.NewFaker()},
				Header: header,
				State:  stateDB,
			}
			estimate, _, err := Estimate(context.Background(), msg, opts, 0)
			if tt.wantErr {
				if !errors.Is(err, core.ErrGasLimitTooHigh) {
					t.Fatalf("error = %v, want ErrGasLimitTooHigh", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("estimate failed: %v", err)
			}
			if estimate > params.MaxTxTotalGas {
				t.Fatalf("estimate = %d, want at most %d", estimate, params.MaxTxTotalGas)
			}
		})
	}
}

// TestEstimateUnboundedHighTerminates checks that an explicit gas limit of
// math.MaxUint64 with the RPC gas cap disabled terminates. The binary search
// biases its midpoint towards twice the low bound, and that doubling wrapped
// around once the low bound passed math.MaxUint64/2, letting mid fall below lo
// and pin the loop to a fixed point.
func TestEstimateUnboundedHighTerminates(t *testing.T) {
	t.Parallel()

	var (
		from = common.HexToAddress("0x1001")
		to   = common.HexToAddress("0x1002")
		// Reverts unless gasleft() exceeds 2^23. Amsterdam caps the regular
		// budget at params.MaxTxGas (2^24 = 16,777,216), so the threshold has
		// to stay below that cap while still sitting high enough that the
		// binary search has to raise the low bound.
		gasSensitive = []byte{
			0x67, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, // PUSH8 2^23
			0x5a,       // GAS
			0x11,       // GT
			0x60, 0x13, // PUSH1 0x13
			0x57,                   // JUMPI
			0x60, 0x00, 0x60, 0x00, // PUSH1 0, PUSH1 0
			0xfd, // REVERT
			0x5b, // JUMPDEST
			0x00, // STOP
		}
		// Reverts unless gasleft() exceeds 2^63. The search only walks the low
		// bound past math.MaxUint64/2 with a contract that rejects such high
		// limits, so this case has to run without the Amsterdam execution-gas cap.
		overflowBoundary = []byte{
			0x67, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // PUSH8 2^63
			0x5a,       // GAS
			0x11,       // GT
			0x60, 0x13, // PUSH1 0x13
			0x57,                   // JUMPI
			0x60, 0x00, 0x60, 0x00, // PUSH1 0, PUSH1 0
			0xfd, // REVERT
			0x5b, // JUMPDEST
			0x00, // STOP
		}
	)
	// Amsterdam is active here, so the initial high bound is not clamped to
	// the EIP-7825 cap and stays at the explicitly requested gas limit.
	config := params.TestChainConfig.Clone()
	// The pre-Amsterdam rules keep the execution-gas cap out of the way, so the
	// search reaches the overflow boundary the guard protects.
	preAmsterdam := params.TestChainConfig.Clone()
	preAmsterdam.OsakaBlock = nil
	preAmsterdam.AmsterdamBlock = nil

	for _, tt := range []struct {
		name   string
		config *params.ChainConfig
		code   []byte
		min    uint64
	}{
		{"transfer", config, nil, 0},
		{"gas-sensitive", config, gasSensitive, 1 << 23},
		{"overflow boundary", preAmsterdam, overflowBoundary, 1 << 63},
	} {
		t.Run(tt.name, func(t *testing.T) {
			genesis := &core.Genesis{
				Config: tt.config,
				Alloc: types.GenesisAlloc{
					from: {Balance: big.NewInt(params.Ether)},
					to:   {Code: tt.code},
				},
			}
			db := rawdb.NewMemoryDatabase()
			block := genesis.MustCommit(db)
			stateDB, err := state.New(block.Root(), state.NewDatabase(db))
			if err != nil {
				t.Fatalf("failed to create state db: %v", err)
			}
			header := types.CopyHeader(block.Header())
			// Amsterdam reserves the transaction gas limit in the state dimension
			// as well, so the block limit must stay above the threshold the
			// contract demands from gasleft().
			header.GasLimit = 1 << 33

			// Zero fee fields keep the balance and base fee recaps from lowering the
			// high bound; the estimation then starts its binary search at MaxUint64.
			msg := &core.Message{
				From:                  from,
				To:                    &to,
				GasLimit:              math.MaxUint64,
				GasPrice:              new(big.Int),
				GasFeeCap:             new(big.Int),
				GasTipCap:             new(big.Int),
				Value:                 new(big.Int),
				SkipTransactionChecks: true,
			}
			opts := &Options{
				Config: tt.config,
				Chain:  &testChainContext{engine: ethash.NewFaker()},
				Header: header,
				State:  stateDB,
			}
			type result struct {
				estimate uint64
				err      error
			}
			ch := make(chan result, 1)
			go func() {
				estimate, _, err := Estimate(context.Background(), msg, opts, 0)
				ch <- result{estimate, err}
			}()
			select {
			case res := <-ch:
				if res.err != nil {
					t.Fatalf("estimate failed: %v", res.err)
				}
				if res.estimate <= tt.min {
					t.Fatalf("estimate = %d, want more than %d", res.estimate, tt.min)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Estimate did not terminate with an unbounded high gas limit")
			}
		})
	}
}

// cancellingChainContext cancels the estimation context on the nth header
// lookup. A header lookup happens once per execution of the BLOCKHASH
// instruction, which gives the test a deterministic hook between the initial
// high-bound run and the binary search.
type cancellingChainContext struct {
	engine consensus.Engine
	cancel context.CancelFunc
	at     int
	calls  int
}

func (c *cancellingChainContext) Engine() consensus.Engine {
	return c.engine
}

func (c *cancellingChainContext) GetHeader(common.Hash, uint64) *types.Header {
	c.calls++
	if c.calls == c.at {
		c.cancel()
	}
	return nil
}

// TestEstimateCancelledDuringBinarySearch checks that a context cancelled after
// the initial high-bound execution is reported as an error instead of being
// mistaken for a successful run, which would return a bogus low estimate.
func TestEstimateCancelledDuringBinarySearch(t *testing.T) {
	t.Parallel()

	var (
		from = common.HexToAddress("0x1001")
		to   = common.HexToAddress("0x1002")
		// PUSH1 0x00 BLOCKHASH POP STOP: one header lookup, then halt.
		code = []byte{0x60, 0x00, 0x40, 0x50, 0x00}
	)
	genesis := &core.Genesis{
		Config: params.MergedTestChainConfig,
		Alloc: types.GenesisAlloc{
			from: {Balance: big.NewInt(params.Ether)},
			to:   {Code: code},
		},
	}
	db := rawdb.NewMemoryDatabase()
	block := genesis.MustCommit(db)

	stateDB, err := state.New(block.Root(), state.NewDatabase(db))
	if err != nil {
		t.Fatalf("failed to create state db: %v", err)
	}
	header := types.CopyHeader(block.Header())
	// BLOCKHASH(0) only reaches the chain context when the reference block is
	// more than one block ahead, so the estimate runs at number 3.
	header.Number = big.NewInt(3)
	header.GasLimit = 50_000_000

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	chain := &cancellingChainContext{engine: ethash.NewFaker(), cancel: cancel, at: 2}
	opts := &Options{
		Config: params.MergedTestChainConfig,
		Chain:  chain,
		Header: header,
		State:  stateDB,
	}
	msg := &core.Message{
		From:      from,
		To:        &to,
		Value:     new(big.Int),
		GasLimit:  header.GasLimit,
		GasPrice:  new(big.Int),
		GasFeeCap: new(big.Int),
		GasTipCap: new(big.Int),
	}
	_, _, err = Estimate(ctx, msg, opts, 0)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want %v", err, context.Canceled)
	}
	if chain.calls < 2 {
		t.Fatalf("header lookups = %d, want at least 2 (binary search not reached)", chain.calls)
	}
}
