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

package live

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// TestSupplyBalanceChangeBurn pins that the supply tracer accounts the
// selfdestruct burn from the BalanceDecreaseSelfdestructBurn event alone: the
// SELFDESTRUCT enter event cannot tell a burn from a no-op, because a
// self-destruct to self keeps its balance from EIP-6780 (Cancun) onwards and
// from EIP-8246 (Amsterdam) onwards. The state layer already decides whether a
// balance is burnt, so the accounting here does not depend on the fork and the
// tracer no longer registers the call hooks at all.
func TestSupplyBalanceChangeBurn(t *testing.T) {
	var (
		addr  = common.HexToAddress("0x8246")
		tests = []struct {
			name     string
			burns    []int64 // amounts reported as BalanceDecreaseSelfdestructBurn
			noise    []int64 // amounts reported with non-burn selfdestruct reasons
			wantBurn *big.Int
		}{
			{"single-burn", []int64{100}, nil, big.NewInt(100)},
			{"accumulates", []int64{100, 50}, nil, big.NewInt(150)},
			{"other-reasons", nil, []int64{100, 7}, nil},
		}
	)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			hooks, err := newSupply(json.RawMessage(fmt.Sprintf(`{"path":%q}`, dir)))
			if err != nil {
				t.Fatalf("failed to create the supply tracer: %v", err)
			}
			block := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(1)})
			hooks.OnBlockStart(tracing.BlockEvent{Block: block})

			for _, amount := range tt.burns {
				hooks.OnBalanceChange(addr, big.NewInt(amount), new(big.Int), tracing.BalanceDecreaseSelfdestructBurn)
			}
			for _, amount := range tt.noise {
				hooks.OnBalanceChange(addr, big.NewInt(amount), new(big.Int), tracing.BalanceDecreaseSelfdestruct)
			}
			hooks.OnBlockEnd(nil)
			hooks.OnBlockCommitted(block.Hash(), nil)
			hooks.OnClose()

			info := readSupply(t, dir)
			got := new(big.Int)
			if info.Burn != nil && info.Burn.Misc != nil {
				got = info.Burn.Misc
			}
			if tt.wantBurn == nil {
				if got.Sign() != 0 {
					t.Errorf("reported burn = %v, want none", got)
				}
				return
			}
			if got.Cmp(tt.wantBurn) != 0 {
				t.Errorf("reported burn = %v, want %v", got, tt.wantBurn)
			}
		})
	}
}

// TestSupplyBalanceChangeReward pins that both block and uncle rewards are
// added to issuance.reward. The two reasons share one case body because Go's
// switch does not fall through; before go-ethereum #31882 the uncle reason sat
// in its own empty case and the reward was silently dropped.
func TestSupplyBalanceChangeReward(t *testing.T) {
	type rewardEvent struct {
		reason tracing.BalanceChangeReason
		amount int64
	}
	var (
		addr  = common.HexToAddress("0x31882")
		tests = []struct {
			name    string
			rewards []rewardEvent
			noise   []int64 // amounts reported with a non-reward reason
			want    *big.Int
		}{
			{
				name:    "block-reward",
				rewards: []rewardEvent{{tracing.BalanceIncreaseRewardMineBlock, 100}},
				want:    big.NewInt(100),
			},
			{
				name:    "uncle-reward",
				rewards: []rewardEvent{{tracing.BalanceIncreaseRewardMineUncle, 50}},
				want:    big.NewInt(50),
			},
			{
				name: "accumulates",
				rewards: []rewardEvent{
					{tracing.BalanceIncreaseRewardMineBlock, 100},
					{tracing.BalanceIncreaseRewardMineUncle, 50},
				},
				want: big.NewInt(150),
			},
			{
				name:  "other-reasons",
				noise: []int64{100, 7},
			},
		}
	)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			hooks, err := newSupply(json.RawMessage(fmt.Sprintf(`{"path":%q}`, dir)))
			if err != nil {
				t.Fatalf("failed to create the supply tracer: %v", err)
			}
			block := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(1)})
			hooks.OnBlockStart(tracing.BlockEvent{Block: block})

			for _, ev := range tt.rewards {
				hooks.OnBalanceChange(addr, new(big.Int), big.NewInt(ev.amount), ev.reason)
			}
			for _, amount := range tt.noise {
				hooks.OnBalanceChange(addr, big.NewInt(amount), new(big.Int), tracing.BalanceChangeTransfer)
			}
			hooks.OnBlockEnd(nil)
			hooks.OnBlockCommitted(block.Hash(), nil)
			hooks.OnClose()

			info := readSupply(t, dir)
			got := new(big.Int)
			if info.Issuance != nil && info.Issuance.Reward != nil {
				got = info.Issuance.Reward
			}
			if tt.want == nil {
				if got.Sign() != 0 {
					t.Errorf("reported reward = %v, want none", got)
				}
				return
			}
			if got.Cmp(tt.want) != 0 {
				t.Errorf("reported reward = %v, want %v", got, tt.want)
			}
		})
	}
}

// readSupply reads the produced supply log of its single block.
func readSupply(t *testing.T, dir string) supplyInfo {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join(dir, "supply.jsonl"))
	if err != nil {
		t.Fatalf("failed to read the supply log: %v", err)
	}
	var info supplyInfo
	if err := json.Unmarshal(bytes.TrimSpace(raw), &info); err != nil {
		t.Fatalf("failed to decode the supply log: %v", err)
	}
	return info
}

// TestSupplyAbortedBlockWritesNothing pins that an aborted block attempt does not publish
// a record: its per-transaction deltas are incomplete, and the node does not store the
// block the record would describe.
func TestSupplyAbortedBlockWritesNothing(t *testing.T) {
	dir := t.TempDir()
	hooks, err := newSupply(json.RawMessage(fmt.Sprintf(`{"path":%q}`, dir)))
	if err != nil {
		t.Fatalf("failed to create the supply tracer: %v", err)
	}
	block := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(1)})
	hooks.OnBlockStart(tracing.BlockEvent{Block: block})
	hooks.OnBlockEnd(errors.New("aborted"))
	hooks.OnBlockCommitted(block.Hash(), errors.New("aborted"))
	hooks.OnClose()

	if _, err := os.Stat(filepath.Join(dir, "supply.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("aborted block wrote a supply record: %v", err)
	}
}

// TestSupplyPublishesOnlyCommittedBlock pins that a complete execution delta is
// held until the block's commit outcome is known. An interruption after the
// callbacks but before the write must not publish a record.
func TestSupplyPublishesOnlyCommittedBlock(t *testing.T) {
	dir := t.TempDir()
	hooks, err := newSupply(json.RawMessage(fmt.Sprintf(`{"path":%q}`, dir)))
	if err != nil {
		t.Fatalf("failed to create the supply tracer: %v", err)
	}
	block := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(1)})
	hooks.OnBlockStart(tracing.BlockEvent{Block: block})
	hooks.OnBlockEnd(nil)

	// The execution completed, but the block is not committed yet.
	if _, err := os.Stat(filepath.Join(dir, "supply.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("uncommitted block wrote a supply record: %v", err)
	}
	hooks.OnBlockCommitted(block.Hash(), errors.New("interrupted"))
	if _, err := os.Stat(filepath.Join(dir, "supply.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("interrupted block wrote a supply record: %v", err)
	}
	hooks.OnClose()
}

// TestSupplyRetriesCommittedBlockOnce pins that an attempt discarded by the
// commit outcome leaves no record, and that tracing the same block again after
// a successful commit publishes exactly one.
func TestSupplyRetriesCommittedBlockOnce(t *testing.T) {
	dir := t.TempDir()
	hooks, err := newSupply(json.RawMessage(fmt.Sprintf(`{"path":%q}`, dir)))
	if err != nil {
		t.Fatalf("failed to create the supply tracer: %v", err)
	}
	block := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(1)})
	hooks.OnBlockStart(tracing.BlockEvent{Block: block})
	hooks.OnBlockEnd(nil)
	hooks.OnBlockCommitted(block.Hash(), errors.New("interrupted"))

	hooks.OnBlockStart(tracing.BlockEvent{Block: block})
	hooks.OnBlockEnd(nil)
	hooks.OnBlockCommitted(block.Hash(), nil)
	hooks.OnClose()

	raw, err := os.ReadFile(filepath.Join(dir, "supply.jsonl"))
	if err != nil {
		t.Fatalf("failed to read the supply log: %v", err)
	}
	if lines := bytes.Count(bytes.TrimSpace(raw), []byte("\n")) + 1; lines != 1 {
		t.Fatalf("supply records = %d, want 1", lines)
	}
}
