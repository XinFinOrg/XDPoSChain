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

package core

import (
	"errors"
	"math"
	"testing"
)

func TestGasPoolReturnGasLegacy(t *testing.T) {
	gp := NewGasPool(100)
	if err := gp.SubGas(30); err != nil {
		t.Fatalf("SubGas failed: %v", err)
	}
	// Pre-Amsterdam: the returned amount already includes the refund, so the
	// pool goes back to initial-gasUsed regardless of the receipt gas.
	if err := gp.ReturnGas(20, 50); err != nil {
		t.Fatalf("ReturnGas failed: %v", err)
	}
	if got, want := gp.Gas(), uint64(90); got != want {
		t.Fatalf("remaining gas mismatch: have %d, want %d", got, want)
	}
	if got, want := gp.Used(), uint64(10); got != want {
		t.Fatalf("used gas mismatch: have %d, want %d", got, want)
	}
	if got, want := gp.CumulativeUsed(), uint64(50); got != want {
		t.Fatalf("cumulative gas mismatch: have %d, want %d", got, want)
	}
}

func TestGasPoolReturnGasAmsterdam(t *testing.T) {
	gp := NewGasPool(100)
	if err := gp.SubGas(100); err != nil {
		t.Fatalf("SubGas failed: %v", err)
	}
	// Amsterdam: block gas is the pre-refund peak, so the pool gets back
	// initial-peakGasUsed, while the receipt carries the post-refund gas.
	if err := gp.ReturnGas(100-60, 50); err != nil {
		t.Fatalf("ReturnGas failed: %v", err)
	}
	if got, want := gp.Gas(), uint64(40); got != want {
		t.Fatalf("remaining gas mismatch: have %d, want %d", got, want)
	}
	if got, want := gp.Used(), uint64(60); got != want {
		t.Fatalf("used gas mismatch: have %d, want %d", got, want)
	}
	if got, want := gp.CumulativeUsed(), uint64(50); got != want {
		t.Fatalf("cumulative gas mismatch: have %d, want %d", got, want)
	}
}

func TestGasPoolReturnGasOverflow(t *testing.T) {
	gp := NewGasPool(math.MaxUint64)
	if err := gp.SubGas(2); err != nil {
		t.Fatalf("SubGas failed: %v", err)
	}
	if err := gp.ReturnGas(3, 0); !errors.Is(err, ErrGasLimitOverflow) {
		t.Fatalf("overflow not reported: %v", err)
	}
}

func TestGasPoolSnapshotSet(t *testing.T) {
	gp := NewGasPool(100)
	if err := gp.SubGas(40); err != nil {
		t.Fatalf("SubGas failed: %v", err)
	}
	snap := gp.Snapshot()
	if err := gp.SubGas(30); err != nil {
		t.Fatalf("SubGas failed: %v", err)
	}
	if err := gp.ReturnGas(10, 35); err != nil {
		t.Fatalf("ReturnGas failed: %v", err)
	}
	gp.Set(snap)
	if got, want := gp.Gas(), uint64(60); got != want {
		t.Fatalf("remaining gas mismatch: have %d, want %d", got, want)
	}
	if got, want := gp.Used(), uint64(40); got != want {
		t.Fatalf("used gas mismatch: have %d, want %d", got, want)
	}
	if got, want := gp.CumulativeUsed(), uint64(0); got != want {
		t.Fatalf("cumulative gas mismatch: have %d, want %d", got, want)
	}
}
