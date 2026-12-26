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
	"strings"
	"testing"
)

func TestGasPoolChargeLegacy(t *testing.T) {
	gp := NewGasPool(100)
	if err := gp.CheckGasLegacy(30); err != nil {
		t.Fatalf("CheckGasLegacy failed: %v", err)
	}
	if got, want := gp.Gas(), uint64(70); got != want {
		t.Fatalf("check must deduct the reservation: have %d, want %d", got, want)
	}
	// Pre-Amsterdam: the returned amount already includes the refund, so the
	// pool goes back to initial-gasUsed regardless of the receipt gas.
	if err := gp.ChargeGasLegacy(20, 50); err != nil {
		t.Fatalf("ChargeGasLegacy failed: %v", err)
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

func TestGasPoolChargeAmsterdam(t *testing.T) {
	gp := NewGasPool(100)
	// The execution and state reservations are checked independently.
	if err := gp.CheckGasAmsterdam(40, 60); err != nil {
		t.Fatalf("CheckGasAmsterdam failed: %v", err)
	}
	if err := gp.CheckGasAmsterdam(60, 40); err != nil {
		t.Fatalf("CheckGasAmsterdam failed: %v", err)
	}
	if err := gp.CheckGasAmsterdam(101, 0); !errors.Is(err, ErrGasLimitReached) {
		t.Fatalf("execution over-reservation not rejected: %v", err)
	}
	if err := gp.CheckGasAmsterdam(0, 101); !errors.Is(err, ErrGasLimitReached) {
		t.Fatalf("state over-reservation not rejected: %v", err)
	}
	// Block gas is the larger dimension, the receipt keeps its own figure.
	if err := gp.ChargeGasAmsterdam(60, 40, 50); err != nil {
		t.Fatalf("ChargeGasAmsterdam failed: %v", err)
	}
	if got, want := gp.Used(), uint64(60); got != want {
		t.Fatalf("used gas mismatch: have %d, want %d", got, want)
	}
	// The pre-Amsterdam budget is not consumed by the two-dimensional
	// accounting: Gas() stays at the block limit, Available() reports the
	// headroom.
	if got, want := gp.Gas(), uint64(100); got != want {
		t.Fatalf("remaining gas mismatch: have %d, want %d", got, want)
	}
	if got, want := gp.CumulativeUsed(), uint64(50); got != want {
		t.Fatalf("cumulative gas mismatch: have %d, want %d", got, want)
	}
	// The state dimension can become the bound.
	if err := gp.ChargeGasAmsterdam(0, 50, 30); err != nil {
		t.Fatalf("ChargeGasAmsterdam failed: %v", err)
	}
	if got, want := gp.Used(), uint64(90); got != want {
		t.Fatalf("used gas mismatch: have %d, want %d", got, want)
	}
	// The next reservation is judged against both cumulative figures.
	if err := gp.CheckGasAmsterdam(10, 10); err != nil {
		t.Fatalf("CheckGasAmsterdam failed: %v", err)
	}
	if err := gp.CheckGasAmsterdam(0, 11); !errors.Is(err, ErrGasLimitReached) {
		t.Fatalf("state overflow not rejected: %v", err)
	}
	if err := gp.ChargeGasAmsterdam(11, 11, 0); !errors.Is(err, ErrGasLimitReached) {
		t.Fatalf("block overflow not rejected: %v", err)
	}
}

func TestGasPoolChargeGasOverflow(t *testing.T) {
	gp := NewGasPool(math.MaxUint64)
	if err := gp.ChargeGasLegacy(1, 0); !errors.Is(err, ErrGasLimitOverflow) {
		t.Fatalf("overflow not reported: %v", err)
	}
}

func TestGasPoolSnapshotSet(t *testing.T) {
	gp := NewGasPool(100)
	if err := gp.ChargeGasAmsterdam(40, 20, 35); err != nil {
		t.Fatalf("ChargeGasAmsterdam failed: %v", err)
	}
	snap := gp.Snapshot()
	if err := gp.ChargeGasAmsterdam(10, 10, 15); err != nil {
		t.Fatalf("ChargeGasAmsterdam failed: %v", err)
	}
	gp.Set(snap)
	if got, want := gp.Used(), uint64(40); got != want {
		t.Fatalf("used gas mismatch: have %d, want %d", got, want)
	}
	if got, want := gp.CumulativeUsed(), uint64(35); got != want {
		t.Fatalf("cumulative gas mismatch: have %d, want %d", got, want)
	}
	if got, want := gp.Available(true), uint64(60); got != want {
		t.Fatalf("available gas mismatch: have %d, want %d", got, want)
	}
}

// TestGasPoolAvailable checks the headroom a further transaction can reserve:
// before Amsterdam it is the single remaining pool, after Amsterdam both the
// execution and the state dimension have to fit.
func TestGasPoolAvailable(t *testing.T) {
	t.Parallel()

	gp := NewGasPool(30_000_000)
	if got, want := gp.Available(false), gp.Gas(); got != want {
		t.Fatalf("pre-Amsterdam available = %d, want %d", got, want)
	}
	// Execution headroom 29M is above MaxTxGas, so the state headroom binds.
	if err := gp.ChargeGasAmsterdam(1_000_000, 20_000_000, 0); err != nil {
		t.Fatalf("ChargeGasAmsterdam failed: %v", err)
	}
	if got, want := gp.Available(true), uint64(10_000_000); got != want {
		t.Fatalf("Amsterdam available = %d, want %d", got, want)
	}
	// Amsterdam leaves the pre-Amsterdam budget untouched: Gas() stays at the
	// block limit, and String() reports the two dimensions.
	if got, want := gp.Gas(), uint64(30_000_000); got != want {
		t.Fatalf("Amsterdam Gas() = %d, want %d (remaining is pre-Amsterdam only)", got, want)
	}
	if s := gp.String(); !strings.Contains(s, "state: 20000000") {
		t.Fatalf("Amsterdam String() = %q, want the two-dimension form", s)
	}

	// Execution headroom below MaxTxGas is the smaller dimension.
	gp = NewGasPool(30_000_000)
	if err := gp.ChargeGasAmsterdam(20_000_000, 2_000_000, 0); err != nil {
		t.Fatalf("ChargeGasAmsterdam failed: %v", err)
	}
	if got, want := gp.Available(true), uint64(10_000_000); got != want {
		t.Fatalf("Amsterdam available = %d, want %d", got, want)
	}
}
