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
	// The regular and state reservations are checked independently.
	if err := gp.CheckGasAmsterdam(40, 60); err != nil {
		t.Fatalf("CheckGasAmsterdam failed: %v", err)
	}
	if err := gp.CheckGasAmsterdam(60, 40); err != nil {
		t.Fatalf("CheckGasAmsterdam failed: %v", err)
	}
	if err := gp.CheckGasAmsterdam(101, 0); !errors.Is(err, ErrGasLimitReached) {
		t.Fatalf("regular over-reservation not rejected: %v", err)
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
	// Amsterdam keeps the pre-Amsterdam budget in sync with the regular
	// dimension.
	if got, want := gp.Gas(), uint64(40); got != want {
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
	if got, want := gp.Gas(), uint64(60); got != want {
		t.Fatalf("remaining gas mismatch: have %d, want %d", got, want)
	}
}
