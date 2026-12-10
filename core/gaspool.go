// Copyright 2015 The go-ethereum Authors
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
	"fmt"
	"math"

	"github.com/XinFinOrg/XDPoSChain/params"
)

// GasPool tracks the amount of gas available for transaction execution
// within a block, along with the cumulative gas consumed.
type GasPool struct {
	initial        uint64 // block gas limit, the budget of every dimension
	cumulativeUsed uint64 // gas used as reported in the receipts

	// Before Amsterdam the pool is a single budget: a transaction reserves
	// its whole gas limit up front and returns the unused part afterwards.
	remaining uint64

	// After Amsterdam (EIP-8037) the pool has two dimensions, regular and
	// state, each charged once the transaction ran. The block gas used is
	// the larger of the two.
	cumulativeRegular uint64
	cumulativeState   uint64
}

// NewGasPool initializes the gasPool with the given amount.
func NewGasPool(amount uint64) *GasPool {
	return &GasPool{
		remaining: amount,
		initial:   amount,
	}
}

// CheckGasLegacy deducts the given amount from the pool if enough gas is
// available and returns an error otherwise. Used before Amsterdam.
func (gp *GasPool) CheckGasLegacy(amount uint64) error {
	if gp.remaining < amount {
		return ErrGasLimitReached
	}
	gp.remaining -= amount
	return nil
}

// CheckGasAmsterdam performs the EIP-8037 per-tx 2D block-inclusion check:
// the worst-case regular contribution must fit in the regular dimension and
// the worst-case state contribution must fit in the state dimension
func (gp *GasPool) CheckGasAmsterdam(regularReservation, stateReservation uint64) error {
	if gp.initial-gp.cumulativeRegular < regularReservation {
		return ErrGasLimitReached
	}
	if gp.initial-gp.cumulativeState < stateReservation {
		return ErrGasLimitReached
	}
	return nil
}

// ChargeGasLegacy adds the refunded gas back to the pool and updates
// the cumulative gas usage accordingly. Used before Amsterdam.
func (gp *GasPool) ChargeGasLegacy(returned uint64, gasUsed uint64) error {
	if gp.remaining > math.MaxUint64-returned {
		return fmt.Errorf("%w: remaining: %d, returned: %d", ErrGasLimitOverflow, gp.remaining, returned)
	}
	// The returned gas calculation differs across forks.
	//
	// - Pre-Amsterdam:
	//   returned = gas left after the refund (refund included)
	//
	// - Post-Amsterdam:
	//   returned = purchased - peakGasUsed (refund excluded), where peakGasUsed
	//   is the gas used before the refund is applied
	gp.remaining += returned

	// gasUsed = max(txGasUsed - gasRefund, calldataFloorGasCost)
	gp.cumulativeUsed += gasUsed
	return nil
}

// ChargeGasAmsterdam calculates the new remaining gas in the pool after the
// execution of a message. Previously we subtracted and re-added gas to the
// gaspool. After Amsterdam we only check if we can include the transaction
// and charge the gaspool at the end.
func (gp *GasPool) ChargeGasAmsterdam(txRegular, txState, receiptGasUsed uint64) error {
	cumulativeRegular := gp.cumulativeRegular + txRegular
	cumulativeState := gp.cumulativeState + txState
	blockUsed := max(cumulativeRegular, cumulativeState)
	if gp.initial < blockUsed {
		return fmt.Errorf("%w: block gas overflow: initial %d, used %d (regular: %d, state: %d)",
			ErrGasLimitReached, gp.initial, blockUsed, cumulativeRegular, cumulativeState)
	}
	gp.cumulativeRegular = cumulativeRegular
	gp.cumulativeState = cumulativeState
	gp.cumulativeUsed += receiptGasUsed
	return nil
}

// Available returns the largest gas limit a further transaction can reserve.
// After Amsterdam (EIP-8037) the regular reservation is capped at MaxTxGas
// while the state reservation is the full limit, so the regular dimension
// stops binding once it holds a full cap.
func (gp *GasPool) Available(amsterdam bool) uint64 {
	if !amsterdam {
		return gp.remaining
	}
	exec := gp.initial - gp.cumulativeRegular
	state := gp.initial - gp.cumulativeState
	if exec >= params.MaxTxGas {
		return state
	}
	return min(exec, state)
}

// Gas returns the amount of gas remaining in the pool.
func (gp *GasPool) Gas() uint64 {
	return gp.remaining
}

// CumulativeUsed returns the cumulative gas consumed for receipt tracking.
func (gp *GasPool) CumulativeUsed() uint64 {
	return gp.cumulativeUsed
}

// Used returns the amount of consumed gas.
func (gp *GasPool) Used() uint64 {
	// After 8037, return max(sum_regular, sum_state)
	if gp.cumulativeRegular > 0 || gp.cumulativeState > 0 {
		return max(gp.cumulativeRegular, gp.cumulativeState)
	}
	// Before 8037, return initial-remaining
	if gp.initial < gp.remaining {
		panic(fmt.Sprintf("gas used underflow: %v %v", gp.initial, gp.remaining))
	}
	return gp.initial - gp.remaining
}

// Snapshot returns the deep-copied object as the snapshot.
func (gp *GasPool) Snapshot() *GasPool {
	return &GasPool{
		initial:           gp.initial,
		remaining:         gp.remaining,
		cumulativeUsed:    gp.cumulativeUsed,
		cumulativeRegular: gp.cumulativeRegular,
		cumulativeState:   gp.cumulativeState,
	}
}

// Set sets the content of gasPool with the provided one.
func (gp *GasPool) Set(other *GasPool) {
	gp.initial = other.initial
	gp.remaining = other.remaining
	gp.cumulativeUsed = other.cumulativeUsed
	gp.cumulativeRegular = other.cumulativeRegular
	gp.cumulativeState = other.cumulativeState
}

func (gp *GasPool) String() string {
	if gp.cumulativeRegular > 0 || gp.cumulativeState > 0 {
		return fmt.Sprintf("initial: %d, regular: %d, state: %d, cumulative used: %d",
			gp.initial, gp.cumulativeRegular, gp.cumulativeState, gp.cumulativeUsed)
	}
	return fmt.Sprintf("initial: %d, remaining: %d, cumulative used: %d", gp.initial, gp.remaining, gp.cumulativeUsed)
}
