// Copyright 2016 The go-ethereum Authors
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

package bind

import (
	"context"
	"errors"
	"fmt"
	"time"

	ethereum "github.com/XinFinOrg/XDPoSChain"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/log"
)

// WaitMined waits for tx to be mined on the blockchain.
// It stops waiting when the context is canceled.
func WaitMined(ctx context.Context, b DeployBackend, txHash common.Hash) (*types.Receipt, error) {
	queryTicker := time.NewTicker(time.Second)
	defer queryTicker.Stop()

	logger := log.New("hash", txHash)
	for {
		receipt, err := b.TransactionReceipt(ctx, txHash)
		if err == nil {
			return receipt, nil
		}

		if errors.Is(err, ethereum.ErrNotFound) {
			logger.Trace("Transaction not yet mined")
		} else {
			logger.Trace("Receipt retrieval failed", "err", err)
		}

		// Wait for the next round.
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-queryTicker.C:
		}
	}
}

// WaitDeployed waits for a contract deployment transaction with the provided hash and
// returns the on-chain contract address when it is mined. It stops waiting when ctx is
// canceled.
func WaitDeployed(ctx context.Context, b DeployBackend, hash common.Hash) (common.Address, error) {
	receipt, err := WaitMined(ctx, b, hash)
	if err != nil {
		return common.Address{}, err
	}
	if receipt.ContractAddress == (common.Address{}) {
		return common.Address{}, ErrNoAddressInReceipt
	}
	// Check that code has indeed been deployed at the address.
	// This matters on pre-Homestead chains: OOG in the constructor
	// could leave an empty account behind.
	code, err := b.CodeAt(ctx, receipt.ContractAddress, nil)
	if err == nil && len(code) == 0 {
		err = ErrNoCodeAfterDeploy
	}
	return receipt.ContractAddress, err
}

// WaitAccepted waits for txHash to be available on the backend, checking the pool of
// pending transactions in addition to the blockchain. A backend that only serves
// mined transactions never reports a pending one, so when the backend also supports
// receipt lookups, an existing receipt counts as acceptance too. It stops waiting
// when the context is canceled, returning its error.
//
// A transaction rejected by the pool cannot be told apart from one that has not
// arrived yet: ContractBackend exposes no view of the pool's verdict, and a rejected
// transaction leaves no trace to poll for. Rejections reported while submitting
// surface from the Deploy* call itself, before this wait starts; a lookup error seen
// while polling is returned alongside the context error when the wait gives up.
func WaitAccepted(ctx context.Context, d ContractBackend, txHash common.Hash) error {
	queryTicker := time.NewTicker(time.Second)
	defer queryTicker.Stop()
	logger := log.New("hash", txHash)
	var lastErr error
	// Receipts are probed through a type assertion because widening ContractBackend
	// would break the generated bindings passing themselves along. The probe costs one
	// extra request per second while the transaction lookup keeps failing; the ticker is
	// fixed, so a generous budget also buys more requests.
	receipts, hasReceipts := d.(DeployBackend)
	if !hasReceipts {
		// Without receipts the wait can only see pool and chain transaction lookups.
		logger.Trace("Backend does not support receipt lookups")
	}
	for {
		_, _, err := d.TransactionByHash(ctx, txHash)
		if err == nil {
			return nil
		}
		if hasReceipts {
			if _, err := receipts.TransactionReceipt(ctx, txHash); err == nil {
				return nil
			} else if errors.Is(err, ethereum.ErrNotFound) {
				logger.Trace("Receipt not available yet")
			} else {
				logger.Trace("Receipt lookup failed", "err", err)
				if !isContextError(ctx, err) {
					lastErr = err
				}
			}
		}

		// ethclient's TransactionByHash reports unknown hashes as ErrNotFound. Any
		// other error is kept for the deadline below, unless it is the context's own
		// cancellation, which says nothing about the transaction.
		if errors.Is(err, ethereum.ErrNotFound) {
			logger.Trace("Transaction not yet accepted")
		} else {
			logger.Trace("Transaction lookup failed", "err", err)
			if !isContextError(ctx, err) {
				lastErr = err
			}
		}

		// Wait for the next round.
		select {
		case <-ctx.Done():
			if lastErr != nil {
				return fmt.Errorf("%w: lookup failed: %w", ctx.Err(), lastErr)
			}
			return ctx.Err()
		case <-queryTicker.C:
		}
	}
}

// isContextError reports whether err is the context's own error, which says
// nothing about the transaction being waited for.
func isContextError(ctx context.Context, err error) bool {
	ctxErr := ctx.Err()
	return ctxErr != nil && errors.Is(err, ctxErr)
}
