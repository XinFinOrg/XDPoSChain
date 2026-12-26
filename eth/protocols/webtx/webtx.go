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

package webtx

import (
	"errors"
	"time"

	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/txpool"
	"github.com/XinFinOrg/XDPoSChain/core/txpool/legacypool"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/p2p"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// The browser tx-submission subprotocol lets anonymous browser peers submit
// signed transactions over QUIC. A peer sends a single TxSubmit message, the
// node adds the transactions to its pool and replies with TxResult, and the
// connection is then dropped.
const (
	protocolName    = "webtx"
	protocolVersion = 1
	protocolLength  = 2
	txTimeout       = 10 * time.Second
	maxSubmitSize   = 256 * 1024 // max size of legacypool tx (64KB)
	maxSubmitCount  = 16         // legacypool guarantees this many pending txs per account (when the pool is full)
)

// Message codes.
const (
	txSubmitMsg = 0x00
	txResultMsg = 0x01
)

// Result codes reported in TxResult.
const (
	txResultOK                = iota // accepted into the pool
	txResultAlreadyKnown             // already in the pool
	txResultInvalidNonce             // nonce too low or too high
	txResultInvalidFee               // fee fields invalid or replacement underpriced
	txResultGasPriceTooLow           // tip below the node's minimum
	txResultInsufficientFunds        // balance can't cover value and fees
	txResultInvalidGasLimit          // gas limit too low or too high
	txResultPoolError                // rejected due to local pool state, may succeed if submitted elsewhere
	txResultInvalidTx                // any other error
)

// TxSubmit is the network packet for submitting transactions.
type TxSubmit struct {
	rlp.RawList[*types.Transaction]
}

// TxResult reports the outcome of one submitted transaction.
type TxResult struct {
	Result uint8
}

// TxPool defines the methods required for the tx submit operation on the pool.
type TxPool interface {
	// Add puts the given transactions into the pool.
	// Note this package expects the result to use specific errors from
	// packages core, txpool, legacypool etc. for error code mapping.
	Add(txs []*types.Transaction, sync bool) []error
}

// browserMarker records a locally detected browser protocol violation on the
// peer connection. *p2p.Peer implements it.
type browserMarker interface {
	MarkBrowserViolation()
}

// NewProtocol returns the browser tx-submission subprotocol.
func NewProtocol(pool TxPool) p2p.Protocol {
	return p2p.Protocol{
		Name:         protocolName,
		Version:      protocolVersion,
		Length:       protocolLength,
		AllowBrowser: true,
		BrowserOnly:  true,
		Run: func(peer *p2p.Peer, rw p2p.MsgReadWriter) error {
			if peer == nil {
				return handle(pool, nil, rw)
			}
			return handle(pool, peer, rw)
		},
	}
}

// handle reads one submission, adds it to the pool and replies. It
// returns after the reply, which disconnects the peer.
func handle(pool TxPool, peer browserMarker, rw p2p.MsgReadWriter) error {
	type result struct {
		txs []*types.Transaction
		err error
	}
	ch := make(chan result, 1)
	go func() {
		txs, err := readTxSubmitMessage(rw)
		ch <- result{txs, err}
	}()
	var txs []*types.Transaction
	select {
	case r := <-ch:
		if r.err != nil {
			// Record before returning so a racing remote disconnect cannot
			// hide the locally detected violation during teardown.
			if peer != nil && errors.Is(r.err, p2p.DiscProtocolError) {
				peer.MarkBrowserViolation()
			}
			return r.err
		}
		txs = r.txs
	case <-time.After(txTimeout):
		return p2p.DiscReadTimeout
	}

	errs := pool.Add(txs, false)
	results := make([]TxResult, len(txs))
	invalid := false
	for i, err := range errs {
		results[i].Result = txResultCode(err)
		if results[i].Result != txResultOK {
			invalid = true
		}
	}
	if invalid && peer != nil {
		// Record before the reply so a browser resetting or racing the
		// stream cannot mask the violation with a transport error.
		peer.MarkBrowserViolation()
	}
	if err := p2p.Send(rw, txResultMsg, results); err != nil {
		return err
	}
	// Submitting an invalid transaction penalizes the peer.
	if invalid {
		return p2p.DiscSubprotocolError
	}
	return nil
}

// txResultCode maps a pool error to a result code. Mappings for errors that
// TxPool.Add does not currently return (order/lending pool nonce, fee-cap
// checks, deployment cost) are defensive and keep result codes stable across
// pool changes.
func txResultCode(err error) uint8 {
	switch {
	case err == nil:
		return txResultOK
	case errors.Is(err, txpool.ErrAlreadyKnown):
		return txResultAlreadyKnown
	case errors.Is(err, core.ErrNonceTooLow),
		errors.Is(err, core.ErrNonceTooHigh),
		errors.Is(err, core.ErrNonceMax),
		errors.Is(err, legacypool.ErrPendingNonceTooLow):
		return txResultInvalidNonce
	case errors.Is(err, core.ErrTipAboveFeeCap),
		errors.Is(err, core.ErrFeeCapVeryHigh),
		errors.Is(err, core.ErrTipVeryHigh),
		errors.Is(err, core.ErrFeeCapTooLow),
		errors.Is(err, txpool.ErrReplaceUnderpriced):
		return txResultInvalidFee
	case errors.Is(err, txpool.ErrTxGasPriceTooLow),
		errors.Is(err, txpool.ErrZeroGasPrice),
		errors.Is(err, txpool.ErrUnderMinGasPrice):
		return txResultGasPriceTooLow
	case errors.Is(err, core.ErrInsufficientFunds),
		errors.Is(err, core.ErrInsufficientFundsForTransfer),
		errors.Is(err, txpool.ErrNegativeValue):
		return txResultInsufficientFunds
	case errors.Is(err, txpool.ErrGasLimit),
		errors.Is(err, core.ErrGasLimitTooHigh),
		errors.Is(err, core.ErrIntrinsicGas),
		errors.Is(err, core.ErrFloorDataGas),
		errors.Is(err, core.ErrGasUintOverflow),
		errors.Is(err, txpool.ErrMinDeploySMC):
		return txResultInvalidGasLimit
	case errors.Is(err, txpool.ErrUnderpriced),
		errors.Is(err, txpool.ErrTxPoolOverflow),
		errors.Is(err, legacypool.ErrTxPoolOverflow),
		errors.Is(err, txpool.ErrAlreadyReserved),
		errors.Is(err, txpool.ErrInflightTxLimitReached),
		errors.Is(err, legacypool.ErrAuthorityReserved),
		errors.Is(err, legacypool.ErrOutOfOrderTxFromDelegated),
		errors.Is(err, legacypool.ErrFutureReplacePending),
		errors.Is(err, txpool.ErrAccountLimitExceeded):
		return txResultPoolError
	default:
		return txResultInvalidTx
	}
}

// readTxSubmitMessage reads the submission message.
func readTxSubmitMessage(rw p2p.MsgReadWriter) ([]*types.Transaction, error) {
	msg, err := rw.ReadMsg()
	if err != nil {
		return nil, err
	}
	defer msg.Discard()
	if msg.Code != txSubmitMsg {
		return nil, p2p.DiscProtocolError
	}
	if msg.Size > maxSubmitSize {
		return nil, p2p.DiscProtocolError
	}
	var packet TxSubmit
	if err := msg.Decode(&packet); err != nil {
		return nil, p2p.DiscProtocolError
	}
	count, err := rlp.CountValues(packet.Content())
	if err != nil || count > maxSubmitCount {
		return nil, p2p.DiscProtocolError
	}
	txs, err := packet.Items()
	if err != nil {
		return nil, p2p.DiscProtocolError
	}
	return txs, nil
}
