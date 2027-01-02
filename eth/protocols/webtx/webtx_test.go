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
	"bytes"
	"errors"
	"math/big"
	"sync"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/txpool"
	"github.com/XinFinOrg/XDPoSChain/core/txpool/legacypool"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/p2p"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// stubTxPool records submitted transactions and returns err for each of them.
// Only Add is exercised by the browser tx subprotocol.
type stubTxPool struct {
	mu    sync.Mutex
	added []*types.Transaction
	err   error
	errs  []error
}

func (s *stubTxPool) Add(txs []*types.Transaction, sync bool) []error {
	s.mu.Lock()
	s.added = append(s.added, txs...)
	s.mu.Unlock()
	errs := make([]error, len(txs))
	for i := range errs {
		if i < len(s.errs) {
			errs[i] = s.errs[i]
		} else {
			errs[i] = s.err
		}
	}
	return errs
}

func (s *stubTxPool) addedTxs() []*types.Transaction {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*types.Transaction(nil), s.added...)
}

func TestBrowserTxSubprotocol(t *testing.T) {
	key, _ := crypto.GenerateKey()
	signer := types.LatestSignerForChainID(big.NewInt(1))
	tx, err := types.SignTx(types.NewTransaction(0, common.Address{1}, big.NewInt(0), params.TxGas, big.NewInt(1), nil), signer, key)
	if err != nil {
		t.Fatal(err)
	}

	pool := &stubTxPool{}
	proto := NewProtocol(pool)
	if !proto.AllowBrowser || !proto.BrowserOnly {
		t.Fatal("browser tx protocol must set AllowBrowser and BrowserOnly")
	}

	app, srv := p2p.MsgPipe()
	defer app.Close()
	runErr := make(chan error, 1)
	go func() { runErr <- proto.Run(nil, srv) }()

	var packet TxSubmit
	if err := packet.Append(tx); err != nil {
		t.Fatal(err)
	}
	if err := p2p.Send(app, txSubmitMsg, packet); err != nil {
		t.Fatal(err)
	}
	msg, err := app.ReadMsg()
	if err != nil {
		t.Fatal(err)
	}
	if msg.Code != txResultMsg {
		t.Fatalf("got reply code %d, want %d", msg.Code, txResultMsg)
	}
	var results []TxResult
	if err := msg.Decode(&results); err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
	if results[0].Result != txResultOK {
		t.Fatalf("got result %d, want %d", results[0].Result, txResultOK)
	}
	added := pool.addedTxs()
	if len(added) != 1 || added[0].Hash() != tx.Hash() {
		t.Fatal("transaction was not added to the pool")
	}
	if err := <-runErr; err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
}

func TestBrowserTxSubprotocolInvalid(t *testing.T) {
	key, _ := crypto.GenerateKey()
	signer := types.LatestSignerForChainID(big.NewInt(1))
	tx, err := types.SignTx(types.NewTransaction(0, common.Address{1}, big.NewInt(0), params.TxGas, big.NewInt(1), nil), signer, key)
	if err != nil {
		t.Fatal(err)
	}

	pool := &stubTxPool{err: types.ErrInvalidSig}
	proto := NewProtocol(pool)

	app, srv := p2p.MsgPipe()
	defer app.Close()
	runErr := make(chan error, 1)
	go func() { runErr <- proto.Run(nil, srv) }()

	var packet TxSubmit
	if err := packet.Append(tx); err != nil {
		t.Fatal(err)
	}
	if err := p2p.Send(app, txSubmitMsg, packet); err != nil {
		t.Fatal(err)
	}
	msg, err := app.ReadMsg()
	if err != nil {
		t.Fatal(err)
	}
	var results []TxResult
	if err := msg.Decode(&results); err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Result != txResultInvalidTx {
		t.Fatalf("got results %v, want [%d]", results, txResultInvalidTx)
	}
	if err := <-runErr; err != p2p.DiscSubprotocolError {
		t.Fatalf("Run returned %v, want %v", err, p2p.DiscSubprotocolError)
	}
}

func TestBrowserTxSubprotocolMixedBatch(t *testing.T) {
	key, _ := crypto.GenerateKey()
	signer := types.LatestSignerForChainID(big.NewInt(1))
	txs := make([]*types.Transaction, 3)
	for i := range txs {
		tx, err := types.SignTx(types.NewTransaction(uint64(i), common.Address{byte(i + 1)}, big.NewInt(0), params.TxGas, big.NewInt(1), nil), signer, key)
		if err != nil {
			t.Fatal(err)
		}
		txs[i] = tx
	}

	pool := &stubTxPool{errs: []error{nil, txpool.ErrAlreadyKnown, types.ErrInvalidSig}}
	proto := NewProtocol(pool)
	app, srv := p2p.MsgPipe()
	defer app.Close()
	runErr := make(chan error, 1)
	go func() { runErr <- proto.Run(nil, srv) }()

	var packet TxSubmit
	for _, tx := range txs {
		if err := packet.Append(tx); err != nil {
			t.Fatal(err)
		}
	}
	if err := p2p.Send(app, txSubmitMsg, packet); err != nil {
		t.Fatal(err)
	}
	msg, err := app.ReadMsg()
	if err != nil {
		t.Fatal(err)
	}
	if msg.Code != txResultMsg {
		t.Fatalf("got reply code %d, want %d", msg.Code, txResultMsg)
	}
	var results []TxResult
	if err := msg.Decode(&results); err != nil {
		t.Fatal(err)
	}
	wantResults := []uint8{txResultOK, txResultAlreadyKnown, txResultInvalidTx}
	if len(results) != len(wantResults) {
		t.Fatalf("got %d results, want %d", len(results), len(wantResults))
	}
	for i, want := range wantResults {
		if results[i].Result != want {
			t.Fatalf("result[%d] = %d, want %d", i, results[i].Result, want)
		}
	}
	added := pool.addedTxs()
	if len(added) != len(txs) {
		t.Fatalf("got %d added transactions, want %d", len(added), len(txs))
	}
	for i := range txs {
		if added[i].Hash() != txs[i].Hash() {
			t.Fatalf("added[%d] hash %v, want %v", i, added[i].Hash(), txs[i].Hash())
		}
	}
	if err := <-runErr; err != p2p.DiscSubprotocolError {
		t.Fatalf("Run returned %v, want %v", err, p2p.DiscSubprotocolError)
	}
}

type failingWriteRW struct {
	msg      p2p.Msg
	writeErr error
}

func (f *failingWriteRW) ReadMsg() (p2p.Msg, error) { return f.msg, nil }
func (f *failingWriteRW) WriteMsg(p2p.Msg) error    { return f.writeErr }

type recordingBrowserMarker struct {
	marked bool
}

func (m *recordingBrowserMarker) MarkBrowserViolation() { m.marked = true }

func TestBrowserTxSubprotocolInvalidMarksPeerOnReplyWriteError(t *testing.T) {
	key, _ := crypto.GenerateKey()
	signer := types.LatestSignerForChainID(big.NewInt(1))
	tx, err := types.SignTx(types.NewTransaction(0, common.Address{1}, big.NewInt(0), params.TxGas, big.NewInt(1), nil), signer, key)
	if err != nil {
		t.Fatal(err)
	}
	var packet TxSubmit
	if err := packet.Append(tx); err != nil {
		t.Fatal(err)
	}
	payload, err := rlp.EncodeToBytes(packet)
	if err != nil {
		t.Fatal(err)
	}
	newMsg := func() p2p.Msg {
		return p2p.Msg{Code: txSubmitMsg, Size: uint32(len(payload)), Payload: bytes.NewReader(payload)}
	}
	writeErr := errors.New("reply write failed")

	marker := &recordingBrowserMarker{}
	err = handle(&stubTxPool{err: types.ErrInvalidSig}, marker, &failingWriteRW{msg: newMsg(), writeErr: writeErr})
	if !errors.Is(err, writeErr) {
		t.Fatalf("handle returned %v, want %v", err, writeErr)
	}
	if !marker.marked {
		t.Fatal("invalid submission was not recorded before the failed reply write")
	}

	marker = &recordingBrowserMarker{}
	err = handle(&stubTxPool{}, marker, &failingWriteRW{msg: newMsg()})
	if err != nil {
		t.Fatalf("valid submission returned %v", err)
	}
	if marker.marked {
		t.Fatal("valid submission marked the peer")
	}
}

type fakeMsgRW struct {
	msg p2p.Msg
}

func (f fakeMsgRW) ReadMsg() (p2p.Msg, error) { return f.msg, nil }
func (f fakeMsgRW) WriteMsg(p2p.Msg) error    { return nil }

type readErrRW struct {
	err error
}

func (r readErrRW) ReadMsg() (p2p.Msg, error) { return p2p.Msg{}, r.err }
func (r readErrRW) WriteMsg(p2p.Msg) error    { return nil }

func TestBrowserTxSubprotocolMalformedMessageMarksPeer(t *testing.T) {
	marker := &recordingBrowserMarker{}
	err := handle(&stubTxPool{}, marker, fakeMsgRW{msg: p2p.Msg{
		Code:    txResultMsg,
		Size:    1,
		Payload: bytes.NewReader([]byte{0xc0}),
	}})
	if err != p2p.DiscProtocolError {
		t.Fatalf("handle returned %v, want %v", err, p2p.DiscProtocolError)
	}
	if !marker.marked {
		t.Fatal("malformed submission was not marked as a browser violation")
	}

	readErr := errors.New("connection reset")
	marker = &recordingBrowserMarker{}
	if err := handle(&stubTxPool{}, marker, readErrRW{err: readErr}); !errors.Is(err, readErr) {
		t.Fatalf("handle returned %v, want %v", err, readErr)
	}
	if marker.marked {
		t.Fatal("ordinary read failure marked the peer")
	}
}

func TestReadTxSubmitMessageLimits(t *testing.T) {
	key, _ := crypto.GenerateKey()
	signer := types.LatestSignerForChainID(big.NewInt(1))
	tx, err := types.SignTx(types.NewTransaction(0, common.Address{1}, big.NewInt(0), params.TxGas, big.NewInt(1), nil), signer, key)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		rw   p2p.MsgReadWriter
	}{
		{
			name: "wrong message code",
			rw: fakeMsgRW{msg: p2p.Msg{
				Code:    txResultMsg,
				Size:    1,
				Payload: bytes.NewReader([]byte{0xc0}),
			}},
		},
		{
			name: "oversized message",
			rw: fakeMsgRW{msg: func() p2p.Msg {
				tx := types.NewTransaction(0, common.Address{1}, big.NewInt(0), params.TxGas, big.NewInt(1), make([]byte, maxSubmitSize))
				var packet TxSubmit
				if err := packet.Append(tx); err != nil {
					t.Fatal(err)
				}
				payload, err := rlp.EncodeToBytes(&packet)
				if err != nil {
					t.Fatal(err)
				}
				if len(payload) <= maxSubmitSize {
					t.Fatalf("oversized payload length = %d, want > %d", len(payload), maxSubmitSize)
				}
				return p2p.Msg{
					Code:    txSubmitMsg,
					Size:    uint32(len(payload)),
					Payload: bytes.NewReader(payload),
				}
			}()},
		},
		{
			name: "malformed list contents",
			rw: fakeMsgRW{msg: p2p.Msg{
				Code:    txSubmitMsg,
				Size:    2,
				Payload: bytes.NewReader([]byte{0xc1, 0xb8}),
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := readTxSubmitMessage(tt.rw); err != p2p.DiscProtocolError {
				t.Fatalf("error = %v, want %v", err, p2p.DiscProtocolError)
			}
		})
	}

	t.Run("too many transactions", func(t *testing.T) {
		app, srv := p2p.MsgPipe()
		defer app.Close()
		proto := NewProtocol(&stubTxPool{})
		runErr := make(chan error, 1)
		go func() { runErr <- proto.Run(nil, srv) }()

		var packet TxSubmit
		for i := 0; i <= maxSubmitCount; i++ {
			if err := packet.Append(tx); err != nil {
				t.Fatal(err)
			}
		}
		if err := p2p.Send(app, txSubmitMsg, packet); err != nil {
			t.Fatal(err)
		}
		if err := <-runErr; err != p2p.DiscProtocolError {
			t.Fatalf("Run returned %v, want %v", err, p2p.DiscProtocolError)
		}
	})
}

func TestTxResultCode(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want uint8
	}{
		{"ok", nil, txResultOK},
		{"already known", txpool.ErrAlreadyKnown, txResultAlreadyKnown},
		{"nonce too low", core.ErrNonceTooLow, txResultInvalidNonce},
		{"nonce too high", core.ErrNonceTooHigh, txResultInvalidNonce},
		{"nonce max", core.ErrNonceMax, txResultInvalidNonce},
		{"pending nonce too low", legacypool.ErrPendingNonceTooLow, txResultInvalidNonce},
		{"tip above fee cap", core.ErrTipAboveFeeCap, txResultInvalidFee},
		{"fee cap too low", core.ErrFeeCapTooLow, txResultInvalidFee},
		{"replacement underpriced", txpool.ErrReplaceUnderpriced, txResultInvalidFee},
		{"tip below minimum", txpool.ErrTxGasPriceTooLow, txResultGasPriceTooLow},
		{"zero gas price", txpool.ErrZeroGasPrice, txResultGasPriceTooLow},
		{"under min gas price", txpool.ErrUnderMinGasPrice, txResultGasPriceTooLow},
		{"insufficient funds", core.ErrInsufficientFunds, txResultInsufficientFunds},
		{"insufficient transfer funds", core.ErrInsufficientFundsForTransfer, txResultInsufficientFunds},
		{"negative value", txpool.ErrNegativeValue, txResultInsufficientFunds},
		{"gas limit", txpool.ErrGasLimit, txResultInvalidGasLimit},
		{"gas limit too high", core.ErrGasLimitTooHigh, txResultInvalidGasLimit},
		{"intrinsic gas", core.ErrIntrinsicGas, txResultInvalidGasLimit},
		{"underpriced", txpool.ErrUnderpriced, txResultPoolError},
		{"pool overflow", txpool.ErrTxPoolOverflow, txResultPoolError},
		{"legacy pool overflow", legacypool.ErrTxPoolOverflow, txResultPoolError},
		{"account limit", txpool.ErrAccountLimitExceeded, txResultPoolError},
		{"invalid sender", txpool.ErrInvalidSender, txResultInvalidTx},
		{"unknown", types.ErrInvalidSig, txResultInvalidTx},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := txResultCode(tt.err); got != tt.want {
				t.Fatalf("txResultCode(%v) = %d, want %d", tt.err, got, tt.want)
			}
		})
	}
}
