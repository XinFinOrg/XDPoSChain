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

package eth

import (
	"bytes"
	"math/big"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/p2p"
	"github.com/XinFinOrg/XDPoSChain/rlp"
	"github.com/XinFinOrg/XDPoSChain/trie"
)

// handlerMeta runs one xdc/166 handler against a live dispatcher and returns the
// metadata the handler attached to the delivered response.
func handlerMeta(t *testing.T, requestCode, responseCode uint64, data interface{}, payload []byte, handle func(*Peer, p2p.Msg) error) interface{} {
	t.Helper()

	peer, app := newDispatcherTestPeer(t)

	sink := make(chan *Response, 1)
	req := &Request{
		id:   1,
		sink: sink,
		code: requestCode,
		want: responseCode,
		data: data,
	}
	dispatchTestRequest(t, peer, app, req)

	msg := p2p.Msg{
		Code:    responseCode,
		Size:    uint32(len(payload)),
		Payload: bytes.NewReader(payload),
	}
	resErr := make(chan error, 1)
	go func() { resErr <- handle(peer, msg) }()

	var res *Response
	select {
	case res = <-sink:
	case <-time.After(3 * time.Second):
		t.Fatal("response not delivered")
	}
	meta := res.Meta
	res.Done <- nil

	select {
	case err := <-resErr:
		if err != nil {
			t.Fatalf("handler failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("handler hung after the response was acknowledged")
	}
	return meta
}

// TestHandleBlockHeaders66Meta checks that the header hashes computed on the
// reader thread equal the hashes of the delivered headers.
func TestHandleBlockHeaders66Meta(t *testing.T) {
	headers := make([]*types.Header, 3)
	for i := range headers {
		headers[i] = &types.Header{
			Number:     big.NewInt(int64(i + 1)),
			Difficulty: big.NewInt(1),
			GasLimit:   10_000_000,
			Time:       uint64(i),
		}
	}
	payload, err := rlp.EncodeToBytes(&BlockHeadersPacket166{
		RequestId:          1,
		BlockHeadersPacket: BlockHeadersPacket(headers),
	})
	if err != nil {
		t.Fatalf("failed to encode headers: %v", err)
	}
	meta := handlerMeta(t, GetBlockHeadersMsg, BlockHeadersMsg, &GetBlockHeadersPacket166{
		RequestId: 1,
		GetBlockHeadersPacket: &GetBlockHeadersPacket{
			Amount: uint64(len(headers)),
		},
	}, payload, func(peer *Peer, msg p2p.Msg) error {
		return handleBlockHeaders66(nil, msg, peer)
	})
	hashes, ok := meta.([]common.Hash)
	if !ok {
		t.Fatalf("metadata type mismatch: have %T, want []common.Hash", meta)
	}
	if len(hashes) != len(headers) {
		t.Fatalf("metadata count mismatch: have %d, want %d", len(hashes), len(headers))
	}
	for i, header := range headers {
		if have, want := hashes[i], header.Hash(); have != want {
			t.Fatalf("header %d hash mismatch: have %x, want %x", i, have, want)
		}
	}
}

// TestHandleBlockBodies66Meta checks that the transaction and uncle hashes
// computed on the reader thread equal the ones derived from the delivered
// bodies.
func TestHandleBlockBodies66Meta(t *testing.T) {
	txs := types.Transactions{
		types.NewTransaction(0, common.Address{0x01}, big.NewInt(1), 21000, big.NewInt(1), nil),
		types.NewTransaction(1, common.Address{0x02}, big.NewInt(2), 21000, big.NewInt(1), nil),
	}
	uncle := &types.Header{Number: big.NewInt(1), Difficulty: big.NewInt(1)}
	bodies := BlockBodiesPacket{
		{Transactions: txs, Uncles: []*types.Header{uncle}},
		{Transactions: txs[1:]},
		{Transactions: nil},
	}
	payload, err := rlp.EncodeToBytes(&BlockBodiesPacket166{
		RequestId:         1,
		BlockBodiesPacket: bodies,
	})
	if err != nil {
		t.Fatalf("failed to encode bodies: %v", err)
	}
	meta := handlerMeta(t, GetBlockBodiesMsg, BlockBodiesMsg, &GetBlockBodiesPacket166{
		RequestId:            1,
		GetBlockBodiesPacket: make([]common.Hash, len(bodies)),
	}, payload, func(peer *Peer, msg p2p.Msg) error {
		return handleBlockBodies66(nil, msg, peer)
	})
	hashsets, ok := meta.([][]common.Hash)
	if !ok {
		t.Fatalf("metadata type mismatch: have %T, want [][]common.Hash", meta)
	}
	if len(hashsets) != 2 {
		t.Fatalf("metadata set count mismatch: have %d, want 2", len(hashsets))
	}
	if len(hashsets[0]) != len(bodies) || len(hashsets[1]) != len(bodies) {
		t.Fatalf("metadata count mismatch: have %d/%d, want %d", len(hashsets[0]), len(hashsets[1]), len(bodies))
	}
	hasher := trie.NewStackTrie(nil)
	for i, body := range bodies {
		if have, want := hashsets[0][i], types.DeriveSha(types.Transactions(body.Transactions), hasher); have != want {
			t.Fatalf("body %d tx hash mismatch: have %x, want %x", i, have, want)
		}
		if have, want := hashsets[1][i], types.CalcUncleHash(body.Uncles); have != want {
			t.Fatalf("body %d uncle hash mismatch: have %x, want %x", i, have, want)
		}
	}
}

// TestHandleReceipts66Meta checks that the receipt hashes computed on the
// reader thread equal the ones derived from the delivered receipts.
func TestHandleReceipts66Meta(t *testing.T) {
	receipts := ReceiptsPacket{
		{{Type: types.LegacyTxType, Status: 1, CumulativeGasUsed: 21000}},
		{{Type: types.LegacyTxType, Status: 1, CumulativeGasUsed: 21000}, {Type: types.LegacyTxType, Status: 0, CumulativeGasUsed: 42000}},
		{},
	}
	payload, err := rlp.EncodeToBytes(&ReceiptsPacket166{
		RequestId:      1,
		ReceiptsPacket: receipts,
	})
	if err != nil {
		t.Fatalf("failed to encode receipts: %v", err)
	}
	meta := handlerMeta(t, GetReceiptsMsg, ReceiptsMsg, &GetReceiptsPacket166{
		RequestId:         1,
		GetReceiptsPacket: make([]common.Hash, len(receipts)),
	}, payload, func(peer *Peer, msg p2p.Msg) error {
		return handleReceipts66(nil, msg, peer)
	})
	hashes, ok := meta.([]common.Hash)
	if !ok {
		t.Fatalf("metadata type mismatch: have %T, want []common.Hash", meta)
	}
	if len(hashes) != len(receipts) {
		t.Fatalf("metadata count mismatch: have %d, want %d", len(hashes), len(receipts))
	}
	hasher := trie.NewStackTrie(nil)
	for i, receipt := range receipts {
		if have, want := hashes[i], types.DeriveSha(types.Receipts(receipt), hasher); have != want {
			t.Fatalf("receipt %d hash mismatch: have %x, want %x", i, have, want)
		}
	}
}

// TestHandleBlockBodies66MetaBounded checks that metadata hashing stops at the
// number of bodies the request asked for, so an overlong reply cannot force
// work on the whole payload.
func TestHandleBlockBodies66MetaBounded(t *testing.T) {
	txs := types.Transactions{
		types.NewTransaction(0, common.Address{0x01}, big.NewInt(1), 21000, big.NewInt(1), nil),
	}
	bodies := BlockBodiesPacket{
		{Transactions: txs},
		{Transactions: txs},
		{Transactions: txs},
	}
	payload, err := rlp.EncodeToBytes(&BlockBodiesPacket166{
		RequestId:         1,
		BlockBodiesPacket: bodies,
	})
	if err != nil {
		t.Fatalf("failed to encode bodies: %v", err)
	}
	meta := handlerMeta(t, GetBlockBodiesMsg, BlockBodiesMsg, &GetBlockBodiesPacket166{
		RequestId:            1,
		GetBlockBodiesPacket: make([]common.Hash, 1), // One body requested.
	}, payload, func(peer *Peer, msg p2p.Msg) error {
		return handleBlockBodies66(nil, msg, peer)
	})
	hashsets, ok := meta.([][]common.Hash)
	if !ok {
		t.Fatalf("metadata type mismatch: have %T, want [][]common.Hash", meta)
	}
	if len(hashsets[0]) != 1 || len(hashsets[1]) != 1 {
		t.Fatalf("metadata count mismatch: have %d/%d, want 1/1", len(hashsets[0]), len(hashsets[1]))
	}
	if want := types.DeriveSha(types.Transactions(bodies[0].Transactions), trie.NewStackTrie(nil)); hashsets[0][0] != want {
		t.Fatalf("tx hash mismatch: have %x, want %x", hashsets[0][0], want)
	}
	if want := types.CalcUncleHash(bodies[0].Uncles); hashsets[1][0] != want {
		t.Fatalf("uncle hash mismatch: have %x, want %x", hashsets[1][0], want)
	}
}

// TestHandleReceipts66MetaBounded checks that metadata hashing stops at the
// number of receipts the request asked for.
func TestHandleReceipts66MetaBounded(t *testing.T) {
	receipts := ReceiptsPacket{
		{{Type: types.LegacyTxType, Status: 1, CumulativeGasUsed: 21000}},
		{{Type: types.LegacyTxType, Status: 1, CumulativeGasUsed: 21000}},
		{{Type: types.LegacyTxType, Status: 1, CumulativeGasUsed: 21000}},
	}
	payload, err := rlp.EncodeToBytes(&ReceiptsPacket166{
		RequestId:      1,
		ReceiptsPacket: receipts,
	})
	if err != nil {
		t.Fatalf("failed to encode receipts: %v", err)
	}
	meta := handlerMeta(t, GetReceiptsMsg, ReceiptsMsg, &GetReceiptsPacket166{
		RequestId:         1,
		GetReceiptsPacket: make([]common.Hash, 1), // One receipt list requested.
	}, payload, func(peer *Peer, msg p2p.Msg) error {
		return handleReceipts66(nil, msg, peer)
	})
	hashes, ok := meta.([]common.Hash)
	if !ok {
		t.Fatalf("metadata type mismatch: have %T, want []common.Hash", meta)
	}
	if len(hashes) != 1 {
		t.Fatalf("metadata count mismatch: have %d, want 1", len(hashes))
	}
	if want := types.DeriveSha(types.Receipts(receipts[0]), trie.NewStackTrie(nil)); hashes[0] != want {
		t.Fatalf("receipt hash mismatch: have %x, want %x", hashes[0], want)
	}
}
