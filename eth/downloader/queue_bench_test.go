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

package downloader

import (
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/trie"
)

func BenchmarkQueueDeliverHeaders(b *testing.B) {
	blocks, _ := makeChain(MaxHeaderFetch, 0, testGenesis, false)
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}
	hashes := headersToHashes(headers)
	skeleton := []*types.Header{headers[len(headers)-1]}
	room := make(chan *headerTask, 1)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		q := newQueue(blockCacheMaxItems, blockCacheMaxItems)
		q.ScheduleSkeleton(1, skeleton)
		peer := dummyPeer("peer")
		if req := q.ReserveHeaders(peer, 1); req == nil {
			b.Fatal("failed to reserve skeleton fill")
		}
		b.StartTimer()

		if _, err := q.DeliverHeaders(peer.id, headers, hashes, room); err != nil {
			b.Fatal(err)
		}
		<-room
	}
}

func BenchmarkQueueDeliverBodies(b *testing.B) {
	blocks, _ := makeChain(MaxBodyFetch, 0, testGenesis, false)
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}
	hashes := headersToHashes(headers)

	var (
		txHashes    = make([]common.Hash, len(blocks))
		uncleHashes = make([]common.Hash, len(blocks))
	)
	hasher := trie.NewStackTrie(nil)
	for i, block := range blocks {
		txHashes[i] = types.DeriveSha(block.Transactions(), hasher)
		uncleHashes[i] = types.CalcUncleHash(block.Uncles())
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		q := newQueue(blockCacheMaxItems, blockCacheMaxItems)
		q.Prepare(1, FastSync)
		q.Schedule(headers, hashes, 1)
		peer := dummyPeer("peer")
		req, _, _ := q.ReserveBodies(peer, MaxBodyFetch)
		if req == nil {
			b.Fatal("failed to reserve bodies")
		}
		var (
			txs       = make([][]*types.Transaction, len(req.Headers))
			txList    = make([]common.Hash, len(req.Headers))
			uncles    = make([][]*types.Header, len(req.Headers))
			uncleList = make([]common.Hash, len(req.Headers))
		)
		for j, header := range req.Headers {
			block := blocks[header.Number.Uint64()-1]
			txs[j], uncles[j] = block.Transactions(), block.Uncles()
			txList[j], uncleList[j] = txHashes[header.Number.Uint64()-1], uncleHashes[header.Number.Uint64()-1]
		}
		b.StartTimer()

		if _, err := q.DeliverBodies(peer.id, txs, txList, uncles, uncleList); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkQueueDeliverReceipts(b *testing.B) {
	blocks, receipts := makeChain(MaxReceiptFetch, 0, testGenesis, false)
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}
	hashes := headersToHashes(headers)

	var (
		receiptHashes = make([]common.Hash, len(blocks))
		hasher        = trie.NewStackTrie(nil)
	)
	for i, receipt := range receipts {
		receiptHashes[i] = types.DeriveSha(receipt, hasher)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		q := newQueue(blockCacheMaxItems, blockCacheMaxItems)
		q.Prepare(1, FastSync)
		q.Schedule(headers, hashes, 1)
		peer := dummyPeer("peer")
		req, _, _ := q.ReserveReceipts(peer, MaxReceiptFetch)
		if req == nil {
			b.Fatal("failed to reserve receipts")
		}
		var (
			rcs      = make([][]*types.Receipt, len(req.Headers))
			hashList = make([]common.Hash, len(req.Headers))
		)
		for j, header := range req.Headers {
			rcs[j] = receipts[header.Number.Uint64()-1]
			hashList[j] = receiptHashes[header.Number.Uint64()-1]
		}
		b.StartTimer()

		if _, err := q.DeliverReceipts(peer.id, rcs, hashList); err != nil {
			b.Fatal(err)
		}
	}
}
