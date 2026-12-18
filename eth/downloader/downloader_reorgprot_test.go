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
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/log"
)

func TestDelayReorgProtectedHeaders(t *testing.T) {
	batch := func(from, count uint64) []*types.Header {
		headers := make([]*types.Header, count)
		for i := range headers {
			headers[i] = &types.Header{Number: new(big.Int).SetUint64(from + uint64(i))}
		}
		return headers
	}
	const head = 100
	tests := []struct {
		name    string
		head    uint64
		headers []*types.Header
		want    int
	}{
		{
			name: "empty batch",
			head: head,
		},
		{
			name:    "batch behind the head",
			head:    head,
			headers: batch(head-10, 5),
			want:    5,
		},
		{
			name:    "batch reaching the threshold exactly",
			head:    head,
			headers: batch(head+1, uint64(reorgProtThreshold)), // last = head+threshold
			want:    reorgProtThreshold,
		},
		{
			name:    "batch one past the threshold",
			head:    head,
			headers: batch(head+1, uint64(reorgProtThreshold+1)),
			want:    reorgProtThreshold + 1 - reorgProtHeaderDelay,
		},
		{
			name:    "full size batch",
			head:    head,
			headers: batch(head+1, uint64(MaxHeaderFetch)),
			want:    MaxHeaderFetch - reorgProtHeaderDelay,
		},
		{
			name:    "batch one header past the delay",
			head:    head,
			headers: batch(uint64(head+reorgProtThreshold-reorgProtHeaderDelay+1), uint64(reorgProtHeaderDelay+1)), // last = head+threshold+1
			want:    1,
		},
		{
			name:    "batch exactly the delay",
			head:    head,
			headers: batch(uint64(head+reorgProtThreshold-reorgProtHeaderDelay+2), uint64(reorgProtHeaderDelay)), // last = head+threshold+1
			want:    reorgProtHeaderDelay,
		},
		{
			name:    "single header batch",
			head:    head,
			headers: batch(uint64(head+reorgProtThreshold+1), 1), // last = head+threshold+1
			want:    1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kept := delayReorgProtectedHeaders(log.New(), "", tt.head, tt.headers)
			if len(kept) != tt.want {
				t.Fatalf("delayReorgProtectedHeaders(head=%d, %d headers): kept %d headers, want %d",
					tt.head, len(tt.headers), len(kept), tt.want)
			}
			for i := range kept {
				if kept[i] != tt.headers[i] {
					t.Fatalf("delayReorgProtectedHeaders(head=%d, %d headers): kept header %d is not the batch's header at that index",
						tt.head, len(tt.headers), i)
				}
			}
		})
	}
}
