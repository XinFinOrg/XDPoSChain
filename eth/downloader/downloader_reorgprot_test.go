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
)

func TestReorgProtectionCut(t *testing.T) {
	batch := func(from, count uint64) []*types.Header {
		headers := make([]*types.Header, count)
		for i := range headers {
			headers[i] = &types.Header{Number: new(big.Int).SetUint64(from + uint64(i))}
		}
		return headers
	}
	tests := []struct {
		name        string
		head        uint64
		headers     []*types.Header
		wantCut     int
		wantApplied bool
	}{
		{
			name: "empty batch",
			head: 100,
		},
		{
			name:    "batch behind the head",
			head:    100,
			headers: batch(90, 5),
		},
		{
			name:    "batch reaching the threshold exactly",
			head:    100,
			headers: batch(101, uint64(reorgProtThreshold)), // last = head+threshold
		},
		{
			name:        "batch one past the threshold",
			head:        100,
			headers:     batch(101, uint64(reorgProtThreshold+1)),
			wantCut:     reorgProtHeaderDelay,
			wantApplied: true,
		},
		{
			name:        "full size batch",
			head:        100,
			headers:     batch(101, uint64(MaxHeaderFetch)),
			wantCut:     reorgProtHeaderDelay,
			wantApplied: true,
		},
		{
			name:        "batch one header past the delay",
			head:        100,
			headers:     batch(147, uint64(reorgProtHeaderDelay+1)), // last = head+threshold+1
			wantCut:     reorgProtHeaderDelay,
			wantApplied: true,
		},
		{
			name:        "batch exactly the delay",
			head:        100,
			headers:     batch(148, uint64(reorgProtHeaderDelay)), // last = head+threshold+1
			wantCut:     0,
			wantApplied: true,
		},
		{
			name:        "single header batch",
			head:        100,
			headers:     batch(149, 1),
			wantCut:     0,
			wantApplied: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cut, applied := reorgProtectionCut(tt.head, tt.headers)
			if cut != tt.wantCut || applied != tt.wantApplied {
				t.Fatalf("reorgProtectionCut(head=%d, %d headers): have (%d, %t), want (%d, %t)",
					tt.head, len(tt.headers), cut, applied, tt.wantCut, tt.wantApplied)
			}
		})
	}
}
