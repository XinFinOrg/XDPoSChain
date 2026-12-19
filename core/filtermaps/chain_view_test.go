// Copyright 2025 The go-ethereum Authors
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

package filtermaps

import (
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// reorgTestChain is a minimal blockchain whose canonical chain can be replaced
// after a ChainView is created.
type reorgTestChain struct {
	canonical      map[uint64]common.Hash
	headers        map[common.Hash]*types.Header
	canonicalCalls int
	canonicalHook  func(number uint64, hash common.Hash)
}

func (c *reorgTestChain) GetHeader(hash common.Hash, number uint64) *types.Header {
	return c.headers[hash]
}

func (c *reorgTestChain) GetCanonicalHash(number uint64) common.Hash {
	c.canonicalCalls++
	hash := c.canonical[number]
	if c.canonicalHook != nil {
		c.canonicalHook(number, hash)
	}
	return hash
}

func (c *reorgTestChain) GetReceiptsByHash(hash common.Hash) types.Receipts {
	return nil
}

func (c *reorgTestChain) GetRawReceipts(hash common.Hash, number uint64) types.Receipts {
	return nil
}

func testBlockHash(tag byte, number uint64) common.Hash {
	var hash common.Hash
	hash[0] = tag
	hash[31] = byte(number)
	return hash
}

// TestChainViewBlockHashPinnedAncestry checks that a height below the cached
// section resolves to the view's parent ancestry when the cached tail is no
// longer canonical.
func TestChainViewBlockHashPinnedAncestry(t *testing.T) {
	const head = uint64(20)
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
	}
	chainA := make(map[uint64]common.Hash)
	chainC := make(map[uint64]common.Hash)
	for n := uint64(0); n <= head; n++ {
		hashA := testBlockHash(0xa, n)
		var parent common.Hash
		if n > 0 {
			parent = testBlockHash(0xa, n-1)
		}
		chain.headers[hashA] = &types.Header{ParentHash: parent}
		chainA[n] = hashA
		if n >= 5 {
			chainC[n] = testBlockHash(0xc, n)
		} else {
			chainC[n] = hashA
		}
		chain.canonical[n] = hashA
	}
	view := NewChainView(chain, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	for n, hash := range chainC {
		chain.canonical[n] = hash
	}
	chain.canonicalCalls = 0
	if got := view.BlockHash(5); got != chainA[5] {
		t.Fatalf("BlockHash(5) = %x, want pinned %x", got, chainA[5])
	}
	if chain.canonicalCalls == 0 {
		t.Fatal("reorg fallback did not recheck canonical chain")
	}
	if want := int(head - 4 + 1); len(view.hashes) != want {
		t.Fatalf("deep block hash lookup cached %d hashes, want %d", len(view.hashes), want)
	}
}

// TestChainViewBlockHashRetryPinnedAncestry checks that after a tail mismatch
// the retry resolves from pinned parent headers rather than reading canonical
// hashes again.
func TestChainViewBlockHashRetryPinnedAncestry(t *testing.T) {
	const head = uint64(20)
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
	}
	chainA := make(map[uint64]common.Hash)
	chainB := make(map[uint64]common.Hash)
	chainC := make(map[uint64]common.Hash)
	chainD := make(map[uint64]common.Hash)
	for n := uint64(0); n <= head; n++ {
		hashA := testBlockHash(0xa, n)
		var parent common.Hash
		if n > 0 {
			parent = testBlockHash(0xa, n-1)
		}
		chain.headers[hashA] = &types.Header{ParentHash: parent}
		chainA[n] = hashA
		if n <= 10 {
			chainB[n] = hashA
		} else {
			chainB[n] = testBlockHash(0xb, n)
		}
		if n <= 4 {
			chainC[n] = hashA
		} else {
			chainC[n] = testBlockHash(0xc, n)
		}
		if n <= 10 {
			chainD[n] = hashA
		} else {
			chainD[n] = testBlockHash(0xd, n)
		}
		chain.canonical[n] = hashA
	}
	view := NewChainView(chain, head, chainA[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	setCanonical := func(hashes map[uint64]common.Hash) {
		for n, hash := range hashes {
			chain.canonical[n] = hash
		}
	}
	state := "A"
	chain.canonicalHook = func(number uint64, hash common.Hash) {
		switch state {
		case "A":
			if number == 5 {
				setCanonical(chainB)
				state = "B"
			}
		case "B":
			if number == 10 && hash == chainA[10] {
				setCanonical(chainC)
				state = "C"
			}
		case "C":
			if number == 5 {
				setCanonical(chainD)
				state = "D"
			}
		}
	}
	if got := view.BlockHash(5); got != chainA[5] {
		t.Fatalf("BlockHash(5) = %x, want pinned %x", got, chainA[5])
	}
	if state != "C" {
		t.Fatalf("retry read canonical hash after reorg, state = %s", state)
	}
}

// TestChainViewBlockHashCanonicalFastPath checks that a stable canonical tail
// resolves deep heights with canonical hash lookups without caching ancestors.
func TestChainViewBlockHashCanonicalFastPath(t *testing.T) {
	const head = uint64(20)
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
	}
	for n := uint64(0); n <= head; n++ {
		hash := testBlockHash(0xa, n)
		var parent common.Hash
		if n > 0 {
			parent = testBlockHash(0xa, n-1)
		}
		chain.headers[hash] = &types.Header{ParentHash: parent}
		chain.canonical[n] = hash
	}
	view := NewChainView(chain, head, chain.canonical[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	chain.canonicalCalls = 0
	if got := view.BlockHash(5); got != chain.canonical[5] {
		t.Fatalf("BlockHash(5) = %x, want %x", got, chain.canonical[5])
	}
	if chain.canonicalCalls != 2 {
		t.Fatalf("deep block hash lookup read %d canonical hashes, want 2", chain.canonicalCalls)
	}
	if len(view.hashes) != 1 {
		t.Fatalf("deep block hash lookup cached %d hashes, want 1", len(view.hashes))
	}
}

// TestChainViewBlockHashInterrupt checks that an interrupted ancestry walk
// keeps its cached progress and can be resumed later.
func TestChainViewBlockHashInterrupt(t *testing.T) {
	const head = uint64(10)
	chain := &reorgTestChain{
		canonical: make(map[uint64]common.Hash),
		headers:   make(map[common.Hash]*types.Header),
	}
	for n := uint64(0); n <= head; n++ {
		hash := testBlockHash(0xa, n)
		var parent common.Hash
		if n > 0 {
			parent = testBlockHash(0xa, n-1)
		}
		chain.headers[hash] = &types.Header{ParentHash: parent}
		chain.canonical[n] = hash
	}
	view := NewChainView(chain, head, chain.canonical[head])
	if view == nil {
		t.Fatal("failed to create chain view")
	}
	for n := uint64(5); n <= head; n++ {
		chain.canonical[n] = testBlockHash(0xc, n)
	}
	calls := 0
	if _, ok := view.blockHashWhile(2, func() bool {
		calls++
		return calls > 3
	}); ok {
		t.Fatal("interrupted walk completed")
	}
	if len(view.hashes) != 3 {
		t.Fatalf("interrupted walk cached %d hashes, want 3", len(view.hashes))
	}
	if got := view.BlockHash(2); got != testBlockHash(0xa, 2) {
		t.Fatalf("resumed BlockHash(2) = %x, want %x", got, testBlockHash(0xa, 2))
	}
}
