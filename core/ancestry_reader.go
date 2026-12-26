// Copyright 2026 The XDPoSChain Authors
// This file is part of the XDPoSChain library.
//
// The XDPoSChain library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The XDPoSChain library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the XDPoSChain library. If not, see <http://www.gnu.org/licenses/>.

package core

import (
	"sync"

	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// ancestryReader is a chain reader that resolves block numbers up to header through the parents
// of header instead of the canonical index. While fast sync runs, that index can name another
// branch: a header chain left by an earlier cycle keeps it until the new one is heavier.
//
// The engine keeps the reader that initialises it, for its timeout worker. So the reader is safe
// for concurrent use and leaves the numbers above header to the canonical index.
type ancestryReader struct {
	*BlockChain

	header *types.Header

	lock    sync.Mutex
	walked  map[uint64]*types.Header
	lowest  *types.Header
	missing bool
}

var _ consensus.ChainReader = (*ancestryReader)(nil)

func newAncestryReader(bc *BlockChain, header *types.Header) *ancestryReader {
	return &ancestryReader{
		BlockChain: bc,
		header:     header,
		walked:     map[uint64]*types.Header{header.Number.Uint64(): header},
		lowest:     header,
	}
}

func (r *ancestryReader) GetHeaderByNumber(number uint64) *types.Header {
	if number > r.header.Number.Uint64() {
		return r.BlockChain.GetHeaderByNumber(number)
	}
	r.lock.Lock()
	defer r.lock.Unlock()
	for lowest := r.lowest.Number.Uint64(); lowest > number; lowest-- {
		parent := r.GetHeader(r.lowest.ParentHash, lowest-1)
		if parent == nil {
			r.missing = true
			return nil
		}
		r.walked[lowest-1] = parent
		r.lowest = parent
	}
	return r.walked[number]
}

// missingAncestor returns the height of the ancestor a lookup needed and this node does not
// store, if there was one.
func (r *ancestryReader) missingAncestor() (uint64, bool) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if !r.missing {
		return 0, false
	}
	return r.lowest.Number.Uint64() - 1, true
}
