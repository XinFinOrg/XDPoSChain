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

package xmss

import "encoding/binary"

// Address types, RFC 8391 section 2.5.
const (
	adrsOTS   = 0
	adrsLTree = 1
	adrsTree  = 2
)

// adrs is the 32-byte hash address of RFC 8391 section 2.5: eight big-endian
// 32-bit words. Single-tree XMSS keeps the layer and tree words at zero.
//
//	word 3: type
//	OTS:   4 OTS index,   5 chain,       6 hash,       7 keyAndMask
//	LTree: 4 L-tree index,5 tree height, 6 tree index, 7 keyAndMask
//	Tree:  4 padding,     5 tree height, 6 tree index, 7 keyAndMask
type adrs [32]byte

func (a *adrs) word(i int, v uint32) { binary.BigEndian.PutUint32(a[4*i:], v) }

func (a *adrs) bytes() []byte { return a[:] }

// setType sets the type word and zeroes words 4..7, as the RFC requires.
func (a *adrs) setType(t uint32) {
	a.word(3, t)
	for i := 16; i < 32; i++ {
		a[i] = 0
	}
}

func (a *adrs) setOTS(i uint32)        { a.word(4, i) }
func (a *adrs) setLTree(i uint32)      { a.word(4, i) }
func (a *adrs) setChain(i uint32)      { a.word(5, i) }
func (a *adrs) setTreeHeight(i uint32) { a.word(5, i) }
func (a *adrs) setHash(i uint32)       { a.word(6, i) }
func (a *adrs) setTreeIndex(i uint32)  { a.word(6, i) }
func (a *adrs) setKeyAndMask(i uint32) { a.word(7, i) }
