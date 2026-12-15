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

// WOTS+ parameters for n = 32, w = 16 (RFC 8391 section 3.1.1).
const (
	wotsW    = 16
	wotsLogW = 4
	wotsLen1 = 8 * N / wotsLogW // 64 message digits
	wotsLen2 = 3                // floor(log2(len1*(w-1))/log2(w)) + 1
	wotsLen  = wotsLen1 + wotsLen2

	// WOTSSize is the byte length of a WOTS+ signature or public key.
	WOTSSize = wotsLen * N
)

// chain applies F steps times to x, starting at chain position start
// (RFC 8391 Algorithm 2). a must be an OTS address with OTS index and chain
// set. x is overwritten with the result.
func (h *hasher) chain(x []byte, start, steps int, pubSeed []byte, a *adrs) {
	var key, bm, tmp [N]byte
	for j := start; j < start+steps; j++ {
		a.setHash(uint32(j))
		a.setKeyAndMask(0)
		h.prf(key[:], pubSeed, a.bytes())
		a.setKeyAndMask(1)
		h.prf(bm[:], pubSeed, a.bytes())
		for i := 0; i < N; i++ {
			tmp[i] = x[i] ^ bm[i]
		}
		h.f(x, key[:], tmp[:])
	}
}

// baseW splits msg into its base-16 digits and appends the checksum digits
// (RFC 8391 Algorithms 1 and 5).
func baseW(msg []byte) [wotsLen]int {
	var d [wotsLen]int
	for i := 0; i < wotsLen1/2; i++ {
		d[2*i] = int(msg[i] >> 4)
		d[2*i+1] = int(msg[i] & 0x0f)
	}
	csum := 0
	for i := 0; i < wotsLen1; i++ {
		csum += wotsW - 1 - d[i]
	}
	// Shift left by 8 - ((len2 * lg(w)) % 8) = 4 and take three nibbles of
	// the resulting two bytes.
	csum <<= 4
	d[wotsLen1] = (csum >> 12) & 0x0f
	d[wotsLen1+1] = (csum >> 8) & 0x0f
	d[wotsLen1+2] = (csum >> 4) & 0x0f
	return d
}

// wotsPK writes the WOTS+ public key of the given leaf into pk (WOTSSize
// bytes).
func (h *hasher) wotsPK(pk []byte, skSeed, pubSeed []byte, leaf uint32) {
	var a adrs
	a.setType(adrsOTS)
	a.setOTS(leaf)
	for i := 0; i < wotsLen; i++ {
		a.setChain(uint32(i))
		a.setHash(0)
		a.setKeyAndMask(0)
		x := pk[i*N : (i+1)*N]
		h.prfKeygen(x, skSeed, pubSeed, &a)
		h.chain(x, 0, wotsW-1, pubSeed, &a)
	}
}

// wotsSign writes the WOTS+ signature of the N-byte digest into sig.
func (h *hasher) wotsSign(sig []byte, digest, skSeed, pubSeed []byte, leaf uint32) {
	d := baseW(digest)
	var a adrs
	a.setType(adrsOTS)
	a.setOTS(leaf)
	for i := 0; i < wotsLen; i++ {
		a.setChain(uint32(i))
		a.setHash(0)
		a.setKeyAndMask(0)
		x := sig[i*N : (i+1)*N]
		h.prfKeygen(x, skSeed, pubSeed, &a)
		h.chain(x, 0, d[i], pubSeed, &a)
	}
}

// wotsPKFromSig recomputes the WOTS+ public key from a signature.
func (h *hasher) wotsPKFromSig(pk []byte, sig, digest, pubSeed []byte, leaf uint32) {
	d := baseW(digest)
	copy(pk, sig)
	var a adrs
	a.setType(adrsOTS)
	a.setOTS(leaf)
	for i := 0; i < wotsLen; i++ {
		a.setChain(uint32(i))
		h.chain(pk[i*N:(i+1)*N], d[i], wotsW-1-d[i], pubSeed, &a)
	}
}

// lTree compresses a WOTS+ public key into one leaf node (RFC 8391
// Algorithm 8). pk is used as scratch space and is destroyed.
func (h *hasher) lTree(out []byte, pk []byte, pubSeed []byte, leaf uint32) {
	var a adrs
	a.setType(adrsLTree)
	a.setLTree(leaf)
	l := wotsLen
	height := uint32(0)
	for l > 1 {
		a.setTreeHeight(height)
		for i := 0; i < l/2; i++ {
			a.setTreeIndex(uint32(i))
			h.randHash(pk[i*N:(i+1)*N], pk[2*i*N:(2*i+1)*N], pk[(2*i+1)*N:(2*i+2)*N], pubSeed, &a)
		}
		if l%2 == 1 {
			copy(pk[(l/2)*N:(l/2+1)*N], pk[(l-1)*N:l*N])
		}
		l = (l + 1) / 2
		height++
	}
	copy(out, pk[:N])
}
