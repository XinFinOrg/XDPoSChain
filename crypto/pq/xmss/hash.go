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

import (
	"crypto/sha256"
	"encoding/binary"
)

// N is the security parameter in bytes: the size of every hash output, seed
// and WOTS+ chain value (RFC 8391, XMSS-SHA2_*_256).
const N = 32

// Domain separators of the keyed hash functions, RFC 8391 section 5.1 and
// NIST SP 800-208 section 5.1 (PRF_keygen).
const (
	padF         = 0
	padH         = 1
	padHmsg      = 2
	padPRF       = 3
	padPRFKeygen = 4
)

// hasher holds a reusable buffer so the hot loops (chains, trees) do not
// allocate on every call. A hasher is not safe for concurrent use.
type hasher struct {
	buf []byte
}

func newHasher() *hasher {
	// Largest input: PRF_keygen = toByte(4,32) || SK_SEED || PUB_SEED || ADRS.
	return &hasher{buf: make([]byte, 0, 4*N)}
}

func (h *hasher) sum(out []byte, pad byte, parts ...[]byte) {
	b := h.buf[:N]
	for i := range b {
		b[i] = 0
	}
	b[N-1] = pad
	for _, p := range parts {
		b = append(b, p...)
	}
	h.buf = b[:0]
	s := sha256.Sum256(b)
	copy(out, s[:])
}

// f is the chaining function F(KEY, M), M is N bytes.
func (h *hasher) f(out, key, m []byte) { h.sum(out, padF, key, m) }

// hh is the tree hash H(KEY, M), M is 2N bytes.
func (h *hasher) hh(out, key, m []byte) { h.sum(out, padH, key, m) }

// prf is PRF(KEY, M), M is a 32-byte address or index.
func (h *hasher) prf(out, key, m []byte) { h.sum(out, padPRF, key, m) }

// prfKeygen derives a WOTS+ secret chain start (SP 800-208 PRF_keygen).
func (h *hasher) prfKeygen(out, skSeed, pubSeed []byte, a *adrs) {
	h.sum(out, padPRFKeygen, skSeed, pubSeed, a.bytes())
}

// hmsg is H_msg(r || root || toByte(idx, 32), M).
func hmsg(r, root []byte, idx uint64, msg []byte) [N]byte {
	var pre [N]byte
	pre[N-1] = padHmsg
	var idxBytes [N]byte
	binary.BigEndian.PutUint64(idxBytes[N-8:], idx)
	d := sha256.New()
	d.Write(pre[:])
	d.Write(r)
	d.Write(root)
	d.Write(idxBytes[:])
	d.Write(msg)
	var out [N]byte
	copy(out[:], d.Sum(nil))
	return out
}

// randHash is RAND_HASH(LEFT, RIGHT, SEED, ADRS) of RFC 8391 section 4.1.4.
func (h *hasher) randHash(out, left, right, pubSeed []byte, a *adrs) {
	var key, bm0, bm1 [N]byte
	var m [2 * N]byte
	a.setKeyAndMask(0)
	h.prf(key[:], pubSeed, a.bytes())
	a.setKeyAndMask(1)
	h.prf(bm0[:], pubSeed, a.bytes())
	a.setKeyAndMask(2)
	h.prf(bm1[:], pubSeed, a.bytes())
	for i := 0; i < N; i++ {
		m[i] = left[i] ^ bm0[i]
		m[N+i] = right[i] ^ bm1[i]
	}
	h.hh(out, key[:], m[:])
}
