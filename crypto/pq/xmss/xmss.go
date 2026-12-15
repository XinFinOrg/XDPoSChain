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

// Package xmss implements single-tree XMSS (RFC 8391) with SHA-256, n = 32,
// w = 16 and a configurable tree height.
//
// XMSS is a stateful hash-based signature scheme: every leaf (one-time key)
// may sign at most one message. Signing two different messages with the same
// leaf lets an attacker forge signatures for that leaf. This package does not
// track which leaves were used: the caller passes the leaf index explicitly
// and must persist its usage before releasing a signature (see
// consensus/XDPoS/pqsigner). Re-signing the same message with the same leaf
// is deterministic and returns the identical signature, so it is safe.
//
// The algorithms follow RFC 8391 (single tree) with the WOTS+ secret keys
// derived by PRF_keygen of NIST SP 800-208. The wire encodings of keys and
// signatures are this package's own; they are not the RFC's OID-prefixed
// formats.
package xmss

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
)

const (
	// MinHeight and MaxHeight bound the tree height. A tree of height h has
	// 2^h leaves. Heights above 24 need more than 1 GiB of node cache.
	MinHeight = 2
	MaxHeight = 24

	// PublicKeySize is the encoded public key length: height || root || pubSeed.
	PublicKeySize = 1 + 2*N
)

// SignatureSize returns the encoded signature length for a tree height:
// idx (4) || r (N) || WOTS+ signature || authentication path.
func SignatureSize(height int) int {
	return 4 + N + WOTSSize + height*N
}

var (
	ErrInvalidHeight    = errors.New("xmss: invalid tree height")
	ErrLeafOutOfRange   = errors.New("xmss: leaf index out of range")
	ErrInvalidPublicKey = errors.New("xmss: invalid public key encoding")
	ErrInvalidSignature = errors.New("xmss: invalid signature encoding")
	ErrNoTree           = errors.New("xmss: private key has no node tree; call BuildTree or LoadTree")
)

// PublicKey is an XMSS public key.
type PublicKey struct {
	Height  int
	Root    [N]byte
	PubSeed [N]byte
}

// Bytes encodes the public key as height (1 byte) || root || pubSeed.
func (pk *PublicKey) Bytes() []byte {
	out := make([]byte, 0, PublicKeySize)
	out = append(out, byte(pk.Height))
	out = append(out, pk.Root[:]...)
	return append(out, pk.PubSeed[:]...)
}

// Equal reports whether two public keys are identical.
func (pk *PublicKey) Equal(o *PublicKey) bool {
	return o != nil && pk.Height == o.Height && pk.Root == o.Root && pk.PubSeed == o.PubSeed
}

// Leaves returns the number of one-time keys under this public key.
func (pk *PublicKey) Leaves() uint64 { return uint64(1) << pk.Height }

// ParsePublicKey decodes a public key produced by Bytes.
func ParsePublicKey(b []byte) (*PublicKey, error) {
	if len(b) != PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	h := int(b[0])
	if h < MinHeight || h > MaxHeight {
		return nil, ErrInvalidHeight
	}
	pk := &PublicKey{Height: h}
	copy(pk.Root[:], b[1:1+N])
	copy(pk.PubSeed[:], b[1+N:])
	return pk, nil
}

// PrivateKey is an XMSS private key. The seeds are secret; the node tree is
// public data (every authentication path reveals part of it) and is kept only
// to make signing fast.
type PrivateKey struct {
	PublicKey
	SKSeed [N]byte
	SKPRF  [N]byte

	// tree[k] holds the 2^(h-k) nodes at height k; tree[h][0] is the root.
	tree [][][N]byte
}

// GenerateKey creates a new key of the given height from crypto/rand and
// builds its node tree. Cost grows as 2^height: about one second per 2^14
// leaves per core.
func GenerateKey(height int) (*PrivateKey, error) {
	return GenerateKeyFrom(rand.Reader, height)
}

// GenerateKeyFrom is GenerateKey with an explicit randomness source; tests
// use it for reproducible keys.
func GenerateKeyFrom(r io.Reader, height int) (*PrivateKey, error) {
	if height < MinHeight || height > MaxHeight {
		return nil, ErrInvalidHeight
	}
	sk := &PrivateKey{PublicKey: PublicKey{Height: height}}
	for _, b := range [][]byte{sk.SKSeed[:], sk.SKPRF[:], sk.PubSeed[:]} {
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
	}
	sk.BuildTree()
	sk.Root = sk.tree[height][0]
	return sk, nil
}

// HasTree reports whether the node tree is present.
func (sk *PrivateKey) HasTree() bool { return sk.tree != nil }

// BuildTree computes the full node tree from the seeds, using every CPU.
// It does not change Root; callers restoring a key compare the result with
// Root via VerifyTree.
func (sk *PrivateKey) BuildTree() {
	h := sk.Height
	tree := make([][][N]byte, h+1)
	for k := 0; k <= h; k++ {
		tree[k] = make([][N]byte, 1<<(h-k))
	}
	parallel(len(tree[0]), func(hs *hasher, i int) {
		pk := make([]byte, WOTSSize)
		hs.wotsPK(pk, sk.SKSeed[:], sk.PubSeed[:], uint32(i))
		hs.lTree(tree[0][i][:], pk, sk.PubSeed[:], uint32(i))
	})
	for k := 0; k < h; k++ {
		level, parent := tree[k], tree[k+1]
		parallel(len(parent), func(hs *hasher, j int) {
			var a adrs
			a.setType(adrsTree)
			a.setTreeHeight(uint32(k))
			a.setTreeIndex(uint32(j))
			hs.randHash(parent[j][:], level[2*j][:], level[2*j+1][:], sk.PubSeed[:], &a)
		})
	}
	sk.tree = tree
}

// VerifyTree reports whether the node tree matches the public root.
func (sk *PrivateKey) VerifyTree() bool {
	return sk.tree != nil && sk.tree[sk.Height][0] == sk.Root
}

// parallel runs fn(i) for i in [0, n) across all CPUs, one hasher per worker.
func parallel(n int, fn func(h *hasher, i int)) {
	workers := runtime.NumCPU()
	if n < 64 || workers == 1 {
		hs := newHasher()
		for i := 0; i < n; i++ {
			fn(hs, i)
		}
		return
	}
	if workers > n {
		workers = n
	}
	var wg sync.WaitGroup
	chunk := (n + workers - 1) / workers
	for w := 0; w < workers; w++ {
		lo, hi := w*chunk, (w+1)*chunk
		if hi > n {
			hi = n
		}
		if lo >= hi {
			break
		}
		wg.Add(1)
		go func(lo, hi int) {
			defer wg.Done()
			hs := newHasher()
			for i := lo; i < hi; i++ {
				fn(hs, i)
			}
		}(lo, hi)
	}
	wg.Wait()
}

// Sign signs msg with the given leaf. The caller is responsible for never
// using one leaf for two different messages.
func (sk *PrivateKey) Sign(leaf uint64, msg []byte) ([]byte, error) {
	if leaf >= sk.Leaves() {
		return nil, ErrLeafOutOfRange
	}
	if sk.tree == nil {
		return nil, ErrNoTree
	}
	hs := newHasher()
	h := sk.Height
	sig := make([]byte, SignatureSize(h))
	binary.BigEndian.PutUint32(sig[0:4], uint32(leaf))

	// r = PRF(SK_PRF, toByte(idx, 32)).
	var idxBytes [N]byte
	binary.BigEndian.PutUint64(idxBytes[N-8:], leaf)
	r := sig[4 : 4+N]
	hs.prf(r, sk.SKPRF[:], idxBytes[:])

	digest := hmsg(r, sk.Root[:], leaf, msg)
	hs.wotsSign(sig[4+N:4+N+WOTSSize], digest[:], sk.SKSeed[:], sk.PubSeed[:], uint32(leaf))

	auth := sig[4+N+WOTSSize:]
	for k := 0; k < h; k++ {
		sibling := (leaf >> k) ^ 1
		copy(auth[k*N:(k+1)*N], sk.tree[k][sibling][:])
	}
	return sig, nil
}

// Verify reports whether sig is a valid signature of msg under pk.
func Verify(pk *PublicKey, msg, sig []byte) bool {
	root, err := rootFromSig(pk, msg, sig)
	return err == nil && root == pk.Root
}

// SignatureLeaf returns the leaf index a signature claims to use, without
// verifying it.
func SignatureLeaf(sig []byte) (uint64, error) {
	if len(sig) < 4 {
		return 0, ErrInvalidSignature
	}
	return uint64(binary.BigEndian.Uint32(sig[0:4])), nil
}

func rootFromSig(pk *PublicKey, msg, sig []byte) ([N]byte, error) {
	var node [N]byte
	h := pk.Height
	if h < MinHeight || h > MaxHeight {
		return node, ErrInvalidHeight
	}
	if len(sig) != SignatureSize(h) {
		return node, ErrInvalidSignature
	}
	leaf := uint64(binary.BigEndian.Uint32(sig[0:4]))
	if leaf >= pk.Leaves() {
		return node, ErrLeafOutOfRange
	}
	hs := newHasher()
	r := sig[4 : 4+N]
	digest := hmsg(r, pk.Root[:], leaf, msg)

	wpk := make([]byte, WOTSSize)
	hs.wotsPKFromSig(wpk, sig[4+N:4+N+WOTSSize], digest[:], pk.PubSeed[:], uint32(leaf))
	hs.lTree(node[:], wpk, pk.PubSeed[:], uint32(leaf))

	auth := sig[4+N+WOTSSize:]
	var a adrs
	a.setType(adrsTree)
	for k := 0; k < h; k++ {
		a.setTreeHeight(uint32(k))
		a.setTreeIndex(uint32(leaf >> (k + 1)))
		sib := auth[k*N : (k+1)*N]
		if (leaf>>k)&1 == 0 {
			hs.randHash(node[:], node[:], sib, pk.PubSeed[:], &a)
		} else {
			hs.randHash(node[:], sib, node[:], pk.PubSeed[:], &a)
		}
	}
	return node, nil
}

// Tree cache file format: magic || public key || nodes, heights 0..h in order.
var treeMagic = []byte("XDCXMSST1")

// WriteTree writes the node tree to w. The tree is public data, so the cache
// may be stored unencrypted next to the encrypted key file.
func (sk *PrivateKey) WriteTree(w io.Writer) error {
	if sk.tree == nil {
		return ErrNoTree
	}
	if _, err := w.Write(treeMagic); err != nil {
		return err
	}
	if _, err := w.Write(sk.PublicKey.Bytes()); err != nil {
		return err
	}
	for _, level := range sk.tree {
		for i := range level {
			if _, err := w.Write(level[i][:]); err != nil {
				return err
			}
		}
	}
	return nil
}

// LoadTree reads a node tree written by WriteTree and checks that it belongs
// to this key. Only the root is checked: a corrupted inner node yields
// signatures that fail verification, which the caller detects by verifying
// each signature before releasing it.
func (sk *PrivateKey) LoadTree(r io.Reader) error {
	head := make([]byte, len(treeMagic)+PublicKeySize)
	if _, err := io.ReadFull(r, head); err != nil {
		return err
	}
	if !bytes.Equal(head[:len(treeMagic)], treeMagic) {
		return errors.New("xmss: not a tree cache file")
	}
	pk, err := ParsePublicKey(head[len(treeMagic):])
	if err != nil {
		return err
	}
	if !pk.Equal(&sk.PublicKey) {
		return errors.New("xmss: tree cache belongs to a different key")
	}
	h := sk.Height
	tree := make([][][N]byte, h+1)
	for k := 0; k <= h; k++ {
		tree[k] = make([][N]byte, 1<<(h-k))
		for i := range tree[k] {
			if _, err := io.ReadFull(r, tree[k][i][:]); err != nil {
				return fmt.Errorf("xmss: truncated tree cache: %w", err)
			}
		}
	}
	if tree[h][0] != sk.Root {
		return errors.New("xmss: tree cache root mismatch")
	}
	sk.tree = tree
	return nil
}

// Private key encoding: version || height || SKSeed || SKPRF || PubSeed || Root.
const (
	privateKeyVersion = 1
	// PrivateKeySize is the length of MarshalSecret's output.
	PrivateKeySize = 2 + 4*N
)

// MarshalSecret encodes the secret seeds and the public key. The result is
// secret and must be stored encrypted.
func (sk *PrivateKey) MarshalSecret() []byte {
	out := make([]byte, 0, PrivateKeySize)
	out = append(out, privateKeyVersion, byte(sk.Height))
	out = append(out, sk.SKSeed[:]...)
	out = append(out, sk.SKPRF[:]...)
	out = append(out, sk.PubSeed[:]...)
	return append(out, sk.Root[:]...)
}

// UnmarshalSecret decodes MarshalSecret's output. The returned key has no
// node tree: call LoadTree, or BuildTree followed by VerifyTree.
func UnmarshalSecret(b []byte) (*PrivateKey, error) {
	if len(b) != PrivateKeySize || b[0] != privateKeyVersion {
		return nil, errors.New("xmss: invalid private key encoding")
	}
	h := int(b[1])
	if h < MinHeight || h > MaxHeight {
		return nil, ErrInvalidHeight
	}
	sk := &PrivateKey{PublicKey: PublicKey{Height: h}}
	off := 2
	for _, dst := range [][]byte{sk.SKSeed[:], sk.SKPRF[:], sk.PubSeed[:], sk.Root[:]} {
		copy(dst, b[off:off+N])
		off += N
	}
	return sk, nil
}
