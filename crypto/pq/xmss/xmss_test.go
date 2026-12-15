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
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"
)

// seedReader yields a fixed byte pattern so test keys are reproducible.
type seedReader struct{ b byte }

func (r *seedReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.b
		r.b++
	}
	return len(p), nil
}

func testKey(t testing.TB, height int) *PrivateKey {
	t.Helper()
	sk, err := GenerateKeyFrom(&seedReader{}, height)
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

func TestSignVerifyAllLeaves(t *testing.T) {
	sk := testKey(t, 4)
	pk := &sk.PublicKey
	for leaf := uint64(0); leaf < pk.Leaves(); leaf++ {
		msg := []byte(fmt.Sprintf("message %d", leaf))
		sig, err := sk.Sign(leaf, msg)
		if err != nil {
			t.Fatalf("leaf %d: %v", leaf, err)
		}
		if len(sig) != SignatureSize(4) {
			t.Fatalf("leaf %d: signature size %d, want %d", leaf, len(sig), SignatureSize(4))
		}
		if !Verify(pk, msg, sig) {
			t.Fatalf("leaf %d: valid signature rejected", leaf)
		}
		if got, _ := SignatureLeaf(sig); got != leaf {
			t.Fatalf("SignatureLeaf = %d, want %d", got, leaf)
		}
		if Verify(pk, []byte("other"), sig) {
			t.Fatalf("leaf %d: signature accepted for another message", leaf)
		}
	}
}

func TestSignatureTampering(t *testing.T) {
	sk := testKey(t, 5)
	msg := []byte("vote for round 7")
	sig, err := sk.Sign(7, msg)
	if err != nil {
		t.Fatal(err)
	}
	// Flipping any single byte must invalidate the signature. Byte 0..3 is
	// the leaf index; the rest is r, the WOTS+ signature and the auth path.
	for i := range sig {
		bad := bytes.Clone(sig)
		bad[i] ^= 0x01
		if Verify(&sk.PublicKey, msg, bad) {
			t.Fatalf("tampered byte %d accepted", i)
		}
	}
	if Verify(&sk.PublicKey, msg, sig[:len(sig)-1]) {
		t.Fatal("truncated signature accepted")
	}
	other := testKeyFrom(t, 5, 0x80)
	if Verify(&other.PublicKey, msg, sig) {
		t.Fatal("signature accepted under another key")
	}
}

func testKeyFrom(t testing.TB, height int, start byte) *PrivateKey {
	t.Helper()
	sk, err := GenerateKeyFrom(&seedReader{b: start}, height)
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

func TestDeterministicResign(t *testing.T) {
	sk := testKey(t, 4)
	a, _ := sk.Sign(3, []byte("m"))
	b, _ := sk.Sign(3, []byte("m"))
	if !bytes.Equal(a, b) {
		t.Fatal("re-signing the same message with the same leaf must be deterministic")
	}
}

func TestLeafOutOfRange(t *testing.T) {
	sk := testKey(t, 3)
	if _, err := sk.Sign(8, []byte("m")); err != ErrLeafOutOfRange {
		t.Fatalf("err = %v, want ErrLeafOutOfRange", err)
	}
	sig, _ := sk.Sign(0, []byte("m"))
	sig[0], sig[1], sig[2], sig[3] = 0, 0, 0, 8
	if Verify(&sk.PublicKey, []byte("m"), sig) {
		t.Fatal("out-of-range leaf accepted")
	}
}

func TestInvalidHeight(t *testing.T) {
	for _, h := range []int{0, 1, MaxHeight + 1} {
		if _, err := GenerateKeyFrom(&seedReader{}, h); err != ErrInvalidHeight {
			t.Fatalf("height %d: err = %v", h, err)
		}
	}
}

func TestPublicKeyEncoding(t *testing.T) {
	sk := testKey(t, 4)
	enc := sk.PublicKey.Bytes()
	if len(enc) != PublicKeySize {
		t.Fatalf("size %d", len(enc))
	}
	pk, err := ParsePublicKey(enc)
	if err != nil {
		t.Fatal(err)
	}
	if !pk.Equal(&sk.PublicKey) {
		t.Fatal("round trip mismatch")
	}
	if _, err := ParsePublicKey(enc[1:]); err == nil {
		t.Fatal("short key accepted")
	}
	enc[0] = 1
	if _, err := ParsePublicKey(enc); err == nil {
		t.Fatal("height 1 accepted")
	}
}

func TestSecretRoundTripAndTreeCache(t *testing.T) {
	sk := testKey(t, 6)
	restored, err := UnmarshalSecret(sk.MarshalSecret())
	if err != nil {
		t.Fatal(err)
	}
	if restored.HasTree() {
		t.Fatal("restored key must not have a tree")
	}
	if _, err := restored.Sign(0, nil); err != ErrNoTree {
		t.Fatalf("err = %v, want ErrNoTree", err)
	}
	restored.BuildTree()
	if !restored.VerifyTree() {
		t.Fatal("rebuilt tree does not match root")
	}

	var buf bytes.Buffer
	if err := sk.WriteTree(&buf); err != nil {
		t.Fatal(err)
	}
	cached, _ := UnmarshalSecret(sk.MarshalSecret())
	if err := cached.LoadTree(bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatal(err)
	}
	a, _ := sk.Sign(42, []byte("m"))
	b, _ := cached.Sign(42, []byte("m"))
	if !bytes.Equal(a, b) {
		t.Fatal("signature from cached tree differs")
	}

	other, _ := UnmarshalSecret(testKeyFrom(t, 6, 0x80).MarshalSecret())
	if err := other.LoadTree(bytes.NewReader(buf.Bytes())); err == nil {
		t.Fatal("tree cache of another key accepted")
	}
	if err := cached.LoadTree(bytes.NewReader(buf.Bytes()[:buf.Len()-1])); err == nil {
		t.Fatal("truncated tree cache accepted")
	}
}

func TestBaseWChecksum(t *testing.T) {
	// All-zero digest: every digit is 0, checksum is 64*15 = 960 = 0x3c0.
	d := baseW(make([]byte, N))
	if d[wotsLen1] != 0x3 || d[wotsLen1+1] != 0xc || d[wotsLen1+2] != 0x0 {
		t.Fatalf("checksum digits %v", d[wotsLen1:])
	}
	// All-0xff digest: every digit is 15, checksum is 0.
	ff := bytes.Repeat([]byte{0xff}, N)
	d = baseW(ff)
	for i := 0; i < wotsLen1; i++ {
		if d[i] != 15 {
			t.Fatalf("digit %d = %d", i, d[i])
		}
	}
	if d[wotsLen1] != 0 || d[wotsLen1+1] != 0 || d[wotsLen1+2] != 0 {
		t.Fatalf("checksum digits %v", d[wotsLen1:])
	}
}

// TestGoldenRoot pins the root of a fixed-seed key so an accidental change to
// the hash, address or tree layout is caught. It is a regression vector of
// this implementation, not an external test vector.
func TestGoldenRoot(t *testing.T) {
	sk := testKey(t, 4)
	got := hex.EncodeToString(sk.Root[:])
	if got != goldenRootH4 {
		t.Fatalf("root = %s, want %s", got, goldenRootH4)
	}
}

const goldenRootH4 = "68c9c97b82ea052a60533fc9b64d7dfff4f6774308208b2f63e0a508d22d2feb"

func BenchmarkSign(b *testing.B) {
	sk := testKey(b, 10)
	msg := make([]byte, 32)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := sk.Sign(uint64(i)%sk.Leaves(), msg); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	sk := testKey(b, 10)
	msg := make([]byte, 32)
	sig, _ := sk.Sign(1, msg)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !Verify(&sk.PublicKey, msg, sig) {
			b.Fatal("verify failed")
		}
	}
}

func BenchmarkKeyGenH10(b *testing.B) {
	for i := 0; i < b.N; i++ {
		if _, err := GenerateKeyFrom(&seedReader{}, 10); err != nil {
			b.Fatal(err)
		}
	}
}
