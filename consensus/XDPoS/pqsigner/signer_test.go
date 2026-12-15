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

package pqsigner

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto/pq/xmss"
)

var testKeyCache = map[int]*xmss.PrivateKey{}

func testKey(t *testing.T, height int) *xmss.PrivateKey {
	t.Helper()
	if k, ok := testKeyCache[height]; ok {
		return k
	}
	k, err := xmss.GenerateKey(height)
	if err != nil {
		t.Fatal(err)
	}
	testKeyCache[height] = k
	return k
}

func TestLeafIndex(t *testing.T) {
	cases := []struct {
		act, round uint64
		typ        MsgType
		want       uint64
	}{
		{100, 100, MsgSeal, 0},
		{100, 100, MsgVote, 1},
		{100, 100, MsgTimeout, 2},
		{100, 101, MsgSeal, 3},
		{0, 7, MsgVote, 22},
	}
	for _, c := range cases {
		got, err := LeafIndex(c.act, c.round, c.typ)
		if err != nil || got != c.want {
			t.Errorf("LeafIndex(%d,%d,%v) = %d, %v; want %d", c.act, c.round, c.typ, got, err, c.want)
		}
	}
	if _, err := LeafIndex(10, 9, MsgVote); err == nil {
		t.Error("round before activation accepted")
	}
	if _, err := LeafIndex(0, 1, 3); err == nil {
		t.Error("unknown message type accepted")
	}
	if _, err := LeafIndex(0, ^uint64(0), MsgTimeout); err == nil {
		t.Error("overflow not detected")
	}
}

func TestSignOncePerLeaf(t *testing.T) {
	key := testKey(t, 6)
	dir := t.TempDir()
	s, err := Open(key, dir)
	if err != nil {
		t.Fatal(err)
	}
	h1, h2 := common.HexToHash("0x01"), common.HexToHash("0x02")

	sig, err := s.Sign(4, MsgVote, h1)
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(s.PublicKey(), 4, MsgVote, h1, sig) {
		t.Fatal("signature does not verify")
	}
	if Verify(s.PublicKey(), 7, MsgVote, h1, sig) {
		t.Fatal("signature accepted for a different leaf")
	}
	if Verify(s.PublicKey(), 4, MsgVote, h2, sig) {
		t.Fatal("signature accepted for a different digest")
	}

	again, err := s.Sign(4, MsgVote, h1)
	if err != nil || !bytes.Equal(sig, again) {
		t.Fatalf("re-signing the same message must return the same signature: %v", err)
	}
	if _, err := s.Sign(4, MsgVote, h2); !errors.Is(err, ErrLeafReused) {
		t.Fatalf("err = %v, want ErrLeafReused", err)
	}
	if _, err := s.Sign(4, MsgTimeout, h1); err == nil {
		t.Fatal("leaf/type mismatch accepted")
	}
	if _, err := s.Sign(64, MsgVote, h1); !errors.Is(err, ErrKeyExhausted) {
		// 64 % 3 == 1, so this reaches the range check.
		t.Fatalf("err = %v, want ErrKeyExhausted", err)
	}
	s.Close()

	// The usage survives a restart.
	s, err = Open(key, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.Sign(4, MsgVote, h2); !errors.Is(err, ErrLeafReused) {
		t.Fatalf("after restart: err = %v, want ErrLeafReused", err)
	}
	if again, err := s.Sign(4, MsgVote, h1); err != nil || !bytes.Equal(sig, again) {
		t.Fatalf("after restart: re-sign failed: %v", err)
	}
	if got := s.Remaining(); got != 64-5 {
		t.Fatalf("Remaining = %d, want %d", got, 64-5)
	}
}

func TestFloor(t *testing.T) {
	key := testKey(t, 6)
	dir := t.TempDir()
	s, err := Open(key, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RaiseFloor(30); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(28, MsgVote, common.Hash{}); !errors.Is(err, ErrBelowFloor) {
		t.Fatalf("err = %v, want ErrBelowFloor", err)
	}
	if _, err := s.Sign(31, MsgVote, common.Hash{}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(key, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Floor() != 30 {
		t.Fatalf("floor after restart = %d, want 30", s.Floor())
	}
}

func TestTornTailAndCorruption(t *testing.T) {
	key := testKey(t, 6)
	dir := t.TempDir()
	s, _ := Open(key, dir)
	if _, err := s.Sign(1, MsgVote, common.HexToHash("0xaa")); err != nil {
		t.Fatal(err)
	}
	s.Close()
	path := LogPath(dir, &key.PublicKey)

	// A partial record at the tail (crash mid-write) is dropped.
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	f.Write([]byte{recSigned, 0, 0})
	f.Close()
	s, err := Open(key, dir)
	if err != nil {
		t.Fatalf("torn tail not tolerated: %v", err)
	}
	if _, err := s.Sign(1, MsgVote, common.HexToHash("0xbb")); !errors.Is(err, ErrLeafReused) {
		t.Fatalf("record lost: %v", err)
	}
	s.Close()

	// A corrupt full record is an error, not silently skipped.
	blob, _ := os.ReadFile(path)
	blob[len(blob)-10] ^= 0xff
	os.WriteFile(path, blob, 0600)
	if _, err := Open(key, dir); err == nil {
		t.Fatal("corrupt record accepted")
	}

	// A log of another key is refused.
	other := testKey(t, 5)
	os.WriteFile(LogPath(dir, &other.PublicKey), blob, 0600)
	if _, err := Open(other, dir); err == nil {
		t.Fatal("log of another key accepted")
	}
}

func TestWindowAndCompaction(t *testing.T) {
	const window = 300
	key := testKey(t, 12) // 4,096 leaves, enough for 4 * window vote records
	dir := t.TempDir()
	s, err := open(key, dir, window)
	if err != nil {
		t.Fatal(err)
	}
	// Feed records directly to exercise the window without paying for
	// thousands of real signatures.
	for leaf := uint64(1); leaf < msgTypes*uint64(s.compactAt)+10; leaf += msgTypes {
		var d [32]byte
		d[0] = byte(leaf)
		if err := s.appendRecord(recSigned, leaf, d); err != nil {
			t.Fatal(err)
		}
		s.apply(recSigned, leaf, d)
	}
	if s.floor == 0 || len(s.used) > window {
		t.Fatalf("window not enforced: floor %d, %d records kept", s.floor, len(s.used))
	}
	if _, err := s.Sign(1, MsgVote, common.Hash{}); !errors.Is(err, ErrBelowFloor) {
		t.Fatalf("old leaf: err = %v, want ErrBelowFloor", err)
	}
	next := s.highest + msgTypes // next vote leaf
	if _, err := s.Sign(next, MsgVote, common.Hash{}); err != nil {
		t.Fatal(err)
	}
	if s.records > window+2 {
		t.Fatalf("log not compacted: %d records", s.records)
	}
	floor, highest := s.floor, s.highest
	s.Close()

	s, err = open(key, dir, window)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.floor != floor || s.highest != highest {
		t.Fatalf("state after compaction and restart: floor %d/%d highest %d/%d", s.floor, floor, s.highest, highest)
	}
	if _, err := s.Sign(next, MsgVote, common.HexToHash("0x01")); !errors.Is(err, ErrLeafReused) {
		t.Fatalf("compacted log lost a record: %v", err)
	}
}
