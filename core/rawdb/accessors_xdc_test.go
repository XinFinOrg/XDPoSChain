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

package rawdb

import (
	"bytes"
	"errors"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
)

func TestXdposV2HighestVotedRound(t *testing.T) {
	db := NewMemoryDatabase()
	if got, err := ReadXdposV2HighestVotedRound(db); got != 0 || err != nil {
		t.Fatalf("empty database: have (%d, %v), want (0, nil)", got, err)
	}
	for _, round := range []uint64{6, 7, 1 << 40} {
		if err := WriteXdposV2HighestVotedRound(db, round); err != nil {
			t.Fatalf("write %d: %v", round, err)
		}
		if got, err := ReadXdposV2HighestVotedRound(db); got != round || err != nil {
			t.Fatalf("have (%d, %v), want (%d, nil)", got, err, round)
		}
	}
	if err := DeleteXdposV2HighestVotedRound(db); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if got, err := ReadXdposV2HighestVotedRound(db); got != 0 || err != nil {
		t.Fatalf("after delete: have (%d, %v), want (0, nil)", got, err)
	}
	// The key must stay outside the snapshot prefixes.
	if bytes.HasPrefix(xdposV2HighestVotedRoundKey, xdposV1Prefix) || bytes.HasPrefix(xdposV2HighestVotedRoundKey, xdposV2Prefix) {
		t.Fatalf("key %q shares a snapshot prefix", xdposV2HighestVotedRoundKey)
	}
}

// TestReadXdposV2HighestVotedRoundFailsClosed checks that only a missing record
// reads as "never voted". A record that exists but cannot be read, or whose
// value is not exactly 8 bytes long, must return an error rather than round 0
// or a round decoded from the wrong number of bytes.
func TestReadXdposV2HighestVotedRoundFailsClosed(t *testing.T) {
	malformed := func(value []byte) ethdb.KeyValueReader {
		db := NewMemoryDatabase()
		if err := db.Put(xdposV2HighestVotedRoundKey, value); err != nil {
			t.Fatal(err)
		}
		return db
	}
	ioErr := errors.New("io error")
	for _, c := range []struct {
		name    string
		db      ethdb.KeyValueReader
		wantErr error // nil means (0, nil) is expected
		fails   bool
	}{
		{name: "missing", db: NewMemoryDatabase()},
		// Has reports the key absent, so Get, which would fail, is never asked.
		{name: "missing, get not consulted", db: &errorReader{getErr: ioErr}},
		{name: "has fails", db: &errorReader{hasErr: ioErr}, wantErr: ioErr, fails: true},
		{name: "get fails", db: &errorReader{hasResult: true, getErr: ioErr}, wantErr: ioErr, fails: true},
		{name: "empty value", db: malformed([]byte{}), fails: true},
		{name: "3-byte value", db: malformed([]byte{1, 2, 3}), fails: true},
		{name: "4-byte value", db: malformed([]byte{0, 0, 0, 9}), fails: true},
		{name: "9-byte value", db: malformed([]byte{0, 0, 0, 0, 0, 0, 0, 9, 9}), fails: true},
	} {
		got, err := ReadXdposV2HighestVotedRound(c.db)
		if got != 0 {
			t.Errorf("%s: have round %d, want 0", c.name, got)
		}
		if (err != nil) != c.fails {
			t.Errorf("%s: have error %v, want error %v", c.name, err, c.fails)
		}
		if c.wantErr != nil && !errors.Is(err, c.wantErr) {
			t.Errorf("%s: have error %v, want it to wrap %v", c.name, err, c.wantErr)
		}
	}
}

// TestRejectedEpochSwitches checks that every recorded epoch switch reads back with its
// number, and that a snapshot under the XDPoS- prefix is not mistaken for one.
func TestRejectedEpochSwitches(t *testing.T) {
	db := NewMemoryDatabase()
	if got, err := ReadRejectedEpochSwitches(db); err != nil || len(got) != 0 {
		t.Fatalf("empty database: have (%v, %v), want (empty, nil)", got, err)
	}
	a, b := common.HexToHash("0x0a"), common.HexToHash("0x0b")
	if err := WriteRejectedEpochSwitch(db, 901, a); err != nil {
		t.Fatal(err)
	}
	if err := WriteRejectedEpochSwitch(db, 1800, b); err != nil {
		t.Fatal(err)
	}
	if err := WriteXdposV2Snapshot(db, a, []byte("snapshot")); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRejectedEpochSwitches(db)
	if err != nil {
		t.Fatal(err)
	}
	want := map[common.Hash]uint64{a: 901, b: 1800}
	if len(got) != len(want) || got[a] != want[a] || got[b] != want[b] {
		t.Fatalf("have %v, want %v", got, want)
	}
}
