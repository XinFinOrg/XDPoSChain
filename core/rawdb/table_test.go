// Copyright 2020 The go-ethereum Authors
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

package rawdb

import (
	"bytes"
	"errors"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/ethdb"
)

func TestTableDatabase(t *testing.T)            { testTableDatabase(t, "prefix") }
func TestEmptyPrefixTableDatabase(t *testing.T) { testTableDatabase(t, "") }

type testReplayer struct {
	puts [][]byte
	dels [][]byte
}

func (r *testReplayer) Put(key []byte, value []byte) error {
	r.puts = append(r.puts, key)
	return nil
}

func (r *testReplayer) Delete(key []byte) error {
	r.dels = append(r.dels, key)
	return nil
}

func testTableDatabase(t *testing.T, prefix string) {
	db := NewTable(NewMemoryDatabase(), prefix)

	var entries = []struct {
		key   []byte
		value []byte
	}{
		{[]byte{0x01, 0x02}, []byte{0x0a, 0x0b}},
		{[]byte{0x03, 0x04}, []byte{0x0c, 0x0d}},
		{[]byte{0x05, 0x06}, []byte{0x0e, 0x0f}},

		{[]byte{0xff, 0xff, 0x01}, []byte{0x1a, 0x1b}},
		{[]byte{0xff, 0xff, 0x02}, []byte{0x1c, 0x1d}},
		{[]byte{0xff, 0xff, 0x03}, []byte{0x1e, 0x1f}},
	}

	// Test Put/Get operation
	for _, entry := range entries {
		db.Put(entry.key, entry.value)
	}
	for _, entry := range entries {
		got, err := db.Get(entry.key)
		if err != nil {
			t.Fatalf("Failed to get value: %v", err)
		}
		if !bytes.Equal(got, entry.value) {
			t.Fatalf("Value mismatch: want=%v, got=%v", entry.value, got)
		}
	}

	// Test batch operation
	db = NewTable(NewMemoryDatabase(), prefix)
	batch := db.NewBatch()
	for _, entry := range entries {
		batch.Put(entry.key, entry.value)
	}
	batch.Write()
	for _, entry := range entries {
		got, err := db.Get(entry.key)
		if err != nil {
			t.Fatalf("Failed to get value: %v", err)
		}
		if !bytes.Equal(got, entry.value) {
			t.Fatalf("Value mismatch: want=%v, got=%v", entry.value, got)
		}
	}

	// Test batch replayer
	r := &testReplayer{}
	batch.Replay(r)
	for index, entry := range entries {
		got := r.puts[index]
		if !bytes.Equal(got, entry.key) {
			t.Fatalf("Key mismatch: want=%v, got=%v", entry.key, got)
		}
	}

	check := func(iter ethdb.Iterator, expCount, index int) {
		count := 0
		for iter.Next() {
			key, value := iter.Key(), iter.Value()
			if !bytes.Equal(key, entries[index].key) {
				t.Fatalf("Key mismatch: want=%v, got=%v", entries[index].key, key)
			}
			if !bytes.Equal(value, entries[index].value) {
				t.Fatalf("Value mismatch: want=%v, got=%v", entries[index].value, value)
			}
			index += 1
			count++
		}
		if count != expCount {
			t.Fatalf("Wrong number of elems, exp %d got %d", expCount, count)
		}
		iter.Release()
	}
	// Test iterators
	check(db.NewIterator(nil, nil), 6, 0)
	// Test iterators with prefix
	check(db.NewIterator([]byte{0xff, 0xff}, nil), 3, 3)
	// Test iterators with start point
	check(db.NewIterator(nil, []byte{0xff, 0xff, 0x02}), 2, 4)
	// Test iterators with prefix and start point
	check(db.NewIterator([]byte{0xee}, nil), 0, 0)
	check(db.NewIterator(nil, []byte{0x00}), 6, 0)

	// Test range deletion
	if err := db.DeleteRange(nil, nil); err != nil {
		t.Fatalf("Failed to delete range: %v", err)
	}
	for _, entry := range entries {
		if _, err := db.Get(entry.key); err == nil {
			t.Fatal("Unexpected item after deletion")
		}
	}
	// Test range deletion by batch
	batch = db.NewBatch()
	for _, entry := range entries {
		batch.Put(entry.key, entry.value)
	}
	batch.Write()
	batch.Reset()
	batch.DeleteRange(nil, nil)
	batch.Write()
	for _, entry := range entries {
		if _, err := db.Get(entry.key); err == nil {
			t.Fatal("Unexpected item after deletion")
		}
	}
	// Test range deletion through the batch replayer, into a table with a
	// different prefix: the replayer has to strip the source prefix and keep
	// the deletion inside the destination table.
	dst := NewMemoryDatabase()
	dstTable := NewTable(dst, "dst"+prefix)
	for _, entry := range entries {
		if err := dstTable.Put(entry.key, entry.value); err != nil {
			t.Fatalf("Failed to seed destination table: %v", err)
		}
	}
	if err := dst.Put([]byte("unrelated"), []byte("value")); err != nil {
		t.Fatalf("Failed to seed unrelated key: %v", err)
	}
	batch = db.NewBatch()
	batch.DeleteRange(nil, nil)
	if err := batch.Replay(dstTable); err != nil {
		t.Fatalf("Failed to replay range deletion: %v", err)
	}
	for _, entry := range entries {
		if _, err := dstTable.Get(entry.key); err == nil {
			t.Fatal("Unexpected item after replayed deletion")
		}
	}
	if _, err := dst.Get([]byte("unrelated")); err != nil {
		t.Fatal("Replay deleted a key outside the destination table")
	}
}

// TestTableDeleteRangeUnboundedBound checks that a nil end covers the whole
// table namespace, including keys at or beyond 32 0xFF bytes, without touching
// a neighbouring table. The truncated case exercises a successor shorter than
// its prefix.
func TestTableDeleteRangeUnboundedBound(t *testing.T) {
	for _, tc := range []struct {
		name         string
		prefix, next string
	}{
		{"ascii", "p", "q"},
		{"truncated", "\x01\xff", "\x02"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, batched := range []bool{false, true} {
				t.Run(map[bool]string{false: "direct", true: "batch"}[batched], func(t *testing.T) {
					base := NewMemoryDatabase()
					db, other := NewTable(base, tc.prefix), NewTable(base, tc.next)

					ff := func(n int) []byte { return bytes.Repeat([]byte{0xff}, n) }
					entries := []struct {
						name string
						key  []byte
					}{
						{"ordinary", []byte("ordinary")},
						{"ff31_fe", append(ff(31), 0xfe)},
						{"ff32", ff(32)},
						{"ff32_00", append(ff(32), 0x00)},
						{"ff33", ff(33)},
					}
					for _, entry := range entries {
						if err := db.Put(entry.key, []byte(entry.name)); err != nil {
							t.Fatalf("Failed to seed %s: %v", entry.name, err)
						}
						if err := other.Put(entry.key, []byte(entry.name)); err != nil {
							t.Fatalf("Failed to seed neighbouring %s: %v", entry.name, err)
						}
					}
					// A padded successor would sort after and delete this bound key
					if err := base.Put([]byte(tc.next), []byte("bound")); err != nil {
						t.Fatalf("Failed to seed bound key: %v", err)
					}

					if batched {
						batch := db.NewBatch()
						if err := batch.DeleteRange(nil, nil); err != nil {
							t.Fatalf("Failed to queue range: %v", err)
						}
						if err := batch.Write(); err != nil {
							t.Fatalf("Failed to write batch: %v", err)
						}
					} else if err := db.DeleteRange(nil, nil); err != nil {
						t.Fatalf("Failed to delete range: %v", err)
					}

					for _, entry := range entries {
						has, err := db.Has(entry.key)
						if err != nil {
							t.Fatalf("%s: %v", entry.name, err)
						}
						if has {
							t.Fatalf("%s survived an unbounded table deletion", entry.name)
						}
						has, err = other.Has(entry.key)
						if err != nil {
							t.Fatalf("neighbouring %s: %v", entry.name, err)
						}
						if !has {
							t.Fatalf("neighbouring table key %s was deleted", entry.name)
						}
					}
					if has, err := base.Has([]byte(tc.next)); err != nil || !has {
						t.Fatalf("raw key %q at the table bound was deleted (has %v, err %v)", tc.next, has, err)
					}
				})
			}
		})
	}
}

// TestTableDeleteRangeNoPrefixSuccessor checks that an all-0xFF prefix, which
// has no finite successor, still covers the whole table namespace.
func TestTableDeleteRangeNoPrefixSuccessor(t *testing.T) {
	base := NewMemoryDatabase()
	db, other := NewTable(base, string([]byte{0xff, 0xff})), NewTable(base, "p")
	high := bytes.Repeat([]byte{0xff}, 33)
	for _, key := range [][]byte{[]byte("a"), high} {
		if err := db.Put(key, []byte("v")); err != nil {
			t.Fatalf("Failed to seed table key: %v", err)
		}
	}
	if err := other.Put([]byte("a"), []byte("v")); err != nil {
		t.Fatalf("Failed to seed neighbouring key: %v", err)
	}
	if err := base.Put([]byte("unrelated"), []byte("v")); err != nil {
		t.Fatalf("Failed to seed unrelated key: %v", err)
	}
	if err := db.DeleteRange(nil, nil); err != nil {
		t.Fatalf("Failed to delete range: %v", err)
	}
	for _, key := range [][]byte{[]byte("a"), high} {
		if has, err := db.Has(key); err != nil || has {
			t.Fatalf("table key %x survived (has %v, err %v)", key, has, err)
		}
	}
	for _, key := range [][]byte{[]byte("pa"), []byte("unrelated")} {
		if has, err := base.Has(key); err != nil || !has {
			t.Fatalf("unrelated key %q was deleted (has %v, err %v)", key, has, err)
		}
	}
}

// TestTableDeleteRangeReplay checks that range boundaries survive replay into
// another table: finite bounds keep keys outside the range, and an unbounded
// range is resolved in the destination namespace.
func TestTableDeleteRangeReplay(t *testing.T) {
	base := NewMemoryDatabase()
	src, dst, other := NewTable(base, "src"), NewTable(base, "dst"), NewTable(base, "other")
	high := bytes.Repeat([]byte{0xff}, 32)
	keys := [][]byte{[]byte("a"), []byte("b"), []byte("c"), []byte("d"), high}

	seed := func() {
		t.Helper()
		for _, key := range keys {
			if err := dst.Put(key, []byte("v")); err != nil {
				t.Fatalf("Failed to seed destination key %x: %v", key, err)
			}
			if err := other.Put(key, []byte("v")); err != nil {
				t.Fatalf("Failed to seed neighbouring key %x: %v", key, err)
			}
		}
	}

	seed()
	batch := src.NewBatch()
	if err := batch.DeleteRange([]byte("b"), []byte("d")); err != nil {
		t.Fatalf("Failed to queue range: %v", err)
	}
	if err := batch.Replay(dst); err != nil {
		t.Fatalf("Failed to replay range: %v", err)
	}
	for i, key := range keys {
		has, err := dst.Has(key)
		if err != nil {
			t.Fatalf("Failed to check destination key %x: %v", key, err)
		}
		want := i == 0 || i >= 3
		if has != want {
			t.Fatalf("destination key %x has %v, want %v", key, has, want)
		}
		has, err = other.Has(key)
		if err != nil || !has {
			t.Fatalf("neighbouring key %x was deleted (has %v, err %v)", key, has, err)
		}
	}

	seed()
	batch = src.NewBatch()
	if err := batch.DeleteRange(nil, nil); err != nil {
		t.Fatalf("Failed to queue unbounded range: %v", err)
	}
	if err := batch.Replay(dst); err != nil {
		t.Fatalf("Failed to replay unbounded range: %v", err)
	}
	for _, key := range keys {
		if has, err := dst.Has(key); err != nil || has {
			t.Fatalf("destination key %x survived (has %v, err %v)", key, has, err)
		}
		if has, err := other.Has(key); err != nil || !has {
			t.Fatalf("neighbouring key %x was deleted (has %v, err %v)", key, has, err)
		}
	}

	// The successor is shorter than the source prefix, so replay must translate
	// it back to nil before stripping the prefix length
	seed()
	batch = NewTable(base, "\x01\xff").NewBatch()
	if err := batch.DeleteRange(nil, nil); err != nil {
		t.Fatalf("Failed to queue truncated range: %v", err)
	}
	if err := batch.Replay(dst); err != nil {
		t.Fatalf("Failed to replay truncated range: %v", err)
	}
	for _, key := range keys {
		if has, err := dst.Has(key); err != nil || has {
			t.Fatalf("destination key %x survived (has %v, err %v)", key, has, err)
		}
		if has, err := other.Has(key); err != nil || !has {
			t.Fatalf("neighbouring key %x was deleted (has %v, err %v)", key, has, err)
		}
	}

	// An explicit empty end must stay finite even though the empty prefix has no
	// successor and could be mistaken for an unbounded end
	seed()
	batch = NewTable(base, "").NewBatch()
	if err := batch.DeleteRange(nil, []byte{}); err != nil {
		t.Fatalf("Failed to queue empty range: %v", err)
	}
	if err := batch.Replay(dst); err != nil {
		t.Fatalf("Failed to replay empty range: %v", err)
	}
	for _, key := range keys {
		if has, err := dst.Has(key); err != nil || !has {
			t.Fatalf("destination key %x deleted by empty range (has %v, err %v)", key, has, err)
		}
	}
}

// TestTableDeleteRangeNamespace pins that a table-level range deletion stays
// inside the table namespace and honours nil-versus-empty bounds. Both backends
// run the same assertions: the table wrapper prefixes the bounds before they
// reach the store, and a missing prefix would widen the range into the
// neighbouring table or the raw key space.
func TestTableDeleteRangeNamespace(t *testing.T) {
	for _, backend := range []string{"memorydb", "leveldb"} {
		t.Run(backend, func(t *testing.T) {
			var db ethdb.Database
			if backend == "leveldb" {
				leveldb, err := NewLevelDBDatabase(t.TempDir(), 16, 16, "", false)
				if err != nil {
					t.Fatalf("Failed to open leveldb: %v", err)
				}
				db = leveldb
			} else {
				db = NewMemoryDatabase()
			}
			defer db.Close()
			testTableDeleteRangeNamespace(t, db)
		})
	}
}

func testTableDeleteRangeNamespace(t *testing.T, db ethdb.Database) {
	t.Helper()

	var (
		p, q    = NewTable(db, "p"), NewTable(db, "q")
		keys    = []string{"a", "b", "c", "d"}
		rawKeys = []string{"aa", "mm", "zz"} // "mm" sits between an unprefixed start and its prefixed form
	)
	seed := func() {
		t.Helper()
		for _, key := range rawKeys {
			if err := db.Put([]byte(key), []byte("v")); err != nil {
				t.Fatalf("Failed to seed raw key %s: %v", key, err)
			}
		}
		for _, key := range keys {
			for _, table := range []ethdb.Database{p, q} {
				if err := table.Put([]byte(key), []byte("v")); err != nil {
					t.Fatalf("Failed to seed table key %s: %v", key, err)
				}
			}
		}
	}
	has := func(table ethdb.Database, key string) bool {
		ok, err := table.Has([]byte(key))
		if err != nil {
			t.Fatalf("Failed to check key %s: %v", key, err)
		}
		return ok
	}
	check := func(label string, table ethdb.Database, want map[string]bool) {
		t.Helper()
		for _, key := range keys {
			if got := has(table, key); got != want[key] {
				t.Fatalf("%s: table key %s has %v, want %v", label, key, got, want[key])
			}
		}
	}
	checkRaw := func(label string) {
		t.Helper()
		for _, key := range rawKeys {
			if !has(db, key) {
				t.Fatalf("%s: raw key %s was deleted outside the table", label, key)
			}
		}
	}
	all := map[string]bool{"a": true, "b": true, "c": true, "d": true}

	// A bounded store-level range only removes the keys inside the table range.
	seed()
	if err := p.DeleteRange([]byte("b"), []byte("d")); err != nil {
		t.Fatalf("Failed to delete range: %v", err)
	}
	check("store bounded", p, map[string]bool{"a": true, "b": false, "c": false, "d": true})
	check("store bounded", q, all)
	checkRaw("store bounded")

	// The same range through a batch has to reach the same keys.
	seed()
	batch := p.NewBatch()
	if err := batch.DeleteRange([]byte("b"), []byte("d")); err != nil {
		t.Fatalf("Failed to queue range: %v", err)
	}
	if err := batch.Write(); err != nil {
		t.Fatalf("Failed to write batch: %v", err)
	}
	check("batch bounded", p, map[string]bool{"a": true, "b": false, "c": false, "d": true})
	check("batch bounded", q, all)
	checkRaw("batch bounded")

	// An unbounded batch range clears the table, not the store.
	seed()
	batch = p.NewBatch()
	if err := batch.DeleteRange(nil, nil); err != nil {
		t.Fatalf("Failed to queue unbounded range: %v", err)
	}
	if err := batch.Write(); err != nil {
		t.Fatalf("Failed to write batch: %v", err)
	}
	check("batch unbounded", p, map[string]bool{"a": false, "b": false, "c": false, "d": false})
	check("batch unbounded", q, all)
	checkRaw("batch unbounded")

	// A nil end stays unbounded; an empty (non-nil) end is an empty range.
	seed()
	if err := p.DeleteRange([]byte("b"), nil); err != nil {
		t.Fatalf("Failed to delete range: %v", err)
	}
	check("nil end", p, map[string]bool{"a": true, "b": false, "c": false, "d": false})
	checkRaw("nil end")

	seed()
	if err := p.DeleteRange([]byte("b"), []byte{}); err != nil {
		t.Fatalf("Failed to delete empty range: %v", err)
	}
	check("empty end", p, all)
	checkRaw("empty end")

	seed()
	batch = p.NewBatch()
	if err := batch.DeleteRange([]byte("b"), []byte{}); err != nil {
		t.Fatalf("Failed to queue empty range: %v", err)
	}
	if err := batch.Write(); err != nil {
		t.Fatalf("Failed to write batch: %v", err)
	}
	check("empty end batch", p, all)
	checkRaw("empty end batch")
}

type recordingCompactDB struct {
	ethdb.Database
	calls int
	start []byte
	limit []byte
	err   error
}

func (db *recordingCompactDB) Compact(start, limit []byte) error {
	db.calls++
	db.start = start
	db.limit = limit
	return db.err
}

func TestTableCompactBounds(t *testing.T) {
	tests := []struct {
		name      string
		prefix    string
		start     []byte
		limit     []byte
		wantStart []byte
		wantLimit []byte
	}{
		{
			name:      "ascii_unbounded",
			prefix:    "p",
			wantStart: []byte("p"),
			wantLimit: []byte("q"),
		},
		{
			name:      "ascii_bounded",
			prefix:    "p",
			start:     []byte("a"),
			limit:     []byte("z"),
			wantStart: []byte("pa"),
			wantLimit: []byte("pz"),
		},
		{
			name:      "ascii_start_only",
			prefix:    "p",
			start:     []byte("a"),
			wantStart: []byte("pa"),
			wantLimit: []byte("q"),
		},
		{
			name:      "ascii_limit_only",
			prefix:    "p",
			limit:     []byte("z"),
			wantStart: []byte("p"),
			wantLimit: []byte("pz"),
		},
		{
			name:      "ascii_empty_slices",
			prefix:    "p",
			start:     []byte{},
			limit:     []byte{},
			wantStart: []byte("p"),
			wantLimit: []byte("p"),
		},
		{
			name:      "trailing_ff_truncates_carry",
			prefix:    "\x01\xff",
			wantStart: []byte{0x01, 0xff},
			wantLimit: []byte{0x02},
		},
		{
			name:      "multi_trailing_ff_truncates_carry",
			prefix:    "\x01\xff\xff",
			wantStart: []byte{0x01, 0xff, 0xff},
			wantLimit: []byte{0x02},
		},
		{
			name:      "single_ff_unbounded_limit",
			prefix:    "\xff",
			wantStart: []byte{0xff},
			wantLimit: nil,
		},
		{
			name:      "all_ff_unbounded_limit",
			prefix:    "\xff\xff",
			wantStart: []byte{0xff, 0xff},
			wantLimit: nil,
		},
		{
			name:      "all_ff_explicit_bounds",
			prefix:    "\xff\xff",
			start:     []byte{0x01},
			limit:     []byte{0x02},
			wantStart: []byte{0xff, 0xff, 0x01},
			wantLimit: []byte{0xff, 0xff, 0x02},
		},
		{
			name:      "empty_prefix_unbounded",
			prefix:    "",
			wantStart: nil,
			wantLimit: nil,
		},
		{
			name:      "empty_prefix_explicit_empty_start_stays_non_nil",
			prefix:    "",
			start:     []byte{},
			wantStart: []byte{},
			wantLimit: nil,
		},
		{
			name:      "empty_prefix_explicit_empty_limit_stays_non_nil",
			prefix:    "",
			limit:     []byte{},
			wantStart: nil,
			wantLimit: []byte{},
		},
		{
			name:      "empty_prefix_bounded",
			prefix:    "",
			start:     []byte("a"),
			limit:     []byte("z"),
			wantStart: []byte("a"),
			wantLimit: []byte("z"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := &recordingCompactDB{Database: NewMemoryDatabase()}
			tbl := NewTable(rec, tt.prefix)
			if err := tbl.Compact(tt.start, tt.limit); err != nil {
				t.Fatalf("Compact returned unexpected error: %v", err)
			}
			if rec.calls != 1 {
				t.Fatalf("Compact calls = %d, want 1", rec.calls)
			}
			if (rec.start == nil) != (tt.wantStart == nil) || !bytes.Equal(rec.start, tt.wantStart) {
				t.Fatalf("start = %#v, want %#v", rec.start, tt.wantStart)
			}
			if (rec.limit == nil) != (tt.wantLimit == nil) || !bytes.Equal(rec.limit, tt.wantLimit) {
				t.Fatalf("limit = %#v, want %#v", rec.limit, tt.wantLimit)
			}
		})
	}

	t.Run("nested_tables", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			inner     string
			outer     string
			start     []byte
			limit     []byte
			wantStart []byte
			wantLimit []byte
		}{
			{
				name:      "outer_ff_unbounded_inherits_inner_bound",
				inner:     "a",
				outer:     "\xff",
				wantStart: []byte("a\xff"),
				wantLimit: []byte("b"),
			},
			{
				name:      "outer_empty_explicit_empty_limit_stays_empty",
				inner:     "a",
				outer:     "",
				limit:     []byte{},
				wantStart: []byte("a"),
				wantLimit: []byte("a"),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rec := &recordingCompactDB{Database: NewMemoryDatabase()}
				tbl := NewTable(NewTable(rec, tc.inner), tc.outer)
				if err := tbl.Compact(tc.start, tc.limit); err != nil {
					t.Fatalf("Compact returned unexpected error: %v", err)
				}
				if rec.calls != 1 {
					t.Fatalf("Compact calls = %d, want 1", rec.calls)
				}
				if (rec.start == nil) != (tc.wantStart == nil) || !bytes.Equal(rec.start, tc.wantStart) {
					t.Fatalf("start = %#v, want %#v", rec.start, tc.wantStart)
				}
				if (rec.limit == nil) != (tc.wantLimit == nil) || !bytes.Equal(rec.limit, tc.wantLimit) {
					t.Fatalf("limit = %#v, want %#v", rec.limit, tc.wantLimit)
				}
			})
		}
	})

	t.Run("propagates_error", func(t *testing.T) {
		wantErr := errors.New("compact failed")
		rec := &recordingCompactDB{Database: NewMemoryDatabase(), err: wantErr}
		if err := NewTable(rec, "p").Compact(nil, nil); !errors.Is(err, wantErr) {
			t.Fatalf("Compact error = %v, want %v", err, wantErr)
		}
	})
}
