// Copyright 2026 The go-ethereum Authors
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
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto"
)

// captureStdout runs fn with os.Stdout redirected to a pipe and returns whatever
// fn wrote to it. InspectDatabase renders its report straight to os.Stdout, so
// that is the only place the effect of its early return on an aborted walk shows
// up. The pipe is drained from its own goroutine so that fn cannot deadlock
// against the pipe buffer, however much it writes; keep that property when
// reusing this helper. Swapping the global os.Stdout also assumes the test runs
// serially, which the package does.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("failed to create pipe: %v", err)
	}
	orig := os.Stdout
	os.Stdout = w
	t.Cleanup(func() { os.Stdout = orig })

	var (
		out   string
		rdErr error
		done  = make(chan struct{})
	)
	go func() {
		defer close(done)
		bs, err := io.ReadAll(r)
		out, rdErr = string(bs), err
	}()

	fn()

	if err := w.Close(); err != nil {
		t.Fatalf("failed to close the pipe writer: %v", err)
	}
	<-done
	if err := r.Close(); err != nil {
		t.Fatalf("failed to close the pipe reader: %v", err)
	}
	if rdErr != nil {
		t.Fatalf("failed to read the captured output: %v", rdErr)
	}
	return out
}

// TestInspectDatabaseIteratorError checks that a keyspace walk that the database
// aborts halfway is reported as an error, instead of rendering a table built from a partial
// scan and returning nil, and that a walk that runs to the end still renders the
// report. The failing store it uses is shared with
// TestDeleteDanglingHashesIteratorError, in accessors_chain_test.go.
func TestInspectDatabaseIteratorError(t *testing.T) {
	db := NewMemoryDatabase()
	defer db.Close()
	writeOrphanHeaders(db, 10, 5)

	walkErr := errors.New("iterator failed")
	store := &failingIterStore{Database: db, limit: 1, err: walkErr}
	var aborted error
	rendered := captureStdout(t, func() { aborted = InspectDatabase(store, nil, nil) })
	if !errors.Is(aborted, walkErr) {
		t.Fatalf("expected the iterator error to be returned, got %v", aborted)
	}
	if rendered != "" {
		t.Fatalf("an aborted walk rendered a report built from a partial scan:\n%s", rendered)
	}

	// The other side of the same boundary: the early return above must not
	// degenerate into a walk that never renders anything.
	var cleanErr error
	report := captureStdout(t, func() { cleanErr = InspectDatabase(db, nil, nil) })
	if cleanErr != nil {
		t.Fatalf("clean walk returned an error: %v", cleanErr)
	}
	if !strings.Contains(strings.ToUpper(report), "TOTAL") {
		t.Fatalf("clean walk did not render the report:\n%s", report)
	}
	// A footer alone is not a report: a table that lost its data rows, or one
	// whose total collapsed to zero, would still satisfy the check above.
	if !strings.Contains(strings.ToUpper(report), "KEY-VALUE STORE") {
		t.Fatalf("clean walk did not render the per-category rows:\n%s", report)
	}
	var totals int
	for _, line := range strings.Split(report, "\n") {
		fields := strings.Fields(line)
		// The stub renderer keeps the footer's empty first cell, so "Total"
		// sits behind the leading border and that empty cell.
		if len(fields) < 4 || !strings.EqualFold(fields[2], "TOTAL") {
			continue
		}
		totals++
		if strings.Contains(strings.ToUpper(line), "0.00 B") {
			t.Fatalf("clean walk rendered a zero total over a non-empty database:\n%s", report)
		}
	}
	// The loop above only checks the rows it recognises, so the total row has to
	// be accounted for explicitly: a renderer whose output no longer matches the
	// column layout probed here would otherwise leave the check above vacuous.
	if totals == 0 {
		t.Fatalf("clean walk rendered no total row:\n%s", report)
	}
}

// The fixtures failingIterator, failingIterStore and writeOrphanHeaders that
// this test uses live in accessors_chain_test.go, next to the other tests that
// need them.

func TestInspectDatabaseCountsBloomCleanupMarker(t *testing.T) {
	db := NewMemoryDatabase()
	defer db.Close()
	if err := db.Put(bloomBitsCleanupDoneKey, []byte{1}); err != nil {
		t.Fatal(err)
	}
	var err error
	report := captureStdout(t, func() { err = InspectDatabase(db, nil, nil) })
	if err != nil {
		t.Fatalf("InspectDatabase error: %v", err)
	}
	for _, line := range strings.Split(report, "\n") {
		if !strings.Contains(line, "Singleton metadata") {
			continue
		}
		fields := strings.Split(line, "|")
		if len(fields) < 4 {
			t.Fatalf("unexpected metadata row: %q", line)
		}
		if size := strings.TrimSpace(fields[3]); size == "" || size == "0.00 B" {
			t.Fatalf("bloom cleanup marker was not counted as singleton metadata: %q", line)
		}
		return
	}
	t.Fatalf("report has no singleton metadata row:\n%s", report)
}

func TestInspectDatabaseCountsFilterMapKeys(t *testing.T) {
	for _, key := range [][]byte{
		filterMapsRangeKey,
		filterMapRowKey(1, false),
		filterMapRowKey(1, true),
		filterMapLastBlockKey(1),
		filterMapBlockLVKey(1),
	} {
		t.Run(fmt.Sprintf("%x", key), func(t *testing.T) {
			db := NewMemoryDatabase()
			defer db.Close()
			value := []byte{1}
			if err := db.Put(key, value); err != nil {
				t.Fatal(err)
			}
			var err error
			report := captureStdout(t, func() { err = InspectDatabase(db, nil, nil) })
			if err != nil {
				t.Fatalf("InspectDatabase error: %v", err)
			}
			want := common.StorageSize(len(key) + len(value)).String()
			for _, line := range strings.Split(report, "\n") {
				if !strings.Contains(line, "Filter maps") {
					continue
				}
				fields := strings.Split(line, "|")
				if len(fields) < 4 {
					t.Fatalf("unexpected filter maps row: %q", line)
				}
				if size := strings.TrimSpace(fields[3]); size != want {
					t.Fatalf("filter map key %x counted as %q, want %q", key, size, want)
				}
				return
			}
			t.Fatalf("report has no filter maps row:\n%s", report)
		})
	}
}

func TestSafeDeleteRangeHashMode(t *testing.T) {
	t.Run("trie node survives", func(t *testing.T) {
		db := NewMemoryDatabase()
		value := []byte("trie node")
		key := crypto.Keccak256(value)
		if err := db.Put(key, value); err != nil {
			t.Fatalf("failed to write trie node: %v", err)
		}
		end := append(bytes.Clone(key), 0x00)
		if err := SafeDeleteRange(db, key, end, true, func(bool) bool { return false }); err != nil {
			t.Fatalf("failed to delete range: %v", err)
		}
		if has, err := db.Has(key); err != nil || !has {
			t.Fatalf("trie node deleted (has=%v, err=%v)", has, err)
		}
	})

	t.Run("non-matching 32-byte key deleted", func(t *testing.T) {
		db := NewMemoryDatabase()
		key := bytes.Repeat([]byte{0x11}, 32)
		if err := db.Put(key, []byte("not a trie node")); err != nil {
			t.Fatalf("failed to write key: %v", err)
		}
		end := append(bytes.Clone(key), 0x00)
		if err := SafeDeleteRange(db, key, end, true, func(bool) bool { return false }); err != nil {
			t.Fatalf("failed to delete range: %v", err)
		}
		if has, err := db.Has(key); err != nil || has {
			t.Fatalf("non-matching 32-byte key not deleted (has=%v, err=%v)", has, err)
		}
	})

	t.Run("exclusive end", func(t *testing.T) {
		db := NewMemoryDatabase()
		for _, key := range [][]byte{{0x01}, {0x02}} {
			if err := db.Put(key, []byte{0x01}); err != nil {
				t.Fatalf("failed to write key: %v", err)
			}
		}
		if err := SafeDeleteRange(db, []byte{0x01}, []byte{0x02}, true, func(bool) bool { return false }); err != nil {
			t.Fatalf("failed to delete range: %v", err)
		}
		if has, _ := db.Has([]byte{0x01}); has {
			t.Fatal("key inside the range was not deleted")
		}
		if has, _ := db.Has([]byte{0x02}); !has {
			t.Fatal("key at the exclusive end was deleted")
		}
	})

	// 10050 keys exceed the batch size of 10000, so the delete resumes from a
	// fresh iterator after the first write.
	t.Run("batch boundary", func(t *testing.T) {
		db := NewMemoryDatabase()
		for i := 0; i < 10050; i++ {
			key := []byte{0xf1, byte(i >> 8), byte(i)}
			if err := db.Put(key, []byte{0x01}); err != nil {
				t.Fatalf("failed to write key: %v", err)
			}
		}
		if err := SafeDeleteRange(db, []byte{0xf1}, []byte{0xf2}, true, func(bool) bool { return false }); err != nil {
			t.Fatalf("failed to delete range: %v", err)
		}
		it := db.NewIterator([]byte{0xf1}, nil)
		defer it.Release()
		if it.Next() {
			t.Fatalf("key left behind after range delete: %x", it.Key())
		}
		if err := it.Error(); err != nil {
			t.Fatalf("iterator error: %v", err)
		}
	})

	t.Run("interrupted", func(t *testing.T) {
		db := NewMemoryDatabase()
		for i := 0; i < 10050; i++ {
			key := []byte{0xf1, byte(i >> 8), byte(i)}
			if err := db.Put(key, []byte{0x01}); err != nil {
				t.Fatalf("failed to write key: %v", err)
			}
		}
		calls := 0
		err := SafeDeleteRange(db, []byte{0xf1}, []byte{0xf2}, true, func(deleted bool) bool {
			calls++
			if !deleted {
				t.Error("callback called without any deletion")
			}
			return true
		})
		if !errors.Is(err, ErrDeleteRangeInterrupted) {
			t.Fatalf("wrong error: have %v, want %v", err, ErrDeleteRangeInterrupted)
		}
		if calls != 1 {
			t.Fatalf("callback called %d times, want 1", calls)
		}
		it := db.NewIterator([]byte{0xf1}, nil)
		defer it.Release()
		left := 0
		for it.Next() {
			left++
		}
		if left != 49 {
			t.Fatalf("%d keys left after interruption, want 49", left)
		}
	})

	// A nil end means "after all keys" in ethdb.KeyValueRangeDeleter; comparing
	// the bound directly used to turn the iterator loop into a silent no-op.
	t.Run("nil end", func(t *testing.T) {
		for _, hashScheme := range []bool{true, false} {
			db := NewMemoryDatabase()
			for _, key := range [][]byte{{0x01}, {0x02}, {0x03}} {
				if err := db.Put(key, []byte{0x01}); err != nil {
					t.Fatalf("failed to write key: %v", err)
				}
			}
			if err := SafeDeleteRange(db, []byte{0x02}, nil, hashScheme, func(bool) bool { return false }); err != nil {
				t.Fatalf("failed to delete range (hashScheme=%v): %v", hashScheme, err)
			}
			if has, _ := db.Has([]byte{0x01}); !has {
				t.Fatalf("key before start deleted (hashScheme=%v)", hashScheme)
			}
			for _, key := range [][]byte{{0x02}, {0x03}} {
				if has, _ := db.Has(key); has {
					t.Fatalf("key %x at or after start survived (hashScheme=%v)", key, hashScheme)
				}
			}
		}
	})

	t.Run("nil end skips trie nodes", func(t *testing.T) {
		db := NewMemoryDatabase()
		value := []byte("trie node")
		key := crypto.Keccak256(value)
		if err := db.Put(key, value); err != nil {
			t.Fatalf("failed to write trie node: %v", err)
		}
		if err := db.Put([]byte{0x01}, []byte{0x01}); err != nil {
			t.Fatalf("failed to write key: %v", err)
		}
		if err := SafeDeleteRange(db, nil, nil, true, func(bool) bool { return false }); err != nil {
			t.Fatalf("failed to delete range: %v", err)
		}
		if has, err := db.Has(key); err != nil || !has {
			t.Fatalf("trie node deleted (has=%v, err=%v)", has, err)
		}
		if has, _ := db.Has([]byte{0x01}); has {
			t.Fatal("non-trie key survived an unbounded delete")
		}
	})
}
