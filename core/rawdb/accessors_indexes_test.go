// Copyright 2018 The go-ethereum Authors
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
	"math/big"
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/internal/blocktest"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

var newTestHasher = blocktest.NewHasher

// Tests that positional lookup metadata can be stored and retrieved.
func TestLookupStorage(t *testing.T) {
	tests := []struct {
		name                 string
		writeTxLookupEntries func(ethdb.Writer, *types.Block)
	}{
		{
			"DatabaseV6",
			func(db ethdb.Writer, block *types.Block) {
				WriteTxLookupEntriesByBlock(db, block)
			},
		},
		{
			"DatabaseV4-V5",
			func(db ethdb.Writer, block *types.Block) {
				for _, tx := range block.Transactions() {
					db.Put(txLookupKey(tx.Hash()), block.Hash().Bytes())
				}
			},
		},
		{
			"DatabaseV3",
			func(db ethdb.Writer, block *types.Block) {
				for index, tx := range block.Transactions() {
					entry := LegacyTxLookupEntry{
						BlockHash:  block.Hash(),
						BlockIndex: block.NumberU64(),
						Index:      uint64(index),
					}
					data, _ := rlp.EncodeToBytes(entry)
					db.Put(txLookupKey(tx.Hash()), data)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			db := NewMemoryDatabase()

			tx1 := types.NewTransaction(1, common.BytesToAddress([]byte{0x11}), big.NewInt(111), 1111, big.NewInt(11111), []byte{0x11, 0x11, 0x11})
			tx2 := types.NewTransaction(2, common.BytesToAddress([]byte{0x22}), big.NewInt(222), 2222, big.NewInt(22222), []byte{0x22, 0x22, 0x22})
			tx3 := types.NewTransaction(3, common.BytesToAddress([]byte{0x33}), big.NewInt(333), 3333, big.NewInt(33333), []byte{0x33, 0x33, 0x33})
			txs := []*types.Transaction{tx1, tx2, tx3}

			block := types.NewBlock(&types.Header{Root: types.EmptyRootHash, Number: big.NewInt(314)}, &types.Body{Transactions: txs}, nil, newTestHasher())

			// Check that no transactions entries are in a pristine database
			for i, tx := range txs {
				if txn, _, _, _ := ReadTransaction(db, tx.Hash()); txn != nil {
					t.Fatalf("tx #%d [%x]: non existent transaction returned: %v", i, tx.Hash(), txn)
				}
			}
			// Insert all the transactions into the database, and verify contents
			WriteCanonicalHash(db, block.Hash(), block.NumberU64())
			WriteBlock(db, block)
			tc.writeTxLookupEntries(db, block)

			for i, tx := range txs {
				if txn, hash, number, index := ReadTransaction(db, tx.Hash()); txn == nil {
					t.Fatalf("tx #%d [%x]: transaction not found", i, tx.Hash())
				} else {
					if hash != block.Hash() || number != block.NumberU64() || index != uint64(i) {
						t.Fatalf("tx #%d [%x]: positional metadata mismatch: have %x/%d/%d, want %x/%v/%v", i, tx.Hash(), hash, number, index, block.Hash(), block.NumberU64(), i)
					}
					if tx.Hash() != txn.Hash() {
						t.Fatalf("tx #%d [%x]: transaction mismatch: have %v, want %v", i, tx.Hash(), txn, tx)
					}
				}
			}
			// Delete the transactions and check purge
			for i, tx := range txs {
				DeleteTxLookupEntry(db, tx.Hash())
				if txn, _, _, _ := ReadTransaction(db, tx.Hash()); txn != nil {
					t.Fatalf("tx #%d [%x]: deleted transaction returned: %v", i, tx.Hash(), txn)
				}
			}
		})
	}
}

func TestFilterMapRowsRoundtrip(t *testing.T) {
	db := NewMemoryDatabase()

	ext := []uint32{7, 9}
	WriteFilterMapExtRow(db, 3, ext, 32)
	gotExt, err := ReadFilterMapExtRow(db, 3, 32)
	if err != nil {
		t.Fatalf("failed to read extended row: %v", err)
	}
	if !slices.Equal(gotExt, ext) {
		t.Fatalf("extended row mismatch: have %v, want %v", gotExt, ext)
	}

	rows := [][]uint32{{1, 2}, {}, {3}}
	WriteFilterMapBaseRows(db, 3, rows, 32)
	gotRows, err := ReadFilterMapBaseRows(db, 3, 3, 32)
	if err != nil {
		t.Fatalf("failed to read base rows: %v", err)
	}
	if len(gotRows) != len(rows) {
		t.Fatalf("base row count mismatch: have %d, want %d", len(gotRows), len(rows))
	}
	for i := range rows {
		if !slices.Equal(gotRows[i], rows[i]) {
			t.Fatalf("base row %d mismatch: have %v, want %v", i, gotRows[i], rows[i])
		}
	}
}

func panics(f func()) (panicked bool) {
	defer func() { panicked = recover() != nil }()
	f()
	return
}

// TestFilterMapInvalidBitLength pins the bit length contract of the row
// accessors: the width must be a whole number of bytes that fits the four byte
// temporary buffer, so zero or oversized widths panic up front instead of
// dividing by zero or slicing past the buffer.
func TestFilterMapInvalidBitLength(t *testing.T) {
	db := NewMemoryDatabase()
	for _, bitLength := range []uint{0, 7, 40} {
		if !panics(func() { ReadFilterMapExtRow(db, 0, bitLength) }) {
			t.Fatalf("ReadFilterMapExtRow(bitLength=%d) did not panic", bitLength)
		}
		if !panics(func() { ReadFilterMapBaseRows(db, 0, 1, bitLength) }) {
			t.Fatalf("ReadFilterMapBaseRows(bitLength=%d) did not panic", bitLength)
		}
		if !panics(func() { WriteFilterMapExtRow(db, 0, []uint32{1}, bitLength) }) {
			t.Fatalf("WriteFilterMapExtRow(bitLength=%d) did not panic", bitLength)
		}
		if !panics(func() { WriteFilterMapBaseRows(db, 0, [][]uint32{{1}}, bitLength) }) {
			t.Fatalf("WriteFilterMapBaseRows(bitLength=%d) did not panic", bitLength)
		}
		for _, base := range []bool{false, true} {
			if has, err := db.Has(filterMapRowKey(0, base)); err != nil || has {
				t.Fatalf("bitLength=%d wrote a row (base=%v, has=%v, err=%v)", bitLength, base, has, err)
			}
		}
	}
}

// TestFilterMapEntryOutOfRange pins the entry bound of the row writers: an
// entry that does not fit the row width is a caller bug, so the writers panic
// before anything is stored instead of truncating it silently.
func TestFilterMapEntryOutOfRange(t *testing.T) {
	db := NewMemoryDatabase()
	if !panics(func() { WriteFilterMapExtRow(db, 1, []uint32{256}, 8) }) {
		t.Fatal("WriteFilterMapExtRow did not panic on an out-of-range entry")
	}
	if !panics(func() { WriteFilterMapBaseRows(db, 1, [][]uint32{{256}}, 8) }) {
		t.Fatal("WriteFilterMapBaseRows did not panic on an out-of-range entry")
	}
	for _, base := range []bool{false, true} {
		if has, err := db.Has(filterMapRowKey(1, base)); err != nil || has {
			t.Fatalf("out-of-range write stored a row (base=%v, has=%v, err=%v)", base, has, err)
		}
	}
	// The largest value of a narrow width and the full uint32 range must still
	// round-trip, so the bound never rejects a valid entry.
	for _, tt := range []struct {
		bitLength uint
		entry     uint32
	}{
		{8, 255},
		{32, 0xffffffff},
	} {
		WriteFilterMapExtRow(db, 2, []uint32{tt.entry}, tt.bitLength)
		row, err := ReadFilterMapExtRow(db, 2, tt.bitLength)
		if err != nil || len(row) != 1 || row[0] != tt.entry {
			t.Fatalf("bitLength=%d entry=%#x roundtrip: have %v, err %v", tt.bitLength, tt.entry, row, err)
		}
	}
}

// TestWriteFilterMapExtRowEmptyDeletes pins the write side of the "zero length
// rows are not stored" contract: writing an empty row must remove the entry, so
// that a missing key reads back as an empty row instead of a stale one.
func TestWriteFilterMapExtRowEmptyDeletes(t *testing.T) {
	db := NewMemoryDatabase()
	WriteFilterMapExtRow(db, 3, []uint32{7, 9}, 32)
	if has, err := db.Has(filterMapRowKey(3, false)); err != nil || !has {
		t.Fatalf("row not stored (has=%v, err=%v)", has, err)
	}
	WriteFilterMapExtRow(db, 3, nil, 32)
	if has, err := db.Has(filterMapRowKey(3, false)); err != nil || has {
		t.Fatalf("empty row did not delete the entry (has=%v, err=%v)", has, err)
	}
}

func TestReadFilterMapBaseRowsRejectsOutOfRangeRow(t *testing.T) {
	tests := []struct {
		name string
		rows [][]uint32
		read uint32
	}{
		{"trailing row", [][]uint32{{1}, {2}}, 1},
		{"separator row", [][]uint32{{1}, {2}, {3}}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := NewMemoryDatabase()
			WriteFilterMapBaseRows(db, 0, tt.rows, 32)
			if _, err := ReadFilterMapBaseRows(db, 0, tt.read, 32); err == nil {
				t.Fatal("expected error for a row index beyond rowCount")
			}
		})
	}

	// A malformed encoding with more row separators than rowCount must also
	// return an error instead of panicking.
	db := NewMemoryDatabase()
	if err := db.Put(filterMapRowKey(0, true), []byte{0x05, 1, 0, 0, 0, 2, 0, 0, 0}); err != nil {
		t.Fatalf("failed to write malformed rows: %v", err)
	}
	if _, err := ReadFilterMapBaseRows(db, 0, 1, 32); err == nil {
		t.Fatal("expected error for malformed base rows")
	}
}

func TestDeleteFilterMapRowsBoundary(t *testing.T) {
	db := NewMemoryDatabase()
	first, afterLast := uint64(5), uint64(8)
	for _, i := range []uint64{first, afterLast - 1, afterLast} {
		WriteFilterMapExtRow(db, i, []uint32{uint32(i)}, 32)
		WriteFilterMapBaseRows(db, i, [][]uint32{{uint32(i)}}, 32)
	}
	if err := DeleteFilterMapRows(db, common.NewRange[uint64](first, afterLast-first), true, func(bool) bool { return false }); err != nil {
		t.Fatalf("failed to delete filter map rows: %v", err)
	}
	for _, i := range []uint64{first, afterLast - 1} {
		for _, base := range []bool{false, true} {
			if has, err := db.Has(filterMapRowKey(i, base)); err != nil {
				t.Fatalf("failed to check row %d: %v", i, err)
			} else if has {
				t.Fatalf("row %d (base=%v) was not deleted", i, base)
			}
		}
	}
	for _, base := range []bool{false, true} {
		if has, err := db.Has(filterMapRowKey(afterLast, base)); err != nil {
			t.Fatalf("failed to check boundary row: %v", err)
		} else if !has {
			t.Fatalf("boundary row %d (base=%v) was deleted", afterLast, base)
		}
	}
}

func TestDeleteFilterMapBoundsPreserveOverlappingLegacyTxMetadata(t *testing.T) {
	for _, hashScheme := range []bool{false, true} {
		t.Run(fmt.Sprintf("hashScheme=%v", hashScheme), func(t *testing.T) {
			db := NewMemoryDatabase()
			defer db.Close()

			makeLegacy := func(prefix []byte) []byte {
				key := make([]byte, common.HashLength+len(oldTxMetaSuffix))
				copy(key, prefix)
				for i := len(prefix); i < common.HashLength; i++ {
					key[i] = 0x11
				}
				copy(key[common.HashLength:], oldTxMetaSuffix)
				return key
			}
			for _, i := range []uint64{5, 7, 8} {
				WriteFilterMapExtRow(db, i, []uint32{uint32(i)}, 32)
				WriteFilterMapBaseRows(db, i, [][]uint32{{uint32(i)}}, 32)
			}
			for _, m := range []uint32{10, 12, 13} {
				WriteFilterMapLastBlock(db, m, uint64(m), common.Hash{byte(m)})
			}
			for _, b := range []uint64{20, 22, 23} {
				WriteBlockLvPointer(db, b, b)
			}
			legacyKeys := [][]byte{
				makeLegacy(filterMapRowKey(6, false)),
				makeLegacy(filterMapLastBlockKey(11)),
				makeLegacy(filterMapBlockLVKey(21)),
			}
			for i, key := range legacyKeys {
				if err := db.Put(key, []byte{byte(i + 1)}); err != nil {
					t.Fatal(err)
				}
			}
			noStop := func(bool) bool { return false }
			if err := DeleteFilterMapRows(db, common.NewRange[uint64](5, 3), hashScheme, noStop); err != nil {
				t.Fatal(err)
			}
			if err := DeleteFilterMapLastBlocks(db, common.NewRange[uint32](10, 3), hashScheme, noStop); err != nil {
				t.Fatal(err)
			}
			if err := DeleteBlockLvPointers(db, common.NewRange[uint64](20, 3), hashScheme, noStop); err != nil {
				t.Fatal(err)
			}
			for _, key := range legacyKeys {
				if has, _ := db.Has(key); !has {
					t.Fatalf("legacy transaction metadata key %x was deleted", key)
				}
			}
			for _, i := range []uint64{5, 7} {
				for _, base := range []bool{false, true} {
					if has, _ := db.Has(filterMapRowKey(i, base)); has {
						t.Fatalf("row %d (base=%v) was not deleted", i, base)
					}
				}
			}
			for _, m := range []uint32{10, 12} {
				if has, _ := db.Has(filterMapLastBlockKey(m)); has {
					t.Fatalf("last block pointer %d was not deleted", m)
				}
			}
			for _, b := range []uint64{20, 22} {
				if has, _ := db.Has(filterMapBlockLVKey(b)); has {
					t.Fatalf("block lv pointer %d was not deleted", b)
				}
			}
			for _, base := range []bool{false, true} {
				if has, _ := db.Has(filterMapRowKey(8, base)); !has {
					t.Fatalf("boundary row 8 (base=%v) was deleted", base)
				}
			}
			if has, _ := db.Has(filterMapLastBlockKey(13)); !has {
				t.Fatal("boundary last block pointer 13 was deleted")
			}
			if has, _ := db.Has(filterMapBlockLVKey(23)); !has {
				t.Fatal("boundary block lv pointer 23 was deleted")
			}
		})
	}
}

func TestDeleteBloomBitsDbRemovesMetadataFirst(t *testing.T) {
	db := NewMemoryDatabase()
	defer db.Close()
	metadata := append(bytes.Clone(BloomBitsIndexPrefix), validSectionsKey...)
	if err := db.Put(metadata, []byte("meta")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10050; i++ {
		key := bloomBitsKey(1, uint64(i), common.Hash{})
		if err := db.Put(key, []byte("bits")); err != nil {
			t.Fatal(err)
		}
	}
	err := DeleteBloomBitsDb(db, false, func(deleted bool) bool {
		if !deleted {
			t.Error("stop callback called without any deletion")
		}
		return true
	})
	if err != ErrDeleteRangeInterrupted {
		t.Fatalf("expected ErrDeleteRangeInterrupted, got %v", err)
	}
	if has, _ := db.Has(metadata); has {
		t.Fatal("legacy index metadata was not removed before vector deletion")
	}
	it := db.NewIterator(bloomBitsPrefix, nil)
	defer it.Release()
	if !it.Next() {
		t.Fatal("all vectors were deleted before interruption")
	}
}

func TestDeleteBloomBitsDbHashModeOnlyDeletesBloomVectors(t *testing.T) {
	db := NewMemoryDatabase()
	defer db.Close()
	vector := bloomBitsKey(1, 2, common.HexToHash("0x1234"))
	nonBloomKey := bytes.Clone(vector[:32])
	nonBloomValue := []byte("not a bloom vector")
	if err := db.Put(vector, []byte("bits")); err != nil {
		t.Fatal(err)
	}
	if err := db.Put(nonBloomKey, nonBloomValue); err != nil {
		t.Fatal(err)
	}
	if err := db.Put(append(bytes.Clone(BloomBitsIndexPrefix), validSectionsKey...), []byte("meta")); err != nil {
		t.Fatal(err)
	}
	if err := DeleteBloomBitsDb(db, true, func(bool) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if has, _ := db.Has(vector); has {
		t.Fatal("bloom vector was not deleted")
	}
	if has, _ := db.Has(append(bytes.Clone(BloomBitsIndexPrefix), validSectionsKey...)); has {
		t.Fatal("legacy index metadata was not deleted")
	}
	if has, _ := db.Has(nonBloomKey); !has {
		t.Fatal("non-bloom key in bloom key range was deleted")
	}
	if value, _ := db.Get(nonBloomKey); !bytes.Equal(value, nonBloomValue) {
		t.Fatalf("non-bloom key value changed: have %q, want %q", value, nonBloomValue)
	}
}

func TestDeleteBloomBitsDbHashModeResumesInterruptedCleanup(t *testing.T) {
	db := NewMemoryDatabase()
	defer db.Close()
	const total = 10050
	for i := 0; i < total; i++ {
		key := bloomBitsKey(uint(i%2048), uint64(i/2048), common.BigToHash(big.NewInt(int64(i))))
		if err := db.Put(key, []byte("bits")); err != nil {
			t.Fatal(err)
		}
	}
	if err := DeleteBloomBitsDb(db, true, func(deleted bool) bool {
		if !deleted {
			t.Error("stop callback called without any deletion")
		}
		return true
	}); err != ErrDeleteRangeInterrupted {
		t.Fatalf("expected ErrDeleteRangeInterrupted, got %v", err)
	}
	if err := DeleteBloomBitsDb(db, true, func(bool) bool { return false }); err != nil {
		t.Fatalf("resumed cleanup failed: %v", err)
	}
	it := db.NewIterator(bloomBitsPrefix, nil)
	defer it.Release()
	if it.Next() {
		t.Fatalf("bloom vector left behind after resumed cleanup: %x", it.Key())
	}
	if err := it.Error(); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteBloomBitsDbSkipsCompletedCleanup(t *testing.T) {
	db := NewMemoryDatabase()
	defer db.Close()
	// Unrelated keys inside the legacy vector key range remain after cleanup
	// and must not be scanned again on later startups.
	for i := 0; i < 10050; i++ {
		key := append(bytes.Clone(bloomBitsPrefix), 0x00, 0x01)
		key = append(key, common.BigToHash(big.NewInt(int64(i))).Bytes()...)
		if err := db.Put(key, []byte("unrelated")); err != nil {
			t.Fatal(err)
		}
	}
	if err := DeleteBloomBitsDb(db, false, func(bool) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if has, _ := db.Has(bloomBitsCleanupDoneKey); !has {
		t.Fatal("completed cleanup was not recorded")
	}
	called := false
	if err := DeleteBloomBitsDb(db, false, func(bool) bool {
		called = true
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("completed cleanup scanned the legacy vector range again")
	}
}

func TestDeleteBloomBitsDbCleansVectorsWithoutMetadata(t *testing.T) {
	db := NewMemoryDatabase()
	defer db.Close()
	if err := DeleteBloomBitsDb(db, false, func(bool) bool { return false }); err != nil {
		t.Fatal(err)
	}
	head := common.HexToHash("0x1234")
	WriteCanonicalHash(db, head, params.BloomBitsBlocks-1)
	vector := bloomBitsKey(0, 0, head)
	if err := db.Put(vector, []byte("bits")); err != nil {
		t.Fatal(err)
	}
	if err := DeleteBloomBitsDb(db, false, func(bool) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if has, _ := db.Has(vector); has {
		t.Fatal("bloom vector was not deleted without legacy metadata")
	}
	if has, _ := db.Has(bloomBitsCleanupDoneKey); !has {
		t.Fatal("completed cleanup was not recorded")
	}
}

func TestDeleteBloomBitsDbRerunsAfterDowngradeRebuild(t *testing.T) {
	db := NewMemoryDatabase()
	defer db.Close()
	if err := DeleteBloomBitsDb(db, false, func(bool) bool { return false }); err != nil {
		t.Fatal(err)
	}
	metadata := append(bytes.Clone(BloomBitsIndexPrefix), validSectionsKey...)
	if err := db.Put(metadata, []byte("meta")); err != nil {
		t.Fatal(err)
	}
	const total = 10050
	for i := 0; i < total; i++ {
		key := bloomBitsKey(uint(i%2048), uint64(i/2048), common.BigToHash(big.NewInt(int64(i))))
		if err := db.Put(key, []byte("bits")); err != nil {
			t.Fatal(err)
		}
	}
	if err := DeleteBloomBitsDb(db, false, func(bool) bool { return true }); err != ErrDeleteRangeInterrupted {
		t.Fatalf("expected ErrDeleteRangeInterrupted, got %v", err)
	}
	if has, _ := db.Has(bloomBitsCleanupDoneKey); has {
		t.Fatal("interrupted rerun kept the completion marker")
	}
	if has, _ := db.Has(metadata); has {
		t.Fatal("legacy index metadata was not removed before vector deletion")
	}
	if err := DeleteBloomBitsDb(db, false, func(bool) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if has, _ := db.Has(bloomBitsCleanupDoneKey); !has {
		t.Fatal("completed rerun was not recorded")
	}
	it := db.NewIterator(bloomBitsPrefix, nil)
	defer it.Release()
	if it.Next() {
		t.Fatalf("bloom vector left behind after downgrade cleanup: %x", it.Key())
	}
	if err := it.Error(); err != nil {
		t.Fatal(err)
	}
}

type recordingIterStore struct {
	ethdb.KeyValueStore
	prefixes [][]byte
	starts   [][]byte
}

func (db *recordingIterStore) NewIterator(prefix, start []byte) ethdb.Iterator {
	db.prefixes = append(db.prefixes, bytes.Clone(prefix))
	db.starts = append(db.starts, bytes.Clone(start))
	return db.KeyValueStore.NewIterator(prefix, start)
}

func TestDeleteBloomBitsDbProbeScansMetadataPrefix(t *testing.T) {
	db := NewMemoryDatabase()
	defer db.Close()
	if err := db.Put(bloomBitsCleanupDoneKey, []byte{1}); err != nil {
		t.Fatal(err)
	}
	unrelated := append(bytes.Clone(BloomBitsIndexPrefix), []byte("unrelated")...)
	if err := db.Put(unrelated, []byte("value")); err != nil {
		t.Fatal(err)
	}
	wrapped := &recordingIterStore{KeyValueStore: db}
	if err := DeleteBloomBitsDb(wrapped, false, func(bool) bool { return false }); err != nil {
		t.Fatal(err)
	}
	wantHeadPrefix := append(bytes.Clone(BloomBitsIndexPrefix), sectionHeadKeyPrefix...)
	wantVectorPrefix := bloomBitsKey(0, 0, common.Hash{})[:len(bloomBitsPrefix)+10]
	if len(wrapped.prefixes) != 2 ||
		!bytes.Equal(wrapped.prefixes[0], wantHeadPrefix) ||
		!bytes.Equal(wrapped.prefixes[1], wantVectorPrefix) ||
		wrapped.starts[0] != nil || wrapped.starts[1] != nil {
		t.Fatalf("probe scanned prefixes %x with starts %x, want %x and %x with nil starts",
			wrapped.prefixes, wrapped.starts, wantHeadPrefix, wantVectorPrefix)
	}
}

func TestDeleteBloomBitsDbCleansVectorsAfterRewind(t *testing.T) {
	db := NewMemoryDatabase()
	defer db.Close()
	if err := DeleteBloomBitsDb(db, false, func(bool) bool { return false }); err != nil {
		t.Fatal(err)
	}
	oldHead := common.HexToHash("0x1234")
	newHead := common.HexToHash("0x5678")
	WriteCanonicalHash(db, oldHead, params.BloomBitsBlocks-1)
	vector := bloomBitsKey(0, 0, oldHead)
	if err := db.Put(vector, []byte("bits")); err != nil {
		t.Fatal(err)
	}
	WriteCanonicalHash(db, newHead, params.BloomBitsBlocks-1)
	if err := DeleteBloomBitsDb(db, false, func(bool) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if has, _ := db.Has(vector); has {
		t.Fatal("bloom vector under the replaced head hash was not deleted")
	}
}

func TestDeleteBloomBitsDbPropagatesProbeError(t *testing.T) {
	db := NewMemoryDatabase()
	defer db.Close()
	if err := db.Put(bloomBitsCleanupDoneKey, []byte{1}); err != nil {
		t.Fatal(err)
	}
	want := errors.New("probe failed")
	wrapped := &failingIterStore{Database: db, err: want}
	if err := DeleteBloomBitsDb(wrapped, false, func(bool) bool { return false }); !errors.Is(err, want) {
		t.Fatalf("DeleteBloomBitsDb returned %v, want %v", err, want)
	}
}

func TestDeleteBloomBitsDbHashModeCountsSkippedKeys(t *testing.T) {
	db := NewMemoryDatabase()
	defer db.Close()
	for i := 0; i < 10050; i++ {
		key := append(bytes.Clone(bloomBitsPrefix), 0x00, 0x01)
		key = append(key, common.BigToHash(big.NewInt(int64(i))).Bytes()...)
		if err := db.Put(key, []byte("unrelated")); err != nil {
			t.Fatal(err)
		}
	}
	calls := 0
	err := DeleteBloomBitsDb(db, true, func(deleted bool) bool {
		calls++
		if deleted {
			t.Error("stop callback reported a deletion")
		}
		return true
	})
	if err != ErrDeleteRangeInterrupted {
		t.Fatalf("expected ErrDeleteRangeInterrupted, got %v", err)
	}
	if calls != 1 {
		t.Fatalf("stop callback called %d times, want 1", calls)
	}
}

func TestDeleteIndexesPreserveOverlappingLegacyTxMetadata(t *testing.T) {
	for _, hashScheme := range []bool{false, true} {
		t.Run(fmt.Sprintf("hashScheme=%v", hashScheme), func(t *testing.T) {
			db := NewMemoryDatabase()
			defer db.Close()

			legacyKeys := [][]byte{}
			for _, prefix := range [][]byte{BloomBitsIndexPrefix, []byte(filterMapsPrefix), {'B', 0x00, 0x00, 0x01}} {
				hash := make([]byte, common.HashLength)
				copy(hash, prefix)
				legacyKeys = append(legacyKeys, hash, append(bytes.Clone(hash), oldTxMetaSuffix...))
			}
			for i, key := range legacyKeys {
				if err := db.Put(key, []byte{byte(i)}); err != nil {
					t.Fatal(err)
				}
			}
			filterMapKeys := [][]byte{
				filterMapsRangeKey,
				filterMapRowKey(1, false),
				filterMapRowKey(1, true),
				filterMapLastBlockKey(1),
				filterMapBlockLVKey(1),
			}
			for _, key := range filterMapKeys {
				if err := db.Put(key, []byte("x")); err != nil {
					t.Fatal(err)
				}
			}
			bloomIndexKeys := [][]byte{
				append(bytes.Clone(BloomBitsIndexPrefix), validSectionsKey...),
				append(bytes.Clone(BloomBitsIndexPrefix), sectionHeadKey(2)...),
			}
			for _, key := range bloomIndexKeys {
				if err := db.Put(key, []byte("x")); err != nil {
					t.Fatal(err)
				}
			}
			bloomVector := bloomBitsKey(1, 2, common.HexToHash("0x1234"))
			if err := db.Put(bloomVector, []byte("bits")); err != nil {
				t.Fatal(err)
			}
			if err := DeleteFilterMapsDb(db, hashScheme, func(bool) bool { return false }); err != nil {
				t.Fatal(err)
			}
			if err := DeleteBloomBitsDb(db, hashScheme, func(bool) bool { return false }); err != nil {
				t.Fatal(err)
			}
			for _, key := range legacyKeys {
				if has, _ := db.Has(key); !has {
					t.Fatalf("legacy transaction key %x was deleted", key)
				}
			}
			for _, key := range append(filterMapKeys, bloomIndexKeys...) {
				if has, _ := db.Has(key); has {
					t.Fatalf("index key %x was not deleted", key)
				}
			}
			if has, _ := db.Has(bloomVector); has {
				t.Fatalf("bloom vector %x was not deleted", bloomVector)
			}
		})
	}
}

type failingDeleteWriter struct {
	err error
}

func (w failingDeleteWriter) Put([]byte, []byte) error { return nil }
func (w failingDeleteWriter) Delete([]byte) error      { return w.err }

func TestDeleteFilterMapsRangeReturnsError(t *testing.T) {
	want := errors.New("delete failed")
	if err := DeleteFilterMapsRange(failingDeleteWriter{err: want}); !errors.Is(err, want) {
		t.Fatalf("DeleteFilterMapsRange error = %v, want %v", err, want)
	}
}

func TestIsFilterMapKeyRejectsNonZeroBaseRowTag(t *testing.T) {
	if !isFilterMapKey(filterMapRowKey(7, false)) || !isFilterMapKey(filterMapRowKey(7, true)) {
		t.Fatal("isFilterMapKey rejected a filter map row key")
	}
	unknown := filterMapRowKey(7, true)
	unknown[len(unknown)-1] = 1
	if isFilterMapKey(unknown) {
		t.Fatal("isFilterMapKey accepted a row key with a non-zero tag")
	}
	db := NewMemoryDatabase()
	defer db.Close()
	if err := db.Put(unknown, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := DeleteFilterMapsDb(db, false, nil); err != nil {
		t.Fatal(err)
	}
	if has, err := db.Has(unknown); err != nil || !has {
		t.Fatalf("DeleteFilterMapsDb removed unknown row key (has=%v, err=%v)", has, err)
	}
}

func TestDeleteIndexKeyRangeAllowsNilStopCallback(t *testing.T) {
	db := NewMemoryDatabase()
	defer db.Close()
	const count = 10005
	for i := uint64(0); i < count; i++ {
		WriteFilterMapLastBlock(db, uint32(i), i, common.Hash{byte(i)})
	}
	if err := deleteIndexKeyRange(db, filterMapLastBlockKey(0), filterMapLastBlockKey(count), isFilterMapKey, nil); err != nil {
		t.Fatalf("deleteIndexKeyRange with nil stop callback failed: %v", err)
	}
	if has, err := db.Has(filterMapLastBlockKey(0)); err != nil || has {
		t.Fatalf("first key still present: has=%v err=%v", has, err)
	}
}
