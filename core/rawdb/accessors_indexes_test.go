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
	"errors"
	"math/big"
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/internal/blocktest"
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

// notFoundReader reports every key as missing without calling Has, which
// models a filter map row removed by a concurrent range delete after the
// reader decided to fetch it.
type notFoundReader struct{}

func (notFoundReader) Has(key []byte) (bool, error) {
	return false, errors.New("unexpected Has call")
}

func (notFoundReader) Get(key []byte) ([]byte, error) {
	return nil, ethdb.ErrNotFound
}

// TestFilterMapRowsMissing checks that absent rows are read as empty rows, not
// as errors.
func TestFilterMapRowsMissing(t *testing.T) {
	for _, name := range []string{"empty database", "concurrent delete"} {
		t.Run(name, func(t *testing.T) {
			var reader ethdb.KeyValueReader = NewMemoryDatabase()
			if name == "concurrent delete" {
				reader = notFoundReader{}
			}
			row, err := ReadFilterMapExtRow(reader, 0, 32)
			if err != nil {
				t.Fatalf("failed to read missing extended row: %v", err)
			}
			if row != nil {
				t.Fatalf("missing extended row not empty: %v", row)
			}
			rows, err := ReadFilterMapBaseRows(reader, 0, 3, 32)
			if err != nil {
				t.Fatalf("failed to read missing base rows: %v", err)
			}
			if len(rows) != 3 {
				t.Fatalf("base row count mismatch: have %d, want 3", len(rows))
			}
			for i, row := range rows {
				if row != nil {
					t.Fatalf("missing base row %d not empty: %v", i, row)
				}
			}
		})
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
