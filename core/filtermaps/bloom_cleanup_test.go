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

package filtermaps

import (
	"bytes"
	"encoding/binary"
	"sync/atomic"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
)

type bloomIterCountingDB struct {
	ethdb.KeyValueStore
	bloomIters atomic.Int64
}

func (db *bloomIterCountingDB) NewIterator(prefix []byte, start []byte) ethdb.Iterator {
	if bytes.HasPrefix(start, []byte("B")) || bytes.HasPrefix(start, rawdb.BloomBitsIndexPrefix) {
		db.bloomIters.Add(1)
	}
	return db.KeyValueStore.NewIterator(prefix, start)
}

func findHashStartingWith(t *testing.T, prefix byte) (key, val []byte) {
	t.Helper()
	var buf [8]byte
	for i := range uint64(1 << 20) {
		binary.BigEndian.PutUint64(buf[:], i)
		h := crypto.Keccak256Hash(buf[:])
		if h[0] == prefix {
			return h.Bytes(), bytes.Clone(buf[:])
		}
	}
	t.Fatalf("failed to find keccak256 hash starting with 0x%02x", prefix)
	return nil, nil
}

func TestRemoveBloomBitsSkipsRescanAfterCompletion(t *testing.T) {
	t.Parallel()

	base := rawdb.NewMemoryDatabase()
	defer base.Close()
	db := &bloomIterCountingDB{KeyValueStore: base}

	// Seed legacy bloom bits data (both [B,C) and [iB,iC)) and a hash-scheme
	// trie node whose key starts with 'B' (0x42).
	legacyHash := common.HexToHash("0x1234")
	rawdb.WriteBloomBits(db, 0, 1, legacyHash, []byte{1, 2, 3})
	indexKey := append(bytes.Clone(rawdb.BloomBitsIndexPrefix), []byte("shead00000001")...)
	if err := db.Put(indexKey, []byte{4, 5, 6}); err != nil {
		t.Fatalf("put bloom index key: %v", err)
	}
	trieKey, trieVal := findHashStartingWith(t, 'B')
	if err := db.Put(trieKey, trieVal); err != nil {
		t.Fatalf("put trie node: %v", err)
	}

	// First start: deletes legacy bloom keys, keeps trie node, writes marker.
	fm1, err := NewFilterMaps(db, nil, 0, 0, DefaultParams, Config{Disabled: true, HashScheme: true})
	if err != nil {
		t.Fatalf("NewFilterMaps #1: %v", err)
	}
	fm1.Start()
	fm1.Stop()

	if db.bloomIters.Load() == 0 {
		t.Fatal("first start did not scan bloom ranges")
	}
	if _, err := rawdb.ReadBloomBits(db, 0, 1, legacyHash); err == nil {
		t.Fatal("legacy bloomBits key was not removed on first start")
	}
	if has, err := db.Has(indexKey); err != nil || has {
		t.Fatalf("legacy bloomBits index key: has=%v err=%v, want removed", has, err)
	}
	if got, err := db.Get(trieKey); err != nil || !bytes.Equal(got, trieVal) {
		t.Fatalf("hash-scheme trie node starting with 'B' was lost: val=%x err=%v", got, err)
	}

	// Second start (restart): marker exists, so [B,C) and [iB,iC) must not be scanned again.
	db.bloomIters.Store(0)
	fm2, err := NewFilterMaps(db, nil, 0, 0, DefaultParams, Config{Disabled: true, HashScheme: true})
	if err != nil {
		t.Fatalf("NewFilterMaps #2: %v", err)
	}
	fm2.Start()
	fm2.Stop()

	if iters := db.bloomIters.Load(); iters != 0 {
		t.Fatalf("restart iterated legacy bloom ranges %d time(s), want 0", iters)
	}
}

func TestRemoveBloomBitsResumesAfterInterruption(t *testing.T) {
	t.Parallel()

	base := rawdb.NewMemoryDatabase()
	defer base.Close()
	db := &bloomIterCountingDB{KeyValueStore: base}

	// SafeDeleteRange in hash mode checks stopCallback every >10000 keys.
	// Seed 10005 legacy bloom keys in strictly ascending key order (bit=0, section=i)
	// so an interrupted run stops at 10001 keys and leaves the tail intact.
	const totalKeys = 10005
	batch := db.NewBatch()
	for i := range uint64(totalKeys) {
		rawdb.WriteBloomBits(batch, 0, i, common.BigToHash(common.Big1), []byte{byte(i)})
	}
	if err := batch.Write(); err != nil {
		t.Fatalf("seed legacy bloom keys: %v", err)
	}

	// Simulate an interrupted first run: closeCh is already closed before removeBloomBits runs.
	fmInterrupted, err := NewFilterMaps(db, nil, 0, 0, DefaultParams, Config{Disabled: true, HashScheme: true})
	if err != nil {
		t.Fatalf("NewFilterMaps interrupted: %v", err)
	}
	close(fmInterrupted.closeCh)
	fmInterrupted.closeWg.Add(1)
	fmInterrupted.removeBloomBits()

	// Marker must NOT be written after an interrupted cleanup, and tail keys must remain.
	if cleaned, err := rawdb.HasBloomBitsCleaned(db); err != nil || cleaned {
		t.Fatalf("HasBloomBitsCleaned after interruption = (%v, %v), want (false, nil)", cleaned, err)
	}
	const lastSection = uint64(totalKeys - 1)
	if _, err := rawdb.ReadBloomBits(db, 0, lastSection, common.BigToHash(common.Big1)); err != nil {
		t.Fatalf("expected leftover bloom key after interruption, got err=%v", err)
	}

	// Next start must resume cleanup (no marker was written) and delete the leftovers.
	db.bloomIters.Store(0)
	fmResume, err := NewFilterMaps(db, nil, 0, 0, DefaultParams, Config{Disabled: true, HashScheme: true})
	if err != nil {
		t.Fatalf("NewFilterMaps resume: %v", err)
	}
	fmResume.Start()
	fmResume.Stop()

	if db.bloomIters.Load() == 0 {
		t.Fatal("resumed start did not scan bloom ranges after interrupted run")
	}
	if _, err := rawdb.ReadBloomBits(db, 0, lastSection, common.BigToHash(common.Big1)); err == nil {
		t.Fatal("leftover bloom key was not removed on resumed start")
	}
	if cleaned, err := rawdb.HasBloomBitsCleaned(db); err != nil || !cleaned {
		t.Fatalf("HasBloomBitsCleaned after completion = (%v, %v), want (true, nil)", cleaned, err)
	}

	// Third start must skip scanning now that cleanup completed.
	db.bloomIters.Store(0)
	fmAfter, err := NewFilterMaps(db, nil, 0, 0, DefaultParams, Config{Disabled: true, HashScheme: true})
	if err != nil {
		t.Fatalf("NewFilterMaps after: %v", err)
	}
	fmAfter.Start()
	fmAfter.Stop()

	if iters := db.bloomIters.Load(); iters != 0 {
		t.Fatalf("start after resumed completion iterated bloom ranges %d time(s), want 0", iters)
	}
}
