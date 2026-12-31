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
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/types/bal"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// ReadCanonicalHash retrieves the hash assigned to a canonical block number.
func ReadCanonicalHash(db ethdb.Reader, number uint64) common.Hash {
	data, _ := db.Ancient(freezerHashTable, number)
	if len(data) == 0 {
		data, _ = db.Get(headerHashKey(number))
		// In the background freezer is moving data from leveldb to flatten files.
		// So during the first check for ancient db, the data is not yet in there,
		// but when we reach into leveldb, the data was already moved. That would
		// result in a not found error.
		if len(data) == 0 {
			data, _ = db.Ancient(freezerHashTable, number)
		}
	}
	if len(data) == 0 {
		return common.Hash{}
	}
	return common.BytesToHash(data)
}

// WriteCanonicalHash stores the hash assigned to a canonical block number.
func WriteCanonicalHash(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	if err := db.Put(headerHashKey(number), hash.Bytes()); err != nil {
		log.Crit("Failed to store number to hash mapping", "err", err)
	}
}

// DeleteCanonicalHash removes the number to hash canonical mapping.
func DeleteCanonicalHash(db ethdb.KeyValueWriter, number uint64) {
	if err := db.Delete(headerHashKey(number)); err != nil {
		log.Crit("Failed to delete number to hash mapping", "err", err)
	}
}

// DeleteCanonicalHashesAbove removes every canonical-hash assignment whose block
// number is strictly greater than head, and reports how many it removed and the
// highest assignment it dropped. DeleteDanglingHashes reaches assignments only
// through their header keys, so it cannot see one whose header is already gone;
// this scans the canonical-hash keyspace instead, contiguous or not.
//
// The walk stops at the first key whose leading number byte is non-zero: keys
// sort by the big-endian number, so every assignment for a block number below
// 2^56 (all leading bytes zero) precedes such a key. Only a database with a
// block number that large could hide an assignment behind one, and 2^56 blocks
// is unreachable. The stop matters because legacy hash-scheme trie nodes are
// keyed by their bare hash: about one in 256 of them shares the "h" prefix and
// sorts past the start number, so without the stop every writable open would
// read that slice of the state.
//
// The transaction lookups of the removed blocks are left alone: a lookup is
// resolved through the canonical assignment at its height, so with the
// assignment gone it answers nil, and a range that is re-imported later finds
// its lookups in place instead of waiting for its transactions to be delivered
// a second time.
//
// Every dropped assignment is recorded at its own height together with the hash
// it named, in the same batch as the deletion: a crash between two batches
// cannot leave a dropped assignment on disk without its record. The record is
// what the header import matches a known replayed header against; height and
// total difficulty cannot tell a dropped canonical header from a known side
// header, and comparing the hash leaves out the ancestry walk (and the memory it
// would need) that a single highest-assignment record would require.
//
// The highest dropped height is reported as well and persisted as the sweep's
// bound, taking the maximum of prev and the dropped heights: nothing above it
// was dropped, so the import has nothing to look up above it, and a sweep that
// dropped fewer heights than a pending bound keeps the higher one, because those
// records are still pending.
func DeleteCanonicalHashesAbove(db ethdb.KeyValueStore, head uint64, prev uint64) (uint64, uint64, error) {
	return deleteCanonicalHashesAbove(db, head, prev, true)
}

// PurgeCanonicalHashesAbove removes every canonical-hash assignment above head
// without recording the dropped heights. ResetWithGenesisBlock follows it with a
// full purge of the records and the bound, so recording the dropped assignments
// would only write the whole canonical index down to delete it again.
func PurgeCanonicalHashesAbove(db ethdb.KeyValueStore, head uint64) error {
	_, _, err := deleteCanonicalHashesAbove(db, head, 0, false)
	return err
}

// deleteCanonicalHashesAbove is the sweep behind DeleteCanonicalHashesAbove and
// PurgeCanonicalHashesAbove; record selects whether the dropped assignments are
// written to the recovery records.
func deleteCanonicalHashesAbove(db ethdb.KeyValueStore, head uint64, prev uint64, record bool) (uint64, uint64, error) {
	// head == max would wrap the start back to zero, scanning from the beginning
	start := head + 1
	if start == 0 {
		return 0, prev, nil
	}
	// canonical-hash key = headerPrefix + num (8 bytes) + headerHashSuffix
	keyLen := len(headerPrefix) + 8 + len(headerHashSuffix)

	batch := db.NewBatch()
	it := db.NewIterator(headerPrefix, encodeBlockNumber(start))
	defer it.Release()

	bound := prev
	var removed uint64
	for it.Next() {
		key := it.Key()
		// Headers and total-difficulty entries share the prefix but differ in length
		if len(key) != keyLen {
			// Past this key every canonical assignment is out of reach (see the
			// function comment), so there is nothing left to remove.
			if len(key) > len(headerPrefix) && key[len(headerPrefix)] != 0 {
				break
			}
			continue
		}
		number := binary.BigEndian.Uint64(key[len(headerPrefix) : len(headerPrefix)+8])
		if number <= head {
			continue
		}
		hash := common.BytesToHash(it.Value())
		DeleteCanonicalHash(batch, number)
		if record {
			if err := WriteSweptCanonicalHash(batch, number, hash); err != nil {
				return removed, bound, err
			}
		}
		removed++
		if number > bound {
			bound = number
		}
		if batch.ValueSize() >= ethdb.IdealBatchSize {
			if record {
				if err := WriteSweptCanonicalBound(batch, bound); err != nil {
					return removed, bound, err
				}
			}
			if err := batch.Write(); err != nil {
				return removed, bound, err
			}
			batch.Reset()
		}
	}
	if err := it.Error(); err != nil {
		return removed, bound, err
	}
	if record && removed > 0 {
		if err := WriteSweptCanonicalBound(batch, bound); err != nil {
			return removed, bound, err
		}
	}
	return removed, bound, batch.Write()
}

// WriteSweptCanonicalHash records the canonical assignment the startup sweep
// dropped at the given height, so a known header replayed later can be matched
// against it exactly.
func WriteSweptCanonicalHash(db ethdb.KeyValueWriter, number uint64, hash common.Hash) error {
	return db.Put(sweptCanonicalKey(number), hash.Bytes())
}

// ReadSweptCanonicalHash retrieves the assignment the startup sweep dropped at
// the given height. The second return value reports whether a record exists; a
// read failure is returned instead of being reported as absence, because it
// would otherwise retire a restore point that is still pending.
func ReadSweptCanonicalHash(db ethdb.KeyValueReader, number uint64) (common.Hash, bool, error) {
	data, err := readOptionalBlob(db, sweptCanonicalKey(number))
	if err != nil {
		if errors.Is(err, ErrMetadataNotFound) {
			return common.Hash{}, false, nil
		}
		return common.Hash{}, false, err
	}
	if len(data) != common.HashLength {
		return common.Hash{}, false, fmt.Errorf("invalid swept canonical hash length %d at #%d", len(data), number)
	}
	return common.BytesToHash(data), true, nil
}

// ReadSweptCanonicalBound retrieves the highest height the startup sweep has
// dropped a canonical assignment at, or zero when no sweep is pending.
func ReadSweptCanonicalBound(db ethdb.KeyValueReader) (uint64, error) {
	data, err := readOptionalBlob(db, sweptCanonicalBoundKey)
	if err != nil {
		if errors.Is(err, ErrMetadataNotFound) {
			return 0, nil
		}
		return 0, err
	}
	if len(data) != 8 {
		return 0, fmt.Errorf("invalid swept canonical bound length %d", len(data))
	}
	return binary.BigEndian.Uint64(data), nil
}

// WriteSweptCanonicalBound stores the highest height the startup sweep has
// dropped a canonical assignment at, so a restart before the header replay can
// resume the restore.
func WriteSweptCanonicalBound(db ethdb.KeyValueWriter, bound uint64) error {
	data := make([]byte, 8)
	binary.BigEndian.PutUint64(data, bound)
	return db.Put(sweptCanonicalBoundKey, data)
}

// PruneSweptCanonicalHashes removes the assignment records at or below head: the
// header import has passed every one of those heights, so their records can no
// longer take part in a restore.
func PruneSweptCanonicalHashes(db ethdb.KeyValueStore, head uint64) error {
	return deleteSweptCanonicalHashes(db, head, false)
}

// DeleteSweptCanonicalHashes removes every assignment record and the bound, so a
// later restart does not search for a restore that is already complete.
func DeleteSweptCanonicalHashes(db ethdb.KeyValueStore) error {
	if err := deleteSweptCanonicalHashes(db, 0, true); err != nil {
		return err
	}
	return db.Delete(sweptCanonicalBoundKey)
}

// deleteSweptCanonicalHashes is the keyspace walk behind PruneSweptCanonicalHashes
// and DeleteSweptCanonicalHashes; all select whether the walk covers only the
// records at or below head.
func deleteSweptCanonicalHashes(db ethdb.KeyValueStore, head uint64, all bool) error {
	keyLen := len(sweptCanonicalPrefix) + 8
	batch := db.NewBatch()
	it := db.NewIterator(sweptCanonicalPrefix, nil)
	defer it.Release()

	for it.Next() {
		key := it.Key()
		if len(key) != keyLen {
			continue
		}
		number := binary.BigEndian.Uint64(key[len(sweptCanonicalPrefix):])
		if !all && number > head {
			break
		}
		if err := batch.Delete(common.CopyBytes(key)); err != nil {
			return err
		}
		if batch.ValueSize() >= ethdb.IdealBatchSize {
			if err := batch.Write(); err != nil {
				return err
			}
			batch.Reset()
		}
	}
	if err := it.Error(); err != nil {
		return err
	}
	return batch.Write()
}

// ReadAllHashes retrieves all the hashes assigned to blocks at a certain height,
// both canonical and reorged forks included.
//
// Iterator errors are deliberately not reported: this matches upstream, which
// has this function verbatim. A walk that the database aborts halfway
// therefore yields a short list instead of an error, and the caller
// (HeaderChain.SetHead) relies on the DeleteDanglingHashes sweep that follows
// the rewind loop to remove whatever the short list leaves behind.
func ReadAllHashes(db ethdb.Iteratee, number uint64) []common.Hash {
	prefix := headerKeyPrefix(number)

	hashes := make([]common.Hash, 0, 1)
	it := db.NewIterator(prefix, nil)
	defer it.Release()

	for it.Next() {
		if key := it.Key(); len(key) == len(prefix)+32 {
			hashes = append(hashes, common.BytesToHash(key[len(key)-32:]))
		}
	}
	return hashes
}

// sweepReportInterval bounds how long the dangling-hash sweep may stay silent
// while it walks the header keyspace. Deliberately kept in sync with
// core.rewindReportInterval: this package cannot import core, so the value is
// duplicated with a cross-reference on both sides.
const sweepReportInterval = 30 * time.Second

// DeleteDanglingHashes removes every header and total-difficulty entry whose block
// number is strictly greater than head, together with the canonical-hash entry of
// every height that still holds a header key. An assignment whose header keys are
// already gone survives this sweep; ResetWithGenesisBlock follows it with
// DeleteCanonicalHashesAbove, a plain rewind leaves it behind. It walks the header
// keyspace directly (rather than scanning contiguous heights), so orphaned
// side-fork segments left above the chain head by an aborted sync are wiped even
// when their heights are not contiguous (i.e. separated by gaps). For each
// removed hash it invokes contentFn (if non-nil) so the caller can drop any
// associated block content (bodies, receipts, ...). Deletions are streamed into
// a batch that is flushed at ethdb.IdealBatchSize, bounding memory usage during
// large sweeps.
//
// A walk that the database aborts on an iterator error ends the loop the same
// way a completed one does, so the pending iterator error is returned to the
// caller.
func DeleteDanglingHashes(db ethdb.KeyValueStore, head uint64, contentFn func(ethdb.KeyValueWriter, common.Hash, uint64)) error {
	// header key = headerPrefix + num (8 bytes) + hash (32 bytes)
	headerKeyLen := len(headerPrefix) + 8 + common.HashLength

	// Guard against uint64 overflow when head == max.
	start := head + 1
	if start == 0 {
		return nil
	}

	batch := db.NewBatch()
	it := db.NewIterator(headerPrefix, encodeBlockNumber(start))
	defer it.Release()

	var (
		lastNum uint64
		haveNum bool

		sweepStart = time.Now()
		reported   = time.Now()
		scanned    uint64
		heights    uint64

		// lastScanned is the scanned counter as of the previous progress line,
		// used to derive the rate over the reporting interval. lastHeights is
		// the same for the distinct-height counter.
		lastScanned uint64
		lastHeights uint64
	)
	for it.Next() {
		key := it.Key()
		// Skip canonical-hash ("n") and total-difficulty ("t") keys, which have
		// different lengths than a plain header key.
		if len(key) != headerKeyLen {
			continue
		}
		number := binary.BigEndian.Uint64(key[len(headerPrefix) : len(headerPrefix)+8])
		if number <= head {
			continue
		}
		hash := common.BytesToHash(key[len(headerPrefix)+8:])
		if contentFn != nil {
			contentFn(batch, hash, number)
		}
		DeleteHeader(batch, hash, number)
		DeleteTd(batch, hash, number)
		// The iterator yields keys in ascending order, so all hashes at a given
		// height are contiguous. Delete the canonical marker once per height,
		// and count the height here too: this is the only branch that runs once
		// per height rather than once per header key.
		if !haveNum || number != lastNum {
			DeleteCanonicalHash(batch, number)
			lastNum, haveNum = number, true
			heights++
		}
		if batch.ValueSize() >= ethdb.IdealBatchSize {
			if err := batch.Write(); err != nil {
				return err
			}
			batch.Reset()
		}
		// Report scan progress, at most once per sweepReportInterval. The line sits
		// after the flush above so a batch committed in this iteration is already
		// accounted for, but the counts may still include the current item and
		// earlier removals that stay buffered in the batch.
		scanned++
		if time.Since(reported) >= sweepReportInterval {
			elapsed := time.Since(sweepStart)
			sinceReport := time.Since(reported)
			// Two units, both whole per second. The item rates are per swept item,
			// not per block: the iterator visits every orphaned header key, so a
			// height holding side forks counts once per hash. The height rates are
			// per distinct height that actually held one, which is the unit the
			// delete stage above reports in. Neither counter has a denominator: the
			// end of this keyspace is not known before the walk, and the walk can
			// skip gaps, so heights is not the span above head and no percent or
			// eta is printed here.
			var avgRate, curRate, avgHeightRate, curHeightRate int64
			if elapsed > 0 {
				avgRate = int64(float64(scanned) / elapsed.Seconds())
				avgHeightRate = int64(float64(heights) / elapsed.Seconds())
			}
			if sinceReport > 0 {
				curRate = int64(float64(scanned-lastScanned) / sinceReport.Seconds())
				curHeightRate = int64(float64(heights-lastHeights) / sinceReport.Seconds())
			}
			log.Info("Cleaning dangling data", "number", number, "target", head,
				"heights", heights, "scanned", scanned,
				"elapsed", common.PrettyDuration(elapsed.Round(time.Second)),
				"height/s(avg)", avgHeightRate, "height/s(now)", curHeightRate,
				"item/s(avg)", avgRate, "item/s(now)", curRate)
			reported = time.Now()
			lastScanned, lastHeights = scanned, heights
		}
	}
	if err := it.Error(); err != nil {
		return err
	}
	return batch.Write()
}

// ReadHeaderNumber returns the header number assigned to a hash.
func ReadHeaderNumber(db ethdb.KeyValueReader, hash common.Hash) *uint64 {
	data, _ := db.Get(headerNumberKey(hash))
	if len(data) != 8 {
		return nil
	}
	number := binary.BigEndian.Uint64(data)
	return &number
}

// WriteHeaderNumber stores the hash->number mapping.
func WriteHeaderNumber(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	key := headerNumberKey(hash)
	enc := encodeBlockNumber(number)
	if err := db.Put(key, enc); err != nil {
		log.Crit("Failed to store hash to number mapping", "err", err)
	}
}

// DeleteHeaderNumber removes hash->number mapping.
func DeleteHeaderNumber(db ethdb.KeyValueWriter, hash common.Hash) {
	if err := db.Delete(headerNumberKey(hash)); err != nil {
		log.Crit("Failed to delete hash to number mapping", "err", err)
	}
}

// ReadHeadHeaderHash retrieves the hash of the current canonical head block's
// header. The difference between this and GetHeadBlockHash is that whereas the
// last block hash is only updated upon a full block import, the last header
// hash is updated already at header import, allowing head tracking for the
// light synchronization mechanism.
func ReadHeadHeaderHash(db ethdb.KeyValueReader) common.Hash {
	data, _ := db.Get(headHeaderKey)
	if len(data) == 0 {
		return common.Hash{}
	}
	return common.BytesToHash(data)
}

// WriteHeadHeaderHash stores the hash of the current canonical head header.
func WriteHeadHeaderHash(db ethdb.KeyValueWriter, hash common.Hash) {
	if err := db.Put(headHeaderKey, hash.Bytes()); err != nil {
		log.Crit("Failed to store last header's hash", "err", err)
	}
}

// ReadHeadBlockHash retrieves the hash of the current canonical head block.
func ReadHeadBlockHash(db ethdb.KeyValueReader) common.Hash {
	data, _ := db.Get(headBlockKey)
	if len(data) == 0 {
		return common.Hash{}
	}
	return common.BytesToHash(data)
}

// WriteHeadBlockHash stores the head block's hash.
func WriteHeadBlockHash(db ethdb.KeyValueWriter, hash common.Hash) {
	if err := db.Put(headBlockKey, hash.Bytes()); err != nil {
		log.Crit("Failed to store last block's hash", "err", err)
	}
}

// ReadHeadFastBlockHash retrieves the hash of the current canonical head block during
// fast synchronization. The difference between this and GetHeadBlockHash is that
// whereas the last block hash is only updated upon a full block import, the last
// fast hash is updated when importing pre-processed blocks.
func ReadHeadFastBlockHash(db ethdb.KeyValueReader) common.Hash {
	data, _ := db.Get(headFastBlockKey)
	if len(data) == 0 {
		return common.Hash{}
	}
	return common.BytesToHash(data)
}

// WriteHeadFastBlockHash stores the hash of the current fast-sync head block.
func WriteHeadFastBlockHash(db ethdb.KeyValueWriter, hash common.Hash) {
	if err := db.Put(headFastBlockKey, hash.Bytes()); err != nil {
		log.Crit("Failed to store last fast block's hash", "err", err)
	}
}

// ReadFastTrieProgress retrieves the number of tries nodes fast synced to allow
// reportinc correct numbers across restarts.
func ReadFastTrieProgress(db ethdb.KeyValueReader) uint64 {
	data, _ := db.Get(fastTrieProgressKey)
	if len(data) == 0 {
		return 0
	}
	return new(big.Int).SetBytes(data).Uint64()
}

// WriteFastTrieProgress stores the fast sync trie process counter to support
// retrieving it across restarts.
func WriteFastTrieProgress(db ethdb.KeyValueWriter, count uint64) error {
	if err := db.Put(fastTrieProgressKey, new(big.Int).SetUint64(count).Bytes()); err != nil {
		log.Crit("Failed to store fast sync trie progress", "err", err)
	}
	return nil
}

// ReadFastSyncEpochAnchor retrieves the pinned fast-sync pivot, if one was stored.
func ReadFastSyncEpochAnchor(db ethdb.KeyValueReader) (uint64, common.Hash, bool) {
	data, _ := db.Get(fastSyncEpochAnchorKey)
	if len(data) != 8+common.HashLength {
		return 0, common.Hash{}, false
	}
	var hash common.Hash
	copy(hash[:], data[8:])
	return binary.BigEndian.Uint64(data[:8]), hash, true
}

// WriteFastSyncEpochAnchor stores the pinned fast-sync pivot.
func WriteFastSyncEpochAnchor(db ethdb.KeyValueWriter, number uint64, hash common.Hash) error {
	buf := make([]byte, 8+common.HashLength)
	binary.BigEndian.PutUint64(buf[:8], number)
	copy(buf[8:], hash[:])
	return db.Put(fastSyncEpochAnchorKey, buf)
}

// ReadHeaderRLP retrieves a block header in its raw RLP database encoding.
func ReadHeaderRLP(db ethdb.Reader, hash common.Hash, number uint64) rlp.RawValue {
	// First try to look up the data in ancient database. Extra hash
	// comparison is necessary since ancient database only maintains
	// the canonical data.
	data, _ := db.Ancient(freezerHeaderTable, number)
	if len(data) > 0 && crypto.Keccak256Hash(data) == hash {
		return data
	}
	// Then try to look up the data in leveldb.
	data, _ = db.Get(headerKey(number, hash))
	if len(data) > 0 {
		return data
	}
	// In the background freezer is moving data from leveldb to flatten files.
	// So during the first check for ancient db, the data is not yet in there,
	// but when we reach into leveldb, the data was already moved. That would
	// result in a not found error.
	data, _ = db.Ancient(freezerHeaderTable, number)
	if len(data) > 0 && crypto.Keccak256Hash(data) == hash {
		return data
	}
	return nil // Can't find the data anywhere.
}

// HasHeader verifies the existence of a block header corresponding to the hash.
func HasHeader(db ethdb.Reader, hash common.Hash, number uint64) bool {
	if has, err := db.Ancient(freezerHashTable, number); err == nil && common.BytesToHash(has) == hash {
		return true
	}
	if has, err := db.Has(headerKey(number, hash)); !has || err != nil {
		return false
	}
	return true
}

// ReadHeader retrieves the block header corresponding to the hash.
func ReadHeader(db ethdb.Reader, hash common.Hash, number uint64) *types.Header {
	data := ReadHeaderRLP(db, hash, number)
	if len(data) == 0 {
		return nil
	}
	header := new(types.Header)
	if err := rlp.Decode(bytes.NewReader(data), header); err != nil {
		log.Error("Invalid block header RLP", "hash", hash, "err", err)
		return nil
	}
	return header
}

// WriteHeader stores a block header into the database and also stores the hash-
// to-number mapping.
func WriteHeader(db ethdb.KeyValueWriter, header *types.Header) {
	var (
		hash   = header.Hash()
		number = header.Number.Uint64()
	)
	// Write the hash -> number mapping
	WriteHeaderNumber(db, hash, number)

	// Write the encoded header
	data, err := rlp.EncodeToBytes(header)
	if err != nil {
		log.Crit("Failed to RLP encode header", "err", err)
	}
	key := headerKey(number, hash)
	if err := db.Put(key, data); err != nil {
		log.Crit("Failed to store header", "err", err)
	}
}

// DeleteHeader removes all block header data associated with a hash.
func DeleteHeader(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	deleteHeaderWithoutNumber(db, hash, number)
	if err := db.Delete(headerNumberKey(hash)); err != nil {
		log.Crit("Failed to delete hash to number mapping", "err", err)
	}
}

// deleteHeaderWithoutNumber removes only the block header but does not remove
// the hash to number mapping.
func deleteHeaderWithoutNumber(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	if err := db.Delete(headerKey(number, hash)); err != nil {
		log.Crit("Failed to delete header", "err", err)
	}
}

// ReadBodyRLP retrieves the block body (transactions and uncles) in RLP encoding.
func ReadBodyRLP(db ethdb.Reader, hash common.Hash, number uint64) rlp.RawValue {
	// First try to look up the data in ancient database. Extra hash
	// comparison is necessary since ancient database only maintains
	// the canonical data.
	data, _ := db.Ancient(freezerBodiesTable, number)
	if len(data) > 0 {
		h, _ := db.Ancient(freezerHashTable, number)
		if common.BytesToHash(h) == hash {
			return data
		}
	}
	// Then try to look up the data in leveldb.
	data, _ = db.Get(blockBodyKey(number, hash))
	if len(data) > 0 {
		return data
	}
	// In the background freezer is moving data from leveldb to flatten files.
	// So during the first check for ancient db, the data is not yet in there,
	// but when we reach into leveldb, the data was already moved. That would
	// result in a not found error.
	data, _ = db.Ancient(freezerBodiesTable, number)
	if len(data) > 0 {
		h, _ := db.Ancient(freezerHashTable, number)
		if common.BytesToHash(h) == hash {
			return data
		}
	}
	return nil // Can't find the data anywhere.
}

// WriteBodyRLP stores an RLP encoded block body into the database.
func WriteBodyRLP(db ethdb.KeyValueWriter, hash common.Hash, number uint64, rlp rlp.RawValue) {
	if err := db.Put(blockBodyKey(number, hash), rlp); err != nil {
		log.Crit("Failed to store block body", "err", err)
	}
}

// HasBody verifies the existence of a block body corresponding to the hash.
func HasBody(db ethdb.Reader, hash common.Hash, number uint64) bool {
	//TODO: need to add isCanon check
	// if isCanon(db, number, hash) {
	// 	return true
	// }
	if has, err := db.Has(blockBodyKey(number, hash)); !has || err != nil {
		return false
	}
	return true
}

// ReadBody retrieves the block body corresponding to the hash.
func ReadBody(db ethdb.Reader, hash common.Hash, number uint64) *types.Body {
	data := ReadBodyRLP(db, hash, number)
	if len(data) == 0 {
		return nil
	}
	body := new(types.Body)
	if err := rlp.Decode(bytes.NewReader(data), body); err != nil {
		log.Error("Invalid block body RLP", "hash", hash, "err", err)
		return nil
	}
	return body
}

// WriteBody stores a block body into the database.
func WriteBody(db ethdb.KeyValueWriter, hash common.Hash, number uint64, body *types.Body) {
	data, err := rlp.EncodeToBytes(body)
	if err != nil {
		log.Crit("Failed to RLP encode body", "err", err)
	}
	WriteBodyRLP(db, hash, number, data)
}

// DeleteBody removes all block body data associated with a hash.
func DeleteBody(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	if err := db.Delete(blockBodyKey(number, hash)); err != nil {
		log.Crit("Failed to delete block body", "err", err)
	}
}

// ReadTdRLP retrieves a block's total difficulty corresponding to the hash in RLP encoding.
func ReadTdRLP(db ethdb.Reader, hash common.Hash, number uint64) rlp.RawValue {
	data, _ := db.Get(headerTDKey(number, hash))
	return data
}

// ReadTd retrieves a block's total difficulty corresponding to the hash, nil if
// none found.
func ReadTd(db ethdb.Reader, hash common.Hash, number uint64) *big.Int {
	data := ReadTdRLP(db, hash, number)
	if len(data) == 0 {
		return nil
	}
	td := new(big.Int)
	if err := rlp.Decode(bytes.NewReader(data), td); err != nil {
		log.Error("Invalid block total difficulty RLP", "hash", hash, "err", err)
		return nil
	}
	return td
}

// WriteTd stores the total difficulty of a block into the database.
func WriteTd(db ethdb.KeyValueWriter, hash common.Hash, number uint64, td *big.Int) {
	data, err := rlp.EncodeToBytes(td)
	if err != nil {
		log.Crit("Failed to RLP encode block total difficulty", "err", err)
	}
	if err := db.Put(headerTDKey(number, hash), data); err != nil {
		log.Crit("Failed to store block total difficulty", "err", err)
	}
}

// DeleteTd removes all block total difficulty data associated with a hash.
func DeleteTd(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	if err := db.Delete(headerTDKey(number, hash)); err != nil {
		log.Crit("Failed to delete block total difficulty", "err", err)
	}
}

// HasReceipts verifies the existence of all the transaction receipts belonging
// to a block.
func HasReceipts(db ethdb.Reader, hash common.Hash, number uint64) bool {
	if has, err := db.Ancient(freezerHashTable, number); err == nil && common.BytesToHash(has) == hash {
		return true
	}
	if has, err := db.Has(blockReceiptsKey(number, hash)); !has || err != nil {
		return false
	}
	return true
}

// HasExecutedMarker reports whether this node produced the receipts of the block itself,
// meaning it ran the block: the marker is written by writeBlockWithState, after those receipts
// and after the state commits it can fail on, and by nothing else.
//
// The receipts alone do not answer this, which is why the marker exists: InsertReceiptChain
// writes receipts for a fast sync range this node never ran, and a resolving state root proves
// as little, since the empty root resolves without any state and a shared root resolves through
// another block's state (see HasBlockAndFullState). Without the marker such a block would be
// adopted without ever running Process or ValidateState over it.
func HasExecutedMarker(db ethdb.Reader, hash common.Hash, number uint64) bool {
	has, err := db.Has(blockReceiptsExecutedKey(number, hash))
	return has && err == nil
}

// ReadReceiptsRLP retrieves all the transaction receipts belonging to a block in RLP encoding.
func ReadReceiptsRLP(db ethdb.Reader, hash common.Hash, number uint64) rlp.RawValue {
	// First try to look up the data in ancient database. Extra hash
	// comparison is necessary since ancient database only maintains
	// the canonical data.
	data, _ := db.Ancient(freezerReceiptTable, number)
	if len(data) > 0 {
		h, _ := db.Ancient(freezerHashTable, number)
		if common.BytesToHash(h) == hash {
			return data
		}
	}
	// Then try to look up the data in leveldb.
	data, _ = db.Get(blockReceiptsKey(number, hash))
	if len(data) > 0 {
		return data
	}
	// In the background freezer is moving data from leveldb to flatten files.
	// So during the first check for ancient db, the data is not yet in there,
	// but when we reach into leveldb, the data was already moved. That would
	// result in a not found error.
	data, _ = db.Ancient(freezerReceiptTable, number)
	if len(data) > 0 {
		h, _ := db.Ancient(freezerHashTable, number)
		if common.BytesToHash(h) == hash {
			return data
		}
	}
	return nil // Can't find the data anywhere.
}

// ReadRawReceipts retrieves all the transaction receipts belonging to a block.
// The receipt metadata fields are not guaranteed to be populated, so they
// should not be used. Use ReadReceipts instead if the metadata is needed.
func ReadRawReceipts(db ethdb.Reader, hash common.Hash, number uint64) types.Receipts {
	// Retrieve the flattened receipt slice
	data := ReadReceiptsRLP(db, hash, number)
	if len(data) == 0 {
		return nil
	}
	// Convert the receipts from their storage form to their internal representation
	storageReceipts := []*types.ReceiptForStorage{}
	if err := rlp.DecodeBytes(data, &storageReceipts); err != nil {
		log.Error("Invalid receipt array RLP", "hash", hash, "err", err)
		return nil
	}
	receipts := make(types.Receipts, len(storageReceipts))
	for i, storageReceipt := range storageReceipts {
		receipts[i] = (*types.Receipt)(storageReceipt)
		receipts[i].BlockHash = hash
		receipts[i].BlockNumber = new(big.Int).SetUint64(number)
		receipts[i].TransactionIndex = uint(i)
	}
	return receipts
}

// ReadReceipts retrieves all the transaction receipts belonging to a block, including
// its correspoinding metadata fields. If it is unable to populate these metadata
// fields then nil is returned.
//
// The current implementation populates these metadata fields by reading the receipts'
// corresponding block body, so if the block body is not found it will return nil even
// if the receipt itself is stored.
func ReadReceipts(db ethdb.Reader, hash common.Hash, number uint64, config *params.ChainConfig) types.Receipts {
	// We're deriving many fields from the block body, retrieve beside the receipt
	receipts := ReadRawReceipts(db, hash, number)
	if receipts == nil {
		return nil
	}
	body := ReadBody(db, hash, number)
	if body == nil {
		log.Error("Missing body but have receipt", "hash", hash, "number", number)
		return nil
	}
	header := ReadHeader(db, hash, number)
	var baseFee *big.Int
	if header == nil {
		baseFee = big.NewInt(0)
	} else {
		baseFee = header.BaseFee
	}
	if err := receipts.DeriveFields(config, hash, number, baseFee, body.Transactions); err != nil {
		log.Error("Failed to derive block receipts fields", "hash", hash, "number", number, "err", err)
		return nil
	}
	return receipts
}

// WriteReceipts stores all the transaction receipts belonging to a block.
func WriteReceipts(db ethdb.KeyValueWriter, hash common.Hash, number uint64, receipts types.Receipts) {
	// Convert the receipts into their storage form and serialize them
	storageReceipts := make([]*types.ReceiptForStorage, len(receipts))
	for i, receipt := range receipts {
		storageReceipts[i] = (*types.ReceiptForStorage)(receipt)
	}
	bytes, err := rlp.EncodeToBytes(storageReceipts)
	if err != nil {
		log.Crit("Failed to encode block receipts", "err", err)
	}
	// Store the flattened receipt slice
	if err := db.Put(blockReceiptsKey(number, hash), bytes); err != nil {
		log.Crit("Failed to store block receipts", "err", err)
	}
}

// WriteExecutedMarker records that this node executed the block. writeBlockWithState writes it
// after the block's receipts and after every state commit that write can fail on, in a batch of
// its own: a crash before it lands leaves the block on disk without its marker, which
// HasExecutedMarker reads as "never ran" and re-executes, while a marker written first would
// vouch for a state that never made it to disk. DeleteReceipts takes the marker with the
// receipts. See HasExecutedMarker.
func WriteExecutedMarker(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	if err := db.Put(blockReceiptsExecutedKey(number, hash), []byte{0x01}); err != nil {
		log.Crit("Failed to store the executed-block marker", "err", err)
	}
}

// DeleteExecutedMarker removes the record that this node executed the block. It is the
// counterpart of WriteExecutedMarker and is called by DeleteReceipts: a marker that outlived the
// receipts would claim an execution from a record this node no longer holds.
//
// The refusal comes back to the caller rather than being logged here: DeleteReceipts and the
// rewind in setHeadBeyondRoot keep it fatal, as their neighbouring deletes are, while the two
// garbage-collector exits - the write path and the shutdown drain - report the key they lost and
// carry on. See HasExecutedMarker.
func DeleteExecutedMarker(db ethdb.KeyValueWriter, hash common.Hash, number uint64) error {
	return db.Delete(blockReceiptsExecutedKey(number, hash))
}

// DeleteReceipts removes all receipt data associated with a block hash, together with the
// executed-block marker that vouches for it: the two are written as a pair, so they go as one.
func DeleteReceipts(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	if err := db.Delete(blockReceiptsKey(number, hash)); err != nil {
		log.Crit("Failed to delete block receipts", "err", err)
	}
	if err := DeleteExecutedMarker(db, hash, number); err != nil {
		log.Crit("Failed to delete the executed-block marker", "number", number, "hash", hash, "err", err)
	}
}

// HasAccessList verifies the existence of a block access list for a block.
func HasAccessList(db ethdb.Reader, hash common.Hash, number uint64) bool {
	has, _ := db.Has(accessListKey(number, hash))
	return has
}

// ReadAccessListRLP retrieves the RLP-encoded block access list for a block.
func ReadAccessListRLP(db ethdb.Reader, hash common.Hash, number uint64) rlp.RawValue {
	data, _ := db.Get(accessListKey(number, hash))
	return data
}

// ReadAccessList retrieves and decodes the block access list for a block.
func ReadAccessList(db ethdb.Reader, hash common.Hash, number uint64) *bal.BlockAccessList {
	data := ReadAccessListRLP(db, hash, number)
	if len(data) == 0 {
		return nil
	}
	b := new(bal.BlockAccessList)
	if err := rlp.DecodeBytes(data, b); err != nil {
		log.Error("Invalid BAL RLP", "hash", hash, "err", err)
		return nil
	}
	return b
}

// WriteAccessList RLP-encodes and stores a block access list in the active KV store.
func WriteAccessList(db ethdb.KeyValueWriter, hash common.Hash, number uint64, b *bal.BlockAccessList) {
	bytes, err := rlp.EncodeToBytes(b)
	if err != nil {
		log.Crit("Failed to encode BAL", "err", err)
	}
	WriteAccessListRLP(db, hash, number, bytes)
}

// WriteAccessListRLP stores a pre-encoded block access list in the active KV store.
func WriteAccessListRLP(db ethdb.KeyValueWriter, hash common.Hash, number uint64, encoded rlp.RawValue) {
	if err := db.Put(accessListKey(number, hash), encoded); err != nil {
		log.Crit("Failed to store BAL", "err", err)
	}
}

// DeleteAccessList removes a block access list from the active KV store.
func DeleteAccessList(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	if err := db.Delete(accessListKey(number, hash)); err != nil {
		log.Crit("Failed to delete BAL", "err", err)
	}
}

// ReceiptLogs is a barebone version of ReceiptForStorage which only keeps
// the list of logs. When decoding a stored receipt into this object we
// avoid creating the bloom filter.
type receiptLogs struct {
	Logs []*types.Log
}

// DecodeRLP implements rlp.Decoder.
func (r *receiptLogs) DecodeRLP(s *rlp.Stream) error {
	var stored types.ReceiptForStorage
	if err := s.Decode(&stored); err != nil {
		return err
	}
	r.Logs = make([]*types.Log, len(stored.Logs))
	for i, log := range stored.Logs {
		r.Logs[i] = log
	}
	return nil
}

// deriveLogFields fills the logs in receiptLogs with information such as block number, txhash, etc.
func deriveLogFields(receipts []*receiptLogs, hash common.Hash, number uint64, txs types.Transactions) error {
	logIndex := uint(0)
	if len(txs) != len(receipts) {
		return errors.New("transaction and receipt count mismatch")
	}
	for i := 0; i < len(receipts); i++ {
		txHash := txs[i].Hash()
		// The derived log fields can simply be set from the block and transaction
		for j := 0; j < len(receipts[i].Logs); j++ {
			receipts[i].Logs[j].BlockNumber = number
			receipts[i].Logs[j].BlockHash = hash
			receipts[i].Logs[j].TxHash = txHash
			receipts[i].Logs[j].TxIndex = uint(i)
			receipts[i].Logs[j].Index = logIndex
			logIndex++
		}
	}
	return nil
}

// ReadLogs retrieves the logs for all transactions in a block. In case
// receipts is not found, a nil is returned.
// Note: ReadLogs does not derive unstored log fields.
func ReadLogs(db ethdb.Reader, hash common.Hash, number uint64) [][]*types.Log {
	// Retrieve the flattened receipt slice
	data := ReadReceiptsRLP(db, hash, number)
	if len(data) == 0 {
		return nil
	}
	receipts := []*receiptLogs{}
	if err := rlp.DecodeBytes(data, &receipts); err != nil {
		log.Error("Invalid receipt array RLP", "hash", hash, "err", err)
		return nil
	}

	logs := make([][]*types.Log, len(receipts))
	for i, receipt := range receipts {
		logs[i] = receipt.Logs
	}
	return logs
}

// ReadBlock retrieves an entire block corresponding to the hash, assembling it
// back from the stored header and body. If either the header or body could not
// be retrieved nil is returned.
//
// Note, due to concurrent download of header and block body the header and thus
// canonical hash can be stored in the database but the body data not (yet).
func ReadBlock(db ethdb.Reader, hash common.Hash, number uint64) *types.Block {
	// Retrieve the block header and body contents
	header := ReadHeader(db, hash, number)
	if header == nil {
		return nil
	}
	body := ReadBody(db, hash, number)
	if body == nil {
		return nil
	}
	// Reassemble the block and return
	block := types.NewBlockWithHeader(header).WithBody(*body)

	// Best-effort assembly of the block access list from the database.
	if header.BlockAccessListHash != nil {
		al := ReadAccessList(db, hash, number)
		block = block.WithAccessListUnsafe(al)
	}
	return block
}

// WriteBlock serializes a block into the database, header and body separately.
func WriteBlock(db ethdb.KeyValueWriter, block *types.Block) {
	hash, number := block.Hash(), block.NumberU64()
	WriteBody(db, hash, number, block.Body())
	WriteHeader(db, block.Header())

	if accessList := block.AccessList(); accessList != nil {
		WriteAccessList(db, hash, number, accessList)
	}
}

// DeleteBlock removes all block data associated with a hash.
func DeleteBlock(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	DeleteReceipts(db, hash, number)
	DeleteHeader(db, hash, number)
	DeleteBody(db, hash, number)
	DeleteTd(db, hash, number)
	DeleteAccessList(db, hash, number)
}

const badBlockToKeep = 10

type badBlock struct {
	Header *types.Header
	Body   *types.Body
}

// ReadBadBlock retrieves the bad block with the corresponding block hash.
func ReadBadBlock(db ethdb.Reader, hash common.Hash) *types.Block {
	blob, err := db.Get(badBlockKey)
	if err != nil {
		return nil
	}
	var badBlocks []*badBlock
	if err := rlp.DecodeBytes(blob, &badBlocks); err != nil {
		return nil
	}
	for _, bad := range badBlocks {
		if bad.Header.Hash() == hash {
			block := types.NewBlockWithHeader(bad.Header)
			if bad.Body != nil {
				block = block.WithBody(*bad.Body)
			}
			return block
		}
	}
	return nil
}

// ReadAllBadBlocks retrieves all the bad blocks in the database.
// All returned blocks are sorted in reverse order by number.
func ReadAllBadBlocks(db ethdb.Reader) []*types.Block {
	blob, err := db.Get(badBlockKey)
	if err != nil {
		return nil
	}
	var badBlocks []*badBlock
	if err := rlp.DecodeBytes(blob, &badBlocks); err != nil {
		return nil
	}
	var blocks []*types.Block
	for _, bad := range badBlocks {
		block := types.NewBlockWithHeader(bad.Header)
		if bad.Body != nil {
			block = block.WithBody(*bad.Body)
		}
		blocks = append(blocks, block)
	}
	return blocks
}

// WriteBadBlock serializes the bad block into the database. If the cumulated
// bad blocks exceeds the limitation, the oldest will be dropped.
func WriteBadBlock(db ethdb.KeyValueStore, block *types.Block) {
	blob, err := db.Get(badBlockKey)
	if err != nil {
		log.Warn("Failed to load old bad blocks", "error", err)
	}
	var badBlocks []*badBlock
	if len(blob) > 0 {
		if err := rlp.DecodeBytes(blob, &badBlocks); err != nil {
			log.Crit("Failed to decode old bad blocks", "error", err)
		}
	}
	for _, b := range badBlocks {
		if b.Header.Number.Uint64() == block.NumberU64() && b.Header.Hash() == block.Hash() {
			log.Info("Skip duplicated bad block", "number", block.NumberU64(), "hash", block.Hash())
			return
		}
	}
	badBlocks = append(badBlocks, &badBlock{
		Header: block.Header(),
		Body:   block.Body(),
	})
	slices.SortFunc(badBlocks, func(a, b *badBlock) int {
		// NOTE: sorting in descending number order.
		return b.Header.Number.Cmp(a.Header.Number)
	})
	if len(badBlocks) > badBlockToKeep {
		badBlocks = badBlocks[:badBlockToKeep]
	}
	data, err := rlp.EncodeToBytes(badBlocks)
	if err != nil {
		log.Crit("Failed to encode bad blocks", "err", err)
	}
	if err := db.Put(badBlockKey, data); err != nil {
		log.Crit("Failed to write bad blocks", "err", err)
	}
}

// DeleteBadBlocks deletes all the bad blocks from the database
func DeleteBadBlocks(db ethdb.KeyValueWriter) {
	if err := db.Delete(badBlockKey); err != nil {
		log.Crit("Failed to delete bad blocks", "err", err)
	}
}

// DeleteBadBlocksAbove deletes only the bad block records for blocks strictly
// above the given height, preserving records below it for debugging purposes.
func DeleteBadBlocksAbove(db ethdb.KeyValueStore, head uint64) {
	blob, err := db.Get(badBlockKey)
	if err != nil {
		// No bad blocks to clean
		return
	}
	var badBlocks []*badBlock
	if err := rlp.DecodeBytes(blob, &badBlocks); err != nil {
		log.Warn("Failed to decode bad blocks for cleanup", "error", err)
		return
	}

	// Filter: keep only bad blocks at or below head
	filtered := make([]*badBlock, 0, len(badBlocks))
	for _, b := range badBlocks {
		if b.Header.Number.Uint64() <= head {
			filtered = append(filtered, b)
		}
	}

	// If nothing left, delete the key entirely
	if len(filtered) == 0 {
		if err := db.Delete(badBlockKey); err != nil {
			log.Crit("Failed to delete bad blocks key", "err", err)
		}
		return
	}

	// If some remain, re-encode and write them back
	if len(filtered) != len(badBlocks) {
		// Only log if we actually deleted something
		log.Info("Cleaned up bad blocks above head", "head", head, "removed", len(badBlocks)-len(filtered), "remaining", len(filtered))
		data, err := rlp.EncodeToBytes(filtered)
		if err != nil {
			log.Crit("Failed to encode remaining bad blocks", "err", err)
		}
		if err := db.Put(badBlockKey, data); err != nil {
			log.Crit("Failed to write cleaned bad blocks", "err", err)
		}
	}
}

// ReadHeadHeader returns the current canonical head header.
func ReadHeadHeader(db ethdb.Reader) *types.Header {
	headHeaderHash := ReadHeadHeaderHash(db)
	if headHeaderHash == (common.Hash{}) {
		return nil
	}
	headHeaderNumber := ReadHeaderNumber(db, headHeaderHash)
	if headHeaderNumber == nil {
		return nil
	}
	return ReadHeader(db, headHeaderHash, *headHeaderNumber)
}

// ReadHeadHeader returns the current canonical head block.
func ReadHeadBlock(db ethdb.Reader) *types.Block {
	headBlockHash := ReadHeadBlockHash(db)
	if headBlockHash == (common.Hash{}) {
		return nil
	}
	headBlockNumber := ReadHeaderNumber(db, headBlockHash)
	if headBlockNumber == nil {
		return nil
	}
	return ReadBlock(db, headBlockHash, *headBlockNumber)
}
