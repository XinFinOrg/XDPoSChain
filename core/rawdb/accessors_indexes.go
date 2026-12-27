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
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// ReadTxLookupEntry retrieves the positional metadata associated with a transaction
// hash to allow retrieving the transaction or receipt by hash.
func ReadTxLookupEntry(db ethdb.Reader, hash common.Hash) *uint64 {
	data, _ := db.Get(txLookupKey(hash))
	if len(data) == 0 {
		return nil
	}
	// Database v6 tx lookup just stores the block number
	if len(data) < common.HashLength {
		number := new(big.Int).SetBytes(data).Uint64()
		return &number
	}
	// Database v4-v5 tx lookup format just stores the hash
	if len(data) == common.HashLength {
		return ReadHeaderNumber(db, common.BytesToHash(data))
	}
	// Finally try database v3 tx lookup format
	var entry LegacyTxLookupEntry
	if err := rlp.DecodeBytes(data, &entry); err != nil {
		log.Error("Invalid transaction lookup entry RLP", "hash", hash, "blob", data, "err", err)
		return nil
	}
	return &entry.BlockIndex
}

// WriteTxLookupEntry stores the positional metadata for a single transaction,
// enabling hash based transaction and receipt lookups.
func WriteTxLookupEntry(db ethdb.KeyValueWriter, hash common.Hash, number uint64) {
	if err := db.Put(txLookupKey(hash), new(big.Int).SetUint64(number).Bytes()); err != nil {
		log.Crit("Failed to store transaction lookup entry", "hash", hash, "err", err)
	}
}

// WriteTxLookupEntriesByBlock stores a positional metadata for every transaction from
// a block, enabling hash based transaction and receipt lookups.
func WriteTxLookupEntriesByBlock(db ethdb.KeyValueWriter, block *types.Block) {
	for _, tx := range block.Transactions() {
		WriteTxLookupEntry(db, tx.Hash(), block.NumberU64())
	}
}

// DeleteTxLookupEntry removes all transaction data associated with a hash.
func DeleteTxLookupEntry(db ethdb.KeyValueWriter, hash common.Hash) {
	db.Delete(txLookupKey(hash))
}

// ReadTransaction retrieves a specific transaction from the database, along with
// its added positional metadata.
func ReadTransaction(db ethdb.Reader, hash common.Hash) (*types.Transaction, common.Hash, uint64, uint64) {
	blockNumber := ReadTxLookupEntry(db, hash)
	if blockNumber == nil {
		// return nil, common.Hash{}, 0, 0
		// TODO(daniel): delete the following old codes
		// Old transaction representation, load the transaction and it's metadata separately
		data, _ := db.Get(hash.Bytes())
		if len(data) == 0 {
			return nil, common.Hash{}, 0, 0
		}
		var tx types.Transaction
		if err := rlp.DecodeBytes(data, &tx); err != nil {
			return nil, common.Hash{}, 0, 0
		}
		// Retrieve the blockchain positional metadata
		data, _ = db.Get(append(hash.Bytes(), oldTxMetaSuffix...))
		if len(data) == 0 {
			return nil, common.Hash{}, 0, 0
		}
		var entry LegacyTxLookupEntry
		if err := rlp.DecodeBytes(data, &entry); err != nil {
			return nil, common.Hash{}, 0, 0
		}
		return &tx, entry.BlockHash, entry.BlockIndex, entry.Index
	}
	blockHash := ReadCanonicalHash(db, *blockNumber)
	if blockHash == (common.Hash{}) {
		return nil, common.Hash{}, 0, 0
	}
	body := ReadBody(db, blockHash, *blockNumber)
	if body == nil {
		log.Error("Transaction referenced missing", "number", blockNumber, "hash", blockHash)
		return nil, common.Hash{}, 0, 0
	}
	for txIndex, tx := range body.Transactions {
		if tx.Hash() == hash {
			return tx, blockHash, *blockNumber, uint64(txIndex)
		}
	}
	log.Error("Transaction not found", "number", blockNumber, "hash", blockHash, "txhash", hash)
	return nil, common.Hash{}, 0, 0
}

// ReadReceipt retrieves a specific transaction receipt from the database, along with
// its added positional metadata.
func ReadReceipt(db ethdb.Reader, hash common.Hash, config *params.ChainConfig) (*types.Receipt, common.Hash, uint64, uint64) {
	// Retrieve the context of the receipt based on the transaction hash
	blockNumber := ReadTxLookupEntry(db, hash)
	if blockNumber == nil {
		// return nil, common.Hash{}, 0, 0
		// TODO(daniel): delete the following old codes
		// Old receipt representation, load the receipt and set an unknown metadata
		data, _ := db.Get(append(oldReceiptsPrefix, hash[:]...))
		if len(data) == 0 {
			return nil, common.Hash{}, 0, 0
		}
		var receipt types.ReceiptForStorage
		err := rlp.DecodeBytes(data, &receipt)
		if err != nil {
			log.Error("Invalid receipt RLP", "hash", hash, "err", err)
			return nil, common.Hash{}, 0, 0
		}
		return (*types.Receipt)(&receipt), common.Hash{}, 0, 0
	}
	blockHash := ReadCanonicalHash(db, *blockNumber)
	if blockHash == (common.Hash{}) {
		return nil, common.Hash{}, 0, 0
	}
	// Read all the receipts from the block and return the one with the matching hash
	receipts := ReadReceipts(db, blockHash, *blockNumber, config)
	for receiptIndex, receipt := range receipts {
		if receipt.TxHash == hash {
			return receipt, blockHash, *blockNumber, uint64(receiptIndex)
		}
	}
	log.Error("Receipt not found", "number", blockNumber, "hash", blockHash, "txhash", hash)
	return nil, common.Hash{}, 0, 0
}

// ReadBloomBits retrieves the compressed bloom bit vector belonging to the given
// section and bit index from the.
func ReadBloomBits(db ethdb.KeyValueReader, bit uint, section uint64, head common.Hash) ([]byte, error) {
	return db.Get(bloomBitsKey(bit, section, head))
}

// WriteBloomBits writes the compressed bloom bits vector belonging to the given
// section and bit index.
func WriteBloomBits(db ethdb.KeyValueWriter, bit uint, section uint64, head common.Hash, bits []byte) {
	if err := db.Put(bloomBitsKey(bit, section, head), bits); err != nil {
		log.Crit("Failed to store bloom bits", "err", err)
	}
}

// FindCommonAncestor returns the last common ancestor of two block headers
func FindCommonAncestor(db ethdb.Reader, a, b *types.Header) *types.Header {
	for bn := b.Number.Uint64(); a.Number.Uint64() > bn; {
		a = ReadHeader(db, a.ParentHash, a.Number.Uint64()-1)
		if a == nil {
			return nil
		}
	}
	for an := a.Number.Uint64(); an < b.Number.Uint64(); {
		b = ReadHeader(db, b.ParentHash, b.Number.Uint64()-1)
		if b == nil {
			return nil
		}
	}
	for a.Hash() != b.Hash() {
		a = ReadHeader(db, a.ParentHash, a.Number.Uint64()-1)
		if a == nil {
			return nil
		}
		b = ReadHeader(db, b.ParentHash, b.Number.Uint64()-1)
		if b == nil {
			return nil
		}
	}
	return a
}

// ReadFilterMapExtRow retrieves a filter map row at the given mapRowIndex
// (see filtermaps.mapRowIndex for the storage index encoding).
// Note that zero length rows are not stored in the database and therefore all
// non-existent entries are interpreted as empty rows and return no error.
// Also note that the mapRowIndex indexing scheme is the same as the one
// proposed in EIP-7745 for tree-hashing the filter map structure and for the
// same data proximity reasons it is also suitable for database representation.
// See also:
// https://eips.ethereum.org/EIPS/eip-7745#hash-tree-structure
func ReadFilterMapExtRow(db ethdb.KeyValueReader, mapRowIndex uint64, bitLength uint) ([]uint32, error) {
	byteLength := int(bitLength) / 8
	if int(bitLength) != byteLength*8 || byteLength < 1 || byteLength > 4 {
		panic("invalid bit length")
	}
	key := filterMapRowKey(mapRowIndex, false)
	has, err := db.Has(key)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, nil
	}
	encRow, err := db.Get(key)
	if err != nil {
		return nil, err
	}
	if len(encRow)%byteLength != 0 {
		return nil, errors.New("invalid encoded extended filter row length")
	}
	row := make([]uint32, len(encRow)/byteLength)
	var b [4]byte
	for i := range row {
		copy(b[:byteLength], encRow[i*byteLength:(i+1)*byteLength])
		row[i] = binary.LittleEndian.Uint32(b[:])
	}
	return row, nil
}

func ReadFilterMapBaseRows(db ethdb.KeyValueReader, mapRowIndex uint64, rowCount uint32, bitLength uint) ([][]uint32, error) {
	byteLength := int(bitLength) / 8
	if int(bitLength) != byteLength*8 || byteLength < 1 || byteLength > 4 {
		panic("invalid bit length")
	}
	key := filterMapRowKey(mapRowIndex, true)
	has, err := db.Has(key)
	if err != nil {
		return nil, err
	}
	rows := make([][]uint32, rowCount)
	if !has {
		return rows, nil
	}
	encRows, err := db.Get(key)
	if err != nil {
		return nil, err
	}
	encLen := len(encRows)
	var (
		entryCount, entriesInRow, rowIndex, headerLen, headerBits int
		headerByte                                                byte
	)
	for headerLen+byteLength*entryCount < encLen {
		if headerBits == 0 {
			headerByte = encRows[headerLen]
			headerLen++
			headerBits = 8
		}
		if headerByte&1 > 0 {
			entriesInRow++
			entryCount++
		} else {
			if entriesInRow > 0 {
				if rowIndex >= int(rowCount) {
					return nil, errors.New("invalid encoded base filter rows length")
				}
				rows[rowIndex] = make([]uint32, entriesInRow)
				entriesInRow = 0
			}
			rowIndex++
		}
		headerByte >>= 1
		headerBits--
	}
	if headerLen+byteLength*entryCount > encLen {
		return nil, errors.New("invalid encoded base filter rows length")
	}
	if entriesInRow > 0 {
		if rowIndex >= int(rowCount) {
			return nil, errors.New("invalid encoded base filter rows length")
		}
		rows[rowIndex] = make([]uint32, entriesInRow)
	}
	nextEntry := headerLen
	for _, row := range rows {
		for i := range row {
			var b [4]byte
			copy(b[:byteLength], encRows[nextEntry:nextEntry+byteLength])
			row[i] = binary.LittleEndian.Uint32(b[:])
			nextEntry += byteLength
		}
	}
	return rows, nil
}

// WriteFilterMapExtRow stores an extended filter map row at the given mapRowIndex
// or deletes any existing entry if the row is empty. Entries must be less than
// 1<<bitLength; the writer panics otherwise.
func WriteFilterMapExtRow(db ethdb.KeyValueWriter, mapRowIndex uint64, row []uint32, bitLength uint) {
	byteLength := int(bitLength) / 8
	if int(bitLength) != byteLength*8 || byteLength < 1 || byteLength > 4 {
		panic("invalid bit length")
	}
	var err error
	if len(row) > 0 {
		encRow := make([]byte, len(row)*byteLength)
		for i, c := range row {
			if c>>bitLength != 0 {
				panic("filter map entry exceeds bit length")
			}
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], c)
			copy(encRow[i*byteLength:(i+1)*byteLength], b[:byteLength])
		}
		err = db.Put(filterMapRowKey(mapRowIndex, false), encRow)
	} else {
		err = db.Delete(filterMapRowKey(mapRowIndex, false))
	}
	if err != nil {
		log.Crit("Failed to store extended filter map row", "err", err)
	}
}

// WriteFilterMapBaseRows stores the base rows of the given mapRowIndex or
// deletes any existing entry if all rows are empty. Entries must be less than
// 1<<bitLength; the writer panics otherwise.
func WriteFilterMapBaseRows(db ethdb.KeyValueWriter, mapRowIndex uint64, rows [][]uint32, bitLength uint) {
	byteLength := int(bitLength) / 8
	if int(bitLength) != byteLength*8 || byteLength < 1 || byteLength > 4 {
		panic("invalid bit length")
	}
	var entryCount, zeroBits int
	for i, row := range rows {
		if len(row) > 0 {
			entryCount += len(row)
			zeroBits = i
		}
	}
	var err error
	if entryCount > 0 {
		headerLen := (zeroBits + entryCount + 7) / 8
		encRows := make([]byte, headerLen+entryCount*byteLength)
		nextEntry := headerLen

		headerPtr, headerByte := 0, byte(1)
		addHeaderBit := func(bit bool) {
			if bit {
				encRows[headerPtr] += headerByte
			}
			if headerByte += headerByte; headerByte == 0 {
				headerPtr++
				headerByte = 1
			}
		}

		for _, row := range rows {
			for _, entry := range row {
				if entry>>bitLength != 0 {
					panic("filter map entry exceeds bit length")
				}
				var b [4]byte
				binary.LittleEndian.PutUint32(b[:], entry)
				copy(encRows[nextEntry:nextEntry+byteLength], b[:byteLength])
				nextEntry += byteLength
				addHeaderBit(true)
			}
			if zeroBits == 0 {
				break
			}
			addHeaderBit(false)
			zeroBits--
		}
		err = db.Put(filterMapRowKey(mapRowIndex, true), encRows)
	} else {
		err = db.Delete(filterMapRowKey(mapRowIndex, true))
	}
	if err != nil {
		log.Crit("Failed to store base filter map rows", "err", err)
	}
}

// DeleteFilterMapRows deletes the extended and base rows of the given map rows.
// A base row key extends the extended row key with a zero byte, so it sorts
// after the extended row of the same index and before the next index. The
// delete range therefore covers the base rows of first..afterLast-1 but leaves
// the boundary row at afterLast intact.
func DeleteFilterMapRows(db ethdb.KeyValueStore, mapRows common.Range[uint64], _ bool, stopCallback func(bool) bool) error {
	return deleteIndexKeyRange(db, filterMapRowKey(mapRows.First(), false), filterMapRowKey(mapRows.AfterLast(), false), isFilterMapKey, stopCallback)
}

// ReadFilterMapLastBlock retrieves the number of the block that generated the
// last log value entry of the given map.
func ReadFilterMapLastBlock(db ethdb.KeyValueReader, mapIndex uint32) (uint64, common.Hash, error) {
	enc, err := db.Get(filterMapLastBlockKey(mapIndex))
	if err != nil {
		return 0, common.Hash{}, err
	}
	if len(enc) != 40 {
		return 0, common.Hash{}, errors.New("invalid block number and id encoding")
	}
	var id common.Hash
	copy(id[:], enc[8:])
	return binary.BigEndian.Uint64(enc[:8]), id, nil
}

// WriteFilterMapLastBlock stores the number of the block that generated the
// last log value entry of the given map.
func WriteFilterMapLastBlock(db ethdb.KeyValueWriter, mapIndex uint32, blockNumber uint64, id common.Hash) {
	var enc [40]byte
	binary.BigEndian.PutUint64(enc[:8], blockNumber)
	copy(enc[8:], id[:])
	if err := db.Put(filterMapLastBlockKey(mapIndex), enc[:]); err != nil {
		log.Crit("Failed to store filter map last block pointer", "err", err)
	}
}

// DeleteFilterMapLastBlock deletes the number of the block that generated the
// last log value entry of the given map.
func DeleteFilterMapLastBlock(db ethdb.KeyValueWriter, mapIndex uint32) {
	if err := db.Delete(filterMapLastBlockKey(mapIndex)); err != nil {
		log.Crit("Failed to delete filter map last block pointer", "err", err)
	}
}

func DeleteFilterMapLastBlocks(db ethdb.KeyValueStore, maps common.Range[uint32], _ bool, stopCallback func(bool) bool) error {
	return deleteIndexKeyRange(db, filterMapLastBlockKey(maps.First()), filterMapLastBlockKey(maps.AfterLast()), isFilterMapKey, stopCallback)
}

// ReadBlockLvPointer retrieves the starting log value index where the log values
// generated by the given block are located.
func ReadBlockLvPointer(db ethdb.KeyValueReader, blockNumber uint64) (uint64, error) {
	encPtr, err := db.Get(filterMapBlockLVKey(blockNumber))
	if err != nil {
		return 0, err
	}
	if len(encPtr) != 8 {
		return 0, errors.New("invalid log value pointer encoding")
	}
	return binary.BigEndian.Uint64(encPtr), nil
}

// WriteBlockLvPointer stores the starting log value index where the log values
// generated by the given block are located.
func WriteBlockLvPointer(db ethdb.KeyValueWriter, blockNumber, lvPointer uint64) {
	var encPtr [8]byte
	binary.BigEndian.PutUint64(encPtr[:], lvPointer)
	if err := db.Put(filterMapBlockLVKey(blockNumber), encPtr[:]); err != nil {
		log.Crit("Failed to store block log value pointer", "err", err)
	}
}

// DeleteBlockLvPointer deletes the starting log value index where the log values
// generated by the given block are located.
func DeleteBlockLvPointer(db ethdb.KeyValueWriter, blockNumber uint64) {
	if err := db.Delete(filterMapBlockLVKey(blockNumber)); err != nil {
		log.Crit("Failed to delete block log value pointer", "err", err)
	}
}

func DeleteBlockLvPointers(db ethdb.KeyValueStore, blocks common.Range[uint64], _ bool, stopCallback func(bool) bool) error {
	return deleteIndexKeyRange(db, filterMapBlockLVKey(blocks.First()), filterMapBlockLVKey(blocks.AfterLast()), isFilterMapKey, stopCallback)
}

// FilterMapsRange is a storage representation of the block range covered by the
// filter maps structure and the corresponding log value index range.
type FilterMapsRange struct {
	Version                      uint32
	HeadIndexed                  bool
	HeadDelimiter                uint64
	BlocksFirst, BlocksAfterLast uint64
	MapsFirst, MapsAfterLast     uint32
	TailPartialEpoch             uint32
}

// ReadFilterMapsRange retrieves the filter maps range data. Note that if the
// database entry is not present, that is interpreted as a valid non-initialized
// state and returns a blank range structure and no error.
func ReadFilterMapsRange(db ethdb.KeyValueReader) (FilterMapsRange, bool, error) {
	if has, err := db.Has(filterMapsRangeKey); err != nil || !has {
		return FilterMapsRange{}, false, err
	}
	encRange, err := db.Get(filterMapsRangeKey)
	if err != nil {
		return FilterMapsRange{}, false, err
	}
	var fmRange FilterMapsRange
	if err := rlp.DecodeBytes(encRange, &fmRange); err != nil {
		return FilterMapsRange{}, false, err
	}

	return fmRange, true, nil
}

// WriteFilterMapsRange stores the filter maps range data.
func WriteFilterMapsRange(db ethdb.KeyValueWriter, fmRange FilterMapsRange) {
	encRange, err := rlp.EncodeToBytes(&fmRange)
	if err != nil {
		log.Crit("Failed to encode filter maps range", "err", err)
	}
	if err := db.Put(filterMapsRangeKey, encRange); err != nil {
		log.Crit("Failed to store filter maps range", "err", err)
	}
}

// DeleteFilterMapsRange deletes the filter maps range data which is interpreted
// as reverting to the un-initialized state.
func DeleteFilterMapsRange(db ethdb.KeyValueWriter) error {
	return db.Delete(filterMapsRangeKey)
}

// deleteIndexKeyRange deletes only the keys in [start, end) accepted by match.
func deleteIndexKeyRange(db ethdb.KeyValueStore, start, end []byte, match func([]byte) bool, stopCallback func(bool) bool) error {
	batch := db.NewBatch()
	it := db.NewIterator(nil, start)
	defer func() { it.Release() }()
	var count, deleted int
	for it.Next() && bytes.Compare(end, it.Key()) > 0 {
		key := it.Key()
		if match(key) {
			if err := batch.Delete(key); err != nil {
				return err
			}
			deleted++
		}
		count++
		if count > 10000 {
			if err := batch.Write(); err != nil {
				return err
			}
			if stopCallback(deleted != 0) {
				return ErrDeleteRangeInterrupted
			}
			start := append(bytes.Clone(key), 0)
			it.Release()
			batch = db.NewBatch()
			it = db.NewIterator(nil, start)
			count = 0
		}
	}
	if err := it.Error(); err != nil {
		return err
	}
	return batch.Write()
}

// deleteIndexKeys deletes only the keys in the prefix range accepted by match.
func deleteIndexKeys(db ethdb.KeyValueStore, prefix []byte, match func([]byte) bool, stopCallback func(bool) bool) error {
	end := bytes.Clone(prefix)
	end[len(end)-1]++
	return deleteIndexKeyRange(db, prefix, end, match, stopCallback)
}

func isFilterMapKey(key []byte) bool {
	switch {
	case bytes.Equal(key, filterMapsRangeKey):
		return true
	case bytes.HasPrefix(key, filterMapRowPrefix):
		l := len(key) - len(filterMapRowPrefix)
		return l == 8 || l == 9 && key[len(key)-1] == 0
	case bytes.HasPrefix(key, filterMapLastBlockPrefix):
		return len(key) == len(filterMapLastBlockPrefix)+4
	case bytes.HasPrefix(key, filterMapBlockLVPrefix):
		return len(key) == len(filterMapBlockLVPrefix)+8
	}
	return false
}

func isBloomBitsIndexKey(key []byte) bool {
	if !bytes.HasPrefix(key, BloomBitsIndexPrefix) {
		return false
	}
	rest := key[len(BloomBitsIndexPrefix):]
	if bytes.Equal(rest, validSectionsKey) {
		return true
	}
	return bytes.HasPrefix(rest, sectionHeadKeyPrefix) && len(rest) == len(sectionHeadKeyPrefix)+8
}

func isBloomBitsVectorKey(key []byte) bool {
	return len(key) == len(bloomBitsPrefix)+2+8+common.HashLength &&
		bytes.HasPrefix(key, bloomBitsPrefix) &&
		int(binary.BigEndian.Uint16(key[len(bloomBitsPrefix):])) < types.BloomBitLength
}

// DeleteFilterMapsDb removes the entire filter maps database
func DeleteFilterMapsDb(db ethdb.KeyValueStore, _ bool, stopCallback func(bool) bool) error {
	return deleteIndexKeys(db, []byte(filterMapsPrefix), isFilterMapKey, stopCallback)
}

// legacyBloomBitsIndexRebuilt reports whether any legacy chain indexer
// metadata is present, which a downgraded binary writes when it rebuilds the
// bloom bits index after the cleanup completed.
func legacyBloomBitsIndexRebuilt(db ethdb.KeyValueStore, stopCallback func(bool) bool) (bool, error) {
	countKey := append(bytes.Clone(BloomBitsIndexPrefix), validSectionsKey...)
	if has, err := db.Has(countKey); err != nil {
		return false, err
	} else if has {
		return true, nil
	}
	headPrefix := append(bytes.Clone(BloomBitsIndexPrefix), sectionHeadKeyPrefix...)
	it := db.NewIterator(headPrefix, nil)
	defer it.Release()
	count := 0
	for it.Next() {
		if bytes.HasPrefix(it.Key(), headPrefix) && isBloomBitsIndexKey(it.Key()) {
			return true, nil
		}
		count++
		if count%10000 == 0 && stopCallback != nil && stopCallback(false) {
			return false, ErrDeleteRangeInterrupted
		}
	}
	return false, it.Error()
}

// legacyBloomBitsVectorsPresent reports whether any exact bit-zero,
// section-zero bloom bits vector remains on disk, including vectors stored
// under a head hash that a rewind has since replaced. A downgraded binary
// commits them before writing its index metadata, so an interrupted rebuild
// can leave vectors without metadata.
func legacyBloomBitsVectorsPresent(db ethdb.KeyValueStore) (bool, error) {
	keyLen := len(bloomBitsPrefix) + 2 + 8 + common.HashLength
	sectionZero := bloomBitsKey(0, 0, common.Hash{})
	prefix := sectionZero[:keyLen-common.HashLength]
	it := db.NewIterator(prefix, nil)
	defer it.Release()
	for it.Next() {
		key := it.Key()
		if !bytes.HasPrefix(key, prefix) {
			break
		}
		if len(key) == keyLen {
			return true, nil
		}
	}
	return false, it.Error()
}

// DeleteBloomBitsDb removes the old bloombits database and the associated
// chain indexer database. The completed cleanup is recorded so later startups
// skip the legacy key range scan unless a downgraded binary rebuilt the index.
func DeleteBloomBitsDb(db ethdb.KeyValueStore, _ bool, stopCallback func(bool) bool) error {
	done, err := db.Has(bloomBitsCleanupDoneKey)
	if err != nil {
		return err
	}
	if done {
		rebuilt, err := legacyBloomBitsIndexRebuilt(db, stopCallback)
		if err != nil {
			return err
		}
		present, err := legacyBloomBitsVectorsPresent(db)
		if err != nil {
			return err
		}
		if !rebuilt && !present {
			return nil
		}
		// Clear the marker first so an interrupted rerun is retried next start.
		if err := db.Delete(bloomBitsCleanupDoneKey); err != nil {
			return err
		}
	}
	if err := deleteIndexKeys(db, BloomBitsIndexPrefix, isBloomBitsIndexKey, stopCallback); err != nil {
		return err
	}
	start := bloomBitsKey(0, 0, common.Hash{})
	end := bloomBitsKey(types.BloomBitLength, 0, common.Hash{})
	if err := deleteIndexKeyRange(db, start, end, isBloomBitsVectorKey, stopCallback); err != nil {
		return err
	}
	if err := db.Put(bloomBitsCleanupDoneKey, []byte{1}); err != nil {
		return err
	}
	return nil
}
