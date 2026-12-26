package engine_v2

import (
	"errors"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
)

// epochAnchor is a pivot header whose hash the operator pinned. Every
// canonical ancestor of it was delivered as part of that hash chain, so the
// validator list in an epoch-switch header on that chain is the one the
// honest masternodes published.
type epochAnchor struct {
	hash   common.Hash
	number uint64
}

func loadEpochAnchor(db ethdb.KeyValueReader) epochAnchor {
	number, hash, ok := rawdb.ReadFastSyncEpochAnchor(db)
	if !ok {
		return epochAnchor{}
	}
	return epochAnchor{hash: hash, number: number}
}

// covers reports whether header is the anchor or a canonical ancestor of it.
//
// The canonical hashes come from the database, not from a ChainReader: the
// reader VerifyHeaders passes returns the batch's own headers by number, so a
// side header in the batch would look canonical.
func (a epochAnchor) covers(db ethdb.Reader, header *types.Header) bool {
	if a.hash == (common.Hash{}) || header == nil || header.Number == nil {
		return false
	}
	number := header.Number.Uint64()
	if number > a.number || rawdb.ReadCanonicalHash(db, a.number) != a.hash {
		return false
	}
	return rawdb.ReadCanonicalHash(db, number) == header.Hash()
}

// TrustFastSyncPivot records pivot as the hash-bound head of a fast sync. The
// record is durable: a restart still has to recognise the ancestors it covers
// when a pruned range is executed again.
//
// A pivot that the current anchor already covers leaves the anchor in place:
// lowering it would stop covering the blocks between the two pivots. This
// happens when a sync resumes above a pivot the operator has since moved lower.
func (x *XDPoS_v2) TrustFastSyncPivot(header *types.Header) error {
	if header == nil || header.Number == nil {
		return errors.New("nil fast sync pivot")
	}
	// Held across the write: a concurrent call could otherwise replace a higher
	// anchor with a lower one.
	x.fastSyncAnchorMu.Lock()
	defer x.fastSyncAnchorMu.Unlock()
	if x.fastSyncAnchor.covers(x.db, header) {
		return nil
	}
	anchor := epochAnchor{hash: header.Hash(), number: header.Number.Uint64()}
	if err := rawdb.WriteFastSyncEpochAnchor(x.db, anchor.number, anchor.hash); err != nil {
		return err
	}
	x.fastSyncAnchor = anchor
	return nil
}

// HeaderOnFastSyncAnchor reports whether header is the pinned pivot or a
// canonical ancestor of it. A side header at the same height is not.
func (x *XDPoS_v2) HeaderOnFastSyncAnchor(header *types.Header) bool {
	x.fastSyncAnchorMu.Lock()
	anchor := x.fastSyncAnchor
	x.fastSyncAnchorMu.Unlock()
	return anchor.covers(x.db, header)
}
