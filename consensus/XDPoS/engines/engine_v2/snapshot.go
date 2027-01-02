package engine_v2

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/log"
)

// Snapshot is the state of the smart contract validator list
// The validator list is used on next epoch candidates nodes
// If we don't have the snapshot, then we have to trace back the gap block smart contract state which is very costly
type SnapshotV2 struct {
	Number uint64      `json:"number"` // Block number where the snapshot was created
	Hash   common.Hash `json:"hash"`   // Block hash where the snapshot was created

	// candidates will get assigned on updateM1
	// NOTE: must keep JSON tag "masterNodes", ref: PR #517
	NextEpochCandidates []common.Address `json:"masterNodes"` // Set of authorized candidates nodes at this moment for next epoch
}

// NewSnapshot creates a new snapshot for next epoch to use
func NewSnapshot(number uint64, hash common.Hash, candidates []common.Address) *SnapshotV2 {
	snap := &SnapshotV2{
		Number:              number,
		Hash:                hash,
		NextEpochCandidates: candidates,
	}
	return snap
}

// errUnusableSnapshot marks a stored snapshot that cannot be served: it either
// does not decode or carries no candidates.
var errUnusableSnapshot = errors.New("unusable gap snapshot")

// loadSnapshot loads an existing snapshot from the database.
func loadSnapshot(db ethdb.Database, hash common.Hash) (*SnapshotV2, error) {
	blob, err := rawdb.ReadXdposV2Snapshot(db, hash)
	if err != nil {
		return nil, err
	}
	snap := new(SnapshotV2)
	if err := json.Unmarshal(blob, snap); err != nil {
		return nil, fmt.Errorf("%w: %w", errUnusableSnapshot, err)
	}
	if len(snap.NextEpochCandidates) == 0 {
		return nil, fmt.Errorf("%w: no candidates for gap block %s", errUnusableSnapshot, hash.Hex())
	}

	return snap, nil
}

// LoadSnapshot loads the stored gap snapshot of a block hash. A record that cannot be served
// is reported as an error for which IsUnusableSnapshot reports true.
func LoadSnapshot(db ethdb.Database, hash common.Hash) (*SnapshotV2, error) {
	return loadSnapshot(db, hash)
}

// IsUnusableSnapshot reports whether err marks a stored snapshot that cannot be served.
func IsUnusableSnapshot(err error) bool { return errors.Is(err, errUnusableSnapshot) }

// snapshotNotStored reports whether the database holds no record under hash. A probe that
// fails answers false, so the caller keeps the error it already has.
func snapshotNotStored(db ethdb.KeyValueReader, hash common.Hash) bool {
	has, err := rawdb.HasXdposV2Snapshot(db, hash)
	return err == nil && !has
}

// EncodeSnapshot marshals a snapshot for storage. Callers that have to write a
// snapshot together with other data (e.g. the chain markers of the gap block it
// belongs to) encode it here and hand the blob to their own writer.
func EncodeSnapshot(s *SnapshotV2) ([]byte, error) {
	if len(s.NextEpochCandidates) == 0 {
		return nil, fmt.Errorf("%w: refusing to encode an empty masternode snapshot", errUnusableSnapshot)
	}
	return json.Marshal(s)
}

// StoreSnapshot inserts the SnapshotV2 into the database. Callers that have to
// write it next to other data encode it with EncodeSnapshot instead and hand the
// blob to their own writer.
func StoreSnapshot(s *SnapshotV2, db ethdb.Database) error {
	blob, err := EncodeSnapshot(s)
	if err != nil {
		return err
	}
	return rawdb.WriteXdposV2Snapshot(db, s.Hash, blob)
}

// retrieves candidates nodes list in map type
func (s *SnapshotV2) GetMappedCandidates() map[common.Address]struct{} {
	ms := make(map[common.Address]struct{})
	for _, n := range s.NextEpochCandidates {
		ms[n] = struct{}{}
	}
	return ms
}

func (s *SnapshotV2) IsCandidates(address common.Address) bool {
	for _, n := range s.NextEpochCandidates {
		if n == address {
			return true
		}
	}
	return false
}

// snapshot retrieves the authorization snapshot at a given point in time.
func (x *XDPoS_v2) getSnapshot(chain consensus.ChainReader, number uint64, isGapNumber bool) (*SnapshotV2, error) {
	var gapBlockNum uint64
	if isGapNumber {
		gapBlockNum = number
	} else {
		if x.config.Epoch == 0 {
			// A config error, not a consensus sentinel: core reads the sentinels as
			// a local condition of the chain data
			return nil, fmt.Errorf("[getSnapshot] XDPoS.Epoch is unset, so no gap block backs number %d", number)
		}
		gapBlockNum, _ = x.config.GapBlockNumber(number)
	}

	gapHeader := chain.GetHeaderByNumber(gapBlockNum)
	if gapHeader == nil {
		log.Error("[getSnapshot] Fail to get header", "number", gapBlockNum)
		// Reported as a sentinel rather than as a bare error: the number this node cannot read
		// by canonical number is the gap block of an epoch switch, and the reason can be its own
		// chain (the gap block sits on a sidechain stored without being imported) rather than
		// the batch under verification. core's classification reads the sentinel as local.
		return nil, fmt.Errorf("%w: gap block %v", consensus.ErrMissingCanonicalGapHeader, gapBlockNum)
	}
	return x.loadSnapshotForGapHeader(chain, gapBlockNum, gapHeader, nil, true)
}

// getSnapshotForHeader resolves the epoch gap header for header by walking
// parent hashes from header down to GapBlockNumber(header.Number), never
// consulting the canonical chain by number. This ensures block validation on
// competing branches uses each branch's own candidate snapshot.
func (x *XDPoS_v2) getSnapshotForHeader(chain consensus.ChainReader, header *types.Header) (*SnapshotV2, error) {
	if header == nil || header.Number == nil {
		return nil, fmt.Errorf("[getSnapshotForHeader] missing header")
	}
	if !header.Number.IsUint64() {
		return nil, fmt.Errorf("[getSnapshotForHeader] invalid header number %v", header.Number)
	}
	number := header.Number.Uint64()
	if x.config.Epoch == 0 {
		// A config error, not a consensus sentinel: core reads the sentinels as
		// a local condition of the chain data
		return nil, fmt.Errorf("[getSnapshotForHeader] XDPoS.Epoch is unset, so no gap block backs number %d", number)
	}
	gapBlockNum, ok := x.config.GapBlockNumber(number)
	if !ok {
		return nil, fmt.Errorf("[getSnapshotForHeader] invalid XDPoS gap schedule for number %d", number)
	}

	switchBlock, hasSwitchBlock := x.v2SwitchBlock()
	var switchHeader *types.Header

	cur := header
	curNum := number
	for {
		if hasSwitchBlock && curNum == switchBlock {
			switchHeader = cur
		}
		if curNum == gapBlockNum {
			break
		}
		prevNum := curNum - 1
		parent := chain.GetHeader(cur.ParentHash, prevNum)
		if parent == nil || parent.Number == nil || !parent.Number.IsUint64() || parent.Number.Uint64() != prevNum {
			return nil, fmt.Errorf("%w: ancestor %d (%s) for header %d (%s)",
				consensus.ErrUnknownAncestor, prevNum, cur.ParentHash.Hex(), number, header.Hash().Hex())
		}
		cur = parent
		curNum = prevNum
	}
	return x.loadSnapshotForGapHeader(chain, gapBlockNum, cur, switchHeader, false)
}

func (x *XDPoS_v2) v2SwitchBlock() (uint64, bool) {
	if x.config.V2 == nil || x.config.V2.SwitchBlock == nil || !x.config.V2.SwitchBlock.IsUint64() {
		return 0, false
	}
	return x.config.V2.SwitchBlock.Uint64(), true
}

func (x *XDPoS_v2) loadSnapshotForGapHeader(chain consensus.ChainReader, gapBlockNum uint64, gapHeader *types.Header, switchHeader *types.Header, allowCanonicalSwitchFallback bool) (*SnapshotV2, error) {
	gapBlockHash := gapHeader.Hash()
	log.Debug("get snapshot from gap block", "number", gapBlockNum, "hash", gapBlockHash.Hex())

	if switchBlock, ok := x.v2SwitchBlock(); ok {
		if lastGapNum, ok := x.config.GapBlockNumber(switchBlock); ok && gapBlockNum == lastGapNum {
			if allowCanonicalSwitchFallback {
				// The bootstrap snapshot is not derived from its gap block, so the gap
				// hash does not identify it: check it against the switch header.
				return x.bootstrapSnapshot(chain, gapBlockNum, gapBlockHash)
			}
			// For a read-only parent-hash lookup on the V2 bootstrap gap block, derive
			// the bootstrap snapshot directly from the walked switch header (honoring
			// the switch-block pin) without consulting or mutating shared cache/DB
			// state. Two competing branches can share gapBlockHash while diverging
			// before SwitchBlock with different switch-header masternode lists.
			if switchHeader != nil {
				return x.buildBootstrapSnapshotFromHeader(switchHeader, switchBlock, lastGapNum, gapBlockHash)
			}
		}
	}

	// If an in-memory SnapshotV2 was found, use that
	if snap, ok := x.snapshots.Get(gapBlockHash); ok && snap != nil {
		log.Trace("Loaded snapshot from memory", "number", gapBlockNum, "hash", gapBlockHash)
		return snap, nil
	}
	// If an on-disk checkpoint snapshot can be found, use that
	snap, err := loadSnapshot(x.db, gapBlockHash)
	if err != nil {
		if !allowCanonicalSwitchFallback {
			if derived, ok := x.deriveUnstoredSidechainSnapshot(chain, gapBlockNum, gapHeader); ok {
				return derived, nil
			}
		}
		// Reported as a sentinel rather than as a bare error: the header above is this node's
		// own gap block, so an entry that is absent, unreadable, undecodable or empty is
		// a condition of its database rather than a fault of the batch under verification. core's
		// classification reads the sentinel as local, and the storage or decoding error stays
		// the cause.
		hint := ""
		if errors.Is(err, errUnusableSnapshot) {
			hint = " (a restart repairs at most the two most recent gap snapshots, from their gap block state, when that state is still readable)"
		}
		return nil, fmt.Errorf("%w: gap block %v (%s): %w%s",
			consensus.ErrGapSnapshotUnavailable, gapBlockNum, gapBlockHash.Hex(), err, hint)
	}

	log.Trace("Loaded snapshot from disk", "number", gapBlockNum, "hash", gapBlockHash)
	x.snapshots.Add(snap.Hash, snap)
	return snap, nil
}

type stateAtReader interface {
	StateAt(root common.Hash) (*state.StateDB, error)
}

// deriveUnstoredSidechainSnapshot derives a V2 gap snapshot read-only from the
// gap block's committed state when no snapshot record exists in x.db yet (for
// example, while validating a sidechain branch before reorg() persists its gap
// snapshots). It never writes to x.db or x.snapshots.
func (x *XDPoS_v2) deriveUnstoredSidechainSnapshot(chain consensus.ChainReader, gapBlockNum uint64, gapHeader *types.Header) (*SnapshotV2, bool) {
	switchBlock, ok := x.v2SwitchBlock()
	if !ok || gapBlockNum <= switchBlock {
		return nil, false
	}
	gapBlockHash := gapHeader.Hash()
	if !snapshotNotStored(x.db, gapBlockHash) {
		return nil, false
	}
	reader, ok := chain.(stateAtReader)
	if !ok {
		return nil, false
	}
	statedb, err := reader.StateAt(gapHeader.Root)
	if err != nil {
		log.Debug("[getSnapshotForHeader] cannot open gap block state for unstored sidechain snapshot",
			"number", gapBlockNum, "hash", gapBlockHash, "root", gapHeader.Root, "err", err)
		return nil, false
	}
	snap, err := BuildSnapshotFromState(statedb, gapBlockNum, gapBlockHash)
	if err != nil {
		log.Debug("[getSnapshotForHeader] cannot derive unstored sidechain gap snapshot from state",
			"number", gapBlockNum, "hash", gapBlockHash, "err", err)
		return nil, false
	}
	log.Trace("Derived unstored sidechain gap snapshot from state", "number", gapBlockNum, "hash", gapBlockHash)
	return snap, true
}

// buildBootstrapSnapshotFromHeader derives the V2 switch gap snapshot read-only
// from a walked switch header without reading or mutating x.db or x.snapshots.
// Errors on a canonical switch header are wrapped in ErrGapSnapshotUnavailable
// (local DB fault), while errors on a non-canonical switch header stay bare.
func (x *XDPoS_v2) buildBootstrapSnapshotFromHeader(switchHeader *types.Header, switchBlock, gapBlockNum uint64, gapBlockHash common.Hash) (*SnapshotV2, error) {
	canonical := rawdb.ReadCanonicalHash(x.db, switchBlock) == switchHeader.Hash()
	wrap := func(err error) error {
		err = fmt.Errorf("bootstrap gap block %v (%s): %w", gapBlockNum, gapBlockHash.Hex(), err)
		if canonical {
			return fmt.Errorf("%w: %w", consensus.ErrGapSnapshotUnavailable, err)
		}
		return err
	}
	if err := utils.CheckSwitchBlockPin(x.switchPin, switchHeader); err != nil {
		return nil, wrap(err)
	}
	_, _, masternodes, err := x.getExtraFields(switchHeader)
	if err != nil {
		return nil, wrap(fmt.Errorf("reading masternodes from v2 switch header %d: %w", switchBlock, err))
	}
	if len(masternodes) == 0 {
		return nil, wrap(fmt.Errorf("no masternodes at v2 switch block %d", switchBlock))
	}
	return NewSnapshot(gapBlockNum, gapBlockHash, masternodes), nil
}

// bootstrapGapNumber is the gap block whose snapshot the first v2 epoch reads.
func (x *XDPoS_v2) bootstrapGapNumber() uint64 {
	number, _ := x.config.GapBlockNumber(x.config.V2.SwitchBlock.Uint64())
	return number
}

// bootstrapSnapshot returns the snapshot the first v2 epoch reads, stored under
// the hash of its gap block.
//
// Its candidates are the masternodes in the v2 switch header, so the gap hash
// does not identify them: a peer can serve another switch header above the same
// gap block. Every cached or stored copy is therefore checked against the switch
// header the chain reader returns, and rebuilt from it when they differ.
//
// The rebuilt snapshot is cached and stored only when that switch header is
// canonical in the database. The reader VerifyHeaders passes returns the batch's
// own headers by number, so a switch header still under verification gets a
// snapshot for that check alone.
//
// A missing switch header, or a fault in the canonical one, is a condition of
// this node's database and is wrapped in ErrGapSnapshotUnavailable, which core
// classifies as local. A fault in a switch header only the batch holds is
// returned bare, so the batch is blamed for it.
func (x *XDPoS_v2) bootstrapSnapshot(chain consensus.ChainReader, gapBlockNum uint64, gapBlockHash common.Hash) (*SnapshotV2, error) {
	switchBlock := x.config.V2.SwitchBlock.Uint64()
	wrap := func(err error, local bool) error {
		err = fmt.Errorf("bootstrap gap block %v (%s): %w", gapBlockNum, gapBlockHash.Hex(), err)
		if local {
			return fmt.Errorf("%w: %w", consensus.ErrGapSnapshotUnavailable, err)
		}
		return err
	}
	// Without a usable switch header nothing can vouch for a stored snapshot, so
	// none is served. Why the stored one could not be read either stays a cause.
	fail := func(err error, local bool) error {
		if _, loadErr := loadSnapshot(x.db, gapBlockHash); loadErr != nil {
			err = errors.Join(err, loadErr)
		}
		return wrap(err, local)
	}
	switchHeader := chain.GetHeaderByNumber(switchBlock)
	if switchHeader == nil {
		return nil, fail(fmt.Errorf("missing v2 switch header %d", switchBlock), true)
	}
	canonical := rawdb.ReadCanonicalHash(x.db, switchBlock) == switchHeader.Hash()
	// Header verification refuses a switch header that fails the pin too. This
	// check also covers a header that reached the database by another path.
	if err := utils.CheckSwitchBlockPin(x.switchPin, switchHeader); err != nil {
		return nil, fail(err, canonical)
	}
	_, _, masternodes, err := x.getExtraFields(switchHeader)
	if err != nil {
		return nil, fail(fmt.Errorf("reading masternodes from v2 switch header %d: %w", switchBlock, err), canonical)
	}
	if len(masternodes) == 0 {
		return nil, fail(fmt.Errorf("no masternodes at v2 switch block %d", switchBlock), canonical)
	}
	matches := func(snap *SnapshotV2) bool {
		return snap != nil && snap.Number == gapBlockNum && snap.Hash == gapBlockHash && slices.Equal(snap.NextEpochCandidates, masternodes)
	}
	if snap, ok := x.snapshots.Get(gapBlockHash); ok && matches(snap) {
		return snap, nil
	}
	stored, loadErr := loadSnapshot(x.db, gapBlockHash)
	if loadErr == nil && matches(stored) {
		x.snapshots.Add(stored.Hash, stored)
		return stored, nil
	}
	snap := NewSnapshot(gapBlockNum, gapBlockHash, masternodes)
	if !canonical {
		return snap, nil
	}
	// Probed before the write: a missing record is the normal first start.
	firstStart := loadErr != nil && snapshotNotStored(x.db, gapBlockHash)
	if err := StoreSnapshot(snap, x.db); err != nil {
		return nil, wrap(fmt.Errorf("storing bootstrap snapshot: %w", err), true)
	}
	x.snapshots.Add(snap.Hash, snap)
	ctx := []interface{}{"number", gapBlockNum, "hash", gapBlockHash, "switch", switchHeader.Hash(), "masternodes", len(masternodes)}
	switch {
	case loadErr == nil:
		log.Warn("[bootstrapSnapshot] stored bootstrap snapshot disagreed with the v2 switch header, rebuilt it", ctx...)
	case errors.Is(loadErr, errUnusableSnapshot):
		log.Warn("[bootstrapSnapshot] stored bootstrap snapshot is unusable, rebuilt it", append(ctx, "err", loadErr)...)
	case firstStart:
		log.Info("[bootstrapSnapshot] built bootstrap snapshot from the v2 switch header", ctx...)
	default:
		log.Warn("[bootstrapSnapshot] cannot read the stored bootstrap snapshot, rewrote it", append(ctx, "err", loadErr)...)
	}
	return snap, nil
}

// GapStateReader is a chain reader that can also open historical state and
// expose its database, which the startup repair needs to rebuild a snapshot
// from its gap block.
type GapStateReader interface {
	consensus.ChainReader
	ChainDb() ethdb.Database
	StateAt(root common.Hash) (*state.StateDB, error)
}

// ErrNoCandidates is returned by BuildSnapshotFromState when the gap block
// state yields no masternode candidates.
var ErrNoCandidates = errors.New("no masternode candidates in state")

// ErrMissingChainConfig is returned by BuildSnapshotFromState when statedb is
// nil or has no attached chain config.
var ErrMissingChainConfig = errors.New("missing chain config in state")

// BuildSnapshotFromState derives a gap block snapshot from the state committed
// at that block. The ordering must stay identical to the one
// core.BlockChain.UpdateM1At applies for the v1 era: a different equal-stake
// order yields a different masternode set. Callers such as
// Downloader.generateSnapshot must delegate here instead of reimplementing the
// derivation.
func BuildSnapshotFromState(statedb *state.StateDB, number uint64, hash common.Hash) (*SnapshotV2, error) {
	if statedb == nil || statedb.ChainConfig() == nil {
		return nil, ErrMissingChainConfig
	}
	var ms []utils.Masternode
	for _, candidate := range statedb.GetCandidates() {
		if candidate.IsZero() {
			continue
		}
		ms = append(ms, utils.Masternode{Address: candidate, Stake: statedb.GetCandidateCap(candidate)})
	}
	// GetCandidates and GetCandidateCap return zero values when the voting
	// contract storage cannot be read, memoizing the failure in StateDB.Error().
	// Persisting a snapshot derived from such reads would store an empty or
	// partial masternode set that permanently masks the hole, so surface the
	// read error instead.
	if err := statedb.Error(); err != nil {
		return nil, fmt.Errorf("reading masternode candidates from state: %w", err)
	}
	if len(ms) == 0 {
		// An empty set is not a usable snapshot, so it is never written.
		return nil, ErrNoCandidates
	}
	utils.SortMasternodesByStakeDesc(ms)
	// The set is consensus critical and the snapshot keeps only the addresses, so
	// record the members and their stakes here, where the ordered list still
	// exists: this is the only place that can tell which nodes made the set of a
	// gap block and with what stake.
	for i, m := range ms {
		log.Info("next-epoch masternode", "number", number, "hash", hash.Hex(), "i", i, "addr", m.Address, "stake", m.Stake)
	}

	candidates := make([]common.Address, len(ms))
	for i, m := range ms {
		candidates[i] = m.Address
	}
	return NewSnapshot(number, hash, candidates), nil
}

// repairGapCandidates returns the gap block numbers at or below head whose
// snapshot can still matter to the running chain. getSnapshot maps head to the
// gap block between Gap and Gap+Epoch blocks back, which is always one of these.
func (x *XDPoS_v2) repairGapCandidates(head uint64) []uint64 {
	epoch, gap := x.config.Epoch, x.config.Gap
	if epoch == 0 || gap == 0 || gap >= epoch {
		return nil
	}
	offset := epoch - gap
	if head < offset {
		return nil
	}
	latest := head - (head-offset)%epoch
	if latest < epoch {
		return []uint64{latest}
	}
	return []uint64{latest - epoch, latest}
}

// RepairGapSnapshots restores gap block snapshots missing from the database.
// The write path keeps a gap block and its snapshot in one batch, so a snapshot
// is missing here for data written before that, or for a gap block stored by a
// path that derived none. Meant to run once at startup. Failures are only
// logged: a node that is still syncing legitimately has no state to rebuild
// from.
func (x *XDPoS_v2) RepairGapSnapshots(chain GapStateReader) {
	head := chain.CurrentHeader()
	if head == nil {
		return
	}
	// Probe and store through the chain's own database rather than x.db, so a
	// mismatched engine database cannot cause silent wrong-database writes.
	db := chain.ChainDb()
	for _, gapNum := range x.repairGapCandidates(head.Number.Uint64()) {
		// The snapshot at V2 SwitchBlock-Gap is owned by bootstrapSnapshot, and gap
		// blocks below the switch belong to the v1 engine. Config validation
		// forces SwitchBlock to align with an epoch switch (SwitchBlock % Epoch
		// == 0), so <= never skips a v2 gap block.
		if gapNum <= x.config.V2.SwitchBlock.Uint64() {
			continue
		}
		gapHeader := chain.GetHeaderByNumber(gapNum)
		if gapHeader == nil {
			// gapNum is at or below the current head, so the canonical header must exist.
			log.Warn("[RepairGapSnapshots] missing canonical gap header", "number", gapNum, "head", head.Number)
			continue
		}
		gapHash := gapHeader.Hash()
		// A stored snapshot is kept unless it cannot be served (it does not decode
		// or carries no candidates): such a record would otherwise reject every
		// signature and epoch switch block it backs, forever. A read that fails
		// tells us nothing about the stored value, so it still skips the repair to
		// avoid overwriting a set that may have been persisted through a reorg.
		has, err := rawdb.HasXdposV2Snapshot(db, gapHash)
		if err != nil {
			log.Debug("[RepairGapSnapshots] cannot probe stored snapshot", "number", gapNum, "hash", gapHash, "err", err)
			continue
		}
		if has {
			_, lerr := loadSnapshot(db, gapHash)
			switch {
			case lerr == nil:
				continue
			case errors.Is(lerr, errUnusableSnapshot):
				log.Warn("[RepairGapSnapshots] stored snapshot is unusable, rebuilding", "number", gapNum, "hash", gapHash, "err", lerr)
			default:
				log.Debug("[RepairGapSnapshots] cannot read stored snapshot", "number", gapNum, "hash", gapHash, "err", lerr)
				continue
			}
		}
		statedb, err := chain.StateAt(gapHeader.Root)
		if err != nil {
			log.Warn("[RepairGapSnapshots] gap block state unavailable", "number", gapNum, "hash", gapHash, "root", gapHeader.Root, "err", err)
			continue
		}
		snap, err := BuildSnapshotFromState(statedb, gapNum, gapHash)
		if err != nil {
			log.Warn("[RepairGapSnapshots] cannot derive snapshot", "number", gapNum, "hash", gapHash, "err", err)
			continue
		}
		if err := StoreSnapshot(snap, db); err != nil {
			log.Warn("[RepairGapSnapshots] cannot store snapshot", "number", gapNum, "hash", gapHash, "err", err)
			continue
		}
		x.snapshots.Add(snap.Hash, snap)
		log.Warn("[RepairGapSnapshots] repaired snapshot", "number", gapNum, "hash", gapHash, "candidates", len(snap.NextEpochCandidates))
	}
}
