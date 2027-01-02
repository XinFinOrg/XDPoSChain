package engine_v2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/countdown"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/ethdb/leveldb"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
)

func TestGetMasterNodes(t *testing.T) {
	masterNodes := []common.Address{{0x4}, {0x3}, {0x2}, {0x1}}
	snap := NewSnapshot(1, common.Hash{}, masterNodes)

	for _, address := range masterNodes {
		if _, ok := snap.GetMappedCandidates()[address]; !ok {
			t.Error("should get master node from map", address.Hex(), snap.GetMappedCandidates())
			return
		}
	}
}

func TestStoreLoadSnapshot(t *testing.T) {
	snap := NewSnapshot(1, common.Hash{0x1}, []common.Address{{0x1}})
	dir := t.TempDir()
	db, err := leveldb.New(dir, 256, 0, "", false)
	if err != nil {
		panic(fmt.Sprintf("can't create temporary database: %v", err))
	}
	lddb := rawdb.NewDatabase(db)

	err = StoreSnapshot(snap, lddb)
	if err != nil {
		t.Error("store snapshot failed", err)
	}

	restoredSnapshot, err := loadSnapshot(lddb, snap.Hash)
	if err != nil || restoredSnapshot.Hash != snap.Hash {
		t.Error("load snapshot failed", err)
	}
}

// storeRawSnapshot persists a snapshot the way an older build could have left
// it, bypassing EncodeSnapshot: the write-side guard must not be able to hide
// the records these tests model.
func storeRawSnapshot(t *testing.T, db ethdb.Database, number uint64, hash common.Hash) {
	t.Helper()
	blob, err := json.Marshal(&SnapshotV2{Number: number, Hash: hash})
	if err != nil {
		t.Fatalf("marshal raw snapshot: %v", err)
	}
	if err := rawdb.WriteXdposV2Snapshot(db, hash, blob); err != nil {
		t.Fatalf("store raw snapshot: %v", err)
	}
}

// An empty persisted snapshot is what the fast-sync writer before 1ad18f63 could
// leave behind: it must not load back as a usable set.
func TestLoadSnapshotRejectsEmptyCandidates(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	hash := common.Hash{0x35}
	storeRawSnapshot(t, db, 1350, hash)

	if _, err := loadSnapshot(db, hash); !errors.Is(err, errUnusableSnapshot) {
		t.Fatalf("loadSnapshot() = %v, want %v", err, errUnusableSnapshot)
	}
}

func TestLoadSnapshotRejectsUndecodableRecord(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	hash := common.Hash{0x35}
	if err := rawdb.WriteXdposV2Snapshot(db, hash, []byte("not a snapshot")); err != nil {
		t.Fatalf("store undecodable snapshot: %v", err)
	}

	if _, err := loadSnapshot(db, hash); !errors.Is(err, errUnusableSnapshot) {
		t.Fatalf("loadSnapshot() = %v, want %v", err, errUnusableSnapshot)
	}
}

func TestEncodeSnapshotRejectsEmptyCandidates(t *testing.T) {
	snap := NewSnapshot(1, common.Hash{0x1}, nil)
	if _, err := EncodeSnapshot(snap); !errors.Is(err, errUnusableSnapshot) {
		t.Fatalf("EncodeSnapshot() = %v, want %v", err, errUnusableSnapshot)
	}
	if err := StoreSnapshot(snap, rawdb.NewMemoryDatabase()); !errors.Is(err, errUnusableSnapshot) {
		t.Fatalf("StoreSnapshot() = %v, want %v", err, errUnusableSnapshot)
	}
}

const (
	testRepairEpoch = uint64(900)
	testRepairGap   = uint64(450)
	// testRepairSwitchBlock is aligned to the epoch (SwitchBlock % Epoch == 0),
	// matching the alignment that production chain config validation enforces.
	testRepairSwitchBlock = uint64(900)
)

// newCandidateState returns a state holding the masternode voting contract
// storage that BuildSnapshotFromState reads, with candidates in the given order.
func newCandidateState(t *testing.T, candidates []common.Address, caps []*big.Int) *state.StateDB {
	t.Helper()
	statedb, err := state.NewWithChainConfig(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()), params.TestXDPoSMockChainConfig)
	if err != nil {
		t.Fatalf("create state: %v", err)
	}
	slotHash := common.BigToHash(new(big.Int).SetUint64(8)) // slotValidatorMapping["candidates"]
	statedb.SetState(common.MasternodeVotingSMCBinary, slotHash, common.BigToHash(new(big.Int).SetUint64(uint64(len(candidates)))))
	for i, candidate := range candidates {
		statedb.SetState(common.MasternodeVotingSMCBinary, state.GetLocDynamicArrAtElement(slotHash, uint64(i), 1), candidate.Hash())
		if candidate.IsZero() {
			continue
		}
		locCap := new(big.Int).Add(state.GetLocMappingAtKey(candidate.Hash(), 1), big.NewInt(1))
		statedb.SetState(common.MasternodeVotingSMCBinary, common.BigToHash(locCap), common.BigToHash(caps[i]))
	}
	return statedb
}

// repairTestChain is a minimal GapStateReader over a handful of headers.
type repairTestChain struct {
	headers    map[uint64]*types.Header
	head       *types.Header
	db         ethdb.Database
	stateErr   error
	stateCalls int
	statedb    *state.StateDB
}

func (c *repairTestChain) addHeader(header *types.Header) {
	if c.headers == nil {
		c.headers = make(map[uint64]*types.Header)
	}
	c.headers[header.Number.Uint64()] = header
	// A real chain's headers by number are its canonical ones, which the engine
	// reads back from the database when it decides whether to persist.
	if c.db != nil {
		rawdb.WriteCanonicalHash(c.db, header.Hash(), header.Number.Uint64())
	}
	if c.head == nil || header.Number.Uint64() > c.head.Number.Uint64() {
		c.head = header
	}
}

func (c *repairTestChain) Config() *params.ChainConfig  { return nil }
func (c *repairTestChain) ChainDb() ethdb.Database      { return c.db }
func (c *repairTestChain) CurrentHeader() *types.Header { return c.head }
func (c *repairTestChain) GetHeaderByNumber(number uint64) *types.Header {
	return c.headers[number]
}
func (c *repairTestChain) GetHeader(common.Hash, uint64) *types.Header { return nil }
func (c *repairTestChain) GetHeaderByHash(common.Hash) *types.Header   { return nil }
func (c *repairTestChain) GetBlock(common.Hash, uint64) *types.Block   { return nil }

func (c *repairTestChain) StateAt(common.Hash) (*state.StateDB, error) {
	c.stateCalls++
	if c.stateErr != nil {
		return nil, c.stateErr
	}
	return c.statedb, nil
}

// failingHasDB wraps a database and fails every Has probe, simulating an I/O
// error while checking whether a snapshot exists.
type failingHasDB struct {
	ethdb.Database
}

func (db *failingHasDB) Has([]byte) (bool, error) {
	return false, errors.New("simulated Has probe failure")
}

func newRepairEngine(db ethdb.Database) *XDPoS_v2 {
	return &XDPoS_v2{
		config: &params.XDPoSConfig{
			Epoch: testRepairEpoch,
			Gap:   testRepairGap,
			V2: &params.V2{
				SwitchBlock: new(big.Int).SetUint64(testRepairSwitchBlock),
			},
		},
		db:        db,
		snapshots: lru.NewCache[common.Hash, *SnapshotV2](utils.InMemorySnapshots),
	}
}

// newRepairFixture wires an engine and a chain whose head is at headNumber, with
// gap block headers present for every gap number at or below it.
func newRepairFixture(t *testing.T, headNumber uint64, candidates []common.Address, caps []*big.Int) (*XDPoS_v2, *repairTestChain, ethdb.Database) {
	t.Helper()
	db := rawdb.NewMemoryDatabase()
	x := newRepairEngine(db)
	chain := &repairTestChain{db: db, statedb: newCandidateState(t, candidates, caps)}
	for num := testRepairEpoch - testRepairGap; num <= headNumber; num += testRepairEpoch {
		chain.addHeader(&types.Header{Number: new(big.Int).SetUint64(num), Extra: []byte{byte(num), byte(num >> 8)}})
	}
	chain.addHeader(&types.Header{Number: new(big.Int).SetUint64(headNumber), Extra: []byte("head")})
	return x, chain, db
}

func gapHash(t *testing.T, chain *repairTestChain, number uint64) common.Hash {
	t.Helper()
	header := chain.GetHeaderByNumber(number)
	if header == nil {
		t.Fatalf("no header at %d", number)
	}
	return header.Hash()
}

func assertSnapshotStored(t *testing.T, db ethdb.Database, hash common.Hash, want []common.Address) {
	t.Helper()
	snap, err := loadSnapshot(db, hash)
	if err != nil {
		t.Fatalf("load snapshot: %v", err)
	}
	if len(snap.NextEpochCandidates) != len(want) {
		t.Fatalf("candidates = %v, want %v", snap.NextEpochCandidates, want)
	}
	for i, addr := range want {
		if snap.NextEpochCandidates[i] != addr {
			t.Fatalf("candidates = %v, want %v", snap.NextEpochCandidates, want)
		}
	}
}

// storedSnapshotBlob returns the bytes stored for a gap block hash, so a test can tell an
// overwritten record from a kept one without decoding it.
func storedSnapshotBlob(t *testing.T, db ethdb.KeyValueReader, hash common.Hash) []byte {
	t.Helper()
	blob, err := rawdb.ReadXdposV2Snapshot(db, hash)
	if err != nil {
		t.Fatalf("read stored snapshot: %v", err)
	}
	return blob
}

func TestBuildSnapshotFromStateSortsByStakeDescending(t *testing.T) {
	low, mid, high := common.Address{0x1}, common.Address{0x2}, common.Address{0x3}
	statedb := newCandidateState(t,
		[]common.Address{low, mid, high},
		[]*big.Int{big.NewInt(10), big.NewInt(20), big.NewInt(30)},
	)

	snap, err := BuildSnapshotFromState(statedb, 1350, common.Hash{0xaa})
	if err != nil {
		t.Fatalf("build snapshot: %v", err)
	}
	want := []common.Address{high, mid, low}
	for i, addr := range want {
		if snap.NextEpochCandidates[i] != addr {
			t.Fatalf("candidates = %v, want %v", snap.NextEpochCandidates, want)
		}
	}
	if snap.Number != 1350 || snap.Hash != (common.Hash{0xaa}) {
		t.Fatalf("snapshot = (%d, %s), want (1350, 0xaa..)", snap.Number, snap.Hash.Hex())
	}
}

// Equal stakes must keep the exact order xdc_sort produces, otherwise nodes
// derive different masternode sets from the same state. A failure here means
// the sort implementation drifted and the derivation no longer matches
// core.BlockChain.UpdateM1At.
func TestBuildSnapshotFromStateEqualStakeOrder(t *testing.T) {
	a, b, c := common.Address{0x1}, common.Address{0x2}, common.Address{0x3}
	statedb := newCandidateState(t,
		[]common.Address{a, b, c},
		[]*big.Int{big.NewInt(10), big.NewInt(10), big.NewInt(10)},
	)

	snap, err := BuildSnapshotFromState(statedb, 1350, common.Hash{0xaa})
	if err != nil {
		t.Fatalf("build snapshot: %v", err)
	}
	want := []common.Address{c, b, a}
	for i, addr := range want {
		if snap.NextEpochCandidates[i] != addr {
			t.Fatalf("candidates = %v, want %v", snap.NextEpochCandidates, want)
		}
	}
}

// The quicksort path of the vendored xdc_sort (more than 12 elements) yields a
// different equal-stake order than the insertion path pinned above; pin that
// artifact too, so a drift in the sort implementation is caught for large
// candidate sets as well.
func TestBuildSnapshotFromStateEqualStakeOrderLarge(t *testing.T) {
	const n = 15
	candidates := make([]common.Address, n)
	caps := make([]*big.Int, n)
	for i := range n {
		candidates[i] = common.Address{byte(i + 1)}
		caps[i] = big.NewInt(10)
	}
	statedb := newCandidateState(t, candidates, caps)

	snap, err := BuildSnapshotFromState(statedb, 1350, common.Hash{0xaa})
	if err != nil {
		t.Fatalf("build snapshot: %v", err)
	}
	want := []common.Address{
		{5}, {4}, {3}, {2}, {12}, {6}, {11}, {10}, {9}, {15}, {13}, {14}, {7}, {1}, {8},
	}
	if len(snap.NextEpochCandidates) != len(want) {
		t.Fatalf("candidates = %v, want %v", snap.NextEpochCandidates, want)
	}
	for i, addr := range want {
		if snap.NextEpochCandidates[i] != addr {
			t.Fatalf("candidates = %v, want %v", snap.NextEpochCandidates, want)
		}
	}
}

func TestBuildSnapshotFromStateSkipsZeroCandidates(t *testing.T) {
	real := common.Address{0x1}
	statedb := newCandidateState(t,
		[]common.Address{{}, real},
		[]*big.Int{big.NewInt(0), big.NewInt(10)},
	)

	snap, err := BuildSnapshotFromState(statedb, 1350, common.Hash{0xaa})
	if err != nil {
		t.Fatalf("build snapshot: %v", err)
	}
	if len(snap.NextEpochCandidates) != 1 || snap.NextEpochCandidates[0] != real {
		t.Fatalf("candidates = %v, want [%s]", snap.NextEpochCandidates, real.Hex())
	}
}

func TestBuildSnapshotFromStateRejectsEmptyCandidates(t *testing.T) {
	statedb := newCandidateState(t, nil, nil)

	if _, err := BuildSnapshotFromState(statedb, 1350, common.Hash{0xaa}); !errors.Is(err, ErrNoCandidates) {
		t.Fatalf("err = %v, want ErrNoCandidates", err)
	}
}

func TestBuildSnapshotFromStateRejectsNilChainConfig(t *testing.T) {
	if _, err := BuildSnapshotFromState(nil, 1350, common.Hash{0xaa}); !errors.Is(err, ErrMissingChainConfig) {
		t.Fatalf("nil statedb err = %v, want ErrMissingChainConfig", err)
	}
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("create state: %v", err)
	}
	if _, err := BuildSnapshotFromState(statedb, 1350, common.Hash{0xaa}); !errors.Is(err, ErrMissingChainConfig) {
		t.Fatalf("nil chainConfig err = %v, want ErrMissingChainConfig", err)
	}
}

// failingReadDB fails every read once armed, simulating a database whose trie
// nodes are unreadable (partially pruned or corrupt voting contract storage).
type failingReadDB struct {
	ethdb.Database
	fail atomic.Bool
}

func (db *failingReadDB) Get(key []byte) ([]byte, error) {
	if db.fail.Load() {
		return nil, errors.New("simulated trie read failure")
	}
	return db.Database.Get(key)
}

func (db *failingReadDB) Has(key []byte) (bool, error) {
	if db.fail.Load() {
		return false, errors.New("simulated trie read failure")
	}
	return db.Database.Has(key)
}

// TestBuildSnapshotFromStateReturnsStateReadError proves that a state whose
// voting contract storage cannot be read yields the recorded StateDB error
// instead of a candidate set that is empty (or worse, non-empty but partial):
// the partial one would be persisted as the masternode set of the gap block and
// permanently mask the hole.
func TestBuildSnapshotFromStateReturnsStateReadError(t *testing.T) {
	disk := rawdb.NewMemoryDatabase()
	statedb, err := state.NewWithChainConfig(types.EmptyRootHash, state.NewDatabase(disk), params.TestXDPoSMockChainConfig)
	if err != nil {
		t.Fatalf("create state: %v", err)
	}
	candidates := []common.Address{{0x4}, {0x3}}
	caps := []*big.Int{big.NewInt(5), big.NewInt(3)}
	slotHash := common.BigToHash(new(big.Int).SetUint64(8)) // slotValidatorMapping["candidates"]
	statedb.SetState(common.MasternodeVotingSMCBinary, slotHash, common.BigToHash(new(big.Int).SetUint64(uint64(len(candidates)))))
	for i, candidate := range candidates {
		statedb.SetState(common.MasternodeVotingSMCBinary, state.GetLocDynamicArrAtElement(slotHash, uint64(i), 1), candidate.Hash())
		locCap := new(big.Int).Add(state.GetLocMappingAtKey(candidate.Hash(), 1), big.NewInt(1))
		statedb.SetState(common.MasternodeVotingSMCBinary, common.BigToHash(locCap), common.BigToHash(caps[i]))
	}
	root, err := statedb.Commit(0, false)
	if err != nil {
		t.Fatalf("commit state: %v", err)
	}
	if err := statedb.Database().TrieDB().Commit(root, false); err != nil {
		t.Fatalf("persist state: %v", err)
	}

	// Reopen the committed state over a database whose reads will fail.
	db := &failingReadDB{Database: disk}
	statedb, err = state.NewWithChainConfig(root, state.NewDatabase(db), params.TestXDPoSMockChainConfig)
	if err != nil {
		t.Fatalf("reopen state: %v", err)
	}
	db.fail.Store(true)

	snap, err := BuildSnapshotFromState(statedb, 1350, common.Hash{0xaa})
	if err == nil {
		t.Fatal("err = nil, want the recorded state read error")
	}
	if errors.Is(err, ErrNoCandidates) {
		t.Fatalf("state read error was masked as empty candidates: %v", err)
	}
	if snap != nil {
		t.Fatalf("snapshot = %+v, want nil", snap)
	}
}

func TestRepairGapCandidates(t *testing.T) {
	x := newRepairEngine(rawdb.NewMemoryDatabase())
	// Gap block G=1350 backs heads in [1800, 2700); it must stay a candidate
	// across that whole span plus the margin on either side.
	tests := []struct {
		head uint64
		want []uint64
	}{
		{head: 0, want: nil},
		{head: 449, want: nil},
		{head: 450, want: []uint64{450}},
		{head: 1350, want: []uint64{450, 1350}},
		{head: 1799, want: []uint64{450, 1350}},
		{head: 1800, want: []uint64{450, 1350}},
		{head: 2250, want: []uint64{1350, 2250}},
		{head: 2699, want: []uint64{1350, 2250}},
		{head: 3150, want: []uint64{2250, 3150}},
	}
	for _, tt := range tests {
		got := x.repairGapCandidates(tt.head)
		if len(got) != len(tt.want) {
			t.Fatalf("head %d: got %v, want %v", tt.head, got, tt.want)
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Fatalf("head %d: got %v, want %v", tt.head, got, tt.want)
			}
		}
	}
}

// TestGetSnapshotRejectsUnsetEpoch pins the guard on the modulo branch: an unset
// epoch names no gap block, and the refusal is a plain error rather than a
// consensus sentinel core would read as a chain-data fault.
func TestGetSnapshotRejectsUnsetEpoch(t *testing.T) {
	x := newRepairEngine(rawdb.NewMemoryDatabase())
	x.config.Epoch = 0

	_, err := x.getSnapshot(&repairTestChain{}, 1350, false)
	if err == nil || !strings.Contains(err.Error(), "XDPoS.Epoch is unset") {
		t.Fatalf("getSnapshot() = %v, want an unset-epoch error", err)
	}
	if errors.Is(err, consensus.ErrMissingCanonicalGapHeader) || errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
		t.Fatalf("a config error must not be reported as a consensus sentinel: %v", err)
	}
}

// Invalid schedules must yield no candidates. In particular, with gap == 0 the
// offset math would target epoch-switch blocks, whose snapshots are owned by
// the epoch transition, not by this repair.
func TestRepairGapCandidatesInvalidSchedule(t *testing.T) {
	tests := []struct {
		name  string
		epoch uint64
		gap   uint64
		head  uint64
	}{
		{name: "zero epoch", epoch: 0, gap: 0, head: 1800},
		{name: "zero gap", epoch: 900, gap: 0, head: 1800},
		{name: "gap equals epoch", epoch: 900, gap: 900, head: 1800},
		{name: "gap exceeds epoch", epoch: 900, gap: 1200, head: 1800},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := newRepairEngine(rawdb.NewMemoryDatabase())
			x.config.Epoch = tt.epoch
			x.config.Gap = tt.gap
			if got := x.repairGapCandidates(tt.head); got != nil {
				t.Fatalf("repairGapCandidates(%d) = %v, want nil", tt.head, got)
			}
		})
	}
}

func TestRepairGapSnapshotsHeadIsGapBlock(t *testing.T) {
	candidate := common.Address{0x1}
	x, chain, db := newRepairFixture(t, 1350, []common.Address{candidate}, []*big.Int{big.NewInt(10)})

	x.RepairGapSnapshots(chain)

	assertSnapshotStored(t, db, gapHash(t, chain, 1350), []common.Address{candidate})
}

// A node that kept importing past the gap block and only restarted later must
// still have its missing snapshot repaired.
func TestRepairGapSnapshotsHeadPastGapBlock(t *testing.T) {
	candidate := common.Address{0x1}
	x, chain, db := newRepairFixture(t, 1799, []common.Address{candidate}, []*big.Int{big.NewInt(10)})

	x.RepairGapSnapshots(chain)

	assertSnapshotStored(t, db, gapHash(t, chain, 1350), []common.Address{candidate})
}

func TestRepairGapSnapshotsChecksBothCandidates(t *testing.T) {
	candidate := common.Address{0x1}
	x, chain, db := newRepairFixture(t, 2400, []common.Address{candidate}, []*big.Int{big.NewInt(10)})

	x.RepairGapSnapshots(chain)

	for _, gapNum := range []uint64{1350, 2250} {
		assertSnapshotStored(t, db, gapHash(t, chain, gapNum), []common.Address{candidate})
	}
}

// A stored snapshot may come from the reorg path and disagree with the state
// derived one, so it must never be overwritten.
func TestRepairGapSnapshotsKeepsStoredSnapshot(t *testing.T) {
	stored := common.Address{0x9}
	x, chain, db := newRepairFixture(t, 1350, []common.Address{{0x1}}, []*big.Int{big.NewInt(10)})
	if err := StoreSnapshot(NewSnapshot(1350, gapHash(t, chain, 1350), []common.Address{stored}), db); err != nil {
		t.Fatalf("store snapshot: %v", err)
	}

	x.RepairGapSnapshots(chain)

	assertSnapshotStored(t, db, gapHash(t, chain, 1350), []common.Address{stored})
	if chain.stateCalls != 0 {
		t.Fatalf("stateCalls = %d, want 0", chain.stateCalls)
	}
}

func TestRepairGapSnapshotsSkipsMissingState(t *testing.T) {
	x, chain, db := newRepairFixture(t, 1350, []common.Address{{0x1}}, []*big.Int{big.NewInt(10)})
	chain.stateErr = errors.New("missing trie node")

	x.RepairGapSnapshots(chain)

	if _, err := loadSnapshot(db, gapHash(t, chain, 1350)); err == nil {
		t.Fatal("snapshot was stored despite unavailable state")
	}
}

func TestRepairGapSnapshotsSkipsSwitchBlockGap(t *testing.T) {
	x, chain, db := newRepairFixture(t, 450, []common.Address{{0x1}}, []*big.Int{big.NewInt(10)})

	x.RepairGapSnapshots(chain)

	if _, err := loadSnapshot(db, gapHash(t, chain, 450)); err == nil {
		t.Fatal("snapshot at V2 switch block gap should be left to initial()")
	}
	if chain.stateCalls != 0 {
		t.Fatalf("stateCalls = %d, want 0", chain.stateCalls)
	}
}

func TestRepairGapSnapshotsBeforeFirstGap(t *testing.T) {
	x := newRepairEngine(rawdb.NewMemoryDatabase())
	chain := &repairTestChain{}
	chain.addHeader(&types.Header{Number: big.NewInt(100)})

	x.RepairGapSnapshots(chain)

	if chain.stateCalls != 0 {
		t.Fatalf("stateCalls = %d, want 0", chain.stateCalls)
	}
}

// Initial runs the repair through the GapStateReader assertion, without
// requiring a fully initialized engine or a decodable v2 header.
func TestInitialRunsRepair(t *testing.T) {
	candidate := common.Address{0x1}
	x, chain, db := newRepairFixture(t, 1350, []common.Address{candidate}, []*big.Int{big.NewInt(10)})
	// Pretend the engine is already initialized so initial() returns early
	// instead of decoding a real v2 header.
	x.highestQuorumCert = &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{Hash: common.Hash{0x1}}}

	if err := x.Initial(chain, chain.head); err != nil {
		t.Fatalf("Initial() = %v, want nil", err)
	}
	assertSnapshotStored(t, db, gapHash(t, chain, 1350), []common.Address{candidate})
}

// Initial must skip the repair for chain readers that cannot open historical
// state; only *core.BlockChain implements GapStateReader.
func TestInitialSkipsRepairWithoutStateReader(t *testing.T) {
	x, chain, _ := newRepairFixture(t, 1350, []common.Address{{0x1}}, []*big.Int{big.NewInt(10)})
	x.highestQuorumCert = &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{Hash: common.Hash{0x1}}}
	plain := struct{ consensus.ChainReader }{chain}

	if err := x.Initial(plain, chain.head); err != nil {
		t.Fatalf("Initial() = %v, want nil", err)
	}
	if chain.stateCalls != 0 {
		t.Fatalf("stateCalls = %d, want 0", chain.stateCalls)
	}
}

// A Has probe that cannot determine whether a snapshot exists must skip the
// repair: an I/O error must never overwrite a masternode set persisted through
// a reorg.
func TestRepairGapSnapshotsSkipsHasProbeError(t *testing.T) {
	x, chain, db := newRepairFixture(t, 1350, []common.Address{{0x1}}, []*big.Int{big.NewInt(10)})
	chain.db = &failingHasDB{Database: db}

	x.RepairGapSnapshots(chain)

	if _, err := loadSnapshot(db, gapHash(t, chain, 1350)); err == nil {
		t.Fatal("snapshot was stored despite a failed Has probe")
	}
	if chain.stateCalls != 0 {
		t.Fatalf("stateCalls = %d, want 0", chain.stateCalls)
	}
}

// An empty derived snapshot must not be stored: a record without candidates
// cannot be served.
func TestRepairGapSnapshotsSkipsEmptyCandidates(t *testing.T) {
	x, chain, db := newRepairFixture(t, 1350, nil, nil)

	x.RepairGapSnapshots(chain)

	if has, err := rawdb.HasXdposV2Snapshot(db, gapHash(t, chain, 1350)); err != nil || has {
		t.Fatalf("snapshot was stored despite no candidates in state (err %v)", err)
	}
	if chain.stateCalls != 1 {
		t.Fatalf("stateCalls = %d, want 1", chain.stateCalls)
	}
}

// A record written by an older build must be rebuilt, not kept forever: it is
// the set every vote, timeout and epoch switch block it backs verifies against.
func TestRepairGapSnapshotsRebuildsEmptySnapshot(t *testing.T) {
	candidate := common.Address{0x1}
	x, chain, db := newRepairFixture(t, 1350, []common.Address{candidate}, []*big.Int{big.NewInt(10)})
	storeRawSnapshot(t, db, 1350, gapHash(t, chain, 1350))

	x.RepairGapSnapshots(chain)

	assertSnapshotStored(t, db, gapHash(t, chain, 1350), []common.Address{candidate})
	if chain.stateCalls != 1 {
		t.Fatalf("stateCalls = %d, want 1", chain.stateCalls)
	}
}

func TestRepairGapSnapshotsRebuildsUndecodableSnapshot(t *testing.T) {
	candidate := common.Address{0x1}
	x, chain, db := newRepairFixture(t, 1350, []common.Address{candidate}, []*big.Int{big.NewInt(10)})
	if err := rawdb.WriteXdposV2Snapshot(db, gapHash(t, chain, 1350), []byte("not a snapshot")); err != nil {
		t.Fatalf("store undecodable snapshot: %v", err)
	}

	x.RepairGapSnapshots(chain)

	assertSnapshotStored(t, db, gapHash(t, chain, 1350), []common.Address{candidate})
	if chain.stateCalls != 1 {
		t.Fatalf("stateCalls = %d, want 1", chain.stateCalls)
	}
}

// A record the database refuses to read may still be good, so it is never
// overwritten: the fixture stores a good set and compares the stored bytes.
func TestRepairGapSnapshotsSkipsUnreadableStoredSnapshot(t *testing.T) {
	stored := common.Address{0x9}
	x, chain, db := newRepairFixture(t, 1350, []common.Address{{0x1}}, []*big.Int{big.NewInt(10)})
	if err := StoreSnapshot(NewSnapshot(1350, gapHash(t, chain, 1350), []common.Address{stored}), db); err != nil {
		t.Fatalf("store snapshot: %v", err)
	}
	before := storedSnapshotBlob(t, db, gapHash(t, chain, 1350))
	chain.db = &refusingSnapshotDB{Database: db}

	x.RepairGapSnapshots(chain)

	if chain.stateCalls != 0 {
		t.Fatalf("stateCalls = %d, want 0", chain.stateCalls)
	}
	if after := storedSnapshotBlob(t, db, gapHash(t, chain, 1350)); !bytes.Equal(before, after) {
		t.Fatalf("the unreadable record was overwritten: %s", after)
	}
	assertSnapshotStored(t, db, gapHash(t, chain, 1350), []common.Address{stored})
}

// gapSnapshotReadFailure is what the database of the refused-read case answers with, named so a
// test can tell that the sentinel keeps the storage error as its cause.
var gapSnapshotReadFailure = errors.New("simulated gap snapshot read failure")

// refusingSnapshotDB refuses every read, so a test can model a database that cannot answer for a
// stored snapshot at all.
type refusingSnapshotDB struct {
	ethdb.Database
}

func (db *refusingSnapshotDB) Get([]byte) ([]byte, error) {
	return nil, gapSnapshotReadFailure
}

// TestGetSnapshotReportsAnUnavailableSnapshot pins how the snapshot walk reports a gap block
// whose set cannot be obtained. The gap block is resolved by canonical number, so it is this
// node's own block: a number it cannot resolve at all, an entry that is not stored, a read the
// database refused and a blob that does not decode all have to reach the caller as a sentinel
// core classifies as local, rather than as a bare storage error it would read as the fault of the
// batch under verification.
//
// The in-memory cache is empty in every case, which is the state the startup repair exists for: a
// set written before a gap block and its snapshot shared a batch, or one no path derived.
func TestGetSnapshotReportsAnUnavailableSnapshot(t *testing.T) {
	// Under the fixture schedule (epoch 900, gap 450) the snapshot walk resolves 1350 to the gap
	// block 450.
	const number = uint64(1350)

	// newChain returns a chain that holds a canonical header for the gap block, unless told
	// otherwise.
	newChain := func(withGapHeader bool) *repairTestChain {
		chain := &repairTestChain{}
		if withGapHeader {
			chain.addHeader(&types.Header{Number: new(big.Int).SetUint64(testRepairGap), Extra: []byte("gap")})
		}
		return chain
	}

	t.Run("the gap number has no canonical header", func(t *testing.T) {
		x := newRepairEngine(rawdb.NewMemoryDatabase())

		_, err := x.getSnapshot(newChain(false), number, false)
		if !errors.Is(err, consensus.ErrMissingCanonicalGapHeader) {
			t.Fatalf("getSnapshot() = %v, want %v", err, consensus.ErrMissingCanonicalGapHeader)
		}
	})

	t.Run("no snapshot is stored for the gap block", func(t *testing.T) {
		x := newRepairEngine(rawdb.NewMemoryDatabase())

		_, err := x.getSnapshot(newChain(true), number, false)
		if !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
			t.Fatalf("getSnapshot() = %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
		}
		if errors.Is(err, consensus.ErrMissingCanonicalGapHeader) {
			t.Fatal("a gap block whose set is missing must not be reported as a missing canonical header")
		}
	})

	t.Run("the stored snapshot cannot be read", func(t *testing.T) {
		x := newRepairEngine(&refusingSnapshotDB{Database: rawdb.NewMemoryDatabase()})

		_, err := x.getSnapshot(newChain(true), number, false)
		if !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
			t.Fatalf("getSnapshot() = %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
		}
		// The sentinel names the condition, the storage error stays the cause.
		if !errors.Is(err, gapSnapshotReadFailure) {
			t.Fatalf("getSnapshot() = %v, want the read failure kept as its cause", err)
		}
	})

	t.Run("the stored snapshot does not decode", func(t *testing.T) {
		db := rawdb.NewMemoryDatabase()
		x := newRepairEngine(db)
		chain := newChain(true)
		rawdb.WriteXdposV2Snapshot(db, chain.GetHeaderByNumber(testRepairGap).Hash(), []byte("not a snapshot"))

		_, err := x.getSnapshot(chain, number, false)
		if !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
			t.Fatalf("getSnapshot() = %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
		}
	})

	t.Run("the stored snapshot has no candidates", func(t *testing.T) {
		db := rawdb.NewMemoryDatabase()
		x := newRepairEngine(db)
		chain := newChain(true)
		storeRawSnapshot(t, db, testRepairGap, chain.GetHeaderByNumber(testRepairGap).Hash())

		_, err := x.getSnapshot(chain, number, false)
		if !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
			t.Fatalf("getSnapshot() = %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
		}
		if !errors.Is(err, errUnusableSnapshot) {
			t.Fatalf("getSnapshot() = %v, want the empty record kept as its cause", err)
		}
	})
}

// bootstrapExtra lays out a V2 switch block Extra the way puppeth writes the
// genesis one: vanity, the masternode addresses, then the seal.
func bootstrapExtra(addrs []common.Address) []byte {
	extra := make([]byte, utils.ExtraVanity+len(addrs)*common.AddressLength+utils.ExtraSeal)
	for i, addr := range addrs {
		copy(extra[utils.ExtraVanity+i*common.AddressLength:], addr[:])
	}
	return extra
}

// newBootstrapEngine is newRepairEngine with the V2 switch at block 0, the
// layout a freshly generated private network genesis has.
func newBootstrapEngine(db ethdb.Database) *XDPoS_v2 {
	x := newRepairEngine(db)
	x.config.V2.SwitchBlock = big.NewInt(0)
	return x
}

// On a fresh chain the bft goroutine can verify a vote for block 1 before
// initial() has stored the gap 0 snapshot. getSnapshot must rebuild it from the
// V2 switch header rather than returning not-found: dropping those votes means
// no QC ever forms for block 1 and the chain stalls at height 1 forever.
func TestGetSnapshotRebuildsBootstrapSnapshot(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	x := newBootstrapEngine(db)
	masternodes := []common.Address{{0x1}, {0x2}, {0x3}}
	chain := &repairTestChain{db: db}
	chain.addHeader(&types.Header{Number: big.NewInt(0), Extra: bootstrapExtra(masternodes)})

	snap, err := x.getSnapshot(chain, 0, true)
	if err != nil {
		t.Fatalf("getSnapshot() = %v, want a rebuilt snapshot", err)
	}
	if len(snap.NextEpochCandidates) != len(masternodes) {
		t.Fatalf("candidates = %v, want %v", snap.NextEpochCandidates, masternodes)
	}
	// It must also be persisted, so the next lookup is a plain hit.
	assertSnapshotStored(t, db, gapHash(t, chain, 0), masternodes)
}

// A switch block that is not epoch-aligned must still resolve to the same gap
// block initial() stored, because both go through GapBlockNumber.
func TestGetSnapshotRebuildsBootstrapSnapshotUnalignedSwitch(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	x := newRepairEngine(db)
	switchBlock := testRepairEpoch + testRepairEpoch/2
	x.config.V2.SwitchBlock = new(big.Int).SetUint64(switchBlock)
	x.highestQuorumCert = &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{}}
	// Initial() completes the startup wiring initial() expects: a current V2
	// config and the countdown timer it kicks off at the switch block.
	x.config.V2.CurrentConfig = &params.V2Config{
		MinePeriod:       5,
		TimeoutPeriod:    10,
		ExpTimeoutConfig: params.ExpTimeoutConfig{Base: 2, MaxExponent: 4},
	}
	x.minePeriodCh = make(chan int, 1)
	x.timeoutWorker, _ = countdown.NewExpCountDown(10*time.Second, 2, 4)
	x.timeoutWorker.OnTimeoutFn = func(time.Time, interface{}) error { return nil }
	defer x.timeoutWorker.StopTimer()
	gapMasternodes := []common.Address{{0x1}}
	switchMasternodes := []common.Address{{0x2}, {0x3}, {0x4}}
	chain := &repairTestChain{db: db}
	switchGap, ok := x.config.GapBlockNumber(switchBlock)
	if !ok {
		t.Fatal("the schedule designates no gap block")
	}
	chain.addHeader(&types.Header{Number: new(big.Int).SetUint64(switchGap), Extra: bootstrapExtra(gapMasternodes)})
	// The height the switch-aligned formula would name instead: without this
	// header a regression panics in initial() rather than failing an assertion.
	chain.addHeader(&types.Header{Number: new(big.Int).SetUint64(switchBlock - testRepairGap)})
	switchHeader := &types.Header{Number: new(big.Int).SetUint64(switchBlock), Extra: bootstrapExtra(switchMasternodes)}
	chain.addHeader(switchHeader)

	// initial() is the storing side: it names the same height in the QC it builds
	// and in the snapshot it persists.
	if err := x.Initial(chain, switchHeader); err != nil {
		t.Fatalf("Initial() = %v", err)
	}
	if got := x.highestQuorumCert.GapNumber; got != switchGap {
		t.Fatalf("initial() GapNumber = %d, want %d", got, switchGap)
	}
	if has, err := rawdb.HasXdposV2Snapshot(db, gapHash(t, chain, switchGap)); err != nil || !has {
		t.Fatalf("initial() stored no bootstrap snapshot at %d (err %v)", switchGap, err)
	}

	// A second engine on an empty database has to rebuild that snapshot at the
	// height the header sits, which is the same height initial() stored.
	rebuild := newRepairEngine(rawdb.NewMemoryDatabase())
	rebuild.config.V2.SwitchBlock = new(big.Int).SetUint64(switchBlock)
	snap, err := rebuild.getSnapshot(chain, switchGap, true)
	if err != nil {
		t.Fatalf("getSnapshot() = %v, want a rebuilt snapshot", err)
	}
	if len(snap.NextEpochCandidates) != len(switchMasternodes) {
		t.Fatalf("candidates = %v, want %v", snap.NextEpochCandidates, switchMasternodes)
	}
	for i, want := range switchMasternodes {
		if snap.NextEpochCandidates[i] != want {
			t.Fatalf("candidates = %v, want %v", snap.NextEpochCandidates, switchMasternodes)
		}
	}
}

// An empty bootstrap snapshot left by an older build must be rebuilt by the same
// startup step that would have written it.
func TestInitialRebuildsEmptyBootstrapSnapshot(t *testing.T) {
	logs := captureLogs(t)
	db := rawdb.NewMemoryDatabase()
	x := newRepairEngine(db)
	switchBlock := testRepairEpoch + testRepairEpoch/2
	x.config.V2.SwitchBlock = new(big.Int).SetUint64(switchBlock)
	x.highestQuorumCert = &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{}}
	x.config.V2.CurrentConfig = &params.V2Config{
		MinePeriod:       5,
		TimeoutPeriod:    10,
		ExpTimeoutConfig: params.ExpTimeoutConfig{Base: 2, MaxExponent: 4},
	}
	x.minePeriodCh = make(chan int, 1)
	timeoutWorker, err := countdown.NewExpCountDown(10*time.Second, 2, 4)
	if err != nil {
		t.Fatalf("new countdown: %v", err)
	}
	x.timeoutWorker = timeoutWorker
	x.timeoutWorker.OnTimeoutFn = func(time.Time, interface{}) error { return nil }
	defer x.timeoutWorker.StopTimer()
	switchMasternodes := []common.Address{{0x2}, {0x3}, {0x4}}
	chain := &repairTestChain{db: db}
	switchGap, ok := x.config.GapBlockNumber(switchBlock)
	if !ok {
		t.Fatal("the schedule designates no gap block")
	}
	chain.addHeader(&types.Header{Number: new(big.Int).SetUint64(switchGap)})
	switchHeader := &types.Header{Number: new(big.Int).SetUint64(switchBlock), Extra: bootstrapExtra(switchMasternodes)}
	chain.addHeader(switchHeader)
	storeRawSnapshot(t, db, switchGap, gapHash(t, chain, switchGap))

	if err := x.Initial(chain, switchHeader); err != nil {
		t.Fatalf("Initial() = %v", err)
	}

	if !logs.contains("stored bootstrap snapshot is unusable, rebuilt it") {
		t.Fatal("an unusable bootstrap snapshot was not reported")
	}
	assertSnapshotStored(t, db, gapHash(t, chain, switchGap), switchMasternodes)
}

// TestInitialBootstrapFailureIsLocalAndRetryable covers a stored v2 switch
// header that fails the pin when initial() first runs. The failure is local,
// so the incoming block is not blamed, and it leaves no initialization state
// behind: once the pinned header is in place, initial() runs in full, sending
// the mine period and building the bootstrap snapshot.
func TestInitialBootstrapFailureIsLocalAndRetryable(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	x := newRepairEngine(db)
	x.highestQuorumCert = &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{}}
	x.config.V2.CurrentConfig = &params.V2Config{
		MinePeriod:       5,
		TimeoutPeriod:    10,
		ExpTimeoutConfig: params.ExpTimeoutConfig{Base: 2, MaxExponent: 4},
	}
	x.minePeriodCh = make(chan int, 1)
	timeoutWorker, err := countdown.NewExpCountDown(10*time.Second, 2, 4)
	if err != nil {
		t.Fatalf("new countdown: %v", err)
	}
	x.timeoutWorker = timeoutWorker
	x.timeoutWorker.OnTimeoutFn = func(time.Time, interface{}) error { return nil }
	defer x.timeoutWorker.StopTimer()

	gap := &types.Header{Number: new(big.Int).SetUint64(testRepairGap), Extra: []byte("gap")}
	honestNodes := []common.Address{{0x2}, {0x3}, {0x4}}
	honestSwitch := &types.Header{Number: new(big.Int).SetUint64(testRepairSwitchBlock), Extra: bootstrapExtra(honestNodes)}
	x.switchPin = &params.V2SwitchBlockPin{Number: testRepairSwitchBlock, Hash: honestSwitch.Hash()}

	forged := &repairTestChain{db: db}
	forged.addHeader(gap)
	forgedSwitch := &types.Header{Number: new(big.Int).SetUint64(testRepairSwitchBlock), Extra: bootstrapExtra([]common.Address{{0xbb}})}
	forged.addHeader(forgedSwitch)
	err = x.initial(forged, forgedSwitch)
	if !errors.Is(err, utils.ErrV2SwitchBlockMismatch) || !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
		t.Fatalf("initial() on a switch header that fails the pin = %v, want %v wrapped in %v", err, utils.ErrV2SwitchBlockMismatch, consensus.ErrGapSnapshotUnavailable)
	}
	if hash := x.highestQuorumCert.ProposedBlockInfo.Hash; hash != (common.Hash{}) {
		t.Fatalf("highestQuorumCert set to %x by a failed initial()", hash)
	}
	if x.isInitilised {
		t.Fatal("a failed initial() marked the engine initialised")
	}

	honest := &repairTestChain{db: db}
	honest.addHeader(gap)
	honest.addHeader(honestSwitch)
	if err := x.initial(honest, honestSwitch); err != nil {
		t.Fatalf("initial() on the pinned switch header = %v", err)
	}
	if !x.isInitilised || x.highestQuorumCert.ProposedBlockInfo.Hash != honestSwitch.Hash() {
		t.Fatalf("initialised = %v, highest QC = %x; want true, %x", x.isInitilised, x.highestQuorumCert.ProposedBlockInfo.Hash, honestSwitch.Hash())
	}
	select {
	case period := <-x.minePeriodCh:
		if period != 5 {
			t.Fatalf("mine period = %d, want 5", period)
		}
	case <-time.After(time.Second):
		t.Fatal("the retried initial() did not send the mine period")
	}
	assertSnapshotStored(t, db, gap.Hash(), honestNodes)
}

// Only the bootstrap snapshot is rebuilt. A hole at any other gap block
// stays an error, so a genuinely missing masternode set is never masked.
func TestGetSnapshotDoesNotRebuildOtherGaps(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	x := newBootstrapEngine(db)
	chain := &repairTestChain{db: db}
	chain.addHeader(&types.Header{Number: big.NewInt(0), Extra: bootstrapExtra([]common.Address{{0x1}})})
	chain.addHeader(&types.Header{Number: new(big.Int).SetUint64(testRepairEpoch), Extra: bootstrapExtra([]common.Address{{0x2}})})

	if _, err := x.getSnapshot(chain, testRepairEpoch, true); err == nil {
		t.Fatal("getSnapshot() = nil, want an error for a non-bootstrap gap block")
	}
}

// A switch header carrying no masternodes must not produce an empty snapshot: a record
// without candidates cannot be served.
func TestGetSnapshotRebuildRejectsEmptyMasternodes(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	x := newBootstrapEngine(db)
	chain := &repairTestChain{db: db}
	chain.addHeader(&types.Header{Number: big.NewInt(0), Extra: bootstrapExtra(nil)})

	if _, err := x.getSnapshot(chain, 0, true); err == nil {
		t.Fatal("getSnapshot() = nil, want an error when the switch header has no masternodes")
	}
	if has, err := rawdb.HasXdposV2Snapshot(db, gapHash(t, chain, 0)); err != nil || has {
		t.Fatalf("an empty snapshot was stored (err %v)", err)
	}
}

// logCapture records the messages of the root logger so a test can tell which branches
// reported a condition.
type logCapture struct {
	mu   sync.Mutex
	msgs []string
}

func (c *logCapture) Enabled(context.Context, slog.Level) bool { return true }

func (c *logCapture) Handle(_ context.Context, r slog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.msgs = append(c.msgs, r.Message)
	return nil
}

func (c *logCapture) WithAttrs([]slog.Attr) slog.Handler { return c }

func (c *logCapture) WithGroup(string) slog.Handler { return c }

func (c *logCapture) contains(sub string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, msg := range c.msgs {
		if strings.Contains(msg, sub) {
			return true
		}
	}
	return false
}

func (c *logCapture) messages() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.msgs...)
}

func captureLogs(t *testing.T) *logCapture {
	t.Helper()
	prev := log.Root()
	c := &logCapture{}
	log.SetDefault(log.NewLogger(c))
	t.Cleanup(func() { log.SetDefault(prev) })
	return c
}

// snapshotReadRefusingDB refuses to read the snapshot stored under hash, and
// serves every other key.
type snapshotReadRefusingDB struct {
	ethdb.Database
	hash common.Hash
}

func (db *snapshotReadRefusingDB) Get(key []byte) ([]byte, error) {
	if bytes.HasSuffix(key, db.hash.Bytes()) {
		return nil, gapSnapshotReadFailure
	}
	return db.Database.Get(key)
}

// TestBootstrapSnapshotReportsStoredRecord checks what is logged when the
// bootstrap snapshot is written. A missing record is the normal first start,
// not a database that refused a read: reporting it as unreadable would send
// operators after a database that is fine. A switch header still under
// verification writes nothing, so it reports nothing either.
func TestBootstrapSnapshotReportsStoredRecord(t *testing.T) {
	gap := &types.Header{Number: new(big.Int).SetUint64(testRepairGap), Extra: []byte("gap")}
	switchHeader := &types.Header{Number: new(big.Int).SetUint64(testRepairSwitchBlock), Extra: bootstrapExtra([]common.Address{{0x2}})}
	const unusable, unreadable = "stored bootstrap snapshot is unusable", "cannot read the stored bootstrap snapshot"

	for _, tt := range []struct {
		name      string
		prepare   func(t *testing.T, db ethdb.Database) ethdb.Database
		canonical bool
		want      string
		notWant   []string
	}{
		{
			name:      "a missing record is not reported as a fault",
			prepare:   func(t *testing.T, db ethdb.Database) ethdb.Database { return db },
			canonical: true,
			want:      "built bootstrap snapshot from the v2 switch header",
			notWant:   []string{unusable, unreadable},
		},
		{
			name: "an unusable record is reported",
			prepare: func(t *testing.T, db ethdb.Database) ethdb.Database {
				storeRawSnapshot(t, db, testRepairGap, gap.Hash())
				return db
			},
			canonical: true,
			want:      unusable + ", rebuilt it",
		},
		{
			name: "a read failure is reported",
			prepare: func(t *testing.T, db ethdb.Database) ethdb.Database {
				if err := StoreSnapshot(NewSnapshot(testRepairGap, gap.Hash(), []common.Address{{0x1}}), db); err != nil {
					t.Fatalf("store snapshot: %v", err)
				}
				return &snapshotReadRefusingDB{Database: db, hash: gap.Hash()}
			},
			canonical: true,
			want:      unreadable + ", rewrote it",
		},
		{
			name: "a batch switch header reports nothing",
			prepare: func(t *testing.T, db ethdb.Database) ethdb.Database {
				storeRawSnapshot(t, db, testRepairGap, gap.Hash())
				return db
			},
			notWant: []string{unusable, unreadable, "built bootstrap snapshot", "rebuilt it"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			db := tt.prepare(t, rawdb.NewMemoryDatabase())
			x := newRepairEngine(db)
			chain := &repairTestChain{}
			if tt.canonical {
				chain.db = db
			}
			chain.addHeader(gap)
			chain.addHeader(switchHeader)
			logs := captureLogs(t)

			if _, err := x.getSnapshot(chain, testRepairGap, true); err != nil {
				t.Fatalf("getSnapshot() = %v", err)
			}
			if tt.want != "" && !logs.contains(tt.want) {
				t.Errorf("%q was not logged: %v", tt.want, logs.messages())
			}
			for _, msg := range tt.notWant {
				if logs.contains(msg) {
					t.Errorf("%q was logged: %v", msg, logs.messages())
				}
			}
		})
	}
}

// TestBootstrapSnapshotFollowsSwitchHeader covers a fast sync whose peer served a
// forged v2 switch header above an honest gap block. The bootstrap snapshot is
// stored under the gap hash, which the forgery leaves unchanged, so once the
// forged branch is rejected and an honest peer's switch header becomes canonical,
// the snapshot built from the forgery must not be served again: it would reject
// the honest first v2 epoch switch.
func TestBootstrapSnapshotFollowsSwitchHeader(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	x := newRepairEngine(db)
	gap := &types.Header{Number: new(big.Int).SetUint64(testRepairGap), Extra: []byte("gap")}
	forgedNodes := []common.Address{{0xbb}}
	honestNodes := []common.Address{{0x2}, {0x3}, {0x4}}

	// The forged branch's headers were stored as canonical, and the engine cached
	// and stored the bootstrap snapshot built from its switch header.
	forged := &repairTestChain{db: db}
	forged.addHeader(gap)
	forged.addHeader(&types.Header{Number: new(big.Int).SetUint64(testRepairSwitchBlock), Extra: bootstrapExtra(forgedNodes)})
	snap, err := x.getSnapshot(forged, testRepairGap, true)
	if err != nil {
		t.Fatalf("getSnapshot() on the forged branch = %v", err)
	}
	if !slices.Equal(snap.NextEpochCandidates, forgedNodes) {
		t.Fatalf("candidates = %v, want %v", snap.NextEpochCandidates, forgedNodes)
	}
	assertSnapshotStored(t, db, gap.Hash(), forgedNodes)

	// The branch is rejected and the honest switch header replaces it.
	honest := &repairTestChain{db: db}
	honest.addHeader(gap)
	honest.addHeader(&types.Header{Number: new(big.Int).SetUint64(testRepairSwitchBlock), Extra: bootstrapExtra(honestNodes)})
	snap, err = x.getSnapshot(honest, testRepairGap, true)
	if err != nil {
		t.Fatalf("getSnapshot() on the honest branch = %v", err)
	}
	if !slices.Equal(snap.NextEpochCandidates, honestNodes) {
		t.Fatalf("candidates after the honest switch header = %v, want %v", snap.NextEpochCandidates, honestNodes)
	}
	assertSnapshotStored(t, db, gap.Hash(), honestNodes)
	if cached, ok := x.snapshots.Get(gap.Hash()); !ok || !slices.Equal(cached.NextEpochCandidates, honestNodes) {
		t.Fatalf("cached snapshot = %v, want %v", cached, honestNodes)
	}
}

// TestBootstrapSnapshotNotPersistedFromBatchHeader checks that a switch header
// still under verification cannot replace the stored bootstrap snapshot. The
// reader VerifyHeaders passes returns the batch's own headers by number, so the
// snapshot built from a batch header serves that check alone.
func TestBootstrapSnapshotNotPersistedFromBatchHeader(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	x := newRepairEngine(db)
	gap := &types.Header{Number: new(big.Int).SetUint64(testRepairGap), Extra: []byte("gap")}
	honestNodes := []common.Address{{0x2}, {0x3}, {0x4}}
	forgedNodes := []common.Address{{0xbb}}

	honest := &repairTestChain{db: db}
	honest.addHeader(gap)
	honest.addHeader(&types.Header{Number: new(big.Int).SetUint64(testRepairSwitchBlock), Extra: bootstrapExtra(honestNodes)})
	if _, err := x.getSnapshot(honest, testRepairGap, true); err != nil {
		t.Fatalf("getSnapshot() = %v", err)
	}
	stored := storedSnapshotBlob(t, db, gap.Hash())

	// A batch reader: its headers are not canonical in the database.
	batch := &repairTestChain{}
	batch.addHeader(gap)
	batch.addHeader(&types.Header{Number: new(big.Int).SetUint64(testRepairSwitchBlock), Extra: bootstrapExtra(forgedNodes)})
	snap, err := x.getSnapshot(batch, testRepairGap, true)
	if err != nil {
		t.Fatalf("getSnapshot() on the batch = %v", err)
	}
	if !slices.Equal(snap.NextEpochCandidates, forgedNodes) {
		t.Fatalf("batch candidates = %v, want the batch switch header's %v", snap.NextEpochCandidates, forgedNodes)
	}
	if got := storedSnapshotBlob(t, db, gap.Hash()); !bytes.Equal(got, stored) {
		t.Fatal("a batch switch header replaced the stored bootstrap snapshot")
	}
	if cached, ok := x.snapshots.Get(gap.Hash()); !ok || !slices.Equal(cached.NextEpochCandidates, honestNodes) {
		t.Fatalf("cached snapshot = %v, want %v", cached, honestNodes)
	}
	snap, err = x.getSnapshot(honest, testRepairGap, true)
	if err != nil || !slices.Equal(snap.NextEpochCandidates, honestNodes) {
		t.Fatalf("getSnapshot() after the batch = %v, %v; want %v", snap, err, honestNodes)
	}
}

// TestBootstrapSnapshotRefusesUnpinnedSwitchHeader covers a chain that pins its
// v2 switch block, as XDC mainnet and Apothem do. A switch header with another hash supplies
// no masternodes, and no snapshot is cached or stored from it. The pinned
// header builds the bootstrap snapshot as usual.
func TestBootstrapSnapshotRefusesUnpinnedSwitchHeader(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	x := newRepairEngine(db)
	gap := &types.Header{Number: new(big.Int).SetUint64(testRepairGap), Extra: []byte("gap")}
	honestNodes := []common.Address{{0x2}, {0x3}, {0x4}}
	honestSwitch := &types.Header{Number: new(big.Int).SetUint64(testRepairSwitchBlock), Extra: bootstrapExtra(honestNodes)}
	x.switchPin = &params.V2SwitchBlockPin{Number: testRepairSwitchBlock, Hash: honestSwitch.Hash()}

	forged := &repairTestChain{db: db}
	forged.addHeader(gap)
	forged.addHeader(&types.Header{Number: new(big.Int).SetUint64(testRepairSwitchBlock), Extra: bootstrapExtra([]common.Address{{0xbb}})})
	if _, err := x.getSnapshot(forged, testRepairGap, true); !errors.Is(err, utils.ErrV2SwitchBlockMismatch) {
		t.Fatalf("getSnapshot() on an unpinned switch header = %v, want %v", err, utils.ErrV2SwitchBlockMismatch)
	}
	if !snapshotNotStored(db, gap.Hash()) {
		t.Fatal("a bootstrap snapshot was stored from an unpinned switch header")
	}
	if _, ok := x.snapshots.Get(gap.Hash()); ok {
		t.Fatal("a bootstrap snapshot was cached from an unpinned switch header")
	}

	honest := &repairTestChain{db: db}
	honest.addHeader(gap)
	honest.addHeader(honestSwitch)
	snap, err := x.getSnapshot(honest, testRepairGap, true)
	if err != nil {
		t.Fatalf("getSnapshot() on the pinned switch header = %v", err)
	}
	if !slices.Equal(snap.NextEpochCandidates, honestNodes) {
		t.Fatalf("candidates = %v, want %v", snap.NextEpochCandidates, honestNodes)
	}
	assertSnapshotStored(t, db, gap.Hash(), honestNodes)
}

// TestBootstrapSnapshotBlamesBatchSwitchHeader checks how a switch header that
// supplies no masternodes is reported on a chain with no pin, where a reduced
// v1 check does not compare the checkpoint signer list. One that only the batch
// holds is the batch's fault, so it is returned without the local sentinel. The
// same header stored as canonical is a condition of this node's database.
func TestBootstrapSnapshotBlamesBatchSwitchHeader(t *testing.T) {
	gap := &types.Header{Number: new(big.Int).SetUint64(testRepairGap), Extra: []byte("gap")}
	empty := &types.Header{Number: new(big.Int).SetUint64(testRepairSwitchBlock), Extra: bootstrapExtra(nil)}

	for _, canonical := range []bool{false, true} {
		db := rawdb.NewMemoryDatabase()
		x := newRepairEngine(db)
		chain := &repairTestChain{}
		if canonical {
			chain.db = db
		}
		chain.addHeader(gap)
		chain.addHeader(empty)

		_, err := x.getSnapshot(chain, testRepairGap, true)
		if err == nil || !strings.Contains(err.Error(), "no masternodes at v2 switch block") {
			t.Fatalf("canonical=%v: getSnapshot() = %v, want no masternodes", canonical, err)
		}
		if local := errors.Is(err, consensus.ErrGapSnapshotUnavailable); local != canonical {
			t.Errorf("canonical=%v: wrapped in %v = %v, want %v (%v)", canonical, consensus.ErrGapSnapshotUnavailable, local, canonical, err)
		}
	}
}

// branchTestChain serves headers by (hash, number) across multiple competing
// branches and counts any canonical GetHeaderByNumber calls so tests can assert
// strict parent-hash resolution.
type branchTestChain struct {
	byHash                 map[common.Hash]*types.Header
	canonical              map[uint64]*types.Header
	head                   *types.Header
	getHeaderByNumberCalls int
}

func newBranchTestChain() *branchTestChain {
	return &branchTestChain{
		byHash:    make(map[common.Hash]*types.Header),
		canonical: make(map[uint64]*types.Header),
	}
}

func (c *branchTestChain) addHeader(h *types.Header, setCanonical bool) {
	c.byHash[h.Hash()] = h
	if setCanonical {
		c.canonical[h.Number.Uint64()] = h
		if c.head == nil || h.Number.Uint64() >= c.head.Number.Uint64() {
			c.head = h
		}
	}
}

func (c *branchTestChain) Config() *params.ChainConfig  { return nil }
func (c *branchTestChain) CurrentHeader() *types.Header { return c.head }
func (c *branchTestChain) GetHeaderByNumber(number uint64) *types.Header {
	c.getHeaderByNumberCalls++
	return c.canonical[number]
}
func (c *branchTestChain) GetHeader(hash common.Hash, number uint64) *types.Header {
	h := c.byHash[hash]
	if h == nil || h.Number == nil || h.Number.Uint64() != number {
		return nil
	}
	return h
}
func (c *branchTestChain) GetHeaderByHash(hash common.Hash) *types.Header { return c.byHash[hash] }
func (c *branchTestChain) GetBlock(common.Hash, uint64) *types.Block      { return nil }

// buildBranch appends headers from start..end chained onto parentHash.
// extraFor can customize Extra at specific heights (e.g. switchBlock).
func buildBranch(chain *branchTestChain, parentHash common.Hash, start, end uint64, tag string, setCanonical bool, extraFor func(uint64) []byte) (tip *types.Header, byNum map[uint64]*types.Header) {
	byNum = make(map[uint64]*types.Header, end-start+1)
	prev := parentHash
	for n := start; n <= end; n++ {
		var extra []byte
		if extraFor != nil {
			extra = extraFor(n)
		}
		if extra == nil {
			extra = []byte(fmt.Sprintf("%s-%d", tag, n))
		}
		h := &types.Header{
			ParentHash: prev,
			Number:     new(big.Int).SetUint64(n),
			Extra:      extra,
		}
		chain.addHeader(h, setCanonical)
		byNum[n] = h
		prev = h.Hash()
		tip = h
	}
	return tip, byNum
}

// TestGetSignersFromSnapshotWalksParentHash verifies that XDPoS_v2 resolves
// candidate snapshots strictly by walking parent hashes from the supplied
// header, never reading canonical headers via GetHeaderByNumber.
func TestGetSignersFromSnapshotWalksParentHash(t *testing.T) {
	t.Parallel()

	alice := common.HexToAddress("0xa1")
	bob := common.HexToAddress("0xb0")

	t.Run("divergent branches at same height resolve own gap snapshots", func(t *testing.T) {
		t.Parallel()
		db := rawdb.NewMemoryDatabase()
		x := newRepairEngine(db) // Epoch=900, Gap=450, SwitchBlock=900
		chain := newBranchTestChain()

		// Shared trunk 0..1349; diverge at post-switch gap block 1350 so both
		// branches reach height 1850 (which maps to gap block 1350) with
		// distinct DB-keyed gap hashes.
		trunkTip, _ := buildBranch(chain, common.Hash{}, 0, 1349, "trunk", true, nil)
		tipA, branchA := buildBranch(chain, trunkTip.Hash(), 1350, 1850, "branchA", true, nil)
		tipB, branchB := buildBranch(chain, trunkTip.Hash(), 1350, 1850, "branchB", false, nil)

		gapA := branchA[1350]
		gapB := branchB[1350]
		if gapA.Hash() == gapB.Hash() {
			t.Fatal("test setup error: divergent gap headers have identical hash")
		}
		if err := StoreSnapshot(NewSnapshot(1350, gapA.Hash(), []common.Address{alice}), db); err != nil {
			t.Fatalf("store snapshot A: %v", err)
		}
		if err := StoreSnapshot(NewSnapshot(1350, gapB.Hash(), []common.Address{bob}), db); err != nil {
			t.Fatalf("store snapshot B: %v", err)
		}

		// With branch A canonical, tipA resolves [alice] and non-canonical tipB resolves [bob].
		gotA, err := x.GetSignersFromSnapshot(chain, tipA)
		if err != nil {
			t.Fatalf("GetSignersFromSnapshot(tipA) = %v", err)
		}
		if len(gotA) != 1 || gotA[0] != alice {
			t.Fatalf("tipA signers = %v, want [%s]", gotA, alice.Hex())
		}

		gotB, err := x.GetSignersFromSnapshot(chain, tipB)
		if err != nil {
			t.Fatalf("GetSignersFromSnapshot(tipB) = %v", err)
		}
		if len(gotB) != 1 || gotB[0] != bob {
			t.Fatalf("tipB signers = %v, want [%s]", gotB, bob.Hex())
		}
		if chain.getHeaderByNumberCalls != 0 {
			t.Fatalf("GetHeaderByNumber called %d times, want 0", chain.getHeaderByNumberCalls)
		}

		// Flip canonical chain to branch B and purge cache: both branches must
		// still resolve deterministically to their own snapshots.
		for n := uint64(1350); n <= 1850; n++ {
			chain.canonical[n] = branchB[n]
		}
		x.snapshots.Purge()

		gotA, err = x.GetSignersFromSnapshot(chain, tipA)
		if err != nil {
			t.Fatalf("after flip GetSignersFromSnapshot(tipA) = %v", err)
		}
		if len(gotA) != 1 || gotA[0] != alice {
			t.Fatalf("after flip tipA signers = %v, want [%s]", gotA, alice.Hex())
		}
		gotB, err = x.GetSignersFromSnapshot(chain, tipB)
		if err != nil {
			t.Fatalf("after flip GetSignersFromSnapshot(tipB) = %v", err)
		}
		if len(gotB) != 1 || gotB[0] != bob {
			t.Fatalf("after flip tipB signers = %v, want [%s]", gotB, bob.Hex())
		}
		if chain.getHeaderByNumberCalls != 0 {
			t.Fatalf("after flip GetHeaderByNumber called %d times, want 0", chain.getHeaderByNumberCalls)
		}
	})

	t.Run("header at gapBlockNum requires no parent walk", func(t *testing.T) {
		t.Parallel()
		db := rawdb.NewMemoryDatabase()
		x := newBootstrapEngine(db) // SwitchBlock=0, GapBlockNumber(0)==0
		chain := newBranchTestChain()

		genesis := &types.Header{Number: big.NewInt(0), Extra: bootstrapExtra([]common.Address{alice})}
		if err := StoreSnapshot(NewSnapshot(0, genesis.Hash(), []common.Address{alice}), db); err != nil {
			t.Fatalf("store snapshot: %v", err)
		}

		// Even with an empty chain reader, header.Number == gapBlockNum == 0
		// must resolve directly from header without walking parents.
		got, err := x.GetSignersFromSnapshot(chain, genesis)
		if err != nil {
			t.Fatalf("GetSignersFromSnapshot(genesis) = %v", err)
		}
		if len(got) != 1 || got[0] != alice {
			t.Fatalf("genesis signers = %v, want [%s]", got, alice.Hex())
		}
		if chain.getHeaderByNumberCalls != 0 {
			t.Fatalf("GetHeaderByNumber called %d times, want 0", chain.getHeaderByNumberCalls)
		}
	})

	t.Run("missing ancestor returns ErrUnknownAncestor even when canonical has height", func(t *testing.T) {
		t.Parallel()
		db := rawdb.NewMemoryDatabase()
		x := newRepairEngine(db)
		chain := newBranchTestChain()

		// Populate canonical chain completely, including snapshot at canonical gap 450.
		_, canon := buildBranch(chain, common.Hash{}, 0, 910, "canon", true, nil)
		if err := StoreSnapshot(NewSnapshot(450, canon[450].Hash(), []common.Address{alice}), db); err != nil {
			t.Fatalf("store canonical snapshot: %v", err)
		}

		// Build a side branch whose ancestor at 905 is missing from byHash.
		orphanTip := &types.Header{
			ParentHash: common.HexToHash("0xdeadbeef"),
			Number:     big.NewInt(910),
			Extra:      []byte("orphan"),
		}
		_, err := x.GetSignersFromSnapshot(chain, orphanTip)
		if !errors.Is(err, consensus.ErrUnknownAncestor) {
			t.Fatalf("GetSignersFromSnapshot(orphanTip) = %v, want %v", err, consensus.ErrUnknownAncestor)
		}
		if chain.getHeaderByNumberCalls != 0 {
			t.Fatalf("GetHeaderByNumber called %d times, want 0", chain.getHeaderByNumberCalls)
		}
	})

	t.Run("unset epoch returns config error and nil header fails cleanly", func(t *testing.T) {
		t.Parallel()
		x := newRepairEngine(rawdb.NewMemoryDatabase())
		chain := newBranchTestChain()

		if _, err := x.GetSignersFromSnapshot(chain, nil); err == nil {
			t.Fatal("GetSignersFromSnapshot(nil) = nil, want error")
		}
		if _, err := x.GetSignersFromSnapshot(chain, &types.Header{}); err == nil {
			t.Fatal("GetSignersFromSnapshot(nil Number) = nil, want error")
		}

		x.config.Epoch = 0
		_, err := x.GetSignersFromSnapshot(chain, &types.Header{Number: big.NewInt(910)})
		if err == nil || !strings.Contains(err.Error(), "XDPoS.Epoch is unset") {
			t.Fatalf("unset epoch err = %v, want unset-epoch error", err)
		}
		if errors.Is(err, consensus.ErrGapSnapshotUnavailable) || errors.Is(err, consensus.ErrUnknownAncestor) {
			t.Fatalf("config error must not wrap consensus sentinels: %v", err)
		}
	})

	t.Run("bootstrap rebuild uses walked switchHeader, never canonical GetHeaderByNumber", func(t *testing.T) {
		t.Parallel()
		db := rawdb.NewMemoryDatabase()
		x := newRepairEngine(db) // Epoch=900, Gap=450, SwitchBlock=900
		chain := newBranchTestChain()

		trunkTip, _ := buildBranch(chain, common.Hash{}, 0, 449, "trunk", true, nil)
		// Canonical branch B has bob in its switch header at 900.
		_, _ = buildBranch(chain, trunkTip.Hash(), 450, 910, "canonB", true, func(n uint64) []byte {
			if n == 900 {
				return bootstrapExtra([]common.Address{bob})
			}
			return nil
		})
		// Non-canonical branch A has alice in its switch header at 900, and NO stored snapshot at 450.
		tipA, branchA := buildBranch(chain, trunkTip.Hash(), 450, 910, "sideA", false, func(n uint64) []byte {
			if n == 900 {
				return bootstrapExtra([]common.Address{alice})
			}
			return nil
		})

		gotA, err := x.GetSignersFromSnapshot(chain, tipA)
		if err != nil {
			t.Fatalf("bootstrap rebuild on side branch = %v", err)
		}
		if len(gotA) != 1 || gotA[0] != alice {
			t.Fatalf("side branch bootstrap signers = %v, want [%s] (not canonical [%s])", gotA, alice.Hex(), bob.Hex())
		}
		if chain.getHeaderByNumberCalls != 0 {
			t.Fatalf("GetHeaderByNumber called %d times, want 0", chain.getHeaderByNumberCalls)
		}

		// When the walked header is below switchBlock (so switchHeader was not
		// traversed), bootstrap rebuild must NOT fall back to canonical GetHeaderByNumber(900).
		x2 := newRepairEngine(rawdb.NewMemoryDatabase())
		x2.config.V2.SwitchBlock = big.NewInt(900)
		// Build a branch with SwitchBlock=900 where gap block 450 has no stored snapshot
		// and query at height 899 (before switchBlock 900).
		// GapBlockNumber(899) == 0; to hit gapBlockNum == 450 == lastGapNum(900) without
		// passing switchBlock, use an unaligned switchBlock = 1350 (lastGapNum = 450) and query 950.
		x2.config.V2.SwitchBlock = big.NewInt(1350)
		_, err = x2.GetSignersFromSnapshot(chain, branchA[905])
		if !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
			t.Fatalf("below unaligned switchBlock without stored snapshot = %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
		}
		if chain.getHeaderByNumberCalls != 0 {
			t.Fatalf("GetHeaderByNumber called %d times on fallback path, want 0", chain.getHeaderByNumberCalls)
		}
	})
}

// statefulBranchTestChain extends branchTestChain with StateAt so unit tests
// can exercise read-only sidechain gap snapshot derivation without a full
// core.BlockChain.
type statefulBranchTestChain struct {
	*branchTestChain
	states     map[common.Hash]*state.StateDB
	stateErr   error
	stateCalls int
}

func (c *statefulBranchTestChain) StateAt(root common.Hash) (*state.StateDB, error) {
	c.stateCalls++
	if c.stateErr != nil {
		return nil, c.stateErr
	}
	if statedb, ok := c.states[root]; ok {
		return statedb, nil
	}
	return nil, fmt.Errorf("missing state root %s", root.Hex())
}

// TestGetSignersFromSnapshotDerivesUnstoredSidechainSnapshotReadOnly verifies
// that read-only parent-hash lookups (getSnapshotForHeader) derive unstored
// post-switch sidechain gap snapshots via StateAt + BuildSnapshotFromState
// without writing to x.db or x.snapshots, while never silently bypassing
// corrupt/unusable stored snapshots or database probe failures.
func TestGetSignersFromSnapshotDerivesUnstoredSidechainSnapshotReadOnly(t *testing.T) {
	t.Parallel()

	alice := common.HexToAddress("0xa11ce")
	bob := common.HexToAddress("0xb0b00")
	charlie := common.HexToAddress("0xc4a71")
	sideGapRoot := common.HexToHash("0x51de000000000000000000000000000000000000000000000000000000001350")

	// newFixture builds Epoch=900, Gap=450, SwitchBlock=900 with a shared trunk
	// 0..1349 and two branches diverging at post-switch gap block 1350 up to
	// height 1810 (GapBlockNumber(1810) == 1350 > SwitchBlock).
	newFixture := func(t *testing.T, sideState *state.StateDB) (*XDPoS_v2, ethdb.Database, *statefulBranchTestChain, *types.Header, *types.Header, *types.Header) {
		t.Helper()
		db := rawdb.NewMemoryDatabase()
		x := newRepairEngine(db)
		base := newBranchTestChain()

		trunkTip, _ := buildBranch(base, common.Hash{}, 0, 1349, "trunk", true, nil)
		canonTip, canonBranch := buildBranch(base, trunkTip.Hash(), 1350, 1810, "canon", true, nil)

		// Build sidechain gap block 1350 with a distinct state root so StateAt
		// distinguishes it from the canonical branch.
		sideGap := &types.Header{
			ParentHash: trunkTip.Hash(),
			Number:     big.NewInt(1350),
			Root:       sideGapRoot,
			Extra:      []byte("side-1350"),
		}
		base.addHeader(sideGap, false)
		sideTip, _ := buildBranch(base, sideGap.Hash(), 1351, 1810, "side", false, nil)

		if err := StoreSnapshot(NewSnapshot(1350, canonBranch[1350].Hash(), []common.Address{alice}), db); err != nil {
			t.Fatalf("store canonical snapshot: %v", err)
		}

		chain := &statefulBranchTestChain{
			branchTestChain: base,
			states:          map[common.Hash]*state.StateDB{sideGapRoot: sideState},
		}
		return x, db, chain, canonTip, sideTip, sideGap
	}

	t.Run("derives unstored post-switch gap snapshot without mutating db or cache", func(t *testing.T) {
		t.Parallel()
		sideState := newCandidateState(t,
			[]common.Address{bob, charlie},
			[]*big.Int{big.NewInt(10), big.NewInt(30)},
		)
		x, db, chain, canonTip, sideTip, sideGap := newFixture(t, sideState)

		gotSide, err := x.GetSignersFromSnapshot(chain, sideTip)
		if err != nil {
			t.Fatalf("GetSignersFromSnapshot(sideTip) = %v", err)
		}
		wantSide := []common.Address{charlie, bob} // sorted by stake descending
		if !slices.Equal(gotSide, wantSide) {
			t.Fatalf("sideTip signers = %v, want %v", gotSide, wantSide)
		}
		if chain.stateCalls != 1 {
			t.Fatalf("stateCalls = %d, want 1", chain.stateCalls)
		}
		if chain.getHeaderByNumberCalls != 0 {
			t.Fatalf("GetHeaderByNumber called %d times, want 0", chain.getHeaderByNumberCalls)
		}
		if has, err := rawdb.HasXdposV2Snapshot(db, sideGap.Hash()); err != nil || has {
			t.Fatalf("read-only derivation wrote sidechain snapshot to db: has=%v err=%v", has, err)
		}
		if cached, ok := x.snapshots.Get(sideGap.Hash()); ok || cached != nil {
			t.Fatalf("read-only derivation cached sidechain snapshot in memory: ok=%v snap=%+v", ok, cached)
		}

		// Canonical branch still resolves its own stored snapshot cleanly.
		gotCanon, err := x.GetSignersFromSnapshot(chain, canonTip)
		if err != nil {
			t.Fatalf("GetSignersFromSnapshot(canonTip) = %v", err)
		}
		if !slices.Equal(gotCanon, []common.Address{alice}) {
			t.Fatalf("canonTip signers = %v, want [%s]", gotCanon, alice.Hex())
		}
	})

	t.Run("corrupt stored snapshot is never bypassed by state derivation", func(t *testing.T) {
		t.Parallel()
		sideState := newCandidateState(t, []common.Address{bob}, []*big.Int{big.NewInt(10)})
		x, db, chain, _, sideTip, sideGap := newFixture(t, sideState)

		if err := rawdb.WriteXdposV2Snapshot(db, sideGap.Hash(), []byte("corrupt-snapshot-blob")); err != nil {
			t.Fatalf("write corrupt snapshot: %v", err)
		}

		_, err := x.GetSignersFromSnapshot(chain, sideTip)
		if !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
			t.Fatalf("GetSignersFromSnapshot(sideTip) = %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
		}
		if !errors.Is(err, errUnusableSnapshot) {
			t.Fatalf("GetSignersFromSnapshot(sideTip) = %v, want wrapped %v", err, errUnusableSnapshot)
		}
		if chain.stateCalls != 0 {
			t.Fatalf("stateCalls = %d, want 0 (corrupt stored snapshot must not fall back to StateAt)", chain.stateCalls)
		}
		if cached, ok := x.snapshots.Get(sideGap.Hash()); ok || cached != nil {
			t.Fatalf("corrupt stored snapshot must not populate cache: ok=%v snap=%+v", ok, cached)
		}
	})

	t.Run("empty stored snapshot is never bypassed by state derivation", func(t *testing.T) {
		t.Parallel()
		sideState := newCandidateState(t, []common.Address{bob}, []*big.Int{big.NewInt(10)})
		x, db, chain, _, sideTip, sideGap := newFixture(t, sideState)

		storeRawSnapshot(t, db, 1350, sideGap.Hash())

		_, err := x.GetSignersFromSnapshot(chain, sideTip)
		if !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
			t.Fatalf("GetSignersFromSnapshot(sideTip) = %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
		}
		if !errors.Is(err, errUnusableSnapshot) {
			t.Fatalf("GetSignersFromSnapshot(sideTip) = %v, want wrapped %v", err, errUnusableSnapshot)
		}
		if chain.stateCalls != 0 {
			t.Fatalf("stateCalls = %d, want 0 (empty stored snapshot must not fall back to StateAt)", chain.stateCalls)
		}
		if cached, ok := x.snapshots.Get(sideGap.Hash()); ok || cached != nil {
			t.Fatalf("empty stored snapshot must not populate cache: ok=%v snap=%+v", ok, cached)
		}
	})

	t.Run("DB Has probe error is never bypassed by state derivation", func(t *testing.T) {
		t.Parallel()
		sideState := newCandidateState(t, []common.Address{bob}, []*big.Int{big.NewInt(10)})
		x, db, chain, _, sideTip, _ := newFixture(t, sideState)
		x.db = &failingHasDB{Database: db}

		_, err := x.GetSignersFromSnapshot(chain, sideTip)
		if !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
			t.Fatalf("GetSignersFromSnapshot(sideTip) = %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
		}
		if chain.stateCalls != 0 {
			t.Fatalf("stateCalls = %d, want 0 (failed Has probe must not fall back to StateAt)", chain.stateCalls)
		}
	})

	t.Run("StateAt failure and empty state return ErrGapSnapshotUnavailable without mutating db or cache", func(t *testing.T) {
		t.Parallel()
		// StateAt error case.
		x1, db1, chain1, _, sideTip1, sideGap1 := newFixture(t, nil)
		chain1.stateErr = errors.New("pruned trie node")

		_, err := x1.GetSignersFromSnapshot(chain1, sideTip1)
		if !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
			t.Fatalf("StateAt error: got %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
		}
		if chain1.stateCalls != 1 {
			t.Fatalf("StateAt error: stateCalls = %d, want 1", chain1.stateCalls)
		}
		if has, err := rawdb.HasXdposV2Snapshot(db1, sideGap1.Hash()); err != nil || has {
			t.Fatalf("StateAt error mutated db: has=%v err=%v", has, err)
		}
		if cached, ok := x1.snapshots.Get(sideGap1.Hash()); ok || cached != nil {
			t.Fatalf("StateAt error mutated cache: ok=%v snap=%+v", ok, cached)
		}

		// Empty candidate state case (BuildSnapshotFromState -> ErrNoCandidates).
		x2, db2, chain2, _, sideTip2, sideGap2 := newFixture(t, newCandidateState(t, nil, nil))

		_, err = x2.GetSignersFromSnapshot(chain2, sideTip2)
		if !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
			t.Fatalf("empty state: got %v, want %v", err, consensus.ErrGapSnapshotUnavailable)
		}
		if chain2.stateCalls != 1 {
			t.Fatalf("empty state: stateCalls = %d, want 1", chain2.stateCalls)
		}
		if has, err := rawdb.HasXdposV2Snapshot(db2, sideGap2.Hash()); err != nil || has {
			t.Fatalf("empty state mutated db: has=%v err=%v", has, err)
		}
		if cached, ok := x2.snapshots.Get(sideGap2.Hash()); ok || cached != nil {
			t.Fatalf("empty state mutated cache: ok=%v snap=%+v", ok, cached)
		}
	})
}

// TestGetSignersFromSnapshotIsolatesSharedBootstrapGapHash verifies that when
// competing branches share the same V2 bootstrap gapBlockHash but diverge
// before SwitchBlock with different switch-header masternode lists, read-only
// parent-hash lookups resolve each branch strictly from its own walked
// switchHeader in BOTH validation orders without reading or mutating shared
// x.db or x.snapshots.
func TestGetSignersFromSnapshotIsolatesSharedBootstrapGapHash(t *testing.T) {
	t.Parallel()

	alice := common.HexToAddress("0xa11ce")
	bob := common.HexToAddress("0xb0b00")

	newSharedBootstrapFixture := func(t *testing.T) (
		x *XDPoS_v2,
		db ethdb.Database,
		chain *branchTestChain,
		sharedGapHash common.Hash,
		tipA *types.Header,
		tipB *types.Header,
	) {
		t.Helper()
		db = rawdb.NewMemoryDatabase()
		x = &XDPoS_v2{
			config: &params.XDPoSConfig{
				Epoch: 10,
				Gap:   5,
				V2: &params.V2{
					SwitchBlock: big.NewInt(10), // GapBlockNumber(10) == GapBlockNumber(11) == 5
				},
			},
			db:        db,
			snapshots: lru.NewCache[common.Hash, *SnapshotV2](utils.InMemorySnapshots),
		}
		chain = newBranchTestChain()

		// Shared trunk 0..8 includes the shared bootstrap gap block 5.
		trunkTip, trunk := buildBranch(chain, common.Hash{}, 0, 8, "trunk", true, nil)
		sharedGapHash = trunk[5].Hash()

		// Branch A (canonical): 9A -> 10A (switch header with [alice]) -> 11A.
		var branchA map[uint64]*types.Header
		tipA, branchA = buildBranch(chain, trunkTip.Hash(), 9, 11, "branchA", true, func(n uint64) []byte {
			if n == 10 {
				return bootstrapExtra([]common.Address{alice})
			}
			return nil
		})
		rawdb.WriteCanonicalHash(db, branchA[10].Hash(), 10)
		// Branch B (sidechain): 9B -> 10B (switch header with [bob]) -> 11B.
		tipB, _ = buildBranch(chain, trunkTip.Hash(), 9, 11, "branchB", false, func(n uint64) []byte {
			if n == 10 {
				return bootstrapExtra([]common.Address{bob})
			}
			return nil
		})
		return x, db, chain, sharedGapHash, tipA, tipB
	}

	t.Run("sidechain B first then canonical A", func(t *testing.T) {
		t.Parallel()
		x, db, chain, sharedGapHash, tipA, tipB := newSharedBootstrapFixture(t)

		gotB, err := x.GetSignersFromSnapshot(chain, tipB)
		if err != nil {
			t.Fatalf("GetSignersFromSnapshot(tipB) = %v", err)
		}
		if !slices.Equal(gotB, []common.Address{bob}) {
			t.Fatalf("tipB signers = %v, want [%s]", gotB, bob.Hex())
		}
		if has, err := rawdb.HasXdposV2Snapshot(db, sharedGapHash); err != nil || has {
			t.Fatalf("sidechain B bootstrap lookup wrote to db: has=%v err=%v", has, err)
		}
		if cached, ok := x.snapshots.Get(sharedGapHash); ok || cached != nil {
			t.Fatalf("sidechain B bootstrap lookup wrote to cache: ok=%v snap=%+v", ok, cached)
		}

		gotA, err := x.GetSignersFromSnapshot(chain, tipA)
		if err != nil {
			t.Fatalf("GetSignersFromSnapshot(tipA) = %v", err)
		}
		if !slices.Equal(gotA, []common.Address{alice}) {
			t.Fatalf("tipA signers = %v, want [%s]", gotA, alice.Hex())
		}
		if has, err := rawdb.HasXdposV2Snapshot(db, sharedGapHash); err != nil || has {
			t.Fatalf("canonical A read-only bootstrap lookup wrote to db: has=%v err=%v", has, err)
		}
		if cached, ok := x.snapshots.Get(sharedGapHash); ok || cached != nil {
			t.Fatalf("canonical A read-only bootstrap lookup wrote to cache: ok=%v snap=%+v", ok, cached)
		}
		if chain.getHeaderByNumberCalls != 0 {
			t.Fatalf("GetHeaderByNumber called %d times, want 0", chain.getHeaderByNumberCalls)
		}
	})

	t.Run("canonical A persisted and cached first then sidechain B", func(t *testing.T) {
		t.Parallel()
		x, db, chain, sharedGapHash, tipA, tipB := newSharedBootstrapFixture(t)

		// Populate canonical A's bootstrap snapshot into BOTH x.db and x.snapshots
		// via the canonical getSnapshot path (mirroring normal startup / initial()).
		canonSnap, err := x.getSnapshot(chain, 5, true)
		if err != nil {
			t.Fatalf("canonical getSnapshot(5) = %v", err)
		}
		if !slices.Equal(canonSnap.NextEpochCandidates, []common.Address{alice}) {
			t.Fatalf("canonical snapshot candidates = %v, want [%s]", canonSnap.NextEpochCandidates, alice.Hex())
		}
		assertSnapshotStored(t, db, sharedGapHash, []common.Address{alice})
		beforeBlob := storedSnapshotBlob(t, db, sharedGapHash)
		if cached, ok := x.snapshots.Get(sharedGapHash); !ok || !slices.Equal(cached.NextEpochCandidates, []common.Address{alice}) {
			t.Fatalf("expected canonical snapshot cached before sidechain lookup, got ok=%v snap=%+v", ok, cached)
		}
		chain.getHeaderByNumberCalls = 0

		// Validate canonical A first via parent-hash path.
		gotA, err := x.GetSignersFromSnapshot(chain, tipA)
		if err != nil {
			t.Fatalf("GetSignersFromSnapshot(tipA) = %v", err)
		}
		if !slices.Equal(gotA, []common.Address{alice}) {
			t.Fatalf("tipA signers = %v, want [%s]", gotA, alice.Hex())
		}

		// Now validate sidechain B: it MUST ignore the cached & persisted [alice]
		// under sharedGapHash and return [bob] from its own walked switch header 10B.
		gotB, err := x.GetSignersFromSnapshot(chain, tipB)
		if err != nil {
			t.Fatalf("GetSignersFromSnapshot(tipB) = %v", err)
		}
		if !slices.Equal(gotB, []common.Address{bob}) {
			t.Fatalf("tipB signers = %v, want [%s] (poisoned by canonical cache/db)", gotB, bob.Hex())
		}

		// Verify x.db and x.snapshots still hold canonical A's [alice] untouched.
		if afterBlob := storedSnapshotBlob(t, db, sharedGapHash); !bytes.Equal(beforeBlob, afterBlob) {
			t.Fatalf("sidechain B mutated stored bootstrap snapshot in db")
		}
		if cached, ok := x.snapshots.Get(sharedGapHash); !ok || !slices.Equal(cached.NextEpochCandidates, []common.Address{alice}) {
			t.Fatalf("sidechain B mutated cached bootstrap snapshot: ok=%v snap=%+v", ok, cached)
		}
		if chain.getHeaderByNumberCalls != 0 {
			t.Fatalf("GetHeaderByNumber called %d times, want 0", chain.getHeaderByNumberCalls)
		}

		// Purge memory cache so only x.db holds [alice] and verify sidechain B still
		// resolves [bob] without loading or mutating x.snapshots / x.db.
		x.snapshots.Purge()
		gotB, err = x.GetSignersFromSnapshot(chain, tipB)
		if err != nil {
			t.Fatalf("after cache purge GetSignersFromSnapshot(tipB) = %v", err)
		}
		if !slices.Equal(gotB, []common.Address{bob}) {
			t.Fatalf("after cache purge tipB signers = %v, want [%s]", gotB, bob.Hex())
		}
		if cached, ok := x.snapshots.Get(sharedGapHash); ok || cached != nil {
			t.Fatalf("sidechain B populated empty cache: ok=%v snap=%+v", ok, cached)
		}
		if afterBlob := storedSnapshotBlob(t, db, sharedGapHash); !bytes.Equal(beforeBlob, afterBlob) {
			t.Fatalf("sidechain B mutated stored bootstrap snapshot after cache purge")
		}
		gotA, err = x.GetSignersFromSnapshot(chain, tipA)
		if err != nil {
			t.Fatalf("after cache purge GetSignersFromSnapshot(tipA) = %v", err)
		}
		if !slices.Equal(gotA, []common.Address{alice}) {
			t.Fatalf("after cache purge tipA signers = %v, want [%s]", gotA, alice.Hex())
		}
		if chain.getHeaderByNumberCalls != 0 {
			t.Fatalf("after cache purge GetHeaderByNumber called %d times, want 0", chain.getHeaderByNumberCalls)
		}
	})

	t.Run("pinned switch mismatch never falls back to cached or stored snapshot", func(t *testing.T) {
		t.Parallel()
		x, db, chain, sharedGapHash, tipA, tipB := newSharedBootstrapFixture(t)
		if err := StoreSnapshot(NewSnapshot(5, sharedGapHash, []common.Address{alice}), db); err != nil {
			t.Fatalf("store canonical snapshot: %v", err)
		}
		x.snapshots.Add(sharedGapHash, NewSnapshot(5, sharedGapHash, []common.Address{alice}))

		// Pin to a hash that matches neither branch A (canonical) nor branch B (sidechain).
		x.switchPin = &params.V2SwitchBlockPin{Number: 10, Hash: common.HexToHash("0xdeadbeef")}

		_, errA := x.GetSignersFromSnapshot(chain, tipA)
		if !errors.Is(errA, utils.ErrV2SwitchBlockMismatch) {
			t.Fatalf("canonical tipA err = %v, want ErrV2SwitchBlockMismatch", errA)
		}
		if !errors.Is(errA, consensus.ErrGapSnapshotUnavailable) {
			t.Fatalf("canonical tipA err = %v, want wrapped ErrGapSnapshotUnavailable", errA)
		}

		_, errB := x.GetSignersFromSnapshot(chain, tipB)
		if !errors.Is(errB, utils.ErrV2SwitchBlockMismatch) {
			t.Fatalf("sidechain tipB err = %v, want ErrV2SwitchBlockMismatch", errB)
		}
		if errors.Is(errB, consensus.ErrGapSnapshotUnavailable) {
			t.Fatalf("sidechain tipB err = %v, want bare (not ErrGapSnapshotUnavailable)", errB)
		}
	})

	t.Run("malformed sidechain switch header fails instead of falling back to canonical snapshot", func(t *testing.T) {
		t.Parallel()
		x, db, chain, sharedGapHash, _, _ := newSharedBootstrapFixture(t)
		if err := StoreSnapshot(NewSnapshot(5, sharedGapHash, []common.Address{alice}), db); err != nil {
			t.Fatalf("store canonical snapshot: %v", err)
		}
		x.snapshots.Add(sharedGapHash, NewSnapshot(5, sharedGapHash, []common.Address{alice}))

		// Sidechain C shares trunk 0..8 (and sharedGapHash at block 5) but carries
		// an empty/malformed switch header at block 10.
		trunk8 := chain.canonical[8]
		tipC, _ := buildBranch(chain, trunk8.Hash(), 9, 11, "branchC", false, nil)

		_, errC := x.GetSignersFromSnapshot(chain, tipC)
		if errC == nil {
			t.Fatalf("sidechain tipC succeeded, want error (must not fall back to canonical [alice])")
		}
		if errors.Is(errC, consensus.ErrGapSnapshotUnavailable) {
			t.Fatalf("sidechain tipC err = %v, want bare (not ErrGapSnapshotUnavailable)", errC)
		}
	})
}
