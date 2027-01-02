package engine_v2

import (
	"math/big"
	"sync/atomic"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type countingSnapChain struct {
	headers                map[uint64]*types.Header
	getHeaderByNumberCalls atomic.Int64
}

func (c *countingSnapChain) Config() *params.ChainConfig                 { return params.TestXDPoSMockChainConfig }
func (c *countingSnapChain) CurrentHeader() *types.Header                { return nil }
func (c *countingSnapChain) GetHeader(common.Hash, uint64) *types.Header { return nil }
func (c *countingSnapChain) GetHeaderByHash(common.Hash) *types.Header   { return nil }
func (c *countingSnapChain) GetBlock(common.Hash, uint64) *types.Block   { return nil }
func (c *countingSnapChain) GetHeaderByNumber(n uint64) *types.Header {
	c.getHeaderByNumberCalls.Add(1)
	return c.headers[n]
}

type countingGetDB struct {
	ethdb.Database
	getCalls atomic.Int64
}

func (db *countingGetDB) Get(key []byte) ([]byte, error) {
	db.getCalls.Add(1)
	return db.Database.Get(key)
}

func packAddresses(addrs []common.Address) []byte {
	out := make([]byte, 0, len(addrs)*common.AddressLength)
	for _, a := range addrs {
		out = append(out, a.Bytes()...)
	}
	return out
}

type epochSwitchTestFixture struct {
	engine       *XDPoS_v2
	chain        *countingSnapChain
	db           *countingGetDB
	switchHeader *types.Header
	gapHeader    *types.Header
	masternodes  []common.Address
	penalties    []common.Address
	standby      []common.Address
}

func newEpochSwitchTestFixture(tb testing.TB) *epochSwitchTestFixture {
	tb.Helper()

	masternodes := []common.Address{
		common.BytesToAddress([]byte{0x01}),
		common.BytesToAddress([]byte{0x02}),
		common.BytesToAddress([]byte{0x03}),
	}
	penalties := []common.Address{
		common.BytesToAddress([]byte{0x04}),
	}
	standby := []common.Address{
		common.BytesToAddress([]byte{0x05}),
	}
	candidates := append(append(append([]common.Address{}, masternodes...), penalties...), standby...)

	db := &countingGetDB{Database: rawdb.NewMemoryDatabase()}
	gapHeader := &types.Header{Number: big.NewInt(1350)}
	require.NoError(tb, StoreSnapshot(NewSnapshot(1350, gapHeader.Hash(), candidates), db))

	parentInfo := &types.BlockInfo{
		Hash:   common.HexToHash("0x1799"),
		Number: big.NewInt(1799),
		Round:  types.Round(899),
	}
	extra, err := (&types.ExtraFields_v2{
		Round:      types.Round(900),
		QuorumCert: &types.QuorumCert{ProposedBlockInfo: parentInfo},
	}).EncodeToBytes()
	require.NoError(tb, err)

	switchHeader := &types.Header{
		Number:     big.NewInt(1800),
		Extra:      extra,
		Validators: packAddresses(masternodes),
		Penalties:  packAddresses(penalties),
	}

	chain := &countingSnapChain{
		headers: map[uint64]*types.Header{
			1350: gapHeader,
			1800: switchHeader,
		},
	}

	x := &XDPoS_v2{
		config: &params.XDPoSConfig{
			Epoch: 900,
			Gap:   450,
			V2:    &params.V2{SwitchBlock: big.NewInt(900)},
		},
		db:                   db,
		snapshots:            lru.NewCache[common.Hash, *SnapshotV2](utils.InMemorySnapshots),
		epochSwitches:        lru.NewCache[common.Hash, *types.EpochSwitchInfo](int(utils.InMemoryEpochs)),
		round2epochBlockInfo: lru.NewCache[types.Round, *types.BlockInfo](utils.InMemoryRound2Epochs),
	}

	db.getCalls.Store(0)
	chain.getHeaderByNumberCalls.Store(0)

	return &epochSwitchTestFixture{
		engine:       x,
		chain:        chain,
		db:           db,
		switchHeader: switchHeader,
		gapHeader:    gapHeader,
		masternodes:  masternodes,
		penalties:    penalties,
		standby:      standby,
	}
}

func TestGetEpochSwitchInfoSkipsSnapshotLookup(t *testing.T) {
	f := newEpochSwitchTestFixture(t)

	info, err := f.engine.getEpochSwitchInfo(f.chain, []*types.Header{f.switchHeader}, f.switchHeader.Hash())
	require.NoError(t, err)
	assert.Equal(t, f.masternodes, info.Masternodes)
	assert.Equal(t, len(f.masternodes), info.MasternodesLen)
	assert.Equal(t, f.penalties, info.Penalties)
	assert.Nil(t, info.Standbynodes)
	assert.Equal(t, uint64(1800), info.EpochSwitchBlockInfo.Number.Uint64())
	assert.Equal(t, types.Round(900), info.EpochSwitchBlockInfo.Round)
	assert.Zero(t, f.chain.getHeaderByNumberCalls.Load(), "getEpochSwitchInfo must not query gap headers")
	assert.Zero(t, f.db.getCalls.Load(), "getEpochSwitchInfo must not read gap snapshots from db")

	standby, err := f.engine.GetStandbynodes(f.chain, f.switchHeader)
	require.NoError(t, err)
	assert.Equal(t, f.standby, standby)
	assert.Equal(t, int64(1), f.chain.getHeaderByNumberCalls.Load())
	assert.Equal(t, int64(1), f.db.getCalls.Load())
}

func TestGetEpochSwitchInfoGenesisHasNilStandbynodes(t *testing.T) {
	masternodes := []common.Address{
		common.BytesToAddress([]byte{0x11}),
		common.BytesToAddress([]byte{0x22}),
	}
	extra := make([]byte, utils.ExtraVanity+len(masternodes)*common.AddressLength+utils.ExtraSeal)
	copy(extra[utils.ExtraVanity:], packAddresses(masternodes))

	genesis := &types.Header{
		Number: big.NewInt(0),
		Extra:  extra,
	}
	db := &countingGetDB{Database: rawdb.NewMemoryDatabase()}
	chain := &countingSnapChain{headers: map[uint64]*types.Header{0: genesis}}
	x := &XDPoS_v2{
		config: &params.XDPoSConfig{
			Epoch: 900,
			Gap:   450,
			V2:    &params.V2{SwitchBlock: big.NewInt(0)},
		},
		db:                   db,
		snapshots:            lru.NewCache[common.Hash, *SnapshotV2](utils.InMemorySnapshots),
		epochSwitches:        lru.NewCache[common.Hash, *types.EpochSwitchInfo](int(utils.InMemoryEpochs)),
		round2epochBlockInfo: lru.NewCache[types.Round, *types.BlockInfo](utils.InMemoryRound2Epochs),
	}

	info, err := x.getEpochSwitchInfo(chain, []*types.Header{genesis}, genesis.Hash())
	require.NoError(t, err)
	assert.Equal(t, masternodes, info.Masternodes)
	assert.Equal(t, len(masternodes), info.MasternodesLen)
	assert.Empty(t, info.Penalties)
	assert.Nil(t, info.Standbynodes)
	assert.Zero(t, chain.getHeaderByNumberCalls.Load())
	assert.Zero(t, db.getCalls.Load())
}

func BenchmarkGetEpochSwitchInfoUncached(b *testing.B) {
	f := newEpochSwitchTestFixture(b)
	switchHash := f.switchHeader.Hash()
	gapHash := f.gapHeader.Hash()
	headers := []*types.Header{f.switchHeader}

	for b.Loop() {
		f.engine.epochSwitches.Remove(switchHash)
		f.engine.snapshots.Remove(gapHash)
		if _, err := f.engine.getEpochSwitchInfo(f.chain, headers, switchHash); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(f.db.getCalls.Load())/float64(b.N), "snap-db-reads/op")
	b.ReportMetric(float64(f.chain.getHeaderByNumberCalls.Load())/float64(b.N), "snap-header-reads/op")
}
