package eth

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newROIChainBackend(t *testing.T, epoch uint64, numBlocks int) (*EthAPIBackend, *core.BlockChain) {
	t.Helper()
	cfg := params.TestChainConfig.Clone()
	if epoch > 0 {
		xdposCfg := params.TestXDPoSMockChainConfig.XDPoS.Clone()
		xdposCfg.Epoch = epoch
		xdposCfg.Gap = epoch / 2
		cfg.XDPoS = xdposCfg
	}
	db := rawdb.NewMemoryDatabase()
	engine := ethash.NewFaker()
	extraData := make([]byte, 32+common.AddressLength+65)
	gspec := &core.Genesis{
		Config:    cfg,
		BaseFee:   big.NewInt(params.InitialBaseFee),
		Timestamp: 1000,
		ExtraData: extraData,
	}
	chain, err := core.NewBlockChain(db, nil, gspec, engine, vm.Config{})
	require.NoError(t, err)
	t.Cleanup(chain.Stop)

	if numBlocks > 0 {
		_, blocks, _ := core.GenerateChainWithGenesis(gspec, engine, numBlocks, func(i int, b *core.BlockGen) {
			b.OffsetTime(10)
		})
		_, err = chain.InsertChain(blocks)
		require.NoError(t, err)
	}

	return &EthAPIBackend{eth: &Ethereum{blockchain: chain, engine: engine}}, chain
}

func TestEthAPIBackendGetVotersCapGuards(t *testing.T) {
	backend, _ := newROIChainBackend(t, 4, 2)
	master := common.Address{0x01}
	voters := []common.Address{{0x02}}

	assert.Nil(t, backend.GetVotersCap(nil, master, voters))
	assert.Nil(t, backend.GetVotersCap(big.NewInt(-1), master, voters))
	assert.Nil(t, backend.GetVotersCap(new(big.Int).Lsh(big.NewInt(1), 64), master, voters))
	assert.Nil(t, backend.GetVotersCap(big.NewInt(9999), master, voters))
}

func TestEthAPIBackendGetMasternodesCapGuards(t *testing.T) {
	backend, _ := newROIChainBackend(t, 4, 2)

	assert.Nil(t, backend.GetMasternodesCap(9999))
}

func TestEthAPIBackendGetEpochDuration(t *testing.T) {
	t.Run("nil XDPoS config", func(t *testing.T) {
		backend, _ := newROIChainBackend(t, 0, 2)
		assert.Nil(t, backend.GetEpochDuration())
	})

	t.Run("zero epoch", func(t *testing.T) {
		backend, chain := newROIChainBackend(t, 4, 2)
		chain.Config().XDPoS.Epoch = 0
		assert.Nil(t, backend.GetEpochDuration())
	})

	t.Run("epoch 0 underflow guard", func(t *testing.T) {
		backend, _ := newROIChainBackend(t, 4, 3)
		assert.Nil(t, backend.GetEpochDuration())
	})

	t.Run("positive elapsed duration across epoch", func(t *testing.T) {
		backend, chain := newROIChainBackend(t, 4, 8)
		b4 := chain.GetBlockByNumber(4)
		b8 := chain.GetBlockByNumber(8)
		require.NotNil(t, b4)
		require.NotNil(t, b8)
		want := int64(b8.Time() - b4.Time())
		require.Greater(t, want, int64(0))

		got := backend.GetEpochDuration()
		require.NotNil(t, got)
		assert.Equal(t, want, got.Int64())
	})

	for _, tc := range []struct {
		name      string
		numBlocks int
		deleteNum uint64
	}{
		{name: "missing second-to-last checkpoint block", numBlocks: 8, deleteNum: 4},
		{name: "missing last checkpoint block", numBlocks: 10, deleteNum: 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := params.TestChainConfig.Clone()
			xdposCfg := params.TestXDPoSMockChainConfig.XDPoS.Clone()
			xdposCfg.Epoch = 4
			xdposCfg.Gap = 2
			cfg.XDPoS = xdposCfg
			db := rawdb.NewMemoryDatabase()
			engine := ethash.NewFaker()
			gspec := &core.Genesis{
				Config:    cfg,
				BaseFee:   big.NewInt(params.InitialBaseFee),
				Timestamp: 1000,
				ExtraData: make([]byte, 32+common.AddressLength+65),
			}
			_, blocks, _ := core.GenerateChainWithGenesis(gspec, engine, tc.numBlocks, func(i int, b *core.BlockGen) {
				b.OffsetTime(10)
			})
			chain, err := core.NewBlockChain(db, nil, gspec, engine, vm.Config{})
			require.NoError(t, err)
			_, err = chain.InsertChain(blocks)
			if err != nil {
				chain.Stop()
				t.Fatalf("InsertChain: %v", err)
			}
			target := chain.GetBlockByNumber(tc.deleteNum)
			chain.Stop()
			require.NotNil(t, target)

			rawdb.DeleteBody(db, target.Hash(), tc.deleteNum)
			reloaded, err := core.NewBlockChain(db, nil, gspec, engine, vm.Config{})
			require.NoError(t, err)
			t.Cleanup(reloaded.Stop)
			require.Nil(t, reloaded.GetBlockByNumber(tc.deleteNum))

			backend := &EthAPIBackend{eth: &Ethereum{blockchain: reloaded, engine: engine}}
			assert.Nil(t, backend.GetEpochDuration())
		})
	}
}
