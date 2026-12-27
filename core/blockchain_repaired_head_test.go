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

package core

import (
	"errors"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/XDCx/tradingstate"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/params"
)

type repairedHeadTradingService struct {
	utils.TradingService
	cache tradingstate.Database
	good  uint64
}

func (s *repairedHeadTradingService) GetTradingStateRoot(block *types.Block, author common.Address) (common.Hash, error) {
	if block.NumberU64() > s.good {
		return common.Hash{}, errors.New("missing trading state")
	}
	return common.Hash{}, nil
}

func (s *repairedHeadTradingService) GetStateCache() tradingstate.Database {
	return s.cache
}

type repairedHeadLendingService struct {
	utils.LendingService
}

// TestNewBlockChainXDPoSRepairRecordsRepairedHead checks that a startup repair
// which lowers the executed head while keeping the on-disk head marker records
// the lowered head and the original marker.
func TestNewBlockChainXDPoSRepairRecordsRepairedHead(t *testing.T) {
	prevRollback := common.RollbackNumber
	common.RollbackNumber = 0
	t.Cleanup(func() { common.RollbackNumber = prevRollback })

	cfg := params.TestXDPoSMockChainConfig.Clone()
	cfg.XDPoS.Epoch = 3
	cfg.XDPoS.Gap = 1
	cfg.XDPoS.SkipV1Validation = true

	extraData := make([]byte, 32)
	for _, signer := range shortEpochMasternodes {
		extraData = append(extraData, signer.Bytes()...)
	}
	genesis := &Genesis{
		Alloc: types.GenesisAlloc{
			common.MasternodeVotingSMCBinary: {Storage: masternodeVotingStorage(shortEpochMasternodes)},
		},
		BaseFee:   big.NewInt(params.InitialBaseFee),
		Config:    cfg,
		ExtraData: extraData,
	}
	db := rawdb.NewMemoryDatabase()
	engine := XDPoS.NewFaker(rawdb.NewMemoryDatabase(), cfg)
	if engine == nil {
		t.Fatal("failed to create the XDPoS faker engine")
	}
	chain, err := NewBlockChain(db, nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	blocks, _ := makeSealedPrefixAndFork(t, cfg, genesis, engine, 4, 4, 0)
	if n, err := chain.InsertChain(blocks); err != nil {
		chain.Stop()
		t.Fatalf("block %d: failed to insert chain: %v", n, err)
	}
	head := blocks[len(blocks)-1]
	repaired := blocks[len(blocks)-2]
	chain.Stop()

	engine.GetXDCXService = func() utils.TradingService {
		return &repairedHeadTradingService{
			cache: tradingstate.NewDatabase(rawdb.NewMemoryDatabase()),
			good:  repaired.NumberU64(),
		}
	}
	engine.GetLendingService = func() utils.LendingService {
		return &repairedHeadLendingService{}
	}

	reopened, err := NewBlockChain(db, nil, genesis, engine, vm.Config{})
	if err != nil {
		t.Fatalf("failed to reopen repaired chain: %v", err)
	}
	defer reopened.Stop()

	if got := reopened.CurrentBlock().Hash(); got != repaired.Hash() {
		t.Fatalf("unexpected repaired current block: have %s want %s", got, repaired.Hash())
	}
	if got := rawdb.ReadHeadBlockHash(db); got != head.Hash() {
		t.Fatalf("on-disk head marker changed: have %s want %s", got, head.Hash())
	}
	gotHead, gotMarker := reopened.RepairedHead()
	if gotHead == nil || gotHead.Hash() != repaired.Hash() || gotHead.Number.Uint64() != repaired.NumberU64() {
		t.Fatalf("RepairedHead head = %v, want block %d %s", gotHead, repaired.NumberU64(), repaired.Hash())
	}
	if gotMarker != head.Hash() {
		t.Fatalf("RepairedHead marker = %s, want %s", gotMarker, head.Hash())
	}
}
