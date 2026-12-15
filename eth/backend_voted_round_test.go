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

package eth

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// newVotedRoundGenesis returns an XDPoS genesis whose chain stays far below the
// first epoch, so neither the v2 engine initialisation nor the XDCX and lending
// state checks of startup repair come into play.
func newVotedRoundGenesis() *core.Genesis {
	key, _ := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	addr := crypto.PubkeyToAddress(key.PublicKey)
	extra := make([]byte, 32+common.AddressLength+crypto.SignatureLength)
	copy(extra[32:], addr[:])
	return &core.Genesis{
		Alloc:     types.GenesisAlloc{addr: {Balance: big.NewInt(1000000000000000)}},
		BaseFee:   big.NewInt(params.InitialBaseFee),
		ExtraData: extra,
		GasLimit:  params.GenesisGasLimit,
		Config:    params.TestXDPoSMockChainConfig,
	}
}

// prepareVotedRoundDatadir persists a six block XDPoS chain on a fresh datadir
// and stores record as the raw highest voted round, then returns the datadir.
// The blocks are written directly: they carry the genesis state root, so every
// one of them has its state and opening the datadir needs no repair.
func prepareVotedRoundDatadir(t *testing.T, gspec *core.Genesis, record []byte) string {
	t.Helper()

	dataDir := t.TempDir()
	n, _, err := bootSetHeadNode(t, dataDir, gspec)
	if err != nil {
		t.Fatalf("can't boot the preparing node: %v", err)
	}
	dbPath := n.ResolvePath("chaindata")
	if err := n.Close(); err != nil {
		t.Fatalf("can't close the preparing node: %v", err)
	}
	db, err := rawdb.NewLevelDBDatabase(dbPath, 0, 0, "", false)
	if err != nil {
		t.Fatalf("can't open the persisted chaindata: %v", err)
	}
	defer db.Close()

	parent := rawdb.ReadHeader(db, rawdb.ReadCanonicalHash(db, 0), 0)
	td := rawdb.ReadTd(db, parent.Hash(), 0)
	for number := uint64(1); number <= 6; number++ {
		header := &types.Header{
			ParentHash:  parent.Hash(),
			UncleHash:   types.EmptyUncleHash,
			Root:        parent.Root,
			TxHash:      types.EmptyTxsHash,
			ReceiptHash: types.EmptyReceiptsHash,
			Difficulty:  big.NewInt(1),
			Number:      new(big.Int).SetUint64(number),
			GasLimit:    parent.GasLimit,
			Time:        parent.Time + 2,
			Extra:       parent.Extra,
			BaseFee:     parent.BaseFee,
		}
		block := types.NewBlockWithHeader(header)
		td = new(big.Int).Add(td, header.Difficulty)
		rawdb.WriteBlock(db, block)
		rawdb.WriteReceipts(db, block.Hash(), number, nil)
		rawdb.WriteTd(db, block.Hash(), number, td)
		rawdb.WriteCanonicalHash(db, block.Hash(), number)
		parent = header
	}
	rawdb.WriteHeadBlockHash(db, parent.Hash())
	rawdb.WriteHeadHeaderHash(db, parent.Hash())
	rawdb.WriteHeadFastBlockHash(db, parent.Hash())

	key := votedRoundKey(t)
	if err := db.Put(key, record); err != nil {
		t.Fatalf("can't store the voted round: %v", err)
	}
	return dataDir
}

// votedRoundKey returns the database key of the highest voted round.
func votedRoundKey(t *testing.T) []byte {
	t.Helper()
	db := rawdb.NewMemoryDatabase()
	if err := rawdb.WriteXdposV2HighestVotedRound(db, 0); err != nil {
		t.Fatal(err)
	}
	it := db.NewIterator(nil, nil)
	defer it.Release()
	if !it.Next() {
		t.Fatal("the voted round was not written")
	}
	return common.CopyBytes(it.Key())
}

// engineVotedRound returns the highest voted round the running engine holds.
func engineVotedRound(t *testing.T, ethservice *Ethereum) types.Round {
	t.Helper()
	engine, ok := ethservice.Engine().(*XDPoS.XDPoS)
	if !ok {
		t.Fatalf("engine is %T, want *XDPoS.XDPoS", ethservice.Engine())
	}
	_, _, _, _, round, _ := engine.EngineV2.GetPropertiesFaker()
	return round
}

// TestSetHeadClearsTheHighestVotedRound checks that the operator rollback at
// startup (--set-head) clears the highest voted round, on disk and in the
// engine, whether the record was readable or not, so that the node can vote in
// the rounds a coordinated network rollback replays. A startup without
// --set-head, and a later rewind such as debug_setHead, must keep it.
func TestSetHeadClearsTheHighestVotedRound(t *testing.T) {
	// RollbackNumber is a package level global; keep the subtests sequential
	// and restore it for the rest of the package.
	prev := common.RollbackNumber
	t.Cleanup(func() { common.RollbackNumber = prev })

	gspec := newVotedRoundGenesis()
	round42 := []byte{0, 0, 0, 0, 0, 0, 0, 42}

	for _, tt := range []struct {
		name   string
		record []byte
	}{
		{"readable record", round42},
		{"malformed record", []byte{1, 2, 3}},
	} {
		t.Run("set-head clears a "+tt.name, func(t *testing.T) {
			dataDir := prepareVotedRoundDatadir(t, gspec, tt.record)
			common.RollbackNumber = -2
			n, ethservice, err := bootSetHeadNode(t, dataDir, gspec)
			if err != nil {
				t.Fatalf("can't boot the rolled back node: %v", err)
			}
			defer n.Close()

			if got := ethservice.BlockChain().CurrentBlock().Number.Uint64(); got != 4 {
				t.Fatalf("head after rollback = %d, want 4", got)
			}
			if has, err := ethservice.ChainDb().Has(votedRoundKey(t)); err != nil || has {
				t.Fatalf("voted round record after rollback: present %v (err %v), want it removed", has, err)
			}
			if got := engineVotedRound(t, ethservice); got != 0 {
				t.Fatalf("engine voted round after rollback = %d, want 0", got)
			}
		})
	}

	// docs/upgrade.md tells an operator whose node stopped between the rollback
	// and the clearing to start it again with the absolute target block: the
	// head already sits there, so the retry rewinds nothing and only clears.
	t.Run("set-head to the current head clears the record", func(t *testing.T) {
		dataDir := prepareVotedRoundDatadir(t, gspec, round42)
		common.RollbackNumber = 0
		n, ethservice, err := bootSetHeadNode(t, dataDir, gspec)
		if err != nil {
			t.Fatalf("can't boot the node: %v", err)
		}
		ethservice.APIBackend.SetHead(4)
		if err := n.Close(); err != nil {
			t.Fatalf("can't close the node: %v", err)
		}

		common.RollbackNumber = 4
		n, ethservice, err = bootSetHeadNode(t, dataDir, gspec)
		if err != nil {
			t.Fatalf("can't boot the node again with the absolute target: %v", err)
		}
		defer n.Close()

		if got := ethservice.BlockChain().CurrentBlock().Number.Uint64(); got != 4 {
			t.Fatalf("head after the retry = %d, want 4", got)
		}
		if has, err := ethservice.ChainDb().Has(votedRoundKey(t)); err != nil || has {
			t.Fatalf("voted round record after the retry: present %v (err %v), want it removed", has, err)
		}
		if got := engineVotedRound(t, ethservice); got != 0 {
			t.Fatalf("engine voted round after the retry = %d, want 0", got)
		}
	})

	t.Run("startup without set-head and debug_setHead keep the record", func(t *testing.T) {
		dataDir := prepareVotedRoundDatadir(t, gspec, round42)
		common.RollbackNumber = 0
		n, ethservice, err := bootSetHeadNode(t, dataDir, gspec)
		if err != nil {
			t.Fatalf("can't boot the node: %v", err)
		}
		defer n.Close()

		check := func(when string) {
			t.Helper()
			round, err := rawdb.ReadXdposV2HighestVotedRound(ethservice.ChainDb())
			if err != nil || round != 42 {
				t.Fatalf("%s: voted round record = (%d, %v), want (42, nil)", when, round, err)
			}
			if got := engineVotedRound(t, ethservice); got != 42 {
				t.Fatalf("%s: engine voted round = %d, want 42", when, got)
			}
		}
		check("after startup")
		ethservice.APIBackend.SetHead(4)
		if got := ethservice.BlockChain().CurrentBlock().Number.Uint64(); got != 4 {
			t.Fatalf("head after debug_setHead = %d, want 4", got)
		}
		check("after debug_setHead")
	})
}
