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

package miner

import (
	"log/slog"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// TestWorkerSpecialTxsAfterBlockGasBurnt verifies B16/F12: when remaining
// block gas drops below minTxGas, EVM-routed special txs (0x90) are skipped
// individually (continue, not break), emitting Warn once per commitTransactions
// call and Debug on subsequent skips, while subsequent 0-gas sign-route txs
// (0x89) are still packed. Also verifies Amsterdam gp.Available(true) /
// TxBaseCost2780 gating.
func TestWorkerSpecialTxsAfterBlockGasBurnt(t *testing.T) {
	const lowGasMsg = "Skipping special transaction, not enough block gas left"

	t.Run("pre-Amsterdam skips low-gas 0x90 with single Warn and packs subsequent 0x89", func(t *testing.T) {
		logs := captureMinerLogs(t)
		f := newSignRulesFixture(t, big.NewInt(1))

		// Build a fresh Work with a small block gas limit (2*TxGas + 5000) so
		// two regular transfers burn 42,000 gas and leave 5,000 < params.TxGas.
		const blockGasLimit = 2*params.TxGas + 5_000
		header := &types.Header{
			ParentHash: f.parent.Hash(),
			Difficulty: big.NewInt(1),
			Number:     big.NewInt(1),
			Time:       f.parent.Time() + 1,
			GasLimit:   blockGasLimit,
		}
		if err := f.worker.makeCurrent(f.parent, header); err != nil {
			t.Fatalf("makeCurrent: %v", err)
		}

		// First batch: burn block gas with two regular transfers.
		transfer0 := f.sign(f.keyD, types.NewTransaction(0, common.HexToAddress("0xaa"), big.NewInt(1), params.TxGas, big.NewInt(1), nil))
		transfer1 := f.sign(f.keyD, types.NewTransaction(1, common.HexToAddress("0xaa"), big.NewInt(1), params.TxGas, big.NewInt(1), nil))
		f.commit(map[common.Address][]*types.Transaction{
			f.payer: {transfer0, transfer1},
		})
		if rem := f.worker.current.gasPool.Available(false); rem >= params.TxGas {
			t.Fatalf("expected remaining gas < %d after burning regular txs, got %d", params.TxGas, rem)
		}

		// Second batch: pass EVM-routed 0x90 special txs BEFORE 0-gas 0x89 sign
		// txs so a broken break instead of continue would strand signA & signB.
		secretData := append(common.Hex2Bytes(common.HexSetSecret), make([]byte, 96)...)
		rand1 := f.sign(f.keyD, types.NewTransaction(2, common.RandomizeSMCBinary, new(big.Int), 200_000, new(big.Int), secretData))
		rand2 := f.sign(f.keyC, types.NewTransaction(0, common.RandomizeSMCBinary, new(big.Int), 200_000, new(big.Int), secretData))
		signA := f.signTx(f.keyA, 0, signTxData(0))
		signB := f.signTx(f.keyB, 0, signTxData(0))

		emptySet, _ := newTransactionsByPriceAndNonce(f.worker.current.signer, nil, nil, nil, f.config, f.worker.current.header.Number)
		f.worker.current.commitTransactions(
			new(event.TypeMux),
			map[common.Address]*big.Int{},
			emptySet,
			types.Transactions{rand1, rand2, signA, signB},
			f.chain,
			&event.Feed{},
		)

		committed := f.committed()
		if committed[rand1.Hash()] || committed[rand2.Hash()] {
			t.Fatal("EVM-routed 0x90 special txs exceeding remaining block gas must be skipped")
		}
		if !committed[signA.Hash()] || !committed[signB.Hash()] {
			t.Fatal("0-gas sign-route txs after skipped EVM-routed special txs must still be packed")
		}
		if warns := logs.count(slog.LevelWarn, lowGasMsg); warns != 1 {
			t.Fatalf("low-gas Warn count = %d, want 1", warns)
		}
		if debugs := logs.count(slog.LevelDebug, lowGasMsg); debugs != 1 {
			t.Fatalf("low-gas Debug count = %d, want 1 (second skip)", debugs)
		}
	})

	t.Run("Amsterdam uses gp.Available(true) and TxBaseCost2780 threshold", func(t *testing.T) {
		logs := captureMinerLogs(t)
		f := newSignRulesFixture(t, big.NewInt(1))
		f.config.AmsterdamBlock = big.NewInt(0)

		header := &types.Header{
			ParentHash: f.parent.Hash(),
			Difficulty: big.NewInt(1),
			Number:     big.NewInt(1),
			Time:       f.parent.Time() + 1,
			GasLimit:   params.XDCGenesisGasLimit,
		}
		if err := f.worker.makeCurrent(f.parent, header); err != nil {
			t.Fatalf("makeCurrent: %v", err)
		}

		// Remaining gas below TxBaseCost2780 triggers the low-gas skip once-Warn
		// while still packing subsequent 0-gas sign txs.
		f.worker.current.gasPool = core.NewGasPool(params.TxBaseCost2780 - 1)

		secretData := append(common.Hex2Bytes(common.HexSetSecret), make([]byte, 96)...)
		rand1 := f.sign(f.keyD, types.NewTransaction(0, common.RandomizeSMCBinary, new(big.Int), 200_000, new(big.Int), secretData))
		rand2 := f.sign(f.keyC, types.NewTransaction(0, common.RandomizeSMCBinary, new(big.Int), 200_000, new(big.Int), secretData))
		signA := f.signTx(f.keyA, 0, signTxData(0))

		emptySet, _ := newTransactionsByPriceAndNonce(f.worker.current.signer, nil, nil, nil, f.config, f.worker.current.header.Number)
		f.worker.current.commitTransactions(
			new(event.TypeMux),
			map[common.Address]*big.Int{},
			emptySet,
			types.Transactions{rand1, rand2, signA},
			f.chain,
			&event.Feed{},
		)

		committed := f.committed()
		if committed[rand1.Hash()] || committed[rand2.Hash()] {
			t.Fatal("Amsterdam low-gas 0x90 special txs must be skipped")
		}
		if !committed[signA.Hash()] {
			t.Fatal("Amsterdam 0-gas sign-route tx after skipped 0x90 must still be packed")
		}
		if warns := logs.count(slog.LevelWarn, lowGasMsg); warns != 1 {
			t.Fatalf("Amsterdam low-gas Warn count = %d, want 1", warns)
		}
		if debugs := logs.count(slog.LevelDebug, lowGasMsg); debugs != 1 {
			t.Fatalf("Amsterdam low-gas Debug count = %d, want 1", debugs)
		}

		// Contrast: with gas in [TxBaseCost2780, TxGas), Amsterdam does NOT
		// trip the low-gas pre-check (minTxGas == TxBaseCost2780, not TxGas).
		logs2 := captureMinerLogs(t)
		f.worker.current.gasPool = core.NewGasPool(params.TxGas - 1)
		f.worker.current.commitTransactions(
			new(event.TypeMux),
			map[common.Address]*big.Int{},
			emptySet,
			types.Transactions{rand1},
			f.chain,
			&event.Feed{},
		)
		if warns := logs2.count(slog.LevelWarn, lowGasMsg); warns != 0 {
			t.Fatalf("Amsterdam with gas >= TxBaseCost2780 should not trip low-gas pre-check: warns = %d, want 0", warns)
		}
	})
}
