// Copyright 2026 The go-ethereum Authors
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

package core

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/trie"
)

// TestStatePrefetcherToleratesNilStateDB pins the nil StateDB guard of
// statePrefetcher.Prefetch. A nil state used to reach the prefetcher and panic
// in its goroutine (issue #1738, the path #1742 left open: StateDB.Finalise on
// a nil receiver), which takes the whole node down because that goroutine
// installs no recover and an unrecovered panic ends the process.
func TestStatePrefetcherToleratesNilStateDB(t *testing.T) {
	t.Parallel()

	gspec := &Genesis{BaseFee: big.NewInt(params.InitialBaseFee), Config: params.AllEthashProtocolChanges}
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()

	// An empty block is enough: with the guard in place the prefetcher returns
	// before it looks at the state, without it the final IntermediateRoot call
	// dereferences the nil state in Finalise.
	block := types.NewBlock(&types.Header{Number: big.NewInt(1), GasLimit: 100_000}, nil, nil, trie.NewStackTrie(nil))

	newStatePrefetcher(chain.Config(), chain, chain.Engine()).Prefetch(block, nil, vm.Config{}, nil)
}

// TestStatePrefetcherBoundsGasByBlock pins that the prefetcher does not execute
// a followup block's transaction with more gas than the block allows. A followup
// block has not been validated when the prefetch starts, so it can carry such a
// transaction; without the block-sized gas pool the EVM would run it.
func TestStatePrefetcherBoundsGasByBlock(t *testing.T) {
	t.Parallel()

	var (
		key, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr   = crypto.PubkeyToAddress(key.PublicKey)
		to     = common.HexToAddress("0x000000000000000000000000000000000000aaaa")
		config = params.AllEthashProtocolChanges
		gspec  = &Genesis{
			Config:  config,
			BaseFee: big.NewInt(params.InitialBaseFee),
			Alloc: types.GenesisAlloc{
				addr: {Balance: big.NewInt(params.Ether)},
			},
		}
	)
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatalf("failed to create chain: %v", err)
	}
	defer chain.Stop()

	statedb, err := chain.StateAt(chain.Genesis().Root())
	if err != nil {
		t.Fatalf("failed to open genesis state: %v", err)
	}
	// The transaction asks for ten times the block's gas limit.
	tx := types.MustSignNewTx(key, types.LatestSigner(config), &types.LegacyTx{
		Nonce:    0,
		To:       &to,
		Gas:      1_000_000,
		GasPrice: big.NewInt(params.InitialBaseFee),
		Value:    new(big.Int),
	})
	block := types.NewBlock(&types.Header{
		Number:     big.NewInt(1),
		ParentHash: chain.Genesis().Hash(),
		GasLimit:   100_000,
		BaseFee:    big.NewInt(params.InitialBaseFee),
	}, &types.Body{Transactions: []*types.Transaction{tx}}, nil, trie.NewStackTrie(nil))

	var entered int
	hooks := &tracing.Hooks{
		OnEnter: func(depth int, typ byte, from, to common.Address, input []byte, gas uint64, value *big.Int) {
			entered++
		},
	}
	newStatePrefetcher(chain.Config(), chain, chain.Engine()).Prefetch(block, statedb, vm.Config{Tracer: hooks}, nil)
	if entered != 0 {
		t.Fatalf("prefetcher executed the oversized transaction %d time(s), want 0", entered)
	}
}
