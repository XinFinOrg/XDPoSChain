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

package tracetest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/eth/tracers"
	"github.com/XinFinOrg/XDPoSChain/params"

	// Force-load live packages, to trigger registration
	_ "github.com/XinFinOrg/XDPoSChain/eth/tracers/live"
)

type supplyInfoIssuance struct {
	GenesisAlloc *hexutil.Big `json:"genesisAlloc,omitempty"`
	Reward       *hexutil.Big `json:"reward,omitempty"`
	Withdrawals  *hexutil.Big `json:"withdrawals,omitempty"`
}

type supplyInfoBurn struct {
	EIP1559 *hexutil.Big `json:"1559,omitempty"`
	Blob    *hexutil.Big `json:"blob,omitempty"`
	Misc    *hexutil.Big `json:"misc,omitempty"`
}

type supplyInfo struct {
	Issuance *supplyInfoIssuance `json:"issuance,omitempty"`
	Burn     *supplyInfoBurn     `json:"burn,omitempty"`

	// Block info
	Number     uint64      `json:"blockNumber"`
	Hash       common.Hash `json:"hash"`
	ParentHash common.Hash `json:"parentHash"`
}

func emptyBlockGenerationFunc(b *core.BlockGen) {}

// TestSupplyOmittedFields checks that the genesis entry of a chain with an empty
// allocation carries no supply fields at all.
func TestSupplyOmittedFields(t *testing.T) {
	config := *params.TestChainConfig
	gspec := &core.Genesis{
		Config:  &config,
		BaseFee: big.NewInt(params.InitialBaseFee),
	}

	out, chain, err := testSupplyTracer(t, gspec, emptyBlockGenerationFunc, 1)
	if err != nil {
		t.Fatalf("failed to test supply tracer: %v", err)
	}

	expected := supplyInfo{
		Number:     0,
		Hash:       chain.Genesis().Hash(),
		ParentHash: common.Hash{},
	}

	compareAsJSON(t, expected, out[expected.Number])
}

// TestSupplyGenesisAlloc checks that the genesis allocation is reported as
// issuance on the genesis entry.
func TestSupplyGenesisAlloc(t *testing.T) {
	var (
		key1, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		key2, _ = crypto.HexToECDSA("8a1f9a8f95be41cd7ccb6168179afb4504aefe388d1e14474d32c45c72ce7b7a")
		addr1   = crypto.PubkeyToAddress(key1.PublicKey)
		addr2   = crypto.PubkeyToAddress(key2.PublicKey)
		eth1    = new(big.Int).Mul(common.Big1, big.NewInt(params.Ether))

		config = *params.AllEthashProtocolChanges

		gspec = &core.Genesis{
			Config: &config,
			Alloc: types.GenesisAlloc{
				addr1: {Balance: eth1},
				addr2: {Balance: eth1},
			},
		}
	)

	out, chain, err := testSupplyTracer(t, gspec, emptyBlockGenerationFunc, 1)
	if err != nil {
		t.Fatalf("failed to test supply tracer: %v", err)
	}

	expected := supplyInfo{
		Issuance: &supplyInfoIssuance{
			GenesisAlloc: (*hexutil.Big)(new(big.Int).Mul(common.Big2, big.NewInt(params.Ether))),
		},
		Number:     0,
		Hash:       chain.Genesis().Hash(),
		ParentHash: common.Hash{},
	}

	compareAsJSON(t, expected, out[expected.Number])
}

// TestSupplyRewards checks that the block reward of an ethash chain is reported
// as issuance. Upstream pins 2 ETH, this tree pays ethash.ByzantiumBlockReward
// (3 ETH) because it has no Constantinople reward step.
func TestSupplyRewards(t *testing.T) {
	config := *params.AllEthashProtocolChanges
	gspec := &core.Genesis{
		Config: &config,
	}

	out, chain, err := testSupplyTracer(t, gspec, emptyBlockGenerationFunc, 1)
	if err != nil {
		t.Fatalf("failed to test supply tracer: %v", err)
	}

	head := chain.CurrentBlock()
	expected := supplyInfo{
		Issuance: &supplyInfoIssuance{
			Reward: (*hexutil.Big)(new(big.Int).Set(ethash.ByzantiumBlockReward)),
		},
		Number:     1,
		Hash:       head.Hash(),
		ParentHash: head.ParentHash,
	}

	compareAsJSON(t, expected, out[expected.Number])
}

// TestSupplyRewardsWithUncle checks that the reward of an uncle is reported as
// issuance together with the block reward and the uncle-inclusion reward.
func TestSupplyRewardsWithUncle(t *testing.T) {
	config := *params.AllEthashProtocolChanges
	gspec := &core.Genesis{
		Config: &config,
	}

	// Base reward for the miner
	baseReward := new(big.Int).Set(ethash.ByzantiumBlockReward)
	// Miner reward for uncle inclusion is 1/32 of the base reward
	uncleInclusionReward := new(big.Int).Rsh(baseReward, 5)
	// Uncle miner reward for an uncle that is 1 block behind is 7/8 of the base reward
	uncleReward := new(big.Int).Mul(big.NewInt(7), baseReward)
	uncleReward.Rsh(uncleReward, 3)
	totalReward := new(big.Int).Add(baseReward, uncleInclusionReward)
	totalReward.Add(totalReward, uncleReward)

	// Generate a new chain where block 3 includes an uncle
	uncleGenerationFunc := func(b *core.BlockGen) {
		if b.Number().Uint64() == 3 {
			prevBlock := b.PrevBlock(1) // Block 2
			uncle := types.CopyHeader(prevBlock.Header())
			uncle.Extra = []byte("uncle!")
			b.AddUncle(uncle)
		}
	}

	out, chain, err := testSupplyTracer(t, gspec, uncleGenerationFunc, 3)
	if err != nil {
		t.Fatalf("failed to test supply tracer: %v", err)
	}

	head := chain.CurrentBlock()
	expected := supplyInfo{
		Issuance: &supplyInfoIssuance{
			Reward: (*hexutil.Big)(totalReward),
		},
		Number:     3,
		Hash:       head.Hash(),
		ParentHash: head.ParentHash,
	}
	compareAsJSON(t, expected, out[expected.Number])
}

// receiptGasUsed returns the gas the block's transactions paid for, the total
// the supply tracer burns. From Amsterdam on it differs from the header's gas
// used: EIP-7778 leaves the refunds in the receipt, and EIP-8037 adds the state
// gas charged to the sender.
func receiptGasUsed(t *testing.T, chain *core.BlockChain, head *types.Header) uint64 {
	t.Helper()

	var used uint64
	for _, receipt := range chain.GetReceiptsByHash(head.Hash()) {
		used += receipt.GasUsed
	}
	return used
}

// TestSupplyEip1559Burn checks that the base fee of a block with a dynamic fee
// transaction is reported as burnt.
func TestSupplyEip1559Burn(t *testing.T) {
	var (
		config = *params.AllEthashProtocolChanges

		aa = common.HexToAddress("0x000000000000000000000000000000000000aaaa")
		// A sender who makes transactions, has some eth1
		key1, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr1   = crypto.PubkeyToAddress(key1.PublicKey)
		eth1    = new(big.Int).Mul(common.Big1, big.NewInt(params.Ether))
		// params.InitialBaseFee is 12.5 gwei here, so the fee cap stays above it.
		gasFeeCap = new(big.Int).Mul(big.NewInt(20), big.NewInt(params.GWei))
		gasTipCap = new(big.Int).Mul(big.NewInt(2), big.NewInt(params.GWei))

		gspec = &core.Genesis{
			Config:  &config,
			BaseFee: big.NewInt(params.InitialBaseFee),
			Alloc: types.GenesisAlloc{
				addr1: {Balance: eth1},
			},
		}
	)

	signer := types.LatestSigner(gspec.Config)

	eip1559BlockGenerationFunc := func(b *core.BlockGen) {
		tx, err := types.SignTx(types.NewTx(&types.DynamicFeeTx{
			ChainID:   gspec.Config.ChainID,
			Nonce:     0,
			To:        &aa,
			Gas:       21000,
			GasFeeCap: gasFeeCap,
			GasTipCap: gasTipCap,
		}), signer, key1)
		if err != nil {
			t.Fatalf("failed to sign transaction: %v", err)
		}
		b.AddTx(tx)
	}

	out, chain, err := testSupplyTracer(t, gspec, eip1559BlockGenerationFunc, 1)
	if err != nil {
		t.Fatalf("failed to test supply tracer: %v", err)
	}

	var (
		head     = chain.CurrentBlock()
		burn     = new(big.Int).Mul(new(big.Int).SetUint64(receiptGasUsed(t, chain, head)), head.BaseFee)
		expected = supplyInfo{
			Issuance: &supplyInfoIssuance{
				Reward: (*hexutil.Big)(new(big.Int).Set(ethash.ByzantiumBlockReward)),
			},
			Burn: &supplyInfoBurn{
				EIP1559: (*hexutil.Big)(burn),
			},
			Number:     1,
			Hash:       head.Hash(),
			ParentHash: head.ParentHash,
		}
	)

	compareAsJSON(t, expected, out[expected.Number])
}

// TestSupplyEip1559BurnAmsterdam checks that the EIP-1559 burn is the base fee
// times the gas the transactions paid for. From Amsterdam on, the header's gas
// used counts gas before refunds (EIP-7778) and no longer equals it.
func TestSupplyEip1559BurnAmsterdam(t *testing.T) {
	var (
		config = *params.AllEthashProtocolChanges

		contract  = common.HexToAddress("0x00000000000000000000000000000000000000cc")
		key1, _   = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr1     = crypto.PubkeyToAddress(key1.PublicKey)
		eth1      = new(big.Int).Mul(common.Big1, big.NewInt(params.Ether))
		gasFeeCap = new(big.Int).Mul(big.NewInt(20), big.NewInt(params.GWei))
		gasTipCap = new(big.Int).Mul(big.NewInt(2), big.NewInt(params.GWei))

		gspec = &core.Genesis{
			Config:  &config,
			BaseFee: big.NewInt(params.InitialBaseFee),
			Alloc: types.GenesisAlloc{
				addr1: {Balance: eth1},
				contract: {
					// SSTORE(0, 0): clearing a non-zero slot earns a refund, which
					// EIP-7778 leaves in the receipt gas but excludes from the header.
					Code:    common.FromHex("0x6000600055"),
					Storage: map[common.Hash]common.Hash{{}: common.HexToHash("0x01")},
					Balance: new(big.Int),
				},
			},
		}
	)
	signer := types.LatestSigner(gspec.Config)

	refundBlockGenerationFunc := func(b *core.BlockGen) {
		tx, err := types.SignTx(types.NewTx(&types.DynamicFeeTx{
			ChainID:   gspec.Config.ChainID,
			Nonce:     0,
			To:        &contract,
			Gas:       100_000,
			GasFeeCap: gasFeeCap,
			GasTipCap: gasTipCap,
		}), signer, key1)
		if err != nil {
			t.Fatalf("failed to sign transaction: %v", err)
		}
		b.AddTx(tx)
	}

	out, chain, err := testSupplyTracer(t, gspec, refundBlockGenerationFunc, 1)
	if err != nil {
		t.Fatalf("failed to test supply tracer: %v", err)
	}

	var (
		head     = chain.CurrentBlock()
		receipts = chain.GetReceiptsByHash(head.Hash())
	)
	if len(receipts) != 1 {
		t.Fatalf("got %d receipts, want 1", len(receipts))
	}
	if head.GasUsed == receipts[0].GasUsed {
		t.Fatalf("header gas used equals the receipt gas used (%d), the test does not cover Amsterdam accounting", head.GasUsed)
	}
	expected := supplyInfo{
		Issuance: &supplyInfoIssuance{
			Reward: (*hexutil.Big)(new(big.Int).Set(ethash.ByzantiumBlockReward)),
		},
		Burn: &supplyInfoBurn{
			EIP1559: (*hexutil.Big)(new(big.Int).Mul(new(big.Int).SetUint64(receipts[0].GasUsed), head.BaseFee)),
		},
		Number:     1,
		Hash:       head.Hash(),
		ParentHash: head.ParentHash,
	}
	compareAsJSON(t, expected, out[expected.Number])
}

// Tests fund retrieval after contract's selfdestruct.
// Contract A calls contract B which selfdestructs, but B receives eth1
// after the selfdestruct opcode executes from Contract A.
// Only the post-Cancun path exists here (EIP-6780 is always on), so the ether
// sent in between stays with B instead of being burnt.
func TestSupplySelfdestruct(t *testing.T) {
	var (
		config = *params.TestChainConfig

		aa       = common.HexToAddress("0x1111111111111111111111111111111111111111")
		bb       = common.HexToAddress("0x2222222222222222222222222222222222222222")
		dad      = common.HexToAddress("0x0000000000000000000000000000000000000dad")
		key1, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr1    = crypto.PubkeyToAddress(key1.PublicKey)
		gwei5    = new(big.Int).Mul(big.NewInt(5), big.NewInt(params.GWei))
		eth1     = new(big.Int).Mul(common.Big1, big.NewInt(params.Ether))
		gasPrice = new(big.Int).Mul(big.NewInt(20), big.NewInt(params.GWei))

		gspec = &core.Genesis{
			Config:  &config,
			BaseFee: big.NewInt(params.InitialBaseFee),
			Alloc: types.GenesisAlloc{
				addr1: {Balance: eth1},
				aa: {
					Code:    common.FromHex("0x61face60f01b6000527322222222222222222222222222222222222222226000806002600080855af160008103603457600080fd5b60008060008034865af1905060008103604c57600080fd5b5050"),
					Balance: big.NewInt(0),
				},
				bb: {
					Code:    common.FromHex("0x6000357fface000000000000000000000000000000000000000000000000000000000000808203602f57610dad80ff5b5050"),
					Nonce:   0,
					Balance: eth1,
				},
			},
		}
	)

	signer := types.LatestSigner(gspec.Config)

	testBlockGenerationFunc := func(b *core.BlockGen) {
		tx, err := types.SignTx(types.NewTx(&types.LegacyTx{
			Nonce:    0,
			To:       &aa,
			Value:    gwei5,
			Gas:      1_000_000,
			GasPrice: gasPrice,
		}), signer, key1)
		if err != nil {
			t.Fatalf("failed to sign transaction: %v", err)
		}
		b.AddTx(tx)
	}

	out, chain, err := testSupplyTracer(t, gspec, testBlockGenerationFunc, 1)
	if err != nil {
		t.Fatalf("failed to test supply tracer: %v", err)
	}

	// Check balance at state:
	// 1. 0x0000...000dad has 1 ether
	// 2. A has 0 ether
	// 3. B has 5 gwei
	statedb, err := chain.State()
	if err != nil {
		t.Fatalf("failed to open head state: %v", err)
	}
	if got, exp := statedb.GetBalance(dad), eth1; got.Cmp(exp) != 0 {
		t.Fatalf("address %q balance, got %v exp %v", dad, got, exp)
	}
	if got, exp := statedb.GetBalance(aa), common.Big0; got.Cmp(exp) != 0 {
		t.Fatalf("address %q balance, got %v exp %v", aa, got, exp)
	}
	if got, exp := statedb.GetBalance(bb), gwei5; got.Cmp(exp) != 0 {
		t.Fatalf("address %q balance, got %v exp %v", bb, got, exp)
	}

	head := chain.CurrentBlock()
	expected := supplyInfo{
		// The ethash engine pays a block reward, upstream's post-merge blocks do not.
		Issuance: &supplyInfoIssuance{
			Reward: (*hexutil.Big)(new(big.Int).Set(ethash.ByzantiumBlockReward)),
		},
		Burn: &supplyInfoBurn{
			EIP1559: (*hexutil.Big)(new(big.Int).Mul(new(big.Int).SetUint64(receiptGasUsed(t, chain, head)), head.BaseFee)),
		},
		Number:     1,
		Hash:       head.Hash(),
		ParentHash: head.ParentHash,
	}

	compareAsJSON(t, expected, out[expected.Number])
}

// Tests selfdestructing contract to send its balance to itself.
// It tests both cases of selfdestructing succeeding and being reverted.
//   - Contract A calls B and D.
//   - Contract B selfdestructs and sends the eth1 to itself.
//   - Contract C selfdestructs and sends the eth1 to itself.
//   - Contract D calls C and reverts (the selfdestruct of C has to be
//     reverted as well).
//
// EIP-6780 is always on here, so a pre-existing contract keeps its balance and
// nothing is burnt.
func TestSupplySelfdestructItselfAndRevert(t *testing.T) {
	var (
		config = *params.TestChainConfig

		aa       = common.HexToAddress("0x1111111111111111111111111111111111111111")
		bb       = common.HexToAddress("0x2222222222222222222222222222222222222222")
		cc       = common.HexToAddress("0x3333333333333333333333333333333333333333")
		dd       = common.HexToAddress("0x4444444444444444444444444444444444444444")
		key1, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr1    = crypto.PubkeyToAddress(key1.PublicKey)
		eth1     = new(big.Int).Mul(common.Big1, big.NewInt(params.Ether))
		eth2     = new(big.Int).Mul(common.Big2, big.NewInt(params.Ether))
		eth5     = new(big.Int).Mul(big.NewInt(5), big.NewInt(params.Ether))
		gasPrice = new(big.Int).Mul(big.NewInt(20), big.NewInt(params.GWei))

		gspec = &core.Genesis{
			Config:  &config,
			BaseFee: big.NewInt(params.InitialBaseFee),
			Alloc: types.GenesisAlloc{
				addr1: {Balance: eth1},
				aa: {
					// Contract code in YUL:
					//
					// object "ContractA" {
					// 	code {
					// 			let B := 0x2222222222222222222222222222222222222222
					// 			let D := 0x4444444444444444444444444444444444444444

					// 			// Call to Contract B
					// 			let resB:= call(gas(), B, 0, 0x0, 0x0, 0, 0)

					// 			// Call to Contract D
					// 			let resD := call(gas(), D, 0, 0x0, 0x0, 0, 0)
					// 	}
					// }
					Code:    common.FromHex("0x73222222222222222222222222222222222222222273444444444444444444444444444444444444444460006000600060006000865af160006000600060006000865af150505050"),
					Balance: common.Big0,
				},
				bb: {
					// Contract code in YUL:
					//
					// object "ContractB" {
					// 	code {
					// 			let self := address()
					// 			selfdestruct(self)
					// 	}
					// }
					Code:    common.FromHex("0x3080ff50"),
					Balance: eth5,
				},
				cc: {
					Code:    common.FromHex("0x3080ff50"),
					Balance: eth1,
				},
				dd: {
					// Contract code in YUL:
					//
					// object "ContractD" {
					// 	code {
					// 			let C := 0x3333333333333333333333333333333333333333

					// 			// Call to Contract C
					// 			let resC := call(gas(), C, 0, 0x0, 0x0, 0, 0)

					// 			// Revert
					// 			revert(0, 0)
					// 	}
					// }
					Code:    common.FromHex("0x73333333333333333333333333333333333333333360006000600060006000855af160006000fd5050"),
					Balance: eth2,
				},
			},
		}
	)

	signer := types.LatestSigner(gspec.Config)

	testBlockGenerationFunc := func(b *core.BlockGen) {
		tx, err := types.SignTx(types.NewTx(&types.LegacyTx{
			Nonce:    0,
			To:       &aa,
			Value:    common.Big0,
			Gas:      150000,
			GasPrice: gasPrice,
		}), signer, key1)
		if err != nil {
			t.Fatalf("failed to sign transaction: %v", err)
		}
		b.AddTx(tx)
	}

	out, chain, err := testSupplyTracer(t, gspec, testBlockGenerationFunc, 1)
	if err != nil {
		t.Fatalf("failed to test supply tracer: %v", err)
	}

	statedb, err := chain.State()
	if err != nil {
		t.Fatalf("failed to open head state: %v", err)
	}
	if got, exp := statedb.GetBalance(aa), common.Big0; got.Cmp(exp) != 0 {
		t.Fatalf("address %q balance, got %v exp %v", aa, got, exp)
	}
	if got, exp := statedb.GetBalance(bb), eth5; got.Cmp(exp) != 0 {
		t.Fatalf("address %q balance, got %v exp %v", bb, got, exp)
	}
	if got, exp := statedb.GetBalance(cc), eth1; got.Cmp(exp) != 0 {
		t.Fatalf("address %q balance, got %v exp %v", cc, got, exp)
	}
	if got, exp := statedb.GetBalance(dd), eth2; got.Cmp(exp) != 0 {
		t.Fatalf("address %q balance, got %v exp %v", dd, got, exp)
	}

	head := chain.CurrentBlock()
	expected := supplyInfo{
		Issuance: &supplyInfoIssuance{
			Reward: (*hexutil.Big)(new(big.Int).Set(ethash.ByzantiumBlockReward)),
		},
		Burn: &supplyInfoBurn{
			EIP1559: (*hexutil.Big)(new(big.Int).Mul(new(big.Int).SetUint64(receiptGasUsed(t, chain, head)), head.BaseFee)),
		},
		Number:     1,
		Hash:       head.Hash(),
		ParentHash: head.ParentHash,
	}

	compareAsJSON(t, expected, out[expected.Number])
}

// Both tests below cover the only self-destruct that still burns under
// EIP-6780: a contract created and destroyed inside one transaction. Amsterdam
// has to be off, because EIP-8246 keeps that balance instead of burning it.

// factoryBurnCode creates a child contract with 1 ETH whose init code
// self-destructs to itself, then sends another 0.5 ETH to the address of the
// destroyed child, so 1.5 ETH has to be burnt.
const factoryBurnCode = "0x6130ff6000526002601e670de0b6b3a7640000f060006000600060006706f05b59d3b20000855af100"

// factoryRevertCode creates the same child and then reverts the transaction.
const factoryRevertCode = "0x6130ff6000526002601e670de0b6b3a7640000f060006000fd"

// TestSupplySelfdestructCreatedInTx checks that a self-destruct of a contract
// created in the same transaction burns both halves: 1 ETH cleared and 0.5 ETH
// paid in afterwards.
func TestSupplySelfdestructCreatedInTx(t *testing.T) {
	var (
		factory  = common.HexToAddress("0x1111111111111111111111111111111111111111")
		key1, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr1    = crypto.PubkeyToAddress(key1.PublicKey)
		eth1     = new(big.Int).Mul(common.Big1, big.NewInt(params.Ether))
		eth2     = new(big.Int).Mul(common.Big2, big.NewInt(params.Ether))
		gasPrice = new(big.Int).Mul(big.NewInt(20), big.NewInt(params.GWei))

		config = *params.TestChainConfig
	)
	config.AmsterdamBlock = nil

	gspec := &core.Genesis{
		Config:  &config,
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc: types.GenesisAlloc{
			addr1:   {Balance: eth1},
			factory: {Code: common.FromHex(factoryBurnCode), Balance: eth2},
		},
	}

	signer := types.LatestSigner(gspec.Config)

	testBlockGenerationFunc := func(b *core.BlockGen) {
		tx, err := types.SignTx(types.NewTx(&types.LegacyTx{
			Nonce:    0,
			To:       &factory,
			Value:    common.Big0,
			Gas:      200000,
			GasPrice: gasPrice,
		}), signer, key1)
		if err != nil {
			t.Fatalf("failed to sign transaction: %v", err)
		}
		b.AddTx(tx)
	}

	out, chain, err := testSupplyTracer(t, gspec, testBlockGenerationFunc, 1)
	if err != nil {
		t.Fatalf("failed to test supply tracer: %v", err)
	}

	statedb, err := chain.State()
	if err != nil {
		t.Fatalf("failed to open head state: %v", err)
	}
	child := crypto.CreateAddress(factory, 0)
	if statedb.Exist(child) {
		t.Fatalf("destroyed child %q still exists", child)
	}
	// 2 ETH funded, 1 ETH into the child, 0.5 ETH sent to it afterwards.
	if got, exp := statedb.GetBalance(factory), new(big.Int).Rsh(eth1, 1); got.Cmp(exp) != 0 {
		t.Fatalf("factory %q balance, got %v exp %v", factory, got, exp)
	}
	// Pin that the factory call succeeded, or the missing burn would prove nothing.
	block := chain.GetBlockByNumber(1)
	if receipts := chain.GetReceiptsByHash(block.Hash()); len(receipts) != 1 || receipts[0].Status != types.ReceiptStatusSuccessful {
		t.Fatalf("factory transaction did not succeed: %v", receipts)
	}

	head := chain.CurrentBlock()
	expected := supplyInfo{
		Issuance: &supplyInfoIssuance{
			Reward: (*hexutil.Big)(new(big.Int).Set(ethash.ByzantiumBlockReward)),
		},
		Burn: &supplyInfoBurn{
			EIP1559: (*hexutil.Big)(new(big.Int).Mul(new(big.Int).SetUint64(receiptGasUsed(t, chain, head)), head.BaseFee)),
			// The destruct cleared 1 ETH and the transfer afterwards added 0.5 ETH.
			Misc: (*hexutil.Big)(new(big.Int).Add(eth1, new(big.Int).Rsh(eth1, 1))),
		},
		Number:     1,
		Hash:       head.Hash(),
		ParentHash: head.ParentHash,
	}

	compareAsJSON(t, expected, out[expected.Number])
}

// TestSupplySelfdestructCreatedInTxReverted checks that a self-destruct of a
// contract created and reverted in the same transaction reports no misc burn.
func TestSupplySelfdestructCreatedInTxReverted(t *testing.T) {
	var (
		factory  = common.HexToAddress("0x1111111111111111111111111111111111111111")
		key1, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		addr1    = crypto.PubkeyToAddress(key1.PublicKey)
		eth1     = new(big.Int).Mul(common.Big1, big.NewInt(params.Ether))
		eth2     = new(big.Int).Mul(common.Big2, big.NewInt(params.Ether))
		gasPrice = new(big.Int).Mul(big.NewInt(20), big.NewInt(params.GWei))

		config = *params.TestChainConfig
	)
	config.AmsterdamBlock = nil

	gspec := &core.Genesis{
		Config:  &config,
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc: types.GenesisAlloc{
			addr1:   {Balance: eth1},
			factory: {Code: common.FromHex(factoryRevertCode), Balance: eth2},
		},
	}

	signer := types.LatestSigner(gspec.Config)

	testBlockGenerationFunc := func(b *core.BlockGen) {
		tx, err := types.SignTx(types.NewTx(&types.LegacyTx{
			Nonce:    0,
			To:       &factory,
			Value:    common.Big0,
			Gas:      200000,
			GasPrice: gasPrice,
		}), signer, key1)
		if err != nil {
			t.Fatalf("failed to sign transaction: %v", err)
		}
		b.AddTx(tx)
	}

	out, chain, err := testSupplyTracer(t, gspec, testBlockGenerationFunc, 1)
	if err != nil {
		t.Fatalf("failed to test supply tracer: %v", err)
	}

	statedb, err := chain.State()
	if err != nil {
		t.Fatalf("failed to open head state: %v", err)
	}
	if statedb.Exist(crypto.CreateAddress(factory, 0)) {
		t.Fatalf("reverted child of %q exists", factory)
	}
	if got, exp := statedb.GetBalance(factory), eth2; got.Cmp(exp) != 0 {
		t.Fatalf("factory %q balance, got %v exp %v", factory, got, exp)
	}
	// Pin that the factory call reverted, or the missing burn would prove nothing.
	block := chain.GetBlockByNumber(1)
	if receipts := chain.GetReceiptsByHash(block.Hash()); len(receipts) != 1 || receipts[0].Status != types.ReceiptStatusFailed {
		t.Fatalf("factory transaction did not revert: %v", receipts)
	}

	head := chain.CurrentBlock()
	expected := supplyInfo{
		Issuance: &supplyInfoIssuance{
			Reward: (*hexutil.Big)(new(big.Int).Set(ethash.ByzantiumBlockReward)),
		},
		Burn: &supplyInfoBurn{
			EIP1559: (*hexutil.Big)(new(big.Int).Mul(new(big.Int).SetUint64(receiptGasUsed(t, chain, head)), head.BaseFee)),
		},
		Number:     1,
		Hash:       head.Hash(),
		ParentHash: head.ParentHash,
	}

	compareAsJSON(t, expected, out[expected.Number])
}

// testSupplyTracer imports numBlocks into a fresh chain with the supply tracer
// attached and returns the JSON lines it wrote. The chain is stopped from
// t.Cleanup because the callers still read its head state.
func testSupplyTracer(t *testing.T, genesis *core.Genesis, gen func(b *core.BlockGen), numBlocks int) ([]supplyInfo, *core.BlockChain, error) {
	t.Helper()

	var (
		engine = ethash.NewFaker()
		dir    = t.TempDir()
	)
	tracer, err := tracers.LiveDirectory.New("supply", json.RawMessage(fmt.Sprintf(`{"path":%q}`, filepath.ToSlash(dir))))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create supply tracer: %v", err)
	}
	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), &core.CacheConfig{TrieDirtyDisabled: true}, genesis, engine, vm.Config{Tracer: tracer})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create tester chain: %v", err)
	}
	t.Cleanup(chain.Stop)

	_, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, numBlocks, func(_ int, b *core.BlockGen) {
		b.SetCoinbase(common.Address{1})
		gen(b)
	})
	if n, err := chain.InsertChain(blocks); err != nil {
		return nil, chain, fmt.Errorf("block %d: failed to insert into chain: %v", n, err)
	}

	// One line for the genesis block and one per imported block.
	file, err := os.Open(filepath.Join(dir, "supply.jsonl"))
	if err != nil {
		return nil, chain, fmt.Errorf("failed to open output file: %v", err)
	}
	defer file.Close()

	var output []supplyInfo
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var info supplyInfo
		if err := json.Unmarshal(scanner.Bytes(), &info); err != nil {
			return nil, chain, fmt.Errorf("failed to unmarshal result: %v", err)
		}
		output = append(output, info)
	}
	if err := scanner.Err(); err != nil {
		return nil, chain, fmt.Errorf("failed to read output file: %v", err)
	}
	if len(output) != numBlocks+1 {
		return nil, chain, fmt.Errorf("got %d supply entries, want %d", len(output), numBlocks+1)
	}
	return output, chain, nil
}

func compareAsJSON(t *testing.T, expected interface{}, actual interface{}) {
	t.Helper()
	want, err := json.Marshal(expected)
	if err != nil {
		t.Fatalf("failed to marshal expected value to JSON: %v", err)
	}
	have, err := json.Marshal(actual)
	if err != nil {
		t.Fatalf("failed to marshal actual value to JSON: %v", err)
	}
	if !bytes.Equal(want, have) {
		t.Fatalf("incorrect supply info:\nwant %s\nhave %s", string(want), string(have))
	}
}
