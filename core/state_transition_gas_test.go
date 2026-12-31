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
	"bytes"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

// txGasEvent is one transaction-level gas change as a tracer observes it: the
// balance before and after the change in both dimensions, plus the reason.
type txGasEvent struct {
	old, new           uint64
	oldState, newState uint64
	reason             tracing.GasChangeReason
}

// txev builds an event whose state dimension is zero, the only value it can
// take on this tree: the state dimension is never written before Amsterdam.
func txev(old, new uint64, reason tracing.GasChangeReason) txGasEvent {
	return txGasEvent{old: old, new: new, reason: reason}
}

// checkTxGasEvents compares the events one by one, so a wrong balance, a
// reordered stream and a state dimension carrying a value all fail here.
func checkTxGasEvents(t *testing.T, what string, have, want []txGasEvent) {
	t.Helper()
	if len(have) != len(want) {
		t.Fatalf("%s: have %d events, want %d (all: %v)", what, len(have), len(want), have)
	}
	for i := range want {
		if have[i] != want[i] {
			t.Fatalf("%s: event %d: have %+v, want %+v (all: %v)", what, i, have[i], want[i], have)
		}
	}
}

// TestTxGasChangeStream pins the transaction-level gas stream on both sides of
// Amsterdam: the initial balance, the intrinsic gas, the calldata floor, the
// refunds and the leftover return. Each stream is spelled out verbatim for a
// V1-only and a V2-only tracer, so a dispatch path that drops V2, or a balance
// that is reported wrong on both, fails here.
func TestTxGasChangeStream(t *testing.T) {
	contract := common.HexToAddress("0x2222222222222222222222222222222222222222")
	clearSlot := []byte{byte(vm.PUSH1), 0x00, byte(vm.PUSH1), 0x00, byte(vm.SSTORE), byte(vm.STOP)}
	cases := []struct {
		name    string
		data    []byte
		to      *common.Address
		prepare func(*state.StateDB)
		want    map[bool][]txGasEvent // key: Amsterdam scheduled
	}{
		{
			"transfer", nil, nil, nil,
			map[bool][]txGasEvent{
				false: {
					txev(0, 100_000, tracing.GasChangeTxInitialBalance),
					txev(100_000, 79_000, tracing.GasChangeTxIntrinsicGas),
					txev(79_000, 0, tracing.GasChangeTxGasForwarded),
					txev(0, 79_000, tracing.GasChangeCallInitialBalance),
					txev(79_000, 0, tracing.GasChangeCallLeftOverReturned),
					txev(0, 79_000, tracing.GasChangeCallLeftOverRefunded),
					txev(79_000, 79_000, tracing.GasChangeTxRefunds),
					txev(79_000, 0, tracing.GasChangeTxLeftOverReturned),
				},
				true: {
					txev(0, 100_000, tracing.GasChangeTxInitialBalance),
					txev(100_000, 85_000, tracing.GasChangeTxIntrinsicGas),
					txev(85_000, 0, tracing.GasChangeTxGasForwarded),
					txev(0, 85_000, tracing.GasChangeCallInitialBalance),
					txev(85_000, 0, tracing.GasChangeCallLeftOverReturned),
					txev(0, 85_000, tracing.GasChangeCallLeftOverRefunded),
					txev(85_000, 85_000, tracing.GasChangeTxRefunds),
					txev(85_000, 0, tracing.GasChangeTxLeftOverReturned),
				},
			},
		},
		{
			"calldata floor", bytes.Repeat([]byte{0xff}, 100), nil, nil,
			map[bool][]txGasEvent{
				false: {
					txev(0, 100_000, tracing.GasChangeTxInitialBalance),
					txev(100_000, 77_400, tracing.GasChangeTxIntrinsicGas),
					txev(77_400, 0, tracing.GasChangeTxGasForwarded),
					txev(0, 77_400, tracing.GasChangeCallInitialBalance),
					txev(77_400, 0, tracing.GasChangeCallLeftOverReturned),
					txev(0, 77_400, tracing.GasChangeCallLeftOverRefunded),
					txev(77_400, 77_400, tracing.GasChangeTxRefunds),
					txev(77_400, 75_000, tracing.GasChangeTxDataFloor),
					txev(75_000, 0, tracing.GasChangeTxLeftOverReturned),
				},
				true: {
					txev(0, 100_000, tracing.GasChangeTxInitialBalance),
					txev(100_000, 83_400, tracing.GasChangeTxIntrinsicGas),
					txev(83_400, 0, tracing.GasChangeTxGasForwarded),
					txev(0, 83_400, tracing.GasChangeCallInitialBalance),
					txev(83_400, 0, tracing.GasChangeCallLeftOverReturned),
					txev(0, 83_400, tracing.GasChangeCallLeftOverRefunded),
					txev(83_400, 83_400, tracing.GasChangeTxRefunds),
					txev(83_400, 78_600, tracing.GasChangeTxDataFloor),
					txev(78_600, 0, tracing.GasChangeTxLeftOverReturned),
				},
			},
		},
		{
			"storage clear refund", nil, &contract, func(statedb *state.StateDB) {
				statedb.SetCode(contract, clearSlot)
				statedb.SetState(contract, common.Hash{}, common.HexToHash("01"))
				statedb.Finalise(true)
			},
			map[bool][]txGasEvent{
				false: {
					txev(0, 100_000, tracing.GasChangeTxInitialBalance),
					txev(100_000, 79_000, tracing.GasChangeTxIntrinsicGas),
					txev(79_000, 0, tracing.GasChangeTxGasForwarded),
					txev(0, 79_000, tracing.GasChangeCallInitialBalance),
					txev(79_000, 78_997, tracing.GasChangeCallOpCode),
					txev(78_997, 78_994, tracing.GasChangeCallOpCode),
					txev(78_994, 73_994, tracing.GasChangeCallOpCode),
					txev(73_994, 73_994, tracing.GasChangeCallOpCode),
					txev(73_994, 0, tracing.GasChangeCallLeftOverReturned),
					txev(0, 73_994, tracing.GasChangeCallLeftOverRefunded),
					txev(73_994, 78_794, tracing.GasChangeTxRefunds),
					txev(78_794, 0, tracing.GasChangeTxLeftOverReturned),
				},
				true: {
					txev(0, 100_000, tracing.GasChangeTxInitialBalance),
					txev(100_000, 85_000, tracing.GasChangeTxIntrinsicGas),
					txev(85_000, 0, tracing.GasChangeTxGasForwarded),
					txev(0, 85_000, tracing.GasChangeCallInitialBalance),
					txev(85_000, 84_997, tracing.GasChangeCallOpCode),
					txev(84_997, 84_994, tracing.GasChangeCallOpCode),
					txev(84_994, 72_894, tracing.GasChangeCallOpCode),
					txev(72_894, 72_894, tracing.GasChangeCallOpCode),
					txev(72_894, 0, tracing.GasChangeCallLeftOverReturned),
					txev(0, 72_894, tracing.GasChangeCallLeftOverRefunded),
					txev(72_894, 78_315, tracing.GasChangeTxRefunds),
					txev(78_315, 0, tracing.GasChangeTxLeftOverReturned),
				},
			},
		},
	}
	for _, fork := range []struct {
		name   string
		enable bool
	}{
		{"pre-Amsterdam", false},
		{"Amsterdam", true},
	} {
		for _, tc := range cases {
			t.Run(fork.name+"/"+tc.name, func(t *testing.T) {
				run := func(v2Only bool) []txGasEvent {
					events := []txGasEvent{}
					hooks := &tracing.Hooks{}
					if v2Only {
						hooks.OnGasChangeV2 = func(old, new tracing.Gas, reason tracing.GasChangeReason) {
							events = append(events, txGasEvent{old.Execution, new.Execution, old.State, new.State, reason})
						}
					} else {
						hooks.OnGasChange = func(old, new uint64, reason tracing.GasChangeReason) {
							events = append(events, txGasEvent{old: old, new: new, reason: reason})
						}
					}
					statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
					if err != nil {
						t.Fatalf("failed to open state: %v", err)
					}
					header := &types.Header{
						Number:     common.Big1,
						Difficulty: new(big.Int),
						GasLimit:   8_000_000,
						BaseFee:    new(big.Int),
					}
					author := common.Address{}
					config := params.TestChainConfig.Clone()
					if fork.enable {
						config.AmsterdamBlock = big.NewInt(0)
					} else {
						config.AmsterdamBlock = nil
					}
					evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), statedb, nil, config, vm.Config{NoBaseFee: true, Tracer: hooks})
					if tc.prepare != nil {
						tc.prepare(statedb)
					}
					const gasLimit = 100_000
					msg := newTestMessage()
					msg.Data = tc.data
					msg.GasLimit = gasLimit
					if tc.to != nil {
						msg.To = tc.to
					}
					if _, err := ApplyMessage(evm, msg, NewGasPool(gasLimit), common.Address{}); err != nil {
						t.Fatalf("apply: %v", err)
					}
					return events
				}
				checkTxGasEvents(t, "V1", run(false), tc.want[fork.enable])
				checkTxGasEvents(t, "V2", run(true), tc.want[fork.enable])
			})
		}
	}
}

// TestTxGasChangeStreamStateLeftover pins that settlement reports the scalar
// leftover total in the execution slot for both V1 and V2, including when it
// comes entirely from state gas. A wrong-chain-ID authorization refunds its
// state-gas prepayment into the reservoir, and the top-level halt burns only
// execution gas, so the leftover returned to the sender is state gas.
func TestTxGasChangeStreamStateLeftover(t *testing.T) {
	config := eip8037CreateConfig()
	authKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	auth, err := types.SignSetCode(authKey, types.SetCodeAuthorization{
		ChainID: *uint256.NewInt(config.ChainID.Uint64() + 1),
		Address: common.HexToAddress("0x00000000000000000000000000000000000000d1"),
		Nonce:   0,
	})
	if err != nil {
		t.Fatalf("failed to sign authorization: %v", err)
	}
	halt := common.HexToAddress("0x00000000000000000000000000000000000000d2")
	run := func(v2Only bool) []txGasEvent {
		statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
		if err != nil {
			t.Fatalf("failed to open state: %v", err)
		}
		statedb.SetCode(halt, []byte{byte(vm.INVALID)})

		var events []txGasEvent
		hooks := &tracing.Hooks{}
		if v2Only {
			hooks.OnGasChangeV2 = func(old, new tracing.Gas, reason tracing.GasChangeReason) {
				switch reason {
				case tracing.GasChangeTxRefunds, tracing.GasChangeTxDataFloor, tracing.GasChangeTxLeftOverReturned:
					events = append(events, txGasEvent{old.Execution, new.Execution, old.State, new.State, reason})
				}
			}
		} else {
			hooks.OnGasChange = func(old, new uint64, reason tracing.GasChangeReason) {
				switch reason {
				case tracing.GasChangeTxRefunds, tracing.GasChangeTxDataFloor, tracing.GasChangeTxLeftOverReturned:
					events = append(events, txGasEvent{old: old, new: new, reason: reason})
				}
			}
		}
		header := &types.Header{
			Number:     common.Big1,
			Difficulty: new(big.Int),
			GasLimit:   8_000_000,
			BaseFee:    new(big.Int),
		}
		author := common.Address{}
		evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), statedb, nil, config, vm.Config{NoBaseFee: true, Tracer: hooks})

		const gasLimit = 1_000_000
		msg := newTestMessage()
		msg.To = &halt
		msg.GasLimit = gasLimit
		msg.SetCodeAuthorizations = []types.SetCodeAuthorization{auth}
		if _, err := ApplyMessage(evm, msg, NewGasPool(gasLimit), common.Address{}); err != nil {
			t.Fatalf("apply: %v", err)
		}
		return events
	}
	// The invalid authorization refunds both its state prepayment and the
	// ACCOUNT_WRITE surcharge charged at the intrinsic phase.
	leftover := uint64(params.AccountCreationSize+params.AuthorizationCreationSize)*params.CostPerStateByte + params.AccountWriteAmsterdam
	want := []txGasEvent{
		txev(leftover-params.AccountWriteAmsterdam, leftover, tracing.GasChangeTxRefunds),
		txev(leftover, 0, tracing.GasChangeTxLeftOverReturned),
	}
	checkTxGasEvents(t, "V2 settlement", run(true), want)
	checkTxGasEvents(t, "V1 settlement", run(false), want)
}

// TestGasPoolReceiptGasSplit pins the EIP-7778 split: after Amsterdam the
// block gas is the pre-refund peak while the receipt carries the post-refund
// amount, so the pool cannot hand the refund back to the next transaction.
// Before Amsterdam the two figures are the same.
func TestGasPoolReceiptGasSplit(t *testing.T) {
	contract := common.HexToAddress("0x3333333333333333333333333333333333333333")
	clearSlot := []byte{byte(vm.PUSH1), 0x00, byte(vm.PUSH1), 0x00, byte(vm.SSTORE), byte(vm.STOP)}

	for _, fork := range []struct {
		name      string
		amsterdam bool
	}{
		{"pre-Amsterdam", false},
		{"Amsterdam", true},
	} {
		t.Run(fork.name, func(t *testing.T) {
			statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
			if err != nil {
				t.Fatalf("failed to open state: %v", err)
			}
			statedb.SetCode(contract, clearSlot)
			statedb.SetState(contract, common.Hash{}, common.HexToHash("01"))
			statedb.Finalise(true)

			author := common.Address{}
			header := &types.Header{
				Number:     common.Big1,
				Difficulty: new(big.Int),
				GasLimit:   8_000_000,
				BaseFee:    new(big.Int),
			}
			config := params.TestChainConfig.Clone()
			if fork.amsterdam {
				config.AmsterdamBlock = big.NewInt(0)
			} else {
				config.AmsterdamBlock = nil
			}
			evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), statedb, nil, config, vm.Config{NoBaseFee: true})

			msg := newTestMessage()
			msg.To = &contract
			gp := NewGasPool(msg.GasLimit)
			result, err := ApplyMessage(evm, msg, gp, common.Address{})
			if err != nil {
				t.Fatalf("apply: %v", err)
			}
			if gp.CumulativeUsed() != result.UsedGas {
				t.Fatalf("receipt gas mismatch: pool has %d, result has %d", gp.CumulativeUsed(), result.UsedGas)
			}
			if !fork.amsterdam {
				if gp.Used() != result.UsedGas {
					t.Fatalf("pre-Amsterdam block gas mismatch: pool has %d, receipt has %d", gp.Used(), result.UsedGas)
				}
				return
			}
			if result.UsedGas != 21_685 {
				t.Fatalf("receipt gas mismatch: have %d, want %d", result.UsedGas, 21_685)
			}
			if gp.Used() != 27_106 {
				t.Fatalf("block gas mismatch: have %d, want %d", gp.Used(), 27_106)
			}
		})
	}
}

// TestSStoreRefillBlockGasUsed pins the transaction-level gas accounting for an
// SSTORE 0->x->0 cycle, whose state-gas charge is refilled in the same frame.
func TestSStoreRefillBlockGasUsed(t *testing.T) {
	contract := common.HexToAddress("0x4444444444444444444444444444444444444444")
	// PUSH1 1; PUSH1 0; SSTORE; PUSH1 0; PUSH1 0; SSTORE; STOP
	code := []byte{
		byte(vm.PUSH1), 0x01, byte(vm.PUSH1), 0x00, byte(vm.SSTORE),
		byte(vm.PUSH1), 0x00, byte(vm.PUSH1), 0x00, byte(vm.SSTORE),
		byte(vm.STOP),
	}
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("failed to open state: %v", err)
	}
	statedb.SetCode(contract, code)

	author := common.Address{}
	header := &types.Header{
		Number:     common.Big1,
		Difficulty: new(big.Int),
		GasLimit:   8_000_000,
		BaseFee:    new(big.Int),
	}
	config := params.TestChainConfig.Clone()
	config.AmsterdamBlock = big.NewInt(0)
	evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), statedb, nil, config, vm.Config{NoBaseFee: true})

	msg := newTestMessage()
	msg.To = &contract
	msg.GasLimit = 1_000_000
	gp := NewGasPool(msg.GasLimit)
	result, err := ApplyMessage(evm, msg, gp, common.Address{})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if result.Err != nil {
		t.Fatalf("execution failed: %v", result.Err)
	}
	if gp.cumulativeState != 0 {
		t.Fatalf("state gas = %d, want 0 (refilled)", gp.cumulativeState)
	}
	if result.UsedGas != 21_770 {
		t.Fatalf("receipt gas mismatch: have %d, want %d", result.UsedGas, 21_770)
	}
	if gp.Used() != 27_212 {
		t.Fatalf("block gas mismatch: have %d, want %d", gp.Used(), 27_212)
	}
	if gp.CumulativeUsed() != result.UsedGas {
		t.Fatalf("receipt gas mismatch: pool has %d, result has %d", gp.CumulativeUsed(), result.UsedGas)
	}
}
