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
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

var (
	testSender   = common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1")
	testReceiver = common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
)

// newTestMessage returns a message without access or authorization lists. The
// fee fields are zero but not nil: the && chain only short-circuits when
// NoBaseFee is false, so the bit lengths are still evaluated when it is set.
func newTestMessage() *Message {
	msg := &Message{
		From:      testSender,
		To:        &testReceiver,
		GasLimit:  100000,
		GasPrice:  new(big.Int),
		GasFeeCap: new(big.Int),
		GasTipCap: new(big.Int),
		Value:     new(big.Int),
	}
	return msg.SkipNonceCheck().SkipEOACheck().SkipGasLimitCapCheck()
}

// TestPreCheckRejectsTransactionTypesBeforeTheirFork checks both sides of each
// fork. The pool already rejects those types; this covers the entry points that
// build messages without a signer.
func TestPreCheckRejectsTransactionTypesBeforeTheirFork(t *testing.T) {
	t.Parallel()

	var (
		// Mainnet leaves Prague unscheduled, so schedule it to test the accepted case.
		pragueBlock = big.NewInt(100000000)
		accessList  = types.AccessList{{Address: testReceiver}}
		authList    = []types.SetCodeAuthorization{{Address: testReceiver}}
	)
	tests := []struct {
		name        string
		blockNumber *big.Int
		pragueBlock *big.Int
		msg         *Message
		want        string // empty if the message must be accepted
	}{
		{
			// The block just below EIP-1559 already has Berlin, yet type-1 is
			// still rejected there because that is where the pool gates it.
			name:        "access list before EIP-1559",
			blockNumber: new(big.Int).Sub(params.XDCMainnetChainConfig.EIP1559Block, common.Big1),
			msg: func() *Message {
				msg := newTestMessage()
				msg.AccessList = accessList
				return msg
			}(),
			want: "access list tx",
		},
		{
			name:        "access list at EIP-1559",
			blockNumber: params.XDCMainnetChainConfig.EIP1559Block,
			msg: func() *Message {
				msg := newTestMessage()
				msg.AccessList = accessList
				return msg
			}(),
		},
		{
			// The block just below Prague: the shape eth_simulateV1 used to hand
			// back a set-code transaction that cannot be replayed.
			name:        "set code authorization list before Prague",
			blockNumber: new(big.Int).Sub(pragueBlock, common.Big1),
			pragueBlock: pragueBlock,
			msg: func() *Message {
				msg := newTestMessage()
				msg.SetCodeAuthorizations = authList
				return msg
			}(),
			want: "setcode tx",
		},
		{
			name:        "set code authorization list at Prague",
			blockNumber: pragueBlock,
			pragueBlock: pragueBlock,
			msg: func() *Message {
				msg := newTestMessage()
				msg.SetCodeAuthorizations = authList
				return msg
			}(),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var (
				config = params.XDCMainnetChainConfig.Clone()
				db     = rawdb.NewMemoryDatabase()
			)
			if test.pragueBlock != nil {
				config.PragueBlock = test.pragueBlock
			}
			statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(db))
			if err != nil {
				t.Fatalf("failed to open state: %v", err)
			}
			blockContext := vm.BlockContext{BlockNumber: test.blockNumber}
			evm := vm.NewEVM(blockContext, statedb, nil, config, vm.Config{NoBaseFee: true})
			st := newStateTransition(evm, test.msg, NewGasPool(test.msg.GasLimit))

			err = st.preCheck(config.Rules(test.blockNumber))
			if test.want == "" {
				if err != nil {
					t.Fatalf("preCheck rejected the %q case: %v", test.name, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("preCheck accepted the %q case, want an error mentioning %q", test.name, test.want)
			}
			if !errors.Is(err, ErrTxTypeNotSupported) {
				t.Fatalf("preCheck error: %v, want %v", err, ErrTxTypeNotSupported)
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("preCheck error: %v, want it to mention %q", err, test.want)
			}
		})
	}
}

// TestApplyMessageRejectsAccessListBeforeEIP1559 checks the guard through the
// production path, where execute resolves the fork rules.
func TestApplyMessageRejectsAccessListBeforeEIP1559(t *testing.T) {
	t.Parallel()

	config := params.XDCMainnetChainConfig.Clone()
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("failed to open state: %v", err)
	}
	blockNumber := new(big.Int).Sub(config.EIP1559Block, common.Big1)
	evm := vm.NewEVM(vm.BlockContext{BlockNumber: blockNumber}, statedb, nil, config, vm.Config{NoBaseFee: true})

	msg := newTestMessage()
	msg.AccessList = types.AccessList{{Address: testReceiver}}
	if _, err := ApplyMessage(evm, msg, NewGasPool(msg.GasLimit), common.Address{}); !errors.Is(err, ErrTxTypeNotSupported) {
		t.Fatalf("ApplyMessage error: %v, want %v", err, ErrTxTypeNotSupported)
	}
}

// TestApplyMessageAcceptsAccessListAtEIP1559 checks the accepting side through
// the production path, where execute resolves the fork rules.
func TestApplyMessageAcceptsAccessListAtEIP1559(t *testing.T) {
	t.Parallel()

	config := params.XDCMainnetChainConfig.Clone()
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("failed to open state: %v", err)
	}
	header := &types.Header{
		Number:     config.EIP1559Block,
		Difficulty: new(big.Int),
		GasLimit:   8_000_000,
		BaseFee:    new(big.Int),
	}
	author := common.Address{}
	blockContext := NewEVMBlockContext(header, nil, &author)
	evm := vm.NewEVM(blockContext, statedb, nil, config, vm.Config{NoBaseFee: true})

	msg := newTestMessage()
	msg.AccessList = types.AccessList{{Address: testReceiver}}
	if _, err := ApplyMessage(evm, msg, NewGasPool(msg.GasLimit), common.Address{}); err != nil {
		t.Fatalf("ApplyMessage rejected the access list at EIP-1559: %v", err)
	}
}

// TestFloorDataGas checks the calldata floor on both sides of Amsterdam. EIP-7623
// prices a zero byte at one token (10 gas) and a non-zero byte at four (40 gas);
// EIP-7976 counts every byte as four tokens at 16 gas per token (64/64).
func TestFloorDataGas(t *testing.T) {
	t.Parallel()

	var (
		prague    = params.Rules{IsPrague: true}
		amsterdam = params.Rules{IsPrague: true, IsAmsterdam: true}

		from = common.HexToAddress("0x1111111111111111111111111111111111111111")
		to   = common.HexToAddress("0x2222222222222222222222222222222222222222")

		zeros = make([]byte, 32)
		ones  = bytes.Repeat([]byte{0xff}, 32)
		mixed = append(bytes.Repeat([]byte{0xff}, 16), make([]byte, 16)...)

		oneAddress = types.AccessList{
			{Address: common.HexToAddress("0x1111111111111111111111111111111111111111")},
		}
		oneAddressTwoKeys = types.AccessList{{
			Address: common.HexToAddress("0x1111111111111111111111111111111111111111"),
			StorageKeys: []common.Hash{
				common.HexToHash("0xaa"),
				common.HexToHash("0xbb"),
			},
		}}
	)
	tests := []struct {
		name       string
		data       []byte
		accessList types.AccessList
		prague     uint64
		amsterdam  uint64
	}{
		// A zero-value call floors at 21,000 before EIP-2780 and at
		// 12,000 + 3,000 from Amsterdam on.
		{"empty", nil, nil, 21_000, 15_000},
		{"one zero byte", []byte{0}, nil, 21_010, 15_064},
		{"32 zero bytes", zeros, nil, 21_320, 17_048},
		{"32 non-zero bytes", ones, nil, 22_280, 17_048},
		{"16 zero + 16 non-zero", mixed, nil, 21_800, 17_048},
		// EIP-7981 charges the access list as tokens on Amsterdam only:
		// one address is 20 bytes * 4 tokens * 16 gas = 1280.
		{"access list address", nil, oneAddress, 21_000, 16_280},
		// One address and two storage keys: (20 + 2*32) * 4 * 16 = 5376.
		{"access list with storage keys", nil, oneAddressTwoKeys, 21_000, 20_376},
		// Calldata and the access list together: 32*4 data tokens plus
		// (20 + 2*32)*4 access list tokens, all at 16 gas on Amsterdam; the
		// access list adds nothing to the Prague floor.
		{"32 non-zero bytes with access list", ones, oneAddressTwoKeys, 22_280, 22_424},
	}
	for _, tt := range tests {
		for _, fork := range []struct {
			name  string
			rules params.Rules
			want  uint64
		}{
			{"prague", prague, tt.prague},
			{"amsterdam", amsterdam, tt.amsterdam},
		} {
			got, err := FloorDataGas(fork.rules, from, &to, nil, tt.data, tt.accessList)
			if err != nil {
				t.Errorf("%s/%s: unexpected error: %v", fork.name, tt.name, err)
				continue
			}
			if got != fork.want {
				t.Errorf("%s/%s: floor = %d, want %d", fork.name, tt.name, got, fork.want)
			}
		}
	}
}

// TestApplyMessageCalldataFloor checks that execute resolves the fork rules and
// applies them to the floor, both when rejecting and when charging.
func TestApplyMessageCalldataFloor(t *testing.T) {
	t.Parallel()

	var (
		data           = bytes.Repeat([]byte{0xff}, 100)
		amsterdamFloor = uint64(21_400) // 12000 + 3000 + 100*4*16
		pragueFloor    = uint64(25_000) // 21000 + 100*4*10
	)
	apply := func(t *testing.T, config *params.ChainConfig, gasLimit uint64) (*ExecutionResult, error) {
		t.Helper()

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
		evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), statedb, nil, config, vm.Config{NoBaseFee: true})

		msg := newTestMessage()
		msg.Data = data
		msg.GasLimit = gasLimit
		return ApplyMessage(evm, msg, NewGasPool(gasLimit), common.Address{})
	}

	amsterdam := params.TestChainConfig.Clone()
	amsterdam.AmsterdamBlock = big.NewInt(0)

	t.Run("reject below floor", func(t *testing.T) {
		if _, err := apply(t, amsterdam, amsterdamFloor-1); !errors.Is(err, ErrFloorDataGas) {
			t.Fatalf("error = %v, want %v", err, ErrFloorDataGas)
		}
	})
	t.Run("charge floor", func(t *testing.T) {
		res, err := apply(t, amsterdam, amsterdamFloor)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.UsedGas != amsterdamFloor {
			t.Fatalf("used gas = %d, want floor %d", res.UsedGas, amsterdamFloor)
		}
	})
	t.Run("prague pricing", func(t *testing.T) {
		prague := params.TestChainConfig.Clone()
		prague.AmsterdamBlock = nil

		res, err := apply(t, prague, pragueFloor)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.UsedGas != pragueFloor {
			t.Fatalf("used gas = %d, want pre-Amsterdam floor %d", res.UsedGas, pragueFloor)
		}
	})
}

// TestApplyMessageAccessListAmsterdam checks the EIP-7981 access list charge
// through the whole message path: the intrinsic cost moves with the fork, a
// transaction below the Amsterdam intrinsic cost is rejected, and with enough
// calldata the floor, which prices the access list as well, is the binding cost.
func TestApplyMessageAccessListAmsterdam(t *testing.T) {
	t.Parallel()

	var (
		accessList = types.AccessList{
			{
				Address:     common.HexToAddress("0x1111111111111111111111111111111111111111"),
				StorageKeys: []common.Hash{common.HexToHash("0xaa"), common.HexToHash("0xbb")},
			},
			{
				Address:     common.HexToAddress("0x2222222222222222222222222222222222222222"),
				StorageKeys: []common.Hash{common.HexToHash("0xaa")},
			},
		}
		// 2 addresses and 3 storage keys under EIP-2930.
		base = params.TxGas + 2*params.TxAccessListAddressGas + 3*params.TxAccessListStorageKeyGas
		// EIP-2780 replaces the flat 21,000 with the resource-based base of a
		// zero-value call: 12,000 for the sender and 3,000 for the recipient.
		amsterdamBase = params.TxBaseCost2780 + params.ColdAccountAccessAmsterdam + 2*params.TxAccessListAddressGas + 3*params.TxAccessListStorageKeyGas
		// EIP-7981 adds (2*20 + 3*32) bytes * 4 tokens * 16 gas.
		amsterdamIntrinsic = amsterdamBase + (2*common.AddressLength+3*common.HashLength)*params.TxTokenPerNonZeroByte*params.TxCostFloorPerToken7976
		// 256 non-zero calldata bytes push the floor above the intrinsic cost,
		// so the access-list tokens in the floor have to be charged for the
		// message to be accepted.
		data          = bytes.Repeat([]byte{0xff}, 256)
		dataIntrinsic = amsterdamIntrinsic + uint64(len(data))*params.TxDataNonZeroGasEIP2028
		dataFloor     = params.TxBaseCost2780 + params.ColdAccountAccessAmsterdam + (uint64(len(data))+uint64(2*common.AddressLength+3*common.HashLength))*params.TxTokenPerNonZeroByte*params.TxCostFloorPerToken7976
	)
	apply := func(t *testing.T, config *params.ChainConfig, input []byte, gasLimit uint64) (*ExecutionResult, error) {
		t.Helper()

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
		evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), statedb, nil, config, vm.Config{NoBaseFee: true})

		msg := newTestMessage()
		msg.Data = input
		msg.AccessList = accessList
		msg.GasLimit = gasLimit
		return ApplyMessage(evm, msg, NewGasPool(gasLimit), common.Address{})
	}

	amsterdam := params.TestChainConfig.Clone()
	amsterdam.AmsterdamBlock = big.NewInt(0)

	berlin := params.TestChainConfig.Clone()
	berlin.AmsterdamBlock = nil

	t.Run("reject below the Amsterdam intrinsic gas", func(t *testing.T) {
		if _, err := apply(t, amsterdam, nil, amsterdamIntrinsic-1); !errors.Is(err, ErrIntrinsicGas) {
			t.Fatalf("error = %v, want %v", err, ErrIntrinsicGas)
		}
	})
	t.Run("charge the Amsterdam intrinsic gas", func(t *testing.T) {
		res, err := apply(t, amsterdam, nil, amsterdamIntrinsic)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.UsedGas != amsterdamIntrinsic {
			t.Fatalf("used gas = %d, want %d", res.UsedGas, amsterdamIntrinsic)
		}
	})
	t.Run("pre-Amsterdam intrinsic gas", func(t *testing.T) {
		res, err := apply(t, berlin, nil, base)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.UsedGas != base {
			t.Fatalf("used gas = %d, want %d", res.UsedGas, base)
		}
	})
	t.Run("reject below the Amsterdam floor with calldata", func(t *testing.T) {
		if _, err := apply(t, amsterdam, data, dataFloor-1); !errors.Is(err, ErrFloorDataGas) {
			t.Fatalf("error = %v, want %v", err, ErrFloorDataGas)
		}
	})
	t.Run("reject at the Amsterdam intrinsic gas with calldata", func(t *testing.T) {
		if _, err := apply(t, amsterdam, data, dataIntrinsic); !errors.Is(err, ErrFloorDataGas) {
			t.Fatalf("error = %v, want %v", err, ErrFloorDataGas)
		}
	})
	t.Run("charge the Amsterdam floor with calldata", func(t *testing.T) {
		for _, limit := range []uint64{dataFloor, 100_000} {
			res, err := apply(t, amsterdam, data, limit)
			if err != nil {
				t.Fatalf("limit %d: unexpected error: %v", limit, err)
			}
			if res.UsedGas != dataFloor {
				t.Fatalf("limit %d: used gas = %d, want floor %d", limit, res.UsedGas, dataFloor)
			}
		}
	})
}

// TestApplyMessageEIP2780Intrinsic checks that the EIP-2780 intrinsic base is
// the validity threshold of the message path: one gas below it is rejected,
// the exact base is included and charged.
func TestApplyMessageEIP2780Intrinsic(t *testing.T) {
	t.Parallel()

	amsterdam := params.TestChainConfig.Clone()
	amsterdam.AmsterdamBlock = big.NewInt(0)

	apply := func(t *testing.T, msg *Message, gasLimit uint64, setup func(*state.StateDB)) (*ExecutionResult, *state.StateDB, error) {
		t.Helper()

		statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
		if err != nil {
			t.Fatalf("failed to open state: %v", err)
		}
		statedb.SetBalance(msg.From, big.NewInt(1_000_000), 0)
		if setup != nil {
			setup(statedb)
		}
		header := &types.Header{
			Number:     common.Big1,
			Difficulty: new(big.Int),
			GasLimit:   8_000_000,
			BaseFee:    new(big.Int),
		}
		author := common.Address{}
		evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), statedb, nil, amsterdam, vm.Config{NoBaseFee: true})

		msg.GasLimit = gasLimit
		res, err := ApplyMessage(evm, msg, NewGasPool(gasLimit), common.Address{})
		return res, statedb, err
	}
	for _, tt := range []struct {
		name  string
		to    *common.Address
		value *big.Int
		setup func(*state.StateDB)
	}{
		{"zero-value call", &testReceiver, new(big.Int), nil},
		// The recipient exists, so the transaction-level account-creation
		// charge does not apply and the intrinsic base stays the threshold.
		{"value transfer", &testReceiver, big.NewInt(1), func(db *state.StateDB) {
			db.SetNonce(testReceiver, 1, 0)
		}},
		{"self-transfer", &testSender, big.NewInt(1), nil},
		{"contract creation", nil, new(big.Int), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			msg := newTestMessage()
			msg.To = tt.to
			msg.Value = tt.value

			rules := amsterdam.Rules(common.Big1)
			value, overflow := uint256.FromBig(msg.Value)
			if overflow {
				t.Fatalf("value overflows uint256")
			}
			intrinsic, err := IntrinsicGas(msg.Data, msg.AccessList, msg.SetCodeAuthorizations, msg.From, msg.To, value, rules, params.CostPerStateByte)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			// At the intrinsic limit the message is valid. Account creation for
			// contract deployment is part of the intrinsic state gas; a plain
			// value transfer to an existing recipient adds nothing on top.
			successGas := intrinsic.ExecutionGas + intrinsic.StateGas
			if res, _, err := apply(t, msg, successGas-1, tt.setup); res != nil || !errors.Is(err, ErrIntrinsicGas) {
				t.Fatalf("below intrinsic: result=%v err=%v, want ErrIntrinsicGas", res, err)
			}
			res, statedb, err := apply(t, msg, successGas, tt.setup)
			if err != nil || res == nil {
				t.Fatalf("at intrinsic: result=%v err=%v", res, err)
			}
			if res.Err != nil {
				t.Fatalf("at intrinsic: execution error %v", res.Err)
			}
			if res.UsedGas != successGas {
				t.Fatalf("used gas = %d, want %d", res.UsedGas, successGas)
			}
			if tt.to != nil && *tt.to != testSender && tt.value.Sign() > 0 {
				if have := statedb.GetBalance(*tt.to); have.Cmp(tt.value) != 0 {
					t.Fatalf("receiver balance = %v, want %v", have, tt.value)
				}
			}
		})
	}
}

func TestApplyMessageZeroFeeCoinbaseTouch(t *testing.T) {
	t.Parallel()

	coinbase := common.HexToAddress("0x00000000000000000000000000000000000000c0")
	key := common.HexToHash("0x01")
	value := common.HexToHash("0x02")

	for _, tt := range []struct {
		name        string
		amsterdam   *big.Int
		wantStorage common.Hash
	}{
		{"pre-amsterdam keeps storage", nil, value},
		{"amsterdam touches coinbase", big.NewInt(0), common.Hash{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := params.TestChainConfig.Clone()
			config.AmsterdamBlock = tt.amsterdam
			config.TIPTRC21FeeBlock = nil

			db := rawdb.NewMemoryDatabase()
			statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(db))
			if err != nil {
				t.Fatalf("failed to open state: %v", err)
			}
			statedb.SetState(coinbase, key, value)
			root, err := statedb.Commit(0, false)
			if err != nil {
				t.Fatalf("failed to commit state: %v", err)
			}
			if err := statedb.Database().TrieDB().Commit(root, false); err != nil {
				t.Fatalf("failed to commit trie: %v", err)
			}
			statedb, err = state.New(root, state.NewDatabase(db))
			if err != nil {
				t.Fatalf("failed to reopen state: %v", err)
			}
			msg := newTestMessage()
			statedb.SetBalance(msg.From, big.NewInt(1_000_000), 0)
			header := &types.Header{
				Number:     common.Big1,
				Difficulty: new(big.Int),
				GasLimit:   8_000_000,
				BaseFee:    new(big.Int),
			}
			evm := vm.NewEVM(NewEVMBlockContext(header, nil, &coinbase), statedb, nil, config, vm.Config{NoBaseFee: true})
			if _, err := ApplyMessage(evm, msg, NewGasPool(msg.GasLimit), coinbase); err != nil {
				t.Fatalf("apply message: %v", err)
			}
			statedb.Finalise(true)
			if got := statedb.GetState(coinbase, key); got != tt.wantStorage {
				t.Fatalf("coinbase storage = %x, want %x", got, tt.wantStorage)
			}
		})
	}
}

// TestPreCheckGasCapAcrossAmsterdam checks the transaction gas limit cap on both
// sides of Amsterdam: before it the EIP-7825 cap applies, from Amsterdam on the
// EIP-8037 total cap replaces it.
func TestPreCheckGasCapAcrossAmsterdam(t *testing.T) {
	t.Parallel()

	var (
		block     = big.NewInt(1)
		osaka     = params.TestChainConfig.Clone()
		amsterdam = params.TestChainConfig.Clone()
	)
	osaka.AmsterdamBlock = nil

	for _, tt := range []struct {
		name       string
		config     *params.ChainConfig
		gas        uint64
		skipEOA    bool
		skipGasCap bool
		want       error
	}{
		{"osaka at cap", osaka, params.MaxTxGas, false, false, nil},
		{"osaka above cap", osaka, params.MaxTxGas + 1, false, false, ErrGasLimitTooHigh},
		{"amsterdam above osaka cap", amsterdam, params.MaxTxGas + 1, false, false, nil},
		{"amsterdam at total cap", amsterdam, 1<<32 - 1, false, false, nil},
		{"amsterdam above total cap", amsterdam, 1 << 32, false, false, ErrGasLimitTooHigh},
		{"amsterdam above total cap with skipped EOA", amsterdam, 1 << 32, true, false, ErrGasLimitTooHigh},
		{"amsterdam above total cap with skipped gas cap", amsterdam, 1 << 32, false, true, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
			if err != nil {
				t.Fatalf("failed to open state: %v", err)
			}
			evm := vm.NewEVM(vm.BlockContext{BlockNumber: block}, statedb, nil, tt.config, vm.Config{NoBaseFee: true})
			msg := newTestMessage()
			msg.GasLimit = tt.gas
			msg.skipEOACheck = tt.skipEOA
			msg.skipGasLimitCapCheck = tt.skipGasCap
			st := newStateTransition(evm, msg, NewGasPool(tt.gas))

			err = st.preCheck(tt.config.Rules(block))
			if tt.want == nil {
				if err != nil {
					t.Fatalf("preCheck rejected gas limit %d: %v", tt.gas, err)
				}
				return
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("preCheck error = %v, want %v", err, tt.want)
			}
		})
	}
}

// TestAmsterdamBuyGasSplitsExecutionAndState checks that the per-tx execution
// budget is capped at MaxTxGas under Amsterdam, with the rest of the gas
// limit forming the EIP-8037 state-gas reservoir; using the total cap here
// would leave the reservoir empty and lift the per-tx execution cap.
func TestAmsterdamBuyGasSplitsExecutionAndState(t *testing.T) {
	t.Parallel()

	config := params.TestChainConfig.Clone()
	config.AmsterdamBlock = big.NewInt(0)

	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("failed to open state: %v", err)
	}
	evm := vm.NewEVM(vm.BlockContext{BlockNumber: common.Big1}, statedb, nil, config, vm.Config{NoBaseFee: true})

	msg := newTestMessage()
	msg.GasLimit = params.MaxTxGas + 1_000_000
	st := newStateTransition(evm, msg, NewGasPool(30_000_000))
	if err := st.buyGas(); err != nil {
		t.Fatalf("buyGas: %v", err)
	}
	if have, want := st.gasRemaining.ExecutionGas, params.MaxTxGas; have != want {
		t.Fatalf("execution budget = %d, want %d", have, want)
	}
	if have, want := st.gasRemaining.StateGas, uint64(1_000_000); have != want {
		t.Fatalf("state reservoir = %d, want %d", have, want)
	}
}

// TestAmsterdamFloorCappedByExecutionBudget checks that the calldata floor may
// not exceed the per-tx execution cap, even though the total gas limit may go
// up to the EIP-8037 total cap.
func TestAmsterdamFloorCappedByExecutionBudget(t *testing.T) {
	t.Parallel()

	config := params.TestChainConfig.Clone()
	config.AmsterdamBlock = big.NewInt(0)
	header := &types.Header{
		Number:     common.Big1,
		Difficulty: new(big.Int),
		GasLimit:   30_000_000,
		BaseFee:    new(big.Int),
	}
	author := common.Address{}

	for _, tt := range []struct {
		name          string
		gasLimit      uint64
		skipExecution bool
		want          error
	}{
		// 270,000 non-zero bytes give a 15,000 + 270,000*4*16 = 17,295,000 floor,
		// above MaxTxGas but below MaxTxTotalGas.
		{"floor above execution cap", 20_000_000, false, ErrFloorDataGas},
		{"gas limit below floor", 17_000_000, true, ErrFloorDataGas},
		{"execution cap skipped", 20_000_000, true, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
			if err != nil {
				t.Fatalf("failed to open state: %v", err)
			}
			statedb.SetBalance(testSender, big.NewInt(1_000_000), 0)
			evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), statedb, nil, config, vm.Config{NoBaseFee: true})

			msg := newTestMessage()
			msg.Data = bytes.Repeat([]byte{0xff}, 270_000)
			msg.GasLimit = tt.gasLimit
			if tt.skipExecution {
				msg.SkipExecutionGasCapCheck()
			}
			res, err := ApplyMessage(evm, msg, NewGasPool(msg.GasLimit), common.Address{})
			if tt.want != nil {
				if !errors.Is(err, tt.want) {
					t.Fatalf("error = %v, want %v", err, tt.want)
				}
				return
			}
			if err != nil || res == nil {
				t.Fatalf("apply: result=%v err=%v", res, err)
			}
			if res.Err != nil {
				t.Fatalf("execution error: %v", res.Err)
			}
		})
	}
}

// TestAmsterdamFloorChargesBlockPool checks that the calldata floor is
// charged to the execution dimension of the block gas pool, not only recorded
// in the receipt: the pre-refund execution contribution stays below the floor.
func TestAmsterdamFloorChargesBlockPool(t *testing.T) {
	t.Parallel()

	config := params.TestChainConfig.Clone()
	config.AmsterdamBlock = big.NewInt(0)

	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("failed to open state: %v", err)
	}
	statedb.SetBalance(testSender, big.NewInt(1_000_000), 0)
	header := &types.Header{
		Number:     common.Big1,
		Difficulty: new(big.Int),
		GasLimit:   8_000_000,
		BaseFee:    new(big.Int),
	}
	author := common.Address{}
	evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), statedb, nil, config, vm.Config{NoBaseFee: true})

	// 100 non-zero bytes: 15,000 + 1,600 intrinsic, 21,400 calldata floor.
	const floor = uint64(21_400)
	msg := newTestMessage()
	msg.Data = bytes.Repeat([]byte{0xff}, 100)
	msg.GasLimit = floor
	gp := NewGasPool(floor)
	res, err := ApplyMessage(evm, msg, gp, common.Address{})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if res.UsedGas != floor {
		t.Fatalf("receipt gas = %d, want %d", res.UsedGas, floor)
	}
	if have := gp.CumulativeUsed(); have != floor {
		t.Fatalf("cumulative receipt gas = %d, want %d", have, floor)
	}
	if have := gp.Used(); have != floor {
		t.Fatalf("block gas = %d, want %d", have, floor)
	}
}

// TestApplyMessageAuthorizationReconciliation covers the EIP-8037 per-auth
// state prepayment reconciliation: rejected authorizations refund their full
// prepayment, an existing authority refunds only the account-creation part,
// a new authority retains both parts, and delegate→clear→delegate keeps one
// account creation plus one delegation indicator.
func TestApplyMessageAuthorizationReconciliation(t *testing.T) {
	config := params.AllEthashProtocolChanges.Clone()
	config.AmsterdamBlock = big.NewInt(0)

	authKey, err := crypto.HexToECDSA("0202020202020202020202020202020202020202020202020202002020202020")
	if err != nil {
		t.Fatalf("failed to create authority key: %v", err)
	}
	authority := crypto.PubkeyToAddress(authKey.PublicKey)
	target1 := common.HexToAddress("0x00000000000000000000000000000000000000c1")
	target2 := common.HexToAddress("0x00000000000000000000000000000000000000c2")
	sign := func(nonce uint64, address common.Address) types.SetCodeAuthorization {
		t.Helper()
		auth, err := types.SignSetCode(authKey, types.SetCodeAuthorization{
			ChainID: *uint256.MustFromBig(config.ChainID),
			Address: address,
			Nonce:   nonce,
		})
		if err != nil {
			t.Fatalf("failed to sign authorization nonce %d: %v", nonce, err)
		}
		return auth
	}
	authState := func(account, indicator bool) uint64 {
		var state uint64
		if account {
			state += params.AccountCreationSize * params.CostPerStateByte
		}
		if indicator {
			state += params.AuthorizationCreationSize * params.CostPerStateByte
		}
		return state
	}
	tests := []struct {
		name      string
		auths     []types.SetCodeAuthorization
		existing  bool
		wantState uint64
		wantCode  common.Address
	}{
		{
			name:      "rejected authorization",
			auths:     []types.SetCodeAuthorization{sign(1, target1)},
			wantState: 0,
		},
		{
			name:      "new authority",
			auths:     []types.SetCodeAuthorization{sign(0, target1)},
			wantState: authState(true, true),
			wantCode:  target1,
		},
		{
			name:      "existing authority",
			auths:     []types.SetCodeAuthorization{sign(0, target1)},
			existing:  true,
			wantState: authState(false, true),
			wantCode:  target1,
		},
		{
			name:      "delegate clear delegate",
			auths:     []types.SetCodeAuthorization{sign(0, target1), sign(1, common.Address{}), sign(2, target2)},
			wantState: authState(true, true),
			wantCode:  target2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
			if err != nil {
				t.Fatalf("failed to open state: %v", err)
			}
			statedb.SetBalance(testSender, big.NewInt(1_000_000_000), 0)
			if tt.existing {
				statedb.SetBalance(authority, big.NewInt(1), 0)
			}
			blockContext := vm.BlockContext{
				BlockNumber:      common.Big1,
				BaseFee:          new(big.Int),
				CanTransfer:      func(vm.StateDB, common.Address, *uint256.Int) bool { return true },
				Transfer:         func(vm.StateDB, common.Address, common.Address, *uint256.Int, *params.Rules) {},
				CostPerStateByte: params.CostPerStateByte,
			}
			evm := vm.NewEVM(blockContext, statedb, nil, config, vm.Config{NoBaseFee: true})
			msg := newTestMessage()
			msg.GasLimit = 2_000_000
			msg.SetCodeAuthorizations = tt.auths
			gp := NewGasPool(msg.GasLimit)
			res, err := ApplyMessage(evm, msg, gp, common.Address{})
			if err != nil {
				t.Fatalf("ApplyMessage failed: %v", err)
			}
			if res.Err != nil {
				t.Fatalf("execution failed: %v", res.Err)
			}
			if got := gp.cumulativeState; got != tt.wantState {
				t.Fatalf("block state gas = %d, want %d", got, tt.wantState)
			}
			if gp.cumulativeExecution == 0 {
				t.Fatal("block execution gas was not charged")
			}
			if got, want := res.UsedGas, gp.CumulativeUsed(); got != want {
				t.Fatalf("receipt gas = %d, pool cumulative gas = %d", got, want)
			}
			if got, want := gp.Used(), max(gp.cumulativeExecution, gp.cumulativeState); got != want {
				t.Fatalf("block gas used = %d, want %d", got, want)
			}
			code := statedb.GetCode(authority)
			delegated, ok := types.ParseDelegation(code)
			if tt.wantCode == (common.Address{}) {
				if ok {
					t.Fatalf("authority unexpectedly delegated to %s", delegated)
				}
			} else if !ok || delegated != tt.wantCode {
				t.Fatalf("authority delegation = %s, %v; want %s", delegated, ok, tt.wantCode)
			}
		})
	}
}

// TestApplyMessageCrossFrameStateRefund covers the inline EIP-8037 state refund
// across a DELEGATECALL boundary. The parent creates slot 0, the child clears it
// and then succeeds, reverts or halts. The child's state gas has to return to the
// parent through Absorb/ExitRevert/ExitHalt, so the block state dimension and
// the receipt gas reflect the net storage change.
func TestApplyMessageCrossFrameStateRefund(t *testing.T) {
	config := params.AllEthashProtocolChanges.Clone()
	config.AmsterdamBlock = big.NewInt(0)

	var (
		parent = common.HexToAddress("0x00000000000000000000000000000000000000aa")
		child  = common.HexToAddress("0x00000000000000000000000000000000000000bb")
	)
	// Parent: SSTORE(0, 1); DELEGATECALL(child, all gas); STOP.
	parentCode := []byte{
		byte(vm.PUSH1), 1, byte(vm.PUSH1), 0, byte(vm.SSTORE),
		byte(vm.PUSH1), 0, byte(vm.PUSH1), 0, byte(vm.PUSH1), 0, byte(vm.PUSH1), 0,
		byte(vm.PUSH1), 0xbb, byte(vm.GAS), byte(vm.DELEGATECALL), byte(vm.STOP),
	}
	childCode := map[string][]byte{
		"success": {byte(vm.PUSH1), 0, byte(vm.PUSH1), 0, byte(vm.SSTORE), byte(vm.STOP)},
		"revert":  {byte(vm.PUSH1), 0, byte(vm.PUSH1), 0, byte(vm.SSTORE), byte(vm.PUSH1), 0, byte(vm.PUSH1), 0, byte(vm.REVERT)},
		"halt":    {byte(vm.PUSH1), 0, byte(vm.PUSH1), 0, byte(vm.SSTORE), byte(vm.INVALID)},
	}
	creationStateGas := uint64(params.StorageCreationSize) * params.CostPerStateByte
	tests := []struct {
		name      string
		childCode []byte
		wantSlot  common.Hash
		wantState uint64
	}{
		{"success", childCode["success"], common.Hash{}, 0},
		{"revert", childCode["revert"], common.BytesToHash([]byte{1}), creationStateGas},
		{"halt", childCode["halt"], common.BytesToHash([]byte{1}), creationStateGas},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
			if err != nil {
				t.Fatalf("failed to open state: %v", err)
			}
			statedb.SetBalance(testSender, big.NewInt(1_000_000_000), 0)
			statedb.SetCode(parent, parentCode)
			statedb.SetCode(child, tt.childCode)
			blockContext := vm.BlockContext{
				BlockNumber:      common.Big1,
				BaseFee:          new(big.Int),
				CanTransfer:      func(vm.StateDB, common.Address, *uint256.Int) bool { return true },
				Transfer:         func(vm.StateDB, common.Address, common.Address, *uint256.Int, *params.Rules) {},
				CostPerStateByte: params.CostPerStateByte,
			}
			evm := vm.NewEVM(blockContext, statedb, nil, config, vm.Config{NoBaseFee: true})
			msg := newTestMessage()
			msg.To = &parent
			msg.GasLimit = 2_000_000
			gp := NewGasPool(msg.GasLimit)
			res, err := ApplyMessage(evm, msg, gp, common.Address{})
			if err != nil {
				t.Fatalf("ApplyMessage failed: %v", err)
			}
			if res.Err != nil {
				t.Fatalf("parent execution failed: %v", res.Err)
			}
			if got := statedb.GetState(parent, common.Hash{}); got != tt.wantSlot {
				t.Fatalf("slot 0 = %s, want %s", got, tt.wantSlot)
			}
			if got := gp.cumulativeState; got != tt.wantState {
				t.Fatalf("block state gas = %d, want %d", got, tt.wantState)
			}
			if gp.cumulativeExecution == 0 {
				t.Fatal("block execution gas was not charged")
			}
			if got, want := res.UsedGas, gp.CumulativeUsed(); got != want {
				t.Fatalf("receipt gas = %d, pool cumulative gas = %d", got, want)
			}
			if got, want := gp.Used(), max(gp.cumulativeExecution, gp.cumulativeState); got != want {
				t.Fatalf("block gas used = %d, want %d", got, want)
			}
		})
	}
}
