package vm

import (
	"math/big"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

// TestStaticCallTouchAndWriteProtection verifies that StaticCall triggers the
// EIP-161 empty-account touch (pruning genesis-allocated empty precompiles such
// as 0x01/ecrecover on first call) and enforces EIP-214 readOnly write
// protection on subnets even when TIPXDCXCancellationFeeBlock is nil, while
// preserving the historical TIPXDCXCancellationFee gate on non-subnet configs.
func TestStaticCallTouchAndWriteProtection(t *testing.T) {
	var (
		caller        = common.HexToAddress("0x1000")
		ecrecoverAddr = common.BytesToAddress([]byte{0x01})
		writerAddr    = common.HexToAddress("0x2000")
		// PUSH1 0x01; PUSH1 0x00; SSTORE; STOP
		sstoreCode = []byte{0x60, 0x01, 0x60, 0x00, 0x55, 0x00}
	)

	cases := []struct {
		name             string
		cfg              *params.ChainConfig
		blockNum         *big.Int
		wantPruned0x01   bool
		wantWriteProtect bool
	}{
		{
			name: "subnet with Istanbul=0 and nil TIPXDCXCancellationFeeBlock",
			cfg: &params.ChainConfig{
				ChainID:                     big.NewInt(18450),
				HomesteadBlock:              big.NewInt(0),
				EIP150Block:                 big.NewInt(0),
				EIP155Block:                 big.NewInt(0),
				EIP158Block:                 big.NewInt(0),
				ByzantiumBlock:              big.NewInt(0),
				ConstantinopleBlock:         big.NewInt(0),
				PetersburgBlock:             big.NewInt(0),
				IstanbulBlock:               big.NewInt(0),
				TIPXDCXCancellationFeeBlock: nil,
				XDPoS:                       &params.XDPoSConfig{IsSubnet: true},
			},
			blockNum:         big.NewInt(154),
			wantPruned0x01:   true,
			wantWriteProtect: true,
		},
		{
			name: "legacy subnet with Byzantium=4 and nil Istanbul/TIPXDCXCancellationFeeBlock",
			cfg: &params.ChainConfig{
				ChainID:                     big.NewInt(18448),
				HomesteadBlock:              big.NewInt(1),
				EIP150Block:                 big.NewInt(2),
				EIP155Block:                 big.NewInt(3),
				EIP158Block:                 big.NewInt(3),
				ByzantiumBlock:              big.NewInt(4),
				IstanbulBlock:               nil,
				TIPXDCXCancellationFeeBlock: nil,
				XDPoS:                       &params.XDPoSConfig{IsSubnet: true},
			},
			blockNum:         big.NewInt(10),
			wantPruned0x01:   true,
			wantWriteProtect: true,
		},
		{
			name: "non-subnet custom config with Istanbul=0 and nil TIPXDCXCancellationFeeBlock preserves historical gate",
			cfg: &params.ChainConfig{
				ChainID:                     big.NewInt(99999),
				HomesteadBlock:              big.NewInt(0),
				EIP150Block:                 big.NewInt(0),
				EIP155Block:                 big.NewInt(0),
				EIP158Block:                 big.NewInt(0),
				ByzantiumBlock:              big.NewInt(0),
				ConstantinopleBlock:         big.NewInt(0),
				PetersburgBlock:             big.NewInt(0),
				IstanbulBlock:               big.NewInt(0),
				TIPXDCXCancellationFeeBlock: nil,
			},
			blockNum:         big.NewInt(154),
			wantPruned0x01:   false,
			wantWriteProtect: false,
		},
		{
			name:             "pre-Istanbul XDC mainnet preserves historical replay",
			cfg:              params.XDCMainnetChainConfig,
			blockNum:         big.NewInt(100),
			wantPruned0x01:   false,
			wantWriteProtect: false,
		},
		{
			name:             "post-Istanbul XDC mainnet enables touch and write protection",
			cfg:              params.XDCMainnetChainConfig,
			blockNum:         big.NewInt(38383838),
			wantPruned0x01:   true,
			wantWriteProtect: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 1. Precompile 0x01 EIP-161 empty-account touch via StaticCall.
			db := state.NewDatabaseForTesting()
			statedb, err := state.New(types.EmptyRootHash, db)
			if err != nil {
				t.Fatalf("state.New failed: %v", err)
			}
			// Simulate puppeth subnet genesis placing empty 0x01 in state trie.
			statedb.CreateAccount(ecrecoverAddr)
			root, err := statedb.Commit(tc.blockNum.Uint64(), false)
			if err != nil {
				t.Fatalf("initial commit failed: %v", err)
			}
			statedb, err = state.New(root, db)
			if err != nil {
				t.Fatalf("state.New after genesis commit failed: %v", err)
			}
			if !statedb.Exist(ecrecoverAddr) {
				t.Fatal("expected precompile 0x01 to exist before StaticCall")
			}

			blockCtx := BlockContext{
				CanTransfer: func(StateDB, common.Address, *uint256.Int) bool { return true },
				Transfer:    func(StateDB, common.Address, common.Address, *uint256.Int, *params.Rules) {},
				BlockNumber: tc.blockNum,
				Time:        1,
				GasLimit:    10_000_000,
				BaseFee:     big.NewInt(0),
			}
			evm := NewEVM(blockCtx, statedb, nil, tc.cfg, Config{})
			if _, _, err := evm.StaticCall(caller, ecrecoverAddr, make([]byte, 128), NewGasBudget(100_000, 0)); err != nil {
				t.Fatalf("StaticCall(0x01) failed: %v", err)
			}
			statedb.Finalise(true) // EIP-158/161 deleteEmptyObjects
			gotPruned := !statedb.Exist(ecrecoverAddr)
			if gotPruned != tc.wantPruned0x01 {
				t.Fatalf("0x01 pruned = %v, want %v", gotPruned, tc.wantPruned0x01)
			}

			// 2. Write protection (SSTORE inside StaticCall).
			statedb2, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
			if err != nil {
				t.Fatalf("state.New failed: %v", err)
			}
			statedb2.CreateAccount(writerAddr)
			statedb2.SetCode(writerAddr, sstoreCode)
			evm2 := NewEVM(blockCtx, statedb2, nil, tc.cfg, Config{})
			_, _, err = evm2.StaticCall(caller, writerAddr, nil, NewGasBudget(100_000, 0))
			if tc.wantWriteProtect {
				if err == nil || !strings.Contains(err.Error(), ErrWriteProtection.Error()) {
					t.Fatalf("StaticCall(SSTORE) err = %v, want %q", err, ErrWriteProtection)
				}
				if got := statedb2.GetState(writerAddr, common.Hash{}); got != (common.Hash{}) {
					t.Fatalf("StaticCall(SSTORE) mutated storage: got %x, want zero", got)
				}
			} else if err != nil {
				t.Fatalf("StaticCall(SSTORE) pre-Istanbul mainnet err = %v, want nil", err)
			}
		})
	}
}
