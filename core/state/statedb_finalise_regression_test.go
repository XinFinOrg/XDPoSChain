// Copyright 2026 The XDPoSChain Authors
// This file is part of the XDPoSChain library.

package state

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

func newFinaliseRegressionState(t *testing.T) *StateDB {
	t.Helper()
	s, err := New(types.EmptyRootHash, NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatalf("new state: %v", err)
	}
	return s
}

type finaliseRegressionScenario struct {
	name   string
	delete bool
	root   common.Hash
	apply  func(*StateDB)
}

func finaliseRegressionScenarios() []finaliseRegressionScenario {
	addr1 := common.HexToAddress("0x1111")
	addr2 := common.HexToAddress("0x2222")
	addr3 := common.HexToAddress("0x3333")
	return []finaliseRegressionScenario{
		{"ripemd_touch_revert_true", true, common.HexToHash("0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"), func(s *StateDB) {
			snap := s.Snapshot()
			s.AddBalance(ripemd, big.NewInt(0), tracing.BalanceChangeUnspecified)
			s.RevertToSnapshot(snap)
		}},
		{"ripemd_touch_revert_false", false, common.HexToHash("0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"), func(s *StateDB) {
			snap := s.Snapshot()
			s.AddBalance(ripemd, big.NewInt(0), tracing.BalanceChangeUnspecified)
			s.RevertToSnapshot(snap)
		}},
		{"empty_touch_true", true, common.HexToHash("0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"), func(s *StateDB) {
			s.AddBalance(addr1, big.NewInt(0), tracing.BalanceChangeUnspecified)
		}},
		{"empty_touch_false", false, common.HexToHash("0xd959b7749c2494c23c7ffd5c6a4495ea89f73f36ba161e0744a6238719812876"), func(s *StateDB) {
			s.AddBalance(addr1, big.NewInt(0), tracing.BalanceChangeUnspecified)
		}},
		{"balance_nonce_code_storage_true", true, common.HexToHash("0x5e34c46f0ce7ee36d7f8d0e3fdf54b8aebd17b8955664a3f46f5a42dc8c5b8af"), func(s *StateDB) {
			s.AddBalance(addr1, big.NewInt(100), tracing.BalanceChangeUnspecified)
			s.AddBalance(addr1, big.NewInt(20), tracing.BalanceChangeUnspecified)
			s.SetNonce(addr1, 3, tracing.NonceChangeUnspecified)
			s.SetCode(addr2, []byte{0x60, 0x00, 0x60, 0x00, 0xf3})
			s.SetState(addr2, common.BigToHash(big.NewInt(1)), common.BigToHash(big.NewInt(7)))
			s.SetState(addr2, common.BigToHash(big.NewInt(1)), common.BigToHash(big.NewInt(9)))
		}},
		{"balance_nonce_code_storage_false", false, common.HexToHash("0x5e34c46f0ce7ee36d7f8d0e3fdf54b8aebd17b8955664a3f46f5a42dc8c5b8af"), func(s *StateDB) {
			s.AddBalance(addr1, big.NewInt(100), tracing.BalanceChangeUnspecified)
			s.AddBalance(addr1, big.NewInt(20), tracing.BalanceChangeUnspecified)
			s.SetNonce(addr1, 3, tracing.NonceChangeUnspecified)
			s.SetCode(addr2, []byte{0x60, 0x00, 0x60, 0x00, 0xf3})
			s.SetState(addr2, common.BigToHash(big.NewInt(1)), common.BigToHash(big.NewInt(7)))
			s.SetState(addr2, common.BigToHash(big.NewInt(1)), common.BigToHash(big.NewInt(9)))
		}},
		{"revert_then_apply_true", true, common.HexToHash("0x50fb64cf43734eaf05fd56cabb702c7020b9444996f34430881b94030e89c619"), func(s *StateDB) {
			s.AddBalance(addr1, big.NewInt(100), tracing.BalanceChangeUnspecified)
			snap := s.Snapshot()
			s.AddBalance(addr1, big.NewInt(50), tracing.BalanceChangeUnspecified)
			s.SetNonce(addr1, 5, tracing.NonceChangeUnspecified)
			s.RevertToSnapshot(snap)
			s.SetState(addr1, common.BigToHash(big.NewInt(2)), common.BigToHash(big.NewInt(3)))
		}},
		{"selfdestruct_preserve_balance", true, common.HexToHash("0x2b75371da3a8e11bdb5af7abbc2b3837cfdefaf1426531368ab4211825aec034"), func(s *StateDB) {
			s.AddBalance(addr1, big.NewInt(100), tracing.BalanceChangeUnspecified)
			s.SetNonce(addr1, 2, tracing.NonceChangeUnspecified)
			s.SetState(addr1, common.BigToHash(big.NewInt(1)), common.BigToHash(big.NewInt(4)))
			s.SelfDestruct6780(addr1, true)
		}},
		{"selfdestruct_delete", true, common.HexToHash("0x1d9be1301e6b4767baccecf91edd6b566ddd8c0962b3b7ae8a5fbfd112645f6b"), func(s *StateDB) {
			s.AddBalance(addr1, big.NewInt(100), tracing.BalanceChangeUnspecified)
			s.SetNonce(addr1, 2, tracing.NonceChangeUnspecified)
			s.SelfDestruct6780(addr1, false)
		}},
		{"delete_address", true, common.HexToHash("0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"), func(s *StateDB) {
			s.SetBalance(addr3, big.NewInt(12), tracing.BalanceChangeUnspecified)
			s.SetNonce(addr3, 4, tracing.NonceChangeUnspecified)
			s.SetCode(addr3, []byte{0x00})
			s.DeleteAddress(addr3)
		}},
		{"two_finalises_with_revert", true, common.HexToHash("0x0eab4e4c8ef8b6076acd2b9e5e119b08defdd94bbb45dca08d06241fb8412c5b"), func(s *StateDB) {
			s.SetBalance(addr1, big.NewInt(5), tracing.BalanceChangeUnspecified)
			s.Finalise(true)
			snap := s.Snapshot()
			s.SetBalance(addr2, big.NewInt(6), tracing.BalanceChangeUnspecified)
			s.RevertToSnapshot(snap)
			s.SetNonce(addr1, 2, tracing.NonceChangeUnspecified)
		}},
	}
}

// TestFinalisePreAmsterdamGoldenRoots compares the pre-Amsterdam Finalise state
// roots against golden roots captured by running the same scenarios on
// dev-upgrade (2d4ba58ede), where Finalise iterated journal.dirties.
func TestFinalisePreAmsterdamGoldenRoots(t *testing.T) {
	for _, tc := range finaliseRegressionScenarios() {
		t.Run(tc.name, func(t *testing.T) {
			s := newFinaliseRegressionState(t)
			tc.apply(s)
			if list := s.Finalise(tc.delete); list != nil {
				t.Fatalf("pre-Amsterdam Finalise returned non-nil access list")
			}
			if s.stateAccessList != nil {
				t.Fatal("pre-Amsterdam stateAccessList is non-nil")
			}
			if root := s.IntermediateRoot(tc.delete); root != tc.root {
				t.Fatalf("state root = %s, want golden %s", root.Hex(), tc.root.Hex())
			}
		})
	}
}

func TestFinaliseRipemdTouchRevert(t *testing.T) {
	s := newFinaliseRegressionState(t)
	if s.stateAccessList != nil {
		t.Fatal("fresh state must not carry an access list")
	}
	snap := s.Snapshot()
	s.AddBalance(ripemd, big.NewInt(0), tracing.BalanceChangeUnspecified)
	s.RevertToSnapshot(snap)

	if s.stateObjects[ripemd] != nil {
		t.Fatal("reverted RIPEMD160 state object must be gone")
	}
	mutation, ok := s.journal.mutations[ripemd]
	if !ok || mutation.counts[journalMutationKindTouch] < 1 {
		t.Fatal("RIPEMD160 touch marker did not survive revert")
	}
	if list := s.Finalise(true); list != nil {
		t.Fatal("pre-Amsterdam Finalise returned non-nil access list")
	}
	if root := s.IntermediateRoot(true); root != common.HexToHash("0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421") {
		t.Fatalf("state root = %s, want golden empty root", root.Hex())
	}
}

func TestFinaliseRipemdTouchRevertExistingEmptyAccount(t *testing.T) {
	s := newFinaliseRegressionState(t)
	s.CreateAccount(ripemd)
	s.Finalise(false)
	if s.stateObjects[ripemd] == nil {
		t.Fatal("pre-existing empty RIPEMD160 account must exist before snapshot")
	}
	snap := s.Snapshot()
	s.AddBalance(ripemd, big.NewInt(0), tracing.BalanceChangeUnspecified)
	s.RevertToSnapshot(snap)

	if list := s.Finalise(true); list != nil {
		t.Fatal("pre-Amsterdam Finalise returned non-nil access list")
	}
	if s.stateObjects[ripemd] != nil {
		t.Fatal("RIPEMD160 empty account was not deleted by Finalise(true)")
	}
	if root := s.IntermediateRoot(true); root != common.HexToHash("0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421") {
		t.Fatalf("state root = %s, want golden empty root", root.Hex())
	}
}

func TestJournalMutationsRevertClean(t *testing.T) {
	addr := common.HexToAddress("0x1111")
	for _, tc := range []struct {
		name  string
		apply func(*StateDB)
	}{
		{"create_and_touch", func(s *StateDB) {
			s.AddBalance(addr, big.NewInt(0), tracing.BalanceChangeUnspecified)
		}},
		{"balance", func(s *StateDB) {
			s.AddBalance(addr, big.NewInt(5), tracing.BalanceChangeUnspecified)
		}},
		{"nonce", func(s *StateDB) {
			s.SetNonce(addr, 2, tracing.NonceChangeUnspecified)
		}},
		{"code", func(s *StateDB) {
			s.SetCode(addr, []byte{0x00})
		}},
		{"storage", func(s *StateDB) {
			s.SetState(addr, common.BigToHash(big.NewInt(1)), common.BigToHash(big.NewInt(2)))
		}},
		{"selfdestruct", func(s *StateDB) {
			s.SetBalance(addr, big.NewInt(7), tracing.BalanceChangeUnspecified)
			s.SelfDestruct6780(addr, false)
		}},
		{"delete_address", func(s *StateDB) {
			s.SetBalance(addr, big.NewInt(7), tracing.BalanceChangeUnspecified)
			s.DeleteAddress(addr)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newFinaliseRegressionState(t)
			snap := s.Snapshot()
			tc.apply(s)
			s.RevertToSnapshot(snap)
			if len(s.journal.mutations) != 0 {
				t.Fatalf("revert left %d mutation entries", len(s.journal.mutations))
			}
			for a, mutation := range s.journal.mutations {
				for _, count := range mutation.counts {
					if count < 0 {
						t.Fatalf("negative mutation count for %s", a.Hex())
					}
				}
			}
		})
	}
}

func TestFinaliseClearsAccessList(t *testing.T) {
	s := newFinaliseRegressionState(t)
	rules := params.Rules{IsEIP158: true, IsAmsterdam: true}
	addr := common.HexToAddress("0x1111")
	other := common.HexToAddress("0x2222")

	s.Prepare(rules, common.Address{}, common.Address{}, nil, nil, nil)
	s.SetTxContext(common.Hash{0x01}, 0, 1)
	s.AddBalance(addr, big.NewInt(5), tracing.BalanceChangeUnspecified)
	if list := s.Finalise(true); list == nil {
		t.Fatal("first Finalise returned nil access list")
	}
	if s.stateAccessList != nil {
		t.Fatal("stateAccessList not cleared after first Finalise")
	}

	s.Prepare(rules, common.Address{}, common.Address{}, nil, nil, nil)
	s.SetTxContext(common.Hash{0x02}, 0, 2)
	s.AddBalance(other, big.NewInt(7), tracing.BalanceChangeUnspecified)
	list := s.Finalise(true)
	if list == nil {
		t.Fatal("second Finalise returned nil access list")
	}
	for _, acc := range *list.ToEncodingObj() {
		if acc.Address == addr {
			t.Fatalf("first scope account %s leaked into second access list", addr.Hex())
		}
	}
}
