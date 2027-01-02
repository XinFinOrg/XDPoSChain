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

package engine_v2

import (
	"errors"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// subnetGapChain serves one gap block header and opens its state over a
// database that fails every read once the state is open.
type subnetGapChain struct {
	repairTestChain
	gap      *types.Header
	db       *failingReadDB
	failRead bool
}

func (c *subnetGapChain) GetHeaderByHash(hash common.Hash) *types.Header {
	if hash == c.gap.Hash() {
		return c.gap
	}
	return nil
}

func (c *subnetGapChain) StateAt(root common.Hash) (*state.StateDB, error) {
	statedb, err := state.New(root, state.NewDatabase(c.db))
	if err != nil {
		return nil, err
	}
	c.db.fail.Store(c.failRead)
	return statedb, nil
}

func newSubnetGapChain(t *testing.T, failRead bool) *subnetGapChain {
	t.Helper()
	disk := rawdb.NewMemoryDatabase()
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(disk))
	if err != nil {
		t.Fatalf("create state: %v", err)
	}
	candidate := common.Address{0x1}
	slot := common.BigToHash(big.NewInt(7))
	statedb.SetState(common.MasternodeVotingSMCBinary, slot, common.BigToHash(big.NewInt(1)))
	statedb.SetState(common.MasternodeVotingSMCBinary, state.GetLocDynamicArrAtElement(slot, 0, 1), candidate.Hash())
	root, err := statedb.Commit(0, false)
	if err != nil {
		t.Fatalf("commit state: %v", err)
	}
	if err := statedb.Database().TrieDB().Commit(root, false); err != nil {
		t.Fatalf("persist state: %v", err)
	}
	return &subnetGapChain{
		gap:      &types.Header{Number: big.NewInt(10), Root: root},
		db:       &failingReadDB{Database: disk},
		failRead: failRead,
	}
}

func newSubnetSnapshotEngine() *XDPoS_v2 {
	return &XDPoS_v2{
		config: &params.XDPoSConfig{
			Epoch:    20,
			Gap:      10,
			IsSubnet: true,
			V2:       &params.V2{SwitchBlock: big.NewInt(0)},
		},
		db:        rawdb.NewMemoryDatabase(),
		snapshots: lru.NewCache[common.Hash, *SnapshotV2](utils.InMemorySnapshots),
	}
}

// TestSubnetGetSnapshotByHashTagsDeferredStateReadError checks that a state
// that opens but fails a later read reports the gap snapshot as unavailable,
// like a state that does not open, so the import does not mark the block bad.
func TestSubnetGetSnapshotByHashTagsDeferredStateReadError(t *testing.T) {
	chain := newSubnetGapChain(t, true)
	_, err := newSubnetSnapshotEngine().getSnapshotByHash(chain, chain.gap.Hash(), true)
	if !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
		t.Fatalf("err = %v, want ErrGapSnapshotUnavailable", err)
	}
}

// TestSubnetGetSnapshotByHashKeepsOtherErrors checks that an error that is not
// a state read failure is not reported as an unavailable gap snapshot.
func TestSubnetGetSnapshotByHashKeepsOtherErrors(t *testing.T) {
	chain := newSubnetGapChain(t, false)
	// The state reads fine; the missing penalty hook fails the derivation.
	_, err := newSubnetSnapshotEngine().getSnapshotByHash(chain, chain.gap.Hash(), true)
	if err == nil {
		t.Fatal("err = nil, want the missing penalty hook error")
	}
	if errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
		t.Fatalf("err = %v, must not be ErrGapSnapshotUnavailable", err)
	}
}

// TestSubnetMissingHeaderIsLocal checks that a header this node lacks between
// an epoch switch and its gap block, or the gap block's own, is reported as an
// unavailable gap snapshot, which core does not blame on the block.
func TestSubnetMissingHeaderIsLocal(t *testing.T) {
	chain, missing := newSubnetGapChain(t, false), common.Hash{0x1}
	x := newSubnetSnapshotEngine()
	if _, err := x.subnetGapSnapshotForEpochSwitch(chain, 20, missing, nil, true); !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
		t.Fatalf("missing ancestor: err = %v, want ErrGapSnapshotUnavailable", err)
	}
	if _, err := x.getSnapshotByHash(chain, missing, true); !errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
		t.Fatalf("missing gap header: err = %v, want ErrGapSnapshotUnavailable", err)
	}
}
