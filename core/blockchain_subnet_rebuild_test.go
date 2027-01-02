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
	"fmt"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// TestPrunedSegmentTd checks which total difficulty decides the rebuild of
// stored ancestors: the batch on top of them counts only on a subnet whose
// verification failed for want of a gap snapshot.
func TestPrunedSegmentTd(t *testing.T) {
	chain, blocks := newInsertChainTester(t, nil, 6, 3)
	parent, batch := blocks[2].Header(), blocks[3:]
	parentTd := new(big.Int).Set(chain.GetTd(parent.Hash(), parent.Number.Uint64()))
	withBatch := new(big.Int).Set(parentTd)
	for _, block := range batch {
		withBatch.Add(withBatch, block.Difficulty())
	}
	missing := fmt.Errorf("%w: gap block 2", consensus.ErrGapSnapshotUnavailable)

	for _, tc := range []struct {
		name   string
		subnet bool
		err    error
		want   *big.Int
	}{
		{"subnet, missing snapshot", true, missing, withBatch},
		{"subnet, other failure", true, errors.New("bad seal"), parentTd},
		{"not a subnet, missing snapshot", false, missing, parentTd},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := chain.chainConfig.Clone()
			cfg.XDPoS = &params.XDPoSConfig{Epoch: 900, Gap: 450, IsSubnet: tc.subnet}
			bc := &BlockChain{chainConfig: cfg, hc: chain.hc}
			if got := bc.prunedSegmentTd(parent, batch, tc.err); got.Cmp(tc.want) != 0 {
				t.Fatalf("segment total difficulty = %v, want %v", got, tc.want)
			}
		})
	}
	if got := chain.GetTd(parent.Hash(), parent.Number.Uint64()); got.Cmp(parentTd) != 0 {
		t.Fatalf("stored total difficulty changed to %v, want %v", got, parentTd)
	}
	if got := chain.prunedSegmentTd(blocks[5].Header(), nil, missing); got != nil {
		t.Fatalf("total difficulty of a parent that is not stored = %v, want nil", got)
	}
}
