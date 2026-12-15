// Copyright 2014 The go-ethereum Authors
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

	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// TestSubnetAncestorNeedsRebuildNearTIPSigning checks that an unexecuted
// sidechain block whose state root resolves is rebuilt on a subnet while a gap
// snapshot it serves can still read pre-TIPSigning receipts: not only when the
// block itself is pre-TIPSigning, but also when it is post-TIPSigning with
// pre-TIPSigning blocks within two epochs below it.
func TestSubnetAncestorNeedsRebuildNearTIPSigning(t *testing.T) {
	_, _, chain, err := newCanonical(ethash.NewFaker(), 0, true)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()

	const (
		epoch      = 20
		tipSigning = 100
	)
	cfg := *chain.chainConfig
	cfg.XDPoS = &params.XDPoSConfig{Epoch: epoch, Gap: 10, IsSubnet: true}
	cfg.TIPSigningBlock = big.NewInt(tipSigning)
	chain.chainConfig = &cfg

	// A sidechain header whose root is a state this node holds: no execution
	// marker, not canonical.
	sidechain := func(number uint64) *types.Header {
		return &types.Header{
			Number:     new(big.Int).SetUint64(number),
			Root:       chain.Genesis().Root(),
			Difficulty: big.NewInt(1),
			Extra:      []byte("sidechain"),
		}
	}
	for _, tc := range []struct {
		number uint64
		want   bool
	}{
		{tipSigning - 1, true},           // pre-TIPSigning itself
		{tipSigning, true},               // post-TIPSigning, pre-TIPSigning blocks below it
		{tipSigning + 2*epoch - 1, true}, // the last one that reaches below the fork
		{tipSigning + 2*epoch, false},    // beyond the reach of any gap snapshot
		{tipSigning + 10*epoch, false},   // far beyond
	} {
		if got := chain.ancestorNeedsRebuild(sidechain(tc.number)); got != tc.want {
			t.Errorf("block %d: ancestorNeedsRebuild = %v, want %v", tc.number, got, tc.want)
		}
	}

	// The canonical genesis has executed state and never needs a rebuild.
	if chain.ancestorNeedsRebuild(chain.Genesis().Header()) {
		t.Error("canonical genesis needs a rebuild")
	}
	// A non-subnet chain keeps the state-root rule only.
	cfg.XDPoS.IsSubnet = false
	if chain.ancestorNeedsRebuild(sidechain(tipSigning - 1)) {
		t.Error("non-subnet sidechain block with state needs a rebuild")
	}
}
