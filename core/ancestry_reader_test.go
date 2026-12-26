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
	"testing"

	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// TestAncestryReader checks that a reader on a side header finds the blocks up to it on its own
// branch, below and above the fork point, and the blocks above it on the canonical chain.
func TestAncestryReader(t *testing.T) {
	_, _, blockchain, err := newCanonical(ethash.NewFaker(), 10, false)
	if err != nil {
		t.Fatal(err)
	}
	defer blockchain.Stop()

	forkPoint := blockchain.GetHeaderByNumber(4)
	side := writeForkHeaders(t, blockchain.ChainDb(), forkPoint, 4) // 5'-8'
	reader := newAncestryReader(blockchain, side[3])
	for _, test := range []struct {
		number uint64
		want   *types.Header
	}{
		{8, side[3]},
		{6, side[1]},
		{7, side[2]}, // above the lowest header walked so far
		{5, side[0]},
		{4, forkPoint},
		{1, blockchain.GetHeaderByNumber(1)},
		{0, blockchain.Genesis().Header()},
		{9, blockchain.GetHeaderByNumber(9)},
		{11, nil},
	} {
		have := reader.GetHeaderByNumber(test.number)
		if (have == nil) != (test.want == nil) || (have != nil && have.Hash() != test.want.Hash()) {
			t.Errorf("header %d = %v, want %v", test.number, have, test.want)
		}
	}
	if number, missing := reader.missingAncestor(); missing {
		t.Errorf("ancestor %d reported missing on a complete branch", number)
	}
}

func TestAncestryReaderMissingAncestor(t *testing.T) {
	_, _, blockchain, err := newCanonical(ethash.NewFaker(), 10, false)
	if err != nil {
		t.Fatal(err)
	}
	defer blockchain.Stop()

	side := writeForkHeaders(t, blockchain.ChainDb(), blockchain.GetHeaderByNumber(4), 4) // 5'-8'
	rawdb.DeleteHeader(blockchain.ChainDb(), side[1].Hash(), 6)
	reader := newAncestryReader(blockchain, side[3])

	if have := reader.GetHeaderByNumber(7); have == nil || have.Hash() != side[2].Hash() {
		t.Fatalf("header 7 = %v, want %v", have, side[2])
	}
	if number, missing := reader.missingAncestor(); missing {
		t.Fatalf("ancestor %d reported missing before a lookup needed it", number)
	}
	if have := reader.GetHeaderByNumber(4); have != nil {
		t.Fatalf("header 4 = %v, want nil: 6 links it to the reader's header", have)
	}
	if number, missing := reader.missingAncestor(); !missing || number != 6 {
		t.Fatalf("missing ancestor = (%d, %v), want (6, true)", number, missing)
	}
}
