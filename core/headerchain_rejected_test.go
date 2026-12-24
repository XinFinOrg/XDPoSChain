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
	"testing"

	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
)

var errWriteRefused = errors.New("write refused")

// unwritableDB stands in for a database that cannot store a record.
type unwritableDB struct{ ethdb.Database }

func (unwritableDB) Put(key, value []byte) error { return errWriteRefused }

// TestRejectedEpochSwitch checks the record behind fast sync's rejections: header import
// refuses a recorded header, also on a header chain opened later on the same database, and
// the header is found as the ancestor of the headers on top of it and of no other.
func TestRejectedEpochSwitch(t *testing.T) {
	_, _, blockchain, err := newCanonical(ethash.NewFaker(), 10, false)
	if err != nil {
		t.Fatal(err)
	}
	defer blockchain.Stop()

	headers := make([]*types.Header, 10)
	for i := range headers {
		headers[i] = blockchain.GetHeaderByNumber(uint64(i + 1))
	}
	rejected := headers[4]
	if err := blockchain.RejectEpochSwitch(rejected); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name   string
		header *types.Header
		want   *types.Header
	}{
		{name: "descendant", header: headers[9], want: rejected},
		{name: "the rejected header", header: rejected, want: rejected},
		{name: "ancestor", header: headers[3], want: nil},
		{name: "side branch", header: writeForkHeaders(t, blockchain.ChainDb(), headers[3], 3)[2], want: nil},
	} {
		have := blockchain.RejectedEpochSwitchAncestor(test.header)
		if (have == nil) != (test.want == nil) || (have != nil && have.Hash() != test.want.Hash()) {
			t.Errorf("%s: rejected ancestor = %v, want %v", test.name, have, test.want)
		}
	}

	if n, err := blockchain.InsertHeaderChain(headers, 1); !errors.Is(err, ErrDenylistedHash) || n != 4 {
		t.Fatalf("InsertHeaderChain = (%d, %v), want (4, %v)", n, err, ErrDenylistedHash)
	}
	// A header chain opened on the same database, as after a restart, reads the record back.
	reopened, err := NewHeaderChain(blockchain.ChainDb(), blockchain.Config(), blockchain.Engine(), func() bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	if n, err := reopened.ValidateHeaderChain(headers, 1); !errors.Is(err, ErrDenylistedHash) || n != 4 {
		t.Fatalf("reopened ValidateHeaderChain = (%d, %v), want (4, %v)", n, err, ErrDenylistedHash)
	}
}

// TestRejectedEpochSwitchUnstored checks a rejection the database refuses to store: the error
// is reported, and the header chain still refuses the header for as long as the process runs.
func TestRejectedEpochSwitchUnstored(t *testing.T) {
	_, _, blockchain, err := newCanonical(ethash.NewFaker(), 10, false)
	if err != nil {
		t.Fatal(err)
	}
	defer blockchain.Stop()

	headers := make([]*types.Header, 10)
	for i := range headers {
		headers[i] = blockchain.GetHeaderByNumber(uint64(i + 1))
	}
	db := unwritableDB{blockchain.ChainDb()}
	hc, err := NewHeaderChain(db, blockchain.Config(), blockchain.Engine(), func() bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	rejected := headers[4]
	if err := hc.RejectEpochSwitch(rejected); !errors.Is(err, errWriteRefused) {
		t.Fatalf("RejectEpochSwitch error = %v, want %v", err, errWriteRefused)
	}
	if n, err := hc.ValidateHeaderChain(headers, 1); !errors.Is(err, ErrDenylistedHash) || n != 4 {
		t.Fatalf("ValidateHeaderChain = (%d, %v), want (4, %v)", n, err, ErrDenylistedHash)
	}
	if have := hc.RejectedEpochSwitchAncestor(headers[9]); have == nil || have.Hash() != rejected.Hash() {
		t.Fatalf("rejected ancestor = %v, want %v", have, rejected)
	}
	if stored, err := rawdb.ReadRejectedEpochSwitches(blockchain.ChainDb()); err != nil || len(stored) != 0 {
		t.Fatalf("stored rejections = (%v, %v), want none", stored, err)
	}
}
