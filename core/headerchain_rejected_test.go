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
	"math/big"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
)

var errWriteRefused = errors.New("write refused")

// unwritableDB stands in for a database that cannot store a record.
type unwritableDB struct{ ethdb.Database }

func (unwritableDB) Put(key, value []byte) error { return errWriteRefused }

// rejectedTestChain returns a chain of 10 headers whose header chain has TIPValidatorOrder active
// from block 1. A rejection counts only while the fork covers it.
func rejectedTestChain(t *testing.T) (*BlockChain, []*types.Header) {
	t.Helper()
	_, _, blockchain, err := newCanonical(ethash.NewFaker(), 10, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(blockchain.Stop)
	blockchain.hc.config = blockchain.hc.config.Clone()
	blockchain.hc.config.TIPValidatorOrderBlock = big.NewInt(1)

	headers := make([]*types.Header, 10)
	for i := range headers {
		headers[i] = blockchain.GetHeaderByNumber(uint64(i + 1))
	}
	return blockchain, headers
}

// TestRejectedEpochSwitch checks the record behind fast sync's rejections: header import
// refuses a recorded header, also on a header chain opened later on the same database, and
// the header is found as the ancestor of the headers on top of it and of no other.
func TestRejectedEpochSwitch(t *testing.T) {
	blockchain, headers := rejectedTestChain(t)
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
	reopened, err := NewHeaderChain(blockchain.ChainDb(), blockchain.hc.config, blockchain.Engine(), func() bool { return false })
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
	blockchain, headers := rejectedTestChain(t)
	db := unwritableDB{blockchain.ChainDb()}
	hc, err := NewHeaderChain(db, blockchain.hc.config, blockchain.Engine(), func() bool { return false })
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

func TestRejectedEpochSwitchRewind(t *testing.T) {
	for _, test := range []struct {
		name     string
		prepare  func(blockchain *BlockChain, headers []*types.Header)
		head     uint64
		wantKept bool
	}{
		{name: "above the rejected header", head: 6, wantKept: true},
		{name: "to the rejected header", head: 5, wantKept: true},
		{name: "below the rejected header", head: 4, wantKept: false},
		{
			name: "above the rejected header, back to genesis over a missing parent",
			prepare: func(blockchain *BlockChain, headers []*types.Header) {
				rawdb.DeleteHeader(blockchain.ChainDb(), headers[8].Hash(), 9)
				blockchain.hc.headerCache.Purge()
			},
			head:     6,
			wantKept: false,
		},
		{
			name: "above the rejected header, from a head already below it",
			prepare: func(blockchain *BlockChain, headers []*types.Header) {
				var hashes []common.Hash
				for _, header := range headers[4:] {
					hashes = append(hashes, header.Hash())
				}
				blockchain.Rollback(hashes)
			},
			head:     6,
			wantKept: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			blockchain, headers := rejectedTestChain(t)
			if err := blockchain.RejectEpochSwitch(headers[4]); err != nil {
				t.Fatal(err)
			}
			if test.prepare != nil {
				test.prepare(blockchain, headers)
			}
			if err := blockchain.SetHead(test.head); err != nil {
				t.Fatal(err)
			}
			stored, err := rawdb.ReadRejectedEpochSwitches(blockchain.ChainDb())
			if err != nil {
				t.Fatal(err)
			}
			if _, kept := stored[headers[4].Hash()]; kept != test.wantKept {
				t.Errorf("record on disk = %v, want %v", kept, test.wantKept)
			}
			_, err = blockchain.InsertHeaderChain(headers, 1)
			if refused := errors.Is(err, ErrDenylistedHash); refused != test.wantKept {
				t.Errorf("header refused = %v (%v), want %v", refused, err, test.wantKept)
			}
		})
	}
}

type beforePutDB struct {
	ethdb.Database
	beforePut func()
}

func (db beforePutDB) Put(key, value []byte) error {
	db.beforePut()
	return db.Database.Put(key, value)
}

// TestRejectedEpochSwitchRewindDuringWrite rewinds below the rejected header while its record is
// being written. The rewind has to clear that record too, whichever of the two finishes first.
func TestRejectedEpochSwitchRewindDuringWrite(t *testing.T) {
	blockchain, headers := rejectedTestChain(t)
	rewound := make(chan struct{})
	db := blockchain.hc.chainDb
	blockchain.hc.chainDb = beforePutDB{db, func() {
		go func() {
			blockchain.hc.forgetRejectedEpochSwitchesAbove(4)
			close(rewound)
		}()
		// Long enough for the rewind to finish when nothing holds it back.
		select {
		case <-rewound:
		case <-time.After(100 * time.Millisecond):
		}
	}}
	if err := blockchain.RejectEpochSwitch(headers[4]); err != nil {
		t.Fatal(err)
	}
	<-rewound
	if stored, err := rawdb.ReadRejectedEpochSwitches(db); err != nil || len(stored) != 0 {
		t.Fatalf("stored rejections after the rewind = (%v, %v), want none", stored, err)
	}
}

func TestRejectedEpochSwitchOutsideFork(t *testing.T) {
	for _, test := range []struct {
		name string
		fork *big.Int
		want bool
	}{
		{name: "at the rejected header", fork: big.NewInt(5), want: true},
		{name: "above the rejected header", fork: big.NewInt(6), want: false},
		{name: "not scheduled", fork: nil, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			blockchain, headers := rejectedTestChain(t)
			if err := blockchain.RejectEpochSwitch(headers[4]); err != nil {
				t.Fatal(err)
			}
			blockchain.hc.config.TIPValidatorOrderBlock = test.fork
			if have := blockchain.RejectedEpochSwitchAncestor(headers[9]) != nil; have != test.want {
				t.Errorf("rejected ancestor found = %v, want %v", have, test.want)
			}
			_, err := blockchain.InsertHeaderChain(headers, 1)
			if refused := errors.Is(err, ErrDenylistedHash); refused != test.want {
				t.Errorf("header refused = %v (%v), want %v", refused, err, test.want)
			}
		})
	}
}
