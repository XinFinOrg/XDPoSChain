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
package subnet_tests

import (
	"errors"
	"fmt"
	"math/big"
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/eth/downloader"
	"github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
	"github.com/XinFinOrg/XDPoSChain/event"
)

// chainPeer serves the chain of a harness to a downloader.
type chainPeer struct {
	id  string
	src *subnetHarness
	d   *downloader.Downloader
}

func (p *chainPeer) Head() (common.Hash, *big.Int) {
	head := p.src.head()
	return head.Hash(), p.src.bc.GetTd(head.Hash(), head.NumberU64())
}

func (p *chainPeer) RequestHeadersByHash(origin common.Hash, amount, skip int, reverse bool, sink chan *eth.Response) (*eth.Request, error) {
	return p.RequestHeadersByNumber(p.src.bc.GetHeaderByHash(origin).Number.Uint64(), amount, skip, reverse, sink)
}

func (p *chainPeer) RequestHeadersByNumber(origin uint64, amount, skip int, _ bool, _ chan *eth.Response) (*eth.Request, error) {
	var headers []*types.Header
	for i := range uint64(amount) {
		header := p.src.bc.GetHeaderByNumber(origin + i*uint64(skip+1))
		if header == nil {
			break
		}
		headers = append(headers, header)
	}
	go p.d.DeliverHeaders(p.id, headers)
	return nil, eth.ErrLegacyRequest
}

func (p *chainPeer) RequestBodies(hashes []common.Hash, _ chan *eth.Response) (*eth.Request, error) {
	var (
		txs    [][]*types.Transaction
		uncles [][]*types.Header
	)
	for _, hash := range hashes {
		block := p.src.bc.GetBlockByHash(hash)
		txs = append(txs, block.Transactions())
		uncles = append(uncles, block.Uncles())
	}
	go p.d.DeliverBodies(p.id, txs, uncles)
	return nil, eth.ErrLegacyRequest
}

func (p *chainPeer) RequestReceipts(hashes []common.Hash, _ chan *eth.Response) (*eth.Request, error) {
	var receipts [][]*types.Receipt
	for _, hash := range hashes {
		receipts = append(receipts, p.src.bc.GetReceiptsByHash(hash))
	}
	go p.d.DeliverReceipts(p.id, receipts)
	return nil, eth.ErrLegacyRequest
}

func (p *chainPeer) RequestNodeData(hashes []common.Hash, _ chan *eth.Response) (*eth.Request, error) {
	var data [][]byte
	for _, hash := range hashes {
		if blob, err := p.src.bc.TrieNode(hash); err == nil {
			data = append(data, blob)
		} else if blob, err := p.src.bc.ContractCodeWithPrefix(hash); err == nil {
			data = append(data, blob)
		}
	}
	go p.d.DeliverNodeData(p.id, data)
	return nil, eth.ErrLegacyRequest
}

// TestSubnetFastSyncDerivesGapSnapshot fast-syncs a subnet to a pinned pivot
// before, at and after the gap block of an epoch and past its epoch switch, then
// imports the blocks above it.
// The next epoch switch only verifies when the gap snapshot holds the penalties
// its header publishes.
func TestSubnetFastSyncDerivesGapSnapshot(t *testing.T) {
	src := newSubnetHarness(t, 4, []int64{50, 40, 30, 20, 10}, 4)
	offline := src.nodes[3].addr
	src.offline[offline] = true
	src.extend(3*testEpoch+2, nil)

	const gapNumber = 2*testEpoch - testGap
	gapHash := src.bc.GetHeaderByNumber(gapNumber).Hash()
	for _, pivotNumber := range []uint64{gapNumber - 3, gapNumber, gapNumber + 3, 2*testEpoch + 1} {
		t.Run(fmt.Sprintf("pivot %d", pivotNumber), func(t *testing.T) {
			dst := src.replica()
			d := downloader.New(dst.db, new(event.TypeMux), dst.bc, nil, func(string, downloader.Peer) {}, nil)
			defer d.Terminate()
			peer := &chainPeer{id: "peer", src: src, d: d}
			if err := d.RegisterPeer(peer.id, eth.XDC100, peer); err != nil {
				t.Fatal(err)
			}
			pivot := src.bc.GetHeaderByNumber(pivotNumber)
			d.SetPivotBlock(pivotNumber, pivot.Hash(), pivot.Root)

			head, td := peer.Head()
			if err := d.Synchronise(peer.id, head, td, downloader.FastSync); err != nil {
				t.Fatalf("fast sync: %v", err)
			}
			if got := dst.head().Hash(); got != head {
				t.Fatalf("head = %d (%s), want %d (%s)", dst.head().NumberU64(), got, src.head().NumberU64(), head)
			}
			if dst.bc.HasState(src.bc.GetHeaderByNumber(5).Root) {
				t.Fatal("state of a block below the pivot is present, so the chain was not fast-synced")
			}
			snap, want := dst.storedSnapshot(gapHash), src.storedSnapshot(gapHash)
			if !slices.Equal(snap.NextEpochPenalties, []common.Address{offline}) || !slices.Equal(snap.NextEpochPenalties, want.NextEpochPenalties) {
				t.Fatalf("gap snapshot penalties = %v, want %v", snap.NextEpochPenalties, want.NextEpochPenalties)
			}
			if !slices.Equal(snap.NextEpochCandidates, want.NextEpochCandidates) {
				t.Fatalf("gap snapshot candidates = %v, want %v", snap.NextEpochCandidates, want.NextEpochCandidates)
			}
		})
	}
}

// TestSubnetReducedEpochSwitchCheck checks what header import verifies of an
// epoch switch without running full verification: the validator order and the
// penalties when the gap snapshot is stored, and neither when it is not.
func TestSubnetReducedEpochSwitchCheck(t *testing.T) {
	h := newSubnetHarness(t, 4, []int64{50, 40, 30, 20, 10}, 4)
	h.offline[h.nodes[3].addr] = true
	h.extend(testEpoch-1, nil)
	honest := h.buildBlock(h.head(), blockOpts{}).Header()
	leader := h.byAddr[honest.Coinbase]

	mns := common.ExtractAddressFromBytes(honest.Validators)
	at := slices.Index(mns, leader.addr)
	a, b := (at+1)%len(mns), (at+2)%len(mns)
	mns[a], mns[b] = mns[b], mns[a]
	reordered := types.CopyHeader(honest)
	reordered.Validators = packAddresses(mns)
	h.seal(reordered, leader.key)

	unpenalized := types.CopyHeader(honest)
	unpenalized.Penalties = nil
	h.seal(unpenalized, leader.key)

	// headersOnly has the ancestors but neither their state nor a gap snapshot.
	headersOnly := h.replica()
	var ancestors []*types.Header
	for n := uint64(1); n < testEpoch; n++ {
		ancestors = append(ancestors, h.bc.GetHeaderByNumber(n))
	}
	if _, err := headersOnly.bc.InsertHeaderChain(ancestors, 0); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		header  *types.Header
		wantErr error
	}{
		{"honest", honest, nil},
		{"reordered validators", reordered, utils.ErrValidatorsNotLegit},
		{"dropped penalties", unpenalized, utils.ErrPenaltiesNotLegit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := h.engine.VerifyHeader(h.bc, tc.header, false); !errors.Is(err, tc.wantErr) {
				t.Fatalf("reduced check: got %v, want %v", err, tc.wantErr)
			}
			if err := headersOnly.engine.VerifyHeader(headersOnly.bc, tc.header, false); err != nil {
				t.Fatalf("reduced check without a gap snapshot: %v", err)
			}
			// The check fast sync runs on the epoch switches below its pivot.
			if isSwitch, err := h.bc.VerifyFastSyncEpochSwitch(tc.header); !isSwitch || !errors.Is(err, tc.wantErr) {
				t.Fatalf("fast sync check: got %v, %v, want true, %v", isSwitch, err, tc.wantErr)
			}
		})
	}
}
