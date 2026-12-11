// Copyright 2019 The go-ethereum Authors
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

package downloader

import (
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"math/rand"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/trie"
)

// makeChain creates a chain of n blocks starting at and including parent.
// the returned hash chain is ordered head->parent. In addition, every 3rd block
// contains a transaction and every 5th an uncle to allow testing correct block
// reassembly.
func makeChain(n int, seed byte, parent *types.Block, empty bool) ([]*types.Block, []types.Receipts) {
	blocks, receipts := core.GenerateChain(params.TestChainConfig, parent, ethash.NewFaker(), testDB, n, func(i int, block *core.BlockGen) {
		block.SetCoinbase(common.Address{seed})
		// Add one tx to every secondblock
		if !empty && i%2 == 0 {
			signer := types.MakeSigner(params.TestChainConfig, block.Number())
			fee := block.BaseFee()
			if fee == nil {
				fee = big.NewInt(params.InitialBaseFee)
			}
			tx, err := types.SignTx(types.NewTransaction(block.TxNonce(testAddress), common.Address{seed}, big.NewInt(1000), params.TxGas, fee, nil), signer, testKey)
			if err != nil {
				panic(err)
			}
			block.AddTx(tx)
		}
	})
	return blocks, receipts
}

type chainData struct {
	blocks []*types.Block
	offset int
}

var chain *chainData
var emptyChain *chainData

func init() {
	// Create a chain of blocks to import
	targetBlocks := 128
	blocks, _ := makeChain(targetBlocks, 0, testGenesis, false)
	chain = &chainData{blocks, 0}

	blocks, _ = makeChain(targetBlocks, 0, testGenesis, true)
	emptyChain = &chainData{blocks, 0}
}

func (chain *chainData) headers() []*types.Header {
	hdrs := make([]*types.Header, len(chain.blocks))
	for i, b := range chain.blocks {
		hdrs[i] = b.Header()
	}
	return hdrs
}

// headersToHashes derives the hashes the downloader now receives precomputed
// instead of rehashing headers in the queue.
func headersToHashes(headers []*types.Header) []common.Hash {
	hashes := make([]common.Hash, len(headers))
	for i, header := range headers {
		hashes[i] = header.Hash()
	}
	return hashes
}

func (chain *chainData) Len() int {
	return len(chain.blocks)
}

func dummyPeer(id string) *peerConnection {
	p := &peerConnection{
		id:      id,
		lacking: make(map[common.Hash]struct{}),
	}
	return p
}

func TestBasics(t *testing.T) {
	q := newQueue(10, 10)
	if !q.Idle() {
		t.Errorf("new queue should be idle")
	}
	q.Prepare(1, FastSync)
	if res := q.Results(false); len(res) != 0 {
		t.Fatal("new queue should have 0 results")
	}

	// Schedule a batch of headers
	headers := chain.headers()
	q.Schedule(headers, headersToHashes(headers), 1)
	if q.Idle() {
		t.Errorf("queue should not be idle")
	}
	if got, exp := q.PendingBlocks(), chain.Len(); got != exp {
		t.Errorf("wrong pending block count, got %d, exp %d", got, exp)
	}
	// Only non-empty receipts get added to task-queue
	if got, exp := q.PendingReceipts(), 64; got != exp {
		t.Errorf("wrong pending receipt count, got %d, exp %d", got, exp)
	}
	// Items are now queued for downloading, next step is that we tell the
	// queue that a certain peer will deliver them for us
	{
		peer := dummyPeer("peer-1")
		fetchReq, _, throttle := q.ReserveBodies(peer, 50)
		if !throttle {
			// queue size is only 10, so throttling should occur
			t.Fatal("should throttle")
		}
		// But we should still get the first things to fetch
		if got, exp := len(fetchReq.Headers), 5; got != exp {
			t.Fatalf("expected %d requests, got %d", exp, got)
		}
		if got, exp := fetchReq.Headers[0].Number.Uint64(), uint64(1); got != exp {
			t.Fatalf("expected header %d, got %d", exp, got)
		}
	}
	{
		peer := dummyPeer("peer-2")
		fetchReq, _, throttle := q.ReserveBodies(peer, 50)

		// The second peer should hit throttling
		if !throttle {
			t.Fatalf("should not throttle")
		}
		// And not get any fetches at all, since it was throttled to begin with
		if fetchReq != nil {
			t.Fatalf("should have no fetches, got %d", len(fetchReq.Headers))
		}
	}
	//fmt.Printf("blockTaskQueue len: %d\n", q.blockTaskQueue.Size())
	//fmt.Printf("receiptTaskQueue len: %d\n", q.receiptTaskQueue.Size())
	{
		// The receipt delivering peer should not be affected
		// by the throttling of body deliveries
		peer := dummyPeer("peer-3")
		fetchReq, _, throttle := q.ReserveReceipts(peer, 50)
		if !throttle {
			// queue size is only 10, so throttling should occur
			t.Fatal("should throttle")
		}
		// But we should still get the first things to fetch
		if got, exp := len(fetchReq.Headers), 5; got != exp {
			t.Fatalf("expected %d requests, got %d", exp, got)
		}
		if got, exp := fetchReq.Headers[0].Number.Uint64(), uint64(1); got != exp {
			t.Fatalf("expected header %d, got %d", exp, got)
		}
	}
	//fmt.Printf("blockTaskQueue len: %d\n", q.blockTaskQueue.Size())
	//fmt.Printf("receiptTaskQueue len: %d\n", q.receiptTaskQueue.Size())
	//fmt.Printf("processable: %d\n", q.resultCache.countCompleted())
}

func TestEmptyBlocks(t *testing.T) {
	q := newQueue(10, 10)

	q.Prepare(1, FastSync)
	// Schedule a batch of headers
	headers := emptyChain.headers()
	q.Schedule(headers, headersToHashes(headers), 1)
	if q.Idle() {
		t.Errorf("queue should not be idle")
	}
	if got, exp := q.PendingBlocks(), len(emptyChain.blocks); got != exp {
		t.Errorf("wrong pending block count, got %d, exp %d", got, exp)
	}
	if got, exp := q.PendingReceipts(), 0; got != exp {
		t.Errorf("wrong pending receipt count, got %d, exp %d", got, exp)
	}
	// They won't be processable, because the fetchresults haven't been
	// created yet
	if got, exp := q.resultCache.countCompleted(), 0; got != exp {
		t.Errorf("wrong processable count, got %d, exp %d", got, exp)
	}

	// Items are now queued for downloading, next step is that we tell the
	// queue that a certain peer will deliver them for us
	// That should trigger all of them to suddenly become 'done'
	{
		// Reserve blocks
		peer := dummyPeer("peer-1")
		fetchReq, _, _ := q.ReserveBodies(peer, 50)

		// there should be nothing to fetch, blocks are empty
		if fetchReq != nil {
			t.Fatal("there should be no body fetch tasks remaining")
		}
	}
	if q.blockTaskQueue.Size() != len(emptyChain.blocks)-10 {
		t.Errorf("expected block task queue to be 0, got %d", q.blockTaskQueue.Size())
	}
	if q.receiptTaskQueue.Size() != 0 {
		t.Errorf("expected receipt task queue to be 0, got %d", q.receiptTaskQueue.Size())
	}
	//fmt.Printf("receiptTaskQueue len: %d\n", q.receiptTaskQueue.Size())
	{
		peer := dummyPeer("peer-3")
		fetchReq, _, _ := q.ReserveReceipts(peer, 50)

		// there should be nothing to fetch, blocks are empty
		if fetchReq != nil {
			t.Fatal("there should be no body fetch tasks remaining")
		}
	}
	if got, exp := q.resultCache.countCompleted(), 10; got != exp {
		t.Errorf("wrong processable count, got %d, exp %d", got, exp)
	}
}

// XTestDelivery does some more extensive testing of events that happen,
// blocks that become known and peers that make reservations and deliveries.
// disabled since it's not really a unit-test, but can be executed to test
// some more advanced scenarios
func XTestDelivery(t *testing.T) {
	// the outside network, holding blocks
	blo, rec := makeChain(128, 0, testGenesis, false)
	world := newNetwork()
	world.receipts = rec
	world.chain = blo
	world.progress(10)
	if false {
		log.SetDefault(log.NewLogger(slog.NewTextHandler(os.Stdout, nil)))
	}
	q := newQueue(10, 10)
	var wg sync.WaitGroup
	q.Prepare(1, FastSync)
	wg.Go(func() {
		// deliver headers
		c := 1
		for {
			//fmt.Printf("getting headers from %d\n", c)
			hdrs := world.headers(c)
			hashes := headersToHashes(hdrs)
			l := len(hdrs)
			//fmt.Printf("scheduling %d headers, first %d last %d\n",
			//	l, hdrs[0].Number.Uint64(), hdrs[len(hdrs)-1].Number.Uint64())
			q.Schedule(hdrs, hashes, uint64(c))
			c += l
		}
	})
	wg.Go(func() {
		// collect results
		tot := 0
		for {
			res := q.Results(true)
			tot += len(res)
			fmt.Printf("got %d results, %d tot\n", len(res), tot)
			// Now we can forget about these
			world.forget(res[len(res)-1].Header.Number.Uint64())
		}
	})
	wg.Go(func() {
		// reserve body fetch
		i := 4
		for {
			peer := dummyPeer(fmt.Sprintf("peer-%d", i))
			f, _, _ := q.ReserveBodies(peer, rand.Intn(30))
			if f != nil {
				var emptyList []*types.Header
				var txs [][]*types.Transaction
				var uncles [][]*types.Header
				numToSkip := rand.Intn(len(f.Headers))
				for _, hdr := range f.Headers[0 : len(f.Headers)-numToSkip] {
					txs = append(txs, world.getTransactions(hdr.Number.Uint64()))
					uncles = append(uncles, emptyList)
				}
				time.Sleep(100 * time.Millisecond)
				var (
					txHashes    = make([]common.Hash, len(txs))
					uncleHashes = make([]common.Hash, len(uncles))
				)
				hasher := trie.NewStackTrie(nil)
				for i, txList := range txs {
					txHashes[i] = types.DeriveSha(types.Transactions(txList), hasher)
				}
				for i, uncleList := range uncles {
					uncleHashes[i] = types.CalcUncleHash(uncleList)
				}
				_, err := q.DeliverBodies(peer.id, txs, txHashes, uncles, uncleHashes)
				if err != nil {
					fmt.Printf("delivered %d bodies %v\n", len(txs), err)
				}
			} else {
				i++
				time.Sleep(200 * time.Millisecond)
			}
		}
	})
	wg.Go(func() {
		// reserve receiptfetch
		peer := dummyPeer("peer-3")
		for {
			f, _, _ := q.ReserveReceipts(peer, rand.Intn(50))
			if f != nil {
				var rcs [][]*types.Receipt
				for _, hdr := range f.Headers {
					rcs = append(rcs, world.getReceipts(hdr.Number.Uint64()))
				}
				hasher := trie.NewStackTrie(nil)
				hashes := make([]common.Hash, len(rcs))
				for i, receipt := range rcs {
					hashes[i] = types.DeriveSha(types.Receipts(receipt), hasher)
				}
				_, err := q.DeliverReceipts(peer.id, rcs, hashes)
				if err != nil {
					fmt.Printf("delivered %d receipts %v\n", len(rcs), err)
				}
				time.Sleep(100 * time.Millisecond)
			} else {
				time.Sleep(200 * time.Millisecond)
			}
		}
	})
	wg.Go(func() {
		for i := 0; i < 50; i++ {
			time.Sleep(300 * time.Millisecond)
			//world.tick()
			//fmt.Printf("trying to progress\n")
			world.progress(rand.Intn(100))
		}
		for i := 0; i < 50; i++ {
			time.Sleep(2990 * time.Millisecond)
		}
	})
	wg.Go(func() {
		for {
			time.Sleep(990 * time.Millisecond)
			fmt.Printf("world block tip is %d\n",
				world.chain[len(world.chain)-1].Header().Number.Uint64())
			fmt.Println(q.Stats())
		}
	})
	wg.Wait()
}

func newNetwork() *network {
	var l sync.RWMutex
	return &network{
		cond:   sync.NewCond(&l),
		offset: 1, // block 1 is at blocks[0]
	}
}

// represents the network
type network struct {
	offset   int
	chain    []*types.Block
	receipts []types.Receipts
	lock     sync.RWMutex
	cond     *sync.Cond
}

func (n *network) getTransactions(blocknum uint64) types.Transactions {
	index := blocknum - uint64(n.offset)
	return n.chain[index].Transactions()
}
func (n *network) getReceipts(blocknum uint64) types.Receipts {
	index := blocknum - uint64(n.offset)
	if got := n.chain[index].Header().Number.Uint64(); got != blocknum {
		fmt.Printf("Err, got %d exp %d\n", got, blocknum)
		panic("sd")
	}
	return n.receipts[index]
}

func (n *network) forget(blocknum uint64) {
	index := blocknum - uint64(n.offset)
	n.chain = n.chain[index:]
	n.receipts = n.receipts[index:]
	n.offset = int(blocknum)
}

func (n *network) progress(numBlocks int) {
	n.lock.Lock()
	defer n.lock.Unlock()
	//fmt.Printf("progressing...\n")
	newBlocks, newR := makeChain(numBlocks, 0, n.chain[len(n.chain)-1], false)
	n.chain = append(n.chain, newBlocks...)
	n.receipts = append(n.receipts, newR...)
	n.cond.Broadcast()
}

func (n *network) headers(from int) []*types.Header {
	numHeaders := 128
	var hdrs []*types.Header
	index := from - n.offset

	for index >= len(n.chain) {
		// wait for progress
		n.cond.L.Lock()
		//fmt.Printf("header going into wait\n")
		n.cond.Wait()
		index = from - n.offset
		n.cond.L.Unlock()
	}
	n.lock.RLock()
	defer n.lock.RUnlock()
	for i, b := range n.chain[index:] {
		hdrs = append(hdrs, b.Header())
		if i >= numHeaders {
			break
		}
	}
	return hdrs
}

func TestExpirePeerRequeuesTasks(t *testing.T) {
	q := newQueue(10, 10)
	q.Prepare(1, FastSync)
	headers := chain.headers()
	q.Schedule(headers, headersToHashes(headers), 1)

	// Empty-body blocks are dropped from the task queue during the first
	// reservation, so pin the counts relative to the post-reservation state.
	before := q.PendingBlocks()

	peer := dummyPeer("peer-1")
	req, _, _ := q.ReserveBodies(peer, 5)
	if req == nil || len(req.Headers) == 0 {
		t.Fatal("failed to reserve bodies")
	}
	after := q.PendingBlocks()
	if got, exp := before-after, len(req.Headers); got < exp {
		t.Fatalf("reservation consumed %d tasks, want at least %d", got, exp)
	}
	if fails := q.ExpireBodiesPeer(peer.id); fails != len(req.Headers) {
		t.Fatalf("expiry reported %d failed items, want %d", fails, len(req.Headers))
	}
	if got := q.PendingBlocks(); got != after+len(req.Headers) {
		t.Fatalf("pending bodies after expiry = %d, want %d", got, after+len(req.Headers))
	}
	if q.InFlightBlocks() {
		t.Fatal("expired reservation still in flight")
	}
	if fails := q.ExpireBodiesPeer(peer.id); fails != 0 {
		t.Fatalf("missing reservation reported %d failed items, want 0", fails)
	}
}

func TestExpireHeaderPeerRequeuesSkeleton(t *testing.T) {
	q := newQueue(10, 10)
	q.ScheduleSkeleton(1, []*types.Header{chain.blocks[0].Header()})
	if got := q.PendingHeaders(); got != 1 {
		t.Fatalf("pending headers = %d, want 1", got)
	}
	peer := dummyPeer("peer-1")
	req := q.ReserveHeaders(peer, 1)
	if req == nil || req.From != 1 {
		t.Fatalf("failed to reserve skeleton task: %+v", req)
	}
	if fails := q.ExpireHeadersPeer(peer.id); fails != 0 {
		t.Fatalf("header expiry reported %d failed items, want 0", fails)
	}
	if q.InFlightHeaders() {
		t.Fatal("expired header reservation still in flight")
	}
	if got := q.PendingHeaders(); got != 1 {
		t.Fatalf("pending headers after expiry = %d, want 1", got)
	}
}

func TestRevokeHeadersRequeuesSkeleton(t *testing.T) {
	q := newQueue(10, 10)
	q.ScheduleSkeleton(1, []*types.Header{chain.blocks[0].Header()})

	peer := dummyPeer("peer-1")
	if req := q.ReserveHeaders(peer, 1); req == nil {
		t.Fatal("failed to reserve skeleton task")
	}
	q.Revoke(peer.id)
	if q.InFlightHeaders() {
		t.Fatal("revoked header reservation still in flight")
	}
	if got := q.PendingHeaders(); got != 1 {
		t.Fatalf("pending headers after revoke = %d, want 1", got)
	}
}

// reserveBodyBatch schedules headers and reserves their bodies, returning the
// request and the matching bodies along with the hashes computed outside the
// queue.
func reserveBodyBatch(t *testing.T, headers []*types.Header) (*queue, *peerConnection, *fetchRequest, [][]*types.Transaction, []common.Hash, [][]*types.Header, []common.Hash) {
	t.Helper()

	q := newQueue(10, 10)
	q.Prepare(1, FastSync)
	q.Schedule(headers, headersToHashes(headers), 1)

	peer := dummyPeer("peer-1")
	req, _, _ := q.ReserveBodies(peer, len(headers))
	if req == nil {
		t.Fatal("failed to reserve bodies")
	}
	var (
		txs         = make([][]*types.Transaction, len(req.Headers))
		txHashes    = make([]common.Hash, len(req.Headers))
		uncles      = make([][]*types.Header, len(req.Headers))
		uncleHashes = make([]common.Hash, len(req.Headers))
	)
	hasher := trie.NewStackTrie(nil)
	for i, header := range req.Headers {
		block := chain.blocks[header.Number.Uint64()-1]
		txs[i], uncles[i] = block.Transactions(), block.Uncles()
		txHashes[i] = types.DeriveSha(types.Transactions(txs[i]), hasher)
		uncleHashes[i] = types.CalcUncleHash(uncles[i])
	}
	return q, peer, req, txs, txHashes, uncles, uncleHashes
}

// TestPendingRequest checks that the queue reports the prefix a peer's in-flight
// request can cover, and -1 when nothing is pending.
func TestPendingRequest(t *testing.T) {
	headers := chain.headers()[:8]
	q, peer, req, _, _, _, _ := reserveBodyBatch(t, headers)

	if got := q.PendingRequest(peer.id, bodyType); got != len(req.Headers) {
		t.Fatalf("pending body count = %d, want %d", got, len(req.Headers))
	}
	if got := q.PendingRequest(peer.id, receiptType); got != -1 {
		t.Fatalf("pending receipt count = %d, want -1", got)
	}
	if got := q.PendingRequest("unknown", bodyType); got != -1 {
		t.Fatalf("unknown peer count = %d, want -1", got)
	}
}

// TestScheduleUsesPrecomputedHashes checks that headers are keyed by the
// supplied hash instead of being rehashed inside the queue.
func TestScheduleUsesPrecomputedHashes(t *testing.T) {
	q := newQueue(10, 10)
	q.Prepare(1, FullSync)

	headers := chain.headers()[:1]
	wrong := common.Hash{0xff}
	if inserts := q.Schedule(headers, []common.Hash{wrong}, 1); len(inserts) != 1 {
		t.Fatalf("scheduled %d headers, want 1", len(inserts))
	}
	if _, ok := q.blockTaskPool[wrong]; !ok {
		t.Fatal("precomputed hash not used as the task key")
	}
	if _, ok := q.blockTaskPool[headers[0].Hash()]; ok {
		t.Fatal("header rehashed instead of using the precomputed hash")
	}
}

// TestDeliverHeadersPrecomputedHashes checks that the filled skeleton keeps the
// hashes delivered alongside the headers.
func TestDeliverHeadersPrecomputedHashes(t *testing.T) {
	q := newQueue(10, 10)

	blocks, _ := makeChain(MaxHeaderFetch, 0, testGenesis, false)
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}
	q.ScheduleSkeleton(1, []*types.Header{headers[len(headers)-1]})

	peer := dummyPeer("peer-1")
	if req := q.ReserveHeaders(peer, 1); req == nil {
		t.Fatal("failed to reserve skeleton fill")
	}
	hashes := headersToHashes(headers)
	room := make(chan *headerTask, 1)

	accepted, err := q.DeliverHeaders(peer.id, headers, hashes, room)
	if err != nil || accepted != len(headers) {
		t.Fatalf("delivery failed: accepted %d, err %v", accepted, err)
	}
	task := <-room
	if len(task.hashes) != len(headers) {
		t.Fatalf("task hash count mismatch: have %d, want %d", len(task.hashes), len(headers))
	}
	for i, header := range headers {
		if have, want := task.hashes[i], header.Hash(); have != want {
			t.Fatalf("header %d hash mismatch: have %x, want %x", i, have, want)
		}
	}
	filled, filledHashes, proced := q.RetrieveHeaders()
	if proced != len(headers) || len(filled) != len(headers) || len(filledHashes) != len(headers) {
		t.Fatalf("retrieved %d/%d/%d items, want %d", len(filled), len(filledHashes), proced, len(headers))
	}
	for i, header := range headers {
		if filledHashes[i] != header.Hash() {
			t.Fatalf("retrieved header %d hash mismatch", i)
		}
	}
}

// TestDeliverHeadersRejectsWrongHash checks that a skeleton fill whose last
// header does not match the advertised hash is rejected using the supplied
// hashes.
func TestDeliverHeadersRejectsWrongHash(t *testing.T) {
	q := newQueue(10, 10)

	blocks, _ := makeChain(MaxHeaderFetch, 0, testGenesis, false)
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}
	q.ScheduleSkeleton(1, []*types.Header{headers[len(headers)-1]})

	peer := dummyPeer("peer-1")
	if req := q.ReserveHeaders(peer, 1); req == nil {
		t.Fatal("failed to reserve skeleton fill")
	}
	hashes := headersToHashes(headers)
	hashes[len(hashes)-1] = common.Hash{0xff}

	accepted, err := q.DeliverHeaders(peer.id, headers, hashes, make(chan *headerTask, 1))
	if err == nil {
		t.Fatal("delivery with mismatching hash accepted")
	}
	if accepted != 0 {
		t.Fatalf("accepted %d headers with mismatching hash, want 0", accepted)
	}
}

// TestDeliverHeadersRejectsShortHashes checks that a skeleton fill carrying
// fewer hashes than headers is refused instead of indexing past the hashes.
func TestDeliverHeadersRejectsShortHashes(t *testing.T) {
	q := newQueue(10, 10)

	blocks, _ := makeChain(MaxHeaderFetch, 0, testGenesis, false)
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}
	q.ScheduleSkeleton(1, []*types.Header{headers[len(headers)-1]})

	peer := dummyPeer("peer-1")
	if req := q.ReserveHeaders(peer, 1); req == nil {
		t.Fatal("failed to reserve skeleton fill")
	}
	hashes := headersToHashes(headers)[:len(headers)-1]

	accepted, err := q.DeliverHeaders(peer.id, headers, hashes, make(chan *headerTask, 1))
	if err == nil {
		t.Fatal("delivery with short hash slice accepted")
	}
	if accepted != 0 {
		t.Fatalf("accepted %d headers with short hash slice, want 0", accepted)
	}
}

// TestDeliverHeadersRejectsOverlong checks that a skeleton fill carrying more
// headers than the protocol's serve cap is refused even when its first
// MaxHeaderFetch headers are valid. The queue accepts a skeleton fill only at
// exactly MaxHeaderFetch headers.
func TestDeliverHeadersRejectsOverlong(t *testing.T) {
	q := newQueue(10, 10)

	blocks, _ := makeChain(MaxHeaderFetch+1, 0, testGenesis, false)
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}
	q.ScheduleSkeleton(1, []*types.Header{headers[MaxHeaderFetch]})

	peer := dummyPeer("peer-1")
	if req := q.ReserveHeaders(peer, 1); req == nil {
		t.Fatal("failed to reserve skeleton fill")
	}
	accepted, err := q.DeliverHeaders(peer.id, headers, headersToHashes(headers), make(chan *headerTask, 1))
	if err == nil {
		t.Fatal("delivery with excess headers accepted")
	}
	if accepted != 0 {
		t.Fatalf("accepted %d headers with excess headers, want 0", accepted)
	}
}

// TestDeliverBodiesPrecomputedHashes checks that bodies are accepted when the
// precomputed hashes match the scheduled headers.
func TestDeliverBodiesPrecomputedHashes(t *testing.T) {
	headers := chain.headers()[:8]
	q, peer, req, txs, txHashes, uncles, uncleHashes := reserveBodyBatch(t, headers)

	for i, header := range req.Headers {
		if txHashes[i] != header.TxHash || uncleHashes[i] != header.UncleHash {
			t.Fatalf("block %d hash mismatch", header.Number)
		}
	}
	accepted, err := q.DeliverBodies(peer.id, txs, txHashes, uncles, uncleHashes)
	if err != nil || accepted != len(req.Headers) {
		t.Fatalf("delivery failed: accepted %d/%d, err %v", accepted, len(req.Headers), err)
	}
}

// TestDeliverBodiesRejectsWrongHashes checks that a body whose supplied
// transaction or uncle hash does not match the header is rejected.
func TestDeliverBodiesRejectsWrongHashes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(txHashes []common.Hash, uncleHashes []common.Hash)
	}{
		{"tx", func(txHashes []common.Hash, _ []common.Hash) { txHashes[0] = common.Hash{0xff} }},
		{"uncle", func(_ []common.Hash, uncleHashes []common.Hash) { uncleHashes[0] = common.Hash{0xff} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := chain.headers()[:8]
			q, peer, _, txs, txHashes, uncles, uncleHashes := reserveBodyBatch(t, headers)
			tc.mutate(txHashes, uncleHashes)

			accepted, err := q.DeliverBodies(peer.id, txs, txHashes, uncles, uncleHashes)
			if !errors.Is(err, errInvalidBody) {
				t.Fatalf("delivery error = %v, want %v", err, errInvalidBody)
			}
			if accepted != 0 {
				t.Fatalf("accepted %d bodies with a bad hash, want 0", accepted)
			}
		})
	}
}

// TestDeliverReceiptsPrecomputedHashes checks that receipts are accepted when
// the precomputed hashes match the scheduled headers.
func TestDeliverReceiptsPrecomputedHashes(t *testing.T) {
	blocks, receipts := makeChain(8, 0, testGenesis, false)
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}

	q := newQueue(10, 10)
	q.Prepare(1, FastSync)
	q.Schedule(headers, headersToHashes(headers), 1)

	peer := dummyPeer("peer-1")
	req, _, _ := q.ReserveReceipts(peer, len(headers))
	if req == nil {
		t.Fatal("failed to reserve receipts")
	}
	var (
		rcs      = make([][]*types.Receipt, len(req.Headers))
		hashList = make([]common.Hash, len(req.Headers))
		hasher   = trie.NewStackTrie(nil)
	)
	for i, header := range req.Headers {
		rcs[i] = receipts[header.Number.Uint64()-1]
		hashList[i] = types.DeriveSha(types.Receipts(rcs[i]), hasher)
		if hashList[i] != header.ReceiptHash {
			t.Fatalf("block %d receipt hash mismatch", header.Number)
		}
	}
	accepted, err := q.DeliverReceipts(peer.id, rcs, hashList)
	if err != nil || accepted != len(req.Headers) {
		t.Fatalf("delivery failed: accepted %d/%d, err %v", accepted, len(req.Headers), err)
	}
}

// TestDeliverReceiptsRejectsWrongHash checks that a receipt whose supplied hash
// does not match the header is rejected.
func TestDeliverReceiptsRejectsWrongHash(t *testing.T) {
	blocks, receipts := makeChain(8, 0, testGenesis, false)
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}

	q := newQueue(10, 10)
	q.Prepare(1, FastSync)
	q.Schedule(headers, headersToHashes(headers), 1)

	peer := dummyPeer("peer-1")
	req, _, _ := q.ReserveReceipts(peer, len(headers))
	if req == nil {
		t.Fatal("failed to reserve receipts")
	}
	var (
		rcs      = make([][]*types.Receipt, len(req.Headers))
		hashList = make([]common.Hash, len(req.Headers))
		hasher   = trie.NewStackTrie(nil)
	)
	for i, header := range req.Headers {
		rcs[i] = receipts[header.Number.Uint64()-1]
		hashList[i] = types.DeriveSha(types.Receipts(rcs[i]), hasher)
	}
	hashList[0] = common.Hash{0xff}

	accepted, err := q.DeliverReceipts(peer.id, rcs, hashList)
	if !errors.Is(err, errInvalidReceipt) {
		t.Fatalf("delivery error = %v, want %v", err, errInvalidReceipt)
	}
	if accepted != 0 {
		t.Fatalf("accepted %d receipts with a bad hash, want 0", accepted)
	}
}

// TestDeliverBodiesTruncatedHashes checks that a reply whose precomputed hash
// slice covers less than the packet stops validation at the supplied hashes and
// requeues the rest instead of indexing past the slice.
func TestDeliverBodiesTruncatedHashes(t *testing.T) {
	headers := chain.headers()[:8]
	q, peer, req, txs, txHashes, uncles, uncleHashes := reserveBodyBatch(t, headers)

	// Simulate an overlong reply to a request whose metadata was capped: the
	// packet carries two extra bodies but only the reserved prefix was hashed.
	txs = append(txs, txs[len(txs)-1], txs[len(txs)-1])
	uncles = append(uncles, uncles[len(uncles)-1], uncles[len(uncles)-1])

	cut := len(req.Headers) - 2
	accepted, err := q.DeliverBodies(peer.id, txs, txHashes[:cut], uncles, uncleHashes[:cut])
	if err != nil {
		t.Fatalf("truncated delivery failed: %v", err)
	}
	if accepted != cut {
		t.Fatalf("accepted %d bodies, want %d", accepted, cut)
	}
	if pending, want := q.PendingBlocks(), len(req.Headers)-cut; pending != want {
		t.Fatalf("requeued %d headers, want %d", pending, want)
	}
}

// TestDeliverReceiptsTruncatedHashes is the receipt counterpart of
// TestDeliverBodiesTruncatedHashes.
func TestDeliverReceiptsTruncatedHashes(t *testing.T) {
	blocks, receipts := makeChain(8, 0, testGenesis, false)
	headers := make([]*types.Header, len(blocks))
	for i, block := range blocks {
		headers[i] = block.Header()
	}

	q := newQueue(10, 10)
	q.Prepare(1, FastSync)
	q.Schedule(headers, headersToHashes(headers), 1)

	peer := dummyPeer("peer-1")
	req, _, _ := q.ReserveReceipts(peer, len(headers))
	if req == nil {
		t.Fatal("failed to reserve receipts")
	}
	var (
		rcs      = make([][]*types.Receipt, len(req.Headers))
		hashList = make([]common.Hash, len(req.Headers))
		hasher   = trie.NewStackTrie(nil)
	)
	for i, header := range req.Headers {
		rcs[i] = receipts[header.Number.Uint64()-1]
		hashList[i] = types.DeriveSha(types.Receipts(rcs[i]), hasher)
	}
	// Simulate an overlong reply to a request whose metadata was capped.
	rcs = append(rcs, rcs[len(rcs)-1], rcs[len(rcs)-1])

	cut := len(req.Headers) - 2
	accepted, err := q.DeliverReceipts(peer.id, rcs, hashList[:cut])
	if err != nil {
		t.Fatalf("truncated delivery failed: %v", err)
	}
	if accepted != cut {
		t.Fatalf("accepted %d receipts, want %d", accepted, cut)
	}
	if pending, want := q.PendingReceipts(), len(req.Headers)-cut; pending != want {
		t.Fatalf("requeued %d headers, want %d", pending, want)
	}
}
