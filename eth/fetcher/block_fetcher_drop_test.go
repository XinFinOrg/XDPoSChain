package fetcher

import (
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
)

func newDropTester(t *testing.T, imported chan<- *types.Block, onDrop func(string)) *fetcherTester {
	t.Helper()
	tester := newIdleTester()
	if imported != nil {
		baseInsert := tester.fetcher.insertBlock
		tester.fetcher.insertBlock = func(block *types.Block) error {
			err := baseInsert(block)
			if err == nil {
				imported <- block
			}
			return err
		}
	}
	if onDrop != nil {
		tester.fetcher.dropPeer = onDrop
	}
	tester.fetcher.Start()
	t.Cleanup(tester.fetcher.Stop)
	return tester
}

func TestHeaderFetchesUseOwnRequester(t *testing.T) {
	t.Parallel()

	hashes, blocks := makeChain(2, 0, genesis)
	tester := newTester(t)

	var (
		mu       sync.Mutex
		oldCalls []common.Hash
		newCalls []common.Hash
	)
	doneCh := make(chan common.Hash, 2)

	oldHeaderFetcher := func(hash common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		mu.Lock()
		oldCalls = append(oldCalls, hash)
		mu.Unlock()
		doneCh <- hash
		return nil, nil
	}
	newHeaderFetcher := func(hash common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		mu.Lock()
		newCalls = append(newCalls, hash)
		mu.Unlock()
		doneCh <- hash
		return nil, nil
	}
	bodyFetcher := tester.makeBodyFetcher("peer", blocks, 0)

	// Announce two hashes under the same peer ID with distinct requesters in the same fetch tick.
	ts := time.Now()
	if err := tester.fetcher.Notify("peer", hashes[1], 1, ts, oldHeaderFetcher, bodyFetcher); err != nil {
		t.Fatalf("Notify old: %v", err)
	}
	if err := tester.fetcher.Notify("peer", hashes[0], 2, ts, newHeaderFetcher, bodyFetcher); err != nil {
		t.Fatalf("Notify new: %v", err)
	}

	for range 2 {
		select {
		case <-doneCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for header fetch requests")
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(oldCalls) != 1 || oldCalls[0] != hashes[1] {
		t.Fatalf("old requester called with %v, want [%v]", oldCalls, hashes[1])
	}
	if len(newCalls) != 1 || newCalls[0] != hashes[0] {
		t.Fatalf("new requester called with %v, want [%v]", newCalls, hashes[0])
	}
}

func TestDropPeerDisconnectReconnectHeadersAndBodies(t *testing.T) {
	t.Parallel()

	hashes, blocks := makeChain(2, 0, genesis)
	h1, h2 := hashes[1], hashes[0]

	imported := make(chan *types.Block, 2)
	tester := newDropTester(t, imported, nil)

	var (
		oldHeaderCalls atomic.Int32
		oldBodyCalls   atomic.Int32
		newHeaderCalls atomic.Int32
		newBodyCalls   atomic.Int32
	)
	oldHeaderFetcher := func(hash common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		oldHeaderCalls.Add(1)
		return nil, nil
	}
	oldBodyFetcher := func(hashes []common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		oldBodyCalls.Add(1)
		return nil, nil
	}

	baseNewHeader := tester.makeHeaderFetcher("peer", blocks, -gatherSlack)
	baseNewBody := tester.makeBodyFetcher("peer", blocks, 0)
	newHeaderFetcher := func(hash common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		newHeaderCalls.Add(1)
		return baseNewHeader(hash, sink)
	}
	newBodyFetcher := func(reqHashes []common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		newBodyCalls.Add(1)
		return baseNewBody(reqHashes, sink)
	}

	// Old connection announces h1 and h2 (still pending in announced when it disconnects).
	now := time.Now()
	if err := tester.fetcher.Notify("peer", h1, 1, now, oldHeaderFetcher, oldBodyFetcher); err != nil {
		t.Fatalf("Notify old h1: %v", err)
	}
	if err := tester.fetcher.Notify("peer", h2, 2, now, oldHeaderFetcher, oldBodyFetcher); err != nil {
		t.Fatalf("Notify old h2: %v", err)
	}

	// Disconnect drops all pending announces of the old connection before reconnect.
	if err := tester.fetcher.Drop("peer"); err != nil {
		t.Fatalf("Drop: %v", err)
	}

	// New connection with the same peer ID announces h1 and h2.
	if err := tester.fetcher.Notify("peer", h1, 1, time.Now(), newHeaderFetcher, newBodyFetcher); err != nil {
		t.Fatalf("Notify new h1: %v", err)
	}
	if err := tester.fetcher.Notify("peer", h2, 2, time.Now(), newHeaderFetcher, newBodyFetcher); err != nil {
		t.Fatalf("Notify new h2: %v", err)
	}

	for range 2 {
		select {
		case <-imported:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for reconnected peer blocks to import")
		}
	}

	if got := oldHeaderCalls.Load(); got != 0 {
		t.Fatalf("old header requester called %d times, want 0", got)
	}
	if got := oldBodyCalls.Load(); got != 0 {
		t.Fatalf("old body requester called %d times, want 0", got)
	}
	if got := newHeaderCalls.Load(); got != 2 {
		t.Fatalf("new header requester called %d times, want 2", got)
	}
	if got := newBodyCalls.Load(); got == 0 {
		t.Fatal("new body requester was never called")
	}
}

func TestDropPeerClearsFetchedBodiesBeforeReconnect(t *testing.T) {
	t.Parallel()

	// makeChain puts a transaction on i%3==0 (blocks #1 and #4), so both require body fetches.
	hashes, blocks := makeChain(4, 0, genesis)
	h1, h2, h3, h4 := hashes[3], hashes[2], hashes[1], hashes[0]

	imported := make(chan *types.Block, 4)
	tester := newDropTester(t, imported, nil)

	// Step 1: Old connection fetches h1's header so h1 enters f.fetched (awaiting body batch).
	oldHeaderSent := make(chan struct{}, 1)
	var (
		mu            sync.Mutex
		oldBodyHashes []common.Hash
		newBodyHashes []common.Hash
	)
	oldHeaderFetcher := func(hash common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		go func() {
			tester.fetcher.FilterHeaders("peer", []*types.Header{blocks[hash].Header()}, time.Now())
			oldHeaderSent <- struct{}{}
		}()
		return nil, nil
	}
	oldBodyFetcher := func(reqHashes []common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		mu.Lock()
		oldBodyHashes = append(oldBodyHashes, reqHashes...)
		mu.Unlock()
		return nil, nil
	}

	if err := tester.fetcher.Notify("peer", h1, 1, time.Now().Add(-arriveTimeout), oldHeaderFetcher, oldBodyFetcher); err != nil {
		t.Fatalf("Notify old h1: %v", err)
	}
	select {
	case <-oldHeaderSent:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for old header filter")
	}

	// Step 2: Drop old connection (h1 is in f.fetched or f.completing).
	if err := tester.fetcher.Drop("peer"); err != nil {
		t.Fatalf("Drop: %v", err)
	}

	// Step 3: Reconnect same peer ID and announce blocks 1..4 with live requesters.
	newHeaderFetcher := tester.makeHeaderFetcher("peer", blocks, -gatherSlack)
	baseNewBody := tester.makeBodyFetcher("peer", blocks, 0)
	newBodyFetcher := func(reqHashes []common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		mu.Lock()
		newBodyHashes = append(newBodyHashes, reqHashes...)
		mu.Unlock()
		return baseNewBody(reqHashes, sink)
	}
	for i, h := range []common.Hash{h1, h2, h3, h4} {
		if err := tester.fetcher.Notify("peer", h, uint64(i+1), time.Now().Add(-arriveTimeout), newHeaderFetcher, newBodyFetcher); err != nil {
			t.Fatalf("Notify new #%d: %v", i+1, err)
		}
	}

	// All blocks must import well within fetchTimeout (5s), proving Drop cleared h1.
	for range 4 {
		select {
		case <-imported:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for reconnected peer blocks to import")
		}
	}

	mu.Lock()
	defer mu.Unlock()
	for _, h := range oldBodyHashes {
		if h == h4 {
			t.Fatalf("old body requester was called for reconnected hash h4 (%v)", h4)
		}
	}
	seenH1, seenH4 := false, false
	for _, h := range newBodyHashes {
		if h == h1 {
			seenH1 = true
		}
		if h == h4 {
			seenH4 = true
		}
	}
	if !seenH1 || !seenH4 {
		t.Fatalf("new body requester hashes = %v, want both h1 (%v) and h4 (%v)", newBodyHashes, h1, h4)
	}
}

func TestDropPeerKeepsOtherPeersAndReleasesAnnounceCount(t *testing.T) {
	t.Parallel()

	hashes, blocks := makeChain(1, 0, genesis)
	sharedHash := hashes[0]

	imported := make(chan *types.Block, 1)
	tester := newDropTester(t, imported, nil)

	var peerACalls atomic.Int32
	peerAHeader := func(hash common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		peerACalls.Add(1)
		return nil, nil
	}
	peerABody := func(reqHashes []common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		peerACalls.Add(1)
		return nil, nil
	}
	peerBHeader := tester.makeHeaderFetcher("peerB", blocks, -gatherSlack)
	peerBBody := tester.makeBodyFetcher("peerB", blocks, 0)

	// Fill peerA's announce budget to hashLimit (including sharedHash).
	now := time.Now()
	if err := tester.fetcher.Notify("peerA", sharedHash, 1, now, peerAHeader, peerABody); err != nil {
		t.Fatalf("Notify peerA shared: %v", err)
	}
	for i := 1; i < hashLimit; i++ {
		h := common.BigToHash(big.NewInt(int64(1000 + i)))
		if err := tester.fetcher.Notify("peerA", h, 1, now, peerAHeader, peerABody); err != nil {
			t.Fatalf("Notify peerA filler %d: %v", i, err)
		}
	}
	// peerB also announces sharedHash.
	if err := tester.fetcher.Notify("peerB", sharedHash, 1, now, peerBHeader, peerBBody); err != nil {
		t.Fatalf("Notify peerB shared: %v", err)
	}

	// Dropping peerA must keep peerB's announcement and release peerA's announce budget.
	if err := tester.fetcher.Drop("peerA"); err != nil {
		t.Fatalf("Drop peerA: %v", err)
	}

	// peerB still fetches and imports sharedHash; peerA's requesters are never called.
	select {
	case blk := <-imported:
		if blk.Hash() != sharedHash {
			t.Fatalf("imported hash = %v, want %v", blk.Hash(), sharedHash)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for peerB to import shared block after peerA dropped")
	}
	if got := peerACalls.Load(); got != 0 {
		t.Fatalf("dropped peerA requester called %d times, want 0", got)
	}

	// Verify peerA's announce count was released: peerA can announce a fresh hash and get fetched.
	reconnectedCh := make(chan common.Hash, 1)
	freshHash := common.HexToHash("0xdeadbeef")
	reconnectedHeader := func(hash common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		reconnectedCh <- hash
		return nil, nil
	}
	if err := tester.fetcher.Notify("peerA", freshHash, 2, time.Now().Add(-arriveTimeout), reconnectedHeader, peerABody); err != nil {
		t.Fatalf("Notify peerA after drop: %v", err)
	}
	select {
	case got := <-reconnectedCh:
		if got != freshHash {
			t.Fatalf("fetched hash = %v, want %v", got, freshHash)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("peerA announcement after Drop was rejected (announces count not released)")
	}
}

func TestDropPeerClearsFetchingAndCompletingKeepsQueued(t *testing.T) {
	t.Parallel()

	tester := newIdleTester()
	f := tester.fetcher

	hAnn := common.HexToHash("0x01")
	hFetch := common.HexToHash("0x02")
	hFetched := common.HexToHash("0x03")
	hComp := common.HexToHash("0x04")
	hQueued := common.HexToHash("0x05")

	f.announces["peerA"] = 1
	f.announces["peerB"] = 1
	f.announced[hAnn] = []*blockAnnounce{{hash: hAnn, origin: "peerA"}, {hash: hAnn, origin: "peerB"}}
	f.fetching[hFetch] = &blockAnnounce{hash: hFetch, origin: "peerA"}
	f.fetched[hFetched] = []*blockAnnounce{{hash: hFetched, origin: "peerA"}, {hash: hFetched, origin: "peerB"}}
	f.completing[hComp] = &blockAnnounce{hash: hComp, origin: "peerA"}
	f.completing[hQueued] = &blockAnnounce{hash: hQueued, origin: "peerA"}
	f.queued[hQueued] = &blockInject{origin: "peerA"}

	f.dropPeerState("peerA")

	if _, ok := f.announces["peerA"]; ok {
		t.Fatalf("announces[peerA] = %d, want deleted", f.announces["peerA"])
	}
	if f.announces["peerB"] != 1 {
		t.Fatalf("announces[peerB] = %d, want 1", f.announces["peerB"])
	}
	if len(f.announced[hAnn]) != 1 || f.announced[hAnn][0].origin != "peerB" {
		t.Fatalf("announced[hAnn] = %v, want only peerB", f.announced[hAnn])
	}
	if _, ok := f.fetching[hFetch]; ok {
		t.Fatal("fetching[hFetch] was not removed")
	}
	if len(f.fetched[hFetched]) != 1 || f.fetched[hFetched][0].origin != "peerB" {
		t.Fatalf("fetched[hFetched] = %v, want only peerB", f.fetched[hFetched])
	}
	if _, ok := f.completing[hComp]; ok {
		t.Fatal("unqueued completing[hComp] was not removed")
	}
	if _, ok := f.completing[hQueued]; !ok {
		t.Fatal("queued completing[hQueued] was unexpectedly removed")
	}
}

func TestDropCalledFromDropPeerDoesNotDeadlock(t *testing.T) {
	t.Parallel()

	hashes, blocks := makeChain(1, 0, genesis)
	droppedCh := make(chan string, 1)
	var tester *fetcherTester
	tester = newDropTester(t, nil, func(peer string) {
		_ = tester.fetcher.Drop(peer)
		droppedCh <- peer
	})

	badHeaderFetcher := tester.makeHeaderFetcher("bad", blocks, -gatherSlack)
	badBodyFetcher := tester.makeBodyFetcher("bad", blocks, 0)

	// Announce block #1 with a mismatched number (2) to trigger loop()'s dropPeer path.
	if err := tester.fetcher.Notify("bad", hashes[0], 2, time.Now().Add(-arriveTimeout), badHeaderFetcher, badBodyFetcher); err != nil {
		t.Fatalf("Notify bad: %v", err)
	}

	select {
	case peer := <-droppedCh:
		if peer != "bad" {
			t.Fatalf("dropped peer = %q, want %q", peer, "bad")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("deadlock or timeout when dropPeer synchronously calls BlockFetcher.Drop")
	}
}

func TestDropAfterStopReturnsTerminated(t *testing.T) {
	t.Parallel()

	tester := newTester(t)
	tester.fetcher.Stop()
	if err := tester.fetcher.Drop("peer"); err != errTerminated {
		t.Fatalf("Drop after Stop = %v, want %v", err, errTerminated)
	}
}
