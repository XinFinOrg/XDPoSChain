// Copyright 2015 The go-ethereum Authors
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

package fetcher

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/trie"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	eth "github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
)

var (
	testdb      = rawdb.NewMemoryDatabase()
	testKey, _  = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	testAddress = crypto.PubkeyToAddress(testKey.PublicKey)

	gspec = core.Genesis{
		Alloc:   types.GenesisAlloc{testAddress: {Balance: big.NewInt(1000000000000000000)}},
		BaseFee: big.NewInt(params.InitialBaseFee),
		Config:  params.TestChainConfig,
	}
	genesis = gspec.MustCommit(testdb)

	unknownBlock = types.NewBlock(&types.Header{Root: types.EmptyRootHash, GasLimit: params.GenesisGasLimit}, nil, nil, trie.NewStackTrie(nil))
)

// makeChain creates a chain of n blocks starting at and including parent.
// the returned hash chain is ordered head->parent. In addition, every 3rd block
// contains a transaction and every 5th an uncle to allow testing correct block
// reassembly.
func makeChain(n int, seed byte, parent *types.Block) ([]common.Hash, map[common.Hash]*types.Block) {
	blocks, _ := core.GenerateChain(params.TestChainConfig, parent, ethash.NewFaker(), testdb, n, func(i int, block *core.BlockGen) {
		block.SetCoinbase(common.Address{seed})

		// If the block number is multiple of 3, send a bonus transaction to the miner
		if parent == genesis && i%3 == 0 {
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
		// If the block number is a multiple of 5, add a bonus uncle to the block
		if i%5 == 0 {
			block.AddUncle(&types.Header{ParentHash: block.PrevBlock(i - 1).Hash(), Number: big.NewInt(int64(i - 1))})
		}
	})
	hashes := make([]common.Hash, n+1)
	hashes[len(hashes)-1] = parent.Hash()
	blockm := make(map[common.Hash]*types.Block, n+1)
	blockm[parent.Hash()] = parent
	for i, b := range blocks {
		hashes[len(hashes)-i-2] = b.Hash()
		blockm[b.Hash()] = b
	}
	return hashes, blockm
}

// fetcherTester is a test simulator for mocking out local block chain.
type fetcherTester struct {
	fetcher *BlockFetcher

	hashes []common.Hash                // Hash chain belonging to the tester
	blocks map[common.Hash]*types.Block // Blocks belonging to the tester
	drops  map[string]bool              // Map of peers dropped by the fetcher

	syncing atomic.Bool // Reports snap sync in progress to the fetcher

	lock sync.RWMutex
}

// newTester creates a new fetcher test mocker and registers its shutdown with
// the test, so a test that never stops the fetcher cannot leak its loop.
func newTester(t *testing.T) *fetcherTester {
	return newTesterWithGate(t, nil)
}

// newIdleTester builds a tester whose loop never starts. Tests that drive the
// bookkeeping directly need no loop goroutine, and forgetHash may only run on it:
// Stop closes quit but does not wait for the loop, which reads the announce maps.
func newIdleTester() *fetcherTester {
	tester := &fetcherTester{
		hashes: []common.Hash{genesis.Hash()},
		blocks: map[common.Hash]*types.Block{genesis.Hash(): genesis},
		drops:  make(map[string]bool),
	}
	tester.fetcher = NewBlockFetcher(tester.getBlock, tester.verifyHeader, tester.handleProposedBlock, tester.broadcastBlock, tester.chainHeight, tester.insertBlock, tester.prepareBlock, tester.dropPeer, tester.canonicalHash, func() bool { return tester.syncing.Load() }, core.IsLocalInsertError)
	return tester
}

// newTesterWithGate builds a started tester whose signer gate is installed before
// Start, the way the backend wires it. A nil gate means always ready. The fetcher
// is stopped by the test cleanup; Stop is idempotent, so explicit stops also work.
func newTesterWithGate(t *testing.T, gate func() bool) *fetcherTester {
	tester := newIdleTester()
	tester.fetcher.SetSignerGate(gate)
	tester.fetcher.Start()
	t.Cleanup(tester.fetcher.Stop)

	return tester
}

func (f *fetcherTester) canonicalHash(number uint64) common.Hash {
	f.lock.RLock()
	defer f.lock.RUnlock()

	for _, hash := range f.hashes {
		if block := f.blocks[hash]; block != nil && block.NumberU64() == number {
			return hash
		}
	}
	return common.Hash{}
}

// getBlock retrieves a block from the tester's block chain.
func (f *fetcherTester) getBlock(hash common.Hash) *types.Block {
	f.lock.RLock()
	defer f.lock.RUnlock()

	return f.blocks[hash]
}

// verifyHeader is a nop placeholder for the block header verification.
func (f *fetcherTester) verifyHeader(header *types.Header) error {
	return nil
}

func (f *fetcherTester) handleProposedBlock(header *types.Header) error {
	return nil
}

// broadcastBlock is a nop placeholder for the block broadcasting.
func (f *fetcherTester) broadcastBlock(block *types.Block, propagate bool) {
}

// chainHeight retrieves the current height (block number) of the chain.
func (f *fetcherTester) chainHeight() uint64 {
	f.lock.RLock()
	defer f.lock.RUnlock()

	return f.blocks[f.hashes[len(f.hashes)-1]].NumberU64()
}

// insertBlock injects a new blocks into the simulated chain.
func (f *fetcherTester) insertChain(blocks types.Blocks) (int, error) {
	f.lock.Lock()
	defer f.lock.Unlock()

	for i, block := range blocks {
		// Make sure the parent in known
		if _, ok := f.blocks[block.ParentHash()]; !ok {
			return i, errors.New("unknown parent")
		}
		// Discard any new blocks if the same height already exists
		if block.NumberU64() <= f.blocks[f.hashes[len(f.hashes)-1]].NumberU64() {
			return i, nil
		}
		// Otherwise build our current chain
		f.hashes = append(f.hashes, block.Hash())
		f.blocks[block.Hash()] = block
	}
	return 0, nil
}

// insertBlock injects a new blocks into the simulated chain.
func (f *fetcherTester) insertBlock(block *types.Block) error {
	f.lock.Lock()
	defer f.lock.Unlock()

	// Make sure the parent in known
	if _, ok := f.blocks[block.ParentHash()]; !ok {
		return errors.New("unknown parent")
	}
	// Discard any new blocks if the same height already exists
	if block.NumberU64() <= f.blocks[f.hashes[len(f.hashes)-1]].NumberU64() {
		return nil
	}
	// Otherwise build our current chain
	f.hashes = append(f.hashes, block.Hash())
	f.blocks[block.Hash()] = block

	return nil
}

func (f *fetcherTester) watchImports(imported chan *types.Block) *importBudget {
	b := newImportBudget(f.fetcher)
	insertBlock := f.fetcher.insertBlock
	f.fetcher.insertBlock = func(block *types.Block) error {
		atomic.AddInt32(&b.insertCalls, 1)
		b.lastInsertCall.Store(time.Now().UnixNano())
		err := insertBlock(block)
		if err == nil {
			// Insert goroutines overlap, so a height delta credits the wrong call.
			// The helper records the block under the tester's write lock; this read
			// after it returns decides the no-op by hash, so overlapping inserts
			// cannot swap credit.
			if f.getBlock(block.Hash()) == nil {
				atomic.AddInt32(&b.noopInserts, 1)
			}
			atomic.AddInt32(&b.inSend, 1)
			imported <- block
			atomic.AddInt32(&b.inSend, -1)
		}
		atomic.AddInt32(&b.insertSends, 1)
		b.lastInsertSend.Store(time.Now().UnixNano())
		return err
	}
	return b
}

// insertBlock injects a new blocks into the simulated chain.
func (f *fetcherTester) prepareBlock(block *types.Block) error {
	return nil
}

// dropPeer is an emulator for the peer removal, simply accumulating the various
// peers dropped by the fetcher.
func (f *fetcherTester) dropPeer(peer string) {
	f.lock.Lock()
	defer f.lock.Unlock()

	f.drops[peer] = true
}

// makeHeaderFetcher retrieves a block header fetcher associated with a simulated peer.
func (f *fetcherTester) makeHeaderFetcher(peer string, blocks map[common.Hash]*types.Block, drift time.Duration) headerRequesterFn {
	closure := make(map[common.Hash]*types.Block)
	for hash, block := range blocks {
		closure[hash] = block
	}
	// Create a function that return a header from the closure
	return func(hash common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		// Gather the blocks to return
		headers := make([]*types.Header, 0, 1)
		if block, ok := closure[hash]; ok {
			headers = append(headers, block.Header())
		}
		// Return on a new thread
		go f.fetcher.FilterHeaders(peer, headers, time.Now().Add(drift))

		return nil, eth.ErrLegacyRequest
	}
}

// makeSinkHeaderFetcher retrieves a header fetcher that answers through the
// xdc/166 request sink instead of calling FilterHeaders directly.
func (f *fetcherTester) makeSinkHeaderFetcher(blocks map[common.Hash]*types.Block, done chan<- error) headerRequesterFn {
	return func(hash common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		headers := make(eth.BlockHeadersPacket, 0, 1)
		if block, ok := blocks[hash]; ok {
			headers = append(headers, block.Header())
		}
		ack := make(chan error, 1)
		go func() {
			// The sink is unbuffered: pair the send with the fetcher's stop
			// signal so the fixture cannot outlive its consumer.
			select {
			case sink <- &eth.Response{
				Res:  &headers,
				Done: ack,
			}:
			case <-f.fetcher.quit:
				return
			}
			select {
			case err := <-ack:
				select {
				case done <- err:
				case <-f.fetcher.quit:
				}
			case <-f.fetcher.quit:
			}
		}()
		return &eth.Request{}, nil
	}
}

// makeSinkBodyFetcher retrieves a body fetcher that answers through the
// xdc/166 request sink instead of calling FilterBodies directly.
func (f *fetcherTester) makeSinkBodyFetcher(blocks map[common.Hash]*types.Block, done chan<- error) bodyRequesterFn {
	return func(hashes []common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		bodies := make(eth.BlockBodiesPacket, 0, len(hashes))
		for _, hash := range hashes {
			if block, ok := blocks[hash]; ok {
				bodies = append(bodies, &eth.BlockBody{Transactions: block.Transactions(), Uncles: block.Uncles()})
			}
		}
		ack := make(chan error, 1)
		go func() {
			// The sink is unbuffered: pair the send with the fetcher's stop
			// signal so the fixture cannot outlive its consumer.
			select {
			case sink <- &eth.Response{
				Res:  &bodies,
				Done: ack,
			}:
			case <-f.fetcher.quit:
				return
			}
			select {
			case err := <-ack:
				select {
				case done <- err:
				case <-f.fetcher.quit:
				}
			case <-f.fetcher.quit:
			}
		}()
		return &eth.Request{}, nil
	}
}

// makeBodyFetcher retrieves a block body fetcher associated with a simulated peer.
func (f *fetcherTester) makeBodyFetcher(peer string, blocks map[common.Hash]*types.Block, drift time.Duration) bodyRequesterFn {
	closure := make(map[common.Hash]*types.Block)
	for hash, block := range blocks {
		closure[hash] = block
	}
	// Create a function that returns blocks from the closure
	return func(hashes []common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		// Gather the block bodies to return
		transactions := make([][]*types.Transaction, 0, len(hashes))
		uncles := make([][]*types.Header, 0, len(hashes))

		for _, hash := range hashes {
			if block, ok := closure[hash]; ok {
				transactions = append(transactions, block.Transactions())
				uncles = append(uncles, block.Uncles())
			}
		}
		// Return on a new thread
		go f.fetcher.FilterBodies(peer, transactions, uncles, time.Now().Add(drift))

		return nil, eth.ErrLegacyRequest
	}
}

const (
	// arriveWait bounds the announce-request step. A Notify backdated by
	// arriveTimeout has already consumed the fetcher's own allowance, so the
	// request is due at once; the window is scheduling slack, sized at two
	// announce windows so a saturated runner cannot fail the test while the
	// fetcher is still acting promptly.
	arriveWait = 2 * arriveTimeout

	// fetchWait bounds a requested block coming back and the local import that
	// follows, by the fetcher's own fetchTimeout.
	fetchWait = fetchTimeout

	// quietWait is how long a negative assertion watches a channel. One gather
	// interval is the granularity at which the fetcher batches announces, so an
	// event belonging to the announcement just processed arrives well inside it.
	quietWait = 2 * gatherSlack
)

// verifyFetchingEvent verifies that one single event arrive on an fetching channel.
func verifyFetchingEvent(t *testing.T, fetching chan []common.Hash, arrive bool) {
	t.Helper()

	if arrive {
		select {
		case <-fetching:
		case <-time.After(arriveWait):
			t.Fatalf("fetching timeout after %v (announce->request)", arriveWait)
		}
	} else {
		select {
		case <-fetching:
			t.Fatalf("fetching invoked (announce->request)")
		case <-time.After(quietWait):
		}
	}
}

// verifyCompletingEvent verifies that one single event arrive on an completing channel.
func verifyCompletingEvent(t *testing.T, completing chan []common.Hash, arrive bool) {
	t.Helper()

	if arrive {
		select {
		case <-completing:
		case <-time.After(fetchWait):
			t.Fatalf("completing timeout after %v (request->body)", fetchWait)
		}
	} else {
		select {
		case <-completing:
			t.Fatalf("completing invoked (request->body)")
		case <-time.After(quietWait):
		}
	}
}

// verifyCompletingSkipped verifies that the fetcher did not request a body for
// the block it just imported. The check is sound because completingHook fires
// in the fetcher loop before the body request is launched (block_fetcher.go
// completeTimer case) and empty headers are enqueued straight from the header
// filter without reaching that hook; keep that ordering when refactoring the
// import path.
func verifyCompletingSkipped(t *testing.T, completing chan []common.Hash) {
	t.Helper()

	select {
	case <-completing:
		t.Fatalf("completing invoked for a block without data")
	default:
	}
}

// One budget per test rather than per wait, so the phase is bounded instead of resetting its allowance on every import
type importBudget struct {
	once         sync.Once
	started      time.Time
	hardDeadline time.Time
	timer        *time.Timer
	expired      <-chan time.Time
	enqueued     int32
	added        int32
	removed      int32
	imports      int32
	releases     int32
	releaseDrops int32

	insertCalls int32
	insertSends int32
	inSend      int32
	noopInserts int32

	lastInsertCall  atomic.Int64
	lastInsertSend  atomic.Int64
	lastQueueChange atomic.Int64
	lastRelease     atomic.Int64

	dropMu    sync.Mutex
	drops     map[string]int
	dropPeers map[string]string // first peer seen per reason
	lastDrop  dropRecord
}

// dropRecord is the last block the fetcher dropped before it could call insertBlock.
type dropRecord struct {
	hash      common.Hash
	peer      string
	reason    string
	peerQueue int
	queued    int
	at        time.Time
}

func newImportBudget(f *BlockFetcher) *importBudget {
	b := &importBudget{drops: make(map[string]int), dropPeers: make(map[string]string)}
	f.queueChangeHook = func(hash common.Hash, added bool) {
		b.lastQueueChange.Store(time.Now().UnixNano())
		if added {
			atomic.AddInt32(&b.enqueued, 1)
			atomic.AddInt32(&b.added, 1)
		} else {
			atomic.AddInt32(&b.enqueued, -1)
			atomic.AddInt32(&b.removed, 1)
		}
	}
	f.queueDropHook = func(hash common.Hash, peer, reason string, peerQueue, queued int) {
		b.dropMu.Lock()
		b.drops[reason]++
		if _, seen := b.dropPeers[reason]; !seen {
			b.dropPeers[reason] = peer
		}
		b.lastDrop = dropRecord{hash: hash, peer: peer, reason: reason, peerQueue: peerQueue, queued: queued, at: time.Now()}
		b.dropMu.Unlock()
	}
	return b
}

// watchReleases reports every block whose peer allowance was released. The hook
// runs on the fetcher's loop, so it must never block it: the channel needs one
// free slot per block the caller keeps in flight, and a missing slot is recorded
// for waitRelease to fail on instead of parking the loop.
func (b *importBudget) watchReleases(f *BlockFetcher, released chan common.Hash) {
	f.queueReleaseHook = func(hash common.Hash) {
		b.lastRelease.Store(time.Now().UnixNano())
		atomic.AddInt32(&b.releases, 1)
		select {
		case released <- hash:
		default:
			atomic.AddInt32(&b.releaseDrops, 1)
		}
	}
}

// dropSnapshot copies the drop bookkeeping: the hook runs on the fetcher loop.
func (b *importBudget) dropSnapshot() (map[string]int, dropRecord) {
	b.dropMu.Lock()
	defer b.dropMu.Unlock()

	drops := make(map[string]int, len(b.drops))
	for reason, count := range b.drops {
		drops[reason] = count
	}
	return drops, b.lastDrop
}

// dropPeer reports the first peer seen for a drop reason, empty if none.
func (b *importBudget) dropPeer(reason string) string {
	b.dropMu.Lock()
	defer b.dropMu.Unlock()

	return b.dropPeers[reason]
}

// refusalReasons are deliveries the fetcher refused: the block may still be
// queued or already in the chain, so they must not be read as lost blocks.
var refusalReasons = []string{
	dropReasonKnown,
	dropReasonAllowance,
	dropReasonWindow,
	dropReasonDuplicate,
}

// blockDropReasons are blocks that left the pipeline before insertBlock.
var blockDropReasons = []string{
	dropReasonStale,
	dropReasonImported,
	dropReasonUnknownParent,
	dropReasonM2Append,
	dropReasonHeaderInvalid,
}

// formatDropGroup renders one group's counters as "reason:count;". The trailing
// semicolon keeps assertions unambiguous: allowance:8; cannot match allowance:87;.
func formatDropGroup(reasons []string, drops map[string]int) string {
	parts := make([]string, 0, len(reasons))
	for _, reason := range reasons {
		parts = append(parts, fmt.Sprintf("%s:%d;", reason, drops[reason]))
	}
	return strings.Join(parts, " ")
}

// formatDrops renders the refusal and drop groups separately, plus any reason
// missing from both tables, so a new drop path cannot vanish from the dump.
func formatDrops(drops map[string]int) string {
	out := fmt.Sprintf("refused{%s} dropped{%s}",
		formatDropGroup(refusalReasons, drops), formatDropGroup(blockDropReasons, drops))

	var other []string
	for reason := range drops {
		if !containsReason(refusalReasons, reason) && !containsReason(blockDropReasons, reason) {
			other = append(other, reason)
		}
	}
	if len(other) > 0 {
		sort.Strings(other)
		out += fmt.Sprintf(" other{%s}", formatDropGroup(other, drops))
	}
	return out
}

func containsReason(reasons []string, want string) bool {
	for _, reason := range reasons {
		if reason == want {
			return true
		}
	}
	return false
}

// arm starts the phase clock at the first wait, so setup is not charged to the budget.
func (b *importBudget) arm() {
	b.once.Do(func() {
		b.started = time.Now()
		b.hardDeadline = b.started.Add(10 * fetchWait)
		b.timer = time.NewTimer(fetchWait)
		b.expired = b.timer.C
	})
}

func sinceNano(ns int64) string {
	if ns == 0 {
		return "never"
	}
	return time.Since(time.Unix(0, ns)).String()
}

const progressGrace = 200 * time.Millisecond

func (b *importBudget) progressing() bool {
	latest := b.lastInsertCall.Load()
	if v := b.lastInsertSend.Load(); v > latest {
		latest = v
	}
	if v := b.lastQueueChange.Load(); v > latest {
		latest = v
	}
	if v := b.lastRelease.Load(); v > latest {
		latest = v
	}
	return latest != 0 && time.Since(time.Unix(0, latest)) < progressGrace
}

func (b *importBudget) reset() {
	if !b.timer.Stop() {
		select {
		case <-b.timer.C:
		default:
		}
	}
	wait := time.Until(b.hardDeadline)
	if wait > fetchWait {
		wait = fetchWait
	}
	if wait < 0 {
		wait = 0
	}
	b.timer.Reset(wait)
}

func (b *importBudget) waitImport(t *testing.T, imported chan *types.Block, label string) {
	t.Helper()
	b.arm()

	for {
		select {
		case <-imported:
			atomic.AddInt32(&b.imports, 1)
			return
		case <-b.expired:
			// The expiry may be picked while an import is already queued.
			select {
			case <-imported:
				atomic.AddInt32(&b.imports, 1)
				b.reset()
				return
			default:
			}
			if b.progressing() && time.Now().Before(b.hardDeadline) {
				b.reset()
				continue
			}
			t.Fatalf("%s: import timeout after %v (body->import): %s", label, fetchWait, b.state())
		}
	}
}

func (b *importBudget) waitRelease(t *testing.T, released chan common.Hash, want common.Hash, label string) {
	t.Helper()
	b.arm()
	if drops := atomic.LoadInt32(&b.releaseDrops); drops > 0 {
		t.Fatalf("%s: %d allowance release(s) dropped, provision one slot per block in flight", label, drops)
	}

	for {
		select {
		case hash := <-released:
			if hash != want {
				t.Fatalf("%s: released allowance for %s, want %s", label, hash, want)
			}
			return
		case <-b.expired:
			// The expiry may be picked while a release is already queued.
			select {
			case hash := <-released:
				if hash != want {
					t.Fatalf("%s: released allowance for %s, want %s", label, hash, want)
				}
				b.reset()
				return
			default:
			}
			if b.progressing() && time.Now().Before(b.hardDeadline) {
				b.reset()
				continue
			}
			t.Fatalf("%s: allowance release timeout after %v: %s", label, fetchWait, b.state())
		}
	}
}

// TestImportBudgetResetBound verifies a reset near the hard deadline waits only the remaining budget instead of another full fetchWait.
func TestImportBudgetResetBound(t *testing.T) {
	b := &importBudget{}
	b.arm()
	b.hardDeadline = time.Now().Add(100 * time.Millisecond)
	b.reset()

	select {
	case <-b.expired:
	case <-time.After(time.Second):
		t.Fatal("budget timer did not expire within 1s of a 100ms hard deadline")
	}
}

// waitDrop blocks until the budget records a drop for the given reason from the
// given peer, so the assertions do not depend on how soon the fetcher loop gets
// to the enqueue.
func waitDrop(t *testing.T, budget *importBudget, reason, peer string) map[string]int {
	t.Helper()

	deadline := time.Now().Add(fetchWait)
	for {
		drops, last := budget.dropSnapshot()
		if drops[reason] > 0 {
			if have := budget.dropPeer(reason); have != peer {
				t.Fatalf("%q drop came from peer %q, want %q: %s", reason, have, peer, budget.state())
			}
			return drops
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %q drop recorded, last drop %s@%s %s: %s", reason, last.reason, last.peer, last.hash.TerminalString(), budget.state())
		}
		time.Sleep(time.Millisecond)
	}
}

// TestImportBudgetReportsDrops drives every path that drops a block before
// insertBlock and checks the timeout dump accounts for each of them.
func TestImportBudgetReportsDrops(t *testing.T) {
	tester := newTester(t)

	imported := make(chan *types.Block)
	budget := tester.watchImports(imported)

	hashes, blocks := makeChain(40, 0x01, genesis)
	ordered := make(types.Blocks, 0, 40)
	for i := len(hashes) - 2; i >= 0; i-- { // hashes[39] is block 1, hashes[0] is block 40
		ordered = append(ordered, blocks[hashes[i]])
	}
	// known: a hash already queued is refused before it can be queued again.
	queued := blocks[hashes[35]] // block 5, above the head so it never imports
	tester.fetcher.Enqueue("known", queued)
	tester.fetcher.Enqueue("known", queued)

	// window: a block above the plausibility window is refused up front.
	tester.fetcher.Enqueue("window", blocks[hashes[0]]) // block 40, head is genesis

	// allowance: the peer allowance counts live queue entries, so 64 dangling
	// blocks fill it and the next delivery is refused.
	for seed := byte(0x10); seed < 0x13; seed++ {
		attack, attackBlocks := makeChain(31, seed, unknownBlock)
		for _, hash := range attack[:30] { // blocks 31..2, all above head+1
			tester.fetcher.Enqueue("dos", attackBlocks[hash])
		}
	}
	// duplicate: those 64 blocks evicted the queued hash from the known cache,
	// but the queue still holds it. Waiting here also keeps the head at genesis
	// until the delivery is classified, or it would drop as out of window.
	tester.fetcher.Enqueue("dup", queued)
	waitDrop(t, budget, dropReasonDuplicate, "dup")

	// stale, imported and unknown-parent need the head to move past the queue.
	if n, err := tester.insertChain(ordered); err != nil || n != 0 {
		t.Fatalf("chain insert stopped at block %d: %v", n, err)
	}
	tester.fetcher.Enqueue("imported", blocks[hashes[0]])      // block 40, already in the chain
	orphans, orphanBlocks := makeChain(41, 0x20, unknownBlock) // block 41 at head+1
	tester.fetcher.Enqueue("orphan", orphanBlocks[orphans[0]]) // parent this chain lacks

	var drops map[string]int
	for _, want := range []struct{ reason, peer string }{
		{dropReasonKnown, "known"},
		{dropReasonWindow, "window"},
		{dropReasonAllowance, "dos"},
		{dropReasonImported, "imported"},
		{dropReasonStale, "dos"},
		{dropReasonUnknownParent, "orphan"},
	} {
		waitDrop(t, budget, want.reason, want.peer)
	}
	// header-invalid and m2-append also leave insert before insertBlock: the
	// header verifier rejects the block (dropping the peer), or the M2 rewrite
	// fails. Both blocks sit at head+1 on a parent the tester already has.
	child := func(parent *types.Block, seed byte) *types.Block {
		return types.NewBlock(&types.Header{
			ParentHash: parent.Hash(),
			Number:     big.NewInt(41),
			Root:       types.EmptyRootHash,
			GasLimit:   params.GenesisGasLimit,
			Coinbase:   common.Address{seed},
		}, nil, nil, trie.NewStackTrie(nil))
	}
	tester.fetcher.verifyHeader = func(*types.Header) error { return errors.New("bad header") }
	tester.fetcher.Enqueue("invalid", child(blocks[hashes[0]], 0x30))
	waitDrop(t, budget, dropReasonHeaderInvalid, "invalid")

	tester.fetcher.verifyHeader = func(*types.Header) error { return consensus.ErrNoValidatorSignature }
	tester.fetcher.SetAppendM2HeaderHook(func(*types.Block) (*types.Block, bool, error) {
		return nil, false, errors.New("m2 rewrite failed")
	})
	tester.fetcher.Enqueue("m2", child(blocks[hashes[0]], 0x31))
	drops = waitDrop(t, budget, dropReasonM2Append, "m2")

	state := budget.state()
	// The dump must keep refused deliveries and lost blocks in separate groups.
	for _, want := range []string{"refused{known:", "dropped{stale:"} {
		if !strings.Contains(state, want) {
			t.Fatalf("state dump does not carry %q: %s", want, state)
		}
	}
	for reason, count := range drops {
		if want := fmt.Sprintf("%s:%d;", reason, count); !strings.Contains(state, want) {
			t.Fatalf("state dump does not carry %q: %s", want, state)
		}
	}
}

// TestImportBudgetCountsNoopInserts checks a no-op insert is counted when inserts
// overlap, which the fetcher allows because every propagated block runs on its own
// goroutine. All callers enter before the first block lands, so exactly one call
// advances the chain and the rest are no-ops at that height.
func TestImportBudgetCountsNoopInserts(t *testing.T) {
	tester := newIdleTester()
	defer tester.fetcher.Stop()

	imported := make(chan *types.Block, 64)
	budget := tester.watchImports(imported)

	const siblings = 32
	blocks := make([]*types.Block, 0, siblings)
	for seed := byte(0x40); seed < 0x40+siblings; seed++ {
		hashes, blockm := makeChain(1, seed, genesis)
		blocks = append(blocks, blockm[hashes[0]])
	}

	// Holding the tester lock parks every caller before the first append; the
	// barrier waits for each goroutine to reach the insert call instead of
	// betting on a sleep.
	tester.lock.Lock()
	var (
		wg    sync.WaitGroup
		ready atomic.Int32
	)
	for _, block := range blocks {
		wg.Add(1)
		go func(block *types.Block) {
			defer wg.Done()
			ready.Add(1)
			_ = tester.fetcher.insertBlock(block)
		}(block)
	}
	for ready.Load() < siblings {
		runtime.Gosched()
	}
	tester.lock.Unlock()
	wg.Wait()

	if height := tester.chainHeight(); height != 1 {
		t.Fatalf("chain height %d, want 1", height)
	}
	if state := budget.state(); !strings.Contains(state, fmt.Sprintf("noop:%d;", siblings-1)) {
		t.Fatalf("state dump does not carry noop:%d;: %s", siblings-1, state)
	}
}

func (b *importBudget) state() string {
	drops, last := b.dropSnapshot()

	lastDrop := "never"
	if !last.at.IsZero() {
		lastDrop = fmt.Sprintf("%s %s@%s (peer queued %d, queued %d) %v ago",
			last.hash.TerminalString(), last.reason, last.peer, last.peerQueue, last.queued, time.Since(last.at))
	}
	elapsed := "not armed"
	if !b.started.IsZero() {
		elapsed = time.Since(b.started).String()
	}
	return fmt.Sprintf("imports %d, releases %d (dropped %d), queue depth %d (added %d, removed %d), inserts %d/%d (in send %d, noop:%d;), last insert call/send/queue/release %s/%s/%s/%s, %s, last drop %s, %s elapsed",
		atomic.LoadInt32(&b.imports), atomic.LoadInt32(&b.releases), atomic.LoadInt32(&b.releaseDrops), atomic.LoadInt32(&b.enqueued),
		atomic.LoadInt32(&b.added), atomic.LoadInt32(&b.removed),
		atomic.LoadInt32(&b.insertCalls), atomic.LoadInt32(&b.insertSends),
		atomic.LoadInt32(&b.inSend), atomic.LoadInt32(&b.noopInserts),
		sinceNano(b.lastInsertCall.Load()), sinceNano(b.lastInsertSend.Load()),
		sinceNano(b.lastQueueChange.Load()), sinceNano(b.lastRelease.Load()),
		formatDrops(drops),
		lastDrop, elapsed)
}

func (b *importBudget) verifyImportEvent(t *testing.T, imported chan *types.Block, arrive bool) {
	t.Helper()

	if !arrive {
		select {
		case <-imported:
			t.Fatalf("import invoked (body->import)")
		case <-time.After(quietWait):
		}
		return
	}
	b.waitImport(t, imported, "import")
}

func (b *importBudget) verifyImportCount(t *testing.T, imported chan *types.Block, count int) {
	t.Helper()

	for i := 0; i < count; i++ {
		b.waitImport(t, imported, fmt.Sprintf("block %d", i+1))
	}
	verifyImportDone(t, imported)
}

// verifyImportDone verifies that no more events are arriving on an import channel.
func verifyImportDone(t *testing.T, imported chan *types.Block) {
	t.Helper()

	select {
	case <-imported:
		t.Fatalf("extra block imported within %v", quietWait)
	case <-time.After(quietWait):
	}
}

// waitEnqueued waits until the fetcher reports want blocks in its queue, bounded
// by fetchWait instead of a fixed sleep. A depth above want means a peer got past
// the queue cap and is reported on the first sample that reads it, so an
// overshoot fails at once instead of waiting out the deadline and reporting the
// settled count.
func waitEnqueued(t *testing.T, enqueued *int32, want int32) {
	t.Helper()

	deadline := time.Now().Add(fetchWait)
	for {
		have := atomic.LoadInt32(enqueued)
		if have > want {
			t.Fatalf("queued block count exceeded: have %d, want %d", have, want)
		}
		if have == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("queued block count mismatch: have %d, want %d (after %v)", have, want, fetchWait)
		}
		time.Sleep(time.Millisecond)
	}
}

func verifyProposeBlockHandlerCalled(t *testing.T, proposedBlockChan chan *types.Header) {
	t.Helper()

	select {
	case <-proposedBlockChan:
	case <-time.After(fetchWait):
		t.Fatalf("did not call propose block handler after %v", fetchWait)
	}
}

// Tests that a fetcher accepts block announcements and initiates retrievals for
// them, successfully importing into the local chain.
func TestSequentialAnnouncements62(t *testing.T) { testSequentialAnnouncements(t, 62) }
func TestSequentialAnnouncements63(t *testing.T) { testSequentialAnnouncements(t, 63) }
func TestSequentialAnnouncements64(t *testing.T) { testSequentialAnnouncements(t, 64) }

func testSequentialAnnouncements(t *testing.T, protocol int) {
	// Create a chain of blocks to import
	targetBlocks := 4 * hashLimit
	hashes, blocks := makeChain(targetBlocks, 0, genesis)

	tester := newTester(t)
	headerFetcher := tester.makeHeaderFetcher("valid", blocks, -gatherSlack)
	bodyFetcher := tester.makeBodyFetcher("valid", blocks, 0)

	// Iteratively announce blocks until all are imported.
	imported := make(chan *types.Block)
	budget := tester.watchImports(imported)
	handleProposedBlockChan := make(chan *types.Header)
	tester.fetcher.handleProposedBlock = func(header *types.Header) error {
		go func() { handleProposedBlockChan <- header }()
		return nil
	}

	for i := len(hashes) - 2; i >= 0; i-- {
		tester.fetcher.Notify("valid", hashes[i], uint64(len(hashes)-i-1), time.Now().Add(-arriveTimeout), headerFetcher, bodyFetcher)
		budget.verifyImportEvent(t, imported, true)
	}
	verifyImportDone(t, imported)
	verifyProposeBlockHandlerCalled(t, handleProposedBlockChan)
}

// TestAnnouncedBlockFetchedThroughSink checks the xdc/166 announcement path:
// the header and body requests consume their own response sinks, acknowledge
// Done, and feed the fetcher through FilterHeaders/FilterBodies.
func TestAnnouncedBlockFetchedThroughSink(t *testing.T) {
	hashes, blocks := makeChain(1, 0, genesis)

	tester := newTester(t)
	headerDone := make(chan error, 1)
	bodyDone := make(chan error, 1)
	headerFetcher := tester.makeSinkHeaderFetcher(blocks, headerDone)
	bodyFetcher := tester.makeSinkBodyFetcher(blocks, bodyDone)

	imported := make(chan *types.Block)
	budget := tester.watchImports(imported)

	tester.fetcher.Notify("valid", hashes[0], 1, time.Now().Add(-arriveTimeout), headerFetcher, bodyFetcher)
	budget.verifyImportEvent(t, imported, true)
	verifyImportDone(t, imported)

	select {
	case err := <-headerDone:
		if err != nil {
			t.Fatalf("header sink rejected: %v", err)
		}
	case <-time.After(fetchWait):
		t.Fatal("header response was not acknowledged on Done")
	}
	select {
	case err := <-bodyDone:
		if err != nil {
			t.Fatalf("body sink rejected: %v", err)
		}
	case <-time.After(fetchWait):
		t.Fatal("body response was not acknowledged on Done")
	}
}

// TestFilterHeadersIgnoresResponseDuration checks that the header filter uses
// the receive time, not the round trip added to it: a large response duration
// must not stamp the imported block with a time in the future.
func TestFilterHeadersIgnoresResponseDuration(t *testing.T) {
	hashes, blocks := makeChain(2, 0, genesis)

	// Start from a tester whose head is block 1, so the empty block 2 can be
	// imported as soon as its header arrives. makeChain returns its hashes in
	// reverse order: hashes[0] is the newest block.
	tester := newIdleTester()
	tester.hashes = append(tester.hashes, hashes[1])
	tester.blocks[hashes[1]] = blocks[hashes[1]]
	tester.fetcher.Start()
	t.Cleanup(tester.fetcher.Stop)

	headerFetcher := func(hash common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		headers := eth.BlockHeadersPacket{blocks[hash].Header()}
		go func() {
			select {
			case sink <- &eth.Response{Res: &headers, Time: 30 * time.Second, Done: make(chan error, 1)}:
			case <-tester.fetcher.quit:
			}
		}()
		return &eth.Request{}, nil
	}
	bodyFetcher := func(hashes []common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		return &eth.Request{}, nil
	}
	imported := make(chan *types.Block)
	tester.watchImports(imported)
	if err := tester.fetcher.Notify("valid", hashes[0], 2, time.Now().Add(-arriveTimeout), headerFetcher, bodyFetcher); err != nil {
		t.Fatalf("failed to notify: %v", err)
	}
	select {
	case block := <-imported:
		if block.ReceivedAt.After(time.Now().Add(time.Second)) {
			t.Fatalf("block receive time %v is in the future", block.ReceivedAt)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("block was not imported")
	}
}

// TestWaitResponseDropsSilentPeer checks that a peer which advertises a block
// and then does not serve the requested header is dropped instead of leaving
// the sink waiter (and its dispatcher entry) blocked forever.
func TestWaitResponseDropsSilentPeer(t *testing.T) {
	tester := newIdleTester()
	tester.fetcher.responseTimeout = 100 * time.Millisecond

	type verdict struct {
		res *eth.Response
		ok  bool
	}
	verdictCh := make(chan verdict, 1)
	go func() {
		res, ok := tester.fetcher.waitResponse("silent", &eth.Request{}, make(chan *eth.Response))
		verdictCh <- verdict{res, ok}
	}()
	var got verdict
	select {
	case got = <-verdictCh:
	case <-time.After(2 * time.Second):
		t.Fatal("waiter did not return after the response timeout")
	}
	if got.ok || got.res != nil {
		t.Fatalf("silent peer: have (%v, %v), want (nil, false)", got.res, got.ok)
	}
	tester.lock.RLock()
	dropped := tester.drops["silent"]
	tester.lock.RUnlock()
	if !dropped {
		t.Fatal("silent peer was not dropped")
	}
}

// TestWaitResponseStopsOnQuit checks that shutting the fetcher down releases a
// sink waiter through quit, not through the timeout path that drops the peer.
func TestWaitResponseStopsOnQuit(t *testing.T) {
	tester := newIdleTester()
	tester.fetcher.responseTimeout = 5 * time.Second
	tester.fetcher.Stop()

	done := make(chan struct{})
	go func() {
		tester.fetcher.waitResponse("peer", &eth.Request{}, make(chan *eth.Response))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Stop did not release the sink waiter")
	}
	tester.lock.RLock()
	dropped := tester.drops["peer"]
	tester.lock.RUnlock()
	if dropped {
		t.Fatal("Stop released the waiter through the timeout path")
	}
}

// TestWaitResponseTimeoutRacingShutdown checks that a timeout firing together
// with the fetcher shutdown is not blamed on the peer. Go picks randomly among
// ready select cases, so without the shutdown recheck roughly half of these
// iterations would take the timeout branch and drop the peer.
func TestWaitResponseTimeoutRacingShutdown(t *testing.T) {
	tester := newIdleTester()
	tester.fetcher.responseTimeout = 0
	tester.fetcher.Stop()

	for i := 0; i < 100; i++ {
		if res, ok := tester.fetcher.waitResponse("peer", &eth.Request{}, make(chan *eth.Response)); ok || res != nil {
			t.Fatalf("iteration %d: have (%v, %v), want (nil, false)", i, res, ok)
		}
	}
	tester.lock.RLock()
	dropped := tester.drops["peer"]
	tester.lock.RUnlock()
	if dropped {
		t.Fatal("a timeout racing the shutdown dropped the peer")
	}
}

// TestWaitResponseTakesReadyReplyAtTimeout checks that a reply already waiting
// when the response timer fires is accepted instead of being discarded with a
// peer drop. Go picks randomly among ready select cases, so without the reply
// recheck roughly half of these iterations would take the timeout branch.
func TestWaitResponseTakesReadyReplyAtTimeout(t *testing.T) {
	tester := newIdleTester()
	tester.fetcher.responseTimeout = 0

	for i := 0; i < 100; i++ {
		resCh := make(chan *eth.Response, 1)
		want := &eth.Response{Res: &eth.BlockHeadersPacket{}, Done: make(chan error, 1)}
		resCh <- want

		res, ok := tester.fetcher.waitResponse("peer", &eth.Request{}, resCh)
		if !ok || res != want {
			t.Fatalf("iteration %d: have (%v, %v), want the ready reply", i, res, ok)
		}
	}
	tester.lock.RLock()
	dropped := tester.drops["peer"]
	tester.lock.RUnlock()
	if dropped {
		t.Fatal("a ready reply racing the timeout dropped the peer")
	}
}

// Tests that if blocks are announced by multiple peers (or even the same buggy
// peer), they will only get downloaded at most once.
func TestConcurrentAnnouncements62(t *testing.T) { testConcurrentAnnouncements(t, 62) }
func TestConcurrentAnnouncements63(t *testing.T) { testConcurrentAnnouncements(t, 63) }
func TestConcurrentAnnouncements64(t *testing.T) { testConcurrentAnnouncements(t, 64) }

func testConcurrentAnnouncements(t *testing.T, protocol int) {
	// Create a chain of blocks to import
	targetBlocks := 4 * hashLimit
	hashes, blocks := makeChain(targetBlocks, 0, genesis)

	// Assemble a tester with a built in counter for the requests
	tester := newTester(t)
	firstHeaderFetcher := tester.makeHeaderFetcher("first", blocks, -gatherSlack)
	firstBodyFetcher := tester.makeBodyFetcher("first", blocks, 0)
	secondHeaderFetcher := tester.makeHeaderFetcher("second", blocks, -gatherSlack)
	secondBodyFetcher := tester.makeBodyFetcher("second", blocks, 0)

	counter := uint32(0)
	firstHeaderWrapper := func(hash common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		atomic.AddUint32(&counter, 1)
		return firstHeaderFetcher(hash, sink)
	}
	secondHeaderWrapper := func(hash common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		atomic.AddUint32(&counter, 1)
		return secondHeaderFetcher(hash, sink)
	}
	// Iteratively announce blocks until all are imported.
	imported := make(chan *types.Block)
	budget := tester.watchImports(imported)

	for i := len(hashes) - 2; i >= 0; i-- {
		tester.fetcher.Notify("first", hashes[i], uint64(len(hashes)-i-1), time.Now().Add(-arriveTimeout), firstHeaderWrapper, firstBodyFetcher)
		tester.fetcher.Notify("second", hashes[i], uint64(len(hashes)-i-1), time.Now().Add(-arriveTimeout+time.Millisecond), secondHeaderWrapper, secondBodyFetcher)
		tester.fetcher.Notify("second", hashes[i], uint64(len(hashes)-i-1), time.Now().Add(-arriveTimeout-time.Millisecond), secondHeaderWrapper, secondBodyFetcher)
		budget.verifyImportEvent(t, imported, true)
	}
	verifyImportDone(t, imported)

	// Make sure no blocks were retrieved twice
	if int(counter) != targetBlocks {
		t.Fatalf("retrieval count mismatch: have %v, want %v", counter, targetBlocks)
	}
}

// Tests that announcements arriving while a previous is being fetched still
// results in a valid import.
func TestOverlappingAnnouncements62(t *testing.T) { testOverlappingAnnouncements(t, 62) }
func TestOverlappingAnnouncements63(t *testing.T) { testOverlappingAnnouncements(t, 63) }
func TestOverlappingAnnouncements64(t *testing.T) { testOverlappingAnnouncements(t, 64) }

func testOverlappingAnnouncements(t *testing.T, protocol int) {
	// Create a chain of blocks to import
	targetBlocks := 4 * hashLimit
	hashes, blocks := makeChain(targetBlocks, 0, genesis)

	tester := newTester(t)
	headerFetcher := tester.makeHeaderFetcher("valid", blocks, -gatherSlack)
	bodyFetcher := tester.makeBodyFetcher("valid", blocks, 0)

	// Iteratively announce blocks, but overlap them continuously
	overlap := 16
	imported := make(chan *types.Block, len(hashes)-1)
	for i := 0; i < overlap; i++ {
		imported <- nil
	}
	budget := tester.watchImports(imported)

	for i := len(hashes) - 2; i >= 0; i-- {
		tester.fetcher.Notify("valid", hashes[i], uint64(len(hashes)-i-1), time.Now().Add(-arriveTimeout), headerFetcher, bodyFetcher)
		budget.verifyImportEvent(t, imported, true)
	}
	// Wait for all the imports to complete and check count
	budget.verifyImportCount(t, imported, overlap)
}

// Tests that announces already being retrieved will not be duplicated.
func TestPendingDeduplication62(t *testing.T) { testPendingDeduplication(t, 62) }
func TestPendingDeduplication63(t *testing.T) { testPendingDeduplication(t, 63) }
func TestPendingDeduplication64(t *testing.T) { testPendingDeduplication(t, 64) }

func testPendingDeduplication(t *testing.T, protocol int) {
	// Create a hash and corresponding block
	hashes, blocks := makeChain(1, 0, genesis)

	// Assemble a tester with a built in counter and delayed fetcher
	tester := newTester(t)
	headerFetcher := tester.makeHeaderFetcher("repeater", blocks, -gatherSlack)
	bodyFetcher := tester.makeBodyFetcher("repeater", blocks, 0)

	delay := 50 * time.Millisecond
	counter := uint32(0)
	headerWrapper := func(hash common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		atomic.AddUint32(&counter, 1)

		// Simulate a long running fetch
		go func() {
			time.Sleep(delay)
			headerFetcher(hash, sink)
		}()
		return nil, eth.ErrLegacyRequest
	}
	// Announce the same block many times until it's fetched (wait for any pending ops)
	for tester.getBlock(hashes[0]) == nil {
		tester.fetcher.Notify("repeater", hashes[0], 1, time.Now().Add(-arriveTimeout), headerWrapper, bodyFetcher)
		time.Sleep(time.Millisecond)
	}
	time.Sleep(delay)

	// Check that all blocks were imported and none fetched twice
	if imported := len(tester.blocks); imported != 2 {
		t.Fatalf("synchronised block mismatch: have %v, want %v", imported, 2)
	}
	if int(counter) != 1 {
		t.Fatalf("retrieval count mismatch: have %v, want %v", counter, 1)
	}
}

// Tests that announcements retrieved in a random order are cached and eventually
// imported when all the gaps are filled in.
func TestRandomArrivalImport62(t *testing.T) { testRandomArrivalImport(t, 62) }
func TestRandomArrivalImport63(t *testing.T) { testRandomArrivalImport(t, 63) }
func TestRandomArrivalImport64(t *testing.T) { testRandomArrivalImport(t, 64) }

func testRandomArrivalImport(t *testing.T, protocol int) {
	// Create a chain of blocks to import, and choose one to delay
	targetBlocks := maxQueueDist
	hashes, blocks := makeChain(targetBlocks, 0, genesis)
	skip := targetBlocks / 2

	tester := newTester(t)
	headerFetcher := tester.makeHeaderFetcher("valid", blocks, -gatherSlack)
	bodyFetcher := tester.makeBodyFetcher("valid", blocks, 0)

	// Iteratively announce blocks, skipping one entry
	imported := make(chan *types.Block, len(hashes)-1)
	budget := tester.watchImports(imported)

	for i := len(hashes) - 1; i >= 0; i-- {
		if i != skip {
			tester.fetcher.Notify("valid", hashes[i], uint64(len(hashes)-i-1), time.Now().Add(-arriveTimeout), headerFetcher, bodyFetcher)
			time.Sleep(time.Millisecond)
		}
	}
	// Finally announce the skipped entry and check full import
	tester.fetcher.Notify("valid", hashes[skip], uint64(len(hashes)-skip-1), time.Now().Add(-arriveTimeout), headerFetcher, bodyFetcher)
	budget.verifyImportCount(t, imported, len(hashes)-1)
}

// Tests that direct block enqueues (due to block propagation vs. hash announce)
// are correctly schedule, filling and import queue gaps.
func TestQueueGapFill62(t *testing.T) { testQueueGapFill(t, 62) }
func TestQueueGapFill63(t *testing.T) { testQueueGapFill(t, 63) }
func TestQueueGapFill64(t *testing.T) { testQueueGapFill(t, 64) }

func testQueueGapFill(t *testing.T, protocol int) {
	// Create a chain of blocks to import, and choose one to not announce at all
	targetBlocks := maxQueueDist
	hashes, blocks := makeChain(targetBlocks, 0, genesis)
	skip := targetBlocks / 2

	tester := newTester(t)
	headerFetcher := tester.makeHeaderFetcher("valid", blocks, -gatherSlack)
	bodyFetcher := tester.makeBodyFetcher("valid", blocks, 0)

	// Iteratively announce blocks, skipping one entry
	imported := make(chan *types.Block, len(hashes)-1)
	budget := tester.watchImports(imported)

	for i := len(hashes) - 1; i >= 0; i-- {
		if i != skip {
			tester.fetcher.Notify("valid", hashes[i], uint64(len(hashes)-i-1), time.Now().Add(-arriveTimeout), headerFetcher, bodyFetcher)
			time.Sleep(time.Millisecond)
		}
	}
	// Fill the missing block directly as if propagated
	tester.fetcher.Enqueue("valid", blocks[hashes[skip]])
	budget.verifyImportCount(t, imported, len(hashes)-1)
}

// Tests that blocks arriving from various sources (multiple propagations, hash
// announces, etc) do not get scheduled for import multiple times.
func TestImportDeduplication62(t *testing.T) { testImportDeduplication(t, 62) }
func TestImportDeduplication63(t *testing.T) { testImportDeduplication(t, 63) }
func TestImportDeduplication64(t *testing.T) { testImportDeduplication(t, 64) }

func testImportDeduplication(t *testing.T, protocol int) {
	// Create two blocks to import (one for duplication, the other for stalling)
	hashes, blocks := makeChain(2, 0, genesis)

	// Create the tester and wrap the importer with a counter
	tester := newTester(t)
	headerFetcher := tester.makeHeaderFetcher("valid", blocks, -gatherSlack)
	bodyFetcher := tester.makeBodyFetcher("valid", blocks, 0)

	counter := uint32(0)
	tester.fetcher.insertBlock = func(block *types.Block) error {
		atomic.AddUint32(&counter, uint32(1))
		return tester.insertBlock(block)
	}
	// Instrument the fetching and imported events
	fetching := make(chan []common.Hash)
	imported := make(chan *types.Block, len(hashes)-1)
	tester.fetcher.fetchingHook = func(hashes []common.Hash) { fetching <- hashes }
	budget := tester.watchImports(imported)

	// Announce the duplicating block, wait for retrieval, and also propagate directly
	tester.fetcher.Notify("valid", hashes[0], 1, time.Now().Add(-arriveTimeout), headerFetcher, bodyFetcher)
	<-fetching

	tester.fetcher.Enqueue("valid", blocks[hashes[0]])
	tester.fetcher.Enqueue("valid", blocks[hashes[0]])
	tester.fetcher.Enqueue("valid", blocks[hashes[0]])

	// Fill the missing block directly as if propagated, and check import uniqueness
	tester.fetcher.Enqueue("valid", blocks[hashes[1]])
	budget.verifyImportCount(t, imported, 2)

	if counter != 2 {
		t.Fatalf("import invocation count mismatch: have %v, want %v", counter, 2)
	}
}

// Tests that blocks with numbers much lower or higher than out current head get
// discarded to prevent wasting resources on useless blocks from faulty peers.
func TestDistantPropagationDiscarding(t *testing.T) {
	// Create a long chain to import and define the discard boundaries
	hashes, blocks := makeChain(3*maxQueueDist, 0, genesis)
	head := hashes[len(hashes)/2]

	low, high := len(hashes)/2+maxUncleDist+1, len(hashes)/2-maxQueueDist-1

	// Create a tester and simulate a head block being the middle of the above chain
	tester := newTester(t)

	tester.lock.Lock()
	tester.hashes = []common.Hash{head}
	tester.blocks = map[common.Hash]*types.Block{head: blocks[head]}
	tester.lock.Unlock()

	// Ensure that a block with a lower number than the threshold is discarded
	tester.fetcher.Enqueue("lower", blocks[hashes[low]])
	time.Sleep(10 * time.Millisecond)
	if !tester.fetcher.queue.Empty() {
		t.Fatalf("fetcher queued stale block")
	}
	// Ensure that a block with a higher number than the threshold is discarded
	tester.fetcher.Enqueue("higher", blocks[hashes[high]])
	time.Sleep(10 * time.Millisecond)
	if !tester.fetcher.queue.Empty() {
		t.Fatalf("fetcher queued future block")
	}
}

// Tests that a far-future block whose number overflows int64 (e.g. MaxUint64)
// is discarded by enqueue, matching IsPlausibleAnnouncement, instead of being
// wrapped to a negative distance and accepted into the import queue.
func TestMaxUint64PropagationDiscarding(t *testing.T) {
	// Build a low chain so the wrapped distance of a MaxUint64 block (-1) minus
	// the head would fall inside the acceptance window under the old signed
	// subtraction (height <= maxUncleDist).
	hashes, blocks := makeChain(6, 0, genesis)
	head := hashes[2] // block #4

	tester := newTester(t)
	tester.lock.Lock()
	tester.hashes = []common.Hash{head}
	tester.blocks = map[common.Hash]*types.Block{head: blocks[head]}
	tester.lock.Unlock()

	// A far-future block must be discarded rather than queued.
	maxFuture := types.NewBlockWithHeader(&types.Header{
		Number:     new(big.Int).SetUint64(^uint64(0)),
		Difficulty: big.NewInt(1),
	})
	tester.fetcher.Enqueue("maxfuture", maxFuture)
	time.Sleep(10 * time.Millisecond)
	if !tester.fetcher.queue.Empty() {
		t.Fatalf("fetcher queued far-future block")
	}
}

// newFutureTestTester builds a started tester holding a three-block chain and
// returns it with the head block new blocks build on.
func newFutureTestTester(t *testing.T) (*fetcherTester, *types.Block) {
	t.Helper()

	hashes, blocks := makeChain(3, 0, genesis)
	head := hashes[2]

	tester := newTester(t)
	tester.lock.Lock()
	tester.hashes = []common.Hash{head}
	tester.blocks = map[common.Hash]*types.Block{head: blocks[head]}
	tester.lock.Unlock()

	return tester, blocks[head]
}

// newFutureTestBlock builds the block on top of parent that carries the given
// timestamp.
func newFutureTestBlock(parent *types.Block, timestamp uint64) *types.Block {
	return types.NewBlockWithHeader(&types.Header{
		ParentHash: parent.Hash(),
		Number:     new(big.Int).SetUint64(parent.NumberU64() + 1),
		Time:       timestamp,
		Difficulty: big.NewInt(1),
	})
}

// Tests that the future-block wait is bounded in whole seconds: a timestamp
// inside core.maxTimeFutureBlocks yields the remaining wait, and one beyond it -
// including timestamps that would wrap int64 - is refused outright.
func TestFutureBlockWait(t *testing.T) {
	now := time.Unix(1_700_000_000, 250_000_000)
	second := uint64(now.Unix())

	// The literal seconds fix this table to the fetcher's own window (30s). The
	// chain's core.maxTimeFutureBlocks holds the same value today, but the two
	// constants are independent and must be kept in sync by hand.
	tests := []struct {
		name  string
		time  uint64
		delay time.Duration
		ok    bool
	}{
		{"inside the window", second + 5, 4750 * time.Millisecond, true},
		{"the window edge", second + 30, 29750 * time.Millisecond, true},
		{"one second past the window", second + 31, 0, false},
		{"wraps int64", uint64(1) << 63, 0, false},
		{"max uint64", ^uint64(0), 0, false},
	}
	for _, tt := range tests {
		delay, ok := futureBlockWait(tt.time, now)
		if delay != tt.delay || ok != tt.ok {
			t.Fatalf("%s: delay=%v ok=%v, want %v/%v", tt.name, delay, ok, tt.delay, tt.ok)
		}
	}
	// A pre-epoch clock must not turn the unsigned bound into "everything fits".
	if _, ok := futureBlockWait(0, time.Unix(-1, 0)); ok {
		t.Fatalf("a pre-epoch clock accepted a timestamp")
	}
}

// Tests that a propagated block dated beyond the future window is dropped
// instead of awaited: the import goroutine used to sleep until the peer-supplied
// timestamp, and one that wraps int64 turned the retry into a spin.
func TestFarFutureTimestampPropagationDiscarding(t *testing.T) {
	tests := []struct {
		name      string
		timestamp uint64
	}{
		{"a year out", uint64(time.Now().Add(365 * 24 * time.Hour).Unix())},
		{"wraps int64", uint64(1) << 63},
		{"max uint64", ^uint64(0)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tester, head := newFutureTestTester(t)

			var verifies atomic.Int32
			tester.fetcher.verifyHeader = func(header *types.Header) error {
				verifies.Add(1)
				return consensus.ErrFutureBlock
			}
			inserted := make(chan *types.Block, 1)
			tester.fetcher.insertBlock = func(block *types.Block) error {
				inserted <- block
				return nil
			}
			block := newFutureTestBlock(head, tt.timestamp)
			tester.fetcher.Enqueue("future", block)

			// The verification, the drop and the untrack all happen on the import
			// goroutine, and Enqueue returns on receipt, before the block reaches
			// knowns: wait for the verification and then for the untrack instead of
			// watching a fixed window a slow runner can miss.
			deadline := time.Now().Add(fetchWait)
			for verifies.Load() == 0 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			for tester.fetcher.knowns.Contains(block.Hash()) && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if n := verifies.Load(); n != 1 {
				t.Fatalf("verifier ran %d times for a discarded block, want 1", n)
			}
			if tester.fetcher.knowns.Contains(block.Hash()) {
				t.Fatalf("dropped block is still tracked as known after %v", fetchWait)
			}
			// The goroutine returned right after untracking, so the block cannot
			// reach the chain any more.
			select {
			case <-inserted:
				t.Fatalf("far-future block was handed to the chain")
			default:
			}
			// The drop is a local clock condition, not peer misbehaviour: the
			// peer must stay connected.
			tester.lock.RLock()
			dropped := tester.drops["future"]
			tester.lock.RUnlock()
			if dropped {
				t.Fatalf("the peer was dropped for a future timestamp")
			}
			// A dropped block must stay retryable: re-announcing the same hash has
			// to reach the verifier again instead of being discarded as known. The
			// import goroutine untracks the hash before it reports done, and only
			// that report clears the stale queue entry, so an Enqueue landing in
			// between is ignored: resend until the queue reports the block again.
			var requeued atomic.Int32
			tester.fetcher.queueChangeHook = func(hash common.Hash, added bool) {
				if added && hash == block.Hash() {
					requeued.Add(1)
				}
			}
			deadline = time.Now().Add(fetchWait)
			for requeued.Load() == 0 && time.Now().Before(deadline) {
				tester.fetcher.Enqueue("future", block)
				time.Sleep(time.Millisecond)
			}
			if requeued.Load() == 0 {
				t.Fatalf("re-announced block was never queued again")
			}
			deadline = time.Now().Add(fetchWait)
			for verifies.Load() < 2 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if n := verifies.Load(); n != 2 {
				t.Fatalf("re-announced block was verified %d times, want 2", n)
			}
		})
	}
}

// Tests that a block dated slightly ahead of the local clock is still imported
// once its timestamp arrives, after exactly one re-verification: bounding the
// wait must neither drop the clock-skewed delivery the wait existed for nor turn
// the wait into a retry loop.
func TestNearFutureTimestampPropagationImport(t *testing.T) {
	tester, head := newFutureTestTester(t)

	// The stub rejects the first pass and accepts the second, the way a verifier
	// whose clock has reached the timestamp does. Deciding per call from
	// time.Now() made the first rejection depend on where in the second the
	// import goroutine ran: a pass that landed after the timestamp imported in
	// one shot. TestFutureBlockWait pins the delay itself; the completion time
	// asserted below pins that the fetcher waits it out.
	var verifies atomic.Int32
	var reVerified atomic.Int64
	tester.fetcher.verifyHeader = func(header *types.Header) error {
		if verifies.Add(1) == 1 {
			return consensus.ErrFutureBlock
		}
		reVerified.Store(time.Now().UnixNano())
		return nil
	}
	inserted := make(chan *types.Block, 1)
	tester.fetcher.insertBlock = func(block *types.Block) error {
		inserted <- block
		return nil
	}
	block := newFutureTestBlock(head, uint64(time.Now().Unix())+1)
	tester.fetcher.Enqueue("near", block)

	select {
	case got := <-inserted:
		if got.Hash() != block.Hash() {
			t.Fatalf("imported block %v, want %v", got.Hash(), block.Hash())
		}
	case <-time.After(fetchWait):
		t.Fatalf("near-future block was never imported")
	}
	// One rejection while the timestamp is ahead and one pass once it arrives:
	// retrying instead of waiting shows up as extra verifications.
	if n := verifies.Load(); n != 2 {
		t.Fatalf("in-window block was verified %d times, want 2", n)
	}
	// A retry before the timestamp would mean the wait was skipped or cut short.
	if at := reVerified.Load(); at < time.Unix(int64(block.Time()), 0).UnixNano() {
		t.Fatalf("block was re-verified at %v, before its timestamp %v", time.Unix(0, at), time.Unix(int64(block.Time()), 0))
	}
}

// Tests that a block beyond the future window releases the peer's in-flight
// allowance: while the wait was unbounded, every awaited block kept its slot, so
// one peer could hold all blockLimit of them and stall the fetcher queue.
func TestFutureBlockFreesPeerAllowance(t *testing.T) {
	tester, head := newFutureTestTester(t)

	// Hold every future block inside verification, so no slot can be released
	// before the "allowance full" assertion has run.
	release := make(chan struct{})
	var blocked atomic.Int32

	tester.fetcher.verifyHeader = func(header *types.Header) error {
		if header.Time > uint64(time.Now().Unix()) {
			blocked.Add(1)
			<-release
			return consensus.ErrFutureBlock
		}
		return nil
	}
	tester.fetcher.insertBlock = func(block *types.Block) error { return nil }

	valid := newFutureTestBlock(head, uint64(time.Now().Unix()))
	validHash := valid.Hash()
	var validQueued atomic.Int32
	tester.fetcher.queueChangeHook = func(hash common.Hash, added bool) {
		if added && hash == validHash {
			validQueued.Add(1)
		}
	}
	// Fill the peer's allowance with blocks this node can never import.
	future := uint64(time.Now().Add(365 * 24 * time.Hour).Unix())
	for i := 0; i < blockLimit; i++ {
		tester.fetcher.Enqueue("future", newFutureTestBlock(head, future+uint64(i)))
	}
	deadline := time.Now().Add(fetchWait)
	for blocked.Load() < blockLimit && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n := blocked.Load(); n != blockLimit {
		t.Fatalf("only %d of %d future blocks reached verification", n, blockLimit)
	}
	// The valid block must be refused while the allowance is full. inject is
	// unbuffered and the loop takes one op at a time, so the second Enqueue
	// returning means the valid delivery was already handled; a fixed sleep
	// could check the hook before the loop got to it.
	tester.fetcher.Enqueue("future", valid)
	tester.fetcher.Enqueue("future", newFutureTestBlock(head, future+uint64(blockLimit)))
	if n := validQueued.Load(); n != 0 {
		t.Fatalf("valid block was queued while the peer's allowance was full")
	}
	// Release the future blocks: their drops have to hand the slots back, after
	// which the valid block must be accepted.
	close(release)
	deadline = time.Now().Add(fetchWait)
	for validQueued.Load() == 0 && time.Now().Before(deadline) {
		tester.fetcher.Enqueue("future", valid)
		time.Sleep(5 * time.Millisecond)
	}
	if n := validQueued.Load(); n == 0 {
		t.Fatalf("the peer's allowance never came back: discarded blocks kept their slots")
	}
}

// Tests that IsPlausibleAnnouncement accepts announcements within the fetcher's
// plausibility window and rejects those too far from the local chain head.
func TestIsPlausibleAnnouncement(t *testing.T) {
	height := uint64(1000)
	tests := []struct {
		number uint64
		want   bool
	}{
		{number: 0, want: true},                          // Unknown height, always plausible
		{number: height - maxUncleDist, want: true},      // Backward window edge
		{number: height - maxUncleDist - 1, want: false}, // Too far behind
		{number: height + maxQueueDist, want: true},      // Forward window edge
		{number: height + maxQueueDist + 1, want: false}, // Too far ahead
		{number: ^uint64(0), want: false},                // Far future
	}
	for i, tt := range tests {
		if got := IsPlausibleAnnouncement(tt.number, height); got != tt.want {
			t.Fatalf("case %d: number=%d got %v, want %v", i, tt.number, got, tt.want)
		}
	}
}

// Tests that announcements with numbers much lower or higher than out current
// head get discarded to prevent wasting resources on useless blocks from faulty
// peers.
func TestDistantAnnouncementDiscarding62(t *testing.T) { testDistantAnnouncementDiscarding(t, 62) }
func TestDistantAnnouncementDiscarding63(t *testing.T) { testDistantAnnouncementDiscarding(t, 63) }
func TestDistantAnnouncementDiscarding64(t *testing.T) { testDistantAnnouncementDiscarding(t, 64) }

func testDistantAnnouncementDiscarding(t *testing.T, protocol int) {
	// Create a long chain to import and define the discard boundaries
	hashes, blocks := makeChain(3*maxQueueDist, 0, genesis)
	head := hashes[len(hashes)/2]

	low, high := len(hashes)/2+maxUncleDist+1, len(hashes)/2-maxQueueDist-1

	// Create a tester and simulate a head block being the middle of the above chain
	tester := newTester(t)

	tester.lock.Lock()
	tester.hashes = []common.Hash{head}
	tester.blocks = map[common.Hash]*types.Block{head: blocks[head]}
	tester.lock.Unlock()

	headerFetcher := tester.makeHeaderFetcher("lower", blocks, -gatherSlack)
	bodyFetcher := tester.makeBodyFetcher("lower", blocks, 0)

	fetching := make(chan struct{}, 2)
	tester.fetcher.fetchingHook = func(hashes []common.Hash) { fetching <- struct{}{} }

	// Ensure that a block with a lower number than the threshold is discarded
	tester.fetcher.Notify("lower", hashes[low], blocks[hashes[low]].NumberU64(), time.Now().Add(-arriveTimeout), headerFetcher, bodyFetcher)
	select {
	case <-time.After(quietWait):
	case <-fetching:
		t.Fatalf("fetcher requested stale header")
	}
	// Ensure that a block with a higher number than the threshold is discarded
	tester.fetcher.Notify("higher", hashes[high], blocks[hashes[high]].NumberU64(), time.Now().Add(-arriveTimeout), headerFetcher, bodyFetcher)
	select {
	case <-time.After(quietWait):
	case <-fetching:
		t.Fatalf("fetcher requested future header")
	}
}

// Tests that peers announcing blocks with invalid numbers (i.e. not matching
// the headers provided afterwards) get dropped as malicious.
func TestInvalidNumberAnnouncement62(t *testing.T) { testInvalidNumberAnnouncement(t, 62) }
func TestInvalidNumberAnnouncement63(t *testing.T) { testInvalidNumberAnnouncement(t, 63) }
func TestInvalidNumberAnnouncement64(t *testing.T) { testInvalidNumberAnnouncement(t, 64) }

func testInvalidNumberAnnouncement(t *testing.T, protocol int) {
	// Create a single block to import and check numbers against
	hashes, blocks := makeChain(1, 0, genesis)

	tester := newTester(t)
	badHeaderFetcher := tester.makeHeaderFetcher("bad", blocks, -gatherSlack)
	badBodyFetcher := tester.makeBodyFetcher("bad", blocks, 0)

	imported := make(chan *types.Block)
	announced := make(chan interface{})
	budget := tester.watchImports(imported)

	// Announce a block with a bad number, check for immediate drop
	tester.fetcher.announceChangeHook = func(hash common.Hash, b bool) {
		announced <- nil
	}
	tester.fetcher.Notify("bad", hashes[0], 2, time.Now().Add(-arriveTimeout), badHeaderFetcher, badBodyFetcher)
	verifyAnnounce := func() {
		for i := 0; i < 2; i++ {
			select {
			case <-announced:
				continue
			case <-time.After(arriveWait):
				t.Fatalf("announce timeout after %v", arriveWait)
			}
		}
	}
	verifyAnnounce()
	budget.verifyImportEvent(t, imported, false)
	tester.lock.RLock()
	dropped := tester.drops["bad"]
	tester.lock.RUnlock()

	if !dropped {
		t.Fatalf("peer with invalid numbered announcement not dropped")
	}

	goodHeaderFetcher := tester.makeHeaderFetcher("good", blocks, -gatherSlack)
	goodBodyFetcher := tester.makeBodyFetcher("good", blocks, 0)
	// Make sure a good announcement passes without a drop
	tester.fetcher.Notify("good", hashes[0], 1, time.Now().Add(-arriveTimeout), goodHeaderFetcher, goodBodyFetcher)
	verifyAnnounce()
	budget.verifyImportEvent(t, imported, true)

	tester.lock.RLock()
	dropped = tester.drops["good"]
	tester.lock.RUnlock()

	if dropped {
		t.Fatalf("peer with valid numbered announcement dropped")
	}
	verifyImportDone(t, imported)
}

// Tests that if a block is empty (i.e. header only), no body request should be
// made, and instead the header should be assembled into a whole block in itself.
func TestEmptyBlockShortCircuit62(t *testing.T) { testEmptyBlockShortCircuit(t, 62) }
func TestEmptyBlockShortCircuit63(t *testing.T) { testEmptyBlockShortCircuit(t, 63) }
func TestEmptyBlockShortCircuit64(t *testing.T) { testEmptyBlockShortCircuit(t, 64) }

func testEmptyBlockShortCircuit(t *testing.T, protocol int) {
	// Create a chain of blocks to import
	hashes, blocks := makeChain(32, 0, genesis)

	tester := newTester(t)
	headerFetcher := tester.makeHeaderFetcher("valid", blocks, -gatherSlack)
	bodyFetcher := tester.makeBodyFetcher("valid", blocks, 0)

	// Add a monitoring hook for all internal events
	fetching := make(chan []common.Hash)
	tester.fetcher.fetchingHook = func(hashes []common.Hash) { fetching <- hashes }

	completing := make(chan []common.Hash, len(hashes))
	tester.fetcher.completingHook = func(hashes []common.Hash) { completing <- hashes }

	imported := make(chan *types.Block)
	budget := tester.watchImports(imported)

	// Iteratively announce blocks until all are imported
	for i := len(hashes) - 2; i >= 0; i-- {
		tester.fetcher.Notify("valid", hashes[i], uint64(len(hashes)-i-1), time.Now().Add(-arriveTimeout), headerFetcher, bodyFetcher)

		// All announces should fetch the header
		verifyFetchingEvent(t, fetching, true)

		// Only blocks with data contents should request bodies
		hasData := len(blocks[hashes[i]].Transactions()) > 0 || len(blocks[hashes[i]].Uncles()) > 0
		if hasData {
			verifyCompletingEvent(t, completing, true)
		}
		// Irrelevant of the construct, import should succeed
		budget.verifyImportEvent(t, imported, true)
		if !hasData {
			verifyCompletingSkipped(t, completing)
		}
	}
	verifyImportDone(t, imported)
}

// Tests that a peer is unable to use unbounded memory with sending infinite
// block announcements to a node, but that even in the face of such an attack,
// the fetcher remains operational.
func TestHashMemoryExhaustionAttack62(t *testing.T) { testHashMemoryExhaustionAttack(t, 62) }
func TestHashMemoryExhaustionAttack63(t *testing.T) { testHashMemoryExhaustionAttack(t, 63) }
func TestHashMemoryExhaustionAttack64(t *testing.T) { testHashMemoryExhaustionAttack(t, 64) }

func testHashMemoryExhaustionAttack(t *testing.T, protocol int) {
	// Create a tester with instrumented import hooks
	tester := newTester(t)

	imported, announces := make(chan *types.Block), int32(0)
	budget := tester.watchImports(imported)
	tester.fetcher.announceChangeHook = func(hash common.Hash, added bool) {
		if added {
			atomic.AddInt32(&announces, 1)
		} else {
			atomic.AddInt32(&announces, -1)
		}
	}
	// Create a valid chain and an infinite junk chain
	targetBlocks := hashLimit + 2*maxQueueDist
	hashes, blocks := makeChain(targetBlocks, 0, genesis)
	validHeaderFetcher := tester.makeHeaderFetcher("valid", blocks, -gatherSlack)
	validBodyFetcher := tester.makeBodyFetcher("valid", blocks, 0)

	attack, _ := makeChain(targetBlocks, 0, unknownBlock)
	attackerHeaderFetcher := tester.makeHeaderFetcher("attacker", nil, -gatherSlack)
	attackerBodyFetcher := tester.makeBodyFetcher("attacker", nil, 0)

	// Feed the tester a huge hashset from the attacker, and a limited from the valid peer
	for i := 0; i < len(attack); i++ {
		if i < maxQueueDist {
			tester.fetcher.Notify("valid", hashes[len(hashes)-2-i], uint64(i+1), time.Now(), validHeaderFetcher, validBodyFetcher)
		}
		tester.fetcher.Notify("attacker", attack[i], 1 /* don't distance drop */, time.Now(), attackerHeaderFetcher, attackerBodyFetcher)
	}
	if count := atomic.LoadInt32(&announces); count != hashLimit+maxQueueDist {
		t.Fatalf("queued announce count mismatch: have %d, want %d", count, hashLimit+maxQueueDist)
	}
	// Wait for fetches to complete
	budget.verifyImportCount(t, imported, maxQueueDist)

	// Feed the remaining valid hashes to ensure DOS protection state remains clean
	for i := len(hashes) - maxQueueDist - 2; i >= 0; i-- {
		tester.fetcher.Notify("valid", hashes[i], uint64(len(hashes)-i-1), time.Now().Add(-arriveTimeout), validHeaderFetcher, validBodyFetcher)
		budget.verifyImportEvent(t, imported, true)
	}
	verifyImportDone(t, imported)
}

// Tests that blocks sent to the fetcher (either through propagation or via hash
// announces and retrievals) don't pile up indefinitely, exhausting available
// system memory.
func TestBlockMemoryExhaustionAttack(t *testing.T) {
	// Create a tester with instrumented import hooks
	tester := newTester(t)

	imported := make(chan *types.Block)
	budget := tester.watchImports(imported)
	// Create a valid chain and a batch of dangling (but in range) blocks
	targetBlocks := hashLimit + 2*maxQueueDist
	hashes, blocks := makeChain(targetBlocks, 0, genesis)
	attack := make(map[common.Hash]*types.Block)
	for i := byte(0); len(attack) < blockLimit+2*maxQueueDist; i++ {
		hashes, blocks := makeChain(maxQueueDist-1, i, unknownBlock)
		for _, hash := range hashes[:maxQueueDist-2] {
			attack[hash] = blocks[hash]
		}
	}
	// Try to feed all the attacker blocks make sure only a limited batch is accepted
	for _, block := range attack {
		tester.fetcher.Enqueue("attacker", block)
	}
	waitEnqueued(t, &budget.enqueued, blockLimit)
	// Queue up a batch of valid blocks, and check that a new peer is allowed to do so
	for i := 0; i < maxQueueDist-1; i++ {
		tester.fetcher.Enqueue("valid", blocks[hashes[len(hashes)-3-i]])
	}
	waitEnqueued(t, &budget.enqueued, blockLimit+maxQueueDist-1)
	// Insert the missing piece (and sanity check the import)
	tester.fetcher.Enqueue("valid", blocks[hashes[len(hashes)-2]])
	budget.verifyImportCount(t, imported, maxQueueDist)

	// Insert the remaining blocks in chunks to ensure clean DOS protection
	// Rotate the peer because blockLimit is released by the fetcher's done
	// event, which trails the import, so a single peer would exhaust the cap.
	// Size the rotation from the allowance: even if every release stayed queued
	// behind the imports, a peer is credited at most once per delivery, so
	// remaining/blockLimit+1 peers keep every one of them below the cap.
	remaining := len(hashes) - 1 - maxQueueDist
	peers := remaining/blockLimit + 1
	for i := maxQueueDist; i < len(hashes)-1; i++ {
		peer := fmt.Sprintf("valid-%d", (i-maxQueueDist)%peers)
		tester.fetcher.Enqueue(peer, blocks[hashes[len(hashes)-2-i]])
		budget.verifyImportEvent(t, imported, true)
	}
	verifyImportDone(t, imported)
}

// Tests that a peer's delivered-block allowance is released as its blocks are
// imported, so a peer that keeps delivering over time is not capped forever.
func TestBlockDeliveryAllowanceRelease(t *testing.T) {
	tester := newTester(t)

	imported := make(chan *types.Block)
	budget := tester.watchImports(imported)
	released := make(chan common.Hash, 1)
	budget.watchReleases(tester.fetcher, released)

	// Deliver more blocks than the allowance through a single peer, but only
	// after the previous block's allowance is released.
	hashes, blocks := makeChain(blockLimit+2, 0, genesis)
	for i := len(hashes) - 2; i >= 0; i-- {
		tester.fetcher.Enqueue("valid", blocks[hashes[i]])
		budget.verifyImportEvent(t, imported, true)
		budget.waitRelease(t, released, hashes[i], fmt.Sprintf("block %d", len(hashes)-1-i))
	}
	verifyImportDone(t, imported)
}

// Tests that a block that leaves the queue without being imported still releases
// its peer's allowance, so a peer cannot fill its quota with blocks that never
// import.
func TestBlockDeliveryAllowanceReleaseStale(t *testing.T) {
	tester := newTester(t)

	imported := make(chan *types.Block)
	budget := tester.watchImports(imported)
	released := make(chan common.Hash, 1)
	budget.watchReleases(tester.fetcher, released)

	// Import a prefix of the chain so a block can be delivered while it is still
	// too high to import; it stays queued instead of producing an import event.
	hashes, blocks := makeChain(blockLimit+2, 0, genesis)
	const head, stale = 10, 41
	for n := 1; n <= head; n++ {
		hash := hashes[len(hashes)-1-n]
		tester.fetcher.Enqueue("valid", blocks[hash])
		budget.verifyImportEvent(t, imported, true)
		budget.waitRelease(t, released, hash, fmt.Sprintf("block %d", n))
	}
	staleHash := hashes[len(hashes)-1-stale]
	tester.fetcher.Enqueue("valid", blocks[staleHash])
	// The loop reads the chain height inside enqueue, so wait until the block is
	// actually queued: jumping the head first would make it too far behind.
	waitEnqueued(t, &budget.enqueued, 1)

	// Jump the head past the queued block in one locked batch, so the fetcher
	// cannot import it on the way; stale+maxUncleDist < head makes it stale.
	batch := make(types.Blocks, 0, stale+maxUncleDist+1-head)
	for n := head + 1; n <= stale+maxUncleDist+1; n++ {
		batch = append(batch, blocks[hashes[len(hashes)-1-n]])
	}
	if _, err := tester.insertChain(batch); err != nil {
		t.Fatalf("chain insert failed: %v", err)
	}
	// A queued block never wakes the loop, so deliver one that is still too high
	// to import: the drain pops the stale block first and forgets it.
	wake := stale + maxUncleDist + 3
	tester.fetcher.Enqueue("valid", blocks[hashes[len(hashes)-1-wake]])

	// The release must come from the pop path (block_fetcher.go:424), not from a
	// done event: the stale block was never imported.
	budget.waitRelease(t, released, staleHash, "stale block")
	verifyImportDone(t, imported)
}

func TestUnimportedBlockSkipsConsensusHandling(t *testing.T) {
	block := newParkedTestBlock(0x01)

	tester := newTester(t)
	testSkipConsensusHandlingForUnimportedBlock(t, tester, block)

	tester = newTester(t)
	testConsensusHandlingForImportedBlock(t, tester, block)
}

// testSkipConsensusHandlingForUnimportedBlock asserts that neither hook runs for an unimported block.
func testSkipConsensusHandlingForUnimportedBlock(t *testing.T, tester *fetcherTester, block *types.Block) {
	stop := tester.fetcher.Stop
	defer stop()

	imported := make(chan *types.Block, 1)
	tester.fetcher.insertBlock = func(block *types.Block) error {
		imported <- block
		return nil
	}
	signed := hookSigning(tester.fetcher)
	proposed := make(chan *types.Header, 1)
	tester.fetcher.handleProposedBlock = func(header *types.Header) error {
		proposed <- header
		return nil
	}
	tester.fetcher.Enqueue("test", block)

	select {
	case <-imported:
	case <-time.After(5 * time.Second):
		t.Fatalf("import of the unimported block never finished")
	}
	// Stop the fetcher: the waiter exits with it, so no signature can run.
	stop()
	select {
	case b := <-signed:
		t.Fatalf("sign hook ran for unimported block %v", b.Hash())
	case <-time.After(100 * time.Millisecond):
	}
	select {
	case header := <-proposed:
		t.Fatalf("consensus handler ran for unimported block %v", header.Hash())
	case <-time.After(100 * time.Millisecond):
	}
}

// testConsensusHandlingForImportedBlock asserts both hooks run for an imported block.
func testConsensusHandlingForImportedBlock(t *testing.T, tester *fetcherTester, block *types.Block) {
	signed := hookSigning(tester.fetcher)
	proposed := make(chan *types.Header, 1)
	tester.fetcher.handleProposedBlock = func(header *types.Header) error {
		proposed <- header
		return nil
	}
	tester.fetcher.Enqueue("test", block)

	select {
	case b := <-signed:
		if b.Hash() != block.Hash() {
			t.Fatalf("sign hook ran for block %v, want %v", b.Hash(), block.Hash())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("sign hook never ran for the imported block")
	}
	select {
	case header := <-proposed:
		if header.Hash() != block.Hash() {
			t.Fatalf("consensus handler ran for block %v, want %v", header.Hash(), block.Hash())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("consensus handler never ran for the imported block")
	}
}

func TestM2BlockSignatureUsesOnchainHash(t *testing.T) {
	original := types.NewBlockWithHeader(&types.Header{
		ParentHash: genesis.Hash(),
		Number:     common.Big1,
		Difficulty: common.Big1,
		GasLimit:   params.GenesisGasLimit,
		Extra:      []byte{0x31},
	}).WithBody(types.Body{})
	m2 := types.NewBlockWithHeader(&types.Header{
		ParentHash: genesis.Hash(),
		Number:     common.Big1,
		Difficulty: common.Big1,
		GasLimit:   params.GenesisGasLimit,
		Extra:      []byte{0x31, 0x2d},
	}).WithBody(types.Body{})
	if original.Hash() == m2.Hash() {
		t.Fatalf("the M2 rewrite must change the block hash")
	}
	wireM2 := func(tester *fetcherTester) {
		tester.fetcher.verifyHeader = func(header *types.Header) error {
			if header.Hash() == original.Hash() {
				return consensus.ErrNoValidatorSignature
			}
			return nil
		}
		tester.fetcher.appendM2HeaderHook = func(*types.Block) (*types.Block, bool, error) {
			return m2, true, nil
		}
	}
	watchRelay := func(tester *fetcherTester) chan *types.Block {
		relayed := make(chan *types.Block, 1)
		tester.fetcher.broadcastBlock = func(block *types.Block, propagate bool) {
			if propagate {
				select {
				case relayed <- block:
				default:
				}
			}
		}
		return relayed
	}

	t.Run("not stored", func(t *testing.T) {
		tester := newTester(t)
		wireM2(tester)

		imported := make(chan *types.Block, 1)
		tester.fetcher.insertBlock = func(block *types.Block) error {
			imported <- block
			return nil // another importer stores it later, nothing stored here
		}
		var signs int32
		signed := make(chan *types.Block, 1)
		tester.fetcher.signHook = func(block *types.Block) error {
			atomic.AddInt32(&signs, 1)
			select {
			case signed <- block:
			default:
			}
			return nil
		}
		relayed := watchRelay(tester)
		tester.fetcher.Enqueue("test", original)

		select {
		case block := <-imported:
			if block.Hash() != m2.Hash() {
				t.Fatalf("import saw block %v, want the M2 rewrite %v", block.Hash(), m2.Hash())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("import of the M2 block never ran")
		}
		select {
		case block := <-relayed:
			if block.Hash() != m2.Hash() {
				t.Fatalf("relay carried block %v, want the M2 rewrite %v", block.Hash(), m2.Hash())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("M2 block was never relayed")
		}
		// The relay now fires before the park decision, so the entry may still be
		// on its way when the broadcast arrives.
		waitParkedCount(t, tester.fetcher, 1)
		tester.fetcher.parkedMu.Lock()
		_, parked := tester.fetcher.parked[m2.Hash()]
		_, parkedByDelivery := tester.fetcher.parked[original.Hash()]
		tester.fetcher.parkedMu.Unlock()
		if !parked {
			t.Fatalf("M2 block is not parked under its on-chain hash")
		}
		if parkedByDelivery {
			t.Fatalf("M2 block is parked under its delivery hash")
		}
		if n := atomic.LoadInt32(&signs); n != 0 {
			t.Fatalf("sign hook ran %d times before the block was stored", n)
		}

		tester.insertChain(types.Blocks{m2})
		select {
		case block := <-signed:
			if block.Hash() != m2.Hash() {
				t.Fatalf("sign hook ran for block %v, want the M2 rewrite %v", block.Hash(), m2.Hash())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("parked M2 block was never signed after it was stored")
		}
		waitParkedCount(t, tester.fetcher, 0)
		if n := atomic.LoadInt32(&signs); n != 1 {
			t.Fatalf("sign hook ran %d times, want 1", n)
		}
	})

	t.Run("stored", func(t *testing.T) {
		tester := newTester(t)
		wireM2(tester)

		tester.fetcher.insertBlock = func(block *types.Block) error {
			if _, err := tester.insertChain(types.Blocks{block}); err != nil {
				return err
			}
			return nil
		}
		var signs int32
		signed := make(chan *types.Block, 1)
		tester.fetcher.signHook = func(block *types.Block) error {
			atomic.AddInt32(&signs, 1)
			select {
			case signed <- block:
			default:
			}
			return nil
		}
		relayed := watchRelay(tester)
		tester.fetcher.Enqueue("test", original)

		// A signature present when the relay arrives proves the immediate path ran.
		select {
		case block := <-relayed:
			if block.Hash() != m2.Hash() {
				t.Fatalf("relay carried block %v, want the M2 rewrite %v", block.Hash(), m2.Hash())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("M2 block was never relayed")
		}
		select {
		case block := <-signed:
			if block.Hash() != m2.Hash() {
				t.Fatalf("sign hook ran for block %v, want the M2 rewrite %v", block.Hash(), m2.Hash())
			}
		default:
			t.Fatalf("stored M2 block was not signed at delivery, only a later parked scan could sign it")
		}
		if n := atomic.LoadInt32(&signs); n != 1 {
			t.Fatalf("sign hook ran %d times, want 1", n)
		}
		if n := parkedCount(tester.fetcher); n != 0 {
			t.Fatalf("parked count = %d for a stored M2 block, want 0", n)
		}
	})
}

func TestParkedBlockSignsAfterFutureImport(t *testing.T) {
	block := newParkedTestBlock(0x01)

	tester := newTester(t)

	imported := make(chan *types.Block, 1)
	tester.fetcher.insertBlock = func(block *types.Block) error {
		imported <- block
		return nil // block parked, nothing stored
	}
	signed := hookSigning(tester.fetcher)
	proposed := make(chan *types.Header, 1)
	tester.fetcher.handleProposedBlock = func(header *types.Header) error {
		proposed <- header
		return nil
	}
	// Only the park path's relay carries propagate=false.
	relayed := make(chan *types.Block, 1)
	tester.fetcher.broadcastBlock = func(block *types.Block, propagate bool) {
		if !propagate {
			relayed <- block
		}
	}
	tester.fetcher.Enqueue("test", block)

	select {
	case <-imported:
	case <-time.After(5 * time.Second):
		t.Fatalf("import of the parked block never finished")
	}
	select {
	case b := <-signed:
		t.Fatalf("sign hook ran before the block was imported: %v", b.Hash())
	case <-time.After(100 * time.Millisecond):
	}
	select {
	case b := <-relayed:
		if b.Hash() != block.Hash() {
			t.Fatalf("relay ran for block %v, want %v", b.Hash(), block.Hash())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("parked block was never relayed")
	}

	tester.insertChain(types.Blocks{block})

	select {
	case b := <-signed:
		if b.Hash() != block.Hash() {
			t.Fatalf("sign hook ran for block %v, want %v", b.Hash(), block.Hash())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("sign hook never ran for the imported parked block")
	}
	select {
	case header := <-proposed:
		t.Fatalf("consensus handler ran for parked block %v", header.Hash())
	case <-time.After(100 * time.Millisecond):
	}
}

func parkedCount(f *BlockFetcher) int {
	f.parkedMu.Lock()
	defer f.parkedMu.Unlock()
	return len(f.parked)
}

func parkedStoredCount(f *BlockFetcher) int {
	f.parkedMu.Lock()
	defer f.parkedMu.Unlock()
	return f.parkedStoredLocked()
}

func signingCount(f *BlockFetcher) int {
	f.parkedMu.Lock()
	defer f.parkedMu.Unlock()
	return len(f.signing)
}

func pendingCount(f *BlockFetcher) int {
	f.parkedMu.Lock()
	defer f.parkedMu.Unlock()
	return len(f.pending)
}

func waitSigningCount(t *testing.T, f *BlockFetcher, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if n := signingCount(f); n == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("in-flight signature count = %d, want %d", signingCount(f), want)
		}
		time.Sleep(time.Millisecond)
	}
}

// waitParkedCount waits for the parked set to reach want; the waiter may own an entry meanwhile.
func waitParkedCount(t *testing.T, f *BlockFetcher, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if n := parkedCount(f); n == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("parked count = %d, want %d", parkedCount(f), want)
		}
		time.Sleep(time.Millisecond)
	}
}

// watchParkStaysEmpty samples the parked set across a window: the delivery
// goroutine reaches its park decision after the relay, so a single sample taken
// at a fixed delay can miss a regression.
func watchParkStaysEmpty(t *testing.T, f *BlockFetcher, window time.Duration) {
	t.Helper()
	for deadline := time.Now().Add(window); time.Now().Before(deadline); {
		if n := parkedCount(f); n != 0 {
			t.Fatalf("parked %d signatures, want 0", n)
		}
		if waiterRunning(f) {
			t.Fatalf("a parked waiter started, want none")
		}
		time.Sleep(time.Millisecond)
	}
}

func waiterRunning(f *BlockFetcher) bool {
	f.parkedMu.Lock()
	defer f.parkedMu.Unlock()
	return f.parkedWaiter
}

func parkedDeadline(f *BlockFetcher, hash common.Hash) time.Time {
	f.parkedMu.Lock()
	defer f.parkedMu.Unlock()
	if parked := f.parked[hash]; parked != nil {
		return parked.deadline
	}
	return time.Time{}
}

func newParkedTestBlock(extra byte) *types.Block {
	return types.NewBlockWithHeader(&types.Header{
		ParentHash: genesis.Hash(),
		Number:     common.Big1,
		Difficulty: common.Big1,
		GasLimit:   params.GenesisGasLimit,
		Extra:      []byte{extra},
	}).WithBody(types.Body{})
}

// hookSigning reports signatures on a buffered channel without blocking.
func hookSigning(f *BlockFetcher) chan *types.Block {
	signed := make(chan *types.Block, 1)
	f.signHook = func(b *types.Block) error {
		select {
		case signed <- b:
		default:
		}
		return nil
	}
	return signed
}

// parkTestEntry installs a parked entry directly, so no waiter competes.
func parkTestEntry(t *testing.T, f *BlockFetcher, block *types.Block, deadline time.Time, claimed bool) {
	t.Helper()

	stored := f.getBlock(block.Hash()) != nil
	f.parkedMu.Lock()
	defer f.parkedMu.Unlock()
	f.parked[block.Hash()] = &parkedBlock{block: block, deadline: deadline, claimed: claimed, stored: stored}
}

func adoptCanonical(t *testing.T, tester *fetcherTester, block *types.Block) {
	t.Helper()

	tester.lock.Lock()
	defer tester.lock.Unlock()
	tester.hashes = append(tester.hashes, block.Hash())
}

// reorgAfterCollect makes the first canonicalHash call pass and later ones fail.
func reorgAfterCollect(t *testing.T, tester *fetcherTester, block *types.Block) {
	t.Helper()

	tester.lock.Lock()
	for i, hash := range tester.hashes {
		if hash == block.Hash() {
			tester.hashes = append(tester.hashes[:i], tester.hashes[i+1:]...)
			break
		}
	}
	tester.lock.Unlock()

	var calls int32
	tester.fetcher.canonicalHash = func(number uint64) common.Hash {
		if atomic.AddInt32(&calls, 1) == 1 {
			return block.Hash()
		}
		return tester.canonicalHash(number)
	}
}

// stopAndDrainWaiter stops the fetcher and waits until no signature can run.
func stopAndDrainWaiter(t *testing.T, f *BlockFetcher) {
	t.Helper()

	f.Stop()
	deadline := time.Now().Add(2 * time.Second)
	for {
		f.parkedMu.Lock()
		drained := !f.parkedWaiter && len(f.signing) == 0
		f.parkedMu.Unlock()
		if drained {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("parked waiter or its in-flight signature did not stop after the fetcher was stopped")
		}
		time.Sleep(time.Millisecond)
	}
}

// logCapture keeps the records the fetcher emits while it is the default handler.
// The default logger is process wide and its handler is asked for every level, so
// any goroutine can reach it: guard the slice, and only accept the levels the
// tests assert on.
type logCapture struct {
	mu      sync.Mutex
	records []slog.Record
}

func (c *logCapture) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelDebug
}

func (c *logCapture) Handle(_ context.Context, record slog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.records = append(c.records, record.Clone())
	return nil
}

func (c *logCapture) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *logCapture) WithGroup(string) slog.Handler      { return c }

// snapshot copies the records, safe to read while other goroutines log.
func (c *logCapture) snapshot() []slog.Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]slog.Record(nil), c.records...)
}

func TestParkedSignatureSkippedWhileSyncing(t *testing.T) {
	block := newParkedTestBlock(0x01)

	tester := newTester(t)
	tester.syncing.Store(true)

	tester.fetcher.insertBlock = func(*types.Block) error {
		return nil // discarded while syncing, nothing stored
	}
	signed := hookSigning(tester.fetcher)
	relayed := make(chan *types.Block, 1)
	tester.fetcher.broadcastBlock = func(block *types.Block, propagate bool) {
		if !propagate {
			relayed <- block
		}
	}
	tester.fetcher.Enqueue("test", block)

	select {
	case <-relayed:
	case <-time.After(5 * time.Second):
		t.Fatalf("discarded block was never relayed")
	}
	// The relay fires before the park decision, so watch the set instead of
	// sampling it once: a parked entry would keep either the set or a waiter alive.
	watchParkStaysEmpty(t, tester.fetcher, 200*time.Millisecond)
	select {
	case b := <-signed:
		t.Fatalf("sign hook ran for a block discarded while syncing: %v", b.Hash())
	case <-time.After(100 * time.Millisecond):
	}
}

func TestStoredBlockSignatureRespectsSnapSync(t *testing.T) {
	for _, tt := range []struct {
		name    string
		syncing bool
		want    int32
	}{
		{"syncing", true, 0},
		{"synced", false, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			block := newParkedTestBlock(0x19)

			tester := newTester(t)
			tester.syncing.Store(tt.syncing)

			tester.fetcher.insertBlock = func(b *types.Block) error {
				_, err := tester.insertChain(types.Blocks{b})
				return err
			}
			var signs int32
			signed := make(chan *types.Block, 1)
			tester.fetcher.signHook = func(b *types.Block) error {
				atomic.AddInt32(&signs, 1)
				select {
				case signed <- b:
				default:
				}
				return nil
			}
			proposed := make(chan struct{}, 1)
			tester.fetcher.handleProposedBlock = func(*types.Header) error {
				proposed <- struct{}{}
				return nil
			}
			tester.fetcher.Enqueue("test", block)

			select {
			case <-proposed:
			case <-time.After(5 * time.Second):
				t.Fatalf("delivery never finished")
			}
			if n := atomic.LoadInt32(&signs); n != tt.want {
				t.Fatalf("sign hook ran %d times while syncing=%v, want %d", n, tt.syncing, tt.want)
			}
			if tt.want == 0 {
				select {
				case b := <-signed:
					t.Fatalf("sign hook ran for block %v while syncing", b.Hash())
				default:
				}
				return
			}
			select {
			case b := <-signed:
				if b.Hash() != block.Hash() {
					t.Fatalf("sign hook ran for block %v, want %v", b.Hash(), block.Hash())
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("sign hook never ran after sync")
			}
		})
	}
}

func TestParkedSignatureWithoutSignHook(t *testing.T) {
	block := newParkedTestBlock(0x01)

	tester := newTester(t)

	tester.fetcher.insertBlock = func(*types.Block) error {
		return nil // never stored
	}
	broadcast := make(chan *types.Block, 1)
	tester.fetcher.broadcastBlock = func(block *types.Block, propagate bool) {
		if !propagate {
			broadcast <- block
		}
	}
	tester.fetcher.Enqueue("test", block)

	select {
	case <-broadcast:
	case <-time.After(5 * time.Second):
		t.Fatalf("never-stored block was never broadcast")
	}
	// The relay fires before the park decision, so watch the set instead of
	// sampling it once: a parked entry would keep either the set or a waiter alive.
	watchParkStaysEmpty(t, tester.fetcher, 200*time.Millisecond)
}

func TestParkedSignatureSkippedWhenNotASigner(t *testing.T) {
	block := newParkedTestBlock(0x2a)

	// A live gate: parking reads it per call instead of caching the first answer.
	var allow atomic.Bool
	tester := newTesterWithGate(t, func() bool { return allow.Load() })

	signed := hookSigning(tester.fetcher)

	tester.fetcher.parkForSignature(block)
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked %d entries on a node that cannot sign, want 0", n)
	}
	if n := signingCount(tester.fetcher); n != 0 {
		t.Fatalf("in-flight signature count = %d after a non-signer park, want 0", n)
	}
	select {
	case b := <-signed:
		t.Fatalf("sign hook ran for a block a non-signer parked: %v", b.Hash())
	case <-time.After(100 * time.Millisecond):
	}

	allow.Store(true)
	tester.fetcher.parkForSignature(block)
	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("parked count = %d after the node became a signer, want 1", n)
	}
}

// TestParkedSignatureRelayDoesNotWaitForParking pins the order of the delivery
// path: the block leaves before the signature is booked, so a scan holding
// parkedMu cannot delay propagation.
func TestParkedSignatureRelayDoesNotWaitForParking(t *testing.T) {
	block := newParkedTestBlock(0x2d)

	tester := newTester(t)

	tester.fetcher.insertBlock = func(*types.Block) error {
		return nil // never stored: the delivery path takes the park branch
	}
	tester.fetcher.signHook = func(*types.Block) error { return nil }
	broadcast := make(chan *types.Block, 1)
	tester.fetcher.broadcastBlock = func(block *types.Block, propagate bool) {
		if !propagate {
			broadcast <- block
		}
	}

	// Hold the park lock across the whole delivery: with the relay first the block
	// still leaves, while the old order would block here and never broadcast.
	tester.fetcher.parkedMu.Lock()
	tester.fetcher.Enqueue("test", block)
	select {
	case <-broadcast:
	case <-time.After(5 * time.Second):
		tester.fetcher.parkedMu.Unlock()
		t.Fatalf("block was not relayed while the park lock was held")
	}
	if n := len(tester.fetcher.parked); n != 0 {
		tester.fetcher.parkedMu.Unlock()
		t.Fatalf("parked %d entries while its lock was held, want 0", n)
	}
	tester.fetcher.parkedMu.Unlock()

	waitParkedCount(t, tester.fetcher, 1)
}

func TestParkedSignatureTimeoutDropsBlock(t *testing.T) {
	block := newParkedTestBlock(0x01)

	tester := newTester(t)
	tester.fetcher.parkedTimeout = 200 * time.Millisecond

	tester.fetcher.insertBlock = func(*types.Block) error {
		return nil // never stored
	}
	deadlineMeter := blockParkedDeadlineMeter.Snapshot().Count()
	signed := hookSigning(tester.fetcher)
	broadcast := make(chan *types.Block, 1)
	tester.fetcher.broadcastBlock = func(block *types.Block, propagate bool) {
		if !propagate {
			broadcast <- block
		}
	}
	tester.fetcher.Enqueue("test", block)

	select {
	case <-broadcast:
	case <-time.After(5 * time.Second):
		t.Fatalf("never-stored block was never broadcast")
	}
	waitParkedCount(t, tester.fetcher, 1)
	deadline := time.After(3 * time.Second)
	for parkedCount(tester.fetcher) != 0 {
		select {
		case <-deadline:
			t.Fatalf("parked block was never dropped after its timeout")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if n := blockParkedDeadlineMeter.Snapshot().Count() - deadlineMeter; n != 1 {
		t.Fatalf("deadline meter moved by %d, want 1", n)
	}
	select {
	case b := <-signed:
		t.Fatalf("sign hook ran for a never-imported block: %v", b.Hash())
	case <-time.After(100 * time.Millisecond):
	}
}

func TestParkedSignatureTimeoutDropsStoredButNeverSignable(t *testing.T) {
	block := newParkedTestBlock(0x03)

	tester := newTester(t)
	tester.fetcher.parkedTimeout = 200 * time.Millisecond

	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.lock.Unlock()

	deadlineMeter := blockParkedDeadlineMeter.Snapshot().Count()
	signed := hookSigning(tester.fetcher)
	tester.fetcher.parkForSignature(block)
	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("parked count = %d, want 1 for the stored-but-not-canonical block", n)
	}
	deadline := time.After(3 * time.Second)
	for parkedCount(tester.fetcher) != 0 {
		select {
		case <-deadline:
			t.Fatalf("parked block was never dropped after its timeout")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if n := blockParkedDeadlineMeter.Snapshot().Count() - deadlineMeter; n != 1 {
		t.Fatalf("deadline meter moved by %d, want 1", n)
	}
	select {
	case b := <-signed:
		t.Fatalf("sign hook ran for a stored-but-never-signable block: %v", b.Hash())
	case <-time.After(100 * time.Millisecond):
	}
}

func TestParkedSignatureDeadlineDropIsLogged(t *testing.T) {
	const (
		storedMessage     = "Parked block was stored but never became signable, dropping its signature"
		unimportedMessage = "Block was not imported in time, dropping its signature"
	)

	tests := []struct {
		name        string
		stored      bool // flag as the scan last refreshed it
		onDisk      bool
		wantLevel   slog.Level
		wantStored  bool
		wantMessage string
	}{
		{"stored but never signable", true, true, slog.LevelDebug, true, storedMessage},
		{"never imported", false, false, slog.LevelWarn, false, unimportedMessage},
		{"landed after the last refresh", false, true, slog.LevelDebug, true, storedMessage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			block := newParkedTestBlock(0x2c)

			tester := newTester(t)
			tester.fetcher.signHook = func(*types.Block) error { return nil }
			if tt.onDisk {
				tester.lock.Lock()
				tester.blocks[block.Hash()] = block
				tester.lock.Unlock()
			}
			tester.fetcher.parkedMu.Lock()
			tester.fetcher.parked[block.Hash()] = &parkedBlock{block: block, deadline: time.Now().Add(-time.Second), stored: tt.stored}
			tester.fetcher.parkedMu.Unlock()

			capture := &logCapture{}
			prevLog := log.Root()
			log.SetDefault(log.NewLogger(capture))
			defer log.SetDefault(prevLog)

			tester.fetcher.scanParkedSignatures()

			for _, record := range capture.snapshot() {
				if record.Message != tt.wantMessage {
					continue
				}
				if record.Level != tt.wantLevel {
					t.Fatalf("deadline drop logged at %s, want %s", record.Level, tt.wantLevel)
				}
				var stored bool
				record.Attrs(func(attr slog.Attr) bool {
					if attr.Key == "stored" && attr.Value.Kind() == slog.KindBool {
						stored = attr.Value.Bool()
					}
					return true
				})
				if stored != tt.wantStored {
					t.Fatalf("deadline drop logged stored=%v, want %v", stored, tt.wantStored)
				}
				return
			}
			t.Fatalf("deadline drop was not logged")
		})
	}
}

func TestParkedSignatureExpiredBeforeReadyIsDropped(t *testing.T) {
	block := types.NewBlockWithHeader(&types.Header{
		ParentHash: genesis.Hash(),
		Number:     common.Big1,
		Difficulty: common.Big1,
		GasLimit:   params.GenesisGasLimit,
		Extra:      []byte{0x16},
	}).WithBody(types.Body{})

	tester := newTester(t)

	if _, err := tester.insertChain(types.Blocks{block}); err != nil {
		t.Fatalf("failed to store the parked block: %v", err)
	}
	tester.fetcher.parkedMu.Lock()
	tester.fetcher.parked[block.Hash()] = &parkedBlock{block: block, deadline: time.Now().Add(-time.Second), stored: true}
	tester.fetcher.parkedMu.Unlock()

	var signs int32
	tester.fetcher.signHook = func(*types.Block) error {
		atomic.AddInt32(&signs, 1)
		return nil
	}
	tester.fetcher.scanParkedSignatures()

	if n := atomic.LoadInt32(&signs); n != 0 {
		t.Fatalf("sign hook ran %d times for an entry past its deadline, want 0", n)
	}
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked count = %d after the deadline, want 0", n)
	}
}

func TestParkedSignatureDroppedWhenStale(t *testing.T) {
	hashes, blocks := makeChain(maxUncleDist+5, 0, genesis)

	tester := newTester(t)

	signed := hookSigning(tester.fetcher)
	for i := len(hashes) - 2; i >= 0; i-- {
		if _, err := tester.insertChain(types.Blocks{blocks[hashes[i]]}); err != nil {
			t.Fatalf("failed to advance the chain: %v", err)
		}
	}
	stale := newParkedTestBlock(0x01)

	tester.fetcher.parkForSignature(stale)
	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("parked count = %d, want 1", n)
	}
	tester.fetcher.scanParkedSignatures()
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("stale parked block was not dropped")
	}
	select {
	case b := <-signed:
		t.Fatalf("sign hook ran for a stale block: %v", b.Hash())
	case <-time.After(100 * time.Millisecond):
	}
}

func TestParkedSignatureStaleBoundary(t *testing.T) {
	const headNumber = maxUncleDist + 4
	hashes, blocks := makeChain(headNumber, 0, genesis)

	tester := newTester(t)
	for i := len(hashes) - 2; i >= 0; i-- {
		if _, err := tester.insertChain(types.Blocks{blocks[hashes[i]]}); err != nil {
			t.Fatalf("failed to advance the chain: %v", err)
		}
	}

	for _, tt := range []struct {
		name   string
		number uint64
		parked bool
	}{
		{"at the bound", headNumber - maxUncleDist, true},
		{"one below the bound", headNumber - maxUncleDist - 1, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			block := types.NewBlockWithHeader(&types.Header{
				ParentHash: hashes[tt.number-1],
				Number:     new(big.Int).SetUint64(tt.number),
				Difficulty: common.Big1,
				GasLimit:   params.GenesisGasLimit,
				Extra:      []byte{0x21},
			}).WithBody(types.Body{})
			parkTestEntry(t, tester.fetcher, block, time.Now().Add(time.Minute), false)
			tester.fetcher.scanParkedSignatures()

			tester.fetcher.parkedMu.Lock()
			_, ok := tester.fetcher.parked[block.Hash()]
			tester.fetcher.parkedMu.Unlock()
			if ok != tt.parked {
				t.Fatalf("parked = %v after the scan at distance %d, want %v", ok, headNumber-tt.number, tt.parked)
			}
		})
	}
}

func TestParkedSignatureWaitsForCanonical(t *testing.T) {
	block := newParkedTestBlock(0x03)

	tester := newTester(t)

	signed := hookSigning(tester.fetcher)
	tester.fetcher.parkForSignature(block)
	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("parked count = %d, want 1", n)
	}
	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.lock.Unlock()

	tester.fetcher.scanParkedSignatures()
	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("stored-but-not-canonical block must stay parked, parked count = %d", n)
	}
	select {
	case b := <-signed:
		t.Fatalf("sign hook ran for a stored non-canonical block: %v", b.Hash())
	case <-time.After(100 * time.Millisecond):
	}

	// Wait for the entry to be removed: the hook sends before resolveParked.
	tester.insertChain(types.Blocks{block})
	tester.fetcher.scanParkedSignatures()
	waitParkedCount(t, tester.fetcher, 0)
	select {
	case b := <-signed:
		if b.Hash() != block.Hash() {
			t.Fatalf("sign hook ran for %v, want %v", b.Hash(), block.Hash())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("sign hook never ran for the now-canonical block")
	}
}

func TestParkedSignatureWaiterStopsWhenEmpty(t *testing.T) {
	block := newParkedTestBlock(0x01)

	tester := newTester(t)
	tester.fetcher.parkedTimeout = 50 * time.Millisecond
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	if waiterRunning(tester.fetcher) {
		t.Fatalf("waiter is running before any block is parked")
	}
	tester.fetcher.parkForSignature(block)
	if !waiterRunning(tester.fetcher) {
		t.Fatalf("the first park did not start the waiter")
	}
	deadline := time.Now().Add(2 * time.Second)
	for parkedCount(tester.fetcher) != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked block was never dropped")
	}
	deadline = time.Now().Add(2 * time.Second)
	for waiterRunning(tester.fetcher) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if waiterRunning(tester.fetcher) {
		t.Fatalf("waiter did not stop after the parked set drained")
	}
}

func TestParkedSignatureLimit(t *testing.T) {
	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	full := blockParkedFullMeter.Snapshot().Count()
	for i := 0; i < maxParkedSignatures+8; i++ {
		tester.fetcher.parkForSignature(newParkedTestBlock(byte(i)))
	}
	if n := parkedCount(tester.fetcher); n != maxParkedSignatures {
		t.Fatalf("parked count = %d, want %d", n, maxParkedSignatures)
	}
	if n := blockParkedFullMeter.Snapshot().Count() - full; n != 8 {
		t.Fatalf("full meter moved by %d, want 8 for the overflow", n)
	}
}

func TestParkedSignatureStoredBudgetReservesSlots(t *testing.T) {
	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	full := blockParkedFullMeter.Snapshot().Count()

	// One stored block must fit: a zero budget would refuse every side block.
	tester.fetcher.parkForSignatureStored(newParkedTestBlock(0x01), true)
	if n := parkedStoredCount(tester.fetcher); n != 1 {
		t.Fatalf("stored entries = %d after parking one stored block, want 1", n)
	}
	for i := 2; i <= maxParkedStored; i++ {
		tester.fetcher.parkForSignatureStored(newParkedTestBlock(byte(i)), true)
	}
	if n := parkedStoredCount(tester.fetcher); n != maxParkedStored {
		t.Fatalf("stored entries = %d after filling the stored budget, want %d", n, maxParkedStored)
	}

	// The reserve is the point of the split: an unimported block still gets a slot.
	tester.fetcher.parkForSignatureStored(newParkedTestBlock(0xf0), false)
	if n := parkedCount(tester.fetcher); n != maxParkedStored+1 {
		t.Fatalf("parked count = %d after parking an unimported block, want %d", n, maxParkedStored+1)
	}
	if n := blockParkedFullMeter.Snapshot().Count() - full; n != 0 {
		t.Fatalf("full meter moved by %d while the stored budget had room, want 0", n)
	}

	// The set holds maxParkedStored+1 entries here, so the total gate cannot be
	// what refuses this one: only the stored sub-budget can.
	tester.fetcher.parkForSignatureStored(newParkedTestBlock(0xf1), true)
	if n := parkedCount(tester.fetcher); n != maxParkedStored+1 {
		t.Fatalf("parked count = %d after an over-budget stored block, want %d", n, maxParkedStored+1)
	}
	if n := blockParkedFullMeter.Snapshot().Count() - full; n != 1 {
		t.Fatalf("full meter moved by %d for the refused stored block, want 1", n)
	}
}

func TestParkedSignatureStoredBudgetRefreshedByScan(t *testing.T) {
	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	block := newParkedTestBlock(0x2b)
	tester.fetcher.parkForSignatureStored(block, false)

	// Only the map: a canonical block would be claimed and signed by the same scan.
	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.lock.Unlock()

	tester.fetcher.scanParkedSignatures()

	if n := parkedStoredCount(tester.fetcher); n != 1 {
		t.Fatalf("stored entries = %d after the scan refreshed a stored block, want 1", n)
	}
}

// TestParkedSignatureStoredBudgetIsAdmissionOnly pins the documented soft cap: a
// batch that lands in one tick flips the whole reserve to stored and takes the
// stored subset past maxParkedStored, up to the total set.
func TestParkedSignatureStoredBudgetIsAdmissionOnly(t *testing.T) {
	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	for i := 0; i < maxParkedStored; i++ {
		tester.fetcher.parkForSignatureStored(newParkedTestBlock(byte(0x10+i)), true)
	}
	reserve := maxParkedSignatures - maxParkedStored
	var unimported []*types.Block
	for i := 0; i < reserve; i++ {
		block := newParkedTestBlock(byte(0x40 + i))
		unimported = append(unimported, block)
		tester.fetcher.parkForSignatureStored(block, false)
	}
	if n := parkedCount(tester.fetcher); n != maxParkedSignatures {
		t.Fatalf("parked count = %d after filling both budgets, want %d", n, maxParkedSignatures)
	}

	// Land the reserve in one batch: the scan flips every entry in a single tick.
	tester.lock.Lock()
	for _, block := range unimported {
		tester.blocks[block.Hash()] = block
	}
	tester.lock.Unlock()
	tester.fetcher.scanParkedSignatures()

	if n := parkedStoredCount(tester.fetcher); n != maxParkedSignatures {
		t.Fatalf("stored entries = %d after the scan flipped the reserve, want %d (the cap is checked at admission only)", n, maxParkedSignatures)
	}
	if n := parkedCount(tester.fetcher); n != maxParkedSignatures {
		t.Fatalf("parked count = %d after the scan flipped the reserve, want %d", n, maxParkedSignatures)
	}
}

// TestParkedSignatureTotalBudgetRefusesAfterStoredFlip proves the total set is the
// runtime bound: with the stored subset already past its cap, the next admission
// is refused by the total gate, not the stored one.
func TestParkedSignatureTotalBudgetRefusesAfterStoredFlip(t *testing.T) {
	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	for i := 0; i < maxParkedSignatures; i++ {
		tester.fetcher.parkForSignatureStored(newParkedTestBlock(byte(0x60+i)), false)
	}
	tester.fetcher.parkedMu.Lock()
	blocks := make([]*types.Block, 0, len(tester.fetcher.parked))
	for _, parked := range tester.fetcher.parked {
		blocks = append(blocks, parked.block)
	}
	tester.fetcher.parkedMu.Unlock()

	// Only the map: a canonical block would be claimed and signed by the same scan.
	tester.lock.Lock()
	for _, block := range blocks {
		tester.blocks[block.Hash()] = block
	}
	tester.lock.Unlock()
	tester.fetcher.scanParkedSignatures()

	if n := parkedStoredCount(tester.fetcher); n != maxParkedSignatures {
		t.Fatalf("stored entries = %d after the scan flipped the set, want %d", n, maxParkedSignatures)
	}

	full := blockParkedFullMeter.Snapshot().Count()
	tester.fetcher.parkForSignatureStored(newParkedTestBlock(0xff), false)
	if n := parkedCount(tester.fetcher); n != maxParkedSignatures {
		t.Fatalf("parked count = %d after an admission past the total set, want %d", n, maxParkedSignatures)
	}
	if n := blockParkedFullMeter.Snapshot().Count() - full; n != 1 {
		t.Fatalf("full meter moved by %d for the refused admission, want 1", n)
	}
}

func TestImportedNonCanonicalBlockIsNotSigned(t *testing.T) {
	block := newParkedTestBlock(0x02)

	tester := newTester(t)

	tester.fetcher.insertBlock = func(b *types.Block) error {
		tester.lock.Lock()
		tester.blocks[b.Hash()] = b
		tester.lock.Unlock()
		return nil
	}
	signed := hookSigning(tester.fetcher)
	proposed := make(chan *types.Header, 1)
	tester.fetcher.handleProposedBlock = func(h *types.Header) error {
		proposed <- h
		return nil
	}
	tester.fetcher.Enqueue("test", block)

	select {
	case h := <-proposed:
		if h.Hash() != block.Hash() {
			t.Fatalf("consensus handler ran for %v, want %v", h.Hash(), block.Hash())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("consensus handler never ran for the stored side block")
	}
	select {
	case b := <-signed:
		t.Fatalf("sign hook ran for a non-canonical block: %v", b.Hash())
	case <-time.After(200 * time.Millisecond):
	}
	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("parked count = %d, want 1 for the refused side block", n)
	}

	// A reorg adopts the branch: the scan revives the signature, exactly once.
	adoptCanonical(t, tester, block)

	tester.fetcher.scanParkedSignatures()
	select {
	case b := <-signed:
		if b.Hash() != block.Hash() {
			t.Fatalf("sign hook ran for block %v, want %v", b.Hash(), block.Hash())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("parked signature was never revived after the block turned canonical")
	}
	waitParkedCount(t, tester.fetcher, 0)
	tester.fetcher.scanParkedSignatures()
	select {
	case b := <-signed:
		t.Fatalf("sign hook ran twice for block %v", b.Hash())
	case <-time.After(100 * time.Millisecond):
	}
}

func TestParkedSignaturePutsBackWhenNoLongerSignable(t *testing.T) {
	block := newParkedTestBlock(0x06)

	tester := newTester(t)
	signed := hookSigning(tester.fetcher)
	tester.fetcher.parkForSignature(block)
	// Stop the waiter so the test drives the scan and owns the single canSign call.
	stopAndDrainWaiter(t, tester.fetcher)

	// Flip canonicality after the collect: the first canSign passes, later ones fail.
	tester.insertChain(types.Blocks{block})
	reorgAfterCollect(t, tester, block)

	tester.fetcher.scanParkedSignatures()
	select {
	case b := <-signed:
		t.Fatalf("sign hook ran for a block that stopped being signable: %v", b.Hash())
	case <-time.After(100 * time.Millisecond):
	}
	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("block unready at signing time must be put back, parked count = %d", n)
	}

	// The branch is re-adopted: the parked signature is created exactly once.
	tester.fetcher.canonicalHash = tester.canonicalHash
	adoptCanonical(t, tester, block)
	tester.fetcher.scanParkedSignatures()
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("re-adopted block was not cleared from the parked set, parked count = %d", n)
	}
	select {
	case b := <-signed:
		if b.Hash() != block.Hash() {
			t.Fatalf("sign hook ran for %v, want %v", b.Hash(), block.Hash())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("sign hook never ran for the re-adopted block")
	}
}

func TestRedeliveredParkedBlockIsSignedOnce(t *testing.T) {
	block := newParkedTestBlock(0x08)

	tester := newTester(t)

	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.lock.Unlock()
	parkTestEntry(t, tester.fetcher, block, time.Now().Add(time.Minute), false)

	adoptCanonical(t, tester, block)

	var signs int32
	tester.fetcher.signHook = func(*types.Block) error {
		atomic.AddInt32(&signs, 1)
		return nil
	}
	proposed := make(chan struct{}, 1)
	tester.fetcher.handleProposedBlock = func(*types.Header) error {
		proposed <- struct{}{}
		return nil
	}
	tester.fetcher.insertBlock = func(*types.Block) error { return nil }
	tester.fetcher.insert("test", block)

	select {
	case <-proposed:
	case <-time.After(5 * time.Second):
		t.Fatalf("delivery of the re-delivered block never finished")
	}
	tester.fetcher.scanParkedSignatures()
	if n := atomic.LoadInt32(&signs); n != 1 {
		t.Fatalf("sign hook ran %d times for the re-delivered block, want 1", n)
	}
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked count = %d after the signature was created, want 0", n)
	}
}

func TestClaimedParkedSignatureRechecksCanonicality(t *testing.T) {
	block := newParkedTestBlock(0x0a)

	tester := newTester(t)

	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.lock.Unlock()
	adoptCanonical(t, tester, block)
	deadline := time.Now().Add(time.Minute)
	parkTestEntry(t, tester.fetcher, block, deadline, false)

	// The claim-time verdict passes; the post-claim re-check fails.
	reorgAfterCollect(t, tester, block)
	var signs int32
	tester.fetcher.signHook = func(*types.Block) error {
		atomic.AddInt32(&signs, 1)
		return nil
	}
	proposed := make(chan struct{}, 1)
	tester.fetcher.handleProposedBlock = func(*types.Header) error {
		proposed <- struct{}{}
		return nil
	}
	tester.fetcher.insertBlock = func(*types.Block) error { return nil }
	tester.fetcher.insert("test", block)

	select {
	case <-proposed:
	case <-time.After(5 * time.Second):
		t.Fatalf("delivery of the claimed block never finished")
	}
	if n := atomic.LoadInt32(&signs); n != 0 {
		t.Fatalf("sign hook ran %d times for a block that stopped being canonical, want 0", n)
	}
	tester.fetcher.parkedMu.Lock()
	parked, ok := tester.fetcher.parked[block.Hash()]
	claimed := ok && parked.claimed
	tester.fetcher.parkedMu.Unlock()
	if !ok {
		t.Fatalf("entry was dropped instead of being put back")
	}
	if claimed {
		t.Fatalf("entry stayed claimed after the re-check failed")
	}
	if got := parkedDeadline(tester.fetcher, block.Hash()); !got.Equal(deadline) {
		t.Fatalf("entry deadline = %v, want the original %v", got, deadline)
	}

	// The branch is re-adopted: the parked signature is created exactly once.
	tester.fetcher.canonicalHash = tester.canonicalHash
	adoptCanonical(t, tester, block)
	tester.fetcher.scanParkedSignatures()
	if n := atomic.LoadInt32(&signs); n != 1 {
		t.Fatalf("sign hook ran %d times after the block became canonical again, want 1", n)
	}
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked count = %d after the signature was created, want 0", n)
	}
}

func TestClaimedParkedSignatureStartsParkWhenRefused(t *testing.T) {
	block := newParkedTestBlock(0x15)

	tester := newTester(t)

	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.lock.Unlock()
	adoptCanonical(t, tester, block)

	// The claim-time verdict passes; the post-claim re-check fails.
	reorgAfterCollect(t, tester, block)

	var signs int32
	tester.fetcher.signHook = func(*types.Block) error {
		atomic.AddInt32(&signs, 1)
		return nil
	}
	proposed := make(chan struct{}, 1)
	tester.fetcher.handleProposedBlock = func(*types.Header) error {
		proposed <- struct{}{}
		return nil
	}
	tester.fetcher.insertBlock = func(*types.Block) error { return nil }
	refused := blockParkedRefusedMeter.Snapshot().Count()
	tester.fetcher.insert("test", block)

	select {
	case <-proposed:
	case <-time.After(5 * time.Second):
		t.Fatalf("delivery of the refused block never finished")
	}
	if n := atomic.LoadInt32(&signs); n != 0 {
		t.Fatalf("sign hook ran %d times for a block that stopped being canonical, want 0", n)
	}
	if n := blockParkedRefusedMeter.Snapshot().Count() - refused; n != 1 {
		t.Fatalf("refused meter moved by %d, want 1", n)
	}
	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("parked count = %d for the refused block, want 1 (a fresh entry)", n)
	}
	tester.fetcher.parkedMu.Lock()
	parked, ok := tester.fetcher.parked[block.Hash()]
	claimed := ok && parked.claimed
	tester.fetcher.parkedMu.Unlock()
	if !ok {
		t.Fatalf("the refused signature was not parked")
	}
	if claimed {
		t.Fatalf("the fresh entry stayed claimed")
	}

	// The branch is re-adopted: the parked signature is created exactly once.
	// The waiter this test started can own the entry, and the sign hook sends
	// before resolveParked removes it, so wait for the removal before counting.
	adoptCanonical(t, tester, block)
	tester.fetcher.scanParkedSignatures()
	waitParkedCount(t, tester.fetcher, 0)
	if n := atomic.LoadInt32(&signs); n != 1 {
		t.Fatalf("sign hook ran %d times after the block became canonical again, want 1", n)
	}
}

func TestParkedSignatureNotSignedTwiceByInsert(t *testing.T) {
	block := newParkedTestBlock(0x09)

	tester := newTester(t)

	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.lock.Unlock()
	parkTestEntry(t, tester.fetcher, block, time.Now().Add(time.Minute), false)
	adoptCanonical(t, tester, block)
	tester.fetcher.insertBlock = func(*types.Block) error { return nil }

	var signs int32
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	// sync.OnceFunc: the deferred and explicit cleanup must not double-close.
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	tester.fetcher.signHook = func(*types.Block) error {
		// Only the first call blocks, so a second signature is counted.
		if atomic.AddInt32(&signs, 1) == 1 {
			entered <- struct{}{}
			<-release
		}
		return nil
	}
	scanDone := make(chan struct{})
	go func() {
		tester.fetcher.scanParkedSignatures()
		close(scanDone)
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatalf("the scan never started the parked signature")
	}
	// The scan holds the claim while signing, so a re-delivery stands down.
	proposed := make(chan struct{}, 1)
	tester.fetcher.handleProposedBlock = func(*types.Header) error {
		proposed <- struct{}{}
		return nil
	}
	tester.fetcher.insert("test", block)
	select {
	case <-proposed:
	case <-time.After(5 * time.Second):
		t.Fatalf("delivery of the claimed block never finished")
	}
	if n := atomic.LoadInt32(&signs); n != 1 {
		t.Fatalf("sign hook ran %d times while the scan was signing, want 1", n)
	}
	unblock()
	<-scanDone
	if n := atomic.LoadInt32(&signs); n != 1 {
		t.Fatalf("sign hook ran %d times in total, want 1", n)
	}
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked count = %d after the signature was created, want 0", n)
	}
}

func TestImportedBlockRefusalReasons(t *testing.T) {
	t.Run("not canonical", func(t *testing.T) {
		block := newParkedTestBlock(0x0a)

		tester := newTester(t)

		tester.fetcher.insertBlock = func(b *types.Block) error {
			tester.lock.Lock()
			tester.blocks[b.Hash()] = b
			tester.lock.Unlock()
			return nil
		}
		signed := hookSigning(tester.fetcher)
		proposed := make(chan struct{}, 1)
		tester.fetcher.handleProposedBlock = func(*types.Header) error {
			proposed <- struct{}{}
			return nil
		}
		refused, stale := blockParkedRefusedMeter.Snapshot().Count(), blockParkedStaleMeter.Snapshot().Count()
		tester.fetcher.Enqueue("test", block)

		select {
		case <-proposed:
		case <-time.After(5 * time.Second):
			t.Fatalf("consensus handling never ran for the refused block")
		}
		if n := blockParkedRefusedMeter.Snapshot().Count() - refused; n != 1 {
			t.Fatalf("refused meter moved by %d, want 1", n)
		}
		if n := blockParkedStaleMeter.Snapshot().Count() - stale; n != 0 {
			t.Fatalf("stale meter moved by %d for a non-canonical block, want 0", n)
		}
		if n := parkedCount(tester.fetcher); n != 1 {
			t.Fatalf("parked count = %d, want 1 for the refused block", n)
		}
		select {
		case b := <-signed:
			t.Fatalf("sign hook ran for a non-canonical block: %v", b.Hash())
		case <-time.After(100 * time.Millisecond):
		}
	})
	t.Run("below the uncle distance", func(t *testing.T) {
		hashes, blocks := makeChain(maxUncleDist+5, 0, genesis)

		tester := newTester(t)

		for i := len(hashes) - 2; i >= 0; i-- {
			if _, err := tester.insertChain(types.Blocks{blocks[hashes[i]]}); err != nil {
				t.Fatalf("failed to advance the chain: %v", err)
			}
		}
		block := blocks[hashes[len(hashes)-2]]
		signed := hookSigning(tester.fetcher)
		proposed := make(chan struct{}, 1)
		tester.fetcher.handleProposedBlock = func(*types.Header) error {
			proposed <- struct{}{}
			return nil
		}
		refused, stale := blockParkedRefusedMeter.Snapshot().Count(), blockParkedStaleMeter.Snapshot().Count()
		tester.fetcher.insert("test", block)

		select {
		case <-proposed:
		case <-time.After(5 * time.Second):
			t.Fatalf("consensus handling never ran for the stale block")
		}
		if n := blockParkedStaleMeter.Snapshot().Count() - stale; n != 1 {
			t.Fatalf("stale meter moved by %d, want 1", n)
		}
		if n := blockParkedRefusedMeter.Snapshot().Count() - refused; n != 0 {
			t.Fatalf("refused meter moved by %d for a stale block, want 0", n)
		}
		if n := parkedCount(tester.fetcher); n != 0 {
			t.Fatalf("parked count = %d for a stale block, want 0", n)
		}
		select {
		case b := <-signed:
			t.Fatalf("sign hook ran for a stale block: %v", b.Hash())
		case <-time.After(100 * time.Millisecond):
		}
	})
	t.Run("not canonical and below the uncle distance", func(t *testing.T) {
		hashes, blocks := makeChain(maxUncleDist+5, 0, genesis)

		tester := newTester(t)

		for i := len(hashes) - 2; i >= 0; i-- {
			if _, err := tester.insertChain(types.Blocks{blocks[hashes[i]]}); err != nil {
				t.Fatalf("failed to advance the chain: %v", err)
			}
		}
		// Off the chain and far below the head: reported stale, so it takes no slot.
		block := newParkedTestBlock(0x0f)
		tester.lock.Lock()
		tester.blocks[block.Hash()] = block
		tester.lock.Unlock()

		signed := hookSigning(tester.fetcher)
		proposed := make(chan struct{}, 1)
		tester.fetcher.handleProposedBlock = func(*types.Header) error {
			proposed <- struct{}{}
			return nil
		}
		tester.fetcher.insertBlock = func(*types.Block) error { return nil }
		refused, stale := blockParkedRefusedMeter.Snapshot().Count(), blockParkedStaleMeter.Snapshot().Count()
		tester.fetcher.insert("test", block)

		select {
		case <-proposed:
		case <-time.After(5 * time.Second):
			t.Fatalf("consensus handling never ran for the stale side block")
		}
		if n := blockParkedStaleMeter.Snapshot().Count() - stale; n != 1 {
			t.Fatalf("stale meter moved by %d, want 1", n)
		}
		if n := blockParkedRefusedMeter.Snapshot().Count() - refused; n != 0 {
			t.Fatalf("refused meter moved by %d for a stale side block, want 0", n)
		}
		if n := parkedCount(tester.fetcher); n != 0 {
			t.Fatalf("parked count = %d for a stale side block, want 0", n)
		}
		select {
		case b := <-signed:
			t.Fatalf("sign hook ran for a stale side block: %v", b.Hash())
		case <-time.After(100 * time.Millisecond):
		}
	})
}

func TestParkedSignatureRedeliveryKeepsDeadline(t *testing.T) {
	block := newParkedTestBlock(0x0b)

	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	tester.fetcher.parkForSignature(block)
	first := parkedDeadline(tester.fetcher, block.Hash())
	if first.IsZero() {
		t.Fatalf("block was not parked")
	}
	tester.fetcher.parkForSignature(block)

	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("parked count = %d after a re-delivery, want 1", n)
	}
	if second := parkedDeadline(tester.fetcher, block.Hash()); !second.Equal(first) {
		t.Fatalf("re-delivery moved the deadline from %v to %v", first, second)
	}
}

func TestParkedSignatureIgnoredAfterStop(t *testing.T) {
	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }
	tester.fetcher.Stop()

	tester.fetcher.parkForSignature(newParkedTestBlock(0x0c))

	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked count = %d after Stop, want 0", n)
	}
	if waiterRunning(tester.fetcher) {
		t.Fatalf("parked waiter was started after Stop")
	}
}

func TestParkedSignatureFailureIsNotRetried(t *testing.T) {
	block := newParkedTestBlock(0x0d)

	tester := newTester(t)
	var signs int32
	tester.fetcher.signHook = func(*types.Block) error {
		atomic.AddInt32(&signs, 1)
		return errors.New("signing backend unavailable")
	}
	tester.fetcher.parkForSignature(block)
	stopAndDrainWaiter(t, tester.fetcher)
	if _, err := tester.insertChain(types.Blocks{block}); err != nil {
		t.Fatalf("failed to store the parked block: %v", err)
	}

	tester.fetcher.scanParkedSignatures()
	if n := atomic.LoadInt32(&signs); n != 1 {
		t.Fatalf("sign hook ran %d times, want 1", n)
	}
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked count = %d after a failed signature, want 0", n)
	}
	tester.fetcher.scanParkedSignatures()
	if n := atomic.LoadInt32(&signs); n != 1 {
		t.Fatalf("sign hook ran %d times after the retry scan, want 1", n)
	}
}

func TestDeliverySignatureFailureIsNotRetried(t *testing.T) {
	block := newParkedTestBlock(0x0e)

	tester := newTester(t)

	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.lock.Unlock()
	adoptCanonical(t, tester, block)
	tester.fetcher.insertBlock = func(*types.Block) error { return nil }

	var signs int32
	signed := make(chan struct{}, 1)
	tester.fetcher.signHook = func(*types.Block) error {
		// Only the first call signals, so a second is counted without blocking.
		if atomic.AddInt32(&signs, 1) == 1 {
			signed <- struct{}{}
		}
		return errors.New("signing backend unavailable")
	}
	proposed := make(chan struct{}, 1)
	tester.fetcher.handleProposedBlock = func(*types.Header) error {
		proposed <- struct{}{}
		return nil
	}

	tester.fetcher.insert("test", block)
	select {
	case <-signed:
	case <-time.After(5 * time.Second):
		t.Fatalf("the delivery never attempted a signature")
	}
	// A failed signature returns before the consensus handler runs.
	select {
	case <-proposed:
		t.Fatalf("consensus handling ran after a failed signature")
	case <-time.After(50 * time.Millisecond):
	}
	if n := atomic.LoadInt32(&signs); n != 1 {
		t.Fatalf("sign hook ran %d times, want 1", n)
	}
	tester.fetcher.scanParkedSignatures()
	if n := atomic.LoadInt32(&signs); n != 1 {
		t.Fatalf("sign hook ran %d times after a scan, want 1", n)
	}
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked count = %d after a failed signature, want 0", n)
	}
}

func TestClaimedParkedSignatureFallsBelowUncleDist(t *testing.T) {
	block := newParkedTestBlock(0x10)

	tester := newTester(t)

	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.lock.Unlock()
	adoptCanonical(t, tester, block)
	parkTestEntry(t, tester.fetcher, block, time.Now().Add(time.Minute), false)

	// The head overtakes the block while the delivery waits for its claim.
	firstVerdict := make(chan struct{}, 1)
	tester.fetcher.canonicalHash = func(uint64) common.Hash {
		select {
		case firstVerdict <- struct{}{}:
		default:
		}
		return block.Hash()
	}
	far := types.NewBlockWithHeader(&types.Header{
		ParentHash: block.Hash(),
		Number:     new(big.Int).SetUint64(block.NumberU64() + maxUncleDist + 1),
		Difficulty: common.Big1,
		GasLimit:   params.GenesisGasLimit,
		Extra:      []byte{0x11},
	}).WithBody(types.Body{})

	var signs int32
	tester.fetcher.signHook = func(*types.Block) error {
		atomic.AddInt32(&signs, 1)
		return nil
	}
	proposed := make(chan struct{}, 1)
	tester.fetcher.handleProposedBlock = func(*types.Header) error {
		proposed <- struct{}{}
		return nil
	}
	tester.fetcher.insertBlock = func(*types.Block) error { return nil }
	stale := blockParkedStaleMeter.Snapshot().Count()

	// Hold parkedMu so the delivery waits for its claim while the head moves.
	tester.fetcher.parkedMu.Lock()
	tester.fetcher.insert("test", block)
	select {
	case <-firstVerdict:
	case <-time.After(5 * time.Second):
		tester.fetcher.parkedMu.Unlock()
		t.Fatalf("the delivery never took the first verdict")
	}
	tester.lock.Lock()
	tester.blocks[far.Hash()] = far
	tester.lock.Unlock()
	adoptCanonical(t, tester, far)
	tester.fetcher.parkedMu.Unlock()

	select {
	case <-proposed:
	case <-time.After(5 * time.Second):
		t.Fatalf("delivery of the claimed block never finished")
	}
	if n := atomic.LoadInt32(&signs); n != 0 {
		t.Fatalf("sign hook ran %d times for a block that fell below the uncle distance, want 0", n)
	}
	if n := blockParkedStaleMeter.Snapshot().Count() - stale; n != 0 {
		t.Fatalf("stale meter moved by %d on the delivery re-check, want 0 (the scan counts it once)", n)
	}
	tester.fetcher.parkedMu.Lock()
	parked, ok := tester.fetcher.parked[block.Hash()]
	claimed := ok && parked.claimed
	tester.fetcher.parkedMu.Unlock()
	if !ok {
		t.Fatalf("entry was dropped instead of being released")
	}
	if claimed {
		t.Fatalf("entry stayed claimed after the re-check refused the signature")
	}
	// The scan drops the released entry on the stale bound and counts it.
	tester.fetcher.scanParkedSignatures()
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked count = %d after the stale bound, want 0", n)
	}
	if n := blockParkedStaleMeter.Snapshot().Count() - stale; n != 1 {
		t.Fatalf("stale meter moved by %d after the scan dropped the entry, want 1", n)
	}
}

func TestClaimedParkedSignatureEvictedAtDeadline(t *testing.T) {
	block := newParkedTestBlock(0x12)

	tester := newTester(t)

	// A claimed entry past its deadline, installed directly; the marker models the hook.
	parkTestEntry(t, tester.fetcher, block, time.Now().Add(-time.Second), true)
	tester.fetcher.parkedMu.Lock()
	tester.fetcher.signing[block.Hash()] = struct{}{}
	tester.fetcher.parkedMu.Unlock()

	deadline := blockParkedDeadlineMeter.Snapshot().Count()
	tester.fetcher.scanParkedSignatures()

	if n := blockParkedDeadlineMeter.Snapshot().Count() - deadline; n != 1 {
		t.Fatalf("deadline meter moved by %d, want 1", n)
	}
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked count = %d for a claimed entry past its deadline, want 0", n)
	}
	if n := signingCount(tester.fetcher); n != 1 {
		t.Fatalf("in-flight signature count = %d after the slot was freed, want 1", n)
	}

	tester.fetcher.resolveParked(block.Hash(), true)
	if n := signingCount(tester.fetcher); n != 0 {
		t.Fatalf("in-flight signature count = %d after settle, want 0", n)
	}
}

func TestRedeliveryDuringPendingClaimedSignatureIsNotSigned(t *testing.T) {
	block := newParkedTestBlock(0x16)

	tester := newTester(t)

	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.lock.Unlock()
	adoptCanonical(t, tester, block)
	parkTestEntry(t, tester.fetcher, block, time.Now().Add(time.Minute), false)

	var signs int32
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseSigner := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseSigner()

	tester.fetcher.signHook = func(*types.Block) error {
		if atomic.AddInt32(&signs, 1) == 1 {
			entered <- struct{}{}
			<-release
		}
		return nil
	}
	scanDone := make(chan struct{})
	go func() {
		tester.fetcher.scanParkedSignatures()
		close(scanDone)
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatalf("the scan never started the parked signature")
	}

	// The deadline passes while the signature is blocked: the slot frees, the marker stays.
	tester.fetcher.parkedMu.Lock()
	if parked := tester.fetcher.parked[block.Hash()]; parked != nil {
		parked.deadline = time.Now().Add(-time.Second)
	}
	tester.fetcher.parkedMu.Unlock()
	tester.fetcher.scanParkedSignatures()
	evicted := parkedCount(tester.fetcher) == 0
	marked := signingCount(tester.fetcher) == 1

	tester.fetcher.insertBlock = func(*types.Block) error { return nil }
	proposed := make(chan struct{}, 1)
	tester.fetcher.handleProposedBlock = func(*types.Header) error {
		proposed <- struct{}{}
		return nil
	}
	tester.fetcher.insert("test", block)
	select {
	case <-proposed:
	case <-time.After(5 * time.Second):
		t.Fatalf("redelivery of the claimed block never finished")
	}
	releaseSigner()
	<-scanDone
	waitSigningCount(t, tester.fetcher, 0)

	if !evicted {
		t.Fatalf("the claimed entry was not evicted at its deadline")
	}
	if !marked {
		t.Fatalf("the in-flight marker was lost when the parked slot was freed")
	}
	if n := atomic.LoadInt32(&signs); n != 1 {
		t.Fatalf("sign hook ran %d times while the first signature was pending, want 1", n)
	}
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked count = %d after settle, want 0", n)
	}
}

func TestRedeliveryOfExpiredParkedEntryIsNotSigned(t *testing.T) {
	block := newParkedTestBlock(0x18)

	tester := newTester(t)

	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.lock.Unlock()
	adoptCanonical(t, tester, block)
	parkTestEntry(t, tester.fetcher, block, time.Now().Add(-time.Second), false)

	var signs int32
	tester.fetcher.signHook = func(*types.Block) error {
		atomic.AddInt32(&signs, 1)
		return nil
	}
	tester.fetcher.insertBlock = func(*types.Block) error { return nil }
	proposed := make(chan struct{}, 1)
	tester.fetcher.handleProposedBlock = func(*types.Header) error {
		proposed <- struct{}{}
		return nil
	}
	deadline := blockParkedDeadlineMeter.Snapshot().Count()
	tester.fetcher.insert("test", block)

	select {
	case <-proposed:
	case <-time.After(5 * time.Second):
		t.Fatalf("redelivery of the expired entry never finished")
	}
	if n := atomic.LoadInt32(&signs); n != 0 {
		t.Fatalf("sign hook ran %d times for an expired entry, want 0", n)
	}
	if n := blockParkedDeadlineMeter.Snapshot().Count() - deadline; n != 1 {
		t.Fatalf("deadline meter moved by %d, want 1", n)
	}
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked count = %d for the expired entry, want 0", n)
	}
	if n := signingCount(tester.fetcher); n != 0 {
		t.Fatalf("in-flight signature count = %d for the expired entry, want 0", n)
	}
}

func TestParkedSignatureInFlightBlocksRestore(t *testing.T) {
	block := newParkedTestBlock(0x17)

	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	if ok, _ := tester.fetcher.claimParkedSignature(block.Hash()); !ok {
		t.Fatalf("the empty parked set refused a claim")
	}
	if n := signingCount(tester.fetcher); n != 1 {
		t.Fatalf("in-flight signature count = %d after the claim, want 1", n)
	}
	tester.fetcher.parkForSignature(block)
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked count = %d for a hash whose signature is in flight, want 0", n)
	}

	tester.fetcher.resolveParked(block.Hash(), false)
	if n := signingCount(tester.fetcher); n != 0 {
		t.Fatalf("in-flight signature count = %d after settle, want 0", n)
	}
	tester.fetcher.parkForSignature(block)
	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("parked count = %d after the signature settled, want 1", n)
	}
}

func TestParkedSignatureScanSkippedWhileSyncing(t *testing.T) {
	block := newParkedTestBlock(0x13)

	tester := newTester(t)

	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.lock.Unlock()
	adoptCanonical(t, tester, block)
	parkTestEntry(t, tester.fetcher, block, time.Now().Add(time.Minute), false)

	var signs int32
	tester.fetcher.signHook = func(*types.Block) error {
		atomic.AddInt32(&signs, 1)
		return nil
	}
	tester.syncing.Store(true)
	tester.fetcher.scanParkedSignatures()
	if n := atomic.LoadInt32(&signs); n != 0 {
		t.Fatalf("sign hook ran %d times while snap syncing, want 0", n)
	}
	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("parked count = %d while snap syncing, want 1", n)
	}

	tester.syncing.Store(false)
	tester.fetcher.scanParkedSignatures()
	if n := atomic.LoadInt32(&signs); n != 1 {
		t.Fatalf("sign hook ran %d times after the sync, want 1", n)
	}
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked count = %d after the signature, want 0", n)
	}
}

func TestParkedSignatureScanBoundsFrozenWhileSyncing(t *testing.T) {
	block := newParkedTestBlock(0x27)

	tester := newTester(t)

	parkTestEntry(t, tester.fetcher, block, time.Now().Add(-time.Second), false)
	tester.syncing.Store(true)
	tester.fetcher.scanParkedSignatures()
	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("parked count = %d while snap syncing, want 1: the scan must not evaluate the bounds during the sync", n)
	}

	tester.syncing.Store(false)
	tester.fetcher.scanParkedSignatures()
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked count = %d after the sync, want 0 for the expired entry", n)
	}
}

func TestParkedSignatureWaiterDoesNotSignAfterStop(t *testing.T) {
	block := newParkedTestBlock(0x14)

	tester := newTester(t)
	tester.fetcher.parkedTimeout = time.Minute

	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.lock.Unlock()
	adoptCanonical(t, tester, block)
	var signs int32
	tester.fetcher.signHook = func(*types.Block) error {
		atomic.AddInt32(&signs, 1)
		return nil
	}
	tester.fetcher.parkForSignature(block)
	tester.fetcher.Stop()

	deadline := time.Now().Add(2 * time.Second)
	for waiterRunning(tester.fetcher) {
		if time.Now().After(deadline) {
			t.Fatalf("parked waiter did not stop after the fetcher was stopped")
		}
		time.Sleep(time.Millisecond)
	}
	// Two tick periods past the stop: a slipped scan would have signed by now.
	time.Sleep(2 * parkedImportPollInterval)
	if n := atomic.LoadInt32(&signs); n != 0 {
		t.Fatalf("sign hook ran %d times after Stop, want 0", n)
	}
}

func TestParkedSignatureStopsBetweenReadyBlocks(t *testing.T) {
	blockA := newParkedTestBlock(0x1a)
	blockB := types.NewBlockWithHeader(&types.Header{
		ParentHash: blockA.Hash(),
		Number:     common.Big2,
		Difficulty: common.Big1,
		GasLimit:   params.GenesisGasLimit,
		Extra:      []byte{0x1b},
	}).WithBody(types.Body{})

	tester := newTester(t)
	stop := tester.fetcher.Stop
	defer stop()

	tester.lock.Lock()
	tester.blocks[blockA.Hash()] = blockA
	tester.blocks[blockB.Hash()] = blockB
	tester.lock.Unlock()
	adoptCanonical(t, tester, blockA)
	adoptCanonical(t, tester, blockB)

	var signs int32
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	tester.fetcher.signHook = func(block *types.Block) error {
		atomic.AddInt32(&signs, 1)
		if block.Hash() == blockA.Hash() {
			entered <- struct{}{}
			<-release
		}
		return nil
	}
	parkTestEntry(t, tester.fetcher, blockA, time.Now().Add(time.Minute), true)
	parkTestEntry(t, tester.fetcher, blockB, time.Now().Add(time.Minute), true)
	tester.fetcher.parkedMu.Lock()
	tester.fetcher.signing[blockA.Hash()] = struct{}{}
	tester.fetcher.signing[blockB.Hash()] = struct{}{}
	tester.fetcher.parkedMu.Unlock()

	done := make(chan struct{})
	go func() {
		tester.fetcher.signReadyParked([]readySignature{
			{block: blockA, deadline: time.Now().Add(time.Minute)},
			{block: blockB, deadline: time.Now().Add(time.Minute)},
		}, tester.fetcher.quit)
		close(done)
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatalf("sign hook never ran for the first ready block")
	}
	stop()
	unblock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("signing did not return after Stop")
	}

	if n := atomic.LoadInt32(&signs); n != 1 {
		t.Fatalf("sign hook ran %d times, want 1: the block after the stopped one must not be signed", n)
	}
	tester.fetcher.parkedMu.Lock()
	parked, ok := tester.fetcher.parked[blockB.Hash()]
	_, inFlight := tester.fetcher.signing[blockB.Hash()]
	tester.fetcher.parkedMu.Unlock()
	if !ok {
		t.Fatalf("the unattempted entry was dropped instead of released")
	}
	if parked.claimed {
		t.Fatalf("the unattempted entry stayed claimed after Stop")
	}
	if inFlight {
		t.Fatalf("the unattempted entry kept its in-flight marker after Stop")
	}
}

func TestParkedSignatureRecheckRespectsSnapSync(t *testing.T) {
	block := newParkedTestBlock(0x1d)

	tester := newTester(t)

	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.lock.Unlock()
	adoptCanonical(t, tester, block)

	var signs int32
	tester.fetcher.signHook = func(*types.Block) error {
		atomic.AddInt32(&signs, 1)
		return nil
	}
	parkTestEntry(t, tester.fetcher, block, time.Now().Add(time.Minute), true)
	tester.fetcher.parkedMu.Lock()
	tester.fetcher.signing[block.Hash()] = struct{}{}
	tester.fetcher.parkedMu.Unlock()

	tester.syncing.Store(true)
	tester.fetcher.signReadyParked([]readySignature{{block: block, deadline: time.Now().Add(time.Minute)}}, tester.fetcher.quit)
	if n := atomic.LoadInt32(&signs); n != 0 {
		t.Fatalf("sign hook ran %d times during a snap sync, want 0", n)
	}
	tester.fetcher.parkedMu.Lock()
	parked, ok := tester.fetcher.parked[block.Hash()]
	claimed := parked != nil && parked.claimed
	_, inFlight := tester.fetcher.signing[block.Hash()]
	tester.fetcher.parkedMu.Unlock()
	if !ok {
		t.Fatalf("the entry was dropped instead of released")
	}
	if claimed {
		t.Fatalf("the entry stayed claimed during the sync")
	}
	if inFlight {
		t.Fatalf("the entry kept its in-flight marker during the sync")
	}
	// The entry is still usable: once the sync ends, a scan signs it.
	tester.syncing.Store(false)
	tester.fetcher.scanParkedSignatures()
	if n := atomic.LoadInt32(&signs); n != 1 {
		t.Fatalf("sign hook ran %d times after the sync ended, want 1", n)
	}
}

func TestParkedSignatureWaiterStopsMidBatch(t *testing.T) {
	blockA := newParkedTestBlock(0x1e)
	blockB := types.NewBlockWithHeader(&types.Header{
		ParentHash: blockA.Hash(),
		Number:     common.Big2,
		Difficulty: common.Big1,
		GasLimit:   params.GenesisGasLimit,
		Extra:      []byte{0x1f},
	}).WithBody(types.Body{})

	tester := newTester(t)
	stop := tester.fetcher.Stop
	defer stop()

	tester.lock.Lock()
	tester.blocks[blockA.Hash()] = blockA
	tester.blocks[blockB.Hash()] = blockB
	tester.lock.Unlock()
	adoptCanonical(t, tester, blockA)
	adoptCanonical(t, tester, blockB)

	var signs int32
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	tester.fetcher.signHook = func(*types.Block) error {
		// Only the first call blocks, so a second signature is counted.
		if atomic.AddInt32(&signs, 1) == 1 {
			entered <- struct{}{}
			<-release
		}
		return nil
	}
	// Both entries are installed under one lock before the waiter starts, so its
	// first tick collects one batch; two parks could split it.
	tester.fetcher.parkedMu.Lock()
	tester.fetcher.parkLocked(blockA, true)
	tester.fetcher.parkLocked(blockB, true)
	tester.fetcher.parkedMu.Unlock()
	go tester.fetcher.waitParkedSignatures()
	waitSigningCount(t, tester.fetcher, 2)

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatalf("the waiter never started a signature")
	}
	stop()
	unblock()
	waitSigningCount(t, tester.fetcher, 0)

	if n := atomic.LoadInt32(&signs); n != 1 {
		t.Fatalf("sign hook ran %d times, want 1: the block after the stopped one must not be signed", n)
	}
	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("parked count = %d after the stop, want 1: the unattempted entry must survive", n)
	}
	tester.fetcher.parkedMu.Lock()
	var surviving *parkedBlock
	for _, parked := range tester.fetcher.parked {
		surviving = parked
	}
	tester.fetcher.parkedMu.Unlock()
	if surviving == nil {
		t.Fatalf("the unattempted entry was dropped instead of kept")
	}
	if surviving.claimed {
		t.Fatalf("the unattempted entry stayed claimed after the stop")
	}
}

func TestParkedSignatureEvictionContinuesWhileHookBlocked(t *testing.T) {
	blockA := newParkedTestBlock(0x1c)
	blockB := newParkedTestBlock(0x1d)

	tester := newTester(t)

	tester.lock.Lock()
	tester.blocks[blockA.Hash()] = blockA
	tester.lock.Unlock()
	adoptCanonical(t, tester, blockA)

	var inHook int32
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	tester.fetcher.signHook = func(*types.Block) error {
		atomic.StoreInt32(&inHook, 1)
		<-release
		atomic.StoreInt32(&inHook, 0)
		return nil
	}
	// A blocks the hook; B is never stored, so only its deadline can remove it.
	tester.fetcher.parkForSignature(blockA)
	parkTestEntry(t, tester.fetcher, blockB, time.Now().Add(150*time.Millisecond), false)

	timeout := time.Now().Add(5 * time.Second)
	for atomic.LoadInt32(&inHook) == 0 || parkedCount(tester.fetcher) != 1 {
		if time.Now().After(timeout) {
			t.Fatalf("the expired entry was not evicted while the hook was blocked: parked count = %d", parkedCount(tester.fetcher))
		}
		time.Sleep(time.Millisecond)
	}
	unblock()
	waitParkedCount(t, tester.fetcher, 0)
}

func TestParkedSignatureBatchBoundWhileHookBlocked(t *testing.T) {
	blockA := newParkedTestBlock(0x21)
	blockB := types.NewBlockWithHeader(&types.Header{
		ParentHash: blockA.Hash(),
		Number:     common.Big2,
		Difficulty: common.Big1,
		GasLimit:   params.GenesisGasLimit,
		Extra:      []byte{0x22},
	}).WithBody(types.Body{})

	tester := newTester(t)

	tester.lock.Lock()
	tester.blocks[blockA.Hash()] = blockA
	tester.blocks[blockB.Hash()] = blockB
	tester.lock.Unlock()
	adoptCanonical(t, tester, blockA)
	adoptCanonical(t, tester, blockB)

	var signs int32
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	tester.fetcher.signHook = func(block *types.Block) error {
		atomic.AddInt32(&signs, 1)
		if block.Hash() == blockA.Hash() {
			entered <- struct{}{}
			<-release
		}
		return nil
	}
	tester.fetcher.parkForSignature(blockA)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatalf("the first parked signature never ran")
	}
	tester.fetcher.parkForSignature(blockB)
	time.Sleep(3 * parkedImportPollInterval)

	if n := signingCount(tester.fetcher); n != 1 {
		t.Fatalf("in-flight signature count = %d while the hook is blocked, want 1", n)
	}
	if n := atomic.LoadInt32(&signs); n != 1 {
		t.Fatalf("sign hook ran %d times while blocked, want 1", n)
	}
	tester.fetcher.parkedMu.Lock()
	parked, ok := tester.fetcher.parked[blockB.Hash()]
	claimed := ok && parked.claimed
	tester.fetcher.parkedMu.Unlock()
	if !ok {
		t.Fatalf("the second block was dropped instead of parked")
	}
	if claimed {
		t.Fatalf("the second block was claimed while an earlier batch was still running")
	}

	unblock()
	waitParkedCount(t, tester.fetcher, 0)
	if n := atomic.LoadInt32(&signs); n != 2 {
		t.Fatalf("sign hook ran %d times after the blocked batch finished, want 2", n)
	}
}

func TestRefusedClaimKeepsParkedDeadline(t *testing.T) {
	block := newParkedTestBlock(0x23)

	tester := newTester(t)

	parkTestEntry(t, tester.fetcher, block, time.Now().Add(20*time.Millisecond), false)
	ok, tookEntry := tester.fetcher.claimParkedSignature(block.Hash())
	if !ok || !tookEntry {
		t.Fatalf("claim = (%v, %v), want (true, true)", ok, tookEntry)
	}
	time.Sleep(40 * time.Millisecond)

	expired := blockParkedDeadlineMeter.Snapshot().Count()
	tester.fetcher.settleRefusedClaim(block, tookEntry)

	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked count = %d after an expired claim was refused, want 0 (no recreated entry)", n)
	}
	if n := signingCount(tester.fetcher); n != 0 {
		t.Fatalf("in-flight signature count = %d after the refused claim, want 0", n)
	}
	if n := blockParkedDeadlineMeter.Snapshot().Count() - expired; n != 1 {
		t.Fatalf("deadline meter moved by %d, want 1", n)
	}
}

func TestRefusedClaimParksEntrylessClaim(t *testing.T) {
	block := newParkedTestBlock(0x24)

	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	ok, tookEntry := tester.fetcher.claimParkedSignature(block.Hash())
	if !ok || tookEntry {
		t.Fatalf("claim = (%v, %v), want (true, false)", ok, tookEntry)
	}
	before := time.Now()
	tester.fetcher.settleRefusedClaim(block, tookEntry)

	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("parked count = %d for an entry-less refused claim, want 1", n)
	}
	if n := parkedStoredCount(tester.fetcher); n != 1 {
		t.Fatalf("stored entries = %d for an entry-less refused claim, want 1", n)
	}
	deadline := parkedDeadline(tester.fetcher, block.Hash())
	if deadline.Before(before.Add(tester.fetcher.parkedTimeout - time.Second)) {
		t.Fatalf("recreated entry deadline = %v, want a fresh bound", deadline)
	}
	if n := signingCount(tester.fetcher); n != 0 {
		t.Fatalf("in-flight signature count = %d, want 0", n)
	}
}

func TestStoredBlockSignatureRespectsSnapSyncAfterClaim(t *testing.T) {
	block := newParkedTestBlock(0x25)

	tester := newTester(t)

	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.lock.Unlock()
	adoptCanonical(t, tester, block)
	tester.fetcher.insertBlock = func(*types.Block) error { return nil }

	var signs int32
	tester.fetcher.signHook = func(*types.Block) error {
		atomic.AddInt32(&signs, 1)
		return nil
	}
	// The claim-time gate sees a synced node; the re-check sees the sync starting.
	var syncCalls int32
	tester.fetcher.syncing = func() bool {
		return atomic.AddInt32(&syncCalls, 1) > 1
	}
	proposed := make(chan struct{}, 1)
	tester.fetcher.handleProposedBlock = func(*types.Header) error {
		proposed <- struct{}{}
		return nil
	}
	tester.fetcher.insert("test", block)

	select {
	case <-proposed:
	case <-time.After(5 * time.Second):
		t.Fatalf("delivery of the deferred-signature block never finished")
	}
	if n := atomic.LoadInt32(&signs); n != 0 {
		t.Fatalf("sign hook ran %d times for a block whose claim overlapped snap sync, want 0", n)
	}
	if n := signingCount(tester.fetcher); n != 0 {
		t.Fatalf("in-flight signature count = %d after the deferred signature, want 0", n)
	}
}

func TestParkedSignatureDroppedWhenDeadlinePassesDuringBlockedHook(t *testing.T) {
	blockA := newParkedTestBlock(0x26)
	blockB := types.NewBlockWithHeader(&types.Header{
		ParentHash: blockA.Hash(),
		Number:     common.Big2,
		Difficulty: common.Big1,
		GasLimit:   params.GenesisGasLimit,
		Extra:      []byte{0x27},
	}).WithBody(types.Body{})

	tester := newTester(t)

	tester.lock.Lock()
	tester.blocks[blockA.Hash()] = blockA
	tester.blocks[blockB.Hash()] = blockB
	tester.lock.Unlock()
	adoptCanonical(t, tester, blockA)
	adoptCanonical(t, tester, blockB)

	var signs int32
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	tester.fetcher.signHook = func(block *types.Block) error {
		atomic.AddInt32(&signs, 1)
		if block.Hash() == blockA.Hash() {
			entered <- struct{}{}
			<-release
		}
		return nil
	}
	deadlineB := time.Now().Add(80 * time.Millisecond)
	parkTestEntry(t, tester.fetcher, blockA, time.Now().Add(time.Minute), true)
	parkTestEntry(t, tester.fetcher, blockB, deadlineB, true)
	tester.fetcher.parkedMu.Lock()
	tester.fetcher.signing[blockA.Hash()] = struct{}{}
	tester.fetcher.signing[blockB.Hash()] = struct{}{}
	tester.fetcher.parkedMu.Unlock()

	ready := []readySignature{
		{block: blockA, deadline: time.Now().Add(time.Minute)},
		{block: blockB, deadline: deadlineB},
	}
	done := make(chan struct{})
	go func() {
		tester.fetcher.signReadyParked(ready, nil)
		close(done)
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatalf("the first ready block was never signed")
	}
	for time.Now().Before(deadlineB) {
		time.Sleep(time.Millisecond)
	}
	unblock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("signing did not return after the blocked hook was released")
	}

	if n := atomic.LoadInt32(&signs); n != 1 {
		t.Fatalf("sign hook ran %d times, want 1: a block whose deadline passed during the batch must not be signed", n)
	}
	tester.fetcher.parkedMu.Lock()
	_, inFlight := tester.fetcher.signing[blockB.Hash()]
	_, parked := tester.fetcher.parked[blockB.Hash()]
	tester.fetcher.parkedMu.Unlock()
	if inFlight {
		t.Fatalf("the expired block's in-flight marker was not released")
	}
	if !parked {
		t.Fatalf("the expired entry was dropped instead of left to the scan's bound")
	}
}

// TestParkedSignatureRefusedClaimDroppedWithoutSigner covers the delivery path's
// entry-less claim: a node that cannot sign must drop the claim, not park it.
func TestParkedSignatureRefusedClaimDroppedWithoutSigner(t *testing.T) {
	block := newParkedTestBlock(0x2e)

	tester := newTesterWithGate(t, func() bool { return false })
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	// The claim left its in-flight marker behind; settling must clear it either way.
	tester.fetcher.parkedMu.Lock()
	tester.fetcher.signing[block.Hash()] = struct{}{}
	tester.fetcher.parkedMu.Unlock()

	tester.fetcher.settleRefusedClaim(block, false)

	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked %d entries on a node that cannot sign, want 0", n)
	}
	if n := signingCount(tester.fetcher); n != 0 {
		t.Fatalf("in-flight signature count = %d after the claim was dropped, want 0", n)
	}
}

// TestParkedSignatureRefusedClaimParksOnSigner proves the assertion above is not
// vacuous: the same entry-less claim is parked once the gate is open.
func TestParkedSignatureRefusedClaimParksOnSigner(t *testing.T) {
	block := newParkedTestBlock(0x2f)

	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	tester.fetcher.settleRefusedClaim(block, false)

	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("parked count = %d after a signer settled an entry-less claim, want 1", n)
	}
	if n := signingCount(tester.fetcher); n != 0 {
		t.Fatalf("in-flight signature count = %d after parking, want 0", n)
	}
}

// TestParkedSignatureRefusedClaimSkipsSignerGateWhenFull pins the refusal order:
// a full set answers before the signer gate, so a peer cannot make the fetcher pay
// the gate's backend lock and chain read per refused claim.
func TestParkedSignatureRefusedClaimSkipsSignerGateWhenFull(t *testing.T) {
	var gateCalls atomic.Int32
	tester := newTesterWithGate(t, func() bool {
		gateCalls.Add(1)
		return true
	})
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	for i := 0; i < maxParkedSignatures; i++ {
		tester.fetcher.parkForSignatureStored(newParkedTestBlock(byte(i)), false)
	}
	if n := parkedCount(tester.fetcher); n != maxParkedSignatures {
		t.Fatalf("parked count = %d after filling the set, want %d", n, maxParkedSignatures)
	}
	gateCalls.Store(0)

	full := blockParkedFullMeter.Snapshot().Count()
	block := newParkedTestBlock(0xfe)
	for i := 0; i < 8; i++ {
		tester.fetcher.settleRefusedClaim(block, false)
	}
	if n := gateCalls.Load(); n != 0 {
		t.Fatalf("signer gate ran %d times while the set was full, want 0", n)
	}
	if n := blockParkedFullMeter.Snapshot().Count() - full; n != 8 {
		t.Fatalf("full meter moved by %d for 8 refused claims, want 8", n)
	}
	if n := parkedCount(tester.fetcher); n != maxParkedSignatures {
		t.Fatalf("parked count = %d after the refused claims, want %d", n, maxParkedSignatures)
	}
}

// TestParkedSignatureStoredDerivedByWrapper pins the wrapper's chain lookup: a
// block already on disk must count against the stored budget when it is parked
// through parkForSignature.
func TestParkedSignatureStoredDerivedByWrapper(t *testing.T) {
	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	block := newParkedTestBlock(0x30)
	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.lock.Unlock()

	tester.fetcher.parkForSignature(block)
	if n := parkedStoredCount(tester.fetcher); n != 1 {
		t.Fatalf("stored entries = %d for a block parked through the wrapper, want 1", n)
	}
}

// TestParkedSignatureDeliveryUnimportedIsNotStored pins the delivery path's
// stored argument for a block that never landed: its entry must take a reserve
// slot, not one of the stored budget.
func TestParkedSignatureDeliveryUnimportedIsNotStored(t *testing.T) {
	block := newParkedTestBlock(0x33)

	tester := newTester(t)
	tester.fetcher.insertBlock = func(*types.Block) error {
		return nil // never stored: the delivery path takes the park branch
	}
	tester.fetcher.signHook = func(*types.Block) error { return nil }
	tester.fetcher.Enqueue("test", block)

	waitParkedCount(t, tester.fetcher, 1)
	if n := parkedStoredCount(tester.fetcher); n != 0 {
		t.Fatalf("stored entries = %d for a delivery of an unimported block, want 0", n)
	}
}

// TestParkedSignatureDeliveryStoredRespectsStoredBudget pins the delivery path's
// stored argument for an imported but non-canonical block: with the stored budget
// full the entry must be refused like any other stored one. The full budget makes
// the argument observable, because the scan flips the flag once the block is on
// disk and would hide the admission value.
func TestParkedSignatureDeliveryStoredRespectsStoredBudget(t *testing.T) {
	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	for i := 0; i < maxParkedStored; i++ {
		tester.fetcher.parkForSignatureStored(newParkedTestBlock(byte(0x40+i)), true)
	}
	if n := parkedCount(tester.fetcher); n != maxParkedStored {
		t.Fatalf("parked count = %d after filling the stored budget, want %d", n, maxParkedStored)
	}

	block := newParkedTestBlock(0x34)
	tester.fetcher.insertBlock = func(b *types.Block) error {
		tester.lock.Lock()
		tester.blocks[b.Hash()] = b
		tester.lock.Unlock()
		return nil
	}
	handled := make(chan struct{}, 1)
	tester.fetcher.handleProposedBlock = func(*types.Header) error {
		handled <- struct{}{}
		return nil
	}
	tester.fetcher.Enqueue("test", block)

	// The consensus handler runs after the park decision, so this signal orders
	// the assertion without a timeout: the entry is either in or refused.
	select {
	case <-handled:
	case <-time.After(5 * time.Second):
		t.Fatalf("the delivered side block never reached the consensus handler")
	}
	if n := parkedCount(tester.fetcher); n != maxParkedStored {
		t.Fatalf("parked count = %d after a stored delivery with the budget full, want %d", n, maxParkedStored)
	}
}

func TestParkedSignatureParkSkipsSignerGateWhenFull(t *testing.T) {
	var gateCalls atomic.Int32
	tester := newTesterWithGate(t, func() bool {
		gateCalls.Add(1)
		return true
	})
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	for i := 0; i < maxParkedSignatures; i++ {
		tester.fetcher.parkForSignatureStored(newParkedTestBlock(byte(i)), false)
	}
	if n := parkedCount(tester.fetcher); n != maxParkedSignatures {
		t.Fatalf("parked count = %d after filling the set, want %d", n, maxParkedSignatures)
	}
	gateCalls.Store(0)

	full := blockParkedFullMeter.Snapshot().Count()
	tester.fetcher.parkForSignatureStored(newParkedTestBlock(0xfe), false)
	if n := gateCalls.Load(); n != 0 {
		t.Fatalf("signer gate ran %d times while the set was full, want 0", n)
	}
	if n := blockParkedFullMeter.Snapshot().Count() - full; n != 1 {
		t.Fatalf("full meter moved by %d for the refused park, want 1", n)
	}
	if n := parkedCount(tester.fetcher); n != maxParkedSignatures {
		t.Fatalf("parked count = %d after the refused park, want %d", n, maxParkedSignatures)
	}
}

func TestParkedSignatureRefusedClaimKeepsMarkerAcrossSignerGate(t *testing.T) {
	block := newParkedTestBlock(0x3a)

	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	var markerHeld, concurrentClaim atomic.Bool
	tester.fetcher.SetSignerGate(func() bool {
		tester.fetcher.parkedMu.Lock()
		_, held := tester.fetcher.signing[block.Hash()]
		tester.fetcher.parkedMu.Unlock()
		markerHeld.Store(held)
		ok, _ := tester.fetcher.claimParkedSignature(block.Hash())
		concurrentClaim.Store(ok)
		return true
	})

	tester.fetcher.parkedMu.Lock()
	tester.fetcher.signing[block.Hash()] = struct{}{}
	tester.fetcher.parkedMu.Unlock()

	tester.fetcher.settleRefusedClaim(block, false)

	if !markerHeld.Load() {
		t.Fatalf("the in-flight marker was released before the signer gate finished")
	}
	if concurrentClaim.Load() {
		t.Fatalf("a concurrent delivery claimed the same block while its claim was settling")
	}
	if n := signingCount(tester.fetcher); n != 0 {
		t.Fatalf("in-flight signature count = %d after settling, want 0", n)
	}
}

// TestParkedSignatureParkKeepsMarkerAcrossSignerGate mirrors the refused-claim
// test for the park path: the admission marker must be held across the gate.
func TestParkedSignatureParkKeepsMarkerAcrossSignerGate(t *testing.T) {
	block := newParkedTestBlock(0x3b)

	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	var markerHeld, concurrentClaim atomic.Bool
	tester.fetcher.SetSignerGate(func() bool {
		tester.fetcher.parkedMu.Lock()
		_, held := tester.fetcher.signing[block.Hash()]
		tester.fetcher.parkedMu.Unlock()
		markerHeld.Store(held)
		ok, _ := tester.fetcher.claimParkedSignature(block.Hash())
		concurrentClaim.Store(ok)
		return true
	})

	tester.fetcher.parkForSignatureStored(block, false)

	if !markerHeld.Load() {
		t.Fatalf("the admission marker was released before the signer gate finished")
	}
	if concurrentClaim.Load() {
		t.Fatalf("a concurrent delivery claimed the block while its park was gated")
	}
	if n := signingCount(tester.fetcher); n != 0 {
		t.Fatalf("in-flight signature count = %d after parking, want 0", n)
	}
	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("parked count = %d after the park, want 1", n)
	}
}

// TestParkedSignatureReservesSlotAcrossSignerGate pins the reservation: with one
// slot left, an admission waiting on the signer gate keeps it, so an admission
// that runs inside the gate is refused instead of taking the slot.
func TestParkedSignatureReservesSlotAcrossSignerGate(t *testing.T) {
	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	for i := 0; i < maxParkedSignatures-1; i++ {
		tester.fetcher.parkForSignatureStored(newParkedTestBlock(byte(i)), false)
	}

	var (
		entered  bool
		reserved int
		nested   int
	)
	tester.fetcher.SetSignerGate(func() bool {
		if entered {
			return true
		}
		entered = true
		tester.fetcher.parkedMu.Lock()
		reserved = len(tester.fetcher.parked) + len(tester.fetcher.pending)
		tester.fetcher.parkedMu.Unlock()
		tester.fetcher.parkForSignatureStored(newParkedTestBlock(0xfd), false)
		nested = parkedCount(tester.fetcher)
		return true
	})

	block := newParkedTestBlock(0xfc)
	tester.fetcher.parkForSignatureStored(block, false)

	if reserved != maxParkedSignatures {
		t.Fatalf("slots held across the gate = %d, want %d", reserved, maxParkedSignatures)
	}
	if nested != maxParkedSignatures-1 {
		t.Fatalf("parked count = %d after an admission inside the gate, want %d", nested, maxParkedSignatures-1)
	}
	if n := parkedCount(tester.fetcher); n != maxParkedSignatures {
		t.Fatalf("parked count = %d after the gated admission, want %d", n, maxParkedSignatures)
	}
	tester.fetcher.parkedMu.Lock()
	_, parked := tester.fetcher.parked[block.Hash()]
	tester.fetcher.parkedMu.Unlock()
	if !parked {
		t.Fatalf("the block admitted before the gate was not parked")
	}
	if n := pendingCount(tester.fetcher); n != 0 {
		t.Fatalf("reservations left after the park = %d, want 0", n)
	}
}

// TestParkedSignatureReservesStoredSlotAcrossSignerGate covers the stored budget:
// its last slot is reserved the same way and the admission is booked.
func TestParkedSignatureReservesStoredSlotAcrossSignerGate(t *testing.T) {
	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	for i := 0; i < maxParkedStored-1; i++ {
		tester.fetcher.parkForSignatureStored(newParkedTestBlock(byte(i)), true)
	}

	var (
		entered  bool
		reserved int
		nested   int
	)
	tester.fetcher.SetSignerGate(func() bool {
		if entered {
			return true
		}
		entered = true
		tester.fetcher.parkedMu.Lock()
		reserved = tester.fetcher.parkedStoredLocked() + tester.fetcher.pendingStoredLocked()
		tester.fetcher.parkedMu.Unlock()
		tester.fetcher.parkForSignatureStored(newParkedTestBlock(0xfd), true)
		nested = parkedStoredCount(tester.fetcher)
		return true
	})

	tester.fetcher.parkForSignatureStored(newParkedTestBlock(0xfc), true)

	if reserved != maxParkedStored {
		t.Fatalf("stored slots held across the gate = %d, want %d", reserved, maxParkedStored)
	}
	if nested != maxParkedStored-1 {
		t.Fatalf("stored entries = %d after an admission inside the gate, want %d", nested, maxParkedStored-1)
	}
	if n := parkedStoredCount(tester.fetcher); n != maxParkedStored {
		t.Fatalf("stored entries = %d after the gated admission, want %d", n, maxParkedStored)
	}
	if n := pendingCount(tester.fetcher); n != 0 {
		t.Fatalf("reservations left after the park = %d, want 0", n)
	}
}

// TestParkedSignatureReleasesReservationWhenGateRefuses pins the release: a
// refused gate leaves neither an entry, nor a marker, nor a reservation.
func TestParkedSignatureReleasesReservationWhenGateRefuses(t *testing.T) {
	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }
	tester.fetcher.SetSignerGate(func() bool { return false })

	tester.fetcher.parkForSignatureStored(newParkedTestBlock(0x3c), false)

	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked count = %d after a refused gate, want 0", n)
	}
	if n := signingCount(tester.fetcher); n != 0 {
		t.Fatalf("in-flight markers left after a refused gate = %d, want 0", n)
	}
	if n := pendingCount(tester.fetcher); n != 0 {
		t.Fatalf("reservations left after a refused gate = %d, want 0", n)
	}
}

// TestParkedSignatureReleasesReservationWhenGatePanics pins the release on a
// panicking gate: neither the marker nor the slot may outlive the admission.
func TestParkedSignatureReleasesReservationWhenGatePanics(t *testing.T) {
	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }
	tester.fetcher.SetSignerGate(func() bool { panic("gate boom") })

	func() {
		defer func() { _ = recover() }()
		tester.fetcher.parkForSignatureStored(newParkedTestBlock(0x3d), false)
	}()

	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked count = %d after a panicking gate, want 0", n)
	}
	if n := signingCount(tester.fetcher); n != 0 {
		t.Fatalf("in-flight markers left after a panicking gate = %d, want 0", n)
	}
	if n := pendingCount(tester.fetcher); n != 0 {
		t.Fatalf("reservations left after a panicking gate = %d, want 0", n)
	}

	tester.fetcher.SetSignerGate(func() bool { return true })
	tester.fetcher.parkForSignatureStored(newParkedTestBlock(0x3d), false)
	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("parked count = %d after the gate recovered, want 1", n)
	}
}

// TestParkedSignatureKeptWhenSignHookSkips pins the hook contract: a skipped
// signature releases the claim and keeps the entry for a later attempt.
func TestParkedSignatureKeptWhenSignHookSkips(t *testing.T) {
	tester := newTester(t)

	var skip atomic.Bool
	skip.Store(true)
	signed := make(chan *types.Block, 1)
	tester.fetcher.signHook = func(block *types.Block) error {
		if skip.Load() {
			return ErrSignatureSkipped
		}
		select {
		case signed <- block:
		default:
		}
		return nil
	}

	block := newParkedTestBlock(0x3e)
	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.hashes = append(tester.hashes, block.Hash())
	tester.lock.Unlock()

	tester.fetcher.parkForSignatureStored(block, false)
	waitParkedCount(t, tester.fetcher, 1)

	tester.fetcher.scanParkedSignatures()
	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("parked count = %d after a skipped signature, want 1", n)
	}
	if n := signingCount(tester.fetcher); n != 0 {
		t.Fatalf("in-flight markers after a skipped signature = %d, want 0", n)
	}

	skip.Store(false)
	tester.fetcher.scanParkedSignatures()
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked count = %d after the signature succeeded, want 0", n)
	}
	select {
	case got := <-signed:
		if got.Hash() != block.Hash() {
			t.Fatalf("signed block hash = %v, want %v", got.Hash(), block.Hash())
		}
	case <-time.After(time.Second):
		t.Fatalf("sign hook was not called after the skip cleared")
	}
}

// TestImportedBlockSignatureSkippedKeepsEntry pins the delivery path: a skipped
// signature releases the claim and keeps the parked entry.
func TestImportedBlockSignatureSkippedKeepsEntry(t *testing.T) {
	tester := newTester(t)

	block := newParkedTestBlock(0x3f)
	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.lock.Unlock()
	adoptCanonical(t, tester, block)
	parkTestEntry(t, tester.fetcher, block, time.Now().Add(time.Minute), false)

	tester.fetcher.signHook = func(*types.Block) error { return ErrSignatureSkipped }
	tester.fetcher.insertBlock = func(*types.Block) error { return nil }
	proposed := make(chan struct{}, 1)
	tester.fetcher.handleProposedBlock = func(*types.Header) error {
		proposed <- struct{}{}
		return nil
	}
	tester.fetcher.insert("test", block)

	select {
	case <-proposed:
	case <-time.After(5 * time.Second):
		t.Fatalf("delivery of the skipped block never finished")
	}
	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("parked count = %d after a skipped delivery signature, want 1", n)
	}
	if n := signingCount(tester.fetcher); n != 0 {
		t.Fatalf("in-flight markers after a skipped delivery signature = %d, want 0", n)
	}
}

// TestImportedBlockSignatureSkippedParksWithoutEntry pins the delivery path for a
// claim that took no entry over: a skipped signature must park the stored block so
// a later scan retries, and the signer gate must still refuse to park on a node
// that cannot sign.
func TestImportedBlockSignatureSkippedParksWithoutEntry(t *testing.T) {
	// deliver takes the subtest's t, so the tester is stopped when that subtest ends.
	deliver := func(t *testing.T, gate func() bool, extra byte) *fetcherTester {
		tester := newTesterWithGate(t, gate)
		block := newParkedTestBlock(extra)
		tester.lock.Lock()
		tester.blocks[block.Hash()] = block
		tester.lock.Unlock()
		adoptCanonical(t, tester, block)

		tester.fetcher.signHook = func(*types.Block) error { return ErrSignatureSkipped }
		tester.fetcher.insertBlock = func(*types.Block) error { return nil }
		proposed := make(chan struct{}, 1)
		tester.fetcher.handleProposedBlock = func(*types.Header) error {
			proposed <- struct{}{}
			return nil
		}
		tester.fetcher.insert("test", block)

		select {
		case <-proposed:
		case <-time.After(5 * time.Second):
			tester.fetcher.Stop()
			t.Fatalf("delivery of the skipped block never finished")
		}
		return tester
	}

	var signer *fetcherTester
	t.Run("signer", func(t *testing.T) {
		tester := deliver(t, func() bool { return true }, 0x45)
		signer = tester

		if n := parkedCount(tester.fetcher); n != 1 {
			t.Fatalf("parked count = %d after an entry-less skipped delivery, want 1", n)
		}
		if n := parkedStoredCount(tester.fetcher); n != 1 {
			t.Fatalf("stored entries = %d after an entry-less skipped delivery, want 1", n)
		}
		if n := signingCount(tester.fetcher); n != 0 {
			t.Fatalf("in-flight markers after an entry-less skipped delivery = %d, want 0", n)
		}
		if n := pendingCount(tester.fetcher); n != 0 {
			t.Fatalf("reservations after an entry-less skipped delivery = %d, want 0", n)
		}
	})
	t.Run("not a signer", func(t *testing.T) {
		// A -run pattern can select this subtest alone, leaving no sibling to check
		if signer != nil {
			// The signer subtest's cleanup has run; its loop must be gone before this one starts.
			select {
			case <-signer.fetcher.loopDone:
			case <-time.After(2 * time.Second):
				t.Fatal("the signer subtest's fetcher outlived its subtest")
			}
		}
		tester := deliver(t, func() bool { return false }, 0x46)

		if n := parkedCount(tester.fetcher); n != 0 {
			t.Fatalf("parked %d entries on a node that cannot sign, want 0", n)
		}
		if n := signingCount(tester.fetcher); n != 0 {
			t.Fatalf("in-flight markers on a node that cannot sign = %d, want 0", n)
		}
		if n := pendingCount(tester.fetcher); n != 0 {
			t.Fatalf("reservations on a node that cannot sign = %d, want 0", n)
		}
	})
}

// TestParkedSignatureSkipBackoff pins the retry cadence: a skipped signature is
// retried once per parkedSkipBackoff, not once per scan tick.
func TestParkedSignatureSkipBackoff(t *testing.T) {
	tester := newTester(t)

	var calls atomic.Int32
	tester.fetcher.signHook = func(*types.Block) error {
		calls.Add(1)
		return ErrSignatureSkipped
	}

	block := newParkedTestBlock(0x40)
	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.hashes = append(tester.hashes, block.Hash())
	tester.lock.Unlock()

	tester.fetcher.parkForSignatureStored(block, false)
	waitParkedCount(t, tester.fetcher, 1)

	// The ticker alone drives the retries here, so the call count is the cadence.
	time.Sleep(1200 * time.Millisecond)
	if got := calls.Load(); got > 3 {
		t.Fatalf("hook calls in 1.2s = %d, want <= 3 with a %v backoff", got, parkedSkipBackoff)
	}
	if n := parkedCount(tester.fetcher); n != 1 {
		t.Fatalf("parked count = %d after a skipped signature, want 1", n)
	}
}

// TestParkedSignatureReclaimsSkippedEntryWhenFull pins that a full set frees a
// skipped entry instead of refusing the fresh block.
func TestParkedSignatureReclaimsSkippedEntryWhenFull(t *testing.T) {
	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return ErrSignatureSkipped }

	block := newParkedTestBlock(0x41)
	tester.lock.Lock()
	tester.blocks[block.Hash()] = block
	tester.hashes = append(tester.hashes, block.Hash())
	tester.lock.Unlock()

	deadline := time.Now().Add(time.Minute)
	tester.fetcher.parkedMu.Lock()
	for i := 0; i < maxParkedSignatures; i++ {
		hash := common.BytesToHash([]byte{0x01, byte(i)})
		tester.fetcher.parked[hash] = &parkedBlock{
			block:      block,
			deadline:   deadline,
			retryAfter: time.Now().Add(time.Minute),
		}
	}
	tester.fetcher.parkedMu.Unlock()

	tester.fetcher.parkForSignatureStored(block, false)

	tester.fetcher.parkedMu.Lock()
	defer tester.fetcher.parkedMu.Unlock()
	if _, ok := tester.fetcher.parked[block.Hash()]; !ok {
		t.Fatalf("the fresh block was not parked after reclaiming a skipped entry")
	}
	if n := len(tester.fetcher.parked); n != maxParkedSignatures {
		t.Fatalf("parked count = %d, want %d", n, maxParkedSignatures)
	}
}

// TestParkedSignatureReclaimTargetsClosedGate pins that a reclaim frees a slot of
// the gate that actually closed: with the stored subset full, only a stored entry
// may be reclaimed, so a non-stored one keeps its slot.
func TestParkedSignatureReclaimTargetsClosedGate(t *testing.T) {
	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	var (
		storedSkipped    = common.BytesToHash([]byte{0x02, 0x01})
		notStoredSkipped = common.BytesToHash([]byte{0x02, 0x02})
	)
	tester.fetcher.parkedMu.Lock()
	for i := 0; i < maxParkedStored-1; i++ {
		hash := common.BytesToHash([]byte{0x03, byte(i)})
		tester.fetcher.parked[hash] = &parkedBlock{block: newParkedTestBlock(byte(i)), deadline: time.Now().Add(time.Minute), stored: true}
	}
	// The non-stored entry has the earlier deadline, so a gate-blind reclaim would
	// pick it deterministically.
	tester.fetcher.parked[storedSkipped] = &parkedBlock{block: newParkedTestBlock(0x49), deadline: time.Now().Add(time.Minute), stored: true, retryAfter: time.Now().Add(time.Minute)}
	tester.fetcher.parked[notStoredSkipped] = &parkedBlock{block: newParkedTestBlock(0x4a), deadline: time.Now().Add(30 * time.Second), retryAfter: time.Now().Add(time.Minute)}
	tester.fetcher.parkedMu.Unlock()

	// The stored subset is full, the total set is not: the reclaim must take the
	// stored skipped entry and leave the non-stored one alone.
	block := newParkedTestBlock(0x4b)
	tester.fetcher.parkForSignatureStored(block, true)

	tester.fetcher.parkedMu.Lock()
	defer tester.fetcher.parkedMu.Unlock()
	if _, ok := tester.fetcher.parked[storedSkipped]; ok {
		t.Fatalf("the stored skipped entry was not reclaimed for a stored admission")
	}
	if _, ok := tester.fetcher.parked[notStoredSkipped]; !ok {
		t.Fatalf("a non-stored skipped entry was reclaimed while only the stored subset was full")
	}
	if _, ok := tester.fetcher.parked[block.Hash()]; !ok {
		t.Fatalf("the stored admission was not parked after reclaiming a stored entry")
	}
	if n := len(tester.fetcher.parked); n != maxParkedStored+1 {
		t.Fatalf("parked count = %d, want %d", n, maxParkedStored+1)
	}
}

// TestParkedSignatureReclaimSkipsNonStoredWhenStoredFull pins the refusal when the
// stored subset is full and no stored entry was skipped: a non-stored skipped entry
// must not be evicted to admit a stored block.
func TestParkedSignatureReclaimSkipsNonStoredWhenStoredFull(t *testing.T) {
	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	notStoredSkipped := common.BytesToHash([]byte{0x02, 0x03})
	tester.fetcher.parkedMu.Lock()
	for i := 0; i < maxParkedStored; i++ {
		hash := common.BytesToHash([]byte{0x04, byte(i)})
		tester.fetcher.parked[hash] = &parkedBlock{block: newParkedTestBlock(byte(i)), deadline: time.Now().Add(time.Minute), stored: true}
	}
	tester.fetcher.parked[notStoredSkipped] = &parkedBlock{block: newParkedTestBlock(0x4c), deadline: time.Now().Add(time.Minute), retryAfter: time.Now().Add(time.Minute)}
	tester.fetcher.parkedMu.Unlock()

	tester.fetcher.parkForSignatureStored(newParkedTestBlock(0x4d), true)

	tester.fetcher.parkedMu.Lock()
	defer tester.fetcher.parkedMu.Unlock()
	if _, ok := tester.fetcher.parked[notStoredSkipped]; !ok {
		t.Fatalf("a non-stored skipped entry was reclaimed for a stored admission")
	}
	if n := len(tester.fetcher.parked); n != maxParkedStored+1 {
		t.Fatalf("parked count = %d, want %d", n, maxParkedStored+1)
	}
}

// TestParkedSignatureBookingClearedWhileWaitingOnGate pins the gate answer check:
// a booking cleared while its admission waits on the signer gate must not be
// parked again. No production path clears it there; the test clears it under
// parkedMu to exercise the guard.
func TestParkedSignatureBookingClearedWhileWaitingOnGate(t *testing.T) {
	tester := newTester(t)
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	block := newParkedTestBlock(0x4e)
	var gateRan atomic.Bool
	tester.fetcher.SetSignerGate(func() bool {
		gateRan.Store(true)
		tester.fetcher.parkedMu.Lock()
		delete(tester.fetcher.pending, block.Hash())
		tester.fetcher.parkedMu.Unlock()
		return true
	})
	tester.fetcher.parkForSignatureStored(block, true)

	if !gateRan.Load() {
		t.Fatalf("the signer gate never ran")
	}
	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked %d entries for a booking cleared while the gate ran, want 0", n)
	}
	if n := pendingCount(tester.fetcher); n != 0 {
		t.Fatalf("reservations left after a cleared booking = %d, want 0", n)
	}
	if n := signingCount(tester.fetcher); n != 0 {
		t.Fatalf("in-flight markers left after a cleared booking = %d, want 0", n)
	}
}

// TestParkedSignatureBookingReleasedOnStopDuringGate pins the quit check after
// the signer gate: a stop that lands while the gate runs must release the
// booking instead of parking the block.
func TestParkedSignatureBookingReleasedOnStopDuringGate(t *testing.T) {
	tester := newIdleTester()
	tester.fetcher.signHook = func(*types.Block) error { return nil }

	block := newParkedTestBlock(0x4f)
	tester.fetcher.SetSignerGate(func() bool {
		tester.fetcher.Stop()
		return true
	})
	tester.fetcher.parkForSignatureStored(block, true)

	if n := parkedCount(tester.fetcher); n != 0 {
		t.Fatalf("parked %d entries for a booking stopped during the gate, want 0", n)
	}
	if n := pendingCount(tester.fetcher); n != 0 {
		t.Fatalf("reservations left after a stop during the gate = %d, want 0", n)
	}
	if n := signingCount(tester.fetcher); n != 0 {
		t.Fatalf("in-flight markers left after a stop during the gate = %d, want 0", n)
	}
}

// TestBlockFetcherStopIsIdempotent pins the contract that lets a test stop its
// fetcher explicitly and still rely on the cleanup registered by newTester.
func TestBlockFetcherStopIsIdempotent(t *testing.T) {
	tester := newTester(t)
	tester.fetcher.Stop()
	tester.fetcher.Stop()
}

// TestTesterCleanupStopsFetcher pins that the tester constructor registers its
// stop with the test cleanup: a test that never stops the fetcher must not leak
// the loop goroutine.
func TestTesterCleanupStopsFetcher(t *testing.T) {
	var (
		quit <-chan struct{}
		done <-chan struct{}
	)
	t.Run("inner", func(t *testing.T) {
		tester := newTester(t)
		quit, done = tester.fetcher.quit, tester.fetcher.loopDone

		// The channel must track the loop's return, not just the quit.
		select {
		case <-tester.fetcher.loopDone:
			t.Fatal("loopDone was closed while the loop is still running")
		default:
		}
	})
	// A -run filter can select this test without its subtest, leaving both
	// channels nil; no fetcher was started, so there is nothing to assert.
	if quit == nil {
		return
	}
	select {
	case <-quit:
	default:
		t.Fatal("tester cleanup did not stop the fetcher")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the fetcher loop did not return after its test ended")
	}
}

// countFetcherGoroutines reports how many live goroutines carry frame in their
// stack, so a test can assert a goroutine is gone without a leak checker.
func countFetcherGoroutines(frame string) int {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	count := 0
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, frame) {
			count++
		}
	}
	return count
}

// TestInsertImportReturnsAfterStop drives the call site instead of finishImport:
// an import that was already running when the fetcher stopped must return, not
// block on the acknowledge channel.
func TestInsertImportReturnsAfterStop(t *testing.T) {
	const frame = "(*BlockFetcher).insert.func1"

	tester := newIdleTester()
	tester.fetcher.Stop()
	tester.fetcher.insertBlock = func(*types.Block) error { return errors.New("stopped") }

	// Sample the baseline first: a rerun must not count its own leftovers.
	base := countFetcherGoroutines(frame)
	tester.fetcher.insert("test", newParkedTestBlock(0x52))

	// Let the import reach the deferred acknowledgment before sampling.
	time.Sleep(20 * time.Millisecond)
	deadline := time.Now().Add(2 * time.Second)
	for {
		n := countFetcherGoroutines(frame)
		if n <= base {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the import goroutine did not return after the fetcher stopped (insert goroutines %d, baseline %d)", n, base)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// TestFinishImportDoesNotBlockAfterStop pins the acknowledgment path: an import
// that finishes after the loop returned must abandon its done send, not block on it.
func TestFinishImportDoesNotBlockAfterStop(t *testing.T) {
	tester := newIdleTester()
	tester.fetcher.Stop()

	returned := make(chan struct{})
	go func() {
		tester.fetcher.finishImport(common.BytesToHash([]byte{0x01}))
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("finishImport blocked after the fetcher stopped")
	}
}

// TestHeaderRequestsAreConcurrent checks that every hash announced by one peer
// in a single fetch round is requested before any of them completes. A sequential
// loop would stall the whole batch behind the first requester.
func TestHeaderRequestsAreConcurrent(t *testing.T) {
	chain, _ := makeChain(2, 0, genesis)
	// makeChain returns its hashes in reverse order and appends the parent:
	// chain[0] is the newest block, chain[2] is the genesis head.
	hashes := chain[:2]

	tester := newTester(t)
	requested := make(chan struct{}, len(hashes))
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)

	headerFetcher := func(hash common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		requested <- struct{}{}
		<-release
		return nil, errors.New("released without a reply")
	}
	bodyFetcher := func(hashes []common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		return nil, errors.New("released without a reply")
	}
	// Announce both hashes before either expires, so one fetch round collects them
	// into a single batch for the peer.
	for i, hash := range hashes {
		if err := tester.fetcher.Notify("valid", hash, uint64(len(hashes)-i), time.Now(), headerFetcher, bodyFetcher); err != nil {
			t.Fatalf("failed to notify: %v", err)
		}
	}
	// Both requesters must be entered while neither has returned.
	for i := range hashes {
		select {
		case <-requested:
		case <-time.After(2 * time.Second):
			t.Fatalf("only %d of %d header requests were issued concurrently", i, len(hashes))
		}
	}
	unblock()
}
