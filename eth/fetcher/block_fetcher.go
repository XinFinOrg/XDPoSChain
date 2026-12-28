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

// Package fetcher contains the announcement based blocks or transaction synchronisation.
package fetcher

import (
	"errors"
	"math/rand"
	"sync"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/common/prque"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	eth "github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/metrics"
	"github.com/XinFinOrg/XDPoSChain/trie"
)

const (
	arriveTimeout = 500 * time.Millisecond // Time allowance before an announced block/transaction is explicitly requested
	gatherSlack   = 100 * time.Millisecond // Interval used to collate almost-expired announces with fetches
	fetchTimeout  = 5 * time.Second        // Maximum allotted time to return an explicitly requested block/transaction
)

const (
	maxUncleDist = 7   // Maximum allowed backward distance from the chain head
	maxQueueDist = 32  // Maximum allowed distance from the chain head to queue
	hashLimit    = 256 // Maximum number of unique blocks a peer may have announced
	blockLimit   = 64  // Maximum number of unique blocks a peer may have delivered

	maxAnnounceRetries = 3 // Maximum times a refused delivery is re-armed

	// maxFutureBlockSeconds bounds how far ahead of the local clock a propagated
	// block's timestamp may be before the block is dropped instead of awaited. It
	// matches core.maxTimeFutureBlocks, the window in which the chain parks a block
	// dated ahead of this node's clock; a block beyond it is not importable here,
	// and waiting on a peer-supplied timestamp is otherwise unbounded.
	maxFutureBlockSeconds = 30
)

// Drop reasons reported through queueDropHook. The first four refuse a
// delivery (the block may still be queued or already in the chain), the rest
// are blocks that left the pipeline before insertBlock.
const (
	dropReasonKnown         = "known"
	dropReasonAllowance     = "allowance"
	dropReasonWindow        = "window"
	dropReasonDuplicate     = "duplicate"
	dropReasonStale         = "stale"
	dropReasonImported      = "imported"
	dropReasonUnknownParent = "unknown-parent"
	dropReasonM2Append      = "m2-append"
	dropReasonHeaderInvalid = "header-invalid"
)

const (
	parkedImportTimeout      = 90 * time.Second
	parkedImportPollInterval = 100 * time.Millisecond // same cadence as futureBlocksLoop's ticker in core/blockchain.go

	maxParkedSignatures = 64
	// maxParkedStored caps the entries for blocks already on disk, so the blocks
	// the downloader is still importing keep the slots reserved for them.
	maxParkedStored = 48
	// parkedSkipBackoff holds a signature the hook skipped back to one retry a
	// second; the scan ticks every 100ms, so an unthrottled retry costs ten
	// hook calls a second for the whole parked timeout.
	parkedSkipBackoff = time.Second
)

// IsPlausibleAnnouncement reports whether a block announcement at the given
// number is within the fetcher's plausibility window of the current chain
// height. Untrusted announced numbers must be gated on this check before being
// recorded (e.g. as a peer's live tip), so a peer cannot inflate the recorded
// number beyond the window.
func IsPlausibleAnnouncement(number, height uint64) bool {
	if number == 0 {
		return true
	}
	if number <= height {
		return height <= number+maxUncleDist
	}
	return number <= height+maxQueueDist
}

// futureBlockWait reports how long to wait for a block dated ahead of the local
// clock, and whether the timestamp is inside the window worth waiting for. The
// window is compared in whole seconds, the granularity the consensus engines use
// for ErrFutureBlock, so a timestamp that would wrap int64 never reaches a timer.
func futureBlockWait(headerTime uint64, now time.Time) (time.Duration, bool) {
	// A clock before the epoch makes the unsigned bound wrap to a huge value,
	// which would classify every timestamp as inside the window and bring back
	// the unbounded wait this function exists to remove.
	if now.Unix() < 0 {
		return 0, false
	}
	if headerTime > uint64(now.Unix())+maxFutureBlockSeconds {
		return 0, false
	}
	return time.Unix(int64(headerTime), 0).Sub(now), true
}

func belowUncleDist(number, height uint64) bool {
	return number+maxUncleDist < height
}

var (
	blockAnnounceInMeter   = metrics.NewRegisteredMeter("eth/fetcher/block/announces/in", nil)
	blockAnnounceOutTimer  = metrics.NewRegisteredTimer("eth/fetcher/block/announces/out", nil)
	blockAnnounceDropMeter = metrics.NewRegisteredMeter("eth/fetcher/block/announces/drop", nil)
	blockAnnounceDOSMeter  = metrics.NewRegisteredMeter("eth/fetcher/block/announces/dos", nil)

	blockBroadcastInMeter   = metrics.NewRegisteredMeter("eth/fetcher/block/broadcasts/in", nil)
	blockBroadcastOutTimer  = metrics.NewRegisteredTimer("eth/fetcher/block/broadcasts/out", nil)
	blockBroadcastDropMeter = metrics.NewRegisteredMeter("eth/fetcher/block/broadcasts/drop", nil)
	blockBroadcastDOSMeter  = metrics.NewRegisteredMeter("eth/fetcher/block/broadcasts/dos", nil)
	blockFutureDropMeter    = metrics.NewRegisteredMeter("eth/fetcher/block/broadcasts/future", nil)

	headerFetchMeter = metrics.NewRegisteredMeter("eth/fetcher/block/headers", nil)
	bodyFetchMeter   = metrics.NewRegisteredMeter("eth/fetcher/block/bodies", nil)

	headerFilterInMeter  = metrics.NewRegisteredMeter("eth/fetcher/block/filter/headers/in", nil)
	headerFilterOutMeter = metrics.NewRegisteredMeter("eth/fetcher/block/filter/headers/out", nil)
	bodyFilterInMeter    = metrics.NewRegisteredMeter("eth/fetcher/block/filter/bodies/in", nil)
	bodyFilterOutMeter   = metrics.NewRegisteredMeter("eth/fetcher/block/filter/bodies/out", nil)

	blockParkedRefusedMeter   = metrics.NewRegisteredMeter("eth/fetcher/block/parked/refused", nil)
	blockParkedStaleMeter     = metrics.NewRegisteredMeter("eth/fetcher/block/parked/stale", nil)
	blockParkedDeadlineMeter  = metrics.NewRegisteredMeter("eth/fetcher/block/parked/deadline", nil)
	blockParkedFullMeter      = metrics.NewRegisteredMeter("eth/fetcher/block/parked/full", nil)
	blockParkedReclaimedMeter = metrics.NewRegisteredMeter("eth/fetcher/block/parked/reclaimed", nil)
)

var (
	errTerminated = errors.New("terminated")
)

// blockRetrievalFn is a callback type for retrieving a block from the local chain.
type blockRetrievalFn func(common.Hash) *types.Block

// headerRequesterFn is a callback type for sending a header retrieval request.
type headerRequesterFn func(common.Hash, chan *eth.Response) (*eth.Request, error)

// bodyRequesterFn is a callback type for sending a body retrieval request.
type bodyRequesterFn func([]common.Hash, chan *eth.Response) (*eth.Request, error)

// headerVerifierFn is a callback type to verify a block's header for fast propagation.
type headerVerifierFn func(header *types.Header) error

// proposeBlockHandlerFn is a callback type to handle a block by the consensus
type proposeBlockHandlerFn func(header *types.Header) error

// blockBroadcasterFn is a callback type for broadcasting a block to connected peers.
type blockBroadcasterFn func(block *types.Block, propagate bool)

// chainHeightFn is a callback type to retrieve the current chain height.
type chainHeightFn func() uint64

// blockInsertFn is a callback type to insert a batch of blocks into the local chain.
type blockInsertFn func(block *types.Block) error

type blockPrepareFn func(block *types.Block) error

// peerDropFn is a callback type for dropping a peer detected as malicious.
type peerDropFn func(id string)

// blockAnnounce is the hash notification of the availability of a new block in the
// network.
type blockAnnounce struct {
	hash   common.Hash   // Hash of the block being announced
	number uint64        // Number of the block being announced (0 = unknown | old protocol)
	header *types.Header // Header of the block partially reassembled (new protocol)
	time   time.Time     // Timestamp of the announcement

	origin string // Identifier of the peer originating the notification

	retries int // Allowance-refusal retries

	fetchHeader headerRequesterFn // Fetcher function to retrieve the header of an announced block
	fetchBodies bodyRequesterFn   // Fetcher function to retrieve the body of an announced block
}

// headerFilterTask represents a batch of headers needing fetcher filtering.
type headerFilterTask struct {
	peer    string          // The source peer of block headers
	headers []*types.Header // Collection of headers to filter
	time    time.Time       // Arrival time of the headers
}

// bodyFilterTask represents a batch of block bodies (transactions and uncles)
// needing fetcher filtering.
type bodyFilterTask struct {
	peer         string                 // The source peer of block bodies
	transactions [][]*types.Transaction // Collection of transactions per block bodies
	uncles       [][]*types.Header      // Collection of uncles per block bodies
	time         time.Time              // Arrival time of the blocks' contents
}

// blockInject represents a schedules import operation.
type blockInject struct {
	origin string
	block  *types.Block
}

type peerDrop struct {
	peer string
	done chan struct{}
}

type parkedBlock struct {
	block      *types.Block
	deadline   time.Time
	claimed    bool      // a caller (scan or delivery) owns the entry and is creating its signature
	stored     bool      // the block is on disk as of admission or the last scan; the scan refreshes it
	retryAfter time.Time // a skipped signature is not retried before this; zero means ready
}

type parkedAdmission struct {
	stored     bool
	victim     common.Hash
	victimPark *parkedBlock
}

type readySignature struct {
	block    *types.Block
	deadline time.Time
}

// BlockFetcher is responsible for accumulating block announcements from various peers
// and scheduling them for retrieval.
type BlockFetcher struct {
	// Various event channels
	notify chan *blockAnnounce
	inject chan *blockInject

	headerFilter chan chan *headerFilterTask
	bodyFilter   chan chan *bodyFilterTask

	drop     chan peerDrop
	done     chan common.Hash
	quit     chan struct{}
	loopDone chan struct{} // closed when the loop returns; never closed for a fetcher that was never started
	stopOnce sync.Once

	// responseTimeout bounds how long an explicitly requested block part
	// may stay unanswered. It is 2x fetchTimeout to leave room for a catchup
	// after the announce itself already expired; a peer that still does not
	// answer is dropped as a protocol violation. A field so tests can shrink
	// it before starting the waiter (read by the waiter goroutine, written
	// before it starts).
	responseTimeout time.Duration

	// Announce states
	announces  map[string]int                   // Per peer blockAnnounce counts to prevent memory exhaustion
	announced  map[common.Hash][]*blockAnnounce // Announced blocks, scheduled for fetching
	fetching   map[common.Hash]*blockAnnounce   // Announced blocks, currently fetching
	fetched    map[common.Hash][]*blockAnnounce // Blocks with headers fetched, scheduled for body retrieval
	completing map[common.Hash]*blockAnnounce   // Blocks with headers, currently body-completing
	fetchTimer *time.Timer                      // Fetch timer of the running loop, nil before Start

	// Block cache
	queue  *prque.Prque[int64, *blockInject] // Queue containing the import operations (block number sorted)
	queues map[string]int                    // Per peer block counts to prevent memory exhaustion
	queued map[common.Hash]*blockInject      // Set of already queued blocks (to dedup imports)
	knowns *lru.Cache[common.Hash, struct{}]

	parkedMu      sync.Mutex
	parked        map[common.Hash]*parkedBlock
	pending       map[common.Hash]parkedAdmission // Only the gate releases a booking, so forgetHash leaves it alone (guarded by parkedMu)
	signing       map[common.Hash]struct{}        // signatures in flight: a running hook, or a park admission holding the hash across the signer gate; a hash with no entry is recorded too, and the marker outlives a parked entry evicted at its deadline (guarded by parkedMu)
	signingBatch  bool                            // a waiter-dispatched signing batch is running (guarded by parkedMu)
	parkedWaiter  bool                            // waitParkedSignatures is running (guarded by parkedMu)
	parkedTimeout time.Duration                   // bound per parked block; a field so tests can shrink it before anything is parked (read under parkedMu; tests write it before the first park, where no reader can race)

	// Callbacks
	getBlock            blockRetrievalFn      // Retrieves a block from the local chain
	verifyHeader        headerVerifierFn      // Checks if a block's headers have a valid proof of work
	handleProposedBlock proposeBlockHandlerFn // Consensus v2 specific: Handle new proposed block
	broadcastBlock      blockBroadcasterFn    // Broadcasts a block to connected peers
	chainHeight         chainHeightFn         // Retrieves the current chain's height
	insertBlock         blockInsertFn         // Injects a batch of blocks into the chain
	prepareBlock        blockPrepareFn
	dropPeer            peerDropFn // Drops a peer for misbehaving

	canonicalHash func(number uint64) common.Hash // Returns the canonical hash at a height, or the zero hash
	syncing       func() bool                     // Reports whether the node is still snap syncing
	signerGate    func() bool                     // Reports whether parking is worthwhile; nil means always ready

	// Testing hooks
	announceChangeHook func(common.Hash, bool)                     // Method to call upon adding or deleting a hash from the blockAnnounce list
	queueChangeHook    func(common.Hash, bool)                     // Method to call upon adding or deleting a block from the import queue
	queueReleaseHook   func(common.Hash)                           // Method to call upon releasing a block's peer allowance
	queueDropHook      func(common.Hash, string, string, int, int) // Method to call upon dropping a block before insertBlock: hash, peer, dropReason*, peer queue count, queued length (-1 off the fetcher loop)
	fetchingHook       func([]common.Hash)                         // Method to call upon starting a block (eth/61) or header (eth/62) fetch
	completingHook     func([]common.Hash)                         // Method to call upon starting a block body fetch (eth/62)
	signHook           func(*types.Block) error
	appendM2HeaderHook func(*types.Block) (*types.Block, bool, error)
}

// NewBlockFetcher creates a block fetcher to retrieve blocks based on hash announcements.
func NewBlockFetcher(getBlock blockRetrievalFn, verifyHeader headerVerifierFn, handleProposedBlock proposeBlockHandlerFn, broadcastBlock blockBroadcasterFn, chainHeight chainHeightFn, insertBlock blockInsertFn, prepareBlock blockPrepareFn, dropPeer peerDropFn, canonicalHash func(number uint64) common.Hash, syncing func() bool) *BlockFetcher {
	return &BlockFetcher{
		notify:              make(chan *blockAnnounce),
		inject:              make(chan *blockInject),
		headerFilter:        make(chan chan *headerFilterTask),
		bodyFilter:          make(chan chan *bodyFilterTask),
		drop:                make(chan peerDrop),
		done:                make(chan common.Hash),
		quit:                make(chan struct{}),
		loopDone:            make(chan struct{}),
		responseTimeout:     2 * fetchTimeout,
		announces:           make(map[string]int),
		announced:           make(map[common.Hash][]*blockAnnounce),
		fetching:            make(map[common.Hash]*blockAnnounce),
		fetched:             make(map[common.Hash][]*blockAnnounce),
		completing:          make(map[common.Hash]*blockAnnounce),
		queue:               prque.New[int64, *blockInject](nil),
		queues:              make(map[string]int),
		queued:              make(map[common.Hash]*blockInject),
		knowns:              lru.NewCache[common.Hash, struct{}](blockLimit),
		parked:              make(map[common.Hash]*parkedBlock),
		pending:             make(map[common.Hash]parkedAdmission),
		signing:             make(map[common.Hash]struct{}),
		parkedTimeout:       parkedImportTimeout,
		canonicalHash:       canonicalHash,
		syncing:             syncing,
		getBlock:            getBlock,
		verifyHeader:        verifyHeader,
		handleProposedBlock: handleProposedBlock,
		broadcastBlock:      broadcastBlock,
		chainHeight:         chainHeight,
		insertBlock:         insertBlock,
		prepareBlock:        prepareBlock,
		dropPeer:            dropPeer,
	}
}

// Start boots up the announcement based synchroniser, accepting and processing
// hash notifications and block fetches until termination requested.
func (f *BlockFetcher) Start() {
	go f.loop()
}

// Stop terminates the announcement based synchroniser, canceling all pending
// operations. It is safe to call more than once.
func (f *BlockFetcher) Stop() {
	f.stopOnce.Do(func() { close(f.quit) })
}

// Notify announces the fetcher of the potential availability of a new block in
// the network.
func (f *BlockFetcher) Notify(peer string, hash common.Hash, number uint64, time time.Time,
	headerFetcher headerRequesterFn, bodyFetcher bodyRequesterFn) error {
	block := &blockAnnounce{
		hash:        hash,
		number:      number,
		time:        time,
		origin:      peer,
		fetchHeader: headerFetcher,
		fetchBodies: bodyFetcher,
	}
	select {
	case f.notify <- block:
		return nil
	case <-f.quit:
		return errTerminated
	}
}

// Enqueue tries to fill gaps the fetcher's future import queue.
func (f *BlockFetcher) Enqueue(peer string, block *types.Block) error {
	op := &blockInject{
		origin: peer,
		block:  block,
	}
	select {
	case f.inject <- op:
		return nil
	case <-f.quit:
		return errTerminated
	}
}

// Drop removes all pending announcements and in-flight header/body fetch state
// belonging to a disconnected peer, keeping other peers' announcements intact.
func (f *BlockFetcher) Drop(peer string) error {
	req := peerDrop{peer: peer, done: make(chan struct{})}
	select {
	case f.drop <- req:
	case <-f.quit:
		return errTerminated
	}
	select {
	case <-req.done:
		return nil
	case <-f.quit:
		return errTerminated
	}
}

// waitResponse waits for the reply of an explicitly requested block part. It
// reports false if the request was abandoned: the peer went away, the fetcher
// stopped, or the peer did not answer in time and was dropped. No response was
// taken on those paths, so the caller owes no Done verdict; its deferred
// Request.Close releases the dispatcher entry either way.
func (f *BlockFetcher) waitResponse(peer string, req *eth.Request, resCh chan *eth.Response) (*eth.Response, bool) {
	timeout := time.NewTimer(f.responseTimeout)
	defer timeout.Stop()

	select {
	case res := <-resCh:
		return res, true
	case <-req.Terminated():
		return nil, false
	case <-timeout.C:
		// The timeout and a cancellation path may become ready together; Go
		// picks randomly among ready select cases, so arbitrate before blaming
		// the peer: a fetcher that stopped or a request that was terminated is
		// not a peer fault.
		select {
		case <-req.Terminated():
			return nil, false
		case <-f.quit:
			return nil, false
		case res := <-resCh:
			return res, true
		default:
		}
		// The peer advertised the block and then did not serve it. The hash was
		// already rescheduled, so an unresponsive peer is a protocol violation.
		f.dropPeer(peer)
		return nil, false
	case <-f.quit:
		return nil, false
	}
}

// FilterHeaders extracts all the headers that were explicitly requested by the fetcher,
// returning those that should be handled differently.
func (f *BlockFetcher) FilterHeaders(peer string, headers []*types.Header, time time.Time) []*types.Header {
	log.Trace("Filtering headers", "peer", peer, "headers", len(headers))

	// Send the filter channel to the fetcher
	filter := make(chan *headerFilterTask)

	select {
	case f.headerFilter <- filter:
	case <-f.quit:
		return nil
	}
	// Request the filtering of the header list
	select {
	case filter <- &headerFilterTask{peer: peer, headers: headers, time: time}:
	case <-f.quit:
		return nil
	}
	// Retrieve the headers remaining after filtering
	select {
	case task := <-filter:
		return task.headers
	case <-f.quit:
		return nil
	}
}

// FilterBodies extracts all the block bodies that were explicitly requested by
// the fetcher, returning those that should be handled differently.
func (f *BlockFetcher) FilterBodies(peer string, transactions [][]*types.Transaction, uncles [][]*types.Header, time time.Time) ([][]*types.Transaction, [][]*types.Header) {
	log.Trace("Filtering bodies", "peer", peer, "txs", len(transactions), "uncles", len(uncles))

	// Send the filter channel to the fetcher
	filter := make(chan *bodyFilterTask)

	select {
	case f.bodyFilter <- filter:
	case <-f.quit:
		return nil, nil
	}
	// Request the filtering of the body list
	select {
	case filter <- &bodyFilterTask{peer: peer, transactions: transactions, uncles: uncles, time: time}:
	case <-f.quit:
		return nil, nil
	}
	// Retrieve the bodies remaining after filtering
	select {
	case task := <-filter:
		return task.transactions, task.uncles
	case <-f.quit:
		return nil, nil
	}
}

// Loop is the main fetcher loop, checking and processing various notification
// events.
func (f *BlockFetcher) loop() {
	defer close(f.loopDone)

	// Iterate the block fetching until a quit is requested
	fetchTimer := time.NewTimer(0)
	completeTimer := time.NewTimer(0)
	f.fetchTimer = fetchTimer

	for {
		// Clean up any expired block fetches
		for hash, announce := range f.fetching {
			if time.Since(announce.time) > fetchTimeout {
				f.forgetHash(hash)
			}
		}
		// Clean up expired body retrievals; queued blocks are left to the import path
		for hash, announce := range f.completing {
			if f.queued[hash] == nil && time.Since(announce.time) > fetchTimeout {
				f.forgetHash(hash)
			}
		}
		// Import any queued blocks that could potentially fit
		height := f.chainHeight()
		for !f.queue.Empty() {
			op := f.queue.PopItem()
			if f.queueChangeHook != nil {
				f.queueChangeHook(op.block.Hash(), false)
			}
			// If too high up the chain or phase, continue later
			number := op.block.NumberU64()
			if number > height+1 {
				f.queue.Push(op, -int64(op.block.NumberU64()))
				if f.queueChangeHook != nil {
					f.queueChangeHook(op.block.Hash(), true)
				}
				break
			}
			// Otherwise if fresh and still unknown, try and import
			hash := op.block.Hash()
			if number+maxUncleDist < height {
				f.reportDrop(op.origin, hash, dropReasonStale)
				f.forgetBlock(hash)
				continue
			}
			if f.getBlock(hash) != nil {
				f.reportDrop(op.origin, hash, dropReasonImported)
				f.forgetBlock(hash)
				continue
			}
			f.insert(op.origin, op.block)
		}
		// Wait for an outside event to occur
		select {
		case <-f.quit:
			// Fetcher terminating, abort all operations
			return

		case notification := <-f.notify:
			// A block was announced, make sure the peer isn't DOSing us
			blockAnnounceInMeter.Mark(1)

			count := f.announces[notification.origin] + 1
			if count > hashLimit {
				log.Debug("Peer exceeded outstanding announces", "peer", notification.origin, "limit", hashLimit)
				blockAnnounceDOSMeter.Mark(1)
				break
			}
			// If we have a valid block number, check that it's potentially useful
			height := f.chainHeight()
			if !IsPlausibleAnnouncement(notification.number, height) {
				log.Debug("Peer discarded announcement", "peer", notification.origin, "number", notification.number, "hash", notification.hash, "height", height)
				blockAnnounceDropMeter.Mark(1)
				break
			}
			// All is well, schedule the announce if block's not yet downloading
			if _, ok := f.fetching[notification.hash]; ok {
				break
			}
			if announce, ok := f.completing[notification.hash]; ok {
				// Expiry runs only at the top of the loop, so an idle loop can still
				// hold a body request that timed out. Expire it here rather than drop
				// the announcement; queued blocks stay with the import path.
				if f.queued[notification.hash] != nil || time.Since(announce.time) <= fetchTimeout {
					break
				}
				f.forgetHash(notification.hash)
			}
			f.scheduleAnnounce(notification)

		case op := <-f.inject:
			// A direct block insertion was requested, try and fill any pending gaps
			blockBroadcastInMeter.Mark(1)
			f.enqueue(op.origin, op.block, nil)

		case req := <-f.drop:
			f.dropPeerState(req.peer)
			f.rescheduleFetch(fetchTimer)
			f.rescheduleComplete(completeTimer)
			close(req.done)

		case hash := <-f.done:
			// A pending import finished, remove all traces of the notification
			f.forgetHash(hash)
			f.forgetBlock(hash)

		case <-fetchTimer.C:
			// At least one block's timer ran out, check for needing retrieval
			request := make(map[string][]common.Hash)

			for hash, announces := range f.announced {
				if time.Since(announces[0].time) > arriveTimeout-gatherSlack {
					// Pick a random peer to retrieve from, reset all others
					announce := announces[rand.Intn(len(announces))]
					f.forgetHash(hash)

					// If the block still didn't arrive, queue for fetching
					if f.getBlock(hash) == nil {
						request[announce.origin] = append(request[announce.origin], hash)
						f.fetching[hash] = announce
					}
				}
			}
			// Send out all block header requests
			for peer, hashes := range request {
				log.Trace("Fetching scheduled headers", "peer", peer, "list", hashes)

				type headerFetch struct {
					hash  common.Hash
					fetch headerRequesterFn
				}
				fetches := make([]headerFetch, len(hashes))
				for i, hash := range hashes {
					fetches[i] = headerFetch{hash: hash, fetch: f.fetching[hash].fetchHeader}
				}
				go func(peer string, hashes []common.Hash, fetches []headerFetch) {
					if f.fetchingHook != nil {
						f.fetchingHook(hashes)
					}
					for _, item := range fetches {
						headerFetchMeter.Mark(1)
						go func(hash common.Hash, fetchHeader headerRequesterFn) {
							resCh := make(chan *eth.Response)

							req, err := fetchHeader(hash, resCh)
							if err != nil {
								// A legacy peer delivers the reply through the
								// node layer; a failed send has no reply to wait
								// for. Neither may be counted as a peer failure.
								return
							}
							if req == nil {
								return
							}
							defer req.Close()

							res, ok := f.waitResponse(peer, req, resCh)
							if !ok || res == nil {
								return
							}
							res.Done <- nil
							// xdc/166 replies are matched by request id, so the
							// leftovers are dropped on purpose: the legacy hand-off
							// fed them to the downloader, which cannot tell them
							// apart from a reply to its own request.
							f.FilterHeaders(peer, *res.Res.(*eth.BlockHeadersPacket), time.Now())
						}(item.hash, item.fetch)
					}
				}(peer, hashes, fetches)
			}
			// Schedule the next fetch if blocks are still pending
			f.rescheduleFetch(fetchTimer)

		case <-completeTimer.C:
			// At least one header's timer ran out, retrieve everything
			request := make(map[string][]common.Hash)

			for hash, announces := range f.fetched {
				// Pick a random peer to retrieve from, reset all others
				announce := announces[rand.Intn(len(announces))]
				f.forgetHash(hash)

				// If the block still didn't arrive, queue for completion
				if f.getBlock(hash) == nil {
					request[announce.origin] = append(request[announce.origin], hash)
					f.completing[hash] = announce
				}
			}
			// Send out all block body requests
			for peer, hashes := range request {
				log.Trace("Fetching scheduled bodies", "peer", peer, "list", hashes)

				// Create a closure of the fetch and schedule in on a new thread
				if f.completingHook != nil {
					f.completingHook(hashes)
				}
				fetchBodies := f.completing[hashes[0]].fetchBodies
				bodyFetchMeter.Mark(int64(len(hashes)))

				go func(peer string, hashes []common.Hash) {
					resCh := make(chan *eth.Response)

					req, err := fetchBodies(hashes, resCh)
					if err != nil {
						return
					}
					if req == nil {
						return
					}
					defer req.Close()

					res, ok := f.waitResponse(peer, req, resCh)
					if !ok || res == nil {
						return
					}
					res.Done <- nil
					txs, uncles := res.Res.(*eth.BlockBodiesPacket).Unpack()
					// Leftovers are dropped for the same reason as the header
					// path above.
					f.FilterBodies(peer, txs, uncles, time.Now())
				}(peer, hashes)
			}
			// Schedule the next fetch if blocks are still pending
			f.rescheduleComplete(completeTimer)

		case filter := <-f.headerFilter:
			// Headers arrived from a remote peer. Extract those that were explicitly
			// requested by the fetcher, and return everything else so it's delivered
			// to other parts of the system.
			var task *headerFilterTask
			select {
			case task = <-filter:
			case <-f.quit:
				return
			}
			headerFilterInMeter.Mark(int64(len(task.headers)))

			// Split the batch of headers into unknown ones (to return to the caller),
			// knowns incomplete ones (requiring body retrievals) and completed blocks.
			unknown, incomplete, complete := []*types.Header{}, []*blockAnnounce{}, []*types.Block{}
			for _, header := range task.headers {
				hash := header.Hash()

				// Filter fetcher-requested headers from other synchronisation algorithms
				if announce := f.fetching[hash]; announce != nil && announce.origin == task.peer && f.fetched[hash] == nil && f.completing[hash] == nil && f.queued[hash] == nil {
					// If the delivered header does not match the promised number, drop the announcer
					if header.Number.Uint64() != announce.number {
						log.Trace("Invalid block number fetched", "peer", announce.origin, "hash", header.Hash(), "announced", announce.number, "provided", header.Number)
						go f.dropPeer(announce.origin)
						f.forgetHash(hash)
						continue
					}
					// Only keep if not imported by other means
					if f.getBlock(hash) == nil {
						announce.header = header
						announce.time = task.time

						// If the block is empty (header only), short circuit into the final import queue
						if header.TxHash == types.DeriveSha(types.Transactions{}, trie.NewStackTrie(nil)) && header.UncleHash == types.CalcUncleHash([]*types.Header{}) {
							log.Trace("Block empty, skipping body retrieval", "peer", announce.origin, "number", header.Number, "hash", header.Hash())

							block := types.NewBlockWithHeader(header)
							block.ReceivedAt = task.time

							complete = append(complete, block)
							f.completing[hash] = announce
							// The header request is done: drop its fetching entry so the
							// fetching sweep cannot expire this queued block's completing
							// entry. Its announce slot was already released at fetch time.
							delete(f.fetching, hash)
							continue
						}
						// Otherwise add to the list of blocks needing completion
						incomplete = append(incomplete, announce)
					} else {
						log.Trace("Block already imported, discarding header", "peer", announce.origin, "number", header.Number, "hash", header.Hash())
						f.forgetHash(hash)
					}
				} else {
					// BlockFetcher doesn't know about it, add to the return list
					unknown = append(unknown, header)
				}
			}
			headerFilterOutMeter.Mark(int64(len(unknown)))
			select {
			case filter <- &headerFilterTask{headers: unknown, time: task.time}:
			case <-f.quit:
				return
			}
			// Schedule the retrieved headers for body completion
			for _, announce := range incomplete {
				hash := announce.header.Hash()
				if _, ok := f.completing[hash]; ok {
					continue
				}
				f.fetched[hash] = append(f.fetched[hash], announce)
				if len(f.fetched) == 1 {
					f.rescheduleComplete(completeTimer)
				}
			}
			// Schedule the header-only blocks for import
			for _, block := range complete {
				if announce := f.completing[block.Hash()]; announce != nil {
					f.enqueue(announce.origin, block, announce)
				}
			}

		case filter := <-f.bodyFilter:
			// Block bodies arrived, extract any explicitly requested blocks, return the rest
			var task *bodyFilterTask
			select {
			case task = <-filter:
			case <-f.quit:
				return
			}
			bodyFilterInMeter.Mark(int64(len(task.transactions)))
			blocks := []*types.Block{}
			// abort early if there's nothing explicitly requested
			if len(f.completing) > 0 {
				for i := 0; i < len(task.transactions) && i < len(task.uncles); i++ {
					// Match up a body to any possible completion request
					var (
						matched   = false
						uncleHash common.Hash // calculated lazily and reused
						txnHash   common.Hash // calculated lazily and reused
					)
					for hash, announce := range f.completing {
						if f.queued[hash] != nil || announce.origin != task.peer {
							continue
						}
						if uncleHash == (common.Hash{}) {
							uncleHash = types.CalcUncleHash(task.uncles[i])
						}
						if uncleHash != announce.header.UncleHash {
							continue
						}
						if txnHash == (common.Hash{}) {
							txnHash = types.DeriveSha(types.Transactions(task.transactions[i]), trie.NewStackTrie(nil))
						}
						if txnHash != announce.header.TxHash {
							continue
						}
						// Mark the body matched, reassemble if still unknown
						matched = true
						if f.getBlock(hash) == nil {
							block := types.NewBlockWithHeader(announce.header).WithBody(types.Body{Transactions: task.transactions[i], Uncles: task.uncles[i]})
							block.ReceivedAt = task.time
							blocks = append(blocks, block)
						} else {
							f.forgetHash(hash)
						}
					}
					if matched {
						task.transactions = append(task.transactions[:i], task.transactions[i+1:]...)
						task.uncles = append(task.uncles[:i], task.uncles[i+1:]...)
						i--
						continue
					}
				}
			}
			bodyFilterOutMeter.Mark(int64(len(task.transactions)))
			select {
			case filter <- task:
			case <-f.quit:
				return
			}
			// Schedule the retrieved blocks for ordered import
			for _, block := range blocks {
				if announce := f.completing[block.Hash()]; announce != nil {
					f.enqueue(announce.origin, block, announce)
				}
			}
		}
	}
}

// rescheduleFetch resets the specified fetch timer to the next blockAnnounce timeout.
func (f *BlockFetcher) rescheduleFetch(fetch *time.Timer) {
	// Short circuit if no blocks are announced
	if len(f.announced) == 0 {
		return
	}
	// Otherwise find the earliest expiring announcement
	earliest := time.Now()
	for _, announces := range f.announced {
		if earliest.After(announces[0].time) {
			earliest = announces[0].time
		}
	}
	fetch.Reset(arriveTimeout - time.Since(earliest))
}

// rescheduleComplete resets the specified completion timer to the next fetch timeout.
func (f *BlockFetcher) rescheduleComplete(complete *time.Timer) {
	// Short circuit if no headers are fetched
	if len(f.fetched) == 0 {
		return
	}
	// Otherwise find the earliest expiring announcement
	earliest := time.Now()
	for _, announces := range f.fetched {
		if earliest.After(announces[0].time) {
			earliest = announces[0].time
		}
	}
	complete.Reset(gatherSlack - time.Since(earliest))
}

// enqueue schedules a new future import operation, if the block to be imported
// has not yet been seen. attempt is the completing announce that retrieved the
// block, or nil for a direct broadcast.
func (f *BlockFetcher) enqueue(peer string, block *types.Block, attempt *blockAnnounce) {
	hash := block.Hash()
	if f.knowns.Contains(hash) {
		log.Trace("Discarded propagated block, known block", "peer", peer, "number", block.Number(), "hash", hash, "limit", blockLimit)
		f.reportDrop(peer, hash, dropReasonKnown)
		return
	}
	// Ensure the peer isn't DOSing us
	count := f.queues[peer] + 1
	if count > blockLimit {
		log.Debug("Refused block, exceeded allowance", "peer", peer, "number", block.Number(), "hash", hash, "limit", blockLimit)
		blockBroadcastDOSMeter.Mark(1)
		f.reportDrop(peer, hash, dropReasonAllowance)
		f.retryAnnounce(peer, hash, attempt)
		return
	}
	// Discard any past or too distant blocks, using the same overflow-safe
	// plausibility window as block announcements so a far-future number (e.g.
	// MaxUint64) cannot wrap to a small distance and slip into the queue.
	if !IsPlausibleAnnouncement(block.NumberU64(), f.chainHeight()) {
		log.Debug("Discarded propagated block, too far away", "peer", peer, "number", block.Number(), "hash", hash)
		blockBroadcastDropMeter.Mark(1)
		f.reportDrop(peer, hash, dropReasonWindow)
		f.forgetHash(hash)
		return
	}
	// Schedule the block for future importing
	if _, ok := f.queued[hash]; !ok {
		op := &blockInject{
			origin: peer,
			block:  block,
		}
		f.queues[peer] = count
		f.queued[hash] = op
		f.knowns.Add(hash, struct{}{})
		f.queue.Push(op, -int64(block.NumberU64()))
		if f.queueChangeHook != nil {
			f.queueChangeHook(op.block.Hash(), true)
		}
		log.Debug("Queued propagated block", "peer", peer, "number", block.Number(), "hash", hash, "queued", f.queue.Size())
	} else {
		f.reportDrop(peer, hash, dropReasonDuplicate)
	}
}

// scheduleAnnounce records an announcement and arms the fetch timer for the first
// pending hash.
func (f *BlockFetcher) scheduleAnnounce(announce *blockAnnounce) {
	f.announces[announce.origin]++
	f.announced[announce.hash] = append(f.announced[announce.hash], announce)
	if f.announceChangeHook != nil && len(f.announced[announce.hash]) == 1 {
		f.announceChangeHook(announce.hash, true)
	}
	if f.fetchTimer != nil && len(f.announced) == 1 {
		f.rescheduleFetch(f.fetchTimer)
	}
}

// retryAnnounce re-arms a refused delivery that is still the active completing
// request, bounded by maxAnnounceRetries and the peer's announce limit.
func (f *BlockFetcher) retryAnnounce(peer string, hash common.Hash, attempt *blockAnnounce) {
	if attempt == nil {
		// A refused broadcast has no attempt to retry. Drop header state so it
		// cannot block later announcements, but keep an outstanding body request.
		body := f.completing[hash]
		f.forgetHash(hash)
		if body != nil {
			f.completing[hash] = body
		}
		return
	}
	announce := f.completing[hash]
	if announce == nil || announce != attempt || announce.origin != peer {
		return
	}
	delete(f.completing, hash)
	if announce.retries >= maxAnnounceRetries {
		log.Debug("Dropped block retry, delivery refused too often", "peer", peer, "number", announce.number, "hash", hash, "retries", announce.retries)
		return
	}
	if f.announces[peer] >= hashLimit {
		log.Debug("Dropped block retry, peer exceeded outstanding announces", "peer", peer, "limit", hashLimit)
		blockAnnounceDOSMeter.Mark(1)
		return
	}
	if !IsPlausibleAnnouncement(announce.number, f.chainHeight()) {
		return
	}
	announce.retries++
	announce.time = time.Now()
	f.scheduleAnnounce(announce)
}

// finishImport hands the import result back to the loop. The loop returns on quit
// without draining done, so a stopped fetcher drops the result instead of leaving
// this goroutine blocked on the unbuffered channel.
func (f *BlockFetcher) finishImport(hash common.Hash) {
	select {
	case f.done <- hash:
	case <-f.quit:
	}
}

// insert spawns a new goroutine to run a block insertion into the chain. If the
// block's number is at the same height as the current import phase, it updates
// the phase states accordingly.
func (f *BlockFetcher) insert(peer string, block *types.Block) {
	hash := block.Hash()

	// Run the import on a new thread
	log.Debug("Importing propagated block", "peer", peer, "number", block.Number(), "hash", hash)
	go func() {
		defer f.finishImport(hash)

		// If the parent's unknown, abort insertion
		parent := f.getBlock(block.ParentHash())
		if parent == nil {
			if f.queueDropHook != nil {
				f.queueDropHook(hash, peer, dropReasonUnknownParent, -1, -1)
			}
			log.Debug("Unknown parent of propagated block", "peer", peer, "number", block.Number(), "hash", hash, "parent", block.ParentHash())
			return
		}
		isM2 := false
	again:
		err := f.verifyHeader(block.Header())
		// Quickly validate the header and propagate the block if it passes
		switch err {
		case nil:
			// All ok, quickly propagate to our peers
			if !isM2 {
				blockBroadcastOutTimer.UpdateSince(block.ReceivedAt)
				go f.broadcastBlock(block, true)
			}
		case consensus.ErrFutureBlock:
			delay, ok := futureBlockWait(block.Time(), time.Now())
			if !ok {
				log.Debug("Discarded propagated block, timestamp beyond the future window", "peer", peer, "number", block.Number(), "hash", hash, "time", block.Time())
				blockFutureDropMeter.Mark(1)
				// The block was never imported, so it must not stay in the known
				// cache: a later delivery of the same hash would otherwise be
				// dropped as "known block" and never retried here.
				f.knowns.Remove(hash)
				return
			}
			log.Debug("Receive future block", "number", block.NumberU64(), "hash", block.Hash().Hex(), "delay", delay)
			time.Sleep(delay)
			goto again
		case consensus.ErrNoValidatorSignature:
			newBlock := block
			var errM2 error
			if f.appendM2HeaderHook != nil {
				if newBlock, isM2, errM2 = f.appendM2HeaderHook(block); errM2 != nil {
					if f.queueDropHook != nil {
						f.queueDropHook(hash, peer, dropReasonM2Append, -1, -1)
					}
					log.Error("Append m2 to block header fail", "err", errM2)
					return
				}
			}
			if !isM2 {
				blockBroadcastOutTimer.UpdateSince(block.ReceivedAt)
				go f.broadcastBlock(block, true)
				if err := f.prepareBlock(block); err != nil {
					log.Debug("Propagated block prepare failed", "peer", peer, "number", block.Number(), "hash", hash, "err", err)
				}
				return
			}
			log.Debug("Append M2 to header block", "number", block.NumberU64(), "hash", block.Hash())
			if err := f.prepareBlock(block); err != nil {
				log.Debug("Propagated block prepare failed", "peer", peer, "number", block.Number(), "hash", hash, "err", err)
				return
			}
			block = newBlock
			// block is the M2 rewrite: block.Hash() is the on-chain identity, while hash
			// stays the delivery identity and must not be updated here.
			goto again
		default:
			// Something went very wrong, drop the peer
			if f.queueDropHook != nil {
				f.queueDropHook(hash, peer, dropReasonHeaderInvalid, -1, -1)
			}
			log.Warn("Propagated block verification failed", "peer", peer, "number", block.Number(), "hash", hash, "err", err)
			f.dropPeer(peer)
			return
		}
		// Run the actual import and log any issues
		if err := f.insertBlock(block); err != nil {
			log.Warn("Propagated block import failed", "peer", peer, "number", block.Number(), "hash", hash, "err", err)
			return
		}

		// A nil import error does not mean the block is in the chain: the inserter
		// discards it while fast syncing and parks a batch tail in the future queue.
		// Signing or voting on it corrupts consensus state; relaying is safe.
		if f.getBlock(block.Hash()) == nil {
			log.Debug("Propagated block was not imported, deferring signing", "peer", peer, "number", block.Number(), "hash", hash)
			// Relay first: parking waits on parkedMu, which a scan may hold across
			// its chain reads, while a signature can wait and the block cannot.
			f.relayBlock(block, isM2)
			// Reuse the miss above instead of looking the block up again.
			f.parkForSignatureStored(block, false)
			return
		}
		// The signature spends a transaction, so the block must be canonical, fresh
		// and not snap syncing. This gate must not return on a refusal.
		if f.signHook != nil && !f.syncing() {
			switch f.signatureVerdictOf(block) {
			case signNow:
				// The parked set may already own it; signing on both paths spends two transactions.
				ok, tookEntry := f.claimParkedSignature(block.Hash())
				if !ok {
					log.Debug("Imported block's signature is already in flight, parked in backoff or expired", "peer", peer, "number", block.Number(), "hash", hash)
					break
				}
				// Taking the claim can wait behind a scan, and a reorg or snap sync can land
				// in that window: re-check before signing. A refused block keeps its entry.
				if f.syncing() {
					log.Debug("Imported block's signature deferred: snap sync started while its claim was taken", "peer", peer, "number", block.Number(), "hash", hash)
					f.resolveParked(block.Hash(), false)
					break
				}
				switch f.signatureVerdictOf(block) {
				case signNow:
					err := f.signBlock(block)
					if errors.Is(err, ErrSignatureSkipped) {
						if tookEntry {
							log.Debug("Imported block's signature was skipped, keeping the parked entry", "peer", peer, "number", block.Number(), "hash", hash)
							f.deferParked(block.Hash())
							break
						}
						// No entry to keep: hold the claim across the park, so a concurrent
						// delivery cannot sign the block before its entry exists.
						log.Debug("Imported block's signature was skipped, parking it for a later attempt", "peer", peer, "number", block.Number(), "hash", hash)
						f.parkForSignatureSkipped(block, true)
						break
					}
					f.resolveParked(block.Hash(), true)
					if err != nil {
						return
					}
				case signNotCanonical:
					blockParkedRefusedMeter.Mark(1)
					log.Debug("Imported block stopped being canonical while its signature was claimed, parking it", "peer", peer, "number", block.Number(), "hash", hash)
					f.settleRefusedClaim(block, tookEntry)
				case signBelowUncleDist:
					log.Debug("Imported block fell below the uncle distance while its signature was claimed, not signing", "peer", peer, "number", block.Number(), "hash", hash)
					f.resolveParked(block.Hash(), false)
				default:
					f.resolveParked(block.Hash(), false)
				}
			case signNotCanonical:
				blockParkedRefusedMeter.Mark(1)
				log.Debug("Imported block is not canonical, parking the signature", "peer", peer, "number", block.Number(), "hash", hash)
				f.parkForSignatureStored(block, true)
			case signBelowUncleDist:
				blockParkedStaleMeter.Mark(1)
				log.Debug("Imported block fell below the uncle distance, not signing", "peer", peer, "number", block.Number(), "hash", hash)
				// The head only moves away below the uncle distance, so do not park it.
			}
		}
		err = f.handleProposedBlock(block.Header())
		if err != nil {
			log.Warn("[insert] Unable to handle new proposed block", "err", err, "number", block.Number(), "hash", block.Hash())
			return
		}
		// If import succeeded, broadcast the block
		f.relayBlock(block, isM2)
	}()
}

func (f *BlockFetcher) relayBlock(block *types.Block, isM2 bool) {
	if isM2 {
		blockBroadcastOutTimer.UpdateSince(block.ReceivedAt)
		go f.broadcastBlock(block, true)
	} else {
		blockAnnounceOutTimer.UpdateSince(block.ReceivedAt)
		go f.broadcastBlock(block, false)
	}
}

// ErrSignatureSkipped reports that a sign hook did not create a signature and the
// parked entry must stay for a later attempt.
var ErrSignatureSkipped = errors.New("block signature skipped")

func (f *BlockFetcher) signBlock(block *types.Block) error {
	err := f.signHook(block)
	if err != nil && !errors.Is(err, ErrSignatureSkipped) {
		log.Error("Can't sign the imported block", "err", err)
	}
	return err
}

// parkForSignature parks a block whose signature cannot be created yet; the
// wait is bounded by parkedImportTimeout and maxParkedSignatures. It derives the
// stored state from the chain, so the lookup is paid before the park gates run,
// even when they drop the block. Production callers pass the state they already
// know to parkForSignatureStored instead.
func (f *BlockFetcher) parkForSignature(block *types.Block) {
	f.parkForSignatureStored(block, f.getBlock(block.Hash()) != nil)
}

// parkForSignatureStored parks a block, with stored telling whether the block is
// already on disk: a stored entry is refused once maxParkedStored entries are
// stored, so a side block cannot take the slots reserved for one the downloader
// is still importing. The cap is checked at admission only; the scan flips an
// entry to stored when its block lands, which can push the count past the cap.
func (f *BlockFetcher) parkForSignatureStored(block *types.Block, stored bool) {
	f.parkForSignatureWithin(block, stored, false, time.Time{})
}

// parkForSignatureSkipped parks a block whose sign hook just skipped it. held
// keeps the caller's entry-less claim marker, so a concurrent delivery cannot
// sign the block while the gate runs, and the fresh entry carries the skip
// backoff instead of a retry on the next tick.
func (f *BlockFetcher) parkForSignatureSkipped(block *types.Block, stored bool) {
	f.parkForSignatureWithin(block, stored, true, time.Now().Add(parkedSkipBackoff))
}

// parkForSignatureWithin is the shared admission body; held reports a caller's
// claim marker already in f.signing, released on every refusal path.
func (f *BlockFetcher) parkForSignatureWithin(block *types.Block, stored, held bool, retryAfter time.Time) {
	hash := block.Hash()
	if f.signHook == nil || f.syncing() {
		if held {
			f.clearAdmission(hash)
		}
		return
	}
	select {
	case <-f.quit:
		if held {
			f.clearAdmission(hash)
		}
		return
	default:
	}
	f.parkedMu.Lock()
	if held {
		if _, ok := f.signing[hash]; !ok {
			f.parkedMu.Unlock()
			return
		}
	} else if _, ok := f.signing[hash]; ok {
		f.parkedMu.Unlock()
		return
	}
	if _, ok := f.parked[hash]; ok {
		if held {
			delete(f.signing, hash)
		}
		f.parkedMu.Unlock()
		return
	}
	var (
		victim     common.Hash
		victimPark *parkedBlock
	)
	if reason := f.parkedFullLocked(stored); reason != "" {
		var ok bool
		victim, victimPark, ok = f.reclaimSkippedLocked(stored)
		if !ok {
			blockParkedFullMeter.Mark(1)
			if held {
				delete(f.signing, hash)
			}
			f.parkedMu.Unlock()
			log.Debug(reason, "number", block.Number(), "hash", hash)
			return
		}
	}
	// Hold the admission marker across the gate, so a concurrent claim cannot
	// sign the block before the park books it, and reserve the slot, so a
	// concurrent admission cannot take it before the entry is inserted.
	f.signing[hash] = struct{}{}
	f.pending[hash] = parkedAdmission{stored: stored, victim: victim, victimPark: victimPark}
	f.parkedMu.Unlock()
	if !f.gateReady(hash) {
		log.Debug("Not parking the block's signature, this node is not a signer", "number", block.Number(), "hash", block.Hash())
		return
	}
	select {
	case <-f.quit:
		f.clearAdmission(hash)
		return
	default:
	}
	f.parkedMu.Lock()
	// No production path clears a booking behind its admission: the gate answer
	// settles it, and clearAdmission covers a stop. The check stays as a guard.
	_, booked := f.pending[hash]
	delete(f.signing, hash)
	delete(f.pending, hash)
	var start bool
	if booked {
		admitted := victimPark == nil
		// The gate runs outside parkedMu, so a victim may become unclaimable
		if victimPark != nil {
			if parked, ok := f.parked[victim]; ok && parked == victimPark && !parked.claimed && time.Now().Before(parked.retryAfter) {
				delete(f.parked, victim)
				blockParkedReclaimedMeter.Mark(1)
				admitted = true
			}
		}
		if admitted {
			start = f.parkLocked(block, stored)
			if parked, ok := f.parked[hash]; ok {
				parked.retryAfter = retryAfter
			}
		} else {
			blockParkedFullMeter.Mark(1)
		}
	} else {
		log.Debug("Not parking the block's signature, its booking was cleared while the gate ran", "number", block.Number(), "hash", hash)
	}
	f.parkedMu.Unlock()

	if start {
		go f.waitParkedSignatures()
	}
}

func (f *BlockFetcher) parkLocked(block *types.Block, stored bool) (start bool) {
	hash := block.Hash()
	if _, ok := f.signing[hash]; ok {
		return false
	}
	if _, ok := f.parked[hash]; ok {
		return false
	}
	// Debug on purpose: a peer can reach this guard repeatedly, so the meter is the signal.
	if len(f.parked)+f.pendingFreeLocked() >= maxParkedSignatures {
		blockParkedFullMeter.Mark(1)
		log.Debug("Too many blocks parked for signing, dropping signature", "number", block.Number(), "hash", hash)
		return false
	}
	f.parked[hash] = &parkedBlock{block: block, deadline: time.Now().Add(f.parkedTimeout), stored: stored}
	start = !f.parkedWaiter
	f.parkedWaiter = true
	return start
}

// parkedFullLocked names the closed admission gate, if any: the set itself or the
// stored subset. Naming it keeps the per-gate log the meter counts. Free slots
// reserved across the signer gate count as taken, so a booking cannot lose them.
func (f *BlockFetcher) parkedFullLocked(stored bool) string {
	storedClosed := stored && f.parkedStoredLocked()+f.pendingStoredLocked() >= maxParkedStored
	if len(f.parked)+f.pendingFreeLocked() >= maxParkedSignatures {
		return "Too many blocks parked for signing, dropping signature"
	}
	if storedClosed {
		return "Too many stored blocks parked for signing, dropping signature"
	}
	return ""
}

// pendingStoredLocked counts free stored reservations; a victim-backed one replaces a stored entry
func (f *BlockFetcher) pendingStoredLocked() int {
	stored := 0
	for _, admission := range f.pending {
		if admission.stored && admission.victimPark == nil {
			stored++
		}
	}
	return stored
}

// A reclaim-backed reservation is paid by its victim, which f.parked still counts
func (f *BlockFetcher) pendingFreeLocked() int {
	free := 0
	for _, admission := range f.pending {
		if admission.victimPark == nil {
			free++
		}
	}
	return free
}

// Two bookings on the same victim would both count its slot
func (f *BlockFetcher) reservedVictimsLocked() map[common.Hash]struct{} {
	reserved := make(map[common.Hash]struct{})
	for _, admission := range f.pending {
		if admission.victimPark != nil {
			reserved[admission.victim] = struct{}{}
		}
	}
	return reserved
}

// parkedStoredLocked counts the entries whose block is on disk. It only walks the
// map: the scan refreshes the flag, so no chain read is needed here.
func (f *BlockFetcher) parkedStoredLocked() int {
	stored := 0
	for _, parked := range f.parked {
		if parked.stored {
			stored++
		}
	}
	return stored
}

// reclaimSkippedLocked picks an unclaimed entry whose skip backoff has not
// expired. A due entry belongs to the scan, and a stored admission may only pick
// a stored entry so the reserve for unimported blocks stays available.
func (f *BlockFetcher) reclaimSkippedLocked(stored bool) (common.Hash, *parkedBlock, bool) {
	var (
		oldest         common.Hash
		oldestDeadline time.Time
	)
	now := time.Now()
	reserved := f.reservedVictimsLocked()
	for hash, parked := range f.parked {
		if _, taken := reserved[hash]; taken {
			continue
		}
		if parked.claimed || parked.retryAfter.IsZero() {
			continue
		}
		if !now.Before(parked.retryAfter) {
			continue
		}
		if stored && !parked.stored {
			continue
		}
		if oldestDeadline.IsZero() || parked.deadline.Before(oldestDeadline) {
			oldest, oldestDeadline = hash, parked.deadline
		}
	}
	if oldestDeadline.IsZero() {
		return common.Hash{}, nil, false
	}
	// One removal reopens at most one closed gate
	totalAfter := len(f.parked) + f.pendingFreeLocked()
	storedAfter := f.parkedStoredLocked() + f.pendingStoredLocked()
	if f.parked[oldest].stored {
		storedAfter--
	}
	if stored {
		storedAfter++
	}
	if totalAfter > maxParkedSignatures || (stored && storedAfter > maxParkedStored) {
		return common.Hash{}, nil, false
	}
	return oldest, f.parked[oldest], true
}

// settleRefusedClaim holds the in-flight marker until parking finishes, so a
// concurrent delivery cannot sign the same block twice
func (f *BlockFetcher) settleRefusedClaim(block *types.Block, tookEntry bool) {
	hash := block.Hash()

	f.parkedMu.Lock()
	if tookEntry {
		delete(f.signing, hash)
		if parked, ok := f.parked[hash]; ok {
			if time.Now().After(parked.deadline) {
				blockParkedDeadlineMeter.Mark(1)
				log.Debug("Parked block's signature expired while its claim was held, dropping the entry", "number", block.Number(), "hash", hash)
				delete(f.parked, hash)
			} else {
				parked.claimed = false
			}
		}
		f.parkedMu.Unlock()
		return
	}
	// signHook == nil is unreachable from the delivery path, kept as a guard.
	if f.signHook == nil || f.syncing() {
		delete(f.signing, hash)
		// The delivery path logged that it was parking the block; with the gates closed
		// the claim is settled without an entry instead.
		log.Debug("Refused claim dropped without parking", "number", block.Number(), "hash", hash)
		f.parkedMu.Unlock()
		return
	}
	// A full set answers before the signer gate: the gate reaches the backend lock
	// and the chain, and a peer can push refused claims at will.
	if _, ok := f.parked[hash]; ok {
		delete(f.signing, hash)
		f.parkedMu.Unlock()
		return
	}
	var (
		victim     common.Hash
		victimPark *parkedBlock
	)
	if reason := f.parkedFullLocked(true); reason != "" {
		var ok bool
		victim, victimPark, ok = f.reclaimSkippedLocked(true)
		if !ok {
			blockParkedFullMeter.Mark(1)
			delete(f.signing, hash)
			f.parkedMu.Unlock()
			log.Debug(reason, "number", block.Number(), "hash", hash)
			return
		}
	}
	f.pending[hash] = parkedAdmission{stored: true, victim: victim, victimPark: victimPark}
	f.parkedMu.Unlock()

	// The signer gate runs outside parkedMu on purpose: it reaches the backend lock
	// and the chain, past the read-only caches parkedMu may cover.
	if !f.gateReady(hash) {
		log.Debug("Refused claim dropped without parking, this node is not a signer", "number", block.Number(), "hash", hash)
		return
	}
	select {
	case <-f.quit:
		f.clearAdmission(hash)
		return
	default:
	}
	// The delivery path only parks entry-less claims for a block it just found in
	// the chain, so the entry is a stored one.
	f.parkedMu.Lock()
	_, booked := f.pending[hash]
	delete(f.signing, hash)
	delete(f.pending, hash)
	var start bool
	if booked {
		admitted := victimPark == nil
		if victimPark != nil {
			if parked, ok := f.parked[victim]; ok && parked == victimPark && !parked.claimed && time.Now().Before(parked.retryAfter) {
				delete(f.parked, victim)
				blockParkedReclaimedMeter.Mark(1)
				admitted = true
			}
		}
		if admitted {
			start = f.parkLocked(block, true)
		} else {
			blockParkedFullMeter.Mark(1)
		}
	} else {
		log.Debug("Refused claim dropped without parking, its booking was cleared while the gate ran", "number", block.Number(), "hash", hash)
	}
	f.parkedMu.Unlock()

	if start {
		go f.waitParkedSignatures()
	}
}

// clearAdmission releases the in-flight marker and the slot reserved across the gate.
func (f *BlockFetcher) clearAdmission(hash common.Hash) {
	f.parkedMu.Lock()
	delete(f.signing, hash)
	delete(f.pending, hash)
	f.parkedMu.Unlock()
}

// gateReady reports the signer gate and clears the admission when it refuses or panics
func (f *BlockFetcher) gateReady(hash common.Hash) (ready bool) {
	defer func() {
		if !ready {
			f.clearAdmission(hash)
		}
	}()
	return f.signerReady()
}

func (f *BlockFetcher) stopWaiter() {
	f.parkedMu.Lock()
	f.parkedWaiter = false
	f.parkedMu.Unlock()
}

// waitParkedSignatures drains the parked set on one ticker. It evicts every tick
// but signs in its own goroutine, so a blocked hook stalls neither eviction nor the set.
func (f *BlockFetcher) waitParkedSignatures() {
	ticker := time.NewTicker(parkedImportPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-f.quit:
			// The parked entries are left for the GC: clearing them would break tests that drive the scan.
			f.stopWaiter()
			return
		case <-ticker.C:
			// A tick that wins the race against a stop must still check quit before scanning.
			select {
			case <-f.quit:
				f.stopWaiter()
				return
			default:
			}
			// One batch at a time, so a blocked hook cannot accumulate goroutines and claims.
			if ready := f.collectSignableParked(!f.signingBatchRunning(), true); len(ready) > 0 {
				f.markSigningBatch(true)
				go f.runSigningBatch(ready)
			}

			f.parkedMu.Lock()
			empty := len(f.parked) == 0
			if empty {
				f.parkedWaiter = false
			}
			f.parkedMu.Unlock()
			if empty {
				return
			}
		}
	}
}

func (f *BlockFetcher) signingBatchRunning() bool {
	f.parkedMu.Lock()
	defer f.parkedMu.Unlock()
	return f.signingBatch
}

func (f *BlockFetcher) markSigningBatch(running bool) {
	f.parkedMu.Lock()
	defer f.parkedMu.Unlock()
	f.signingBatch = running
}

func (f *BlockFetcher) runSigningBatch(ready []readySignature) {
	f.signReadyParked(ready, f.quit)
	f.markSigningBatch(false)
}

// scanParkedSignatures signs the parked blocks that became signable and drops the
// rest at the uncle-distance or deadline bound; a block merely not canonical yet
// stays parked. The scan claims each entry before signing, so the delivery path
// cannot sign it too.
func (f *BlockFetcher) scanParkedSignatures() {
	f.signReadyParked(f.collectSignableParked(true, false), nil)
}

// collectSignableParked evicts at the two bounds and, when claim is true, claims
// the signable entries. respectBackoff skips the entries a skipped signature
// held back; the ticker path sets it, a manual scan does not.
func (f *BlockFetcher) collectSignableParked(claim bool, respectBackoff bool) []readySignature {
	// Signing during snap sync would spend a transaction on a block the inserter
	// discards. The scan returns before reading the set, so the bounds wait.
	if f.syncing() {
		return nil
	}
	var ready []readySignature

	// The chain reads below run under parkedMu on purpose: they call only read-only
	// caches that never call back into the fetcher, so there is no lock inversion.
	// Reading outside the lock would open an ABA window; the set is capped.
	f.parkedMu.Lock()
	for hash, parked := range f.parked {
		// A previous pass claimed the entry and is about to sign it. An entry past its
		// deadline is dropped here so a blocked hook cannot pin the slot forever.
		if parked.claimed {
			if time.Now().After(parked.deadline) {
				blockParkedDeadlineMeter.Mark(1)
				log.Warn("Parked block's signature did not finish before its deadline, dropping the entry", "number", parked.block.Number(), "hash", hash)
				// Keep the signing marker until the owner settles, so a re-delivery cannot sign.
				delete(f.parked, hash)
			}
			continue
		}
		// Bounds are checked before readiness: an entry past its deadline is dropped even
		// if the block just became signable.
		if belowUncleDist(parked.block.NumberU64(), f.chainHeight()) {
			blockParkedStaleMeter.Mark(1)
			log.Debug("Parked block fell below the uncle distance, dropping signature", "number", parked.block.Number(), "hash", hash)
			delete(f.parked, hash)
			continue
		}
		if time.Now().After(parked.deadline) {
			blockParkedDeadlineMeter.Mark(1)
			// A block that never landed is what an operator must see; a stored block
			// that never became signable lost a fork race. Read the chain, not the
			// flag: the scan refreshes it, so it can lag the import by a tick.
			if f.getBlock(hash) != nil {
				log.Debug("Parked block was stored but never became signable, dropping its signature", "number", parked.block.Number(), "hash", hash, "stored", true)
			} else {
				log.Warn("Block was not imported in time, dropping its signature", "number", parked.block.Number(), "hash", hash, "stored", false)
			}
			delete(f.parked, hash)
			continue
		}
		if block := f.getBlock(hash); block != nil {
			// A stored entry counts against maxParkedStored even while it is not
			// signable: a block parked before its import must not keep a reserve
			// slot once it lands.
			// This flip is not re-capped; the budget is only checked at admission.
			parked.stored = true
			if respectBackoff && time.Now().Before(parked.retryAfter) {
				continue
			}
			if !f.canSign(block) {
				continue
			}
			// Not reachable today, kept as a guard: a second signature would cost a transaction.
			if _, ok := f.signing[hash]; ok {
				continue
			}
			if !claim {
				continue
			}
			parked.claimed = true
			f.signing[hash] = struct{}{}
			ready = append(ready, readySignature{block: block, deadline: parked.deadline})
		}
	}
	f.parkedMu.Unlock()

	return ready
}

// signReadyParked signs every collected block and settles its claim. Each block is
// re-checked against its parked deadline, so a slow hook does not sign the ones behind it.
func (f *BlockFetcher) signReadyParked(ready []readySignature, stop <-chan struct{}) {
	for i, sig := range ready {
		select {
		case <-stop:
			for _, rest := range ready[i:] {
				f.resolveParked(rest.block.Hash(), false)
			}
			return
		default:
		}
		// The deadline is an upper bound on the wait: an earlier hook can outlive this
		// block's, so only release the claim and let the waiter count the eviction.
		if time.Now().After(sig.deadline) {
			log.Debug("Parked block's deadline passed before its signature started, dropping it", "number", sig.block.Number(), "hash", sig.block.Hash())
			f.resolveParked(sig.block.Hash(), false)
			continue
		}
		// Re-check both gates: a reorg or a snap sync can land after the collect.
		if f.syncing() || !f.canSign(sig.block) {
			log.Debug("Parked block is no longer signable, releasing it", "number", sig.block.Number(), "hash", sig.block.Hash())
			f.resolveParked(sig.block.Hash(), false)
			continue
		}
		// A signing failure is logged by signBlock and deliberately not retried here.
		err := f.signBlock(sig.block)
		if errors.Is(err, ErrSignatureSkipped) {
			log.Debug("Parked block's signature was skipped, keeping the entry", "number", sig.block.Number(), "hash", sig.block.Hash())
			f.deferParked(sig.block.Hash())
			continue
		}
		f.resolveParked(sig.block.Hash(), true)
	}
}

// resolveParked settles a claimed signature: an attempt removes the entry, a
// failed re-check only releases the claim. The in-flight marker always goes.
func (f *BlockFetcher) resolveParked(hash common.Hash, signed bool) {
	f.parkedMu.Lock()
	defer f.parkedMu.Unlock()

	delete(f.signing, hash)
	parked, ok := f.parked[hash]
	if !ok {
		return
	}
	if !signed {
		parked.claimed = false
		return
	}
	delete(f.parked, hash)
}

// deferParked releases a claim whose signature the hook skipped and holds the
// entry back to parkedSkipBackoff, so the scan retries it once a second instead
// of once per tick.
func (f *BlockFetcher) deferParked(hash common.Hash) {
	f.parkedMu.Lock()
	defer f.parkedMu.Unlock()

	delete(f.signing, hash)
	parked, ok := f.parked[hash]
	if !ok {
		return
	}
	parked.claimed = false
	parked.retryAfter = time.Now().Add(parkedSkipBackoff)
}

// claimParkedSignature takes the parked entry so the scan cannot sign the block
// too, and reports whether the caller may sign now and whether the claim took an
// entry over. The claim marks the entry instead of removing it.
func (f *BlockFetcher) claimParkedSignature(hash common.Hash) (ok bool, tookEntry bool) {
	f.parkedMu.Lock()
	defer f.parkedMu.Unlock()

	if _, ok := f.signing[hash]; ok {
		return false, false
	}
	parked, ok := f.parked[hash]
	if !ok {
		f.signing[hash] = struct{}{}
		return true, false
	}
	if parked.claimed {
		return false, false
	}
	if time.Now().Before(parked.retryAfter) {
		return false, false
	}
	if time.Now().After(parked.deadline) {
		blockParkedDeadlineMeter.Mark(1)
		log.Debug("Parked block's signature expired before delivery claimed it, dropping it", "number", parked.block.Number(), "hash", hash)
		delete(f.parked, hash)
		return false, false
	}
	parked.claimed = true
	f.signing[hash] = struct{}{}
	return true, true
}

type signatureVerdict int

const (
	signNow            signatureVerdict = iota // canonical and still fresh
	signNotCanonical                           // another chain is canonical at this height
	signBelowUncleDist                         // too far below the head: only a rewind can change it
)

func (f *BlockFetcher) canSign(block *types.Block) bool {
	return f.signatureVerdictOf(block) == signNow
}

// signatureVerdictOf reports whether a stored block is worth a signature, and if
// not, why. The irreversible bound is tested first, so no reorg can revive a stale block.
func (f *BlockFetcher) signatureVerdictOf(block *types.Block) signatureVerdict {
	if belowUncleDist(block.NumberU64(), f.chainHeight()) {
		return signBelowUncleDist
	}
	if f.canonicalHash(block.NumberU64()) != block.Hash() {
		return signNotCanonical
	}
	return signNow
}

// dropPeerState removes all pending announcements and in-flight fetch entries
// belonging to peer while leaving other peers' announcements and already queued
// blocks untouched. Must only be called on the fetcher loop goroutine.
func (f *BlockFetcher) dropPeerState(peer string) {
	for hash, announces := range f.announced {
		kept := announces[:0]
		removed := 0
		for _, announce := range announces {
			if announce.origin == peer {
				removed++
				continue
			}
			kept = append(kept, announce)
		}
		if removed > 0 {
			f.announces[peer] -= removed
			if f.announces[peer] <= 0 {
				delete(f.announces, peer)
			}
		}
		if len(kept) == 0 {
			delete(f.announced, hash)
			if f.announceChangeHook != nil {
				f.announceChangeHook(hash, false)
			}
		} else if removed > 0 {
			clear(announces[len(kept):])
			f.announced[hash] = kept
		}
	}
	for hash, announce := range f.fetching {
		if announce.origin == peer {
			delete(f.fetching, hash)
		}
	}
	for hash, announces := range f.fetched {
		kept := announces[:0]
		removed := 0
		for _, announce := range announces {
			if announce.origin == peer {
				removed++
				continue
			}
			kept = append(kept, announce)
		}
		if len(kept) == 0 {
			delete(f.fetched, hash)
		} else if removed > 0 {
			clear(announces[len(kept):])
			f.fetched[hash] = kept
		}
	}
	for hash, announce := range f.completing {
		if f.queued[hash] == nil && announce.origin == peer {
			delete(f.completing, hash)
		}
	}
}

// forgetHash removes all traces of a block announcement from the fetcher's
// internal state.
func (f *BlockFetcher) forgetHash(hash common.Hash) {
	// Remove all pending announces and decrement DOS counters
	if announceMap, ok := f.announced[hash]; ok {
		for _, announce := range announceMap {
			f.announces[announce.origin]--
			if f.announces[announce.origin] <= 0 {
				delete(f.announces, announce.origin)
			}
		}
		delete(f.announced, hash)
		if f.announceChangeHook != nil {
			f.announceChangeHook(hash, false)
		}
	}
	// Remove later stages; the DOS counter was already released above (XDC-32)
	delete(f.fetching, hash)
	delete(f.fetched, hash)
	delete(f.completing, hash)
}

// forgetBlock removes all traces of a queued block from the fetcher's internal
// state.
func (f *BlockFetcher) forgetBlock(hash common.Hash) {
	if insert := f.queued[hash]; insert != nil {
		f.queues[insert.origin]--
		if f.queues[insert.origin] == 0 {
			delete(f.queues, insert.origin)
		}
		delete(f.queued, hash)
		if f.queueReleaseHook != nil {
			f.queueReleaseHook(hash)
		}
	}
}

// reportDrop flags a block that left the pipeline before reaching insertBlock,
// carrying the dropping peer and the queue bookkeeping of the fetcher loop.
func (f *BlockFetcher) reportDrop(peer string, hash common.Hash, reason string) {
	if f.queueDropHook != nil {
		f.queueDropHook(hash, peer, reason, f.queues[peer], len(f.queued))
	}
}

// SetSignHook wires the XDPoS signature hook. Install it before Start: a block
// delivered without a hook is not parked, so its signature is never created.
// nil is valid (non-XDPoS), and the setter is not synchronized.
func (f *BlockFetcher) SetSignHook(signHook func(*types.Block) error) {
	f.signHook = signHook
}

// SetAppendM2HeaderHook wires the M2 rewrite hook, with SetSignHook's wiring rules.
func (f *BlockFetcher) SetAppendM2HeaderHook(appendM2HeaderHook func(*types.Block) (*types.Block, bool, error)) {
	f.appendM2HeaderHook = appendM2HeaderHook
}

// SetSignerGate wires the gate that reports whether parking is worthwhile, with
// SetSignHook's wiring rules. nil means always ready, so non-XDPoS chains and
// existing callers are unaffected. The gate guards parking only; the scan
// re-checks a parked block before signing it. The wired gate answers false for
// the whole run of a sync, so a syncing node parks nothing.
func (f *BlockFetcher) SetSignerGate(signerGate func() bool) {
	f.signerGate = signerGate
}

// signerReady reports whether parking is worthwhile; a nil gate is ready.
func (f *BlockFetcher) signerReady() bool {
	return f.signerGate == nil || f.signerGate()
}
