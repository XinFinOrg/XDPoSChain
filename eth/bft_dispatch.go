package eth

import (
	"errors"
	"sync"

	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/metrics"
)

const (
	// bftWorkers is the number of goroutines that verify and handle inbound
	// votes, timeouts and syncInfos. Verification is a signature recovery and
	// handling serialises on the engine lock, so a few workers keep up with an
	// honest network; before, every unseen message started its own goroutine.
	bftWorkers = 16

	// maxPendingBFTMsgs bounds the inbound BFT messages waiting for a worker.
	// It matches maxQueuedBFTMsgs, the sync-time queue that drains into it.
	maxPendingBFTMsgs = maxQueuedBFTMsgs

	// maxPendingBFTMsgsPerPeer bounds the messages one peer can have waiting
	// or running, so one peer cannot fill the queue for everyone. An honest
	// peer relays about one vote and one timeout per masternode per round, a
	// few hundred at most on mainnet. Messages replayed from the sync queue
	// are counted but not refused (see submitWait).
	maxPendingBFTMsgsPerPeer = 512

	// maxPendingBFTBytes and maxPendingBFTBytesPerPeer bound the wire size of
	// the messages waiting or running, overall and per peer. The message
	// counts alone do not bound memory: a syncInfo frame may be 256 KiB, so
	// maxPendingBFTMsgsPerPeer syncInfos from one peer would be 128 MiB. An
	// honest peer's backlog is votes of about 150 bytes and syncInfos of about
	// 15 KiB (a QC and a TC from 108 masternodes), far below the peer bound.
	// Ingress drops a syncInfo with a signature that is not 65 bytes, so a
	// decoded message is close to its wire size.
	maxPendingBFTBytes        = 64 * 1024 * 1024
	maxPendingBFTBytesPerPeer = 2 * 1024 * 1024
)

var (
	bftDroppedMeter   = metrics.NewRegisteredMeter("eth/bft/dropped", nil)   // refused: a queue, peer or byte limit full, or shutting down
	bftPenalizedMeter = metrics.NewRegisteredMeter("eth/bft/penalized", nil) // peers disconnected for an invalid message
)

// bftJob is one inbound BFT message waiting to be verified and handled.
type bftJob struct {
	peer string
	size uint32 // wire size of the message
	run  func() error
}

// bftLoad is what one peer has waiting or running.
type bftLoad struct {
	msgs  int
	bytes uint64
}

// bftDispatcher runs inbound BFT messages on a fixed set of workers, with a
// bound on the messages, and their wire size, waiting overall and per peer.
// A peer that sends a message no honest node relays is disconnected.
//
// The messages a penalised peer queued are still run, not skipped. Their
// hashes are already in the known caches, so skipping them would let a peer
// relay honest votes and timeouts, then send an invalid message, and have
// every copy honest peers sent meanwhile discarded as already seen. Running
// the live messages costs at most maxPendingBFTMsgsPerPeer verifications per
// connection. Messages replayed from the sync queue go through submitWait,
// which ignores the per-peer limits, so a penalised peer's replayed backlog
// also runs: up to maxQueuedBFTMsgs messages and maxQueuedBFTBytes, the
// bounds of bftQueue.
type bftDispatcher struct {
	jobs     chan bftJob
	penalize func(peer string)

	mu        sync.Mutex
	pending   map[string]bftLoad  // per peer, jobs waiting or running
	bytes     uint64              // wire size of all jobs waiting or running
	penalized map[string]struct{} // peers already penalised while they have jobs pending

	wg sync.WaitGroup // the workers
}

func newBFTDispatcher(capacity int, penalize func(peer string)) *bftDispatcher {
	return &bftDispatcher{
		jobs:      make(chan bftJob, capacity),
		penalize:  penalize,
		pending:   make(map[string]bftLoad),
		penalized: make(map[string]struct{}),
	}
}

// start runs workers until quit is closed. Once it is, a worker may still
// take a job already queued, since select picks at random, but the rest are
// dropped.
// After closing quit, call wait before releasing what the jobs use.
func (d *bftDispatcher) start(workers int, quit <-chan struct{}) {
	d.wg.Add(workers)
	for i := 0; i < workers; i++ {
		go d.loop(quit)
	}
}

// wait blocks until the workers started by start have returned, so no job is
// running any more. quit must have been closed.
func (d *bftDispatcher) wait() {
	d.wg.Wait()
}

func (d *bftDispatcher) loop(quit <-chan struct{}) {
	defer d.wg.Done()
	for {
		select {
		case <-quit:
			return
		case job := <-d.jobs:
			d.process(job)
		}
	}
}

// submit queues run for peer, a message of size bytes on the wire. It returns
// false, without queueing, when that would take peer past
// maxPendingBFTMsgsPerPeer or maxPendingBFTBytesPerPeer, all peers past
// maxPendingBFTBytes, or the queue is full. It never blocks, so a peer's
// message loop never waits on verification.
func (d *bftDispatcher) submit(peer string, size uint32, run func() error) bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	load := d.pending[peer]
	if load.msgs >= maxPendingBFTMsgsPerPeer ||
		load.bytes+uint64(size) > maxPendingBFTBytesPerPeer ||
		d.bytes+uint64(size) > maxPendingBFTBytes {
		return false
	}
	select {
	case d.jobs <- bftJob{peer: peer, size: size, run: run}:
		// Counted under the lock, so a worker cannot release it first.
		d.add(peer, size)
		return true
	default:
		return false
	}
}

// submitWait queues run for peer like submit, but waits for room in the queue
// instead of refusing, and ignores the per-peer and byte limits. It is for the
// messages buffered during a sync: their senders marked them known and will
// not send them again, and bftQueue already bounds them in number and size. It
// returns false only if quit is closed first.
func (d *bftDispatcher) submitWait(peer string, size uint32, run func() error, quit <-chan struct{}) bool {
	// Count the job before sending it, so the worker that takes it cannot
	// release it first. The lock is not held while waiting: the workers need
	// it to finish the jobs that make room.
	d.mu.Lock()
	d.add(peer, size)
	d.mu.Unlock()

	select {
	case d.jobs <- bftJob{peer: peer, size: size, run: run}:
		return true
	case <-quit:
		d.release(peer, size)
		return false
	}
}

// add counts a job for peer. d.mu must be held.
func (d *bftDispatcher) add(peer string, size uint32) {
	load := d.pending[peer]
	load.msgs++
	load.bytes += uint64(size)
	d.pending[peer] = load
	d.bytes += uint64(size)
}

func (d *bftDispatcher) process(job bftJob) {
	defer d.release(job.peer, job.size)

	err := job.run()
	if !isBFTPeerFault(err) {
		return
	}
	// Penalise once: further invalid messages the peer queued before its
	// disconnect would only repeat the log line.
	d.mu.Lock()
	_, done := d.penalized[job.peer]
	d.penalized[job.peer] = struct{}{}
	d.mu.Unlock()
	if done {
		return
	}

	bftPenalizedMeter.Mark(1)
	log.Warn("Disconnecting peer that sent an invalid BFT message", "peer", job.peer, "err", err)
	d.penalize(job.peer)
}

// release ends a job. When a peer has none left, its counters are forgotten,
// so a reconnect under the same id starts afresh.
func (d *bftDispatcher) release(peer string, size uint32) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.bytes -= uint64(size)
	load := d.pending[peer]
	load.msgs--
	load.bytes -= uint64(size)
	if load.msgs <= 0 {
		delete(d.pending, peer)
		delete(d.penalized, peer)
		return
	}
	d.pending[peer] = load
}

// isBFTPeerFault reports whether err shows the sending peer misbehaved. Only
// a signature no key can be recovered from qualifies, in a vote, a timeout,
// or a syncInfo's QC or TC: every node, of any version, verifies each before
// relaying it, so an honest peer never forwards one. A high-S signature does
// not qualify, because a node without the low-S check accepts and relays it.
func isBFTPeerFault(err error) bool {
	return err != nil && errors.Is(err, utils.ErrUnrecoverableSignature)
}
