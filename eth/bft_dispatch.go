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
	// few hundred at most on mainnet.
	maxPendingBFTMsgsPerPeer = 512
)

var (
	bftDroppedMeter   = metrics.NewRegisteredMeter("eth/bft/dropped", nil)   // refused: queue or peer limit full
	bftPenalizedMeter = metrics.NewRegisteredMeter("eth/bft/penalized", nil) // peers disconnected for an invalid message
	bftSkippedMeter   = metrics.NewRegisteredMeter("eth/bft/skipped", nil)   // queued messages of a disconnected peer, not run
)

// bftJob is one inbound BFT message waiting to be verified and handled.
type bftJob struct {
	peer string
	seq  uint64 // submission order, to skip jobs queued before a penalty
	run  func() error
}

// bftDispatcher runs inbound BFT messages on a fixed set of workers, with a
// bound on the messages waiting overall and per peer. A peer that sends a
// message no honest node relays is disconnected, and the messages it queued
// before that are skipped.
type bftDispatcher struct {
	jobs     chan bftJob
	penalize func(peer string)

	mu        sync.Mutex
	seq       uint64
	pending   map[string]int    // per peer, jobs waiting or running
	penalized map[string]uint64 // per peer, the last seq submitted before its penalty
}

func newBFTDispatcher(capacity int, penalize func(peer string)) *bftDispatcher {
	return &bftDispatcher{
		jobs:      make(chan bftJob, capacity),
		penalize:  penalize,
		pending:   make(map[string]int),
		penalized: make(map[string]uint64),
	}
}

// start runs workers until quit is closed. Jobs still queued then are dropped.
func (d *bftDispatcher) start(workers int, quit <-chan struct{}) {
	for i := 0; i < workers; i++ {
		go d.loop(quit)
	}
}

func (d *bftDispatcher) loop(quit <-chan struct{}) {
	for {
		select {
		case <-quit:
			return
		case job := <-d.jobs:
			d.process(job)
		}
	}
}

// submit queues run for peer. It returns false, without queueing, when peer
// already has maxPendingBFTMsgsPerPeer messages waiting or running, or the
// queue is full.
func (d *bftDispatcher) submit(peer string, run func() error) bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.pending[peer] >= maxPendingBFTMsgsPerPeer {
		return false
	}
	d.seq++
	select {
	case d.jobs <- bftJob{peer: peer, seq: d.seq, run: run}:
		// Counted under the lock, so a worker cannot release it first.
		d.pending[peer]++
		return true
	default:
		return false
	}
}

func (d *bftDispatcher) process(job bftJob) {
	defer d.release(job.peer)

	if d.skip(job) {
		bftSkippedMeter.Mark(1)
		return
	}
	err := job.run()
	if !isBFTPeerFault(err) {
		return
	}
	d.mu.Lock()
	d.penalized[job.peer] = d.seq
	d.mu.Unlock()

	bftPenalizedMeter.Mark(1)
	log.Warn("Disconnecting peer that sent an invalid BFT message", "peer", job.peer, "err", err)
	d.penalize(job.peer)
}

// skip reports whether job was queued before its peer was penalised.
func (d *bftDispatcher) skip(job bftJob) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	last, ok := d.penalized[job.peer]
	return ok && job.seq <= last
}

// release ends a job. When a peer has none left, its counters are forgotten,
// so a reconnect under the same id starts afresh.
func (d *bftDispatcher) release(peer string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pending[peer]--; d.pending[peer] <= 0 {
		delete(d.pending, peer)
		delete(d.penalized, peer)
	}
}

// isBFTPeerFault reports whether err shows the sending peer misbehaved. Only
// a signature no key can be recovered from qualifies, in a vote, a timeout,
// or a syncInfo's QC or TC: every node, of any version, verifies each before
// relaying it, so an honest peer never forwards one. A high-S signature does
// not qualify, because a node without the low-S check accepts and relays it.
func isBFTPeerFault(err error) bool {
	return err != nil && errors.Is(err, utils.ErrUnrecoverableSignature)
}
