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
	// votes and timeouts. Verification is a signature recovery and handling
	// serialises on the engine lock, so a few workers keep up with an honest
	// network.
	bftWorkers = 16

	// bftSyncInfoWorkers is the number of goroutines for inbound syncInfos.
	// They have their own: rejecting a syncInfo can cost far more than a vote
	// (a TC for an old round walks the chain back epoch by epoch), so a few
	// peers sending such syncInfos must not hold the workers votes and
	// timeouts need.
	bftSyncInfoWorkers = 4

	// maxPendingBFTMsgs and maxPendingBFTBytes bound the live votes and
	// timeouts waiting or running, in number and wire size. A vote or timeout
	// frame is at most 1 KiB, so the byte bound does not bind before the count.
	maxPendingBFTMsgs  = 4096
	maxPendingBFTBytes = 8 * 1024 * 1024

	// maxPendingSyncInfos and maxPendingSyncInfoBytes bound the live
	// syncInfos waiting or running. Ingress drops a syncInfo frame over
	// 256 KiB, so the count binds first and the byte bound, 256 full frames,
	// is a backstop should that frame limit grow. An honest syncInfo is about
	// 15 KiB (a QC and a TC from 108 masternodes), and a node relays about one
	// per round.
	maxPendingSyncInfos     = 256
	maxPendingSyncInfoBytes = 64 * 1024 * 1024

	// maxPendingBFTMsgsPerPeer and maxPendingBFTBytesPerPeer bound the live
	// messages of one peer waiting or running, over both lanes. An honest
	// peer relays about one vote and one timeout per masternode per round, a
	// few hundred at most on mainnet, and a backlog of votes of about 150
	// bytes and syncInfos of about 15 KiB, far below the byte bound.
	maxPendingBFTMsgsPerPeer  = 512
	maxPendingBFTBytesPerPeer = 2 * 1024 * 1024

	// maxPendingSyncInfosPerPeer bounds the live syncInfos of one peer waiting
	// or running. maxPendingBFTMsgsPerPeer is above maxPendingSyncInfos, so
	// without it one peer could fill the syncInfo lane for everyone; with it,
	// filling the lane takes maxPendingSyncInfos/maxPendingSyncInfosPerPeer
	// peers. An honest peer relays about one syncInfo per round, so it
	// reaches this only if the workers fall behind by dozens of rounds.
	maxPendingSyncInfosPerPeer = 32
)

var (
	bftDroppedMeter   = metrics.NewRegisteredMeter("eth/bft/dropped", nil)   // refused: a lane, peer or byte limit full, or shutting down
	bftPenalizedMeter = metrics.NewRegisteredMeter("eth/bft/penalized", nil) // peers disconnected for an invalid message
)

// bftLaneKind selects the lane a message runs on.
type bftLaneKind int

const (
	bftVoteLane     bftLaneKind = iota // votes and timeouts
	bftSyncInfoLane                    // syncInfos
)

// bftLaneConfig sets a lane's workers and the bounds on its live jobs.
// maxPeerMsgs bounds one peer's live jobs on the lane; 0 leaves only
// maxPendingBFTMsgsPerPeer, over both lanes.
type bftLaneConfig struct {
	workers     int
	maxMsgs     int
	maxBytes    uint64
	maxPeerMsgs int
}

var (
	bftVoteLaneConfig     = bftLaneConfig{workers: bftWorkers, maxMsgs: maxPendingBFTMsgs, maxBytes: maxPendingBFTBytes}
	bftSyncInfoLaneConfig = bftLaneConfig{workers: bftSyncInfoWorkers, maxMsgs: maxPendingSyncInfos, maxBytes: maxPendingSyncInfoBytes, maxPeerMsgs: maxPendingSyncInfosPerPeer}
)

// bftLane is a queue and its workers. msgs and bytes count its live jobs
// waiting or running, and peers counts them per peer, under the
// dispatcher's lock. replaySlots holds one token per replayed job waiting or
// running.
type bftLane struct {
	bftLaneConfig
	jobs        chan bftJob
	replaySlots chan struct{}
	msgs        int
	bytes       uint64
	peers       map[string]int
}

// bftConn identifies the connection a message came on. conn, the
// connection's process-unique id, tells apart two connections of the same
// node id, a reconnect after a disconnect. It is an id rather than the
// connection itself, so a message queued during a sync does not keep a
// disconnected peer in memory.
type bftConn struct {
	peer string
	conn uint64
}

// bftJob is one inbound BFT message waiting to be verified and handled.
type bftJob struct {
	from bftConn
	lane *bftLane
	size uint32 // wire size of the message
	live bool   // counted against the live bounds; false for a replay
	run  func() error
}

// bftLoad is what one peer has waiting or running, live.
type bftLoad struct {
	msgs  int
	bytes uint64
}

// bftConnJobs is what one connection has waiting or running, live or
// replayed, and whether it was penalised.
type bftConnJobs struct {
	jobs      int
	penalized bool
}

// bftDispatcher runs inbound BFT messages on a fixed set of workers per lane,
// with a bound on the live messages, and their wire size, waiting overall and
// per peer. A connection that sends a message no honest node relays is
// disconnected.
//
// The messages a penalised connection queued are still run, not skipped.
// Their hashes are already in the known caches, so skipping them would let a
// peer relay honest votes and timeouts, then send an invalid message, and have
// every copy honest peers sent meanwhile discarded as already seen. Running
// the live messages costs at most maxPendingBFTMsgsPerPeer verifications per
// node id, shared by all its connections and both lanes.
//
// Messages replayed from the sync queue go through submitWait. They are not
// counted against the live bounds; instead each lane lets at most replay of
// them wait or run at once, each holding a slot from queueing until it has
// run. A lane's queue has room for maxMsgs live jobs and replay replayed
// ones, so a live message within the live bounds always finds room, however
// many drains overlap: a further replay waits for a slot, not for live room.
type bftDispatcher struct {
	votes, syncInfos *bftLane
	penalize         func(peer string, conn uint64)

	mu      sync.Mutex
	pending map[string]bftLoad       // per peer, live jobs waiting or running
	conns   map[bftConn]*bftConnJobs // per connection, all jobs waiting or running

	wg sync.WaitGroup // the workers
}

// newBFTDispatcher returns a dispatcher with a vote and a syncInfo lane, each
// with replay slots for replayed messages and room for them in its queue
// beyond its live bound. With replay 0, submitWait blocks until quit. penalize
// disconnects a connection that sent an invalid message.
func newBFTDispatcher(votes, syncInfos bftLaneConfig, replay int, penalize func(peer string, conn uint64)) *bftDispatcher {
	lane := func(cfg bftLaneConfig) *bftLane {
		return &bftLane{
			bftLaneConfig: cfg,
			jobs:          make(chan bftJob, cfg.maxMsgs+replay),
			replaySlots:   make(chan struct{}, replay),
			peers:         make(map[string]int),
		}
	}
	return &bftDispatcher{
		votes:     lane(votes),
		syncInfos: lane(syncInfos),
		penalize:  penalize,
		pending:   make(map[string]bftLoad),
		conns:     make(map[bftConn]*bftConnJobs),
	}
}

func (d *bftDispatcher) lane(kind bftLaneKind) *bftLane {
	if kind == bftSyncInfoLane {
		return d.syncInfos
	}
	return d.votes
}

// start runs each lane's workers until quit is closed. Once it is, a worker
// may still take a job already queued, since select picks at random, but the
// rest are dropped. After closing quit, call wait before releasing what the
// jobs use.
func (d *bftDispatcher) start(quit <-chan struct{}) {
	for _, lane := range []*bftLane{d.votes, d.syncInfos} {
		d.wg.Add(lane.workers)
		for i := 0; i < lane.workers; i++ {
			go d.loop(lane, quit)
		}
	}
}

// wait blocks until the workers started by start have returned, so no job is
// running any more. quit must have been closed.
func (d *bftDispatcher) wait() {
	d.wg.Wait()
}

func (d *bftDispatcher) loop(lane *bftLane, quit <-chan struct{}) {
	defer d.wg.Done()
	for {
		select {
		case <-quit:
			return
		case job := <-lane.jobs:
			d.process(job)
		}
	}
}

// submit queues run on the lane of kind for a live message of size bytes on
// the wire from conn. It returns false, without queueing, when that would take
// the peer past maxPendingBFTMsgsPerPeer or maxPendingBFTBytesPerPeer, or past
// the lane's maxPeerMsgs, or the lane past its bounds. It never blocks, so a
// peer's message loop never waits on verification.
func (d *bftDispatcher) submit(kind bftLaneKind, from bftConn, size uint32, run func() error) bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	lane := d.lane(kind)
	load := d.pending[from.peer]
	if load.msgs >= maxPendingBFTMsgsPerPeer ||
		load.bytes+uint64(size) > maxPendingBFTBytesPerPeer ||
		(lane.maxPeerMsgs > 0 && lane.peers[from.peer] >= lane.maxPeerMsgs) ||
		lane.msgs >= lane.maxMsgs ||
		lane.bytes+uint64(size) > lane.maxBytes {
		return false
	}
	job := bftJob{from: from, lane: lane, size: size, live: true, run: run}
	select {
	case lane.jobs <- job:
		// Counted under the lock, so a worker cannot release it first.
		d.add(job)
		return true
	default:
		return false
	}
}

// submitWait queues run like submit, for a message replayed from the sync
// queue. It ignores the live bounds and waits for one of the lane's replay
// slots instead of refusing: the senders marked these messages known and will
// not send them again. It returns false only if quit is closed first.
func (d *bftDispatcher) submitWait(kind bftLaneKind, from bftConn, size uint32, run func() error, quit <-chan struct{}) bool {
	job := bftJob{from: from, lane: d.lane(kind), size: size, run: run}
	// Wait for a slot without the lock: the workers need it to finish the
	// jobs that free one. The job is not counted yet, so there is nothing to
	// undo if quit closes first.
	select {
	case job.lane.replaySlots <- struct{}{}:
	case <-quit:
		return false
	}
	// Count the job before sending it, so the worker that takes it cannot
	// release it first. From here release returns the slot.
	d.mu.Lock()
	d.add(job)
	d.mu.Unlock()

	// The send does not block: the lane's queue has room for maxMsgs live
	// jobs, which submit never exceeds, and for one job per replay slot.
	select {
	case job.lane.jobs <- job:
		return true
	case <-quit:
		d.release(job)
		return false
	}
}

// add counts a job. d.mu must be held.
func (d *bftDispatcher) add(job bftJob) {
	if job.live {
		load := d.pending[job.from.peer]
		load.msgs++
		load.bytes += uint64(job.size)
		d.pending[job.from.peer] = load
		job.lane.msgs++
		job.lane.bytes += uint64(job.size)
		job.lane.peers[job.from.peer]++
	}
	c := d.conns[job.from]
	if c == nil {
		c = new(bftConnJobs)
		d.conns[job.from] = c
	}
	c.jobs++
}

func (d *bftDispatcher) process(job bftJob) {
	defer d.release(job)

	err := job.run()
	if !isBFTPeerFault(err) {
		return
	}
	// Penalise each connection once: further invalid messages it queued
	// before its disconnect would only repeat the log line. A reconnect is a
	// new connection, penalised afresh.
	d.mu.Lock()
	c := d.conns[job.from]
	done := c.penalized
	c.penalized = true
	d.mu.Unlock()
	if done {
		return
	}

	bftPenalizedMeter.Mark(1)
	log.Warn("Disconnecting peer that sent an invalid BFT message", "peer", job.from.peer, "err", err)
	d.penalize(job.from.peer, job.from.conn)
}

// release ends a job, and returns a replayed job's slot. When a peer, or a
// connection, has none left, its counters are forgotten.
func (d *bftDispatcher) release(job bftJob) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if job.live {
		job.lane.msgs--
		job.lane.bytes -= uint64(job.size)
		if n := job.lane.peers[job.from.peer] - 1; n <= 0 {
			delete(job.lane.peers, job.from.peer)
		} else {
			job.lane.peers[job.from.peer] = n
		}
		load := d.pending[job.from.peer]
		load.msgs--
		load.bytes -= uint64(job.size)
		if load.msgs <= 0 {
			delete(d.pending, job.from.peer)
		} else {
			d.pending[job.from.peer] = load
		}
	} else {
		<-job.lane.replaySlots // held since submitWait, so never blocks
	}
	if c := d.conns[job.from]; c != nil {
		if c.jobs--; c.jobs <= 0 {
			delete(d.conns, job.from)
		}
	}
}

// isBFTPeerFault reports whether err shows the sending peer misbehaved. Only
// a signature utils.CheckSignatureFormat rejects qualifies, in a vote, a
// timeout, or a syncInfo's QC or TC: every build of every version refuses
// one, and every node verifies each before relaying it, so an honest peer
// never forwards one. A signature only some builds recover (recovery ids 4 to
// 7) or a high-S one (a node without the low-S check accepts it) does not
// qualify: an honest peer may relay either.
func isBFTPeerFault(err error) bool {
	return err != nil && errors.Is(err, utils.ErrUnrecoverableSignature)
}
