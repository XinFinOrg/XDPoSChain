package eth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/eth/downloader"
	ethproto "github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
	"github.com/XinFinOrg/XDPoSChain/log"
)

func noop() error { return nil }

func nopPenalize(string, uint64) {}

// from is a message source with no connection, for tests that do not tell
// connections of one id apart.
func from(peer string) bftConn { return bftConn{peer: peer} }

// newTestDispatcher returns a dispatcher with the given vote lane and the
// default syncInfo lane, with room for replay messages beyond the live bound.
func newTestDispatcher(votes bftLaneConfig, replay int, penalize func(string, uint64)) *bftDispatcher {
	return newBFTDispatcher(votes, bftSyncInfoLaneConfig, replay, penalize)
}

// waitIdle waits until d has no job waiting or running.
func waitIdle(t *testing.T, d *bftDispatcher) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		d.mu.Lock()
		idle := len(d.conns) == 0 && len(d.votes.jobs) == 0 && len(d.syncInfos.jobs) == 0
		d.mu.Unlock()
		if idle {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("dispatcher did not go idle")
}

// TestBFTDispatcherBoundsPerPeer checks that one peer cannot have more than
// maxPendingBFTMsgsPerPeer messages waiting, and that others still get in.
func TestBFTDispatcherBoundsPerPeer(t *testing.T) {
	d := newTestDispatcher(bftVoteLaneConfig, 0, nopPenalize) // not started: nothing drains
	for i := 0; i < maxPendingBFTMsgsPerPeer; i++ {
		if !d.submit(bftVoteLane, from("flood"), 0, noop) {
			t.Fatalf("message %d refused below the peer limit", i)
		}
	}
	if d.submit(bftVoteLane, from("flood"), 0, noop) {
		t.Fatal("message over the peer limit accepted")
	}
	if d.submit(bftSyncInfoLane, from("flood"), 0, noop) {
		t.Fatal("the peer limit covers both lanes")
	}
	if !d.submit(bftVoteLane, from("honest"), 0, noop) {
		t.Fatal("another peer refused while one peer is at its limit")
	}
}

// TestBFTDispatcherBoundsPerPeerSyncInfoLane checks that one peer cannot fill
// the syncInfo lane: it is held to maxPendingSyncInfosPerPeer there, well
// below the lane bound, while another peer's syncInfo and its own votes are
// still admitted.
func TestBFTDispatcherBoundsPerPeerSyncInfoLane(t *testing.T) {
	if maxPendingSyncInfosPerPeer >= maxPendingSyncInfos {
		t.Fatalf("maxPendingSyncInfosPerPeer = %d, want below the lane bound %d", maxPendingSyncInfosPerPeer, maxPendingSyncInfos)
	}
	d := newTestDispatcher(bftVoteLaneConfig, 0, nopPenalize) // not started: nothing drains
	for i := 0; i < maxPendingSyncInfosPerPeer; i++ {
		if !d.submit(bftSyncInfoLane, from("flood"), 200, noop) {
			t.Fatalf("syncInfo %d refused below the peer's lane limit", i)
		}
	}
	if d.submit(bftSyncInfoLane, from("flood"), 200, noop) {
		t.Fatal("syncInfo over the peer's lane limit accepted")
	}
	if !d.submit(bftSyncInfoLane, from("honest"), 15*1024, noop) {
		t.Fatal("another peer's syncInfo refused while one peer is at its lane limit")
	}
	if !d.submit(bftVoteLane, from("flood"), 150, noop) {
		t.Fatal("the syncInfo lane limit refused a vote")
	}
	if n := d.syncInfos.peers["flood"]; n != maxPendingSyncInfosPerPeer {
		t.Fatalf("flood syncInfos counted = %d, want %d: a refused message must not be counted", n, maxPendingSyncInfosPerPeer)
	}
}

// TestBFTDispatcherBoundsLane checks that a lane as a whole is bounded,
// whichever peers the messages come from, and that the other lane is not.
func TestBFTDispatcherBoundsLane(t *testing.T) {
	const capacity = 8
	d := newTestDispatcher(bftLaneConfig{workers: 1, maxMsgs: capacity, maxBytes: maxPendingBFTBytes}, maxQueuedBFTMsgs, nopPenalize)
	for i := 0; i < capacity; i++ {
		if !d.submit(bftVoteLane, from(fmt.Sprint("peer", i)), 0, noop) {
			t.Fatalf("message %d refused below capacity", i)
		}
	}
	if d.submit(bftVoteLane, from("one-more"), 0, noop) {
		t.Fatal("message over capacity accepted")
	}
	if n := len(d.pending); n != capacity {
		t.Fatalf("pending peers = %d, want %d: a refused message must not be counted", n, capacity)
	}
	if !d.submit(bftSyncInfoLane, from("one-more"), 0, noop) {
		t.Fatal("a full vote lane refused a syncInfo")
	}
}

// TestBFTDispatcherBoundsGoroutines checks that a flood of messages whose
// handling blocks runs on bftWorkers goroutines, not one each.
func TestBFTDispatcherBoundsGoroutines(t *testing.T) {
	quit := make(chan struct{})
	defer close(quit)
	release := make(chan struct{})
	d := newTestDispatcher(bftVoteLaneConfig, maxQueuedBFTMsgs, nopPenalize)
	d.start(quit)

	before := runtime.NumGoroutine()
	var running atomic.Int32
	accepted := 0
	for i := 0; i < 2000; i++ {
		if d.submit(bftVoteLane, from(fmt.Sprint("peer", i%8)), 0, func() error {
			running.Add(1)
			<-release
			return nil
		}) {
			accepted++
		}
	}
	// Wait for every worker to enter its handler, however slowly they start.
	// None can finish, so the count cannot pass bftWorkers on the way.
	deadline := time.Now().Add(5 * time.Second)
	for running.Load() < bftWorkers && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n := running.Load(); n != bftWorkers {
		t.Errorf("running handlers = %d, want %d", n, bftWorkers)
	}
	// A 17th handler would have to start after the 16th; give it the time.
	time.Sleep(20 * time.Millisecond)
	if n := running.Load(); n != bftWorkers {
		t.Errorf("running handlers = %d after settling, want %d", n, bftWorkers)
	}
	if grown := runtime.NumGoroutine() - before; grown > 0 {
		t.Errorf("goroutines grew by %d while %d messages were accepted", grown, accepted)
	}
	if want := 8 * maxPendingBFTMsgsPerPeer; accepted > want {
		t.Errorf("accepted %d messages from 8 peers, more than %d", accepted, want)
	}
	close(release)
	waitIdle(t, d)
}

// TestBFTDispatcherSyncInfoLaneKeepsVotesMoving checks that syncInfos that
// are slow to reject cannot hold the workers votes need: with every syncInfo
// worker busy and more syncInfos queued, a vote submitted afterwards still
// runs promptly.
func TestBFTDispatcherSyncInfoLaneKeepsVotesMoving(t *testing.T) {
	quit := make(chan struct{})
	defer close(quit)
	d := newTestDispatcher(bftVoteLaneConfig, maxQueuedBFTMsgs, nopPenalize)
	d.start(quit)

	release := make(chan struct{})
	defer close(release)
	var entered sync.WaitGroup
	entered.Add(bftSyncInfoWorkers)
	for i := 0; i < maxPendingSyncInfos; i++ {
		first := i < bftSyncInfoWorkers
		if !d.submit(bftSyncInfoLane, from(fmt.Sprint("slow", i%32)), 1000, func() error {
			if first {
				entered.Done()
			}
			<-release
			return nil
		}) {
			t.Fatalf("syncInfo %d refused below the lane bound", i)
		}
	}
	entered.Wait()

	ran := make(chan struct{})
	if !d.submit(bftVoteLane, from("honest"), 150, func() error { close(ran); return nil }) {
		t.Fatal("vote refused while the syncInfo lane is full")
	}
	select {
	case <-ran:
	case <-time.After(5 * time.Second):
		t.Fatal("vote did not run while the syncInfo workers were busy")
	}
}

// TestBFTDispatcherPenalizesUnrecoverableSignature checks that a connection
// whose message fails with ErrUnrecoverableSignature is penalised once,
// however many invalid messages it queued, that the messages it queued are
// still run (skipping them would let it censor honest messages whose hashes
// it had marked known), and that it is penalised afresh once its queue drains.
func TestBFTDispatcherPenalizesUnrecoverableSignature(t *testing.T) {
	quit := make(chan struct{})
	defer close(quit)

	var (
		mu        sync.Mutex
		penalized []string
		ran       []string
	)
	record := func(name string, err error) func() error {
		return func() error {
			mu.Lock()
			ran = append(ran, name)
			mu.Unlock()
			return err
		}
	}
	// One worker, held by a gate, so the queue order is fixed.
	d := newTestDispatcher(bftLaneConfig{workers: 1, maxMsgs: maxPendingBFTMsgs, maxBytes: maxPendingBFTBytes}, 0, func(peer string, _ uint64) {
		mu.Lock()
		penalized = append(penalized, peer)
		mu.Unlock()
	})
	gate := make(chan struct{})
	d.submit(bftVoteLane, from("gate"), 0, func() error { <-gate; return nil })
	d.start(quit)

	bad := fmt.Errorf("[Vote] verify: %w", utils.ErrUnrecoverableSignature)
	d.submit(bftVoteLane, from("attacker"), 0, record("bad", bad))
	d.submit(bftVoteLane, from("attacker"), 0, record("relayed-after-bad", nil))
	d.submit(bftVoteLane, from("attacker"), 0, record("bad-again", bad))
	d.submit(bftVoteLane, from("honest"), 0, record("honest", nil))
	close(gate)
	waitIdle(t, d)

	mu.Lock()
	if fmt.Sprint(penalized) != "[attacker]" {
		t.Errorf("penalized = %v, want [attacker] once", penalized)
	}
	if fmt.Sprint(ran) != "[bad relayed-after-bad bad-again honest]" {
		t.Errorf("ran = %v: every queued message must run", ran)
	}
	penalized, ran = nil, nil
	mu.Unlock()

	// Its queue drained, the connection is forgotten: an invalid message on
	// it is penalised again.
	d.submit(bftVoteLane, from("attacker"), 0, record("after-drain", bad))
	waitIdle(t, d)
	mu.Lock()
	defer mu.Unlock()
	if fmt.Sprint(ran) != "[after-drain]" || fmt.Sprint(penalized) != "[attacker]" {
		t.Errorf("ran = %v, penalized = %v, want [after-drain] and [attacker]", ran, penalized)
	}
}

// TestBFTDispatcherPenalizesReconnect checks that the penalty is per
// connection: a peer that reconnects while a job from its first connection is
// still pending is penalised again for an invalid message on the new one, and
// each penalty names the connection that earned it.
func TestBFTDispatcherPenalizesReconnect(t *testing.T) {
	quit := make(chan struct{})
	defer close(quit)

	var (
		mu        sync.Mutex
		penalized []uint64
	)
	d := newTestDispatcher(bftLaneConfig{workers: 2, maxMsgs: maxPendingBFTMsgs, maxBytes: maxPendingBFTBytes}, 0, func(_ string, conn uint64) {
		mu.Lock()
		penalized = append(penalized, conn)
		mu.Unlock()
	})
	d.start(quit)

	first, second := bftConn{"attacker", 1}, bftConn{"attacker", 2}
	slow, running := make(chan struct{}), make(chan struct{})
	d.submit(bftVoteLane, first, 0, func() error { close(running); <-slow; return nil })
	<-running

	bad := fmt.Errorf("[Vote] verify: %w", utils.ErrUnrecoverableSignature)
	// The second connection's first job waits until both of its jobs are
	// queued; otherwise the free worker could finish it first, the
	// connection's state would be forgotten, and its second job would earn a
	// fresh penalty.
	bothQueued := make(chan struct{})
	submitted := d.submit(bftVoteLane, first, 0, func() error { return bad }) &&
		d.submit(bftVoteLane, second, 0, func() error { <-bothQueued; return bad }) &&
		d.submit(bftVoteLane, second, 0, func() error { return bad })
	close(bothQueued)
	if !submitted {
		t.Fatal("a job was refused below the bounds")
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		d.mu.Lock()
		left := len(d.conns)
		d.mu.Unlock()
		if left == 1 { // only the slow job's connection
			break
		}
		time.Sleep(time.Millisecond)
	}
	close(slow)
	waitIdle(t, d)

	mu.Lock()
	defer mu.Unlock()
	if len(penalized) != 2 || penalized[0] != first.conn || penalized[1] != second.conn {
		t.Fatalf("penalized %d times (%v), want once for each connection, first then second", len(penalized), penalized)
	}
}

// TestBFTDispatcherDoesNotPenalizeOtherErrors checks that only a malformed
// signature costs a peer its connection.
func TestBFTDispatcherDoesNotPenalizeOtherErrors(t *testing.T) {
	quit := make(chan struct{})
	defer close(quit)
	var penalized atomic.Int32
	d := newTestDispatcher(bftVoteLaneConfig, 0, func(string, uint64) { penalized.Add(1) })
	d.start(quit)

	for _, err := range []error{
		nil,
		utils.ErrInvalidSignature, // high S: an older node relays it honestly
		fmt.Errorf("wrapped: %w", utils.ErrInvalidSignature),
		fmt.Errorf("%w: invalid signature recovery id", utils.ErrInvalidSignature), // well-formed, but no key recovers
		&utils.ErrIncomingMessageRoundTooFarFromCurrentRound{},
		&utils.ErrIncomingMessageBlockNotFound{},
		errors.New("snapshot not found"),
	} {
		d.submit(bftVoteLane, from("peer"), 0, func() error { return err })
	}
	waitIdle(t, d)
	if n := penalized.Load(); n != 0 {
		t.Fatalf("penalized %d times, want 0", n)
	}
}

// TestBFTDispatcherBoundsBytes checks the size budgets: one peer cannot queue
// more than maxPendingBFTBytesPerPeer of syncInfos however few messages that
// is, and all peers together not more than the lane's byte bound.
func TestBFTDispatcherBoundsBytes(t *testing.T) {
	const frame = 256 * 1024 // the largest syncInfo frame ingress admits
	// A message bound out of reach, so only the byte bounds apply.
	d := newBFTDispatcher(bftVoteLaneConfig, bftLaneConfig{workers: 1, maxMsgs: 1 << 20, maxBytes: maxPendingSyncInfoBytes}, 0, nopPenalize) // not started: nothing drains

	perPeer := maxPendingBFTBytesPerPeer / frame
	for i := 0; i < perPeer; i++ {
		if !d.submit(bftSyncInfoLane, from("flood"), frame, noop) {
			t.Fatalf("message %d refused below the peer's byte limit", i)
		}
	}
	if d.submit(bftSyncInfoLane, from("flood"), frame, noop) {
		t.Fatal("message over the peer's byte limit accepted")
	}
	if !d.submit(bftSyncInfoLane, from("flood-small"), 150, noop) {
		t.Fatal("another peer refused while one peer is at its byte limit")
	}

	// Fill the lane's budget from many peers, each within its own.
	accepted := uint64(perPeer*frame + 150)
	for p := 0; accepted+frame <= maxPendingSyncInfoBytes; p++ {
		for i := 0; i < perPeer && accepted+frame <= maxPendingSyncInfoBytes; i++ {
			if !d.submit(bftSyncInfoLane, from(fmt.Sprint("peer", p)), frame, noop) {
				t.Fatalf("peer %d message %d refused below the lane's byte limit", p, i)
			}
			accepted += frame
		}
	}
	if d.submit(bftSyncInfoLane, from("late"), frame, noop) {
		t.Fatal("message over the lane's byte limit accepted")
	}
	if d.syncInfos.bytes != accepted {
		t.Fatalf("pending bytes = %d, want %d: a refused message must not be counted", d.syncInfos.bytes, accepted)
	}
	if !d.submit(bftVoteLane, from("late"), 150, noop) {
		t.Fatal("a full syncInfo lane refused a vote")
	}
}

// TestBFTDispatcherReleasesCounters checks that every counter returns to zero
// once the jobs have run, so the budgets do not leak.
func TestBFTDispatcherReleasesCounters(t *testing.T) {
	quit := make(chan struct{})
	defer close(quit)
	d := newTestDispatcher(bftVoteLaneConfig, maxQueuedBFTMsgs, nopPenalize)
	d.start(quit)
	for i := 0; i < 100; i++ {
		d.submit(bftVoteLane, from(fmt.Sprint("peer", i%3)), 1000, noop)
		d.submit(bftSyncInfoLane, from(fmt.Sprint("peer", i%3)), 1000, noop)
		d.submitWait(bftVoteLane, from("replayer"), 1000, noop, quit)
	}
	waitIdle(t, d)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.votes.msgs != 0 || d.votes.bytes != 0 || d.syncInfos.msgs != 0 || d.syncInfos.bytes != 0 || len(d.pending) != 0 {
		t.Fatalf("after draining: votes %d/%d, syncInfos %d/%d, peers %d, want all zero",
			d.votes.msgs, d.votes.bytes, d.syncInfos.msgs, d.syncInfos.bytes, len(d.pending))
	}
	if n := len(d.votes.replaySlots); n != 0 {
		t.Fatalf("after draining: %d replay slots held, want 0", n)
	}
	if len(d.votes.peers) != 0 || len(d.syncInfos.peers) != 0 {
		t.Fatalf("after draining: lane peers votes %v, syncInfos %v, want none", d.votes.peers, d.syncInfos.peers)
	}
}

// TestBFTDispatcherSubmitWait checks the replay path: it ignores the live
// bounds and is not counted against them, waits while every replay slot is
// held, and gives up, counting nothing, when quit is closed.
func TestBFTDispatcherSubmitWait(t *testing.T) {
	quit := make(chan struct{})
	d := newTestDispatcher(bftLaneConfig{workers: 1, maxMsgs: 0, maxBytes: 0}, 2, nopPenalize) // not started: nothing drains

	full := bftLoad{msgs: maxPendingBFTMsgsPerPeer, bytes: maxPendingBFTBytesPerPeer}
	d.mu.Lock()
	d.pending["peer"] = full
	d.mu.Unlock()
	if !d.submitWait(bftVoteLane, from("peer"), 100, noop, quit) {
		t.Fatal("replayed message refused at the peer limit")
	}
	if !d.submitWait(bftVoteLane, from("peer"), 100, noop, quit) {
		t.Fatal("replayed message refused with a replay slot free")
	}

	// Both replay slots are held: the next one waits until quit.
	done := make(chan bool)
	go func() { done <- d.submitWait(bftVoteLane, from("peer"), 100, noop, quit) }()
	select {
	case ok := <-done:
		t.Fatalf("submitWait returned %v with every replay slot held", ok)
	case <-time.After(20 * time.Millisecond):
	}
	close(quit)
	if <-done {
		t.Fatal("submitWait reported success after quit")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if load := d.pending["peer"]; load != full || d.votes.msgs != 0 || d.votes.bytes != 0 {
		t.Fatalf("after quit: load %+v, lane %d/%d, want %+v and nothing live: replays are not live", load, d.votes.msgs, d.votes.bytes, full)
	}
	if c := d.conns[from("peer")]; c == nil || c.jobs != 2 {
		t.Fatalf("connection jobs = %v, want the 2 queued replays", c)
	}
	if n := len(d.votes.replaySlots); n != 2 {
		t.Fatalf("replay slots held = %d, want the 2 queued replays'", n)
	}
}

// TestBFTDispatcherOverlappingReplaysLeaveRoomForLive checks that a second
// drain, started while the first one's replays still wait in the queue, waits
// for a replay slot instead of taking the room live messages need: the lane
// still admits its full live bound, and the second drain proceeds once the
// workers run the first one's jobs and return their slots.
func TestBFTDispatcherOverlappingReplaysLeaveRoomForLive(t *testing.T) {
	const replay, live = 4, 8
	quit := make(chan struct{})
	defer close(quit)
	d := newTestDispatcher(bftLaneConfig{workers: 2, maxMsgs: live, maxBytes: maxPendingBFTBytes}, replay, nopPenalize) // started below

	// The first drain fills every replay slot.
	for i := 0; i < replay; i++ {
		if !d.submitWait(bftVoteLane, from("replayer"), 150, noop, quit) {
			t.Fatalf("first drain: replay %d refused", i)
		}
	}
	// The second drain waits for a slot.
	done := make(chan bool)
	go func() {
		for i := 0; i < replay; i++ {
			if !d.submitWait(bftVoteLane, from("replayer"), 150, noop, quit) {
				done <- false
				return
			}
		}
		done <- true
	}()
	select {
	case ok := <-done:
		t.Fatalf("second drain returned %v while the first one's replays held every slot", ok)
	case <-time.After(20 * time.Millisecond):
	}
	// Live messages still get the lane's whole live bound.
	for i := 0; i < live; i++ {
		if !d.submit(bftVoteLane, from(fmt.Sprint("peer", i)), 150, noop) {
			t.Fatalf("live vote %d refused behind overlapping replays (queue %d/%d)", i, len(d.votes.jobs), cap(d.votes.jobs))
		}
	}

	// Once the workers run the first drain's jobs, the second drain goes on.
	d.start(quit)
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("second drain gave up")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second drain did not proceed after the workers ran the first")
	}
	waitIdle(t, d)
	if n := len(d.votes.replaySlots); n != 0 {
		t.Fatalf("after draining: %d replay slots held, want 0", n)
	}
}

// TestBFTDispatcherReplayLeavesRoomForLive checks that a full sync-queue
// replay, with the workers busy, does not take the room live messages need:
// a live vote from another peer is still admitted.
func TestBFTDispatcherReplayLeavesRoomForLive(t *testing.T) {
	quit := make(chan struct{})
	defer close(quit)
	d := newTestDispatcher(bftVoteLaneConfig, maxQueuedBFTMsgs, nopPenalize) // not started: nothing drains

	for i := 0; i < maxQueuedBFTMsgs; i++ {
		if !d.submitWait(bftVoteLane, from("replayer"), 150, noop, quit) {
			t.Fatalf("replay %d refused", i)
		}
	}
	if !d.submit(bftVoteLane, from("other"), 150, noop) {
		t.Fatal("a live vote was refused behind a full replay")
	}
}

// TestBFTDispatcherWaitJoinsWorkers checks that wait returns only once a job
// that was running when quit closed has finished.
func TestBFTDispatcherWaitJoinsWorkers(t *testing.T) {
	quit := make(chan struct{})
	d := newTestDispatcher(bftLaneConfig{workers: 4, maxMsgs: maxPendingBFTMsgs, maxBytes: maxPendingBFTBytes}, 0, nopPenalize)
	d.start(quit)

	running, release := make(chan struct{}), make(chan struct{})
	d.submit(bftVoteLane, from("peer"), 0, func() error { close(running); <-release; return nil })
	<-running
	close(quit)

	joined := make(chan struct{})
	go func() { d.wait(); close(joined) }()
	select {
	case <-joined:
		t.Fatal("wait returned while a job was still running")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	select {
	case <-joined:
	case <-time.After(5 * time.Second):
		t.Fatal("wait did not return after the job finished")
	}
}

// occupyBFTWorkers holds every worker of the lane of pm's dispatcher until
// the returned function is called, so the jobs submitted meanwhile stay
// queued.
func occupyBFTWorkers(t *testing.T, pm *handler, kind bftLaneKind) func() {
	t.Helper()
	workers := pm.bftDispatch.lane(kind).workers
	var running sync.WaitGroup
	running.Add(workers)
	gate := make(chan struct{})
	for i := 0; i < workers; i++ {
		if !pm.bftDispatch.submit(kind, from(fmt.Sprint("gate", i)), 0, func() error {
			running.Done()
			<-gate
			return nil
		}) {
			t.Fatal("gate job refused")
		}
	}
	running.Wait()
	return func() { close(gate) }
}

// farVote returns a vote far from the head, so Bfter.Vote returns before
// reaching the engine.
func farVote(i int) *types.Vote {
	return &types.Vote{
		ProposedBlockInfo: &types.BlockInfo{Hash: common.Hash{1}, Round: types.Round(i), Number: big.NewInt(1_000_000 + int64(i))},
		Signature:         make([]byte, 65),
	}
}

// TestHandleVoteDroppedIsForgotten checks the handler side: a vote dropped
// because its peer is at the limit is not marked known, so the same vote
// relayed later, by this or another peer, is handled.
func TestHandleVoteDroppedIsForgotten(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()

	vote := farVote(1)
	hash := vote.Hash()

	pm.bftDispatch.mu.Lock()
	pm.bftDispatch.pending["peer"] = bftLoad{msgs: maxPendingBFTMsgsPerPeer}
	pm.bftDispatch.mu.Unlock()

	pm.handleVote(from("peer"), vote, hash, 150, false)
	if pm.knownVotes.Contains(hash) {
		t.Fatal("a dropped vote must not be known")
	}

	pm.handleVote(from("other"), vote, hash, 150, false)
	if !pm.knownVotes.Contains(hash) {
		t.Fatal("the same vote from another peer must be accepted")
	}
}

// TestHandleVoteRefusedLiveThenReplay checks the interleaving of a live copy
// refused at its peer's limit and a replayed copy of the same vote: the
// refusal leaves the vote unknown, so the replay is admitted rather than
// skipped, and once the replay holds the vote, a later live copy is skipped.
func TestHandleVoteRefusedLiveThenReplay(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()
	release := occupyBFTWorkers(t, pm, bftVoteLane)
	defer release()

	vote := farVote(2)
	hash := vote.Hash()
	pm.bftDispatch.mu.Lock()
	pm.bftDispatch.pending["live"] = bftLoad{msgs: maxPendingBFTMsgsPerPeer}
	pm.bftDispatch.mu.Unlock()

	pm.handleVote(from("live"), vote, hash, 150, false)
	if pm.knownVotes.Contains(hash) {
		t.Fatal("a refused live vote must not be known")
	}
	pm.handleVote(from("replayer"), vote, hash, 150, true)
	if !pm.knownVotes.Contains(hash) {
		t.Fatal("the replayed copy was not admitted")
	}
	pm.handleVote(from("other"), vote, hash, 150, false)

	pm.bftDispatch.mu.Lock()
	defer pm.bftDispatch.mu.Unlock()
	if c := pm.bftDispatch.conns[from("replayer")]; c == nil || c.jobs != 1 {
		t.Fatalf("replayer jobs = %v, want 1", c)
	}
	if _, ok := pm.bftDispatch.conns[from("other")]; ok {
		t.Fatal("a live copy of an admitted vote was queued again")
	}
}

// TestHandleVoteMarksKnownAfterAdmission checks that a live vote is not
// marked known before it is admitted: while its submit waits for the
// dispatcher, a copy relayed by another peer, or replayed, must not see it as
// known, since the live copy may yet be refused.
func TestHandleVoteMarksKnownAfterAdmission(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()

	vote := farVote(3)
	hash := vote.Hash()

	pm.bftDispatch.mu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		pm.handleVote(from("peer"), vote, hash, 150, false)
	}()
	waitBlockedIn(t, "eth.(*bftDispatcher).submit(")
	known := pm.knownVotes.Contains(hash)
	pm.bftDispatch.mu.Unlock()
	<-done

	if known {
		t.Fatal("a live vote was known before it was admitted")
	}
	if !pm.knownVotes.Contains(hash) {
		t.Fatal("an admitted vote is not known")
	}
}

// waitBlockedIn waits until some goroutine's stack shows it inside fn, a
// function name as runtime.Stack prints it.
func waitBlockedIn(t *testing.T, fn string) {
	t.Helper()
	buf := make([]byte, 1<<20)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(string(buf[:runtime.Stack(buf, true)]), fn) {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("no goroutine reached %s", fn)
}

// TestHandleSyncInfoDuplicates checks copies of one syncInfo from many
// peers: of copies arriving at once, at least one is admitted and the
// syncInfo is known, and a copy arriving after that is skipped. Copies that
// race past the known check together may each be admitted; that only costs a
// second verification.
func TestHandleSyncInfoDuplicates(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()
	release := occupyBFTWorkers(t, pm, bftSyncInfoLane)
	defer release()

	syncInfo := &types.SyncInfo{HighestQuorumCert: &types.QuorumCert{}}
	const copies = 64
	var wg sync.WaitGroup
	for i := 0; i < copies; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pm.handleSyncInfo(from(fmt.Sprint("peer", i)), syncInfo, 100, false)
		}()
	}
	wg.Wait()

	admitted := func() int {
		pm.bftDispatch.mu.Lock()
		defer pm.bftDispatch.mu.Unlock()
		return pm.bftDispatch.syncInfos.msgs - bftSyncInfoWorkers
	}
	n := admitted()
	if n < 1 || n > copies {
		t.Fatalf("syncInfo admitted %d times from %d concurrent copies, want between 1 and %d", n, copies, copies)
	}
	if !pm.knownSyncInfos.Contains(syncInfo.Hash()) {
		t.Fatal("an admitted syncInfo is not known")
	}
	pm.handleSyncInfo(from("late"), syncInfo, 100, false)
	if got := admitted(); got != n {
		t.Fatalf("a copy arriving after admission was queued: %d admitted, want %d", got, n)
	}
}

// TestDrainBFTQueueBeyondPeerLimit checks that a sync-queue replay keeps every
// message, even when one peer sent more than maxPendingBFTMsgsPerPeer while
// the workers are busy: their senders will not send them again.
func TestDrainBFTQueueBeyondPeerLimit(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()
	release := occupyBFTWorkers(t, pm, bftVoteLane)
	defer release()

	syncing := func() bool { return true }
	const count = maxPendingBFTMsgsPerPeer + 100
	hashes := make([]common.Hash, 0, count)
	for i := 0; i < count; i++ {
		vote := farVote(i)
		hash := vote.Hash()
		if !pm.bftQueue.enqueueIf(syncing, from("peer"), hash, 150, vote) {
			t.Fatal("vote not queued while syncing")
		}
		hashes = append(hashes, hash)
	}
	pm.drainBFTQueue()

	for i, hash := range hashes {
		if !pm.knownVotes.Contains(hash) {
			t.Fatalf("replayed vote %d of %d was dropped", i, count)
		}
	}
	pm.bftDispatch.mu.Lock()
	c := pm.bftDispatch.conns[from("peer")]
	pm.bftDispatch.mu.Unlock()
	if c == nil || c.jobs != count {
		t.Fatalf("peer has %v jobs pending, want all %d replayed votes", c, count)
	}
}

// TestHandlerStopWaitsForBFTJobs checks that Stop returns only after a BFT job
// still running has finished, since the caller then closes the chain and the
// engine the job uses.
func TestHandlerStopWaitsForBFTJobs(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)

	running, release := make(chan struct{}), make(chan struct{})
	pm.bftDispatch.submit(bftVoteLane, from("peer"), 0, func() error { close(running); <-release; return nil })
	<-running

	stopped := make(chan struct{})
	go func() { pm.Stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("Stop returned while a BFT job was still running")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return after the BFT job finished")
	}
}

// blockingLogHandler blocks Handle on the record with message msg without
// serializing other records, unlike TerminalHandler.
type blockingLogHandler struct {
	msg     string
	blocked chan struct{}
	release chan struct{}
	once    sync.Once
}

func (h *blockingLogHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *blockingLogHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Message == h.msg {
		h.once.Do(func() { close(h.blocked) })
		<-h.release
	}
	return nil
}

func (h *blockingLogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *blockingLogHandler) WithGroup(string) slog.Handler      { return h }

// TestHandlerStopWaitsForBFTLoop checks that Stop returns only after the BFT
// loop has finished logging its exit.
func TestHandlerStopWaitsForBFTLoop(t *testing.T) {
	prev := log.Root()
	defer log.SetDefault(prev)

	handler := &blockingLogHandler{msg: "BFT Loop Close", blocked: make(chan struct{}), release: make(chan struct{})}
	var releaseOnce sync.Once
	releaseLogs := func() { releaseOnce.Do(func() { close(handler.release) }) }
	defer releaseLogs()
	log.SetDefault(log.NewLogger(handler))

	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	stopped := make(chan struct{})
	go func() {
		pm.Stop()
		close(stopped)
	}()

	select {
	case <-handler.blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("BFT loop did not log its exit")
	}
	select {
	case <-stopped:
		t.Fatal("Stop returned before the BFT loop finished its exit log")
	case <-time.After(50 * time.Millisecond):
	}
	releaseLogs()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return after the BFT loop exited")
	}
}

// TestBFTPenaltyIgnoresStaleConnection checks that a penalty for a message
// from an earlier connection does not drop a reconnect that reused the node
// id, and that one for the current connection does.
func TestBFTPenaltyIgnoresStaleConnection(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()
	tp, _ := newTestPeer("peer", int(ethproto.XDC165), pm, true)
	defer tp.close()
	id := tp.peer.ID()
	deadline := time.Now().Add(5 * time.Second)
	for pm.peers.Peer(id) == nil && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if pm.peers.Peer(id) == nil {
		t.Fatal("peer did not register")
	}

	pm.bftDispatch.penalize(id, 0) // connection ids start at 1
	if pm.peers.Peer(id) == nil {
		t.Fatal("a stale connection's penalty removed the current one")
	}
	pm.bftDispatch.penalize(id, tp.peer.ConnID())
	if pm.peers.Peer(id) != nil {
		t.Fatal("the current connection's penalty did not remove it")
	}
}
