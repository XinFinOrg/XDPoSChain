package eth

import (
	"errors"
	"fmt"
	"math/big"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/eth/downloader"
)

func noop() error { return nil }

// waitIdle waits until d has no job waiting or running.
func waitIdle(t *testing.T, d *bftDispatcher) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		d.mu.Lock()
		idle := len(d.pending) == 0 && len(d.jobs) == 0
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
	d := newBFTDispatcher(maxPendingBFTMsgs, func(string) {}) // not started: nothing drains
	for i := 0; i < maxPendingBFTMsgsPerPeer; i++ {
		if !d.submit("flood", 0, noop) {
			t.Fatalf("message %d refused below the peer limit", i)
		}
	}
	if d.submit("flood", 0, noop) {
		t.Fatal("message over the peer limit accepted")
	}
	if !d.submit("honest", 0, noop) {
		t.Fatal("another peer refused while one peer is at its limit")
	}
}

// TestBFTDispatcherBoundsQueue checks that the queue as a whole is bounded,
// whichever peers the messages come from.
func TestBFTDispatcherBoundsQueue(t *testing.T) {
	const capacity = 8
	d := newBFTDispatcher(capacity, func(string) {})
	for i := 0; i < capacity; i++ {
		if !d.submit(fmt.Sprint("peer", i), 0, noop) {
			t.Fatalf("message %d refused below capacity", i)
		}
	}
	if d.submit("one-more", 0, noop) {
		t.Fatal("message over capacity accepted")
	}
	if n := len(d.pending); n != capacity {
		t.Fatalf("pending peers = %d, want %d: a refused message must not be counted", n, capacity)
	}
}

// TestBFTDispatcherBoundsGoroutines checks the finding itself: a flood of
// messages whose handling blocks runs on bftWorkers goroutines, not one each.
func TestBFTDispatcherBoundsGoroutines(t *testing.T) {
	quit := make(chan struct{})
	defer close(quit)
	release := make(chan struct{})
	d := newBFTDispatcher(maxPendingBFTMsgs, func(string) {})
	d.start(bftWorkers, quit)

	before := runtime.NumGoroutine()
	var running atomic.Int32
	accepted := 0
	for i := 0; i < 2000; i++ {
		if d.submit(fmt.Sprint("peer", i%8), 0, func() error {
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

// TestBFTDispatcherPenalizesUnrecoverableSignature checks that a peer whose
// message fails with ErrUnrecoverableSignature is penalised once, however
// many invalid messages it queued, that the messages it queued are still run
// (skipping them would let it censor honest messages whose hashes it had
// marked known), and that it is penalised afresh once its queue drains.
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
	d := newBFTDispatcher(maxPendingBFTMsgs, func(peer string) {
		mu.Lock()
		penalized = append(penalized, peer)
		mu.Unlock()
	})

	// One worker, held by a gate, so the queue order is fixed.
	gate := make(chan struct{})
	d.submit("gate", 0, func() error { <-gate; return nil })
	d.start(1, quit)

	bad := fmt.Errorf("[Vote] verify: %w", utils.ErrUnrecoverableSignature)
	d.submit("attacker", 0, record("bad", bad))
	d.submit("attacker", 0, record("relayed-after-bad", nil))
	d.submit("attacker", 0, record("bad-again", bad))
	d.submit("honest", 0, record("honest", nil))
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

	// Its queue drained, the peer id is forgotten: a reconnect that sends an
	// invalid message is penalised again.
	d.submit("attacker", 0, record("after-reconnect", bad))
	waitIdle(t, d)
	mu.Lock()
	defer mu.Unlock()
	if fmt.Sprint(ran) != "[after-reconnect]" || fmt.Sprint(penalized) != "[attacker]" {
		t.Errorf("ran = %v, penalized = %v, want [after-reconnect] and [attacker]", ran, penalized)
	}
}

// TestBFTDispatcherDoesNotPenalizeOtherErrors checks that only an
// unrecoverable signature costs a peer its connection.
func TestBFTDispatcherDoesNotPenalizeOtherErrors(t *testing.T) {
	quit := make(chan struct{})
	defer close(quit)
	var penalized atomic.Int32
	d := newBFTDispatcher(maxPendingBFTMsgs, func(string) { penalized.Add(1) })
	d.start(2, quit)

	for _, err := range []error{
		nil,
		utils.ErrInvalidSignature, // high S: an older node relays it honestly
		fmt.Errorf("wrapped: %w", utils.ErrInvalidSignature),
		&utils.ErrIncomingMessageRoundTooFarFromCurrentRound{},
		&utils.ErrIncomingMessageBlockNotFound{},
		errors.New("snapshot not found"),
	} {
		d.submit("peer", 0, func() error { return err })
	}
	waitIdle(t, d)
	if n := penalized.Load(); n != 0 {
		t.Fatalf("penalized %d times, want 0", n)
	}
}

// TestHandleVoteDroppedIsForgotten checks the handler side: a vote dropped
// because its peer is at the limit is removed from the known-vote cache, so
// the same vote relayed later, by this or another peer, is handled.
func TestHandleVoteDroppedIsForgotten(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()

	// Far from the head, so Bfter.Vote returns before reaching the engine.
	vote := &types.Vote{
		ProposedBlockInfo: &types.BlockInfo{Hash: common.Hash{1}, Round: 1, Number: big.NewInt(1_000_000)},
		Signature:         make([]byte, 65),
	}
	hash := vote.Hash()

	pm.bftDispatch.mu.Lock()
	pm.bftDispatch.pending["peer"] = bftLoad{msgs: maxPendingBFTMsgsPerPeer}
	pm.bftDispatch.mu.Unlock()

	pm.handleVote("peer", vote, hash, 150, false)
	if pm.knownVotes.Contains(hash) {
		t.Fatal("a dropped vote must not stay known")
	}

	pm.handleVote("other", vote, hash, 150, false)
	if !pm.knownVotes.Contains(hash) {
		t.Fatal("the same vote from another peer must be accepted")
	}
}

// TestBFTDispatcherBoundsBytes checks the size budgets: one peer cannot queue
// more than maxPendingBFTBytesPerPeer of syncInfos however few messages that
// is, and all peers together not more than maxPendingBFTBytes.
func TestBFTDispatcherBoundsBytes(t *testing.T) {
	const frame = 256 * 1024                                  // the largest syncInfo frame ingress admits
	d := newBFTDispatcher(maxPendingBFTMsgs, func(string) {}) // not started: nothing drains

	perPeer := maxPendingBFTBytesPerPeer / frame
	for i := 0; i < perPeer; i++ {
		if !d.submit("flood", frame, noop) {
			t.Fatalf("message %d refused below the peer's byte limit", i)
		}
	}
	if d.submit("flood", frame, noop) {
		t.Fatal("message over the peer's byte limit accepted")
	}
	if !d.submit("flood-votes", 150, noop) {
		t.Fatal("another peer refused while one peer is at its byte limit")
	}

	// Fill the overall budget from many peers, each within its own.
	accepted := uint64(perPeer*frame + 150)
	for p := 0; accepted+frame <= maxPendingBFTBytes; p++ {
		for i := 0; i < perPeer && accepted+frame <= maxPendingBFTBytes; i++ {
			if !d.submit(fmt.Sprint("peer", p), frame, noop) {
				t.Fatalf("peer %d message %d refused below the overall byte limit", p, i)
			}
			accepted += frame
		}
	}
	if d.submit("late", frame, noop) {
		t.Fatal("message over the overall byte limit accepted")
	}
	if d.bytes != accepted {
		t.Fatalf("pending bytes = %d, want %d: a refused message must not be counted", d.bytes, accepted)
	}
}

// TestBFTDispatcherReleasesBytes checks that the byte counters return to zero
// once the jobs have run, so the budgets do not leak.
func TestBFTDispatcherReleasesBytes(t *testing.T) {
	quit := make(chan struct{})
	defer close(quit)
	d := newBFTDispatcher(maxPendingBFTMsgs, func(string) {})
	d.start(2, quit)
	for i := 0; i < 100; i++ {
		d.submit(fmt.Sprint("peer", i%3), 1000, noop)
	}
	waitIdle(t, d)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bytes != 0 {
		t.Fatalf("pending bytes = %d after draining, want 0", d.bytes)
	}
}

// TestBFTDispatcherSubmitWait checks the replay path: it ignores the per-peer
// limits, waits for room when the queue is full, and gives up, with its
// counters undone, when quit is closed.
func TestBFTDispatcherSubmitWait(t *testing.T) {
	quit := make(chan struct{})
	d := newBFTDispatcher(2, func(string) {}) // not started: nothing drains

	d.mu.Lock()
	d.pending["peer"] = bftLoad{msgs: maxPendingBFTMsgsPerPeer, bytes: maxPendingBFTBytesPerPeer}
	d.mu.Unlock()
	if !d.submitWait("peer", 100, noop, quit) {
		t.Fatal("replayed message refused at the peer limit")
	}
	if !d.submitWait("peer", 100, noop, quit) {
		t.Fatal("replayed message refused with room in the queue")
	}

	// The queue is full: the next one waits until quit.
	done := make(chan bool)
	go func() { done <- d.submitWait("peer", 100, noop, quit) }()
	select {
	case ok := <-done:
		t.Fatalf("submitWait returned %v with the queue full", ok)
	case <-time.After(20 * time.Millisecond):
	}
	close(quit)
	if <-done {
		t.Fatal("submitWait reported success after quit")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	want := bftLoad{msgs: maxPendingBFTMsgsPerPeer + 2, bytes: maxPendingBFTBytesPerPeer + 200}
	if load := d.pending["peer"]; load != want || d.bytes != 200 {
		t.Fatalf("after quit: load %+v, bytes %d, want %+v and 200", load, d.bytes, want)
	}
}

// TestBFTDispatcherWaitJoinsWorkers checks that wait returns only once a job
// that was running when quit closed has finished.
func TestBFTDispatcherWaitJoinsWorkers(t *testing.T) {
	quit := make(chan struct{})
	d := newBFTDispatcher(maxPendingBFTMsgs, func(string) {})
	d.start(4, quit)

	running, release := make(chan struct{}), make(chan struct{})
	d.submit("peer", 0, func() error { close(running); <-release; return nil })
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

// occupyBFTWorkers holds every worker of pm's dispatcher until the returned
// function is called, so the jobs submitted meanwhile stay queued.
func occupyBFTWorkers(t *testing.T, pm *handler) func() {
	t.Helper()
	var running sync.WaitGroup
	running.Add(bftWorkers)
	gate := make(chan struct{})
	for i := 0; i < bftWorkers; i++ {
		if !pm.bftDispatch.submit(fmt.Sprint("gate", i), 0, func() error {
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

// TestDrainBFTQueueBeyondPeerLimit checks that a sync-queue replay keeps every
// message, even when one peer sent more than maxPendingBFTMsgsPerPeer while
// the workers are busy: their senders will not send them again.
func TestDrainBFTQueueBeyondPeerLimit(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)
	defer pm.Stop()
	release := occupyBFTWorkers(t, pm)
	defer release()

	syncing := func() bool { return true }
	const count = maxPendingBFTMsgsPerPeer + 100
	hashes := make([]common.Hash, 0, count)
	for i := 0; i < count; i++ {
		// Far from the head, so Bfter.Vote returns before reaching the engine.
		vote := &types.Vote{
			ProposedBlockInfo: &types.BlockInfo{Hash: common.Hash{1}, Round: types.Round(i), Number: big.NewInt(1_000_000 + int64(i))},
			Signature:         make([]byte, 65),
		}
		hash := vote.Hash()
		if !pm.bftQueue.enqueueIf(syncing, "peer", hash, 150, vote) {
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
	load := pm.bftDispatch.pending["peer"]
	pm.bftDispatch.mu.Unlock()
	if load.msgs != count {
		t.Fatalf("peer has %d jobs pending, want all %d replayed votes", load.msgs, count)
	}
}

// TestHandlerStopWaitsForBFTJobs checks that Stop returns only after a BFT job
// still running has finished, since the caller then closes the chain and the
// engine the job uses.
func TestHandlerStopWaitsForBFTJobs(t *testing.T) {
	pm, _ := newTestHandlerMust(t, downloader.FullSync, 0, nil, nil)

	running, release := make(chan struct{}), make(chan struct{})
	pm.bftDispatch.submit("peer", 0, func() error { close(running); <-release; return nil })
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
