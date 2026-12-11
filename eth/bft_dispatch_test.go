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
		if !d.submit("flood", noop) {
			t.Fatalf("message %d refused below the peer limit", i)
		}
	}
	if d.submit("flood", noop) {
		t.Fatal("message over the peer limit accepted")
	}
	if !d.submit("honest", noop) {
		t.Fatal("another peer refused while one peer is at its limit")
	}
}

// TestBFTDispatcherBoundsQueue checks that the queue as a whole is bounded,
// whichever peers the messages come from.
func TestBFTDispatcherBoundsQueue(t *testing.T) {
	const capacity = 8
	d := newBFTDispatcher(capacity, func(string) {})
	for i := 0; i < capacity; i++ {
		if !d.submit(fmt.Sprint("peer", i), noop) {
			t.Fatalf("message %d refused below capacity", i)
		}
	}
	if d.submit("one-more", noop) {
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
		if d.submit(fmt.Sprint("peer", i%8), func() error {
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
	d.submit("gate", func() error { <-gate; return nil })
	d.start(1, quit)

	bad := fmt.Errorf("[Vote] verify: %w", utils.ErrUnrecoverableSignature)
	d.submit("attacker", record("bad", bad))
	d.submit("attacker", record("relayed-after-bad", nil))
	d.submit("attacker", record("bad-again", bad))
	d.submit("honest", record("honest", nil))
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
	d.submit("attacker", record("after-reconnect", bad))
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
		d.submit("peer", func() error { return err })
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
	pm.bftDispatch.pending["peer"] = maxPendingBFTMsgsPerPeer
	pm.bftDispatch.mu.Unlock()

	pm.handleVote("peer", vote, hash)
	if pm.knownVotes.Contains(hash) {
		t.Fatal("a dropped vote must not stay known")
	}

	pm.handleVote("other", vote, hash)
	if !pm.knownVotes.Contains(hash) {
		t.Fatal("the same vote from another peer must be accepted")
	}
}
