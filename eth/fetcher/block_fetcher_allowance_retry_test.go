// Copyright 2026 The XDPoSChain Authors
// This file is part of the XDPoSChain library.
//
// The XDPoSChain library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The XDPoSChain library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the XDPoSChain library. If not, see <http://www.gnu.org/licenses/>.

package fetcher

import (
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	eth "github.com/XinFinOrg/XDPoSChain/eth/protocols/eth"
	"github.com/XinFinOrg/XDPoSChain/trie"
)

// TestAllowanceRefusalRetriesAnnouncement checks that a fetched block refused by
// the peer's delivery allowance is announced again instead of being forgotten,
// and imports once the allowance has been released.
func TestAllowanceRefusalRetriesAnnouncement(t *testing.T) {
	tests := []struct {
		name       string
		body       *types.Body
		wantBodies bool
	}{
		{name: "header-only"},
		{
			name: "body",
			body: &types.Body{Transactions: []*types.Transaction{
				types.NewTransaction(0, common.Address{0x01}, big.NewInt(0), 21000, big.NewInt(1), nil),
			}},
			wantBodies: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testAllowanceRefusalRetriesAnnouncement(t, tt.body, tt.wantBodies)
		})
	}
}

// testAllowanceRefusalRetriesAnnouncement checks that a fetched block refused by
// the peer's delivery allowance is announced again instead of being forgotten,
// and imports once the allowance has been released. A non-empty body forces the
// body-filter completion path.
func testAllowanceRefusalRetriesAnnouncement(t *testing.T, body *types.Body, wantBodies bool) {
	tester, head := newFutureTestTester(t)

	block := types.NewBlock(&types.Header{
		ParentHash: head.Hash(),
		Number:     new(big.Int).SetUint64(head.NumberU64() + 1),
		Time:       uint64(time.Now().Unix()),
		Difficulty: big.NewInt(1),
	}, body, nil, trie.NewStackTrie(nil))

	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	var blocked atomic.Int32

	tester.fetcher.verifyHeader = func(header *types.Header) error {
		if header.Time > uint64(time.Now().Unix()) {
			blocked.Add(1)
			<-release
			return consensus.ErrFutureBlock
		}
		return nil
	}
	future := uint64(time.Now().Add(365 * 24 * time.Hour).Unix())
	for i := 0; i < blockLimit; i++ {
		if err := tester.fetcher.Enqueue("valid", newFutureTestBlock(head, future+uint64(i))); err != nil {
			t.Fatalf("enqueue future block: %v", err)
		}
	}
	deadline := time.Now().Add(fetchWait)
	for blocked.Load() < blockLimit && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n := blocked.Load(); n != blockLimit {
		t.Fatalf("only %d of %d future blocks reached verification", n, blockLimit)
	}

	imported := make(chan *types.Block, 1)
	budget := tester.watchImports(imported)

	var headerFetches, bodyFetches atomic.Int32
	headers := map[common.Hash]*types.Block{block.Hash(): block}
	fetchHeader := tester.makeHeaderFetcher("valid", headers, 0)
	headerFetcher := func(hash common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		headerFetches.Add(1)
		return fetchHeader(hash, sink)
	}
	fetchBodies := tester.makeBodyFetcher("valid", headers, 0)
	bodyFetcher := func(hashes []common.Hash, sink chan *eth.Response) (*eth.Request, error) {
		bodyFetches.Add(1)
		return fetchBodies(hashes, sink)
	}

	if err := tester.fetcher.Notify("valid", block.Hash(), block.NumberU64(), time.Now().Add(-arriveTimeout), headerFetcher, bodyFetcher); err != nil {
		t.Fatalf("notify failed: %v", err)
	}
	waitDrop(t, budget, dropReasonAllowance, "valid")

	unblock()
	budget.waitImport(t, imported, "refused announcement")

	if tester.getBlock(block.Hash()) == nil {
		t.Fatal("refused block was reported as imported but is not in the chain")
	}
	if n := headerFetches.Load(); n < 2 {
		t.Fatalf("refused block header was fetched %d times, want at least 2", n)
	}
	if wantBodies {
		if n := bodyFetches.Load(); n < 2 {
			t.Fatalf("refused block body was fetched %d times, want at least 2", n)
		}
	} else if n := bodyFetches.Load(); n != 0 {
		t.Fatalf("header-only block requested %d bodies, want 0", n)
	}
}

func allowanceRetryTestBlock() *types.Block {
	return types.NewBlockWithHeader(&types.Header{
		ParentHash: genesis.Hash(),
		Number:     common.Big1,
		Time:       uint64(time.Now().Unix()),
		Difficulty: big.NewInt(1),
	})
}

func allowanceRetryTestAnnounce(hash common.Hash, origin string) *blockAnnounce {
	return &blockAnnounce{
		hash:   hash,
		number: 1,
		origin: origin,
		time:   time.Now().Add(-fetchTimeout),
		fetchHeader: func(common.Hash, chan *eth.Response) (*eth.Request, error) {
			return nil, nil
		},
		fetchBodies: func([]common.Hash, chan *eth.Response) (*eth.Request, error) {
			return nil, nil
		},
	}
}

// TestRetryAnnounce checks retry re-arm, guards, and attempt matching for both
// fetched deliveries and propagated broadcasts.
func TestRetryAnnounce(t *testing.T) {
	hash := common.HexToHash("0x01")

	t.Run("rearms matching completing delivery", func(t *testing.T) {
		f := newIdleTester().fetcher
		announce := allowanceRetryTestAnnounce(hash, "peer")
		f.completing[hash] = announce
		f.retryAnnounce("peer", hash, announce)

		if f.completing[hash] != nil {
			t.Fatal("completing entry kept after retry")
		}
		if got := f.announced[hash]; len(got) != 1 || got[0] != announce {
			t.Fatalf("retried announce is %v, want completing entry", got)
		}
		if announce.retries != 1 || f.announces["peer"] != 1 {
			t.Fatalf("retry state is %d/%d, want 1/1", announce.retries, f.announces["peer"])
		}
		if time.Since(announce.time) > time.Second {
			t.Fatalf("announce time was not refreshed: %v", announce.time)
		}
	})

	t.Run("guard cases", func(t *testing.T) {
		tests := []struct {
			name       string
			attempt    bool
			completing bool
			announces  int
			retries    int
		}{
			{"broadcast has no attempt", false, true, 1, 0},
			{"attempt mismatch", true, true, 1, 0},
			{"peer at announce limit", true, true, hashLimit, 0},
			{"retry cap", true, true, 0, maxAnnounceRetries},
			{"completing gone", true, false, 1, 0},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				f := newIdleTester().fetcher
				announce := allowanceRetryTestAnnounce(hash, "peer")
				announce.retries = tt.retries
				var attempt *blockAnnounce
				switch tt.name {
				case "broadcast has no attempt":
					f.completing[hash] = announce
				case "attempt mismatch":
					f.completing[hash] = allowanceRetryTestAnnounce(hash, "peer")
					attempt = announce
				default:
					if tt.completing {
						f.completing[hash] = announce
					}
					attempt = announce
				}
				f.announces["peer"] = tt.announces
				f.retryAnnounce("peer", hash, attempt)

				if tt.name == "broadcast has no attempt" || tt.name == "attempt mismatch" {
					if f.completing[hash] == nil {
						t.Fatal("unrelated completing delivery was removed")
					}
				} else if f.completing[hash] != nil {
					t.Fatal("completing entry kept after terminal refusal")
				}
				if len(f.announced[hash]) != 0 {
					t.Fatal("refused delivery was scheduled despite guard")
				}
				if f.announces["peer"] != tt.announces {
					t.Fatalf("peer announce count changed from %d to %d", tt.announces, f.announces["peer"])
				}
				if announce.retries != tt.retries {
					t.Fatalf("retry count changed from %d to %d", tt.retries, announce.retries)
				}
			})
		}
	})

	t.Run("refused broadcast drops abandoned header fetch", func(t *testing.T) {
		f := newIdleTester().fetcher
		block := allowanceRetryTestBlock()
		hash := block.Hash()
		announce := allowanceRetryTestAnnounce(hash, "peer")
		f.fetching[hash] = announce
		f.queues["peer"] = blockLimit
		f.enqueue("peer", block, nil)

		if f.fetching[hash] != nil {
			t.Fatal("refused broadcast kept abandoned header fetch")
		}
		if len(f.announced[hash]) != 0 || announce.retries != 0 {
			t.Fatal("refused broadcast spent a retrieval retry")
		}
	})

	t.Run("refused broadcast leaves outstanding body request", func(t *testing.T) {
		f := newIdleTester().fetcher
		block := allowanceRetryTestBlock()
		hash := block.Hash()
		announce := allowanceRetryTestAnnounce(hash, "peer")
		f.completing[hash] = announce
		f.queues["peer"] = blockLimit
		f.enqueue("peer", block, nil)

		if f.completing[hash] != announce {
			t.Fatal("refused broadcast removed outstanding completing request")
		}
		if len(f.announced[hash]) != 0 || announce.retries != 0 {
			t.Fatal("refused broadcast spent a retrieval retry")
		}
	})

	t.Run("cap bounds repeated refusals", func(t *testing.T) {
		f := newIdleTester().fetcher
		announce := allowanceRetryTestAnnounce(hash, "peer")
		for i := 0; i < maxAnnounceRetries; i++ {
			f.completing[hash] = announce
			f.retryAnnounce("peer", hash, announce)
			if got := f.announced[hash]; len(got) != 1 || got[0] != announce {
				t.Fatalf("attempt %d was not rearmed: %v", i, got)
			}
			f.forgetHash(hash)
		}
		f.completing[hash] = announce
		f.retryAnnounce("peer", hash, announce)
		if f.completing[hash] != nil || len(f.announced[hash]) != 0 {
			t.Fatal("retry cap did not stop rescheduling")
		}
		if announce.retries != maxAnnounceRetries {
			t.Fatalf("retry count is %d, want %d", announce.retries, maxAnnounceRetries)
		}
	})
}
