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

package core

import (
	"context"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/event"
)

// headerReadCountingDB counts the reads of header bodies (headerPrefix + num +
// hash keys), the reads rawdb.FindCommonAncestor does while walking back.
type headerReadCountingDB struct {
	ethdb.Database
	headerReads atomic.Int64
}

func (db *headerReadCountingDB) Get(key []byte) ([]byte, error) {
	if len(key) == 1+8+common.HashLength && key[0] == 'h' {
		db.headerReads.Add(1)
	}
	return db.Database.Get(key)
}

// testIndexerChain implements ChainIndexerChain on top of an event feed.
type testIndexerChain struct {
	head *types.Header
	feed event.Feed
}

func (c *testIndexerChain) CurrentHeader() *types.Header { return c.head }

func (c *testIndexerChain) SubscribeChainEvent(ch chan<- ChainEvent) event.Subscription {
	return c.feed.Subscribe(ch)
}

func (c *testIndexerChain) sendHead(header *types.Header) {
	c.feed.Send(ChainEvent{Block: types.NewBlockWithHeader(header), Hash: header.Hash()})
}

// eventLoopTestBackend reports every Reset call. If block is set, Reset waits
// until the indexer is closed, so no section is ever processed.
type eventLoopTestBackend struct {
	resets chan uint64
	block  bool
}

func newEventLoopTestBackend(block bool) *eventLoopTestBackend {
	return &eventLoopTestBackend{resets: make(chan uint64, 1024), block: block}
}

func (b *eventLoopTestBackend) Reset(ctx context.Context, section uint64, prevHead common.Hash) error {
	b.resets <- section
	if b.block {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

func (b *eventLoopTestBackend) Process(ctx context.Context, header *types.Header) error { return nil }

func (b *eventLoopTestBackend) Commit() error { return nil }

// writeTestChain writes canonical headers from..to on top of the canonical
// header at from-1. The tag sets the Extra field, so that two forks get
// different hashes.
func writeTestChain(db ethdb.Database, from, to uint64, tag byte) []*types.Header {
	var headers []*types.Header
	for number := from; number <= to; number++ {
		header := &types.Header{Number: new(big.Int).SetUint64(number), Extra: []byte{tag}}
		if number > 0 {
			header.ParentHash = rawdb.ReadCanonicalHash(db, number-1)
		}
		rawdb.WriteHeader(db, header)
		rawdb.WriteCanonicalHash(db, header.Hash(), number)
		headers = append(headers, header)
	}
	return headers
}

// TestChainIndexerEventLoopSkipsAncestorLookup drives the event loop like a
// node that just finished fast sync: the indexer starts at genesis, and the
// first ChainEvent is a block far above it whose parent is not genesis.
// Genesis is still canonical, so the event loop must not walk the headers back
// to genesis (rawdb.FindCommonAncestor), and must move its head forward.
func TestChainIndexerEventLoopSkipsAncestorLookup(t *testing.T) {
	memdb := rawdb.NewMemoryDatabase()
	defer memdb.Close()
	db := &headerReadCountingDB{Database: memdb}

	// Headers 0..100 are in the database, as fast sync writes them without
	// sending a ChainEvent for each block.
	headers := writeTestChain(db, 0, 100, 0)
	chain := &testIndexerChain{head: headers[0]}

	backend := newEventLoopTestBackend(true)
	indexer := NewChainIndexer(db, rawdb.NewTable(memdb, "i"), backend, 4, 0, 0, "test")
	defer indexer.Close()
	indexer.Start(chain)

	db.headerReads.Store(0)
	chain.sendHead(headers[100])

	// The head moved forward once the update loop starts to process section 0.
	// The event loop calls newHead after any ancestor lookup, so all such
	// lookups are done by then.
	select {
	case section := <-backend.resets:
		if section != 0 {
			t.Fatalf("first processed section: have %d, want 0", section)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("chain indexer did not advance its head after the ChainEvent")
	}
	if reads := db.headerReads.Load(); reads != 0 {
		t.Fatalf("event loop read %d headers, want 0 (common ancestor lookup not skipped)", reads)
	}
}

// TestChainIndexerEventLoopReorg drives a real reorg through the event loop:
// after the head it was told about is replaced by a fork, the previous head is
// no longer canonical, so the event loop must find the common ancestor and
// roll back the sections (and child sections) that hold forked blocks.
func TestChainIndexerEventLoopReorg(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()

	headers := writeTestChain(db, 0, 15, 0)
	chain := &testIndexerChain{head: headers[15]}

	parent := NewChainIndexer(db, rawdb.NewTable(db, "p"), newEventLoopTestBackend(false), 4, 0, 0, "parent")
	child := NewChainIndexer(db, rawdb.NewTable(db, "c"), newEventLoopTestBackend(false), 8, 0, 0, "child")
	parent.AddChildIndexer(child)
	defer parent.Close() // parent indexer shuts down children
	parent.Start(chain)

	// waitSections waits until the stored section heads of an indexer are the
	// given ones. It reads the fields directly: Sections() would hide a missing
	// rollback, because it calls verifyLastHead itself.
	waitSections := func(name string, c *ChainIndexer, want []common.Hash) {
		t.Helper()
		var (
			stored uint64
			heads  []common.Hash
		)
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(indexerPollInterval) {
			c.lock.Lock()
			stored = c.storedSections
			heads = heads[:0]
			for i := uint64(0); i < stored; i++ {
				heads = append(heads, c.SectionHead(i))
			}
			c.lock.Unlock()

			if len(heads) == len(want) {
				match := true
				for i := range want {
					if heads[i] != want[i] {
						match = false
						break
					}
				}
				if match {
					return
				}
			}
		}
		t.Fatalf("%s indexer sections: have %d %x, want %d %x", name, stored, heads, len(want), want)
	}
	waitSections("parent", parent, []common.Hash{headers[3].Hash(), headers[7].Hash(), headers[11].Hash(), headers[15].Hash()})
	waitSections("child", child, []common.Hash{headers[7].Hash(), headers[15].Hash()})

	// Replace blocks 10..15 with a fork and extend it to 16. The previous head
	// (old block 15) is no longer canonical.
	fork := writeTestChain(db, 10, 16, 1)
	chain.sendHead(fork[len(fork)-1])

	// The common ancestor is block 9: parent sections 2 and 3 and child section 1
	// must be rolled back and rebuilt from the fork.
	waitSections("parent", parent, []common.Hash{headers[3].Hash(), headers[7].Hash(), fork[1].Hash(), fork[5].Hash()})
	waitSections("child", child, []common.Hash{headers[7].Hash(), fork[5].Hash()})
}
