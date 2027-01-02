// Copyright 2024 The go-ethereum Authors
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

package discover

import (
	"net"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common/mclock"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
	"github.com/XinFinOrg/XDPoSChain/p2p/enr"
)

// This test checks that revalidation can handle a node disappearing while
// a request is active.
func TestRevalidation_nodeRemoved(t *testing.T) {
	var (
		clock     mclock.Simulated
		transport = newPingRecorder()
		tab, db   = newInactiveTestTable(transport, Config{Clock: &clock})
		tr        = &tab.revalidation
	)
	defer db.Close()

	// Add a node to the table.
	node := nodeAtDistance(tab.self().ID(), 255, net.IP{77, 88, 99, 1})
	tab.handleAddNode(addNodeOp{node: node})

	// Start a revalidation request. Schedule once to get the next start time,
	// then advance the clock to that point and schedule again to start.
	next := tr.run(tab, clock.Now())
	clock.Run(time.Duration(next + 1))
	tr.run(tab, clock.Now())
	if len(tr.activeReq) != 1 {
		t.Fatal("revalidation request did not start:", tr.activeReq)
	}

	// Delete the node.
	tab.deleteInBucket(tab.bucket(node.ID()), node.ID())

	// Now finish the revalidation request.
	var resp revalidationResponse
	select {
	case resp = <-tab.revalResponseCh:
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for revalidation")
	}
	tr.handleResponse(tab, resp)

	// Ensure the node was not re-added to the table.
	if tab.getNode(node.ID()) != nil {
		t.Fatal("node was re-added to Table")
	}
	if tr.fast.contains(node.ID()) || tr.slow.contains(node.ID()) {
		t.Fatal("removed node contained in revalidation list")
	}
}

// This test checks that nodes with an updated endpoint remain in the fast revalidation list.
func TestRevalidation_endpointUpdate(t *testing.T) {
	var (
		clock     mclock.Simulated
		transport = newPingRecorder()
		tab, db   = newInactiveTestTable(transport, Config{Clock: &clock})
		tr        = &tab.revalidation
	)
	defer db.Close()

	// Add node to table.
	node := nodeAtDistance(tab.self().ID(), 255, net.IP{77, 88, 99, 1})
	tab.handleAddNode(addNodeOp{node: node})

	// Update the record in transport, including endpoint update.
	record := node.Record()
	record.Set(enr.IP{100, 100, 100, 100})
	record.Set(enr.UDP(9999))
	nodev2 := enode.SignNull(record, node.ID())
	transport.updateRecord(nodev2)

	// Start a revalidation request. Schedule once to get the next start time,
	// then advance the clock to that point and schedule again to start.
	next := tr.run(tab, clock.Now())
	clock.Run(time.Duration(next + 1))
	tr.run(tab, clock.Now())
	if len(tr.activeReq) != 1 {
		t.Fatal("revalidation request did not start:", tr.activeReq)
	}

	// Now finish the revalidation request.
	var resp revalidationResponse
	select {
	case resp = <-tab.revalResponseCh:
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for revalidation")
	}
	tr.handleResponse(tab, resp)

	if !tr.fast.contains(node.ID()) {
		t.Fatal("node not contained in fast revalidation list")
	}
	if node.isValidatedLive {
		t.Fatal("node is marked live after endpoint change")
	}
}

// This test checks that results from a request to an old endpoint are ignored
// after the node's endpoint has changed.
func TestRevalidation_staleEndpointResponse(t *testing.T) {
	var (
		clock     mclock.Simulated
		transport = newPingRecorder()
		tab, db   = newInactiveTestTable(transport, Config{Clock: &clock})
		tr        = &tab.revalidation
	)
	defer db.Close()

	node := nodeAtDistance(tab.self().ID(), 255, net.IP{77, 88, 99, 1})
	tab.handleAddNode(addNodeOp{node: node})
	node.livenessChecks = 1
	checked := node.Node

	// Change the endpoint while the request to the old endpoint is still active.
	record := node.Record()
	record.Set(enr.IP{100, 100, 100, 100})
	record.Set(enr.UDP(9999))
	nodev2 := enode.SignNull(record, node.ID())
	tab.mutex.Lock()
	tab.bumpInBucket(tab.bucket(node.ID()), nodev2, true)
	tab.mutex.Unlock()
	if n := tab.getNode(node.ID()); n == nil || n.IPAddr() != nodev2.IPAddr() || n.UDP() != nodev2.UDP() {
		t.Fatalf("endpoint not updated: have %v, want %v", n, nodev2)
	}

	// A successful response for the old endpoint must not mark the new endpoint live.
	tr.handleResponse(tab, revalidationResponse{n: node, node: checked, didRespond: true})
	if node.isValidatedLive {
		t.Fatal("node is marked live after stale endpoint response")
	}
	if !tr.fast.contains(node.ID()) || tr.slow.contains(node.ID()) {
		t.Fatal("node moved to unexpected revalidation list after stale endpoint response")
	}

	// A failed response for the old endpoint must not penalize or delete the node.
	node.livenessChecks = 1
	tr.handleResponse(tab, revalidationResponse{n: node, node: checked, didRespond: false})
	if tab.getNode(node.ID()) == nil {
		t.Fatal("node was deleted after stale endpoint response")
	}
	if node.livenessChecks != 1 {
		t.Fatalf("node liveness checks changed after stale endpoint response: %d", node.livenessChecks)
	}
}

// This test checks that a record update that keeps the endpoint while a
// revalidation request is in flight does not discard the response.
func TestRevalidation_sameEndpointRecordUpdate(t *testing.T) {
	var (
		clock     mclock.Simulated
		transport = newPingRecorder()
		tab, db   = newInactiveTestTable(transport, Config{Clock: &clock})
		tr        = &tab.revalidation
	)
	defer db.Close()

	node := nodeAtDistance(tab.self().ID(), 255, net.IP{77, 88, 99, 1})
	tab.handleAddNode(addNodeOp{node: node})
	node.livenessChecks = 1
	resp := revalidationResponse{n: node, node: node.Node, endpointGen: node.endpointGen, didRespond: true}

	// Replace the record with a new pointer that keeps the same endpoint.
	record := node.Record()
	record.Set(enr.WithEntry("metadata", "updated"))
	nodev2 := enode.SignNull(record, node.ID())
	tab.mutex.Lock()
	tab.bumpInBucket(tab.bucket(node.ID()), nodev2, true)
	tab.mutex.Unlock()
	if node.Node == resp.node || node.IPAddr() != nodev2.IPAddr() || node.UDP() != nodev2.UDP() {
		t.Fatalf("record update did not replace the node with the same endpoint: %v", node.Node)
	}

	tr.handleResponse(tab, resp)
	if !node.isValidatedLive || node.livenessChecks != 2 {
		t.Fatalf("same-endpoint update discarded the revalidation result: live %t checks %d", node.isValidatedLive, node.livenessChecks)
	}
	if !tr.slow.contains(node.ID()) {
		t.Fatal("node not moved to slow revalidation list")
	}
}
