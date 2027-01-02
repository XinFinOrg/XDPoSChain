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

// Package discover implements the Node Discovery Protocol.
//
// The Node Discovery protocol provides a way to find RLPx nodes that
// can be connected to. It uses a Kademlia-like protocol to maintain a
// distributed database of the IDs and endpoints of all listening
// nodes.
package discover

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/mclock"
	"github.com/XinFinOrg/XDPoSChain/event"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/metrics"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
	"github.com/XinFinOrg/XDPoSChain/p2p/netutil"
)

const (
	alpha           = 3  // Kademlia concurrency factor
	bucketSize      = 16 // Kademlia bucket size
	maxReplacements = 10 // Size of per-bucket replacement list

	// We keep buckets for the upper 1/15 of distances because
	// it's very unlikely we'll ever encounter a node that's closer.
	hashBits          = len(common.Hash{}) * 8
	nBuckets          = hashBits / 15       // Number of buckets
	bucketMinDistance = hashBits - nBuckets // Log distance of closest bucket

	// IP address limits.
	bucketIPLimit, bucketSubnet = 2, 24 // at most 2 addresses from the same /24
	tableIPLimit, tableSubnet   = 10, 24

	seedCount  = 30
	seedMaxAge = 5 * 24 * time.Hour
)

// Table is the 'node table', a Kademlia-like index of neighbor nodes. The table keeps
// itself up-to-date by verifying the liveness of neighbors and requesting their node
// records when announcements of a new record version are received.
type Table struct {
	mutex        sync.Mutex        // protects buckets, bucket content, nursery, rand
	buckets      [nBuckets]*bucket // index of known nodes by distance
	nursery      []*enode.Node     // bootstrap nodes
	rand         reseedingRandom   // source of randomness, periodically reseeded
	ips          netutil.DistinctNetSet
	revalidation tableRevalidation

	db        *enode.DB // database of known nodes
	net       transport
	cfg       Config
	log       log.Logger
	dnsLookup func(ctx context.Context, network, name string) ([]netip.Addr, error)
	dnsFailed map[string]bool // hostnames whose bootnode lookup already logged a failure
	genSeq    uint64          // last allocated endpoint generation
	ctx       context.Context
	cancel    context.CancelFunc

	// loop channels
	refreshReq      chan chan struct{}
	revalResponseCh chan revalidationResponse
	addNodeCh       chan addNodeOp
	addNodeHandled  chan bool
	trackRequestCh  chan trackRequestOp
	initDone        chan struct{}
	closeReq        chan struct{}
	closed          chan struct{}

	nodeFeed        event.FeedOf[*enode.Node]
	nodeAddedHook   func(*bucket, *node) // for testing
	nodeRemovedHook func(*bucket, *node)
}

// transport is implemented by the UDP transports.
type transport interface {
	Self() *enode.Node
	RequestENR(*enode.Node) (*enode.Node, error)
	lookupRandom() []*enode.Node
	lookupSelf() []*enode.Node
	ping(*enode.Node) (seq uint64, err error)
}

// bucket contains nodes, ordered by their last activity. the entry
// that was most recently active is the first element in entries.
type bucket struct {
	entries      []*node // live entries, sorted by time of last contact
	replacements []*node // recently seen nodes to be used if revalidation fails
	ips          netutil.DistinctNetSet
	index        int
}

type addNodeOp struct {
	node      *node
	isInbound bool
}

type trackRequestOp struct {
	node       *node
	foundNodes []*node
	success    bool
}

func newTable(t transport, db *enode.DB, cfg Config) (*Table, error) {
	cfg = cfg.withDefaults()
	tab := &Table{
		net:             t,
		db:              db,
		cfg:             cfg,
		log:             cfg.Log,
		dnsLookup:       net.DefaultResolver.LookupNetIP,
		dnsFailed:       make(map[string]bool),
		refreshReq:      make(chan chan struct{}),
		revalResponseCh: make(chan revalidationResponse),
		addNodeCh:       make(chan addNodeOp),
		addNodeHandled:  make(chan bool),
		trackRequestCh:  make(chan trackRequestOp),
		initDone:        make(chan struct{}),
		closeReq:        make(chan struct{}),
		closed:          make(chan struct{}),
		ips:             netutil.DistinctNetSet{Subnet: tableSubnet, Limit: tableIPLimit},
	}
	tab.ctx, tab.cancel = context.WithCancel(context.Background())
	for i := range tab.buckets {
		tab.buckets[i] = &bucket{
			index: i,
			ips:   netutil.DistinctNetSet{Subnet: bucketSubnet, Limit: bucketIPLimit},
		}
	}
	tab.rand.seed()
	tab.revalidation.init(&cfg)

	// initial table content
	if err := tab.setFallbackNodes(cfg.Bootnodes); err != nil {
		tab.cancel()
		return nil, err
	}
	tab.loadSeedNodes(false)

	return tab, nil
}

// Nodes returns all nodes contained in the table.
func (tab *Table) Nodes() [][]BucketNode {
	tab.mutex.Lock()
	defer tab.mutex.Unlock()

	nodes := make([][]BucketNode, len(tab.buckets))
	for i, b := range &tab.buckets {
		nodes[i] = make([]BucketNode, len(b.entries))
		for j, n := range b.entries {
			nodes[i][j] = BucketNode{
				Node:          n.Node,
				Checks:        int(n.livenessChecks),
				Live:          n.isValidatedLive,
				AddedToTable:  n.addedToTable,
				AddedToBucket: n.addedToBucket,
			}
		}
	}
	return nodes
}

func (tab *Table) self() *enode.Node {
	return tab.net.Self()
}

// getNode returns the node with the given ID or nil if it isn't in the table.
func (tab *Table) getNode(id enode.ID) *enode.Node {
	tab.mutex.Lock()
	defer tab.mutex.Unlock()

	b := tab.bucket(id)
	for _, e := range b.entries {
		if e.ID() == id {
			return unwrapNode(e)
		}
	}
	return nil
}

// close terminates the network listener and flushes the node database.
func (tab *Table) close() {
	tab.cancel() // stop bootnode DNS lookups started by a refresh
	close(tab.closeReq)
	<-tab.closed
}

// setFallbackNodes sets the initial points of contact. These nodes
// are used to connect to the network if the table is empty and there
// are no known nodes in the database.
func (tab *Table) setFallbackNodes(nodes []*enode.Node) error {
	nursery := make([]*enode.Node, 0, len(nodes))
	for _, n := range nodes {
		if n.Hostname() != "" && !n.IPAddr().IsValid() {
			// Hostname bootnodes are resolved when the table refreshes, so
			// startup does not depend on DNS availability.
			if err := validateHostnameBootnode(n); err != nil {
				return fmt.Errorf("bad bootstrap node %q: %v", n, err)
			}
			nursery = append(nursery, n)
			continue
		}
		if err := n.ValidateComplete(); err != nil {
			return fmt.Errorf("bad bootstrap node %q: %v", n, err)
		}
		if tab.cfg.NetRestrict != nil && !tab.cfg.NetRestrict.Contains(n.IP()) {
			tab.log.Error("Bootstrap node filtered by netrestrict", "id", n.ID(), "ip", n.IP())
			continue
		}
		nursery = append(nursery, n)
	}
	tab.nursery = nursery
	return nil
}

func validateHostnameBootnode(n *enode.Node) error {
	if n.UDP() == 0 {
		return errors.New("missing UDP port")
	}
	var key enode.Secp256k1
	return n.Load(&key)
}

// logBootnodeDNSFailure logs a bootnode DNS failure at Warn the first time a
// hostname fails and at Debug on later refreshes, until it resolves again.
func (tab *Table) logBootnodeDNSFailure(n *enode.Node, msg string, attrs ...any) {
	level := log.LevelWarn
	if tab.dnsFailed[n.Hostname()] {
		level = log.LevelDebug
	}
	tab.dnsFailed[n.Hostname()] = true
	tab.log.Log(level, msg, append([]any{"id", n.ID(), "name", n.Hostname()}, attrs...)...)
}

// resolveBootnodeHostnames resolves hostname bootnodes concurrently under one
// shared context, so a slow lookup cannot prevent later hostnames from making
// progress. Results are applied in configuration order.
func (tab *Table) resolveBootnodeHostnames(ctx context.Context, nodes []*enode.Node) []*enode.Node {
	lookup := tab.dnsLookup
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	type lookupResult struct {
		ips []netip.Addr
		err error
	}
	results := make([]lookupResult, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i].ips, results[i].err = lookup(ctx, "ip", n.Hostname())
		}()
	}
	wg.Wait()
	var resolved []*enode.Node
	for i, n := range nodes {
		if node := tab.selectBootnodeAddress(n, results[i].ips, results[i].err); node != nil {
			resolved = append(resolved, node)
		}
	}
	return resolved
}

// selectBootnodeAddress picks the first usable IPv4/IPv6 answer for a hostname
// bootnode and returns a resolved routing copy whose preferred endpoint follows
// resolver order.
func (tab *Table) selectBootnodeAddress(n *enode.Node, ips []netip.Addr, err error) *enode.Node {
	if err != nil {
		tab.logBootnodeDNSFailure(n, "Bootstrap node DNS lookup failed", "err", err)
		return nil
	}
	var ip4, ip6, preferred netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" {
			continue
		}
		if tab.cfg.NetRestrict != nil && !tab.cfg.NetRestrict.Contains(net.IP(ip.AsSlice())) {
			continue
		}
		if !preferred.IsValid() {
			preferred = ip
		}
		if ip.Is4() && !ip4.IsValid() {
			ip4 = ip
		}
		if ip.Is6() && !ip6.IsValid() {
			ip6 = ip
		}
	}
	if !ip4.IsValid() && !ip6.IsValid() {
		tab.logBootnodeDNSFailure(n, "Bootstrap node DNS lookup returned no usable address")
		return nil
	}
	resolved, err := n.WithIPs(ip4, ip6)
	if err != nil {
		tab.logBootnodeDNSFailure(n, "Bootstrap node DNS result is invalid", "err", err)
		return nil
	}
	candidates := []netip.Addr{preferred}
	if preferred.Is4() {
		if ip6.IsValid() {
			candidates = append(candidates, ip6)
		}
	} else if ip4.IsValid() {
		candidates = append(candidates, ip4)
	}
	var validateErr error
	for _, ip := range candidates {
		candidate := resolved.WithPreferredIP(ip)
		if validateErr = candidate.ValidateComplete(); validateErr == nil {
			resolved = candidate
			break
		}
	}
	if validateErr != nil {
		tab.logBootnodeDNSFailure(n, "Bootstrap node DNS result is invalid", "err", validateErr)
		return nil
	}
	delete(tab.dnsFailed, n.Hostname())
	tab.log.Debug("Resolved bootstrap node hostname", "id", n.ID(), "name", n.Hostname(), "ip", resolved.IP())
	return resolved
}

// isInitDone returns whether the table's initial seeding procedure has completed.
func (tab *Table) isInitDone() bool {
	select {
	case <-tab.initDone:
		return true
	default:
		return false
	}
}

func (tab *Table) refresh() <-chan struct{} {
	done := make(chan struct{})
	select {
	case tab.refreshReq <- done:
	case <-tab.closeReq:
		close(done)
	}
	return done
}

// findnodeByID returns the n nodes in the table that are closest to the given id.
// This is used by the FINDNODE/v4 handler.
//
// The preferLive parameter says whether the caller wants liveness-checked results. If
// preferLive is true and the table contains any verified nodes, the result will not
// contain unverified nodes. However, if there are no verified nodes at all, the result
// will contain unverified nodes.
func (tab *Table) findnodeByID(target enode.ID, nresults int, preferLive bool) *nodesByDistance {
	tab.mutex.Lock()
	defer tab.mutex.Unlock()

	// Scan all buckets. There might be a better way to do this, but there aren't that many
	// buckets, so this solution should be fine. The worst-case complexity of this loop
	// is O(tab.len() * nresults).
	nodes := &nodesByDistance{target: target}
	liveNodes := &nodesByDistance{target: target}
	// Return copies of table nodes so callers do not share mutable table
	// state with concurrent updates (e.g. ENR bumps during revalidation).
	for _, b := range &tab.buckets {
		for _, n := range b.entries {
			cp := *n
			cp.fromTable = true
			nodes.push(&cp, nresults)
			if preferLive && n.isValidatedLive {
				liveNodes.push(&cp, nresults)
			}
		}
	}

	if preferLive && len(liveNodes.entries) > 0 {
		return liveNodes
	}
	return nodes
}

// appendLiveNodes adds nodes at the given distance to the result slice.
// This is used by the FINDNODE/v5 handler.
func (tab *Table) appendLiveNodes(dist uint, result []*enode.Node) []*enode.Node {
	if dist > 256 {
		return result
	}
	if dist == 0 {
		return append(result, tab.self())
	}

	tab.mutex.Lock()
	for _, n := range tab.bucketAtDistance(int(dist)).entries {
		if n.isValidatedLive && !isDNSRoutingCopy(n.Node) {
			result = append(result, n.Node)
		}
	}
	tab.mutex.Unlock()

	// Shuffle result to avoid always returning same nodes in FINDNODE/v5.
	tab.rand.Shuffle(len(result), func(i, j int) {
		result[i], result[j] = result[j], result[i]
	})
	return result
}

// isDNSRoutingCopy reports whether n is a hostname-derived copy of a node record.
// Node.WithIPs re-signs such copies with the null scheme, so peers using the
// default v4 scheme cannot verify them, and the node database does not store the
// hostname. These copies must therefore neither be advertised nor persisted.
func isDNSRoutingCopy(n *enode.Node) bool {
	return n.Hostname() != "" && n.Record().IdentityScheme() != "v4"
}

// len returns the number of nodes in the table.
func (tab *Table) len() (n int) {
	tab.mutex.Lock()
	defer tab.mutex.Unlock()

	for _, b := range &tab.buckets {
		n += len(b.entries)
	}
	return n
}

// addFoundNode adds a node which may not be live. If the bucket has space available,
// adding the node succeeds immediately. Otherwise, the node is added to the replacements
// list.
//
// The caller must not hold tab.mutex.
func (tab *Table) addFoundNode(n *node) bool {
	op := addNodeOp{node: n, isInbound: false}
	select {
	case tab.addNodeCh <- op:
		return <-tab.addNodeHandled
	case <-tab.closeReq:
		return false
	}
}

// addInboundNode adds a node from an inbound contact. If the bucket has no space, the
// node is added to the replacements list.
//
// There is an additional safety measure: if the table is still initializing the node is
// not added. This prevents an attack where the table could be filled by just sending ping
// repeatedly.
//
// The caller must not hold tab.mutex.
func (tab *Table) addInboundNode(n *node) bool {
	op := addNodeOp{node: n, isInbound: true}
	select {
	case tab.addNodeCh <- op:
		return <-tab.addNodeHandled
	case <-tab.closeReq:
		return false
	}
}

func (tab *Table) trackRequest(n *node, success bool, foundNodes []*node) {
	op := trackRequestOp{n, foundNodes, success}
	select {
	case tab.trackRequestCh <- op:
	case <-tab.closeReq:
	}
}

// loop is the main loop of Table.
func (tab *Table) loop() {
	var (
		refresh         = time.NewTimer(tab.nextRefreshTime())
		refreshDone     = make(chan struct{})           // where doRefresh reports completion
		waiting         = []chan struct{}{tab.initDone} // holds waiting callers while doRefresh runs
		revalTimer      = mclock.NewAlarm(tab.cfg.Clock)
		reseedRandTimer = time.NewTicker(10 * time.Minute)
	)
	defer refresh.Stop()
	defer revalTimer.Stop()
	defer reseedRandTimer.Stop()

	// Start initial refresh.
	go tab.doRefresh(refreshDone)

loop:
	for {
		nextTime := tab.revalidation.run(tab, tab.cfg.Clock.Now())
		revalTimer.Schedule(nextTime)

		select {
		case <-reseedRandTimer.C:
			tab.rand.seed()

		case <-revalTimer.C():

		case r := <-tab.revalResponseCh:
			tab.revalidation.handleResponse(tab, r)

		case op := <-tab.addNodeCh:
			tab.mutex.Lock()
			ok := tab.handleAddNode(op)
			tab.mutex.Unlock()
			tab.addNodeHandled <- ok
			if ok {
				tab.nodeFeed.Send(op.node.Node)
			}

		case op := <-tab.trackRequestCh:
			tab.handleTrackRequest(op)

		case <-refresh.C:
			if refreshDone == nil {
				refreshDone = make(chan struct{})
				go tab.doRefresh(refreshDone)
			}

		case req := <-tab.refreshReq:
			waiting = append(waiting, req)
			if refreshDone == nil {
				refreshDone = make(chan struct{})
				go tab.doRefresh(refreshDone)
			}

		case <-refreshDone:
			for _, ch := range waiting {
				close(ch)
			}
			waiting, refreshDone = nil, nil
			refresh.Reset(tab.nextRefreshTime())

		case <-tab.closeReq:
			break loop
		}
	}

	if refreshDone != nil {
		<-refreshDone
	}
	for _, ch := range waiting {
		close(ch)
	}
	close(tab.closed)
}

// doRefresh performs a lookup for a random target to keep buckets full. seed nodes are
// inserted if the table is empty (initial bootstrap or discarded faulty peers).
func (tab *Table) doRefresh(done chan struct{}) {
	defer close(done)

	// Load nodes from the database and insert
	// them. This should yield a few previously seen nodes that are
	// (hopefully) still alive.
	tab.refreshSeedNodes()

	// Run self lookup to discover new neighbor nodes.
	tab.net.lookupSelf()

	// The Kademlia paper specifies that the bucket refresh should
	// perform a lookup in the least recently used bucket. We cannot
	// adhere to this because the findnode target is a 512bit value
	// (not hash-sized) and it is not easily possible to generate a
	// sha3 preimage that falls into a chosen bucket.
	// We perform a few lookups with a random target instead.
	for i := 0; i < 3; i++ {
		tab.net.lookupRandom()
	}
}

type seedNode struct {
	node     *node
	fallback *node
}

// loadSeedNodes inserts seed nodes directly. It must only be called before the table
// loop starts: insertion touches the revalidation queues, which the loop reads and
// reschedules without holding tab.mutex.
func (tab *Table) loadSeedNodes(resolveHostnames bool) {
	for _, seed := range tab.seedNodes(resolveHostnames) {
		tab.mutex.Lock()
		added := tab.handleAddSeedNode(seed)
		tab.mutex.Unlock()
		if added != nil {
			tab.nodeFeed.Send(added.Node)
		}
	}
}

// handleAddSeedNode adds a seed node and, when a resolved DNS replacement is
// rejected, retries the database candidate it would replace. The caller must
// hold tab.mutex. It returns the node newly added to a bucket, if any.
func (tab *Table) handleAddSeedNode(seed seedNode) *node {
	if tab.handleAddNode(addNodeOp{node: seed.node, isInbound: false}) {
		return seed.node
	}
	if seed.fallback == nil || tab.hasNodeID(seed.node) {
		return nil
	}
	if tab.handleAddNode(addNodeOp{node: seed.fallback, isInbound: false}) {
		tab.log.Debug("DNS bootnode rejected, using database seed", "id", seed.node.ID(), "ip", seed.fallback.IP())
		return seed.fallback
	}
	return nil
}

// hasNodeID reports whether a node with the given ID is present in the node's bucket.
// The caller must hold tab.mutex.
func (tab *Table) hasNodeID(n *node) bool {
	b := tab.bucket(n.ID())
	match := func(e *node) bool {
		return e.ID() == n.ID()
	}
	return slices.ContainsFunc(b.entries, match) || slices.ContainsFunc(b.replacements, match)
}

// refreshSeedNodes inserts seed nodes while the table loop is running. Insertion is
// routed through the loop so that revalidation queue updates happen on the loop
// goroutine, which also reads and reschedules the queues in tableRevalidation.run.
func (tab *Table) refreshSeedNodes() {
	for _, seed := range tab.seedNodes(true) {
		if tab.addFoundNode(seed.node) {
			continue
		}
		if seed.fallback == nil {
			continue
		}
		tab.mutex.Lock()
		admitted := tab.hasNodeID(seed.node)
		tab.mutex.Unlock()
		if !admitted && tab.addFoundNode(seed.fallback) {
			tab.log.Debug("DNS bootnode rejected, using database seed", "id", seed.node.ID(), "ip", seed.fallback.IP())
		}
	}
}

// seedNodes returns the seed nodes from the node database and the nursery.
func (tab *Table) seedNodes(resolveHostnames bool) []seedNode {
	dbSeeds := wrapNodes(tab.db.QuerySeeds(seedCount, seedMaxAge))
	var seeds []seedNode
	var hostnameNodes []*enode.Node
	for _, n := range tab.nursery {
		if n.Hostname() != "" && !n.IPAddr().IsValid() {
			if resolveHostnames {
				hostnameNodes = append(hostnameNodes, n)
			}
			continue
		}
		seeds = append(seeds, seedNode{node: wrapNode(n)})
	}
	if len(hostnameNodes) > 0 && tab.ctx.Err() == nil {
		// One deadline for all bootnode lookups, so N unresolvable names cannot
		// delay the refresh by the per-lookup timeout each.
		ctx, cancel := context.WithTimeout(tab.ctx, 5*time.Second)
		defer cancel()
		resolvedNodes := tab.resolveBootnodeHostnames(ctx, hostnameNodes)
		if len(resolvedNodes) > 0 {
			resolved := make(map[enode.ID]struct{}, len(resolvedNodes))
			for _, n := range resolvedNodes {
				resolved[n.ID()] = struct{}{}
			}
			fallbacks := make(map[enode.ID]*node, len(resolvedNodes))
			dbSeeds = slices.DeleteFunc(dbSeeds, func(n *node) bool {
				_, ok := resolved[n.ID()]
				if ok {
					fallbacks[n.ID()] = n
				}
				return ok
			})
			for _, n := range resolvedNodes {
				seeds = append(seeds, seedNode{node: wrapNode(n), fallback: fallbacks[n.ID()]})
			}
		}
	}
	result := make([]seedNode, 0, len(dbSeeds)+len(seeds))
	for _, n := range dbSeeds {
		result = append(result, seedNode{node: n})
	}
	result = append(result, seeds...)
	for _, seed := range result {
		if tab.log.Enabled(context.Background(), log.LevelTrace) {
			age := time.Since(tab.db.LastPongReceived(seed.node.ID(), seed.node.IP()))
			tab.log.Trace("Found seed node in database", "id", seed.node.ID(), "addr", seed.node.addr(), "age", age)
		}
	}
	return result
}

func (tab *Table) nextRefreshTime() time.Duration {
	interval := tab.cfg.RefreshInterval
	if interval <= 0 {
		interval = 30 * time.Minute
	}
	half := interval / 2
	if half <= 0 {
		half = 1
	}
	return half + time.Duration(tab.rand.Int63n(int64(half)))
}

// bucket returns the bucket for the given node ID hash.
func (tab *Table) bucket(id enode.ID) *bucket {
	d := enode.LogDist(tab.self().ID(), id)
	return tab.bucketAtDistance(d)
}

func (tab *Table) bucketAtDistance(d int) *bucket {
	if d <= bucketMinDistance {
		return tab.buckets[0]
	}
	return tab.buckets[d-bucketMinDistance-1]
}

func (tab *Table) addIP(b *bucket, ip net.IP) bool {
	if len(ip) == 0 {
		return false // Nodes without IP cannot be added.
	}
	if netutil.IsLAN(ip) {
		return true
	}
	if !tab.ips.Add(ip) {
		tab.log.Debug("IP exceeds table limit", "ip", ip)
		return false
	}
	if !b.ips.Add(ip) {
		tab.log.Debug("IP exceeds bucket limit", "ip", ip)
		tab.ips.Remove(ip)
		return false
	}
	return true
}

func (tab *Table) removeIP(b *bucket, ip net.IP) {
	if netutil.IsLAN(ip) {
		return
	}
	tab.ips.Remove(ip)
	b.ips.Remove(ip)
}

// allocateEndpointGen returns an endpoint generation unique to one node incarnation.
// The caller must hold tab.mutex.
func (tab *Table) allocateEndpointGen() uint64 {
	tab.genSeq++
	return tab.genSeq
}

// handleAddNode adds the node in the request to the table, if there is space.
// The caller must hold tab.mutex.
func (tab *Table) handleAddNode(req addNodeOp) bool {
	if req.node.ID() == tab.self().ID() {
		return false
	}
	// For nodes from inbound contact, there is an additional safety measure: if the table
	// is still initializing the node is not added.
	if req.isInbound && !tab.isInitDone() {
		return false
	}

	b := tab.bucket(req.node.ID())
	n, _ := tab.bumpInBucket(b, req.node.Node, req.isInbound)
	if n != nil {
		// Already in bucket.
		return false
	}
	req.node.endpointGen = tab.allocateEndpointGen()
	if len(b.entries) >= bucketSize {
		// Bucket full, maybe add as replacement.
		tab.addReplacement(b, req.node)
		return false
	}
	if !tab.addIP(b, req.node.IP()) {
		// Can't add: IP limit reached.
		return false
	}

	// Add to bucket.
	b.entries = append(b.entries, req.node)
	b.replacements = deleteNode(b.replacements, req.node)
	tab.nodeAdded(b, req.node)
	return true
}

// addReplacement adds n to the replacement cache of bucket b.
func (tab *Table) addReplacement(b *bucket, n *node) {
	if i := slices.IndexFunc(b.replacements, func(e *node) bool { return e.ID() == n.ID() }); i != -1 {
		old := b.replacements[i]
		if !isDNSRoutingCopy(old.Node) || !isDNSRoutingCopy(n.Node) || old.IPAddr() == n.IPAddr() {
			return
		}
		tab.removeIP(b, old.IP())
		if !tab.addIP(b, n.IP()) {
			tab.addIP(b, old.IP())
			return
		}
		old.Node = n.Node
		old.endpointGen = n.endpointGen
		return
	}
	if !tab.addIP(b, n.IP()) {
		return
	}

	n.addedToTable = time.Now()
	var removed *node
	b.replacements, removed = pushNode(b.replacements, n, maxReplacements)
	if removed != nil {
		tab.removeIP(b, removed.IP())
	}
}

func (tab *Table) nodeAdded(b *bucket, n *node) {
	if n.addedToTable.IsZero() {
		n.addedToTable = time.Now()
	}
	n.addedToBucket = time.Now()
	tab.revalidation.nodeAdded(tab, n)
	if tab.nodeAddedHook != nil {
		tab.nodeAddedHook(b, n)
	}
	if metrics.Enabled() {
		bucketsCounter[b.index].Inc(1)
	}
}

func (tab *Table) nodeRemoved(b *bucket, n *node) {
	tab.revalidation.nodeRemoved(n)
	if tab.nodeRemovedHook != nil {
		tab.nodeRemovedHook(b, n)
	}
	if metrics.Enabled() {
		bucketsCounter[b.index].Dec(1)
	}
}

// deleteInBucket removes node n from the table.
// If there are replacement nodes in the bucket, the node is replaced.
func (tab *Table) deleteInBucket(b *bucket, id enode.ID) *node {
	index := slices.IndexFunc(b.entries, func(e *node) bool { return e.ID() == id })
	if index == -1 {
		// Entry has been removed already.
		return nil
	}

	// Remove the node.
	n := b.entries[index]
	b.entries = slices.Delete(b.entries, index, index+1)
	tab.removeIP(b, n.IP())
	tab.nodeRemoved(b, n)

	// Add replacement.
	if len(b.replacements) == 0 {
		tab.log.Debug("Removed dead node", "b", b.index, "id", n.ID(), "ip", n.IP())
		return nil
	}
	rindex := tab.rand.Intn(len(b.replacements))
	rep := b.replacements[rindex]
	b.replacements = slices.Delete(b.replacements, rindex, rindex+1)
	b.entries = append(b.entries, rep)
	tab.nodeAdded(b, rep)
	tab.log.Debug("Replaced dead node", "b", b.index, "id", n.ID(), "ip", n.IP(), "r", rep.ID(), "rip", rep.IP())
	return rep
}

// bumpInBucket updates a node record if it exists in the bucket.
// The second return value reports whether the node's endpoint (IP/port) was updated.
func (tab *Table) bumpInBucket(b *bucket, newRecord *enode.Node, isInbound bool) (n *node, endpointChanged bool) {
	i := slices.IndexFunc(b.entries, func(elem *node) bool {
		return elem.ID() == newRecord.ID()
	})
	if i == -1 {
		return nil, false // not in bucket
	}
	n = b.entries[i]

	// For inbound updates (from the node itself) we accept any change, even if it sets
	// back the sequence number. For found nodes (!isInbound), seq has to advance. Note
	// this check also ensures found discv4 nodes (which always have seq=0) can't be
	// updated. A DNS routing copy may refresh another routing copy, an unvalidated
	// entry (such as a stale seed loaded from the node database), or an unsigned
	// sequence-zero record, such as the one an inbound v4 ping installs; validated
	// records with a sequence number or a v4 signature keep precedence.
	refreshable := isDNSRoutingCopy(n.Node) || (!n.isValidatedLive && n.livenessChecks == 0) || (n.Seq() == 0 && n.Node.Record().IdentityScheme() != "v4")
	hostnameRefresh := isDNSRoutingCopy(newRecord) && refreshable && newRecord.IPAddr() != n.IPAddr()
	if newRecord.Seq() <= n.Seq() && !isInbound && !hostnameRefresh {
		return n, false
	}

	// Check endpoint update against IP limits.
	ipchanged := newRecord.IPAddr() != n.IPAddr()
	portchanged := newRecord.UDP() != n.UDP()
	if ipchanged {
		tab.removeIP(b, n.IP())
		if !tab.addIP(b, newRecord.IP()) {
			// It doesn't fit with the limit, put the previous record back.
			tab.addIP(b, n.IP())
			return n, false
		}
	}

	// Apply update.
	n.Node = newRecord
	if hostnameRefresh {
		n.livenessChecks = 0
	}
	if ipchanged || portchanged {
		// Ensure node is revalidated quickly for endpoint changes.
		tab.revalidation.nodeEndpointChanged(tab, n)
		return n, true
	}
	return n, false
}

func (tab *Table) handleTrackRequest(op trackRequestOp) {
	var fails int
	if op.success {
		// Reset failure counter because it counts _consecutive_ failures.
		tab.db.UpdateFindFails(op.node.ID(), op.node.IP(), 0)
	} else {
		fails = tab.db.FindFails(op.node.ID(), op.node.IP())
		fails++
		tab.db.UpdateFindFails(op.node.ID(), op.node.IP(), fails)
	}

	tab.mutex.Lock()
	b := tab.bucket(op.node.ID())
	// Remove the node from the local table if it fails to return anything useful too
	// many times, but only if there are enough other nodes in the bucket. This latter
	// condition specifically exists to make bootstrapping in smaller test networks more
	// reliable.
	if fails >= maxFindnodeFailures && len(b.entries) >= bucketSize/4 {
		i := slices.IndexFunc(b.entries, func(n *node) bool { return n.ID() == op.node.ID() })
		if i != -1 {
			n := b.entries[i]
			// endpointGen only means something for copies taken from the table; nodes built
			// from FINDNODE replies always carry zero and fall back to the endpoint check.
			sameEndpoint := n.IPAddr() == op.node.IPAddr() && n.UDP() == op.node.UDP()
			if sameEndpoint && (!op.node.fromTable || n.endpointGen == op.node.endpointGen) {
				tab.deleteInBucket(b, op.node.ID())
			}
		}
	}

	// Add found nodes.
	var added []*enode.Node
	for _, n := range op.foundNodes {
		if tab.handleAddNode(addNodeOp{n, false}) {
			added = append(added, n.Node)
		}
	}
	tab.mutex.Unlock()
	for _, n := range added {
		tab.nodeFeed.Send(n)
	}
}

func contains(ns []*node, id enode.ID) bool {
	for _, n := range ns {
		if n.ID() == id {
			return true
		}
	}
	return false
}

// pushNode adds n to the front of list, keeping at most max items.
func pushNode(list []*node, n *node, max int) ([]*node, *node) {
	if len(list) < max {
		list = append(list, nil)
	}
	removed := list[len(list)-1]
	copy(list[1:], list)
	list[0] = n
	return list, removed
}

// deleteNode removes n from list.
func deleteNode(list []*node, n *node) []*node {
	for i := range list {
		if list[i].ID() == n.ID() {
			return append(list[:i], list[i+1:]...)
		}
	}
	return list
}

// nodesByDistance is a list of nodes, ordered by distance to target.
type nodesByDistance struct {
	entries []*node
	target  enode.ID
}

// push adds the given node to the list, keeping the total size below maxElems.
func (h *nodesByDistance) push(n *node, maxElems int) {
	ix := sort.Search(len(h.entries), func(i int) bool {
		return enode.DistCmp(h.target, h.entries[i].ID(), n.ID()) > 0
	})

	end := len(h.entries)
	if len(h.entries) < maxElems {
		h.entries = append(h.entries, n)
	}
	if ix < end {
		// Slide existing entries down to make room.
		// This will overwrite the entry we just appended.
		copy(h.entries[ix+1:], h.entries[ix:])
		h.entries[ix] = n
	}
}

// waitForNodes blocks until the table contains at least n nodes.
func (tab *Table) waitForNodes(ctx context.Context, n int) error {
	// Wrap ctx so the forwarder goroutine exits when waitForNodes returns,
	// regardless of whether the caller's ctx is canceled.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Set up a notification channel that gets unblocked when there was any activity on
	// the table. Ultimately this reads from the table's nodeFeed, but can't use the feed
	// directly on the same goroutine that takes Table.mutex, it would deadlock.
	var notify chan struct{}
	var notifyErr error
	initsub := func() event.Subscription {
		notify = make(chan struct{}, 1)
		newnode := make(chan *enode.Node, 1)
		sub := tab.nodeFeed.Subscribe(newnode)
		go func() {
			defer close(notify)
			for {
				select {
				case <-newnode:
					select {
					case notify <- struct{}{}:
					default:
					}
				case <-ctx.Done():
					notifyErr = ctx.Err()
					return
				case <-tab.closeReq:
					notifyErr = errClosed
					return
				}
			}
		}()
		return sub
	}

	getlength := func() (count int) {
		for _, b := range &tab.buckets {
			count += len(b.entries)
		}
		return count
	}

	for {
		tab.mutex.Lock()
		if getlength() >= n {
			tab.mutex.Unlock()
			return nil
		}
		if notify == nil {
			// Lazily init the subscription. Do this while holding the
			// lock so we don't miss any events that change the node count.
			sub := initsub()
			defer sub.Unsubscribe()
		}
		tab.mutex.Unlock()

		// Wait for table event.
		if _, ok := <-notify; !ok {
			break
		}
	}
	return notifyErr
}
