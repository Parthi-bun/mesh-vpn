// Package filter enforces a mesh's access rules on the packets that arrive from peers.
//
// A packet is accepted if a rule permits it, or if it belongs to a flow that this node
// has started. Rules are checked for every packet, not just the first of a flow. So when
// a permission is withdrawn, connections that depend on it stop at once, and all others
// carry on.
package filter

import (
	"container/list"
	"net/netip"
	"slices"
	"sync"
	"time"

	"meshvpn/internal/noise"
	"meshvpn/internal/policy"
)

const (
	// maxFlows limits how many flows are remembered for each peer. If there are more,
	// those that have been idle the longest are forgotten.
	maxFlows = 4096

	// How long to remember an idle flow. TCP connections can be silent for a long time,
	// and an answer that is refused could leave one hanging.
	tcpTimeout   = 24 * time.Hour
	otherTimeout = 3 * time.Minute

	// adoptionPeriod is how long after its start the filter assumes that this node has
	// started the TCP connections that it finds. They survive a restart that way.
	adoptionPeriod = 5 * time.Minute
)

// Filter decides about packets. It implements device.Filter.
type Filter struct {
	address netip.Addr
	started time.Time

	mu    sync.Mutex
	peers map[noise.PublicKey]*peer
}

// Peer says what a peer may do on this node.
type Peer struct {
	Address     netip.Addr
	Permissions []policy.Permission
}

type peer struct {
	Peer
	flows map[flow]*list.Element
	// recent has the flows' records, most recently used first.
	recent list.List
}

// flow is a conversation with a peer, seen from this node.
type flow struct {
	protocol policy.Protocol
	// The ports for TCP and UDP. For a ping, local is its identifier. Otherwise zero.
	local, remote uint16
}

type record struct {
	flow flow
	// ours means that this node started the flow. Those started by the peer are recorded
	// too: once their permission is gone, our last answers mustn't look like a new flow.
	ours    bool
	expires time.Time
}

// New returns a filter for a node with the given address. It refuses everything until
// SetPeers is called.
func New(address netip.Addr) *Filter { return &Filter{address: address, started: time.Now()} }

// SetPeers replaces the rules. Flows with peers that remain are not forgotten.
func (f *Filter) SetPeers(peers map[noise.PublicKey]Peer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	updated := make(map[noise.PublicKey]*peer, len(peers))
	for key, rules := range peers {
		p := f.peers[key]
		if p == nil {
			p = &peer{flows: make(map[flow]*list.Element)}
		}
		p.Peer = rules
		updated[key] = p
	}
	f.peers = updated
}

// Outgoing remembers the flow that a packet to a peer belongs to.
func (f *Filter) Outgoing(key noise.PublicKey, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.peers[key]
	if p == nil {
		return
	}
	packet, ok := parse(data)
	if !ok || packet.laterFragment {
		return
	}
	flow := packet.sentFlow()
	r := p.lookup(flow)
	switch {
	case packet.starts():
		p.remember(flow, true)
	case packet.protocol == policy.ICMP:
		// Our answers and errors don't make the peer's next message an answer.
	case r != nil:
		p.remember(flow, r.ours)
	case packet.protocol == policy.TCP:
		p.remember(flow, !packet.isSYNACK() && time.Since(f.started) < adoptionPeriod)
	default:
		p.remember(flow, true)
	}
}

// Incoming reports whether to accept a packet from a peer.
func (f *Filter) Incoming(key noise.PublicKey, data []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.peers[key]
	if p == nil {
		return false
	}
	packet, ok := parse(data)
	// The rules are about this node, not about networks that it could forward to.
	if !ok || packet.destination != f.address {
		return false
	}
	if packet.laterFragment {
		return true // Useless without the first fragment, which is checked.
	}
	if packet.isError() {
		return f.concernsKnownFlow(p, packet)
	}

	// What starts a new flow needs permission, even if this node has used the same ports
	// for one of its own.
	flow := packet.receivedFlow()
	if r := p.lookup(flow); r != nil && r.ours && !packet.starts() {
		p.remember(flow, true)
		return true
	}
	permitted := slices.ContainsFunc(p.Permissions, func(permission policy.Permission) bool {
		return permission.Permits(packet.protocol, packet.destinationPort)
	})
	if permitted && packet.protocol != policy.ICMP {
		p.remember(flow, false)
	}
	return permitted
}

// concernsKnownFlow reports whether an ICMP error is about something that this node has
// sent to the peer. Such an error includes the start of the packet that caused it.
func (f *Filter) concernsKnownFlow(p *peer, packet packet) bool {
	cause, ok := parse(packet.cause())
	if !ok || cause.source != f.address || cause.destination != p.Address {
		return false
	}
	return p.lookup(cause.sentFlow()) != nil
}

// lookup returns the record of a flow, or nil if there is none.
func (p *peer) lookup(flow flow) *record {
	element, ok := p.flows[flow]
	if !ok {
		return nil
	}
	r := element.Value.(*record)
	if time.Now().After(r.expires) {
		p.forget(element)
		return nil
	}
	return r
}

// remember records a flow, or that it is still in use.
func (p *peer) remember(flow flow, ours bool) {
	timeout := otherTimeout
	if flow.protocol == policy.TCP {
		timeout = tcpTimeout
	}
	expires := time.Now().Add(timeout)
	if element, ok := p.flows[flow]; ok {
		r := element.Value.(*record)
		r.ours, r.expires = ours, expires
		p.recent.MoveToFront(element)
		return
	}
	if len(p.flows) == maxFlows {
		p.forget(p.recent.Back())
	}
	p.flows[flow] = p.recent.PushFront(&record{flow: flow, ours: ours, expires: expires})
}

func (p *peer) forget(element *list.Element) {
	delete(p.flows, element.Value.(*record).flow)
	p.recent.Remove(element)
}
