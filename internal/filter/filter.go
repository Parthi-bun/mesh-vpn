// Package filter enforces a mesh's access rules on the packets that arrive from peers.
//
// A packet is accepted if a rule permits it, or if it belongs to a flow that this node
// has started. Rules are checked for every packet, not just the first of a flow. So when
// a permission is withdrawn, connections that depend on it stop at once, and all others
// carry on.
package filter

import (
	"net/netip"
	"slices"
	"sync"
	"time"

	"meshvpn/internal/noise"
	"meshvpn/internal/policy"
)

const (
	// maxFlows limits how many flows of each kind are remembered for each peer.
	maxFlows = 16384

	// How long to remember an idle flow. TCP connections can be silent for a long time,
	// and an answer that is refused could leave one hanging.
	tcpTimeout   = 24 * time.Hour
	otherTimeout = 3 * time.Minute
)

// Filter decides about packets. It implements device.Filter.
type Filter struct {
	address netip.Addr

	mu    sync.Mutex
	peers map[noise.PublicKey]*peer
}

// Peer says what a peer may do on this node.
type Peer struct {
	Address     netip.Addr
	Permissions []policy.Permission
}

func (p Peer) may(protocol policy.Protocol, port uint16) bool {
	return slices.ContainsFunc(p.Permissions, func(permission policy.Permission) bool {
		return permission.Permits(protocol, port)
	})
}

type peer struct {
	Peer
	// Flows that this node has started. TCP has its own, because its flows last longer.
	ourTCP, ourOthers *flows
	// theirs are flows that the peer has started. After its permission is gone, our last
	// answers mustn't look like the start of a new flow. TCP and ping aren't included:
	// their packets show who has started.
	theirs *flows
}

func newPeer() *peer {
	return &peer{ourTCP: newFlows(tcpTimeout), ourOthers: newFlows(otherTimeout), theirs: newFlows(otherTimeout)}
}

// ours returns the flows with a certain protocol that this node has started.
func (p *peer) ours(protocol policy.Protocol) *flows {
	if protocol == policy.TCP {
		return p.ourTCP
	}
	return p.ourOthers
}

// New returns a filter for a node with the given address. It refuses everything until
// SetPeers is called.
func New(address netip.Addr) *Filter { return &Filter{address: address} }

// SetPeers replaces the rules. Flows with peers that remain are not forgotten.
func (f *Filter) SetPeers(peers map[noise.PublicKey]Peer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	updated := make(map[noise.PublicKey]*peer, len(peers))
	for key, rules := range peers {
		p := f.peers[key]
		if p == nil {
			p = newPeer()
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
	// A packet that this node only forwards mustn't open a way to the node itself.
	if !ok || packet.laterFragment || packet.source != f.address {
		return
	}
	flow := packet.sentFlow()
	ours := p.ours(packet.protocol)
	switch {
	case packet.showsStart():
		if packet.starts() || ours.contains(flow) {
			ours.use(flow)
		}
	case p.theirs.contains(flow):
		p.theirs.use(flow)
	default:
		ours.use(flow)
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

	flow := packet.receivedFlow()
	if ours := p.ours(packet.protocol); packet.canAnswer() && ours.contains(flow) {
		ours.use(flow)
		return true
	}
	if !p.may(packet.protocol, packet.destinationPort) {
		return false
	}
	if !packet.showsStart() {
		// Forgetting another flow that is still in use would turn our next answer in it
		// into the start of a new one, which needs no permission.
		if !p.theirs.contains(flow) && p.theirs.full() {
			return false
		}
		p.theirs.use(flow)
	}
	return true
}

// concernsKnownFlow reports whether an ICMP error is about a flow that this node has
// started, or one that the peer may use. Such an error includes the start of the packet
// that caused it.
func (f *Filter) concernsKnownFlow(p *peer, packet packet) bool {
	cause, ok := parse(packet.cause())
	if !ok || cause.source != f.address || cause.destination != p.Address {
		return false
	}
	return p.ours(cause.protocol).contains(cause.sentFlow()) || p.may(cause.protocol, cause.sourcePort)
}
