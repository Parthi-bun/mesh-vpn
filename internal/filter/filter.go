// Package filter enforces a mesh's access rules on the packets that a node exchanges with its
// peers.
//
// A packet from a peer is accepted if a rule permits it, or if it belongs to a flow that this
// node has started. Whatever this node sends is fine, except in a flow that the peer has started
// and that no rule permits any more. Rules are checked for every packet, not just the first of a
// flow. So when a permission is withdrawn, connections that depend on it stop at once, and all
// others carry on.
package filter

import (
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/policy"
)

const (
	// maxFlows limits how many flows of each kind are remembered for each peer.
	maxFlows = 16384

	// How long to remember an idle flow. TCP connections can be silent for a long time,
	// and an answer that is refused could leave one hanging.
	tcpTimeout   = 24 * time.Hour
	otherTimeout = 3 * time.Minute

	// fragmentTimeout is how long after the first fragment of a packet the others may arrive.
	fragmentTimeout = 5 * time.Second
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
	// fragmented are packets from the peer whose first fragment has been accepted.
	fragmented *flows
}

func newPeer() *peer {
	return &peer{
		ourTCP:     newFlows(tcpTimeout),
		ourOthers:  newFlows(otherTimeout),
		theirs:     newFlows(otherTimeout),
		fragmented: newFlows(fragmentTimeout),
	}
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

// Outgoing reports whether to send a packet to a peer, and remembers the flow that it belongs to.
func (f *Filter) Outgoing(key noise.PublicKey, data []byte, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.peers[key]
	if p == nil {
		return false
	}
	packet, ok := parse(data)
	// The rules are about this node, not about networks that it could forward for. Such a packet
	// mustn't open a way to the node itself either.
	if !ok || packet.laterFragment || packet.isError() || packet.source != f.address {
		return true
	}
	flow := packet.sentFlow()
	ours := p.ours(packet.protocol)
	switch {
	case packet.showsStart():
		if packet.starts() || ours.contains(flow, now) {
			ours.use(flow, now)
			return true
		}
	case p.theirs.contains(flow, now):
		p.theirs.use(flow, now)
	default:
		ours.use(flow, now)
		return true
	}
	// This is an answer to the peer.
	return p.may(packet.protocol, packet.sourcePort)
}

// Incoming reports whether to accept a packet from a peer.
func (f *Filter) Incoming(key noise.PublicKey, data []byte, now time.Time) bool {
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
		return p.fragmented.contains(packet.fragments(), now)
	}
	if !f.accepts(p, packet, now) {
		return false
	}
	if packet.firstFragment {
		p.fragmented.use(packet.fragments(), now)
	}
	return true
}

// accepts makes the decision for a packet that isn't a later fragment of another.
func (f *Filter) accepts(p *peer, packet packet, now time.Time) bool {
	if packet.isError() {
		return f.concernsKnownFlow(p, packet, now)
	}
	flow := packet.receivedFlow()
	ours := p.ours(packet.protocol)
	if packet.canAnswer() && ours.contains(flow, now) {
		ours.use(flow, now)
		return true
	}
	if !p.may(packet.protocol, packet.destinationPort) {
		return false
	}
	switch {
	case packet.protocol == policy.TCP && packet.starts():
		// An earlier connection of ours may have used the same ports. This one is theirs.
		ours.forget(flow)
	case !packet.showsStart():
		// Forgetting another flow that is still in use would turn our next answer in it
		// into the start of a new one, which needs no permission.
		if !p.theirs.contains(flow, now) && p.theirs.full(now) {
			return false
		}
		p.theirs.use(flow, now)
	}
	return true
}

// concernsKnownFlow reports whether an ICMP error is about a flow that this node has
// started, or one that the peer may use. Such an error includes the start of the packet
// that caused it.
func (f *Filter) concernsKnownFlow(p *peer, packet packet, now time.Time) bool {
	cause, ok := parse(packet.cause())
	if !ok || cause.source != f.address || cause.destination != p.Address {
		return false
	}
	return p.ours(cause.protocol).contains(cause.sentFlow(), now) || p.may(cause.protocol, cause.sourcePort)
}
