package netlab

import (
	"net/netip"
	"testing"
)

// Interface names, the same in every host and router. "wan" leads towards the internet
// and "lan" away from it.
const (
	wan = "wan"
	lan = "lan"
)

// Network is a switch that hosts and routers plug into. Networks nest: the internet is
// one, and so is what lies behind each router.
type Network struct {
	ns     *Namespace   // Holds the switch, a bridge named lan.
	prefix netip.Prefix // Addresses to hand out.
	last   netip.Addr   // The last address handed out.
	// gateway is the router's address, or invalid on the internet, where every address
	// is reachable directly.
	gateway netip.Addr
	router  *Router // Nil on the internet.
}

// Host is a machine in a namespace of its own, attached to a network.
type Host struct {
	*Namespace
	IP      netip.Addr // Its first address.
	network *Network
	port    string // The switch port that it is plugged into.
}

// NewInternet creates a network of public addresses, without routers in between.
func NewInternet(t *testing.T) *Network {
	t.Helper()
	return newNetwork(t, New(t), netip.MustParsePrefix("198.51.100.0/24"))
}

func newNetwork(t *testing.T, ns *Namespace, prefix netip.Prefix) *Network {
	t.Helper()
	ns.Run(t, "ip", "link", "add", lan, "type", "bridge")
	ns.Run(t, "ip", "link", "set", lan, "up")
	return &Network{ns: ns, prefix: prefix, last: prefix.Addr()}
}

// Host attaches a new machine to the network.
func (n *Network) Host(t *testing.T) *Host {
	t.Helper()
	host := &Host{Namespace: New(t), network: n, port: Name()}
	Connect(t, host.Namespace, wan, n.ns, host.port)
	n.ns.Run(t, "ip", "link", "set", host.port, "master", lan)
	host.IP = host.AddIP(t)
	if n.gateway.IsValid() {
		host.Run(t, "ip", "route", "add", "default", "via", n.gateway.String())
	}
	return host
}

// Routers returns the routers between the host and the internet, starting with the closest.
func (h *Host) Routers() []*Router {
	var routers []*Router
	for r := h.network.router; r != nil; r = r.network.router {
		routers = append(routers, r)
	}
	return routers
}

// AddIP gives the host another address in the same network.
func (h *Host) AddIP(t *testing.T) netip.Addr {
	t.Helper()
	ip := h.network.next(t)
	h.Addr(t, wan, netip.PrefixFrom(ip, h.network.prefix.Bits()).String())
	return ip
}

// next reserves an address.
func (n *Network) next(t *testing.T) netip.Addr {
	t.Helper()
	n.last = n.last.Next()
	if !n.prefix.Contains(n.last.Next()) { // The very last address is for broadcasts.
		t.Fatalf("no addresses left in %s", n.prefix)
	}
	return n.last
}

// Impair makes the host's link worse in both directions, as described by tc-netem(8).
// A delay of 10ms therefore adds 20ms to a round trip. Calling it again replaces the
// previous options.
func (h *Host) Impair(t *testing.T, options ...string) {
	t.Helper()
	h.Netem(t, wan, options...)
	h.network.ns.Netem(t, h.port, options...)
}
