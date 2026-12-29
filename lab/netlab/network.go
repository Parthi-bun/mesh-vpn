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
	ns      *Namespace   // Holds the switch, a bridge named lan.
	prefix  netip.Prefix // Addresses to hand out.
	last    netip.Addr   // The last address handed out.
	gateway netip.Addr   // The router's address, or invalid on the internet.
	router  *Router      // Nil on the internet.
}

// Host is a machine in a namespace of its own, attached to a network.
type Host struct {
	*Namespace
	IP         netip.Addr // Its first address in the network.
	network    *Network
	port       string   // The switch port that it is plugged into.
	impairment []string // The options of the last call of Impair.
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
	host := &Host{Namespace: New(t)}
	host.plugInto(t, n)
	return host
}

// MoveTo unplugs the host and plugs it into another network, where it gets a new address. That
// may be the same as before. The new link is as bad as the old one.
func (h *Host) MoveTo(t *testing.T, n *Network) {
	t.Helper()
	h.Run(t, "ip", "link", "delete", wan)
	h.plugInto(t, n)
}

func (h *Host) plugInto(t *testing.T, n *Network) {
	t.Helper()
	h.network, h.port = n, Name()
	Connect(t, h.Namespace, wan, n.ns, h.port)
	n.ns.Run(t, "ip", "link", "set", h.port, "master", lan)
	if h.impairment != nil {
		h.Impair(t, h.impairment...) // Now, because it would lose what the host sends at that moment.
	}
	h.IP = h.AddIP(t)
	if n.gateway.IsValid() {
		h.Run(t, "ip", "route", "add", "default", "via", n.gateway.String())
	} else { // Every address is reachable directly.
		h.Run(t, "ip", "route", "add", "default", "dev", wan)
	}
}

// ExternalIP returns the address by which the internet knows the host.
func (h *Host) ExternalIP() netip.Addr {
	if routers := h.Routers(); len(routers) > 0 {
		return routers[len(routers)-1].IP
	}
	return h.IP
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
	h.impairment = options
	h.Netem(t, wan, options...)
	h.network.ns.Netem(t, h.port, options...)
}
