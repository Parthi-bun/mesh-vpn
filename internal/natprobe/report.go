// Package natprobe measures UDP mapping and filtering with a STUN server
// that supports RFC 5780 behaviour discovery.
package natprobe

import (
	"net/netip"
	"slices"
)

// Report describes a machine's access to the internet, as far as one server can tell. If
// UDP is blocked, only Local and TCP443 are known.
type Report struct {
	UDP    bool `json:"udp"`              // Whether the server answers over UDP.
	TCP443 bool `json:"tcp443,omitempty"` // Whether it accepts TCP. Tested only if UDP is blocked.
	// Local is the address that this machine sends from, and External the one that the
	// server sees.
	Local    netip.AddrPort `json:"local"`
	External netip.AddrPort `json:"external"`
	// Mapping and Filtering are the behaviours defined by RFC 4787.
	Mapping   string `json:"mapping"`
	Filtering string `json:"filtering"`
	// Routers lists the routers with private addresses on the way, nearest first.
	Routers []netip.Addr `json:"routers"`
}

const (
	none                    = "none" // There is no NAT.
	endpointIndependent     = "endpoint-independent"
	addressDependent        = "address-dependent"
	addressAndPortDependent = "address-and-port-dependent"
)

// sharedSpace is reserved for the network between a provider's NAT and its customers
// (RFC 6598).
var sharedSpace = netip.MustParsePrefix("100.64.0.0/10")

// isPrivate reports whether an address means something else in every network.
func isPrivate(ip netip.Addr) bool { return ip.IsPrivate() || sharedSpace.Contains(ip) }

// Kind returns the everyday name for the behaviour, if it has one.
//
// "udp blocked" is a guess: a server that doesn't run STUN looks the same. Only asking
// another one can tell.
//
// Behaviour alone can't reveal a carrier-grade NAT: two port-restricted NATs in a row look
// like one. What gives it away is a router with an address in shared space. That is strong
// evidence but no proof, because some providers also use such addresses elsewhere.
func (r Report) Kind() string {
	switch {
	case !r.UDP && r.TCP443:
		return "udp blocked"
	case !r.UDP:
		return "offline"
	}
	switch [2]string{r.Mapping, r.Filtering} {
	case [2]string{none, endpointIndependent}:
		return "public"
	case [2]string{endpointIndependent, endpointIndependent}:
		return "full cone"
	case [2]string{endpointIndependent, addressDependent}:
		return "address-restricted"
	case [2]string{endpointIndependent, addressAndPortDependent}:
		if slices.ContainsFunc(r.Routers, sharedSpace.Contains) {
			return "carrier-grade"
		}
		return "port-restricted"
	case [2]string{addressAndPortDependent, addressAndPortDependent}:
		return "symmetric"
	}
	return "other"
}
