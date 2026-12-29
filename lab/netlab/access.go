package netlab

import (
	"net/netip"
	"testing"
)

// Access is the way in which a host is connected to the internet.
type Access string

const (
	Public            Access = "public"
	FullCone          Access = "full cone"
	AddressRestricted Access = "address-restricted"
	PortRestricted    Access = "port-restricted"
	Symmetric         Access = "symmetric"
	CarrierGrade      Access = "carrier-grade"
	UDPBlocked        Access = "udp blocked"
)

// Accesses lists every kind of access, from the easiest to reach to the hardest.
var Accesses = []Access{
	Public, FullCone, AddressRestricted, PortRestricted, CarrierGrade, Symmetric, UDPBlocked,
}

// nats describes the router for each kind of access that takes a single one.
var nats = map[Access]NAT{
	FullCone:          {Mapping: EndpointIndependent, Filtering: EndpointIndependent},
	AddressRestricted: {Mapping: EndpointIndependent, Filtering: AddressDependent},
	PortRestricted:    {Mapping: EndpointIndependent, Filtering: AddressAndPortDependent},
	Symmetric:         {Mapping: AddressAndPortDependent, Filtering: AddressAndPortDependent},
	UDPBlocked:        {OnlyHTTPS: true},
}

// Join connects a new host to the network with the given kind of access.
func (n *Network) Join(t *testing.T, access Access) *Host {
	t.Helper()
	return n.Behind(t, access).Host(t)
}

// Behind returns a network whose hosts have the given kind of access. Except for public access,
// it is a new one.
func (n *Network) Behind(t *testing.T, access Access) *Network {
	t.Helper()
	switch access {
	case Public:
		return n
	case CarrierGrade:
		return n.Carrier(t).LAN.Behind(t, PortRestricted)
	}
	nat, ok := nats[access]
	if !ok {
		t.Fatalf("unknown kind of access %q", access)
	}
	return n.Router(t, nat).LAN
}

// CarrierNAT is a provider's NAT. The addresses between it and the home routers are reserved
// for this purpose by RFC 6598.
var CarrierNAT = NAT{
	Mapping:   EndpointIndependent,
	Filtering: AddressAndPortDependent,
	LAN:       netip.MustParsePrefix("100.64.0.0/24"),
}

// Carrier attaches a provider's NAT to the network. Its customers join the LAN, with a home
// router each.
func (n *Network) Carrier(t *testing.T) *Router {
	t.Helper()
	return n.Router(t, CarrierNAT)
}
