package node

import (
	"fmt"
	"net"
	"net/netip"
)

// Overlap is a network that this computer is in, and that uses some of the mesh's addresses. All
// packets to these go to the mesh, so nobody in the other network can be reached at them. That may
// include its router, which is often the DNS server as well.
type Overlap struct {
	Network   netip.Prefix `json:"network"`
	Interface string       `json:"interface"`
}

// findOverlaps looks at the addresses of this computer, except its own one in the mesh.
func findOverlaps(own netip.Prefix) ([]Overlap, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var overlaps []Overlap
	for _, i := range interfaces {
		addresses, err := i.Addrs()
		if err != nil {
			return nil, fmt.Errorf("addresses of %s: %w", i.Name, err)
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil && prefix.Addr() != own.Addr() && prefix.Overlaps(own) {
				overlaps = append(overlaps, Overlap{prefix.Masked(), i.Name})
			}
		}
	}
	return overlaps, nil
}

// reportOverlaps warns the user, who would otherwise look for the reason elsewhere.
func (n *node) reportOverlaps() {
	overlaps, err := findOverlaps(n.view.self.Address)
	if err != nil {
		n.log.Warn("can't look at the networks of this computer", "error", err)
	}
	for _, o := range overlaps {
		n.log.Warn("a network uses addresses of the mesh, so nobody there can be reached at them",
			"network", o.Network, "interface", o.Interface, "mesh", n.view.self.Address.Masked())
	}
}
