// Package firewall keeps other networks away from a node's address in the mesh.
//
// Linux accepts packets for any of its addresses on any interface. Without these rules, a
// computer on the same Wi-Fi could send packets to the node's mesh address directly. They
// would never pass through the tunnel, where the mesh's own rules are enforced.
package firewall

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

// rules replace those with the same name, if there are any left from a crash. The first
// protects the node's address. The second drops packets that pretend to come from a member.
const rules = `
table ip %[1]s
delete table ip %[1]s
table ip %[1]s {
	chain prerouting {
		type filter hook prerouting priority raw; policy accept;
		iifname { %[2]q, "lo" } accept
		ip daddr %[3]v drop
		ip saddr %[4]v drop
	}
}
`

// Protect makes sure that the address, and the network around it, can only be used through
// one interface, which doesn't have to exist yet. It needs the nft command.
func Protect(interfaceName string, address netip.Prefix) error {
	err := nft(fmt.Sprintf(rules, table(address), interfaceName, address.Addr(), address.Masked()))
	if err != nil {
		return fmt.Errorf("protecting %v from other networks: %w", address.Addr(), err)
	}
	return nil
}

// Remove undoes Protect.
func Remove(address netip.Prefix) error {
	return nft("delete table ip " + table(address))
}

// table returns a name that belongs to an address.
func table(address netip.Prefix) string {
	return "meshvpn_" + strings.ReplaceAll(address.Addr().String(), ".", "_")
}

// nft applies all changes in a script, or none.
func nft(script string) error {
	command := exec.Command("nft", "-f", "-")
	command.Stdin = strings.NewReader(script)
	if out, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
