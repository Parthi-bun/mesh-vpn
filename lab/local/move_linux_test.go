//go:build lab

package local

import (
	"testing"
	"time"
)

// TestRules changes nothing except the rules that choose between tables of routes, as some other
// VPNs do. Then packets to the internet leave from another address, although all interfaces,
// addresses and routes are still the same. To keep this computer connected, that only applies to
// the address by which meshd finds out.
func TestRules(t *testing.T) {
	m := newMesh(t)
	m.mustPing(t)
	const device, table = "foreign0", "5190"
	run(t, "ip", "link", "add", device, "type", "dummy")
	t.Cleanup(func() { try("ip", "link", "delete", device) })
	run(t, "ip", "address", "add", "198.51.100.2/24", "dev", device)
	run(t, "ip", "link", "set", device, "up")
	run(t, "ip", "route", "add", "default", "dev", device, "table", table)
	time.Sleep(time.Second) // Until meshd has looked at these changes.
	rule := []string{"to", "192.0.2.1", "lookup", table}
	run(t, "ip", append([]string{"rule", "add"}, rule...)...)
	t.Cleanup(func() { try("ip", append([]string{"rule", "delete"}, rule...)...) })
	m.mustNoticeMove(t)
	m.mustPing(t)
}
