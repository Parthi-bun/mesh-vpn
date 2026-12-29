//go:build lab

package local

import (
	"strings"
	"testing"

	"meshvpn/internal/names"
)

var pingOptions = []string{"-W", "2"} // Seconds.

// traces lists what the VPN changes in the system.
func traces(t *testing.T) string {
	t.Helper()
	found := []string{run(t, "ls", "/sys/class/net")}
	found = append(found, linesWith("mesh", run(t, "ip", "-4", "route", "show", "table", "all"))...)
	found = append(found, linesWith("mesh", run(t, "nft", "list", "tables"))...)
	found = append(found, linesWith(names.Domain, run(t, "resolvectl", "domain"))...)
	return strings.Join(found, "")
}
