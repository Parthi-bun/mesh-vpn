//go:build lab

package local

import (
	"strings"
	"testing"

	"github.com/Parthi-bun/mesh-vpn/internal/names"
)

var pingOptions = []string{"-W", "2"} // Seconds.

// lookUp asks systemd-resolved for a name. Programs ask in another way, which also depends on
// /etc/resolv.conf. Some of GitHub's computers have one of their own that doesn't know the mesh.
func lookUp(name string) (string, error) { return try("resolvectl", "query", name) }

// traces lists what the VPN changes in the system.
func traces(t *testing.T) string {
	t.Helper()
	found := []string{run(t, "ls", "/sys/class/net")}
	found = append(found, linesWith("mesh", run(t, "ip", "-4", "route", "show", "table", "all"))...)
	found = append(found, linesWith("mesh", run(t, "nft", "list", "tables"))...)
	found = append(found, linesWith(names.Domain, run(t, "resolvectl", "domain"))...)
	return strings.Join(found, "")
}
