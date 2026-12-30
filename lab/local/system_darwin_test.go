//go:build lab

package local

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Parthi-bun/mesh-vpn/internal/names"
)

var pingOptions = []string{"-t", "2"} // Seconds.

// lookUp asks the system for a name, in the same way as any program.
func lookUp(name string) (string, error) {
	return try("ping", append(slices.Clone(pingOptions), "-c", "1", name)...)
}

var (
	tokenAge    = regexp.MustCompile(`\d+ days \d+:\d+:\d+`)
	meshAnchors = regexp.MustCompile(`com\.apple/meshvpn\.\S+`)
)

// traces lists what the VPN changes in the system.
func traces(t *testing.T) string {
	t.Helper()
	found := []string{run(t, "ifconfig", "-l")}
	found = append(found, linesWith("utun", run(t, "netstat", "-rn", "-f", "inet"))...)
	found = append(found, linesWith(names.Domain, run(t, "scutil", "--dns"))...)
	found = append(found, tokenAge.ReplaceAllString(run(t, "pfctl", "-s", "References"), ""))
	for _, anchor := range meshAnchors.FindAllString(run(t, "pfctl", "-a", "com.apple", "-s", "Anchors"), -1) {
		// The name of an anchor stays, but without rules it has no effect.
		found = append(found, run(t, "pfctl", "-q", "-a", anchor, "-s", "rules"))
	}
	return strings.Join(found, "")
}
