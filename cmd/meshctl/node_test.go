package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/node"
)

func TestPlain(t *testing.T) {
	for text, want := range map[string]string{
		"web  10.90.0.1\n":               "web  10.90.0.1\n",
		"Büro, 事務所":                      "Büro, 事務所",
		"\x1b]52;c;cm0gLXJmIH4K\x07web":  "\ufffd]52;c;cm0gLXJmIH4K\ufffdweb", // Puts something into the clipboard.
		"\u009b2J":                       "\ufffd2J",                          // Clears the screen.
		"a backspace\b, a return\r, \t.": "a backspace\ufffd, a return\ufffd, \ufffd.",
	} {
		if got := plain(text); got != want {
			t.Errorf("plain(%q) = %q, want %q", text, got, want)
		}
	}
}

func TestPrintStatus(t *testing.T) {
	s := node.Status{
		Overlaps: []node.Overlap{{Network: netip.MustParsePrefix("10.90.1.0/24"), Interface: "en0"}},
		Peers: []node.Peer{
			{Name: "legacy"},
			{Name: "waiting", PostQuantumRequired: true},
			{Name: "ready", PostQuantumRequired: true, PostQuantum: true, LastHandshake: time.Now()},
		},
	}
	var out strings.Builder
	if err := printStatus(&out, s); err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(out.String()), " ")
	for _, row := range []string{"Warning: 10.90.1.0/24 on en0 uses addresses of the mesh", "PATH POST-QUANTUM LAST HANDSHAKE", "idle no never", "idle pending never", "idle active "} {
		if !strings.Contains(text, row) {
			t.Errorf("status lacks %q:\n%s", row, out.String())
		}
	}
}
