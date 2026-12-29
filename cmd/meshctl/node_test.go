package main

import (
	"strings"
	"testing"
	"time"

	"meshvpn/internal/node"
)

func TestPrintStatus(t *testing.T) {
	s := node.Status{Peers: []node.Peer{
		{Name: "legacy"},
		{Name: "waiting", PostQuantumRequired: true},
		{Name: "ready", PostQuantumRequired: true, PostQuantum: true, LastHandshake: time.Now()},
	}}
	var out strings.Builder
	if err := printStatus(&out, s); err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(out.String()), " ")
	for _, row := range []string{"PATH POST-QUANTUM LAST HANDSHAKE", "idle no never", "idle pending never", "idle active "} {
		if !strings.Contains(text, row) {
			t.Errorf("status lacks %q:\n%s", row, out.String())
		}
	}
}
