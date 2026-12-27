//go:build lab

package lab

import (
	"os"
	"testing"
	"time"
)

// TestRekeyUnderLoss replaces the session in the middle of a transfer over a bad
// network.
func TestRekeyUnderLoss(t *testing.T) {
	if testing.Short() {
		t.Skip("requires a full 120-second rekey cycle")
	}
	for _, tc := range []struct{ name, initiator, responder string }{
		{"initiator", mesh, kernel},
		{"responder", kernel, mesh},
		{"self", mesh, mesh},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, b := tunnel(t, tc.initiator, tc.responder, tunnelOptions{})
			// Establish a baseline before impairing both directions. This
			// puts the first rekey about 120 seconds into the transfer.
			a.ping(t, b.v4)
			for _, n := range []*node{a, b} {
				n.Netem(t, "wan", "delay", "10ms", "3ms", "loss", "1%", "reorder", "5%", "duplicate", "0.5%")
			}
			transfer(t, a, b, transferOptions{seconds: 150, rate: "20M"})
			a.checkSessions(t, "initiator", 2)
			b.checkSessions(t, "responder", 2)
		})
	}
}

// TestSoak runs a transfer for as long as MESHVPN_SOAK says, for example 24h.
func TestSoak(t *testing.T) {
	raw := os.Getenv("MESHVPN_SOAK")
	if raw == "" {
		t.Skip("set MESHVPN_SOAK to a duration spanning at least one rekey")
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 120*time.Second {
		t.Fatalf("MESHVPN_SOAK=%q: use a Go duration longer than the 120s rekey interval", raw)
	}
	a, b := tunnel(t, mesh, mesh, tunnelOptions{})
	a.ping(t, b.v4)
	a.Netem(t, "wan", "loss", "0.1%")
	b.Netem(t, "wan", "loss", "0.1%")
	// Fewer reports keep the output of a long run small. Two of them in a row without
	// progress still reveal a pause of ten seconds.
	transfer(t, a, b, transferOptions{seconds: int(d.Seconds()), interval: 5, rate: "20M"})
	a.checkSessions(t, "initiator", 2)
	b.checkSessions(t, "responder", 2)
}
