//go:build lab

package lab

import (
	"os"
	"testing"
	"time"
)

// TestMeshRefresh keeps one TCP connection busy through repeated exchanges.
// The normal CI run needs one refresh. MESHVPN_PQ_SOAK=24h exercises hundreds.
func TestMeshRefresh(t *testing.T) {
	if testing.Short() {
		t.Skip("requires a full 120-second rekey cycle")
	}
	t.Parallel()
	duration := 150 * time.Second
	if raw := os.Getenv("MESHVPN_PQ_SOAK"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < duration {
			t.Fatalf("MESHVPN_PQ_SOAK=%q: use a duration of at least %v", raw, duration)
		}
		duration = d
	}
	h := newHeadquarters(t)
	a, b := h.join(t, "laptop"), h.join(t, "web")
	c := h.startConversation(t, a, b)
	a.mustConnectDirectly(t, b, 5*time.Second)
	a.Impair(t, "delay", "5ms", "loss", "1%")
	start := time.Now()
	var last [2]time.Time
	var refreshes [2]int
	for {
		for i, pair := range [][2]*member{{a, b}, {b, a}} {
			from, to := pair[0], pair[1]
			peer := from.peer(t, to)
			if !peer.PostQuantum || peer.LastHandshake.IsZero() {
				t.Fatalf("%s has no protected data session after %v", from.name, time.Since(start))
			}
			if age := time.Since(peer.LastHandshake); age >= 180*time.Second {
				t.Fatalf("%s hasn't refreshed in %v", from.name, age)
			}
			if !last[i].IsZero() && peer.LastHandshake.After(last[i]) {
				refreshes[i]++
			}
			last[i] = peer.LastHandshake
		}
		if remaining := duration - time.Since(start); remaining > 0 {
			select {
			case err := <-c.result:
				t.Fatalf("TCP connection broke after %v: %v", time.Since(start), err)
			case <-time.After(min(remaining, 10*time.Second)):
			}
		} else {
			break
		}
	}
	c.end(t, 15*time.Second)
	t.Logf("protected session changes over %v: %v", duration, refreshes)
	if min(refreshes[0], refreshes[1]) < int(duration/(150*time.Second)) {
		t.Error("too few refreshes")
	}
}
