package coordinator

import (
	"slices"
	"strings"
	"testing"

	"github.com/Parthi-bun/mesh-vpn/internal/metrics"
	"github.com/Parthi-bun/mesh-vpn/internal/relay"
)

// TestRelayMetrics gives every number about the relay another value, so that none can end up in the wrong place.
func TestRelayMetrics(t *testing.T) {
	var text strings.Builder
	traffic := relay.Traffic{Nodes: 1, Datagrams: 2, Bytes: 3, Unreachable: 4, Congested: 5}
	if err := metrics.Write(&text, relayMetrics(traffic)); err != nil {
		t.Fatal(err)
	}
	var got []string
	for line := range strings.Lines(text.String()) {
		if !strings.HasPrefix(line, "#") {
			got = append(got, strings.TrimSpace(line))
		}
	}
	want := []string{
		"mesh_control_relay_nodes 1",
		"mesh_control_relay_datagrams_total 2",
		"mesh_control_relay_bytes_total 3",
		`mesh_control_relay_dropped_total{reason="receiver isn't connected"} 4`,
		`mesh_control_relay_dropped_total{reason="receiver is too slow"} 5`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("the metrics are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
