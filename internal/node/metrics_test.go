package node

import (
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/Parthi-bun/mesh-vpn/internal/metrics"
	"github.com/Parthi-bun/mesh-vpn/internal/policy"
)

func TestMetrics(t *testing.T) {
	t.Parallel()
	m := newMesh(t)
	laptop, web, _ := m.join("laptop", "10.90.0.1/16"), m.join("web", "10.90.0.2/16"), m.join("idle", "10.90.0.3/16")
	m.setPolicy(policy.Policy{Version: 7, Rules: allowDNS})
	for _, n := range []*testNode{laptop, web} {
		n.waitUntil("it knows everything", func(s Status) bool { return hasPeers(2)(s) && hasPolicy(7)(s) })
	}
	laptop.mustReach(web, 1000, 53)
	web.mustReach(laptop, 53, 1000)
	laptop.mustNotReach(web, 1000, 54)
	laptop.waitUntil("there is a direct path", func(s Status) bool { return s.Peers[1].Direct.IsValid() })
	web.waitUntil("there is a direct path", func(s Status) bool { return s.Peers[1].Direct.IsValid() })

	mustContain(t, laptop, "meshvpn_server_connected 1", "meshvpn_relay_connected 1", "meshvpn_policy_version 7",
		`meshvpn_path{peer="web",type="direct"} 1`, `meshvpn_path{peer="web",type="relay"} 0`, `meshvpn_path{peer="web",type="idle"} 0`,
		`meshvpn_path{peer="idle",type="direct"} 0`, `meshvpn_path{peer="idle",type="relay"} 0`, `meshvpn_path{peer="idle",type="idle"} 1`,
		`meshvpn_handshakes_total{peer="web"} 1`, `meshvpn_handshakes_total{peer="idle"} 0`,
		`meshvpn_post_quantum{peer="web"} 1`, `meshvpn_post_quantum{peer="idle"} 0`,
		`meshvpn_relay_sent_bytes_total{peer="idle"} 0`)
	mustContain(t, web, `meshvpn_dropped_total{kind="incoming",reason="refused by filter"} 1`,
		`meshvpn_dropped_total{kind="outgoing",reason="no path"} 0`)
	mustLack(t, laptop, `meshvpn_path_latency_seconds{peer="idle"}`, `meshvpn_last_handshake_timestamp_seconds{peer="idle"}`,
		`meshvpn_sent_bytes_total{peer="web"} 0`, `meshvpn_received_bytes_total{peer="web"} 0`)
	// The beginning of the first handshake has gone through the relay. The answer may have found another way.
	mustLack(t, laptop, `meshvpn_relay_sent_bytes_total{peer="web"} 0`)
	mustLack(t, web, `meshvpn_relay_received_bytes_total{peer="laptop"} 0`)

	var server strings.Builder
	if err := metrics.Write(&server, m.coordinator.Metrics()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mesh_control_nodes_online 3\n", "mesh_control_relay_nodes 3\n"} {
		if !strings.Contains(server.String(), want) {
			t.Errorf("the server's metrics lack %q:\n%s", want, server.String())
		}
	}
	if strings.Contains(server.String(), "mesh_control_relay_datagrams_total 0") {
		t.Error("the relay has forgotten that it was used")
	}
}

func metricsOf(t *testing.T, n *testNode) string {
	t.Helper()
	status, err := GetStatus(t.Context(), n.dir)
	if err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	if err := metrics.Write(&text, status.Metrics()); err != nil {
		t.Fatal(err)
	}
	return text.String()
}

func mustContain(t *testing.T, n *testNode, lines ...string) {
	t.Helper()
	text := metricsOf(t, n)
	for _, line := range lines {
		if !strings.Contains(text, line+"\n") {
			t.Errorf("the metrics lack %q:\n%s", line, text)
		}
	}
}

func mustLack(t *testing.T, n *testNode, lines ...string) {
	t.Helper()
	text := metricsOf(t, n)
	for _, line := range lines {
		if strings.Contains(text, line) {
			t.Errorf("the metrics contain %q:\n%s", line, text)
		}
	}
}

// TestMetricsAddressInUse has a node that can't serve its metrics. It must not run without them, and must
// not leave anything behind.
func TestMetricsAddressInUse(t *testing.T) {
	t.Parallel()
	m := newMesh(t)
	n := m.join("laptop", "10.90.0.1/16")
	n.stop()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	tun := newFakeTUN()
	config := n.config(tun)
	config.MetricsAddress = listener.Addr().String()
	if err := Run(t.Context(), config); err == nil || !strings.Contains(err.Error(), "metrics") {
		t.Errorf("Run() = %v, want a problem with the metrics", err)
	}
	select {
	case <-tun.closed:
	default:
		t.Error("the interface is still there")
	}
	if _, err := GetStatus(t.Context(), n.dir); !errors.Is(err, ErrNotRunning) {
		t.Errorf("GetStatus() error = %v, want ErrNotRunning", err)
	}
	n.start() // The directory is free again.
	n.waitUntil("it is running", hasPeers(0))
}
