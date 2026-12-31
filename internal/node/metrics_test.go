package node

import (
	"errors"
	"maps"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/device"
	"github.com/Parthi-bun/mesh-vpn/internal/metrics"
	"github.com/Parthi-bun/mesh-vpn/internal/policy"
)

// TestMetrics gives every number in a status another value, so that none can end up in the wrong place.
func TestMetrics(t *testing.T) {
	status := Status{
		Version: "v1.2.3", Connected: true, PolicyVersion: 4,
		Drops: []device.Drop{{Kind: "incoming", Reason: "malformed", Count: 5}, {Kind: "outgoing", Reason: "no path", Count: 6}},
		Peers: []Peer{
			{
				Name: "web", InUse: true, Direct: netip.MustParseAddrPort("192.0.2.1:41641"), Latency: 7 * time.Millisecond,
				Handshakes: 8, HandshakeTimeouts: 9, LastHandshake: time.Unix(10, 999), PostQuantum: true,
				Sent: 11, Received: 12, RelaySent: 13, RelayReceived: 14,
			},
			{Name: "phone", InUse: true},
			{Name: "idle"},
		},
	}
	aboutProgram := map[string]string{`meshvpn_build_info{version="v1.2.3"}`: "1"}
	aboutMesh := map[string]string{
		`meshvpn_server_connected`:                         "1",
		`meshvpn_relay_connected`:                          "0",
		`meshvpn_policy_version`:                           "4",
		`meshvpn_path{peer="web",type="direct"}`:           "1",
		`meshvpn_path{peer="web",type="relay"}`:            "0",
		`meshvpn_path{peer="web",type="idle"}`:             "0",
		`meshvpn_path{peer="phone",type="direct"}`:         "0",
		`meshvpn_path{peer="phone",type="relay"}`:          "1",
		`meshvpn_path{peer="phone",type="idle"}`:           "0",
		`meshvpn_path{peer="idle",type="direct"}`:          "0",
		`meshvpn_path{peer="idle",type="relay"}`:           "0",
		`meshvpn_path{peer="idle",type="idle"}`:            "1",
		`meshvpn_path_latency_seconds{peer="web"}`:         "0.007",
		`meshvpn_relay_sent_bytes_total{peer="web"}`:       "13",
		`meshvpn_relay_sent_bytes_total{peer="phone"}`:     "0",
		`meshvpn_relay_sent_bytes_total{peer="idle"}`:      "0",
		`meshvpn_relay_received_bytes_total{peer="web"}`:   "14",
		`meshvpn_relay_received_bytes_total{peer="phone"}`: "0",
		`meshvpn_relay_received_bytes_total{peer="idle"}`:  "0",
	}
	aboutTunnels := map[string]string{
		`meshvpn_handshakes_total{peer="web"}`:                      "8",
		`meshvpn_handshakes_total{peer="phone"}`:                    "0",
		`meshvpn_handshakes_total{peer="idle"}`:                     "0",
		`meshvpn_handshake_timeouts_total{peer="web"}`:              "9",
		`meshvpn_handshake_timeouts_total{peer="phone"}`:            "0",
		`meshvpn_handshake_timeouts_total{peer="idle"}`:             "0",
		`meshvpn_last_handshake_timestamp_seconds{peer="web"}`:      "10",
		`meshvpn_post_quantum{peer="web"}`:                          "1",
		`meshvpn_post_quantum{peer="phone"}`:                        "0",
		`meshvpn_post_quantum{peer="idle"}`:                         "0",
		`meshvpn_sent_bytes_total{peer="web"}`:                      "11",
		`meshvpn_sent_bytes_total{peer="phone"}`:                    "0",
		`meshvpn_sent_bytes_total{peer="idle"}`:                     "0",
		`meshvpn_received_bytes_total{peer="web"}`:                  "12",
		`meshvpn_received_bytes_total{peer="phone"}`:                "0",
		`meshvpn_received_bytes_total{peer="idle"}`:                 "0",
		`meshvpn_dropped_total{kind="incoming",reason="malformed"}`: "5",
		`meshvpn_dropped_total{kind="outgoing",reason="no path"}`:   "6",
	}
	maps.Copy(aboutTunnels, aboutProgram)
	maps.Copy(aboutMesh, aboutTunnels)
	compareSamples(t, "a member", samplesOf(t, status.Metrics()), aboutMesh)
	status.Standalone = true
	compareSamples(t, "a standalone tunnel", samplesOf(t, status.Metrics()), aboutTunnels)
}

// samplesOf returns every number that Prometheus would get, by its name and labels.
func samplesOf(t *testing.T, families []*metrics.Family) map[string]string {
	t.Helper()
	var text strings.Builder
	if err := metrics.Write(&text, families); err != nil {
		t.Fatal(err)
	}
	samples := make(map[string]string)
	for line := range strings.Lines(text.String()) {
		if line = strings.TrimSpace(line); !strings.HasPrefix(line, "#") {
			end := strings.LastIndex(line, " ")
			samples[line[:end]] = line[end+1:]
		}
	}
	return samples
}

func compareSamples(t *testing.T, who string, got, want map[string]string) {
	t.Helper()
	mustHave(t, got, want)
	for sample := range got {
		if _, expected := want[sample]; !expected {
			t.Errorf("%s has %s, which it shouldn't", who, sample)
		}
	}
}

// TestMetricsOfMesh checks what a real mesh says about itself after some traffic.
func TestMetricsOfMesh(t *testing.T) {
	t.Parallel()
	m := newMesh(t)
	laptop, web, idle := m.join("laptop", "10.90.0.1/16"), m.join("web", "10.90.0.2/16"), m.join("idle", "10.90.0.3/16")
	m.setPolicy(policy.Policy{Version: 7, Rules: allowDNS})
	for _, n := range []*testNode{laptop, web, idle} {
		n.waitUntil("it knows everything", func(s Status) bool { return hasPeers(2)(s) && hasPolicy(7)(s) })
	}
	laptop.mustReach(web, 1000, 53)
	web.mustReach(laptop, 53, 1000)
	laptop.mustNotReach(web, 1000, 54)
	laptop.waitUntil("there is a direct path", func(s Status) bool { return s.Peers[1].Direct.IsValid() })
	web.waitUntil("there is a direct path", func(s Status) bool { return s.Peers[1].Direct.IsValid() })

	ofLaptop, ofWeb, ofServer := laptop.samples(), web.samples(), samplesOf(t, m.coordinator.Metrics())
	mustHave(t, ofLaptop, map[string]string{
		`meshvpn_server_connected`:                    "1",
		`meshvpn_relay_connected`:                     "1",
		`meshvpn_policy_version`:                      "7",
		`meshvpn_path{peer="web",type="direct"}`:      "1",
		`meshvpn_path{peer="idle",type="idle"}`:       "1",
		`meshvpn_handshakes_total{peer="web"}`:        "1",
		`meshvpn_handshakes_total{peer="idle"}`:       "0",
		`meshvpn_post_quantum{peer="web"}`:            "1",
		`meshvpn_post_quantum{peer="idle"}`:           "0",
		`meshvpn_relay_sent_bytes_total{peer="idle"}`: "0",
	})
	mustHave(t, ofWeb, map[string]string{
		`meshvpn_dropped_total{kind="incoming",reason="refused by filter"}`: "1",
		`meshvpn_dropped_total{kind="outgoing",reason="no path"}`:           "0",
	})
	mustHave(t, ofServer, map[string]string{"mesh_control_nodes_online": "3", "mesh_control_relay_nodes": "3"})

	// The beginning of the first handshake has gone through the relay. The answer may have found another way.
	mustCount(t, ofLaptop, `meshvpn_sent_bytes_total{peer="web"}`, `meshvpn_received_bytes_total{peer="web"}`,
		`meshvpn_relay_sent_bytes_total{peer="web"}`, `meshvpn_last_handshake_timestamp_seconds{peer="web"}`)
	mustCount(t, ofWeb, `meshvpn_relay_received_bytes_total{peer="laptop"}`)
	mustCount(t, ofServer, "mesh_control_relay_datagrams_total", "mesh_control_relay_bytes_total")
}

// TestMetricsWithoutServer has a member try to reach another one while there is neither a direct path nor a relay.
func TestMetricsWithoutServer(t *testing.T) {
	t.Parallel()
	m := newMesh(t)
	laptop, web := m.join("laptop", "10.90.0.1/16"), m.join("web", "10.90.0.2/16")
	m.setPolicy(policy.Policy{Version: 7, Rules: allowDNS})
	laptop.waitUntil("it knows everything", func(s Status) bool { return hasPeers(1)(s) && hasPolicy(7)(s) })
	m.stopServer()
	laptop.waitUntil("the relay is gone", func(s Status) bool { return !s.Relay })
	laptop.send(web, 1000, 53)
	// The second attempt comes after five seconds. Until then, the first one could still get through.
	laptop.waitUntil("an attempt has failed", func(s Status) bool { return s.Peers[0].HandshakeTimeouts > 0 })
	mustHave(t, laptop.samples(), map[string]string{
		`meshvpn_server_connected`:                                "0",
		`meshvpn_relay_connected`:                                 "0",
		`meshvpn_handshakes_total{peer="web"}`:                    "0",
		`meshvpn_handshake_timeouts_total{peer="web"}`:            "1",
		`meshvpn_dropped_total{kind="outgoing",reason="no path"}`: "1",
	})
}

func (n *testNode) samples() map[string]string {
	n.Helper()
	status, err := GetStatus(n.Context(), n.dir)
	if err != nil {
		n.Fatal(err)
	}
	return samplesOf(n.T, status.Metrics())
}

func mustHave(t *testing.T, got, want map[string]string) {
	t.Helper()
	for sample, value := range want {
		if got[sample] != value {
			t.Errorf("%s is %q, want %q", sample, got[sample], value)
		}
	}
}

// mustCount requires that there has been something to count.
func mustCount(t *testing.T, got map[string]string, samples ...string) {
	t.Helper()
	for _, sample := range samples {
		if value := got[sample]; value == "" || value == "0" {
			t.Errorf("%s is %q, want more", sample, value)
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
