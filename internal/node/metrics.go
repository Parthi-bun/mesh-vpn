package node

import (
	"github.com/Parthi-bun/mesh-vpn/internal/metrics"
)

// Metrics returns the numbers in a status for Prometheus. A standalone tunnel has fewer of them.
func (s Status) Metrics() []*metrics.Family {
	build := metrics.Gauge("meshvpn_build_info", "Always 1. The version is that of meshd.", "version")
	build.Set(1, s.Version)
	families := []*metrics.Family{build}
	if !s.Standalone {
		families = append(families, s.meshMetrics()...)
	}
	families = append(families, s.tunnelMetrics()...)

	drops := metrics.Counter("meshvpn_dropped_total",
		"Outgoing and incoming packets and handshake messages that went no further.", "kind", "reason")
	for _, d := range s.Drops {
		drops.Set(float64(d.Count), d.Kind, d.Reason)
	}
	return append(families, drops)
}

// meshMetrics returns what only makes sense in a mesh.
func (s Status) meshMetrics() []*metrics.Family {
	server := metrics.Gauge("meshvpn_server_connected", "Whether there is a connection to the coordination server.")
	server.SetBool(s.Connected)
	relay := metrics.Gauge("meshvpn_relay_connected", "Whether there is a connection to the relay.")
	relay.SetBool(s.Relay)
	policy := metrics.Gauge("meshvpn_policy_version", "The version of the access rules that this node enforces.")
	policy.Set(float64(s.PolicyVersion))

	path := metrics.Gauge("meshvpn_path", "1 for the way that packets to a peer take now, and 0 for the others.", "peer", "type")
	latency := metrics.Gauge("meshvpn_path_latency_seconds", "How long a ping takes on the direct path, there and back.", "peer")
	sent := metrics.Counter("meshvpn_relay_sent_bytes_total", "Bytes that the relay has taken for a peer.", "peer")
	received := metrics.Counter("meshvpn_relay_received_bytes_total", "Bytes from a peer that have come through the relay.", "peer")
	for _, p := range s.Peers {
		isDirect := p.Direct.IsValid()
		path.SetBool(p.InUse && isDirect, p.Name, "direct")
		path.SetBool(p.InUse && !isDirect, p.Name, "relay")
		path.SetBool(!p.InUse, p.Name, "idle")
		if isDirect {
			latency.Set(p.Latency.Seconds(), p.Name)
		}
		sent.Set(float64(p.RelaySent), p.Name)
		received.Set(float64(p.RelayReceived), p.Name)
	}
	return []*metrics.Family{server, relay, policy, path, latency, sent, received}
}

// tunnelMetrics returns what is known about every tunnel.
func (s Status) tunnelMetrics() []*metrics.Family {
	handshakes := metrics.Counter("meshvpn_handshakes_total", "Handshakes with a peer that have led to a session.", "peer")
	timeouts := metrics.Counter("meshvpn_handshake_timeouts_total", "Handshakes of this node that a peer hasn't answered.", "peer")
	last := metrics.Gauge("meshvpn_last_handshake_timestamp_seconds", "When the last handshake with a peer has succeeded.", "peer")
	postQuantum := metrics.Gauge("meshvpn_post_quantum", "Whether the current session with a peer uses a post-quantum key.", "peer")
	sent := metrics.Counter("meshvpn_sent_bytes_total", "Bytes of encrypted packets sent to a peer.", "peer")
	received := metrics.Counter("meshvpn_received_bytes_total", "Bytes of encrypted packets received from a peer.", "peer")
	for _, p := range s.Peers {
		handshakes.Set(float64(p.Handshakes), p.Name)
		timeouts.Set(float64(p.HandshakeTimeouts), p.Name)
		if !p.LastHandshake.IsZero() {
			last.Set(float64(p.LastHandshake.Unix()), p.Name)
		}
		postQuantum.SetBool(p.PostQuantum, p.Name)
		sent.Set(float64(p.Sent), p.Name)
		received.Set(float64(p.Received), p.Name)
	}
	return []*metrics.Family{handshakes, timeouts, last, postQuantum, sent, received}
}
