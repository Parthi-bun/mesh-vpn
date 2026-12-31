package coordinator

import (
	"github.com/Parthi-bun/mesh-vpn/internal/metrics"
	"github.com/Parthi-bun/mesh-vpn/internal/relay"
	"github.com/Parthi-bun/mesh-vpn/internal/version"
)

// Metrics returns numbers about the server for Prometheus.
func (c *Coordinator) Metrics() []*metrics.Family {
	build := metrics.Gauge("mesh_control_build_info", "Always 1. The version is that of mesh-control.", "version")
	build.Set(1, version.String())

	online := metrics.Gauge("mesh_control_nodes_online", "Nodes that are connected to hear about changes.")
	c.mu.Lock()
	online.Set(float64(len(c.online)))
	c.mu.Unlock()
	return append([]*metrics.Family{build, online}, relayMetrics(c.relay.Traffic())...)
}

func relayMetrics(traffic relay.Traffic) []*metrics.Family {
	nodes := metrics.Gauge("mesh_control_relay_nodes", "Nodes that are connected to the relay.")
	nodes.Set(float64(traffic.Nodes))
	datagrams := metrics.Counter("mesh_control_relay_datagrams_total", "Datagrams that the relay has passed on.")
	datagrams.Set(float64(traffic.Datagrams))
	bytes := metrics.Counter("mesh_control_relay_bytes_total", "Bytes in these datagrams.")
	bytes.Set(float64(traffic.Bytes))
	drops := metrics.Counter("mesh_control_relay_dropped_total", "Datagrams that the relay couldn't pass on.", "reason")
	drops.Set(float64(traffic.Unreachable), "receiver isn't connected")
	drops.Set(float64(traffic.Congested), "receiver is too slow")
	return []*metrics.Family{nodes, datagrams, bytes, drops}
}
