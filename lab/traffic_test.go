//go:build lab

package lab

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/lab/netlab"
)

// ping requires an answer through the tunnel.
func (n *node) ping(t *testing.T, dst string) {
	t.Helper()
	n.Run(t, "ping", "-n", "-c", "1", "-W", "3", dst)
}

// transferOptions describe a TCP transfer. The zero value sends from the client to the
// server at full speed for a second.
type transferOptions struct {
	seconds  int
	interval int    // Seconds between progress reports.
	rate     string // As in the --bitrate option of iperf3.
	reverse  bool   // Send from the server to the client.
}

// transfer runs iperf3 through the tunnel and requires steady progress.
func transfer(t *testing.T, client, server *node, opts transferOptions) {
	t.Helper()
	opts.seconds, opts.interval = max(opts.seconds, 1), max(opts.interval, 1)

	// The server accepts one connection and exits, which keeps transfers independent.
	// Connecting to it to see whether it is ready would use that connection up.
	listener := server.Start(t, "iperf3", "-s", "-1", "-i", "0", "-B", server.v4)
	netlab.Eventually(t, 3*time.Second, func() error {
		out, err := server.Try("ss", "-H", "-ltn", "sport = :5201")
		if err != nil {
			return err
		}
		if out == "" {
			return fmt.Errorf("ss: no iperf3 listener on %s:5201", server.v4)
		}
		return nil
	})
	args := []string{
		"iperf3", "--client", server.v4, "--json", "--connect-timeout", "5000",
		"--time", strconv.Itoa(opts.seconds), "--interval", strconv.Itoa(opts.interval),
	}
	if opts.reverse {
		args = append(args, "--reverse")
	}
	if opts.rate != "" {
		args = append(args, "--bitrate", opts.rate)
	}
	job := client.Start(t, args...)
	job.Wait(t, time.Duration(opts.seconds)*time.Second+30*time.Second)
	listener.Wait(t, 5*time.Second)
	checkTransfer(t, job.Log(t), opts.seconds)
}

// checkTransfer reads iperf3's report and requires that the transfer ran for its full
// time without a long pause. That means ten seconds of intervals without any data. A pause can
// also reach into the intervals before and after, so it can be longer by almost two of them
// before it is noticed.
func checkTransfer(t *testing.T, output string, seconds int) {
	t.Helper()
	type summary struct {
		Bytes   int64
		Seconds float64
	}
	var report struct {
		Error     string
		Intervals []struct{ Sum summary }
		End       struct {
			Received summary `json:"sum_received"`
		}
	}
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatalf("decoding iperf3 --json: %v", err)
	}
	if report.Error != "" {
		t.Fatal("iperf3:", report.Error)
	}
	if report.End.Received.Bytes <= 0 || len(report.Intervals) == 0 {
		t.Fatal("iperf3: no TCP data received or missing interval results")
	}
	var elapsed, stalled float64
	for _, sample := range report.Intervals {
		elapsed += sample.Sum.Seconds
		if sample.Sum.Bytes > 0 {
			stalled = 0
			continue
		}
		stalled += sample.Sum.Seconds
		// Use actual durations because the last interval can be partial.
		// Round to milliseconds to absorb small timer scheduling errors.
		if math.Round(stalled*1000) >= 10000 {
			t.Fatalf("iperf3: no progress for %.3fs ending at %.3fs", stalled, elapsed)
		}
	}
	if elapsed < float64(seconds)-0.5 {
		t.Fatalf("iperf3: transfer ran for %.3fs, want %ds", elapsed, seconds)
	}
}

// plainPair joins two nodes with plaintun. An empty MTU means the default.
func plainPair(t *testing.T, mtu string) (*node, *node) {
	t.Helper()
	a, b := cable(t, false)
	start := func(n, peer *node) {
		t.Helper()
		args := []string{plaintun, "-interface", n.dev, "-listen", n.endpoint(), "-peer", peer.endpoint()}
		if mtu != "" {
			args = append(args, "-mtu", mtu)
		}
		n.Start(t, args...)
		n.WaitLink(t, n.dev)
		n.Addr(t, n.dev, n.v4+"/24")
	}
	start(a, b)
	start(b, a)
	return a, b
}

func TestPlainTunnel(t *testing.T) {
	t.Parallel()
	a, b := plainPair(t, "")
	a.ping(t, b.v4)
	transfer(t, a, b, transferOptions{})
}

// fragments returns how many IPv4 fragments a node has sent. It finds the counter by
// name because kernels can add new columns.
func fragments(t *testing.T, n *node) uint64 {
	t.Helper()
	out := n.Run(t, "cat", "/proc/net/snmp")
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, "Ip:") || i+1 == len(lines) {
			continue
		}
		values := strings.Fields(lines[i+1])
		for j, key := range strings.Fields(line) {
			if key == "FragCreates" && j < len(values) {
				value, err := strconv.ParseUint(values[j], 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				return value
			}
		}
	}
	t.Fatalf("missing Ip FragCreates in /proc/net/snmp:\n%s", out)
	return 0
}

// TestPlainTunnelOversizedMTU shows what happens if the tunnel's MTU leaves no room for
// the headers that it adds: every full packet has to be split in two, which costs
// speed and breaks altogether on networks that drop fragments.
func TestPlainTunnelOversizedMTU(t *testing.T) {
	t.Parallel()
	a, b := plainPair(t, "1500")
	// 1472 bytes of data, 8 of ICMP and 20 of IPv4 header fill the tunnel's MTU exactly.
	// The packet itself may not be fragmented, so any fragments are of the datagram
	// that carries it.
	before := fragments(t, a)
	a.Run(t, "ping", "-n", "-c", "1", "-W", "3", "-M", "do", "-s", "1472", b.v4)
	if after := fragments(t, a); after < before+2 {
		t.Fatalf("expected outer IPv4 fragmentation, FragCreates went from %d to %d", before, after)
	}
}

// TestNetworkWithSmallPackets has a network between the nodes that is too small for the tunnel's datagrams.
// Linux refuses to send whole series there. But if they come one by one, it divides them into fragments.
func TestNetworkWithSmallPackets(t *testing.T) {
	t.Parallel()
	a, b := tunnel(t, mesh, mesh, tunnelOptions{})
	for _, n := range []*node{a, b} {
		n.Run(t, "ip", "link", "set", "wan", "mtu", "1400")
	}
	before := fragments(t, a)
	transfer(t, a, b, transferOptions{})
	if after := fragments(t, a); after < before+100 {
		t.Errorf("expected a transfer in fragments, FragCreates went from %d to %d", before, after)
	}
}
