//go:build lab

package lab

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/lab/netlab"
)

// expectLoss pings from a source address and requires that no reply arrives.
func (n *node) expectLoss(t *testing.T, src, dst string) {
	t.Helper()
	mustNotPing(t, n.Namespace, "-I", src, dst)
}

// mustNotPing requires that ping gets no answer. Only exit status 1 means that ping itself
// worked.
func mustNotPing(t *testing.T, from *netlab.Namespace, args ...string) {
	t.Helper()
	out, err := from.Try(append([]string{"ping", "-n", "-c", "3", "-i", "0.15", "-W", "1"}, args...)...)
	if err == nil {
		t.Fatalf("ping %s: unexpected answer\n%s", strings.Join(args, " "), out)
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatal(err)
	}
}

// TestWrongKeys checks that a preshared key that differs keeps the peers apart.
func TestWrongKeys(t *testing.T) {
	t.Parallel()
	a, b := tunnel(t, mesh, kernel, tunnelOptions{initiatorPSK: psk(), responderPSK: psk()})
	// A 92-byte handshake response plus the UDP header proves the
	// initiation reached a live peer despite the disagreement on the PSK.
	a.CountIncoming(t, "udp dport 51820 udp length 100")
	a.expectLoss(t, a.v4, b.v4)
	if got := a.Incoming(t); len(got) != 1 || got[0] == 0 {
		t.Fatalf("expected a handshake response, got counters %v", got)
	}
	a.daemon.CheckRunning(t)
	if strings.Contains(a.daemon.Log(t), `msg="session established"`) || b.latest(t) != 0 {
		t.Fatal("session established despite mismatched preshared keys")
	}
}

// TestAllowedIPs checks that a peer can't use another address in the tunnel, even
// though its messages are authentic.
func TestAllowedIPs(t *testing.T) {
	t.Parallel()
	a, b := tunnel(t, kernel, mesh, tunnelOptions{})
	a.ping(t, b.v4)
	// The kernel picks a peer by destination only, so it does encrypt packets with a
	// source address that isn't its own. Count the transport messages that arrive from
	// the network (type 4 follows the 64-bit UDP header) and the echo requests that
	// come out of the tunnel.
	b.CountIncoming(t, "udp dport 51820 @th,64,32 0x04000000",
		fmt.Sprintf("iifname %q icmp type echo-request", b.dev))
	a.ping(t, b.v4)
	before := b.Incoming(t)
	if len(before) != 2 || before[0] == 0 || before[1] != 1 {
		t.Fatalf("expected encrypted and cleartext control packets, got %v", before)
	}
	const other = "10.0.0.99" // Not in the AllowedIPs of this peer.
	a.Addr(t, a.dev, other+"/32")
	a.expectLoss(t, other, b.v4)
	after := b.Incoming(t)
	if len(after) != 2 || after[0] < before[0]+3 || after[1] != before[1] {
		t.Fatalf("want three encrypted probes and no extra TUN packets, counters %v -> %v", before, after)
	}
	a.ping(t, b.v4)
}

// TestRoaming changes the address of a peer while it is in use.
func TestRoaming(t *testing.T) {
	t.Parallel()
	a, b := tunnel(t, kernel, mesh, tunnelOptions{})
	stream := a.Start(t, "ping", "-n", "-i", "0.1", "-c", "25", "-W", "2", b.v4)
	netlab.Eventually(t, 2*time.Second, func() error {
		if !strings.Contains(stream.Log(t), "bytes from "+b.v4) {
			return fmt.Errorf("waiting for the first reply from %s", b.v4)
		}
		return nil
	})
	stream.CheckRunning(t)
	a.Run(t, "ip", "addr", "del", a.outer+"/24", "dev", "wan")
	a.Addr(t, "wan", "192.0.2.99/24")
	stream.Wait(t, 5*time.Second)
	// A reply near the end of the same stream proves that meshd learned
	// the new endpoint. A successful ping exit alone requires just one reply.
	if !strings.Contains(stream.Log(t), "bytes from "+b.v4+": icmp_seq=25 ") {
		t.Fatalf("missing final reply after roaming to 192.0.2.99")
	}
	b.ping(t, a.v4)
}
