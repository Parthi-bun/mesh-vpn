//go:build lab

package lab

import (
	"strings"
	"testing"
)

// interop checks everything that a working tunnel should do.
func interop(t *testing.T, a, b *node) {
	t.Helper()
	a.ping(t, b.v4)
	a.ping(t, b.v6)
	transfer(t, a, b, transferOptions{})
	transfer(t, a, b, transferOptions{reverse: true})
	a.checkSessions(t, "initiator", 1)
	b.checkSessions(t, "responder", 1)
	for _, pair := range [][2]*node{{a, b}, {b, a}} {
		local, remote := pair[0], pair[1]
		if local.kind == mesh {
			out := local.Run(t, meshctl, "status", "-state", local.statusDir)
			if !strings.Contains(out, remote.public) || !strings.Contains(out, "POST-QUANTUM") ||
				!strings.Contains(out, " no ") || strings.Contains(out, "never") {
				t.Errorf("expected a live ordinary WireGuard session in status:\n%s", out)
			}
		}
	}
}

// TestInterop covers every combination of implementation, role, outer IP version and
// preshared key.
func TestInterop(t *testing.T) {
	for _, tc := range []struct{ peer, role, first, second string }{
		{kernel, "initiator", mesh, kernel},
		{kernel, "responder", kernel, mesh},
		{userspace, "initiator", mesh, userspace},
		{userspace, "responder", userspace, mesh},
	} {
		for _, outer := range []string{"ipv4", "ipv6"} {
			for _, key := range []string{"no-psk", "psk"} {
				t.Run(tc.peer+"/"+tc.role+"/"+outer+"/"+key, func(t *testing.T) {
					t.Parallel()
					opts := tunnelOptions{ipv6: outer == "ipv6"}
					if key == "psk" {
						opts.initiatorPSK = psk()
						opts.responderPSK = opts.initiatorPSK
					}
					a, b := tunnel(t, tc.first, tc.second, opts)
					interop(t, a, b)
				})
			}
		}
	}
}

func TestSelfInterop(t *testing.T) {
	t.Parallel()
	a, b := tunnel(t, mesh, mesh, tunnelOptions{})
	interop(t, a, b)
}

// TestLargePackets requires that Linux doesn't hand over more than fits into one series of datagrams.
// With the default MTU, that is 45 datagrams of 1452 bytes.
func TestLargePackets(t *testing.T) {
	t.Parallel()
	n, _ := tunnel(t, mesh, mesh, tunnelOptions{})
	if out := n.Run(t, "ip", "-details", "link", "show", "dev", n.dev); !strings.Contains(out, " gso_max_segs 45 ") {
		t.Errorf("expected a limit of 45 segments:\n%s", out)
	}
}
