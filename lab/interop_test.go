//go:build lab

package lab

import "testing"

// interop checks everything that a working tunnel should do.
func interop(t *testing.T, a, b *node) {
	t.Helper()
	a.ping(t, b.v4)
	a.ping(t, b.v6)
	transfer(t, a, b, transferOptions{})
	transfer(t, a, b, transferOptions{reverse: true})
	a.checkSessions(t, "initiator", 1)
	b.checkSessions(t, "responder", 1)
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
