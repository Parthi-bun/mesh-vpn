//go:build lab

package lab

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/lab/netlab"
)

// TestCookiesUnderLoad floods a responder with handshakes until it demands proof of
// address, and checks that a genuine peer still gets through. Each case has another
// implementation on one side, so both halves of the exchange are checked against
// one that is known to be right.
//
// It doesn't run in parallel with other tests because it needs the CPU.
func TestCookiesUnderLoad(t *testing.T) {
	for _, tc := range []struct{ name, initiator, responder, meshdLog string }{
		{"meshd sends cookies", kernel, mesh, `msg="sent cookie reply" destination=192.0.2.1:51820`},
		{"meshd receives cookies", mesh, userspace, `msg="received cookie reply"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := tunnel(t, tc.initiator, tc.responder, tunnelOptions{debug: true})
			attacker := netlab.New(t)
			netlab.Connect(t, attacker, "load", b.Namespace, "stress")
			attacker.Addr(t, "load", "198.51.100.2/30")
			b.Addr(t, "stress", "198.51.100.1/30")

			// Hold back the genuine handshake until the responder is overloaded. The
			// attacker then receives cookie replies, which are the only messages with 64
			// bytes plus 8 of UDP header.
			attacker.CountIncoming(t, "udp sport 51820 udp length 72")
			flooder := attacker.Start(t, flood, b.public)
			netlab.Eventually(t, 5*time.Second, func() error {
				flooder.CheckRunning(t)
				if attacker.Incoming(t)[0] == 0 {
					return errors.New("the responder sent no cookie reply")
				}
				return nil
			})

			// The first attempt only earns a cookie. The initiator uses it when it tries
			// again after five seconds.
			a.Run(t, "ping", "-n", "-c", "1", "-W", "16", b.v4)
			flooder.CheckRunning(t)
			a.checkSessions(t, "initiator", 1)
			b.checkSessions(t, "responder", 1)
			for _, n := range []*node{a, b} {
				if n.kind == mesh && !strings.Contains(n.daemon.Log(t), tc.meshdLog) {
					t.Errorf("meshd didn't log %q", tc.meshdLog)
				}
			}
		})
	}
}
