//go:build lab

package lab

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Parthi-bun/mesh-vpn/lab/netlab"
)

// TestMeasure uses "meshctl measure", which is meant for real networks, where the right answer is
// known.
func TestMeasure(t *testing.T) {
	t.Parallel()
	h := newHeadquarters(t)
	h.setPolicy(t, allowPing)
	stun := startSTUN(t, h.internet)
	h.joinFrom(t, h.internet.Join(t, netlab.PortRestricted), "web")
	for _, test := range []struct {
		access netlab.Access
		direct int
	}{
		{netlab.PortRestricted, 2}, {netlab.Symmetric, 0},
	} {
		laptop := h.joinFrom(t, h.internet.Join(t, test.access), "laptop-"+string(test.access))
		t.Run(string(test.access), func(t *testing.T) {
			t.Parallel()
			sockets := laptop.Run(t, "ss", "-Hlun")
			out := laptop.ctl(t, "measure", "-rounds", "2", "-network", "Lab", "-stun", stun.String(), "web")
			if want := fmt.Sprintf("\n| Lab | %s | web | %d of 2 |", test.access, test.direct); !strings.Contains(out, want) {
				t.Errorf("the results lack %q:\n%s", want, out)
			}
			if laptop.Run(t, "ss", "-Hlun") == sockets {
				t.Errorf("the node has kept its port, so the NAT recognises it:\n%s", sockets)
			}
		})
	}
}
