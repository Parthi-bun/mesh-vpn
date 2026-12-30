//go:build lab

package lab

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/lab/netlab"
)

// The WireGuard implementations under test.
const (
	mesh      = "meshd"
	kernel    = "kernel"
	userspace = "wireguard-go"
)

// node is one end of a tunnel, in a namespace of its own.
type node struct {
	*netlab.Namespace
	kind            string          // Which implementation it runs.
	dev             string          // The tunnel device.
	outer           string          // Address on the network between the nodes.
	v4, v6          string          // Addresses inside the tunnel.
	private, public string          // Keys in base64.
	statusDir       string          // For the live status of a standalone meshd.
	daemon          *netlab.Process // Nil for the kernel's implementation.
}

// cable returns two nodes that can reach each other but have no tunnel yet.
func cable(t *testing.T, ipv6 bool) (*node, *node) {
	t.Helper()
	a := &node{Namespace: netlab.New(t), dev: netlab.Name(), outer: "192.0.2.1", v4: "10.0.0.1", v6: "fd00::1"}
	b := &node{Namespace: netlab.New(t), dev: netlab.Name(), outer: "192.0.2.2", v4: "10.0.0.2", v6: "fd00::2"}
	prefix := "/24"
	if ipv6 {
		a.outer, b.outer, prefix = "2001:db8::1", "2001:db8::2", "/64"
	}
	netlab.Connect(t, a.Namespace, "wan", b.Namespace, "wan")
	for _, n := range []*node{a, b} {
		n.Addr(t, "wan", n.outer+prefix)
	}
	return a, b
}

func (n *node) endpoint() string {
	return net.JoinHostPort(n.outer, "51820")
}

// keys generates a key pair without relying on any implementation under test.
func (n *node) keys(t *testing.T) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n.private = base64.StdEncoding.EncodeToString(key.Bytes())
	n.public = base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
}

func psk() string {
	var key [32]byte
	rand.Read(key[:])
	return base64.StdEncoding.EncodeToString(key[:])
}

type tunnelOptions struct {
	ipv6                       bool
	initiatorPSK, responderPSK string
	debug                      bool
}

// tunnel joins an initiator and a responder. Only the initiator knows an endpoint, which
// fixes the roles. The responder starts first, so that the first handshake succeeds
// without waiting for a retry.
func tunnel(t *testing.T, initiator, responder string, opts tunnelOptions) (a, b *node) {
	t.Helper()
	a, b = cable(t, opts.ipv6)
	a.kind, b.kind = initiator, responder
	a.keys(t)
	b.keys(t)
	level := "info"
	if opts.debug {
		level = "debug"
	}
	b.start(t, a, opts.responderPSK, level, false)
	a.start(t, b, opts.initiatorPSK, level, true)
	return a, b
}

// start configures and runs the node's end of the tunnel.
func (n *node) start(t *testing.T, peer *node, shared, level string, initiate bool) {
	t.Helper()
	conf := fmt.Sprintf(`[Interface]
PrivateKey = %s
ListenPort = 51820

[Peer]
PublicKey = %s
AllowedIPs = %s/32, %s/128
`, n.private, peer.public, peer.v4, peer.v6)
	if shared != "" {
		conf += "PresharedKey = " + shared + "\n"
	}
	if initiate {
		conf += "Endpoint = " + peer.endpoint() + "\n"
	}
	path := filepath.Join(t.TempDir(), "wg.conf")
	if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}

	switch n.kind {
	case mesh:
		n.statusDir = filepath.Join(t.TempDir(), "status")
		n.daemon = n.Start(t, meshd, "-interface", n.dev, "-config", path, "-status-dir", n.statusDir, "-log-level", level)
		n.WaitLink(t, n.dev)
	case kernel:
		n.Run(t, "ip", "link", "add", n.dev, "type", "wireguard")
	case userspace:
		// The UAPI socket lives outside the namespace and can survive a crash.
		socket := filepath.Join("/var/run/wireguard", n.dev+".sock")
		t.Cleanup(func() {
			if err := os.Remove(socket); err != nil && !os.IsNotExist(err) {
				t.Error(err)
			}
		})
		n.daemon = n.Start(t, wireguardGo, "-f", n.dev)
		n.WaitLink(t, n.dev)
		netlab.Eventually(t, 5*time.Second, func() error {
			_, err := n.Try("wg", "show", n.dev)
			return err
		})
	default:
		t.Fatalf("unknown tunnel type %q", n.kind)
	}
	if n.kind != mesh {
		n.Run(t, "wg", "setconf", n.dev, path)
		n.Run(t, "ip", "link", "set", n.dev, "mtu", "1420", "up")
	}
	n.Addr(t, n.dev, n.v4+"/24")
	n.Addr(t, n.dev, n.v6+"/64")
}

// latest returns the time of the last handshake according to wg, or zero.
func (n *node) latest(t *testing.T) int64 {
	t.Helper()
	out := n.Run(t, "wg", "show", n.dev, "latest-handshakes")
	fields := strings.Fields(out)
	if len(fields) != 2 {
		t.Fatalf("wg show %s latest-handshakes: expected one peer, got %q", n.dev, out)
	}
	when, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		t.Fatalf("wg show %s latest-handshakes: %q: %v", n.dev, out, err)
	}
	return when
}

var sessionTime = regexp.MustCompile(`(?m)^time=(\S+) .*msg="session established"`)

// lastSession returns when the newest session began.
func (n *node) lastSession(t *testing.T) time.Time {
	t.Helper()
	if n.kind != mesh {
		return time.Unix(n.latest(t), 0)
	}
	matches := sessionTime.FindAllStringSubmatch(n.daemon.Log(t), -1)
	if len(matches) == 0 {
		t.Fatalf("%s: no session", n.dev)
	}
	last, err := time.Parse(time.RFC3339Nano, matches[len(matches)-1][1])
	if err != nil {
		t.Fatal(err)
	}
	return last
}

// checkSessions requires a finished handshake. For meshd it also checks the role and
// how many handshakes there have been.
func (n *node) checkSessions(t *testing.T, role string, minimum int) {
	t.Helper()
	if n.kind != mesh {
		if n.latest(t) <= 0 {
			t.Errorf("%s %s: latest handshake is zero", n.kind, n.dev)
		}
		return
	}
	n.daemon.CheckRunning(t)
	count := 0
	foundRole := false
	for line := range strings.Lines(n.daemon.Log(t)) {
		if strings.Contains(line, `msg="session established"`) {
			count++
			if strings.Contains(line, "role="+role) {
				foundRole = true
			}
		}
	}
	if !foundRole {
		t.Errorf("%s: no session logged as %s", n.dev, role)
	}
	if count < minimum {
		t.Errorf("%s: got %d established sessions, want at least %d", n.dev, count, minimum)
	}
}
