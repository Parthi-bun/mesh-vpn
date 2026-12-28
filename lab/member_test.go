//go:build lab

package lab

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	meshnode "meshvpn/internal/node"
	"meshvpn/lab/netlab"
)

// These tests use a mesh the way that people do: through its commands.

var meshURL = regexp.MustCompile(`mesh://\S+`)

// headquarters is the administrator's computer, which also runs the coordination server.
type headquarters struct {
	*netlab.Host
	internet  *netlab.Network
	dir       string
	publicKey string
	server    *netlab.Process
}

func newHeadquarters(t *testing.T) *headquarters {
	t.Helper()
	internet := netlab.NewInternet(t)
	h := &headquarters{Host: internet.Host(t), internet: internet, dir: t.TempDir()}
	h.publicKey, _, _ = strings.Cut(h.admin(t, "init"), "\n")
	h.startServer(t)
	h.admin(t, "connect", meshURL.FindString(h.server.Log(t)))
	return h
}

func (h *headquarters) admin(t *testing.T, command string, args ...string) string {
	t.Helper()
	file := filepath.Join(h.dir, "admin.json")
	return h.Run(t, append([]string{meshctl, "admin", command, "-file", file}, args...)...)
}

func (h *headquarters) startServer(t *testing.T) {
	t.Helper()
	h.server = h.Start(t, meshControl, "-admin", h.publicKey, "-host", h.IP.String()+":443", "-data", filepath.Join(h.dir, "server"))
	netlab.Eventually(t, 5*time.Second, func() error {
		h.server.CheckRunning(t)
		if !meshURL.MatchString(h.server.Log(t)) {
			return errors.New("the server isn't ready")
		}
		return nil
	})
}

func (h *headquarters) setPolicy(t *testing.T, rules string) {
	t.Helper()
	file := filepath.Join(h.dir, "policy.json")
	if err := os.WriteFile(file, []byte(`{"rules": [`+rules+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h.admin(t, "policy", file)
}

// member is a computer in the mesh.
type member struct {
	*netlab.Host
	name  string
	state string
	ip    netip.Addr // In the mesh.
}

// join adds a computer with a public address to the mesh.
func (h *headquarters) join(t *testing.T, name string, options ...string) *member {
	t.Helper()
	return h.joinFrom(t, h.internet.Host(t), name, options...)
}

// joinFrom adds a computer to the mesh, with a single command on that computer.
func (h *headquarters) joinFrom(t *testing.T, computer *netlab.Host, name string, options ...string) *member {
	t.Helper()
	m := &member{Host: computer, name: name, state: t.TempDir()}
	key := meshURL.FindString(h.admin(t, "invite", append(options, name)...))
	t.Cleanup(func() {
		if t.Failed() {
			log, err := os.ReadFile(filepath.Join(m.state, "meshd.log"))
			t.Logf("log of %s (%v):\n%s", name, err, log)
			for i, router := range m.Routers() {
				t.Logf("router %d of %s:\n%s", i+1, name, router.Mappings(t))
			}
		}
		m.Try(m.command("down")...) // It may be down already.
	})
	out := m.Run(t, append([]string{"sh", "-c", `echo "$0" | "$@"`, key}, m.command("up")...)...)
	fields := strings.Fields(out)
	ip, err := netip.ParseAddr(fields[len(fields)-1])
	if err != nil {
		t.Fatalf("meshctl up printed %q", out)
	}
	m.ip = ip
	return m
}

func (m *member) command(name string, args ...string) []string {
	return append([]string{meshctl, name, "-state", m.state}, args...)
}

func (m *member) ctl(t *testing.T, name string, args ...string) string {
	t.Helper()
	return m.Run(t, m.command(name, args...)...)
}

func (m *member) status(t *testing.T) meshnode.Status {
	t.Helper()
	var status meshnode.Status
	if err := json.Unmarshal([]byte(m.ctl(t, "status", "-json")), &status); err != nil {
		t.Fatal(err)
	}
	return status
}

// peer returns what a member knows about its connection to another.
func (m *member) peer(t *testing.T, other *member) meshnode.Peer {
	t.Helper()
	for _, peer := range m.status(t).Peers {
		if peer.Name == other.name {
			return peer
		}
	}
	t.Fatalf("%s doesn't know %s", m.name, other.name)
	return meshnode.Peer{}
}

// mustConnectDirectly waits until two members send each other packets directly.
func (m *member) mustConnectDirectly(t *testing.T, other *member, timeout time.Duration) {
	t.Helper()
	netlab.Eventually(t, timeout, func() error {
		if !m.peer(t, other).Direct.IsValid() || !other.peer(t, m).Direct.IsValid() {
			return fmt.Errorf("%s and %s still use the relay", m.name, other.name)
		}
		return nil
	})
}

// mustPing requires an answer from another member, soon.
func (m *member) mustPing(t *testing.T, other *member) {
	t.Helper()
	netlab.Eventually(t, 10*time.Second, func() error {
		_, err := m.Try(m.command("ping", "-count", "1", other.name)...)
		return err
	})
}

func (m *member) mustNotPing(t *testing.T, other *member) {
	t.Helper()
	if out, err := m.Try("ping", "-n", "-c", "2", "-i", "0.2", "-W", "1", other.ip.String()); err == nil {
		t.Errorf("%s gets an answer from %s:\n%s", m.name, other.name, out)
	}
}

const allowPing = `{"from": ["*"], "to": ["*"], "allow": ["icmp"]}`

func TestMembers(t *testing.T) {
	h := newHeadquarters(t)
	laptop, phone, web := h.join(t, "laptop"), h.join(t, "phone"), h.join(t, "web", "-tag", "server")
	members := []*member{laptop, phone, web}
	laptop.mustNotPing(t, web) // There is no policy yet.
	h.setPolicy(t, allowPing)
	for _, from := range members {
		for _, to := range members {
			if from != to {
				from.mustPing(t, to)
			}
		}
	}

	// Without the server, the mesh works as before. Members can even restart.
	h.server.Stop(t)
	laptop.mustPing(t, web)
	laptop.ctl(t, "down")
	if out, err := laptop.Try("ip", "link", "show", "mesh0"); err == nil {
		t.Errorf("the interface still exists after \"down\":\n%s", out)
	}
	if out := laptop.ctl(t, "up"); !strings.Contains(out, "no connection to the server") {
		t.Errorf("\"up\" doesn't say that the server is away: %s", out)
	}
	laptop.mustPing(t, web)
	web.mustPing(t, laptop)

	// A stolen laptop loses access, but nobody else does.
	h.startServer(t)
	h.admin(t, "revoke", "laptop")
	// The server was away for a while, so web may take its time to try again.
	netlab.Eventually(t, 30*time.Second, func() error {
		if out := web.ctl(t, "status"); strings.Contains(out, "laptop") {
			return fmt.Errorf("web still knows the laptop:\n%s", out)
		}
		return nil
	})
	laptop.mustNotPing(t, web)
	phone.mustPing(t, web)
}

// TestNeighbour has a computer on the same network, but not in the mesh, talk to a member's
// address in the mesh. Its packets don't pass through the tunnel.
func TestNeighbour(t *testing.T) {
	h := newHeadquarters(t)
	laptop, web := h.join(t, "laptop"), h.join(t, "web")
	h.setPolicy(t, allowPing)
	laptop.mustPing(t, web)
	web.Run(t, "ping", "-n", "-c", "1", "-W", "1", web.ip.String())

	neighbour := h.internet.Host(t)
	neighbour.Run(t, "ping", "-n", "-c", "1", "-W", "1", web.IP.String())
	neighbour.Run(t, "ip", "route", "add", web.ip.String(), "via", web.IP.String())
	mustNotReach := func(when string) {
		t.Helper()
		if out, err := neighbour.Try("ping", "-n", "-c", "2", "-i", "0.2", "-W", "1", web.ip.String()); err == nil {
			t.Errorf("a neighbour can reach the address in the mesh %s:\n%s", when, out)
		}
	}
	mustNotReach("at first")

	// Many firewalls do this when they are reloaded.
	web.Run(t, "nft", "flush", "ruleset")
	netlab.Eventually(t, 15*time.Second, func() error {
		if out := web.Run(t, "nft", "list", "tables"); !strings.Contains(out, "meshvpn") {
			return errors.New("the rules are still missing")
		}
		return nil
	})
	mustNotReach("after its firewall was reloaded")

	// It can't pretend to be a member either.
	socket := web.ListenUDP(t, netip.AddrPortFrom(web.IP, 9000))
	neighbour.Run(t, "ip", "address", "add", laptop.ip.String()+"/32", "dev", "lo")
	for _, source := range []netip.Addr{laptop.ip, neighbour.IP} {
		sender := neighbour.ListenUDP(t, netip.AddrPortFrom(source, 0))
		if _, err := sender.WriteToUDPAddrPort([]byte("hello"), netip.AddrPortFrom(web.IP, 9000)); err != nil {
			t.Fatal(err)
		}
	}
	if err := socket.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, source, err := socket.ReadFromUDPAddrPort(make([]byte, 100))
	if err != nil || source.Addr() != neighbour.IP {
		t.Errorf("the first packet to arrive is from %v (%v), want %v", source, err, neighbour.IP)
	}

	web.ctl(t, "down")
	if out := web.Run(t, "nft", "list", "tables"); strings.Contains(out, "meshvpn") {
		t.Errorf("rules are left after \"down\":\n%s", out)
	}
}

// TestPolicyChange withdraws the permission for one of two connections that are in use.
func TestPolicyChange(t *testing.T) {
	h := newHeadquarters(t)
	laptop, web := h.join(t, "laptop"), h.join(t, "web")
	h.setPolicy(t, allowPing+`, {"from": ["laptop"], "to": ["web"], "allow": ["tcp:8001-8002"]}`)
	laptop.mustPing(t, web)
	kept, withdrawn := laptop.dialEcho(t, web, 8001), laptop.dialEcho(t, web, 8002)
	for _, c := range []*net.TCPConn{kept, withdrawn} {
		if err := echo(c, time.Second); err != nil {
			t.Fatal(err)
		}
	}

	stop := make(chan struct{})
	result := make(chan error, 1)
	rounds := 0
	go func() {
		for {
			select {
			case <-stop:
				result <- nil
				return
			default:
			}
			if err := echo(kept, time.Second); err != nil {
				result <- err
				return
			}
			rounds++
		}
	}()
	time.Sleep(200 * time.Millisecond)
	h.setPolicy(t, allowPing+`, {"from": ["laptop"], "to": ["web"], "allow": ["tcp:8001"]}`)
	netlab.Eventually(t, 5*time.Second, func() error {
		if echo(withdrawn, 300*time.Millisecond) == nil {
			return errors.New("a connection still works without permission")
		}
		return nil
	})
	time.Sleep(200 * time.Millisecond)
	close(stop)
	if err := <-result; err != nil {
		t.Errorf("a permitted connection was interrupted after %d rounds: %v", rounds, err)
	}
	t.Logf("%d round trips on the permitted connection during the change", rounds)
}

// dialEcho connects to a server on another member that sends back whatever it receives.
func (m *member) dialEcho(t *testing.T, server *member, port uint16) *net.TCPConn {
	t.Helper()
	address := netip.AddrPortFrom(server.ip, port)
	listener := server.ListenTCP(t, address)
	go func() {
		if conn, err := listener.Accept(); err == nil {
			defer conn.Close()
			io.Copy(conn, conn)
		}
	}()
	return m.DialTCP(t, address)
}

// echo makes one round trip.
func echo(conn net.Conn, timeout time.Duration) error {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if _, err := conn.Write([]byte("hello")); err != nil {
		return err
	}
	_, err := io.ReadFull(conn, make([]byte, 5))
	return err
}
