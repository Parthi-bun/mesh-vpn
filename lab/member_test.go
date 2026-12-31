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
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	meshnode "github.com/Parthi-bun/mesh-vpn/internal/node"
	"github.com/Parthi-bun/mesh-vpn/lab/netlab"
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
		m.checkLog(t)
		if t.Failed() {
			t.Logf("log of %s:\n%s", name, m.log(t))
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
	if name == "up" {
		m.checkLog(t) // The next one replaces it.
	}
	return m.Run(t, m.command(name, args...)...)
}

func (m *member) log(t *testing.T) string {
	t.Helper()
	log, err := os.ReadFile(filepath.Join(m.state, "meshd.log"))
	if err != nil {
		t.Error(err)
	}
	return string(log)
}

// checkLog looks for reports of the race detector. Nobody sees the exit status of a meshd that
// runs in the background.
func (m *member) checkLog(t *testing.T) {
	t.Helper()
	if strings.Contains(m.log(t), "DATA RACE") {
		t.Errorf("there is a data race in the meshd of %s", m.name)
	}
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
		// On its own, ping would wait ten seconds for an answer that was lost.
		_, err := m.Try(append([]string{"timeout", "2"}, m.command("ping", "-count", "1", other.name)...)...)
		return err
	})
}

func (m *member) mustNotPing(t *testing.T, other *member) {
	t.Helper()
	mustNotPing(t, m.Namespace, other.ip.String())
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
	if out, err := laptop.Try(laptop.command("up", "-metrics", "127.0.0.1:9586")...); err == nil {
		t.Errorf("\"up\" ignores an option without a word, because the VPN is on already: %s", out)
	}
	laptop.ctl(t, "down")
	if out, err := laptop.Try("ip", "link", "show", "mesh0"); err == nil {
		t.Errorf("the interface still exists after \"down\":\n%s", out)
	}
	if out := laptop.ctl(t, "up", "-metrics", "127.0.0.1:9586"); !strings.Contains(out, "no connection to the server") {
		t.Errorf("\"up\" doesn't say that the server is away: %s", out)
	}
	if out := laptop.Run(t, "curl", "-sS", "http://127.0.0.1:9586/metrics"); !strings.Contains(out, "meshvpn_server_connected 0\n") {
		t.Errorf("the metrics don't say that the server is away:\n%s", out)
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

	// It turns up again. Without its old state, it can become a new member with the same name.
	laptop.ctl(t, "down")
	h.joinFrom(t, laptop.Host, "laptop").mustPing(t, web)
}

// TestLargePings has every ping and its answer travel in 35 fragments. The filter only lets the later ones
// pass after the first, so they mustn't overtake it inside the tunnel.
func TestLargePings(t *testing.T) {
	h := newHeadquarters(t)
	h.setPolicy(t, allowPing)
	laptop, web := h.join(t, "laptop"), h.join(t, "web")
	laptop.mustPing(t, web)
	laptop.mustConnectDirectly(t, web, 10*time.Second)
	out := laptop.Run(t, "ping", "-n", "-c", "100", "-i", "0.02", "-W", "2", "-s", "48000", web.ip.String())
	if !strings.Contains(out, " 0% packet loss") {
		t.Errorf("large pings were lost:\n%s", out)
	}
}

// TestOtherVPN connects two computers with the kernel's WireGuard, and blocks every other direct way between
// them. Their mesh has to use the relay, because two VPNs that take any path could end up inside each other.
func TestOtherVPN(t *testing.T) {
	h := newHeadquarters(t)
	h.setPolicy(t, allowPing)
	computers := []*netlab.Host{h.internet.Host(t), h.internet.Host(t)}
	var keys []string
	for _, c := range computers {
		keys = append(keys, strings.TrimSpace(c.Run(t, "wg", "genkey")))
	}
	for i, c := range computers {
		peer := 1 - i
		c.Run(t, "sh", "-e", "-c", `
			ip link add other type wireguard
			peer=$(echo "$2" | wg pubkey)
			echo "$1" | wg set other listen-port 51820 private-key /dev/stdin \
				peer "$peer" allowed-ips 10.9.0.0/24 endpoint "$3:51820"
			ip address add "$4/24" dev other
			ip link set other up
			nft add table inet test
			nft add chain inet test input "{ type filter hook input priority 0; }"
			nft add rule inet test input ip saddr "$3" udp dport != 51820 drop`,
			"sh", keys[i], keys[peer], computers[peer].IP.String(), fmt.Sprintf("10.9.0.%d", i+1))
	}
	computers[0].Run(t, "ping", "-n", "-c", "1", "-W", "2", "10.9.0.2")

	laptop, web := h.joinFrom(t, computers[0], "laptop"), h.joinFrom(t, computers[1], "web")
	laptop.mustPing(t, web)
	time.Sleep(3 * time.Second) // Usually, a path is found in much less than one.
	if direct := laptop.peer(t, web).Direct; direct.IsValid() {
		t.Errorf("the mesh uses the other VPN, by way of %s", direct)
	}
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
	mustNotPing(t, neighbour.Namespace, web.ip.String())

	// Many firewalls do this when they are reloaded.
	web.Run(t, "nft", "flush", "ruleset")
	netlab.Eventually(t, 15*time.Second, func() error {
		if out := web.Run(t, "nft", "list", "tables"); !strings.Contains(out, "meshvpn") {
			return errors.New("the rules are still missing")
		}
		return nil
	})
	mustNotPing(t, neighbour.Namespace, web.ip.String())

	// It can't pretend to be a member either.
	socket := web.ListenUDP(t, netip.AddrPortFrom(web.IP, 9000))
	neighbour.Run(t, "ip", "address", "add", laptop.ip.String()+"/32", "dev", "lo")
	for _, source := range []netip.Addr{laptop.ip, neighbour.IP} {
		sender := neighbour.ListenUDP(t, netip.AddrPortFrom(source, 0))
		if _, err := sender.WriteToUDPAddrPort([]byte("hello"), netip.AddrPortFrom(web.IP, 9000)); err != nil {
			t.Fatal(err)
		}
	}
	if err := socket.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var sources []netip.Addr
	for {
		_, source, err := socket.ReadFromUDPAddrPort(make([]byte, 100))
		if errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		sources = append(sources, source.Addr())
	}
	if want := []netip.Addr{neighbour.IP}; !slices.Equal(sources, want) {
		t.Errorf("packets have arrived from %v, want %v", sources, want)
	}

	web.ctl(t, "down")
	if out := web.Run(t, "nft", "list", "tables"); strings.Contains(out, "meshvpn") {
		t.Errorf("rules are left after \"down\":\n%s", out)
	}
}

// TestForeignRoute has the laptop's network claim that it can reach another member, as any DHCP
// server can. Packets for that member must not leave the laptop without encryption.
func TestForeignRoute(t *testing.T) {
	h := newHeadquarters(t)
	laptop, web := h.join(t, "laptop"), h.join(t, "web")
	h.setPolicy(t, allowPing)
	laptop.mustPing(t, web)

	neighbour := h.internet.Host(t)
	neighbour.Run(t, "ip", "address", "add", web.ip.String()+"/32", "dev", "lo")
	listener := neighbour.ListenUDP(t, netip.AddrPortFrom(web.ip, 9000))
	laptop.Run(t, "ip", "route", "add", web.ip.String(), "via", neighbour.IP.String())
	program := laptop.ListenUDP(t, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
	leaks := func() bool {
		t.Helper()
		_, sendErr := program.WriteToUDPAddrPort([]byte("a secret"), netip.AddrPortFrom(web.ip, 9000))
		if err := listener.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		_, _, err := listener.ReadFromUDPAddrPort(make([]byte, 100))
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		t.Logf("sending: %v, receiving: %v", sendErr, err)
		return err == nil
	}
	if leaks() {
		t.Error("a packet for a member has left outside of the tunnel")
	}
	laptop.ctl(t, "down")
	if !leaks() {
		t.Error("the packet doesn't even arrive without the VPN, so this test proves nothing")
	}
}

// TestPolicyChange withdraws the permission for one of two connections that are in use.
func TestPolicyChange(t *testing.T) {
	h := newHeadquarters(t)
	laptop, web := h.join(t, "laptop"), h.join(t, "web")
	h.setPolicy(t, allowPing+`, {"from": ["laptop"], "to": ["web"], "allow": ["tcp:8001-8002"]}`)
	laptop.mustPing(t, web)

	// Each of them makes one round trip after the other. If one stops, it stays connected and
	// keeps trying, so a permission that is still there would show.
	var kept, withdrawn atomic.Int64
	for port, rounds := range map[uint16]*atomic.Int64{8001: &kept, 8002: &withdrawn} {
		connection := laptop.dialEcho(t, web, port)
		go func() {
			for echo(connection, 30*time.Second) == nil {
				rounds.Add(1)
			}
		}()
	}
	mustContinue := func(what string, rounds *atomic.Int64) {
		t.Helper()
		before := rounds.Load()
		netlab.Eventually(t, time.Second, func() error {
			if rounds.Load() < before+10 {
				return fmt.Errorf("the %s connection is stuck after %d round trips", what, before)
			}
			return nil
		})
	}
	mustContinue("first", &kept)
	mustContinue("second", &withdrawn)

	h.setPolicy(t, allowPing+`, {"from": ["laptop"], "to": ["web"], "allow": ["tcp:8001"]}`)
	time.Sleep(2 * time.Second) // The policy has to reach web.
	before := withdrawn.Load()
	for range 10 {
		mustContinue("permitted", &kept)
		time.Sleep(200 * time.Millisecond)
	}
	if after := withdrawn.Load(); after != before {
		t.Errorf("%d more round trips without permission", after-before)
	}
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
