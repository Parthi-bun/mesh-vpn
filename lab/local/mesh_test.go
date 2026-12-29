//go:build lab

// Package local tests the VPN on the computer that it runs on. Start it with run.sh.
package local

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"meshvpn/internal/control"
	"meshvpn/internal/device"
	"meshvpn/internal/names"
	"meshvpn/internal/node"
)

var programs = flag.String("programs", "", "`directory` with the programs to test")

func TestMain(m *testing.M) {
	flag.Parse()
	if *programs == "" || os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "start these tests with lab/local/run.sh")
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func try(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		err = fmt.Errorf("%s %s: %w\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out), err
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := try(name, args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// linesWith returns the lines that contain a certain text.
func linesWith(text, lines string) []string {
	return slices.DeleteFunc(slices.Collect(strings.Lines(lines)), func(line string) bool {
		return !strings.Contains(line, text)
	})
}

// eventually repeats a check until it succeeds.
func eventually(t *testing.T, timeout time.Duration, check func() error) {
	t.Helper()
	for start := time.Now(); ; time.Sleep(50 * time.Millisecond) {
		err := check()
		if err == nil {
			return
		}
		if time.Since(start) > timeout {
			t.Fatalf("after %v: %v", timeout, err)
		}
	}
}

// mesh has two members: this computer, and a mirror inside the test.
type mesh struct {
	dir         string
	server      string // Its host and port.
	own, mirror netip.Addr
}

func (m *mesh) state() string { return filepath.Join(m.dir, "state") }

func (m *mesh) ctl(command string, args ...string) (string, error) {
	return try(filepath.Join(*programs, "meshctl"), append([]string{command, "-state", m.state()}, args...)...)
}

var meshURL = regexp.MustCompile(`mesh://\S+`)

func newMesh(t *testing.T) *mesh {
	t.Helper()
	// Paths of sockets have to be short, unlike those of t.TempDir.
	dir, err := os.MkdirTemp("/tmp", "meshvpn-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	m := &mesh{dir: dir}
	admin := func(command string, args ...string) string {
		t.Helper()
		file := filepath.Join(dir, "admin.json")
		return run(t, filepath.Join(*programs, "meshctl"), append([]string{"admin", command, "-file", file}, args...)...)
	}
	publicKey, _, _ := strings.Cut(admin("init"), "\n")
	admin("connect", m.startServer(t, publicKey))
	policy := filepath.Join(dir, "policy.json")
	const everything = `{"rules": [{"from": ["*"], "to": ["*"], "allow": ["icmp", "tcp:1-65535", "udp:1-65535"]}]}`
	if err := os.WriteFile(policy, []byte(everything), 0o600); err != nil {
		t.Fatal(err)
	}
	admin("policy", policy)

	t.Cleanup(func() {
		if log, err := os.ReadFile(filepath.Join(m.state(), "meshd.log")); t.Failed() || strings.Contains(string(log), "DATA RACE") {
			t.Errorf("log of meshd: %v\n%s", err, log)
		}
	})
	up := exec.Command(filepath.Join(*programs, "meshctl"), "up", "-state", m.state())
	up.Stdin = strings.NewReader(meshURL.FindString(admin("invite", "local")))
	out, err := up.CombinedOutput()
	if err != nil {
		t.Fatalf("meshctl up: %v\n%s", err, out)
	}
	t.Cleanup(func() { m.ctl("down") }) // It may be down already.
	fields := strings.Fields(string(out))
	if m.own, err = netip.ParseAddr(fields[len(fields)-1]); err != nil {
		t.Fatalf("meshctl up printed %q", out)
	}
	m.startMirror(t, meshURL.FindString(admin("invite", "mirror")))
	return m
}

// mustNoticeMove requires that meshd soon believes that it is in another network now.
func (m *mesh) mustNoticeMove(t *testing.T) {
	t.Helper()
	eventually(t, 5*time.Second, func() error {
		log, err := os.ReadFile(filepath.Join(m.state(), "meshd.log"))
		if err == nil && !strings.Contains(string(log), "starting over in another network") {
			return errors.New("meshd hasn't noticed the move")
		}
		return err
	})
}

// startServer returns the address of the coordination server.
func (m *mesh) startServer(t *testing.T, admin string) string {
	t.Helper()
	unused, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m.server = unused.Addr().String()
	unused.Close()
	logPath := filepath.Join(m.dir, "server.log")
	log, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	server := exec.Command(filepath.Join(*programs, "mesh-control"), "-admin", admin, "-host", m.server, "-data", filepath.Join(m.dir, "server"))
	server.Stderr = log
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		server.Process.Signal(os.Interrupt)
		server.Wait()
	})
	var url string
	eventually(t, 10*time.Second, func() error {
		text, err := os.ReadFile(logPath)
		if url = meshURL.FindString(string(text)); url == "" {
			return fmt.Errorf("the server isn't ready: %w\n%s", err, text)
		}
		return nil
	})
	return url
}

// startMirror adds the other member.
func (m *mesh) startMirror(t *testing.T, joinKey string) {
	t.Helper()
	key, err := control.ParseJoinKey(joinKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(m.dir, "mirror")
	if err := node.Join(t.Context(), dir, key); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	opened, done := make(chan netip.Addr, 1), make(chan error, 1)
	go func() {
		done <- node.Run(ctx, node.Config{
			Dir: dir,
			MTU: 1420,
			OpenTUN: func(address netip.Prefix) (device.TUN, error) {
				opened <- address.Addr()
				return newMirror(), nil
			},
			Log: slog.New(slog.DiscardHandler),
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("the mirror: %v", err)
		}
	})
	select {
	case m.mirror = <-opened:
	case <-time.After(10 * time.Second):
		t.Fatal("the mirror doesn't start")
	}
}

// mirror stands in for the network interface of the other member. It returns all packets with
// their two addresses swapped. So whatever this computer sends to the other member comes back as
// if that one had sent it, and it talks to itself through two members, in both directions.
// Checksums stay valid, because they don't depend on the order of the addresses.
type mirror struct {
	packets chan []byte
	closed  context.Context
	close   context.CancelFunc
}

func newMirror() *mirror {
	m := &mirror{packets: make(chan []byte, 1000)}
	m.closed, m.close = context.WithCancel(context.Background())
	return m
}

func (m *mirror) Write(packet []byte) (int, error) {
	reflected := append([]byte(nil), packet...)
	copy(reflected[12:16], packet[16:20])
	copy(reflected[16:20], packet[12:16])
	select {
	case m.packets <- reflected:
	default: // Drop it, like any network would.
	}
	return len(packet), nil
}

func (m *mirror) Read(b []byte) (int, error) {
	select {
	case packet := <-m.packets:
		return copy(b, packet), nil
	case <-m.closed.Done():
		return 0, os.ErrClosed
	}
}

func (m *mirror) Close() error { m.close(); return nil }

// ping sends a packet to a computer, which may be given as an address or a name.
func ping(host string) error {
	_, err := try("ping", append(slices.Clone(pingOptions), "-c", "1", host)...)
	return err
}

// mustPing requires that the other member can be reached, and by its name as well.
func (m *mesh) mustPing(t *testing.T) {
	t.Helper()
	eventually(t, 15*time.Second, func() error {
		status, err := node.GetStatus(t.Context(), m.state())
		if err != nil || !status.Relay || len(status.Peers) != 1 || !status.Peers[0].Online {
			return fmt.Errorf("the other member isn't online: %+v (error: %v)", status, err)
		}
		return nil
	})
	if err := ping(m.mirror.String()); err != nil {
		t.Error(err)
	}
	// The system may need a moment until it has taken in the new settings.
	eventually(t, 5*time.Second, func() error { return ping("mirror." + names.Domain) })
}

// kill ends meshd in a way that leaves it no time to clean up.
func (m *mesh) kill(t *testing.T) {
	t.Helper()
	run(t, "pkill", "-KILL", "-f", "meshd -state "+m.state())
}

var errStillThere = errors.New("something is left")

func mustBeClean(t *testing.T, before string) {
	t.Helper()
	eventually(t, 5*time.Second, func() error {
		if after := traces(t); after != before {
			return fmt.Errorf("%w. Before:\n%s\nAfter:\n%s", errStillThere, before, after)
		}
		return nil
	})
}
