// Package netlab builds isolated Linux networks whose lifetime follows a test.
package netlab

import (
	"crypto/rand"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Namespace owns its links, addresses, routes and traffic control rules.
// Deleting it after its processes exit releases them all together.
type Namespace struct {
	Name string
}

// Name returns a random name for a namespace or an interface. It fits Linux's
// 15-byte interface limit, and doesn't collide with those of other test binaries
// that share the same /run directory.
func Name() string {
	return "ml" + rand.Text()[:12]
}

// New creates a namespace whose only link is the loopback device.
func New(t *testing.T) *Namespace {
	t.Helper()
	ns := &Namespace{Name: Name()}
	if _, err := run("ip", "netns", "add", ns.Name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := run("ip", "netns", "delete", ns.Name); err != nil {
			t.Error(err)
		}
	})
	ns.Run(t, "ip", "link", "set", "lo", "up")
	return ns
}

// Connect joins two namespaces with a virtual cable. Both ends are created directly
// in their namespaces, so names like "wan" can be reused in concurrent tests without
// touching the host's links.
func Connect(t *testing.T, a *Namespace, left string, b *Namespace, right string) {
	t.Helper()
	if _, err := run("ip", "link", "add", left, "netns", a.Name, "type", "veth",
		"peer", "name", right, "netns", b.Name); err != nil {
		t.Fatal(err)
	}
	a.Run(t, "ip", "link", "set", left, "up")
	b.Run(t, "ip", "link", "set", right, "up")
}

// Addr assigns an address. It skips IPv6 duplicate address detection, which would
// delay the test, because the test controls both ends of the link.
func (ns *Namespace) Addr(t *testing.T, dev, prefix string) {
	t.Helper()
	args := []string{"ip", "addr", "add", prefix, "dev", dev}
	if strings.Contains(prefix, ":") {
		args = append(args, "nodad")
	}
	ns.Run(t, args...)
}

// WaitLink waits for a daemon to create a device.
func (ns *Namespace) WaitLink(t *testing.T, dev string) {
	t.Helper()
	Eventually(t, 5*time.Second, func() error {
		_, err := ns.Try("ip", "link", "show", "dev", dev)
		return err
	})
}

// Netem makes the network behind a device worse, as described by tc-netem(8). Calling
// it again replaces the previous options.
func (ns *Namespace) Netem(t *testing.T, dev string, options ...string) {
	t.Helper()
	ns.Run(t, append([]string{"tc", "qdisc", "replace", "dev", dev, "root", "netem"}, options...)...)
}

// run executes a command on the host and includes its output in any error.
func run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s: %w\n%s", cmd, err, out)
	}
	return string(out), nil
}

// Try runs a command in the namespace. Use it for probes and expected failures: the
// error wraps the [exec.ExitError] with the exit status.
func (ns *Namespace) Try(args ...string) (string, error) {
	return run("ip", append([]string{"netns", "exec", ns.Name}, args...)...)
}

// Run runs a command in the namespace and returns its output. Failure ends the test.
func (ns *Namespace) Run(t *testing.T, args ...string) string {
	t.Helper()
	out, err := ns.Try(args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Eventually repeats a check until it succeeds. If it still fails after the timeout,
// the test ends with the last error.
func Eventually(t *testing.T, timeout time.Duration, check func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after %s: %v", timeout, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
