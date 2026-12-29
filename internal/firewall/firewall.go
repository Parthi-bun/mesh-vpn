// Package firewall separates the mesh from the other networks that a computer is in.
//
// Without it, a computer on the same Wi-Fi could send packets to a node's address in the mesh
// directly, or pretend to be a member. Such packets would never pass through the tunnel, where the
// mesh's own rules are enforced. And if the Wi-Fi claimed to know the way to a member, packets for
// that member would go there, without encryption.
package firewall

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// Protect makes sure that packets for the address, and those from and to the network around it, only
// take one interface, which must exist already. It fails if another process does the same for this
// address.
func Protect(interfaceName string, address netip.Prefix, log *slog.Logger) (*Protection, error) {
	p, err := protect(interfaceName, address, log)
	if err != nil {
		return nil, fmt.Errorf("protecting %v from other networks: %w", address.Addr(), err)
	}
	return p, nil
}

// cleanUpTimeout is how long removing the rules may take.
const cleanUpTimeout = 10 * time.Second

// cleaner is a small second process. It removes the rules after this one has ended, even if that
// was a crash. The kernel would keep them.
type cleaner struct {
	input io.Closer // It ends together with this process.
	done  chan error
}

// waitForEnd is the beginning of a cleaner's script. A service manager that stops all processes
// of a service at once must not stop this one too early.
const waitForEnd = `
trap '' TERM
cat >/dev/null
`

// startCleaner starts a process that waits, and then runs a script for the shell.
//
// It holds the lock on the rules as well, until they are gone. Otherwise a new process could put
// its own in place right after a crash, and then lose them to the cleaner of the old one.
func startCleaner(lock *os.File, script string, args ...string) (*cleaner, error) {
	shell := exec.Command("/bin/sh", append([]string{"-c", waitForEnd + script, "sh"}, args...)...)
	shell.Stderr = os.Stderr
	shell.ExtraFiles = []*os.File{lock}
	// Ctrl-C in a terminal goes to all processes of a session, and must not stop this one either.
	shell.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	input, err := shell.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := shell.Start(); err != nil {
		return nil, err
	}
	c := &cleaner{input: input, done: make(chan error, 1)}
	go func() { c.done <- shell.Wait() }()
	return c, nil
}

// clean has the process do its work now.
func (c *cleaner) clean() error {
	c.input.Close()
	select {
	case err := <-c.done:
		if err != nil {
			return fmt.Errorf("removing the firewall rules: %w", err)
		}
		return nil
	case <-time.After(cleanUpTimeout):
		return errors.New("removing the firewall rules takes too long")
	}
}
