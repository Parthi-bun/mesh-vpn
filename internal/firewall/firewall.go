// Package firewall separates the mesh from the other networks that a computer is in.
//
// Without it, a computer on the same Wi-Fi could send packets to a node's address in the mesh
// directly, or pretend to be a member. Such packets would never pass through the tunnel, where the
// mesh's own rules are enforced. And if the Wi-Fi claimed to know the way to a member, packets for
// that member would go there, without encryption.
package firewall

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// lockDir is in a place that the system empties when the computer starts. If meshd runs as a service, the
// directory belongs to its user.
var lockDir = "/var/run/meshvpn"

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
	process *exec.Cmd
	input   io.Closer // It ends together with this process.
	done    chan error
	script  string
	args    []string
}

// waitForEnd is the beginning of a cleaner's script. A service manager that stops all processes
// of a service at once must not stop this one too early.
const waitForEnd = `
trap '' TERM
while read -r line; do :; done
`

// startCleaner starts a process that waits, and then runs a script for the shell.
//
// It holds the lock on the rules as well, until they are gone. Otherwise a new process could put
// its own in place right after a crash, and then lose them to the cleaner of the old one.
func startCleaner(lock *os.File, script string, args ...string) (*cleaner, error) {
	c := &cleaner{done: make(chan error, 1), script: script, args: args}
	c.process = shell(context.Background(), waitForEnd+script, args)
	c.process.ExtraFiles = []*os.File{lock}
	// Ctrl-C in a terminal goes to all processes of a session, and must not stop this one either.
	c.process.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var err error
	if c.input, err = c.process.StdinPipe(); err != nil {
		return nil, err
	}
	if err := c.process.Start(); err != nil {
		return nil, err
	}
	go func() { c.done <- c.process.Wait() }()
	return c, nil
}

// clean has the process do its work now.
func (c *cleaner) clean() error {
	c.input.Close()
	ctx, cancel := context.WithTimeout(context.Background(), cleanUpTimeout)
	defer cancel()
	select {
	case err := <-c.done:
		if err != nil {
			err = shell(ctx, c.script, c.args).Run() // Somebody may have killed the process.
		}
		if err != nil {
			return fmt.Errorf("removing the firewall rules: %w", err)
		}
		return nil
	case <-ctx.Done():
		return errors.New("removing the firewall rules takes too long")
	}
}

// shell returns a command that runs a script. Its complaints end up in the log.
func shell(ctx context.Context, script string, args []string) *exec.Cmd {
	command := exec.CommandContext(ctx, "/bin/sh", append([]string{"-c", script, "sh"}, args...)...)
	command.Stderr = os.Stderr
	return command
}

// acquire returns a lock that nobody else can get until every process has closed it. The empty
// file stays, because a new one with the same name would have a lock of its own. If root uses the
// directory of a service, a link in there must not lead to a file anywhere else.
func acquire(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(fmt.Errorf("another process protects the same address: %w", err), file.Close())
	}
	return file, nil
}
