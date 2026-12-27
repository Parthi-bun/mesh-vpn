package netlab

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Process is a command that runs in the background until the test ends. Its output
// goes to a file, so that a noisy daemon can't block on an unread pipe or grow the
// test runner's heap.
type Process struct {
	cmd  *exec.Cmd
	path string
	done chan struct{}
	err  error // read only after done closes
}

// Start runs a command in the background. When the test ends, the process is asked to
// stop, and its output becomes part of the log if the test failed.
func (ns *Namespace) Start(t *testing.T, args ...string) *Process {
	t.Helper()
	cmd := exec.Command("ip", append([]string{"netns", "exec", ns.Name}, args...)...)
	path := filepath.Join(t.TempDir(), "output")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Start(); err != nil {
		t.Fatalf("%s: %v", cmd, err)
	}
	p := &Process{cmd: cmd, path: path, done: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		close(p.done)
	}()
	t.Cleanup(func() {
		p.Stop(t)
		if t.Failed() {
			t.Logf("%s:\n%s", cmd, p.Log(t))
		}
	})
	return p
}

// Log returns everything that the process has written so far.
func (p *Process) Log(t *testing.T) string {
	t.Helper()
	out, err := os.ReadFile(p.path)
	if err != nil {
		t.Fatalf("%s: %v", p.cmd, err)
	}
	return string(out)
}

// Wait waits for a process that ends by itself, and requires it to succeed. Daemons
// don't need it: they are stopped when the test ends.
func (p *Process) Wait(t *testing.T, timeout time.Duration) {
	t.Helper()
	select {
	case <-p.done:
		if p.err != nil {
			t.Fatalf("%s: %v", p.cmd, p.err)
		}
	case <-time.After(timeout):
		t.Fatalf("%s: still running after %s", p.cmd, timeout)
	}
}

// CheckRunning ends the test if a daemon has exited.
func (p *Process) CheckRunning(t *testing.T) {
	t.Helper()
	select {
	case <-p.done:
		t.Fatalf("%s exited early: %v", p.cmd, p.err)
	default:
	}
}

// Stop asks the process to end, and requires that it does so without an error.
func (p *Process) Stop(t *testing.T) {
	t.Helper()
	err := p.cmd.Process.Signal(syscall.SIGTERM)
	if err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Errorf("stopping %s: %v", p.cmd, err)
	}
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		t.Errorf("%s did not stop on SIGTERM", p.cmd)
		_ = p.cmd.Process.Kill()
		<-p.done
	}
	// The race detector reports what it found through the exit status.
	if p.err != nil {
		t.Errorf("%s: %v", p.cmd, p.err)
	}
}
