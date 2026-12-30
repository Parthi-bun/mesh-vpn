package firewall

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestCleaner has a slow cleaner. A new process must not get the lock before the old rules are
// gone, or it would lose its own to that cleaner.
func TestCleaner(t *testing.T) {
	dir := t.TempDir()
	rules, name := filepath.Join(dir, "rules"), filepath.Join(dir, "lock")
	if err := os.WriteFile(rules, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	lock, err := acquire(name)
	if err != nil {
		t.Fatal(err)
	}
	cleaner, err := startCleaner(lock, `sleep 0.2; rm "$1"`, rules)
	if err != nil {
		t.Fatal(err)
	}
	lock.Close()
	if _, err := os.Stat(rules); err != nil {
		t.Errorf("the rules are gone too early: %v", err)
	}

	cleaner.input.Close() // This is all that a crash does.
	for {
		if lock, err = acquire(name); err == nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	lock.Close()
	if _, err := os.Stat(rules); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a new process can get the lock before the old rules are gone (%v)", err)
	}
	if err := cleaner.clean(); err != nil {
		t.Error(err)
	}
}

// TestKilledCleaner kills the process that should remove the rules. Then somebody else has to.
func TestKilledCleaner(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules")
	if err := os.WriteFile(rules, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	lock, err := acquire(filepath.Join(dir, "lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	cleaner, err := startCleaner(lock, `rm "$1"`, rules)
	if err != nil {
		t.Fatal(err)
	}
	if err := cleaner.process.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cleaner.clean(); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(rules); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the rules are still there (%v)", err)
	}
}

// TestSignals sends the cleaner what ends other processes. A service manager sends SIGTERM to all
// processes of a service, and Ctrl-C reaches the whole process group.
func TestSignals(t *testing.T) {
	// The shell needs a moment until it ignores the signal, and nobody can tell when it is ready.
	const longest = time.Second
	for delay := 10 * time.Millisecond; ; delay *= 4 {
		err := signalCleaner(t, delay)
		if err == nil {
			break
		}
		if delay > longest {
			t.Fatalf("SIGTERM after %v has ended the cleaner: %v", delay, err)
		}
	}
}

// signalCleaner returns how a cleaner ends if it gets SIGTERM after a while, and this process then
// crashes.
func signalCleaner(t *testing.T, delay time.Duration) error {
	t.Helper()
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules")
	if err := os.WriteFile(rules, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	lock, err := acquire(filepath.Join(dir, "lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	cleaner, err := startCleaner(lock, `rm "$1"`, rules)
	if err != nil {
		t.Fatal(err)
	}
	pid := cleaner.process.Process.Pid
	if group, err := syscall.Getpgid(pid); err != nil || group == syscall.Getpgrp() {
		t.Errorf("Ctrl-C reaches the cleaner as well (%v)", err)
	}
	time.Sleep(delay)
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		t.Error(err)
	}
	cleaner.input.Close()
	if err := <-cleaner.done; err != nil {
		return err
	}
	if _, err := os.Stat(rules); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the rules are still there (%v)", err)
	}
	return nil
}

// TestAcquireFollowsNoLink has a service with fewer rights than root put a link in the place of the lock.
func TestAcquireFollowsNoLink(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "lock")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if lock, err := acquire(link); err == nil {
		lock.Close()
		t.Error("acquire() followed a link")
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("acquire() created a file somewhere else (%v)", err)
	}
}
