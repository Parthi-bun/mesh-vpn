package firewall

import (
	"errors"
	"os"
	"path/filepath"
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
