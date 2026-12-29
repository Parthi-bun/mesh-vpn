package command

import (
	"strings"
	"testing"
	"time"
)

func TestRun(t *testing.T) {
	out, err := Run(t.Context(), "hello", "sh", "-c", "cat; echo ' to you' >&2")
	if err != nil || out != "hello to you\n" {
		t.Errorf("Run() = %q, %v", out, err)
	}
	_, err = Run(t.Context(), "", "sh", "-c", "echo this is broken; exit 3")
	if err == nil || !strings.Contains(err.Error(), "exit status 3: this is broken") {
		t.Errorf("the error doesn't say what happened: %v", err)
	}
}

// TestTimeout has a command that would block everything behind it.
func TestTimeout(t *testing.T) {
	defer func(normal time.Duration) { timeout = normal }(timeout)
	timeout = 10 * time.Millisecond
	if _, err := Run(t.Context(), "", "sleep", "3"); err == nil {
		t.Errorf("a command may take longer than %v", timeout)
	}
}
