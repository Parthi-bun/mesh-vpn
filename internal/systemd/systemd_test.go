package systemd

import (
	"bytes"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReady(t *testing.T) {
	dir, err := os.MkdirTemp("", "systemd") // The name of a socket has to be short.
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	setSocket(t, filepath.Join(dir, "notify"))
	systemd, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer systemd.Close()

	Ready(slog.New(slog.DiscardHandler))

	systemd.SetReadDeadline(time.Now().Add(5 * time.Second))
	message := make([]byte, 100)
	n, err := systemd.Read(message)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(message[:n]); got != "READY=1" {
		t.Errorf("systemd was told %q", got)
	}
}

func TestReadyWithoutSystemd(t *testing.T) {
	var log bytes.Buffer
	setSocket(t, "")
	Ready(slog.New(slog.NewTextHandler(&log, nil)))
	if log.Len() > 0 {
		t.Errorf("there is nobody to tell, but the log says: %s", &log)
	}

	setSocket(t, filepath.Join(t.TempDir(), "missing"))
	Ready(slog.New(slog.NewTextHandler(&log, nil)))
	if !strings.Contains(log.String(), "can't tell systemd") {
		t.Error("the log doesn't say that systemd can't be told")
	}
}

// setSocket replaces the socket until the end of the test.
func setSocket(t *testing.T, path string) {
	before := socket
	socket = path
	t.Cleanup(func() { socket = before })
}

// TestSocketStaysHere makes sure that programs that this one starts don't get the socket.
func TestSocketStaysHere(t *testing.T) {
	const variable, value = "NOTIFY_SOCKET", "/run/systemd/notify"
	t.Setenv(variable, value)
	if got := take(variable); got != value {
		t.Errorf("take() = %q, want %q", got, value)
	}
	if left, there := os.LookupEnv(variable); there {
		t.Errorf("%s is still in the environment: %q", variable, left)
	}
}
