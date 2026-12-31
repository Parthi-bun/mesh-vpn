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
	path := filepath.Join(dir, "notify")
	socket, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	t.Setenv("NOTIFY_SOCKET", path)

	Ready(slog.New(slog.DiscardHandler))

	socket.SetReadDeadline(time.Now().Add(5 * time.Second))
	message := make([]byte, 100)
	n, err := socket.Read(message)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(message[:n]); got != "READY=1" {
		t.Errorf("systemd was told %q", got)
	}
}

func TestReadyWithoutSystemd(t *testing.T) {
	var log bytes.Buffer
	t.Setenv("NOTIFY_SOCKET", "")
	Ready(slog.New(slog.NewTextHandler(&log, nil)))
	if log.Len() > 0 {
		t.Errorf("there is nobody to tell, but the log says: %s", &log)
	}

	t.Setenv("NOTIFY_SOCKET", filepath.Join(t.TempDir(), "missing"))
	Ready(slog.New(slog.NewTextHandler(&log, nil)))
	if !strings.Contains(log.String(), "can't tell systemd") {
		t.Error("the log doesn't say that systemd can't be told")
	}
}
