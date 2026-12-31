package node

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/Parthi-bun/mesh-vpn/internal/device"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
)

func TestStandaloneStatus(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	peer := noise.PublicKey{9}
	d, err := device.New(device.Config{
		PrivateKey: noise.GeneratePrivateKey(), MTU: 1420,
		Peers: []device.PeerConfig{{PublicKey: peer}},
	}, nil, nil, log)
	if err != nil {
		t.Fatal(err)
	}
	dir := newDir(t)
	closeStatus, err := ServeTunnelStatus(t.Context(), dir, "test0", d, log)
	if err != nil {
		t.Fatal(err)
	}
	defer closeStatus()
	status, err := GetStatus(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Standalone || status.Name != "test0" || len(status.Peers) != 1 ||
		status.Peers[0].Name != peer.String() || status.Peers[0].PostQuantum {
		t.Errorf("unexpected status: %+v", status)
	}
	if err := Stop(t.Context(), dir); err == nil || errors.Is(err, ErrNotRunning) {
		t.Errorf("stop through a read-only socket: %v", err)
	}
}

func TestEndlessStatus(t *testing.T) {
	dir := newDir(t)
	listener, err := listenLocal(dir)
	if err != nil {
		t.Fatal(err)
	}
	sent := make(chan int64)
	go http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"Name": "`)
		n, _ := io.Copy(w, endless{}) // Until nobody reads any more.
		sent <- n
	}))
	defer listener.Close()
	if _, err := GetStatus(t.Context(), dir); err == nil {
		t.Error("accepted a status without an end")
	}
	if n := <-sent; n > 2*maxStatusSize {
		t.Errorf("read %d bytes", n)
	}
}

// endless reads as the same letter again and again.
type endless struct{}

func (endless) Read(buffer []byte) (int, error) {
	for i := range buffer {
		buffer[i] = 'a'
	}
	return len(buffer), nil
}

func TestStatusDirectory(t *testing.T) {
	dir := newDir(t)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	if closeStatus, err := ServeTunnelStatus(t.Context(), dir, "test0", nil, log); err == nil {
		closeStatus()
		t.Fatal("accepted a shared directory")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, socketFile)
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if closeStatus, err := ServeTunnelStatus(t.Context(), dir, "test0", nil, log); err == nil {
		closeStatus()
		t.Fatal("replaced a file with the socket")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "keep" {
		t.Fatal("lost the original file")
	}
}
