package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/device"
	"github.com/Parthi-bun/mesh-vpn/internal/httpd"
	"github.com/Parthi-bun/mesh-vpn/internal/version"
)

// A running node can be asked for its status, or to stop, through a socket in its state
// directory. Only the owner of the directory has access.
const (
	statusPath = "/status"
	stopPath   = "/stop"
)

const (
	// localTimeout is how long an answer from the same computer may take.
	localTimeout = 5 * time.Second
	// maxStatusSize is far more than the status of a large mesh needs. Whoever asks may have more rights than
	// the node, and shouldn't read without end if somebody has taken that over.
	maxStatusSize = 32 << 20
)

// ErrNotRunning means that there is no node to talk to.
var ErrNotRunning = errors.New("the VPN isn't running")

// listenLocal opens the socket. The caller must have locked the directory: then a socket
// that already exists is left over from a crash.
func listenLocal(dir string) (net.Listener, error) {
	path := filepath.Join(dir, socketFile)
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s isn't a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return net.Listen("unix", path)
}

// ServeTunnelStatus exposes the peers of a standalone tunnel to meshctl
// through a private, read-only status socket. It returns a cleanup function.
func ServeTunnelStatus(ctx context.Context, dir, name string, d *device.Device, log *slog.Logger) (func(), error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("%s must be a private directory owned by the daemon user", dir)
	}
	unlock, err := lock(dir)
	if err != nil {
		return nil, err
	}
	listener, err := listenLocal(dir)
	if err != nil {
		unlock()
		return nil, err
	}
	status := func() Status { return TunnelStatus(name, d) }
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveLocal(ctx, listener, log, status, nil)
	}()
	return func() {
		cancel()
		<-done
		unlock()
	}, nil
}

// TunnelStatus describes a standalone tunnel.
func TunnelStatus(name string, d *device.Device) Status {
	s := Status{Version: version.String(), Standalone: true, Name: name, Drops: d.Drops()}
	for _, p := range d.Peers() {
		s.Peers = append(s.Peers, describeTunnel(p, Peer{Name: p.PublicKey.String(), Direct: p.Endpoint}))
	}
	return s
}

// describeTunnel adds what the tunnel knows about a peer.
func describeTunnel(tunnel device.PeerStatus, p Peer) Peer {
	p.LastHandshake = tunnel.LastHandshake
	p.Handshakes, p.HandshakeTimeouts = tunnel.Handshakes, tunnel.Timeouts
	p.PostQuantum = tunnel.PostQuantum
	p.Sent, p.Received = tunnel.Sent, tunnel.Received
	return p
}

// serveLocal answers requests until ctx is cancelled.
func serveLocal(ctx context.Context, listener net.Listener, log *slog.Logger, status func() Status, stop func()) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+statusPath, func(w http.ResponseWriter, _ *http.Request) {
		if err := json.NewEncoder(w).Encode(status()); err != nil {
			log.Debug("can't send the status", "error", err)
		}
	})
	if stop != nil {
		mux.HandleFunc("POST "+stopPath, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
			stop()
		})
	}
	if err := httpd.Serve(ctx, listener, mux, log); err != nil {
		log.Error("can't be controlled any more", "error", err)
	}
}

// GetStatus asks a running node how it is doing.
func GetStatus(ctx context.Context, dir string) (Status, error) {
	var status Status
	response, err := askLocal(ctx, dir, http.MethodGet, statusPath)
	if err != nil {
		return status, err
	}
	defer response.Body.Close()
	return status, json.NewDecoder(io.LimitReader(response.Body, maxStatusSize)).Decode(&status)
}

// Stop stops a running node and waits until it has cleaned up.
func Stop(ctx context.Context, dir string) error {
	response, err := askLocal(ctx, dir, http.MethodPost, stopPath)
	if err != nil {
		return err
	}
	response.Body.Close()
	// The node holds the lock until the very end.
	for {
		unlock, err := lock(dir)
		if err == nil {
			unlock()
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the VPN is still shutting down: %w", ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func askLocal(ctx context.Context, dir, method, path string) (*http.Response, error) {
	client := &http.Client{Timeout: localTimeout, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", filepath.Join(dir, socketFile))
		},
	}}
	request, err := http.NewRequestWithContext(ctx, method, "http://meshd"+path, nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	switch {
	case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ECONNREFUSED):
		return nil, ErrNotRunning
	case err != nil:
		return nil, err
	case response.StatusCode/100 != 2:
		defer response.Body.Close()
		text, _ := io.ReadAll(io.LimitReader(response.Body, 1024))
		return nil, fmt.Errorf("meshd: %s: %s", response.Status, text)
	}
	return response, nil
}
