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
)

// A running node can be asked for its status, or to stop, through a socket in its state
// directory. Only the owner of the directory has access.
const (
	statusPath = "/status"
	stopPath   = "/stop"
)

// localTimeout is how long an answer from the same computer may take.
const localTimeout = 5 * time.Second

// ErrNotRunning means that there is no node to talk to.
var ErrNotRunning = errors.New("the VPN isn't running")

// listenLocal opens the socket. The caller must have locked the directory: then a socket
// that already exists is left over from a crash.
func listenLocal(dir string) (net.Listener, error) {
	path := filepath.Join(dir, socketFile)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return net.Listen("unix", path)
}

// serveLocal answers requests until ctx is cancelled.
func (n *node) serveLocal(ctx context.Context, listener net.Listener, stop func()) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+statusPath, func(w http.ResponseWriter, _ *http.Request) {
		if err := json.NewEncoder(w).Encode(n.status()); err != nil {
			n.log.Debug("can't send the status", "error", err)
		}
	})
	mux.HandleFunc("POST "+stopPath, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
		stop()
	})
	server := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: localTimeout,
		ErrorLog:          slog.NewLogLogger(n.log.Handler(), slog.LevelDebug),
	}
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	select {
	case err := <-served:
		n.log.Error("can't be controlled any more", "error", err)
	case <-ctx.Done():
		timeout, cancel := context.WithTimeout(context.WithoutCancel(ctx), localTimeout)
		defer cancel()
		if err := errors.Join(server.Shutdown(timeout), server.Close()); err != nil {
			n.log.Debug("local requests were cut off", "error", err)
		}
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
	return status, json.NewDecoder(response.Body).Decode(&status)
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
