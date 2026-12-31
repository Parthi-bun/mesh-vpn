// Package httpd runs the small HTTP servers that a program has besides its actual work.
package httpd

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"
)

const (
	// timeout is how long a request may take to arrive, and its answer to leave.
	timeout = 5 * time.Second
	// maxHeaderSize is more than any of the clients needs.
	maxHeaderSize = 8 << 10
)

// Serve answers requests until ctx is cancelled, which isn't an error. It closes the listener.
func Serve(ctx context.Context, listener net.Listener, handler http.Handler, log *slog.Logger) error {
	server := &http.Server{
		Handler:        handler,
		ReadTimeout:    timeout,
		WriteTimeout:   timeout,
		MaxHeaderBytes: maxHeaderSize,
		ErrorLog:       slog.NewLogLogger(log.Handler(), slog.LevelDebug), // About clients that misbehave.
	}
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	select {
	case err := <-served:
		return errors.Join(err, server.Close())
	case <-ctx.Done():
		timeout, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		if err := errors.Join(server.Shutdown(timeout), server.Close()); err != nil {
			log.Debug("requests were cut off", "error", err)
		}
		<-served
		return nil
	}
}
