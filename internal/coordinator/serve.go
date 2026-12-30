package coordinator

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/control"
	"github.com/Parthi-bun/mesh-vpn/internal/jsonfile"
)

const (
	// shutdownTimeout is how long requests may take to finish when the server stops.
	shutdownTimeout = 5 * time.Second
	// idleTimeout is how long a connection may stay open without a request.
	idleTimeout = time.Minute
)

// Serve answers requests until ctx is cancelled, which is not an error.
func (c *Coordinator) Serve(ctx context.Context, listener net.Listener, certificate tls.Certificate) error {
	server := &http.Server{
		Handler:           c.Handler(control.FingerprintOf(certificate.Leaf)),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}},
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){}, // No HTTP/2: nodes don't use it.
		ReadHeaderTimeout: readTimeout,
		MaxHeaderBytes:    control.MaxRequestSize,
		IdleTimeout:       idleTimeout,
		// These are about clients that misbehave or go away.
		ErrorLog: slog.NewLogLogger(c.log.Handler(), slog.LevelDebug),
		// Watching nodes notice the end through this.
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	stopped := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() {
		timeout, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()
		stopped <- errors.Join(server.Shutdown(timeout), server.Close())
	})
	err := server.ServeTLS(listener, "", "")
	if stop() {
		return errors.Join(err, server.Close())
	}
	return <-stopped
}

const keyBlock = "EC PRIVATE KEY"

// LoadCertificate returns the server's certificate, and the fingerprint by which nodes
// recognise it. The key is kept in a file, which is created if it doesn't exist. Losing it
// means that all nodes have to join again.
func LoadCertificate(path string) (tls.Certificate, control.Fingerprint, error) {
	key, err := loadKey(path)
	if err != nil {
		return tls.Certificate{}, control.Fingerprint{}, fmt.Errorf("server key: %w", err)
	}
	// Nodes only look at the key, so nothing else in the certificate matters.
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(100, 0, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, control.Fingerprint{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, control.Fingerprint{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, control.FingerprintOf(leaf), nil
}

func loadKey(path string) (*ecdsa.PrivateKey, error) {
	text, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return createKey(path)
	}
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(text)
	if block == nil || block.Type != keyBlock {
		return nil, fmt.Errorf("%s doesn't contain a key", path)
	}
	return x509.ParseECPrivateKey(block.Bytes)
}

func createKey(path string) (*ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return key, jsonfile.WriteText(path, pem.EncodeToMemory(&pem.Block{Type: keyBlock, Bytes: der}))
}
