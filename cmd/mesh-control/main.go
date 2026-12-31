// Command mesh-control is the coordination server of a mesh.
//
//	mesh-control -admin KEY -host control.example.com:443 -data /var/lib/mesh-control
//
// KEY is the public key that "meshctl admin init" prints on the administrator's computer.
// The private one stays there. In return, the server logs its address, which the
// administrator needs to create invites.
//
// The server also relays encrypted packets between nodes that can't reach each other. On the
// UDP port with the same number, it tells nodes their public address (STUN).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/Parthi-bun/mesh-vpn/internal/control"
	"github.com/Parthi-bun/mesh-vpn/internal/coordinator"
	"github.com/Parthi-bun/mesh-vpn/internal/metrics"
	"github.com/Parthi-bun/mesh-vpn/internal/signed"
	"github.com/Parthi-bun/mesh-vpn/internal/stun"
	"github.com/Parthi-bun/mesh-vpn/internal/systemd"
	"github.com/Parthi-bun/mesh-vpn/internal/version"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "mesh-control:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("mesh-control", flag.ContinueOnError)
	var admin signed.PublicKey
	flags.Func("admin", "public `key` of the administrator (required)", func(text string) error {
		return admin.UnmarshalText([]byte(text))
	})
	host := flags.String("host", "", "`name:port` under which nodes can reach this server (required)")
	listen := flags.String("listen", "", "`address:port` to listen on, if not the port in -host on all addresses")
	data := flags.String("data", "/var/lib/mesh-control", "`directory` for the server's key and database")
	metricsAddress := flags.String("metrics", "", "`address:port` where Prometheus can read metrics, without a password")
	showVersion := flags.Bool("version", false, "print the version and exit")
	var level slog.Level
	flags.TextVar(&level, "log-level", slog.LevelInfo, "least important `level` to log: debug, info, warn or error")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if *showVersion {
		fmt.Println(version.String())
		return nil
	}
	if *host == "" || admin == (signed.PublicKey{}) {
		return errors.New("-admin and -host are required")
	}
	_, port, err := net.SplitHostPort(*host)
	if err != nil {
		return fmt.Errorf("-host: %w", err)
	}
	if *listen == "" {
		*listen = net.JoinHostPort("", port)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	if err := os.MkdirAll(*data, 0o700); err != nil {
		return err
	}
	certificate, fingerprint, err := coordinator.LoadCertificate(filepath.Join(*data, "server.key"))
	if err != nil {
		return err
	}
	c, err := coordinator.Open(ctx, filepath.Join(*data, "mesh.db"), admin, log)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return errors.Join(err, c.Close())
	}
	// It has the same number as the TCP port, so that nodes know it.
	stunServer, err := stun.Listen(listener.Addr().(*net.TCPAddr).AddrPort(), netip.AddrPort{})
	if err != nil {
		return errors.Join(err, listener.Close(), c.Close())
	}
	if err := metrics.Start(ctx, *metricsAddress, c.Metrics, log); err != nil {
		stunServer.Close()
		return errors.Join(err, listener.Close(), c.Close())
	}
	log.Info("ready", "address", control.Server{Host: *host, Fingerprint: fingerprint})
	systemd.Ready(log)

	// If one of the two fails, the other has to stop as well.
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	stunResult := make(chan error, 1)
	go func() {
		defer stop()
		stunResult <- stunServer.Serve(ctx)
	}()
	err = c.Serve(ctx, listener, certificate)
	stop()
	return errors.Join(err, <-stunResult, c.Close())
}
