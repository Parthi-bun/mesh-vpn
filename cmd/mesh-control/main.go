// Command mesh-control is the coordination server of a mesh.
//
//	mesh-control -admin KEY -host control.example.com:8443 -data /var/lib/mesh-control
//
// KEY is the public key that "meshctl admin init" prints on the administrator's computer.
// The private one stays there. In return, the server logs its address, which the
// administrator needs to create invites.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"meshvpn/internal/control"
	"meshvpn/internal/coordinator"
	"meshvpn/internal/signed"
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
	var level slog.Level
	flags.TextVar(&level, "log-level", slog.LevelInfo, "least important `level` to log: debug, info, warn or error")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	_, port, err := net.SplitHostPort(*host)
	if err != nil || admin == (signed.PublicKey{}) {
		return errors.New("-admin and -host are required")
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
	log.Info("ready", "address", control.Server{Host: *host, Fingerprint: fingerprint})
	return errors.Join(c.Serve(ctx, listener, certificate), c.Close())
}
