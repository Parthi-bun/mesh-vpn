// Command stund runs the lab's RFC 5780 server. A TCP listener on the
// primary IP lets a probe distinguish blocked UDP from a broken link.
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
	"syscall"

	"github.com/Parthi-bun/mesh-vpn/internal/stun"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "stund:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("stund", flag.ContinueOnError)
	var primary, alternate netip.AddrPort
	flags.TextVar(&primary, "primary", netip.AddrPort{}, "primary UDP address and port")
	flags.TextVar(&alternate, "alternate", netip.AddrPort{}, "alternate UDP address and port")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || !primary.IsValid() || !alternate.IsValid() {
		return errors.New("usage: stund -primary ADDR:PORT -alternate ADDR:PORT")
	}

	server, err := stun.Listen(primary, alternate)
	if err != nil {
		return err
	}
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: primary.Addr().AsSlice(), Port: 443, Zone: primary.Addr().Zone()})
	if err != nil {
		server.Close()
		return err
	}
	defer listener.Close()
	go acceptAll(listener)
	slog.New(slog.NewTextHandler(os.Stderr, nil)).Info("ready", "primary", primary, "alternate", alternate)
	return server.Serve(ctx)
}

// acceptAll closes each connection at once. Being able to connect is all a probe needs.
func acceptAll(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		conn.Close()
	}
}
