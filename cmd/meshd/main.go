// Command meshd runs a WireGuard tunnel in user space.
//
// It creates a TUN device, brings it up, and carries packets until it is
// interrupted. Assigning addresses and routes to the device is up to the caller:
//
//	meshd -interface mesh0 -config mesh0.conf &
//	ip address add 10.0.0.1/24 dev mesh0
//
// The configuration file has the format of "wg setconf".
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
	"syscall"

	"meshvpn/internal/config"
	"meshvpn/internal/device"
	"meshvpn/internal/tun"
)

// defaultMTU leaves room on a 1500-byte link for the headers around an encrypted
// packet: 40 bytes for IPv6, 8 for UDP and 32 for WireGuard.
const defaultMTU = 1420

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "meshd:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("meshd", flag.ContinueOnError)
	name := flags.String("interface", "mesh0", "`name` of the TUN device to create")
	path := flags.String("config", "", "`file` with the keys and peers (required)")
	mtu := flags.Int("mtu", defaultMTU, "largest packet, in `bytes`, that enters the tunnel")
	var level slog.Level
	flags.TextVar(&level, "log-level", slog.LevelInfo, "least important `level` to log: debug, info, warn or error")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if *path == "" {
		return errors.New("-config is required")
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	settings, err := readConfig(*path)
	if err != nil {
		return err
	}
	// Creating the TUN device comes last: once it exists, the tunnel is ready.
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(settings.ListenPort)})
	if err != nil {
		return err
	}
	tunnel, err := tun.Create(*name, *mtu)
	if err != nil {
		return errors.Join(err, conn.Close())
	}
	node, err := device.New(device.Config{
		PrivateKey: settings.PrivateKey,
		Peers:      settings.Peers,
		MTU:        *mtu,
	}, tunnel, conn, log)
	if err != nil {
		return errors.Join(err, tunnel.Close(), conn.Close())
	}
	log.Info("tunnel is up", "interface", *name, "listen", conn.LocalAddr(), "mtu", *mtu, "peers", len(settings.Peers))
	return node.Run(ctx)
}

func readConfig(path string) (*config.Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	settings, err := config.Parse(file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return settings, nil
}
