// Command meshd runs a WireGuard tunnel in user space until it is interrupted.
//
// As a member of a mesh it needs nothing but the directory with its state. "meshctl up"
// creates that directory and starts meshd:
//
//	meshd -state /var/lib/meshvpn
//
// It can also be used without a mesh, like any other WireGuard implementation. Then the
// peers come from a file in the format of "wg setconf", and assigning addresses and routes
// is up to the caller:
//
//	meshd -config mesh0.conf &
//	ip address add 10.0.0.1/24 dev mesh0
//
// On macOS, interfaces have names like utun7. The log shows which one it is.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Parthi-bun/mesh-vpn/internal/config"
	"github.com/Parthi-bun/mesh-vpn/internal/device"
	"github.com/Parthi-bun/mesh-vpn/internal/firewall"
	"github.com/Parthi-bun/mesh-vpn/internal/metrics"
	"github.com/Parthi-bun/mesh-vpn/internal/names"
	"github.com/Parthi-bun/mesh-vpn/internal/node"
	"github.com/Parthi-bun/mesh-vpn/internal/systemd"
	"github.com/Parthi-bun/mesh-vpn/internal/tun"
	"github.com/Parthi-bun/mesh-vpn/internal/udp"
	"github.com/Parthi-bun/mesh-vpn/internal/version"
	"github.com/Parthi-bun/mesh-vpn/internal/wire"
)

// defaultMTU leaves room on a 1500-byte link for the headers around an encrypted
// packet: 40 bytes for IPv6, 8 for UDP and 32 for WireGuard.
const defaultMTU = 1420

// notConfigured is the exit status if this computer hasn't joined a mesh. The service doesn't try again then,
// because only somebody with a join key can change that. For systemd, the number has this meaning as well.
const notConfigured = 6

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		// Several errors at once have a line each. But "meshctl up" only shows the last line of the log.
		fmt.Fprintln(os.Stderr, "meshd:", strings.ReplaceAll(err.Error(), "\n", "; "))
		if errors.Is(err, node.ErrNotJoined) {
			os.Exit(notConfigured)
		}
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("meshd", flag.ContinueOnError)
	name := flags.String("interface", tun.DefaultName, "`name` of the TUN device to create")
	state := flags.String("state", "", "`directory` with the state of a member of a mesh")
	statusDir := flags.String("status-dir", "", "private `directory` for meshctl status with -config")
	path := flags.String("config", "", "`file` with keys and peers, to run without a mesh")
	mtu := flags.Int("mtu", defaultMTU, "largest packet, in `bytes`, that enters the tunnel")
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
	if (*state == "") == (*path == "") {
		return errors.New("either -state or -config is required")
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	if *path != "" {
		return runAlone(ctx, *name, *path, *statusDir, *metricsAddress, *mtu, log)
	}
	if *statusDir != "" {
		return errors.New("-status-dir requires -config")
	}
	members := names.NewServer(log)
	return node.Run(ctx, node.Config{
		Dir:            *state,
		MTU:            *mtu,
		MetricsAddress: *metricsAddress,
		SetMembers:     members.SetMembers,
		OpenTUN: func(address netip.Prefix) (device.TUN, error) {
			return openMeshTUN(*name, *mtu, address, members, log)
		},
		Started: func() { systemd.Ready(log) },
		Log:     log,
	})
}

// meshTUN is a TUN device that leads to a mesh. Nobody can reach its address in any other way,
// and programs on this computer can use the names of the other members.
type meshTUN struct {
	*tun.Device
	protection *firewall.Protection
	members    *names.Server
}

func openMeshTUN(name string, mtu int, address netip.Prefix, members *names.Server, log *slog.Logger) (device.TUN, error) {
	tunnel, err := tun.Create(name)
	if err != nil {
		return nil, err
	}
	// The address is protected before the computer has it.
	protection, err := firewall.Protect(tunnel.Name(), address, log)
	if err != nil {
		return nil, errors.Join(err, tunnel.Close())
	}
	if err := bringUp(tunnel, mtu, address, log); err != nil {
		return nil, errors.Join(err, tunnel.Close(), protection.Remove())
	}
	log.Info("network interface is up", "interface", tunnel.Name(), "address", address, "mtu", mtu)
	if err := members.Start(tunnel.Name(), address.Addr()); err != nil {
		log.Warn("the other members can only be reached by address, not by name", "error", err)
	}
	return meshTUN{tunnel, protection, members}, nil
}

func (t meshTUN) Close() error {
	return errors.Join(t.members.Close(), t.Device.Close(), t.protection.Remove())
}

// bringUp enables a TUN device whose packets suit the socket. A large TCP packet should become a single
// series of datagrams. Otherwise, the few that are left over become another one, which costs almost as
// much as the first.
func bringUp(tunnel *tun.Device, mtu int, address netip.Prefix, log *slog.Logger) error {
	if err := tunnel.LimitSegments(udp.LongestSeries(mtu + wire.TransportOverhead)); err != nil {
		log.Warn("large transfers will be slower than necessary", "error", err)
	}
	return tunnel.BringUp(mtu, address)
}

// runAlone runs a tunnel without a mesh.
func runAlone(ctx context.Context, name, path, statusDir, metricsAddress string, mtu int, log *slog.Logger) error {
	settings, err := readConfig(path, log)
	if err != nil {
		return err
	}
	// Creating the TUN device comes last: once it exists, the tunnel is ready.
	conn, err := udp.Listen(settings.ListenPort)
	if err != nil {
		return err
	}
	tunnel, err := tun.Create(name)
	if err != nil {
		return errors.Join(err, conn.Close())
	}
	if err := bringUp(tunnel, mtu, netip.Prefix{}, log); err != nil {
		return errors.Join(err, tunnel.Close(), conn.Close())
	}
	d, err := device.New(device.Config{
		PrivateKey: settings.PrivateKey,
		Peers:      settings.Peers,
		MTU:        mtu,
	}, tunnel, conn, log)
	if err != nil {
		return errors.Join(err, tunnel.Close(), conn.Close())
	}
	if statusDir != "" {
		closeStatus, err := node.ServeTunnelStatus(ctx, statusDir, tunnel.Name(), d, log)
		if err != nil {
			return errors.Join(err, tunnel.Close(), conn.Close())
		}
		defer closeStatus()
	}
	collect := func() []*metrics.Family { return node.TunnelStatus(tunnel.Name(), d).Metrics() }
	if err := metrics.Start(ctx, metricsAddress, collect, log); err != nil {
		return errors.Join(err, tunnel.Close(), conn.Close())
	}
	log.Info("tunnel is up", "interface", tunnel.Name(), "port", conn.Port(), "mtu", mtu, "peers", len(settings.Peers))
	systemd.Ready(log)
	return d.Run(ctx)
}

func readConfig(path string, log *slog.Logger) (*config.Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if info, err := file.Stat(); err == nil && info.Mode().Perm()&0o007 != 0 {
		log.Warn("everybody on this computer has access to the private key", "file", path, "permissions", info.Mode().Perm())
	}
	settings, err := config.Parse(file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return settings, nil
}
