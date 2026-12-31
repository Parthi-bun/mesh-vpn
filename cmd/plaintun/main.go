// Command plaintun carries IP packets over UDP without any encryption.
//
// It exists to show the data path of a VPN on its own: a packet leaves an
// application, enters a TUN device, crosses the network inside a UDP datagram,
// and comes out of the TUN device on the other side. Anyone on the path can read
// and forge its traffic, so use it only in the lab.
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
	"sync"
	"syscall"

	"github.com/Parthi-bun/mesh-vpn/internal/tun"
)

const (
	ipv4HeaderSize = 20
	udpHeaderSize  = 8
	ethernetMTU    = 1500
	// defaultMTU leaves room for the headers that the tunnel adds, so that a full
	// packet still fits in one Ethernet frame.
	defaultMTU = ethernetMTU - ipv4HeaderSize - udpHeaderSize

	maxPacketSize = 65535
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "plaintun:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("plaintun", flag.ContinueOnError)
	name := flags.String("interface", tun.DefaultName, "`name` of the TUN device to create")
	mtu := flags.Int("mtu", defaultMTU, "largest packet, in `bytes`, that enters the tunnel")
	var listen, peer netip.AddrPort
	flags.TextVar(&listen, "listen", netip.AddrPort{}, "local `address:port` for tunnel traffic")
	flags.TextVar(&peer, "peer", netip.AddrPort{}, "`address:port` of the other side")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if !listen.IsValid() || !peer.IsValid() {
		return errors.New("both -listen and -peer are required")
	}

	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(listen))
	if err != nil {
		return err
	}
	defer conn.Close()
	device, err := tun.Create(*name)
	if err != nil {
		return err
	}
	defer device.Close()
	if err := device.BringUp(*mtu, netip.Prefix{}); err != nil {
		return err
	}

	slog.Info("tunnel is up", "interface", device.Name(), "listen", listen, "peer", peer, "mtu", *mtu)
	return forward(ctx, device, conn, peer)
}

// forward copies packets in both directions until ctx is cancelled or reading
// from either side fails.
func forward(ctx context.Context, device *tun.Device, conn *net.UDPConn, peer netip.AddrPort) error {
	running, stop := context.WithCancelCause(ctx)
	defer stop(nil)

	var directions sync.WaitGroup
	directions.Go(func() { stop(deviceToNetwork(device, conn, peer)) })
	directions.Go(func() { stop(networkToDevice(conn, device, peer)) })

	// Closing both ends unblocks the reads, whichever side stopped first.
	<-running.Done()
	device.Close()
	conn.Close()
	directions.Wait()

	if ctx.Err() != nil {
		return nil // Stopping was requested.
	}
	return context.Cause(running)
}

// deviceToNetwork sends every packet that the operating system routes into the
// tunnel to the peer. One packet becomes one datagram.
func deviceToNetwork(device *tun.Device, conn *net.UDPConn, peer netip.AddrPort) error {
	for {
		var packets [][]byte
		if err := device.Read(func(size int) []byte {
			packets = append(packets, make([]byte, size))
			return packets[len(packets)-1]
		}); err != nil {
			return fmt.Errorf("read from tunnel device: %w", err)
		}
		for _, packet := range packets {
			// IP doesn't guarantee delivery, so a failed send is just a lost packet.
			if _, err := conn.WriteToUDPAddrPort(packet, peer); err != nil {
				slog.Warn("packet not sent", "bytes", len(packet), "error", err)
			}
		}
	}
}

// networkToDevice hands every datagram from the peer to the operating system.
func networkToDevice(conn *net.UDPConn, device *tun.Device, peer netip.AddrPort) error {
	packet := make([]byte, maxPacketSize)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(packet)
		if err != nil {
			return fmt.Errorf("read from network: %w", err)
		}
		// A dual-stack socket reports IPv4 senders as IPv4-mapped IPv6 addresses.
		if netip.AddrPortFrom(from.Addr().Unmap(), from.Port()) != peer {
			continue
		}
		if _, err := device.Write([][]byte{packet[:n]}); err != nil {
			slog.Warn("packet not delivered", "bytes", n, "error", err)
		}
	}
}
