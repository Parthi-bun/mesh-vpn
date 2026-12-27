// Package device is a WireGuard node: it encrypts the packets that enter a tunnel
// and sends them to the right peer, and does the reverse for those that arrive.
//
// Three goroutines do the work, and timers start short-lived ones:
//
//	TUN device  -> encryptOutgoing    -> network
//	network     -> receiveDatagrams   -> TUN device
//	                      |
//	                      v
//	               processHandshakes  -> network
//
// Handshakes have their own goroutine because their public-key operations are
// slow. The queue in front of it is bounded, so a flood of handshake messages
// delays neither data nor each other for long.
//
// Everything that changes about a peer is guarded by that peer's mutex. The time
// package is used directly; tests run in a testing/synctest bubble, where hours
// pass in an instant.
package device

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"meshvpn/internal/allowedips"
	"meshvpn/internal/noise"
	"meshvpn/internal/packet"
	"meshvpn/internal/wire"
)

const (
	// maxDatagramSize is more than any UDP datagram or IP packet can hold.
	maxDatagramSize = 1 << 16

	// minMTU is the smallest packet size that every IPv4 host must accept.
	minMTU = 576
	// maxMTU leaves room for the headers around the largest encrypted packet.
	maxMTU = 1<<16 - 1 - 40 - 8 - wire.TransportOverhead
)

// TUN is the side of the tunnel that faces the operating system. Every call to
// Read and Write handles one IP packet.
type TUN interface {
	Read(packet []byte) (int, error)
	Write(packet []byte) (int, error)
	Close() error
}

// Conn is the side of the tunnel that faces the network. [net.UDPConn] is one.
type Conn interface {
	ReadFromUDPAddrPort(b []byte) (n int, source netip.AddrPort, err error)
	WriteToUDPAddrPort(b []byte, destination netip.AddrPort) (int, error)
	Close() error
}

// Config describes a node and the peers it talks to.
type Config struct {
	PrivateKey noise.PrivateKey
	Peers      []PeerConfig
	// MTU is the size of the largest packet that the TUN device delivers.
	MTU int
}

// PeerConfig describes one peer.
type PeerConfig struct {
	PublicKey    noise.PublicKey
	PresharedKey noise.PresharedKey
	// AllowedIPs are the addresses inside the tunnel that belong to this peer.
	AllowedIPs []netip.Prefix
	// Endpoint is where to reach the peer. If it isn't valid, the peer has to make
	// contact first. It is updated whenever the peer is heard from elsewhere.
	Endpoint netip.AddrPort
	// PersistentKeepalive is how often to send something to the peer even if there
	// is nothing to say, which keeps NAT mappings alive. Zero disables it.
	PersistentKeepalive time.Duration
}

// Device is a running or runnable node.
type Device struct {
	identity *noise.Identity
	mtu      int
	tun      TUN
	conn     Conn
	log      *slog.Logger

	// These don't change after New.
	peers  map[noise.PublicKey]*peer
	routes allowedips.Table[*peer]

	indices    indexTable
	handshakes chan handshakeMessage
}

// New prepares a node. If it succeeds, Run closes tun and conn. If it fails, that is
// up to the caller.
func New(config Config, tun TUN, conn Conn, log *slog.Logger) (*Device, error) {
	identity, err := noise.NewIdentity(config.PrivateKey)
	if err != nil {
		return nil, err
	}
	if config.MTU < minMTU || config.MTU > maxMTU {
		return nil, fmt.Errorf("MTU %d is outside %d to %d", config.MTU, minMTU, maxMTU)
	}
	d := &Device{
		identity:   identity,
		mtu:        config.MTU,
		tun:        tun,
		conn:       conn,
		log:        log,
		peers:      make(map[noise.PublicKey]*peer),
		handshakes: make(chan handshakeMessage, handshakeQueueSize),
	}
	owners := make(map[netip.Prefix]noise.PublicKey)
	for _, pc := range config.Peers {
		if err := d.addPeer(pc, owners); err != nil {
			return nil, fmt.Errorf("peer %v: %w", pc.PublicKey, err)
		}
	}
	return d, nil
}

// addPeer adds a peer and its routes. The owners map detects overlapping ones.
func (d *Device) addPeer(config PeerConfig, owners map[netip.Prefix]noise.PublicKey) error {
	if config.PublicKey == d.identity.PublicKey() {
		return errors.New("has the same key as this node")
	}
	if _, exists := d.peers[config.PublicKey]; exists {
		return errors.New("is listed twice")
	}
	p := newPeer(d, config)
	d.peers[config.PublicKey] = p
	for _, prefix := range config.AllowedIPs {
		prefix = prefix.Masked()
		if owner, taken := owners[prefix]; taken {
			return fmt.Errorf("allowed IPs %v already belong to %v", prefix, owner)
		}
		owners[prefix] = config.PublicKey
		d.routes.Insert(prefix, p)
	}
	return nil
}

// Run carries traffic until ctx is cancelled, which is not an error, or until the
// TUN device or the network fails. A device can only run once.
func (d *Device) Run(ctx context.Context) error {
	running, stop := context.WithCancelCause(ctx)
	defer stop(nil)

	var loops sync.WaitGroup
	loops.Go(func() { stop(d.encryptOutgoing()) })
	loops.Go(func() { stop(d.receiveDatagrams()) })
	loops.Go(func() { d.processHandshakes(running) })
	for _, p := range d.peers {
		p.start()
	}

	// Closing both ends unblocks the loops, whichever of them stopped first.
	<-running.Done()
	closeErr := errors.Join(d.tun.Close(), d.conn.Close())
	loops.Wait()
	for _, p := range d.peers {
		p.stop()
	}

	if ctx.Err() != nil {
		return closeErr
	}
	return context.Cause(running)
}

// encryptOutgoing sends every packet that the operating system routes into the
// tunnel to the peer that owns its destination.
func (d *Device) encryptOutgoing() error {
	buffer := make([]byte, maxDatagramSize)
	for {
		n, err := d.tun.Read(buffer)
		if err != nil {
			return fmt.Errorf("read from tunnel device: %w", err)
		}
		header, err := packet.Parse(buffer[:n])
		if err != nil {
			d.log.Debug("dropped outgoing packet", "reason", err)
			continue
		}
		p, ok := d.routes.Lookup(header.Destination)
		if !ok {
			d.log.Debug("dropped outgoing packet", "reason", "no peer has this address", "destination", header.Destination)
			continue
		}
		p.sendPacket(buffer[:n])
	}
}

// receiveDatagrams decrypts transport messages and queues handshake messages.
func (d *Device) receiveDatagrams() error {
	buffer := make([]byte, maxDatagramSize)
	for {
		n, source, err := d.conn.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return fmt.Errorf("read from network: %w", err)
		}
		// A dual-stack socket reports IPv4 senders as IPv4-mapped IPv6 addresses.
		source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
		d.receiveDatagram(buffer[:n], source)
	}
}

// receiveDatagram handles one datagram. It may overwrite it.
func (d *Device) receiveDatagram(datagram []byte, source netip.AddrPort) {
	kind, err := wire.Classify(datagram)
	if err != nil {
		d.log.Debug("dropped datagram", "source", source, "reason", err)
		return
	}
	if kind == wire.TypeTransport {
		d.receiveTransport(datagram, source)
		return
	}
	select {
	case d.handshakes <- handshakeMessage{kind: kind, datagram: bytes.Clone(datagram), source: source}:
	default:
		d.log.Debug("dropped handshake message", "source", source, "reason", "queue is full")
	}
}

// receiveTransport decrypts a transport message in place and passes the packet in
// it to the operating system.
func (d *Device) receiveTransport(datagram []byte, source netip.AddrPort) {
	message, err := wire.ParseTransport(datagram)
	if err != nil {
		return
	}
	s := d.indices.session(message.Receiver)
	if s == nil {
		d.log.Debug("dropped transport message", "source", source, "reason", "unknown session")
		return
	}
	plaintext, err := s.open(message)
	if err != nil {
		s.peer.log.Debug("dropped transport message", "source", source, "reason", err)
		return
	}
	isKeepalive := len(plaintext) == 0
	s.peer.receivedTransport(s, source, !isKeepalive)
	if isKeepalive {
		return
	}

	header, err := packet.Parse(plaintext)
	if err != nil {
		s.peer.log.Debug("dropped incoming packet", "reason", err)
		return
	}
	// The peer has proven who it is, but not that it may use this address.
	if owner, ok := d.routes.Lookup(header.Source); !ok || owner != s.peer {
		s.peer.log.Debug("dropped incoming packet", "reason", "source address isn't allowed", "address", header.Source)
		return
	}
	if _, err := d.tun.Write(plaintext[:header.Length]); err != nil {
		s.peer.log.Debug("dropped incoming packet", "reason", err)
	}
}
