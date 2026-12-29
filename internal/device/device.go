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
	"sync/atomic"
	"time"

	"meshvpn/internal/allowedips"
	"meshvpn/internal/noise"
	"meshvpn/internal/packet"
	"meshvpn/internal/pq"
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

// Filter decides which packets may pass between the operating system and the peers. Its
// methods are called from different goroutines, and must not keep the packet.
type Filter interface {
	// Outgoing reports whether to send a packet to a peer. It sees all of them, so that
	// answers can be let in.
	Outgoing(peer noise.PublicKey, packet []byte) bool
	// Incoming reports whether to accept a packet from a peer. The packet is valid,
	// and its source address belongs to the peer.
	Incoming(peer noise.PublicKey, packet []byte) bool
}

// Config describes a node and the peers it talks to.
type Config struct {
	PrivateKey noise.PrivateKey
	Peers      []PeerConfig
	// MTU is the size of the largest packet that the TUN device delivers.
	MTU int
	// Filter may be nil, to accept everything that peers send.
	Filter Filter
	// FixedEndpoints means that the Conn finds the way to each peer by itself. The device
	// then always uses the configured endpoints, wherever it hears from a peer.
	FixedEndpoints bool
	// TimeAsleep returns for how long the computer has slept since some moment in the past. Go's
	// clock doesn't notice. It may be nil, for a computer that never sleeps.
	TimeAsleep func() time.Duration
}

// PeerConfig describes one peer.
type PeerConfig struct {
	PublicKey    noise.PublicKey
	PresharedKey noise.PresharedKey
	// PostQuantum requires a fresh ML-KEM preshared key for each data session.
	PostQuantum bool
	// AllowedIPs are the addresses inside the tunnel that belong to this peer.
	AllowedIPs []netip.Prefix
	// Endpoint is where to reach the peer. If it isn't valid, the peer has to make
	// contact first. The device replaces it whenever the peer is heard from elsewhere,
	// except with FixedEndpoints.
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
	filter   Filter
	log      *slog.Logger

	fixedEndpoints bool

	// peers is replaced as a whole, so packets never wait for a change to finish.
	peers      atomic.Pointer[peerTable]
	indices    indexTable
	handshakes chan handshakeMessage
	// timeAsleep is the function from the Config, or one that returns zero.
	timeAsleep func() time.Duration
	// asleep is what timeAsleep returned at the start, or when the device last started over. It
	// is there because asking the system takes too long to do it for every packet.
	asleep atomic.Int64

	// mu is held while peers are replaced, started or stopped.
	mu      sync.Mutex
	running bool
}

// peerTable is the peers at one moment. It doesn't change once it is in use.
type peerTable struct {
	byKey  map[noise.PublicKey]*peer
	routes allowedips.Table[*peer]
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
		identity:       identity,
		mtu:            config.MTU,
		tun:            tun,
		conn:           conn,
		filter:         config.Filter,
		log:            log,
		fixedEndpoints: config.FixedEndpoints,
		timeAsleep:     config.TimeAsleep,
		handshakes:     make(chan handshakeMessage, handshakeQueueSize),
	}
	if d.timeAsleep == nil {
		d.timeAsleep = func() time.Duration { return 0 }
	}
	d.asleep.Store(int64(d.timeAsleep()))
	d.peers.Store(new(peerTable))
	if err := d.SetPeers(config.Peers); err != nil {
		return nil, err
	}
	return d, nil
}

// SetPeers replaces the list of peers. It may be called at any time. Peers that were
// already in the list keep their sessions, so their connections aren't interrupted. They
// also keep the endpoint that the device has learned, unless the configured one is new.
// If there is an error, nothing changes.
func (d *Device) SetPeers(configs []PeerConfig) error {
	if err := d.checkPeers(configs); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	old := d.peers.Load()
	table := &peerTable{byKey: make(map[noise.PublicKey]*peer, len(configs))}
	for _, config := range configs {
		p, exists := old.byKey[config.PublicKey]
		// A change of handshake requirements invalidates existing sessions.
		if exists && (p.pq != nil) == config.PostQuantum {
			p.update(config)
		} else {
			p = newPeer(d, config)
		}
		table.byKey[config.PublicKey] = p
		for _, prefix := range config.AllowedIPs {
			table.routes.Insert(prefix, p)
		}
	}
	d.peers.Store(table)

	for key, p := range old.byKey {
		if table.byKey[key] != p {
			p.stop()
		}
	}
	if d.running {
		for _, p := range table.byKey {
			p.start()
		}
	}
	return nil
}

// checkPeers looks for contradictions in a list of peers.
func (d *Device) checkPeers(configs []PeerConfig) error {
	listed := make(map[noise.PublicKey]bool)
	owners := make(map[netip.Prefix]noise.PublicKey)
	for _, config := range configs {
		key := config.PublicKey
		if key == d.identity.PublicKey() {
			return fmt.Errorf("peer %v: has the same key as this node", key)
		}
		if listed[key] {
			return fmt.Errorf("peer %v: is listed twice", key)
		}
		if config.PostQuantum && config.PresharedKey != (noise.PresharedKey{}) {
			return fmt.Errorf("peer %v: can't use a fixed and an exchanged preshared key together", key)
		}
		listed[key] = true
		for _, prefix := range config.AllowedIPs {
			prefix = prefix.Masked()
			if owner, taken := owners[prefix]; taken {
				return fmt.Errorf("peer %v: allowed IPs %v already belong to %v", key, prefix, owner)
			}
			owners[prefix] = key
		}
	}
	return nil
}

// PeerStatus describes the connection to a peer.
type PeerStatus struct {
	PublicKey noise.PublicKey
	Endpoint  netip.AddrPort // Not valid if it isn't known.
	// PostQuantum means there is a usable session with an exchanged key.
	PostQuantum bool
	// LastHandshake is zero if there hasn't been one.
	LastHandshake time.Time
	// Sent and Received count the bytes of encrypted packets.
	Sent, Received uint64
}

// Peers returns the state of every peer, in no particular order.
func (d *Device) Peers() []PeerStatus {
	var all []PeerStatus
	for _, p := range d.peers.Load().byKey {
		all = append(all, p.status())
	}
	return all
}

// StartOver tells the device that the computer is in another network now, or was asleep. In the
// meantime, the peers may have grown tired of waiting, and may have forgotten their sessions.
func (d *Device) StartOver() {
	asleep := d.timeAsleep()
	slept := asleep - time.Duration(d.asleep.Swap(int64(asleep)))
	for _, p := range d.peers.Load().byKey {
		p.startOver(slept)
	}
}

// Run carries traffic until ctx is cancelled, which is not an error, or until the
// TUN device or the network fails. A device can only run once.
func (d *Device) Run(ctx context.Context) error {
	running, stop := context.WithCancelCause(ctx)
	defer stop(nil)

	var loops sync.WaitGroup
	var closeErr error
	loops.Go(func() {
		// Closing both ends unblocks everything else, whichever part stopped first.
		<-running.Done()
		closeErr = errors.Join(d.tun.Close(), d.conn.Close())
	})
	loops.Go(func() { stop(d.encryptOutgoing()) })
	loops.Go(func() { stop(d.receiveDatagrams()) })
	loops.Go(func() { d.processHandshakes(running) })
	d.setRunning(true)

	loops.Wait()
	d.setRunning(false)
	failure := context.Cause(running)
	if errors.Is(failure, context.Cause(ctx)) {
		failure = nil
	}
	return errors.Join(failure, closeErr)
}

func (d *Device) setRunning(running bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.running = running
	for _, p := range d.peers.Load().byKey {
		if running {
			p.start()
		} else {
			p.stop()
		}
	}
}

// owner returns the peer that a packet has to go to, or nil if there is none.
func (d *Device) owner(data []byte) *peer {
	header, err := packet.Parse(data)
	if err != nil {
		return nil
	}
	p, _ := d.peers.Load().routes.Lookup(header.Destination)
	return p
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
		p, ok := d.peers.Load().routes.Lookup(header.Destination)
		if !ok {
			d.log.Debug("dropped outgoing packet", "reason", "no peer has this address", "destination", header.Destination)
			continue
		}
		if d.filter != nil && !d.filter.Outgoing(p.publicKey, buffer[:n]) {
			p.log.Debug("dropped outgoing packet", "reason", "refused by filter", "destination", header.Destination)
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
	d.queueHandshake(handshakeMessage{kind: kind, datagram: bytes.Clone(datagram), source: source})
}

func (d *Device) queueHandshake(message handshakeMessage) {
	select {
	case d.handshakes <- message:
	default:
		d.log.Debug("dropped handshake message", "source", message.source, "reason", "queue is full")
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
	if s.control {
		// A control session can never deliver IP, even after the peer
		// has established a data session. Keep KEM work off the data path.
		if len(plaintext) == pq.OfferSize || len(plaintext) == pq.AnswerSize {
			d.queueHandshake(handshakeMessage{control: s, datagram: bytes.Clone(plaintext), source: source})
		}
		return
	}
	isKeepalive := len(plaintext) == 0
	s.peer.receivedTransport(s, source, len(datagram), !isKeepalive)
	if isKeepalive {
		return
	}

	header, err := packet.Parse(plaintext)
	if err != nil {
		s.peer.log.Debug("dropped incoming packet", "reason", err)
		return
	}
	// The peer has proven who it is, but not that it may use this address.
	if owner, ok := d.peers.Load().routes.Lookup(header.Source); !ok || owner != s.peer {
		s.peer.log.Debug("dropped incoming packet", "reason", "source address isn't allowed", "address", header.Source)
		return
	}
	packet := plaintext[:header.Length]
	if d.filter != nil && !d.filter.Incoming(s.peer.publicKey, packet) {
		s.peer.log.Debug("dropped incoming packet", "reason", "refused by filter", "address", header.Source)
		return
	}
	if _, err := d.tun.Write(packet); err != nil {
		s.peer.log.Debug("dropped incoming packet", "reason", err)
	}
}
