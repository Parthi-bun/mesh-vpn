// Package paths gets datagrams to peers in the best way that there is: directly if possible,
// and through a relay otherwise.
//
// To the tunnel, a [Conn] looks like a UDP socket on which every peer has an address that
// never changes. These addresses only stand in for the peers. Behind them, it goes like this:
//
//  1. The first datagram for a peer goes through the relay, so nothing has to wait.
//  2. At the same time, this node offers the peer a list of its own addresses, and the peer
//     answers with a list of its own. The offers go through the relay too, sealed.
//  3. Both ping each other at all of these addresses. Where a NAT is in the way, the first
//     pings from inside open it for those from outside.
//  4. An answer proves that a path works. From then on, datagrams take the fastest one.
//  5. Pings go on for as long as the peer is in use. If the answers stop, datagrams go
//     through the relay again, and the search starts over.
//
// Nobody is believed about where a peer is. An address, whoever it comes from, is only a
// candidate until the peer has proven with its own key that a ping has reached it there.
package paths

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"meshvpn/internal/device"
	"meshvpn/internal/noise"
	"meshvpn/internal/probe"
	"meshvpn/internal/relay"
	"meshvpn/internal/stun"
)

const (
	maxDatagramSize = 1 << 16
	// incomingSize is how many datagrams wait for the tunnel to read them.
	incomingSize = 256
)

// standIns is where the peers' stand-in addresses are from. It is reserved for documentation
// (RFC 9637), so it can't contain a real one. It has room for a /64 for each peer, which matters
// because the tunnel limits how many handshakes it does with one such network.
var standIns = netip.MustParsePrefix("3fff::/20")

var errUnknownPeer = errors.New("no such peer")

// Config describes a Conn.
type Config struct {
	Identity *noise.Identity
	// Socket is the UDP socket that all direct paths share, and Port is its port.
	Socket device.Conn
	Port   uint16
	// Mesh contains the addresses inside the tunnel. No path may lead through it.
	Mesh netip.Prefix
	// STUNServer tells this node its external address. It is a name or an address, and a
	// port. It may be empty.
	STUNServer string
	// LocalAddresses returns the addresses of this computer. If it is nil, the operating
	// system is asked.
	LocalAddresses func() ([]netip.Addr, error)
	Log            *slog.Logger
}

// Conn is a connection to all peers. It implements [device.Conn].
type Conn struct {
	config   Config
	log      *slog.Logger
	incoming chan datagram
	peers    atomic.Pointer[peerTable]
	relay    atomic.Pointer[relay.Link] // Nil while there is no connection.
	network  atomic.Uint64              // A probe.Network.

	// closed is closed after failure has been set.
	closed  chan struct{}
	close   func(error)
	failure error

	// lookAgain asks for a check of the external address, and found tells the owner that a
	// path has been found.
	lookAgain, found chan struct{}

	// replacing is held while peers are replaced. It comes before the mutex of any peer.
	replacing   sync.Mutex
	lastStandIn uint32

	// mu guards what follows. It comes after the mutex of any peer.
	mu        sync.Mutex
	external  externalAddresses
	own       []netip.AddrPort // Where this node might be reachable, as far as it knows.
	questions map[stun.TransactionID]chan<- netip.AddrPort
}

// peerTable is the peers at one moment. It doesn't change once it is in use.
type peerTable struct {
	byKey     map[noise.PublicKey]*peer
	byLabel   map[probe.Label]*peer
	byStandIn map[netip.AddrPort]*peer
}

func newPeerTable() *peerTable {
	return &peerTable{
		byKey:     make(map[noise.PublicKey]*peer),
		byLabel:   make(map[probe.Label]*peer),
		byStandIn: make(map[netip.AddrPort]*peer),
	}
}

type datagram struct {
	data   []byte
	source netip.AddrPort
}

// New returns a connection without peers. Run has to be called to make it work.
func New(config Config) *Conn {
	if config.LocalAddresses == nil {
		config.LocalAddresses = systemAddresses
	}
	c := &Conn{
		config:    config,
		log:       config.Log,
		incoming:  make(chan datagram, incomingSize),
		closed:    make(chan struct{}),
		lookAgain: make(chan struct{}, 1),
		found:     make(chan struct{}, 1),
		questions: make(map[stun.TransactionID]chan<- netip.AddrPort),
	}
	var once sync.Once
	c.close = func(err error) {
		once.Do(func() {
			c.failure = err
			close(c.closed)
		})
	}
	c.peers.Store(newPeerTable())
	c.enterNetwork()
	return c
}

// SetPeers replaces the list of peers. Those that were already in the list keep their paths.
func (c *Conn) SetPeers(keys []noise.PublicKey) {
	c.replacing.Lock()
	defer c.replacing.Unlock()
	old, table := c.peers.Load(), newPeerTable()
	for _, key := range keys {
		p := old.byKey[key]
		if p == nil {
			c.lastStandIn++
			p = newPeer(c, key, standIn(c.lastStandIn))
		}
		table.byKey[key] = p
		table.byStandIn[p.standIn] = p
		if p.probes != nil {
			table.byLabel[p.probes.Label()] = p
		}
	}
	c.peers.Store(table)
	for key, p := range old.byKey {
		if table.byKey[key] == nil {
			p.stop()
		}
	}
}

func standIn(number uint32) netip.AddrPort {
	ip := standIns.Addr().As16()
	binary.BigEndian.PutUint32(ip[4:], number) // The last part of the /64.
	return netip.AddrPortFrom(netip.AddrFrom16(ip), 0)
}

// StandIn returns the address by which the tunnel has to call a peer. It isn't valid if there
// is no such peer.
func (c *Conn) StandIn(key noise.PublicKey) netip.AddrPort {
	if p := c.peers.Load().byKey[key]; p != nil {
		return p.standIn
	}
	return netip.AddrPort{}
}

// Remember says where a peer was the last time, as a first candidate.
func (c *Conn) Remember(key noise.PublicKey, address netip.AddrPort) {
	if p := c.peers.Load().byKey[key]; p != nil {
		p.remember(address)
	}
}

// Remembered returns the last direct path to each peer that has had one, now or before Remember
// was called.
func (c *Conn) Remembered() map[noise.PublicKey]netip.AddrPort {
	addresses := make(map[noise.PublicKey]netip.AddrPort)
	for key, p := range c.peers.Load().byKey {
		if address := p.remembered(); address.IsValid() {
			addresses[key] = address
		}
	}
	return addresses
}

// Found returns a channel that receives something after a direct path has been found.
func (c *Conn) Found() <-chan struct{} { return c.found }

// Route is the way that datagrams to a peer take.
type Route struct {
	// InUse is false if there has been nothing to send for a while. Then no path is kept.
	InUse bool
	// Direct is the peer's address, or not valid if datagrams go through the relay.
	Direct  netip.AddrPort
	Latency time.Duration // Of the direct path, there and back.
	// Search is how long it took to find a direct path, since one side began to look for it
	// or since the previous one was lost.
	Search time.Duration
}

// Route returns the current way to a peer.
func (c *Conn) Route(key noise.PublicKey) Route {
	if p := c.peers.Load().byKey[key]; p != nil {
		return p.route()
	}
	return Route{}
}

// Run receives datagrams, and keeps track of this node's external address, until the
// connection is closed.
func (c *Conn) Run() {
	ctx, cancel := context.WithCancel(context.Background())
	var helpers sync.WaitGroup
	helpers.Go(func() { c.watchExternalAddress(ctx) })
	c.close(c.receive())
	cancel()
	helpers.Wait()
	for _, p := range c.peers.Load().byKey {
		p.stop()
	}
}

// receive reads from the socket until that fails.
func (c *Conn) receive() error {
	buffer := make([]byte, maxDatagramSize)
	for {
		n, source, err := c.config.Socket.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return err
		}
		// A dual-stack socket reports IPv4 senders as IPv4-mapped IPv6 addresses.
		source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
		if !c.receiveAnswer(buffer[:n]) {
			c.receiveDatagram(context.Background(), buffer[:n], source, netip.AddrPort{})
		}
	}
}

// receiveDatagram handles a datagram from a peer. It either came directly from an address, or
// through the relay on behalf of a stand-in. If the tunnel is busy, this waits until it isn't,
// the connection is closed or ctx is cancelled.
func (c *Conn) receiveDatagram(ctx context.Context, data []byte, direct, relayed netip.AddrPort) {
	if label, ok := probe.LabelOf(data); ok {
		if p := c.peers.Load().byLabel[label]; p != nil {
			p.receiveProbe(data, direct)
		}
		return
	}
	source := direct
	if !source.IsValid() {
		source = relayed
	}
	select {
	case c.incoming <- datagram{bytes.Clone(data), source}:
	case <-c.closed:
	case <-ctx.Done():
	}
}

// UseRelay sends and receives through a connection to a relay, until the connection fails or
// ctx is cancelled. Then it closes the stream and says why.
func (c *Conn) UseRelay(ctx context.Context, stream io.ReadWriteCloser) error {
	link := relay.NewLink(stream)
	c.relay.Store(link)
	defer c.relay.CompareAndSwap(link, nil)
	for _, p := range c.peers.Load().byKey {
		p.relayConnected()
	}
	return link.Run(ctx, func(ctx context.Context, key noise.PublicKey, data []byte) {
		if p := c.peers.Load().byKey[key]; p != nil {
			c.receiveDatagram(ctx, data, netip.AddrPort{}, p.standIn)
		}
	})
}

// Moved tells the connection that this computer is in another network than before, or was asleep
// for a while. Nothing that it knows about paths can be relied on then. That includes the
// connection to the relay, so the caller has to open a new one after this.
func (c *Conn) Moved() {
	c.enterNetwork()
	c.relay.Store(nil)
	c.mu.Lock()
	c.external = externalAddresses{}
	c.mu.Unlock()
	notify(c.lookAgain)
	for _, p := range c.peers.Load().byKey {
		p.moved()
	}
}

// enterNetwork gives the network that this computer is in a number, which is higher than all
// before, also those from before a restart.
func (c *Conn) enterNetwork() {
	c.network.Store(max(c.network.Load()+1, uint64(time.Now().UnixMilli())))
}

func (c *Conn) currentNetwork() probe.Network { return probe.Network(c.network.Load()) }

// HasRelay reports whether there is a connection to a relay.
func (c *Conn) HasRelay() bool { return c.relay.Load() != nil }

// sendRelayed reports whether the relay has taken a datagram. It may still get lost.
func (c *Conn) sendRelayed(key noise.PublicKey, data []byte) bool {
	link := c.relay.Load()
	return link != nil && link.Send(key, data)
}

// sendDirect reports whether the operating system has sent a datagram.
func (c *Conn) sendDirect(address netip.AddrPort, data []byte) bool {
	_, err := c.config.Socket.WriteToUDPAddrPort(data, address)
	return err == nil
}

// ReadFromUDPAddrPort returns the next datagram for the tunnel. The source is the address it
// really came from or, if it came through the relay, the peer's stand-in.
func (c *Conn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	select {
	case d := <-c.incoming:
		return copy(b, d.data), d.source, nil
	case <-c.closed:
		return 0, netip.AddrPort{}, c.failure
	}
}

// WriteToUDPAddrPort sends a datagram to a peer, if the destination is a stand-in, or to a real
// address, to answer somebody who isn't known yet.
func (c *Conn) WriteToUDPAddrPort(b []byte, destination netip.AddrPort) (int, error) {
	if !standIns.Contains(destination.Addr()) {
		return c.config.Socket.WriteToUDPAddrPort(b, destination)
	}
	p := c.peers.Load().byStandIn[destination]
	if p == nil {
		return 0, errUnknownPeer
	}
	p.send(b)
	return len(b), nil
}

// Close closes the socket, which ends Run.
func (c *Conn) Close() error {
	c.close(net.ErrClosed)
	return c.config.Socket.Close()
}

// notify wakes up whoever waits for something. If nobody does yet, it is kept for later.
func notify(waiting chan struct{}) {
	select {
	case waiting <- struct{}{}:
	default:
	}
}
