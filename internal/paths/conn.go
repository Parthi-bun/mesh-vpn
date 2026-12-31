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
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/device"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/probe"
	"github.com/Parthi-bun/mesh-vpn/internal/relay"
	"github.com/Parthi-bun/mesh-vpn/internal/stun"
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
	// Relayed is called with every datagram for the tunnel that arrives through the relay, and
	// with the stand-in of the peer that has sent it. The datagram is only valid during the call.
	Relayed func(datagram []byte, source netip.AddrPort)
	Log     *slog.Logger
}

// Conn is a connection to all peers. It implements [device.Conn].
type Conn struct {
	config  Config
	log     *slog.Logger
	peers   atomic.Pointer[peerTable]
	relay   atomic.Pointer[relay.Link] // Nil while there is no connection.
	network atomic.Uint64              // A probe.Network.
	lost    atomic.Uint64

	// open is cancelled when the connection is closed.
	open  context.Context
	close context.CancelFunc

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

// New returns a connection without peers. Run has to be called to make it work.
func New(config Config) *Conn {
	if config.LocalAddresses == nil {
		config.LocalAddresses = systemAddresses
	}
	c := &Conn{
		config:    config,
		log:       config.Log,
		lookAgain: make(chan struct{}, 1),
		found:     make(chan struct{}, 1),
		questions: make(map[stun.TransactionID]chan<- netip.AddrPort),
	}
	c.open, c.close = context.WithCancel(context.Background())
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
	// RelaySent and RelayReceived count the bytes of all datagrams for the tunnel that have gone
	// through the relay so far.
	RelaySent, RelayReceived uint64
}

// Route returns the current way to a peer.
func (c *Conn) Route(key noise.PublicKey) Route {
	if p := c.peers.Load().byKey[key]; p != nil {
		return p.route()
	}
	return Route{}
}

// Lost counts the datagrams that neither a direct path nor the relay has taken. One that is kept for a
// later attempt only counts when it is given up.
func (c *Conn) Lost() uint64 { return c.lost.Load() }

// Run keeps track of this node's external address, until the connection is closed. For that, somebody
// has to call Receive meanwhile, as the tunnel does.
func (c *Conn) Run() {
	c.watchExternalAddress(c.open)
	for _, p := range c.peers.Load().byKey {
		p.stop()
	}
}

// Receive waits for a series of datagrams for the tunnel that comes directly from an address. What is
// meant for the Conn is handled here. It may also be a part of the series, and the tunnel ignores it.
func (c *Conn) Receive(buffer []byte) (n, size int, source netip.AddrPort, err error) {
	for {
		n, size, source, err = c.config.Socket.Receive(buffer)
		if err != nil {
			return 0, 0, source, err
		}
		forTunnel := false
		for datagram := range slices.Chunk(buffer[:n], size) {
			if !c.receiveAnswer(datagram) && !c.receiveProbe(datagram, source) {
				forTunnel = true
			}
		}
		if forTunnel {
			return n, size, source, nil
		}
	}
}

// receiveProbe reports whether a datagram was a probe. It came directly from an address or, if that
// isn't valid, through the relay.
func (c *Conn) receiveProbe(datagram []byte, source netip.AddrPort) bool {
	label, ok := probe.LabelOf(datagram)
	if !ok {
		return false
	}
	if p := c.peers.Load().byLabel[label]; p != nil {
		p.receiveProbe(datagram, source)
	}
	return true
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
	return link.Run(ctx, func(key noise.PublicKey, datagram []byte) {
		if p := c.peers.Load().byKey[key]; p != nil && !c.receiveProbe(datagram, netip.AddrPort{}) {
			p.relayReceived.Add(uint64(len(datagram)))
			c.config.Relayed(datagram, p.standIn)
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
func (c *Conn) sendRelayed(key noise.PublicKey, datagram []byte) bool {
	link := c.relay.Load()
	return link != nil && link.Send(key, datagram)
}

// sendDirect reports whether the operating system has sent a datagram.
func (c *Conn) sendDirect(address netip.AddrPort, datagram []byte) bool {
	return c.sendSeries(address, datagram, len(datagram))
}

// sendSeries does the same for a series of datagrams.
func (c *Conn) sendSeries(address netip.AddrPort, series []byte, size int) bool {
	return c.config.Socket.Send(series, size, address) == nil
}

// Send sends a series of datagrams to a peer, if the destination is a stand-in, or to a real address,
// to answer somebody who isn't known yet.
func (c *Conn) Send(series []byte, size int, destination netip.AddrPort) error {
	if !standIns.Contains(destination.Addr()) {
		return c.config.Socket.Send(series, size, destination)
	}
	p := c.peers.Load().byStandIn[destination]
	if p == nil {
		return errUnknownPeer
	}
	p.send(series, size)
	return nil
}

// Close closes the socket, which interrupts Receive, and ends Run.
func (c *Conn) Close() error {
	c.close()
	return c.config.Socket.Close()
}

// notify wakes up whoever waits for something. If nobody does yet, it is kept for later.
func notify(waiting chan struct{}) {
	select {
	case waiting <- struct{}{}:
	default:
	}
}
