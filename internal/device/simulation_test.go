package device

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/wire"
)

const testMTU = 1420

// datagram is something that a node put on the simulated network.
type datagram struct {
	source, destination netip.AddrPort
	data                []byte
	sent                time.Time
}

func (d datagram) kind() wire.Type { return wire.Type(d.data[0]) }

// network is a simulated internet. It delivers datagrams instantly.
type network struct {
	mu    sync.Mutex
	conns map[netip.AddrPort]*fakeConn
	log   []datagram

	// route decides what happens to a datagram, by returning how many copies arrive.
	// If it is nil, one does.
	route func(datagram) int
}

func newNetwork() *network { return &network{conns: make(map[netip.AddrPort]*fakeConn)} }

func (n *network) setRoute(route func(datagram) int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.route = route
}

// setLatency makes every datagram take some time, and then arrive.
func (n *network) setLatency(latency time.Duration) {
	n.setRoute(func(d datagram) int {
		receiver := n.conns[d.destination]
		time.AfterFunc(latency, func() { receiver.inject(d) })
		return 0
	})
}

// sent returns everything sent since the last call.
func (n *network) sent() []datagram {
	n.mu.Lock()
	defer n.mu.Unlock()
	log := n.log
	n.log = nil
	return log
}

func (n *network) deliver(d datagram) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.log = append(n.log, d)
	copies := 1
	if n.route != nil {
		copies = n.route(d)
	}
	receiver := n.conns[d.destination]
	if receiver == nil {
		return
	}
	for range copies {
		receiver.inject(d)
	}
}

// fakeConn is a node's connection to the simulated network.
type fakeConn struct {
	network *network
	inbox   chan datagram
	closed  chan struct{}
	// next has left the inbox already, but didn't fit into the last series. It has no data if there
	// is none like that.
	next datagram

	mu        sync.Mutex
	address   netip.AddrPort
	unplugged bool
	sends     int // How many series were sent.
}

func (n *network) listen(address netip.AddrPort) *fakeConn {
	c := &fakeConn{
		network: n,
		inbox:   make(chan datagram, 4096),
		closed:  make(chan struct{}),
		address: address,
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.conns[address] = c
	return c
}

// move gives the connection another address, as when a laptop changes networks.
func (c *fakeConn) move(address netip.AddrPort) {
	c.network.mu.Lock()
	defer c.network.mu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.network.conns, c.address)
	c.network.conns[address] = c
	c.address = address
}

// unplug makes all further attempts to send something fail.
func (c *fakeConn) unplug() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.unplugged = true
}

// inject delivers a datagram that needn't have been sent by a node.
func (c *fakeConn) inject(d datagram) {
	select {
	case c.inbox <- d:
	default: // Like a real socket, drop what doesn't fit in the buffer.
	}
}

// Receive returns as many datagrams together as Linux would.
func (c *fakeConn) Receive(buffer []byte) (n, size int, source netip.AddrPort, err error) {
	first := c.next
	c.next = datagram{}
	if len(first.data) == 0 {
		select {
		case first = <-c.inbox:
		case <-c.closed:
			return 0, 0, netip.AddrPort{}, net.ErrClosed
		}
	}
	n = copy(buffer, first.data)
	size, source = n, first.source
	for n%size == 0 { // Nothing can follow a shorter one.
		select {
		case d := <-c.inbox:
			if d.source != source || len(d.data) > size || n+len(d.data) > len(buffer) {
				c.next = d
				return n, size, source, nil
			}
			n += copy(buffer[n:], d.data)
		default:
			return n, size, source, nil
		}
	}
	return n, size, source, nil
}

func (c *fakeConn) Send(series []byte, size int, destination netip.AddrPort) error {
	c.mu.Lock()
	source, unplugged := c.address, c.unplugged
	c.sends++
	c.mu.Unlock()
	if unplugged {
		return errors.New("network is unreachable")
	}
	for data := range slices.Chunk(series, size) {
		c.network.deliver(datagram{source: source, destination: destination, data: bytes.Clone(data), sent: time.Now()})
	}
	return nil
}

func (c *fakeConn) Close() error { close(c.closed); return nil }

// fakeTUN stands in for the operating system's side of the tunnel.
type fakeTUN struct {
	outgoing chan []byte // Packets that the system sends into the tunnel.
	incoming chan []byte // Packets that came out of it.
	closed   chan struct{}
	batch    sync.Mutex // Held while packets are added that the device should read together.
	broken   error      // Why the system takes no packets, or nil.
}

func newFakeTUN() *fakeTUN {
	return &fakeTUN{
		outgoing: make(chan []byte, 4096),
		incoming: make(chan []byte, 4096),
		closed:   make(chan struct{}),
	}
}

// Read returns all packets that are waiting.
func (t *fakeTUN) Read(add func(size int) []byte) error {
	select {
	case packet := <-t.outgoing:
		copy(add(len(packet)), packet)
	case <-t.closed:
		return os.ErrClosed
	}
	t.batch.Lock()
	defer t.batch.Unlock()
	for {
		select {
		case packet := <-t.outgoing:
			copy(add(len(packet)), packet)
		default:
			return nil
		}
	}
}

func (t *fakeTUN) Write(packets [][]byte) (failed int, err error) {
	if t.broken != nil {
		return len(packets), t.broken
	}
	for _, packet := range packets {
		t.incoming <- bytes.Clone(packet)
	}
	return 0, nil
}

func (t *fakeTUN) Close() error { close(t.closed); return nil }

// node is a running Device in the simulation.
type node struct {
	key    noise.PrivateKey
	public noise.PublicKey
	inner  netip.Addr     // Its address inside the tunnel.
	outer  netip.AddrPort // Its address on the simulated network.

	filter Filter // May be nil.
	device *Device
	tun    *fakeTUN
	conn   *fakeConn
	// wrapConn may be nil. It changes how the node is connected.
	wrapConn func(*fakeConn) Conn
	// fixedEndpoints is part of the configuration.
	fixedEndpoints bool
	// asleep is for how many nanoseconds the computer has slept.
	asleep atomic.Int64
}

func newNode(t *testing.T, inner, outer string) *node {
	t.Helper()
	key := noise.GeneratePrivateKey()
	identity, err := noise.NewIdentity(key)
	if err != nil {
		t.Fatal(err)
	}
	return &node{
		key:    key,
		public: identity.PublicKey(),
		inner:  netip.MustParseAddr(inner),
		outer:  netip.MustParseAddrPort(outer),
	}
}

// asPeer describes the node to another one, which knows its endpoint.
func (n *node) asPeer() PeerConfig {
	return PeerConfig{
		PublicKey:  n.public,
		AllowedIPs: []netip.Prefix{netip.PrefixFrom(n.inner, n.inner.BitLen())},
		Endpoint:   n.outer,
	}
}

// start runs the node until the end of the test.
func (n *node) start(t *testing.T, network *network, peers ...PeerConfig) {
	t.Helper()
	n.tun, n.conn = newFakeTUN(), network.listen(n.outer)
	log := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}))
	var conn Conn = n.conn
	if n.wrapConn != nil {
		conn = n.wrapConn(n.conn)
	}
	device, err := New(Config{
		PrivateKey:     n.key,
		Peers:          peers,
		MTU:            testMTU,
		Filter:         n.filter,
		FixedEndpoints: n.fixedEndpoints,
		TimeAsleep:     func() time.Duration { return time.Duration(n.asleep.Load()) },
	}, n.tun, conn, log)
	if err != nil {
		t.Fatal(err)
	}
	n.device = device

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- device.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run() = %v", err)
		}
	})
}

// sleep has the node's computer sleep. The device doesn't hear of that by itself.
func (n *node) sleep(duration time.Duration) { n.asleep.Add(int64(duration)) }

// send passes a packet to the node for another one, as its system would.
func (n *node) send(to *node, payload string) { n.sendFrom(n.inner, to, payload) }

func (n *node) sendFrom(source netip.Addr, to *node, payload string) {
	n.tun.outgoing <- newPacket(source, to.inner, payload)
}

// received returns the payloads of all packets that have come out of the tunnel.
func (n *node) received() []string {
	var payloads []string
	for {
		select {
		case packet := <-n.tun.incoming:
			payloads = append(payloads, string(packet[20:]))
		default:
			return payloads
		}
	}
}

// indicesInUse returns how many handshakes and sessions the node keeps track of.
func (n *node) indicesInUse() int {
	n.device.indices.mu.RLock()
	defer n.device.indices.mu.RUnlock()
	return len(n.device.indices.entries)
}

// newPacket returns an IPv4 packet with just the fields that a tunnel looks at.
func newPacket(source, destination netip.Addr, payload string) []byte {
	packet := make([]byte, 20, 20+len(payload))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:], uint16(20+len(payload)))
	copy(packet[12:16], source.AsSlice())
	copy(packet[16:20], destination.AsSlice())
	return append(packet, payload...)
}

// simulate runs a test in a bubble with a fake clock. Sleeping there takes no time.
func simulate(t *testing.T, test func(t *testing.T, network *network)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) { test(t, newNetwork()) })
}

// startPair runs two nodes that know each other. Only alice knows an endpoint.
func startPair(t *testing.T, network *network) (alice, bob *node) {
	t.Helper()
	alice = newNode(t, "10.0.0.1", "192.0.2.1:1000")
	bob = newNode(t, "10.0.0.2", "192.0.2.2:2000")
	alicePeer := alice.asPeer()
	alicePeer.Endpoint = netip.AddrPort{}
	alice.start(t, network, bob.asPeer())
	bob.start(t, network, alicePeer)
	return alice, bob
}

func count(datagrams []datagram, kind wire.Type) int {
	n := 0
	for _, d := range datagrams {
		if d.kind() == kind {
			n++
		}
	}
	return n
}
