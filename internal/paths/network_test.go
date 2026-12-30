package paths

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/relay"
	"github.com/Parthi-bun/mesh-vpn/internal/stun"
	"github.com/Parthi-bun/mesh-vpn/internal/udp"
)

// access is how a host is connected to the simulated internet. The lab has the same kinds,
// made from real routers.
type access struct {
	name string
	// translated hosts have a private address behind a NAT with a public one.
	translated bool
	// perDestination NATs use a new port for each destination.
	perDestination bool
	// Whether incoming packets must be from an address, or address and port, that the host
	// has sent something to.
	checksAddress, checksPort bool
	blocked                   bool
}

var (
	public            = access{name: "public"}
	fullCone          = access{name: "full cone", translated: true}
	addressRestricted = access{name: "address-restricted", translated: true, checksAddress: true}
	portRestricted    = access{name: "port-restricted", translated: true, checksAddress: true, checksPort: true}
	symmetric         = access{name: "symmetric", translated: true, perDestination: true, checksAddress: true, checksPort: true}
	blocked           = access{name: "blocked", blocked: true}
)

var stunServer = netip.MustParseAddrPort("203.0.113.1:443")

const (
	hostPort = 41641
	// oneWay is how long a packet takes across the internet, and lanDelay on a local
	// network. The relay takes twice as long as the direct way.
	oneWay   = 20 * time.Millisecond
	lanDelay = time.Millisecond
)

// internet connects hosts, a STUN server and a relay.
type internet struct {
	*testing.T
	relay *relay.Server

	mu    sync.Mutex
	hosts []*host
	// drop decides whether a packet between two hosts gets lost.
	drop func(from, to netip.AddrPort) bool
	// dropData is the same, but sees what is in a packet.
	dropData func(data []byte, from netip.AddrPort) bool
	// delay replaces oneWay for certain paths.
	delay func(from, to netip.AddrPort) time.Duration
	// tap sees everything that hosts send directly to each other.
	tap func(data []byte)
	// sent counts the packets that hosts have sent directly, except to the STUN server.
	sent  int
	moves int // How often a host has moved to another network.
}

func newInternet(t *testing.T) *internet {
	return &internet{T: t, relay: relay.NewServer(slog.New(slog.DiscardHandler))}
}

// host is a computer with a Conn, and also its socket.
type host struct {
	*Conn
	net       *internet
	access    access
	key       noise.PublicKey
	private   netip.Addr
	public    netip.Addr
	lan       int // Hosts with the same number can reach each other's private address.
	inbox     chan datagram
	closed    chan struct{}
	closeOnce sync.Once

	// Of the NAT. Guarded by net.mu.
	ports     map[string]uint16 // By destination, or "" if they share one.
	contacted map[string]bool   // External port and remote address, with and without its port.
	nextPort  uint16

	relayStream net.Conn
	leaveRelay  func()
	// receiveRelayed handles what arrives through the relay.
	receiveRelayed func(datagram []byte, source netip.AddrPort)
	received       chan string
}

// datagram is what a host receives at once. If it has a size, it is a series of datagrams.
type datagram struct {
	data   []byte
	source netip.AddrPort
	size   int
}

// join adds a host to the internet.
func (n *internet) join(kind access) *host {
	n.Helper()
	return n.joinAs(noise.GeneratePrivateKey(), kind)
}

func (n *internet) joinAs(key noise.PrivateKey, kind access) *host {
	n.Helper()
	identity, err := noise.NewIdentity(key)
	if err != nil {
		n.Fatal(err)
	}
	number := byte(len(n.hosts) + 1)
	h := &host{
		net:      n,
		access:   kind,
		key:      identity.PublicKey(),
		private:  netip.AddrFrom4([4]byte{192, 168, number, 2}),
		public:   netip.AddrFrom4([4]byte{198, 51, 100, number}),
		lan:      int(number),
		inbox:    make(chan datagram, 1000),
		closed:   make(chan struct{}),
		nextPort: 1000 * uint16(number),
		received: make(chan string, 1000),
	}
	h.receiveRelayed = func(datagram []byte, _ netip.AddrPort) { h.received <- string(datagram) }
	h.forgetMappings()
	if !kind.translated {
		h.private = h.public
	}
	h.Conn = New(Config{
		Identity:   identity,
		Socket:     h.socket(),
		Port:       hostPort,
		Mesh:       netip.MustParsePrefix("10.90.0.0/16"),
		STUNServer: stunServer.String(),
		LocalAddresses: func() ([]netip.Addr, error) {
			n.mu.Lock()
			defer n.mu.Unlock()
			return []netip.Addr{h.private}, nil
		},
		Relayed: func(datagram []byte, source netip.AddrPort) { h.receiveRelayed(datagram, source) },
		Log:     slog.New(slog.DiscardHandler),
	})
	n.mu.Lock()
	n.hosts = append(n.hosts, h)
	n.mu.Unlock()
	return h
}

// addAddress gives a host another public address, by which it can be reached as well.
func (n *internet) addAddress(h *host, ip netip.Addr) {
	addresses, err := h.config.LocalAddresses()
	if err != nil {
		n.Fatal(err)
	}
	addresses = append(slices.Clone(addresses), ip)
	h.config.LocalAddresses = func() ([]netip.Addr, error) { return addresses, nil }
	n.hosts = append(n.hosts, &host{net: n, access: public, public: ip, private: ip, inbox: h.inbox})
}

// start connects the hosts, and gives them time to find out their external addresses.
func (n *internet) start(hosts ...*host) {
	n.Helper()
	n.connect(hosts...)
	time.Sleep(time.Second)
}

// connect runs the hosts, connects them to the relay and introduces them to each other.
func (n *internet) connect(hosts ...*host) {
	n.Helper()
	var keys []noise.PublicKey
	for _, h := range hosts {
		keys = append(keys, h.key)
	}
	for _, h := range hosts {
		h.SetPeers(slices.DeleteFunc(slices.Clone(keys), func(k noise.PublicKey) bool { return k == h.key }))
		done := make(chan struct{})
		go func() { h.Run(); close(done) }()
		go h.receiveAll()
		n.Cleanup(func() { h.Close(); <-done })
		h.connectRelay()
	}
}

func (h *host) connectRelay() {
	near, far := net.Pipe()
	h.relayStream = near
	ctx, cancel := context.WithCancel(h.net.Context())
	h.leaveRelay = cancel
	go h.net.relay.Serve(h.net.Context(), h.key, far)
	go h.UseRelay(ctx, silentStream{near})
	synctest.Wait()
}

// silentStream can only be closed on one side. The other isn't told, as if the network in
// between had gone away.
type silentStream struct{ net.Conn }

func (s silentStream) Close() error { return s.SetDeadline(time.Now()) }

// relayDelay is how long it takes to connect to the relay again: a few round trips.
const relayDelay = 8 * oneWay

// moveTo takes the host to another network, where it has another address. Its connection to the
// relay dies, and it opens a new one.
func (h *host) moveTo(kind access) {
	h.net.mu.Lock()
	h.net.moves++
	number := byte(100 + h.net.moves)
	h.access, h.lan = kind, int(number)
	h.private = netip.AddrFrom4([4]byte{192, 168, number, 2})
	h.public = netip.AddrFrom4([4]byte{198, 51, 100, number})
	if !kind.translated {
		h.private = h.public
	}
	h.net.mu.Unlock()
	h.forgetMappings()
	h.leaveRelay()
	h.Moved()
	time.AfterFunc(relayDelay, h.connectRelay)
}

// receiveAll plays the tunnel's part.
func (h *host) receiveAll() {
	buffer := make([]byte, udp.MaxSeries)
	for {
		n, size, _, err := h.Receive(buffer)
		if err != nil {
			return
		}
		for datagram := range slices.Chunk(buffer[:n], size) {
			h.received <- string(datagram)
		}
	}
}

// send sends a datagram the way that the tunnel does.
func (h *host) send(to *host, text string) {
	h.net.Helper()
	if err := h.Send([]byte(text), len(text), h.StandIn(to.key)); err != nil {
		h.net.Fatal(err)
	}
}

// mustReach requires that a datagram arrives soon, whatever way it takes.
func (h *host) mustReach(to *host) {
	h.net.Helper()
	h.mustReachWithin(to, 10*oneWay)
}

func (h *host) mustReachWithin(to *host, limit time.Duration) {
	h.net.Helper()
	text := fmt.Sprint("hello at ", time.Now())
	h.send(to, text)
	timeout := time.After(limit)
	for {
		select {
		case got := <-to.received:
			if got == text {
				return
			}
		case <-timeout:
			h.net.Fatalf("a datagram from %s to %s got lost", h.access.name, to.access.name)
		}
	}
}

// talk has two hosts exchange a datagram every 100 milliseconds. It returns how long the
// longest gap was, for either of them.
func talk(a, b *host, duration time.Duration) (longestGap time.Duration) {
	lastAtA, lastAtB := time.Now(), time.Now()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for end := time.Now().Add(duration); time.Now().Before(end); {
		select {
		case <-ticker.C:
			a.send(b, "ping")
			b.send(a, "pong")
		case <-a.received:
			longestGap = max(longestGap, time.Since(lastAtA))
			lastAtA = time.Now()
		case <-b.received:
			longestGap = max(longestGap, time.Since(lastAtB))
			lastAtB = time.Now()
		}
	}
	return max(longestGap, time.Since(lastAtA), time.Since(lastAtB))
}

// isDirect reports whether two hosts use a direct path to each other.
func isDirect(a, b *host) bool {
	return a.Route(b.key).Direct.IsValid() && b.Route(a.key).Direct.IsValid()
}

// packetsDuring returns how many packets all hosts together send directly.
func (n *internet) packetsDuring(d time.Duration) int {
	n.mu.Lock()
	before := n.sent
	n.mu.Unlock()
	time.Sleep(d)
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.sent - before
}

// forgetMappings is what happens when the host's NAT restarts.
func (h *host) forgetMappings() {
	h.net.mu.Lock()
	defer h.net.mu.Unlock()
	h.ports, h.contacted = make(map[string]uint16), make(map[string]bool)
}

// translate returns the address and port that a packet from this host seems to come from.
func (h *host) translate(destination netip.AddrPort) netip.AddrPort {
	if !h.access.translated {
		return netip.AddrPortFrom(h.public, hostPort)
	}
	key := ""
	if h.access.perDestination {
		key = destination.String()
	}
	if h.ports[key] == 0 {
		h.nextPort++
		h.ports[key] = h.nextPort
	}
	port := h.ports[key]
	h.contacted[fmt.Sprint(port, destination.Addr())] = true
	h.contacted[fmt.Sprint(port, destination)] = true
	return netip.AddrPortFrom(h.public, port)
}

// admits reports whether a packet to one of the host's external ports gets through.
func (h *host) admits(port uint16, source netip.AddrPort) bool {
	if !h.access.translated {
		return port == hostPort
	}
	open := false
	for _, p := range h.ports {
		open = open || p == port
	}
	return open &&
		(!h.access.checksAddress || h.contacted[fmt.Sprint(port, source.Addr())]) &&
		(!h.access.checksPort || h.contacted[fmt.Sprint(port, source)])
}

// socket is a host's socket on the simulated internet.
type socket struct{ *host }

func (h *host) socket() socket { return socket{h} }

func (s socket) Receive(buffer []byte) (n, size int, source netip.AddrPort, err error) {
	select {
	case d := <-s.inbox:
		return copy(buffer, d.data), cmp.Or(d.size, len(d.data)), d.source, nil
	case <-s.closed:
		return 0, 0, netip.AddrPort{}, net.ErrClosed
	}
}

func (s socket) Close() error {
	s.closeOnce.Do(func() { close(s.closed) })
	return nil
}

func (s socket) Send(series []byte, size int, destination netip.AddrPort) error {
	select {
	case <-s.closed:
		return net.ErrClosed
	default:
	}
	s.net.mu.Lock()
	defer s.net.mu.Unlock()
	for data := range slices.Chunk(bytes.Clone(series), size) {
		s.sendDatagram(data, destination)
	}
	return nil
}

// sendDatagram sends a single datagram. The caller holds n.mu.
func (s socket) sendDatagram(data []byte, destination netip.AddrPort) {
	n := s.net
	if destination != stunServer {
		n.sent++
		if n.tap != nil {
			n.tap(data)
		}
	}
	local := netip.AddrPortFrom(s.private, hostPort)
	for _, h := range n.hosts {
		if h.lan == s.lan && destination == netip.AddrPortFrom(h.private, hostPort) {
			n.deliver(h, datagram{data: data, source: local}, destination, lanDelay)
			return
		}
	}
	if s.access.blocked || destination.Addr().IsPrivate() {
		return
	}
	source := s.translate(destination)
	if destination == stunServer {
		request, err := stun.ParseRequest(data)
		if err != nil {
			n.Errorf("STUN server received %x: %v", data, err)
			return
		}
		answer := stun.Response{ID: request.ID, Mapped: source}.Marshal()
		n.deliver(s.host, datagram{data: answer, source: stunServer}, source, 2*oneWay)
		return
	}
	for _, h := range n.hosts {
		if h.public == destination.Addr() && !h.access.blocked {
			delay := oneWay
			if n.delay != nil {
				delay = n.delay(source, destination)
			}
			n.deliver(h, datagram{data: data, source: source}, destination, delay)
		}
	}
}

// deliver brings a packet to a host. The caller holds n.mu.
func (n *internet) deliver(to *host, d datagram, destination netip.AddrPort, delay time.Duration) {
	if n.drop != nil && n.drop(d.source, destination) || n.dropData != nil && n.dropData(d.data, d.source) {
		return
	}
	time.AfterFunc(delay, func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		if destination.Addr() == to.private || to.admits(destination.Port(), d.source) {
			select {
			case to.inbox <- d:
			default:
			}
		}
	})
}
