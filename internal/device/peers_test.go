package device

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/wire"
)

func setPeers(t *testing.T, n *node, peers ...PeerConfig) {
	t.Helper()
	if err := n.device.SetPeers(peers); err != nil {
		t.Fatal(err)
	}
}

func TestPeersComeAndGo(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		carol := newNode(t, "10.0.0.3", "192.0.2.3:3000")
		carol.start(t, network, alice.asPeer())
		carol.send(alice, "waiting")
		expect(t, alice)

		setPeers(t, alice, bob.asPeer(), carol.asPeer())
		alice.send(bob, "still here")
		alice.send(carol, "welcome")
		expect(t, bob, "still here")
		expect(t, carol, "welcome")
		expect(t, alice, "waiting") // Until the handshake that alice started.

		setPeers(t, alice, bob.asPeer())
		network.sent()
		alice.send(carol, "gone")
		carol.send(alice, "gone")
		expect(t, alice)
		expect(t, carol)
		time.Sleep(time.Hour)
		synctest.Wait()
		for _, d := range network.sent() {
			if d.source == alice.outer && d.destination == carol.outer {
				t.Fatalf("a removed peer was sent a message of type %d", d.kind())
			}
		}
		if n := alice.indicesInUse(); n != 0 {
			t.Errorf("%d indices are still in use", n)
		}

		setPeers(t, alice, bob.asPeer(), carol.asPeer())
		carol.send(alice, "back again")
		expect(t, alice, "back again")
	})
}

// TestUnchangedPeersAreLeftAlone replaces the list while bob is connected, and has moved to
// an address that only the device knows.
func TestUnchangedPeersAreLeftAlone(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		alice.send(bob, "hello")
		expect(t, bob, "hello")
		bob.conn.move(netip.MustParseAddrPort("198.51.100.7:7"))
		bob.send(alice, "I moved")
		expect(t, alice, "I moved")
		network.sent()

		setPeers(t, alice, bob.asPeer())
		alice.send(bob, "noted")
		expect(t, bob, "noted")
		if sent := network.sent(); len(sent) != 1 || sent[0].kind() != wire.TypeTransport {
			t.Errorf("sent %d messages, want one packet in the same session", len(sent))
		}

		// A new endpoint in the configuration does count.
		bob.conn.move(netip.MustParseAddrPort("198.51.100.8:8"))
		moved := bob.asPeer()
		moved.Endpoint = netip.MustParseAddrPort("198.51.100.8:8")
		setPeers(t, alice, moved)
		alice.send(bob, "found you")
		expect(t, bob, "found you")
	})
}

// TestKeepaliveStartsWithTheEndpoint adds what a peer needs for a connection step by step.
// TestWaitingPacketsFollowTheAddress moves an address from bob to carol while a packet for it
// is waiting for a handshake with bob.
func TestWaitingPacketsFollowTheAddress(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		carol := newNode(t, "10.0.0.3", "192.0.2.3:3000")
		carol.start(t, network, alice.asPeer())
		network.setRoute(func(datagram) int { return 0 })
		alice.send(bob, "not for bob any more")
		synctest.Wait()
		before, after := bob.asPeer(), carol.asPeer()
		before.AllowedIPs, after.AllowedIPs = nil, before.AllowedIPs
		setPeers(t, alice, before, after)
		network.setRoute(nil)
		time.Sleep(2 * rekeyTimeout)
		expect(t, bob)
		alice.send(bob, "for carol")
		expect(t, carol, "for carol")
	})
}

// blockedConn can't send anything until it is closed.
type blockedConn struct{ *fakeConn }

func (c blockedConn) Send([]byte, int, netip.AddrPort) error {
	<-c.closed
	return net.ErrClosed
}

// TestStopWhileStarting cancels a device whose first message is stuck.
func TestStopWhileStarting(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		peer := newNode(t, "10.0.0.2", "192.0.2.2:2000").asPeer()
		peer.PersistentKeepalive = time.Second
		conn := blockedConn{network.listen(netip.MustParseAddrPort("192.0.2.1:1000"))}
		device, err := New(Config{PrivateKey: noise.GeneratePrivateKey(), MTU: testMTU, Peers: []PeerConfig{peer}},
			newFakeTUN(), conn, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- device.Run(ctx) }()
		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		default:
			conn.Close()
			t.Error("Run() doesn't return")
		}
	})
}

func TestKeepaliveStartsWithTheEndpoint(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		peer := bob.asPeer()
		peer.PersistentKeepalive = 25 * time.Second
		peer.Endpoint = netip.AddrPort{}
		carol := newNode(t, "10.0.0.3", "192.0.2.3:3000")
		carol.start(t, network, peer)
		setPeers(t, bob, alice.asPeer(), carol.asPeer())
		synctest.Wait()
		if sent := network.sent(); len(sent) != 0 {
			t.Fatalf("sent %d messages without an endpoint", len(sent))
		}
		peer.Endpoint = bob.outer
		setPeers(t, carol, peer)
		synctest.Wait()
		if carol.device.Peers()[0].LastHandshake.IsZero() {
			t.Error("no handshake although a keepalive was due")
		}
	})
}

// TestNothingIsSentOutsideRun replaces the peers of a device before it runs and afterwards.
func TestNothingIsSentOutsideRun(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		peer := newNode(t, "10.0.0.2", "192.0.2.2:2000").asPeer()
		peer.PersistentKeepalive = 25 * time.Second
		conn := network.listen(netip.MustParseAddrPort("192.0.2.1:1000"))
		config := Config{PrivateKey: noise.GeneratePrivateKey(), MTU: testMTU, Peers: []PeerConfig{peer}}
		device, err := New(config, newFakeTUN(), conn, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		change := func(when string) {
			for _, peers := range [][]PeerConfig{{peer}, nil, {peer}, {peer}} {
				if err := device.SetPeers(peers); err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(time.Minute)
			synctest.Wait()
			if n := len(network.sent()); n != 0 {
				t.Errorf("%d messages were sent %s", n, when)
			}
		}
		change("before Run")
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := device.Run(ctx); err != nil {
			t.Fatal(err)
		}
		network.sent()
		change("after Run")
	})
}

// brokenTUN fails at once, and again when it is closed.
type brokenTUN struct {
	*fakeTUN
	onClose func()
}

var errRead, errClose = errors.New("can't read"), errors.New("can't close")

func (brokenTUN) Read(func(int) []byte) error { return errRead }

func (b brokenTUN) Close() error {
	b.onClose()
	return errors.Join(b.fakeTUN.Close(), errClose)
}

// TestRunReportsFailures also has the device cancelled when it has already failed.
func TestRunReportsFailures(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	conn := newNetwork().listen(netip.MustParseAddrPort("192.0.2.1:1000"))
	config := Config{PrivateKey: noise.GeneratePrivateKey(), MTU: testMTU}
	device, err := New(config, brokenTUN{newFakeTUN(), cancel}, conn, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := device.Run(ctx); !errors.Is(err, errRead) || !errors.Is(err, errClose) {
		t.Errorf("Run() = %v, want both failures", err)
	}
}

func TestInvalidPeersChangeNothing(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		same := PeerConfig{PublicKey: noise.PublicKey{1}, AllowedIPs: bob.asPeer().AllowedIPs}
		if err := alice.device.SetPeers([]PeerConfig{bob.asPeer(), same}); err == nil {
			t.Error("two peers with the same address were accepted")
		}
		alice.send(bob, "unaffected")
		expect(t, bob, "unaffected")
	})
}

// TestPeersChangeDuringTraffic is mostly for the race detector.
func TestPeersChangeDuringTraffic(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		var group sync.WaitGroup
		group.Go(func() {
			for range 200 {
				alice.send(bob, "out")
				time.Sleep(10 * time.Millisecond)
			}
		})
		group.Go(func() {
			for i := range 100 {
				if i%2 == 0 {
					setPeers(t, alice)
				} else {
					setPeers(t, alice, bob.asPeer())
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
		group.Wait()
		time.Sleep(time.Hour)
		synctest.Wait()
		bob.received()
		alice.send(bob, "last")
		expect(t, bob, "last")
	})
}

func TestStatus(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		if got := bob.device.Peers()[0]; got != (PeerStatus{PublicKey: alice.public}) {
			t.Errorf("before any contact: %+v", got)
		}
		alice.send(bob, "hello")
		expect(t, bob, "hello")
		a, b := alice.device.Peers()[0], bob.device.Peers()[0]
		if b.Endpoint != alice.outer || !b.LastHandshake.Equal(time.Now()) {
			t.Errorf("after a handshake: %+v", b)
		}
		if a.Sent == 0 || a.Sent != b.Received || a.Received != b.Sent {
			t.Errorf("alice counts %d sent and %d received, bob %d and %d", a.Sent, a.Received, b.Sent, b.Received)
		}

		alice.conn.unplug()
		alice.send(bob, "lost")
		synctest.Wait()
		if sent := alice.device.Peers()[0].Sent; sent != a.Sent {
			t.Errorf("counted %d bytes that couldn't be sent", sent-a.Sent)
		}
	})
}

// wordFilter refuses incoming packets that contain "bad" and outgoing ones that contain
// "secret", and records what should be sent.
type wordFilter struct {
	mu  sync.Mutex
	log []string
}

func (f *wordFilter) Outgoing(peer noise.PublicKey, packet []byte, _ time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, fmt.Sprintf("%s to %s", packet[20:], peer))
	return !strings.Contains(string(packet), "secret")
}

func (f *wordFilter) Incoming(_ noise.PublicKey, packet []byte, _ time.Time) bool {
	return !strings.Contains(string(packet), "bad")
}

func TestFilter(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := newNode(t, "10.0.0.1", "192.0.2.1:1000"), newNode(t, "10.0.0.2", "192.0.2.2:2000")
		filter := new(wordFilter)
		alice.filter = filter
		alice.start(t, network, bob.asPeer())
		bob.start(t, network, alice.asPeer())
		bob.send(alice, "good")
		bob.send(alice, "bad")
		expect(t, alice, "good")
		alice.send(bob, "secret")
		alice.send(bob, "bad is fine this way")
		expect(t, bob, "bad is fine this way")
		want := []string{fmt.Sprintf("secret to %s", bob.public), fmt.Sprintf("bad is fine this way to %s", bob.public)}
		if !slices.Equal(filter.log, want) {
			t.Errorf("the filter was asked about %q, want %q", filter.log, want)
		}
	})
}
