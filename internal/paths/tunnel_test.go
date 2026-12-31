package paths

import (
	"context"
	"encoding/binary"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/device"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/probe"
)

// These tests put the real tunnel on top of the paths.

// tunnel is a host with a tunnel. It is also the tunnel's TUN device.
type tunnel struct {
	*host
	device   *device.Device
	address  netip.Addr
	outgoing chan []byte
	arrived  chan struct{} // Receives something for every packet.
	closed   chan struct{}
}

func (t *tunnel) Read(add func(size int) []byte) error {
	select {
	case packet := <-t.outgoing:
		copy(add(len(packet)), packet)
		return nil
	case <-t.closed:
		return net.ErrClosed
	}
}

func (t *tunnel) Write(packets [][]byte) (failed int, err error) {
	for range packets {
		t.arrived <- struct{}{}
	}
	return 0, nil
}

func (t *tunnel) Close() error { close(t.closed); return nil }

// connectTunnels puts a tunnel between two hosts that aren't connected yet.
func (n *internet) connectTunnels(kindA, kindB access) (a, b *tunnel) {
	n.Helper()
	keys := map[*tunnel]noise.PrivateKey{}
	add := func(kind access, address string) *tunnel {
		key := noise.GeneratePrivateKey()
		t := &tunnel{
			host:     n.joinAs(key, kind),
			address:  netip.MustParseAddr(address),
			outgoing: make(chan []byte),
			arrived:  make(chan struct{}, 1000),
			closed:   make(chan struct{}),
		}
		keys[t] = key
		return t
	}
	a, b = add(kindA, "10.90.0.1"), add(kindB, "10.90.0.2")
	for _, ends := range [][2]*tunnel{{a, b}, {b, a}} {
		own, peer := ends[0], ends[1]
		own.SetPeers([]noise.PublicKey{peer.key})
		d, err := device.New(device.Config{
			PrivateKey:     keys[own],
			MTU:            1420,
			FixedEndpoints: true,
			Peers: []device.PeerConfig{{
				PublicKey:   peer.key,
				PostQuantum: true,
				Endpoint:    own.StandIn(peer.key),
				AllowedIPs:  []netip.Prefix{netip.PrefixFrom(peer.address, 32)},
			}},
		}, own, own.Conn, slog.New(slog.DiscardHandler))
		if err != nil {
			n.Fatal(err)
		}
		own.device, own.receiveRelayed = d, d.Receive
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { own.Run(); close(done) }()
		go d.Run(ctx)
		n.Cleanup(func() { cancel(); <-done })
		own.connectRelay()
	}
	time.Sleep(time.Second)
	return a, b
}

// sendPacket sends an IP packet through the tunnel.
func (t *tunnel) sendPacket(to *tunnel) {
	packet := make([]byte, 28)
	packet[0], packet[9] = 0x45, 17
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	copy(packet[12:], t.address.AsSlice())
	copy(packet[16:], to.address.AsSlice())
	t.outgoing <- packet
}

// forgetArrived makes sure that only later packets count.
func (t *tunnel) forgetArrived() {
	for len(t.arrived) > 0 {
		<-t.arrived
	}
}

// ask sends packets to a peer, which answers every one of them, until the first answer is there. It
// returns how long that took, or gives up after a minute.
func (t *tunnel) ask(peer *tunnel) time.Duration {
	t.forgetArrived()
	peer.forgetArrived()
	start := time.Now()
	for len(t.arrived) == 0 && time.Since(start) < time.Minute {
		t.sendPacket(peer)
		for len(peer.arrived) > 0 {
			<-peer.arrived
			peer.sendPacket(t)
		}
		time.Sleep(oneWay)
	}
	return time.Since(start)
}

// TestWakeUp has a laptop asleep until its session is too old. After it wakes up, its network changes
// three times within a moment, as on Ubuntu, and the node starts over each time. One of its handshakes
// has to succeed without a long wait, whether the laptop first finds its peer or the relay.
func TestWakeUp(t *testing.T) {
	kinds := []access{public, fullCone, addressRestricted, portRestricted, symmetric}
	for seed := range uint64(200) {
		random := rand.New(rand.NewPCG(seed, 0))
		kind := kinds[random.IntN(len(kinds))]
		sleepUpTo := func(limit time.Duration) { time.Sleep(time.Duration(random.Int64N(int64(limit)))) }
		synctest.Test(t, func(t *testing.T) {
			n := newInternet(t)
			a, b := n.connectTunnels(portRestricted, kind)
			a.ask(b)
			n.setDrop(func(_, _ netip.AddrPort) bool { return true })
			a.leaveRelay()
			time.Sleep(5 * time.Minute)
			n.setDrop(nil)

			var changes sync.WaitGroup
			changes.Go(func() {
				for range 3 {
					sleepUpTo(40 * time.Millisecond)
					a.Moved()
					a.device.StartOver()
				}
				sleepUpTo(relayDelay)
				a.connectRelay()
			})
			if took := a.ask(b); took > time.Second {
				t.Errorf("peer with %s access, seed %d: the first answer took %v", kind.name, seed, took)
			}
			changes.Wait()
		})
	}
}

// TestWireGuardBlocked has a network on the way that lets everything through directly except
// WireGuard. Pings say that the path works, so the tunnel has to find out.
func TestWireGuardBlocked(t *testing.T) {
	for name, blocked := range map[string]func(source netip.Addr, a *tunnel) bool{
		"both ways": func(netip.Addr, *tunnel) bool { return true },
		"one way":   func(source netip.Addr, a *tunnel) bool { return source == a.public },
	} {
		synctest.Test(t, func(t *testing.T) {
			n := newInternet(t)
			a, b := n.connectTunnels(public, public)
			n.mu.Lock()
			n.dropData = func(data []byte, source netip.AddrPort) bool {
				_, isProbe := probe.LabelOf(data)
				return !isProbe && source != stunServer && blocked(source.Addr(), a)
			}
			n.mu.Unlock()
			for range 60 { // Long enough to find out.
				a.sendPacket(b)
				b.sendPacket(a)
				time.Sleep(time.Second)
			}
			a.forgetArrived()
			b.forgetArrived()
			for range 300 {
				a.sendPacket(b)
				b.sendPacket(a)
				time.Sleep(time.Second)
			}
			if !isDirect(a.host, b.host) {
				t.Error("this should be about a path that seems to work")
			}
			if len(a.arrived) != 300 || len(b.arrived) != 300 {
				t.Errorf("%s: %d and %d of 300 packets have arrived", name, len(a.arrived), len(b.arrived))
			}
		})
	}
}

// TestHealthyTunnel checks that a tunnel on a direct path leaves the relay alone, except for
// its handshakes.
func TestHealthyTunnel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.connectTunnels(public, public)
		for range 600 {
			a.sendPacket(b)
			b.sendPacket(a)
			time.Sleep(time.Second)
		}
		for _, ends := range [][2]*tunnel{{a, b}, {b, a}} {
			if ends[0].distrusts(ends[1]) {
				t.Error("a direct path that works is distrusted")
			}
			if got := len(ends[0].arrived); got != 600 {
				t.Errorf("%d of 600 packets have arrived", got)
			}
		}
	})
}

// TestOutage has a laptop without any network for a while, and then in another one. In between,
// the tunnel tries one handshake after the other. Nobody may blame the new path for that.
func TestOutage(t *testing.T) {
	for _, outage := range []time.Duration{25 * time.Second, 30 * time.Second, 35 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			n := newInternet(t)
			a, b := n.connectTunnels(portRestricted, portRestricted)
			exchange := func(duration time.Duration) {
				for start := time.Now(); time.Since(start) < duration; time.Sleep(200 * time.Millisecond) {
					a.sendPacket(b)
					b.sendPacket(a)
				}
			}
			exchange(30 * time.Second)
			a.leaveRelay()
			a.Moved()
			n.setDrop(func(_, _ netip.AddrPort) bool { return true })
			exchange(outage)
			n.setDrop(nil)
			a.moveTo(portRestricted)
			exchange(10 * time.Second)
			if !isDirect(a.host, b.host) {
				t.Errorf("after %v: there is no direct path", outage)
			}
			if a.distrusts(b) || b.distrusts(a) {
				t.Errorf("after %v: a direct path that works is distrusted", outage)
			}
		})
	}
}

// distrusts reports whether the tunnel's datagrams for a peer also take the relay, because the
// direct path doesn't seem to work for them.
func (t *tunnel) distrusts(peer *tunnel) bool {
	p := t.peers.Load().byKey[peer.key]
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.distrustUntil.IsZero()
}
