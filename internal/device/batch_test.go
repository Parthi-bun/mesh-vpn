package device

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"meshvpn/internal/noise"
	"meshvpn/internal/udp"
	"meshvpn/internal/wire"
)

// sendsSinceLastCall returns how many series of datagrams the node has sent.
func (c *fakeConn) sendsSinceLastCall() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	sends := c.sends
	c.sends = 0
	return sends
}

func TestDatagramsTravelTogether(t *testing.T) {
	for name, test := range map[string]struct {
		sizes []int
		sends int
	}{
		"a file":                    {[]int{1000, 1000, 1000, 1000}, 1},
		"the end of a file":         {[]int{1000, 1000, 1000, 10}, 1},
		"sizes that padding hides":  {[]int{1000, 1001, 999}, 1},
		"a short one in the middle": {[]int{1000, 10, 1000, 1000}, 2},
		"larger and larger":         {[]int{10, 100, 1000}, 3},
	} {
		simulate(t, func(t *testing.T, network *network) {
			alice, bob := startPair(t, network)
			alice.send(bob, "begin")
			expect(t, bob, "begin")
			alice.conn.sendsSinceLastCall()

			var want []string
			alice.tun.batch.Lock()
			for i, size := range test.sizes {
				want = append(want, strings.Repeat(fmt.Sprint(i), size))
				alice.send(bob, want[i])
			}
			alice.tun.batch.Unlock()
			expect(t, bob, want...)
			if got := alice.conn.sendsSinceLastCall(); got != test.sends {
				t.Errorf("%s: %d calls to send, want %d", name, got, test.sends)
			}
		})
	}
}

// TestBatchForSeveralPeers has packets arrive together that go different ways.
func TestBatchForSeveralPeers(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice := newNode(t, "10.0.0.1", "192.0.2.1:1000")
		bob := newNode(t, "10.0.0.2", "192.0.2.2:2000")
		carol := newNode(t, "10.0.0.3", "192.0.2.3:3000")
		stranger := newNode(t, "10.0.0.4", "192.0.2.4:4000")
		alice.start(t, network, bob.asPeer(), carol.asPeer())
		bob.start(t, network, alice.asPeer())
		carol.start(t, network, alice.asPeer())
		for range 2 { // The first time, the packets have to wait for a session.
			alice.tun.batch.Lock()
			for _, to := range []*node{bob, bob, carol, stranger, bob, stranger, carol, carol, bob} {
				alice.send(to, fmt.Sprint("for ", to.inner))
			}
			alice.tun.batch.Unlock()
			expect(t, bob, slices.Repeat([]string{"for 10.0.0.2"}, 4)...)
			expect(t, carol, slices.Repeat([]string{"for 10.0.0.3"}, 3)...)
		}
	})
}

// TestReplayInSeries has the same message arrive several times in one series.
func TestReplayInSeries(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		alice.send(bob, "begin")
		expect(t, bob, "begin")
		network.sent()
		alice.send(bob, "once")
		expect(t, bob, "once")
		message := network.sent()[0]
		for range 3 {
			bob.conn.inject(message)
		}
		expect(t, bob)

		network.setRoute(func(datagram) int { return 3 })
		alice.send(bob, "one")
		alice.send(bob, "two")
		expect(t, bob, "one", "two")
	})
}

func TestEmptyDatagram(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		alice.device.Receive(nil, bob.outer)
		alice.send(bob, "still there")
		expect(t, bob, "still there")
	})
}

// TestPaddingIsEmpty checks that a message doesn't contain anything from an earlier one, which may
// have been for somebody else.
func TestPaddingIsEmpty(t *testing.T) {
	buffer := bytes.Repeat([]byte("secret"), 100)
	message, packet := appendMessage(buffer[:0], 20, testMTU)
	if len(packet) != 20 || len(message) != 32+wire.TransportOverhead {
		t.Fatalf("room for a packet of %d bytes in a message of %d", len(packet), len(message))
	}
	if padding := packet[20:32]; !bytes.Equal(padding, make([]byte, 12)) {
		t.Errorf("the padding contains %q", padding)
	}
}

func TestRuns(t *testing.T) {
	same := func(run []int, next int) bool { return next == run[0] }
	for _, test := range []struct {
		in   []int
		want [][]int
	}{
		{nil, nil},
		{[]int{1}, [][]int{{1}}},
		{[]int{1, 1, 2, 1}, [][]int{{1, 1}, {2}, {1}}},
	} {
		if got := slices.Collect(runs(test.in, same)); !slices.EqualFunc(got, test.want, slices.Equal) {
			t.Errorf("runs(%v) = %v, want %v", test.in, got, test.want)
		}
	}
	for range runs([]int{1, 2}, same) {
		break // This mustn't panic.
	}
}

// silentNetwork and silentTUN do nothing, and that very fast.
type (
	silentNetwork struct{ Conn }
	silentTUN     struct{ TUN }
)

func (silentNetwork) Send([]byte, int, netip.AddrPort) error { return nil }

func (silentTUN) Write([][]byte) error { return nil }

// newBusyPair returns two devices with a session, and packets for the first one to send. The devices
// aren't running, so the caller decides when they do what.
func newBusyPair(tb testing.TB) (sender, receiver *Device, packets [][]byte) {
	tb.Helper()
	keys := []noise.PrivateKey{noise.GeneratePrivateKey(), noise.GeneratePrivateKey()}
	addresses := []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")}
	var devices []*Device
	for i, key := range keys {
		peer, err := noise.NewIdentity(keys[1-i])
		if err != nil {
			tb.Fatal(err)
		}
		device, err := New(Config{PrivateKey: key, MTU: testMTU, Peers: []PeerConfig{{
			PublicKey:  peer.PublicKey(),
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(addresses[1-i], 32)},
			Endpoint:   netip.MustParseAddrPort("192.0.2.1:1000"),
		}}}, silentTUN{}, silentNetwork{}, slog.New(slog.DiscardHandler))
		if err != nil {
			tb.Fatal(err)
		}
		devices = append(devices, device)
		p := device.peers.Load().byKey[peer.PublicKey()]
		s := newSession(p, noise.SessionKeys{Send: [32]byte{byte(i)}, Receive: [32]byte{byte(1 - i)}}, 1, 1, false)
		p.keys.current = s
		device.indices.entries = map[uint32]indexEntry{1: {peer: p, session: s}}
		tb.Cleanup(p.stop)
	}
	for range 40 {
		packets = append(packets, newPacket(addresses[0], addresses[1], strings.Repeat("x", testMTU-20)))
	}
	return devices[0], devices[1], packets
}

// carry sends packets the way that carryOutgoing does.
func (b *outgoing) carry(packets [][]byte) {
	b.clear()
	for _, packet := range packets {
		copy(b.add(len(packet)), packet)
	}
	b.route()
	b.seal()
	b.send()
}

// TestPacketsNeedNoAllocations keeps the garbage collector out of the way of the packets.
func TestPacketsNeedNoAllocations(t *testing.T) {
	sender, receiver, packets := newBusyPair(t)
	out, in := outgoing{device: sender}, incoming{device: receiver}
	size := testMTU + wire.TransportOverhead
	received := 0
	source := netip.MustParseAddrPort("192.0.2.1:1000")
	allocations := testing.AllocsPerRun(100, func() {
		out.carry(packets)
		in.open(out.memory, size, source)
		in.deliver()
		received += len(in.packets)
	})
	if received < 100*len(packets) {
		t.Errorf("only %d packets arrived", received)
	}
	// Dividing the batch takes a few, but no more for a larger one.
	if perPacket := allocations / float64(len(packets)); perPacket > 0.5 {
		t.Errorf("%.1f allocations for each packet", perPacket)
	}
}

func BenchmarkOutgoing(b *testing.B) {
	sender, _, packets := newBusyPair(b)
	batch := outgoing{device: sender}
	b.SetBytes(int64(len(packets) * testMTU))
	b.ReportAllocs()
	for b.Loop() {
		batch.carry(packets)
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(packets)), "ns/packet")
}

func BenchmarkIncoming(b *testing.B) {
	sender, receiver, packets := newBusyPair(b)
	out, in := outgoing{device: sender}, incoming{device: receiver}
	series := make([]byte, 0, udp.MaxSeries)
	source := netip.MustParseAddrPort("192.0.2.1:1000")
	b.SetBytes(int64(len(packets) * testMTU))
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer() // Every message can be received only once.
		out.carry(packets)
		series = append(series[:0], out.memory...)
		b.StartTimer()
		in.open(series, testMTU+wire.TransportOverhead, source)
		in.deliver()
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(packets)), "ns/packet")
}
