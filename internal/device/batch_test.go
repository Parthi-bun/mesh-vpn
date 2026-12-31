package device

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"weak"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/pq"
	"github.com/Parthi-bun/mesh-vpn/internal/wire"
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

// loopConn always delivers the last series that was sent. It takes no time.
type loopConn struct {
	Conn
	series []byte
	size   int
	source netip.AddrPort
}

func (c *loopConn) Send(series []byte, size int, _ netip.AddrPort) error {
	c.series, c.size = append(c.series[:0], series...), size
	return nil
}

func (c *loopConn) Receive(buffer []byte) (n, size int, source netip.AddrPort, err error) {
	return copy(buffer, c.series), c.size, c.source, nil
}

// loadedTUN always has the same packets for the tunnel, and counts those that come out of it.
type loadedTUN struct {
	TUN
	packets [][]byte
	arrived int
}

// load has the TUN device deliver a packet many times.
func (t *loadedTUN) load(packet []byte) { t.packets = slices.Repeat([][]byte{packet}, packetsAtOnce) }

func (t *loadedTUN) Read(add func(size int) []byte) error {
	for _, packet := range t.packets {
		copy(add(len(packet)), packet)
	}
	return nil
}

func (t *loadedTUN) Write(packets [][]byte) (failed int, err error) {
	t.arrived += len(packets)
	return 0, nil
}

const packetsAtOnce = 40

// newBusyPair returns batches at the two ends of a tunnel. Whatever the first one sends, the other one
// receives. Nothing happens by itself.
func newBusyPair(tb testing.TB) (*outgoing, *incoming) {
	tb.Helper()
	keys := []noise.PrivateKey{noise.GeneratePrivateKey(), noise.GeneratePrivateKey()}
	addresses := []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")}
	outside := netip.MustParseAddrPort("192.0.2.1:1000")
	conn, tun := &loopConn{source: outside}, new(loadedTUN)
	tun.load(newPacket(addresses[0], addresses[1], strings.Repeat("x", testMTU-20)))
	var devices []*Device
	for i, key := range keys {
		peer, err := noise.NewIdentity(keys[1-i])
		if err != nil {
			tb.Fatal(err)
		}
		device, err := New(Config{PrivateKey: key, MTU: testMTU, Peers: []PeerConfig{{
			PublicKey:  peer.PublicKey(),
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(addresses[1-i], 32)},
			Endpoint:   outside,
		}}}, tun, conn, slog.New(slog.DiscardHandler))
		if err != nil {
			tb.Fatal(err)
		}
		p := device.peers.Load().byKey[peer.PublicKey()]
		tb.Cleanup(p.stop)
		p.keys.current = newSession(p, noise.SessionKeys{Send: [32]byte{byte(i)}, Receive: [32]byte{byte(1 - i)}}, 1, 1, false)
		device.indices.entries = map[uint32]indexEntry{1: {peer: p, session: p.keys.current}}
		devices = append(devices, device)
	}
	return &outgoing{device: devices[0]}, &incoming{device: devices[1]}
}

// carry carries one batch all the way.
func carry(tb testing.TB, b batch) {
	tb.Helper()
	if isLarge, err := b.read(); err != nil || !isLarge {
		tb.Fatalf("read() = %t, %v", isLarge, err)
	}
	b.process()
	b.write()
}

// listFilter accepts all packets, and remembers how the ones that arrive end.
type listFilter struct{ incoming []byte }

func (f *listFilter) Outgoing(noise.PublicKey, []byte, time.Time) bool { return true }

func (f *listFilter) Incoming(_ noise.PublicKey, packet []byte, _ time.Time) bool {
	f.incoming = append(f.incoming, packet[len(packet)-1])
	return true
}

// TestLaterBatchIsReadyFirst has the second of two batches decrypted before the first one. The filter
// has to see the packets in the order in which they have arrived nevertheless: of a packet in several
// fragments, only the first one shows what it is. The peer also remains where it was last.
func TestLaterBatchIsReadyFirst(t *testing.T) {
	out, first := newBusyPair(t)
	second := &incoming{device: first.device}
	conn, tun, filter := first.device.conn.(*loopConn), out.device.tun.(*loadedTUN), new(listFilter)
	first.device.filter = filter

	read := func(b *incoming, content string) {
		tun.load(newPacket(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), content))
		carry(t, out)
		if _, err := b.read(); err != nil {
			t.Fatal(err)
		}
	}
	read(first, strings.Repeat("1", 1000))
	conn.source = netip.MustParseAddrPort("198.51.100.1:1000") // The peer is in another network now.
	read(second, strings.Repeat("2", 1000))
	second.process()
	first.process()
	first.write()
	second.write()

	want := strings.Repeat("1", packetsAtOnce) + strings.Repeat("2", packetsAtOnce)
	if got := string(filter.incoming); got != want {
		t.Errorf("the filter has seen packets from the batches %s", got)
	}
	if got := first.device.Peers()[0].Endpoint; got != conn.source {
		t.Errorf("the peer is at %v, although the last message came from %v", got, conn.source)
	}
}

// TestWaitingBatchesHaveNoKeys checks that goroutines without anything to do don't keep a session that
// nothing else needs any more.
func TestWaitingBatchesHaveNoKeys(t *testing.T) {
	out, in := newBusyPair(t)
	carry(t, out)
	carry(t, in)
	for name, device := range map[string]*Device{"sender": out.device, "receiver": in.device} {
		for _, p := range device.peers.Load().byKey {
			s := weak.Make(p.keys.current)
			p.stop()
			runtime.GC()
			if s.Value() != nil {
				t.Errorf("the %s still has the session", name)
			}
		}
	}
	runtime.KeepAlive(out)
	runtime.KeepAlive(in)
}

// TestQueuedMessagesStayTheSame checks that the next batch doesn't overwrite messages that wait for the
// goroutine that does handshakes.
func TestQueuedMessagesStayTheSame(t *testing.T) {
	_, in := newBusyPair(t)
	conn := in.device.conn.(*loopConn)
	conn.series = make([]byte, wire.InitiationSize)
	conn.series[0], conn.size = byte(wire.TypeInitiation), len(conn.series)
	receive := func(content byte) {
		conn.series[wire.InitiationSize-1] = content
		if _, err := in.read(); err != nil {
			t.Fatal(err)
		}
		in.process()
		in.write()
	}
	receive(1)
	receive(2)
	offer := incomingMessage{content: make([]byte, pq.OfferSize)}
	in.device.queueControl(offer, conn.source)
	offer.content[pq.OfferSize-1] = 3

	for _, want := range []byte{1, 2, 0} {
		message := (<-in.device.handshakes).datagram
		if got := message[len(message)-1]; got != want {
			t.Errorf("a waiting message ends in %d instead of %d", got, want)
		}
	}
}

// TestPacketsNeedNoAllocations keeps the garbage collector out of the way of the packets.
func TestPacketsNeedNoAllocations(t *testing.T) {
	out, in := newBusyPair(t)
	const rounds = 100
	allocations := testing.AllocsPerRun(rounds, func() {
		carry(t, out)
		carry(t, in)
	})
	if arrived := in.device.tun.(*loadedTUN).arrived; arrived < rounds*packetsAtOnce {
		t.Errorf("only %d packets arrived", arrived)
	}
	// A batch may take a few, but not more if it is larger.
	if perPacket := allocations / packetsAtOnce; perPacket > 0.5 {
		t.Errorf("%.1f allocations for each packet", perPacket)
	}
}

func BenchmarkOutgoing(b *testing.B) {
	out, _ := newBusyPair(b)
	measure(b, func() { carry(b, out) })
}

func BenchmarkIncoming(b *testing.B) {
	out, in := newBusyPair(b)
	measure(b, func() {
		b.StopTimer() // No message can be received twice.
		carry(b, out)
		b.StartTimer()
		carry(b, in)
	})
}

// measure reports how long a batch takes, and each of its packets.
func measure(b *testing.B, carry func()) {
	b.SetBytes(packetsAtOnce * testMTU)
	b.ReportAllocs()
	for b.Loop() {
		carry()
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*packetsAtOnce), "ns/packet")
}
