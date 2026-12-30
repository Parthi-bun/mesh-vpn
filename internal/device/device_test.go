package device

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/cookie"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/wire"
)

// expect waits until nothing is happening and compares what a node has received.
func expect(t *testing.T, n *node, want ...string) {
	t.Helper()
	synctest.Wait()
	if got := n.received(); !slices.Equal(got, want) {
		t.Errorf("received %q, want %q", got, want)
	}
}

func TestPacketsFlowBothWays(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		alice.send(bob, "hello")
		expect(t, bob, "hello")
		bob.send(alice, "hello yourself")
		expect(t, alice, "hello yourself")

		sent := network.sent()
		if got := count(sent, wire.TypeInitiation) + count(sent, wire.TypeResponse); got != 2 {
			t.Errorf("%d handshake messages, want 2", got)
		}
		for _, d := range sent {
			if bytes.Contains(d.data, []byte("hello")) {
				t.Error("a packet crossed the network unencrypted")
			}
		}
	})
}

func TestPacketsSentBeforeTheHandshakeArriveInOrder(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		var want []string
		for i := range maxStagedPackets {
			want = append(want, fmt.Sprint("packet ", i))
			alice.send(bob, want[i])
		}
		expect(t, bob, want...)
	})
}

func TestStagedPacketsAreLimited(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		network.setRoute(func(datagram) int { return 0 })
		for i := range maxStagedPackets + 10 {
			alice.send(bob, fmt.Sprint("packet ", i))
		}
		synctest.Wait()
		network.setRoute(nil)
		time.Sleep(rekeyTimeout + maxRekeyJitter)
		synctest.Wait()
		got := bob.received()
		if len(got) != maxStagedPackets || got[0] != "packet 10" {
			t.Errorf("received %d packets starting with %q, want the newest %d", len(got), got[0], maxStagedPackets)
		}
	})
}

func TestMessagesArePadded(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		alice.send(bob, "x")
		synctest.Wait()
		full := strings.Repeat("x", testMTU-20)
		network.sent()
		alice.send(bob, "x")
		alice.send(bob, full)
		expect(t, bob, "x", "x", full)

		sizes := []int{32 + wire.TransportOverhead, testMTU + wire.TransportOverhead}
		for i, d := range network.sent() {
			if len(d.data) != sizes[i] {
				t.Errorf("message %d has %d bytes, want %d", i, len(d.data), sizes[i])
			}
		}
	})
}

// TestRekey checks that traffic keeps flowing through several sessions and that
// only the side that started the first handshake starts the others.
func TestRekey(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		const minutes = 10
		for i := range minutes * 60 {
			alice.send(bob, fmt.Sprint(i))
			bob.send(alice, fmt.Sprint(i))
			synctest.Wait()
			// Bob's very first packet has nowhere to go yet.
			if got := alice.received(); i > 0 && !slices.Equal(got, []string{fmt.Sprint(i)}) {
				t.Fatalf("second %d: alice received %q", i, got)
			}
			if got := bob.received(); !slices.Equal(got, []string{fmt.Sprint(i)}) {
				t.Fatalf("second %d: bob received %q", i, got)
			}
			time.Sleep(time.Second)
		}
		initiations := 0
		for _, d := range network.sent() {
			if d.kind() == wire.TypeInitiation {
				initiations++
				if d.source != alice.outer {
					t.Error("the responder started a handshake")
				}
			}
		}
		if want := minutes * 60 / 120; initiations != want {
			t.Errorf("%d handshakes in %d minutes, want %d", initiations, minutes, want)
		}
	})
}

// TestRekeyWhileOnlyReceiving covers an initiator that sends nothing at all, so that
// no message of its own can remind it to replace the session.
func TestRekeyWhileOnlyReceiving(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := newNode(t, "10.0.0.1", "192.0.2.1:1000"), newNode(t, "10.0.0.2", "192.0.2.2:2000")
		alicePeer := alice.asPeer()
		alicePeer.Endpoint = netip.AddrPort{}
		alicePeer.PersistentKeepalive = 10 * time.Second // Keepalives need no answer.
		alice.start(t, network, bob.asPeer())
		bob.start(t, network, alicePeer)
		alice.send(bob, "start")
		time.Sleep(time.Hour)
		expect(t, bob, "start")

		initiations := 0
		for _, d := range network.sent() {
			if d.kind() == wire.TypeInitiation {
				initiations++
				if d.source != alice.outer {
					t.Fatal("the session ended before alice replaced it")
				}
			}
		}
		if initiations < 2 {
			t.Errorf("%d handshakes in an hour", initiations)
		}
	})
}

func TestBusyTunnelSendsNoKeepalives(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		for range 100 {
			alice.send(bob, "x")
			synctest.Wait()
			bob.send(alice, "x")
			time.Sleep(time.Second)
		}
		for _, d := range network.sent() {
			if d.kind() == wire.TypeTransport && len(d.data) == wire.TransportOverhead {
				t.Fatal("a keepalive was sent although there was traffic")
			}
		}
	})
}

func TestIdleTunnelIsSilent(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		alice.send(bob, "hello")
		expect(t, bob, "hello")
		network.sent()

		start := time.Now()
		time.Sleep(time.Hour)
		synctest.Wait()
		sent := network.sent()
		if len(sent) != 1 || sent[0].source != bob.outer || len(sent[0].data) != wire.TransportOverhead {
			t.Fatalf("sent %d messages in an idle hour, want one keepalive from bob", len(sent))
		}
		if after := sent[0].sent.Sub(start); after != keepaliveTimeout {
			t.Errorf("keepalive came after %v, want %v", after, keepaliveTimeout)
		}
	})
}

// TestOneKeepaliveAnswersEverything sends more data while a keepalive is already due.
func TestOneKeepaliveAnswersEverything(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		alice.send(bob, "one")
		time.Sleep(keepaliveTimeout / 2)
		alice.send(bob, "two")
		expect(t, bob, "one", "two")
		network.sent()

		time.Sleep(time.Hour)
		synctest.Wait()
		if got := len(network.sent()); got != 1 {
			t.Errorf("%d messages in an idle hour, want one keepalive", got)
		}
	})
}

func TestHandshakeRetries(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		network.setRoute(func(datagram) int { return 0 })
		alice.send(bob, "lost")
		time.Sleep(time.Hour)
		synctest.Wait()

		sent := network.sent()
		if len(sent) != maxAttempts+1 || count(sent, wire.TypeInitiation) != len(sent) {
			t.Fatalf("sent %d messages, want %d initiations", len(sent), maxAttempts+1)
		}
		for i := 1; i < len(sent); i++ {
			if gap := sent[i].sent.Sub(sent[i-1].sent); gap < rekeyTimeout || gap > rekeyTimeout+maxRekeyJitter {
				t.Errorf("retry %d came after %v", i, gap)
			}
		}

		if got := alice.indicesInUse(); got > 1 {
			t.Errorf("%d indices are in use after giving up, want no more than the last one", got)
		}

		// The packet has been given up on, but the tunnel hasn't.
		network.setRoute(nil)
		alice.send(bob, "found")
		expect(t, bob, "found")
	})
}

func TestLostHandshakeMessagesAreRepeated(t *testing.T) {
	for _, lost := range []wire.Type{wire.TypeInitiation, wire.TypeResponse} {
		t.Run(fmt.Sprint("type ", lost), func(t *testing.T) {
			simulate(t, func(t *testing.T, network *network) {
				alice, bob := startPair(t, network)
				dropped := false
				network.setRoute(func(d datagram) int {
					if d.kind() == lost && !dropped {
						dropped = true
						return 0
					}
					return 1
				})
				alice.send(bob, "patience")
				time.Sleep(rekeyTimeout + maxRekeyJitter)
				expect(t, bob, "patience")
			})
		})
	}
}

// TestDeadPeerIsNoticed checks that a node whose peer has restarted, and so has lost
// its keys, starts over in place of sending into the void.
func TestDeadPeerIsNoticed(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		alice.send(bob, "before")
		expect(t, bob, "before")

		for _, p := range bob.device.peers.Load().byKey {
			p.mu.Lock()
			p.forgetKeys()
			p.mu.Unlock()
		}
		alice.send(bob, "lost")
		expect(t, bob)
		time.Sleep(keepaliveTimeout + rekeyTimeout + maxRekeyJitter)
		alice.send(bob, "after")
		expect(t, bob, "after")
	})
}

func TestExpiredSessionIsNotUsed(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		alice.send(bob, "one")
		expect(t, bob, "one")
		time.Sleep(rejectAfterTime)

		// Bob holds the other end of the session but didn't start it.
		network.sent()
		bob.send(alice, "two")
		expect(t, alice, "two")
		if sent := network.sent(); sent[0].kind() != wire.TypeInitiation || sent[0].source != bob.outer {
			t.Error("bob didn't start a handshake first")
		}
	})
}

// TestSleep has a computer sleep twice. When it wakes up, its first packet must not get lost in a
// session that the other side has given up.
func TestSleep(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		for _, night := range []time.Duration{8 * time.Hour, time.Hour} {
			alice.send(bob, "evening")
			expect(t, bob, "evening")
			time.Sleep(time.Minute) // Nobody waits for an answer any more.

			// All nodes in the simulation share a clock, which doesn't show the night. So it has
			// to pass for bob in the same way, although he stays awake.
			for _, n := range []*node{bob, alice} {
				n.sleep(night)
				n.device.StartOver()
			}
			if inUse := alice.indicesInUse(); inUse != 0 {
				t.Errorf("after %v, alice still has the keys of %d sessions", night, inUse)
			}
			alice.send(bob, "morning")
			expect(t, bob, "morning")
		}
	})
}

// TestSessionIsKept has a computer get into another network, or wake up, while it is waiting for an
// answer. The session is still good. That includes one made after a sleep, but before the device has
// heard of it.
func TestSessionIsKept(t *testing.T) {
	for _, slept := range []time.Duration{0, 8 * time.Hour} {
		simulate(t, func(t *testing.T, network *network) {
			alice, bob := startPair(t, network)
			alice.sleep(slept)
			alice.send(bob, "one")
			expect(t, bob, "one")
			if slept > 0 {
				bob.send(alice, "answer") // After a sleep, alice wouldn't go on waiting for it.
				expect(t, alice, "answer")
			}
			network.sent()
			alice.device.StartOver()
			alice.send(bob, "two")
			expect(t, bob, "two")
			if got := count(network.sent(), wire.TypeInitiation); got != 0 {
				t.Errorf("after %v of sleep: %d more handshakes", slept, got)
			}
		})
	}
}

// TestStartOverDuringHandshake has a computer get into another network, or fall asleep, before the
// answer to its handshake arrives. It must soon start another one, but not before the peer accepts it.
func TestStartOverDuringHandshake(t *testing.T) {
	for _, slept := range []time.Duration{0, time.Hour} {
		simulate(t, func(t *testing.T, network *network) {
			alice, bob := startPair(t, network)
			network.setRoute(func(d datagram) int {
				if d.source == bob.outer {
					return 0 // The answer goes to the old network.
				}
				return 1
			})
			alice.send(bob, "one")
			expect(t, bob)
			network.setRoute(nil)
			alice.sleep(slept)
			alice.device.StartOver()
			time.Sleep(50 * time.Millisecond)
			expect(t, bob, "one")
		})
	}
}

func TestReceiverRejectsExpiredSession(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		alice.send(bob, "one")
		expect(t, bob, "one")
		network.setRoute(func(d datagram) int { return 0 })
		network.sent()
		alice.send(bob, "delayed")
		synctest.Wait()
		delayed := network.sent()[0]
		time.Sleep(rejectAfterTime)
		bob.conn.inject(delayed)
		expect(t, bob)
	})
}

func TestKeysAreForgotten(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		alice.send(bob, "hello")
		expect(t, bob, "hello")
		time.Sleep(forgetKeysAfter - time.Second)
		synctest.Wait()
		if got := bob.indicesInUse(); got != 1 {
			t.Errorf("%d sessions before the deadline, want 1", got)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		for name, n := range map[string]*node{"alice": alice, "bob": bob} {
			if got := n.indicesInUse(); got != 0 {
				t.Errorf("%s still has %d sessions", name, got)
			}
		}
	})
}

// TestIndicesDoNotLeak checks that long use with constant rekeying doesn't
// accumulate sessions.
func TestIndicesDoNotLeak(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		for range 1000 {
			alice.send(bob, "x")
			bob.send(alice, "x")
			synctest.Wait()
			if a, b := alice.indicesInUse(), bob.indicesInUse(); a > 4 || b > 4 {
				t.Fatalf("alice has %d indices and bob %d", a, b)
			}
			time.Sleep(10 * time.Second)
			alice.received()
			bob.received()
		}
	})
}

func TestExhaustedCounterForcesNewSession(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		alice.send(bob, "one")
		expect(t, bob, "one")
		time.Sleep(rekeyTimeout) // Handshakes are never closer together than this.
		for _, p := range alice.device.peers.Load().byKey {
			p.mu.Lock()
			p.keys.current.nextCounter = rejectAfterMessages
			p.mu.Unlock()
		}
		network.sent()
		alice.send(bob, "two")
		expect(t, bob, "two")
		if got := count(network.sent(), wire.TypeInitiation); got != 1 {
			t.Errorf("%d handshakes, want 1", got)
		}
	})
}

func TestRoaming(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		alice.send(bob, "from home")
		expect(t, bob, "from home")

		alice.conn.move(netip.MustParseAddrPort("198.51.100.7:4321"))
		alice.send(bob, "from a café")
		expect(t, bob, "from a café")
		bob.send(alice, "found you")
		expect(t, alice, "found you")
	})
}

// TestFixedEndpoints has a peer move that is only ever answered at its configured address. The
// Conn of a mesh translates that into the address where the peer is.
func TestFixedEndpoints(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := newNode(t, "10.0.0.1", "192.0.2.1:1000"), newNode(t, "10.0.0.2", "192.0.2.2:2000")
		bob.fixedEndpoints = true
		alice.start(t, network, bob.asPeer())
		bob.start(t, network, alice.asPeer())
		alice.conn.move(netip.MustParseAddrPort("198.51.100.7:4321"))
		alice.send(bob, "from a café")
		time.Sleep(time.Minute)
		for _, d := range network.sent() {
			if d.source == bob.outer && d.destination != alice.outer {
				t.Fatalf("bob has sent something to %v, want %v", d.destination, alice.outer)
			}
		}
		if got := bob.device.Peers()[0].Endpoint; got != alice.outer {
			t.Errorf("the endpoint is %v, want %v", got, alice.outer)
		}
		nowhere := alice.asPeer()
		nowhere.Endpoint = netip.AddrPort{}
		setPeers(t, bob, nowhere)
		if got := bob.device.Peers()[0].Endpoint; got.IsValid() {
			t.Errorf("the endpoint is still %v after it was removed", got)
		}
	})
}

// TestForgeriesDoNotMoveTheEndpoint checks that only authentic messages count as
// evidence of where a peer is.
func TestForgeriesDoNotMoveTheEndpoint(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		alice.send(bob, "hello")
		expect(t, bob, "hello")
		eve := netip.MustParseAddrPort("203.0.113.66:666")
		for _, d := range network.sent() {
			if d.destination == bob.outer {
				d.source = eve
				d.data[len(d.data)-1] ^= 1
				bob.conn.inject(d)
			}
		}
		synctest.Wait()
		bob.send(alice, "still you?")
		expect(t, alice, "still you?")
	})
}

func TestReplaysAreIgnored(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		network.setRoute(func(datagram) int { return 3 })
		for i := range 5 {
			alice.send(bob, fmt.Sprint(i))
		}
		expect(t, bob, "0", "1", "2", "3", "4")

		// An hour later, replay everything from somewhere else.
		recorded := network.sent()
		time.Sleep(time.Hour)
		synctest.Wait()
		network.sent()
		for _, d := range recorded {
			if d.destination == bob.outer {
				d.source = netip.MustParseAddrPort("203.0.113.66:666")
				bob.conn.inject(d)
			}
		}
		expect(t, bob)
		if sent := network.sent(); len(sent) != 0 {
			t.Errorf("bob reacted to replayed messages with %d of his own", len(sent))
		}
	})
}

func TestSourceAddressMustBelongToThePeer(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		alice.sendFrom(netip.MustParseAddr("10.0.0.99"), bob, "spoofed")
		alice.send(bob, "genuine")
		expect(t, bob, "genuine")
	})
}

func TestStrangersGetNoAnswer(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob, eve := newNode(t, "10.0.0.1", "192.0.2.1:1000"), newNode(t, "10.0.0.2", "192.0.2.2:2000"), newNode(t, "10.0.0.3", "192.0.2.3:3000")
		bob.start(t, network, alice.asPeer())
		eve.start(t, network, bob.asPeer())
		eve.send(bob, "let me in")
		time.Sleep(time.Minute)
		expect(t, bob)
		for _, d := range network.sent() {
			if d.source == bob.outer {
				t.Fatal("bob answered a stranger")
			}
		}
	})
}

func TestPresharedKeyMismatch(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := newNode(t, "10.0.0.1", "192.0.2.1:1000"), newNode(t, "10.0.0.2", "192.0.2.2:2000")
		alicePeer, bobPeer := alice.asPeer(), bob.asPeer()
		alicePeer.PresharedKey, bobPeer.PresharedKey = noise.PresharedKey{1}, noise.PresharedKey{2}
		alice.start(t, network, bobPeer)
		bob.start(t, network, alicePeer)
		alice.send(bob, "hello")
		time.Sleep(time.Minute)
		expect(t, bob)
	})
}

// TestSimultaneousHandshakes has both nodes start at the same instant. Neither
// attempt may ruin the other.
func TestSimultaneousHandshakes(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := newNode(t, "10.0.0.1", "192.0.2.1:1000"), newNode(t, "10.0.0.2", "192.0.2.2:2000")
		alice.start(t, network, bob.asPeer())
		bob.start(t, network, alice.asPeer())
		for i := range 300 {
			alice.send(bob, fmt.Sprint(i))
			bob.send(alice, fmt.Sprint(i))
			expect(t, bob, fmt.Sprint(i))
			expect(t, alice, fmt.Sprint(i))
			time.Sleep(time.Second)
		}
	})
}

// TestSimultaneousHandshakesLoseNothing is the same with a network that takes some time. When
// both rekey at the same moment, packets are on their way in several sessions.
func TestSimultaneousHandshakesLoseNothing(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := newNode(t, "10.0.0.1", "192.0.2.1:1000"), newNode(t, "10.0.0.2", "192.0.2.2:2000")
		alice.start(t, network, bob.asPeer())
		bob.start(t, network, alice.asPeer())
		network.setLatency(20 * time.Millisecond)
		alice.send(bob, "hello")
		bob.send(alice, "hello")
		for rekey := range 4 {
			time.Sleep(rekeyAfterTime - 2*time.Second)
			alice.received()
			bob.received()
			var want []string
			for i := range 400 {
				want = append(want, fmt.Sprint(rekey, i))
				alice.send(bob, want[i])
				bob.send(alice, want[i])
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(time.Second)
			for name, got := range map[string][]string{"alice": alice.received(), "bob": bob.received()} {
				if !slices.Equal(got, want) {
					t.Errorf("rekey %d: %s has received %d of %d packets", rekey+1, name, len(got), len(want))
				}
			}
		}
	})
}

// TestLateResponse has somebody hold back a response while the other node's handshake
// succeeds, and deliver it later. It must not replace the session that works.
func TestLateResponse(t *testing.T) {
	for _, after := range []time.Duration{rekeyTimeout + time.Second, time.Minute, 3 * time.Hour} {
		simulate(t, func(t *testing.T, network *network) {
			alice, bob := newNode(t, "10.0.0.1", "192.0.2.1:1000"), newNode(t, "10.0.0.2", "192.0.2.2:2000")
			alice.start(t, network, bob.asPeer())
			bob.start(t, network, alice.asPeer())
			var response datagram
			network.setRoute(func(d datagram) int {
				if d.kind() == wire.TypeResponse && d.destination == alice.outer && response.data == nil {
					response = d
					return 0
				}
				return 1
			})
			talk := func(when string) {
				alice.send(bob, when)
				bob.send(alice, when)
				time.Sleep(time.Second)
				expect(t, alice, when)
				expect(t, bob, when)
			}
			alice.send(bob, "start")
			bob.send(alice, "start")
			time.Sleep(time.Second)
			expect(t, alice, "start")
			expect(t, bob, "start")
			for start := time.Now(); time.Since(start) < after; {
				talk("before")
			}
			alice.conn.inject(response)
			synctest.Wait()
			talk("after")
		})
	}
}

// TestAnswerToConfirmation has bob send a packet at the moment when alice confirms the session.
// If nothing comes back, bob has to notice, although the confirmation has just arrived.
func TestAnswerToConfirmation(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := newNode(t, "10.0.0.1", "192.0.2.1:1000"), newNode(t, "10.0.0.2", "192.0.2.2:2000")
		alice.start(t, network, bob.asPeer())
		bob.start(t, network, alice.asPeer())
		network.setRoute(func(d datagram) int {
			if d.kind() == wire.TypeInitiation && d.source == bob.outer {
				return 0
			}
			return 1
		})
		bob.send(alice, "waiting")
		time.Sleep(time.Second)
		alice.send(bob, "hello")
		expect(t, alice, "waiting")
		network.setRoute(func(datagram) int { return 0 })
		network.sent()
		time.Sleep(keepaliveTimeout + rekeyTimeout + time.Second)
		synctest.Wait()
		for _, d := range network.sent() {
			if d.kind() == wire.TypeInitiation && d.source == bob.outer {
				return
			}
		}
		t.Error("bob hasn't noticed that alice is gone")
	})
}

// TestPostponedRetries has every retry come due too early, because alice has just answered bob.
// Coming due doesn't count as an attempt, or alice would give up after half of the time.
func TestPostponedRetries(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := newNode(t, "10.0.0.1", "192.0.2.1:1000"), newNode(t, "10.0.0.2", "192.0.2.2:2000")
		alice.start(t, network, bob.asPeer())
		bob.start(t, network, alice.asPeer())
		network.setRoute(func(datagram) int { return 0 })
		alice.send(bob, "waiting")
		bob.send(alice, "waiting")

		const tick = 100 * time.Millisecond
		var question datagram // Bob's newest initiation.
		var asked time.Time   // When alice sent her newest one.
		for start := time.Now(); time.Since(start) < rekeyAttemptTime-rekeyTimeout; time.Sleep(tick) {
			synctest.Wait()
			for _, d := range network.sent() {
				switch {
				case d.kind() != wire.TypeInitiation:
				case d.source == bob.outer:
					question = d
				default:
					asked = d.sent
				}
			}
			if since := time.Since(asked); since > 5*tick && since <= 6*tick {
				alice.conn.inject(question)
			}
		}
		network.setRoute(func(d datagram) int {
			if d.source == bob.outer && d.kind() == wire.TypeInitiation {
				return 0 // Only alice's attempts can succeed.
			}
			return 1
		})
		time.Sleep(3 * rekeyTimeout)
		expect(t, bob, "waiting")
	})
}

// expiringConn calls expire when it sends the first transport message.
type expiringConn struct {
	*fakeConn
	expire  func()
	expired bool
}

func (c *expiringConn) Send(series []byte, size int, destination netip.AddrPort) error {
	if wire.Type(series[0]) == wire.TypeTransport && !c.expired {
		c.expired = true
		c.expire()
	}
	return c.fakeConn.Send(series, size, destination)
}

// TestSessionExpiresWhileSending has the session end between two packets that were waiting for
// it, as if the network had been blocked for minutes. The second one has to wait for a new
// session, whichever side has started the old one.
func TestSessionExpiresWhileSending(t *testing.T) {
	for _, initiator := range []string{"alice", "bob"} {
		simulate(t, func(t *testing.T, network *network) {
			alice, bob := newNode(t, "10.0.0.1", "192.0.2.1:1000"), newNode(t, "10.0.0.2", "192.0.2.2:2000")
			alice.wrapConn = func(c *fakeConn) Conn {
				return &expiringConn{fakeConn: c, expire: func() {
					p := alice.device.peers.Load().byKey[bob.public]
					p.keys.current.created = time.Now().Add(-rejectAfterTime)
				}}
			}
			alice.start(t, network, bob.asPeer())
			network.setRoute(func(datagram) int { return 0 })
			alice.send(bob, "one")
			alice.send(bob, "two")
			synctest.Wait()
			network.setRoute(nil)
			bob.start(t, network, alice.asPeer())
			if initiator == "bob" {
				bob.send(alice, "hello")
				synctest.Wait()
			}
			network.sent()
			time.Sleep(3 * rekeyTimeout)
			synctest.Wait()
			if got := bob.received(); !slices.Contains(got, "two") {
				t.Errorf("%s started: bob has received %q, want the second packet too", initiator, got)
			}
			receivers := make(map[uint32]bool) // One for each session.
			for _, d := range network.sent() {
				if message, err := wire.ParseTransport(d.data); err == nil && d.source == alice.outer && len(d.data) > wire.TransportOverhead {
					receivers[message.Receiver] = true
				}
			}
			if initiator == "alice" && len(receivers) != 2 || initiator == "bob" && len(receivers) != 1 {
				t.Errorf("%s started: packets were sent in %d sessions", initiator, len(receivers))
			}
		})
	}
}

// TestResponderSendsStagedPackets checks that packets which wait for a node's own
// handshake also go out if the peer's handshake succeeds first.
func TestResponderSendsStagedPackets(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := newNode(t, "10.0.0.1", "192.0.2.1:1000"), newNode(t, "10.0.0.2", "192.0.2.2:2000")
		alice.start(t, network, bob.asPeer())
		bob.start(t, network, alice.asPeer())
		network.setRoute(func(d datagram) int {
			if d.kind() == wire.TypeInitiation && d.source == bob.outer {
				return 0
			}
			return 1
		})
		bob.send(alice, "waiting")
		expect(t, alice)
		time.Sleep(time.Second)
		alice.send(bob, "hello")
		expect(t, bob, "hello")
		expect(t, alice, "waiting")
	})
}

// TestRetriesContinueAfterAnswering covers a retry that falls due just after this node
// has answered the peer's handshake. The two may not follow each other so closely, but
// the retry has to happen eventually, or the waiting packet would be stuck.
func TestRetriesContinueAfterAnswering(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := newNode(t, "10.0.0.1", "192.0.2.1:1000"), newNode(t, "10.0.0.2", "192.0.2.2:2000")
		alice.start(t, network, bob.asPeer())
		bob.start(t, network, alice.asPeer())

		// Nothing from alice arrives, but she does hear one initiation from bob.
		var heard bool
		network.setRoute(func(d datagram) int {
			if d.source == bob.outer && !heard {
				heard = true
				return 1
			}
			return 0
		})
		alice.send(bob, "patience")
		time.Sleep(4 * time.Second)
		bob.send(alice, "lost")
		time.Sleep(time.Second)
		synctest.Wait()
		if !heard {
			t.Fatal("bob didn't start a handshake")
		}

		// Only alice can repair the connection from here.
		network.setRoute(func(d datagram) int {
			if d.kind() == wire.TypeInitiation && d.source == bob.outer {
				return 0
			}
			return 1
		})
		time.Sleep(2 * (rekeyTimeout + maxRekeyJitter))
		expect(t, bob, "patience")
	})
}

// TestPersistentKeepaliveOutlivesOutage checks that a tunnel comes back without any
// traffic to wake it, long after the handshake retries have been given up.
func TestPersistentKeepaliveOutlivesOutage(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := newNode(t, "10.0.0.1", "192.0.2.1:1000"), newNode(t, "10.0.0.2", "192.0.2.2:2000")
		bobPeer, alicePeer := bob.asPeer(), alice.asPeer()
		bobPeer.PersistentKeepalive = 25 * time.Second
		alicePeer.Endpoint = netip.AddrPort{}
		alice.start(t, network, bobPeer)
		bob.start(t, network, alicePeer)
		time.Sleep(time.Minute)
		network.setRoute(func(datagram) int { return 0 })
		time.Sleep(time.Hour)
		network.setRoute(nil)
		time.Sleep(bobPeer.PersistentKeepalive + rekeyTimeout)
		synctest.Wait()
		bob.send(alice, "welcome back")
		expect(t, alice, "welcome back")
	})
}

// TestInitiationsFromOnePeerAreLimited sends handshakes that are all genuine, but come
// faster than any honest peer would start them.
func TestInitiationsFromOnePeerAreLimited(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := newNode(t, "10.0.0.1", "192.0.2.1:1000"), newNode(t, "10.0.0.2", "192.0.2.2:2000")
		bob.start(t, network, alice.asPeer())
		identity, err := noise.NewIdentity(alice.key)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		initiate := func(sequence int) {
			timestamp := noise.TimestampAt(start.Add(time.Duration(sequence) * time.Second))
			_, initiation, err := noise.Initiate(identity, bob.public, noise.PresharedKey{}, 1, timestamp)
			if err != nil {
				t.Fatal(err)
			}
			message := initiation.Marshal()
			cookie.NewStamper(bob.public).Stamp(message)
			bob.conn.inject(datagram{source: alice.outer, destination: bob.outer, data: message})
			synctest.Wait()
		}
		for i := range 10 {
			initiate(i)
		}
		if got := count(network.sent(), wire.TypeResponse); got != 1 {
			t.Errorf("%d responses to ten handshakes at once, want 1", got)
		}
		time.Sleep(minInitiationInterval)
		initiate(10)
		if got := count(network.sent(), wire.TypeResponse); got != 1 {
			t.Errorf("%d responses to a handshake after the interval, want 1", got)
		}
	})
}

// TestTimerRespectsLateChanges covers a timer that expires while something else holds
// the peer's mutex. What happens under the mutex must win.
func TestTimerRespectsLateChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := new(peer)
		var runs atomic.Int32
		timer := newTimer(p, func() { runs.Add(1) })

		p.mu.Lock()
		timer.reset(time.Second)
		time.Sleep(time.Second)
		timer.stop()
		p.mu.Unlock()
		synctest.Wait()
		if runs.Load() != 0 {
			t.Error("the action ran although the timer had been stopped")
		}

		p.mu.Lock()
		timer.reset(time.Second)
		time.Sleep(time.Second)
		timer.reset(time.Second)
		p.mu.Unlock()
		synctest.Wait()
		if runs.Load() != 0 {
			t.Error("the action ran although the timer had been postponed")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if runs.Load() != 1 {
			t.Errorf("the action ran %d times, want once", runs.Load())
		}
	})
}

func TestPersistentKeepalive(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := newNode(t, "10.0.0.1", "192.0.2.1:1000"), newNode(t, "10.0.0.2", "192.0.2.2:2000")
		bobPeer, alicePeer := bob.asPeer(), alice.asPeer()
		bobPeer.PersistentKeepalive = 25 * time.Second
		alicePeer.Endpoint = netip.AddrPort{}
		alice.start(t, network, bobPeer)
		bob.start(t, network, alicePeer)

		// Without any traffic from her side, bob must be able to reach alice.
		time.Sleep(time.Hour)
		synctest.Wait()
		bob.send(alice, "are you there?")
		expect(t, alice, "are you there?")

		var last time.Time
		for _, d := range network.sent() {
			if d.source != alice.outer {
				continue
			}
			if gap := d.sent.Sub(last); !last.IsZero() && gap > bobPeer.PersistentKeepalive {
				t.Fatalf("alice was silent for %v", gap)
			}
			last = d.sent
		}
	})
}

// TestUnreliableNetwork runs a tunnel for an hour while the network loses,
// duplicates and corrupts messages of every kind.
func TestUnreliableNetwork(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		random := rand.New(rand.NewPCG(1, 2))
		alice, bob := startPair(t, network)
		network.setRoute(func(d datagram) int {
			if random.IntN(20) == 0 {
				d.data[random.IntN(len(d.data))] ^= 1
			}
			return random.IntN(6) // One in six is lost and four in six are repeated.
		})
		const total = 3600
		seen := make(map[string]bool)
		for i := range total {
			alice.send(bob, fmt.Sprint(i))
			bob.send(alice, fmt.Sprint(i))
			time.Sleep(time.Second)
			synctest.Wait()
			alice.received()
			for _, payload := range bob.received() {
				if seen[payload] {
					t.Fatalf("packet %s arrived twice", payload)
				}
				seen[payload] = true
			}
		}
		if len(seen) < total*3/4 {
			t.Errorf("only %d of %d packets arrived", len(seen), total)
		}
	})
}

// TestGuard checks the three things that can happen to a handshake message.
func TestGuard(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local := noise.PublicKey{1}
		g := newGuard(local)
		stamper := cookie.NewStamper(local)
		newMessage := func() handshakeMessage {
			m := handshakeMessage{
				kind:     wire.TypeInitiation,
				datagram: (&wire.Initiation{Sender: 7}).Marshal(),
				source:   netip.MustParseAddrPort("192.0.2.1:1000"),
			}
			stamper.Stamp(m.datagram)
			return m
		}
		inspect := func(m handshakeMessage, queued int, want verdict) {
			t.Helper()
			if got := g.inspect(m, queued); got != want {
				t.Errorf("inspect() with %d queued = %v, want %v", queued, got, want)
			}
		}

		unstamped := newMessage()
		unstamped.datagram[wire.InitiationSize-2*wire.MACSize] ^= 1
		inspect(unstamped, 0, refuse)
		inspect(newMessage(), 0, admit)
		inspect(newMessage(), overloadThreshold, challenge)
		m := newMessage()
		inspect(m, 0, challenge) // Still cooling down.

		if err := stamper.ReadReply(g.checker.Reply(m.datagram, m.source)); err != nil {
			t.Fatal(err)
		}
		inspect(newMessage(), overloadThreshold, admit)
		for range 10 {
			g.inspect(newMessage(), overloadThreshold)
		}
		inspect(newMessage(), overloadThreshold, refuse) // Over the rate limit.

		time.Sleep(overloadCooldown)
		inspect(newMessage(), 0, admit)
	})
}

func TestNewRejectsInvalidConfigs(t *testing.T) {
	key := noise.GeneratePrivateKey()
	identity, err := noise.NewIdentity(key)
	if err != nil {
		t.Fatal(err)
	}
	prefix := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	tests := map[string]Config{
		"no private key":        {MTU: testMTU},
		"MTU too small":         {PrivateKey: key, MTU: minMTU - 1},
		"MTU too large":         {PrivateKey: key, MTU: maxMTU + 1},
		"itself as a peer":      {PrivateKey: key, MTU: testMTU, Peers: []PeerConfig{{PublicKey: identity.PublicKey()}}},
		"the same peer twice":   {PrivateKey: key, MTU: testMTU, Peers: []PeerConfig{{PublicKey: noise.PublicKey{1}}, {PublicKey: noise.PublicKey{1}}}},
		"overlapping addresses": {PrivateKey: key, MTU: testMTU, Peers: []PeerConfig{{PublicKey: noise.PublicKey{1}, AllowedIPs: prefix}, {PublicKey: noise.PublicKey{2}, AllowedIPs: prefix}}},
	}
	for name, config := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := New(config, newFakeTUN(), nil, slog.New(slog.DiscardHandler)); err == nil {
				t.Error("New accepted an invalid config")
			}
		})
	}
}

func TestPaddedSize(t *testing.T) {
	for _, test := range []struct{ size, mtu, want int }{
		{0, 1420, 0}, {1, 1420, 16}, {16, 1420, 16}, {17, 1420, 32},
		{1410, 1420, 1420}, {1420, 1420, 1420},
		{1500, 1420, 1500}, // The MTU was lowered while a packet was on its way.
	} {
		if got := paddedSize(test.size, test.mtu); got != test.want {
			t.Errorf("paddedSize(%d, %d) = %d, want %d", test.size, test.mtu, got, test.want)
		}
	}
}

// FuzzReceive throws arbitrary datagrams at a node that has a session. Nothing may
// make it panic or deliver a packet.
func FuzzReceive(f *testing.F) {
	f.Add((&wire.Initiation{}).Marshal())
	f.Add((&wire.Response{}).Marshal())
	f.Add((&wire.CookieReply{}).Marshal())
	f.Add(append(wire.AppendTransportHeader(nil, 1, 0), make([]byte, 64)...))

	key := noise.GeneratePrivateKey()
	config := Config{PrivateKey: key, MTU: testMTU, Peers: []PeerConfig{{PublicKey: noise.PublicKey{9}, Endpoint: netip.MustParseAddrPort("192.0.2.9:9")}}}
	tun, conn := newFakeTUN(), newNetwork().listen(netip.MustParseAddrPort("192.0.2.1:1"))
	d, err := New(config, tun, conn, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		f.Fatal(err)
	}
	p := d.peers.Load().byKey[noise.PublicKey{9}]
	s := newSession(p, noise.SessionKeys{Receive: [32]byte{1}}, 1, 1, false)
	d.indices.entries = map[uint32]indexEntry{1: {peer: p, session: s}}
	guard := newGuard(d.identity.PublicKey())
	stamper := cookie.NewStamper(d.identity.PublicKey())

	f.Fuzz(func(t *testing.T, data []byte) {
		source := netip.MustParseAddrPort("192.0.2.9:9")
		// A valid first MAC gets handshake messages past the guard.
		if kind, err := wire.Classify(data); err == nil && (kind == wire.TypeInitiation || kind == wire.TypeResponse) {
			stamper.Stamp(data)
		}
		d.Receive(data, source)
		select {
		case message := <-d.handshakes:
			d.processHandshake(message, guard)
		default:
		}
		if len(tun.incoming) != 0 {
			t.Fatal("an unauthentic datagram was delivered")
		}
	})
}
