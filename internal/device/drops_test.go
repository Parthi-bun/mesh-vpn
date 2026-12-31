package device

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/cookie"
	"github.com/Parthi-bun/mesh-vpn/internal/pq"
	"github.com/Parthi-bun/mesh-vpn/internal/wire"
)

// TestDrops loses packets and messages in many ways, and checks that each is counted where it belongs.
func TestDrops(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := newNode(t, "10.0.0.1", "192.0.2.1:1000"), newNode(t, "10.0.0.2", "192.0.2.2:2000")
		alice.filter, bob.filter = new(wordFilter), new(wordFilter)
		alicePeer := alice.asPeer()
		alicePeer.Endpoint = netip.AddrPort{}
		alice.start(t, network, bob.asPeer())
		bob.start(t, network, alicePeer)

		before := make(map[*node][]Drop)
		mustDrop := func(n *node, want ...string) {
			t.Helper()
			synctest.Wait()
			var got []string
			for i, d := range n.device.Drops() {
				if before[n] != nil {
					d.Count -= before[n][i].Count
				}
				if d.Count > 0 {
					got = append(got, fmt.Sprintf("%s: %s: %d", d.Kind, d.Reason, d.Count))
				}
			}
			before[n] = n.device.Drops()
			if !slices.Equal(got, want) {
				t.Errorf("dropped %q, want %q", got, want)
			}
		}

		alice.tun.outgoing <- []byte("nonsense")
		alice.tun.outgoing <- newPacket(alice.inner, netip.MustParseAddr("10.0.0.99"), "lost")
		alice.send(bob, "secret")
		mustDrop(alice, "outgoing: malformed: 1", "outgoing: no peer has this address: 1", "outgoing: refused by filter: 1")
		bob.send(alice, "too early")
		mustDrop(bob, "outgoing: endpoint isn't known yet: 1")

		network.setRoute(func(datagram) int { return 0 })
		alice.send(bob, "first")
		synctest.Wait() // Now there is one attempt. The other packets are a reason to count from the start again.
		for i := range maxStagedPackets + 9 {
			alice.send(bob, fmt.Sprint(i))
		}
		mustDrop(alice, "outgoing: too many are waiting for a session: 10")
		time.Sleep(2 * rekeyAttemptTime)
		mustDrop(alice, fmt.Sprintf("outgoing: peer doesn't answer: %d", maxStagedPackets))
		if got := alice.device.Peers()[0]; got.Timeouts != uint64(maxAttempts+2) || got.Handshakes != 0 {
			t.Errorf("%d timeouts and %d handshakes, want %d and 0", got.Timeouts, got.Handshakes, maxAttempts+2)
		}
		network.setRoute(nil)
		network.sent()

		alice.send(bob, "hello")
		expect(t, bob, "hello")
		for _, n := range []*node{alice, bob} {
			mustDrop(n)
			if got := n.device.Peers()[0].Handshakes; got != 1 {
				t.Errorf("%d handshakes, want 1", got)
			}
		}
		// Handshake, answer, and the packet.
		messages := network.sent()
		initiation, response, transport := messages[0], messages[1], messages[2]

		bob.conn.inject(transport)
		forged := transport
		forged.data = bytes.Clone(transport.data)
		forged.data[len(forged.data)-1] ^= 1
		bob.conn.inject(forged)
		stray := transport
		stray.data = bytes.Clone(transport.data)
		stray.data[4] ^= 1 // The index of the session.
		bob.conn.inject(stray)
		stray.data = []byte("hello?")
		bob.conn.inject(stray)
		mustDrop(bob, "incoming: unknown type of message: 1", "incoming: unknown session: 1",
			"incoming: not authentic: 1", "incoming: replay or too old: 1")

		alice.sendFrom(netip.MustParseAddr("10.0.0.99"), bob, "spoofed")
		alice.send(bob, "bad")
		mustDrop(bob, "incoming: source address isn't allowed: 1", "incoming: refused by filter: 1")
		alicePeerOfBob := alice.device.peers.Load().byKey[bob.public]
		alicePeerOfBob.mu.Lock()
		alicePeerOfBob.transmit(alicePeerOfBob.keys.current, []byte("nonsense"))
		alicePeerOfBob.mu.Unlock()
		mustDrop(bob, "incoming: malformed: 1")
		bob.tun.broken = errors.New("no memory")
		for range 10 {
			alice.tun.batch.Lock() // They arrive together, at least most of the time.
			for range 5 {
				alice.send(bob, "undelivered")
			}
			alice.tun.batch.Unlock()
		}
		mustDrop(bob, "incoming: can't be delivered: 50")
		bob.tun.broken = nil

		alice.conn.inject(response)
		mustDrop(alice, "handshake: nobody is waiting for it: 1")
		bob.conn.inject(initiation)
		mustDrop(bob, "handshake: replay: 1")
		unstamped := initiation
		unstamped.data = make([]byte, len(initiation.data))
		unstamped.data[0] = byte(wire.TypeInitiation)
		bob.conn.inject(unstamped)
		mustDrop(bob, "handshake: refused by guard: 1")
		garbage := unstamped
		garbage.data = bytes.Clone(unstamped.data)
		cookie.NewStamper(bob.public).Stamp(garbage.data)
		bob.conn.inject(garbage)
		mustDrop(bob, "handshake: not authentic: 1")
		eve := newNode(t, "10.0.0.3", "192.0.2.3:3000")
		eve.start(t, network, bob.asPeer())
		eve.send(bob, "let me in")
		mustDrop(bob, "handshake: unknown peer: 1")

		time.Sleep(rejectAfterTime)
		synctest.Wait()
		mustDrop(bob, fmt.Sprintf("handshake: unknown peer: %d", maxAttempts))
		late := messages[2]
		late.data = bytes.Clone(late.data)
		bob.conn.inject(late)
		mustDrop(bob, "incoming: session has expired: 1")

		alice.conn.unplug()
		alice.send(bob, "lost")
		mustDrop(alice, "outgoing: can't be sent: 1")
	})
}

// TestTimeouts counts the attempts to connect to somebody who doesn't answer. If there is a lot to send, the next
// attempt often begins just before the timer for the last one expires. That mustn't change the number.
func TestTimeouts(t *testing.T) {
	for _, interval := range []time.Duration{time.Hour, time.Second, 20 * time.Millisecond} {
		simulate(t, func(t *testing.T, network *network) {
			alice, bob := newNode(t, "10.0.0.1", "192.0.2.1:1000"), newNode(t, "10.0.0.2", "192.0.2.2:2000")
			alice.start(t, network, bob.asPeer())
			for start := time.Now(); time.Since(start) < time.Minute; time.Sleep(min(interval, time.Minute)) {
				alice.send(bob, "hello")
			}
			synctest.Wait()
			attempts := count(network.sent(), wire.TypeInitiation)
			// The last one could still be answered.
			if got := alice.device.Peers()[0].Timeouts; attempts < 10 || got != uint64(attempts-1) {
				t.Errorf("a packet every %v: %d timeouts after %d attempts", interval, got, attempts)
			}
		})
	}
}

// TestNoTimeouts has a connection that works for a long time, and needs many new sessions.
func TestNoTimeouts(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startProtectedPair(t, network)
		for start := time.Now(); time.Since(start) < time.Hour; time.Sleep(time.Second) {
			alice.send(bob, "hello")
			network.sent()
		}
		for _, n := range []*node{alice, bob} {
			if got := n.device.Peers()[0]; got.Timeouts != 0 || got.Handshakes < 25 {
				t.Errorf("%d timeouts and %d handshakes, want none and at least 25", got.Timeouts, got.Handshakes)
			}
		}
	})
}

// TestTimeoutsOfExchange counts the attempts at a post-quantum key exchange that never succeeds. An attempt may consist
// of two handshakes, and the first one has been answered.
func TestTimeoutsOfExchange(t *testing.T) {
	responses := 0
	for _, test := range []struct {
		name                  string
		lost                  func(datagram) bool
		initiationsPerAttempt int
	}{
		{"the key", func(d datagram) bool { return len(d.data) == pq.AnswerSize+wire.TransportOverhead }, 1},
		{"the second response", func(d datagram) bool {
			if d.kind() == wire.TypeResponse {
				responses++
			}
			return d.kind() == wire.TypeResponse && responses%2 == 0
		}, 2},
	} {
		simulate(t, func(t *testing.T, network *network) {
			alice, bob := startProtectedPair(t, network)
			network.setRoute(func(d datagram) int {
				if test.lost(d) {
					return 0
				}
				return 1
			})
			alice.send(bob, "hello")
			time.Sleep(time.Minute)
			attempts := count(network.sent(), wire.TypeInitiation) / test.initiationsPerAttempt
			if got := alice.device.Peers()[0].Timeouts; attempts < 10 || got != uint64(attempts-1) {
				t.Errorf("without %s: %d timeouts after %d attempts", test.name, got, attempts)
			}
		})
	}
}

// TestReasons checks that none of the reasons lacks a description.
func TestReasons(t *testing.T) {
	seen := make(map[Drop]bool)
	for _, d := range new(Device).Drops() {
		if d.Kind == "" || d.Reason == "" || seen[d] {
			t.Errorf("missing or repeated: %+v", d)
		}
		seen[d] = true
	}
}
