package device

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/cookie"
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
