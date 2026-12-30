package device

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/pq"
	"github.com/Parthi-bun/mesh-vpn/internal/wire"
)

// The responder loses its state after sending the KEM answer. Its response to
// the next initiation can only establish another control session. The original
// packet must wait until a complete exchange has succeeded.
func TestResponderForgetsOffer(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startProtectedPair(t, network)
		alice.send(bob, "waiting")
		synctest.Wait()
		if got := count(network.sent(), wire.TypeTransport); got != 2 {
			t.Fatalf("got %d transport messages before restart, want an offer and an answer", got)
		}
		setPeers(t, bob)
		setPeers(t, bob, protectedPeer(alice))
		time.Sleep(2 * minInitiationInterval)
		expect(t, bob)
		for _, n := range []*node{alice, bob} {
			if n.device.Peers()[0].PostQuantum {
				t.Fatal("showing a protected tunnel before the retry")
			}
		}
		time.Sleep(rekeyTimeout + maxRekeyJitter + minInitiationInterval)
		expect(t, bob, "waiting")
		bob.send(alice, "back")
		expect(t, alice, "back")
	})
}

// Both nodes refresh at the same time. Only one receives its second handshake
// response. The other must be able to use that session as the responder.
func TestCrossedKeyExchanges(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startProtectedPair(t, network)
		const delay = 10 * time.Millisecond
		network.setLatency(delay)
		alice.send(bob, "first")
		bob.send(alice, "second")
		time.Sleep(time.Second)
		expect(t, bob, "first")
		expect(t, alice, "second")
		before := alice.device.Peers()[0].LastHandshake

		time.Sleep(rekeyAfterTime)
		responses := 0
		network.setRoute(func(d datagram) int {
			if d.kind() == wire.TypeResponse && d.destination == alice.outer {
				responses++
				if responses == 2 {
					return 0
				}
			}
			receiver := network.conns[d.destination]
			time.AfterFunc(delay, func() { receiver.inject(d) })
			return 0
		})
		alice.send(bob, "still here")
		bob.send(alice, "me too")
		time.Sleep(time.Second)
		expect(t, bob, "still here")
		expect(t, alice, "me too")
		if responses != 2 {
			t.Fatalf("got %d responses, want two to test the loss of the second", responses)
		}
		for _, n := range []*node{alice, bob} {
			status := n.device.Peers()[0]
			if !status.PostQuantum || !status.LastHandshake.After(before) {
				t.Fatal("the surviving exchange didn't refresh both sessions")
			}
		}
		network.setRoute(nil)
		network.sent()
		time.Sleep(rejectAfterTime - rekeyAfterTime)
		if got := count(network.sent(), wire.TypeInitiation); got != 0 {
			t.Fatalf("%d unnecessary retries after the other exchange succeeded", got)
		}
		alice.send(bob, "after expiry")
		bob.send(alice, "same here")
		expect(t, bob, "after expiry")
		expect(t, alice, "same here")
	})
}

// Both nodes start an exchange at once, and alice's offer gets lost. Once bob's
// exchange has succeeded, alice has to give up her own. Otherwise she keeps its
// session and an index until the next refresh.
func TestPeerExchangeReplacesOwn(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startProtectedPair(t, network)
		const delay = 10 * time.Millisecond
		lost := false
		network.setRoute(func(d datagram) int {
			if !lost && d.source == alice.outer && len(d.data) == pq.OfferSize+wire.TransportOverhead {
				lost = true
				return 0
			}
			receiver := network.conns[d.destination]
			time.AfterFunc(delay, func() { receiver.inject(d) })
			return 0
		})
		alice.send(bob, "from alice")
		bob.send(alice, "from bob")
		time.Sleep(time.Second)
		expect(t, bob, "from alice")
		expect(t, alice, "from bob")
		network.mu.Lock()
		defer network.mu.Unlock()
		if !lost {
			t.Fatal("alice didn't send an offer")
		}
		if got := alice.indicesInUse(); got != 1 {
			t.Errorf("alice keeps %d indices, want only the session that bob started", got)
		}
	})
}

// Even if the peer keeps talking, an incomplete exchange can't keep a
// preshared key or an unused control session indefinitely.
func TestUnansweredOfferExpires(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startProtectedPair(t, network)
		alice.send(bob, "hello")
		synctest.Wait()
		p := bob.device.peers.Load().byKey[alice.public]
		p.mu.Lock()
		waiting := p.pq.in != nil && p.pq.in.session == nil
		p.mu.Unlock()
		if !waiting {
			t.Fatal("no candidate waiting for confirmation")
		}
		setPeers(t, alice)
		time.Sleep(3 * rekeyTimeout)
		synctest.Wait()
		p.mu.Lock()
		expired := p.pq.in == nil
		p.mu.Unlock()
		if !expired || bob.indicesInUse() != 0 || alice.indicesInUse() != 0 {
			t.Fatal("kept state after the exchange ended")
		}
	})
}
