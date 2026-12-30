package device

import (
	"math/rand/v2"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/pq"
	"github.com/Parthi-bun/mesh-vpn/internal/wire"
)

func protectedPeer(n *node) PeerConfig {
	c := n.asPeer()
	c.PostQuantum = true
	return c
}

func startProtectedPair(t *testing.T, network *network) (alice, bob *node) {
	t.Helper()
	alice = newNode(t, "10.0.0.1", "192.0.2.1:1000")
	bob = newNode(t, "10.0.0.2", "192.0.2.2:2000")
	alice.start(t, network, protectedPeer(bob))
	bob.start(t, network, protectedPeer(alice))
	return alice, bob
}

func TestTwoHandshakes(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startProtectedPair(t, network)
		alice.send(bob, "first")
		alice.send(bob, "second")
		expect(t, bob)
		for _, n := range []*node{alice, bob} {
			if s := n.device.Peers()[0]; s.PostQuantum || !s.LastHandshake.IsZero() {
				t.Fatal("the first handshake counted as a usable session")
			}
		}
		time.Sleep(2 * minInitiationInterval)
		expect(t, bob, "first", "second")
		bob.send(alice, "reply")
		expect(t, alice, "reply")
		var sizes []int
		for _, d := range network.sent() {
			sizes = append(sizes, len(d.data))
		}
		want := []int{wire.InitiationSize, wire.ResponseSize,
			pq.OfferSize + wire.TransportOverhead, pq.AnswerSize + wire.TransportOverhead,
			wire.InitiationSize, wire.ResponseSize, 64, 64, 64}
		if !slices.Equal(sizes, want) {
			t.Errorf("datagram sizes = %v, want %v", sizes, want)
		}
		for _, n := range []*node{alice, bob} {
			if !n.device.Peers()[0].PostQuantum || n.indicesInUse() != 1 {
				t.Error("the data session should be the only one left")
			}
		}
		time.Sleep(forgetKeysAfter + time.Second)
		synctest.Wait()
		for _, n := range []*node{alice, bob} {
			if n.device.Peers()[0].PostQuantum || n.indicesInUse() != 0 {
				t.Error("the idle session wasn't forgotten")
			}
		}
	})
}

func TestControlSessionNeverDeliversIP(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startPair(t, network)
		alice.send(bob, "before")
		expect(t, bob, "before")
		// Only bob changes its requirements. Even a perfectly authenticated
		// packet from alice can no longer come out of bob's tunnel.
		setPeers(t, bob, protectedPeer(alice))
		alice.send(bob, "previous session")
		expect(t, bob)
		setPeers(t, alice)
		setPeers(t, alice, bob.asPeer())
		time.Sleep(time.Second)
		alice.send(bob, "ordinary session")
		alice.send(bob, string(make([]byte, pq.OfferSize-20)))
		expect(t, bob)
		if alice.device.Peers()[0].LastHandshake.IsZero() || !bob.device.Peers()[0].LastHandshake.IsZero() {
			t.Fatal("expected only the ordinary end to consider the session ready")
		}
	})
}

// Drop each of the two handshakes' messages and each KEM message in turn.
// The next attempt should work without a second packet from the application.
func TestLostExchangeMessage(t *testing.T) {
	for lost := 1; lost <= 6; lost++ {
		simulate(t, func(t *testing.T, network *network) {
			alice, bob := startProtectedPair(t, network)
			n := 0
			network.setRoute(func(d datagram) int {
				n++
				if n == lost {
					return 0
				}
				return 1
			})
			alice.send(bob, "waiting")
			time.Sleep(time.Second)
			expect(t, bob)
			if got := len(network.sent()); got != lost {
				t.Fatalf("lost message %d, sent %d", lost, got)
			}
			time.Sleep(rekeyTimeout)
			expect(t, bob, "waiting")
			if !alice.device.Peers()[0].PostQuantum || !bob.device.Peers()[0].PostQuantum {
				t.Fatalf("no protected session after losing message %d", lost)
			}
		})
	}
}

func TestRefreshKeepsPreviousSession(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startProtectedPair(t, network)
		alice.send(bob, "hello")
		time.Sleep(time.Second)
		expect(t, bob, "hello")
		first := alice.device.Peers()[0].LastHandshake
		network.setRoute(func(d datagram) int {
			if len(d.data) == pq.AnswerSize+wire.TransportOverhead {
				return 0
			}
			return 1
		})
		time.Sleep(rekeyAfterTime)
		alice.send(bob, "refresh")
		expect(t, bob, "refresh")
		bob.send(alice, "still working")
		expect(t, alice, "still working")
		network.setRoute(nil)
		time.Sleep(rekeyTimeout + time.Second)
		alice.send(bob, "after")
		expect(t, bob, "after")
		for _, n := range []*node{alice, bob} {
			s := n.device.Peers()[0]
			if !s.PostQuantum || !s.LastHandshake.After(first) {
				t.Error("didn't replace the session")
			}
		}
	})
}

func TestProtectedPeerRejectsFixedKey(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startProtectedPair(t, network)
		c := protectedPeer(bob)
		c.PresharedKey = noise.PresharedKey{1}
		if err := alice.device.SetPeers([]PeerConfig{c}); err == nil {
			t.Error("accepted two different sources for the preshared key")
		}
	})
}

// TestDayOfRefreshes runs a day on the fake clock with loss in both
// directions. The separate Linux soak test uses real time and real packets.
func TestDayOfRefreshes(t *testing.T) {
	simulate(t, func(t *testing.T, network *network) {
		alice, bob := startProtectedPair(t, network)
		random := rand.New(rand.NewPCG(42, 1))
		dropped := 0
		network.setRoute(func(d datagram) int {
			if random.IntN(100) < 2 {
				dropped++
				return 0
			}
			return 1
		})
		start := time.Now()
		progress := start
		var last time.Time
		sessions := 0
		for time.Since(start) < 24*time.Hour {
			alice.send(bob, "data")
			time.Sleep(5 * time.Second)
			synctest.Wait()
			network.sent()
			if len(bob.received()) > 0 {
				progress = time.Now()
			}
			if time.Since(progress) > 30*time.Second {
				t.Fatalf("no progress after %v", time.Since(start))
			}
			status := bob.device.Peers()[0]
			if status.LastHandshake.After(last) {
				if !status.PostQuantum {
					t.Fatal("refreshed without ML-KEM")
				}
				last = status.LastHandshake
				sessions++
			}
		}
		t.Logf("%d protected sessions, %d lost datagrams", sessions, dropped)
		if sessions < 600 || dropped == 0 {
			t.Error("too few refreshes or no loss")
		}
	})
}
