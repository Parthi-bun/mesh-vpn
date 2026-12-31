package paths

import (
	"bytes"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/device"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/probe"
	"github.com/Parthi-bun/mesh-vpn/internal/ratelimit"
	"github.com/Parthi-bun/mesh-vpn/internal/relay"
	"github.com/Parthi-bun/mesh-vpn/internal/wire"
)

// TestEveryPairOfNATs compares the results with docs/nat-matrix.md. A carrier-grade NAT is
// missing: from outside, it is the same as a port-restricted one.
func TestEveryPairOfNATs(t *testing.T) {
	kinds := []access{public, fullCone, addressRestricted, portRestricted, symmetric, blocked}
	needsRelay := func(a, b access) bool {
		return a.blocked || b.blocked || a.perDestination && b.checksPort
	}
	for i, a := range kinds {
		for _, b := range kinds[i:] {
			t.Run(a.name+" and "+b.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					n := newInternet(t)
					first, second := n.join(a), n.join(b)
					n.start(first, second)
					// The first datagrams arrive in any case, thanks to the relay.
					first.mustReach(second)
					second.mustReach(first)
					start := time.Now()
					for !isDirect(first, second) && time.Since(start) < time.Minute {
						time.Sleep(time.Millisecond)
					}
					want := !needsRelay(a, b) && !needsRelay(b, a)
					if got := isDirect(first, second); got != want {
						t.Errorf("direct = %t, want %t", got, want)
					}
					if took := time.Since(start); want && took > time.Second {
						t.Errorf("a direct path took %v", took)
					}
					first.mustReach(second)
					second.mustReach(first)
				})
			})
		}
	}
}

// TestOneSidedSearch has only one host send something. Both have to know how long it took to
// find the path.
func TestOneSidedSearch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(portRestricted), n.join(portRestricted)
		n.start(a, b)
		time.Sleep(time.Hour)
		a.mustReach(b)
		time.Sleep(time.Second)
		for _, route := range []Route{a.Route(b.key), b.Route(a.key)} {
			if !route.Direct.IsValid() || route.Search <= 0 || route.Search > time.Second {
				t.Errorf("route = %+v, want one that was found within a second", route)
			}
		}
	})
}

func TestSameNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(symmetric), n.join(symmetric)
		b.lan = a.lan
		n.start(a, b)
		talk(a, b, time.Second)
		if route := a.Route(b.key); route.Direct.Addr() != b.private || route.Latency != 2*lanDelay {
			t.Errorf("route = %+v, want the private address %v", route, b.private)
		}
	})
}

// TestLostPath blocks the direct path during a conversation, and later opens it again.
func TestLostPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(portRestricted), n.join(portRestricted)
		n.start(a, b)
		talk(a, b, 10*time.Second)
		if !isDirect(a, b) {
			t.Fatal("there is no direct path")
		}
		n.setDrop(func(_, _ netip.AddrPort) bool { return true })
		gap := talk(a, b, 30*time.Second)
		if isDirect(a, b) {
			t.Error("still uses a path that is dead")
		}
		if limit := doubtAfter + 500*time.Millisecond; gap > limit {
			t.Errorf("nothing arrived for %v, want at most %v", gap, limit)
		}
		n.setDrop(nil)
		gap = talk(a, b, maxOfferInterval+time.Second)
		if !isDirect(a, b) {
			t.Error("doesn't use the direct path again")
		}
		if gap > 200*time.Millisecond {
			t.Errorf("nothing arrived for %v while the path changed", gap)
		}
	})
}

func (n *internet) setDrop(drop func(from, to netip.AddrPort) bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.drop = drop
}

// TestEarlySearch begins before the hosts know their external addresses. Once they do, they
// have to tell each other without waiting for the next search.
func TestEarlySearch(t *testing.T) {
	for _, late := range []int{0, 1} { // The host that finds out last.
		synctest.Test(t, func(t *testing.T) {
			n := newInternet(t)
			a, b := n.join(portRestricted), n.join(portRestricted)
			lost := false
			n.setDrop(func(from, to netip.AddrPort) bool {
				first := !lost && from == stunServer && to.Addr() == n.hosts[late].public
				lost = lost || first
				return first
			})
			n.connect(a, b)
			// If b had something to send as well, it would soon begin a search of its own.
			a.send(b, "before the first answer from the STUN server")
			time.Sleep(time.Second)
			if !isDirect(a, b) {
				t.Errorf("host %d is late: there is no direct path after a second", late)
			}
		})
	}
}

func (n *internet) setTap(tap func(data []byte)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.tap = tap
}

// TestNATRestart gives a host new external ports, and breaks its connection to the relay. The
// host has to find out by itself, long before it would look at its external address again.
func TestNATRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(portRestricted), n.join(portRestricted)
		n.start(a, b)
		talk(a, b, 10*time.Second)
		before := b.Route(a.key).Direct
		a.forgetMappings()
		a.relayStream.Close()
		a.connectRelay()
		talk(a, b, deadAfter+time.Second)
		if after := b.Route(a.key).Direct; !isDirect(a, b) || after == before {
			t.Errorf("a is at %v, and was at %v before its NAT restarted", after, before)
		}
	})
}

// TestMove takes a host to another network during a conversation, as when a laptop goes from
// Wi-Fi to a phone's hotspot. The other side must not wait until the old path counts as dead.
func TestMove(t *testing.T) {
	for _, test := range []struct {
		from, to, other access
		direct          bool
		// longestGap is how long either side may hear nothing.
		longestGap time.Duration
	}{
		// The first ping gets through at once, and tells the other side.
		{portRestricted, portRestricted, public, true, 200 * time.Millisecond},
		{portRestricted, symmetric, fullCone, true, 200 * time.Millisecond},
		// Here the relay is needed, to tell the other side or to carry the datagrams.
		{portRestricted, portRestricted, portRestricted, true, relayDelay + 300*time.Millisecond},
		{portRestricted, symmetric, portRestricted, false, relayDelay + 300*time.Millisecond},
		{public, blocked, public, false, relayDelay + 300*time.Millisecond},
		{blocked, portRestricted, portRestricted, true, relayDelay + 300*time.Millisecond},
	} {
		t.Run(fmt.Sprintf("%s to %s, with %s", test.from.name, test.to.name, test.other.name), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newInternet(t)
				a, b := n.join(test.from), n.join(test.other)
				n.start(a, b)
				talk(a, b, 10*time.Second)
				a.moveTo(test.to)
				if gap := talk(a, b, 2*time.Second); gap > test.longestGap {
					t.Errorf("nothing arrived for %v, want at most %v", gap, test.longestGap)
				}
				talk(a, b, deadAfter)
				if direct := isDirect(a, b); direct != test.direct {
					t.Errorf("direct = %t, want %t", direct, test.direct)
				}
				if to := b.Route(a.key).Direct; to.IsValid() && to.Addr() != a.public {
					t.Errorf("b sends to %v, but a is at %v now", to, a.public)
				}
			})
		})
	}
}

// TestRestart has a host start again somewhere else, without any memory of earlier paths. The other
// side must not wait until the old path counts as dead.
func TestRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		key := noise.GeneratePrivateKey()
		before, b := n.joinAs(key, portRestricted), n.join(portRestricted)
		n.start(before, b)
		talk(before, b, 10*time.Second)
		before.leaveRelay()
		before.Close()

		after := n.joinAs(key, portRestricted)
		n.connect(after)
		after.SetPeers([]noise.PublicKey{b.key})
		if gap := talk(after, b, 2*time.Second); gap > 300*time.Millisecond {
			t.Errorf("nothing arrived for %v", gap)
		}
		if to := b.Route(after.key).Direct; !isDirect(after, b) || to.Addr() != after.public {
			t.Errorf("b sends to %v, but the host is at %v now", to, after.public)
		}
	})
}

// TestFirstDatagramAfterMove sends one thing right after a move, when there is no way for it yet.
// It may be the beginning of a handshake, which the tunnel would only repeat seconds later.
func TestFirstDatagramAfterMove(t *testing.T) {
	for _, relayed := range []bool{true, false} {
		t.Run(fmt.Sprintf("relayed=%t", relayed), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newInternet(t)
				a, b := n.join(portRestricted), n.join(portRestricted)
				n.start(a, b)
				talk(a, b, 10*time.Second)
				if relayed {
					a.moveTo(portRestricted)
				} else {
					// The relay is away, and the network only comes back after a moment.
					b.leaveRelay()
					a.leaveRelay()
					a.Moved()
					n.setDrop(func(_, _ netip.AddrPort) bool { return true })
					time.AfterFunc(300*time.Millisecond, func() { n.setDrop(nil) })
				}
				a.mustReachWithin(b, 300*time.Millisecond+punchInterval+4*oneWay)
			})
		})
	}
}

// TestNewsOfMoveComesFirst looks at what a host sends to the relay after a move. The peer has to
// hear about the move before anything else, or its first answer goes to the old network.
func TestNewsOfMoveComesFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(portRestricted), n.join(portRestricted)
		n.start(a, b)
		talk(a, b, 10*time.Second)
		a.leaveRelay()
		a.Moved()
		a.send(b, "hello")

		near, far := net.Pipe()
		var isProbe []bool
		go relay.NewLink(far).Run(t.Context(), func(_ noise.PublicKey, datagram []byte) {
			_, probe := probe.LabelOf(datagram)
			isProbe = append(isProbe, probe)
		})
		go a.UseRelay(t.Context(), near)
		synctest.Wait()
		if want := []bool{true, false}; !slices.Equal(isProbe, want) {
			t.Errorf("probes among the first datagrams: %v, want %v", isProbe, want)
		}
	})
}

// TestFalseAlarm has a host believe that it has moved, although everything is as before. That
// mustn't disturb a conversation, nor the search for a path.
func TestFalseAlarm(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(portRestricted), n.join(portRestricted)
		n.start(a, b)
		a.Moved()
		a.connectRelay()
		talk(a, b, time.Second)
		before := a.Route(b.key).Direct
		if !isDirect(a, b) {
			t.Fatal("there is no direct path")
		}
		a.Moved()
		if gap := talk(a, b, time.Minute); gap > 200*time.Millisecond {
			t.Errorf("nothing arrived for %v", gap)
		}
		if after := a.Route(b.key).Direct; after != before {
			t.Errorf("the path has changed from %v to %v", before, after)
		}
	})
}

// TestMoveWithoutRelay moves a host while the server is away.
func TestMoveWithoutRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(portRestricted), n.join(public)
		n.start(a, b)
		talk(a, b, 10*time.Second)
		b.leaveRelay()
		a.moveTo(portRestricted)
		if gap := talk(a, b, 2*time.Second); gap > 200*time.Millisecond {
			t.Errorf("nothing arrived for %v", gap)
		}
	})
}

// TestManyMoves has a host move so quickly that its addresses from earlier networks aren't given up
// yet. They mustn't pile up on the other side, which pings all of them.
func TestManyMoves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(portRestricted), n.join(portRestricted)
		n.start(a, b)
		talk(a, b, 10*time.Second)
		for i := range 40 {
			a.moveTo(portRestricted)
			talk(a, b, 2*time.Second)
			// Each move adds a private and a public address. After five seconds, they are gone.
			if count := b.pathCount(a); count > 6 {
				t.Fatalf("after %d moves, b looks after %d paths", i+1, count)
			}
		}
	})
}

// TestLateExternalAddress has a host without any network for a while, and then in one where the
// relay works before everything else does. Without its external address, there is no direct path,
// so the host has to ask again soon.
func TestLateExternalAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(portRestricted), n.join(portRestricted)
		n.start(a, b)
		talk(a, b, 10*time.Second)
		a.leaveRelay()
		a.Moved()
		n.setDrop(func(_, _ netip.AddrPort) bool { return true })
		talk(a, b, 5*time.Second)
		start := time.Now()
		n.setDrop(func(from, _ netip.AddrPort) bool { return from == stunServer && time.Since(start) < 2*time.Second })
		a.moveTo(portRestricted)
		talk(a, b, 4*time.Second)
		if to := b.Route(a.key).Direct; !isDirect(a, b) || to.Addr() != a.public {
			t.Errorf("b sends to %v, but a is at %v now", to, a.public)
		}
	})
}

// TestIdle checks that nodes leave the network alone when there is nothing to say.
func TestIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b, unused := n.join(fullCone), n.join(fullCone), n.join(fullCone)
		n.start(a, b, unused)
		if sent := n.packetsDuring(time.Hour); sent != 0 {
			t.Errorf("%d packets before there was anything to send", sent)
		}
		talk(a, b, 10*time.Second)
		if !isDirect(a, b) {
			t.Fatal("there is no direct path")
		}
		time.Sleep(idleAfter + deadAfter)
		if sent := n.packetsDuring(time.Hour); sent != 0 {
			t.Errorf("%d packets while the hosts had nothing to send", sent)
		}
		if a.Route(b.key).InUse {
			t.Error("the route still counts as in use")
		}
		a.mustReach(b)
		talk(a, b, time.Second)
		if !isDirect(a, b) {
			t.Error("there is no direct path after a pause")
		}
	})
}

// TestHopelessSearch checks that nodes without a chance don't keep trying at full speed.
func TestHopelessSearch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(symmetric), n.join(symmetric)
		n.start(a, b)
		talk(a, b, 5*time.Minute)
		done := make(chan struct{})
		go func() { talk(a, b, time.Hour); close(done) }()
		perMinute := n.packetsDuring(time.Hour) / 60
		<-done
		t.Logf("%d packets per minute", perMinute)
		// Two sides, two searches, two addresses each, five pings per second for five
		// seconds, and those that are lost on the way.
		if perMinute == 0 || perMinute > 250 {
			t.Errorf("%d packets per minute, want some, but at most 250", perMinute)
		}
	})
}

// TestWithoutRelay connects two hosts that remember each other, as after a restart while the
// server is away.
func TestWithoutRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(public), n.join(public)
		n.start(a, b)
		a.relayStream.Close()
		b.relayStream.Close()
		synctest.Wait()
		if a.HasRelay() {
			t.Error("HasRelay() = true after the connection was closed")
		}
		a.Remember(b.key, netip.AddrPortFrom(b.public, hostPort))
		// The first datagram has to wait for the path, but it isn't lost.
		a.mustReach(b)
		b.mustReach(a)
		select {
		case <-a.Found():
		default:
			t.Error("the owner hasn't heard of the new path")
		}
		if got := b.Remembered()[a.key]; got != netip.AddrPortFrom(a.public, hostPort) {
			t.Errorf("b remembers a at %v", got)
		}
	})
}

// TestRecoveryWithoutRelay has the network fail for a moment, just after a restart while the
// server is away. The remembered address has to be tried again, although the tunnel never
// stops sending.
func TestRecoveryWithoutRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(public), n.join(public)
		n.start(a, b)
		a.relayStream.Close()
		b.relayStream.Close()
		synctest.Wait()
		a.Remember(b.key, netip.AddrPortFrom(b.public, hostPort))
		n.setDrop(func(_, _ netip.AddrPort) bool { return true })
		talk(a, b, deadAfter+time.Second)
		n.setDrop(nil)
		talk(a, b, 2*minOfferInterval)
		if !isDirect(a, b) {
			t.Error("the hosts haven't found each other again")
		}
	})
}

// TestRememberedAddress has a peer show up at another address for a moment, while there is
// nothing to send. That mustn't replace the address where it could last be reached.
func TestRememberedAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(public), n.join(public)
		n.start(a, b)
		talk(a, b, time.Second)
		a.relayStream.Close()
		b.relayStream.Close()
		time.Sleep(idleAfter + deadAfter)
		ping := b.probesTo(a).Seal(probe.Ping{ID: probe.NewID()})
		a.inbox <- datagram{data: ping, source: netip.MustParseAddrPort("198.51.100.200:1")}
		synctest.Wait()
		if got, want := a.Remembered()[b.key], netip.AddrPortFrom(b.public, hostPort); got != want {
			t.Errorf("a remembers b at %v, want %v", got, want)
		}
		a.mustReach(b)
	})
}

// TestPingRate has pings arrive while all answers get lost, and then a peer that asks for as
// many pings as it can.
func TestPingRate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(public), n.join(public)
		n.start(a, b)
		atA, atB := a.eavesdrop(b), b.eavesdrop(a)
		var pings atomic.Int32
		losePongs := false
		n.setTap(func(data []byte) {
			message, err := atB.Open(data)
			if _, ok := message.(probe.Ping); err == nil && ok {
				pings.Add(1)
			}
			if err != nil {
				message, _ = atA.Open(data)
			}
			_, losePongs = message.(probe.Pong)
		})
		n.setDrop(func(_, _ netip.AddrPort) bool { return losePongs })
		a.send(b, "hello")
		time.Sleep(time.Second)
		// Five on schedule, and at most as many early ones.
		if count := pings.Swap(0); count < 5 || count > 11 {
			t.Errorf("a has sent %d pings in a second", count)
		}
		for _, moves := range []bool{false, true} {
			offer := probe.Offer{Network: b.currentNetwork(), Addresses: []netip.AddrPort{netip.AddrPortFrom(b.public, hostPort)}}
			for range 1000 {
				if moves {
					offer.Network++
				}
				b.sendRelayed(a.key, b.probesTo(a).Seal(offer))
				time.Sleep(time.Millisecond)
			}
			if count := pings.Swap(0); count > 12 {
				t.Errorf("a hostile peer made a send %d pings in a second (moves=%t)", count, moves)
			}
		}
	})
}

// TestReplay sends a host what its peer has once said, from many other addresses. These may
// belong to somebody who would then get the pings.
func TestReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(public), n.join(public)
		var recorded [][]byte
		n.start(a, b)
		n.setTap(func(data []byte) { recorded = append(recorded, data) })
		talk(a, b, 10*time.Second)
		n.setTap(nil)
		for _, wait := range []time.Duration{0, time.Hour} {
			time.Sleep(wait)
			a.send(b, "hello")
			time.Sleep(time.Second)
			before := a.pathCount(b)
			victims := 0
			n.setDrop(func(_, to netip.AddrPort) bool {
				if to.Port() == 53 {
					victims++
				}
				return false
			})
			for i, data := range recorded {
				a.inbox <- datagram{data: data, source: netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 53)}
			}
			synctest.Wait()
			if after := a.pathCount(b); after != before {
				t.Errorf("after %v, a replay has added %d addresses to ping", wait, after-before)
			}
			if a.send(b, "still there?"); !isDirect(a, b) {
				t.Errorf("after %v, a replay has stopped the direct path", wait)
			}
			if victims > 0 {
				t.Errorf("after %v, a replay had a send something to others", wait)
			}
			n.setDrop(nil)
		}
	})
}

// TestStandIns gives every peer a limit of its own when a flood of handshakes comes in.
func TestStandIns(t *testing.T) {
	var limiter ratelimit.Limiter
	for _, number := range []uint32{1, 2, 1000, math.MaxUint32} {
		address := standIn(number).Addr()
		if !standIns.Contains(address) {
			t.Errorf("stand-in %d is %v, outside of %v", number, address, standIns)
		}
		if !limiter.Allow(address) {
			t.Errorf("stand-in %d has to share its limit with others", number)
		}
		for limiter.Allow(address) {
		}
	}
}

// TestOwnAddress has two hosts with the same address in different home networks.
func TestOwnAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(portRestricted), n.join(portRestricted)
		b.private = a.private
		n.start(a, b)
		n.setDrop(func(from, to netip.AddrPort) bool {
			if from == to {
				t.Errorf("%v has sent something to itself", from)
			}
			return false
		})
		talk(a, b, time.Second)
		if !isDirect(a, b) {
			t.Error("there is no direct path")
		}
	})
}

// TestFullRelayQueue has a datagram that didn't fit into the queue. It is lost, and must not
// turn up later.
func TestFullRelayQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(blocked), n.join(blocked)
		n.start(a, b)
		a.relayStream.Close()
		synctest.Wait()
		near, far := net.Pipe()
		go a.UseRelay(t.Context(), near)
		synctest.Wait()
		for range 2 { // The first one leaves the queue sooner or later, which makes room for another.
			for a.sendRelayed(b.key, []byte("filler")) {
			}
			synctest.Wait()
		}
		a.send(b, "too much")
		if a.Lost() != 1 {
			t.Errorf("%d lost datagrams, want 1", a.Lost())
		}
		far.Close()
		synctest.Wait()
		a.connectRelay()
		time.Sleep(time.Second)
		for len(b.received) > 0 {
			if got := <-b.received; got == "too much" {
				t.Error("an old datagram has arrived")
			}
		}
	})
}

// TestLateRelay sends something before there is any connection.
func TestLateRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(blocked), n.join(public)
		n.start(a, b)
		a.relayStream.Close()
		synctest.Wait()
		a.send(b, "hello")
		time.Sleep(3 * time.Second)
		a.connectRelay()
		synctest.Wait()
		select {
		case got := <-b.received:
			if got != "hello" {
				t.Errorf("received %q", got)
			}
		default:
			t.Error("the datagram is lost")
		}
	})
}

// TestSimilarPaths has two paths whose latency varies. Datagrams should stay on one of them.
func TestSimilarPaths(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(public), n.join(public)
		n.addAddress(b, netip.MustParseAddr("198.51.100.200"))
		step := 0
		n.delay = func(from, to netip.AddrPort) time.Duration {
			step++
			return oneWay + time.Duration(step*7919%5000)*time.Microsecond
		}
		n.start(a, b)
		talk(a, b, 10*time.Second)
		if paths := a.pathCount(b); paths != 2 {
			t.Fatalf("there are %d paths, want 2", paths)
		}
		first, changes := a.Route(b.key).Direct, 0
		for range 600 {
			talk(a, b, time.Second)
			if now := a.Route(b.key).Direct; now != first {
				first = now
				changes++
			}
		}
		if changes > 0 {
			t.Errorf("the path has changed %d times in 10 minutes", changes)
		}
	})
}

// TestBusyLink has two paths over the same link, such as the Wi-Fi at home. Every 20 seconds, somebody
// transfers a file, and all packets have to wait in a queue. That isn't a reason to take the other path, since
// it's the slower one: it makes a detour by way of the router.
func TestBusyLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(public), n.join(public)
		detour := netip.MustParseAddr("198.51.100.200")
		n.addAddress(b, detour)
		start := time.Now()
		n.delay = func(_, to netip.AddrPort) time.Duration {
			delay := 2 * time.Millisecond
			if to.Addr() == detour {
				delay += time.Millisecond
			}
			if time.Since(start)%(20*time.Second) > 13*time.Second {
				delay += 40 * time.Millisecond
			}
			return delay
		}
		n.start(a, b)
		talk(a, b, 10*time.Second)
		if paths := a.pathCount(b); paths != 2 {
			t.Fatalf("there are %d paths, want 2", paths)
		}
		current, changes, detours := a.Route(b.key).Direct, 0, 0
		for range 600 {
			talk(a, b, time.Second)
			if now := a.Route(b.key).Direct; now != current {
				current = now
				changes++
			}
			if current.Addr() == detour {
				detours++
			}
		}
		if changes > 0 || detours > 0 {
			t.Errorf("in 10 minutes, the path has changed %d times, and packets took the detour for %d seconds", changes, detours)
		}
	})
}

// TestSlowPath has the current path become much slower than two others. One of them has to replace it. The
// third then becomes the fastest, but not by enough for another change.
func TestSlowPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(public), n.join(public)
		second, third := netip.MustParseAddr("198.51.100.200"), netip.MustParseAddr("198.51.100.201")
		n.addAddress(b, second)
		n.addAddress(b, third)
		start := time.Now()
		n.delay = func(_, to netip.AddrPort) time.Duration {
			switch passed := time.Since(start); {
			case to.Addr() == second:
				return 4 * time.Millisecond
			case to.Addr() == third && passed < 12*time.Second:
				return 4100 * time.Microsecond
			case to.Addr() == third:
				return 3500 * time.Microsecond
			case to.Addr() == b.public && passed > 10*time.Second:
				return 50 * time.Millisecond
			}
			return 2 * time.Millisecond
		}
		n.start(a, b)
		talk(a, b, 9*time.Second)
		if current := a.Route(b.key).Direct.Addr(); current != b.public {
			t.Errorf("at first, the path leads to %s, want %s", current, b.public)
		}
		for range 30 {
			talk(a, b, time.Second)
			if current := a.Route(b.key).Direct.Addr(); current != second && time.Since(start) > 12*time.Second {
				t.Fatalf("after %s, the path leads to %s, want %s", time.Since(start), current, second)
			}
		}
	})
}

// probesTo returns the channel by which a host sends probes to a peer.
func (h *host) probesTo(peer *host) *probe.Channel { return h.peers.Load().byKey[peer.key].probes }

// eavesdrop returns a channel that opens what a host receives from a peer. The host's own
// opens everything only once.
func (h *host) eavesdrop(peer *host) *probe.Channel {
	h.net.Helper()
	channel, err := probe.NewChannel(h.config.Identity, peer.key)
	if err != nil {
		h.net.Fatal(err)
	}
	return channel
}

func (h *host) pathCount(peer *host) int {
	p := h.peers.Load().byKey[peer.key]
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.paths)
}

// TestAttacker sends a host everything that somebody could who isn't its peer.
func TestAttacker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b, mallory := n.join(public), n.join(public), n.join(public)
		var stolen [][]byte // Everything that a and b have sent to each other directly.
		n.start(a, b, mallory)
		n.setTap(func(data []byte) { stolen = append(stolen, data) })
		talk(a, b, 10*time.Second)
		n.setTap(nil)
		honest := netip.AddrPortFrom(b.public, hostPort)
		if got := a.Route(b.key).Direct; got != honest {
			t.Fatalf("a uses %v, want %v", got, honest)
		}

		// Mallory is a member, but can't speak for b. Messages of its own only count for itself.
		own := mallory.probesTo(a)
		target := netip.AddrPortFrom(a.public, hostPort)
		mallory.sendDirect(target, own.Seal(probe.Ping{ID: probe.NewID()}))
		mallory.sendDirect(target, own.Seal(probe.Pong{ID: probe.NewID()}))
		mallory.sendRelayed(a.key, own.Seal(probe.Offer{Addresses: []netip.AddrPort{honest}}))
		// Everything that b has ever said, from another address.
		for _, data := range stolen {
			mallory.sendDirect(target, data)
			mallory.sendRelayed(a.key, data)
		}
		talk(a, b, deadAfter+time.Second)
		if got := a.Route(b.key).Direct; got != honest {
			t.Errorf("a sends datagrams for b to %v, want %v", got, honest)
		}
	})
}

// TestCandidates has a hostile member suggest addresses that a host mustn't send anything to,
// and too many of the others.
func TestCandidates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, mallory := n.join(public), n.join(public)
		n.start(a, mallory)
		seen := make(map[netip.AddrPort]bool)
		n.setDrop(func(_, to netip.AddrPort) bool { seen[to] = true; return false })
		channel := mallory.probesTo(a)
		offer := func(addresses ...netip.AddrPort) {
			mallory.sendRelayed(a.key, channel.Seal(probe.Offer{Addresses: addresses}))
			synctest.Wait()
		}
		var forbidden []netip.AddrPort
		for _, address := range []string{
			"127.0.0.1:22", "[::1]:22", "0.0.0.0:1", "224.0.0.1:1", "255.255.255.255:1",
			"169.254.169.254:80", "[fe80::1]:1", "10.90.0.7:1", "[3fff::1]:1", "192.0.2.1:0",
		} {
			forbidden = append(forbidden, netip.MustParseAddrPort(address))
		}
		offer(forbidden...)
		if count := a.pathCount(mallory); count != 0 {
			t.Errorf("a pings %d addresses that it shouldn't", count)
		}
		for i := range 10 {
			var addresses []netip.AddrPort
			for j := range probe.MaxAddresses {
				addresses = append(addresses, netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(1000*(i+1)+j)))
			}
			offer(addresses...)
		}
		if count := a.pathCount(mallory); count != maxPaths {
			t.Errorf("a pings %d addresses, want %d", count, maxPaths)
		}
		time.Sleep(deadAfter + time.Second)
		if sent := n.packetsDuring(time.Hour); sent != 0 {
			t.Errorf("a has sent %d more packets", sent)
		}
	})
}

// TestRelayedPing sends a ping the wrong way. It says nothing about where the peer is.
func TestInOtherVPN(t *testing.T) {
	ethernet := net.Interface{Name: "eth0", Flags: net.FlagUp | net.FlagBroadcast}
	tunnel := net.Interface{Name: "wg0", Flags: net.FlagUp | net.FlagPointToPoint}
	modem := net.Interface{Name: "ppp0", Flags: net.FlagUp | net.FlagPointToPoint}
	zeroTier := net.Interface{Name: "ztabcdefgh", Flags: net.FlagUp | net.FlagBroadcast}
	tests := []struct {
		device  net.Interface
		address string
		want    bool
	}{
		{ethernet, "192.168.1.2", false},
		{ethernet, "100.64.1.2", false}, // The network of an internet provider.
		{ethernet, "fd00::2", false},
		{tunnel, "10.0.0.2", true},
		{tunnel, "100.64.1.2", true},
		{tunnel, "fd00::2", true},
		{modem, "203.0.113.2", false},
		{modem, "2001:db8::2", false},
		{zeroTier, "10.147.17.2", true},
	}
	for _, test := range tests {
		if got := inOtherVPN(test.device, netip.MustParseAddr(test.address)); got != test.want {
			t.Errorf("%s on %s: %t, want %t", test.address, test.device.Name, got, test.want)
		}
	}
}

func TestRelayedPing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(public), n.join(public)
		n.start(a, b)
		known := netip.AddrPortFrom(b.public, hostPort)
		a.Remember(b.key, known)
		peer := a.peers.Load().byKey[b.key]
		peer.mu.Lock()
		peer.heard = known
		peer.mu.Unlock()
		b.sendRelayed(a.key, b.probesTo(a).Seal(probe.Ping{ID: probe.NewID()}))
		synctest.Wait()
		if got := a.Remembered()[b.key]; got != known {
			t.Errorf("a remembers b at %v, want %v", got, known)
		}
		peer.mu.Lock()
		defer peer.mu.Unlock()
		if peer.heard != known {
			t.Errorf("a has heard b at %v, want %v", peer.heard, known)
		}
	})
}

// TestMixedSeries has a ping arrive together with datagrams for the tunnel. Linux combines them if they
// come from the same address, and if the ping is the last one and shorter.
func TestMixedSeries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(public), n.join(public)
		n.start(a, b)
		ping := b.probesTo(a).Seal(probe.Ping{ID: probe.NewID()})
		data := strings.Repeat("x", len(ping)+1)
		a.inbox <- datagram{
			data:   append([]byte(data+data), ping...),
			source: netip.AddrPortFrom(b.public, hostPort),
			size:   len(data),
		}
		answers := n.packetsDuring(time.Millisecond)
		if len(a.received) != 3 || <-a.received != data || <-a.received != data {
			t.Error("the tunnel hasn't received the whole series")
		}
		if answers != 1 {
			t.Errorf("%d answers to the ping, want 1", answers)
		}
	})
}

// busySocket always has a series for the tunnel.
type busySocket struct{ device.Conn }

func (busySocket) Receive(buffer []byte) (n, size int, source netip.AddrPort, err error) {
	return len(buffer), 1000, netip.MustParseAddrPort("192.0.2.1:1000"), nil
}

// TestTunnelNeedsNoAllocations keeps the garbage collector out of the way of the tunnel.
func TestTunnelNeedsNoAllocations(t *testing.T) {
	c := Conn{config: Config{Socket: busySocket{}}}
	buffer := bytes.Repeat([]byte{4}, 40_000)
	if allocations := testing.AllocsPerRun(100, func() {
		if _, _, _, err := c.Receive(buffer); err != nil {
			t.Fatal(err)
		}
	}); allocations > 0 {
		t.Errorf("%.0f allocations for a series", allocations)
	}
}

// TestHeldDatagram gets rid of a datagram that is waiting for a path as soon as a newer one has
// been sent. Otherwise it would arrive much later, when nobody expects it any more.
func TestHeldDatagram(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(public), n.join(public)
		n.start(a, b)
		peer := a.peers.Load().byKey[b.key]
		peer.mu.Lock()
		peer.held = []byte("old")
		peer.mu.Unlock()
		a.send(b, "new")
		peer.mu.Lock()
		defer peer.mu.Unlock()
		if peer.held != nil {
			t.Errorf("still holding %q", peer.held)
		}
	})
}

// TestMoveWithHeldDatagram has a laptop move while a datagram is waiting for a connection. Data is still
// wanted afterwards. A handshake isn't, because the tunnel starts another one after a move, and the
// peer would ignore that if it came right after this one.
func TestMoveWithHeldDatagram(t *testing.T) {
	handshake := string((&wire.Initiation{}).Marshal())
	for datagram, wanted := range map[string]bool{"data": true, handshake: false} {
		synctest.Test(t, func(t *testing.T) {
			n := newInternet(t)
			a, b := n.join(blocked), n.join(blocked)
			n.start(a, b)
			a.leaveRelay()
			a.Moved()
			a.send(b, datagram)
			a.Moved()
			a.connectRelay()
			time.Sleep(time.Second)
			arrived, lost := len(b.received) == 1, a.Lost() == 1
			if arrived != wanted || lost == wanted {
				t.Errorf("a datagram of %d bytes has arrived: %t, and is lost: %t", len(datagram), arrived, lost)
			}
		})
	}
}

// TestLost checks how many datagrams count as lost while there is neither a direct path nor a relay, and how many
// bytes have gone through the relay.
func TestLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(blocked), n.join(blocked)
		n.start(a, b)
		expect := func(lost, relayed int, when string) {
			t.Helper()
			synctest.Wait()
			if got := a.Lost(); got != uint64(lost) {
				t.Errorf("%s: %d lost datagrams, want %d", when, got, lost)
			}
			sent, received := a.Route(b.key).RelaySent, b.Route(a.key).RelayReceived
			if sent != uint64(relayed) || received != sent {
				t.Errorf("%s: %d bytes sent through the relay and %d received, want %d", when, sent, received, relayed)
			}
		}
		a.send(b, "12345")
		expect(0, 5, "with a relay")
		a.leaveRelay()
		synctest.Wait()
		a.send(b, "one")
		expect(0, 5, "while a datagram is held")
		a.send(b, "two")
		expect(1, 5, "after a newer one has replaced it")
		if err := a.Send([]byte("a series"), 1, a.StandIn(b.key)); err != nil {
			t.Fatal(err)
		}
		expect(2+7, 5, "after a series, of which the first one is held")
		a.connectRelay()
		expect(9, 5+1, "with a relay again")
		a.leaveRelay()
		synctest.Wait()
		a.send(b, "three")
		time.Sleep(2 * idleAfter)
		expect(10, 6, "after a long time")
	})
}

// TestNothingLostInDoubt sends while the only path is in doubt, because the computer may be in another network now.
// It isn't, so everything arrives.
func TestNothingLostInDoubt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(public), n.join(public)
		n.start(a, b)
		talk(a, b, 5*time.Second)
		for len(b.received) > 0 {
			<-b.received
		}
		a.leaveRelay()
		a.Moved()
		for range 2 {
			if err := a.Send([]byte("hello"), 1, a.StandIn(b.key)); err != nil { // Five datagrams.
				t.Fatal(err)
			}
		}
		time.Sleep(time.Second)
		if arrived := len(b.received); arrived < 10 || a.Lost() != 0 {
			t.Errorf("%d datagrams have arrived, and %d count as lost, want 10 and 0", arrived, a.Lost())
		}
	})
}

func TestUnusableKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a := n.join(public)
		n.start(a)
		weak := noise.PublicKey{} // It would let everybody know the secret.
		a.SetPeers([]noise.PublicKey{weak})
		if err := a.Send([]byte("hello"), 5, a.StandIn(weak)); err != nil {
			t.Error(err)
		}
		time.Sleep(time.Minute)
	})
}

func TestRemovedPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(public), n.join(public)
		n.start(a, b)
		talk(a, b, time.Second)
		standIn := a.StandIn(b.key)
		a.SetPeers(nil)
		if err := a.Send([]byte("hello"), 5, standIn); err == nil {
			t.Error("sent something to a peer that was removed")
		}
		b.SetPeers(nil)
		if sent := n.packetsDuring(time.Minute); sent != 0 {
			t.Errorf("%d packets between hosts that aren't peers any more", sent)
		}
		a.SetPeers([]noise.PublicKey{b.key})
		if again := a.StandIn(b.key); again == standIn {
			t.Errorf("%v stands for two peers", again)
		}
	})
}

func TestChoose(t *testing.T) {
	now := time.Now()
	newPath := func(port uint16, latency time.Duration, proven bool) *path {
		address := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), port)
		return &path{address: address, latency: latency, proven: proven, lastAnswer: now}
	}
	ms := time.Millisecond
	slow, fast, candidate := newPath(1, 40*ms, true), newPath(2, 20*ms, true), newPath(3, 0, false)
	similar, lan, lan2 := newPath(4, 35*ms, true), newPath(5, 2*ms, true), newPath(6, ms, true)
	silent, silent2 := newPath(7, 20*ms, true), newPath(8, 19*ms, true)
	silent.question(now)
	silent2.question(now)
	old := newPath(9, 5*ms, true) // From a time when all paths were faster.
	for name, tc := range map[string]struct {
		current *path
		paths   []*path
		want    *path
	}{
		"nothing works":                            {nil, []*path{candidate}, nil},
		"the first":                                {nil, []*path{candidate, slow}, slow},
		"the fastest at the start":                 {nil, []*path{slow, fast, similar}, fast},
		"a much faster one":                        {slow, []*path{slow, fast}, fast},
		"one that is hardly faster":                {slow, []*path{slow, similar}, slow},
		"twice as fast, but only by a millisecond": {lan, []*path{lan, lan2}, lan},
		"the current one has died":                 {fast, []*path{slow, candidate}, slow},
		"all have died":                            {fast, nil, nil},
		"the current one is in doubt":              {silent, []*path{silent, slow, silent2}, slow},
		"all are in doubt":                         {silent, []*path{silent, silent2, candidate}, silent},
		"a faster one is in doubt":                 {slow, []*path{slow, silent}, slow},
		"one that hasn't been compared":            {slow, []*path{slow, old}, slow},
	} {
		t.Run(name, func(t *testing.T) {
			paths := make(map[netip.AddrPort]*path)
			for _, p := range tc.paths {
				paths[p.address] = p
				if tc.current != nil && p != old {
					p.lead = tc.current.latency - p.latency
				}
			}
			if got := choose(tc.current, paths, now); got != tc.want {
				t.Errorf("choose() = %+v, want %+v", got, tc.want)
			}
		})
	}
}
