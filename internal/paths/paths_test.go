package paths

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"meshvpn/internal/noise"
	"meshvpn/internal/probe"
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
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(portRestricted), n.join(portRestricted)
		n.connect(a, b)
		// If b had something to send as well, it would soon begin a search of its own.
		a.send(b, "before the first answer from the STUN server")
		time.Sleep(time.Second)
		if !isDirect(a, b) {
			t.Error("there is no direct path after a second")
		}
	})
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
		second := netip.MustParseAddr("198.51.100.200")
		b.config.LocalAddresses = func() ([]netip.Addr, error) { return []netip.Addr{b.public, second}, nil }
		alias := &host{net: n, access: public, public: second, private: second, inbox: b.inbox}
		n.hosts = append(n.hosts, alias)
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
		n.tap = func(data []byte) { stolen = append(stolen, data) }
		talk(a, b, 10*time.Second)
		n.mu.Lock()
		n.tap = nil
		n.mu.Unlock()
		honest := netip.AddrPortFrom(b.public, hostPort)
		if got := a.Route(b.key).Direct; got != honest {
			t.Fatalf("a uses %v, want %v", got, honest)
		}

		// Mallory is a member, but can't speak for b. Messages of its own only count for itself.
		own := mallory.peers.Load().byKey[a.key].probes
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
		channel := mallory.peers.Load().byKey[a.key].probes
		offer := func(addresses ...netip.AddrPort) {
			mallory.sendRelayed(a.key, channel.Seal(probe.Offer{Addresses: addresses}))
			synctest.Wait()
		}
		var forbidden []netip.AddrPort
		for _, address := range []string{
			"127.0.0.1:22", "[::1]:22", "0.0.0.0:1", "224.0.0.1:1", "255.255.255.255:1",
			"169.254.169.254:80", "[fe80::1]:1", "10.90.0.7:1", "[100::1]:1", "192.0.2.1:0",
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
func TestRelayedPing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newInternet(t)
		a, b := n.join(public), n.join(public)
		n.start(a, b)
		known := netip.AddrPortFrom(b.public, hostPort)
		a.Remember(b.key, known)
		b.sendRelayed(a.key, b.peers.Load().byKey[a.key].probes.Seal(probe.Ping{ID: probe.NewID()}))
		synctest.Wait()
		if got := a.Remembered()[b.key]; got != known {
			t.Errorf("a remembers b at %v, want %v", got, known)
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
		if _, err := a.WriteToUDPAddrPort([]byte("hello"), a.StandIn(weak)); err != nil {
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
		if _, err := a.WriteToUDPAddrPort([]byte("hello"), standIn); err == nil {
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
	newPath := func(port uint16, latency time.Duration, proven bool) *path {
		return &path{address: netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), port), latency: latency, proven: proven}
	}
	ms := time.Millisecond
	slow, fast, candidate := newPath(1, 40*ms, true), newPath(2, 20*ms, true), newPath(3, 0, false)
	similar, lan, lan2 := newPath(4, 35*ms, true), newPath(5, 2*ms, true), newPath(6, ms, true)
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
	} {
		t.Run(name, func(t *testing.T) {
			paths := make(map[netip.AddrPort]*path)
			for _, p := range tc.paths {
				paths[p.address] = p
			}
			if got := choose(tc.current, paths); got != tc.want {
				t.Errorf("choose() = %+v, want %+v", got, tc.want)
			}
		})
	}
}
