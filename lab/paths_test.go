//go:build lab

package lab

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/measure"
	"github.com/Parthi-bun/mesh-vpn/lab/netlab"
)

// These tests are about situations that the matrix of NATs doesn't cover.

// TestMembersAtHome has two members behind the same router. Its NAT is the hardest kind, but
// they don't need it to reach each other.
func TestMembersAtHome(t *testing.T) {
	h := newHeadquarters(t)
	h.setPolicy(t, allowPing)
	home := h.internet.Router(t, netlab.NAT{
		Mapping:   netlab.AddressAndPortDependent,
		Filtering: netlab.AddressAndPortDependent,
	}).LAN
	laptop, web := h.joinFrom(t, home.Host(t), "laptop"), h.joinFrom(t, home.Host(t), "web")
	laptop.mustPing(t, web)
	laptop.mustConnectDirectly(t, web, 5*time.Second)
	if got := laptop.peer(t, web).Direct.Addr(); got != web.IP {
		t.Errorf("the path leads to %v, want the address %v in the same network", got, web.IP)
	}
}

// TestSameCarrier has two members behind home routers of their own, but with the same
// provider. Whether they can connect directly is up to the provider's NAT.
func TestSameCarrier(t *testing.T) {
	for _, hairpin := range []bool{true, false} {
		t.Run(fmt.Sprintf("hairpin=%t", hairpin), func(t *testing.T) {
			t.Parallel()
			h := newHeadquarters(t)
			h.setPolicy(t, allowPing)
			nat := netlab.CarrierNAT
			nat.Hairpin = hairpin
			provider := h.internet.Router(t, nat).LAN
			laptop := h.joinFrom(t, provider.Join(t, netlab.PortRestricted), "laptop")
			web := h.joinFrom(t, provider.Join(t, netlab.PortRestricted), "web")
			laptop.mustPing(t, web)
			if hairpin {
				laptop.mustConnectDirectly(t, web, 5*time.Second)
				return
			}
			time.Sleep(7 * time.Second) // More than a search takes.
			laptop.mustPing(t, web)
			if path := laptop.peer(t, web).Direct; path.IsValid() {
				t.Errorf("there is a direct path to %v, but the NAT doesn't allow any", path)
			}
		})
	}
}

// conversation is a TCP connection through the mesh that is in constant use, like somebody
// typing into an SSH session.
type conversation struct {
	stop   chan struct{}
	result chan error

	mu      sync.Mutex
	answers int
	longest time.Duration // Between a question and its answer, since the last call of pause.
}

func (h *headquarters) startConversation(t *testing.T, a, b *member) *conversation {
	t.Helper()
	h.setPolicy(t, allowPing+`, {"from": ["*"], "to": ["*"], "allow": ["tcp:22"]}`)
	a.mustPing(t, b)
	c := &conversation{stop: make(chan struct{}), result: make(chan error, 1)}
	connection := a.dialEcho(t, b, 22)
	go func() {
		for {
			select {
			case <-c.stop:
				c.result <- nil
				return
			case <-time.After(20 * time.Millisecond):
			}
			start := time.Now()
			if err := echo(connection, 30*time.Second); err != nil {
				c.result <- err
				return
			}
			c.answered(time.Since(start))
		}
	}()
	return c
}

func (c *conversation) answered(after time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.answers++
	c.longest = max(c.longest, after)
}

func (c *conversation) answerCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.answers
}

// pause returns how long the longest pause was since the last call. If there is one right now, it
// waits until that is over.
func (c *conversation) pause(t *testing.T) time.Duration {
	t.Helper()
	before := c.answerCount()
	netlab.Eventually(t, 30*time.Second, func() error {
		if c.answerCount() < before+2 { // The second question came after this call.
			return fmt.Errorf("the conversation is stuck after %d answers", before)
		}
		return nil
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	longest := c.longest
	c.longest = 0
	return longest
}

// end requires that the connection has survived, without a pause longer than the limit.
func (c *conversation) end(t *testing.T, limit time.Duration) {
	t.Helper()
	time.Sleep(time.Second)
	close(c.stop)
	if err := <-c.result; err != nil {
		t.Fatalf("the connection broke: %v", err)
	}
	t.Logf("the longest pause was %v", c.longest.Round(time.Millisecond))
	if c.longest > limit {
		t.Errorf("a pause of %v, want at most %v", c.longest, limit)
	}
}

// When one side of a conversation moves to another network, nine out of ten pauses have to be shorter
// than usualMovePause. TCP repeats a lost packet after about 0.3 seconds, and again after 0.8. So this
// means that the first repetition gets through.
const (
	usualMovePause = 700 * time.Millisecond
	maxMovePause   = 3 * time.Second
)

// TestMove takes a laptop from its network at home to another one and back during a conversation,
// as when somebody leaves the house and goes on with a phone's hotspot. The connection to the
// relay is gone each time, and so is the direct path.
func TestMove(t *testing.T) {
	destinations := []struct {
		access netlab.Access
		direct bool // Whether a direct path to a member behind an ordinary router exists there.
	}{
		{netlab.Public, true}, {netlab.PortRestricted, true}, {netlab.Symmetric, false}, {netlab.UDPBlocked, false},
	}
	pauses := make([]struct{ there, back []time.Duration }, len(destinations))
	t.Run("to", func(t *testing.T) {
		for i, destination := range destinations {
			t.Run(string(destination.access), func(t *testing.T) {
				t.Parallel()
				h := newHeadquarters(t)
				home, away := h.internet.Behind(t, netlab.PortRestricted), h.internet.Behind(t, destination.access)
				laptop := h.joinFrom(t, home.Host(t), "laptop")
				web := h.joinFrom(t, h.internet.Join(t, netlab.PortRestricted), "web")
				for _, computer := range []*netlab.Host{h.Host, laptop.Host, web.Host} {
					computer.Impair(t, "delay", accessDelay.String())
				}
				c := h.startConversation(t, laptop, web)
				laptop.mustConnectDirectly(t, web, 5*time.Second)
				c.pause(t) // Whatever happened before doesn't count.
				for range *rounds {
					there := c.move(t, laptop, away, web, destination.direct)
					back := c.move(t, laptop, home, web, true)
					pauses[i].there = append(pauses[i].there, there)
					pauses[i].back = append(pauses[i].back, back)
				}
				c.end(t, maxMovePause)
			})
		}
	})

	var table strings.Builder
	table.WriteString("| From home to | Path | Pause: median | 95% | Longest | And back: median | 95% | Longest |\n|" + strings.Repeat("---|", 8) + "\n")
	for i, destination := range destinations {
		path := "relay"
		if destination.direct {
			path = "direct"
		}
		there, back := pauses[i].there, pauses[i].back
		all := slices.Concat(there, back)
		long := slices.DeleteFunc(slices.Clone(all), func(pause time.Duration) bool { return pause <= usualMovePause })
		if len(long)*10 > len(all) {
			t.Errorf("%s: %d of %d pauses are longer than %v: %v", destination.access, len(long), len(all), usualMovePause, long)
		}
		fmt.Fprintf(&table, "| %s | %s | %s | %s | %s | %s | %s | %s |\n", title(destination.access), path,
			measure.Percentile(there, 50), measure.Percentile(there, 95), measure.Percentile(there, 100),
			measure.Percentile(back, 50), measure.Percentile(back, 95), measure.Percentile(back, 100))
	}
	t.Logf("\n%s", &table)
	if *report != "" {
		appendTo(t, *report, fmt.Sprintf("## How long does a TCP connection stand still when a laptop moves?\n\n%d moves of each kind:\n\n%s", *rounds, &table))
	}
}

// move takes a member to another network during a conversation with its peer, and returns how long
// the longest pause was. The peer has to notice where the member is now.
func (c *conversation) move(t *testing.T, m *member, network *netlab.Network, peer *member, direct bool) time.Duration {
	t.Helper()
	m.MoveTo(t, network)
	netlab.Eventually(t, 10*time.Second, func() error {
		there, back := m.peer(t, peer).Direct, peer.peer(t, m).Direct
		if there.IsValid() != direct || back.IsValid() != direct {
			return fmt.Errorf("%s is at %v, and %s at %v. Direct paths are expected: %t", peer.name, there, m.name, back, direct)
		}
		if direct && back.Addr() != m.ExternalIP() {
			return fmt.Errorf("%s still sends to %v, but %s is at %v now", peer.name, back, m.name, m.ExternalIP())
		}
		return nil
	})
	time.Sleep(time.Second) // A pause can also come after everything looks fine.
	pause := c.pause(t)
	if pause > maxMovePause {
		t.Errorf("until %s, the conversation paused for %v, want at most %v", time.Now().Format(time.TimeOnly), pause, maxMovePause)
	}
	return pause
}

// TestServerAsMember has the computer of the coordination server join the mesh as well. Its address
// is public, so there is a direct path to it from every network that lets UDP out.
func TestServerAsMember(t *testing.T) {
	t.Parallel()
	h := newHeadquarters(t)
	laptop, web := h.joinFrom(t, h.internet.Join(t, netlab.PortRestricted), "laptop"), h.joinFrom(t, h.Host, "web")
	c := h.startConversation(t, laptop, web)
	laptop.mustConnectDirectly(t, web, 5*time.Second)
	for _, access := range []netlab.Access{netlab.CarrierGrade, netlab.Symmetric, netlab.PortRestricted} {
		pause := c.move(t, laptop, h.internet.Behind(t, access), web, true)
		t.Logf("moving to a network with %s access took %v", access, pause.Round(time.Millisecond))
	}
	c.end(t, maxMovePause)
}

// TestLostDirectPath has a router block the direct path during a conversation, and allow it
// again later.
func TestLostDirectPath(t *testing.T) {
	t.Parallel()
	h := newHeadquarters(t)
	laptop := h.joinFrom(t, h.internet.Join(t, netlab.PortRestricted), "laptop")
	web := h.joinFrom(t, h.internet.Join(t, netlab.PortRestricted), "web")
	c := h.startConversation(t, laptop, web)
	laptop.mustConnectDirectly(t, web, 5*time.Second)

	unblock := laptop.Routers()[0].BlockUDP(t)
	netlab.Eventually(t, 10*time.Second, func() error {
		if laptop.peer(t, web).Direct.IsValid() || web.peer(t, laptop).Direct.IsValid() {
			return fmt.Errorf("still using the direct path")
		}
		return nil
	})
	time.Sleep(time.Second)
	unblock()
	laptop.mustConnectDirectly(t, web, 40*time.Second)
	c.end(t, 5*time.Second)
}

// TestRouterRestart has a home router restart during a conversation. The direct path is gone
// then, and so is the connection to the relay.
func TestRouterRestart(t *testing.T) {
	t.Parallel()
	h := newHeadquarters(t)
	laptop := h.joinFrom(t, h.internet.Join(t, netlab.PortRestricted), "laptop")
	web := h.joinFrom(t, h.internet.Join(t, netlab.PortRestricted), "web")
	c := h.startConversation(t, laptop, web)
	laptop.mustConnectDirectly(t, web, 5*time.Second)
	before := web.peer(t, laptop).Direct

	laptop.Routers()[0].Restart(t)
	netlab.Eventually(t, 30*time.Second, func() error {
		if now := web.peer(t, laptop).Direct; !now.IsValid() || now == before {
			return fmt.Errorf("web sends packets to %v, and the laptop was at %v before", now, before)
		}
		return nil
	})
	laptop.mustConnectDirectly(t, web, 10*time.Second)
	c.end(t, 10*time.Second)
}

// TestRelayRestart restarts the server during a conversation that depends on the relay.
func TestRelayRestart(t *testing.T) {
	t.Parallel()
	h := newHeadquarters(t)
	laptop := h.joinFrom(t, h.internet.Join(t, netlab.UDPBlocked), "laptop")
	web := h.joinFrom(t, h.internet.Join(t, netlab.Symmetric), "web")
	c := h.startConversation(t, laptop, web)
	time.Sleep(time.Second)
	h.server.Stop(t)
	h.startServer(t)
	for _, m := range []*member{laptop, web} {
		netlab.Eventually(t, 10*time.Second, func() error {
			if out := m.ctl(t, "status"); !strings.Contains(out, "Relay:      connected") {
				return fmt.Errorf("%s has no relay:\n%s", m.name, out)
			}
			return nil
		})
	}
	if path := laptop.peer(t, web).Direct; path.IsValid() {
		t.Errorf("there is a direct path to %v, but no UDP gets out", path)
	}
	c.end(t, 10*time.Second)
}

// TestUnreachableAddresses has a laptop look for servers with many private addresses, during a
// conversation with somebody else. Nobody in the laptop's own network has these addresses, but Linux
// keeps every ping for a few seconds until it is sure. That mustn't hold up anything else.
func TestUnreachableAddresses(t *testing.T) {
	t.Parallel()
	h := newHeadquarters(t)
	laptop := h.joinFrom(t, h.internet.Join(t, netlab.PortRestricted), "laptop")
	web := h.joinFrom(t, h.internet.Join(t, netlab.PortRestricted), "web")
	var servers []*member
	for i := range 3 {
		computer := h.internet.Host(t)
		for j := range 15 {
			computer.Run(t, "ip", "address", "add", fmt.Sprintf("192.168.1.%d/32", 100+20*i+j), "dev", "lo")
		}
		servers = append(servers, h.joinFrom(t, computer, fmt.Sprintf("server-%d", i)))
	}
	c := h.startConversation(t, laptop, web)
	laptop.mustConnectDirectly(t, web, 5*time.Second)
	c.pause(t)
	for _, server := range servers {
		laptop.mustPing(t, server)
	}
	time.Sleep(5 * time.Second)
	c.end(t, 200*time.Millisecond)
}
