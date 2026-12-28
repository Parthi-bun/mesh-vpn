//go:build lab

package lab

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"meshvpn/lab/netlab"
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
	// longest is the longest time between a question and its answer. Read it after end.
	longest time.Duration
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
			c.longest = max(c.longest, time.Since(start))
		}
	}()
	return c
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
