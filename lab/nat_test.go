//go:build lab

package lab

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"meshvpn/lab/netlab"
)

// natBehaviours is what each kind of access should do, in the terms of RFC 4787. Blocked
// UDP has no behaviour to describe.
var natBehaviours = map[netlab.Access]struct{ mapping, filtering netlab.Behaviour }{
	netlab.Public:            {netlab.EndpointIndependent, netlab.EndpointIndependent},
	netlab.FullCone:          {netlab.EndpointIndependent, netlab.EndpointIndependent},
	netlab.AddressRestricted: {netlab.EndpointIndependent, netlab.AddressDependent},
	netlab.PortRestricted:    {netlab.EndpointIndependent, netlab.AddressAndPortDependent},
	netlab.CarrierGrade:      {netlab.EndpointIndependent, netlab.AddressAndPortDependent},
	netlab.Symmetric:         {netlab.AddressAndPortDependent, netlab.AddressAndPortDependent},
}

// socket is a UDP socket inside the lab.
type socket struct {
	*net.UDPConn
	addr netip.AddrPort
}

func listen(t *testing.T, host *netlab.Host, addr netip.AddrPort) socket {
	t.Helper()
	conn := host.ListenUDP(t, addr)
	return socket{conn, conn.LocalAddr().(*net.UDPAddr).AddrPort()}
}

// anyPort opens a socket on a port that the kernel picks.
func anyPort(t *testing.T, host *netlab.Host) socket {
	t.Helper()
	return listen(t, host, netip.AddrPortFrom(host.IP, 0))
}

func (s socket) send(t *testing.T, to netip.AddrPort, message string) {
	t.Helper()
	if _, err := s.WriteToUDPAddrPort([]byte(message), to); err != nil {
		t.Fatalf("sending from %s to %s: %v", s.addr, to, err)
	}
}

// receive returns the next message and its sender, or false if none arrives in time.
func (s socket) receive(t *testing.T, timeout time.Duration) (message string, from netip.AddrPort, ok bool) {
	t.Helper()
	if err := s.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 1500)
	n, from, err := s.ReadFromUDPAddrPort(buffer)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return "", netip.AddrPort{}, false
	}
	if err != nil {
		t.Fatalf("receiving on %s: %v", s.addr, err)
	}
	return string(buffer[:n]), from, true
}

// seenBy sends a packet to a public socket and returns the address it arrives from.
func (s socket) seenBy(t *testing.T, public socket) netip.AddrPort {
	t.Helper()
	message := "from " + s.addr.String()
	s.send(t, public.addr, message)
	got, from, ok := public.receive(t, 5*time.Second)
	if !ok || got != message {
		t.Fatalf("%s got %q from %s, want %q", public.addr, got, from, message)
	}
	return from
}

// remote is a public host with two addresses and two ports on each.
type remote struct {
	contacted, otherPort, otherAddress, otherBoth socket
}

func newRemote(t *testing.T, internet *netlab.Network) remote {
	t.Helper()
	host := internet.Host(t)
	first, second := host.IP, host.AddIP(t)
	return remote{
		contacted:    listen(t, host, netip.AddrPortFrom(first, 1000)),
		otherPort:    listen(t, host, netip.AddrPortFrom(first, 2000)),
		otherAddress: listen(t, host, netip.AddrPortFrom(second, 1000)),
		otherBoth:    listen(t, host, netip.AddrPortFrom(second, 2000)),
	}
}

// TestNATBehaviour compares each kind of access with its definition, using nothing but
// plain packets. Every other test that involves a NAT relies on this.
func TestNATBehaviour(t *testing.T) {
	t.Parallel()
	for access, want := range natBehaviours {
		t.Run(string(access), func(t *testing.T) {
			t.Parallel()
			internet := netlab.NewInternet(t)
			remote := newRemote(t, internet)
			host := internet.Join(t, access)

			t.Run("mapping", func(t *testing.T) {
				inside := anyPort(t, host)
				first := inside.seenBy(t, remote.contacted)
				if hidden := first.Addr() != host.IP; hidden != (access != netlab.Public) {
					t.Errorf("%s is seen as %s", inside.addr, first)
				}
				samePort := inside.seenBy(t, remote.otherPort) == first
				sameAddress := inside.seenBy(t, remote.otherAddress) == first
				if got := behaviour(samePort, sameAddress); got != want.mapping {
					t.Errorf("mapping behaviour is %s, want %s", got, want.mapping)
				}
			})

			t.Run("filtering", func(t *testing.T) {
				inside := anyPort(t, host)
				external := inside.seenBy(t, remote.contacted)
				remote.otherBoth.send(t, external, "other address")
				remote.otherPort.send(t, external, "other port")
				// Packets stay in order, so whatever is missing once this one arrives has
				// been dropped.
				remote.contacted.send(t, external, "last")
				var got []string
				for !slices.Contains(got, "last") {
					message, _, ok := inside.receive(t, 5*time.Second)
					if !ok {
						t.Fatalf("no answer from the contacted endpoint, only %q", got)
					}
					got = append(got, message)
				}
				if got := behaviour(slices.Contains(got, "other port"), slices.Contains(got, "other address")); got != want.filtering {
					t.Errorf("filtering behaviour is %s, want %s", got, want.filtering)
				}

				// Hole punching depends on this: a packet that arrived too early must not
				// have changed how the NAT treats the answer.
				unchanged := inside.seenBy(t, remote.otherBoth) == external
				if want := want.mapping == netlab.EndpointIndependent; unchanged != want {
					t.Errorf("answering an unsolicited packet uses the same external port: %t, want %t", unchanged, want)
				}
			})
		})
	}
}

// behaviour names what a NAT does, given whether it treats another port of the same
// address, and another address, like the endpoint contacted first.
func behaviour(samePort, sameAddress bool) netlab.Behaviour {
	switch {
	case samePort && sameAddress:
		return netlab.EndpointIndependent
	case samePort:
		return netlab.AddressDependent
	default:
		return netlab.AddressAndPortDependent
	}
}

func TestUDPBlocked(t *testing.T) {
	t.Parallel()
	internet := netlab.NewInternet(t)
	server := internet.Host(t)
	host := internet.Join(t, netlab.UDPBlocked)
	for _, port := range []uint16{80, 443} {
		listener := server.ListenTCP(t, netip.AddrPortFrom(server.IP, port))
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				conn.Close()
			}
		}()
	}
	connect := func(port int) error {
		_, err := host.Try("timeout", "1", "bash", "-c", "exec 3<>/dev/tcp/"+server.IP.String()+"/"+strconv.Itoa(port))
		return err
	}

	// DNS and HTTP/3, the two uses of UDP most likely to be let through.
	for _, port := range []uint16{53, 443} {
		outside := listen(t, server, netip.AddrPortFrom(server.IP, port))
		anyPort(t, host).send(t, outside.addr, "hello")
		if message, _, ok := outside.receive(t, 200*time.Millisecond); ok {
			t.Errorf("UDP port %d received %q", port, message)
		}
	}
	if err := connect(443); err != nil {
		t.Errorf("TCP port 443 should be open: %v", err)
	}
	if err := connect(80); err == nil {
		t.Error("TCP port 80 should be blocked")
	}
}

// TestNATKeepsHostsApart gives two hosts the same internal port. A NAT that relies on
// keeping port numbers would map both to one external port.
func TestNATKeepsHostsApart(t *testing.T) {
	t.Parallel()
	internet := netlab.NewInternet(t)
	remote := newRemote(t, internet)
	router := internet.Router(t, netlab.NAT{})
	var inside [2]socket
	var external [2]netip.AddrPort
	for i, public := range []socket{remote.contacted, remote.otherAddress} {
		host := router.LAN.Host(t)
		inside[i] = listen(t, host, netip.AddrPortFrom(host.IP, 5000))
		external[i] = inside[i].seenBy(t, public)
	}
	if external[0] == external[1] {
		t.Fatalf("both hosts are seen as %s", external[0])
	}
	for i := range inside {
		want := "for host " + strconv.Itoa(i)
		remote.otherBoth.send(t, external[i], want)
		if got, _, _ := inside[i].receive(t, 5*time.Second); got != want {
			t.Errorf("host %d received %q, want %q", i, got, want)
		}
	}
}

// TestMappingTimeout shows that a mapping lasts as long as packets leave through it, and
// that a new one takes its place afterwards.
func TestMappingTimeout(t *testing.T) {
	t.Parallel()
	const timeout = 2 * time.Second
	internet := netlab.NewInternet(t)
	remote := newRemote(t, internet)
	inside := anyPort(t, internet.Router(t, netlab.NAT{Timeout: timeout}).LAN.Host(t))
	external := inside.seenBy(t, remote.contacted)

	// Only answers to a flow that began outside keep the mapping alive here, which is the
	// harder case for the router to recognise.
	remote.otherBoth.send(t, external, "hello")
	if _, _, ok := inside.receive(t, 5*time.Second); !ok {
		t.Fatal("the new mapping doesn't work")
	}
	for start := time.Now(); time.Since(start) < 2*timeout; time.Sleep(timeout / 4) {
		if got := inside.seenBy(t, remote.otherBoth); got != external {
			t.Fatalf("the mapping changed from %s to %s while in use", external, got)
		}
	}
	remote.otherPort.send(t, external, "in time")
	if _, _, ok := inside.receive(t, 5*time.Second); !ok {
		t.Error("the mapping stopped accepting packets while in use")
	}
	if got := inside.seenBy(t, remote.otherAddress); got != external {
		t.Errorf("a new flow is seen as %s while the mapping to %s is in use", got, external)
	}

	time.Sleep(timeout + time.Second)
	remote.otherPort.send(t, external, "too late")
	if message, _, ok := inside.receive(t, 200*time.Millisecond); ok {
		t.Errorf("received %q through an expired mapping", message)
	}
	if got := inside.seenBy(t, remote.contacted); got == external {
		t.Errorf("still seen as %s after the mapping expired", got)
	}
}

// TestSameNetwork shows that hosts behind one router reach each other without it.
func TestSameNetwork(t *testing.T) {
	t.Parallel()
	router := netlab.NewInternet(t).Router(t, netlab.NAT{Filtering: netlab.AddressAndPortDependent})
	a, b := anyPort(t, router.LAN.Host(t)), anyPort(t, router.LAN.Host(t))
	if from := a.seenBy(t, b); from != a.addr {
		t.Errorf("%s is seen as %s on its own network", a.addr, from)
	}
}

func TestImpair(t *testing.T) {
	t.Parallel()
	internet := netlab.NewInternet(t)
	host := internet.Join(t, netlab.PortRestricted)
	inside, outside := anyPort(t, host), anyPort(t, internet.Host(t))
	roundTrip := func() (time.Duration, bool) {
		start := time.Now()
		inside.send(t, outside.addr, "ping")
		if _, from, ok := outside.receive(t, time.Second); ok {
			outside.send(t, from, "pong")
		}
		_, _, ok := inside.receive(t, time.Second)
		return time.Since(start), ok
	}

	host.Impair(t, "delay", "50ms", "5ms")
	if took, ok := roundTrip(); !ok || took < 90*time.Millisecond {
		t.Errorf("round trip took %s with 50ms ± 5ms of delay each way (answered: %t)", took, ok)
	}
	host.Impair(t, "loss", "100%")
	if _, ok := roundTrip(); ok {
		t.Error("got an answer although every packet is lost")
	}
}
