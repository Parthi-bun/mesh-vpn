//go:build lab

package lab

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/lab/netlab"
)

// behaviour describes a NAT in the terms of RFC 4787.
type behaviour struct{ mapping, filtering netlab.Behaviour }

// natBehaviours is what each kind of access should do. Blocked UDP has no behaviour to
// describe.
var natBehaviours = map[netlab.Access]behaviour{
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

func (s socket) introduction() string { return "from " + s.addr.String() }

// seenBy sends a packet to a public socket and returns the address it arrives from.
func (s socket) seenBy(t *testing.T, public socket) netip.AddrPort {
	t.Helper()
	message := s.introduction()
	s.send(t, public.addr, message)
	got, from, ok := public.receive(t, 5*time.Second)
	if !ok || got != message {
		t.Fatalf("%s got %q from %s, want %q", public.addr, got, from, message)
	}
	return from
}

// retry is like seenBy for packets that the router may drop. If any other message that ends in the
// same way has arrived before, it must have come from the same address.
func (s socket) retry(t *testing.T, public socket) netip.AddrPort {
	t.Helper()
	message := s.introduction()
	var earlier []netip.AddrPort
	for range 20 {
		s.send(t, public.addr, message)
		for {
			got, from, ok := public.receive(t, 150*time.Millisecond)
			if !ok {
				break
			}
			if got == message {
				for _, other := range earlier {
					if other != from {
						t.Fatalf("%s is seen as both %s and %s", s.addr, other, from)
					}
				}
				return from
			}
			if strings.HasSuffix(got, message) {
				earlier = append(earlier, from)
			}
		}
	}
	t.Fatalf("%s never reached %s", s.addr, public.addr)
	return netip.AddrPort{}
}

// remote is a public host with two addresses and two ports on each. The names of the other
// three sockets say how they differ from the one that is contacted first.
type remote struct {
	contacted, otherPort, otherAddress, otherBoth socket
}

func (r remote) others() map[string]socket {
	return map[string]socket{"other port": r.otherPort, "other address": r.otherAddress, "other both": r.otherBoth}
}

// alike lists the sockets that a NAT treats like the one contacted first.
var alike = map[netlab.Behaviour][]string{
	netlab.EndpointIndependent:     {"other address", "other both", "other port"},
	netlab.AddressDependent:        {"other port"},
	netlab.AddressAndPortDependent: {},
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
			testBehaviour(t, host, remote, want)
			if hidden := anyPort(t, host).seenBy(t, remote.contacted).Addr() != host.IP; hidden != (access != netlab.Public) {
				t.Errorf("the address is hidden: %t", hidden)
			}
		})
	}
}

// TestCarrierGradeLayers checks each router of a carrier-grade NAT on its own. From the
// outside, one that lets too much through is hidden by the other.
func TestCarrierGradeLayers(t *testing.T) {
	t.Parallel()
	internet := netlab.NewInternet(t)
	provider := internet.Carrier(t).LAN
	for name, test := range map[string]struct {
		host   *netlab.Host
		remote remote
	}{
		"provider":    {provider.Host(t), newRemote(t, internet)},
		"home router": {provider.Join(t, netlab.PortRestricted), newRemote(t, provider)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testBehaviour(t, test.host, test.remote, natBehaviours[netlab.PortRestricted])
		})
	}
}

func testBehaviour(t *testing.T, host *netlab.Host, remote remote, want behaviour) {
	t.Helper()
	// Both sockets stay open to the end. Otherwise the second could get the port of the
	// first, and with it what the NAT remembers about it.
	mapped, filtered := anyPort(t, host), anyPort(t, host)
	t.Run("mapping", func(t *testing.T) { testMapping(t, mapped, remote, want.mapping) })
	t.Run("filtering", func(t *testing.T) { testFiltering(t, filtered, remote, want) })
}

func testMapping(t *testing.T, inside socket, remote remote, want netlab.Behaviour) {
	first := inside.seenBy(t, remote.contacted)
	same := []string{}
	external := map[netip.AddrPort]bool{first: true}
	for name, other := range remote.others() {
		seen := inside.seenBy(t, other)
		external[seen] = true
		if seen == first {
			same = append(same, name)
		}
	}
	slices.Sort(same)
	if want := alike[want]; !slices.Equal(same, want) {
		t.Errorf("the external port is the same for %q, want %q", same, want)
	}
	if want == netlab.AddressAndPortDependent && len(external) != 4 {
		t.Errorf("four destinations see only %d different ports", len(external))
	}
	if again := inside.seenBy(t, remote.contacted); again != first {
		t.Errorf("the port for one destination changed from %s to %s", first, again)
	}
}

func testFiltering(t *testing.T, inside socket, remote remote, want behaviour) {
	external := inside.seenBy(t, remote.contacted)
	for name, other := range remote.others() {
		other.send(t, external, name)
	}
	// Once this one arrives, whatever is still missing has been dropped, or is at most a
	// moment behind.
	remote.contacted.send(t, external, "last")
	got := []string{}
	answered, timeout := false, 5*time.Second
	for {
		message, _, ok := inside.receive(t, timeout)
		if !ok {
			break
		}
		if message == "last" {
			answered, timeout = true, 100*time.Millisecond
			continue
		}
		got = append(got, message)
	}
	if !answered {
		t.Fatalf("no answer from the contacted endpoint, only %q", got)
	}
	slices.Sort(got)
	if want := alike[want.filtering]; !slices.Equal(got, want) {
		t.Errorf("packets arrive from %q, want %q", got, want)
	}

	// Sending to one port of the second address opens the filter for its other port, unless
	// the NAT compares ports. That is how a peer behind a symmetric NAT gets through.
	inside.seenBy(t, remote.otherAddress)
	remote.otherBoth.send(t, external, "opened")
	_, _, opened := inside.receive(t, 200*time.Millisecond)
	if want := want.filtering != netlab.AddressAndPortDependent; opened != want {
		t.Errorf("sending to an address opens the filter for its other port: %t, want %t", opened, want)
	}

	// Hole punching depends on this: a packet that arrived too early must not have changed
	// how the NAT treats the answer.
	for name, other := range remote.others() {
		unchanged := inside.seenBy(t, other) == external
		if want := want.mapping == netlab.EndpointIndependent; unchanged != want {
			t.Errorf("answering %q uses the same external port: %t, want %t", name, unchanged, want)
		}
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

// TestExternalPortsAreUnique crowds many flows into few ports. For an internal port from
// 600 to 1023, the kernel picks an external one in the same range, so it is all but certain
// to pick some that are in use.
func TestExternalPortsAreUnique(t *testing.T) {
	t.Parallel()
	t.Run("two hosts", func(t *testing.T) {
		t.Parallel()
		internet := netlab.NewInternet(t)
		remote := newRemote(t, internet)
		router := internet.Router(t, netlab.NAT{})
		owner := map[netip.AddrPort]netip.AddrPort{}
		for _, public := range []socket{remote.contacted, remote.otherAddress} {
			host := router.LAN.Host(t)
			for port := range uint16(75) {
				inside := listen(t, host, netip.AddrPortFrom(host.IP, 600+port))
				external := inside.retry(t, public)
				if other, taken := owner[external]; taken {
					t.Fatalf("%s and %s share %s", inside.addr, other, external)
				}
				owner[external] = inside.addr
			}
		}
	})
	t.Run("symmetric", func(t *testing.T) {
		t.Parallel()
		internet := netlab.NewInternet(t)
		public := internet.Host(t)
		host := internet.Join(t, netlab.Symmetric)
		inside := listen(t, host, netip.AddrPortFrom(host.IP, 600))
		destination := map[netip.AddrPort]netip.AddrPort{}
		for range 100 {
			outside := anyPort(t, public)
			external := inside.retry(t, outside)
			if other, taken := destination[external]; taken {
				t.Fatalf("%s and %s both see %s", outside.addr, other, external)
			}
			destination[external] = outside.addr
		}
	})
}

// TestFirstPacketsAtOnce sends to four destinations from one new socket at the same
// moment. Some of the packets may be lost, but all that arrive must agree on the port.
func TestFirstPacketsAtOnce(t *testing.T) {
	t.Parallel()
	internet := netlab.NewInternet(t)
	remote := newRemote(t, internet)
	host := internet.Router(t, netlab.NAT{}).LAN.Host(t)
	destinations := []socket{remote.contacted, remote.otherPort, remote.otherAddress, remote.otherBoth}
	for range 200 {
		inside := anyPort(t, host)
		start := make(chan struct{})
		var group sync.WaitGroup
		for _, public := range destinations {
			// Go sends one packet at a time from each connection, so every goroutine needs
			// its own connection to the same socket.
			file, err := inside.File()
			if err != nil {
				t.Fatal(err)
			}
			conn, err := net.FilePacketConn(file)
			file.Close()
			if err != nil {
				t.Fatal(err)
			}
			group.Go(func() {
				defer conn.Close()
				<-start
				if _, err := conn.WriteTo([]byte("first "+inside.introduction()), net.UDPAddrFromAddrPort(public.addr)); err != nil {
					t.Error(err)
				}
			})
		}
		close(start)
		group.Wait()
		external := inside.retry(t, remote.contacted)
		for _, public := range destinations {
			if seen := inside.retry(t, public); seen != external {
				t.Fatalf("%s is seen as both %s and %s", inside.addr, external, seen)
			}
		}
	}
}

// TestCrossingPackets has both sides send at the same moment, as hole punching does. The
// packets meet in the router. Either may be lost, but one that arrives must show its real
// sender, and so must all that follow.
func TestCrossingPackets(t *testing.T) {
	t.Parallel()
	for _, access := range []netlab.Access{netlab.FullCone, netlab.AddressRestricted} {
		t.Run(string(access), func(t *testing.T) {
			t.Parallel()
			internet := netlab.NewInternet(t)
			remote := newRemote(t, internet)
			host := internet.Join(t, access)
			outside := remote.otherPort
			for round := range 2000 {
				inside := anyPort(t, host)
				external := inside.retry(t, remote.contacted)

				// They have to meet within microseconds, and one may have the longer way. So
				// try different head starts, and don't sleep, which isn't precise enough.
				start := time.Now().Add(100 * time.Microsecond)
				headStart := time.Duration(round%61-30) * time.Microsecond
				var group sync.WaitGroup
				group.Go(func() {
					for time.Now().Before(start) {
					}
					inside.WriteToUDPAddrPort([]byte("out "+inside.introduction()), outside.addr)
				})
				group.Go(func() {
					for time.Now().Before(start.Add(headStart)) {
					}
					outside.WriteToUDPAddrPort([]byte("in"), external)
				})
				group.Wait()

				if seen := inside.retry(t, outside); seen != external {
					t.Fatalf("%s is seen as both %s and %s", inside.addr, external, seen)
				}
				outside.send(t, external, "last")
				for message := ""; message != "last"; {
					var from netip.AddrPort
					var ok bool
					if message, from, ok = inside.receive(t, 5*time.Second); !ok {
						t.Fatalf("%s can't reach %s", outside.addr, external)
					}
					if from != outside.addr {
						t.Fatalf("%q from %s seems to come from %s", message, outside.addr, from)
					}
				}
				inside.Close()
			}
		})
	}
}

// TestMappingTimeout shows that packets in either direction keep a mapping alive, and that
// a new one takes its place after a time without any.
func TestMappingTimeout(t *testing.T) {
	t.Parallel()
	const timeout = 2 * time.Second
	for name, use := range map[string]func(t *testing.T, inside, outside socket, external netip.AddrPort){
		"outgoing": func(t *testing.T, inside, outside socket, external netip.AddrPort) {
			if got := inside.seenBy(t, outside); got != external {
				t.Fatalf("the mapping changed from %s to %s while in use", external, got)
			}
		},
		"incoming": func(t *testing.T, inside, outside socket, external netip.AddrPort) {
			outside.send(t, external, "still here")
			if _, _, ok := inside.receive(t, 5*time.Second); !ok {
				t.Fatal("the mapping expired while in use")
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			internet := netlab.NewInternet(t)
			remote := newRemote(t, internet)
			inside := anyPort(t, internet.Router(t, netlab.NAT{Timeout: timeout}).LAN.Host(t))
			external := inside.seenBy(t, remote.contacted)

			// Only a flow that began outside keeps the mapping alive here, which is the
			// harder case for the router to recognise.
			remote.otherBoth.send(t, external, "hello")
			if _, _, ok := inside.receive(t, 5*time.Second); !ok {
				t.Fatal("the new mapping doesn't work")
			}
			for start := time.Now(); time.Since(start) < 2*timeout; time.Sleep(timeout / 4) {
				use(t, inside, remote.otherBoth, external)
			}
			remote.otherPort.send(t, external, "in time")
			if _, _, ok := inside.receive(t, 5*time.Second); !ok {
				t.Error("the mapping stopped accepting packets while in use")
			}
			if got := inside.seenBy(t, remote.otherAddress); got != external {
				t.Errorf("a new flow is seen as %s while the mapping to %s is in use", got, external)
			}

			time.Sleep(timeout + time.Second)
			// Neither the maps nor the kernel's records of these flows may let them through.
			remote.otherBoth.send(t, external, "too late")
			remote.otherPort.send(t, external, "too late")
			if message, _, ok := inside.receive(t, 200*time.Millisecond); ok {
				t.Errorf("received %q through an expired mapping", message)
			}
			if got := inside.seenBy(t, remote.contacted); got == external {
				t.Errorf("still seen as %s after the mapping expired", got)
			}
		})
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
