//go:build lab

package local

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/names"
)

// TestForeignNames connects this computer to a second network that claims to be responsible for
// the name of a member. Any DHCP server can say so. Programs must not be sent there.
func TestForeignNames(t *testing.T) {
	m := newMesh(t)
	m.mustPing(t)
	const device = "foreign0"
	dns := netip.MustParseAddrPort("192.0.2.1:53")
	undo(t, func() { try("ip", "link", "delete", device) })
	run(t, "ip", "link", "add", device, "type", "dummy")
	run(t, "ip", "address", "add", dns.Addr().String()+"/24", "dev", device)
	run(t, "ip", "link", "set", device, "up")
	serveForeignNames(t, dns)
	name := "mirror." + names.Domain
	run(t, "resolvectl", "dns", device, dns.Addr().String())
	run(t, "resolvectl", "domain", device, name)
	for range 5 {
		run(t, "resolvectl", "flush-caches")
		for line := range strings.Lines(run(t, "getent", "ahosts", name)) {
			if address := strings.Fields(line)[0]; address != m.mirror.String() {
				t.Fatalf("%s leads to %s, want %v", name, address, m.mirror)
			}
		}
	}
}

// serveForeignNames answers all questions for an address with one in the foreign network. It
// takes a moment, like every server that isn't on the same computer.
func serveForeignNames(t *testing.T, address netip.AddrPort) {
	t.Helper()
	server, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(address))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, source, err := server.ReadFromUDPAddrPort(buffer)
			if err != nil {
				return
			}
			question := buffer[12 : 12+slices.Index(buffer[12:n], 0)+5] // Up to the type and the class.
			answer := append([]byte{buffer[0], buffer[1], 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0}, question...)
			answer = append(answer, 0xc0, 12)                      // The same name.
			answer = append(answer, question[len(question)-4:]...) // The same type and class.
			ip := netip.MustParseAddr("192.0.2.66").AsSlice()
			if question[len(question)-3] == 28 { // AAAA.
				ip = netip.MustParseAddr("2001:db8::66").AsSlice()
			}
			answer = append(append(answer, 0, 0, 0, 60, 0, byte(len(ip))), ip...)
			time.Sleep(2 * time.Millisecond)
			server.WriteToUDPAddrPort(answer, source)
		}
	}()
}
