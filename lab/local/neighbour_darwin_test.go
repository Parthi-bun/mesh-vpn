//go:build lab

package local

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// lan is an Ethernet network with this Mac on it, and a neighbour that can send anything.
type lan struct {
	own, neighbour netip.Addr
	hardware       net.HardwareAddr // The Mac's.
	bpf            int              // Puts frames on the neighbour's side of the cable.
	listener       *net.UDPConn     // Receives what gets through.
}

// The two ends of the cable. macOS has a driver for such pairs, for its own tests.
const (
	ownEnd       = "feth7100"
	neighbourEnd = "feth7101"
)

var neighbourHardware = net.HardwareAddr{2, 0, 0, 0, 0, 2}

func newLAN(t *testing.T) *lan {
	t.Helper()
	l := &lan{own: netip.MustParseAddr("192.0.2.1"), neighbour: netip.MustParseAddr("192.0.2.2")}
	for _, end := range []string{ownEnd, neighbourEnd} {
		undo(t, func() { try("ifconfig", end, "destroy") })
		run(t, "ifconfig", end, "create")
	}
	run(t, "ifconfig", ownEnd, "peer", neighbourEnd)
	run(t, "ifconfig", ownEnd, "inet", l.own.String()+"/24", "up")
	run(t, "ifconfig", neighbourEnd, "up")
	end, err := net.InterfaceByName(ownEnd)
	if err != nil {
		t.Fatal(err)
	}
	l.hardware = end.HardwareAddr
	// The neighbour never answers when this Mac asks for its hardware address.
	run(t, "arp", "-s", l.neighbour.String(), neighbourHardware.String(), "ifscope", ownEnd)
	if l.bpf, err = openBPF(neighbourEnd); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(l.bpf) })
	if l.listener, err = net.ListenUDP("udp4", nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.listener.Close() })
	return l
}

// openBPF returns a descriptor that sends every frame written to it out of an interface, as it is.
func openBPF(interfaceName string) (int, error) {
	for i := range 256 {
		path := fmt.Sprintf("/dev/bpf%d", i)
		fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.EBUSY) {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("open %s: %w", path, err)
		}
		//lint:ignore SA1019 The package that replaces this one has no function for it.
		if err := syscall.SetBpfInterface(fd, interfaceName); err != nil {
			return 0, errors.Join(fmt.Errorf("attach %s to %s: %w", path, interfaceName, err), unix.Close(fd))
		}
		// Otherwise, macOS would replace a part of the header.
		//lint:ignore SA1019 The same.
		if err := syscall.SetBpfHeadercmpl(fd, 1); err != nil {
			return 0, errors.Join(fmt.Errorf("keep the headers of frames for %s: %w", interfaceName, err), unix.Close(fd))
		}
		return fd, nil
	}
	return 0, errors.New("all BPF devices are in use")
}

// arrives sends a UDP packet to this Mac with any addresses that the neighbour likes, and
// reports whether a program on the Mac receives it.
func (l *lan) arrives(t *testing.T, from, to netip.Addr) bool {
	t.Helper()
	const text = "hello"
	const headers = 20 + 8
	port := l.listener.LocalAddr().(*net.UDPAddr).AddrPort().Port()

	packet := make([]byte, headers, headers+len(text))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:], headers+uint16(len(text)))
	packet[8], packet[9] = 64, unix.IPPROTO_UDP
	copy(packet[12:], from.AsSlice())
	copy(packet[16:], to.AsSlice())
	binary.BigEndian.PutUint16(packet[10:], checksum(packet[:20]))
	binary.BigEndian.PutUint16(packet[20:], 9000)
	binary.BigEndian.PutUint16(packet[22:], port)
	binary.BigEndian.PutUint16(packet[24:], 8+uint16(len(text))) // Without a checksum, which is optional.
	packet = append(packet, text...)

	frame := append(append([]byte(nil), l.hardware...), neighbourHardware...)
	frame = append(binary.BigEndian.AppendUint16(frame, 0x0800), packet...) // It contains IPv4.
	if _, err := unix.Write(l.bpf, frame); err != nil {
		t.Fatalf("can't send a frame: %v", err)
	}

	l.listener.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, source, err := l.listener.ReadFromUDPAddrPort(make([]byte, 100))
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	if source.Addr() != from {
		t.Fatalf("received a packet from %v instead of %v", source, from)
	}
	return true
}

// sees reports whether the neighbour receives a frame that contains certain bytes, after something
// has been done.
func (l *lan) sees(t *testing.T, content []byte, do func()) bool {
	t.Helper()
	fd, err := openBPF(neighbourEnd)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	// Reading takes what there is, and doesn't wait for more.
	if err := errors.Join(unix.IoctlSetPointerInt(fd, unix.BIOCIMMEDIATE, 1), unix.SetNonblock(fd, true)); err != nil {
		t.Fatal(err)
	}
	size, err := unix.IoctlGetInt(fd, unix.BIOCGBLEN)
	if err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, size) // BPF accepts no other size.
	do()
	for start := time.Now(); time.Since(start) < 500*time.Millisecond; time.Sleep(10 * time.Millisecond) {
		n, err := unix.Read(fd, buffer)
		if err != nil && !errors.Is(err, unix.EAGAIN) {
			t.Fatal(err)
		}
		if err == nil && bytes.Contains(buffer[:n], content) {
			return true
		}
	}
	return false
}

// leaks has the network claim that it can reach a member, as any DHCP server can. It reports
// whether the neighbour then receives what a program on this Mac sends to that member.
func (l *lan) leaks(t *testing.T, member netip.Addr) bool {
	t.Helper()
	run(t, "route", "-n", "add", "-host", member.String(), l.neighbour.String())
	defer run(t, "route", "-n", "delete", "-host", member.String())
	secret := []byte("a secret")
	return l.sees(t, secret, func() {
		l.listener.WriteToUDPAddrPort(secret, netip.AddrPortFrom(member, 9000)) // It may be refused.
	})
}

// subscribes has a program on this Mac subscribe to a multicast group, and reports whether the
// network hears of it. Otherwise, switches would soon stop sending the group's packets to this Mac.
func (l *lan) subscribes(t *testing.T, group netip.Addr) bool {
	t.Helper()
	end, err := net.InterfaceByName(ownEnd)
	if err != nil {
		t.Fatal(err)
	}
	return l.sees(t, group.AsSlice(), func() {
		subscriber, err := net.ListenMulticastUDP("udp4", end, net.UDPAddrFromAddrPort(netip.AddrPortFrom(group, 9000)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { subscriber.Close() })
	})
}

func checksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i < len(header); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// TestNeighbour has a computer on the same network, but not in the mesh, talk to this Mac's
// address in the mesh, and pretend to be a member. Its packets don't pass through the tunnel. Then
// it tries to receive what is meant for a member.
func TestNeighbour(t *testing.T) {
	m, l := newMesh(t), newLAN(t)
	m.mustPing(t)
	if !l.arrives(t, l.neighbour, l.own) {
		t.Fatal("the neighbour can't reach this Mac at all")
	}
	// By default, macOS itself refuses packets for a tunnel's address from elsewhere. But it
	// stops doing so when it shares its internet connection, and that must not matter.
	const setting = "net.inet.ip.check_interface"
	normal := strings.TrimSpace(run(t, "sysctl", "-n", setting))
	undo(t, func() {
		if _, err := try("sysctl", setting+"="+normal); err != nil {
			t.Error(err)
		}
	})
	run(t, "sysctl", setting+"=0")

	forbidden := []struct {
		what     string
		from, to netip.Addr
	}{
		{"to the mesh address", l.neighbour, m.own},
		{"in the name of a member", m.mirror, l.own},
	}
	mustBeProtected := func(when string) {
		t.Helper()
		for _, f := range forbidden {
			if l.arrives(t, f.from, f.to) {
				t.Errorf("%s, a packet %s arrives", when, f.what)
			}
		}
		if l.leaks(t, m.mirror) {
			t.Errorf("%s, a packet for a member leaves outside of the tunnel", when)
		}
	}
	mustBeProtected("while the VPN is up")
	run(t, "pfctl", "-f", "/etc/pf.conf")
	mustBeProtected("after pf has read its configuration again")
	m.mustPing(t)
	if !l.subscribes(t, netip.MustParseAddr("239.7.8.9")) {
		t.Error("the network doesn't hear of a subscription to a multicast group")
	}

	// Without the rules, all of these packets arrive. So nothing else has kept them away.
	run(t, "pfctl", "-a", "com.apple/meshvpn."+m.own.String(), "-F", "rules")
	for _, f := range forbidden {
		if !l.arrives(t, f.from, f.to) {
			t.Errorf("even without the rules, a packet %s doesn't arrive", f.what)
		}
	}
	if !l.leaks(t, m.mirror) {
		t.Error("even without the rules, a packet for a member doesn't leave")
	}
}
