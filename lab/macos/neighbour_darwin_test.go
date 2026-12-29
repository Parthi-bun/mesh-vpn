//go:build lab

package macos

import (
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

func newLAN(t *testing.T) *lan {
	t.Helper()
	l := &lan{own: netip.MustParseAddr("192.0.2.1"), neighbour: netip.MustParseAddr("192.0.2.2")}
	for _, end := range []string{ownEnd, neighbourEnd} {
		run(t, "ifconfig", end, "create")
		t.Cleanup(func() { try("ifconfig", end, "destroy") })
	}
	run(t, "ifconfig", ownEnd, "peer", neighbourEnd)
	run(t, "ifconfig", ownEnd, "inet", l.own.String()+"/24", "up")
	run(t, "ifconfig", neighbourEnd, "up")
	end, err := net.InterfaceByName(ownEnd)
	if err != nil {
		t.Fatal(err)
	}
	l.hardware = end.HardwareAddr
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

	neighbour := net.HardwareAddr{2, 0, 0, 0, 0, 2}
	frame := append(append([]byte(nil), l.hardware...), neighbour...)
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
// address in the mesh, and pretend to be a member. Its packets don't pass through the tunnel.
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
	run(t, "sysctl", setting+"=0")
	t.Cleanup(func() { run(t, "sysctl", setting+"="+normal) })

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
	}
	mustBeProtected("while the VPN is up")
	run(t, "pfctl", "-f", "/etc/pf.conf")
	mustBeProtected("after pf has read its configuration again")
	m.mustPing(t)

	// Without the rules, all of these packets arrive. So nothing else has kept them away.
	run(t, "pfctl", "-a", "com.apple/meshvpn."+m.interfaceName(t), "-F", "rules")
	for _, f := range forbidden {
		if !l.arrives(t, f.from, f.to) {
			t.Errorf("even without the rules, a packet %s doesn't arrive", f.what)
		}
	}
}
