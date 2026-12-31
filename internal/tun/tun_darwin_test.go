package tun

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestParseUnit(t *testing.T) {
	for _, test := range []struct {
		name  string
		unit  uint32
		valid bool
	}{
		{"utun", 0, true},
		{"utun0", 1, true},
		{"utun12", 13, true},
		{"mesh0", 0, false},
		{"utunnel", 0, false},
		{"utun-1", 0, false},
		{"0", 0, false},
		{"", 0, false},
	} {
		unit, err := parseUnit(test.name)
		if unit != test.unit || (err == nil) != test.valid {
			t.Errorf("parseUnit(%q) = %d, %v", test.name, unit, err)
		}
	}
}

// newPair returns a device, and the side of it that belongs to the kernel.
func newPair(t *testing.T) (*Device, *os.File) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	var files [2]*os.File
	for i, fd := range fds {
		if err := unix.SetNonblock(fd, true); err != nil {
			t.Fatal(err)
		}
		files[i] = os.NewFile(uintptr(fd), "socket")
		t.Cleanup(func() { files[i].Close() })
	}
	return &Device{queue: &queue{file: files[0]}}, files[1]
}

// newPacket returns an IPv4 packet that contains nothing but a header.
func newPacket(from, to string) []byte {
	packet := make([]byte, 20)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	copy(packet[12:], netip.MustParseAddr(from).AsSlice())
	copy(packet[16:], netip.MustParseAddr(to).AsSlice())
	return packet
}

var (
	ipv4 = []byte{0, 0, 0, unix.AF_INET}
	ipv6 = []byte{0, 0, 0, unix.AF_INET6}
)

// read returns the next packet that comes out of a device.
func read(t *testing.T, from *Device) (packet []byte) {
	t.Helper()
	if err := from.Read(func(size int) []byte {
		packet = make([]byte, size)
		return packet
	}); err != nil {
		t.Fatal(err)
	}
	return packet
}

func receive(t *testing.T, from *os.File) []byte {
	t.Helper()
	b := make([]byte, 100)
	n, err := from.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	return b[:n]
}

func TestAddressFamily(t *testing.T) {
	device, kernel := newPair(t)
	for _, test := range []struct{ packet, family []byte }{
		{newPacket("10.90.0.2", "10.90.0.1"), ipv4},
		{append([]byte{0x60}, make([]byte, 39)...), ipv6},
	} {
		if _, err := device.Write([][]byte{test.packet}); err != nil {
			t.Fatal(err)
		}
		framed := append(bytes.Clone(test.family), test.packet...)
		if got := receive(t, kernel); !bytes.Equal(got, framed) {
			t.Errorf("the kernel received %x, want %x", got, framed)
		}
		if _, err := kernel.Write(framed); err != nil {
			t.Fatal(err)
		}
		if got := read(t, device); !bytes.Equal(got, test.packet) {
			t.Errorf("Read() returned %x, want %x", got, test.packet)
		}
	}
}

func TestLoopback(t *testing.T) {
	device, kernel := newPair(t)
	device.queue.own = netip.MustParseAddr("10.90.0.1")
	toSelf := append(bytes.Clone(ipv4), newPacket("10.90.0.1", "10.90.0.1")...)
	toOther := append(bytes.Clone(ipv4), newPacket("10.90.0.1", "10.90.0.2")...)
	for _, packet := range [][]byte{toSelf, toOther} {
		if _, err := kernel.Write(packet); err != nil {
			t.Fatal(err)
		}
	}
	if got := read(t, device); !bytes.Equal(got, toOther[familySize:]) {
		t.Errorf("Read() returned %x, want the packet for the other member", got)
	}
	if got := receive(t, kernel); !bytes.Equal(got, toSelf) {
		t.Errorf("the kernel got back %x, want the packet for this computer", got)
	}
}

func TestCloseInterruptsRead(t *testing.T) {
	device, _ := newPair(t)
	result := make(chan error)
	go func() {
		result <- device.Read(func(size int) []byte { return make([]byte, size) })
	}()
	time.Sleep(10 * time.Millisecond) // Reading should have begun, but the test also passes if not.
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, os.ErrClosed) {
		t.Errorf("Read() = %v, want os.ErrClosed", err)
	}
}
