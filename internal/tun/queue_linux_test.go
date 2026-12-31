package tun

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Parthi-bun/mesh-vpn/internal/segment"
)

// newPair returns a device, and the side of it that belongs to the kernel.
func newPair(t *testing.T) (*Device, *os.File) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	var files [2]*os.File
	for i, fd := range fds {
		files[i] = os.NewFile(uintptr(fd), "socket")
		t.Cleanup(func() { files[i].Close() })
	}
	queue, err := newQueue(files[0])
	if err != nil {
		t.Fatal(err)
	}
	return &Device{queue: queue}, files[1]
}

// newPacket returns a TCP packet in IPv4 with the headers that a test looks at, but no checksums.
func newPacket(data []byte) []byte {
	packet := make([]byte, 40, 40+len(data))
	packet[0], packet[6], packet[8], packet[9] = 0x45, 0x40, 64, 6
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)+len(data)))
	packet[32], packet[33] = 5<<4, 1<<4
	return append(packet, data...)
}

// newPrefix returns the fields that Linux puts in front of a packet.
func newPrefix(flags, kind byte, fields ...uint16) []byte {
	prefix := []byte{flags, kind}
	for _, field := range fields {
		prefix = binary.NativeEndian.AppendUint16(prefix, field)
	}
	return prefix
}

func readAll(t *testing.T, device *Device) (packets [][]byte) {
	t.Helper()
	if err := device.Read(func(size int) []byte {
		packets = append(packets, make([]byte, size))
		return packets[len(packets)-1]
	}); err != nil {
		t.Fatal(err)
	}
	return packets
}

func TestLargePackets(t *testing.T) {
	device, kernel := newPair(t)
	data := bytes.Repeat([]byte("0123456789"), 300)
	large := newPacket(data)
	prefix := newPrefix(unix.VIRTIO_NET_HDR_F_NEEDS_CSUM, unix.VIRTIO_NET_HDR_GSO_TCPV4, 40, 1000, 20, segment.ChecksumOffset)
	if _, err := kernel.Write(slices.Concat(prefix, large)); err != nil {
		t.Fatal(err)
	}
	segments := readAll(t, device)
	if len(segments) != 3 {
		t.Fatalf("the packet has become %d segments, want 3", len(segments))
	}

	// The other way, they have to become one packet again, with the same work left to do.
	if _, err := device.Write(segments); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 1<<16)
	n, err := kernel.Read(got)
	if err != nil {
		t.Fatal(err)
	}
	if got = got[:n]; !bytes.Equal(got[:prefixSize], prefix) || !bytes.Equal(got[prefixSize+40:], data) {
		t.Errorf("the kernel received %d bytes that begin with % x, want %d with % x", n, got[:prefixSize], prefixSize+len(large), prefix)
	}
}

// TestSinglePackets has packets that nobody divides or joins. Linux leaves the checksum of the first one
// to the device.
func TestSinglePackets(t *testing.T) {
	device, kernel := newPair(t)
	packet := newPacket([]byte("data"))
	for flags, isComplete := range map[byte]bool{unix.VIRTIO_NET_HDR_F_NEEDS_CSUM: true, 0: false} {
		prefix := newPrefix(flags, unix.VIRTIO_NET_HDR_GSO_NONE, 40, 0, 20, segment.ChecksumOffset)
		if _, err := kernel.Write(slices.Concat(prefix, packet)); err != nil {
			t.Fatal(err)
		}
		got := readAll(t, device)
		if len(got) != 1 {
			t.Fatalf("%d packets, want 1", len(got))
		}
		checksum := got[0][20+segment.ChecksumOffset:][:2]
		if hasChecksum := !bytes.Equal(checksum, []byte{0, 0}); hasChecksum != isComplete {
			t.Errorf("flags %d: the checksum is % x", flags, checksum)
		}
		if _, err := device.Write(got); err != nil {
			t.Fatal(err)
		}
		if back := receive(t, kernel); !bytes.Equal(back, append(make([]byte, prefixSize), got[0]...)) {
			t.Errorf("the kernel received % x, want an empty prefix and the packet", back)
		}
	}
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

// TestWaitingPackets has more packets wait than one call returns.
func TestWaitingPackets(t *testing.T) {
	device, kernel := newPair(t)
	small, large := newPacket([]byte("data")), newPacket(make([]byte, enoughAtOnce))
	write := func(packet []byte) {
		if _, err := kernel.Write(append(make([]byte, prefixSize), packet...)); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		write(small)
	}
	write(large)
	write(small)
	for _, want := range [][][]byte{{small, small, small, large}, {small}} {
		if got := readAll(t, device); !slices.EqualFunc(got, want, bytes.Equal) {
			t.Errorf("a call returned %d packets, want %d", len(got), len(want))
		}
	}
}

// TestUnknownWork has the kernel ask for something that the device hasn't offered. The next packet has
// to arrive nevertheless.
func TestUnknownWork(t *testing.T) {
	device, kernel := newPair(t)
	packet := newPacket([]byte("data"))
	for _, unusable := range [][]byte{
		newPrefix(0, 0),
		slices.Concat(newPrefix(0, unix.VIRTIO_NET_HDR_GSO_UDP, 28, 1000, 20, 6), packet),
		slices.Concat(newPrefix(0, unix.VIRTIO_NET_HDR_GSO_TCPV4, 40, 0, 20, 16), packet),
		slices.Concat(newPrefix(unix.VIRTIO_NET_HDR_F_NEEDS_CSUM, 0, 0, 0, 1000, 16), packet),
	} {
		if _, err := kernel.Write(unusable); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := kernel.Write(append(make([]byte, prefixSize), packet...)); err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, device); len(got) != 1 || !bytes.Equal(got[0], packet) {
		t.Errorf("received % x, want the last packet", got)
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
