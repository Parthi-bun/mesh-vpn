package tun

import (
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/Parthi-bun/mesh-vpn/internal/segment"
)

// Linux treats the device like network hardware that can compute checksums and divide TCP packets. In
// front of every packet is a struct virtio_net_hdr, which says what is left to do. These are the places
// of its fields.
const (
	flagsAt          = 0
	kindAt           = 1
	headerSizeAt     = 2
	segmentSizeAt    = 4
	checksumStartAt  = 6
	checksumOffsetAt = 8

	prefixSize = 10
)

const (
	// maxAtOnce is how many packets a call of read returns at most. One system call can send this many.
	maxAtOnce = 64
	// enoughAtOnce is how many bytes are worth a call of their own.
	enoughAtOnce = 32 << 10
)

var errUnknownWork = errors.New("packet needs work that the device hasn't offered to do")

// queue is where Linux and this process exchange packets.
type queue struct {
	file *os.File
	raw  syscall.RawConn // The same.

	readBuffer [prefixSize + maxPacketSize]byte

	// writeMu guards the rest.
	writeMu sync.Mutex
	prefix  [prefixSize]byte
	parts   [][]byte // Of the packet that is being written, with its prefix.
}

func newQueue(file *os.File) (*queue, error) {
	raw, err := file.SyscallConn()
	return &queue{file: file, raw: raw}, err
}

func (q *queue) close() error { return q.file.Close() }

func (q *queue) read(add func(size int) []byte) error {
	var failure error
	if err := q.raw.Read(func(fd uintptr) (done bool) {
		done, failure = q.readWaiting(int(fd), add)
		return done // Otherwise, this function is called again as soon as there is a packet.
	}); err != nil {
		return os.ErrClosed // This is the only possible reason, but the error itself isn't of that kind.
	}
	return failure
}

// readWaiting takes the packets that are already there, up to a limit. It reports whether there were any.
func (q *queue) readWaiting(fd int, add func(size int) []byte) (found bool, err error) {
	for packets, bytes := 0, 0; packets < maxAtOnce && bytes < enoughAtOnce; {
		n, err := unix.Read(fd, q.readBuffer[:])
		if errors.Is(err, unix.EAGAIN) {
			return packets > 0, nil
		}
		if err != nil {
			return true, err
		}
		if unpack(q.readBuffer[:n], add) != nil {
			continue // This never happens. If it did, a lost packet would be better than the end of the tunnel.
		}
		packets++
		bytes += n
	}
	return true, nil
}

// unpack does the work that is left to do for a packet from Linux.
func unpack(prefixed []byte, add func(size int) []byte) error {
	if len(prefixed) <= prefixSize {
		return errUnknownWork
	}
	prefix, packet := prefixed[:prefixSize], prefixed[prefixSize:]
	field := func(at int) int { return int(binary.NativeEndian.Uint16(prefix[at:])) }
	switch prefix[kindAt] {
	case unix.VIRTIO_NET_HDR_GSO_TCPV4, unix.VIRTIO_NET_HDR_GSO_TCPV6:
		return segment.Split(packet, field(checksumStartAt), field(segmentSizeAt), add)
	case unix.VIRTIO_NET_HDR_GSO_NONE:
		if prefix[flagsAt]&unix.VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
			if err := segment.CompleteChecksum(packet, field(checksumStartAt), field(checksumOffsetAt)); err != nil {
				return err
			}
		}
		copy(add(len(packet)), packet)
		return nil
	default:
		return errUnknownWork
	}
}

func (q *queue) write(packets [][]byte) (failed int, err error) {
	q.writeMu.Lock()
	defer q.writeMu.Unlock()
	var problems []error
	for packet := range segment.Join(packets) {
		if err := q.writePacket(packet); err != nil {
			problems = append(problems, err)
			failed += len(packet.Parts) // Each of them was a packet.
		}
	}
	return failed, errors.Join(problems...)
}

// writePacket writes all parts of a packet with one system call. The caller holds writeMu.
func (q *queue) writePacket(packet segment.Packet) error {
	clear(q.prefix[:])
	if packet.SegmentSize > 0 {
		q.prefix[flagsAt] = unix.VIRTIO_NET_HDR_F_NEEDS_CSUM
		q.prefix[kindAt] = unix.VIRTIO_NET_HDR_GSO_TCPV4
		if packet.Parts[0][0]>>4 == 6 {
			q.prefix[kindAt] = unix.VIRTIO_NET_HDR_GSO_TCPV6
		}
		put := func(at, value int) { binary.NativeEndian.PutUint16(q.prefix[at:], uint16(value)) }
		put(headerSizeAt, packet.DataStart)
		put(segmentSizeAt, packet.SegmentSize)
		put(checksumStartAt, packet.TCPStart)
		put(checksumOffsetAt, segment.ChecksumOffset)
	}
	q.parts = append(append(q.parts[:0], q.prefix[:]), packet.Parts...)

	var failure error
	err := q.raw.Write(func(fd uintptr) (done bool) {
		_, failure = unix.Writev(int(fd), q.parts)
		return !errors.Is(failure, unix.EAGAIN)
	})
	return errors.Join(err, failure)
}
