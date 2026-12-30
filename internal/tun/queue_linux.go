package tun

import (
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"meshvpn/internal/segment"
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
	for {
		n, err := q.file.Read(q.readBuffer[:])
		if err != nil {
			return err
		}
		if unpack(q.readBuffer[:n], add) == nil {
			return nil
		}
		// This never happens. If it did, a lost packet would be better than the end of the tunnel.
	}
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

func (q *queue) write(packets [][]byte) error {
	q.writeMu.Lock()
	defer q.writeMu.Unlock()
	var problems []error
	for packet := range segment.Join(packets) {
		if err := q.writePacket(packet); err != nil {
			problems = append(problems, err)
		}
	}
	return errors.Join(problems...)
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
