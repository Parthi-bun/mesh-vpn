package udp

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// What Linux sends with one call: this many datagrams, and no more bytes than fit into the
	// largest IP packet.
	maxAtOnce      = 64
	maxBytesAtOnce = 1<<16 - 1 - 20 - 8

	// sendBufferSize is for packets that have to wait. If one is for an address in this computer's
	// own network, Linux keeps it for up to three seconds, until it is sure that nobody has the
	// address. Any member can suggest such addresses. The pings to them would soon fill the usual
	// buffer, and then nothing could be sent to anyone.
	sendBufferSize = 2 << 20
	// receiveBufferSize is for datagrams that arrive while the tunnel is busy. A single series can
	// take up a third of the usual buffer.
	receiveBufferSize = 2 << 20
)

// offload is the part of a socket that has Linux do the work for several datagrams at once.
type offload struct {
	// control tells Linux the size of the datagrams in a series. The size comes last.
	control []byte
	// received is what Linux says about the last series that has arrived.
	received [64]byte
}

// enable changes the settings of a new socket.
func (o *offload) enable(conn *net.UDPConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var failure error
	err = raw.Control(func(fd uintptr) {
		// The usual options would stop at a limit that is meant for programs without special
		// permissions. Linux doubles both sizes, for what it stores along with the packets.
		failure = errors.Join(
			unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, sendBufferSize),
			unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, receiveBufferSize))
		if errors.Is(failure, unix.EPERM) {
			failure = nil // This only happens in tests, because the tunnel needs the same permission.
		}
		// Without these options, as before Linux 5.0, every series consists of a single datagram.
		if _, err := unix.GetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_SEGMENT); err == nil {
			o.control = controlMessage(unix.SOL_UDP, unix.UDP_SEGMENT, 2)
		}
		_ = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1)
	})
	return errors.Join(err, failure)
}

// controlMessage returns a message for the kernel, with room for a value at the end.
func controlMessage(level, kind int32, size int) []byte {
	header := unix.Cmsghdr{Level: level, Type: kind}
	header.SetLen(unix.CmsgLen(size))
	message, err := binary.Append(nil, binary.NativeEndian, header)
	if err != nil {
		panic("udp: " + err.Error()) // Only possible if the header had a field without a fixed size.
	}
	return append(message, make([]byte, unix.CmsgSpace(size)-len(message))...)
}

// LongestSeries returns how many datagrams of a certain size one system call can send.
func LongestSeries(size int) int { return max(1, min(maxAtOnce, maxBytesAtOnce/size)) }

// atOnce is LongestSeries, unless this version of Linux can't send series.
func (o *offload) atOnce(size int) int {
	if o.control == nil {
		return 1
	}
	return LongestSeries(size)
}

// sendAtOnce sends either all datagrams of a series, or none.
func (o *offload) sendAtOnce(conn *net.UDPConn, series []byte, size int, destination netip.AddrPort) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	r := requests.Get().(*request)
	defer requests.Put(r)
	r.address = unix.RawSockaddrInet6{Family: unix.AF_INET6, Addr: destination.Addr().As16()}
	binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(&r.address.Port))[:], destination.Port())
	count := 0
	for datagram := range slices.Chunk(series, size) {
		r.parts[count].Base = &datagram[0]
		r.parts[count].SetLen(len(datagram))
		header := &r.messages[count].Hdr
		header.Name = (*byte)(unsafe.Pointer(&r.address))
		header.Namelen = unix.SizeofSockaddrInet6
		header.Iov = &r.parts[count]
		header.SetIovlen(1)
		count++
	}
	err = raw.Write(func(fd uintptr) (done bool) {
		for sent := 0; sent < count; {
			n, _, number := unix.Syscall6(unix.SYS_SENDMMSG, fd,
				uintptr(unsafe.Pointer(&r.messages[sent])), uintptr(count-sent), 0, 0, 0)
			if number != 0 {
				panic(number) // The results would be wrong if this fell back to something else.
			}
			sent += int(n)
		}
		return true
	})
	return err
}

// request is what a call of sendmmsg needs.
type request struct {
	address  unix.RawSockaddrInet6
	parts    [maxAtOnce]unix.Iovec
	messages [maxAtOnce]unix.Mmsghdr
}

var requests = sync.Pool{New: func() any { return new(request) }}

func (o *offload) receiveAtOnce(conn *net.UDPConn, buffer []byte) (n, size int, source netip.AddrPort, err error) {
	n, controlSize, _, source, err := conn.ReadMsgUDPAddrPort(buffer, o.received[:])
	if err != nil {
		return 0, 0, source, err
	}
	for control := o.received[:controlSize]; len(control) > 0; {
		var header unix.Cmsghdr
		var value []byte
		header, value, control, err = unix.ParseOneSocketControlMessage(control)
		if err != nil {
			return 0, 0, source, err
		}
		if header.Level == unix.SOL_UDP && header.Type == unix.UDP_GRO {
			return n, int(binary.NativeEndian.Uint32(value)), source, nil
		}
	}
	return n, n, source, nil // Linux only mentions the size if there is more than one datagram.
}
