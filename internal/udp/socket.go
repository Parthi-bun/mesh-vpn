// Package udp sends and receives several datagrams with a single system call, where the operating
// system can do that. Elsewhere, it uses one call for each datagram.
//
// Datagrams that travel together are a series: one directly behind the other in memory, all to or
// from the same address, and all of the same size. Only the last one may be shorter.
package udp

import (
	"errors"
	"net"
	"net/netip"
	"slices"
)

// MaxSeries is more than any series that arrives takes up in memory.
const MaxSeries = 1 << 16

// Socket is a UDP socket for both IPv4 and IPv6.
type Socket struct {
	conn *net.UDPConn
	offload
}

// Listen opens a socket. If the port is 0, the operating system picks one that is free.
func Listen(port uint16) (*Socket, error) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, err
	}
	s := &Socket{conn: conn}
	if err := s.enable(conn); err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	return s, nil
}

// Port returns the number of the socket's port.
func (s *Socket) Port() uint16 { return s.conn.LocalAddr().(*net.UDPAddr).AddrPort().Port() }

// Close closes the socket, which interrupts Receive.
func (s *Socket) Close() error { return s.conn.Close() }

// Send sends a series of datagrams. If there is an error, the others may still have been sent.
func (s *Socket) Send(series []byte, size int, destination netip.AddrPort) error {
	var problems []error
	for part := range slices.Chunk(series, size*s.atOnce(size)) {
		if len(part) > size && s.sendAtOnce(s.conn, part, size, destination) == nil {
			continue
		}
		// This is also for a way to the destination that needs smaller packets. The operating system
		// can divide single datagrams for it, but not series.
		for datagram := range slices.Chunk(part, size) {
			if _, err := s.conn.WriteToUDPAddrPort(datagram, destination); err != nil {
				problems = append(problems, err)
			}
		}
	}
	return errors.Join(problems...)
}

// Receive waits for a series of datagrams. It returns how many bytes of the buffer they take up, and
// their size, which is never zero. The buffer should have room for MaxSeries bytes. Only one
// goroutine at a time may call this.
func (s *Socket) Receive(buffer []byte) (n, size int, source netip.AddrPort, err error) {
	for n == 0 && err == nil { // An empty datagram has no meaning here, but anyone can send one.
		n, size, source, err = s.receiveAtOnce(s.conn, buffer)
	}
	// The socket reports IPv4 senders as IPv4-mapped IPv6 addresses.
	return n, size, netip.AddrPortFrom(source.Addr().Unmap(), source.Port()), err
}
