package udp

import (
	"errors"
	"net"
	"net/netip"
)

// offload does nothing. macOS has no documented way to send or receive several datagrams at once.
type offload struct{}

func (offload) enable(*net.UDPConn) error { return nil }

func (offload) atOnce(int) int { return 1 }

func (offload) sendAtOnce(*net.UDPConn, []byte, int, netip.AddrPort) error {
	return errors.ErrUnsupported
}

func (offload) receiveAtOnce(conn *net.UDPConn, buffer []byte) (n, size int, source netip.AddrPort, err error) {
	n, source, err = conn.ReadFromUDPAddrPort(buffer)
	return n, n, source, err
}
