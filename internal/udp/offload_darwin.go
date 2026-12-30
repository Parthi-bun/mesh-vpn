package udp

import (
	"errors"
	"net"
	"net/netip"
)

// offload does nothing. macOS has no documented way to send or receive several datagrams at once.
type offload struct{}

func (offload) enable(*net.UDPConn) error { return nil }

// LongestSeries returns how many datagrams of a certain size one system call can send.
func LongestSeries(int) int { return 1 }

func (offload) atOnce(size int) int { return LongestSeries(size) }

func (offload) sendAtOnce(*net.UDPConn, []byte, int, netip.AddrPort) error {
	return errors.ErrUnsupported
}

func (offload) receiveAtOnce(conn *net.UDPConn, buffer []byte) (n, size int, source netip.AddrPort, err error) {
	n, source, err = conn.ReadFromUDPAddrPort(buffer)
	return n, n, source, err
}
