package stun

import (
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// reportDestination has the system say to which of its addresses each packet was sent, in the
// control data next to the packet. An answer with the same control data comes from that address.
func reportDestination(conn *net.UDPConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var problem error
	err = raw.Control(func(fd uintptr) {
		problem = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
		if errors.Is(problem, syscall.ENOPROTOOPT) { // The socket is for IPv4 only.
			problem = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
		}
	})
	return errors.Join(err, problem)
}
