package node

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

// sendBufferSize is for the packets themselves. Linux doubles it, for what it stores along with
// them, which makes the buffer twenty times as large as usual.
const sendBufferSize = 2 << 20

// enlargeSendBuffer makes room for packets that have to wait. If one is for an address in this
// computer's own network, Linux keeps it for up to three seconds, until it is sure that nobody has
// the address. Any member can suggest such addresses. The pings to them would soon fill the usual
// buffer, and then nothing could be sent to anyone.
func enlargeSendBuffer(conn *net.UDPConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var failure error
	err = raw.Control(func(fd uintptr) {
		// SO_SNDBUF would stop at a limit that is meant for programs without special permissions.
		failure = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, sendBufferSize)
	})
	if errors.Is(failure, unix.EPERM) {
		failure = nil // This only happens in tests, because the tunnel needs the same permission.
	}
	return errors.Join(err, failure)
}
