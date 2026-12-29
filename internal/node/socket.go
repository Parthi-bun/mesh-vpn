package node

import (
	"errors"
	"net"
)

// listenUDP opens the socket for all peers. It prefers the port that the node had before, which
// others may still use.
func listenUDP(port uint16) (*net.UDPConn, error) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(port)})
	if err != nil && port != 0 {
		conn, err = net.ListenUDP("udp", nil)
	}
	if err != nil {
		return nil, err
	}
	if err := enlargeSendBuffer(conn); err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	return conn, nil
}
