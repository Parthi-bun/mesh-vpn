package node

import "net"

// enlargeSendBuffer does nothing. On macOS, packets that have to wait don't count.
func enlargeSendBuffer(*net.UDPConn) error { return nil }
