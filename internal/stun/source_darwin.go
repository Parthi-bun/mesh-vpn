package stun

import "net"

// reportDestination does nothing. On macOS, servers are only there for tests, and the system may
// pick the address of an answer.
func reportDestination(*net.UDPConn) error { return nil }
