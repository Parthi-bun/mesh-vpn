package stun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
)

// Server answers Binding requests on one socket or on all four combinations
// of two addresses and two ports. Use Listen to bind them before serving.
//
// It drops requests that it doesn't understand, and a server with one socket also
// drops those for an answer from another. The RFCs ask for an error response to
// some of them, but the clients here never send any.
type Server struct {
	sockets []*net.UDPConn
}

// Each bit of a socket's index selects one coordinate. Toggling a bit
// changes that coordinate relative to the socket the request arrived on.
const (
	alternatePort = 1
	alternateIP   = 2
	both          = alternateIP | alternatePort
)

// Listen binds the server sockets. A zero alternate disables behaviour
// discovery. In that case primary may be a wildcard address, and it may use
// port zero to let the OS pick one.
func Listen(primary, alternate netip.AddrPort) (*Server, error) {
	if !primary.IsValid() {
		return nil, errors.New("STUN requires an address to listen on")
	}
	addrs := []netip.AddrPort{primary}
	if alternate != (netip.AddrPort{}) {
		a, b := primary.Addr().Unmap(), alternate.Addr().Unmap()
		if a.IsUnspecified() || !b.IsValid() || b.IsUnspecified() || a.BitLen() != b.BitLen() || a == b ||
			primary.Port() == 0 || alternate.Port() == 0 || primary.Port() == alternate.Port() {
			return nil, errors.New("STUN discovery requires two distinct addresses of one family and two distinct nonzero ports")
		}
		addrs = append(addrs, netip.AddrPortFrom(a, alternate.Port()),
			netip.AddrPortFrom(b, primary.Port()), alternate)
	}
	s := new(Server)
	for _, addr := range addrs {
		conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
		if err != nil {
			s.Close()
			return nil, err
		}
		s.sockets = append(s.sockets, conn)
	}
	return s, nil
}

// Addr returns the primary address, including the port chosen by the OS.
func (s *Server) Addr() netip.AddrPort {
	return localAddr(s.sockets[0])
}

func localAddr(conn *net.UDPConn) netip.AddrPort {
	return conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

// Close releases the sockets if the caller decides against serving.
func (s *Server) Close() {
	for _, conn := range s.sockets {
		conn.Close()
	}
}

// Serve answers requests until ctx is cancelled or a read fails. It closes
// all sockets before returning.
func (s *Server) Serve(ctx context.Context) error {
	var group sync.WaitGroup
	errs := make(chan error, len(s.sockets))
	for i := range s.sockets {
		group.Go(func() { errs <- s.serve(i) })
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-errs:
	}
	s.Close()
	group.Wait()
	return err
}

func (s *Server) serve(i int) error {
	var buf [MaxSize + 1]byte
	var other netip.AddrPort
	if len(s.sockets) > 1 {
		other = localAddr(s.sockets[i^both])
	}
	for {
		n, from, err := s.sockets[i].ReadFromUDPAddrPort(buf[:])
		if err != nil {
			return err
		}
		req, err := ParseRequest(buf[:n])
		if err != nil {
			continue
		}
		out := i
		if req.ChangeIP {
			out ^= alternateIP
		}
		if req.ChangePort {
			out ^= alternatePort
		}
		if out >= len(s.sockets) {
			continue // A single socket can't honour a change request.
		}
		conn := s.sockets[out]
		reply := Response{ID: req.ID, Mapped: from, Origin: localAddr(conn), Other: other}
		if reply.Origin.Addr().IsUnspecified() {
			reply.Origin = netip.AddrPort{} // Only the system knows which one it picks.
		}
		// A failed send to one client shouldn't stop service to others.
		conn.WriteToUDPAddrPort(reply.Marshal(), from)
	}
}
