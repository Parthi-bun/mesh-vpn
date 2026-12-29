// Package names lets programs reach the members of a mesh by name, such as web.mesh.internal.
//
// It contains a small DNS server that knows nothing but the mesh. The system asks it for names
// that end in [Domain], and the usual servers for everything else.
package names

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
)

// Domain is what the names of all members end with. ICANN has reserved "internal" for private
// networks, so these names will never exist on the internet.
const Domain = "mesh.internal"

// maxQuerySize is more than any question about the mesh needs. Longer ones are cut off, which
// makes them malformed.
const maxQuerySize = 1500

// Server answers questions about the members, once it has been started.
type Server struct {
	log       *slog.Logger
	addresses atomic.Pointer[map[string]netip.Addr] // By complete names. Nil at first.

	conn      *net.UDPConn
	answering sync.WaitGroup

	mu           sync.Mutex
	registration registration // Nil if there is none.
	registered   []string     // The complete names that the system knows about, in order.
}

// registration is a setting by which the system asks this server about the mesh.
type registration interface {
	// setNames tells the system the complete names of all members, if that matters to it.
	setNames(names []string) error
	Close() error
}

// errTooMany means that the system only accepts a part of the names.
var errTooMany = errors.New("there are too many names")

// NewServer returns a server that doesn't know any members yet.
func NewServer(log *slog.Logger) *Server { return &Server{log: log} }

// SetMembers replaces the members that the server knows, by their names without the domain. That
// is possible at any time.
func (s *Server) SetMembers(members map[string]netip.Addr) {
	addresses := make(map[string]netip.Addr, len(members))
	for name, address := range members {
		addresses[name+"."+Domain] = address
	}
	s.addresses.Store(&addresses)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.registerNames()
}

// registerNames tells the system about the names, unless it knows them already. It expects mu to be
// held.
func (s *Server) registerNames() {
	known := s.addresses.Load()
	if s.registration == nil || known == nil {
		return
	}
	names := slices.Sorted(maps.Keys(*known))
	if slices.Equal(names, s.registered) {
		return
	}
	err := s.registration.setNames(names)
	if err == nil || errors.Is(err, errTooMany) { // Another attempt wouldn't help.
		s.registered = names
	}
	if err != nil {
		s.log.Warn("other networks could claim the names of some members", "error", err)
	}
}

// Start has the system ask this server about the mesh, until Close is called or the process ends.
// It needs the address of this computer in the mesh, and the interface with that address.
func (s *Server) Start(interfaceName string, own netip.Addr) error {
	server, err := s.listen(own)
	if err != nil {
		return err
	}
	registration, err := register(interfaceName, server)
	if err != nil {
		return errors.Join(err, s.Close())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.registration = registration
	s.registerNames()
	return nil
}

// Close undoes Start.
func (s *Server) Close() error {
	var errs []error
	s.mu.Lock()
	if s.registration != nil {
		errs = append(errs, s.registration.Close())
	}
	s.registration, s.registered = nil, nil
	s.mu.Unlock()
	if s.conn != nil {
		errs = append(errs, s.conn.Close())
	}
	s.answering.Wait()
	s.conn = nil
	return errors.Join(errs...)
}

// listen starts to answer questions, and returns where to send them.
func (s *Server) listen(own netip.Addr) (netip.AddrPort, error) {
	// The system picks the port, because there may be another DNS server on the usual one.
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(own, 0)))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("can't serve names: %w", err)
	}
	s.conn = conn
	s.answering.Go(func() { s.answer(conn) })
	return conn.LocalAddr().(*net.UDPAddr).AddrPort(), nil
}

// answer answers questions until the connection is closed.
func (s *Server) answer(conn *net.UDPConn) {
	query := make([]byte, maxQuerySize)
	for {
		n, source, err := conn.ReadFromUDPAddrPort(query)
		if err != nil {
			return
		}
		var addresses map[string]netip.Addr
		if known := s.addresses.Load(); known != nil {
			addresses = *known
		}
		if reply := answer(query[:n], addresses); reply != nil {
			conn.WriteToUDPAddrPort(reply, source)
		}
	}
}
