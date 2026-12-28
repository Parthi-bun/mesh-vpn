package relay

import (
	"context"
	"io"
	"log/slog"
	"sync"

	"meshvpn/internal/noise"
)

// Server passes datagrams on between the nodes that are connected to it.
type Server struct {
	log *slog.Logger

	mu    sync.RWMutex
	links map[noise.PublicKey]*Link
}

// NewServer returns a relay without any connections.
func NewServer(log *slog.Logger) *Server {
	return &Server{log: log, links: make(map[noise.PublicKey]*Link)}
}

// Serve serves one node until its connection fails or ctx is cancelled, and says why. The
// caller must have made sure that it is the owner of the key. If the node is connected
// already, the new connection takes over: the node may know that the old one is dead.
func (s *Server) Serve(ctx context.Context, node noise.PublicKey, stream io.ReadWriteCloser) error {
	link := NewLink(stream)
	s.mu.Lock()
	s.links[node] = link
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.links[node] == link {
			delete(s.links, node)
		}
	}()
	return link.Run(ctx, func(destination noise.PublicKey, datagram []byte) {
		s.mu.RLock()
		receiver := s.links[destination]
		s.mu.RUnlock()
		if receiver == nil || !receiver.Send(node, datagram) {
			s.log.Debug("dropped datagram", "from", node, "to", destination, "connected", receiver != nil)
		}
	})
}
