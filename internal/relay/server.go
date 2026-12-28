package relay

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"

	"meshvpn/internal/noise"
)

// Server passes datagrams on between the nodes that are connected to it.
type Server struct {
	log *slog.Logger

	mu    sync.RWMutex
	links map[noise.PublicKey]connection
}

type connection struct {
	*Link
	end context.CancelCauseFunc
}

var errReplaced = errors.New("the node has connected again")

// NewServer returns a relay without any connections.
func NewServer(log *slog.Logger) *Server {
	return &Server{log: log, links: make(map[noise.PublicKey]connection)}
}

// Serve serves one node until its connection fails or ctx is cancelled, and says why. The
// caller must have made sure that it is the owner of the key. If the node is connected
// already, the new connection replaces the old one: the node may know that it is dead.
func (s *Server) Serve(ctx context.Context, node noise.PublicKey, stream io.ReadWriteCloser) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	link := NewLink(stream)
	s.mu.Lock()
	if old, exists := s.links[node]; exists {
		old.end(errReplaced)
	}
	s.links[node] = connection{link, cancel}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.links[node].Link == link {
			delete(s.links, node)
		}
	}()
	return link.Run(ctx, func(_ context.Context, destination noise.PublicKey, datagram []byte) {
		s.mu.RLock()
		receiver, connected := s.links[destination]
		s.mu.RUnlock()
		if !connected || !receiver.Send(node, datagram) {
			s.log.Debug("dropped datagram", "from", node, "to", destination, "connected", connected)
		}
	})
}
