package relay

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
)

// Server passes datagrams on between the nodes that are connected to it.
type Server struct {
	log *slog.Logger

	datagrams, bytes, unreachable, congested atomic.Uint64

	mu    sync.RWMutex
	links map[noise.PublicKey]connection
}

// Traffic says what a relay has done so far.
type Traffic struct {
	Nodes int // How many are connected now.
	// Datagrams and Bytes count what has been passed on.
	Datagrams, Bytes uint64
	// Unreachable counts datagrams for nodes that weren't connected, and Congested those for
	// nodes whose connection was too slow.
	Unreachable, Congested uint64
}

// Traffic returns the current numbers.
func (s *Server) Traffic() Traffic {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return Traffic{
		Nodes:       len(s.links),
		Datagrams:   s.datagrams.Load(),
		Bytes:       s.bytes.Load(),
		Unreachable: s.unreachable.Load(),
		Congested:   s.congested.Load(),
	}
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
	return link.Run(ctx, func(destination noise.PublicKey, datagram []byte) {
		s.mu.RLock()
		receiver, connected := s.links[destination]
		s.mu.RUnlock()
		switch {
		case !connected:
			s.unreachable.Add(1)
			s.log.Debug("dropped datagram", "from", node, "to", destination, "reason", "not connected")
		case !receiver.Send(node, datagram):
			s.congested.Add(1)
			s.log.Debug("dropped datagram", "from", node, "to", destination, "reason", "connection is too slow")
		default:
			s.datagrams.Add(1)
			s.bytes.Add(uint64(len(datagram)))
		}
	})
}
