package device

import (
	"math/rand/v2"
	"sync"
)

// indexTable hands out the numbers that peers put in their messages to say which
// handshake or session they mean. The zero value is ready to use.
type indexTable struct {
	mu      sync.RWMutex
	entries map[uint32]indexEntry
}

// indexEntry is what an index refers to. The session is nil while the index
// belongs to a handshake that waits for its response.
type indexEntry struct {
	peer    *peer
	session *session
}

// reserve returns an unused index for a new handshake with a peer. Indices are
// random so that they reveal nothing about how many sessions there are.
func (t *indexTable) reserve(p *peer) uint32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.entries == nil {
		t.entries = make(map[uint32]indexEntry)
	}
	for {
		index := rand.Uint32()
		if _, taken := t.entries[index]; !taken {
			t.entries[index] = indexEntry{peer: p}
			return index
		}
	}
}

// activate points a reserved index at the session that its handshake produced.
func (t *indexTable) activate(s *session) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.entries[s.localIndex] = indexEntry{peer: s.peer, session: s}
}

// release makes an index available again.
func (t *indexTable) release(index uint32) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, index)
}

// peer returns the peer that an index was reserved for, or nil.
func (t *indexTable) peer(index uint32) *peer {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.entries[index].peer
}

// session returns the session that an index refers to, or nil.
func (t *indexTable) session(index uint32) *session {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.entries[index].session
}
