package filter

import (
	"container/list"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/policy"
)

// flow is a conversation with a peer, seen from this node.
type flow struct {
	protocol policy.Protocol
	// The ports, if the protocol has any. For a ping, local is its identifier. Otherwise
	// they are zero, so everything with that protocol is a single flow. For the fragments of
	// a packet, local is what they have in common.
	local, remote uint16
}

// flows remembers which flows are in use, up to maxFlows of them.
type flows struct {
	// timeout is how long a flow may be idle before it is forgotten.
	timeout time.Duration
	entries map[flow]*list.Element
	// recent has a record for each flow, most recently used first.
	recent list.List
}

type record struct {
	flow     flow
	lastUsed time.Time
}

func newFlows(timeout time.Duration) *flows {
	return &flows{timeout: timeout, entries: make(map[flow]*list.Element)}
}

// use records that a flow is in use. If there are too many, it takes the place of the one
// that has been idle the longest.
func (f *flows) use(flow flow, now time.Time) {
	if element, ok := f.entries[flow]; ok {
		element.Value.(*record).lastUsed = now
		f.recent.MoveToFront(element)
		return
	}
	if f.full(now) {
		f.forgetOldest()
	}
	f.entries[flow] = f.recent.PushFront(&record{flow, now})
}

func (f *flows) contains(flow flow, now time.Time) bool {
	f.expire(now)
	_, ok := f.entries[flow]
	return ok
}

// full reports whether another flow would take the place of one that is still in use.
func (f *flows) full(now time.Time) bool {
	f.expire(now)
	return len(f.entries) == maxFlows
}

func (f *flows) expire(now time.Time) {
	for f.recent.Len() > 0 && now.Sub(f.recent.Back().Value.(*record).lastUsed) > f.timeout {
		f.forgetOldest()
	}
}

func (f *flows) forgetOldest() { f.forget(f.recent.Back().Value.(*record).flow) }

func (f *flows) forget(flow flow) {
	if element, ok := f.entries[flow]; ok {
		f.recent.Remove(element)
		delete(f.entries, flow)
	}
}
