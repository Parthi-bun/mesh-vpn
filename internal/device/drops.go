package device

import (
	"log/slog"
	"sync/atomic"
)

// reason says why a packet or a message has gone no further.
type reason int

const (
	malformedOutgoing reason = iota
	noPeer
	refusedOutgoing
	noEndpoint
	tooManyWaiting
	noAnswer
	notSent

	unknownType
	unknownSession
	notAuthentic
	expired
	replayed
	malformedIncoming
	wrongSource
	refusedIncoming
	notDelivered

	queueFull
	refusedByGuard
	invalidHandshake
	unknownPeer
	replayedHandshake
	tooSoon
	unexpected

	reasonCount
)

// reasons describe each of them for users. A reason on its own doesn't say what was dropped.
var reasons = [reasonCount]struct{ kind, text string }{
	malformedOutgoing: {"outgoing", "malformed"},
	noPeer:            {"outgoing", "no peer has this address"},
	refusedOutgoing:   {"outgoing", "refused by filter"},
	noEndpoint:        {"outgoing", "endpoint isn't known yet"},
	tooManyWaiting:    {"outgoing", "too many are waiting for a session"},
	noAnswer:          {"outgoing", "peer doesn't answer"},
	notSent:           {"outgoing", "can't be sent"},

	unknownType:       {"incoming", "unknown type of message"},
	unknownSession:    {"incoming", "unknown session"},
	notAuthentic:      {"incoming", "not authentic"},
	expired:           {"incoming", "session has expired"},
	replayed:          {"incoming", "replay or too old"},
	malformedIncoming: {"incoming", "malformed"},
	wrongSource:       {"incoming", "source address isn't allowed"},
	refusedIncoming:   {"incoming", "refused by filter"},
	notDelivered:      {"incoming", "can't be delivered"},

	queueFull:         {"handshake", "queue is full"},
	refusedByGuard:    {"handshake", "refused by guard"},
	invalidHandshake:  {"handshake", "not authentic"},
	unknownPeer:       {"handshake", "unknown peer"},
	replayedHandshake: {"handshake", "replay"},
	tooSoon:           {"handshake", "too soon after the last one"},
	unexpected:        {"handshake", "nobody is waiting for it"},
}

// drops counts what has been dropped for each reason.
type drops [reasonCount]atomic.Uint64

// Drop says how much has been dropped for the same reason.
type Drop struct {
	Kind   string `json:"kind"` // Outgoing and incoming packets, or handshake messages.
	Reason string `json:"reason"`
	Count  uint64 `json:"count"`
}

// Drops returns a number for every reason that there is, always in the same order.
func (d *Device) Drops() []Drop {
	all := make([]Drop, reasonCount)
	for r, description := range reasons {
		all[r] = Drop{description.kind, description.text, d.drops[r].Load()}
	}
	return all
}

// drop notes that packets or messages go no further.
func (d *Device) drop(log *slog.Logger, why reason, count int, details ...any) {
	d.drops[why].Add(uint64(count))
	details = append(details, "kind", reasons[why].kind, "reason", reasons[why].text, "count", count)
	log.Debug("dropped", details...)
}
