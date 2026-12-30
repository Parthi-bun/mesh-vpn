package device

import (
	"net/netip"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/pq"
	"github.com/Parthi-bun/mesh-vpn/internal/wire"
)

// An upgrade uses two ordinary WireGuard handshakes. The first session carries
// an offer and an answer. The second uses the resulting key. Only the second
// enters the keyring, so the old data keys keep working throughout a refresh.
//
// Each attempt has its own indices, transcript and KEM key. On loss the normal
// handshake timer starts over from the first handshake. This also works when
// the other side has restarted and remembers nothing. The two directions are
// independent in case both ends start at once. The peer's mutex guards both.
type upgrade struct {
	out        *outgoingOffer
	in         *incomingOffer
	sendSecond *timer
	expire     *timer
}

type outgoingOffer struct {
	session  *session
	exchange *pq.Exchange
	index    uint32
	key      noise.PresharedKey
}

type incomingOffer struct {
	session *session
	binding pq.Binding
	index   uint32
	key     noise.PresharedKey
}

func (p *peer) sendOffer(s *session, transcript [noise.KeySize]byte) {
	binding := pq.Binding{Initiator: p.device.identity.PublicKey(), Responder: p.publicKey, Transcript: transcript}
	index := p.device.indices.reserve(p)
	exchange, message, err := pq.Start(binding, index)
	if err != nil {
		p.device.indices.release(index)
		p.keys.retire(s)
		p.log.Warn("can't start key exchange", "error", err)
		return
	}
	p.pq.out = &outgoingOffer{session: s, exchange: exchange, index: index}
	s.control = true
	p.device.indices.activate(s)
	p.transmit(s, message)
}

func (p *peer) awaitOffer(s *session, transcript [noise.KeySize]byte) {
	s.control = true
	// The initiator retries the whole exchange after a few seconds.
	// Unrelated handshakes mustn't keep this candidate alive.
	p.pq.expire.reset(2 * rekeyTimeout)
	p.pq.in = &incomingOffer{
		session: s,
		binding: pq.Binding{Initiator: p.publicKey, Responder: p.device.identity.PublicKey(), Transcript: transcript},
	}
}

// receivedControl is the event that the first session authenticated a message.
// A retry or a removal may have retired it while it waited in the queue.
func (p *peer) receivedControl(s *session, source netip.AddrPort, message []byte) {
	if !p.begin() {
		return
	}
	defer p.mu.Unlock()
	if !s.canSend() {
		return
	}
	in, out := p.pq.in, p.pq.out
	switch {
	case in != nil && in.session == s:
		answer, key, index, err := pq.Respond(in.binding, message)
		if err != nil {
			return
		}
		p.heardFrom(source)
		in.index, in.key = index, key
		p.transmit(s, answer)
		p.keys.retire(s)
		in.session = nil
	case out != nil && out.session == s:
		key, err := out.exchange.Finish(message)
		if err != nil || key == (noise.PresharedKey{}) {
			return
		}
		p.heardFrom(source)
		p.keys.retire(s)
		out.session, out.exchange, out.key = nil, nil, key
		// Even on loopback the next initiation needs a newer timestamp
		// and must clear the responder's minimum initiation interval.
		p.pq.sendSecond.reset(minInitiationInterval)
	default:
		return
	}
	p.received += uint64(len(message) + wire.TransportOverhead)
	p.authenticatedReceived()
}

// sendSecondHandshake uses the already reserved index. Only an authenticated
// answer can schedule this step. Retries still observe rekeyTimeout.
func (p *peer) sendSecondHandshake() {
	out := p.pq.out
	p.pq.out = nil
	p.initiate(out.index, out.key, true)
}

// answerKey consumes the offer, if any. The index selects a candidate, never
// proves possession. A responder accepts data only after authenticating it
// with the new session. Any other initiation starts another control session.
func (p *peer) answerKey(sender uint32) noise.PresharedKey {
	in := p.pq.in
	p.discardOffer()
	if in != nil && in.session == nil && in.index == sender {
		return in.key
	}
	return noise.PresharedKey{}
}

func (p *peer) discardOffer() {
	p.pq.expire.stop()
	if in := p.pq.in; in != nil && in.session != nil {
		p.keys.retire(in.session)
	}
	p.pq.in = nil
}

func (p *peer) cancelOffer() {
	p.pq.sendSecond.stop()
	if out := p.pq.out; out != nil {
		if out.session != nil {
			p.keys.retire(out.session)
		}
		p.device.indices.release(out.index)
		p.pq.out = nil
	}
}
