package device

import (
	"context"
	"net/netip"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/cookie"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/ratelimit"
	"github.com/Parthi-bun/mesh-vpn/internal/wire"
)

const (
	// handshakeQueueSize is how many handshake messages may wait to be processed.
	handshakeQueueSize = 1024
	// overloadThreshold is the queue length from which the node counts as overloaded.
	overloadThreshold = handshakeQueueSize / 8
	// overloadCooldown keeps it overloaded for a while after the queue shrinks, so
	// that it doesn't alternate between the two states.
	overloadCooldown = time.Second
)

// handshakeMessage queues WireGuard handshakes, cookie replies and the two
// messages carried inside the first session of a post-quantum exchange.
type handshakeMessage struct {
	control  *session // For an already authenticated ML-KEM message.
	kind     wire.Type
	datagram []byte
	source   netip.AddrPort
}

// queueHandshake has processHandshakes handle a message, unless too many are waiting.
func (d *Device) queueHandshake(message handshakeMessage) {
	select {
	case d.handshakes <- message:
	default:
		d.drop(d.log, queueFull, 1, "source", message.source)
	}
}

// processHandshakes handles queued messages one at a time until ctx is cancelled.
func (d *Device) processHandshakes(ctx context.Context) {
	guard := newGuard(d.identity.PublicKey())
	for {
		select {
		case <-ctx.Done():
			return
		case message := <-d.handshakes:
			d.processHandshake(message, guard)
		}
	}
}

func (d *Device) processHandshake(message handshakeMessage, guard *guard) {
	if s := message.control; s != nil {
		s.peer.receivedControl(s, message.source, message.datagram)
		return
	}
	if message.kind == wire.TypeCookieReply {
		d.processCookieReply(message)
		return
	}
	switch guard.inspect(message, len(d.handshakes)) {
	case admit:
		if message.kind == wire.TypeInitiation {
			d.processInitiation(message)
		} else {
			d.processResponse(message)
		}
	case challenge:
		d.sendCookieReply(guard.checker.Reply(message.datagram, message.source), message.source)
	case refuse:
		d.drop(d.log, refusedByGuard, 1, "source", message.source)
	}
}

func (d *Device) processInitiation(message handshakeMessage) {
	initiation, err := wire.ParseInitiation(message.datagram)
	if err != nil {
		return
	}
	handshake, err := noise.ReadInitiation(d.identity, initiation)
	if err != nil {
		d.drop(d.log, invalidHandshake, 1, "source", message.source, "error", err)
		return
	}
	p, known := d.peers.Load().byKey[handshake.Remote]
	if !known {
		d.drop(d.log, unknownPeer, 1, "source", message.source)
		return
	}
	p.receivedInitiation(handshake, initiation.Sender, message.source)
}

func (d *Device) processResponse(message handshakeMessage) {
	response, err := wire.ParseResponse(message.datagram)
	if err != nil {
		return
	}
	p := d.indices.peer(response.Receiver)
	if p == nil {
		d.drop(d.log, unexpected, 1, "source", message.source)
		return
	}
	p.receivedResponse(response, message.source)
}

func (d *Device) processCookieReply(message handshakeMessage) {
	reply, err := wire.ParseCookieReply(message.datagram)
	if err != nil {
		return
	}
	p := d.indices.peer(reply.Receiver)
	if p == nil {
		d.drop(d.log, unexpected, 1, "source", message.source)
		return
	}
	p.receivedCookieReply(reply)
}

func (d *Device) sendCookieReply(reply *wire.CookieReply, destination netip.AddrPort) {
	message := reply.Marshal()
	if err := d.conn.Send(message, len(message), destination); err != nil {
		d.log.Debug("datagram not sent", "endpoint", destination, "error", err)
		return
	}
	d.log.Debug("sent cookie reply", "destination", destination)
}

// guard decides which handshake messages are worth the cost of processing. Only
// processHandshakes uses it.
type guard struct {
	checker         *cookie.Checker
	limiter         ratelimit.Limiter
	overloadedUntil time.Time
}

// verdict is what to do with a handshake message.
type verdict int

const (
	refuse verdict = iota
	challenge
	admit
)

func newGuard(local noise.PublicKey) *guard {
	return &guard{checker: cookie.NewChecker(local)}
}

// inspect judges a message, given how many more are waiting behind it.
func (g *guard) inspect(message handshakeMessage, queued int) verdict {
	if !g.checker.CheckMAC1(message.datagram) {
		return refuse
	}
	if !g.overloaded(queued) {
		return admit
	}
	if !g.checker.CheckMAC2(message.datagram, message.source) {
		return challenge
	}
	// The source address is genuine, so limiting it can't hurt anyone else.
	if !g.limiter.Allow(message.source.Addr()) {
		return refuse
	}
	return admit
}

func (g *guard) overloaded(queued int) bool {
	now := time.Now()
	if queued >= overloadThreshold {
		g.overloadedUntil = now.Add(overloadCooldown)
	}
	return now.Before(g.overloadedUntil)
}
