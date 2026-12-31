package device

import (
	"bytes"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/cookie"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/wire"
)

const (
	// maxStagedPackets limits how many packets wait for a handshake to finish.
	maxStagedPackets = 128
	// minInitiationInterval limits how often a peer may start a handshake.
	minInitiationInterval = time.Second / 50
)

// peer is everything known about one peer.
//
// Methods documented as events lock mu themselves. All others expect the caller to
// hold it.
type peer struct {
	device    *Device
	log       *slog.Logger
	publicKey noise.PublicKey

	mu sync.Mutex
	// stopped means that the peer has been removed, or that the device has stopped. A
	// packet or message that was already on its way may still cause an event.
	stopped bool

	psk noise.PresharedKey
	pq  *upgrade // Non-nil for peers that require ML-KEM. Set once at creation.
	// endpoint is where the peer was last heard from. It starts as the configured one.
	endpoint, configuredEndpoint netip.AddrPort

	stamper *cookie.Stamper
	keys    keyring
	timers  timers

	lastSession time.Time
	// handshakes is how many have led to a session, and timeouts how many haven't been answered.
	handshakes, timeouts uint64

	received uint64
	sent     atomic.Uint64 // Not guarded by mu, because sending takes long.

	// pending is a handshake that this node started and that has no response yet.
	pending *pendingHandshake
	// nextInitiation is when this node may start another one.
	nextInitiation time.Time

	// The newest initiation accepted from the peer. Older ones are replays.
	newestInitiation       noise.Timestamp
	lastInitiationReceived time.Time

	// staged packets wait for a session to encrypt them, oldest first.
	staged [][]byte
	// buffer and nonce are reused for every message that is sent on its own.
	buffer []byte
	nonce  nonce
}

type pendingHandshake struct {
	index     uint32
	initiator *noise.Initiator
	exchanged bool // Using the key from the preceding control session.
}

func newPeer(d *Device, config PeerConfig) *peer {
	p := &peer{
		device:             d,
		log:                d.log.With("peer", config.PublicKey),
		publicKey:          config.PublicKey,
		psk:                config.PresharedKey,
		endpoint:           config.Endpoint,
		configuredEndpoint: config.Endpoint,
		stamper:            cookie.NewStamper(config.PublicKey),
	}
	if config.PostQuantum {
		p.pq = &upgrade{
			sendSecond: newTimer(p, p.sendSecondHandshake),
			expire:     newTimer(p, p.discardOffer),
		}
	}
	p.keys.retire = func(s *session) { d.indices.release(s.localIndex) }
	p.timers = newTimers(p, config.PersistentKeepalive)
	return p
}

// begin locks the peer for an event. If it returns false, the peer has stopped, isn't
// locked, and has to be left alone.
func (p *peer) begin() bool {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return false
	}
	return true
}

// start is the event that the device has started, or that the list of peers has been
// replaced while it is running.
func (p *peer) start() {
	if !p.begin() {
		return
	}
	defer p.mu.Unlock()
	if p.timers.persistentInterval > 0 && !p.timers.persistentKeepalive.pending() {
		p.sendKeepalive()
	}
}

// startOver is the event that the computer is in another network now, or was asleep for a while.
func (p *peer) startOver(slept time.Duration) {
	if !p.begin() {
		return
	}
	defer p.mu.Unlock()
	// The answer to a handshake would go to the old network. A session, on the other hand, can be
	// used from everywhere. It only has to be replaced if data has been waiting for an answer for
	// so long that a timer would have said so, but timers stand still during a sleep.
	repeat := p.timers.retryHandshake.pending() ||
		p.timers.replaceSession.pending() && slept >= keepaliveTimeout+rekeyTimeout
	if s := p.keys.current; s != nil && s.age() >= forgetKeysAfter {
		p.forgetKeys()
	}
	if repeat {
		// The peer would ignore this one if it came too soon after the last one. That may have waited
		// for a path, and left only now.
		const wait = 2 * minInitiationInterval
		p.nextInitiation = time.Now().Add(wait)
		p.timers.handshakeAttempts = 0
		p.timers.retryHandshake.reset(wait)
	}
}

// stop is the event that the device has stopped, or that the peer has been removed.
// There are no events after it.
func (p *peer) stop() {
	if !p.begin() {
		return
	}
	defer p.mu.Unlock()
	p.stopped = true
	p.timers.stopAll()
	p.forgetKeys()
	p.staged = nil
}

// update is the event that the configuration has been replaced. The current session stays
// in use, and a new preshared key counts from the next handshake.
func (p *peer) update(config PeerConfig) {
	if !p.begin() {
		return
	}
	defer p.mu.Unlock()
	p.psk = config.PresharedKey
	if config.Endpoint != p.configuredEndpoint {
		p.configuredEndpoint = config.Endpoint
		if config.Endpoint.IsValid() || p.device.fixedEndpoints {
			p.endpoint = config.Endpoint
		}
	}
	if config.PersistentKeepalive != p.timers.persistentInterval {
		p.timers.persistentInterval = config.PersistentKeepalive
		p.timers.persistentKeepalive.stop()
	}
}

// heardFrom notes where an authentic message has come from. The caller holds mu.
func (p *peer) heardFrom(source netip.AddrPort) {
	if !p.device.fixedEndpoints {
		p.endpoint = source
	}
}

func (p *peer) status() PeerStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	return PeerStatus{
		PublicKey:     p.publicKey,
		Endpoint:      p.endpoint,
		LastHandshake: p.lastSession,
		Handshakes:    p.handshakes,
		Timeouts:      p.timeouts,
		PostQuantum:   p.pq != nil && p.keys.current != nil && p.keys.current.canSend(),
		Sent:          p.sent.Load(),
		Received:      p.received,
	}
}

// sendPackets is the event that the operating system has packets for the peer. If they can leave now,
// each message in the batch gets a session, a number and a destination. Encrypting and sending them
// is up to the caller, because the peer shouldn't be locked for that long.
func (p *peer) sendPackets(batch *outgoing, messages []outgoingMessage) {
	if !p.begin() {
		return
	}
	defer p.mu.Unlock()
	if !p.endpoint.IsValid() {
		p.device.drop(p.log, noEndpoint, len(messages))
		return
	}
	s := p.keys.current
	if s == nil || !s.canSend() {
		for _, m := range messages {
			p.stage(batch.packet(m))
		}
		p.startHandshake()
		return
	}
	for i := range messages {
		m := &messages[i]
		m.session, m.counter, m.endpoint = s, s.takeCounter(), p.endpoint
	}
	p.transportSent(s, true)
}

// receivedTransport is the event that transport messages have arrived from the peer and proved to be
// authentic. It returns those that haven't arrived before.
func (p *peer) receivedTransport(s *session, source netip.AddrPort, messages []incomingMessage) []incomingMessage {
	if !p.begin() {
		return nil
	}
	defer p.mu.Unlock()
	if s.age() >= rejectAfterTime {
		p.device.drop(p.log, expired, len(messages), "source", source)
		return nil
	}
	messages = slices.DeleteFunc(messages, func(m incomingMessage) bool {
		if s.window.Accept(m.counter) {
			return false
		}
		p.device.drop(p.log, replayed, 1, "source", source)
		return true
	})
	if len(messages) == 0 || s.control {
		return messages // What a control session contains has an event of its own.
	}
	p.heardFrom(source)
	p.authenticatedReceived()
	for _, m := range messages {
		p.received += uint64(m.size)
		if len(m.content) > 0 {
			p.dataReceived()
		}
	}
	if p.keys.confirm(s) {
		// This node's own handshake isn't needed any more. If its response arrived much later,
		// the peer might have forgotten that session, and this one works.
		p.abandonPendingHandshake()
		p.sessionEstablished(s)
		p.transmitStaged(s)
	}
	if current := p.keys.current; current != nil && current.wantsRekeyAfterReceiving() {
		current.rekeyRequested = true
		p.startHandshake()
	}
	return messages
}

// receivedInitiation is the event that the peer has started a handshake.
func (p *peer) receivedInitiation(handshake *noise.Responder, sender uint32, source netip.AddrPort) {
	if !p.begin() {
		return
	}
	defer p.mu.Unlock()
	if !handshake.Timestamp.After(p.newestInitiation) {
		p.device.drop(p.log, replayedHandshake, 1, "source", source)
		return
	}
	if time.Since(p.lastInitiationReceived) < minInitiationInterval {
		p.device.drop(p.log, tooSoon, 1, "source", source)
		return
	}
	p.newestInitiation = handshake.Timestamp
	p.lastInitiationReceived = time.Now()

	index := p.device.indices.reserve(p)
	psk := p.psk
	if p.pq != nil {
		psk = p.answerKey(sender)
	}
	response, keys, err := handshake.Respond(psk, index)
	if err != nil {
		p.device.indices.release(index)
		p.log.Warn("can't respond to handshake", "error", err)
		return
	}
	s := newSession(p, keys, index, response.Receiver, false)
	if p.pq != nil && psk == (noise.PresharedKey{}) {
		p.awaitOffer(s, keys.Transcript)
	} else {
		p.keys.addAnswered(s)
	}
	p.device.indices.activate(s)
	p.heardFrom(source)

	p.sendHandshakeMessage(response.Marshal())
	p.sessionDerived()
	p.authenticatedReceived()
}

// receivedResponse is the event that something has answered a handshake that this
// node started.
func (p *peer) receivedResponse(response *wire.Response, source netip.AddrPort) {
	if !p.begin() {
		return
	}
	defer p.mu.Unlock()
	if p.pending == nil || p.pending.index != response.Receiver {
		p.device.drop(p.log, unexpected, 1, "source", source)
		return
	}
	keys, err := p.pending.initiator.Finish(response)
	if err != nil {
		p.device.drop(p.log, invalidHandshake, 1, "source", source, "error", err)
		return
	}
	s := newSession(p, keys, p.pending.index, response.Sender, true)
	control := p.pq != nil && !p.pending.exchanged
	p.pending = nil // The session has taken over the index.
	p.heardFrom(source)
	p.sessionDerived()
	p.authenticatedReceived()
	if control {
		p.sendOffer(s, keys.Transcript)
		return
	}
	p.device.indices.activate(s)
	p.keys.addInitiated(s)
	p.sessionEstablished(s)
	p.transmitStaged(s)
	if s.nextCounter == 0 {
		// The peer can't use the session until it receives something.
		p.transmit(s, nil)
	}
}

// receivedCookieReply is the event that the peer, or someone pretending to be the
// peer, wants proof of this node's address before it does a handshake.
func (p *peer) receivedCookieReply(reply *wire.CookieReply) {
	if !p.begin() {
		return
	}
	defer p.mu.Unlock()
	if err := p.stamper.ReadReply(reply); err != nil {
		p.device.drop(p.log, invalidHandshake, 1, "error", err)
		return
	}
	// The next attempt will include the cookie. Trying again right away would only
	// add to the peer's load.
	p.log.Debug("received cookie reply")
}

// startHandshake asks the peer for a new session.
func (p *peer) startHandshake() {
	p.timers.handshakeAttempts = 0
	p.sendInitiation()
}

// sendInitiation starts a handshake now or, if this node has sent a handshake message
// only a moment ago, once enough time has passed. Until then the peer's handshake may
// still succeed, which cancels this one.
func (p *peer) sendInitiation() {
	if wait := time.Until(p.nextInitiation); wait > 0 {
		if !p.timers.retryHandshake.pending() {
			p.timers.retryHandshake.reset(wait + jitter())
		}
		return
	}
	p.answerOverdue() // There may be something to send before the timer notices.
	p.abandonPendingHandshake()
	p.initiate(p.device.indices.reserve(p), p.psk, false)
}

func (p *peer) initiate(index uint32, psk noise.PresharedKey, exchanged bool) {
	now := noise.TimestampAt(time.Now())
	initiator, initiation, err := noise.Initiate(p.device.identity, p.publicKey, psk, index, now)
	if err != nil {
		p.device.indices.release(index)
		p.log.Warn("can't start handshake", "error", err)
		return
	}
	p.pending = &pendingHandshake{index: index, initiator: initiator, exchanged: exchanged}
	if !exchanged {
		p.timers.handshakeAttempts++
	}
	p.sendHandshakeMessage(initiation.Marshal())
	p.initiationSent()
}

func (p *peer) sendHandshakeMessage(message []byte) {
	p.stamper.Stamp(message)
	p.nextInitiation = time.Now().Add(rekeyTimeout)
	p.write(message, len(message), p.endpoint)
	p.authenticatedSent()
}

func (p *peer) abandonPendingHandshake() {
	if p.pq != nil {
		p.cancelOffer()
	}
	if p.pending != nil {
		p.device.indices.release(p.pending.index)
		p.pending = nil
	}
}

// sessionEstablished records that both sides are known to have the same keys.
func (p *peer) sessionEstablished(s *session) {
	role := "responder"
	if s.initiator {
		role = "initiator"
	}
	p.lastSession = time.Now()
	p.handshakes++
	details := []any{"role", role, "postQuantum", p.pq != nil}
	if !p.device.fixedEndpoints {
		details = append(details, "endpoint", p.endpoint)
	}
	p.log.Info("session established", details...)
	p.handshakeCompleted()
}

// stage keeps a copy of a packet until there is a session. If too many are waiting
// it drops the oldest, which is the least likely to still be wanted.
func (p *peer) stage(packet []byte) {
	if len(p.staged) == maxStagedPackets {
		p.device.drop(p.log, tooManyWaiting, 1)
		p.staged = p.staged[1:]
	}
	p.staged = append(p.staged, bytes.Clone(packet))
}

// transmitStaged sends what has been waiting for a session. That may have taken a while, so
// some of it may belong to another peer by now.
func (p *peer) transmitStaged(s *session) {
	for len(p.staged) > 0 && s.canSend() {
		packet := p.staged[0]
		p.staged = p.staged[1:]
		if p.device.owns(p, packet) {
			p.transmit(s, packet)
		}
	}
	if len(p.staged) > 0 {
		p.startHandshake()
	}
}

// sendKeepalive sends an empty message, starting a handshake first if necessary.
func (p *peer) sendKeepalive() {
	if !p.endpoint.IsValid() {
		return
	}
	if s := p.keys.current; s != nil && s.canSend() {
		p.transmit(s, nil)
		return
	}
	p.startHandshake()
}

// transmit encrypts and sends a packet, or a keepalive if it is empty.
func (p *peer) transmit(s *session, packet []byte) {
	message, content := appendMessage(p.buffer[:0], len(packet), p.device.mtu)
	copy(content, packet)
	s.seal(message, s.takeCounter(), &p.nonce)
	p.transmitSeries(message, len(message), p.endpoint)
	p.buffer = message
	p.transportSent(s, len(packet) > 0)
}

// transportSent notes that messages were sent, and starts to look for a new session in time.
func (p *peer) transportSent(s *session, hasData bool) {
	p.authenticatedSent()
	if s.control {
		return // Already covered by the handshake retry timer.
	}
	if hasData {
		p.dataSent()
	}
	if s.wantsRekeyAfterSending() {
		p.startHandshake()
	}
}

// transmitSeries sends transport messages of the same size. The caller needn't hold mu.
func (p *peer) transmitSeries(series []byte, size int, endpoint netip.AddrPort) {
	if p.write(series, size, endpoint) {
		p.sent.Add(uint64(len(series)))
	}
}

// write sends a series of datagrams and reports whether that worked. Failures are not fatal: IP
// doesn't promise delivery, and the network may be back in a moment. The caller needn't hold mu.
func (p *peer) write(series []byte, size int, endpoint netip.AddrPort) bool {
	err := p.device.conn.Send(series, size, endpoint)
	if err != nil {
		p.device.drop(p.log, notSent, (len(series)+size-1)/size, "endpoint", endpoint, "error", err)
	}
	return err == nil
}

// forgetKeys drops everything that could decrypt past or future messages.
func (p *peer) forgetKeys() {
	p.abandonPendingHandshake()
	if p.pq != nil {
		p.discardOffer()
	}
	p.keys.clear()
}
