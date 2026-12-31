package paths

import (
	"bytes"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/probe"
	"github.com/Parthi-bun/mesh-vpn/internal/wire"
)

const (
	// punchInterval is how often to ping a candidate. It takes several pings, because the
	// first ones often only open a NAT. A NAT may also need a moment to sort itself out
	// after two pings have crossed in it.
	punchInterval = 200 * time.Millisecond
	// pingInterval is how often to ping a path that works. That also keeps NATs on the way
	// from forgetting it, which some do after 30 seconds.
	pingInterval = time.Second

	// If a path has been silent for doubtAfter, the search for another one begins. Until there
	// is one, datagrams also go through the relay, just in case. The tunnel ignores whatever
	// arrives twice. After deadAfter, the path is given up. The same time is how long a
	// candidate has to give a first answer.
	doubtAfter = 2500 * time.Millisecond
	deadAfter  = 5 * time.Second

	// Some networks let pings through, but not WireGuard. The tunnel notices when it gets no
	// answers for 15 seconds, and starts a new handshake. It normally does that only every two
	// minutes. So if the last handshake was less than rekeyInterval ago, direct paths are
	// distrusted for a while, and datagrams go through the relay as well. Handshakes with less
	// than retryInterval in between are attempts at the same one.
	retryInterval = 10 * time.Second
	rekeyInterval = time.Minute
	distrustFor   = 10 * time.Minute

	// idleAfter is how long to keep paths to a peer without having anything to send to it.
	idleAfter = 2 * time.Minute

	// While there is no direct path, the search is repeated, less and less often.
	minOfferInterval = 5 * time.Second
	maxOfferInterval = time.Minute

	// maxPaths keeps a hostile member from having this node ping half the internet, and
	// minMoveInterval from having it start over all the time. Nobody can join another network any
	// faster.
	maxPaths        = 2 * probe.MaxAddresses
	minMoveInterval = time.Second

	// earlierWeight is how much earlier measurements of the latency count, compared to the latest one.
	earlierWeight = 0.75
)

// path is an address of a peer, together with what is known about it.
type path struct {
	address netip.AddrPort
	// proven means that the peer has answered from here. Until then, it is a candidate.
	proven  bool
	latency time.Duration
	// lead is how much faster than the current path this one is. Like the latency, it is an average in which
	// the latest pings count most.
	lead time.Duration
	// sent is when the last ping with an answer was sent, and took is how long that answer took.
	sent time.Time
	took time.Duration
	// lastAnswer is when the last answer arrived or, before the first, when the address was
	// found.
	lastAnswer time.Time
	nextPing   time.Time
	hurry      bool                   // Whether to send the next ping at once.
	hurried    bool                   // Whether the last one was sent early.
	pings      map[probe.ID]time.Time // Those without an answer, and when they were sent.
}

func (p *path) silent(now time.Time) time.Duration { return now.Sub(p.lastAnswer) }

// inDoubt reports whether a path that used to work may have stopped working.
func (p *path) inDoubt(now time.Time) bool { return p.silent(now) >= doubtAfter }

// works reports whether a path can be relied on.
func (p *path) works(now time.Time) bool { return p.proven && !p.inDoubt(now) }

// question puts a path in doubt. Only the answers to later pings count. The path doesn't get any more
// time by that, or addresses from earlier networks would pile up while a peer moves around.
func (p *path) question(now time.Time) {
	if inDoubt := now.Add(-doubtAfter); p.proven && p.lastAnswer.After(inDoubt) {
		p.lastAnswer = inDoubt
	}
	p.nextPing = now
	clear(p.pings)
}

// peer is everything known about the ways to one peer.
//
// All of its work happens in step, which does whatever is due. Events change what is known and
// then call it, and while the peer is awake, a timer does the same at least once per second.
type peer struct {
	conn    *Conn
	log     *slog.Logger
	key     noise.PublicKey
	standIn netip.AddrPort
	probes  *probe.Channel // Nil if the peer's key can't be used for this.

	mu      sync.Mutex
	stopped bool
	timer   *time.Timer

	// lastUsed is when the tunnel last sent something.
	lastUsed time.Time
	// helpUntil is how long to stay awake because the peer is looking for a path.
	helpUntil time.Time

	paths   map[netip.AddrPort]*path
	current *path          // Nil if datagrams go through the relay.
	last    netip.AddrPort // The last path that was proven. It may be from before a restart.
	heard   netip.AddrPort // Where the last ping came from. Nothing is proven about it.
	network probe.Network  // The one that the peer is in, or zero if it hasn't said so yet.
	movedAt time.Time      // When the peer has last got into another network.
	since   time.Time      // When the search for a direct path began.
	search  time.Duration  // How long it took.

	nextOffer     time.Time
	offerInterval time.Duration

	lastHandshake time.Time // When the tunnel last started one, or answered one.
	distrustUntil time.Time

	// relaySent and relayReceived count bytes. The second one isn't guarded by mu.
	relaySent     uint64
	relayReceived atomic.Uint64

	// held is the last datagram, or the first of the last series, if there was neither a relay nor a
	// direct path that can be relied on. It is most likely the beginning of a handshake, which
	// would take seconds to repeat. tried means that it was sent nevertheless, to where the peer may
	// still be.
	held  []byte
	tried bool
}

func newPeer(c *Conn, key noise.PublicKey, standIn netip.AddrPort) *peer {
	p := &peer{
		conn:    c,
		log:     c.log.With("peer", key),
		key:     key,
		standIn: standIn,
		paths:   make(map[netip.AddrPort]*path),
	}
	var err error
	if p.probes, err = probe.NewChannel(c.config.Identity, key); err != nil {
		p.log.Warn("can only use the relay", "reason", err)
	}
	p.timer = time.AfterFunc(time.Hour, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.step()
	})
	p.timer.Stop()
	return p
}

func (p *peer) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopped = true
	p.sleep()
}

func (p *peer) remember(address netip.AddrPort) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.last.IsValid() {
		p.last = address
	}
}

func (p *peer) remembered() netip.AddrPort {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.last
}

func (p *peer) route() Route {
	p.mu.Lock()
	defer p.mu.Unlock()
	route := Route{InUse: p.inUse(time.Now()), RelaySent: p.relaySent, RelayReceived: p.relayReceived.Load()}
	if p.current != nil {
		route.Direct, route.Latency, route.Search = p.current.address, p.current.latency, p.search
	}
	return route
}

// Events. They lock mu.

// send is the event that the tunnel has a series of datagrams for the peer. It never fails: like any
// network, it may lose some of them.
func (p *peer) send(series []byte, size int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return
	}
	now := time.Now()
	wasInUse := p.inUse(now)
	p.wake(now)
	p.lastUsed = now
	if !wasInUse {
		p.searchNow(now)
		p.step()
	}
	tried, reliable := false, false
	if isHandshake(series) { // These always come alone.
		p.noteHandshake(now)
		if p.needsPath(now) && p.heard.IsValid() {
			// This may be the answer to a handshake that came from there. After waking up, a peer
			// often finds this node before it is connected to the relay again.
			tried = p.conn.sendDirect(p.heard, series)
		}
	}
	if p.current != nil && p.conn.sendSeries(p.current.address, series, size) {
		tried, reliable = true, !p.current.inDoubt(now)
	}
	p.discardHeld() // These datagrams are newer.
	if reliable && !now.Before(p.distrustUntil) {
		return
	}
	if !reliable && !p.conn.HasRelay() {
		p.held, p.tried = bytes.Clone(series[:size]), tried
		series = series[size:]
	}
	for datagram := range slices.Chunk(series, size) {
		if !p.sendRelayed(datagram) && !tried {
			p.conn.lost.Add(1)
		}
	}
}

// receiveProbe is the event that a probe has arrived, directly from an address or, if that
// isn't valid, through the relay.
func (p *peer) receiveProbe(datagram []byte, source netip.AddrPort) {
	message, err := p.probes.Open(datagram)
	if err != nil {
		p.log.Debug("dropped probe", "source", source, "reason", err)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return
	}
	now := time.Now()
	switch message := message.(type) {
	case probe.Ping:
		if !source.IsValid() {
			return // Pings are about direct paths.
		}
		p.conn.sendDirect(source, p.probes.Seal(probe.Pong{ID: message.ID}))
		p.noteNetwork(message.Network, now)
		// The peer may be here without knowing it, if its NAT has picked a new port.
		p.heard = source
		if p.awake(now) {
			p.try(source, now)
		}
	case probe.Pong:
		p.answered(message.ID, now)
	case probe.Offer:
		p.wake(now)
		p.helpUntil = now.Add(deadAfter)
		p.noteNetwork(message.Network, now)
		if message.WantsReply { // First, because this also finds out which addresses are its own.
			p.offer(false)
			// The peer knows everything now, so there is no hurry to tell it again.
			if soon := now.Add(minOfferInterval); p.nextOffer.Before(soon) {
				p.nextOffer = soon
			}
		}
		for _, address := range message.Addresses {
			p.try(address, now)
		}
	}
	p.step()
}

// relayConnected is the event that there is a relay now.
func (p *peer) relayConnected() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if now := time.Now(); p.inUse(now) && p.needsPath(now) {
		p.searchNow(now)
		p.step()
	}
	// This comes second, because the peer's answer has to find this node. If it has moved, the
	// search tells the peer so.
	if p.held != nil && p.sendRelayed(p.held) {
		p.held = nil
	}
}

// addressChanged is the event that this node has a new external address.
func (p *peer) addressChanged() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if now := time.Now(); p.awake(now) {
		p.offer(p.needsPath(now))
	}
}

// moved is the event that this node is in another network now, or was asleep for a while.
func (p *peer) moved() {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if isHandshake(p.held) {
		p.discardHeld() // The tunnel starts over as well. Its next handshake must not come right after this one.
	}
	p.questionPaths(now)
	for _, path := range p.paths {
		if !path.proven {
			path.lastAnswer = now // This candidate gets a new chance, because it may work from here.
		}
	}
	if p.awake(now) {
		p.searchNow(now)
		p.step()
	}
}

// The rest expects mu to be held.

func (p *peer) inUse(now time.Time) bool {
	return !p.stopped && !p.lastUsed.IsZero() && now.Sub(p.lastUsed) < idleAfter
}

// awake reports whether to look after the paths to this peer.
func (p *peer) awake(now time.Time) bool {
	return p.inUse(now) || !p.stopped && now.Before(p.helpUntil)
}

// wake notes when the search for a path began. Call it before anything that keeps the peer
// awake, whether that is something to send or a request for help.
func (p *peer) wake(now time.Time) {
	if !p.awake(now) {
		p.since = now
	}
}

// needsPath reports whether there is no direct path, or none that can be relied on.
func (p *peer) needsPath(now time.Time) bool { return p.current == nil || p.current.inDoubt(now) }

// noteNetwork finds out whether the peer has moved to another network.
func (p *peer) noteNetwork(network probe.Network, now time.Time) {
	if network <= p.network {
		return // Also if this message is older than others, and was slow.
	}
	if p.network != 0 {
		if now.Sub(p.movedAt) < minMoveInterval {
			return // If it is true, the next message will say so again.
		}
		p.movedAt = now
		p.log.Info("peer is in another network now")
		p.questionPaths(now)
	}
	p.network = network
}

// questionPaths has all paths prove themselves again, because one of the two nodes has moved.
// What the tunnel's handshakes have shown was about the old network as well.
func (p *peer) questionPaths(now time.Time) {
	for _, path := range p.paths {
		path.question(now)
	}
	p.lastHandshake, p.distrustUntil = time.Time{}, time.Time{}
}

// noteHandshake finds out whether the tunnel works, by how often it needs a handshake.
func (p *peer) noteHandshake(now time.Time) {
	since := now.Sub(p.lastHandshake)
	if since < retryInterval {
		return
	}
	p.lastHandshake = now
	if p.current != nil && since < rekeyInterval {
		p.log.Info("direct path doesn't seem to work for the tunnel, using the relay as well", "address", p.current.address)
		p.distrustUntil = now.Add(distrustFor)
	}
}

// sendRelayed reports whether the relay has taken a datagram from the tunnel.
func (p *peer) sendRelayed(datagram []byte) bool {
	if !p.conn.sendRelayed(p.key, datagram) {
		return false
	}
	p.relaySent += uint64(len(datagram))
	return true
}

// discardHeld gives up the datagram that is held, if there is one.
func (p *peer) discardHeld() {
	if p.held != nil && !p.tried {
		p.conn.lost.Add(1)
	}
	p.held = nil
}

// isHandshake reports whether a datagram from the tunnel is a part of a handshake.
func isHandshake(datagram []byte) bool {
	kind, err := wire.Classify(datagram)
	return err == nil && kind != wire.TypeTransport
}

// step does whatever is due.
func (p *peer) step() {
	now := time.Now()
	if !p.awake(now) {
		p.sleep()
		return
	}
	maps.DeleteFunc(p.paths, func(_ netip.AddrPort, path *path) bool {
		return path.silent(now) >= deadAfter
	})
	p.use(choose(p.current, p.paths, now), now)
	if p.held != nil && !p.needsPath(now) {
		if p.conn.sendDirect(p.current.address, p.held) {
			p.tried = true
		}
		p.discardHeld()
	}

	// Only the side that has something to send keeps searching. If both did it for the sake
	// of the other, neither would ever stop.
	if p.needsPath(now) && p.inUse(now) && !now.Before(p.nextOffer) {
		p.lookForPeer(now)
	}

	// If it is time to ping a path that works, all others that work are pinged as well, so that compare can
	// use the answers.
	round := false
	for _, path := range p.paths {
		round = round || path.works(now) && !now.Before(path.nextPing)
	}
	next := now.Add(pingInterval)
	for _, path := range p.paths {
		if path.hurry || !now.Before(path.nextPing) || round && path.works(now) {
			p.ping(path, now)
		}
		if path.nextPing.Before(next) {
			next = path.nextPing
		}
	}
	p.timer.Reset(next.Sub(now))
}

// lookForPeer begins a search wherever the peer might be: where it was, and where it says that
// it is. Without a relay, the former is the only chance.
func (p *peer) lookForPeer(now time.Time) {
	p.try(p.last, now)
	p.try(p.heard, now)
	p.offer(true)
	p.nextOffer = now.Add(p.offerInterval)
	p.offerInterval = min(2*p.offerInterval, maxOfferInterval)
}

// sleep forgets all paths. While nothing is sent, NATs forget them as well.
func (p *peer) sleep() {
	p.timer.Stop()
	clear(p.paths)
	p.current = nil
	p.discardHeld()
}

// use changes the path that datagrams take.
func (p *peer) use(next *path, now time.Time) {
	previous := p.current
	if next == previous {
		return
	}
	p.current = next
	if next == nil {
		p.log.Info("direct path lost, using the relay", "address", previous.address)
		p.since = now
		p.searchNow(now)
		notify(p.conn.lookAgain) // The reason may be that this node has moved.
		return
	}
	p.last = next.address
	for _, path := range p.paths {
		path.lead = 0 // It was about the previous path.
	}
	if previous == nil {
		p.search = now.Sub(p.since)
		p.log.Info("direct path found", "address", next.address, "latency", next.latency, "after", p.search)
	} else {
		p.log.Info("direct path changed", "from", previous.address, "to", next.address, "latency", next.latency)
	}
	notify(p.conn.found)
}

// searchNow makes the next step begin a new search.
func (p *peer) searchNow(now time.Time) {
	p.nextOffer, p.offerInterval = now, minOfferInterval
}

// offer tells the peer where this node might be reachable.
func (p *peer) offer(wantsReply bool) {
	if p.probes == nil {
		return
	}
	offer := probe.Offer{Network: p.conn.currentNetwork(), Addresses: p.conn.candidates(), WantsReply: wantsReply}
	p.conn.sendRelayed(p.key, p.probes.Seal(offer))
}

// try makes an address a candidate, and has it pinged at once.
//
// If it already is a candidate, there is news about it, which often means that a ping would
// get through now. But only every other ping may be early. Otherwise a peer could have this
// node send as many as it likes, and two nodes could keep each other busy.
func (p *peer) try(address netip.AddrPort, now time.Time) {
	if known := p.paths[address]; known != nil {
		if !known.proven && !known.hurried {
			known.hurry = true
		}
		return
	}
	if p.probes == nil || !p.conn.usable(address) || p.conn.isOwn(address) || len(p.paths) >= maxPaths {
		return
	}
	p.paths[address] = &path{
		address:    address,
		lastAnswer: now,
		nextPing:   now,
		pings:      make(map[probe.ID]time.Time),
	}
}

func (p *peer) ping(path *path, now time.Time) {
	id := probe.NewID()
	path.pings[id] = now
	path.hurry, path.hurried = false, path.hurry
	path.nextPing = now.Add(punchInterval)
	if path.works(now) {
		path.nextPing = now.Add(pingInterval)
	}
	p.conn.sendDirect(path.address, p.probes.Seal(probe.Ping{ID: id, Network: p.conn.currentNetwork()}))
}

// answered notes that the peer has answered a ping. That it came from the address that was
// pinged isn't required: what counts is that the ping got there.
func (p *peer) answered(id probe.ID, now time.Time) {
	for _, path := range p.paths {
		sent, ok := path.pings[id]
		if !ok {
			continue
		}
		path.sent, path.took = sent, now.Sub(sent)
		if path.proven {
			path.latency = average(path.latency, path.took)
		} else {
			path.proven, path.latency = true, path.took
		}
		path.lastAnswer, path.nextPing = now, now.Add(pingInterval)
		clear(path.pings) // Later answers would say nothing new.
		p.compare(path)
		return
	}
}

// compare finds out how much faster than the current path the others are, after one of them has been answered.
//
// Only pings that were sent at the same moment count. When a link is busy, packets have to wait on every path
// that uses it. So a path that was last pinged before that would seem to be faster, but only until it is used.
func (p *peer) compare(answered *path) {
	for _, path := range p.paths {
		if p.current != nil && (answered == path || answered == p.current) && path.sent.Equal(p.current.sent) {
			path.lead = average(path.lead, p.current.took-path.took)
		}
	}
}

// average adds a new measurement to the average of the earlier ones.
func average(earlier, latest time.Duration) time.Duration {
	return time.Duration(earlierWeight*float64(earlier) + (1-earlierWeight)*float64(latest))
}
