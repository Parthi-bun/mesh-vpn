package device

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"meshvpn/internal/packet"
	"meshvpn/internal/pq"
	"meshvpn/internal/udp"
	"meshvpn/internal/wire"
)

// incoming is a series of datagrams on their way from the network to the operating system.
type incoming struct {
	device *Device
	source netip.AddrPort
	series []byte
	size   int // Of the datagrams in the series.

	buffer   []byte
	messages []incomingMessage
	packets  [][]byte // What the operating system will receive.
	nonce    nonce
}

// incomingMessage is a transport message that has proved to be authentic.
type incomingMessage struct {
	session *session
	counter uint64
	size    int // The whole datagram's.
	// content is a packet that may end in padding, nothing in a keepalive, or a part of a
	// post-quantum exchange.
	content []byte
}

// Receive handles a datagram that hasn't arrived through the [Conn]. It may overwrite the datagram,
// but doesn't keep it.
func (d *Device) Receive(datagram []byte, source netip.AddrPort) {
	if len(datagram) == 0 {
		return
	}
	batch := incoming{device: d, source: source, series: datagram, size: len(datagram)}
	batch.process()
	batch.write()
}

func (b *incoming) read() (isLarge bool, err error) {
	if b.buffer == nil {
		b.buffer = make([]byte, udp.MaxSeries)
	}
	n, size, source, err := b.device.conn.Receive(b.buffer)
	if err != nil {
		return false, fmt.Errorf("read from network: %w", err)
	}
	b.series, b.size, b.source = b.buffer[:n], size, source
	return n >= largeBatch, nil
}

// process decrypts the datagrams where they are, and queues the handshake messages among them.
func (b *incoming) process() {
	b.messages = b.messages[:0]
	for datagram := range slices.Chunk(b.series, b.size) {
		kind, err := wire.Classify(datagram)
		switch {
		case err != nil:
			b.device.log.Debug("dropped datagram", "source", b.source, "reason", err)
		case kind == wire.TypeTransport:
			b.open(datagram)
		default:
			b.device.queueHandshake(handshakeMessage{kind: kind, datagram: bytes.Clone(datagram), source: b.source})
		}
	}
}

// open decrypts a transport message.
func (b *incoming) open(datagram []byte) {
	message, err := wire.ParseTransport(datagram)
	if err != nil {
		return
	}
	s := b.device.indices.session(message.Receiver)
	if s == nil {
		b.device.log.Debug("dropped transport message", "source", b.source, "reason", "unknown session")
		return
	}
	content, err := s.open(message, &b.nonce)
	if err != nil {
		s.peer.log.Debug("dropped transport message", "source", b.source, "reason", err)
		return
	}
	b.messages = append(b.messages, incomingMessage{s, message.Counter, len(datagram), content})
}

// queueControl queues a part of a post-quantum exchange. Its session can never deliver a packet, even
// after the peer has established a data session. The exchange would take too long to do it here.
func (d *Device) queueControl(m incomingMessage, source netip.AddrPort) {
	if len(m.content) == pq.OfferSize || len(m.content) == pq.AnswerSize {
		d.queueHandshake(handshakeMessage{control: m.session, datagram: bytes.Clone(m.content), source: source})
	}
}

// unwrap returns the packet that a message from a peer contains, without padding, or nil if there is
// none that the operating system may receive.
func (d *Device) unwrap(content []byte, p *peer, now time.Time) []byte {
	if len(content) == 0 {
		return nil // This is a keepalive.
	}
	header, err := packet.Parse(content)
	if err != nil {
		p.log.Debug("dropped incoming packet", "reason", err)
		return nil
	}
	// The peer has proven who it is, but not that it may use this address.
	if owner, ok := d.peers.Load().routes.Lookup(header.Source); !ok || owner != p {
		p.log.Debug("dropped incoming packet", "reason", "source address isn't allowed", "address", header.Source)
		return nil
	}
	packet := content[:header.Length]
	if d.filter != nil && !d.filter.Incoming(p.publicKey, packet, now) {
		p.log.Debug("dropped incoming packet", "reason", "refused by filter", "address", header.Source)
		return nil
	}
	return packet
}

// write passes the packets on to the operating system. It also does everything before that for which the
// order counts. The filter, for example, only recognises the fragments of a large packet if it has seen
// the first one.
func (b *incoming) write() {
	b.packets = b.packets[:0]
	now := time.Now()
	sameSession := func(run []incomingMessage, next incomingMessage) bool { return next.session == run[0].session }
	for messages := range runs(b.messages, sameSession) {
		s := messages[0].session
		for _, m := range s.peer.receivedTransport(s, b.source, messages) {
			if s.control {
				b.device.queueControl(m, b.source)
			} else if packet := b.device.unwrap(m.content, s.peer, now); packet != nil {
				b.packets = append(b.packets, packet)
			}
		}
	}
	clear(b.messages) // Nobody knows when the next batch comes. Until then, sessions may have to be forgotten.
	if len(b.packets) == 0 {
		return
	}
	if err := b.device.tun.Write(b.packets); err != nil {
		b.device.log.Debug("dropped incoming packets", "reason", err)
	}
}
