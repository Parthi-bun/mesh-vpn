package device

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"

	"meshvpn/internal/packet"
	"meshvpn/internal/pq"
	"meshvpn/internal/udp"
	"meshvpn/internal/wire"
)

// incoming is a series of datagrams on their way from the network to the operating system.
type incoming struct {
	device   *Device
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

// carryIncoming passes the packets that arrive from the network to the operating system.
func (d *Device) carryIncoming() error {
	buffer := make([]byte, udp.MaxSeries)
	batch := incoming{device: d}
	for {
		n, size, source, err := d.conn.Receive(buffer)
		if err != nil {
			return fmt.Errorf("read from network: %w", err)
		}
		batch.open(buffer[:n], size, source)
		batch.deliver()
	}
}

// Receive handles a datagram that hasn't arrived through the [Conn]. It may overwrite the datagram,
// but doesn't keep it.
func (d *Device) Receive(datagram []byte, source netip.AddrPort) {
	if len(datagram) == 0 {
		return
	}
	batch := incoming{device: d}
	batch.open(datagram, len(datagram), source)
	batch.deliver()
}

// open decrypts a series of datagrams in place, and queues the handshake messages among them.
func (b *incoming) open(series []byte, size int, source netip.AddrPort) {
	b.messages, b.packets = b.messages[:0], b.packets[:0]
	for datagram := range slices.Chunk(series, size) {
		kind, err := wire.Classify(datagram)
		switch {
		case err != nil:
			b.device.log.Debug("dropped datagram", "source", source, "reason", err)
		case kind == wire.TypeTransport:
			b.openTransport(datagram, source)
		default:
			b.device.queueHandshake(handshakeMessage{kind: kind, datagram: bytes.Clone(datagram), source: source})
		}
	}
	sameSession := func(run []incomingMessage, next incomingMessage) bool { return next.session == run[0].session }
	for messages := range runs(b.messages, sameSession) {
		s := messages[0].session
		for _, m := range s.peer.receivedTransport(s, source, messages) {
			if s.control {
				b.device.queueControl(m, source)
			} else if packet := b.device.unwrap(m.content, s.peer); packet != nil {
				b.packets = append(b.packets, packet)
			}
		}
	}
}

// openTransport decrypts a transport message.
func (b *incoming) openTransport(datagram []byte, source netip.AddrPort) {
	message, err := wire.ParseTransport(datagram)
	if err != nil {
		return
	}
	s := b.device.indices.session(message.Receiver)
	if s == nil {
		b.device.log.Debug("dropped transport message", "source", source, "reason", "unknown session")
		return
	}
	content, err := s.open(message, &b.nonce)
	if err != nil {
		s.peer.log.Debug("dropped transport message", "source", source, "reason", err)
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
func (d *Device) unwrap(content []byte, p *peer) []byte {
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
	if d.filter != nil && !d.filter.Incoming(p.publicKey, packet) {
		p.log.Debug("dropped incoming packet", "reason", "refused by filter", "address", header.Source)
		return nil
	}
	return packet
}

// deliver passes the packets on to the operating system.
func (b *incoming) deliver() {
	if len(b.packets) == 0 {
		return
	}
	if err := b.device.tun.Write(b.packets); err != nil {
		b.device.log.Debug("dropped incoming packets", "reason", err)
	}
}
