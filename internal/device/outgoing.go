package device

import (
	"fmt"
	"net/netip"
	"time"

	"meshvpn/internal/packet"
	"meshvpn/internal/wire"
)

// outgoing is a batch of packets on their way from the operating system to the peers. Each of them
// gets room for what will surround it, so it turns into a datagram without moving in memory. That
// leaves the datagrams one behind the other, ready to be sent together.
type outgoing struct {
	device   *Device
	memory   []byte
	messages []outgoingMessage
	nonce    nonce
}

// outgoingMessage is a packet that turns into a transport message.
type outgoingMessage struct {
	start, end int // Where the message is in the memory of the batch.
	size       int // The packet's, without padding.

	// peer is who the packet is for, or nil if it has been dropped.
	peer *peer
	// The peer decides on the rest when the packet can leave. Until then, the session is nil.
	session  *session
	counter  uint64
	endpoint netip.AddrPort
}

func (b *outgoing) read() (isLarge bool, err error) {
	b.memory, b.messages = b.memory[:0], b.messages[:0]
	if err := b.device.tun.Read(b.add); err != nil {
		return false, fmt.Errorf("read from tunnel device: %w", err)
	}
	b.route()
	return len(b.memory) >= largeBatch, nil
}

// add returns room for another packet. It is only valid until the next call.
func (b *outgoing) add(size int) (packet []byte) {
	start := len(b.memory)
	b.memory, packet = appendMessage(b.memory, size, b.device.mtu)
	b.messages = append(b.messages, outgoingMessage{start: start, end: len(b.memory), size: size})
	return packet
}

func (b *outgoing) packet(m outgoingMessage) []byte {
	return b.memory[m.start+wire.TransportHeaderSize:][:m.size]
}

// route finds the peer for each packet, and has it decide on the rest.
func (b *outgoing) route() {
	now := time.Now()
	for i, m := range b.messages {
		b.messages[i].peer = b.device.recipient(b.packet(m), now)
	}
	samePeer := func(run []outgoingMessage, next outgoingMessage) bool { return next.peer == run[0].peer }
	for messages := range runs(b.messages, samePeer) {
		if p := messages[0].peer; p != nil {
			p.sendPackets(b, messages)
		}
	}
}

// recipient returns the peer that may receive a packet, or nil if there is none.
func (d *Device) recipient(data []byte, now time.Time) *peer {
	header, err := packet.Parse(data)
	if err != nil {
		d.log.Debug("dropped outgoing packet", "reason", err)
		return nil
	}
	p, ok := d.peers.Load().routes.Lookup(header.Destination)
	if !ok {
		d.log.Debug("dropped outgoing packet", "reason", "no peer has this address", "destination", header.Destination)
		return nil
	}
	if d.filter != nil && !d.filter.Outgoing(p.publicKey, data, now) {
		p.log.Debug("dropped outgoing packet", "reason", "refused by filter", "destination", header.Destination)
		return nil
	}
	return p
}

// process encrypts the packets that can leave.
func (b *outgoing) process() {
	for _, m := range b.messages {
		if m.session != nil {
			m.session.seal(b.memory[m.start:m.end], m.counter, &b.nonce)
		}
	}
}

// write sends all datagrams, as many as possible together.
func (b *outgoing) write() {
	for series := range runs(b.messages, isSeries) {
		first, last := series[0], series[len(series)-1]
		if first.session != nil {
			first.peer.transmitSeries(b.memory[first.start:last.end], first.end-first.start, first.endpoint)
		}
	}
	clear(b.messages) // As with incoming batches, sessions may have to be forgotten before the next one.
}

// isSeries reports whether the next datagram can be sent together with those before it. They need the
// same size, except that the last one may be shorter.
func isSeries(datagrams []outgoingMessage, next outgoingMessage) bool {
	size := func(m outgoingMessage) int { return m.end - m.start }
	first, last := datagrams[0], datagrams[len(datagrams)-1]
	return next.session == first.session && next.endpoint == first.endpoint &&
		size(last) == size(first) && size(next) <= size(first)
}
