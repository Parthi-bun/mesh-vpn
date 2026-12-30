package segment

import (
	"bytes"
	"encoding/binary"
	"iter"
)

// maxPacketSize is the size of the largest IP packet.
const maxPacketSize = 1<<16 - 1

// Packet is an IP packet in one or several parts.
type Packet struct {
	// Parts belong one behind the other. The first one begins with the headers.
	Parts [][]byte

	// SegmentSize is how much data each of the joined segments had. The last one may have had less. It
	// is zero, like everything below, if the packet is still what it was.
	SegmentSize int
	// TCPStart and DataStart are where the TCP header and the data begin. The TCP checksum isn't
	// complete, as in the packets that CompleteChecksum is for.
	TCPStart, DataStart int
}

// Join joins TCP segments that follow each other, and returns all other packets as they are. It needs
// no memory of its own, but changes the headers of the packets, and the slice.
//
// Segments are only joined if Split would turn the result into the same ones again. In particular,
// damaged ones stay alone, so whoever receives them can still see that.
func Join(packets [][]byte) iter.Seq[Packet] {
	return func(yield func(Packet) bool) {
		for len(packets) > 0 {
			count := countJoinable(packets)
			if !yield(join(packets[:count])) {
				return
			}
			packets = packets[count:]
		}
	}
}

// countJoinable returns how many of the packets, starting with the first, can be joined. It is at
// least one.
func countJoinable(packets [][]byte) int {
	first, ok := parse(packets[0])
	if !ok {
		return 1
	}
	size, last := len(first.packet), first
	for i, packet := range packets[1:] {
		next, ok := parse(packet)
		size += len(next.data)
		if !ok || size > maxPacketSize || !next.follows(last, first) {
			return i + 1
		}
		// This comes last because it takes the longest.
		if i == 0 && !first.isIntact() || !next.isIntact() {
			return i + 1
		}
		last = next
	}
	return len(packets)
}

// join joins packets that countJoinable has approved.
func join(packets [][]byte) Packet {
	if len(packets) == 1 {
		return Packet{Parts: packets}
	}
	first, _ := parse(packets[0])
	last, _ := parse(packets[len(packets)-1])
	size := len(first.packet)
	for i, packet := range packets[1:] {
		packets[i+1] = packet[first.dataStart:]
		size += len(packets[i+1])
	}
	setSize(first.packet, size, 0)
	first.tcp()[tcpFlags] = last.tcp()[tcpFlags]
	binary.NativeEndian.PutUint16(first.tcp()[ChecksumOffset:], fold(sumAddresses(first.packet, size-first.tcpStart)))
	return Packet{Parts: packets, SegmentSize: len(first.data), TCPStart: first.tcpStart, DataStart: first.dataStart}
}

// segment is a packet that contains a part of a connection's data, and nothing special.
type segment struct {
	packet, data        []byte
	tcpStart, dataStart int
}

// parse returns false if a packet can't be joined with any other.
func parse(packet []byte) (segment, bool) {
	var tcpStart int
	switch {
	case len(packet) >= ipv4HeaderSize && packet[0] == 4<<4|ipv4HeaderSize/4: // Without options.
		// Only fragments need the number that Split might change. This has to be a whole packet that
		// mustn't be divided into fragments.
		const dontFragment = 1 << 14
		if packet[9] != protocolTCP || binary.BigEndian.Uint16(packet[6:]) != dontFragment ||
			int(binary.BigEndian.Uint16(packet[2:])) != len(packet) || !isValid(add(0, packet[:ipv4HeaderSize])) {
			return segment{}, false
		}
		tcpStart = ipv4HeaderSize
	case len(packet) >= ipv6HeaderSize && isIPv6(packet):
		if packet[6] != protocolTCP || int(binary.BigEndian.Uint16(packet[4:])) != len(packet)-ipv6HeaderSize {
			return segment{}, false
		}
		tcpStart = ipv6HeaderSize
	default:
		return segment{}, false
	}
	dataStart, ok := findData(packet, tcpStart)
	if !ok || dataStart == len(packet) || packet[tcpStart+tcpFlags]&^flagPSH != flagACK {
		return segment{}, false
	}
	return segment{packet, packet[dataStart:], tcpStart, dataStart}, true
}

func (s segment) tcp() []byte { return s.packet[s.tcpStart:s.dataStart] }

func (s segment) sequence() uint32 { return binary.BigEndian.Uint32(s.tcp()[tcpSequence:]) }

// isIntact checks the TCP checksum.
func (s segment) isIntact() bool { return isValid(sumTCP(s.packet, s.tcpStart)) }

// follows reports whether a segment comes right after the last one, and has the same headers as the
// first. Only the last of several segments may be smaller, or have the flag that asks to pass on the
// data at once.
func (s segment) follows(last, first segment) bool {
	return s.sequence() == last.sequence()+uint32(len(last.data)) &&
		len(last.data) == len(first.data) && len(s.data) <= len(first.data) &&
		last.tcp()[tcpFlags]&flagPSH == 0 &&
		s.sameHeaders(first)
}

// sameHeaders compares everything that Split copies from one header into all the others.
func (s segment) sameHeaders(first segment) bool {
	if s.tcpStart != first.tcpStart || s.dataStart != first.dataStart {
		return false
	}
	same := func(from, to int) bool { return bytes.Equal(s.packet[from:to], first.packet[from:to]) }
	if s.tcpStart == ipv6HeaderSize {
		if !same(0, 4) || !same(6, ipv6HeaderSize) {
			return false
		}
	} else if !same(0, 2) || !same(8, 10) || !same(12, ipv4HeaderSize) {
		return false
	}
	return same(s.tcpStart, s.tcpStart+tcpSequence) &&
		same(s.tcpStart+tcpSequence+4, s.tcpStart+tcpFlags) &&
		same(s.tcpStart+tcpWindow, s.tcpStart+ChecksumOffset) &&
		same(s.tcpStart+ChecksumOffset+2, s.dataStart)
}
