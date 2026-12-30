// Package segment divides TCP packets that are too large for any network into segments, and joins such
// segments again.
//
// Operating systems like to handle up to 64 KiB of a connection at once, and leave it to the network
// hardware to divide them. Then everything before that is done once instead of 45 times. On the other
// side, the same happens in reverse. A TUN device takes the place of that hardware.
package segment

import (
	"encoding/binary"
	"errors"
)

const (
	ipv4HeaderSize = 20 // Without options.
	ipv6HeaderSize = 40
	minTCPSize     = 20 // Of the header, without options.

	protocolTCP = 6

	// Where the fields of a TCP header are.
	tcpSequence = 4
	tcpSize     = 12
	tcpFlags    = 13
	tcpWindow   = 14
	// ChecksumOffset is where the checksum is, counted from the start of the TCP header.
	ChecksumOffset = 16

	flagFIN = 1 << 0
	flagPSH = 1 << 3
	flagACK = 1 << 4
)

var errMalformed = errors.New("not a TCP packet that can be divided")

// Split divides a TCP packet into segments with at most size bytes of data. The TCP header begins at
// tcpStart. For each segment, Split calls add with its size, and copies the segment to where add says.
//
// The checksum of the large packet doesn't matter. Those of the segments are right.
func Split(packet []byte, tcpStart, size int, add func(size int) []byte) error {
	dataStart, ok := findData(packet, tcpStart)
	if !ok || size <= 0 {
		return errMalformed
	}
	data := packet[dataStart:]
	sequence := binary.BigEndian.Uint32(packet[tcpStart+tcpSequence:])
	for number := 0; ; number++ {
		part, isLast := data, len(data) <= size
		if !isLast {
			part = data[:size]
		}
		segment := add(dataStart + len(part))
		copy(segment, packet[:dataStart])
		copy(segment[dataStart:], part)

		tcp := segment[tcpStart:]
		binary.BigEndian.PutUint32(tcp[tcpSequence:], sequence)
		if !isLast {
			tcp[tcpFlags] &^= flagFIN | flagPSH // These are about the end of the data.
		}
		setSize(segment, len(segment), number)
		clear(tcp[ChecksumOffset:][:2])
		putChecksum(tcp[ChecksumOffset:], sumTCP(segment, tcpStart))
		if isLast {
			return nil
		}
		data = data[size:]
		sequence += uint32(size)
	}
}

// findData returns where the data of a TCP packet begins, or false if the headers before it are
// incomplete or contradict each other.
func findData(packet []byte, tcpStart int) (dataStart int, ok bool) {
	if tcpStart < ipv4HeaderSize || len(packet) < tcpStart+minTCPSize {
		return 0, false
	}
	switch packet[0] >> 4 {
	case 4:
		ok = tcpStart == int(packet[0]&0xf)*4
	case 6:
		ok = tcpStart >= ipv6HeaderSize // Other headers can be in between.
	}
	size := int(packet[tcpStart+tcpSize]>>4) * 4
	return tcpStart + size, ok && size >= minTCPSize && tcpStart+size <= len(packet)
}

func isIPv6(packet []byte) bool { return packet[0]>>4 == 6 }

// setSize writes the size of a packet into its IP header. If the packet is one of several segments, the
// header also gets a number of its own, but only in IPv4.
func setSize(packet []byte, size, number int) {
	if isIPv6(packet) {
		binary.BigEndian.PutUint16(packet[4:], uint16(size-ipv6HeaderSize))
		return
	}
	header := packet[:int(packet[0]&0xf)*4]
	binary.BigEndian.PutUint16(header[2:], uint16(size))
	binary.BigEndian.PutUint16(header[4:], binary.BigEndian.Uint16(header[4:])+uint16(number))
	clear(header[10:12])
	putChecksum(header[10:], add(0, header))
}

// sumTCP adds up everything that a TCP checksum covers, including the checksum itself.
func sumTCP(packet []byte, tcpStart int) uint64 {
	return add(sumAddresses(packet, len(packet)-tcpStart), packet[tcpStart:])
}

// sumAddresses adds up what a TCP checksum covers besides the TCP header and the data.
func sumAddresses(packet []byte, tcpSize int) uint64 {
	addresses := packet[12:20]
	if isIPv6(packet) {
		addresses = packet[8:40]
	}
	var rest [8]byte
	binary.BigEndian.PutUint32(rest[:], uint32(tcpSize))
	rest[7] = protocolTCP
	return add(add(0, rest[:]), addresses)
}
