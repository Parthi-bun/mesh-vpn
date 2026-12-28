// Package packet reads the few IP header fields that a tunnel needs.
package packet

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	ipv4HeaderSize = 20
	ipv6HeaderSize = 40
)

// ErrInvalid reports data that is not a complete IP packet.
var ErrInvalid = errors.New("invalid IP packet")

// Header is what a tunnel needs to know about a packet.
type Header struct {
	Source      netip.Addr
	Destination netip.Addr
	// Length is the size of the packet according to its header. The data may be
	// longer, because WireGuard pads packets before encrypting them.
	Length int
}

// Parse reads the header of the IPv4 or IPv6 packet at the start of data.
func Parse(data []byte) (Header, error) {
	if len(data) == 0 {
		return Header{}, ErrInvalid
	}
	var h Header
	var headerSize int
	switch version := data[0] >> 4; {
	case version == 4 && len(data) >= ipv4HeaderSize:
		headerSize = int(data[0]&0x0f) * 4 // It may contain options.
		if headerSize < ipv4HeaderSize {
			return Header{}, ErrInvalid
		}
		h.Source = netip.AddrFrom4([4]byte(data[12:16]))
		h.Destination = netip.AddrFrom4([4]byte(data[16:20]))
		h.Length = int(binary.BigEndian.Uint16(data[2:]))
	case version == 6 && len(data) >= ipv6HeaderSize:
		headerSize = ipv6HeaderSize
		h.Source = netip.AddrFrom16([16]byte(data[8:24]))
		h.Destination = netip.AddrFrom16([16]byte(data[24:40]))
		// Unlike IPv4, the length field doesn't include the header.
		h.Length = ipv6HeaderSize + int(binary.BigEndian.Uint16(data[4:]))
	default:
		return Header{}, ErrInvalid
	}
	if h.Length < headerSize || h.Length > len(data) {
		return Header{}, ErrInvalid
	}
	return h, nil
}
