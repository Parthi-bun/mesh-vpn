// Package stun implements unauthenticated Binding requests and their
// responses (RFC 8489) with the behaviour discovery attributes of RFC 5780.
package stun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	// MaxSize is more than any message here needs. A read cuts longer datagrams off, so a
	// buffer needs room for one more byte to tell them apart.
	MaxSize = 1500

	headerSize     = 20
	magicCookie    = 0x2112a442
	bindingRequest = 0x0001
	bindingSuccess = 0x0101
	bindingError   = 0x0111

	mappedAddress    = 0x0001
	changeRequest    = 0x0003
	messageIntegrity = 0x0008
	errorCode        = 0x0009
	xorMappedAddress = 0x0020
	optional         = 0x8000
	responseOrigin   = 0x802b
	otherAddress     = 0x802c

	changeIP   = 0x04
	changePort = 0x02

	ipv4 = 1
	ipv6 = 2
)

// ErrMalformed reports a datagram that isn't a supported Binding message.
var ErrMalformed = errors.New("malformed STUN message")

// ErrorResponse is a server's refusal to answer a request.
type ErrorResponse struct {
	ID   TransactionID
	Code int // See RFC 8489, section 14.8.
}

func (e *ErrorResponse) Error() string {
	return fmt.Sprintf("the STUN server refused with error %d", e.Code)
}

// TransactionID ties a response to a request, including its retransmissions.
type TransactionID [12]byte

// Request asks the server to reply, optionally from a different socket.
type Request struct {
	ID                   TransactionID
	ChangeIP, ChangePort bool
}

// Response reports the client's address as seen by the server. Origin is
// the source of the reply. Other differs in both IP and port from the
// destination of the request. Either is zero if the server omitted it.
type Response struct {
	ID                    TransactionID
	Mapped, Origin, Other netip.AddrPort
}

// IsMessage reports whether a datagram looks like a STUN message. This takes much less time than
// trying to parse it, for programs that receive mostly something else.
func IsMessage(datagram []byte) bool {
	return len(datagram) >= headerSize && binary.BigEndian.Uint32(datagram[4:]) == magicCookie
}

func header(kind uint16, id TransactionID) []byte {
	b := binary.BigEndian.AppendUint16(nil, kind)
	b = binary.BigEndian.AppendUint16(b, 0) // Length excludes the header.
	b = binary.BigEndian.AppendUint32(b, magicCookie)
	return append(b, id[:]...)
}

// Marshal returns the message in wire format.
func (m Request) Marshal() []byte {
	b := header(bindingRequest, m.ID)
	var flags uint32
	if m.ChangeIP {
		flags |= changeIP
	}
	if m.ChangePort {
		flags |= changePort
	}
	if flags != 0 {
		b = binary.BigEndian.AppendUint16(b, changeRequest)
		b = binary.BigEndian.AppendUint16(b, 4)
		b = binary.BigEndian.AppendUint32(b, flags)
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)-headerSize))
	}
	return b
}

// Marshal returns the message in wire format, or nil if Mapped is missing.
func (m Response) Marshal() []byte {
	if !m.Mapped.IsValid() {
		return nil
	}
	b := header(bindingSuccess, m.ID)
	b = appendAddress(b, mappedAddress, m.Mapped) // For clients that predate the XOR version.
	b = appendAddress(b, xorMappedAddress, m.Mapped)
	if m.Origin.IsValid() {
		b = appendAddress(b, responseOrigin, m.Origin)
	}
	if m.Other.IsValid() {
		b = appendAddress(b, otherAddress, m.Other)
	}
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-headerSize))
	return b
}

func appendAddress(b []byte, kind uint16, ap netip.AddrPort) []byte {
	ip := ap.Addr().Unmap()
	family := byte(ipv6)
	if ip.Is4() {
		family = ipv4
	}
	b = binary.BigEndian.AppendUint16(b, kind)
	b = binary.BigEndian.AppendUint16(b, uint16(4+ip.BitLen()/8))
	b = append(b, 0, family)
	start := len(b)
	b = binary.BigEndian.AppendUint16(b, ap.Port())
	b = append(b, ip.AsSlice()...)
	if kind == xorMappedAddress {
		xorAddress(b[start:], b[4:headerSize])
	}
	return b
}

// The mask is already in the header: the cookie followed by the transaction
// ID. The port uses its first two bytes and the IP starts over at byte zero.
func xorAddress(b, mask []byte) {
	b[0] ^= mask[0]
	b[1] ^= mask[1]
	for i := range b[2:] {
		b[2+i] ^= mask[i]
	}
}

// ParseRequest decodes a Binding request.
func ParseRequest(datagram []byte) (*Request, error) {
	var m Request
	err := parse(datagram, bindingRequest, &m.ID, func(kind uint16, value []byte) error {
		if kind != changeRequest {
			return unknown(kind)
		}
		if len(value) != 4 {
			return fmt.Errorf("%w: CHANGE-REQUEST has %d bytes", ErrMalformed, len(value))
		}
		flags := binary.BigEndian.Uint32(value)
		m.ChangeIP = flags&changeIP != 0
		m.ChangePort = flags&changePort != 0
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// ParseResponse decodes a Binding response without authenticating it. If the server
// refused the request, the error is an *ErrorResponse.
func ParseResponse(datagram []byte) (*Response, error) {
	if len(datagram) >= 2 && binary.BigEndian.Uint16(datagram) == bindingError {
		return nil, parseError(datagram)
	}
	var m Response
	signed := false
	err := parse(datagram, bindingSuccess, &m.ID, func(kind uint16, value []byte) error {
		if signed {
			return nil // Whoever added this did so after the server signed the message.
		}
		var dst *netip.AddrPort
		switch kind {
		case xorMappedAddress:
			dst = &m.Mapped
		case responseOrigin:
			dst = &m.Origin
		case otherAddress:
			dst = &m.Other
		case mappedAddress:
			// Many servers repeat the address here for clients that predate the
			// XOR version, which exists because some NATs rewrite any address
			// they recognise in a packet.
			return nil
		case messageIntegrity:
			// We recognise MESSAGE-INTEGRITY but have no shared key in
			// unauthenticated discovery. Check only the HMAC-SHA1 length.
			if len(value) != 20 {
				return fmt.Errorf("%w: bad MESSAGE-INTEGRITY length", ErrMalformed)
			}
			signed = true
			return nil
		default:
			return unknown(kind)
		}
		ap, err := parseAddress(value, kind == xorMappedAddress, datagram[4:headerSize])
		if err != nil {
			return err
		}
		if !dst.IsValid() { // RFC 8489 section 14 uses the first occurrence.
			*dst = ap
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !m.Mapped.IsValid() {
		return nil, fmt.Errorf("%w: missing XOR-MAPPED-ADDRESS", ErrMalformed)
	}
	return &m, nil
}

// parseError decodes a Binding error response. It ignores attributes that only matter to
// clients that can log in.
func parseError(datagram []byte) error {
	var m ErrorResponse
	err := parse(datagram, bindingError, &m.ID, func(kind uint16, value []byte) error {
		if kind != errorCode || m.Code != 0 {
			return nil
		}
		// Two reserved bytes, the hundreds, and the rest. A text for humans follows.
		if len(value) < 4 || value[2] < 3 || value[2] > 6 || value[3] > 99 {
			return fmt.Errorf("%w: bad ERROR-CODE", ErrMalformed)
		}
		m.Code = int(value[2])*100 + int(value[3])
		return nil
	})
	if err != nil {
		return err
	}
	if m.Code == 0 {
		return fmt.Errorf("%w: missing ERROR-CODE", ErrMalformed)
	}
	return &m
}

func parseAddress(value []byte, xor bool, mask []byte) (netip.AddrPort, error) {
	// A reserved byte, the family and the port precede the IP.
	v4 := len(value) == 4+4 && value[1] == ipv4
	v6 := len(value) == 4+16 && value[1] == ipv6
	if !v4 && !v6 {
		return netip.AddrPort{}, fmt.Errorf("%w: bad address family or length", ErrMalformed)
	}
	// Copy the port and IP so decoding doesn't change the datagram.
	var buf [2 + 16]byte
	n := copy(buf[:], value[2:])
	b := buf[:n]
	if xor {
		xorAddress(b, mask)
	}
	ip, _ := netip.AddrFromSlice(b[2:])
	return netip.AddrPortFrom(ip.Unmap(), binary.BigEndian.Uint16(b)), nil
}

func unknown(kind uint16) error {
	if kind < optional {
		return fmt.Errorf("%w: unknown required attribute %#x", ErrMalformed, kind)
	}
	return nil
}

func parse(b []byte, want uint16, id *TransactionID, attribute func(uint16, []byte) error) error {
	if !IsMessage(b) || binary.BigEndian.Uint16(b) != want {
		return fmt.Errorf("%w: bad header", ErrMalformed)
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if len(b) > MaxSize || n%4 != 0 || n != len(b)-headerSize {
		return fmt.Errorf("%w: length %d with %d bytes after header", ErrMalformed, n, len(b)-headerSize)
	}
	copy(id[:], b[8:headerSize])
	b = b[headerSize:]
	for len(b) != 0 {
		// The remaining length is always a multiple of four, so there's
		// room for the attribute header. Its length excludes padding.
		kind := binary.BigEndian.Uint16(b)
		size := int(binary.BigEndian.Uint16(b[2:]))
		b = b[4:]
		padded := (size + 3) &^ 3
		if padded > len(b) {
			return fmt.Errorf("%w: truncated attribute %#x", ErrMalformed, kind)
		}
		if err := attribute(kind, b[:size]); err != nil {
			return err
		}
		b = b[padded:]
	}
	return nil
}
