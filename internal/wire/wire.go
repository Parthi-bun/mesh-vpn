// Package wire encodes and decodes the four WireGuard message formats.
//
// It deals only with layout. Nothing here is authenticated: callers must verify
// MACs and decrypt before trusting any field.
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Type identifies a message. On the wire it is one byte followed by three
// reserved zero bytes, which is the same as a little-endian uint32.
type Type uint32

const (
	TypeInitiation  Type = 1
	TypeResponse    Type = 2
	TypeCookieReply Type = 3
	TypeTransport   Type = 4
)

const (
	typeSize = 4
	// TagSize is the overhead of ChaCha20-Poly1305 authentication.
	TagSize = 16
	// MACSize is the size of each of the two MACs that end a handshake message.
	MACSize = 16

	InitiationSize  = 148
	ResponseSize    = 92
	CookieReplySize = 64
	// TransportHeaderSize is the size of a transport message before its ciphertext.
	TransportHeaderSize = 16
	// TransportOverhead is what a transport message adds to the packet inside it.
	TransportOverhead = TransportHeaderSize + TagSize
)

// ErrMalformed reports a datagram that is not a WireGuard message.
var ErrMalformed = errors.New("malformed message")

// Initiation is the first handshake message.
type Initiation struct {
	Sender             uint32
	Ephemeral          [32]byte
	EncryptedStatic    [32 + TagSize]byte
	EncryptedTimestamp [12 + TagSize]byte
	MAC1               [MACSize]byte
	MAC2               [MACSize]byte
}

// Response is the second and last handshake message.
type Response struct {
	Sender         uint32
	Receiver       uint32
	Ephemeral      [32]byte
	EncryptedEmpty [TagSize]byte
	MAC1           [MACSize]byte
	MAC2           [MACSize]byte
}

// CookieReply tells a sender to prove that it owns its address before trying
// again. A server under load sends it in place of a handshake response.
type CookieReply struct {
	Receiver        uint32
	Nonce           [24]byte
	EncryptedCookie [16 + TagSize]byte
}

// Transport carries an encrypted IP packet, or nothing if it is a keepalive.
type Transport struct {
	Receiver uint32
	Counter  uint64
	// Ciphertext aliases the datagram it was parsed from.
	Ciphertext []byte
}

// Classify returns the type of a datagram after checking that its length is
// possible for that type.
func Classify(datagram []byte) (Type, error) {
	if len(datagram) < typeSize {
		return 0, fmt.Errorf("%w: %d bytes", ErrMalformed, len(datagram))
	}
	t := Type(binary.LittleEndian.Uint32(datagram))
	var valid bool
	switch t {
	case TypeInitiation:
		valid = len(datagram) == InitiationSize
	case TypeResponse:
		valid = len(datagram) == ResponseSize
	case TypeCookieReply:
		valid = len(datagram) == CookieReplySize
	case TypeTransport:
		valid = len(datagram) >= TransportOverhead
	}
	if !valid {
		return 0, fmt.Errorf("%w: type %#x with %d bytes", ErrMalformed, uint32(t), len(datagram))
	}
	return t, nil
}

// Marshal returns the message in wire format.
func (m *Initiation) Marshal() []byte { return marshal(TypeInitiation, InitiationSize, m) }

// Marshal returns the message in wire format.
func (m *Response) Marshal() []byte { return marshal(TypeResponse, ResponseSize, m) }

// Marshal returns the message in wire format.
func (m *CookieReply) Marshal() []byte { return marshal(TypeCookieReply, CookieReplySize, m) }

// ParseInitiation decodes a handshake initiation.
func ParseInitiation(datagram []byte) (*Initiation, error) {
	return parse[Initiation](TypeInitiation, datagram)
}

// ParseResponse decodes a handshake response.
func ParseResponse(datagram []byte) (*Response, error) {
	return parse[Response](TypeResponse, datagram)
}

// ParseCookieReply decodes a cookie reply.
func ParseCookieReply(datagram []byte) (*CookieReply, error) {
	return parse[CookieReply](TypeCookieReply, datagram)
}

// marshal writes the type and then the fields of a fixed-size struct in order.
func marshal(t Type, size int, message any) []byte {
	b := make([]byte, 0, size)
	b = binary.LittleEndian.AppendUint32(b, uint32(t))
	b, err := binary.Append(b, binary.LittleEndian, message)
	if err != nil {
		// Only possible if a message struct gains a field without a fixed size.
		panic("wire: " + err.Error())
	}
	return b
}

func parse[M any](want Type, datagram []byte) (*M, error) {
	got, err := Classify(datagram)
	if err != nil {
		return nil, err
	}
	if got != want {
		return nil, fmt.Errorf("%w: got type %d, want %d", ErrMalformed, got, want)
	}
	var message M
	if _, err := binary.Decode(datagram[typeSize:], binary.LittleEndian, &message); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return &message, nil
}

// ParseTransport decodes the header of a transport message without copying.
func ParseTransport(datagram []byte) (Transport, error) {
	t, err := Classify(datagram)
	if err != nil {
		return Transport{}, err
	}
	if t != TypeTransport {
		return Transport{}, fmt.Errorf("%w: got type %d, want %d", ErrMalformed, t, TypeTransport)
	}
	return Transport{
		Receiver:   binary.LittleEndian.Uint32(datagram[4:]),
		Counter:    binary.LittleEndian.Uint64(datagram[8:]),
		Ciphertext: datagram[TransportHeaderSize:],
	}, nil
}

// AppendTransportHeader appends everything in a transport message that comes
// before the ciphertext.
func AppendTransportHeader(b []byte, receiver uint32, counter uint64) []byte {
	b = binary.LittleEndian.AppendUint32(b, uint32(TypeTransport))
	b = binary.LittleEndian.AppendUint32(b, receiver)
	return binary.LittleEndian.AppendUint64(b, counter)
}
