// Package probe defines the messages by which two nodes find a direct path between them.
//
// The nodes know each other's WireGuard keys, which the administrator has vouched for. The
// messages are sealed with secrets derived from these keys, so nobody else can read or make
// up any: neither the server that relays some of them, nor anybody on the way.
//
// They travel through the same UDP socket as the tunnel, so they have to look different from
// its messages. On the wire, a probe consists of
//
//	 4 bytes  magic, which no WireGuard or STUN message starts with
//	 8 bytes  label, by which the receiver knows whose probe it is
//	24 bytes  random nonce
//	the rest  encrypted with XChaCha20-Poly1305: one byte for the kind, then the content
//
// The label stays the same for a pair of nodes and a direction. Somebody who watches the
// network can't tell who the nodes are, but can recognise them elsewhere.
package probe

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"

	"golang.org/x/crypto/chacha20poly1305"

	"meshvpn/internal/noise"
)

const (
	magic      = "\xffmp\x01" // The last byte is the version.
	labelSize  = 8
	headerSize = len(magic) + labelSize + chacha20poly1305.NonceSizeX

	purpose = "meshvpn probe v1"

	// MaxAddresses is how many addresses fit into an offer. Every one of them causes the
	// receiver to send some packets there.
	MaxAddresses = 16
	addressSize  = 18
)

const (
	kindPing  = 1
	kindPong  = 2
	kindOffer = 3
)

// ErrInvalid means that a message is damaged, forged, or meant for somebody else.
var ErrInvalid = errors.New("invalid probe")

// ID connects a pong to its ping. It is random, so only somebody who has received the ping
// knows it.
type ID [8]byte

// NewID returns a random ID.
func NewID() ID {
	var id ID
	rand.Read(id[:]) // Never fails: crypto/rand ends the program if it can't read.
	return id
}

// Message is a Ping, a Pong or an Offer.
type Message interface{ marshal() []byte }

type (
	// Ping asks for a Pong, which proves that the peer can be reached at the address that
	// the ping was sent to.
	Ping struct{ ID ID }

	// Pong answers a Ping.
	Pong struct{ ID ID }

	// Offer tells the peer at which addresses this node might be reachable. If WantsReply is
	// set, the peer should answer with an offer of its own.
	Offer struct {
		Addresses  []netip.AddrPort
		WantsReply bool
	}
)

func (p Ping) marshal() []byte { return append([]byte{kindPing}, p.ID[:]...) }

func (p Pong) marshal() []byte { return append([]byte{kindPong}, p.ID[:]...) }

func (o Offer) marshal() []byte {
	b := []byte{kindOffer, 0}
	if o.WantsReply {
		b[1] = 1
	}
	for _, address := range o.Addresses[:min(len(o.Addresses), MaxAddresses)] {
		ip := address.Addr().As16()
		b = append(b, ip[:]...)
		b = binary.BigEndian.AppendUint16(b, address.Port())
	}
	return b
}

func unmarshal(b []byte) (Message, error) {
	if len(b) == 0 {
		return nil, ErrInvalid
	}
	kind, content := b[0], b[1:]
	switch {
	case kind == kindPing && len(content) == len(ID{}):
		return Ping{ID(content)}, nil
	case kind == kindPong && len(content) == len(ID{}):
		return Pong{ID(content)}, nil
	case kind == kindOffer && len(content) >= 1:
		return unmarshalOffer(content)
	}
	return nil, ErrInvalid
}

func unmarshalOffer(b []byte) (Message, error) {
	offer := Offer{WantsReply: b[0] == 1}
	addresses := b[1:]
	if b[0] > 1 || len(addresses)%addressSize != 0 || len(addresses) > MaxAddresses*addressSize {
		return nil, ErrInvalid
	}
	for ; len(addresses) > 0; addresses = addresses[addressSize:] {
		ip := netip.AddrFrom16([16]byte(addresses)).Unmap()
		port := binary.BigEndian.Uint16(addresses[addressSize-2:])
		offer.Addresses = append(offer.Addresses, netip.AddrPortFrom(ip, port))
	}
	return offer, nil
}

// Label tells the receiver of a message who it is from.
type Label [labelSize]byte

// LabelOf returns the label of a message, or false if it isn't a probe.
func LabelOf(datagram []byte) (Label, bool) {
	if len(datagram) < headerSize || !bytes.HasPrefix(datagram, []byte(magic)) {
		return Label{}, false
	}
	return Label(datagram[len(magic):]), true
}

// Channel seals and opens the messages between this node and one peer.
type Channel struct {
	send, receive           cipher.AEAD
	sendLabel, receiveLabel Label
}

// NewChannel returns the channel to a peer. It fails if the peer's key is unusable.
func NewChannel(own *noise.Identity, peer noise.PublicKey) (*Channel, error) {
	outgoing, incoming, err := own.PairSecrets(peer, purpose, chacha20poly1305.KeySize+labelSize)
	if err != nil {
		return nil, err
	}
	c := new(Channel)
	c.send, c.sendLabel, err = split(outgoing)
	if err != nil {
		return nil, err
	}
	c.receive, c.receiveLabel, err = split(incoming)
	return c, err
}

func split(secret []byte) (cipher.AEAD, Label, error) {
	aead, err := chacha20poly1305.NewX(secret[:chacha20poly1305.KeySize])
	return aead, Label(secret[chacha20poly1305.KeySize:]), err
}

// Label returns the label of messages from the peer.
func (c *Channel) Label() Label { return c.receiveLabel }

// Seal encrypts a message for the peer.
func (c *Channel) Seal(message Message) []byte {
	header := make([]byte, headerSize, headerSize+2+MaxAddresses*addressSize+chacha20poly1305.Overhead)
	copy(header, magic)
	copy(header[len(magic):], c.sendLabel[:])
	nonce := header[len(magic)+labelSize:]
	rand.Read(nonce)
	return c.send.Seal(header, nonce, message.marshal(), nil)
}

// Open decrypts a message from the peer.
func (c *Channel) Open(datagram []byte) (Message, error) {
	if label, ok := LabelOf(datagram); !ok || label != c.receiveLabel {
		return nil, ErrInvalid
	}
	nonce := datagram[len(magic)+labelSize : headerSize]
	plaintext, err := c.receive.Open(nil, nonce, datagram[headerSize:], nil)
	if err != nil {
		return nil, ErrInvalid
	}
	return unmarshal(plaintext)
}
