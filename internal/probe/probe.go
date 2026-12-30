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
//	the rest  encrypted with XChaCha20-Poly1305: number (8 bytes), kind (1 byte), content
//
// The number goes up with every message, and the receiver accepts each only once. Otherwise
// somebody could record a probe and send it again from elsewhere, now or in a year, as if the
// peer were there.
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
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/replay"
)

const (
	magic      = "\xffmp\x03" // The last byte is the version.
	labelSize  = 8
	headerSize = len(magic) + labelSize + chacha20poly1305.NonceSizeX
	numberSize = 8

	purpose = "meshvpn probe v3"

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

var (
	// ErrInvalid means that a message is damaged, forged, or meant for somebody else.
	ErrInvalid = errors.New("invalid probe")
	// ErrReplayed means that a message is genuine, but has arrived before or is too old.
	ErrReplayed = errors.New("replayed probe")
)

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
	Ping struct {
		ID      ID
		Network Network
	}

	// Pong answers a Ping.
	Pong struct{ ID ID }

	// Offer tells the peer at which addresses this node might be reachable. If WantsReply is
	// set, the peer should answer with an offer of its own.
	Offer struct {
		Network    Network
		Addresses  []netip.AddrPort
		WantsReply bool
	}
)

// Network is the number of the network that the sender of a message is in. The sender picks a
// higher one whenever it moves to another network. That tells the peer that it has probably left
// all the places where the peer has found it before.
type Network uint64

const networkSize = 8

func (p Ping) marshal() []byte {
	return binary.BigEndian.AppendUint64(append([]byte{kindPing}, p.ID[:]...), uint64(p.Network))
}

func (p Pong) marshal() []byte { return append([]byte{kindPong}, p.ID[:]...) }

func (o Offer) marshal() []byte {
	b := binary.BigEndian.AppendUint64([]byte{kindOffer}, uint64(o.Network))
	if o.WantsReply {
		b = append(b, 1)
	} else {
		b = append(b, 0)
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
	case kind == kindPing && len(content) == len(ID{})+networkSize:
		return Ping{ID(content), Network(binary.BigEndian.Uint64(content[len(ID{}):]))}, nil
	case kind == kindPong && len(content) == len(ID{}):
		return Pong{ID(content)}, nil
	case kind == kindOffer && len(content) >= networkSize+1:
		return unmarshalOffer(content)
	}
	return nil, ErrInvalid
}

func unmarshalOffer(b []byte) (Message, error) {
	wantsReply, addresses := b[networkSize], b[networkSize+1:]
	if wantsReply > 1 || len(addresses)%addressSize != 0 || len(addresses) > MaxAddresses*addressSize {
		return nil, ErrInvalid
	}
	offer := Offer{Network: Network(binary.BigEndian.Uint64(b)), WantsReply: wantsReply == 1}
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

	mu         sync.Mutex
	lastNumber uint64        // Of the messages sent.
	received   replay.Window // Of the numbers received.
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
	content := message.marshal()
	header := make([]byte, headerSize, headerSize+numberSize+len(content)+chacha20poly1305.Overhead)
	copy(header, magic)
	copy(header[len(magic):], c.sendLabel[:])
	nonce := header[len(magic)+labelSize:]
	rand.Read(nonce)
	plaintext := binary.BigEndian.AppendUint64(nil, c.nextNumber())
	return c.send.Seal(header, nonce, append(plaintext, content...), nil)
}

// nextNumber returns a number that is greater than all before, also those from before a
// restart. That is why it is the time in milliseconds, unless messages come faster than that.
func (c *Channel) nextNumber() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastNumber = max(c.lastNumber+1, uint64(time.Now().UnixMilli()))
	return c.lastNumber
}

// Open decrypts a message from the peer. Messages may overtake each other by a few seconds.
func (c *Channel) Open(datagram []byte) (Message, error) {
	if label, ok := LabelOf(datagram); !ok || label != c.receiveLabel {
		return nil, ErrInvalid
	}
	nonce := datagram[len(magic)+labelSize : headerSize]
	plaintext, err := c.receive.Open(nil, nonce, datagram[headerSize:], nil)
	if err != nil || len(plaintext) < numberSize {
		return nil, ErrInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.received.Accept(binary.BigEndian.Uint64(plaintext)) {
		return nil, ErrReplayed
	}
	return unmarshal(plaintext[numberSize:])
}
