// Package cookie computes and checks the two MACs that end every handshake
// message. They protect a node from strangers and from floods.
//
// The first MAC proves that the sender knows this node's public key. A node
// ignores messages without it, so it is invisible to a port scan.
//
// The second MAC proves that the sender receives packets at the address it claims
// to send from. A node only demands it under load: it answers a handshake message
// with a cookie, which is cheap, and does the expensive public-key work once the
// sender returns with a MAC keyed by that cookie. The node remembers nothing about
// the exchange, so a flood from forged addresses can't use up its memory either.
package cookie

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net/netip"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/wire"
)

const (
	labelMAC1   = "mac1----"
	labelCookie = "cookie--"

	// secretLifetime is how long a node issues cookies from the same secret.
	secretLifetime = 2 * time.Minute
	// cookieLifetime is how long a cookie is used after it arrives. It is a little
	// shorter so that a cookie isn't sent when its secret is about to change.
	cookieLifetime = secretLifetime - 5*time.Second
)

// ErrUnexpectedReply reports a cookie reply that doesn't answer the most recent
// handshake message, or that isn't authentic.
var ErrUnexpectedReply = errors.New("cookie reply doesn't match a sent message")

type (
	mac    = [wire.MACSize]byte
	cookie = [wire.MACSize]byte
	key    = [noise.KeySize]byte
)

// Stamper fills in the MACs of handshake messages sent to one peer. It is not
// safe for concurrent use.
type Stamper struct {
	mac1Key   key
	cookieKey key

	// lastMAC1 is from the newest message, unless a reply has answered it.
	lastMAC1    mac
	awaitsReply bool

	cookie   cookie
	received time.Time // When the cookie arrived. Zero if there is none.
}

// NewStamper returns a Stamper for messages to the owner of the remote key.
func NewStamper(remote noise.PublicKey) *Stamper {
	return &Stamper{mac1Key: labelledHash(labelMAC1, remote), cookieKey: labelledHash(labelCookie, remote)}
}

// Stamp fills in both MACs at the end of a marshalled handshake message.
func (s *Stamper) Stamp(message []byte) {
	beforeMAC1, mac1, beforeMAC2, mac2 := split(message)
	s.lastMAC1 = computeMAC(s.mac1Key[:], beforeMAC1)
	s.awaitsReply = true
	copy(mac1, s.lastMAC1[:])

	if !s.received.IsZero() && time.Since(s.received) < cookieLifetime {
		sum := computeMAC(s.cookie[:], beforeMAC2)
		copy(mac2, sum[:])
	}
}

// ReadReply stores the cookie from a reply, for use in later messages.
func (s *Stamper) ReadReply(reply *wire.CookieReply) error {
	if !s.awaitsReply {
		return ErrUnexpectedReply
	}
	// Including the MAC of the message being answered means that only someone who
	// saw that message can send a valid reply.
	plaintext, err := newAEAD(s.cookieKey).Open(nil, reply.Nonce[:], reply.EncryptedCookie[:], s.lastMAC1[:])
	if err != nil {
		return ErrUnexpectedReply
	}
	s.cookie = cookie(plaintext)
	s.received = time.Now()
	s.awaitsReply = false
	return nil
}

// Checker checks the MACs of received handshake messages and issues cookies. It
// is not safe for concurrent use.
type Checker struct {
	mac1Key   key
	cookieKey key

	// secret determines the cookie for every address, so that there is no need to
	// store the cookies.
	secret        key
	secretCreated time.Time
}

// NewChecker returns a Checker for messages to the owner of the local key.
func NewChecker(local noise.PublicKey) *Checker {
	return &Checker{mac1Key: labelledHash(labelMAC1, local), cookieKey: labelledHash(labelCookie, local)}
}

// CheckMAC1 reports whether the sender of a handshake message knows this node's
// public key.
func (c *Checker) CheckMAC1(message []byte) bool {
	beforeMAC1, mac1, _, _ := split(message)
	want := computeMAC(c.mac1Key[:], beforeMAC1)
	return subtle.ConstantTimeCompare(mac1, want[:]) == 1
}

// CheckMAC2 reports whether the sender of a handshake message has recently
// received a cookie at the source address.
func (c *Checker) CheckMAC2(message []byte, source netip.AddrPort) bool {
	_, _, beforeMAC2, mac2 := split(message)
	cookie := c.cookieFor(source)
	want := computeMAC(cookie[:], beforeMAC2)
	return subtle.ConstantTimeCompare(mac2, want[:]) == 1
}

// Reply returns a cookie for the source address of a handshake message.
func (c *Checker) Reply(message []byte, source netip.AddrPort) *wire.CookieReply {
	_, mac1, _, _ := split(message)
	// The sender index is in the same place in both handshake messages.
	reply := &wire.CookieReply{Receiver: binary.LittleEndian.Uint32(message[4:])}
	rand.Read(reply.Nonce[:]) // Never fails: crypto/rand ends the program if it can't read.
	cookie := c.cookieFor(source)
	copy(reply.EncryptedCookie[:], newAEAD(c.cookieKey).Seal(nil, reply.Nonce[:], cookie[:], mac1))
	return reply
}

// cookieFor derives the cookie for an address from the current secret.
func (c *Checker) cookieFor(source netip.AddrPort) cookie {
	if c.secretCreated.IsZero() || time.Since(c.secretCreated) >= secretLifetime {
		rand.Read(c.secret[:]) // Never fails, as above.
		c.secretCreated = time.Now()
	}
	address := binary.BigEndian.AppendUint16(source.Addr().AsSlice(), source.Port())
	return computeMAC(c.secret[:], address)
}

// split returns the parts of a handshake message, all aliasing it. Each MAC
// covers everything before it.
func split(message []byte) (beforeMAC1, mac1, beforeMAC2, mac2 []byte) {
	first, second := len(message)-2*wire.MACSize, len(message)-wire.MACSize
	return message[:first], message[first:second], message[:second], message[second:]
}

// computeMAC is keyed BLAKE2s with a 16-byte output.
func computeMAC(key, data []byte) mac {
	h, err := blake2s.New128(key)
	if err != nil {
		// Only possible if the key has the wrong size.
		panic("cookie: " + err.Error())
	}
	h.Write(data)
	return mac(h.Sum(nil))
}

func labelledHash(label string, public noise.PublicKey) key {
	return blake2s.Sum256(append([]byte(label), public[:]...))
}

func newAEAD(k key) cipher.AEAD {
	// Nonces are random here. XChaCha20 has nonces long enough to make that safe.
	aead, err := chacha20poly1305.NewX(k[:])
	if err != nil {
		// Only possible if the key has the wrong size.
		panic("cookie: " + err.Error())
	}
	return aead
}
