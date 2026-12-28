package noise

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
)

// KeySize is the size of every key in the protocol.
const KeySize = 32

type (
	// PublicKey is an X25519 public key. It identifies a peer.
	PublicKey [KeySize]byte
	// PrivateKey is an X25519 private key.
	PrivateKey [KeySize]byte
	// PresharedKey is an optional symmetric secret mixed into the handshake.
	// The zero value means that there is none.
	PresharedKey [KeySize]byte
)

// redacted stands in for secrets so that they can't end up in logs by accident.
const redacted = "(secret)"

// String returns the key in the base64 form used by the WireGuard tools.
func (k PublicKey) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// String hides the key. Use an explicit conversion where the value is needed.
func (PrivateKey) String() string { return redacted }

// GoString hides the key from the %#v verb.
func (PrivateKey) GoString() string { return redacted }

// String hides the key. Use an explicit conversion where the value is needed.
func (PresharedKey) String() string { return redacted }

// GoString hides the key from the %#v verb.
func (PresharedKey) GoString() string { return redacted }

// MarshalText encodes the key in base64.
func (k PublicKey) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// UnmarshalText decodes a base64 key.
func (k *PublicKey) UnmarshalText(text []byte) error { return decodeKey((*[KeySize]byte)(k), text) }

// UnmarshalText decodes a base64 key.
func (k *PrivateKey) UnmarshalText(text []byte) error { return decodeKey((*[KeySize]byte)(k), text) }

// UnmarshalText decodes a base64 key.
func (k *PresharedKey) UnmarshalText(text []byte) error { return decodeKey((*[KeySize]byte)(k), text) }

// decodeKey never includes the text in its errors because it may be a secret.
func decodeKey(key *[KeySize]byte, text []byte) error {
	decoded, err := base64.StdEncoding.Strict().DecodeString(string(text))
	if err != nil {
		return fmt.Errorf("key is not valid base64")
	}
	if len(decoded) != KeySize {
		return fmt.Errorf("key has %d bytes, want %d", len(decoded), KeySize)
	}
	copy(key[:], decoded)
	return nil
}

// GeneratePrivateKey returns a new random private key.
func GeneratePrivateKey() PrivateKey {
	var key PrivateKey
	rand.Read(key[:]) // Never fails: crypto/rand ends the program if it can't read.
	return key
}

// Identity is a static key pair, which is how a node proves who it is.
type Identity struct {
	private *ecdh.PrivateKey
	public  PublicKey
}

// NewIdentity derives the public half of a private key.
func NewIdentity(key PrivateKey) (*Identity, error) {
	if subtle.ConstantTimeCompare(key[:], make([]byte, KeySize)) == 1 {
		return nil, fmt.Errorf("private key is all zeros")
	}
	// X25519 clamps the key itself, so any 32 bytes are acceptable.
	private, err := ecdh.X25519().NewPrivateKey(key[:])
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	return &Identity{private: private, public: PublicKey(private.PublicKey().Bytes())}, nil
}

// PublicKey returns the key that peers know this node by.
func (id *Identity) PublicKey() PublicKey { return id.public }

// PairSecrets derives two secrets that only this node and a peer can know, for messages
// outside of the handshake: one for each direction. What the peer calls outgoing is incoming
// here. Secrets for different purposes are unrelated to each other, and to those of the
// handshake.
//
// They only depend on the two static keys, so they never change. Whoever steals one of the
// private keys can also read messages from the past.
func (id *Identity) PairSecrets(peer PublicKey, purpose string, size int) (outgoing, incoming []byte, err error) {
	key, err := ecdh.X25519().NewPublicKey(peer[:])
	if err != nil {
		return nil, nil, err
	}
	shared, err := id.private.ECDH(key)
	if err != nil {
		return nil, nil, fmt.Errorf("peer key: %w", err)
	}
	derive := func(from, to PublicKey) ([]byte, error) {
		return hkdf.Key(newBLAKE2s, shared, nil, purpose+string(from[:])+string(to[:]), size)
	}
	outgoing, sendErr := derive(id.public, peer)
	incoming, receiveErr := derive(peer, id.public)
	return outgoing, incoming, errors.Join(sendErr, receiveErr)
}
