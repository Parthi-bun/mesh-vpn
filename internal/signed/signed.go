// Package signed attaches Ed25519 signatures to JSON documents.
//
// The signature covers the exact bytes of the JSON text, which travels along with it.
// That avoids the question of how to encode the same content in the same way twice.
package signed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// KeySize is the size of both kinds of keys.
const KeySize = 32

type (
	// PublicKey checks signatures.
	PublicKey [KeySize]byte
	// PrivateKey makes signatures. It is what Ed25519 calls the seed.
	PrivateKey [KeySize]byte
)

// GenerateKey returns a new random private key.
func GenerateKey() PrivateKey {
	var key PrivateKey
	rand.Read(key[:]) // Never fails: crypto/rand ends the program if it can't read.
	return key
}

// Public returns the key that checks this key's signatures.
func (k PrivateKey) Public() PublicKey {
	return PublicKey(ed25519.NewKeyFromSeed(k[:]).Public().(ed25519.PublicKey))
}

// String hides the key. Use an explicit conversion where the value is needed.
func (PrivateKey) String() string { return "(secret)" }

// GoString hides the key from the %#v verb.
func (PrivateKey) GoString() string { return "(secret)" }

// String returns the key in base64.
func (k PublicKey) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// MarshalText encodes the key in base64.
func (k PublicKey) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// UnmarshalText decodes a base64 key.
func (k *PublicKey) UnmarshalText(text []byte) error {
	decoded, err := base64.StdEncoding.Strict().DecodeString(string(text))
	if err != nil || len(decoded) != KeySize {
		return errors.New("not a base64 key of 32 bytes")
	}
	copy(k[:], decoded)
	return nil
}

// Document is a JSON text and its signature.
type Document struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// Equal reports whether two documents are the same, including their signatures.
func (d Document) Equal(other Document) bool {
	return bytes.Equal(d.Payload, other.Payload) && bytes.Equal(d.Signature, other.Signature)
}

// ErrSignature reports a document that the expected key hasn't signed for this purpose.
var ErrSignature = errors.New("signature is not valid")

// Sign encodes and signs a value. The purpose is part of what is signed, so that a
// document can't be passed off as one of another type.
func Sign(key PrivateKey, purpose string, value any) (Document, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return Document{}, err
	}
	signature := ed25519.Sign(ed25519.NewKeyFromSeed(key[:]), message(purpose, payload))
	return Document{Payload: payload, Signature: signature}, nil
}

// Open checks the signature and decodes the payload into value, which must be a pointer.
// It refuses fields that it doesn't know, because ignoring something that the signer
// meant to be obeyed could be dangerous.
func (d Document) Open(key PublicKey, purpose string, value any) error {
	if !ed25519.Verify(key[:], message(purpose, d.Payload), d.Signature) {
		return ErrSignature
	}
	return Decode(bytes.NewReader(d.Payload), value)
}

// Decode reads exactly one JSON value and refuses fields that it doesn't know.
func Decode(r io.Reader, value any) error {
	decoder := json.NewDecoder(r)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("unexpected data after the JSON value")
	}
	return nil
}

func message(purpose string, payload []byte) []byte {
	return append([]byte("meshvpn "+purpose+"\n"), payload...)
}
