package noise

import (
	"crypto/cipher"
	"crypto/hkdf"
	"errors"
	"hash"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	construction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	identifier   = "WireGuard v1 zx2c4 Jason@zx2c4.com"
)

// ErrDecrypt reports a handshake field that failed authentication: it was
// forged, corrupted, or meant for someone else.
var ErrDecrypt = errors.New("handshake message failed authentication")

// symmetricState is the running state of a handshake. Both sides update it with
// the same inputs in the same order. If anything differs, such as a changed byte
// or a wrong key, the states diverge and the next open fails.
//
// It is a plain value, so copying it saves a handshake's progress.
type symmetricState struct {
	// chainingKey accumulates every shared secret. All keys derive from it.
	chainingKey [KeySize]byte
	// transcript is a hash of everything sent so far. Each sealed field
	// authenticates it, which ties the messages of one handshake together.
	transcript [KeySize]byte
}

// newSymmetricState starts a handshake with the owner of the responder key.
func newSymmetricState(responder PublicKey) symmetricState {
	s := symmetricState{chainingKey: blake2s.Sum256([]byte(construction))}
	s.transcript = s.chainingKey
	s.mixHash([]byte(identifier))
	s.mixHash(responder[:])
	return s
}

// mixHash adds data to the transcript.
func (s *symmetricState) mixHash(data []byte) {
	s.transcript = blake2s.Sum256(append(s.transcript[:], data...))
}

// mixKey stirs a secret into the chaining key.
func (s *symmetricState) mixKey(secret []byte) {
	s.chainingKey = [KeySize]byte(s.derive(secret, 1))
}

// mixKeyForCipher stirs a secret into the chaining key and also derives a key
// for sealing one field.
func (s *symmetricState) mixKeyForCipher(secret []byte) (cipherKey [KeySize]byte) {
	output := s.derive(secret, 2)
	s.chainingKey = [KeySize]byte(output[:KeySize])
	return [KeySize]byte(output[KeySize:])
}

// mixPresharedKey stirs the preshared key into both the chaining key and the
// transcript, and derives a key for sealing one field.
func (s *symmetricState) mixPresharedKey(psk PresharedKey) (cipherKey [KeySize]byte) {
	output := s.derive(psk[:], 3)
	s.chainingKey = [KeySize]byte(output[:KeySize])
	s.mixHash(output[KeySize : 2*KeySize])
	return [KeySize]byte(output[2*KeySize:])
}

// split ends the handshake by deriving one key per direction.
func (s *symmetricState) split() (initiatorToResponder, responderToInitiator [KeySize]byte) {
	output := s.derive(nil, 2)
	return [KeySize]byte(output[:KeySize]), [KeySize]byte(output[KeySize:])
}

// derive returns count keys. The specification calls this KDF1, KDF2 and KDF3,
// and it is HKDF with the chaining key as salt and no context.
func (s *symmetricState) derive(secret []byte, count int) []byte {
	output, err := hkdf.Key(newBLAKE2s, secret, s.chainingKey[:], "", count*KeySize)
	if err != nil {
		// Only possible if count exceeds 255, or if the program was built to allow
		// nothing but FIPS algorithms, which rules out WireGuard altogether.
		panic("noise: " + err.Error())
	}
	return output
}

// seal encrypts a field and adds the result to the transcript. Every key seals
// exactly one field, so a fixed nonce is safe.
func (s *symmetricState) seal(key [KeySize]byte, plaintext []byte) []byte {
	aead := newAEAD(key)
	ciphertext := aead.Seal(nil, make([]byte, aead.NonceSize()), plaintext, s.transcript[:])
	s.mixHash(ciphertext)
	return ciphertext
}

// open reverses seal.
func (s *symmetricState) open(key [KeySize]byte, ciphertext []byte) ([]byte, error) {
	aead := newAEAD(key)
	plaintext, err := aead.Open(nil, make([]byte, aead.NonceSize()), ciphertext, s.transcript[:])
	if err != nil {
		return nil, ErrDecrypt
	}
	s.mixHash(ciphertext)
	return plaintext, nil
}

func newBLAKE2s() hash.Hash {
	h, err := blake2s.New256(nil)
	if err != nil {
		// Only possible with an invalid key, and there is none.
		panic("noise: " + err.Error())
	}
	return h
}

func newAEAD(key [KeySize]byte) cipher.AEAD {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		// Only possible if the key has the wrong size.
		panic("noise: " + err.Error())
	}
	return aead
}
