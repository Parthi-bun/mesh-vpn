// Package pq agrees on a fresh WireGuard preshared key inside an authenticated
// WireGuard session. The first session carries only these two messages. Only a
// second handshake using their result can establish a tunnel for IP packets.
package pq

import (
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
)

// Neither message starts with an IP version. The headers make both lengths
// multiples of 16, so that WireGuard adds no padding. Even the larger message,
// with WireGuard, UDP and IPv6 headers, fits in 1280 bytes.
const (
	offer      = "\xf0PQ\x01"
	answer     = "\xf0PQ\x02"
	headerSize = 16
	OfferSize  = headerSize + mlkem.EncapsulationKeySize768
	AnswerSize = headerSize + mlkem.CiphertextSize768
)

var errMessage = errors.New("invalid ML-KEM exchange message")

// Binding describes the first handshake, in the same order at both ends.
type Binding struct {
	Initiator, Responder noise.PublicKey
	Transcript           [noise.KeySize]byte
}

// Exchange belongs to the initiator of the first handshake. It lasts until
// the first answer or a timeout. Nothing here is written to disk.
type Exchange struct {
	key     *mlkem.DecapsulationKey768
	binding Binding
	index   uint32
}

// Start makes an offer. The index is reserved for the next handshake, so the
// responder knows which key to use without changing WireGuard's message format.
func Start(binding Binding, index uint32) (*Exchange, []byte, error) {
	key, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	message := encode(offer, index, key.EncapsulationKey().Bytes())
	return &Exchange{key: key, binding: binding, index: index}, message, nil
}

// Respond returns the answer, the preshared key and the index to expect.
func Respond(binding Binding, message []byte) ([]byte, noise.PresharedKey, uint32, error) {
	index, ok := decode(message, offer, OfferSize)
	if !ok {
		return nil, noise.PresharedKey{}, 0, errMessage
	}
	key, err := mlkem.NewEncapsulationKey768(message[headerSize:])
	if err != nil {
		return nil, noise.PresharedKey{}, 0, err
	}
	secret, ciphertext := key.Encapsulate()
	psk, err := binding.derive(secret)
	if err != nil {
		return nil, noise.PresharedKey{}, 0, err
	}
	return encode(answer, index, ciphertext), psk, index, nil
}

// Finish derives the initiator's key. Only the next WireGuard handshake can
// confirm that the other side derived the same one.
func (e *Exchange) Finish(message []byte) (noise.PresharedKey, error) {
	index, ok := decode(message, answer, AnswerSize)
	if !ok || index != e.index {
		return noise.PresharedKey{}, errMessage
	}
	secret, err := e.key.Decapsulate(message[headerSize:])
	if err != nil {
		return noise.PresharedKey{}, err
	}
	return e.binding.derive(secret)
}

func (b Binding) derive(secret []byte) (noise.PresharedKey, error) {
	defer clear(secret)
	info := "meshvpn WireGuard PSK ML-KEM-768 v1" + string(b.Initiator[:]) + string(b.Responder[:])
	key, err := hkdf.Key(sha256.New, secret, b.Transcript[:], info, noise.KeySize)
	if err != nil {
		return noise.PresharedKey{}, err
	}
	defer clear(key)
	return noise.PresharedKey(key), nil
}

func encode(kind string, index uint32, body []byte) []byte {
	b := make([]byte, headerSize+len(body))
	copy(b, kind)
	binary.LittleEndian.PutUint32(b[4:], index)
	copy(b[headerSize:], body)
	return b
}

func decode(message []byte, kind string, size int) (uint32, bool) {
	if len(message) != size || string(message[:4]) != kind || binary.LittleEndian.Uint64(message[8:]) != 0 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(message[4:]), true
}
