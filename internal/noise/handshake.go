// Package noise implements the WireGuard handshake, Noise_IKpsk2.
//
// The name describes the design. In the IK pattern the initiator knows the
// responder's static key in advance and sends its own, encrypted, in the first
// message. "psk2" means that a preshared key is mixed in with the second.
//
// Two messages are enough for both sides to authenticate each other and to agree
// on fresh keys. The four Diffie-Hellman operations each add something:
//
//	ephemeral-static     hides the initiator's identity from everyone else
//	static-static        proves the initiator's identity in the first message
//	ephemeral-ephemeral  gives forward secrecy
//	static-ephemeral     ties the session to the initiator's static key
//
// The package does no I/O and keeps no global state. MACs and cookies, which
// protect a responder from floods, are in package cookie.
package noise

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"

	"github.com/Parthi-bun/mesh-vpn/internal/wire"
)

// SessionKeys are the result of a handshake: one key for each direction.
type SessionKeys struct {
	Send    [KeySize]byte
	Receive [KeySize]byte
	// Transcript is the final Noise handshake hash. Both ends use it to bind
	// an exchange inside the tunnel to this particular session.
	Transcript [KeySize]byte
}

// Initiator is a handshake that this node started and that waits for a response.
type Initiator struct {
	local     *Identity
	ephemeral *ecdh.PrivateKey
	psk       PresharedKey
	state     symmetricState
}

// Initiate starts a handshake with the owner of the remote key. The sender index
// is how the responder will refer to it. MACs are left empty.
func Initiate(local *Identity, remote PublicKey, psk PresharedKey, sender uint32, now Timestamp) (*Initiator, *wire.Initiation, error) {
	ephemeral, err := generateEphemeral()
	if err != nil {
		return nil, nil, err
	}
	h := &Initiator{local: local, ephemeral: ephemeral, psk: psk, state: newSymmetricState(remote)}
	message := &wire.Initiation{Sender: sender, Ephemeral: [KeySize]byte(ephemeral.PublicKey().Bytes())}
	h.state.mixKey(message.Ephemeral[:])
	h.state.mixHash(message.Ephemeral[:])

	ephemeralStatic, err := diffieHellman(ephemeral, remote)
	if err != nil {
		return nil, nil, err
	}
	key := h.state.mixKeyForCipher(ephemeralStatic)
	copy(message.EncryptedStatic[:], h.state.seal(key, local.public[:]))

	staticStatic, err := diffieHellman(local.private, remote)
	if err != nil {
		return nil, nil, err
	}
	key = h.state.mixKeyForCipher(staticStatic)
	copy(message.EncryptedTimestamp[:], h.state.seal(key, now[:]))

	return h, message, nil
}

// Finish completes the handshake with the responder's message. If the message is
// not authentic it returns an error and the handshake can still be finished by
// the genuine response.
func (h *Initiator) Finish(message *wire.Response) (SessionKeys, error) {
	state := h.state
	state.mixKey(message.Ephemeral[:])
	state.mixHash(message.Ephemeral[:])

	ephemeralEphemeral, err := diffieHellman(h.ephemeral, message.Ephemeral)
	if err != nil {
		return SessionKeys{}, err
	}
	state.mixKey(ephemeralEphemeral)

	staticEphemeral, err := diffieHellman(h.local.private, message.Ephemeral)
	if err != nil {
		return SessionKeys{}, err
	}
	state.mixKey(staticEphemeral)

	key := state.mixPresharedKey(h.psk)
	if _, err := state.open(key, message.EncryptedEmpty[:]); err != nil {
		return SessionKeys{}, err
	}
	send, receive := state.split()
	return SessionKeys{Send: send, Receive: receive, Transcript: state.transcript}, nil
}

// Responder is a handshake that another node started. Its initiation has been
// authenticated, but nothing in it proves that it is recent: compare Timestamp
// with the newest one seen from the same Remote before responding.
type Responder struct {
	// Remote is the static key of the node that sent the initiation.
	Remote PublicKey
	// Timestamp is when the initiation was created, by the sender's clock.
	Timestamp Timestamp

	initiator uint32
	ephemeral PublicKey
	state     symmetricState
}

// ReadInitiation decrypts and authenticates an initiation.
func ReadInitiation(local *Identity, message *wire.Initiation) (*Responder, error) {
	state := newSymmetricState(local.public)
	state.mixKey(message.Ephemeral[:])
	state.mixHash(message.Ephemeral[:])

	ephemeralStatic, err := diffieHellman(local.private, message.Ephemeral)
	if err != nil {
		return nil, err
	}
	key := state.mixKeyForCipher(ephemeralStatic)
	static, err := state.open(key, message.EncryptedStatic[:])
	if err != nil {
		return nil, err
	}

	remote := PublicKey(static)
	staticStatic, err := diffieHellman(local.private, remote)
	if err != nil {
		return nil, err
	}
	key = state.mixKeyForCipher(staticStatic)
	timestamp, err := state.open(key, message.EncryptedTimestamp[:])
	if err != nil {
		return nil, err
	}

	return &Responder{
		Remote:    remote,
		Timestamp: Timestamp(timestamp),
		initiator: message.Sender,
		ephemeral: message.Ephemeral,
		state:     state,
	}, nil
}

// Respond completes the handshake. The sender index is how the initiator will
// refer to it. MACs are left empty.
func (h *Responder) Respond(psk PresharedKey, sender uint32) (*wire.Response, SessionKeys, error) {
	ephemeral, err := generateEphemeral()
	if err != nil {
		return nil, SessionKeys{}, err
	}
	state := h.state
	message := &wire.Response{
		Sender:    sender,
		Receiver:  h.initiator,
		Ephemeral: [KeySize]byte(ephemeral.PublicKey().Bytes()),
	}
	state.mixKey(message.Ephemeral[:])
	state.mixHash(message.Ephemeral[:])

	ephemeralEphemeral, err := diffieHellman(ephemeral, h.ephemeral)
	if err != nil {
		return nil, SessionKeys{}, err
	}
	state.mixKey(ephemeralEphemeral)

	staticEphemeral, err := diffieHellman(ephemeral, h.Remote)
	if err != nil {
		return nil, SessionKeys{}, err
	}
	state.mixKey(staticEphemeral)

	key := state.mixPresharedKey(psk)
	copy(message.EncryptedEmpty[:], state.seal(key, nil))

	receive, send := state.split()
	return message, SessionKeys{Send: send, Receive: receive, Transcript: state.transcript}, nil
}

func generateEphemeral() (*ecdh.PrivateKey, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral key: %w", err)
	}
	return key, nil
}

// diffieHellman computes a shared secret. It fails if the public key is one of
// the few invalid points that would make the result predictable.
func diffieHellman(private *ecdh.PrivateKey, public PublicKey) ([]byte, error) {
	remote, err := ecdh.X25519().NewPublicKey(public[:])
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	secret, err := private.ECDH(remote)
	if err != nil {
		return nil, fmt.Errorf("key exchange: %w", err)
	}
	return secret, nil
}
