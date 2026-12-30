package device

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"meshvpn/internal/noise"
	"meshvpn/internal/replay"
	"meshvpn/internal/wire"
)

// These limits are part of the protocol, so both sides rely on them.
const (
	// A session is replaced after rekeyAfterTime and useless after rejectAfterTime.
	rekeyAfterTime  = 120 * time.Second
	rejectAfterTime = 180 * time.Second

	// The same, for the number of messages sent. Reaching these takes centuries, but
	// a repeated counter would break the encryption.
	rekeyAfterMessages  = 1 << 60
	rejectAfterMessages = math.MaxUint64 - 1<<13

	// Packets are padded to a multiple of this to blur their length.
	paddingMultiple = 16
)

var (
	errSessionExpired = errors.New("session has expired")
	errNotAuthentic   = errors.New("message is not authentic")
	errReplayed       = errors.New("message is a replay or too old")
)

// session holds the keys that one handshake produced.
type session struct {
	peer      *peer
	control   bool // Set before publication. These sessions never enter the keyring.
	initiator bool // Whether this node started the handshake.
	created   time.Time
	// asleepThen is the time asleep until the session was created. It may include a sleep that
	// has only just ended, and that the device hasn't heard of yet.
	asleepThen time.Duration

	// Each side picks the index that the other puts in its messages.
	localIndex  uint32
	remoteIndex uint32

	send    cipher.AEAD
	receive cipher.AEAD

	// nextCounter numbers the messages that are sent. Guarded by peer.mu.
	nextCounter uint64
	// rekeyRequested prevents each received message from asking for a new session
	// once this one is nearly over. Guarded by peer.mu.
	rekeyRequested bool

	// window tracks the messages that have been received. Guarded by peer.mu.
	window replay.Window
}

func newSession(p *peer, keys noise.SessionKeys, localIndex, remoteIndex uint32, initiator bool) *session {
	return &session{
		peer:        p,
		initiator:   initiator,
		created:     time.Now(),
		asleepThen:  p.device.timeAsleep(),
		localIndex:  localIndex,
		remoteIndex: remoteIndex,
		send:        newAEAD(keys.Send),
		receive:     newAEAD(keys.Receive),
	}
}

func newAEAD(key [noise.KeySize]byte) cipher.AEAD {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		// Only possible if the key has the wrong size.
		panic("device: " + err.Error())
	}
	return aead
}

// age is how old the session is for the peer, whose clock went on while this computer was
// asleep. Go's clock didn't.
func (s *session) age() time.Duration {
	asleep := time.Duration(s.peer.device.asleep.Load()) - s.asleepThen
	return time.Since(s.created) + max(0, asleep)
}

// canSend reports whether the session may still encrypt messages.
func (s *session) canSend() bool {
	return s.age() < rejectAfterTime && s.nextCounter < rejectAfterMessages
}

// wantsRekeyAfterSending reports whether it is time to replace the session. Only
// the initiator acts on age, or both sides would start a handshake at once.
func (s *session) wantsRekeyAfterSending() bool {
	return s.nextCounter > rekeyAfterMessages || s.initiator && s.age() >= rekeyAfterTime
}

// wantsRekeyAfterReceiving covers an initiator that only receives. It waits until
// the session would otherwise end before a keepalive and a handshake could finish.
func (s *session) wantsRekeyAfterReceiving() bool {
	return s.initiator && !s.rekeyRequested && s.age() >= rejectAfterTime-keepaliveTimeout-rekeyTimeout
}

// takeCounter returns the number for a new message. No two messages may have the same one, so the
// caller must check canSend first.
func (s *session) takeCounter() uint64 {
	counter := s.nextCounter
	s.nextCounter++
	return counter
}

// appendMessage makes room for a transport message at the end of a buffer. It also returns the part of
// the room that the packet has to be copied to. A keepalive is an empty packet.
func appendMessage(buffer []byte, size, mtu int) (extended, packet []byte) {
	start, padded := len(buffer), paddedSize(size, mtu)
	end := start + padded + wire.TransportOverhead
	extended = slices.Grow(buffer, end-start)[:end]
	content := extended[start+wire.TransportHeaderSize:][:padded]
	clear(content[size:]) // The buffer may have been used before.
	return extended, content[:size]
}

// seal encrypts a transport message in place. It comes from appendMessage, and the packet is in it.
func (s *session) seal(message []byte, counter uint64, n *nonce) {
	header := wire.AppendTransportHeader(message[:0], s.remoteIndex, counter)
	content := message[len(header) : len(message)-chacha20poly1305.Overhead]
	s.send.Seal(content[:0], n.of(counter), content, nil)
}

// open decrypts a transport message in place. The result may end in padding, and the message may be a
// replay.
func (s *session) open(message wire.Transport, n *nonce) ([]byte, error) {
	if s.age() >= rejectAfterTime || message.Counter >= rejectAfterMessages {
		return nil, errSessionExpired
	}
	content, err := s.receive.Open(message.Ciphertext[:0], n.of(message.Counter), message.Ciphertext, nil)
	if err != nil {
		return nil, errNotAuthentic
	}
	return content, nil
}

// nonce is the storage for a number that is used once. It is there to be used again for the next
// message. A new one for each would keep the garbage collector busy.
type nonce [chacha20poly1305.NonceSize]byte

// of encodes a counter the way ChaCha20-Poly1305 expects it in this protocol.
func (n *nonce) of(counter uint64) []byte {
	binary.LittleEndian.PutUint64(n[4:], counter)
	return n[:]
}

// paddedSize rounds a packet's size up, but not past the MTU, which could make the
// message too large for the network.
func paddedSize(size, mtu int) int {
	rounded := (size + paddingMultiple - 1) / paddingMultiple * paddingMultiple
	return max(size, min(rounded, mtu))
}

// maxPreviousSessions is how many replaced sessions the peer may still be sending with. After
// both sides have started a handshake at once, there are two in use, one for each direction.
// When both start one again, these two and one of the new ones are replaced together.
const maxPreviousSessions = 3

// keyring holds a peer's sessions. Keeping the neighbours of the current one means
// that messages in flight during a handover aren't lost.
type keyring struct {
	// previous sessions still decrypt what was sent before a handover, newest first.
	previous []*session
	// current encrypts everything that is sent.
	current *session
	// next is a session that the peer started and hasn't used yet. Until it does,
	// the peer might not have received our response, so we can't send with it.
	next *session

	// retire is called with every session that is dropped.
	retire func(*session)
}

// addInitiated adds a session from a handshake that this node started. The peer
// has responded, so the session is ready for use.
func (k *keyring) addInitiated(s *session) {
	k.supersede(k.current)
	// If the peer started a handshake at the same time, it may be sending with the result.
	k.supersede(k.next)
	k.current, k.next = s, nil
}

// addAnswered adds a session from a handshake that the peer started.
func (k *keyring) addAnswered(s *session) {
	if k.next != nil {
		k.retire(k.next) // The peer has never used it, and has started over.
	}
	k.next = s
}

// confirm records that the peer has used a session. It reports whether that made
// it the current one.
func (k *keyring) confirm(s *session) bool {
	if s != k.next {
		return false
	}
	k.supersede(k.current)
	k.current, k.next = k.next, nil
	return true
}

// supersede keeps a session only for decrypting, if there is one. It retires those that are
// too many or too old for that.
func (k *keyring) supersede(s *session) {
	if s == nil {
		return
	}
	var kept []*session
	for _, s := range slices.Insert(k.previous, 0, s) {
		if len(kept) < maxPreviousSessions && s.age() < rejectAfterTime {
			kept = append(kept, s)
		} else {
			k.retire(s)
		}
	}
	k.previous = kept
}

// clear drops all sessions.
func (k *keyring) clear() {
	for _, s := range append(k.previous, k.current, k.next) {
		if s != nil {
			k.retire(s)
		}
	}
	k.previous, k.current, k.next = nil, nil, nil
}
