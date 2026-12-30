package noise

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/wire"
)

const (
	initiatorIndex = 0x11111111
	responderIndex = 0x22222222
)

var testPSK = PresharedKey{1, 2, 3}

func newTestIdentity(t *testing.T) *Identity {
	t.Helper()
	id, err := NewIdentity(GeneratePrivateKey())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestHandshake(t *testing.T) {
	for name, psk := range map[string]PresharedKey{"without a preshared key": {}, "with a preshared key": testPSK} {
		t.Run(name, func(t *testing.T) {
			alice, bob := newTestIdentity(t), newTestIdentity(t)
			now := TimestampAt(time.Now())

			initiator, initiation, err := Initiate(alice, bob.PublicKey(), psk, initiatorIndex, now)
			if err != nil {
				t.Fatal(err)
			}
			responder, err := ReadInitiation(bob, initiation)
			if err != nil {
				t.Fatal(err)
			}
			if responder.Remote != alice.PublicKey() || responder.Timestamp != now {
				t.Errorf("responder read %v at %x, want %v at %x",
					responder.Remote, responder.Timestamp, alice.PublicKey(), now)
			}
			response, bobKeys, err := responder.Respond(psk, responderIndex)
			if err != nil {
				t.Fatal(err)
			}
			if response.Sender != responderIndex || response.Receiver != initiatorIndex {
				t.Errorf("response indices = %x, %x", response.Sender, response.Receiver)
			}
			aliceKeys, err := initiator.Finish(response)
			if err != nil {
				t.Fatal(err)
			}
			if aliceKeys.Send != bobKeys.Receive || aliceKeys.Receive != bobKeys.Send {
				t.Error("the two sides derived different keys")
			}
			if aliceKeys.Transcript != bobKeys.Transcript || aliceKeys.Transcript == ([KeySize]byte{}) {
				t.Error("the handshake has no common transcript hash")
			}
			if aliceKeys.Send == aliceKeys.Receive {
				t.Error("both directions use the same key")
			}
		})
	}
}

func TestHandshakesAreIndependent(t *testing.T) {
	alice, bob := newTestIdentity(t), newTestIdentity(t)
	seen := make(map[[KeySize]byte]bool)
	for range 3 {
		initiator, initiation, err := Initiate(alice, bob.PublicKey(), testPSK, 1, Timestamp{})
		if err != nil {
			t.Fatal(err)
		}
		responder, err := ReadInitiation(bob, initiation)
		if err != nil {
			t.Fatal(err)
		}
		response, _, err := responder.Respond(testPSK, 2)
		if err != nil {
			t.Fatal(err)
		}
		keys, err := initiator.Finish(response)
		if err != nil {
			t.Fatal(err)
		}
		if seen[keys.Send] || seen[keys.Receive] || seen[keys.Transcript] {
			t.Fatal("a key was derived twice")
		}
		seen[keys.Send], seen[keys.Receive], seen[keys.Transcript] = true, true, true
	}
}

func TestReadInitiationRejectsForgeries(t *testing.T) {
	alice, bob, eve := newTestIdentity(t), newTestIdentity(t), newTestIdentity(t)
	_, genuine, err := Initiate(alice, bob.PublicKey(), PresharedKey{}, 1, Timestamp{})
	if err != nil {
		t.Fatal(err)
	}

	tests := map[string]func(*wire.Initiation){
		"changed ephemeral":  func(m *wire.Initiation) { m.Ephemeral[0] ^= 1 },
		"zero ephemeral":     func(m *wire.Initiation) { m.Ephemeral = [32]byte{} },
		"changed static":     func(m *wire.Initiation) { m.EncryptedStatic[0] ^= 1 },
		"changed static tag": func(m *wire.Initiation) { m.EncryptedStatic[47] ^= 1 },
		"changed timestamp":  func(m *wire.Initiation) { m.EncryptedTimestamp[0] ^= 1 },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			forged := *genuine
			change(&forged)
			if _, err := ReadInitiation(bob, &forged); err == nil {
				t.Error("ReadInitiation accepted a forged message")
			}
		})
	}
	t.Run("meant for someone else", func(t *testing.T) {
		if _, err := ReadInitiation(eve, genuine); !errors.Is(err, ErrDecrypt) {
			t.Errorf("ReadInitiation() error = %v, want ErrDecrypt", err)
		}
	})
}

// TestReadInitiationRequiresTheStaticKey checks that knowing someone's public key
// isn't enough to initiate a handshake in their name.
func TestReadInitiationRequiresTheStaticKey(t *testing.T) {
	alice, bob, eve := newTestIdentity(t), newTestIdentity(t), newTestIdentity(t)
	impostor := &Identity{private: eve.private, public: alice.public}
	_, initiation, err := Initiate(impostor, bob.PublicKey(), PresharedKey{}, 1, Timestamp{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInitiation(bob, initiation); !errors.Is(err, ErrDecrypt) {
		t.Errorf("ReadInitiation() error = %v, want ErrDecrypt", err)
	}
}

func TestFinishSurvivesForgedResponses(t *testing.T) {
	alice, bob := newTestIdentity(t), newTestIdentity(t)
	initiator, initiation, err := Initiate(alice, bob.PublicKey(), testPSK, 1, Timestamp{})
	if err != nil {
		t.Fatal(err)
	}
	responder, err := ReadInitiation(bob, initiation)
	if err != nil {
		t.Fatal(err)
	}
	genuine, _, err := responder.Respond(testPSK, 2)
	if err != nil {
		t.Fatal(err)
	}
	wrongPSK, _, err := responder.Respond(PresharedKey{9}, 2)
	if err != nil {
		t.Fatal(err)
	}

	changedTag, changedEphemeral, zeroEphemeral := *genuine, *genuine, *genuine
	changedTag.EncryptedEmpty[0] ^= 1
	changedEphemeral.Ephemeral[0] ^= 1
	zeroEphemeral.Ephemeral = [32]byte{}
	for name, forged := range map[string]*wire.Response{
		"changed tag":         &changedTag,
		"changed ephemeral":   &changedEphemeral,
		"zero ephemeral":      &zeroEphemeral,
		"wrong preshared key": wrongPSK,
	} {
		if _, err := initiator.Finish(forged); err == nil {
			t.Errorf("%s: Finish accepted a forged response", name)
		}
	}
	if _, err := initiator.Finish(genuine); err != nil {
		t.Errorf("Finish rejected the genuine response after forgeries: %v", err)
	}
}

func TestTimestamp(t *testing.T) {
	// 1 January 2000 is 946684800 in Unix time. Adding 2^62 + 10 gives this label.
	base := time.Unix(946684800, 0)
	want := Timestamp{0x40, 0, 0, 0, 0x38, 0x6d, 0x43, 0x8a}
	if got := TimestampAt(base); got != want {
		t.Errorf("TimestampAt(2000) = %x, want %x", got, want)
	}

	first := TimestampAt(base)
	for _, step := range []time.Duration{20 * time.Millisecond, time.Second, 24 * time.Hour} {
		later := TimestampAt(base.Add(step))
		if !later.After(first) || first.After(later) {
			t.Errorf("timestamps %v apart are not in order", step)
		}
	}
	if first.After(first) {
		t.Error("a timestamp is after itself")
	}
	if got := TimestampAt(base.Add(time.Millisecond)); got != first {
		t.Error("the timestamp reveals milliseconds")
	}
}

func TestKeyText(t *testing.T) {
	// This pair was generated with "wg genkey" and "wg pubkey".
	const privateText, publicText = "aJ5qizN6kq03PrrBkfQA+Jo8RAiJq17TIgmZ9p5SxVw=", "PKA5GCvFVkt/z8+l+ldiNBSTEOVB3PYJj/E2+MgD/Gk="
	var private PrivateKey
	if err := private.UnmarshalText([]byte(privateText)); err != nil {
		t.Fatal(err)
	}
	id, err := NewIdentity(private)
	if err != nil {
		t.Fatal(err)
	}
	if got := id.PublicKey().String(); got != publicText {
		t.Errorf("public key = %s, want %s", got, publicText)
	}

	for name, text := range map[string]string{
		"not base64": "not a key!",
		"too short":  base64.StdEncoding.EncodeToString(make([]byte, 31)),
		"too long":   base64.StdEncoding.EncodeToString(make([]byte, 33)),
		"empty":      "",
	} {
		if err := new(PublicKey).UnmarshalText([]byte(text)); err == nil {
			t.Errorf("%s: UnmarshalText accepted %q", name, text)
		}
	}
	if _, err := NewIdentity(PrivateKey{}); err == nil {
		t.Error("NewIdentity accepted a zero key")
	}
}

func TestSecretsAreNotPrinted(t *testing.T) {
	private, psk := GeneratePrivateKey(), testPSK
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(format, private); got != redacted {
			t.Errorf("Sprintf(%q, private key) = %q", format, got)
		}
		nested := fmt.Sprintf(format, struct{ Key PresharedKey }{psk})
		if !strings.Contains(nested, redacted) {
			t.Errorf("Sprintf(%q) of a struct with a preshared key = %q", format, nested)
		}
	}
}

func TestPairSecrets(t *testing.T) {
	var ids []*Identity
	for range 3 {
		id, err := NewIdentity(GeneratePrivateKey())
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	derive := func(own, peer *Identity, purpose string) (outgoing, incoming string) {
		t.Helper()
		out, in, err := own.PairSecrets(peer.PublicKey(), purpose, 40)
		if err != nil || len(out) != 40 || len(in) != 40 {
			t.Fatalf("PairSecrets() = %d and %d bytes, %v", len(out), len(in), err)
		}
		return string(out), string(in)
	}
	a, b, c := ids[0], ids[1], ids[2]
	outgoing, incoming := derive(a, b, "test")
	if theirOutgoing, theirIncoming := derive(b, a, "test"); outgoing != theirIncoming || incoming != theirOutgoing {
		t.Error("the two sides have different secrets")
	}
	seen := map[string]bool{outgoing: true, incoming: true}
	for _, other := range []struct {
		peer    *Identity
		purpose string
	}{{b, "other"}, {c, "test"}} {
		out, in := derive(a, other.peer, other.purpose)
		seen[out], seen[in] = true, true
	}
	if len(seen) != 6 {
		t.Errorf("only %d of 6 secrets are different", len(seen))
	}
	// With this key, everybody would know the secret.
	if _, _, err := a.PairSecrets(PublicKey{}, "test", 40); err == nil {
		t.Error("PairSecrets() accepted a key of zeros")
	}
}
