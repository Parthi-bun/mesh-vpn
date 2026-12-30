package pq

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"testing"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/wire"
)

var binding = Binding{Initiator: noise.PublicKey{1}, Responder: noise.PublicKey{2}, Transcript: [32]byte{3}}

func TestExchange(t *testing.T) {
	var previous noise.PresharedKey
	for _, index := range []uint32{0, 42, 0xffffffff} {
		e, first, err := Start(binding, index)
		if err != nil {
			t.Fatal(err)
		}
		second, theirs, got, err := Respond(binding, first)
		if err != nil {
			t.Fatal(err)
		}
		ours, err := e.Finish(second)
		if err != nil {
			t.Fatal(err)
		}
		if ours != theirs || ours == previous || got != index {
			t.Fatal("exchange didn't agree on a fresh key and the expected index")
		}
		previous = ours
		for _, m := range [][]byte{first, second} {
			if len(m)%16 != 0 || len(m)+wire.TransportOverhead+8+40 > 1280 {
				t.Errorf("message of %d bytes needs padding or fragmentation", len(m))
			}
		}
	}
}

// TestKeyComesFromTheSecret derives the key again, the way decision record 12
// describes it. A key made only from what crosses the network would work just as
// well, but anyone who records the exchange could compute it later.
func TestKeyComesFromTheSecret(t *testing.T) {
	e, offer, err := Start(binding, 7)
	if err != nil {
		t.Fatal(err)
	}
	answer, theirs, _, err := Respond(binding, offer)
	if err != nil {
		t.Fatal(err)
	}
	ours, err := e.Finish(answer)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := e.key.Decapsulate(answer[headerSize:])
	if err != nil {
		t.Fatal(err)
	}
	info := "meshvpn WireGuard PSK ML-KEM-768 v1" + string(binding.Initiator[:]) + string(binding.Responder[:])
	want, err := hkdf.Key(sha256.New, secret, binding.Transcript[:], info, noise.KeySize)
	if err != nil {
		t.Fatal(err)
	}
	if ours != noise.PresharedKey(want) || theirs != noise.PresharedKey(want) {
		t.Error("the preshared key doesn't come from the ML-KEM secret")
	}
}

func TestBinding(t *testing.T) {
	derive := func(b Binding) noise.PresharedKey {
		t.Helper()
		key, err := b.derive(bytes.Repeat([]byte{1}, 32))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	for _, change := range []func(*Binding){
		func(b *Binding) { b.Initiator[1]++ },
		func(b *Binding) { b.Responder[1]++ },
		func(b *Binding) { b.Initiator, b.Responder = b.Responder, b.Initiator },
		func(b *Binding) { b.Transcript[1]++ },
	} {
		b := binding
		change(&b)
		if derive(b) == derive(binding) {
			t.Error("changing the binding didn't change the key")
		}
	}
}

func TestMessages(t *testing.T) {
	e, first, err := Start(binding, 12)
	if err != nil {
		t.Fatal(err)
	}
	second, _, _, err := Respond(binding, first)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func([]byte) []byte{
		func(b []byte) []byte { return b[:len(b)-1] },
		func(b []byte) []byte { return append(b, 0) },
		func(b []byte) []byte { b[0] = 0x45; return b },
		func(b []byte) []byte { b[8] = 1; return b },
	} {
		if _, _, _, err := Respond(binding, change(bytes.Clone(first))); err == nil {
			t.Error("accepted a malformed offer")
		}
		if _, err := e.Finish(change(bytes.Clone(second))); err == nil {
			t.Error("accepted a malformed answer")
		}
	}
	second[4]++
	if _, err := e.Finish(second); err == nil {
		t.Error("accepted the answer for another index")
	}
}

func FuzzMessages(f *testing.F) {
	e, first, err := Start(binding, 1)
	if err != nil {
		f.Fatal(err)
	}
	second, _, _, err := Respond(binding, first)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(first)
	f.Add(second)
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, _, _ = Respond(binding, b)
		_, _ = e.Finish(b)
	})
}
