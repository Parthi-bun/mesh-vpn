package probe

import (
	"bytes"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/stun"
	"github.com/Parthi-bun/mesh-vpn/internal/wire"
)

func newIdentity(t *testing.T) *noise.Identity {
	t.Helper()
	id, err := noise.NewIdentity(noise.GeneratePrivateKey())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func newChannel(t *testing.T, own, peer *noise.Identity) *Channel {
	t.Helper()
	c, err := NewChannel(own, peer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var messages = []Message{
	Ping{ID: ID{1, 2, 3}, Network: 1 << 40},
	Pong{ID{4, 5, 6}},
	Offer{},
	Offer{WantsReply: true, Network: 7, Addresses: []netip.AddrPort{
		netip.MustParseAddrPort("192.168.1.2:41641"),
		netip.MustParseAddrPort("[2001:db8::1]:1"),
	}},
}

func TestSealAndOpen(t *testing.T) {
	laptop, phone, stranger := newIdentity(t), newIdentity(t), newIdentity(t)
	sender, receiver := newChannel(t, laptop, phone), newChannel(t, phone, laptop)
	for _, message := range messages {
		sealed := sender.Seal(message)
		if label, ok := LabelOf(sealed); !ok || label != receiver.Label() {
			t.Errorf("%+v: the receiver doesn't recognise the label", message)
		}
		got, err := receiver.Open(sealed)
		if err != nil || !reflect.DeepEqual(got, message) {
			t.Errorf("Open() = %+v, %v, want %+v", got, err, message)
		}
		if _, err := receiver.Open(sealed); !errors.Is(err, ErrReplayed) {
			t.Errorf("Open() of the same message = %v, want %v", err, ErrReplayed)
		}
		if bytes.Equal(sealed, sender.Seal(message)) {
			t.Errorf("%+v: sealed in the same way twice", message)
		}
		for name, other := range map[string]*Channel{
			"the sender itself":             sender, // Someone may send it back.
			"a stranger":                    newChannel(t, stranger, laptop),
			"the receiver, from a stranger": newChannel(t, phone, stranger),
		} {
			if _, err := other.Open(sealed); err == nil {
				t.Errorf("%+v: opened by %s", message, name)
			}
		}
		for i := range sealed {
			damaged := bytes.Clone(sealed)
			damaged[i] ^= 1
			if _, err := receiver.Open(damaged); !errors.Is(err, ErrInvalid) {
				t.Errorf("%+v: opened after byte %d was changed", message, i)
			}
			if _, err := receiver.Open(sealed[:i]); !errors.Is(err, ErrInvalid) {
				t.Errorf("%+v: opened after it was cut to %d bytes", message, i)
			}
		}
	}
}

// TestOrder has messages overtake each other, and the sender restart.
func TestOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		laptop, phone := newIdentity(t), newIdentity(t)
		sender, receiver := newChannel(t, laptop, phone), newChannel(t, phone, laptop)
		var sealed [][]byte
		for range 100 { // Many of them in the same millisecond.
			sealed = append(sealed, sender.Seal(Ping{}))
			time.Sleep(time.Millisecond / 4)
		}
		for i := range sealed {
			if _, err := receiver.Open(sealed[len(sealed)-1-i]); err != nil {
				t.Errorf("message %d of %d from the end: %v", i, len(sealed), err)
			}
		}
		old := sender.Seal(Ping{})
		time.Sleep(time.Minute)
		if _, err := receiver.Open(newChannel(t, laptop, phone).Seal(Ping{})); err != nil {
			t.Errorf("after the sender has restarted: %v", err)
		}
		if _, err := receiver.Open(old); !errors.Is(err, ErrReplayed) {
			t.Errorf("Open() of a message that is a minute old = %v, want %v", err, ErrReplayed)
		}
	})
}

// TestDistinct makes sure that nothing else on the same socket can be mistaken for a probe,
// or the other way round.
func TestDistinct(t *testing.T) {
	channel := newChannel(t, newIdentity(t), newIdentity(t))
	for _, message := range messages {
		sealed := channel.Seal(message)
		if kind, err := wire.Classify(sealed); err == nil {
			t.Errorf("%+v looks like WireGuard's type %d", message, kind)
		}
		if _, err := stun.ParseResponse(sealed); err == nil {
			t.Errorf("%+v looks like STUN", message)
		}
	}
	for kind := byte(1); kind <= 4; kind++ {
		if _, ok := LabelOf(append([]byte{kind, 0, 0, 0}, make([]byte, 200)...)); ok {
			t.Errorf("WireGuard's type %d looks like a probe", kind)
		}
	}
	if _, ok := LabelOf(stun.Response{Mapped: netip.MustParseAddrPort("192.0.2.1:1")}.Marshal()); ok {
		t.Error("a STUN response looks like a probe")
	}
}

func TestTooManyAddresses(t *testing.T) {
	offer := Offer{Addresses: make([]netip.AddrPort, MaxAddresses+1)}
	for i := range offer.Addresses {
		offer.Addresses[i] = netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(i))
	}
	got, err := unmarshal(offer.marshal())
	if err != nil || !reflect.DeepEqual(got, Offer{Addresses: offer.Addresses[:MaxAddresses]}) {
		t.Errorf("unmarshal() = %+v, %v, want the first %d addresses", got, err, MaxAddresses)
	}
	tooLong := append(offer.marshal(), make([]byte, addressSize)...)
	if _, err := unmarshal(tooLong); err == nil {
		t.Errorf("unmarshal() accepted %d addresses", MaxAddresses+1)
	}
}

// FuzzUnmarshal covers what a hostile member could send. Others can't seal anything.
func FuzzUnmarshal(f *testing.F) {
	for _, message := range messages {
		f.Add(message.marshal())
	}
	f.Fuzz(func(t *testing.T, content []byte) {
		message, err := unmarshal(content)
		if err != nil {
			return
		}
		again, err := unmarshal(message.marshal())
		if err != nil || !reflect.DeepEqual(again, message) {
			t.Errorf("%+v became %+v, %v", message, again, err)
		}
	})
}
