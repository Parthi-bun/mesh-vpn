package cookie

import (
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/wire"
)

var (
	serverKey = noise.PublicKey{1}
	source    = netip.MustParseAddrPort("192.0.2.1:1000")
)

func newMessage() []byte { return (&wire.Initiation{Sender: 42}).Marshal() }

func TestMAC1(t *testing.T) {
	message := newMessage()
	NewStamper(serverKey).Stamp(message)

	if !NewChecker(serverKey).CheckMAC1(message) {
		t.Error("a genuine message was rejected")
	}
	if NewChecker(noise.PublicKey{2}).CheckMAC1(message) {
		t.Error("a message for another node was accepted")
	}
	message[10] ^= 1
	if NewChecker(serverKey).CheckMAC1(message) {
		t.Error("a changed message was accepted")
	}
}

func TestCookieExchange(t *testing.T) {
	stamper, checker := NewStamper(serverKey), NewChecker(serverKey)

	first := newMessage()
	stamper.Stamp(first)
	if checker.CheckMAC2(first, source) {
		t.Fatal("a message without a cookie passed")
	}
	reply := checker.Reply(first, source)
	if reply.Receiver != 42 {
		t.Errorf("reply is addressed to index %d, want 42", reply.Receiver)
	}
	if err := stamper.ReadReply(reply); err != nil {
		t.Fatal(err)
	}

	second := newMessage()
	stamper.Stamp(second)
	if !checker.CheckMAC1(second) || !checker.CheckMAC2(second, source) {
		t.Error("a message with a cookie was rejected")
	}
	for _, other := range []string{"192.0.2.2:1000", "192.0.2.1:1001"} {
		if checker.CheckMAC2(second, netip.MustParseAddrPort(other)) {
			t.Errorf("a cookie for %v was accepted from %v", source, other)
		}
	}
}

func TestReadReplyRejectsForgeries(t *testing.T) {
	stamper, checker := NewStamper(serverKey), NewChecker(serverKey)
	unsolicited := checker.Reply(newMessage(), source)
	if err := stamper.ReadReply(unsolicited); !errors.Is(err, ErrUnexpectedReply) {
		t.Errorf("reply before any message: error = %v", err)
	}

	message := newMessage()
	stamper.Stamp(message)
	if err := stamper.ReadReply(unsolicited); !errors.Is(err, ErrUnexpectedReply) {
		t.Errorf("reply to another message: error = %v", err)
	}
	reply := checker.Reply(message, source)
	if err := stamper.ReadReply(reply); err != nil {
		t.Fatalf("genuine reply after a forgery: %v", err)
	}
	if err := stamper.ReadReply(reply); !errors.Is(err, ErrUnexpectedReply) {
		t.Errorf("repeated reply: error = %v", err)
	}
}

func TestCookiesExpire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stamper, checker := NewStamper(serverKey), NewChecker(serverKey)
		message := newMessage()
		stamper.Stamp(message)
		if err := stamper.ReadReply(checker.Reply(message, source)); err != nil {
			t.Fatal(err)
		}

		time.Sleep(cookieLifetime - time.Second)
		message = newMessage()
		stamper.Stamp(message)
		if !checker.CheckMAC2(message, source) {
			t.Error("the cookie expired too early")
		}
		stamped := message

		time.Sleep(time.Second)
		message = newMessage()
		stamper.Stamp(message)
		if _, _, _, mac2 := split(message); [wire.MACSize]byte(mac2) != (mac{}) {
			t.Error("an expired cookie was still used")
		}

		time.Sleep(secretLifetime - cookieLifetime)
		if checker.CheckMAC2(stamped, source) {
			t.Error("a cookie was accepted after its secret changed")
		}
	})
}
