package stun

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// TestAnswerFromSameAddress asks a server that listens on all addresses at one that isn't the
// system's first choice for the answer. A NAT would only let an answer from that address in.
func TestAnswerFromSameAddress(t *testing.T) {
	for _, network := range []string{"[::]:0", "0.0.0.0:0"} {
		s, err := Listen(netip.MustParseAddrPort(network), netip.AddrPort{})
		if err != nil {
			t.Fatal(err)
		}
		start(t, s)
		client := loopback(t)
		for _, address := range []string{"127.0.0.1", "127.0.0.2", "127.1.2.3"} {
			asked := netip.AddrPortFrom(netip.MustParseAddr(address), s.Addr().Port())
			if from := ask(t, client, asked); from != asked {
				t.Errorf("listening on %s: asked %v, but %v has answered", network, asked, from)
			}
		}
	}
}

// ask sends a request, and returns the address that answers it.
func ask(t *testing.T, client *net.UDPConn, server netip.AddrPort) netip.AddrPort {
	t.Helper()
	if _, err := client.WriteToUDPAddrPort(Request{ID: TransactionID{1}}.Marshal(), server); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	_, from, err := client.ReadFromUDPAddrPort(make([]byte, MaxSize))
	if err != nil {
		t.Fatal(err)
	}
	return from
}
