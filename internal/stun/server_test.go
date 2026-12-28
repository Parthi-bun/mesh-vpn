package stun

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func loopback(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func start(t *testing.T, s *Server) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(time.Second):
			t.Error("server didn't stop")
		}
	})
}

func checkReply(t *testing.T, client *net.UDPConn, req Request, dest, origin, other netip.AddrPort) {
	t.Helper()
	if _, err := client.WriteToUDPAddrPort(req.Marshal(), dest); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var buf [512]byte
	n, from, err := client.ReadFromUDPAddrPort(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseResponse(buf[:n])
	want := Response{ID: req.ID, Mapped: localAddr(client), Origin: origin, Other: other}
	if err != nil || from != origin || *got != want {
		t.Errorf("request %+v to %v: got %+v from %v, %v, want %+v from %v", req, dest, got, from, err, want, origin)
	}
}

func TestServerSockets(t *testing.T) {
	// Stand in for the four combinations with four distinct loopback
	// ports. Binding a second loopback IP isn't portable.
	s := &Server{sockets: []*net.UDPConn{loopback(t), loopback(t), loopback(t), loopback(t)}}
	start(t, s)
	client := loopback(t)
	for i, conn := range s.sockets {
		other := localAddr(s.sockets[3-i])
		for j, source := range s.sockets {
			req := Request{ID: TransactionID{byte(i), byte(j)}, ChangeIP: i/2 != j/2, ChangePort: i%2 != j%2}
			checkReply(t, client, req, localAddr(conn), localAddr(source), other)
		}
	}
}

// TestWildcard listens on all addresses, as the coordination server does.
func TestWildcard(t *testing.T) {
	s, err := Listen(netip.MustParseAddrPort("0.0.0.0:0"), netip.AddrPort{})
	if err != nil {
		t.Fatal(err)
	}
	start(t, s)
	client := loopback(t)
	address := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), s.Addr().Port())
	request := Request{ID: TransactionID{1}}
	if _, err := client.WriteToUDPAddrPort(request.Marshal(), address); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, MaxSize)
	n, err := client.Read(reply)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseResponse(reply[:n])
	if want := (Response{ID: request.ID, Mapped: localAddr(client)}); err != nil || *got != want {
		t.Errorf("got %+v, %v, want %+v", got, err, want)
	}
}

func TestSingleSocket(t *testing.T) {
	s, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), netip.AddrPort{})
	if err != nil {
		t.Fatal(err)
	}
	start(t, s)
	client := loopback(t)
	for _, b := range [][]byte{nil, Request{ChangePort: true}.Marshal(), Request{ChangeIP: true}.Marshal()} {
		if _, err := client.WriteToUDPAddrPort(b, s.Addr()); err != nil {
			t.Fatal(err)
		}
	}
	// On the single receive loop only the last request should get a reply.
	checkReply(t, client, Request{ID: TransactionID{1}}, s.Addr(), s.Addr(), netip.AddrPort{})
}
