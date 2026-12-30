package natprobe

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/stun"
)

func TestKind(t *testing.T) {
	path := []netip.Addr{netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("100.127.255.254")}
	for want, r := range map[string]Report{
		"offline":            {},
		"udp blocked":        {TCP443: true},
		"public":             {UDP: true, Mapping: none, Filtering: endpointIndependent},
		"full cone":          {UDP: true, Mapping: endpointIndependent, Filtering: endpointIndependent},
		"address-restricted": {UDP: true, Mapping: endpointIndependent, Filtering: addressDependent},
		"port-restricted":    {UDP: true, Mapping: endpointIndependent, Filtering: addressAndPortDependent, Routers: path[:1]},
		"symmetric":          {UDP: true, Mapping: addressAndPortDependent, Filtering: addressAndPortDependent},
		"carrier-grade":      {UDP: true, Mapping: endpointIndependent, Filtering: addressAndPortDependent, Routers: path},
		"other":              {UDP: true, Mapping: addressDependent, Filtering: endpointIndependent},
	} {
		if got := r.Kind(); got != want {
			t.Errorf("%+v.Kind() = %q, want %q", r, got, want)
		}
	}

	// A router in shared space doesn't make a symmetric NAT any easier to get through.
	symmetric := Report{UDP: true, Mapping: addressAndPortDependent, Filtering: addressAndPortDependent, Routers: path}
	if got := symmetric.Kind(); got != "symmetric" {
		t.Errorf("symmetric carrier NAT is called %q", got)
	}
	// Without a NAT, a firewall can still turn strangers away.
	firewalled := Report{UDP: true, Mapping: none, Filtering: addressAndPortDependent}
	if got := firewalled.Kind(); got == "public" {
		t.Errorf("firewalled machine is called %q", got)
	}
}

func TestDiscoverMissingOther(t *testing.T) {
	server, err := stun.Listen(netip.MustParseAddrPort("127.0.0.1:0"), netip.AddrPort{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx) }()
	_, err = Discover(ctx, server.Addr())
	cancel()
	if err == nil || !strings.Contains(err.Error(), "OTHER-ADDRESS") {
		t.Errorf("Discover() error = %v, want missing OTHER-ADDRESS", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func loopback(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func readRequest(t *testing.T, conn *net.UDPConn) (*stun.Request, netip.AddrPort) {
	t.Helper()
	var buf [512]byte
	n, from, err := conn.ReadFromUDPAddrPort(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	req, err := stun.ParseRequest(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	return req, from
}

func TestAskRetries(t *testing.T) {
	client, primary, alternate := loopback(t), loopback(t), loopback(t)
	dest := primary.LocalAddr().(*net.UDPAddr).AddrPort()
	source := alternate.LocalAddr().(*net.UDPAddr).AddrPort()
	done := make(chan error, 1)
	go func() {
		_, err := ask(t.Context(), client, dest, source)
		done <- err
	}()
	req, from := readRequest(t, primary)
	if req.ChangeIP || !req.ChangePort {
		t.Fatalf("got %+v, want change port only", req)
	}
	// Neither a response from the original port nor a stale ID on
	// the right port should prevent a retry.
	reply := stun.Response{ID: req.ID, Mapped: from, Origin: source}
	if _, err := primary.WriteToUDPAddrPort(reply.Marshal(), from); err != nil {
		t.Fatal(err)
	}
	stale := reply
	stale.ID[0] ^= 1
	if _, err := alternate.WriteToUDPAddrPort(stale.Marshal(), from); err != nil {
		t.Fatal(err)
	}
	again, addr := readRequest(t, primary)
	if addr != from || *again != *req {
		t.Fatalf("retry = %+v from %v, want %+v from %v", again, addr, req, from)
	}
	if _, err := alternate.WriteToUDPAddrPort(reply.Marshal(), from); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// TestRefusal has the server turn down a request for an answer from another socket. Taken
// for silence, that would look like a filter.
func TestRefusal(t *testing.T) {
	client, server := loopback(t), loopback(t)
	dest := server.LocalAddr().(*net.UDPAddr).AddrPort()
	done := make(chan error, 1)
	go func() {
		_, err := ask(t.Context(), client, dest, netip.AddrPortFrom(dest.Addr(), 1))
		done <- err
	}()
	request, from := readRequest(t, server)
	refusal := binary.BigEndian.AppendUint32(nil, 0x0111_0008) // An error, with 8 bytes after the header.
	refusal = binary.BigEndian.AppendUint32(refusal, 0x2112a442)
	refusal = append(refusal, request.ID[:]...)
	refusal = append(refusal, 0, 9, 0, 4, 0, 0, 4, 20)
	if _, err := server.WriteToUDPAddrPort(refusal, from); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "420") {
		t.Errorf("ask() error = %v, want error 420", err)
	}
}

func TestDiscoverCancellation(t *testing.T) {
	server := loopback(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := Discover(ctx, server.LocalAddr().(*net.UDPAddr).AddrPort())
		done <- err
	}()
	readRequest(t, server)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("Discover() error = %v, want context.Canceled", err)
	}
}
