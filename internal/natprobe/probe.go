package natprobe

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/stun"
)

// UDP loses packets, so silence means something only after several attempts. If the
// connection itself fails for all of them, about two seconds, the result can be wrong.
const (
	retryInterval = 300 * time.Millisecond
	attempts      = 7
)

// maxHops is how far away routers are looked for. Those of a home and its provider come first.
const maxHops = 5

// errSilent reports that no attempt got an answer.
var errSilent = errors.New("no answer")

// probe is one measurement. All its requests leave from the same port, or a NAT would
// treat them as unrelated.
type probe struct {
	conn   *net.UDPConn
	server netip.AddrPort
	// other is a second socket of the server. Both its address and its port differ.
	other netip.AddrPort
}

// Discover describes this machine's access to the internet, as seen by a server that
// supports RFC 5780.
func Discover(ctx context.Context, server netip.AddrPort) (*Report, error) {
	server = netip.AddrPortFrom(server.Addr().Unmap(), server.Port())
	conn, err := listen(server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	p := &probe{conn: conn, server: server}
	report := &Report{Local: conn.LocalAddr().(*net.UDPAddr).AddrPort(), Routers: []netip.Addr{}}
	first, err := ask(ctx, conn, server, server)
	if errors.Is(err, errSilent) {
		report.TCP443 = connects(ctx, netip.AddrPortFrom(server.Addr(), 443))
		return report, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	report.UDP, report.External, p.other = true, first.Mapped, first.Other
	if !p.other.IsValid() {
		return nil, fmt.Errorf("%s doesn't support RFC 5780: its answer has no OTHER-ADDRESS", server)
	}
	if p.other.Addr().BitLen() != server.Addr().BitLen() || p.other.Addr() == server.Addr() || p.other.Port() == server.Port() {
		return nil, fmt.Errorf("%s doesn't support RFC 5780: its OTHER-ADDRESS is %s", server, p.other)
	}

	// Filtering comes first. The requests that test the mapping go to the server's other
	// address, and would open the very filter that is being tested.
	if report.Filtering, err = p.filtering(ctx); err != nil {
		return nil, fmt.Errorf("testing the filtering: %w", err)
	}
	if report.Mapping, err = p.mapping(ctx, report.Local, report.External); err != nil {
		return nil, fmt.Errorf("testing the mapping: %w", err)
	}
	if report.Routers, err = routers(ctx, server); err != nil {
		return nil, fmt.Errorf("looking for routers: %w", err)
	}
	return report, nil
}

// listen opens a socket on the address that the kernel would use to reach the server.
// Connecting is how to ask for it, and sends nothing. The probe itself needs a socket
// that isn't connected, because answers come from several addresses.
func listen(server netip.AddrPort) (*net.UDPConn, error) {
	route, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(server))
	if err != nil {
		return nil, err
	}
	defer route.Close()
	local := route.LocalAddr().(*net.UDPAddr)
	return net.ListenUDP("udp", &net.UDPAddr{IP: local.IP, Zone: local.Zone})
}

func connects(ctx context.Context, server netip.AddrPort) bool {
	dialer := net.Dialer{Timeout: attempts * retryInterval}
	conn, err := dialer.DialContext(ctx, "tcp", server.String())
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// filtering asks for answers from sockets that nothing was sent to. Those that arrive
// show what the NAT lets through (RFC 5780, section 4.4).
func (p *probe) filtering(ctx context.Context) (string, error) {
	for _, test := range []struct {
		source netip.AddrPort
		result string
	}{
		{p.other, endpointIndependent},
		{netip.AddrPortFrom(p.server.Addr(), p.other.Port()), addressDependent},
	} {
		_, err := ask(ctx, p.conn, p.server, test.source)
		if err == nil {
			return test.result, nil
		}
		if !errors.Is(err, errSilent) {
			return "", err
		}
	}
	return addressAndPortDependent, nil
}

// mapping compares the external addresses that different sockets of the server see
// (RFC 5780, section 4.3).
func (p *probe) mapping(ctx context.Context, local, external netip.AddrPort) (string, error) {
	if external == local {
		return none, nil
	}
	otherIP := netip.AddrPortFrom(p.other.Addr(), p.server.Port())
	second, err := ask(ctx, p.conn, otherIP, otherIP)
	if err != nil {
		return "", err
	}
	if second.Mapped == external {
		return endpointIndependent, nil
	}
	third, err := ask(ctx, p.conn, p.other, p.other)
	if err != nil {
		return "", err
	}
	if third.Mapped == second.Mapped {
		return addressDependent, nil
	}
	return addressAndPortDependent, nil
}

// ask sends a request to one socket of the server and waits for the answer from another,
// or from the same one. All attempts share an ID, so that a late answer still counts.
func ask(ctx context.Context, conn *net.UDPConn, to, from netip.AddrPort) (*stun.Response, error) {
	request := stun.Request{ChangeIP: from.Addr() != to.Addr(), ChangePort: from.Port() != to.Port()}
	rand.Read(request.ID[:])
	packet := request.Marshal()
	for range attempts {
		_, err := conn.WriteToUDPAddrPort(packet, to)
		if err != nil {
			return nil, errors.Join(ctx.Err(), err)
		}
		response, err := readResponse(conn, to, from, request.ID)
		if err == nil {
			return response, nil
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, errors.Join(ctx.Err(), err)
		}
	}
	return nil, fmt.Errorf("%w from %s", errSilent, from)
}

// readResponse waits for the answer to one attempt and ignores everything else. A refusal
// counts as an answer. It comes from the socket that was asked, even if another should have
// replied, and mistaking it for silence would make up a filter that isn't there.
func readResponse(conn *net.UDPConn, to, from netip.AddrPort, id stun.TransactionID) (*stun.Response, error) {
	if err := conn.SetReadDeadline(time.Now().Add(retryInterval)); err != nil {
		return nil, err
	}
	buffer := make([]byte, stun.MaxSize+1)
	for {
		n, sender, err := conn.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return nil, err
		}
		response, err := stun.ParseResponse(buffer[:n])
		if refusal, ok := errors.AsType[*stun.ErrorResponse](err); ok && sender == to && refusal.ID == id {
			return nil, refusal
		}
		if err == nil && sender == from && response.ID == id {
			return response, nil
		}
	}
}
