package natprobe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"
)

// routers follows only the private or shared part of an IPv4 path.
func routers(ctx context.Context, server netip.AddrPort) ([]netip.Addr, error) {
	path := []netip.Addr{}
	if !server.Addr().Is4() {
		return path, nil
	}
	const maxHops = 5
	for ttl := 1; ttl <= maxHops; ttl++ {
		ip, reached, err := hop(ctx, server, ttl)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, fmt.Errorf("probing hop %d: %w", ttl, err)
		}
		if reached || (ip.IsValid() && !ip.IsPrivate() && !sharedSpace.Contains(ip)) {
			break
		}
		if ip.IsValid() {
			path = append(path, ip)
		}
	}
	return path, nil
}

// hop uses a fresh socket per TTL. ICMP errors can arrive late and need
// only quote the UDP header, without the transaction ID.
func hop(ctx context.Context, server netip.AddrPort, ttl int) (ip netip.Addr, reached bool, err error) {
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return ip, false, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	raw, err := conn.SyscallConn()
	if err != nil {
		return ip, false, err
	}
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVERR, 1)
		if sockErr == nil {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl)
		}
	})
	if err != nil || sockErr != nil {
		return ip, false, errors.Join(err, sockErr)
	}

	_, err = ask(ctx, conn, server, server)
	if err == nil {
		return ip, true, nil
	}
	if errors.Is(err, errSilent) {
		return ip, false, nil
	}
	// An ICMP error makes the next read or write fail. The error queue retains the
	// details, including the address of the router that sent it.
	controlErr := raw.Control(func(fd uintptr) {
		ip, sockErr = readRouter(int(fd))
	})
	if controlErr != nil || sockErr != nil {
		return ip, false, errors.Join(err, controlErr, sockErr)
	}
	return ip, false, nil
}

func readRouter(fd int) (netip.Addr, error) {
	var buf [256]byte // Space for the control header, extended error and sockaddr.
	_, n, _, _, err := unix.Recvmsg(fd, nil, buf[:], unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
	if err != nil {
		return netip.Addr{}, err
	}
	messages, err := unix.ParseSocketControlMessage(buf[:n])
	if err != nil {
		return netip.Addr{}, err
	}
	for _, msg := range messages {
		if msg.Header.Level == unix.IPPROTO_IP && msg.Header.Type == unix.IP_RECVERR {
			return timeExceeded(msg.Data), nil
		}
	}
	return netip.Addr{}, nil
}

func timeExceeded(data []byte) netip.Addr {
	const icmpTimeExceeded = 11
	const ttlExpiredInTransit = 0
	var e unix.SockExtendedErr
	n, err := binary.Decode(data, binary.NativeEndian, &e)
	if err != nil || e.Origin != unix.SO_EE_ORIGIN_ICMP || e.Type != icmpTimeExceeded || e.Code != ttlExpiredInTransit {
		return netip.Addr{}
	}
	// SO_EE_OFFENDER immediately follows sock_extended_err.
	var from unix.RawSockaddrInet4
	if _, err := binary.Decode(data[n:], binary.NativeEndian, &from); err != nil || from.Family != unix.AF_INET {
		return netip.Addr{}
	}
	return netip.AddrFrom4(from.Addr)
}
