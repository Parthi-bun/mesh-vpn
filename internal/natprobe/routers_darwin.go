package natprobe

import (
	"context"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Parthi-bun/mesh-vpn/internal/command"
)

// routers leaves the work to traceroute, which belongs to the system. macOS only shows the
// messages of routers to programs that run as root, or that are allowed to like this one.
func routers(ctx context.Context, server netip.AddrPort) ([]netip.Addr, error) {
	if !server.Addr().Is4() {
		return []netip.Addr{}, nil
	}
	out, err := traceroute(ctx, server.Addr())
	if err != nil {
		return nil, err
	}
	return parseTraceroute(out, server.Addr()), nil
}

func traceroute(ctx context.Context, server netip.Addr) (string, error) {
	return command.Run(ctx, "", "/usr/sbin/traceroute", "-n", "-q", "1", "-w", "1",
		"-m", strconv.Itoa(maxHops), server.String())
}

// parseTraceroute returns the private routers at the beginning of a path. Each has a line with its
// number and address, or with a star if it hasn't answered. The last line is the server itself.
func parseTraceroute(output string, server netip.Addr) []netip.Addr {
	path := []netip.Addr{}
	for line := range strings.Lines(output) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip, err := netip.ParseAddr(fields[1])
		if err != nil {
			continue
		}
		if ip == server || !isPrivate(ip) {
			break
		}
		path = append(path, ip)
	}
	return path
}
