//go:build !linux

package natprobe

import (
	"context"
	"net/netip"
)

// Only Linux exposes the ICMP error queue used for router discovery.
func routers(ctx context.Context, server netip.AddrPort) ([]netip.Addr, error) {
	return []netip.Addr{}, ctx.Err()
}
