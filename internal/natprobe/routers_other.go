//go:build !linux && !darwin

package natprobe

import (
	"context"
	"net/netip"
)

// routers finds none, because it is only written for Linux and macOS.
func routers(ctx context.Context, server netip.AddrPort) ([]netip.Addr, error) {
	return []netip.Addr{}, ctx.Err()
}
