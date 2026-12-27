//go:build !linux

package tun

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
)

// Create is only implemented on Linux so far.
func Create(string, int, netip.Prefix) (*Device, error) {
	return nil, fmt.Errorf("TUN devices on %s: %w", runtime.GOOS, errors.ErrUnsupported)
}
