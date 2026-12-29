//go:build !linux

package tun

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
)

// DefaultName is what a device is called if there is no reason for another name.
const DefaultName = "mesh0"

// Create is only implemented on Linux so far.
func Create(string) (*Device, error) {
	return nil, fmt.Errorf("TUN devices on %s: %w", runtime.GOOS, errors.ErrUnsupported)
}

// BringUp is only implemented on Linux so far.
func (d *Device) BringUp(int, netip.Prefix) error {
	return fmt.Errorf("TUN devices on %s: %w", runtime.GOOS, errors.ErrUnsupported)
}
