//go:build !linux

package tun

import (
	"errors"
	"fmt"
	"runtime"
)

// Create is only implemented on Linux so far.
func Create(string, int) (*Device, error) {
	return nil, fmt.Errorf("TUN devices on %s: %w", runtime.GOOS, errors.ErrUnsupported)
}
