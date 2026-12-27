// Package tun creates TUN devices: virtual network interfaces whose packets are
// read and written by this process in place of network hardware.
//
// A packet that the operating system routes to the device comes out of Read, and
// a packet passed to Write appears to the operating system as if it had arrived
// from the network. Packets start at the IP header.
package tun

import "os"

// Device is a TUN device. It exists until Close is called or the process ends.
type Device struct {
	file *os.File
}

// Read reads one packet. A packet longer than b is truncated, so b should be at
// least as large as the device's MTU.
func (d *Device) Read(b []byte) (int, error) { return d.file.Read(b) }

// Write writes one packet.
func (d *Device) Write(packet []byte) (int, error) { return d.file.Write(packet) }

// Close removes the device and unblocks any Read in progress, which then
// returns an error that wraps [os.ErrClosed].
func (d *Device) Close() error { return d.file.Close() }
