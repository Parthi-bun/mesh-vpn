// Package tun creates TUN devices: virtual network interfaces whose packets are
// read and written by this process in place of network hardware.
//
// A packet that the operating system routes to the device comes out of Read, and
// a packet passed to Write appears to the operating system as if it had arrived
// from the network. Packets start at the IP header.
package tun

import "io"

// Device is a TUN device. It exists until Close is called or the process ends.
type Device struct {
	name    string
	packets io.ReadWriteCloser
}

// Name is what the operating system calls the device.
func (d *Device) Name() string { return d.name }

// Read reads one packet. A packet longer than b is truncated, so b should be at
// least as large as the device's MTU.
func (d *Device) Read(b []byte) (int, error) { return d.packets.Read(b) }

// Write writes one packet.
func (d *Device) Write(packet []byte) (int, error) { return d.packets.Write(packet) }

// Close removes the device and unblocks any Read in progress, which then
// returns an error that wraps [os.ErrClosed].
func (d *Device) Close() error { return d.packets.Close() }
