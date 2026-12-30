// Package tun creates TUN devices: virtual network interfaces whose packets are
// read and written by this process in place of network hardware.
//
// A packet that the operating system routes to the device comes out of Read, and
// a packet passed to Write appears to the operating system as if it had arrived
// from the network. Packets start at the IP header.
package tun

import (
	"errors"
	"io"
)

// maxPacketSize is the size of the largest IP packet.
const maxPacketSize = 1<<16 - 1

// Device is a TUN device. It exists until Close is called or the process ends.
type Device struct {
	name    string
	packets io.ReadWriteCloser // One packet at a time.
	buffer  [maxPacketSize]byte
}

// Name is what the operating system calls the device.
func (d *Device) Name() string { return d.name }

// Read waits for packets. For each one, it calls add with the packet's size, and copies the packet to
// where add says. Only one goroutine at a time may call this.
func (d *Device) Read(add func(size int) []byte) error {
	n, err := d.packets.Read(d.buffer[:])
	if err != nil {
		return err
	}
	copy(add(n), d.buffer[:n])
	return nil
}

// Write writes packets in their order. If there is an error, the others are written nevertheless.
func (d *Device) Write(packets [][]byte) error {
	var problems []error
	for _, packet := range packets {
		if _, err := d.packets.Write(packet); err != nil {
			problems = append(problems, err)
		}
	}
	return errors.Join(problems...)
}

// Close removes the device and unblocks any Read in progress, which then
// returns an error that wraps [os.ErrClosed].
func (d *Device) Close() error { return d.packets.Close() }
