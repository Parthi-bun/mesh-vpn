// Package tun creates TUN devices: virtual network interfaces whose packets are
// read and written by this process in place of network hardware.
//
// A packet that the operating system routes to the device comes out of Read, and
// a packet passed to Write appears to the operating system as if it had arrived
// from the network. Packets start at the IP header.
package tun

// maxPacketSize is the size of the largest IP packet.
const maxPacketSize = 1<<16 - 1

// Device is a TUN device. It exists until Close is called or the process ends.
type Device struct {
	name string
	// queue is where the packets are. How they look there depends on the operating system.
	queue *queue
}

// Name is what the operating system calls the device.
func (d *Device) Name() string { return d.name }

// Read waits until there is a packet. It may also return others that are there already. For each one,
// it calls add with the packet's size, and copies the packet to where add says. Only one goroutine at
// a time may call this.
func (d *Device) Read(add func(size int) []byte) error { return d.queue.read(add) }

// Write writes packets in their order, and may change them. It returns how many it couldn't write, and why.
func (d *Device) Write(packets [][]byte) (failed int, err error) { return d.queue.write(packets) }

// Close removes the device and unblocks any Read in progress, which then
// returns an error that wraps [os.ErrClosed].
func (d *Device) Close() error { return d.queue.close() }
