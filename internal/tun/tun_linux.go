package tun

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"

	"golang.org/x/sys/unix"
)

// DefaultName is what a device is called if there is no reason for another name.
const DefaultName = "mesh0"

const clonePath = "/dev/net/tun"

// Create makes a TUN device. It can't be used until BringUp is called. This needs the
// CAP_NET_ADMIN capability.
func Create(name string) (*Device, error) {
	// Non-blocking mode lets the Go runtime wait for packets without tying up a
	// thread, and lets Close interrupt a Read.
	fd, err := unix.Open(clonePath, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", clonePath, err)
	}
	if err := attach(fd, name); err != nil {
		return nil, errors.Join(err, unix.Close(fd))
	}
	// os.NewFile registers the descriptor with the runtime's poller, which only
	// works once the descriptor is attached to a device.
	file := os.NewFile(uintptr(fd), clonePath)
	queue, err := newQueue(file)
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return &Device{name, queue}, nil
}

// attach turns fd into the packet side of a new interface.
func attach(fd int, name string) error {
	request, err := unix.NewIfreq(name)
	if err != nil {
		return fmt.Errorf("interface name %q: %w", name, err)
	}
	// IFF_NO_PI omits a four-byte prefix that would repeat the IP version. IFF_VNET_HDR adds one that
	// describes the work that is left to do.
	request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, request); err != nil {
		return fmt.Errorf("create interface %s: %w", name, err)
	}
	const work = unix.TUN_F_CSUM | unix.TUN_F_TSO4 | unix.TUN_F_TSO6
	if err := unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, work); err != nil {
		return fmt.Errorf("offer to divide packets for %s: %w", name, err)
	}
	return nil
}

// BringUp sets the MTU of the device and enables it. The device gets an IPv4 address, and
// a route to the network around it, unless the address is the zero Prefix.
func (d *Device) BringUp(mtu int, address netip.Prefix) error {
	// Interface settings are changed through a socket. Any kind will do.
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open control socket: %w", err)
	}
	defer unix.Close(fd)

	request, err := unix.NewIfreq(d.name)
	if err != nil {
		return fmt.Errorf("interface name %q: %w", d.name, err)
	}
	request.SetUint32(uint32(mtu))
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFMTU, request); err != nil {
		return fmt.Errorf("set MTU of %s to %d: %w", d.name, mtu, err)
	}

	if address.IsValid() {
		if err := setAddress(fd, d.name, address); err != nil {
			return fmt.Errorf("set address of %s to %v: %w", d.name, address, err)
		}
	}

	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, request); err != nil {
		return fmt.Errorf("get flags of %s: %w", d.name, err)
	}
	request.SetUint16(request.Uint16() | unix.IFF_UP)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, request); err != nil {
		return fmt.Errorf("bring up %s: %w", d.name, err)
	}
	return nil
}

// setAddress assigns an IPv4 address. The system adds the route once the interface is up.
func setAddress(fd int, name string, address netip.Prefix) error {
	request, err := unix.NewIfreq(name)
	if err != nil {
		return err
	}
	if err := request.SetInet4Addr(address.Addr().AsSlice()); err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFADDR, request); err != nil {
		return err
	}
	if err := request.SetInet4Addr(net.CIDRMask(address.Bits(), 32)); err != nil {
		return err
	}
	return unix.IoctlIfreq(fd, unix.SIOCSIFNETMASK, request)
}
