package tun

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"

	"golang.org/x/sys/unix"
)

const clonePath = "/dev/net/tun"

// Create makes a TUN device, sets its MTU and brings it up. The device gets an IPv4
// address, and a route to the network around it, unless the address is the zero Prefix.
// It needs the CAP_NET_ADMIN capability.
func Create(name string, mtu int, address netip.Prefix) (*Device, error) {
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
	device := &Device{file: os.NewFile(uintptr(fd), clonePath)}
	if err := bringUp(name, mtu, address); err != nil {
		return nil, errors.Join(err, device.Close())
	}
	return device, nil
}

// attach turns fd into the packet side of a new interface.
func attach(fd int, name string) error {
	request, err := unix.NewIfreq(name)
	if err != nil {
		return fmt.Errorf("interface name %q: %w", name, err)
	}
	// IFF_NO_PI omits a four-byte prefix that would repeat the IP version.
	request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, request); err != nil {
		return fmt.Errorf("create interface %s: %w", name, err)
	}
	return nil
}

// bringUp sets the MTU and address of an interface and enables it.
func bringUp(name string, mtu int, address netip.Prefix) error {
	// Interface settings are changed through a socket. Any kind will do.
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open control socket: %w", err)
	}
	defer unix.Close(fd)

	request, err := unix.NewIfreq(name)
	if err != nil {
		return fmt.Errorf("interface name %q: %w", name, err)
	}
	request.SetUint32(uint32(mtu))
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFMTU, request); err != nil {
		return fmt.Errorf("set MTU of %s to %d: %w", name, mtu, err)
	}

	if address.IsValid() {
		if err := setAddress(fd, name, address); err != nil {
			return fmt.Errorf("set address of %s to %v: %w", name, address, err)
		}
	}

	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, request); err != nil {
		return fmt.Errorf("get flags of %s: %w", name, err)
	}
	request.SetUint16(request.Uint16() | unix.IFF_UP)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, request); err != nil {
		return fmt.Errorf("bring up %s: %w", name, err)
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
