package tun

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"meshvpn/internal/packet"
)

// DefaultName leaves the number to the system, since other programs have such devices too.
// macOS accepts no other names than utun0, utun1 and so on.
const DefaultName = "utun"

// The kernel's names for the part of it that creates these devices, from <net/if_utun.h>.
const (
	utunControl       = "com.apple.net.utun_control"
	utunInterfaceName = 2 // UTUN_OPT_IFNAME
)

var errNoRoute = errors.New("the route was not added")

// Create makes a TUN device. It can't be used until BringUp is called. This needs root.
func Create(name string) (*Device, error) {
	unit, err := parseUnit(name)
	if err != nil {
		return nil, err
	}
	fd, err := openControlSocket()
	if err != nil {
		return nil, fmt.Errorf("open control socket: %w", err)
	}
	actualName, err := attach(fd, unit)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("create interface %s: %w", name, err), unix.Close(fd))
	}
	return &Device{name: actualName, packets: &utun{file: os.NewFile(uintptr(fd), actualName)}}, nil
}

// parseUnit returns the kernel's number for a name: 0 for any device that is free, 1 for
// utun0, and so on.
func parseUnit(name string) (uint32, error) {
	if name == DefaultName {
		return 0, nil
	}
	number, isUTUN := strings.CutPrefix(name, DefaultName)
	n, err := strconv.ParseUint(number, 10, 16)
	if !isUTUN || err != nil {
		return 0, fmt.Errorf("interface name %q: macOS only accepts utun, which picks a number, or utun with a number", name)
	}
	return uint32(n) + 1, nil
}

func openControlSocket() (int, error) {
	// The device exists as long as any process has this socket. So no program that is started at
	// the same time may inherit it.
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, unix.AF_SYS_CONTROL)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	return fd, err
}

// attach turns fd into the packet side of a new interface, and returns the interface's name.
func attach(fd int, unit uint32) (string, error) {
	var control unix.CtlInfo
	copy(control.Name[:], utunControl)
	if err := unix.IoctlCtlInfo(fd, &control); err != nil {
		return "", err
	}
	if err := unix.Connect(fd, &unix.SockaddrCtl{ID: control.Id, Unit: unit}); err != nil {
		return "", err
	}
	// Non-blocking mode lets the Go runtime wait for packets without tying up a thread, and
	// lets Close interrupt a Read.
	if err := unix.SetNonblock(fd, true); err != nil {
		return "", err
	}
	return unix.GetsockoptString(fd, unix.AF_SYS_CONTROL, utunInterfaceName)
}

// BringUp sets the MTU of the device and enables it. The device gets an IPv4 address, and
// a route to the network around it, unless the address is the zero Prefix. The system
// forgets both when the device is gone.
func (d *Device) BringUp(mtu int, address netip.Prefix) error {
	settings := []string{"mtu", strconv.Itoa(mtu), "up"}
	if !address.IsValid() {
		return run("/sbin/ifconfig", append([]string{d.name}, settings...)...)
	}
	// To macOS, the device is a cable with a single computer at the other end. Here it leads to
	// a whole network, which needs a route. The other end gets the node's own address.
	own := address.Addr().String()
	if err := run("/sbin/ifconfig", append([]string{d.name, "inet", address.String(), own}, settings...)...); err != nil {
		return err
	}
	d.packets = loopback{d.packets, address.Addr()}
	return addRoute(address.Masked(), d.name)
}

// addRoute sends all packets for a network to an interface.
func addRoute(network netip.Prefix, interfaceName string) error {
	command := exec.Command("/sbin/route", "-n", "add", "-inet", network.String(), "-interface", interfaceName)
	var problems strings.Builder
	command.Stderr = &problems
	// The exit status is 0 even if there already is a route for the network.
	if err := command.Run(); err != nil || problems.Len() > 0 {
		return fmt.Errorf("%v: %s (%w)", command, strings.TrimSpace(problems.String()), cmp.Or(err, errNoRoute))
	}
	return nil
}

func run(path string, args ...string) error {
	command := exec.Command(path, args...)
	if out, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %w: %s", command, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// macOS puts the address family in front of every packet, and expects it there as well.
const familySize = 4

// utun hides the address families.
type utun struct {
	file *os.File

	readMu     sync.Mutex
	readBuffer [familySize + 65535]byte

	writeMu     sync.Mutex
	writeBuffer []byte
}

func (u *utun) Read(b []byte) (int, error) {
	u.readMu.Lock()
	defer u.readMu.Unlock()
	n, err := u.file.Read(u.readBuffer[:])
	if err != nil {
		return 0, err
	}
	return copy(b, u.readBuffer[min(familySize, n):n]), nil
}

func (u *utun) Write(packet []byte) (int, error) {
	family := unix.AF_INET
	if len(packet) > 0 && packet[0]>>4 == 6 {
		family = unix.AF_INET6
	}
	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	u.writeBuffer = binary.BigEndian.AppendUint32(u.writeBuffer[:0], uint32(family))
	u.writeBuffer = append(u.writeBuffer, packet...)
	n, err := u.file.Write(u.writeBuffer)
	return max(0, n-familySize), err
}

func (u *utun) Close() error { return u.file.Close() }

// loopback returns packets for the device's own address to the system. Linux never lets them
// out, but macOS sends them into the tunnel like all others.
type loopback struct {
	io.ReadWriteCloser
	own netip.Addr
}

func (l loopback) Read(b []byte) (int, error) {
	for {
		n, err := l.ReadWriteCloser.Read(b)
		if err != nil {
			return 0, err
		}
		if header, err := packet.Parse(b[:n]); err != nil || header.Destination != l.own {
			return n, nil
		}
		if _, err := l.Write(b[:n]); err != nil {
			return 0, err
		}
	}
}
