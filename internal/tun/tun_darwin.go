package tun

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/Parthi-bun/mesh-vpn/internal/command"
	"github.com/Parthi-bun/mesh-vpn/internal/packet"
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
	return &Device{actualName, &queue{file: os.NewFile(uintptr(fd), actualName)}}, nil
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

// LimitSegments does nothing, because macOS never hands over packets that are larger than the MTU.
func (d *Device) LimitSegments(int) error { return nil }

// BringUp sets the MTU of the device and enables it. The device gets an IPv4 address, and
// a route to the network around it, unless the address is the zero Prefix. The system
// forgets both when the device is gone.
func (d *Device) BringUp(mtu int, address netip.Prefix) error {
	configure := func(settings ...string) error {
		settings = append(append([]string{d.name}, settings...), "mtu", strconv.Itoa(mtu), "up")
		_, err := command.Run(context.Background(), "", "/sbin/ifconfig", settings...)
		return err
	}
	if !address.IsValid() {
		return configure()
	}
	// To macOS, the device is a cable with a single computer at the other end. Here it leads to
	// a whole network, which needs a route. The other end gets the node's own address.
	if err := configure("inet", address.String(), address.Addr().String()); err != nil {
		return err
	}
	d.queue.own = address.Addr()
	return addRoute(address.Masked(), d.name)
}

// addRoute sends all packets for a network to an interface.
func addRoute(network netip.Prefix, interfaceName string) error {
	route := exec.Command("/sbin/route", "-n", "add", "-inet", network.String(), "-interface", interfaceName)
	var problems strings.Builder
	route.Stderr = &problems
	// The exit status is 0 even if there already is a route for the network.
	if err := route.Run(); err != nil || problems.Len() > 0 {
		return fmt.Errorf("%v: %s (%w)", route, strings.TrimSpace(problems.String()), cmp.Or(err, errNoRoute))
	}
	return nil
}

// macOS puts the address family in front of every packet, and expects it there as well.
const familySize = 4

// queue is where macOS and this process exchange packets, one with each system call.
type queue struct {
	file *os.File
	// own is the device's address, if it has one. Linux never lets packets for it out, but macOS sends
	// them into the tunnel like all others.
	own netip.Addr

	readBuffer [familySize + maxPacketSize]byte

	writeMu     sync.Mutex
	writeBuffer []byte
}

func (q *queue) close() error { return q.file.Close() }

func (q *queue) read(add func(size int) []byte) error {
	for {
		n, err := q.file.Read(q.readBuffer[:])
		if err != nil {
			return err
		}
		data := q.readBuffer[min(familySize, n):n]
		if header, err := packet.Parse(data); err != nil || header.Destination != q.own {
			copy(add(len(data)), data)
			return nil
		}
		if _, err := q.write([][]byte{data}); err != nil {
			return err
		}
	}
}

func (q *queue) write(packets [][]byte) (failed int, err error) {
	q.writeMu.Lock()
	defer q.writeMu.Unlock()
	var problems []error
	for _, packet := range packets {
		family := unix.AF_INET
		if len(packet) > 0 && packet[0]>>4 == 6 {
			family = unix.AF_INET6
		}
		q.writeBuffer = binary.BigEndian.AppendUint32(q.writeBuffer[:0], uint32(family))
		q.writeBuffer = append(q.writeBuffer, packet...)
		if _, err := q.file.Write(q.writeBuffer); err != nil {
			problems = append(problems, err)
		}
	}
	return len(problems), errors.Join(problems...)
}
