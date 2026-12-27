package netlab

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

// ListenUDP opens a socket inside the namespace for the test itself to use. A socket
// stays in the namespace it was created in, wherever it is used from.
func (ns *Namespace) ListenUDP(t *testing.T, addr netip.AddrPort) *net.UDPConn {
	t.Helper()
	var conn *net.UDPConn
	err := ns.do(func() (err error) {
		conn, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
		return err
	})
	if err != nil {
		t.Fatalf("listening on %s in %s: %v", addr, ns.Name, err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// ListenTCP is like [Namespace.ListenUDP], but accepts TCP connections.
func (ns *Namespace) ListenTCP(t *testing.T, addr netip.AddrPort) *net.TCPListener {
	t.Helper()
	var listener *net.TCPListener
	err := ns.do(func() (err error) {
		listener, err = net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(addr))
		return err
	})
	if err != nil {
		t.Fatalf("listening on %s in %s: %v", addr, ns.Name, err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

// DialTCP connects from inside the namespace.
func (ns *Namespace) DialTCP(t *testing.T, addr netip.AddrPort) *net.TCPConn {
	t.Helper()
	var conn *net.TCPConn
	err := ns.do(func() (err error) {
		conn, err = net.DialTCP("tcp4", nil, net.TCPAddrFromAddrPort(addr))
		return err
	})
	if err != nil {
		t.Fatalf("connecting to %s from %s: %v", addr, ns.Name, err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// do calls a function on a thread that is inside the namespace.
func (ns *Namespace) do(f func() error) error {
	file, err := os.Open(filepath.Join("/run/netns", ns.Name))
	if err != nil {
		return err
	}
	defer file.Close()
	result := make(chan error)
	go func() {
		// The thread is never unlocked. Go then discards it when the goroutine ends, so
		// no other goroutine can end up in the namespace.
		runtime.LockOSThread()
		if err := unix.Setns(int(file.Fd()), unix.CLONE_NEWNET); err != nil {
			result <- errors.Join(errors.New("entering the namespace"), err)
			return
		}
		result <- f()
	}()
	return <-result
}
