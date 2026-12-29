//go:build lab

package local

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestMember(t *testing.T) {
	before := traces(t)
	m := newMesh(t)
	m.mustPing(t)
	if err := ping(m.own.String()); err != nil {
		t.Errorf("this computer can't reach its own address: %v", err)
	}
	m.mustTransfer(t, 5<<20)
	if mtu := interfaceWith(t, m.own).MTU; mtu != 1420 {
		t.Errorf("the MTU of the tunnel is %d", mtu)
	}
	if out, err := lookUp("mirror"); err != nil {
		t.Errorf("the short name doesn't work: %v", err)
	} else if !strings.Contains(out, m.mirror.String()) {
		t.Errorf("the short name doesn't lead to %v: %s", m.mirror, out)
	}
	status, err := m.ctl("status")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, "active") {
		t.Errorf("there is no post-quantum session:\n%s", status)
	}
	// The server's own STUN can't find out the kind of NAT.
	results, err := m.ctl("measure", "-rounds", "1", "-stun", m.server, "mirror")
	if err != nil || !strings.Contains(results, "| unknown | mirror | 1 of 1 |") {
		t.Errorf("measuring the connection: %v\n%s", err, results)
	}

	if _, err := m.ctl("down"); err != nil {
		t.Fatal(err)
	}
	mustBeClean(t, before)
}

// interfaceWith returns the network interface that has a certain address.
func interfaceWith(t *testing.T, address netip.Addr) net.Interface {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range interfaces {
		addresses, err := i.Addrs()
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range addresses {
			if a.(*net.IPNet).IP.Equal(address.AsSlice()) {
				return i
			}
		}
	}
	t.Fatalf("no interface has the address %v", address)
	return net.Interface{}
}

// TestCrash kills meshd, which then has no chance to clean up.
func TestCrash(t *testing.T) {
	before := traces(t)
	m := newMesh(t)
	m.mustPing(t)
	if err := m.kill(); err != nil {
		t.Fatal(err)
	}
	mustBeClean(t, before)
	if _, err := m.ctl("up"); err != nil {
		t.Fatal(err)
	}
	m.mustPing(t)
}

// mustTransfer sends data to the mirror and back over TCP.
func (m *mesh) mustTransfer(t *testing.T, size int) {
	t.Helper()
	listener, err := net.Listen("tcp", netip.AddrPortFrom(m.own, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).AddrPort().Port()
	data := make([]byte, size)
	rand.Read(data)

	sent := make(chan error, 1)
	go func() {
		conn, err := net.DialTimeout("tcp", netip.AddrPortFrom(m.mirror, port).String(), 10*time.Second)
		if err != nil {
			sent <- err
			listener.Close()
			return
		}
		defer conn.Close()
		_, err = conn.Write(data)
		sent <- err
	}()
	start := time.Now()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(<-sent)
	}
	defer conn.Close()
	if from := conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr(); from != m.mirror {
		t.Errorf("the connection comes from %v, so it didn't pass through the other member", from)
	}
	conn.SetDeadline(time.Now().Add(time.Minute))
	received, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(received, data) {
		t.Errorf("%d of %d bytes arrived, or they are damaged: %v", len(received), size, err)
	}
	if err := <-sent; err != nil {
		t.Error(err)
	}
	t.Logf("%d MiB there and back in %v", size>>20, time.Since(start).Round(time.Millisecond))
}
