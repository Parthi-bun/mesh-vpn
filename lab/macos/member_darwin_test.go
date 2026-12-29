//go:build lab

package macos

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
	if err := ping(m.own); err != nil {
		t.Errorf("this Mac can't reach its own address: %v", err)
	}
	m.mustTransfer(t, 5<<20)
	status, err := m.ctl("status")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, "active") {
		t.Errorf("there is no post-quantum session:\n%s", status)
	}

	if _, err := m.ctl("down"); err != nil {
		t.Fatal(err)
	}
	mustBeClean(t, before)
}

// TestCrash kills meshd, which then has no chance to clean up.
func TestCrash(t *testing.T) {
	before := traces(t)
	m := newMesh(t)
	m.mustPing(t)
	m.kill(t)
	mustBeClean(t, before)
	if _, err := m.ctl("up"); err != nil {
		t.Fatal(err)
	}
	m.mustPing(t)
}

// TestConflict has another program use the addresses of the mesh already. Packets for the mesh
// would then go somewhere else, so the VPN must not start.
func TestConflict(t *testing.T) {
	m := newMesh(t)
	if _, err := m.ctl("down"); err != nil {
		t.Fatal(err)
	}
	run(t, "route", "-n", "add", "-inet", meshNetwork, "-interface", "lo0")
	t.Cleanup(func() { try("route", "-n", "delete", "-inet", meshNetwork) })
	before := traces(t)
	if out, err := m.ctl("up"); err == nil || !strings.Contains(out, "File exists") {
		t.Errorf("up: %v\n%s", err, out)
	}
	mustBeClean(t, before)

	run(t, "route", "-n", "delete", "-inet", meshNetwork)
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
