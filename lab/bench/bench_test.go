package main

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestReadPings(t *testing.T) {
	trips, err := readPings(`PING 10.1.0.2 (10.1.0.2) 56(84) bytes of data.
64 bytes from 10.1.0.2: icmp_seq=1 ttl=64 time=0.081 ms
64 bytes from 10.1.0.2: icmp_seq=3 ttl=64 time=12.5 ms

--- 10.1.0.2 ping statistics ---
3 packets transmitted, 2 received, 33.3333% packet loss, time 10ms
`)
	if want := []float64{81, 12500}; err != nil || !slices.Equal(trips, want) {
		t.Errorf("readPings() = %v, %v; want %v", trips, err, want)
	}
	if _, err := readPings("3 packets transmitted, 0 received"); err == nil {
		t.Error("readPings() accepts an output without answers")
	}
}

func TestReadBusy(t *testing.T) {
	// 10 + 20 + 30 + 60 + 70 hundredths. The computer was idle for 40, and waited for a disk for 50.
	busy, err := readBusy("cpu  10 20 30 40 50 60 70 80 90 100\ncpu0 1 2 3 4 5 6 7 8 9 10\n")
	if want := 1900 * time.Millisecond; err != nil || busy != want {
		t.Errorf("readBusy() = %v, %v; want %v", busy, err, want)
	}
	for _, invalid := range []string{"", "cpu 1 2 3", "intr 1 2 3 4 5 6 7", "cpu 1 2 x 4 5 6 7"} {
		if _, err := readBusy(invalid); err == nil {
			t.Errorf("readBusy(%q) reports no error", invalid)
		}
	}
}

func TestPurposeOf(t *testing.T) {
	for _, sample := range []struct{ thread, stack, want string }{
		{"swapper", "default_idle_call\ndo_idle\ncpu_startup_entry", idle},
		{"swapper", "chacha_4block_xor_neon\n__do_softirq\ndo_idle", "encryption"},
		{"iperf3", "tun_net_xmit\ntcp_sendmsg", program},
		{"meshd", "golang.org/x/crypto/chacha20.xorKeyStreamVX.abi0\ngithub.com/Parthi-bun/mesh-vpn/internal/device.(*session).seal", "encryption"},
		{"meshd", "__wake_up_sync_key\nudp_sendmsg\nnet.(*UDPConn).WriteMsgUDPAddrPort", "send"},
		{"meshd", "tun_get_user\nos.(*File).Write\nmain.meshTUN.Write", "write-TUN"},
		{"kworker/u8:1-wg-crypt", "wg_packet_encrypt_worker\nprocess_one_work", "rest"},
	} {
		if got := purposeOf(sample.thread, sample.stack); got != sample.want {
			t.Errorf("purposeOf(%q, %q) = %q, want %q", sample.thread, sample.stack, got, sample.want)
		}
	}
}

func TestPercentile(t *testing.T) {
	values := []float64{5, 1, 4, 2, 3}
	for percent, want := range map[int]float64{1: 1, 20: 1, 21: 2, 50: 3, 99: 5, 100: 5} {
		if got := percentile(values, percent); got != want {
			t.Errorf("percentile(%d) = %v, want %v", percent, got, want)
		}
	}
}

func TestQuote(t *testing.T) {
	m := &machine{enter: []string{"sh", "-c"}}
	for _, text := range []string{"plain", "two words", `it's "quoted"`, "$HOME `date` \\ *", ""} {
		if got, err := m.run(t.Context(), `printf %s "$1"`, text); err != nil || got != text {
			t.Errorf("a script received %q instead of %q (%v)", got, text, err)
		}
	}
}

func TestCleanUpInReverse(t *testing.T) {
	m := &machine{enter: []string{"sh", "-c"}, files: t.TempDir()}
	for _, name := range []string{"first", "second"} {
		m.atEnd(`echo "$1" >>"$2/order"`, name, m.files)
	}
	if err := m.cleanUp(); err != nil {
		t.Fatal(err)
	}
	if got, err := m.run(t.Context(), `cat "$1/order"`, m.files); err != nil || got != "second\nfirst\n" {
		t.Errorf("cleaned up in the order %q (%v)", got, err)
	}
}

// TestFailedMeshIsCleanedUp has the start of a mesh fail after its server is running.
func TestFailedMeshIsCleanedUp(t *testing.T) {
	programs := t.TempDir()
	for name, script := range map[string]string{
		"mesh-control": "echo mesh://address; exec sleep 60",
		"meshctl":      "exit 1",
	} {
		if err := os.WriteFile(filepath.Join(programs, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	m := &machine{enter: []string{"sh", "-c"}, files: t.TempDir()}
	if _, err := (mesh{programs}).connect(t.Context(), m, m); err == nil {
		t.Fatal("connect() reports no error")
	}
	process, err := m.run(t.Context(), `cat "$1/control.pid"`, m.files)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.cleanUp(); err == nil {
		t.Error("cleanUp() doesn't report that there was no node")
	}
	isRunning := func() bool {
		_, err := m.run(t.Context(), `kill -0 "$1"`, strings.TrimSpace(process))
		return err == nil
	}
	for deadline := time.Now().Add(5 * time.Second); isRunning(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the server is still running")
		}
	}
}

// TestVersionsBetweenComputers checks that this is refused before anything happens to the computers.
func TestVersionsBetweenComputers(t *testing.T) {
	err := run(t.Context(), []string{"-vpn", "old=a", "-vpn", "new=b", "root@192.0.2.1", "root@192.0.2.2"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "one mesh at a time") {
		t.Errorf("run() = %v", err)
	}
}
