package main

import (
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/device"
	"github.com/Parthi-bun/mesh-vpn/internal/node"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
)

func TestPlain(t *testing.T) {
	for text, want := range map[string]string{
		"web  10.90.0.1\n":               "web  10.90.0.1\n",
		"Büro, 事務所":                      "Büro, 事務所",
		"\x1b]52;c;cm0gLXJmIH4K\x07web":  "\ufffd]52;c;cm0gLXJmIH4K\ufffdweb", // Puts something into the clipboard.
		"\u009b2J":                       "\ufffd2J",                          // Clears the screen.
		"a backspace\b, a return\r, \t.": "a backspace\ufffd, a return\ufffd, \ufffd.",
	} {
		if got := plain(text); got != want {
			t.Errorf("plain(%q) = %q, want %q", text, got, want)
		}
	}
}

// TestStatusIsPlain asks a meshd whose name would clear the screen.
func TestStatusIsPlain(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	d, err := device.New(device.Config{PrivateKey: noise.GeneratePrivateKey(), MTU: 1420}, nil, nil, log)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "") // The path of a socket has to be short.
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	closeStatus, err := node.ServeTunnelStatus(t.Context(), dir, "\u009b2Jweb", d, log)
	if err != nil {
		t.Fatal(err)
	}
	defer closeStatus()

	for _, args := range [][]string{{"-state", dir}, {"-state", dir, "-json"}} {
		out, err := printed(t, func() error { return status(t.Context(), args) })
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "\ufffd2Jweb") {
			t.Errorf("status %q prints %q", args, out)
		}
	}
}

// printed calls a function, and returns what it prints.
func printed(t *testing.T, call func() error) (string, error) {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	before := os.Stdout
	os.Stdout = file
	defer func() { os.Stdout = before }()
	if err := call(); err != nil {
		return "", err
	}
	text, err := os.ReadFile(file.Name())
	return string(text), err
}

func TestFindPeer(t *testing.T) {
	s := node.Status{Peers: []node.Peer{
		{Name: "web", Address: netip.MustParseAddr("10.90.0.1")},
		{Name: "wrong", Address: netip.MustParseAddr("fe80::1%\u009b2J")},
	}}
	if p, err := findPeer(s, "web"); err != nil || p.Name != "web" {
		t.Errorf("found %+v instead of web: %v", p, err)
	}
	for _, name := range []string{"wrong", "missing"} {
		if p, err := findPeer(s, name); err == nil {
			t.Errorf("found %+v", p)
		}
	}
}

func TestLastLine(t *testing.T) {
	long := strings.Repeat("a", 10_000)
	for text, want := range map[string]string{
		"": "",
		"msg=starting\nmeshd: this doesn't work\n": "meshd: this doesn't work",
		"msg=starting\n" + long:                    long[:4096],
	} {
		log, err := os.Create(filepath.Join(t.TempDir(), "meshd.log"))
		if err != nil {
			t.Fatal(err)
		}
		defer log.Close()
		if _, err := log.WriteString(text); err != nil {
			t.Fatal(err)
		}
		if got := lastLine(log); got != want {
			t.Errorf("got %q for a log with %d bytes, want %q", got, len(text), want)
		}
	}
}

func TestPrintStatus(t *testing.T) {
	s := node.Status{
		Overlaps: []node.Overlap{{Network: netip.MustParsePrefix("10.90.1.0/24"), Interface: "en0"}},
		Peers: []node.Peer{
			{Name: "legacy"},
			{Name: "waiting", PostQuantumRequired: true},
			{Name: "ready", PostQuantumRequired: true, PostQuantum: true, LastHandshake: time.Now()},
		},
	}
	var out strings.Builder
	if err := printStatus(&out, s); err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(out.String()), " ")
	for _, row := range []string{"Warning: 10.90.1.0/24 on en0 uses addresses of the mesh", "PATH POST-QUANTUM LAST HANDSHAKE", "idle no never", "idle pending never", "idle active "} {
		if !strings.Contains(text, row) {
			t.Errorf("status lacks %q:\n%s", row, out.String())
		}
	}
}
