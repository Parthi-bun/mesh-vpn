package main

import (
	"bytes"
	"encoding/base64"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
)

// TestWarningAboutAnOpenConfiguration reads files that more or fewer people have access to.
func TestWarningAboutAnOpenConfiguration(t *testing.T) {
	key := noise.GeneratePrivateKey()
	text := base64.StdEncoding.EncodeToString(key[:])
	path := filepath.Join(t.TempDir(), "tunnel.conf")
	if err := os.WriteFile(path, []byte("[Interface]\nPrivateKey = "+text+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for mode, want := range map[os.FileMode]bool{0o600: false, 0o640: false, 0o644: true, 0o602: true} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		var log bytes.Buffer
		settings, err := readConfig(path, slog.New(slog.NewTextHandler(&log, nil)))
		if err != nil {
			t.Fatal(err)
		}
		if settings.PrivateKey != key {
			t.Error("readConfig() returned another key")
		}
		if got := strings.Contains(log.String(), "access to the private key"); got != want {
			t.Errorf("a warning about a file with permissions %v: %t, want %t", mode, got, want)
		}
		if strings.Contains(log.String(), text) {
			t.Error("the log contains the key")
		}
	}
}
