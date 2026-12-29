package firewall

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeNFT replaces the nft command with a shell script. It returns the directory of the script,
// which is also available there as $DIR.
func fakeNFT(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	lockDir = dir // The usual one is only for root.
	t.Setenv("DIR", dir)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestSecondStart protects the same address twice. The second attempt must not touch the rules
// of the first.
func TestSecondStart(t *testing.T) {
	log := filepath.Join(fakeNFT(t, `cat >> "$DIR/log"`), "log")
	address := netip.MustParsePrefix("10.90.0.1/16")
	first, err := Protect("mesh0", address, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(log)
	if err != nil || !strings.Contains(string(before), "10.90.0.1") {
		t.Fatalf("the rules are %q, %v", before, err)
	}
	if second, err := Protect("mesh1", address, slog.New(slog.DiscardHandler)); err == nil {
		second.Remove()
		t.Error("the same address can be protected twice")
	}
	if after, err := os.ReadFile(log); err != nil || string(after) != string(before) {
		t.Errorf("the second attempt has changed the rules: %s, %v", after[len(before):], err)
	}
	if err := first.Remove(); err != nil {
		t.Error(err)
	}
	again, err := Protect("mesh1", address, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("after the first has ended: %v", err)
	}
	if err := again.Remove(); err != nil {
		t.Error(err)
	}
}

// TestMissingCommand has no nft command, like a new server with Debian.
func TestMissingCommand(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	_, err := Protect("mesh0", netip.MustParsePrefix("10.90.0.1/16"), slog.New(slog.DiscardHandler))
	if err == nil || !strings.Contains(err.Error(), "a package called nftables") {
		t.Errorf("Protect() = %v, which doesn't say what is missing", err)
	}
}

// TestStuckCommand has an nft command that never ends. It must not keep meshd from ending.
func TestStuckCommand(t *testing.T) {
	fakeNFT(t, "exec sleep 60")
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := nft(ctx, ""); err == nil || time.Since(start) > 10*time.Second {
		t.Errorf("nft() = %v after %v", err, time.Since(start))
	}
}
