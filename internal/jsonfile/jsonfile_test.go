package jsonfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteAndRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	var got string
	if err := Read(path, &got); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Read() of a missing file = %v", err)
	}
	for _, want := range []string{"a longer first version", "second"} {
		if err := Write(path, want); err != nil {
			t.Fatal(err)
		}
		if err := Read(path, &got); err != nil || got != want {
			t.Errorf("Read() = %q, %v, want %q", got, err, want)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("permissions are %v, want 0600", mode)
	}
	if err := Write(path, make(chan int)); err == nil {
		t.Error("Write() accepted something that isn't JSON")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("%d files are left, want 1", len(entries))
	}
}

// TestFailedWrite replaces a directory, which isn't possible. A node that can't save its state
// keeps trying, so nothing may be left behind.
func TestFailedWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, "state"); err == nil {
		t.Error("Write() replaced a directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Errorf("left behind: %v, %v", entries, err)
	}
}
