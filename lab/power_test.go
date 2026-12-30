//go:build lab

package lab

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/jsonfile"
)

// TestPowerFailure writes a file and then looks at what is really on the disk, as if the power had
// failed at that moment. The disk is an image, which can be copied while it is in use.
func TestPowerFailure(t *testing.T) {
	dir := t.TempDir()
	run := func(command string, args ...string) {
		t.Helper()
		if out, err := exec.Command(command, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", command, err, out)
		}
	}
	mount := func(image string) string {
		t.Helper()
		at := image + ".mounted"
		if err := os.Mkdir(at, 0o700); err != nil {
			t.Fatal(err)
		}
		run("mount", "-o", "loop", image, at)
		t.Cleanup(func() { run("umount", at) })
		return at
	}
	disk, copied := filepath.Join(dir, "disk"), filepath.Join(dir, "copy")
	run("truncate", "-s", "64M", disk)
	run("mkfs.ext4", "-q", disk)
	live := mount(disk)
	run("sync")
	time.Sleep(time.Second) // Otherwise the file could share a transaction with what came before.

	if err := jsonfile.Write(filepath.Join(live, "identity.json"), "secret"); err != nil {
		t.Fatal(err)
	}
	run("cp", disk, copied)
	if text, err := os.ReadFile(filepath.Join(mount(copied), "identity.json")); string(text) != "\"secret\"\n" {
		t.Errorf("after a power failure, the file contains %q (%v)", text, err)
	}
}
