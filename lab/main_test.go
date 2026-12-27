//go:build lab

package lab

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

var meshd, plaintun, wireguardGo, flood, natProbe, stund, pionProbe string

// TestMain builds the programs under test. Go's test cache doesn't know about them, so
// run these tests with -count=1.
func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

func runTests(m *testing.M) int {
	dir, err := os.MkdirTemp("", "meshvpn-lab-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(dir)
	meshd = filepath.Join(dir, "meshd")
	plaintun = filepath.Join(dir, "plaintun")
	wireguardGo = filepath.Join(dir, "wireguard-go")
	flood = filepath.Join(dir, "flood")
	natProbe = filepath.Join(dir, "natprobe")
	stund = filepath.Join(dir, "stund")
	pionProbe = filepath.Join(dir, "stun-nat-behaviour")

	for _, build := range []struct {
		dir  string
		args []string
	}{
		{"..", []string{"-race", "-o", meshd, "./cmd/meshd"}},
		{"..", []string{"-o", plaintun, "./cmd/plaintun"}},
		{"../tools", []string{"-o", wireguardGo, "golang.zx2c4.com/wireguard"}},
		{"..", []string{"-o", flood, "./lab/flood"}},
		{"..", []string{"-race", "-o", natProbe, "./cmd/natprobe"}},
		{"..", []string{"-race", "-o", stund, "./lab/stund"}},
		{"../tools", []string{"-o", pionProbe, "github.com/pion/stun/v3/cmd/stun-nat-behaviour"}},
	} {
		cmd := exec.Command("go", append([]string{"build", "-C", build.dir, "-buildvcs=false", "-mod=readonly"}, build.args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n%s", cmd, err, out)
			return 1
		}
	}
	return m.Run()
}
