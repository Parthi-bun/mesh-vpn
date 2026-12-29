package names

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestTooManyNames has more members than systemd-resolved accepts. As many as possible have to be
// registered anyway, and the domain for the others.
func TestTooManyNames(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	output := filepath.Join(dir, "output")
	script := fmt.Sprintf("#!/bin/sh\necho \"$@\" >%s\n", output)
	if err := os.WriteFile(filepath.Join(dir, "resolvectl"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	var names []string
	for i := range 300 {
		names = append(names, fmt.Sprintf("m%03d.mesh.internal", i))
	}
	for _, count := range []int{0, 1, 255, 256, 300} {
		if err := (resolved{"mesh0"}).setNames(names[:count]); errors.Is(err, errTooMany) != (count > 255) {
			t.Errorf("setNames() with %d names = %v", count, err)
		}
		arguments, err := os.ReadFile(output)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"domain", "mesh0", "mesh.internal"}
		for _, name := range names[:min(count, 255)] {
			want = append(want, "~"+name)
		}
		if got := strings.Fields(string(arguments)); !slices.Equal(got, want) {
			t.Errorf("with %d names, the arguments of resolvectl are %v", count, got)
		}
	}
}
