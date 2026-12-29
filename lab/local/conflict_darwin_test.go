//go:build lab

package local

import (
	"strings"
	"testing"
)

const meshNetwork = "10.90.0.0/16" // This is the default of meshctl.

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
