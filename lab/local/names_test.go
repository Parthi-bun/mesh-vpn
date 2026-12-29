//go:build lab

package local

import (
	"crypto/rand"
	"net"
	"strings"
	"testing"
)

// TestOtherNames requires that names outside of the mesh still work while the VPN is up. All names
// that end in github.io have an address, so this uses new ones, which can't be in any cache.
func TestOtherNames(t *testing.T) {
	lookup := func() error {
		_, err := net.DefaultResolver.LookupHost(t.Context(), "mesh-"+strings.ToLower(rand.Text())+".github.io")
		return err
	}
	if err := lookup(); err != nil {
		t.Skipf("this computer isn't connected to the internet: %v", err)
	}
	newMesh(t).mustPing(t)
	if err := lookup(); err != nil {
		t.Error(err)
	}
}
