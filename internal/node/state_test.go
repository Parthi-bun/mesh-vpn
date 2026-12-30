package node

import (
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/Parthi-bun/mesh-vpn/internal/jsonfile"
	"github.com/Parthi-bun/mesh-vpn/internal/membership"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
)

func TestForgetPaths(t *testing.T) {
	dir := t.TempDir()
	if err := ForgetPaths(dir); err != nil {
		t.Errorf("a new node: %v", err)
	}
	path := filepath.Join(dir, networkFile)
	before := memory{
		ListenPort: 51820,
		Addresses:  map[noise.PublicKey]netip.AddrPort{{1}: netip.MustParseAddrPort("192.0.2.1:51820")},
		Revoked:    []membership.ID{{2}},
	}
	if err := jsonfile.Write(path, before); err != nil {
		t.Fatal(err)
	}
	if err := ForgetPaths(dir); err != nil {
		t.Fatal(err)
	}
	var after memory
	if err := jsonfile.Read(path, &after); err != nil {
		t.Fatal(err)
	}
	if after.ListenPort != 0 || len(after.Addresses) > 0 {
		t.Errorf("the node still remembers its port or an address: %+v", after)
	}
	if len(after.Revoked) != 1 {
		t.Error("the node has forgotten who was revoked")
	}
}
