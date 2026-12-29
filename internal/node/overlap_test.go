package node

import (
	"net/netip"
	"slices"
	"testing"
)

// TestOverlaps uses the only network that every computer is in.
func TestOverlaps(t *testing.T) {
	for own, want := range map[string][]string{
		"127.0.0.1/8":     nil, // This would be the mesh itself.
		"127.90.0.1/16":   {"127.0.0.0/8"},
		"128.0.0.1/8":     nil,
		"127.0.0.0/32":    {"127.0.0.0/8"},
		"0.0.0.1/0":       {"127.0.0.0/8"},
		"203.0.113.77/32": nil,
	} {
		overlaps, err := findOverlaps(netip.MustParsePrefix(own))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, o := range overlaps {
			if o.Network.Addr().IsLoopback() {
				got = append(got, o.Network.String())
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("a mesh with %s overlaps with %v, want %v", own, got, want)
		}
	}
}
