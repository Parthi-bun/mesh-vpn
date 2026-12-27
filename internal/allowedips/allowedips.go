// Package allowedips maps IP addresses to the peers that own them.
//
// WireGuard calls this cryptokey routing. The same table picks the peer to encrypt
// an outgoing packet for, and checks that an incoming packet's source address
// belongs to the peer that sent it.
package allowedips

import (
	"cmp"
	"net/netip"
	"slices"
)

// Table finds the value with the longest prefix that contains an address. The
// zero value is empty and ready to use. Lookups may run concurrently with each
// other but not with Insert.
//
// It keeps one hash map entry per prefix and tries each prefix length in use, so a
// lookup costs one map access per distinct length. Real configurations have a
// handful of lengths, so this is fast without the complexity of a trie.
type Table[T any] struct {
	values map[netip.Prefix]T
	// Prefix lengths in use, longest first.
	lengths4, lengths6 []int
}

// Insert adds a prefix or, if it is already present, replaces its value. Bits
// beyond the prefix length are ignored. The prefix must be valid.
func (t *Table[T]) Insert(prefix netip.Prefix, value T) {
	if t.values == nil {
		t.values = make(map[netip.Prefix]T)
	}
	t.values[prefix.Masked()] = value

	lengths := t.lengths(prefix.Addr())
	longestFirst := func(a, b int) int { return cmp.Compare(b, a) }
	if i, found := slices.BinarySearchFunc(*lengths, prefix.Bits(), longestFirst); !found {
		*lengths = slices.Insert(*lengths, i, prefix.Bits())
	}
}

// Lookup returns the value of the most specific prefix that contains address.
func (t *Table[T]) Lookup(address netip.Addr) (value T, ok bool) {
	for _, bits := range *t.lengths(address) {
		// Lengths come from prefixes of the same address family, so there is no error.
		prefix, _ := address.Prefix(bits)
		if value, ok := t.values[prefix]; ok {
			return value, true
		}
	}
	return value, false
}

func (t *Table[T]) lengths(address netip.Addr) *[]int {
	if address.Is4() {
		return &t.lengths4
	}
	return &t.lengths6
}
