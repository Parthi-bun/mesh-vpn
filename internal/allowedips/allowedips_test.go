package allowedips

import (
	"math/rand/v2"
	"net/netip"
	"testing"
)

func TestLookup(t *testing.T) {
	var table Table[string]
	for prefix, value := range map[string]string{
		"0.0.0.0/0":       "default",
		"10.0.0.0/8":      "eight",
		"10.1.0.0/16":     "sixteen",
		"10.1.2.3/32":     "host",
		"192.168.7.9/24":  "unmasked",
		"2001:db8::/32":   "v6",
		"2001:db8::1/128": "v6 host",
	} {
		table.Insert(netip.MustParsePrefix(prefix), value)
	}

	for address, want := range map[string]string{
		"8.8.8.8":       "default",
		"10.200.0.1":    "eight",
		"10.1.9.9":      "sixteen",
		"10.1.2.3":      "host",
		"192.168.7.200": "unmasked",
		"2001:db8::2":   "v6",
		"2001:db8::1":   "v6 host",
		"2001:db9::1":   "", // There is no default route for IPv6.
	} {
		got, ok := table.Lookup(netip.MustParseAddr(address))
		if got != want || ok != (want != "") {
			t.Errorf("Lookup(%s) = %q, %v; want %q", address, got, ok, want)
		}
	}
}

func TestLookupInEmptyTable(t *testing.T) {
	var table Table[int]
	if _, ok := table.Lookup(netip.MustParseAddr("10.0.0.1")); ok {
		t.Error("an empty table found something")
	}
}

func TestInsertReplaces(t *testing.T) {
	var table Table[string]
	prefix := netip.MustParsePrefix("10.0.0.0/24")
	table.Insert(prefix, "old")
	table.Insert(prefix, "new")
	if got, _ := table.Lookup(prefix.Addr()); got != "new" {
		t.Errorf("Lookup() = %q, want the newer value", got)
	}
}

// TestLookupAgainstLinearSearch compares random tables with a search that checks
// every prefix. A small address range makes overlaps likely.
func TestLookupAgainstLinearSearch(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	randomAddr := func() netip.Addr {
		return netip.AddrFrom4([4]byte{10, 0, byte(random.IntN(4)), byte(random.IntN(256))})
	}
	for range 200 {
		var table Table[netip.Prefix]
		var prefixes []netip.Prefix
		for range random.IntN(20) {
			prefix := netip.PrefixFrom(randomAddr(), random.IntN(33)).Masked()
			table.Insert(prefix, prefix)
			prefixes = append(prefixes, prefix)
		}
		for range 100 {
			address := randomAddr()
			var want netip.Prefix
			for _, prefix := range prefixes {
				if prefix.Contains(address) && (!want.IsValid() || prefix.Bits() > want.Bits()) {
					want = prefix
				}
			}
			if got, ok := table.Lookup(address); got != want || ok != want.IsValid() {
				t.Fatalf("Lookup(%v) in %v = %v, %v; want %v", address, prefixes, got, ok, want)
			}
		}
	}
}
