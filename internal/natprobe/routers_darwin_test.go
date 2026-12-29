package natprobe

import (
	"net/netip"
	"slices"
	"testing"
)

func TestParseTraceroute(t *testing.T) {
	// The third router doesn't answer, and the last one belongs to the internet, although the one
	// after it has a private address again.
	const output = `traceroute to 192.0.2.1 (192.0.2.1), 5 hops max, 40 byte packets
 1  192.168.1.1  3.575 ms
 2  100.64.3.1  16.761 ms
 3  *
 4  198.51.100.7  14.823 ms
 5  10.1.2.3  219.602 ms
`
	want := []netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("100.64.3.1")}
	if got := parseTraceroute(output); !slices.Equal(got, want) {
		t.Errorf("routers: %v, want %v", got, want)
	}
	if got := parseTraceroute(""); got == nil || len(got) > 0 {
		t.Errorf("routers without any output: %v, want an empty list", got)
	}
}
