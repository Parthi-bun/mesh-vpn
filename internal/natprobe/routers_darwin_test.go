package natprobe

import (
	"net/netip"
	"slices"
	"strings"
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
	if got := parseTraceroute(output, netip.MustParseAddr("192.0.2.1")); !slices.Equal(got, want) {
		t.Errorf("routers: %v, want %v", got, want)
	}
	// A server in a private network isn't one of the routers.
	if got := parseTraceroute(output, want[1]); !slices.Equal(got, want[:1]) {
		t.Errorf("routers on the way to %v: %v, want %v", want[1], got, want[:1])
	}
	if got := parseTraceroute("", want[0]); got == nil || len(got) > 0 {
		t.Errorf("routers without any output: %v, want an empty list", got)
	}
}

// TestTraceroute requires that the real program prints what the parser expects.
func TestTraceroute(t *testing.T) {
	out, err := traceroute(t.Context(), netip.MustParseAddr("127.0.0.1"))
	if err != nil || !strings.Contains(out, "\n 1  127.0.0.1  ") {
		t.Errorf("the way to this computer itself: %q, %v", out, err)
	}
}
