package packet

import (
	"errors"
	"net/netip"
	"testing"
)

// The length fields of these headers are 24 bytes for IPv4 (including the header)
// and 4 bytes for IPv6 (excluding it).
var (
	ipv4 = append([]byte{0x45, 0, 0, 24, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2}, "data"...)
	ipv6 = append([]byte{
		0x60, 0, 0, 0, 0, 4, 17, 64,
		0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
		0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
	}, "data"...)
)

func TestParse(t *testing.T) {
	padding := make([]byte, 12)
	tests := map[string]struct {
		data []byte
		want Header
	}{
		"IPv4":              {ipv4, Header{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), 24}},
		"IPv4 with padding": {append(ipv4[:24:24], padding...), Header{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), 24}},
		"IPv6":              {ipv6, Header{netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2"), 44}},
		"IPv6 with padding": {append(ipv6[:44:44], padding...), Header{netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2"), 44}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := Parse(test.data)
			if err != nil || got != test.want {
				t.Errorf("Parse() = %+v, %v; want %+v", got, err, test.want)
			}
		})
	}
}

func TestParseRejectsInvalidPackets(t *testing.T) {
	withLength := func(packet []byte, offset int, length byte) []byte {
		changed := append([]byte(nil), packet...)
		changed[offset] = length
		return changed
	}
	for name, data := range map[string][]byte{
		"empty":                        nil,
		"unknown version":              {0x55, 0, 0, 0},
		"IPv4 header cut short":        ipv4[:19],
		"IPv6 header cut short":        ipv6[:39],
		"IPv4 data cut short":          ipv4[:23],
		"IPv6 data cut short":          ipv6[:43],
		"IPv4 shorter than its header": withLength(ipv4, 3, 19),
		"IPv4 longer than the data":    withLength(ipv4, 3, 25),
		"IPv4 options cut short":       withLength(ipv4, 0, 0x47),
		"IPv4 with a tiny header":      withLength(ipv4, 0, 0x44),
	} {
		if _, err := Parse(data); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Parse() error = %v, want ErrInvalid", name, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(ipv4)
	f.Add(ipv6)
	f.Fuzz(func(t *testing.T, data []byte) {
		h, err := Parse(data)
		if err != nil {
			return
		}
		if h.Length > len(data) || !h.Source.IsValid() || !h.Destination.IsValid() {
			t.Errorf("Parse(%x) = %+v", data, h)
		}
	})
}
