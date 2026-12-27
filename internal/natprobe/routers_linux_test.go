package natprobe

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

func TestTimeExceeded(t *testing.T) {
	ip := netip.MustParseAddr("100.64.1.2")
	e := unix.SockExtendedErr{Origin: unix.SO_EE_ORIGIN_ICMP, Type: 11}
	from := unix.RawSockaddrInet4{Family: unix.AF_INET, Addr: ip.As4()}
	b, err := binary.Append(nil, binary.NativeEndian, e)
	if err != nil {
		t.Fatal(err)
	}
	b, err = binary.Append(b, binary.NativeEndian, from)
	if err != nil {
		t.Fatal(err)
	}
	if got := timeExceeded(b); got != ip {
		t.Errorf("timeExceeded() = %v, want %v", got, ip)
	}
	for i := range b {
		if got := timeExceeded(b[:i]); got.IsValid() {
			t.Errorf("timeExceeded() = %v with only %d bytes", got, i)
		}
	}
	e.Type = 3 // Destination unreachable.
	if _, err := binary.Encode(b, binary.NativeEndian, e); err != nil {
		t.Fatal(err)
	}
	if got := timeExceeded(b); got.IsValid() {
		t.Errorf("accepted a non-TTL error from %v", got)
	}
}
