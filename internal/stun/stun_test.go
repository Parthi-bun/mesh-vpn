package stun

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"testing"
)

// RFC 5769 sections 2.2 and 2.3. SOFTWARE has a nonzero padding byte.
const (
	sample4 = "0101003c2112a442b7e7a701bc34d686fa87dfae" +
		"8022000b7465737420766563746f7220" +
		"002000080001a147e112a643" +
		"000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7" +
		"80280004c07d4c96"
	sample6 = "010100482112a442b7e7a701bc34d686fa87dfae" +
		"8022000b7465737420766563746f7220" +
		"002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d9" +
		"00080014a382954e4be67bf11784c97c8292c275bfe3ed41" +
		"80280004c8fb0b4c"
)

func TestRFC5769(t *testing.T) {
	for sample, address := range map[string]string{
		sample4: "192.0.2.1:32853",
		sample6: "[2001:db8:1234:5678:11:2233:4455:6677]:32853",
	} {
		b, err := hex.DecodeString(sample)
		if err != nil {
			t.Fatal(err)
		}
		want := Response{
			ID:     TransactionID{0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae},
			Mapped: netip.MustParseAddrPort(address),
		}
		got, err := ParseResponse(b)
		if err != nil || *got != want {
			t.Errorf("ParseResponse() = %+v, %v, want %+v", got, err, want)
		}
		if hex.EncodeToString(b) != sample {
			t.Error("ParseResponse changed its input")
		}
	}
}

func TestRequest(t *testing.T) {
	for _, flags := range []byte{0, 2, 4, 6} {
		m := Request{ID: TransactionID{1}, ChangeIP: flags&4 != 0, ChangePort: flags&2 != 0}
		b := m.Marshal()
		var want []byte
		if flags != 0 {
			want = []byte{0, 3, 0, 4, 0, 0, 0, flags}
		}
		if !bytes.Equal(b[headerSize:], want) {
			t.Errorf("attributes = %x, want %x", b[headerSize:], want)
		}
		got, err := ParseRequest(b)
		if err != nil || *got != m {
			t.Errorf("ParseRequest() = %+v, %v, want %+v", got, err, m)
		}
	}
}

func TestResponse(t *testing.T) {
	for _, address := range []string{"192.0.2.1:1234", "[2001:db8::1]:1234"} {
		m := Response{ID: TransactionID{1, 2, 3}, Mapped: netip.MustParseAddrPort(address),
			Origin: netip.MustParseAddrPort("192.0.2.2:3478"),
			Other:  netip.MustParseAddrPort("[2001:db8::3]:3479")}
		got, err := ParseResponse(m.Marshal())
		if err != nil || *got != m {
			t.Errorf("ParseResponse() = %+v, %v, want %+v", got, err, m)
		}
	}
}

func TestUnmap(t *testing.T) {
	message := func(address string) []byte {
		ap := netip.MustParseAddrPort(address)
		return Response{Mapped: ap, Origin: ap, Other: ap}.Marshal()
	}
	if !bytes.Equal(message("[::ffff:192.0.2.1]:1234"), message("192.0.2.1:1234")) {
		t.Error("IPv4-in-IPv6 address encoded as IPv6")
	}
}

func withAttributes(b []byte, attrs ...byte) []byte {
	b = append(bytes.Clone(b), attrs...)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-headerSize))
	return b
}

func TestParseRequestPadding(t *testing.T) {
	b := withAttributes(Request{}.Marshal(), 0x80, 0, 0, 1, 42, 1, 2, 3, 0, 3, 0, 4, 0, 0, 0, 2)
	if got, err := ParseRequest(b); err != nil || !got.ChangePort {
		t.Errorf("ParseRequest() = %+v, %v, want change port", got, err)
	}
}

// TestMappedAddress checks the older form of the address: it has to be sent, and is ignored
// on arrival, because a NAT may have rewritten it.
func TestMappedAddress(t *testing.T) {
	want := Response{Mapped: netip.MustParseAddrPort("192.0.2.1:80")}
	b := want.Marshal()
	attribute := []byte{0, 1, 0, 8, 0, 1, 0, 80, 192, 0, 2, 1}
	if !bytes.HasPrefix(b[headerSize:], attribute) {
		t.Fatalf("no MAPPED-ADDRESS in % x", b)
	}
	copy(b[headerSize+8:], []byte{10, 0, 0, 1})
	if got, err := ParseResponse(b); err != nil || *got != want {
		t.Errorf("ParseResponse() = %+v, %v, want %+v", got, err, want)
	}
}

func TestIgnoreAfterIntegrity(t *testing.T) {
	want := Response{Mapped: netip.MustParseAddrPort("192.0.2.1:80")}
	b := withAttributes(want.Marshal(), append([]byte{0, 8, 0, 20}, make([]byte, 20)...)...)
	b = withAttributes(b, 0x80, 0x2c, 0, 8, 0, 1, 0, 80, 10, 0, 0, 1)
	if got, err := ParseResponse(b); err != nil || *got != want {
		t.Errorf("ParseResponse() = %+v, %v, want %+v", got, err, want)
	}
}

func TestErrorResponse(t *testing.T) {
	id := TransactionID{1, 2, 3}
	// 401, its text, and a REALM that a client would need to log in.
	b := withAttributes(header(bindingError, id), 0, 9, 0, 6, 0, 0, 4, 1, 'N', 'o', 0, 0, 0, 0x14, 0, 1, 'r', 0, 0, 0)
	got, ok := errors.AsType[*ErrorResponse](second(ParseResponse(b)))
	if want := (ErrorResponse{ID: id, Code: 401}); !ok || *got != want {
		t.Errorf("ParseResponse() error = %+v, want %+v", got, want)
	}
}

func second(_ *Response, err error) error { return err }

func TestMalformed(t *testing.T) {
	req := Request{}.Marshal()
	resp := Response{Mapped: netip.MustParseAddrPort("192.0.2.1:80")}.Marshal()
	badCookie := bytes.Clone(req)
	badCookie[4] ^= 1
	for name, b := range map[string][]byte{
		"empty":          nil,
		"short":          req[:19],
		"wrong type":     resp,
		"cookie":         badCookie,
		"trailing bytes": append(bytes.Clone(req), 0, 0, 0, 0),
		"unaligned":      withAttributes(req, 0x80, 0, 0, 1, 0),
		"truncated":      withAttributes(req, 0x80, 0, 0xff, 0xff),
		"required":       withAttributes(req, 0x7f, 0xff, 0, 0),
		"short change":   withAttributes(req, 0, 3, 0, 1, 0, 0, 0, 0),
		"too long":       withAttributes(req, append([]byte{0x80, 0, 0x05, 0xd8}, make([]byte, MaxSize-headerSize)...)...),
	} {
		if _, err := ParseRequest(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("ParseRequest(%s) error = %v, want ErrMalformed", name, err)
		}
	}
	empty := header(bindingSuccess, TransactionID{})
	refusal := header(bindingError, TransactionID{})
	for name, b := range map[string][]byte{
		"wrong type":     req,
		"missing mapped": empty,
		"short":          resp[:len(resp)-1],
		"required":       withAttributes(resp, 0x7f, 0xff, 0, 0),
		"integrity":      withAttributes(resp, 0, 8, 0, 0),
		"family":         withAttributes(empty, 0, 32, 0, 8, 0, 3, 0, 0, 1, 2, 3, 4),
		"short IPv6":     withAttributes(empty, 0, 32, 0, 8, 0, 2, 0, 0, 1, 2, 3, 4),
		"short origin":   withAttributes(resp, 0x80, 0x2b, 0, 0),
		"no error code":  refusal,
		"short error":    withAttributes(refusal, 0, 9, 0, 0),
		"error class":    withAttributes(refusal, 0, 9, 0, 4, 0, 0, 9, 0),
		"error number":   withAttributes(refusal, 0, 9, 0, 4, 0, 0, 4, 100),
	} {
		if _, err := ParseResponse(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("ParseResponse(%s) error = %v, want ErrMalformed", name, err)
		}
	}
}

// FuzzParse compares decoded fields because padding and unrecognised
// optional attributes don't survive re-encoding.
func FuzzParse(f *testing.F) {
	f.Add(Request{}.Marshal())
	f.Add(Request{ChangeIP: true, ChangePort: true}.Marshal())
	for _, sample := range []string{sample4, sample6} {
		b, err := hex.DecodeString(sample)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		_, requestErr := ParseRequest(b)
		_, responseErr := ParseResponse(b)
		if !IsMessage(b) && (requestErr == nil || responseErr == nil) {
			t.Error("a valid message doesn't look like one")
		}
		if m, err := ParseRequest(b); err == nil {
			if got, err := ParseRequest(m.Marshal()); err != nil || *got != *m {
				t.Errorf("round trip of %+v gave %+v, %v", m, got, err)
			}
		}
		if m, err := ParseResponse(b); err == nil {
			if got, err := ParseResponse(m.Marshal()); err != nil || *got != *m {
				t.Errorf("round trip of %+v gave %+v, %v", m, got, err)
			}
		}
	})
}
