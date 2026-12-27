package wire

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func fill(b []byte, value byte) {
	for i := range b {
		b[i] = value
	}
}

// TestInitiationLayout pins every field to its offset in the specification.
func TestInitiationLayout(t *testing.T) {
	m := Initiation{Sender: 0x04030201}
	fill(m.Ephemeral[:], 0xaa)
	fill(m.EncryptedStatic[:], 0xbb)
	fill(m.EncryptedTimestamp[:], 0xcc)
	fill(m.MAC1[:], 0xdd)
	fill(m.MAC2[:], 0xee)

	want := concat(
		[]byte{1, 0, 0, 0}, []byte{1, 2, 3, 4},
		bytes.Repeat([]byte{0xaa}, 32), bytes.Repeat([]byte{0xbb}, 48), bytes.Repeat([]byte{0xcc}, 28),
		bytes.Repeat([]byte{0xdd}, 16), bytes.Repeat([]byte{0xee}, 16),
	)
	got := m.Marshal()
	if len(got) != InitiationSize || !bytes.Equal(got, want) {
		t.Errorf("Marshal() =\n%s\nwant\n%s", hex.Dump(got), hex.Dump(want))
	}
	parsed, err := ParseInitiation(got)
	if err != nil || *parsed != m {
		t.Errorf("ParseInitiation() = %+v, %v; want the original message", parsed, err)
	}
}

func TestResponseLayout(t *testing.T) {
	m := Response{Sender: 0x04030201, Receiver: 0x08070605}
	fill(m.Ephemeral[:], 0xaa)
	fill(m.EncryptedEmpty[:], 0xbb)
	fill(m.MAC1[:], 0xcc)
	fill(m.MAC2[:], 0xdd)

	want := concat(
		[]byte{2, 0, 0, 0}, []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8},
		bytes.Repeat([]byte{0xaa}, 32), bytes.Repeat([]byte{0xbb}, 16),
		bytes.Repeat([]byte{0xcc}, 16), bytes.Repeat([]byte{0xdd}, 16),
	)
	got := m.Marshal()
	if len(got) != ResponseSize || !bytes.Equal(got, want) {
		t.Errorf("Marshal() =\n%s\nwant\n%s", hex.Dump(got), hex.Dump(want))
	}
	parsed, err := ParseResponse(got)
	if err != nil || *parsed != m {
		t.Errorf("ParseResponse() = %+v, %v; want the original message", parsed, err)
	}
}

func TestCookieReplyLayout(t *testing.T) {
	m := CookieReply{Receiver: 0x04030201}
	fill(m.Nonce[:], 0xaa)
	fill(m.EncryptedCookie[:], 0xbb)

	want := concat(
		[]byte{3, 0, 0, 0}, []byte{1, 2, 3, 4},
		bytes.Repeat([]byte{0xaa}, 24), bytes.Repeat([]byte{0xbb}, 32),
	)
	got := m.Marshal()
	if len(got) != CookieReplySize || !bytes.Equal(got, want) {
		t.Errorf("Marshal() =\n%s\nwant\n%s", hex.Dump(got), hex.Dump(want))
	}
	parsed, err := ParseCookieReply(got)
	if err != nil || *parsed != m {
		t.Errorf("ParseCookieReply() = %+v, %v; want the original message", parsed, err)
	}
}

func TestTransportLayout(t *testing.T) {
	ciphertext := bytes.Repeat([]byte{0xaa}, TagSize)
	got := append(AppendTransportHeader(nil, 0x04030201, 0x0c0b0a0908070605), ciphertext...)
	want := concat([]byte{4, 0, 0, 0}, []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8, 9, 10, 11, 12}, ciphertext)
	if !bytes.Equal(got, want) {
		t.Errorf("message = %x, want %x", got, want)
	}
	m, err := ParseTransport(got)
	if err != nil {
		t.Fatal(err)
	}
	if m.Receiver != 0x04030201 || m.Counter != 0x0c0b0a0908070605 || !bytes.Equal(m.Ciphertext, ciphertext) {
		t.Errorf("ParseTransport() = %+v", m)
	}
}

func TestClassifyRejectsMalformedMessages(t *testing.T) {
	message := func(first byte, size int) []byte {
		b := make([]byte, size)
		b[0] = first
		return b
	}
	reserved := message(1, InitiationSize)
	reserved[2] = 1

	tests := map[string][]byte{
		"empty":                        {},
		"shorter than a type":          {1, 0, 0},
		"unknown type":                 message(5, InitiationSize),
		"type zero":                    message(0, InitiationSize),
		"reserved bytes set":           reserved,
		"initiation too short":         message(1, InitiationSize-1),
		"initiation too long":          message(1, InitiationSize+1),
		"response too short":           message(2, ResponseSize-1),
		"cookie reply too long":        message(3, CookieReplySize+1),
		"transport without a full tag": message(4, TransportOverhead-1),
	}
	for name, datagram := range tests {
		t.Run(name, func(t *testing.T) {
			if got, err := Classify(datagram); !errors.Is(err, ErrMalformed) {
				t.Errorf("Classify() = %v, %v; want ErrMalformed", got, err)
			}
		})
	}
}

func TestParseRejectsOtherTypes(t *testing.T) {
	if _, err := ParseInitiation((&Response{}).Marshal()); !errors.Is(err, ErrMalformed) {
		t.Errorf("ParseInitiation(response) error = %v, want ErrMalformed", err)
	}
	if _, err := ParseTransport((&Initiation{}).Marshal()); !errors.Is(err, ErrMalformed) {
		t.Errorf("ParseTransport(initiation) error = %v, want ErrMalformed", err)
	}
}

// FuzzParse checks that no input panics and that whatever parses is reproduced
// exactly when marshalled, so no bytes are silently ignored.
func FuzzParse(f *testing.F) {
	f.Add((&Initiation{Sender: 1}).Marshal())
	f.Add((&Response{Sender: 1, Receiver: 2}).Marshal())
	f.Add((&CookieReply{Receiver: 1}).Marshal())
	f.Add(append(AppendTransportHeader(nil, 1, 2), make([]byte, TagSize)...))
	f.Fuzz(func(t *testing.T, datagram []byte) {
		kind, err := Classify(datagram)
		if err != nil {
			return
		}
		var again []byte
		switch kind {
		case TypeInitiation:
			m, err := ParseInitiation(datagram)
			if err != nil {
				t.Fatal(err)
			}
			again = m.Marshal()
		case TypeResponse:
			m, err := ParseResponse(datagram)
			if err != nil {
				t.Fatal(err)
			}
			again = m.Marshal()
		case TypeCookieReply:
			m, err := ParseCookieReply(datagram)
			if err != nil {
				t.Fatal(err)
			}
			again = m.Marshal()
		case TypeTransport:
			m, err := ParseTransport(datagram)
			if err != nil {
				t.Fatal(err)
			}
			again = append(AppendTransportHeader(nil, m.Receiver, m.Counter), m.Ciphertext...)
		}
		if !bytes.Equal(again, datagram) {
			t.Errorf("round trip changed the message:\n%x\n%x", datagram, again)
		}
	})
}

func concat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
