package signed

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

type letter struct {
	Text string `json:"text"`
}

func TestSignAndOpen(t *testing.T) {
	key := GenerateKey()
	document, err := Sign(key, "letter", letter{"hello"})
	if err != nil {
		t.Fatal(err)
	}
	var got letter
	if err := document.Open(key.Public(), "letter", &got); err != nil || got.Text != "hello" {
		t.Errorf("Open() = %+v, %v", got, err)
	}

	altered := document
	altered.Payload = []byte(strings.Replace(string(document.Payload), "hello", "hullo", 1))
	unsigned := document
	unsigned.Signature = nil
	for name, open := range map[string]func() error{
		"other key":     func() error { return document.Open(GenerateKey().Public(), "letter", &got) },
		"other purpose": func() error { return document.Open(key.Public(), "invoice", &got) },
		"altered":       func() error { return altered.Open(key.Public(), "letter", &got) },
		"unsigned":      func() error { return unsigned.Open(key.Public(), "letter", &got) },
		"empty":         func() error { return Document{}.Open(PublicKey{}, "letter", &got) },
	} {
		if err := open(); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: Open() error = %v, want ErrSignature", name, err)
		}
	}
}

func TestDecodeIsStrict(t *testing.T) {
	for _, text := range []string{`{"text":"a","except":"b"}`, `{"text":"a"}{}`, `{"text":"a"} x`, `{"text":`, ``} {
		var got letter
		if err := Decode(strings.NewReader(text), &got); err == nil {
			t.Errorf("Decode(%q) succeeded", text)
		}
	}
}

func TestKeys(t *testing.T) {
	key := GenerateKey()
	if text := fmt.Sprintf("%v %s %#v", key, key, key); text != "(secret) (secret) (secret)" {
		t.Errorf("a private key was printed as %s", text)
	}
	public := key.Public()
	var decoded PublicKey
	if err := decoded.UnmarshalText([]byte(public.String())); err != nil || decoded != public {
		t.Errorf("decoded %v, %v, want %v", decoded, err, public)
	}
	for _, text := range []string{"", "AAAA", "not base64"} {
		if err := decoded.UnmarshalText([]byte(text)); err == nil {
			t.Errorf("%q was accepted as a key", text)
		}
	}
}
