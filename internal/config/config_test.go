package config

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/device"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
)

// Base64 for a key that starts with the given byte and is otherwise zero.
const (
	key1 = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	key2 = "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	key3 = "AwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
)

func TestParse(t *testing.T) {
	const text = `
# A comment
[Interface]
PrivateKey = ` + key1 + `
ListenPort = 51820

[Peer]
PublicKey = ` + key2 + `
PresharedKey = ` + key3 + `
AllowedIPs = 10.0.0.2/32, fd00::2/128
AllowedIPs = 192.168.1.77/24
Endpoint = 192.0.2.1:51820
PersistentKeepalive = 25

[peer]   # Names are case-insensitive.
publickey=` + key3 + `
allowedips = 10.0.0.3
endpoint = [2001:db8::1]:1
persistentkeepalive = off
`
	want := &Config{
		PrivateKey: noise.PrivateKey{1},
		ListenPort: 51820,
		Peers: []device.PeerConfig{
			{
				PublicKey:    noise.PublicKey{2},
				PresharedKey: noise.PresharedKey{3},
				AllowedIPs: []netip.Prefix{
					netip.MustParsePrefix("10.0.0.2/32"),
					netip.MustParsePrefix("fd00::2/128"),
					netip.MustParsePrefix("192.168.1.0/24"),
				},
				Endpoint:            netip.MustParseAddrPort("192.0.2.1:51820"),
				PersistentKeepalive: 25 * time.Second,
			},
			{
				PublicKey:  noise.PublicKey{3},
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.3/32")},
				Endpoint:   netip.MustParseAddrPort("[2001:db8::1]:1"),
			},
		},
	}
	got, err := Parse(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Parse() =\n%+v\nwant\n%+v", got, want)
	}
}

func TestParseErrors(t *testing.T) {
	const start = "[Interface]\nPrivateKey = " + key1 + "\n"
	tests := map[string]struct{ text, want string }{
		"empty":               {"", "PrivateKey is missing"},
		"no private key":      {"[Interface]\nListenPort = 1", "PrivateKey is missing"},
		"no public key":       {start + "[Peer]\nAllowedIPs = 10.0.0.0/8", "PublicKey is missing from [Peer] number 1"},
		"outside a section":   {"ListenPort = 1", "line 1: ListenPort is outside of any section"},
		"unknown section":     {"[Server]", "line 1: expected"},
		"unknown setting":     {start + "Table = off", "line 3: Table: unknown"},
		"setting of a peer":   {start + "Endpoint = 192.0.2.1:1", "line 3: Endpoint: unknown"},
		"port out of range":   {start + "ListenPort = 65536", "line 3: ListenPort: must be a number"},
		"host name":           {start + "[Peer]\nEndpoint = example.com:51820", "line 4: Endpoint: must be an IP address"},
		"endpoint port zero":  {start + "[Peer]\nEndpoint = 192.0.2.1:0", "line 4: Endpoint: must be an IP address"},
		"bad address":         {start + "[Peer]\nAllowedIPs = 10.0.0.0/33", "line 4: AllowedIPs: must be a list"},
		"trailing comma":      {start + "[Peer]\nAllowedIPs = 10.0.0.0/8,", "line 4: AllowedIPs: must be a list"},
		"key of wrong length": {"[Interface]\nPrivateKey = AAAA", "line 2: PrivateKey: key has 3 bytes"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(test.text))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("Parse() error = %v, want it to contain %q", err, test.want)
			}
		})
	}
}

func TestErrorsDoNotRevealKeys(t *testing.T) {
	const secret = "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2U"
	const start = "[Interface]\nPrivateKey = " + key1 + "\n[Peer]\n"
	for name, text := range map[string]string{
		"wrong length":        "[Interface]\nPrivateKey = " + secret + "AAAA",
		"no equals sign":      "[Interface]\nPrivateKey " + secret + "=",
		"no equals sign, PSK": start + "PresharedKey " + secret + "=",
		"no name":             "[Interface]\n" + secret + "=",
		"letters only":        "[Interface]\n" + strings.Repeat("secret", 7) + "=",
		"no section":          "PrivateKey: " + secret + "=",
	} {
		_, err := Parse(strings.NewReader(text))
		if err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), secret[:20]) {
			t.Errorf("%s: Parse() error = %v", name, err)
		}
	}
}

func TestLongLine(t *testing.T) {
	const start = "[Interface]\nPrivateKey = " + key1 + "\n[Peer]\nPublicKey = " + key2 + "\nAllowedIPs = 10.0.0.1"
	config, err := Parse(strings.NewReader(start + strings.Repeat(", 10.0.0.1", 9999)))
	if err != nil || len(config.Peers[0].AllowedIPs) != 10_000 {
		t.Errorf("Parse() of a long line failed: %v", err)
	}
	if _, err := Parse(strings.NewReader(start + strings.Repeat(" ", maxLineSize))); err == nil || !strings.Contains(err.Error(), "line 5") {
		t.Errorf("Parse() of an endless line = %v", err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add("[Interface]\nPrivateKey = " + key1 + "\n[Peer]\nPublicKey = " + key2 + "\nAllowedIPs = 10.0.0.0/8, ::/0")
	f.Fuzz(func(t *testing.T, text string) {
		config, err := Parse(strings.NewReader(text))
		if (config == nil) == (err == nil) {
			t.Errorf("Parse() = %v, %v", config, err)
		}
	})
}
