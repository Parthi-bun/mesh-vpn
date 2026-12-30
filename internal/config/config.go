// Package config reads the configuration format of the WireGuard tools, which is
// what "wg setconf" accepts and "wg showconf" prints. FwMark and host names aren't supported.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/device"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
)

const (
	// maxLineSize allows for long lists of allowed IPs.
	maxLineSize = 1 << 20
	// maxNameLength is more than any setting needs, and less than a key has.
	maxNameLength = 32
)

// Config is the content of a configuration file.
type Config struct {
	PrivateKey noise.PrivateKey
	// ListenPort is zero if the operating system should pick a port.
	ListenPort uint16
	Peers      []device.PeerConfig
}

// Parse reads a configuration. Unknown keys are errors, because ignoring a setting
// that someone relies on could be dangerous. Error messages say which line is wrong
// but don't repeat values, which may be secret.
func Parse(r io.Reader) (*Config, error) {
	var p parser
	lines := bufio.NewScanner(r)
	lines.Buffer(nil, maxLineSize)
	number := 1
	for ; lines.Scan(); number++ {
		if err := p.line(lines.Text()); err != nil {
			return nil, fmt.Errorf("line %d: %w", number, err)
		}
	}
	if err := lines.Err(); err != nil {
		return nil, fmt.Errorf("line %d: %w", number, err)
	}
	return p.finish()
}

// parser remembers which section the current line is in.
type parser struct {
	config  Config
	section section
}

type section int

const (
	noSection section = iota
	interfaceSection
	peerSection
)

func (p *parser) line(text string) error {
	text, _, _ = strings.Cut(text, "#")
	text = strings.TrimSpace(text)
	switch {
	case text == "":
		return nil
	case strings.EqualFold(text, "[Interface]"):
		p.section = interfaceSection
		return nil
	case strings.EqualFold(text, "[Peer]"):
		p.section = peerSection
		p.config.Peers = append(p.config.Peers, device.PeerConfig{})
		return nil
	}

	key, value, found := strings.Cut(text, "=")
	key, value = strings.TrimSpace(key), strings.TrimSpace(value)
	// If the equals sign after the name is missing, the first one in the line may be the end of
	// a secret key, which then isn't the value.
	if !found || key == "" || len(key) > maxNameLength {
		return errors.New(`expected "key = value" or a section header`)
	}
	var err error
	switch p.section {
	case noSection:
		return fmt.Errorf("%s is outside of any section", key)
	case interfaceSection:
		err = p.setInterface(key, value)
	case peerSection:
		err = setPeer(&p.config.Peers[len(p.config.Peers)-1], key, value)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	return nil
}

var errUnknownKey = errors.New("unknown or unsupported setting")

func (p *parser) setInterface(key, value string) error {
	switch strings.ToLower(key) {
	case "privatekey":
		return p.config.PrivateKey.UnmarshalText([]byte(value))
	case "listenport":
		port, err := parseUint16(value)
		p.config.ListenPort = port
		return err
	default:
		return errUnknownKey
	}
}

func setPeer(peer *device.PeerConfig, key, value string) error {
	switch strings.ToLower(key) {
	case "publickey":
		return peer.PublicKey.UnmarshalText([]byte(value))
	case "presharedkey":
		return peer.PresharedKey.UnmarshalText([]byte(value))
	case "allowedips":
		prefixes, err := parsePrefixes(value)
		// The key may be repeated, which adds to the list.
		peer.AllowedIPs = append(peer.AllowedIPs, prefixes...)
		return err
	case "endpoint":
		endpoint, err := netip.ParseAddrPort(value)
		if err != nil || endpoint.Port() == 0 {
			return errors.New("must be an IP address and port; host names aren't supported")
		}
		peer.Endpoint = endpoint
		return nil
	case "persistentkeepalive":
		if strings.EqualFold(value, "off") {
			peer.PersistentKeepalive = 0
			return nil
		}
		seconds, err := parseUint16(value)
		peer.PersistentKeepalive = time.Duration(seconds) * time.Second
		return err
	default:
		return errUnknownKey
	}
}

// parsePrefixes reads a comma-separated list. An address without a prefix length
// stands for itself alone.
func parsePrefixes(value string) ([]netip.Prefix, error) {
	if value == "" {
		return nil, nil
	}
	var prefixes []netip.Prefix
	for item := range strings.SplitSeq(value, ",") {
		item = strings.TrimSpace(item)
		if address, err := netip.ParseAddr(item); err == nil && address.Zone() == "" {
			prefixes = append(prefixes, netip.PrefixFrom(address, address.BitLen()))
			continue
		}
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, errors.New("must be a list of addresses such as 10.0.0.2/32")
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, nil
}

func parseUint16(value string) (uint16, error) {
	n, err := strconv.ParseUint(value, 10, 16)
	if err != nil {
		return 0, errors.New("must be a number from 0 to 65535")
	}
	return uint16(n), nil
}

// finish checks what can only be known at the end of the file.
func (p *parser) finish() (*Config, error) {
	if p.config.PrivateKey == (noise.PrivateKey{}) {
		return nil, errors.New("PrivateKey is missing from [Interface]")
	}
	for i, peer := range p.config.Peers {
		if peer.PublicKey == (noise.PublicKey{}) {
			return nil, fmt.Errorf("PublicKey is missing from [Peer] number %d", i+1)
		}
	}
	return &p.config, nil
}
