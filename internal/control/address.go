package control

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"

	"github.com/Parthi-bun/mesh-vpn/internal/signed"
)

// scheme starts the text form of an address or a join key.
const scheme = "mesh"

// Fingerprint identifies a server by the hash of its TLS public key. Knowing it in advance
// replaces the certificate authorities that a browser relies on.
type Fingerprint [sha256.Size]byte

// FingerprintOf returns the fingerprint of the server that a certificate belongs to.
func FingerprintOf(certificate *x509.Certificate) Fingerprint {
	return sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
}

// Server says where a coordination server is, and how to recognise it. As text it looks
// like mesh://control.example.com:8443/FINGERPRINT.
type Server struct {
	Host        string // Name or address, and port.
	Fingerprint Fingerprint
}

// String returns the text form.
func (s Server) String() string { return encode(s.Host, s.Fingerprint[:]) }

// MarshalText returns the text form.
func (s Server) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText reads the text form.
func (s *Server) UnmarshalText(text []byte) error {
	host, data, err := decode(string(text), len(s.Fingerprint))
	if err != nil {
		return err
	}
	*s = Server{Host: host, Fingerprint: Fingerprint(data)}
	return nil
}

// JoinKey is all that a node needs to join a mesh. It works once and has to be kept secret
// until then. As text it looks like the address of the server, with more behind it.
type JoinKey struct {
	Server Server
	// Admin checks what the administrator has signed. The node has it from the
	// administrator, not from the server.
	Admin signed.PublicKey
	// Invite is the private key of an invite.
	Invite signed.PrivateKey
}

// String hides the key. Use Text where the value is needed.
func (JoinKey) String() string { return "(secret)" }

// Text returns the text form.
func (k JoinKey) Text() string {
	return encode(k.Server.Host, k.Server.Fingerprint[:], k.Admin[:], k.Invite[:])
}

// ParseJoinKey reads the text form. The error doesn't repeat it.
func ParseJoinKey(text string) (JoinKey, error) {
	host, data, err := decode(text, 3*signed.KeySize)
	if err != nil {
		return JoinKey{}, fmt.Errorf("join key: %w", err)
	}
	return JoinKey{
		Server: Server{Host: host, Fingerprint: Fingerprint(data[:32])},
		Admin:  signed.PublicKey(data[32:64]),
		Invite: signed.PrivateKey(data[64:]),
	}, nil
}

func encode(host string, parts ...[]byte) string {
	var data []byte
	for _, part := range parts {
		data = append(data, part...)
	}
	return (&url.URL{Scheme: scheme, Host: host, Path: "/" + base64.RawURLEncoding.EncodeToString(data)}).String()
}

func decode(text string, size int) (host string, data []byte, err error) {
	u, err := url.Parse(text)
	if err != nil || u.Scheme != scheme || len(u.Path) < 2 {
		return "", nil, errors.New("must look like mesh://HOST:PORT/KEY")
	}
	if _, port, err := net.SplitHostPort(u.Host); err != nil || port == "" {
		return "", nil, errors.New("must contain a host and a port")
	}
	data, err = base64.RawURLEncoding.Strict().DecodeString(u.Path[1:])
	if err != nil || len(data) != size {
		return "", nil, errors.New("is incomplete or damaged")
	}
	return u.Host, data, nil
}
