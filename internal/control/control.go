// Package control is how nodes and the administrator talk to the coordination server:
// JSON over HTTPS. All requests are POSTs.
//
// The server is a messenger. What matters is signed by the administrator or by a node, and
// checked by those who receive it. The server can withhold information, but not make it up.
// The one thing that it says itself is where a node was last seen. If that is wrong,
// connections fail, but nobody else can read or answer what is sent there.
package control

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"net/netip"
	"time"

	"meshvpn/internal/membership"
	"meshvpn/internal/signed"
)

// Paths of the requests. The administrator's need no login, because their bodies are signed.
const (
	JoinPath    = "/v1/join"
	WatchPath   = "/v1/watch"
	InvitesPath = "/v1/invites" // The body is a signed invite.
	PolicyPath  = "/v1/policy"  // The body is a signed policy.
)

const (
	// HeartbeatInterval is how often the server sends something to nodes that watch, so
	// that both sides notice when the connection is gone.
	HeartbeatInterval = 20 * time.Second

	// MaxRequestSize is more than any request needs.
	MaxRequestSize = 1 << 20
)

// Token is a secret by which the server recognises a node. The node picks it when it joins.
type Token [32]byte

// String hides the token.
func (Token) String() string { return "(secret)" }

// NewToken returns a random token.
func NewToken() Token {
	var token Token
	rand.Read(token[:]) // Never fails: crypto/rand ends the program if it can't read.
	return token
}

// JoinRequest uses an invite. The answer is a JoinResponse.
type JoinRequest struct {
	ID    membership.ID   `json:"id"`
	Claim signed.Document `json:"claim"`
	Token []byte          `json:"token"`
}

// JoinResponse contains the invite, which the join key leaves out to stay short.
type JoinResponse struct {
	Invite signed.Document `json:"invite"`
}

// WatchRequest asks for the state of the mesh, now and whenever it changes. The answer is
// a line with a Network each time, and empty lines in between as heartbeats. While the
// connection lasts, the node counts as online.
type WatchRequest struct {
	// ListenPort is the UDP port of the node's tunnel.
	ListenPort uint16 `json:"listenPort"`
}

// Network is the mesh as the server presents it to nodes.
type Network struct {
	Nodes []Node `json:"nodes"`
	// Policy is missing until the administrator has set one.
	Policy *signed.Document `json:"policy,omitempty"`
}

// Node is one node of the mesh.
type Node struct {
	Membership membership.Membership `json:"membership"`
	// Endpoint is where the node seems to be reachable. It may be missing.
	Endpoint netip.AddrPort `json:"endpoint"`
	Online   bool           `json:"online"`
}

// Error is an answer that says what was wrong with a request.
type Error struct {
	Status  int    `json:"-"`
	Message string `json:"error"`
}

func (e *Error) Error() string {
	return fmt.Sprintf("server says %q (%s)", e.Message, http.StatusText(e.Status))
}
