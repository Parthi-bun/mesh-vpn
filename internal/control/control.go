// Package control is how nodes and the administrator talk to the coordination server:
// JSON over HTTPS. All requests are POSTs.
//
// The server is a messenger. What matters is signed by the administrator or by a node, and
// checked by those who receive it. The server can withhold information, but not make it up.
// The one thing that it says itself is who is online, which nodes only show to their users.
package control

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/membership"
	"github.com/Parthi-bun/mesh-vpn/internal/signed"
)

// Paths of the requests. The administrator's need no login, because their bodies are signed.
const (
	JoinPath    = "/v1/join"
	WatchPath   = "/v1/watch"
	RelayPath   = "/v1/relay"   // Turns the connection into one of package relay.
	InvitesPath = "/v1/invites" // The body is a signed invite.
	PolicyPath  = "/v1/policy"  // The body is a signed policy.
	RecordPath  = "/v1/record"  // The body is a signed RecordRequest.
)

// RelayProtocol is the name of the relay's protocol in the header that asks for it.
const RelayProtocol = "meshvpn-relay"

const (
	// HeartbeatInterval is how often the server sends something to nodes that watch, so
	// that both sides notice when the connection is gone.
	HeartbeatInterval = 20 * time.Second

	// MaxRequestSize is more than any request needs, except for a policy with many rules or
	// many revoked members.
	MaxRequestSize = 16 << 10
	MaxPolicySize  = 1 << 20
)

// Token is a secret by which the server recognises a node. The node picks it when it joins.
type Token [32]byte

// String hides the token.
func (Token) String() string { return "(secret)" }

// GoString hides it from the %#v format, too.
func (Token) GoString() string { return "(secret)" }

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

// RecordRequest asks for everything that the administrator has decided. The answer is a Record.
// Members don't get to see all of it, so only the administrator may ask.
type RecordRequest struct {
	// Server is the fingerprint of the server that is asked. Otherwise that one could use the
	// signed request to ask another.
	Server []byte `json:"server"`
}

const recordPurpose = "record request v1"

// CheckRecordRequest reports whether the administrator has asked a server for the record.
func CheckRecordRequest(admin signed.PublicKey, server Fingerprint, document signed.Document) error {
	var request RecordRequest
	if err := document.Open(admin, recordPurpose, &request); err != nil {
		return err
	}
	if !bytes.Equal(request.Server, server[:]) {
		return errors.New("the request is for another server")
	}
	return nil
}

// Record contains the newest policy, if there is one, and all invites that haven't been revoked,
// used or not.
type Record struct {
	Policy  *signed.Document  `json:"policy,omitempty"`
	Invites []signed.Document `json:"invites"`
}

// WatchRequest asks for the state of the mesh, now and whenever it changes. The answer is
// a line with a Network each time, and empty lines in between as heartbeats. While the
// connection lasts, the node counts as online.
type WatchRequest struct{}

// Network is the mesh as the server presents it to nodes.
type Network struct {
	Nodes Nodes `json:"nodes"`
	// Policy is missing until the administrator has set one.
	Policy *signed.Document `json:"policy,omitempty"`
}

// MaxNodes is more than this protocol is made for.
const MaxNodes = 10_000

// Nodes is a list of up to MaxNodes nodes.
type Nodes []Node

// UnmarshalJSON decodes the nodes one by one, and gives up if there are too many. The size
// of the text says little about the memory that they need: it could be a list of millions
// of empty nodes.
func (n *Nodes) UnmarshalJSON(text []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(text))
	start, err := decoder.Token()
	if start == nil || err != nil {
		return err // Without an error, it is null.
	}
	if start != json.Delim('[') {
		return errors.New("nodes: not a list")
	}
	var nodes Nodes
	for decoder.More() {
		if len(nodes) == MaxNodes {
			return fmt.Errorf("nodes: more than %d", MaxNodes)
		}
		var node Node
		if err := decoder.Decode(&node); err != nil {
			return err
		}
		nodes = append(nodes, node)
	}
	*n = nodes
	return nil
}

// Node is one node of the mesh.
type Node struct {
	Membership membership.Membership `json:"membership"`
	Online     bool                  `json:"online"`
}

// Error is an answer that says what was wrong with a request.
type Error struct {
	Status  int    `json:"-"`
	Message string `json:"error"`
}

func (e *Error) Error() string {
	return fmt.Sprintf("server says %q (%s)", e.Message, http.StatusText(e.Status))
}
