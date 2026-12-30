package control

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/membership"
	"github.com/Parthi-bun/mesh-vpn/internal/signed"
)

const (
	// requestTimeout covers everything except watching.
	requestTimeout = 15 * time.Second
	// silenceTimeout is how long a server may be silent before the connection is given up.
	silenceTimeout = 3 * HeartbeatInterval
	// maxNetworkSize keeps a hostile server from filling up the memory.
	maxNetworkSize = 32 << 20
)

// Client talks to one server.
type Client struct {
	server Server
	http   *http.Client
}

// NewClient returns a client that only accepts the server with the right fingerprint.
func NewClient(server Server) *Client {
	// This uses HTTP/1.1 with a new connection for every request. HTTP/2, or a connection that
	// was kept, could have died without a sign, for example in a network that this computer has
	// left. Go would even keep one that was begun for an earlier request, since cancelled.
	return &Client{server: server, http: &http.Client{CheckRedirect: refuseRedirects, Transport: &http.Transport{
		DialContext:         (&net.Dialer{Timeout: requestTimeout}).DialContext,
		TLSHandshakeTimeout: requestTimeout,
		DisableKeepAlives:   true,
		// A hostile server could send little that turns into a lot.
		DisableCompression: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			// This turns off the check against certificate authorities. The one below
			// takes its place, and is stricter.
			InsecureSkipVerify: true,
			VerifyConnection: func(state tls.ConnectionState) error {
				if FingerprintOf(state.PeerCertificates[0]) != server.Fingerprint {
					return errors.New("server has the wrong key: it was replaced, or someone is in between")
				}
				return nil
			},
		},
	}}}
}

// refuseRedirects makes a redirect look like any other refusal. If the client followed one,
// a hostile server could have it send requests to other computers in the node's network.
func refuseRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Join uses an invite for a node. Repeating it with the same claim and token is harmless.
func (c *Client) Join(ctx context.Context, id membership.ID, claim signed.Document, token Token) (membership.Membership, error) {
	var response JoinResponse
	err := c.do(ctx, JoinPath, JoinRequest{ID: id, Claim: claim, Token: token[:]}, &response)
	return membership.Membership{Invite: response.Invite, Claim: claim}, err
}

// AddInvite registers a signed invite.
func (c *Client) AddInvite(ctx context.Context, invite signed.Document) error {
	return c.do(ctx, InvitesPath, invite, nil)
}

// SetPolicy replaces the policy with a newer one.
func (c *Client) SetPolicy(ctx context.Context, policy signed.Document) error {
	return c.do(ctx, PolicyPath, policy, nil)
}

// Record returns what the server has heard from the administrator. The answer has to be checked:
// the server may leave something out, or add something.
func (c *Client) Record(ctx context.Context, admin signed.PrivateKey) (Record, error) {
	request, err := signed.Sign(admin, recordPurpose, RecordRequest{Server: c.server.Fingerprint[:]})
	if err != nil {
		return Record{}, err
	}
	var record Record
	err = c.do(ctx, RecordPath, request, &record)
	return record, err
}

// Watch calls update with the state of the mesh, now and after every change, until ctx is
// cancelled or the connection fails. It always returns an error.
func (c *Client) Watch(ctx context.Context, token Token, update func(Network)) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	silence := time.AfterFunc(silenceTimeout, func() { cancel(errors.New("server has gone silent")) })
	defer silence.Stop()

	response, err := c.send(ctx, WatchPath, http.Header{"Authorization": {bearer(token)}}, WatchRequest{})
	if err != nil {
		return errors.Join(context.Cause(ctx), err)
	}
	defer response.Body.Close()
	lines := bufio.NewScanner(response.Body)
	lines.Buffer(nil, maxNetworkSize)
	for lines.Scan() {
		silence.Reset(silenceTimeout)
		if len(lines.Bytes()) == 0 {
			continue // Just a heartbeat.
		}
		var network Network
		if err := json.Unmarshal(lines.Bytes(), &network); err != nil {
			return fmt.Errorf("server sent something unexpected: %w", err)
		}
		update(network)
	}
	return cmp.Or(context.Cause(ctx), lines.Err(), errors.New("server closed the connection"))
}

// Relay opens a connection to the relay, on which the node counts as the owner of its key.
// It lasts until it is closed: ctx only limits how long it takes to open it.
func (c *Client) Relay(ctx context.Context, token Token) (io.ReadWriteCloser, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	response, err := c.send(ctx, RelayPath, http.Header{
		"Authorization": {bearer(token)},
		"Connection":    {"Upgrade"},
		"Upgrade":       {RelayProtocol},
	}, nil)
	if err != nil {
		return nil, err
	}
	stream, ok := response.Body.(io.ReadWriteCloser)
	if !ok || response.StatusCode != http.StatusSwitchingProtocols {
		response.Body.Close()
		return nil, errors.New("server doesn't offer a relay")
	}
	return stream, nil
}

func bearer(token Token) string { return "Bearer " + base64.StdEncoding.EncodeToString(token[:]) }

// do sends a request and decodes the answer, unless result is nil.
func (c *Client) do(ctx context.Context, path string, body, result any) error {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	response, err := c.send(ctx, path, http.Header{}, body)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if result == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(response.Body, maxNetworkSize)).Decode(result)
}

// send sends a request. If the server refuses it, the error is an *Error.
func (c *Client) send(ctx context.Context, path string, header http.Header, body any) (*http.Response, error) {
	var encoded []byte
	if body != nil {
		var err error
		if encoded, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+c.server.Host+path, bytes.NewReader(encoded))
	if err != nil {
		return nil, err
	}
	request.Header = header
	response, err := c.http.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode/100 == 2 || response.StatusCode == http.StatusSwitchingProtocols {
		return response, nil
	}
	defer response.Body.Close()
	refusal := &Error{Status: response.StatusCode}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(refusal); err != nil {
		refusal.Message = "no explanation"
	}
	return nil, refusal
}
