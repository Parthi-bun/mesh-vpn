// Package coordinator is the server that nodes of a mesh use to find each other.
//
// It stores what the administrator and the nodes have signed, and passes it on. It checks
// signatures as well, but only to keep nonsense out of its database: nodes don't rely on
// that. See package membership.
package coordinator

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"meshvpn/internal/control"
	"meshvpn/internal/membership"
	"meshvpn/internal/policy"
	"meshvpn/internal/relay"
	"meshvpn/internal/signed"
)

const (
	// readTimeout is how long a client may take to send its request.
	readTimeout = 15 * time.Second
	// writeTimeout is how long a node may take to receive an update.
	writeTimeout = 15 * time.Second
)

// Coordinator is the server's state. Use Handler to serve it.
type Coordinator struct {
	admin signed.PublicKey
	store *store
	relay *relay.Server
	log   *slog.Logger

	mu sync.Mutex
	// presence is where members were last seen. It is lost when the server restarts, but
	// all nodes reconnect after that.
	presence map[membership.ID]presence
	// changed is closed, and replaced, whenever there is something new to tell nodes.
	changed chan struct{}
}

type presence struct {
	endpoint netip.AddrPort
	online   bool
	// connection tells apart the connections of a node, whose old one may end after the
	// next has begun.
	connection *http.Request
}

// Open returns a coordinator that keeps its state in a database file, which is created if
// necessary. It works for a single administrator.
func Open(ctx context.Context, path string, admin signed.PublicKey, log *slog.Logger) (*Coordinator, error) {
	store, err := openStore(ctx, path)
	if err != nil {
		return nil, err
	}
	return &Coordinator{
		admin:    admin,
		store:    store,
		relay:    relay.NewServer(log),
		log:      log,
		presence: make(map[membership.ID]presence),
		changed:  make(chan struct{}),
	}, nil
}

// Close closes the database. No request may be in progress.
func (c *Coordinator) Close() error { return c.store.close() }

// Handler returns the server's HTTP interface, as described in package control.
func (c *Coordinator) Handler() http.Handler {
	mux := http.NewServeMux()
	for pattern, handle := range map[string]func(http.ResponseWriter, *http.Request) error{
		"POST " + control.JoinPath:    c.join,
		"POST " + control.WatchPath:   c.watch,
		"POST " + control.RelayPath:   c.serveRelay,
		"POST " + control.InvitesPath: c.addInvite,
		"POST " + control.PolicyPath:  c.setPolicy,
	} {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, control.MaxRequestSize)
			err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(readTimeout))
			if err == nil {
				err = handle(w, r)
			}
			if err != nil {
				c.refuse(w, r, err)
			}
		})
	}
	return mux
}

// refuse reports an error to the client. It only explains those that the client can do
// something about.
func (c *Coordinator) refuse(w http.ResponseWriter, r *http.Request, err error) {
	refusal, ok := errors.AsType[*control.Error](err)
	switch {
	case ok:
	case errors.Is(err, errUnknown):
		refusal = &control.Error{Status: http.StatusForbidden, Message: err.Error()}
	case errors.Is(err, errExpired):
		refusal = &control.Error{Status: http.StatusGone, Message: err.Error()}
	case errors.Is(err, errTaken), errors.Is(err, errUsed), errors.Is(err, errOld), errors.Is(err, errForgets):
		refusal = &control.Error{Status: http.StatusConflict, Message: err.Error()}
	default:
		refusal = &control.Error{Status: http.StatusInternalServerError, Message: "something went wrong on the server"}
		if r.Context().Err() == nil {
			c.log.Error("request failed", "path", r.URL.Path, "error", err)
		}
	}
	c.log.Debug("refused request", "path", r.URL.Path, "client", r.RemoteAddr, "reason", refusal.Message)
	reply(w, refusal.Status, refusal)
}

func reply(w http.ResponseWriter, status int, value any) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	return json.NewEncoder(w).Encode(value)
}

func badRequest(err error) error {
	return &control.Error{Status: http.StatusBadRequest, Message: err.Error()}
}

func forbidden(err error) error {
	return &control.Error{Status: http.StatusForbidden, Message: err.Error()}
}

// notify makes every watching node look at the mesh again.
func (c *Coordinator) notify() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.notifyLocked()
}

func (c *Coordinator) notifyLocked() {
	close(c.changed)
	c.changed = make(chan struct{})
}

func (c *Coordinator) join(w http.ResponseWriter, r *http.Request) error {
	var request control.JoinRequest
	if err := signed.Decode(r.Body, &request); err != nil {
		return badRequest(err)
	}
	if len(request.Token) != len(control.Token{}) {
		return badRequest(errors.New("token has the wrong size"))
	}
	hash := sha256.Sum256(request.Token)
	invite, err := c.store.claim(r.Context(), c.admin, request.ID, request.Claim, hash[:])
	if err != nil {
		return err
	}
	c.log.Info("node joined", "id", request.ID, "client", r.RemoteAddr)
	c.notify()
	return reply(w, http.StatusOK, control.JoinResponse{Invite: invite})
}

func (c *Coordinator) addInvite(w http.ResponseWriter, r *http.Request) error {
	var document signed.Document
	if err := signed.Decode(r.Body, &document); err != nil {
		return badRequest(err)
	}
	invite, err := membership.OpenInvite(c.admin, document)
	if err != nil {
		return forbidden(err)
	}
	if err := c.store.addInvite(r.Context(), invite, document); err != nil {
		return err
	}
	c.log.Info("invite added", "name", invite.Name, "address", invite.Address)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (c *Coordinator) setPolicy(w http.ResponseWriter, r *http.Request) error {
	var document signed.Document
	if err := signed.Decode(r.Body, &document); err != nil {
		return badRequest(err)
	}
	p, err := policy.Open(c.admin, document)
	if err != nil {
		return forbidden(err)
	}
	if err := c.store.setPolicy(r.Context(), p.Version, p.Revoked, document); err != nil {
		return err
	}
	c.log.Info("policy replaced", "version", p.Version, "rules", len(p.Rules), "revoked", len(p.Revoked))
	c.notify()
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// current returns the state of the mesh, and a channel that is closed once it is outdated.
func (c *Coordinator) current(ctx context.Context) (control.Network, <-chan struct{}, error) {
	c.mu.Lock()
	changed := c.changed // Taken first, so that no change can be missed.
	c.mu.Unlock()

	members, err := c.store.members(ctx)
	if err != nil {
		return control.Network{}, nil, err
	}
	policy, err := c.store.policy(ctx)
	if err != nil {
		return control.Network{}, nil, err
	}
	network := control.Network{Nodes: []control.Node{}, Policy: policy}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, member := range members {
		seen := c.presence[member.id]
		network.Nodes = append(network.Nodes, control.Node{
			Membership: member.Membership,
			Endpoint:   seen.endpoint,
			Online:     seen.online,
		})
	}
	return network, changed, nil
}

// watch sends the state of the mesh to a node until the node disconnects or is removed.
func (c *Coordinator) watch(w http.ResponseWriter, r *http.Request) error {
	hash, err := tokenHash(r)
	if err != nil {
		return err
	}
	var request control.WatchRequest
	if err := signed.Decode(r.Body, &request); err != nil {
		return badRequest(err)
	}
	member, err := c.store.memberByToken(r.Context(), hash)
	if err != nil {
		return err
	}
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return err
	}
	c.connected(member.id, r, netip.AddrPortFrom(remote.Addr().Unmap(), request.ListenPort))
	defer c.disconnected(member.id, r)
	c.log.Info("node connected", "name", member.name, "client", r.RemoteAddr)
	defer c.log.Info("node disconnected", "name", member.name, "client", r.RemoteAddr)

	stream := http.NewResponseController(w)
	if err := stream.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	send := func(line []byte) error {
		if err := stream.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
			return err
		}
		if _, err := w.Write(append(line, '\n')); err != nil {
			return err
		}
		return stream.Flush()
	}
	heartbeat := time.NewTicker(control.HeartbeatInterval)
	defer heartbeat.Stop()
	for {
		network, changed, err := c.current(r.Context())
		if err != nil {
			c.log.Error("can't read the mesh", "error", err)
			return nil // It is too late for an error status. The node will try again.
		}
		if _, err := c.store.memberByToken(r.Context(), hash); err != nil {
			return nil // Removed in the meantime. The next attempt will say why.
		}
		line, err := json.Marshal(network)
		if err != nil {
			return err
		}
		for current := true; current; {
			if err := send(line); err != nil {
				return nil // The node is gone, so there is nobody to tell.
			}
			select {
			case <-r.Context().Done():
				return nil
			case <-changed:
				current = false
			case <-heartbeat.C:
				line = nil
			}
		}
	}
}

// serveRelay connects a node to the relay until the node disconnects or is removed.
func (c *Coordinator) serveRelay(w http.ResponseWriter, r *http.Request) error {
	hash, err := tokenHash(r)
	if err != nil {
		return err
	}
	member, err := c.store.memberByToken(r.Context(), hash)
	if err != nil {
		return err
	}
	if r.Header.Get("Upgrade") != control.RelayProtocol {
		return badRequest(errors.New("this is only for connections to the relay"))
	}
	conn, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return err
	}
	// From here on, there is no way to report an error. The node will notice.
	defer conn.Close()
	response := "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + control.RelayProtocol + "\r\n\r\n"
	if _, err := io.WriteString(conn, response); err != nil {
		return nil
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() {
		defer cancel()
		c.waitForRemoval(ctx, hash)
	}()
	// Some datagrams may have arrived together with the request.
	stream := struct {
		io.Reader
		io.WriteCloser
	}{buffered, conn}
	err = c.relay.Serve(ctx, member.publicKey, stream)
	c.log.Debug("relay connection ended", "name", member.name, "reason", err)
	return nil
}

// waitForRemoval returns when a member has been removed, or when ctx is cancelled.
func (c *Coordinator) waitForRemoval(ctx context.Context, tokenHash []byte) {
	for {
		c.mu.Lock()
		changed := c.changed // Taken first, so that no change can be missed.
		c.mu.Unlock()
		if _, err := c.store.memberByToken(ctx, tokenHash); err != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
	}
}

func tokenHash(r *http.Request) ([]byte, error) {
	encoded, hasToken := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	token, err := base64.StdEncoding.DecodeString(encoded)
	if !hasToken || err != nil {
		return nil, forbidden(errors.New("a token is required"))
	}
	hash := sha256.Sum256(token)
	return hash[:], nil
}

func (c *Coordinator) connected(id membership.ID, connection *http.Request, endpoint netip.AddrPort) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.presence[id] = presence{endpoint: endpoint, online: true, connection: connection}
	c.notifyLocked()
}

func (c *Coordinator) disconnected(id membership.ID, connection *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.presence[id]; p.connection == connection {
		c.presence[id] = presence{endpoint: p.endpoint}
		c.notifyLocked()
	}
}
