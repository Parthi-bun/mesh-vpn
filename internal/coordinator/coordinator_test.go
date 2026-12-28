package coordinator

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"meshvpn/internal/control"
	"meshvpn/internal/membership"
	"meshvpn/internal/noise"
	"meshvpn/internal/policy"
	"meshvpn/internal/relay"
	"meshvpn/internal/signed"
)

// server is a running coordinator, and the means to use it.
type server struct {
	*testing.T
	dir     string
	admin   signed.PrivateKey
	address control.Server
	client  *control.Client
	stop    func()
}

func start(t *testing.T) *server {
	t.Helper()
	t.Parallel()
	s := &server{T: t, dir: t.TempDir(), admin: signed.GenerateKey()}
	s.start("127.0.0.1:0")
	return s
}

// start runs the server until stop is called, or the test ends.
func (s *server) start(address string) {
	s.Helper()
	certificate, fingerprint, err := LoadCertificate(filepath.Join(s.dir, "key"))
	if err != nil {
		s.Fatal(err)
	}
	c, err := Open(s.Context(), filepath.Join(s.dir, "mesh.db"), s.admin.Public(), slog.New(slog.DiscardHandler))
	if err != nil {
		s.Fatal(err)
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		s.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- errors.Join(c.Serve(ctx, listener, certificate), c.Close()) }()
	s.stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			s.Errorf("Serve() = %v", err)
		}
	})
	s.Cleanup(s.stop)
	s.address = control.Server{Host: listener.Addr().String(), Fingerprint: fingerprint}
	s.client = control.NewClient(s.address)
}

// node is a member of the mesh, or wants to be one.
type node struct {
	invite    signed.Document
	inviteKey signed.PrivateKey
	key       noise.PublicKey
	token     control.Token
}

// invite returns a node that is ready to join.
func (s *server) invite(name, address string, valid time.Duration) (node, error) {
	s.Helper()
	document, key, err := membership.SignInvite(s.admin, membership.Invite{
		Name: name, Address: netip.MustParsePrefix(address), Expires: time.Now().Add(valid),
	})
	if err != nil {
		s.Fatal(err)
	}
	n := node{invite: document, inviteKey: key}
	rand.Read(n.key[:])
	rand.Read(n.token[:])
	return n, s.client.AddInvite(s.Context(), document)
}

func (s *server) mustInvite(name, address string) node {
	s.Helper()
	n, err := s.invite(name, address, time.Hour)
	if err != nil {
		s.Fatal(err)
	}
	return n
}

func (s *server) join(n node) error {
	s.Helper()
	claim, err := membership.SignClaim(n.inviteKey, n.key)
	if err != nil {
		s.Fatal(err)
	}
	m, err := s.client.Join(s.Context(), n.inviteKey.Public(), claim, n.token)
	if err == nil {
		_, err = m.Verify(s.admin.Public())
	}
	return err
}

func (s *server) mustJoin(name, address string) node {
	s.Helper()
	n := s.mustInvite(name, address)
	if err := s.join(n); err != nil {
		s.Fatal(err)
	}
	return n
}

// watch returns the updates that a node gets, and a function that disconnects it and
// returns the reason why watching ended. The updates are closed at that point.
func (s *server) watch(n node, port uint16) (<-chan control.Network, func() error) {
	ctx, cancel := context.WithCancel(s.Context())
	s.Cleanup(cancel)
	updates, done := make(chan control.Network, 100), make(chan error, 1)
	client := s.client
	go func() {
		done <- client.Watch(ctx, n.token, port, func(network control.Network) { updates <- network })
		close(updates)
	}()
	return updates, func() error { cancel(); return <-done }
}

// expect waits for an update that describes the mesh in a certain way.
func (s *server) expect(updates <-chan control.Network, want string) {
	s.Helper()
	timeout := time.After(5 * time.Second)
	var got string
	for {
		select {
		case network, ok := <-updates:
			if !ok {
				s.Fatalf("disconnected after hearing %q, want %q", got, want)
			}
			if got = s.describe(network); got == want {
				return
			}
		case <-timeout:
			s.Fatalf("last heard %q, want %q", got, want)
		}
	}
}

// expectEnd waits for the server to end a connection.
func (s *server) expectEnd(updates <-chan control.Network) {
	s.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case _, ok := <-updates:
			if !ok {
				return
			}
		case <-timeout:
			s.Fatal("the connection is still open")
		}
	}
}

// describe lists the nodes, with the ports of those that are online, and the policy.
func (s *server) describe(network control.Network) string {
	s.Helper()
	var parts []string
	for _, n := range network.Nodes {
		member, err := n.Membership.Verify(s.admin.Public())
		if err != nil {
			s.Fatal(err)
		}
		part := member.Name
		if n.Online {
			part += "@" + n.Endpoint.String()
		}
		parts = append(parts, part)
	}
	if network.Policy != nil {
		p, err := policy.Open(s.admin.Public(), *network.Policy)
		if err != nil {
			s.Fatal(err)
		}
		parts = append(parts, "v"+string('0'+rune(p.Version)))
	}
	return strings.Join(parts, " ")
}

func (s *server) setPolicy(p policy.Policy) error {
	s.Helper()
	document, err := policy.Sign(s.admin, p)
	if err != nil {
		s.Fatal(err)
	}
	return s.client.SetPolicy(s.Context(), document)
}

// expectRefusal requires an answer with a certain status.
func (s *server) expectRefusal(what string, err error, status int) {
	s.Helper()
	refusal, ok := errors.AsType[*control.Error](err)
	if !ok || refusal.Status != status {
		s.Errorf("%s: error = %v, want status %d", what, err, status)
	}
}

func TestNodesLearnAboutEachOther(t *testing.T) {
	s := start(t)
	laptop := s.mustJoin("laptop", "10.90.0.2/16")
	updates, _ := s.watch(laptop, 1000)
	s.expect(updates, "laptop@127.0.0.1:1000")

	phone := s.mustJoin("phone", "10.90.0.3/16")
	s.expect(updates, "laptop@127.0.0.1:1000 phone")
	_, disconnect := s.watch(phone, 2000)
	s.expect(updates, "laptop@127.0.0.1:1000 phone@127.0.0.1:2000")
	disconnect()
	s.expect(updates, "laptop@127.0.0.1:1000 phone")

	if err := s.setPolicy(policy.Policy{Version: 1}); err != nil {
		t.Fatal(err)
	}
	s.expect(updates, "laptop@127.0.0.1:1000 phone v1")
}

// TestReconnect has a node connect again before the server notices that the old connection
// is gone.
func TestReconnect(t *testing.T) {
	s := start(t)
	laptop := s.mustJoin("laptop", "10.90.0.2/16")
	first, disconnect := s.watch(laptop, 1000)
	s.expect(first, "laptop@127.0.0.1:1000")
	second, _ := s.watch(laptop, 1001)
	s.expect(second, "laptop@127.0.0.1:1001")
	disconnect()
	time.Sleep(100 * time.Millisecond)
	// Any change makes the server send the current state.
	if err := s.setPolicy(policy.Policy{Version: 1}); err != nil {
		t.Fatal(err)
	}
	s.expect(second, "laptop@127.0.0.1:1001 v1")
}

func TestInvitesWorkOnce(t *testing.T) {
	s := start(t)
	laptop := s.mustJoin("laptop", "10.90.0.2/16")
	if err := s.join(laptop); err != nil {
		t.Errorf("repeating a request that worked: %v", err)
	}
	thief := laptop
	thief.key, thief.token = noise.PublicKey{1}, control.Token{1}
	s.expectRefusal("another node", s.join(thief), http.StatusConflict)
	guess := laptop
	guess.token = control.Token{1}
	s.expectRefusal("same node, another token", s.join(guess), http.StatusConflict)
	stranger := node{inviteKey: signed.GenerateKey()}
	s.expectRefusal("made-up invite", s.join(stranger), http.StatusForbidden)
	again := s.mustInvite("phone", "10.90.0.3/16")
	again.key = laptop.key
	s.expectRefusal("node that is a member already", s.join(again), http.StatusConflict)
}

func TestInvitesExpire(t *testing.T) {
	s := start(t)
	late, err := s.invite("laptop", "10.90.0.2/16", -time.Second)
	if err != nil {
		t.Fatal(err)
	}
	s.expectRefusal("expired invite", s.join(late), http.StatusGone)
}

func TestNamesAndAddressesAreUnique(t *testing.T) {
	s := start(t)
	s.mustInvite("laptop", "10.90.0.2/16")
	_, err := s.invite("laptop", "10.90.0.3/16", time.Hour)
	s.expectRefusal("name in use", err, http.StatusConflict)
	_, err = s.invite("phone", "10.90.0.2/16", time.Hour)
	s.expectRefusal("address in use", err, http.StatusConflict)
}

func TestRevoke(t *testing.T) {
	s := start(t)
	laptop, phone := s.mustJoin("laptop", "10.90.0.2/16"), s.mustJoin("phone", "10.90.0.3/16")
	updates, _ := s.watch(phone, 2000)
	stolen, disconnect := s.watch(laptop, 1000)
	s.expect(stolen, "laptop@127.0.0.1:1000 phone@127.0.0.1:2000")
	if err := s.setPolicy(policy.Policy{Version: 1, Revoked: []membership.ID{laptop.inviteKey.Public()}}); err != nil {
		t.Fatal(err)
	}
	s.expect(updates, "phone@127.0.0.1:2000 v1")
	s.expectEnd(stolen)
	if err := disconnect(); err == nil || errors.Is(err, context.Canceled) {
		t.Errorf("the connection of a revoked node ended with %v", err)
	}
	s.expectRefusal("coming back", s.client.Watch(t.Context(), laptop.token, 1000, nil), http.StatusForbidden)
	s.expectRefusal("joining again", s.join(laptop), http.StatusForbidden)
	s.expectRefusal("bringing back the old invite", s.client.AddInvite(t.Context(), laptop.invite), http.StatusForbidden)
	if _, err := s.invite("laptop", "10.90.0.2/16", time.Hour); err != nil {
		t.Errorf("inviting a replacement: %v", err)
	}

	err := s.setPolicy(policy.Policy{Version: 2})
	s.expectRefusal("forgetting the revocation", err, http.StatusConflict)
	if !strings.Contains(err.Error(), laptop.inviteKey.Public().String()) {
		t.Errorf("%q doesn't say who was forgotten", err)
	}
	if err := s.setPolicy(policy.Policy{Version: 2, Revoked: []membership.ID{laptop.inviteKey.Public()}}); err != nil {
		t.Errorf("repeating the revocation: %v", err)
	}
}

func TestLargeRequest(t *testing.T) {
	s := start(t)
	err := s.client.AddInvite(t.Context(), signed.Document{Payload: make([]byte, control.MaxRequestSize)})
	s.expectRefusal("a request that is too large", err, http.StatusBadRequest)
}

func TestPolicyOnlyMovesForward(t *testing.T) {
	s := start(t)
	if err := s.setPolicy(policy.Policy{Version: 2}); err != nil {
		t.Fatal(err)
	}
	s.expectRefusal("older version", s.setPolicy(policy.Policy{Version: 1}), http.StatusConflict)
	s.expectRefusal("same version", s.setPolicy(policy.Policy{Version: 2}), http.StatusConflict)
	if err := s.setPolicy(policy.Policy{Version: 3}); err != nil {
		t.Errorf("newer version: %v", err)
	}
}

// TestOnlyTheAdministratorDecides sends requests signed with another key.
func TestOnlyTheAdministratorDecides(t *testing.T) {
	s := start(t)
	laptop := s.mustJoin("laptop", "10.90.0.2/16")
	impostor := *s
	impostor.admin = signed.GenerateKey()
	_, err := impostor.invite("impostor", "10.90.0.4/16", time.Hour)
	s.expectRefusal("invite", err, http.StatusForbidden)
	s.expectRefusal("policy", impostor.setPolicy(policy.Policy{Version: 9}), http.StatusForbidden)
	laptop.token = control.Token{9}
	s.expectRefusal("watching with a wrong token", s.client.Watch(t.Context(), laptop.token, 1, nil), http.StatusForbidden)
}

// TestRestart checks that members survive a restart of the server, and find it again.
func TestRestart(t *testing.T) {
	s := start(t)
	laptop := s.mustJoin("laptop", "10.90.0.2/16")
	if err := s.setPolicy(policy.Policy{Version: 1}); err != nil {
		t.Fatal(err)
	}
	updates, disconnect := s.watch(laptop, 1000)
	s.expect(updates, "laptop@127.0.0.1:1000 v1")
	before := s.address
	s.stop()
	if err := disconnect(); err == nil {
		t.Error("the node didn't notice that the server is gone")
	}
	s.start(before.Host)
	if s.address != before {
		t.Errorf("the server's address changed from %v to %v", before, s.address)
	}
	updates, _ = s.watch(laptop, 1000)
	s.expect(updates, "laptop@127.0.0.1:1000 v1")
}

// connectToRelay connects a node to the relay. It returns a function that sends a datagram,
// a channel for those that arrive, and one that is closed when the connection ends.
func (s *server) connectToRelay(n node) (*relay.Link, <-chan string, <-chan struct{}) {
	s.Helper()
	stream, err := s.client.Relay(s.Context(), n.token)
	if err != nil {
		s.Fatal(err)
	}
	link, inbox, ended := relay.NewLink(stream), make(chan string, 10), make(chan struct{})
	go func() {
		link.Run(s.Context(), func(_ noise.PublicKey, datagram []byte) { inbox <- string(datagram) })
		close(ended)
	}()
	return link, inbox, ended
}

func TestRelay(t *testing.T) {
	s := start(t)
	laptop, phone := s.mustJoin("laptop", "10.90.0.2/16"), s.mustJoin("phone", "10.90.0.3/16")
	link, _, laptopEnded := s.connectToRelay(laptop)
	_, inbox, phoneEnded := s.connectToRelay(phone)
	mustDeliver := func() {
		t.Helper()
		timeout := time.After(5 * time.Second)
		for {
			link.Send(phone.key, []byte("hello"))
			select {
			case got := <-inbox:
				if got != "hello" {
					t.Fatalf("received %q", got)
				}
				return
			case <-time.After(20 * time.Millisecond): // The server may not be ready yet.
			case <-timeout:
				t.Fatal("nothing arrives")
			}
		}
	}
	mustDeliver()

	// Whoever is removed loses the relay at once. Others don't notice.
	if err := s.setPolicy(policy.Policy{Version: 1}); err != nil {
		t.Fatal(err)
	}
	mustDeliver()
	if err := s.setPolicy(policy.Policy{Version: 2, Revoked: []membership.ID{laptop.inviteKey.Public()}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-laptopEnded:
	case <-time.After(5 * time.Second):
		t.Fatal("a removed node is still connected to the relay")
	}
	_, err := s.client.Relay(t.Context(), laptop.token)
	s.expectRefusal("a removed node", err, http.StatusForbidden)
	_, err = s.client.Relay(t.Context(), control.NewToken())
	s.expectRefusal("a stranger", err, http.StatusForbidden)
	select {
	case <-phoneEnded:
		t.Fatal("the other node has lost the relay as well")
	default:
	}
	s.stop()
	<-phoneEnded
}

func TestWrongFingerprint(t *testing.T) {
	s := start(t)
	address := s.address
	address.Fingerprint[0] ^= 1
	err := control.NewClient(address).Watch(t.Context(), control.Token{}, 1, nil)
	if err == nil || !strings.Contains(err.Error(), "wrong key") {
		t.Errorf("error = %v, want one about the wrong key", err)
	}
}
