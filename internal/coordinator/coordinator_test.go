package coordinator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/control"
	"github.com/Parthi-bun/mesh-vpn/internal/membership"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/policy"
	"github.com/Parthi-bun/mesh-vpn/internal/relay"
	"github.com/Parthi-bun/mesh-vpn/internal/signed"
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
// returns the reason why watching ended. The updates are closed at that point. None of them may
// say the same as the one before.
func (s *server) watch(n node) (<-chan control.Network, func() error) {
	ctx, cancel := context.WithCancel(s.Context())
	s.Cleanup(cancel)
	updates, done := make(chan control.Network, 100), make(chan error, 1)
	client := s.client
	go func() {
		var last control.Network
		done <- client.Watch(ctx, n.token, func(network control.Network) {
			if reflect.DeepEqual(network, last) {
				s.Errorf("the server has sent the same update twice: %q", s.describe(network))
			}
			last = network
			updates <- network
		})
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

// describe lists the nodes, with a star for those that are online, and the policy.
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
			part += "*"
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
	updates, _ := s.watch(laptop)
	s.expect(updates, "laptop*")

	phone := s.mustJoin("phone", "10.90.0.3/16")
	s.expect(updates, "laptop* phone")
	_, disconnect := s.watch(phone)
	s.expect(updates, "laptop* phone*")
	disconnect()
	s.expect(updates, "laptop* phone")

	if err := s.setPolicy(policy.Policy{Version: 1}); err != nil {
		t.Fatal(err)
	}
	s.expect(updates, "laptop* phone v1")
}

// TestReconnect has a node connect again before the server notices that the old connection
// is gone.
func TestReconnect(t *testing.T) {
	s := start(t)
	laptop := s.mustJoin("laptop", "10.90.0.2/16")
	first, disconnect := s.watch(laptop)
	s.expect(first, "laptop*")
	second, _ := s.watch(laptop)
	s.expect(second, "laptop*")
	disconnect()
	time.Sleep(100 * time.Millisecond)
	// Any change makes the server send the current state.
	if err := s.setPolicy(policy.Policy{Version: 1}); err != nil {
		t.Fatal(err)
	}
	s.expect(second, "laptop* v1")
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
	legacy, err := signed.Sign(laptop.inviteKey, "claim v1", json.RawMessage(`{"publicKey":"`+laptop.key.String()+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.client.Join(t.Context(), laptop.inviteKey.Public(), legacy, laptop.token)
	s.expectRefusal("same node and token, different claim", err, http.StatusConflict)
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
	updates, _ := s.watch(phone)
	stolen, disconnect := s.watch(laptop)
	s.expect(stolen, "laptop* phone*")
	if err := s.setPolicy(policy.Policy{Version: 1, Revoked: []membership.ID{laptop.inviteKey.Public()}}); err != nil {
		t.Fatal(err)
	}
	s.expect(updates, "phone* v1")
	s.expectEnd(stolen)
	if err := disconnect(); err == nil || errors.Is(err, context.Canceled) {
		t.Errorf("the connection of a revoked node ended with %v", err)
	}
	s.expectRefusal("coming back", s.client.Watch(t.Context(), laptop.token, nil), http.StatusForbidden)
	s.expectRefusal("joining again", s.join(laptop), http.StatusForbidden)
	s.expectRefusal("bringing back the old invite", s.client.AddInvite(t.Context(), laptop.invite), http.StatusForbidden)
	if _, err := s.invite("laptop", "10.90.0.2/16", time.Hour); err != nil {
		t.Errorf("inviting a replacement: %v", err)
	}

	err := s.setPolicy(policy.Policy{Version: 2})
	s.expectRefusal("forgetting the revocation", err, http.StatusConflict)
	if err := s.setPolicy(policy.Policy{Version: 2, Revoked: []membership.ID{laptop.inviteKey.Public()}}); err != nil {
		t.Errorf("repeating the revocation: %v", err)
	}
}

// TestRecord has the administrator ask for their own decisions.
func TestRecord(t *testing.T) {
	s := start(t)
	record, err := s.client.Record(t.Context(), s.admin)
	if err != nil || record.Policy != nil || len(record.Invites) != 0 {
		t.Errorf("Record() of a new mesh = %+v, %v", record, err)
	}
	stolen, phone, unused := s.mustJoin("laptop", "10.90.0.1/16"), s.mustJoin("phone", "10.90.0.2/16"), s.mustInvite("web", "10.90.0.3/16")
	if err := s.setPolicy(policy.Policy{Version: 7, Revoked: []membership.ID{stolen.inviteKey.Public()}}); err != nil {
		t.Fatal(err)
	}
	record, err = s.client.Record(t.Context(), s.admin)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := policy.Open(s.admin.Public(), *record.Policy); err != nil || p.Version != 7 {
		t.Errorf("the policy is %+v, %v", p, err)
	}
	if len(record.Invites) != 2 || !record.Invites[0].Equal(phone.invite) || !record.Invites[1].Equal(unused.invite) {
		t.Errorf("the record contains %d invites, want those of phone and web", len(record.Invites))
	}

	_, err = s.client.Record(t.Context(), signed.GenerateKey())
	s.expectRefusal("somebody else", err, http.StatusForbidden)
	// Another server passes on what the administrator has sent to it.
	request, err := signed.Sign(s.admin, "record request v1", control.RecordRequest{Server: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	if err := control.CheckRecordRequest(s.admin.Public(), control.Fingerprint{}, request); err != nil {
		t.Errorf("the request isn't valid for the other server either: %v", err)
	}
	if err := control.CheckRecordRequest(s.admin.Public(), s.address.Fingerprint, request); err == nil {
		t.Error("a request for another server is accepted")
	}
}

// TestPaddedClaim has a new member make its claim as long as possible.
func TestPaddedClaim(t *testing.T) {
	s := start(t)
	n := s.mustInvite("laptop", "10.90.0.1/16")
	claim, err := signed.Sign(n.inviteKey, "claim v1", json.RawMessage(`{"publicKey":"`+n.key.String()+`","postQuantum":true}`))
	if err != nil {
		t.Fatal(err)
	}
	usual, err := membership.SignClaim(n.inviteKey, n.key)
	if err != nil || !claim.Equal(usual) {
		t.Fatalf("this test doesn't know what a claim looks like: %s", usual.Payload)
	}
	padded := claim
	padded.Payload = append(bytes.Clone(claim.Payload), bytes.Repeat([]byte(" "), 1000)...)
	padded.Signature = ed25519.Sign(ed25519.NewKeyFromSeed(n.inviteKey[:]), append([]byte("meshvpn claim v1\n"), padded.Payload...))
	_, err = s.client.Join(t.Context(), n.inviteKey.Public(), padded, n.token)
	s.expectRefusal("a padded claim", err, http.StatusForbidden)
	if err := s.join(n); err != nil {
		t.Errorf("a normal claim: %v", err)
	}
}

// expectSilence requires that nothing arrives for a moment.
func (s *server) expectSilence(what string, updates <-chan control.Network) {
	s.Helper()
	select {
	case network, ok := <-updates:
		s.Errorf("%s has caused an update: %q, %t", what, s.describe(network), ok)
	case <-time.After(200 * time.Millisecond):
	}
}

// TestNeedlessUpdates has a member do things that change nothing for others.
func TestNeedlessUpdates(t *testing.T) {
	s := start(t)
	laptop, phone := s.mustJoin("laptop", "10.90.0.1/16"), s.mustJoin("phone", "10.90.0.2/16")
	updates, _ := s.watch(phone)
	old, _ := s.watch(laptop)
	s.expect(updates, "laptop* phone*")
	s.expect(old, "laptop* phone*")
	if err := s.join(laptop); err != nil {
		t.Fatal(err)
	}
	s.expectSilence("joining again", updates)
	newer, _ := s.watch(laptop)
	s.expect(newer, "laptop* phone*")
	s.expectEnd(old)
	s.expectSilence("connecting again", updates)
}

// TestUpdateRate has a member connect and disconnect all the time. Others don't have to hear of
// it every time, but in the end they know the truth.
func TestUpdateRate(t *testing.T) {
	s := start(t)
	laptop, phone := s.mustJoin("laptop", "10.90.0.1/16"), s.mustJoin("phone", "10.90.0.2/16")
	updates, _ := s.watch(phone)
	s.expect(updates, "laptop phone*")
	began := time.Now()
	for range 20 {
		again, disconnect := s.watch(laptop)
		<-again
		disconnect()
	}
	_, _ = s.watch(laptop)
	time.Sleep(100 * time.Millisecond)
	if got, allowed := len(updates), updateBurst+int(time.Since(began)/updateInterval); got > allowed {
		t.Errorf("%d updates, want %d at most", got, allowed)
	}
	timeout := time.After(3 * updateInterval)
	for {
		select {
		case network := <-updates:
			if s.describe(network) == "laptop* phone*" {
				return
			}
		case <-timeout:
			t.Fatal("the last change hasn't arrived")
		}
	}
}

// deadlineRecorder is a response that remembers how long the request may take.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (r *deadlineRecorder) SetReadDeadline(deadline time.Time) error {
	r.deadline = deadline
	return nil
}

// TestSlowRequests checks that strangers can't keep connections open, whatever they ask for.
func TestSlowRequests(t *testing.T) {
	c, err := Open(t.Context(), filepath.Join(t.TempDir(), "mesh.db"), signed.PublicKey{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, path := range []string{control.JoinPath, control.WatchPath, control.RecordPath, "/", "/unknown"} {
		response := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		c.Handler(control.Fingerprint{}).ServeHTTP(response, httptest.NewRequest(http.MethodPost, path, nil))
		if response.deadline.IsZero() || response.Code/100 != 4 {
			t.Errorf("%s: deadline %v, status %d", path, response.deadline, response.Code)
		}
	}
}

func TestLargeRequests(t *testing.T) {
	s := start(t)
	err := s.client.AddInvite(t.Context(), signed.Document{Payload: make([]byte, control.MaxRequestSize)})
	s.expectRefusal("an invite that is too large", err, http.StatusBadRequest)
	err = s.client.SetPolicy(t.Context(), signed.Document{Payload: make([]byte, control.MaxPolicySize)})
	s.expectRefusal("a policy that is too large", err, http.StatusBadRequest)

	manyRevocations := policy.Policy{Version: 1, Revoked: make([]membership.ID, 1000)}
	if err := s.setPolicy(manyRevocations); err != nil {
		t.Errorf("a policy with many revocations: %v", err)
	}
}

// TestManyLargeRequests has strangers send policies very slowly. The administrator must still be
// able to send a normal one.
func TestManyLargeRequests(t *testing.T) {
	s := start(t)
	for range maxLargePolicies {
		conn, err := tls.Dial("tcp", s.address.Host, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: mesh\r\nContent-Length: %d\r\n\r\n{", control.PolicyPath, control.MaxPolicySize)
	}
	large := signed.Document{Payload: make([]byte, control.MaxRequestSize)}
	isBusy := func() bool {
		refusal, ok := errors.AsType[*control.Error](s.client.SetPolicy(t.Context(), large))
		return ok && refusal.Status == http.StatusServiceUnavailable
	}
	for start := time.Now(); !isBusy(); time.Sleep(10 * time.Millisecond) {
		if time.Since(start) > 5*time.Second {
			t.Fatal("the server still receives large requests")
		}
	}
	if err := s.setPolicy(policy.Policy{Version: 1}); err != nil {
		t.Errorf("a normal policy: %v", err)
	}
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
	s.expectRefusal("watching with a wrong token", s.client.Watch(t.Context(), laptop.token, nil), http.StatusForbidden)
}

// TestRestart checks that members survive a restart of the server, and find it again.
func TestRestart(t *testing.T) {
	s := start(t)
	laptop := s.mustJoin("laptop", "10.90.0.2/16")
	if err := s.setPolicy(policy.Policy{Version: 1}); err != nil {
		t.Fatal(err)
	}
	updates, disconnect := s.watch(laptop)
	s.expect(updates, "laptop* v1")
	before := s.address
	s.stop()
	if err := disconnect(); err == nil {
		t.Error("the node didn't notice that the server is gone")
	}
	s.start(before.Host)
	if s.address != before {
		t.Errorf("the server's address changed from %v to %v", before, s.address)
	}
	updates, _ = s.watch(laptop)
	s.expect(updates, "laptop* v1")
}

// TestFilesArePrivate looks at everything that the server writes, while it runs. SQLite creates some files
// of its own.
func TestFilesArePrivate(t *testing.T) {
	s := start(t)
	s.mustJoin("laptop", "10.90.0.2/16")
	files, err := os.ReadDir(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		info, err := file.Info()
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Errorf("%s has the permissions %v, want 0600", file.Name(), mode)
		}
	}
	if len(files) < 3 {
		t.Errorf("only %d files are there, so this isn't what the server writes", len(files))
	}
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
	err := control.NewClient(address).Watch(t.Context(), control.Token{}, nil)
	if err == nil || !strings.Contains(err.Error(), "wrong key") {
		t.Errorf("error = %v, want one about the wrong key", err)
	}
}

// FuzzRequests sends what anybody could. The server may refuse it, but must not fail.
func FuzzRequests(f *testing.F) {
	admin := signed.GenerateKey()
	c, err := Open(f.Context(), filepath.Join(f.TempDir(), "mesh.db"), admin.Public(), slog.New(slog.DiscardHandler))
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { c.Close() })
	handler := c.Handler(control.Fingerprint{})

	document, key, err := membership.SignInvite(admin, membership.Invite{Name: "laptop", Address: netip.MustParsePrefix("10.90.0.1/16"), Expires: time.Now().Add(time.Hour)})
	if err != nil {
		f.Fatal(err)
	}
	claim, err := membership.SignClaim(key, noise.PublicKey{1})
	if err != nil {
		f.Fatal(err)
	}
	add := func(path string, body any) {
		encoded, err := json.Marshal(body)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(path, "", encoded)
	}
	add(control.InvitesPath, document)
	add(control.JoinPath, control.JoinRequest{ID: key.Public(), Claim: claim, Token: make([]byte, 32)})
	add(control.PolicyPath, signed.Document{Payload: []byte("{}"), Signature: make([]byte, 64)})
	add(control.RecordPath, document)
	f.Add(control.WatchPath, "Bearer "+strings.Repeat("A", 43)+"=", []byte("{}"))
	f.Add(control.RelayPath, "Bearer x", []byte{})
	f.Fuzz(func(t *testing.T, path, authorization string, body []byte) {
		request := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		request.URL.Path = path
		request.Header.Set("Authorization", authorization)
		response := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		handler.ServeHTTP(response, request)
		if response.Code >= 500 {
			t.Errorf("status %d: %s", response.Code, response.Body)
		}
	})
}
