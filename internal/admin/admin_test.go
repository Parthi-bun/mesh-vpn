package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/control"
	"github.com/Parthi-bun/mesh-vpn/internal/coordinator"
	"github.com/Parthi-bun/mesh-vpn/internal/membership"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/policy"
	"github.com/Parthi-bun/mesh-vpn/internal/signed"
)

func create(t *testing.T, network string) *Admin {
	t.Helper()
	a, err := Create(filepath.Join(t.TempDir(), "new", "admin.json"), netip.MustParsePrefix(network))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// startServer runs a server for an administrator, until stop is called or the test ends.
func startServer(t *testing.T, a *Admin) (server control.Server, stop func()) {
	t.Helper()
	dir := t.TempDir()
	certificate, fingerprint, err := coordinator.LoadCertificate(filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := coordinator.Open(t.Context(), filepath.Join(dir, "mesh.db"), a.PublicKey(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- errors.Join(c.Serve(ctx, listener, certificate), c.Close()) }()
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(stop)
	return control.Server{Host: listener.Addr().String(), Fingerprint: fingerprint}, stop
}

func connected(t *testing.T, network string) *Admin {
	t.Helper()
	a := create(t, network)
	server, _ := startServer(t, a)
	if err := a.Connect(t.Context(), server); err != nil {
		t.Fatal(err)
	}
	return a
}

// reopen has another process continue.
func reopen(t *testing.T, a *Admin) *Admin {
	t.Helper()
	a.Close()
	a, err := Open(a.path)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (a *Admin) mustInvite(t *testing.T, name string) control.JoinKey {
	t.Helper()
	key, err := a.Invite(t.Context(), name, []string{"test"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// join uses a join key and returns the new member.
func join(t *testing.T, key control.JoinKey, node noise.PublicKey) (membership.Member, error) {
	t.Helper()
	claim, err := membership.SignClaim(key.Invite, node)
	if err != nil {
		t.Fatal(err)
	}
	m, err := control.NewClient(key.Server).Join(t.Context(), key.Invite.Public(), claim, control.NewToken())
	if err != nil {
		return membership.Member{}, err
	}
	return m.Verify(key.Admin)
}

func TestInvite(t *testing.T) {
	a := connected(t, "10.90.0.0/29")
	first, err := join(t, a.mustInvite(t, "laptop"), noise.PublicKey{1})
	if err != nil {
		t.Fatal(err)
	}
	if first.Name != "laptop" || first.Address.String() != "10.90.0.1/29" || first.Tags[0] != "test" {
		t.Errorf("the first member is %+v", first)
	}
	if _, err := a.Invite(t.Context(), "laptop", nil, time.Hour); err == nil {
		t.Error("the same name was invited twice")
	}
	for _, name := range []string{"b", "c", "d", "e", "f"} {
		a.mustInvite(t, name)
	}
	if _, err := a.Invite(t.Context(), "g", nil, time.Hour); err == nil {
		t.Error("a seventh member fits into a network with six addresses")
	}
}

func TestRevoke(t *testing.T) {
	a := connected(t, "10.90.0.0/16")
	unused := a.mustInvite(t, "laptop")
	a.mustInvite(t, "phone")
	before := a.state.Policy.Version
	if err := a.Revoke(t.Context(), "laptop"); err != nil {
		t.Fatal(err)
	}
	if a.state.Policy.Version <= before || a.state.Policy.Revoked[0] != unused.Invite.Public() {
		t.Errorf("policy after revoking: %+v", a.state.Policy)
	}
	if _, err := join(t, unused, noise.PublicKey{1}); err == nil {
		t.Error("a revoked invite was used")
	}
	if err := a.Revoke(t.Context(), "laptop"); err == nil {
		t.Error("the same member was revoked twice")
	}

	// The record has to survive on disk. The rules must not forget who was revoked.
	a = reopen(t, a)
	if err := a.SetRules(t.Context(), []policy.Rule{{From: []string{"*"}, To: []string{"*"}, Allow: []string{"*"}}}); err != nil {
		t.Fatal(err)
	}
	if len(a.state.Policy.Revoked) != 1 || len(a.state.Policy.Rules) != 1 {
		t.Errorf("policy with new rules: %+v", a.state.Policy)
	}
	replacement, err := join(t, a.mustInvite(t, "laptop"), noise.PublicKey{2})
	if err != nil || replacement.Address.String() != "10.90.0.1/16" {
		t.Errorf("the replacement is %+v, %v", replacement, err)
	}
}

// serveRecord runs a server that says it has a certain record, and fails at everything else.
func serveRecord(t *testing.T, record control.Record) control.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == control.RecordPath {
			json.NewEncoder(w).Encode(record)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	return control.Server{Host: server.Listener.Addr().String(), Fingerprint: control.FingerprintOf(server.Certificate())}
}

// TestUnconfirmedInvite loses contact with the server while inviting a node.
func TestUnconfirmedInvite(t *testing.T) {
	a := create(t, "10.90.0.0/16")
	if _, err := a.Invite(t.Context(), "laptop", nil, time.Hour); !errors.Is(err, errNoServer) {
		t.Errorf("Invite() without a server = %v", err)
	}
	server := serveRecord(t, control.Record{})
	a.state.Server = &server
	if _, err := a.Invite(t.Context(), "laptop", nil, time.Hour); err == nil {
		t.Fatal("Invite() succeeded although the server has failed")
	}
	a = reopen(t, a)
	if a.find("laptop") < 0 {
		t.Fatal("there is no record of an invite that the server may have")
	}
	if err := a.Revoke(t.Context(), "laptop"); err == nil {
		t.Fatal("Revoke() succeeded although the server has failed")
	}
	if a.find("laptop") < 0 {
		t.Error("the revocation can't be repeated")
	}
	replacement, _ := startServer(t, a)
	if err := a.Connect(t.Context(), replacement); err != nil {
		t.Fatal(err)
	}
	if a.find("laptop") >= 0 {
		t.Error("the invite is still there, although its revocation is in force")
	}
	a.mustInvite(t, "laptop")
}

// TestUnconfirmedDecisions loses contact with the server while changing the rules and
// removing a member. The server may have heard of both, so neither must be undone later.
func TestUnconfirmedDecisions(t *testing.T) {
	a := create(t, "10.90.0.0/16")
	server, stop := startServer(t, a)
	if err := a.Connect(t.Context(), server); err != nil {
		t.Fatal(err)
	}
	stolen := a.mustInvite(t, "laptop")
	stop()
	rules := []policy.Rule{{From: []string{"phone"}, To: []string{"web"}, Allow: []string{"icmp"}}}
	if err := a.SetRules(t.Context(), rules); err == nil {
		t.Fatal("SetRules() succeeded without a server")
	}
	if err := a.Revoke(t.Context(), "laptop"); err == nil {
		t.Fatal("Revoke() succeeded without a server")
	}

	attempted := a.state.Policy.Version
	a = reopen(t, a)
	replacement, _ := startServer(t, a)
	if err := a.Connect(t.Context(), replacement); err != nil {
		t.Fatal(err)
	}
	if p := a.state.Policy; p.Version <= attempted || len(p.Rules) != 1 || !slices.Equal(p.Revoked, []membership.ID{stolen.Invite.Public()}) {
		t.Errorf("the next policy is %+v", p)
	}
}

// TestInviteComesAfterThePolicy invites a node while the server lacks the newest policy.
// The node would refuse the one that the server has.
func TestInviteComesAfterThePolicy(t *testing.T) {
	a := connected(t, "10.90.0.0/16")
	if _, err := a.record(a.state.Policy); err != nil {
		t.Fatal(err)
	}
	recorded := a.state.Policy.Version
	m, err := join(t, a.mustInvite(t, "laptop"), noise.PublicKey{1})
	if err != nil {
		t.Fatal(err)
	}
	if a.state.Unconfirmed || m.PolicyVersion != a.state.Policy.Version || m.PolicyVersion <= recorded {
		t.Errorf("the invite is based on version %d, want one that the server has confirmed", m.PolicyVersion)
	}
}

// TestOldCopy continues with a copy of the file from the very beginning. It lacks the server,
// the rules, a member that has joined since, and one that has been revoked.
func TestOldCopy(t *testing.T) {
	a := create(t, "10.90.0.0/16")
	old, err := os.ReadFile(a.path)
	if err != nil {
		t.Fatal(err)
	}
	server, _ := startServer(t, a)
	if err := a.Connect(t.Context(), server); err != nil {
		t.Fatal(err)
	}
	stolen := a.mustInvite(t, "laptop").Invite.Public()
	a.mustInvite(t, "phone")
	if err := a.Revoke(t.Context(), "laptop"); err != nil {
		t.Fatal(err)
	}
	rules := []policy.Rule{{From: []string{"phone"}, To: []string{"web"}, Allow: []string{"icmp"}}}
	if err := a.SetRules(t.Context(), rules); err != nil {
		t.Fatal(err)
	}
	for name, decide := range map[string]func(*Admin) error{
		"connecting": func(a *Admin) error { return a.Connect(t.Context(), server) },
		"inviting": func(a *Admin) error {
			_, err := a.Invite(t.Context(), "tablet", nil, time.Hour)
			return err
		},
		"revoking": func(a *Admin) error { return a.Revoke(t.Context(), "phone") },
	} {
		if err := os.WriteFile(a.path, old, 0o600); err != nil {
			t.Fatal(err)
		}
		a = reopen(t, a)
		a.state.Server = &server
		if err := decide(a); err != nil {
			t.Errorf("%s with an old copy: %v", name, err)
		}
		if p := a.state.Policy; !reflect.DeepEqual(p.Rules, rules) || !slices.Contains(p.Revoked, stolen) {
			t.Errorf("%s with an old copy has changed the policy to %+v", name, p)
		}
		taken := make(map[netip.Addr]bool)
		for _, invite := range a.state.Invites {
			if invite.ID == stolen || taken[invite.Address.Addr()] {
				t.Errorf("%s with an old copy: the invites are %+v", name, a.state.Invites)
			}
			taken[invite.Address.Addr()] = true
		}
		if name != "revoking" && a.find("phone") < 0 && !slices.ContainsFunc(a.state.Policy.Revoked, func(id membership.ID) bool { return id != stolen }) {
			t.Errorf("%s with an old copy: there is no trace of the phone", name)
		}
	}
}

// TestRestoredServer continues with a server that lacks the last decisions, because it has been set
// up again with an old copy of its data, or without any. The next decision has to repeat them.
func TestRestoredServer(t *testing.T) {
	rules := []policy.Rule{{From: []string{"phone"}, To: []string{"web"}, Allow: []string{"icmp"}}}
	for name, decide := range map[string]func(*Admin) error{
		"connecting": func(a *Admin) error { return a.Connect(t.Context(), *a.state.Server) },
		"inviting": func(a *Admin) error {
			_, err := a.Invite(t.Context(), "laptop", nil, time.Hour) // The name is free again.
			return err
		},
		"revoking":     func(a *Admin) error { return a.Revoke(t.Context(), "phone") },
		"making rules": func(a *Admin) error { return a.SetRules(t.Context(), rules) },
	} {
		for _, hasCopy := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, copy: %v", name, hasCopy), func(t *testing.T) {
				a := connected(t, "10.90.0.0/16")
				stolen := a.mustInvite(t, "laptop").Invite.Public()
				a.mustInvite(t, "phone")
				old, err := control.NewClient(*a.state.Server).Record(t.Context(), a.key())
				if err != nil {
					t.Fatal(err)
				}
				if err := errors.Join(a.Revoke(t.Context(), "laptop"), a.SetRules(t.Context(), rules)); err != nil {
					t.Fatal(err)
				}

				server, _ := startServer(t, a)
				client := control.NewClient(server)
				if hasCopy {
					err := client.SetPolicy(t.Context(), *old.Policy)
					for _, invite := range old.Invites {
						err = errors.Join(err, client.AddInvite(t.Context(), invite))
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				a.state.Server = &server
				if err := decide(a); err != nil {
					t.Fatal(err)
				}

				record, err := client.Record(t.Context(), a.key())
				if err != nil || record.Policy == nil {
					t.Fatalf("the server has the record %+v, %v", record, err)
				}
				p, err := policy.Open(a.PublicKey(), *record.Policy)
				if err != nil || !reflect.DeepEqual(p.Rules, rules) || !slices.Contains(p.Revoked, stolen) {
					t.Errorf("the server has the policy %+v, %v", p, err)
				}
				if slices.ContainsFunc(a.state.Invites, func(invite membership.Invite) bool { return invite.ID == stolen }) {
					t.Error("the revoked member is still on record")
				}
			})
		}
	}
}

// TestFastClock continues after a decision on another computer, whose clock is a day ahead.
func TestFastClock(t *testing.T) {
	a := connected(t, "10.90.0.0/16")
	ahead := policy.Policy{Version: uint64(time.Now().Add(24 * time.Hour).Unix())}
	document, err := policy.Sign(a.key(), ahead)
	if err != nil {
		t.Fatal(err)
	}
	if err := control.NewClient(*a.state.Server).SetPolicy(t.Context(), document); err != nil {
		t.Fatal(err)
	}
	if err := a.SetRules(t.Context(), nil); err != nil || a.state.Policy.Version != ahead.Version+1 {
		t.Errorf("SetRules() = %v, version %d, want %d", err, a.state.Policy.Version, ahead.Version+1)
	}
}

// TestDishonestServer asks a server for the record that would like to change it.
func TestDishonestServer(t *testing.T) {
	a := connected(t, "10.90.0.0/16")
	everything := []policy.Rule{{From: []string{"*"}, To: []string{"*"}, Allow: []string{"*"}}}
	if err := a.SetRules(t.Context(), everything); err != nil {
		t.Fatal(err)
	}
	oldPolicy, err := policy.Sign(a.key(), a.state.Policy)
	if err != nil {
		t.Fatal(err)
	}
	stolenID := a.mustInvite(t, "laptop").Invite.Public()
	a.mustInvite(t, "phone")
	honest, err := control.NewClient(*a.state.Server).Record(t.Context(), a.key())
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(a.Revoke(t.Context(), "laptop"), a.SetRules(t.Context(), nil)); err != nil {
		t.Fatal(err)
	}

	server := serveRecord(t, control.Record{Policy: &oldPolicy, Invites: honest.Invites})
	if err := a.sync(t.Context(), control.NewClient(server)); err != nil {
		t.Errorf("sync() with old decisions = %v", err)
	}
	if !a.state.Unconfirmed || a.find("phone") < 0 || len(a.state.Policy.Rules) != 0 || !slices.Contains(a.state.Policy.Revoked, stolenID) {
		t.Errorf("the server has changed the record to %+v", a.state)
	}

	stranger := signed.GenerateKey()
	forgedPolicy, err := policy.Sign(stranger, policy.Policy{Version: math.MaxUint64, Rules: everything})
	if err != nil {
		t.Fatal(err)
	}
	forgedInvite, _, err := membership.SignInvite(stranger, membership.Invite{Name: "intruder", Address: netip.MustParsePrefix("10.90.0.9/16")})
	if err != nil {
		t.Fatal(err)
	}
	for name, record := range map[string]control.Record{
		"policy": {Policy: &forgedPolicy},
		"invite": {Invites: []signed.Document{forgedInvite}},
	} {
		if err := a.sync(t.Context(), control.NewClient(serveRecord(t, record))); !errors.Is(err, signed.ErrSignature) {
			t.Errorf("sync() with a forged %s = %v, want %v", name, err, signed.ErrSignature)
		}
	}
	if a.find("intruder") >= 0 || len(a.state.Policy.Rules) != 0 {
		t.Errorf("the server has made up a decision: %+v", a.state)
	}
}

// TestAdopt has two computers decide at once. The newer rules win, but nobody who has been
// revoked on one of them comes back.
func TestAdopt(t *testing.T) {
	a := &Admin{state: state{Policy: policy.Policy{Version: 1, Revoked: []membership.ID{{1}, {2}}}, Unconfirmed: true}}
	a.adopt(policy.Policy{Version: 2, Revoked: []membership.ID{{2}, {3}}})
	if p := a.state.Policy; !a.state.Unconfirmed || !slices.Equal(p.Revoked, []membership.ID{{2}, {3}, {1}}) {
		t.Errorf("the policy is %+v, unconfirmed: %t", p, a.state.Unconfirmed)
	}
	a.adopt(policy.Policy{Version: 3, Revoked: []membership.ID{{1}, {2}, {3}}})
	if a.state.Unconfirmed || a.state.Policy.Version != 3 {
		t.Errorf("the policy is %+v, unconfirmed: %t", a.state.Policy, a.state.Unconfirmed)
	}
}

// TestLinkedFile keeps the file elsewhere, for example on an encrypted disk.
func TestLinkedFile(t *testing.T) {
	a := connected(t, "10.90.0.0/16")
	a.Close()
	link := filepath.Join(t.TempDir(), "admin.json")
	if err := os.Symlink(a.path, link); err != nil {
		t.Fatal(err)
	}
	linked, err := Open(link)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(a.path); err == nil {
		t.Error("two processes can open the same file under different names")
	}
	linked.mustInvite(t, "laptop")
	linked.Close()
	if again := reopen(t, a); again.find("laptop") < 0 {
		t.Error("the invite isn't in the file behind the link")
	}
	if _, err := Create(link, netip.MustParsePrefix("10.90.0.0/16")); err == nil {
		t.Error("Create() replaced a link")
	}
}

// TestOneAtATime keeps two commands from overwriting each other's decisions.
func TestOneAtATime(t *testing.T) {
	a := create(t, "10.90.0.0/16")
	if _, err := Open(a.path); err == nil {
		t.Fatal("two processes can change the same mesh at once")
	}
	a.Close()
	again, err := Open(a.path)
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
}

func TestConnectToAnotherMesh(t *testing.T) {
	a := create(t, "10.90.0.0/16")
	server, _ := startServer(t, create(t, "10.90.0.0/16"))
	if err := a.Connect(t.Context(), server); err == nil || a.state.Server != nil {
		t.Errorf("Connect() to the server of another administrator = %v", err)
	}
}

func TestCreateKeepsExistingKey(t *testing.T) {
	a := create(t, "10.90.0.0/16")
	if _, err := Create(a.path, a.state.Network); err == nil {
		t.Error("Create() replaced an administrator")
	}
}
