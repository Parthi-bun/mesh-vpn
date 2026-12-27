package admin

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"meshvpn/internal/control"
	"meshvpn/internal/coordinator"
	"meshvpn/internal/membership"
	"meshvpn/internal/noise"
	"meshvpn/internal/policy"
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

// TestUnconfirmedInvite loses contact with the server while inviting a node.
func TestUnconfirmedInvite(t *testing.T) {
	a := create(t, "10.90.0.0/16")
	if _, err := a.Invite(t.Context(), "laptop", nil, time.Hour); !errors.Is(err, errNoServer) {
		t.Errorf("Invite() without a server = %v", err)
	}
	server, stop := startServer(t, a)
	if err := a.Connect(t.Context(), server); err != nil {
		t.Fatal(err)
	}
	stop()
	if _, err := a.Invite(t.Context(), "laptop", nil, time.Hour); err == nil {
		t.Fatal("Invite() succeeded without a server")
	}
	a = reopen(t, a)
	if a.find("laptop") < 0 {
		t.Fatal("there is no record of an invite that the server may have")
	}
	if err := a.Revoke(t.Context(), "laptop"); err == nil {
		t.Fatal("Revoke() succeeded without a server")
	}
	replacement, _ := startServer(t, a)
	if err := a.Connect(t.Context(), replacement); err != nil {
		t.Fatal(err)
	}
	if err := a.Revoke(t.Context(), "laptop"); err != nil {
		t.Errorf("revoking an invite that the server never got: %v", err)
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
	if err := a.Revoke(t.Context(), "laptop"); err != nil {
		t.Errorf("repeating the revocation: %v", err)
	}
	if n := len(a.state.Policy.Revoked); n != 1 {
		t.Errorf("one member has been revoked %d times", n)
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

// TestOldCopy continues with a copy of the file from the very beginning, which knows
// neither the server nor the member that has been revoked since.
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
	if err := a.Revoke(t.Context(), "laptop"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	a = reopen(t, a)
	if err := a.Connect(t.Context(), server); err == nil || !strings.Contains(err.Error(), stolen.String()) {
		t.Fatalf("Connect() = %v, want an error that names the revoked member", err)
	}
	if err := a.Revoke(t.Context(), stolen.String()); !errors.Is(err, errNoServer) {
		t.Errorf("Revoke() without a server = %v", err)
	}
	if err := a.Connect(t.Context(), server); err != nil {
		t.Errorf("Connect() after repeating the revocation = %v", err)
	}
	if !slices.Contains(a.state.Policy.Revoked, stolen) {
		t.Errorf("the policy is %+v", a.state.Policy)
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
