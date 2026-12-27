package admin

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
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
	a, err := Open(a.path)
	if err != nil {
		t.Fatal(err)
	}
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
