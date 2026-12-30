package node

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/control"
	"github.com/Parthi-bun/mesh-vpn/internal/membership"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/policy"
	"github.com/Parthi-bun/mesh-vpn/internal/signed"
)

var admin = signed.GenerateKey()

// member returns a node with a certain key, and the private key of its invite.
func member(t testing.TB, name, address string, key byte) (control.Node, signed.PrivateKey) {
	t.Helper()
	invite, inviteKey, err := membership.SignInvite(admin, membership.Invite{
		Name: name, Address: netip.MustParsePrefix(address), Expires: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	return control.Node{
		Membership: membership.Membership{Invite: invite, Claim: claim(t, inviteKey, key)},
		Online:     true,
	}, inviteKey
}

func claim(t testing.TB, inviteKey signed.PrivateKey, key byte) signed.Document {
	t.Helper()
	document, err := membership.SignClaim(inviteKey, noise.PublicKey{key})
	if err != nil {
		t.Fatal(err)
	}
	return document
}

func signPolicy(t testing.TB, p policy.Policy) *signed.Document {
	t.Helper()
	document, err := policy.Sign(admin, p)
	if err != nil {
		t.Fatal(err)
	}
	return &document
}

func mustNewView(t testing.TB, self control.Node) *view {
	t.Helper()
	v, err := newView(admin.Public(), self.Membership)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestImpersonation has the server present thieves of invites, with and without the nodes
// that they belong to.
func TestImpersonation(t *testing.T) {
	self, selfKey := member(t, "laptop", "10.90.0.1/16", 1)
	web, webKey := member(t, "web", "10.90.0.2/16", 2)
	v := mustNewView(t, self)
	if ignored := v.update(control.Network{Nodes: []control.Node{self, web}}); len(ignored) != 0 {
		t.Fatalf("ignored %v", ignored)
	}
	fakeSelf, fakeWeb := self, web
	fakeSelf.Membership.Claim = claim(t, selfKey, 66)
	fakeWeb.Membership.Claim = claim(t, webKey, 67)

	if ignored := v.update(control.Network{Nodes: []control.Node{fakeSelf, fakeWeb}}); len(ignored) != 2 {
		t.Errorf("ignored %v, want both thieves", ignored)
	}
	if keys := v.keys(); len(keys) != 1 || keys[0] != (noise.PublicKey{2}) {
		t.Errorf("keys = %v, want the original", keys)
	}
}

// TestNonsense has the server send the same worthless entry again and again.
func TestNonsense(t *testing.T) {
	self, _ := member(t, "laptop", "10.90.0.1/16", 1)
	v := mustNewView(t, self)
	if ignored := v.update(control.Network{Nodes: make(control.Nodes, 1000)}); len(ignored) != 1 {
		t.Errorf("%d reasons to ignore the same thing, want 1", len(ignored))
	}
}

// TestOldPolicy has the server bring back a policy from before a laptop was stolen, and
// then withhold the policy altogether.
func TestOldPolicy(t *testing.T) {
	self, _ := member(t, "web", "10.90.0.1/16", 1)
	stolen, stolenKey := member(t, "laptop", "10.90.0.2/16", 2)
	everything := []policy.Rule{{From: []string{"*"}, To: []string{"*"}, Allow: []string{"*"}}}
	before := signPolicy(t, policy.Policy{Version: 1, Rules: everything})
	after := signPolicy(t, policy.Policy{Version: 2, Rules: everything, Revoked: []membership.ID{stolenKey.Public()}})

	nodes := []control.Node{self, stolen}
	v := mustNewView(t, self)
	v.update(control.Network{Nodes: nodes, Policy: before})
	if len(v.permissions()[noise.PublicKey{2}].Permissions) != 1 {
		t.Fatal("the laptop has no permission to begin with")
	}
	for name, p := range map[string]*signed.Document{"new policy": after, "old policy": before, "no policy": nil} {
		if p == nil || p == before {
			v.update(control.Network{Nodes: nodes, Policy: after})
		}
		v.update(control.Network{Nodes: nodes, Policy: p})
		if v.policy.Version != 2 || len(v.keys()) != 0 || len(v.permissions()) != 0 {
			t.Errorf("%s: version %d with peers %v", name, v.policy.Version, v.keys())
		}
	}
	// What was stored must not forget it either.
	restored := mustNewView(t, self)
	restored.restore(v.memory())
	restored.update(control.Network{Nodes: nodes, Policy: before})
	if restored.policy.Version != 2 || len(restored.keys()) != 0 {
		t.Errorf("after a restart: version %d with peers %v", restored.policy.Version, restored.keys())
	}
}

// TestOldPolicyForNewNode has the server do the same to a node that has never seen a policy.
func TestOldPolicyForNewNode(t *testing.T) {
	document, key, err := membership.SignInvite(admin, membership.Invite{
		Name: "web", Address: netip.MustParsePrefix("10.90.0.1/16"), PolicyVersion: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	v := mustNewView(t, control.Node{Membership: membership.Membership{Invite: document, Claim: claim(t, key, 1)}})
	if ignored := v.update(control.Network{Policy: signPolicy(t, policy.Policy{Version: 1})}); len(ignored) != 1 || v.signedPolicy != nil {
		t.Errorf("accepted a policy from before the invite, ignored %v", ignored)
	}
	if ignored := v.update(control.Network{Policy: signPolicy(t, policy.Policy{Version: 2})}); len(ignored) != 0 || v.policy.Version != 2 {
		t.Errorf("refused the policy that the invite mentions: %v", ignored)
	}
}

// TestForgottenRevocation has the administrator sign a policy that lacks a revocation.
func TestForgottenRevocation(t *testing.T) {
	self, _ := member(t, "web", "10.90.0.1/16", 1)
	stolen, stolenKey := member(t, "laptop", "10.90.0.2/16", 2)
	nodes := []control.Node{self, stolen}
	v := mustNewView(t, self)
	v.update(control.Network{Nodes: nodes, Policy: signPolicy(t, policy.Policy{Version: 1, Revoked: []membership.ID{stolenKey.Public()}})})
	v.update(control.Network{Nodes: nodes, Policy: signPolicy(t, policy.Policy{Version: 2})})
	restored := mustNewView(t, self)
	restored.restore(v.memory())
	restored.update(control.Network{Nodes: nodes})
	for when, v := range map[string]*view{"at first": v, "after a restart": restored} {
		if v.policy.Version != 2 || len(v.keys()) != 0 {
			t.Errorf("%s: version %d with peers %v", when, v.policy.Version, v.keys())
		}
	}
}

// TestHiddenMember has the server leave out a node.
func TestHiddenMember(t *testing.T) {
	self, _ := member(t, "laptop", "10.90.0.1/16", 1)
	web, _ := member(t, "web", "10.90.0.2/16", 2)
	v := mustNewView(t, self)
	v.update(control.Network{Nodes: []control.Node{self, web}})
	v.update(control.Network{})
	if keys := v.keys(); len(keys) != 1 || keys[0] != (noise.PublicKey{2}) {
		t.Errorf("keys = %v, want the hidden one", keys)
	}
	if len(v.online) != 0 {
		t.Errorf("still online: %v", v.online)
	}
}

// FuzzUpdate has the server send anything. Without a signature, it can't change who the members
// are, or what they may do.
func FuzzUpdate(f *testing.F) {
	laptop, _ := member(f, "laptop", "10.90.0.1/16", 1)
	phone, _ := member(f, "phone", "10.90.0.2/16", 2)
	network, err := json.Marshal(control.Network{
		Nodes:  []control.Node{laptop, phone},
		Policy: signPolicy(f, policy.Policy{Version: 1, Rules: []policy.Rule{{From: []string{"*"}, To: []string{"*"}, Allow: []string{"*"}}}}),
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(network)
	f.Add([]byte(`{"nodes":[{}],"policy":{}}`))
	f.Fuzz(func(t *testing.T, text []byte) {
		var network control.Network
		if json.Unmarshal(text, &network) != nil {
			return
		}
		v := mustNewView(t, laptop)
		v.update(network)
		for _, other := range v.others() {
			if other.Name != "phone" || other.PublicKey != (noise.PublicKey{2}) || other.Address.String() != "10.90.0.2/16" || !other.PostQuantum {
				t.Errorf("the server has made up %+v", other)
			}
		}
		if v.policy.Version > 1 || v.policy.Version == 0 && len(v.policy.Rules) > 0 {
			t.Errorf("the server has made up the policy %+v", v.policy)
		}
	})
}
