package node

import (
	"net/netip"
	"testing"
	"time"

	"meshvpn/internal/control"
	"meshvpn/internal/membership"
	"meshvpn/internal/noise"
	"meshvpn/internal/policy"
	"meshvpn/internal/signed"
)

var admin = signed.GenerateKey()

// member returns a node with a certain key, and the private key of its invite.
func member(t *testing.T, name, address string, key byte) (control.Node, signed.PrivateKey) {
	t.Helper()
	invite, inviteKey, err := membership.SignInvite(admin, membership.Invite{
		Name: name, Address: netip.MustParsePrefix(address), Expires: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	return control.Node{
		Membership: membership.Membership{Invite: invite, Claim: claim(t, inviteKey, key)},
		Endpoint:   netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(key)),
		Online:     true,
	}, inviteKey
}

func claim(t *testing.T, inviteKey signed.PrivateKey, key byte) signed.Document {
	t.Helper()
	document, err := membership.SignClaim(inviteKey, noise.PublicKey{key})
	if err != nil {
		t.Fatal(err)
	}
	return document
}

func signPolicy(t *testing.T, p policy.Policy) *signed.Document {
	t.Helper()
	document, err := policy.Sign(admin, p)
	if err != nil {
		t.Fatal(err)
	}
	return &document
}

func mustNewView(t *testing.T, self control.Node) *view {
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
	fakeWeb.Endpoint = netip.MustParseAddrPort("203.0.113.1:1")

	if ignored := v.update(control.Network{Nodes: []control.Node{fakeSelf, fakeWeb}}); len(ignored) != 2 {
		t.Errorf("ignored %v, want both thieves", ignored)
	}
	peers := v.peers()
	if len(peers) != 1 || peers[0].PublicKey != (noise.PublicKey{2}) || peers[0].Endpoint != web.Endpoint {
		t.Errorf("peers = %+v, want the original", peers)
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
		if v.policy.Version != 2 || len(v.peers()) != 0 || len(v.permissions()) != 0 {
			t.Errorf("%s: version %d with peers %v", name, v.policy.Version, v.peers())
		}
	}
	// What was stored must not forget it either.
	restored := mustNewView(t, self)
	restored.restore(v.memory())
	restored.update(control.Network{Nodes: nodes, Policy: before})
	if restored.policy.Version != 2 || len(restored.peers()) != 0 {
		t.Errorf("after a restart: version %d with peers %v", restored.policy.Version, restored.peers())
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
		if v.policy.Version != 2 || len(v.peers()) != 0 {
			t.Errorf("%s: version %d with peers %v", when, v.policy.Version, v.peers())
		}
	}
}

// TestHiddenMember has the server leave out a node, and then forget where it is.
func TestHiddenMember(t *testing.T) {
	self, _ := member(t, "laptop", "10.90.0.1/16", 1)
	web, _ := member(t, "web", "10.90.0.2/16", 2)
	v := mustNewView(t, self)
	v.update(control.Network{Nodes: []control.Node{self, web}})
	v.update(control.Network{})
	peers := v.peers()
	if len(peers) != 1 || peers[0].Endpoint != web.Endpoint {
		t.Errorf("peers = %+v, want the hidden one", peers)
	}
	for id, seen := range v.seen {
		if seen.online {
			t.Errorf("%v still counts as online", id)
		}
	}

	// After a restart, the server doesn't know where the members are until they return.
	known := web.Endpoint
	web.Endpoint, web.Online = netip.AddrPort{}, false
	v.update(control.Network{Nodes: []control.Node{self, web}})
	if peers := v.peers(); peers[0].Endpoint != known {
		t.Errorf("peers = %+v, want the last known endpoint", peers)
	}
}
