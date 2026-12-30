package membership

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/signed"
)

var admin = signed.GenerateKey()

func invite(name, address string) Invite {
	return Invite{Name: name, Address: netip.MustParsePrefix(address), Expires: time.Now().Add(time.Hour)}
}

// join lets a node into the mesh, properly. It returns the invite's key as well, for tests
// in which that key falls into the wrong hands.
func join(t *testing.T, invite Invite, node noise.PublicKey) (Membership, signed.PrivateKey) {
	t.Helper()
	document, key, err := SignInvite(admin, invite)
	if err != nil {
		t.Fatal(err)
	}
	return Membership{Invite: document, Claim: mustClaim(t, key, node)}, key
}

func mustClaim(t *testing.T, key signed.PrivateKey, node noise.PublicKey) signed.Document {
	t.Helper()
	document, err := SignClaim(key, node)
	if err != nil {
		t.Fatal(err)
	}
	return document
}

func TestVerify(t *testing.T) {
	want := invite("laptop", "10.90.0.2/16")
	want.Tags = []string{"staff"}
	membership, key := join(t, want, noise.PublicKey{1})
	got, err := membership.Verify(admin.Public())
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != key.Public() || got.Name != want.Name || got.Address != want.Address ||
		!slices.Equal(got.Tags, want.Tags) || got.PublicKey != (noise.PublicKey{1}) || !got.PostQuantum {
		t.Errorf("Verify() = %+v, want %+v", got, want)
	}
}

// TestSignedMode checks the claim format used by both generations of nodes.
func TestSignedMode(t *testing.T) {
	key := noise.PublicKey{1}
	current, inviteKey := join(t, invite("laptop", "10.90.0.2/16"), key)
	legacy := current
	var err error
	legacy.Claim, err = signed.Sign(inviteKey, "claim v1", json.RawMessage(`{"publicKey":"`+key.String()+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := legacy.Verify(admin.Public()); err != nil || got.PublicKey != key || got.PostQuantum {
		t.Fatalf("old membership = %+v, %v", got, err)
	}
	tampered := current
	tampered.Claim.Payload = legacy.Claim.Payload
	if _, err := tampered.Verify(admin.Public()); !errors.Is(err, signed.ErrSignature) {
		t.Errorf("removing post-quantum support: %v, want ErrSignature", err)
	}

	// A capability change needs a new invite, even if both claims have valid signatures.
	r := NewRoster(admin.Public())
	if _, err := r.Add(current); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Add(legacy); err == nil || !r.Members()[0].PostQuantum {
		t.Error("accepted a second claim with a different mode")
	}
}

// TestForgedMembership covers what a malicious server can try with everything it has: old
// memberships, keys of its own, and the administrator's public key.
func TestForgedMembership(t *testing.T) {
	genuine, _ := join(t, invite("laptop", "10.90.0.2/16"), noise.PublicKey{1})
	other, _ := join(t, invite("phone", "10.90.0.3/16"), noise.PublicKey{2})
	server := signed.GenerateKey()
	own, ownKey, err := SignInvite(server, invite("server", "10.90.0.4/16"))
	if err != nil {
		t.Fatal(err)
	}
	for name, forged := range map[string]Membership{
		"nothing signed":           {},
		"invite signed by server":  {Invite: own, Claim: mustClaim(t, ownKey, noise.PublicKey{3})},
		"claim signed by server":   {Invite: genuine.Invite, Claim: mustClaim(t, server, noise.PublicKey{3})},
		"claim for another invite": {Invite: genuine.Invite, Claim: other.Claim},
		"claim in place of invite": {Invite: genuine.Claim, Claim: genuine.Claim},
	} {
		if _, err := forged.Verify(admin.Public()); !errors.Is(err, signed.ErrSignature) {
			t.Errorf("%s: Verify() error = %v, want ErrSignature", name, err)
		}
	}
}

func TestInvalidInvites(t *testing.T) {
	bad := invite("ok", "10.90.0.2/16")
	bad.Tags = []string{"no spaces"}
	for name, i := range map[string]Invite{
		"empty name": invite("", "10.90.0.2/16"),
		"upper case": invite("Laptop", "10.90.0.2/16"),
		"dots":       invite("a.b", "10.90.0.2/16"),
		"long name":  invite(strings.Repeat("a", 64), "10.90.0.2/16"),
		"IPv6":       invite("ok", "fd00::1/64"),
		"no room":    invite("ok", "10.90.0.2/32"),
		"no address": {Name: "ok"},
		"tag":        bad,
	} {
		if _, _, err := SignInvite(admin, i); err == nil {
			t.Errorf("%s: SignInvite() succeeded", name)
		}
		// The same goes for an invite that was signed regardless.
		document, err := signed.Sign(admin, invitePurpose, i)
		if err != nil {
			continue
		}
		if _, err := OpenInvite(admin.Public(), document); err == nil {
			t.Errorf("%s: OpenInvite() succeeded", name)
		}
	}
}

func TestRoster(t *testing.T) {
	laptop, laptopKey := join(t, invite("laptop", "10.90.0.2/16"), noise.PublicKey{1})
	phone, _ := join(t, invite("phone", "10.90.0.3/16"), noise.PublicKey{2})
	thief := Membership{Invite: laptop.Invite, Claim: mustClaim(t, laptopKey, noise.PublicKey{66})}
	sameKey, _ := join(t, invite("same-key", "10.90.0.4/16"), noise.PublicKey{1})
	sameName, _ := join(t, invite("laptop", "10.90.0.5/16"), noise.PublicKey{5})
	sameAddress, _ := join(t, invite("same-address", "10.90.0.2/16"), noise.PublicKey{6})

	r := NewRoster(admin.Public())
	add := func(want bool, what string, membership Membership) {
		t.Helper()
		if _, err := r.Add(membership); (err == nil) != want {
			t.Errorf("%s: Add() error = %v, want success %t", what, err, want)
		}
	}
	expect := func(want string) {
		t.Helper()
		var names []string
		for _, m := range r.Members() {
			names = append(names, m.Name)
		}
		if got := strings.Join(names, " "); got != want {
			t.Errorf("members are %q, want %q", got, want)
		}
	}
	add(true, "laptop", laptop)
	add(true, "phone", phone)
	add(true, "laptop again", laptop)
	add(false, "invite used twice", thief)
	add(false, "key used twice", sameKey)
	add(false, "name used twice", sameName)
	add(false, "address used twice", sameAddress)
	expect("laptop phone")

	// The same is true for a roster that has been stored in between.
	proofs := r.Proofs()
	r = NewRoster(admin.Public())
	for _, proof := range proofs {
		add(true, "stored member", proof)
	}
	add(false, "invite used twice, after a restart", thief)

	r.Revoke([]ID{laptopKey.Public()})
	r.Revoke(nil)
	expect("phone")
	add(false, "revoked member", laptop)
	add(false, "thief of a revoked invite", thief)
	add(true, "new member with the name of a revoked one", sameName)
	expect("phone laptop")
}
