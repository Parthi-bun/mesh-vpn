// Package membership decides who belongs to a mesh. It doesn't trust the server that
// tells nodes about each other.
//
// The administrator has a key that never leaves their computer. To let a node in, they
// create an invite: a new key pair, and a signed statement that its owner may have a
// certain name and address. The node receives the private half as part of its join key,
// and uses it once, to sign its own public key:
//
//	administrator's key --signs--> invite (name, address, tags, invite's public key)
//	invite's key        --signs--> claim  (node's public key)
//
// Every node checks both signatures of every other. The server only passes them on. It
// never sees the private half of an invite, so it can't make up a member.
package membership

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"time"

	"meshvpn/internal/noise"
	"meshvpn/internal/signed"
)

// These say what a signature is for.
const (
	invitePurpose = "invite v1"
	claimPurpose  = "claim v1"
)

// ID identifies an invite, and the member that has used it. It is the invite's public key.
type ID = signed.PublicKey

// Invite is the administrator's statement about a node that may join.
type Invite struct {
	ID   ID     `json:"id"`
	Name string `json:"name"`
	// Address is the node's address in the mesh, and the size of the mesh around it.
	Address netip.Prefix `json:"address"`
	Tags    []string     `json:"tags,omitempty"`
	// Expires is when the invite can no longer be used. Members don't expire.
	Expires time.Time `json:"expires"`
}

type claim struct {
	PublicKey noise.PublicKey `json:"publicKey"`
}

// Membership is the proof that a node belongs to the mesh.
type Membership struct {
	Invite signed.Document `json:"invite"`
	Claim  signed.Document `json:"claim"`
}

// Member is a node whose membership has been checked.
type Member struct {
	ID        ID
	Name      string
	Address   netip.Prefix
	Tags      []string
	PublicKey noise.PublicKey
}

var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// CheckName reports whether a name can be used for a node or a tag. The rules are those
// for a part of a host name.
func CheckName(name string) error {
	if !label.MatchString(name) {
		return fmt.Errorf("%q isn't a valid name: use a-z, 0-9 and hyphens", name)
	}
	return nil
}

func (i Invite) check() error {
	if err := CheckName(i.Name); err != nil {
		return err
	}
	for _, tag := range i.Tags {
		if err := CheckName(tag); err != nil {
			return fmt.Errorf("tag: %w", err)
		}
	}
	if !i.Address.IsValid() || !i.Address.Addr().Is4() || i.Address.Bits() > 30 {
		return fmt.Errorf("%v isn't an IPv4 address with the size of the mesh", i.Address)
	}
	return nil
}

// SignInvite signs an invite on behalf of the administrator. It fills in the ID and
// returns the private key that belongs to it.
func SignInvite(admin signed.PrivateKey, invite Invite) (signed.Document, signed.PrivateKey, error) {
	if err := invite.check(); err != nil {
		return signed.Document{}, signed.PrivateKey{}, err
	}
	key := signed.GenerateKey()
	invite.ID = key.Public()
	document, err := signed.Sign(admin, invitePurpose, invite)
	return document, key, err
}

// OpenInvite checks an invite. Whether it has expired is up to the caller.
func OpenInvite(admin signed.PublicKey, document signed.Document) (Invite, error) {
	var invite Invite
	if err := document.Open(admin, invitePurpose, &invite); err != nil {
		return Invite{}, fmt.Errorf("invite: %w", err)
	}
	if err := invite.check(); err != nil {
		return Invite{}, fmt.Errorf("invite: %w", err)
	}
	return invite, nil
}

// SignClaim uses an invite for a node.
func SignClaim(inviteKey signed.PrivateKey, node noise.PublicKey) (signed.Document, error) {
	return signed.Sign(inviteKey, claimPurpose, claim{node})
}

// Verify checks that the administrator has invited the node.
func (m Membership) Verify(admin signed.PublicKey) (Member, error) {
	invite, err := OpenInvite(admin, m.Invite)
	if err != nil {
		return Member{}, err
	}
	var c claim
	if err := m.Claim.Open(invite.ID, claimPurpose, &c); err != nil {
		return Member{}, fmt.Errorf("claim of %s: %w", invite.Name, err)
	}
	if c.PublicKey == (noise.PublicKey{}) {
		return Member{}, fmt.Errorf("claim of %s: has no key", invite.Name)
	}
	return Member{ID: invite.ID, Name: invite.Name, Address: invite.Address, Tags: invite.Tags, PublicKey: c.PublicKey}, nil
}

// Roster is the list of members that a node accepts. It remembers everyone it has seen,
// so a server can't replace a member by hiding the original.
type Roster struct {
	admin signed.PublicKey
	known []Member
}

// NewRoster returns a roster for the mesh of an administrator.
func NewRoster(admin signed.PublicKey) *Roster { return &Roster{admin: admin} }

var errRevoked = errors.New("has been removed by the administrator")

// Update checks the memberships that a server has presented and returns the valid ones.
// The errors say what was wrong with the others.
//
// An invite is good for one node. If a second one claims the same invite, or anything else
// that has to be unique, the first that this roster has seen wins. Revoked members are
// forgotten, which frees their name and address.
func (r *Roster) Update(memberships []Membership, revoked []ID) (members []Member, rejected []error) {
	r.known = slices.DeleteFunc(r.known, func(m Member) bool { return slices.Contains(revoked, m.ID) })
	for _, membership := range memberships {
		member, err := membership.Verify(r.admin)
		if err == nil {
			err = r.admit(member, revoked)
		}
		if err != nil {
			rejected = append(rejected, err)
			continue
		}
		if !slices.ContainsFunc(members, func(m Member) bool { return m.ID == member.ID }) {
			members = append(members, member)
		}
	}
	return members, rejected
}

// admit adds a member to those known, unless it contradicts one of them.
func (r *Roster) admit(member Member, revoked []ID) error {
	if slices.Contains(revoked, member.ID) {
		return fmt.Errorf("%s: %w", member.Name, errRevoked)
	}
	for _, other := range r.known {
		if other.ID == member.ID && other.PublicKey == member.PublicKey {
			return nil
		}
		switch {
		case other.ID == member.ID:
			return fmt.Errorf("%s: its invite has already been used by another node", member.Name)
		case other.PublicKey == member.PublicKey:
			return fmt.Errorf("%s: has the same key as %s", member.Name, other.Name)
		case other.Name == member.Name:
			return fmt.Errorf("%s: another member already has this name", member.Name)
		case other.Address.Addr() == member.Address.Addr():
			return fmt.Errorf("%s: has the same address as %s", member.Name, other.Name)
		}
	}
	r.known = append(r.known, member)
	return nil
}
