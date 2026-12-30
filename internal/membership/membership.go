// Package membership decides who belongs to a mesh. It doesn't trust the server that
// tells nodes about each other.
//
// The administrator has a key that never leaves their computer. To let a node in, they
// create an invite: a new key pair, and a signed statement that its owner may have a
// certain name and address. The node receives the private half as part of its join key,
// and uses it once, to sign its own public key and whether it supports ML-KEM:
//
//	administrator's key --signs--> invite (name, address, tags, invite's public key)
//	invite's key        --signs--> claim  (node's public key, post-quantum support)
//
// Every node checks both signatures of every other. The server only passes them on. It
// never sees the private half of an invite, so it can't make up a member.
package membership

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/signed"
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
	// PolicyVersion is the policy that was in force when the invite was signed. The server
	// can't give the new node an older one, which it has no other way to recognise.
	PolicyVersion uint64 `json:"policyVersion"`
}

type claim struct {
	PublicKey noise.PublicKey `json:"publicKey"`
	// Keep the original encoding of claims made before there was ML-KEM.
	PostQuantum bool `json:"postQuantum,omitempty"`
}

// Membership is the proof that a node belongs to the mesh.
type Membership struct {
	Invite signed.Document `json:"invite"`
	Claim  signed.Document `json:"claim"`
}

func (m Membership) equal(other Membership) bool {
	return m.Invite.Equal(other.Invite) && m.Claim.Equal(other.Claim)
}

// Member is a node whose membership has been checked.
type Member struct {
	ID          ID
	Name        string
	Address     netip.Prefix
	Tags        []string
	PublicKey   noise.PublicKey
	PostQuantum bool // The node signed up for ML-KEM when it joined.
	// PolicyVersion is taken from the invite.
	PolicyVersion uint64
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
	return signed.Sign(inviteKey, claimPurpose, claim{PublicKey: node, PostQuantum: true})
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
	// The server sends every claim to all members, again and again. This keeps a hostile node
	// from filling it up with white space.
	if usual, err := json.Marshal(c); err != nil || !bytes.Equal(m.Claim.Payload, usual) {
		return Member{}, fmt.Errorf("claim of %s: isn't written in the usual way", invite.Name)
	}
	return Member{
		ID:            invite.ID,
		Name:          invite.Name,
		Address:       invite.Address,
		Tags:          invite.Tags,
		PublicKey:     c.PublicKey,
		PostQuantum:   c.PostQuantum,
		PolicyVersion: invite.PolicyVersion,
	}, nil
}

// Roster is what a node knows about the members of its mesh. Whoever has been accepted
// stays until the administrator revokes them. A server can therefore neither replace nor
// remove a member.
type Roster struct {
	admin   signed.PublicKey
	entries []entry
	revoked []ID
}

type entry struct {
	member Member
	proof  Membership
}

// NewRoster returns an empty roster for the mesh of an administrator.
func NewRoster(admin signed.PublicKey) *Roster { return &Roster{admin: admin} }

// Add checks a membership and accepts it, unless it contradicts one that has been accepted
// before. An invite is good for one node, so if two claim the same one, the first wins.
// Adding a member again changes nothing.
func (r *Roster) Add(proof Membership) (Member, error) {
	// The server sends everybody with every update, and checking signatures takes time.
	for _, e := range r.entries {
		if e.proof.equal(proof) {
			return e.member, nil
		}
	}
	member, err := proof.Verify(r.admin)
	if err != nil {
		return Member{}, err
	}
	if slices.Contains(r.revoked, member.ID) {
		return Member{}, fmt.Errorf("%s: has been removed by the administrator", member.Name)
	}
	for _, e := range r.entries {
		known := e.member
		switch {
		case known.ID == member.ID && known.PublicKey == member.PublicKey:
			if known.PostQuantum != member.PostQuantum {
				return Member{}, fmt.Errorf("%s: post-quantum support differs from the original claim", member.Name)
			}
			return known, nil
		case known.ID == member.ID:
			return Member{}, fmt.Errorf("%s: its invite has already been used by another node", member.Name)
		case known.PublicKey == member.PublicKey:
			return Member{}, fmt.Errorf("%s: has the same key as %s", member.Name, known.Name)
		case known.Name == member.Name:
			return Member{}, fmt.Errorf("%s: another member already has this name", member.Name)
		case known.Address.Addr() == member.Address.Addr():
			return Member{}, fmt.Errorf("%s: has the same address as %s", member.Name, known.Name)
		}
	}
	r.entries = append(r.entries, entry{member, proof})
	return member, nil
}

// Revoke removes members, which frees their names and addresses. They are never accepted
// again, even if a later list lacks them.
func (r *Roster) Revoke(ids []ID) {
	for _, id := range ids {
		if !slices.Contains(r.revoked, id) {
			r.revoked = append(r.revoked, id)
		}
	}
	r.entries = slices.DeleteFunc(r.entries, func(e entry) bool { return slices.Contains(r.revoked, e.member.ID) })
}

// Revoked returns everyone who has been removed.
func (r *Roster) Revoked() []ID { return slices.Clone(r.revoked) }

// Members returns everyone who has been accepted, in the order in which they were added.
func (r *Roster) Members() []Member {
	members := make([]Member, len(r.entries))
	for i, e := range r.entries {
		members[i] = e.member
	}
	return members
}

// Proofs returns the memberships of all members, in the same order. Adding them to a new
// roster restores this one.
func (r *Roster) Proofs() []Membership {
	proofs := make([]Membership, len(r.entries))
	for i, e := range r.entries {
		proofs[i] = e.proof
	}
	return proofs
}
