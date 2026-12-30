package node

import (
	"errors"
	"net/netip"
	"slices"

	"github.com/Parthi-bun/mesh-vpn/internal/control"
	"github.com/Parthi-bun/mesh-vpn/internal/device"
	"github.com/Parthi-bun/mesh-vpn/internal/filter"
	"github.com/Parthi-bun/mesh-vpn/internal/membership"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/policy"
	"github.com/Parthi-bun/mesh-vpn/internal/signed"
)

// view is what this node believes about its mesh. Who the members are and what they may do
// is only taken from the administrator, whose signature is checked here. The server is only
// believed about who is online, which has no consequences.
type view struct {
	admin  signed.PublicKey
	self   membership.Member
	roster *membership.Roster
	online map[membership.ID]bool

	policy       policy.Policy
	signedPolicy *signed.Document // Nil until there is one. Until then, nothing is allowed.
}

// newView returns the view of a node that only knows itself.
func newView(admin signed.PublicKey, own membership.Membership) (*view, error) {
	v := &view{admin: admin, roster: membership.NewRoster(admin)}
	var err error
	// Being the first in the roster, this node can't be replaced by another.
	v.self, err = v.roster.Add(own)
	return v, err
}

// update takes in what the server says. It returns the reasons for ignoring parts of it,
// each of them once.
func (v *view) update(network control.Network) (ignored []string) {
	ignore := func(reason string) {
		if !slices.Contains(ignored, reason) {
			ignored = append(ignored, reason)
		}
	}
	if network.Policy != nil {
		if err := v.updatePolicy(*network.Policy); err != nil {
			ignore(err.Error())
		}
	}
	v.online = make(map[membership.ID]bool)
	for _, node := range network.Nodes {
		member, err := v.roster.Add(node.Membership)
		if err != nil {
			ignore(err.Error())
			continue
		}
		v.online[member.ID] = node.Online
	}
	return ignored
}

var errOldPolicy = errors.New("policy: older than one that is known to exist")

// updatePolicy replaces the policy if the new one is newer. Otherwise the server could undo
// a decision of the administrator with a policy from the past.
func (v *view) updatePolicy(document signed.Document) error {
	p, err := policy.Open(v.admin, document)
	if err != nil {
		return err
	}
	if p.Version < max(v.policy.Version, v.self.PolicyVersion) {
		return errOldPolicy
	}
	if v.signedPolicy != nil && p.Version == v.policy.Version {
		return nil
	}
	v.policy, v.signedPolicy = p, &document
	v.roster.Revoke(p.Revoked)
	return nil
}

// others returns all members except this node.
func (v *view) others() []membership.Member {
	var others []membership.Member
	for _, member := range v.roster.Members() {
		if member.ID != v.self.ID {
			others = append(others, member)
		}
	}
	return others
}

// addresses returns the address of every member, this node included, by name.
func (v *view) addresses() map[string]netip.Addr {
	addresses := make(map[string]netip.Addr)
	for _, member := range v.roster.Members() {
		addresses[member.Name] = member.Address.Addr()
	}
	return addresses
}

// keys returns the public keys of the others.
func (v *view) keys() []noise.PublicKey {
	var keys []noise.PublicKey
	for _, member := range v.others() {
		keys = append(keys, member.PublicKey)
	}
	return keys
}

// Membership fixes the mode for the life of the tunnel. A timeout or an absent
// server can't turn off protection that both nodes signed up for.
func (v *view) requiresPostQuantum(peer membership.Member) bool {
	return v.self.PostQuantum && peer.PostQuantum
}

// peers returns the configuration of the tunnel, given how it has to call each peer.
func (v *view) peers(endpoint func(noise.PublicKey) netip.AddrPort) []device.PeerConfig {
	var peers []device.PeerConfig
	for _, member := range v.others() {
		address := member.Address.Addr()
		peers = append(peers, device.PeerConfig{
			PublicKey:   member.PublicKey,
			PostQuantum: v.requiresPostQuantum(member),
			AllowedIPs:  []netip.Prefix{netip.PrefixFrom(address, address.BitLen())},
			Endpoint:    endpoint(member.PublicKey),
		})
	}
	return peers
}

// permissions returns what the others may do on this node.
func (v *view) permissions() map[noise.PublicKey]filter.Peer {
	permissions := make(map[noise.PublicKey]filter.Peer)
	for _, member := range v.others() {
		permissions[member.PublicKey] = filter.Peer{
			Address:     member.Address.Addr(),
			Permissions: v.policy.Permissions(member, v.self),
		}
	}
	return permissions
}

// memory returns what restore needs to bring the view back after a restart.
func (v *view) memory() memory {
	network := control.Network{Policy: v.signedPolicy}
	for _, proof := range v.roster.Proofs() {
		network.Nodes = append(network.Nodes, control.Node{Membership: proof})
	}
	return memory{Network: network, Revoked: v.roster.Revoked()}
}

func (v *view) restore(last memory) {
	v.roster.Revoke(last.Revoked)
	v.update(last.Network)
}
