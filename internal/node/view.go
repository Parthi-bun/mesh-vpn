package node

import (
	"errors"
	"net/netip"
	"slices"

	"meshvpn/internal/control"
	"meshvpn/internal/device"
	"meshvpn/internal/filter"
	"meshvpn/internal/membership"
	"meshvpn/internal/noise"
	"meshvpn/internal/policy"
	"meshvpn/internal/signed"
)

// view is what this node believes about its mesh. Who the members are and what they may do
// is only taken from the administrator, whose signature is checked here. The server is only
// believed about where members are, and whether they are online.
type view struct {
	admin  signed.PublicKey
	self   membership.Member
	roster *membership.Roster
	seen   map[membership.ID]presence

	policy       policy.Policy
	signedPolicy *signed.Document // Nil until there is one. Until then, nothing is allowed.
}

type presence struct {
	endpoint netip.AddrPort
	online   bool
}

// newView returns the view of a node that only knows itself.
func newView(admin signed.PublicKey, own membership.Membership) (*view, error) {
	v := &view{admin: admin, roster: membership.NewRoster(admin), seen: make(map[membership.ID]presence)}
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
	for id, last := range v.seen {
		v.seen[id] = presence{endpoint: last.endpoint}
	}
	for _, node := range network.Nodes {
		member, err := v.roster.Add(node.Membership)
		if err != nil {
			ignore(err.Error())
			continue
		}
		endpoint := node.Endpoint
		if !endpoint.IsValid() {
			// The server has restarted, and that member isn't back yet.
			endpoint = v.seen[member.ID].endpoint
		}
		v.seen[member.ID] = presence{endpoint, node.Online}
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
	for _, id := range p.Revoked {
		delete(v.seen, id)
	}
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

// peers returns the configuration of the tunnel.
func (v *view) peers() []device.PeerConfig {
	var peers []device.PeerConfig
	for _, member := range v.others() {
		address := member.Address.Addr()
		peers = append(peers, device.PeerConfig{
			PublicKey:  member.PublicKey,
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(address, address.BitLen())},
			Endpoint:   v.seen[member.ID].endpoint,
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
	proofs := v.roster.Proofs()
	for i, member := range v.roster.Members() {
		network.Nodes = append(network.Nodes, control.Node{
			Membership: proofs[i],
			Endpoint:   v.seen[member.ID].endpoint,
		})
	}
	return memory{Network: network, Revoked: v.roster.Revoked()}
}

func (v *view) restore(last memory) {
	v.roster.Revoke(last.Revoked)
	v.update(last.Network)
}
