// Package admin is the administrator's side of a mesh. It keeps the key that decides who
// may join and what members may do, together with a record of these decisions.
//
// The record means that nothing has to be asked of the server, which could answer with a
// lie. The server is only told about new decisions.
package admin

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"meshvpn/internal/control"
	"meshvpn/internal/jsonfile"
	"meshvpn/internal/membership"
	"meshvpn/internal/policy"
	"meshvpn/internal/signed"
)

// Admin is an administrator. All changes are stored in a file at once. Until Close is
// called, no other process can open that file, so decisions can't overwrite each other.
type Admin struct {
	path   string
	state  state
	unlock func()
}

type state struct {
	Key []byte `json:"key"`
	// Network contains the addresses of all members.
	Network netip.Prefix    `json:"network"`
	Server  *control.Server `json:"server,omitempty"`
	// Invites are all that have been issued and not revoked, used or not.
	Invites []membership.Invite `json:"invites"`
	Policy  policy.Policy       `json:"policy"`
	// Unconfirmed means that the server may not have the policy yet.
	Unconfirmed bool `json:"unconfirmed,omitempty"`
}

// Create makes a new administrator, and stores it in a file that must not exist yet.
func Create(path string, network netip.Prefix) (*Admin, error) {
	if !network.Addr().Is4() || network.Bits() > 30 {
		return nil, fmt.Errorf("%v isn't an IPv4 network with room for members", network)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.Join(fmt.Errorf("%s already exists", path), err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	unlock, err := lock(path)
	if err != nil {
		return nil, err
	}
	key := signed.GenerateKey()
	a := &Admin{path: path, state: state{Key: key[:], Network: network.Masked()}, unlock: unlock}
	if err := a.save(); err != nil {
		a.Close()
		return nil, err
	}
	return a, nil
}

// Open reads an administrator from a file.
func Open(path string) (*Admin, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	unlock, err := lock(path)
	if err != nil {
		return nil, err
	}
	a := &Admin{path: path, unlock: unlock}
	err = jsonfile.Read(path, &a.state)
	if err == nil && len(a.state.Key) != signed.KeySize {
		err = fmt.Errorf("%s is damaged", path)
	}
	if err != nil {
		a.Close()
		return nil, err
	}
	return a, nil
}

func lock(path string) (unlock func(), err error) { return jsonfile.Lock(path + ".lock") }

// Close lets others open the file.
func (a *Admin) Close() { a.unlock() }

func (a *Admin) save() error { return jsonfile.Write(a.path, a.state) }

func (a *Admin) key() signed.PrivateKey { return signed.PrivateKey(a.state.Key) }

// PublicKey is what everyone else needs to recognise the administrator's decisions.
func (a *Admin) PublicKey() signed.PublicKey { return a.key().Public() }

var errNoServer = errors.New(`no server is known yet: use "meshctl admin connect"`)

func (a *Admin) client() (*control.Client, error) {
	if a.state.Server == nil {
		return nil, errNoServer
	}
	return control.NewClient(*a.state.Server), nil
}

// Connect sets the server. To check that it works for this administrator, Connect sends it
// the policy.
func (a *Admin) Connect(ctx context.Context, server control.Server) error {
	document, err := a.record(a.state.Policy)
	if err != nil {
		return err
	}
	if err := a.send(ctx, control.NewClient(server), document); err != nil {
		return err
	}
	a.state.Server = &server
	return a.save()
}

// Invite allows one node to join within a certain time. The node gets the lowest address
// that is free. The invite is on record before the server hears of it, so that it can be
// revoked whatever happens.
func (a *Admin) Invite(ctx context.Context, name string, tags []string, valid time.Duration) (control.JoinKey, error) {
	client, err := a.client()
	if err != nil {
		return control.JoinKey{}, err
	}
	if len(a.state.Invites) == control.MaxNodes {
		return control.JoinKey{}, fmt.Errorf("a mesh can't have more than %d members", control.MaxNodes)
	}
	if a.find(name) >= 0 {
		return control.JoinKey{}, fmt.Errorf("%s has already been invited: to replace it, revoke it first", name)
	}
	address, err := a.freeAddress()
	if err != nil {
		return control.JoinKey{}, err
	}
	// The new node will insist on a policy that is at least as new as this one.
	if a.state.Unconfirmed {
		if err := a.publish(ctx, a.state.Policy); err != nil {
			return control.JoinKey{}, err
		}
	}
	document, key, err := membership.SignInvite(a.key(), membership.Invite{
		Name:    name,
		Address: address,
		Tags:    tags,
		Expires: time.Now().Add(valid).Truncate(time.Second),

		PolicyVersion: a.state.Policy.Version,
	})
	if err != nil {
		return control.JoinKey{}, err
	}
	invite, err := membership.OpenInvite(a.PublicKey(), document)
	if err != nil {
		return control.JoinKey{}, err
	}
	a.state.Invites = append(a.state.Invites, invite)
	if err := a.save(); err != nil {
		return control.JoinKey{}, err
	}
	if err := client.AddInvite(ctx, document); err != nil {
		return control.JoinKey{}, fmt.Errorf("%w (before trying again, revoke %s)", err, name)
	}
	return control.JoinKey{Server: *a.state.Server, Admin: a.PublicKey(), Invite: key}, nil
}

// find returns the position of an invite, or -1.
func (a *Admin) find(name string) int {
	return slices.IndexFunc(a.state.Invites, func(invite membership.Invite) bool { return invite.Name == name })
}

func (a *Admin) freeAddress() (netip.Prefix, error) {
	network := a.state.Network
	taken := make(map[netip.Addr]bool)
	for _, invite := range a.state.Invites {
		taken[invite.Address.Addr()] = true
	}
	// The first address stands for the network and the last one for everyone in it.
	for address := network.Addr().Next(); network.Contains(address.Next()); address = address.Next() {
		if !taken[address] {
			return netip.PrefixFrom(address, network.Bits()), nil
		}
	}
	return netip.Prefix{}, fmt.Errorf("all addresses in %v are taken", network)
}

// SetRules replaces the rules of the policy.
func (a *Admin) SetRules(ctx context.Context, rules []policy.Rule) error {
	p := a.state.Policy
	p.Rules = rules
	return a.publish(ctx, p)
}

// Revoke removes a member, or withdraws an invite that hasn't been used. This can't be
// undone, but the name and address become free for a new invite. Instead of a name, it also
// takes an ID, in case the record comes from an old copy that lacks the member.
func (a *Admin) Revoke(ctx context.Context, who string) error {
	var id membership.ID
	if i := a.find(who); i >= 0 {
		id = a.state.Invites[i].ID
	} else if err := id.UnmarshalText([]byte(who)); err != nil {
		return fmt.Errorf("there is no member or invite with the name %q", who)
	}
	p := a.state.Policy
	// It is already there if an earlier attempt has failed.
	if !slices.Contains(p.Revoked, id) {
		p.Revoked = append(slices.Clone(p.Revoked), id)
	}
	if err := a.publish(ctx, p); err != nil {
		return err
	}
	a.state.Invites = slices.DeleteFunc(a.state.Invites, func(invite membership.Invite) bool { return invite.ID == id })
	return a.save()
}

// publish puts a policy in force.
func (a *Admin) publish(ctx context.Context, p policy.Policy) error {
	document, err := a.record(p)
	if err != nil {
		return err
	}
	client, err := a.client()
	if err == nil {
		err = a.send(ctx, client, document)
	}
	if err != nil {
		return fmt.Errorf("%w (the decision is on record, and will be a part of the next one)", err)
	}
	return nil
}

// record signs a policy with a new version. An attempt to send it that seems to fail may
// still have reached the server, and nodes may already obey it. So it is on record first,
// and the next policy won't undo it by accident.
func (a *Admin) record(p policy.Policy) (signed.Document, error) {
	p.Version = max(a.state.Policy.Version+1, uint64(time.Now().Unix()))
	document, err := policy.Sign(a.key(), p)
	if err != nil {
		return signed.Document{}, err
	}
	a.state.Policy, a.state.Unconfirmed = p, true
	return document, a.save()
}

func (a *Admin) send(ctx context.Context, client *control.Client, policy signed.Document) error {
	if err := client.SetPolicy(ctx, policy); err != nil {
		return err
	}
	a.state.Unconfirmed = false
	return a.save()
}
