package node

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/Parthi-bun/mesh-vpn/internal/control"
	"github.com/Parthi-bun/mesh-vpn/internal/jsonfile"
	"github.com/Parthi-bun/mesh-vpn/internal/membership"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/signed"
)

// Files in a node's state directory.
const (
	identityFile = "identity.json"
	networkFile  = "network.json"
	lockFile     = "lock"
	socketFile   = "meshd.sock"
)

// identity is what makes this node a member. It contains secrets.
type identity struct {
	Server     control.Server   `json:"server"`
	Admin      signed.PublicKey `json:"admin"`
	ID         membership.ID    `json:"id"`
	PrivateKey []byte           `json:"privateKey"`
	Token      []byte           `json:"token"`
	// Membership lacks the invite until the server has confirmed that the node has joined.
	Membership membership.Membership `json:"membership"`
}

func (i identity) joined() bool { return len(i.Membership.Invite.Payload) > 0 }

// memory is what a node remembers of the mesh, so that it can start while the server is
// away.
type memory struct {
	ListenPort uint16          `json:"listenPort"`
	Network    control.Network `json:"network"`
	// Addresses are where the others were the last time.
	Addresses map[noise.PublicKey]netip.AddrPort `json:"addresses,omitempty"`
	// Revoked are all members that have ever been revoked, even if the policy lacks them.
	Revoked []membership.ID `json:"revoked,omitempty"`
}

var (
	// ErrNotJoined means that a node isn't a member of any mesh yet.
	ErrNotJoined = errors.New("this node hasn't joined a mesh")
	// ErrAlreadyJoined means that a join key isn't needed any more.
	ErrAlreadyJoined = errors.New("this node is already a member of a mesh")
)

// Join makes this node a member of a mesh. If it fails on the way, it can be repeated with
// the same key.
func Join(ctx context.Context, dir string, key control.JoinKey) error {
	unlock, err := lock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	i, err := prepareIdentity(dir, key)
	if err != nil {
		return err
	}
	i.Membership, err = control.NewClient(i.Server).Join(ctx, i.ID, i.Membership.Claim, control.Token(i.Token))
	if err != nil {
		return err
	}
	if _, err := i.Membership.Verify(i.Admin); err != nil {
		return fmt.Errorf("the server's answer can't be trusted: %w", err)
	}
	return jsonfile.Write(filepath.Join(dir, identityFile), i)
}

// prepareIdentity returns an identity for a join key. It is stored before anybody hears of
// it. If the server's answer gets lost, the next attempt continues with the same one.
func prepareIdentity(dir string, key control.JoinKey) (identity, error) {
	var i identity
	path := filepath.Join(dir, identityFile)
	err := jsonfile.Read(path, &i)
	switch {
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return identity{}, err
	case i.joined():
		return identity{}, ErrAlreadyJoined
	case err == nil && i.ID == key.Invite.Public():
		// The invite is the same, but there may have been a typo in the rest.
		i.Server, i.Admin = key.Server, key.Admin
		return i, nil
	}
	private := noise.GeneratePrivateKey()
	own, err := noise.NewIdentity(private)
	if err != nil {
		return identity{}, err
	}
	claim, err := membership.SignClaim(key.Invite, own.PublicKey())
	if err != nil {
		return identity{}, err
	}
	token := control.NewToken()
	i = identity{
		Server:     key.Server,
		Admin:      key.Admin,
		ID:         key.Invite.Public(),
		PrivateKey: private[:],
		Token:      token[:],
		Membership: membership.Membership{Claim: claim},
	}
	return i, jsonfile.Write(path, i)
}

// Joined reports whether this node is a member of a mesh.
func Joined(dir string) (bool, error) {
	_, err := readIdentity(dir)
	if errors.Is(err, ErrNotJoined) {
		return false, nil
	}
	return err == nil, err
}

func readIdentity(dir string) (identity, error) {
	var i identity
	err := jsonfile.Read(filepath.Join(dir, identityFile), &i)
	if errors.Is(err, os.ErrNotExist) || err == nil && !i.joined() {
		return identity{}, ErrNotJoined
	}
	if err == nil && (len(i.PrivateKey) != noise.KeySize || len(i.Token) != len(control.Token{})) {
		err = fmt.Errorf("%s is damaged", identityFile)
	}
	return i, err
}

// ForgetPaths makes a stopped node forget its port and where the others were. For them and for all
// NATs on the way, it will be like a node that has never sent anything before.
func ForgetPaths(dir string) error {
	unlock, err := lock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	path := filepath.Join(dir, networkFile)
	var last memory
	if err := jsonfile.Read(path, &last); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	last.ListenPort, last.Addresses = 0, nil
	return jsonfile.Write(path, last)
}

// lock makes sure that only one process uses a state directory, which is created if needed.
func lock(dir string) (unlock func(), err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return jsonfile.Lock(filepath.Join(dir, lockFile))
}
