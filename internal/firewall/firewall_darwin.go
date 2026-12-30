package firewall

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"regexp"

	"github.com/Parthi-bun/mesh-vpn/internal/command"
)

// pfctl controls pf, the firewall in the kernel of macOS.
const pfctl = "/sbin/pfctl"

// systemAnchor is the place in the original /etc/pf.conf where macOS and other programs add
// rules while the system is running. Each uses a name of its own below com.apple. There are more
// such lines for other kinds of rules, such as scrub-anchor.
var systemAnchor = regexp.MustCompile(`(?m)^anchor "com\.apple/\*"`)

// rules drop packets for the node's address that don't come from the tunnel, and those that pretend
// to come from a member. Packets for members can only leave through the tunnel, even if another
// network has a route for them that looks better. Programs on this computer may use the addresses
// among themselves, which happens on lo0.
//
// The first rule has nothing to do with the mesh. Once pf is on, it drops all packets with options
// that no rule allows. Among them are the reports by which a computer subscribes to multicast.
const rules = `
pass inet proto igmp all no state allow-opts
pass in quick on lo0 inet from %[3]v to any no state
block drop in quick on ! %[1]s inet from any to %[2]v
block drop in quick on ! %[1]s inet from %[3]v to any
pass out quick on lo0 inet from any to %[3]v no state
block drop out quick on ! %[1]s inet from any to %[3]v
`

// remove is a script that removes the rules, and turns pf off if nobody else needs it.
const remove = `
/sbin/pfctl -q -a "$1" -F rules
/sbin/pfctl -q -X "$2"
`

var tokenPattern = regexp.MustCompile(`Token : (\d+)`)

// Protection is in force until Remove is called or the process ends.
type Protection struct{ cleaner *cleaner }

func protect(interfaceName string, address netip.Prefix, _ *slog.Logger) (*Protection, error) {
	name := "meshvpn." + address.Addr().String()
	lock, err := acquire(filepath.Join(lockDir, name+".lock"))
	if err != nil {
		return nil, err
	}
	defer lock.Close() // From then on, only the cleaner holds it.

	ctx, anchor := context.Background(), "com.apple/"+name
	mainRules, err := command.Run(ctx, "", pfctl, "-s", "rules")
	if err != nil {
		return nil, err
	}
	if !systemAnchor.MatchString(mainRules) {
		return nil, errors.New(`the rules of pf lack the line anchor "com.apple/*" from the original /etc/pf.conf`)
	}

	// pf stays on until everyone who has asked for it returns their token.
	out, err := command.Run(ctx, "", pfctl, "-E")
	if err != nil {
		return nil, err
	}
	token := tokenPattern.FindStringSubmatch(out)
	if token == nil {
		return nil, fmt.Errorf("pfctl hasn't returned a token: %s", out)
	}
	cleaner, err := startCleaner(lock, remove, anchor, token[1])
	if err != nil {
		_, releaseErr := command.Run(ctx, "", pfctl, "-X", token[1])
		return nil, errors.Join(err, releaseErr)
	}
	script := fmt.Sprintf(rules, interfaceName, address.Addr(), address.Masked())
	if _, err := command.Run(ctx, script, pfctl, "-a", anchor, "-f", "-"); err != nil {
		return nil, errors.Join(err, cleaner.clean())
	}
	return &Protection{cleaner}, nil
}

// Remove undoes Protect.
func (p *Protection) Remove() error { return p.cleaner.clean() }
