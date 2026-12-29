package firewall

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"

	"meshvpn/internal/command"
)

// pfctl controls pf, the firewall in the kernel of macOS.
const pfctl = "/sbin/pfctl"

// systemAnchor is the place in the original /etc/pf.conf where macOS and other programs add
// rules while the system is running. Each uses a name of its own below com.apple.
const systemAnchor = `anchor "com.apple/*"`

// rules drop packets for the node's address, and those that pretend to come from a member.
// Programs on this computer may use the address among themselves, which happens on lo0.
const rules = `
pass in quick on lo0 inet from %[3]v to any no state
block drop in quick on ! %[1]s inet from any to %[2]v
block drop in quick on ! %[1]s inet from %[3]v to any
`

// cleanUp removes the rules once its input ends, and with it the need for them. That also
// happens when this process crashes or is killed.
const cleanUp = `
cat >/dev/null
/sbin/pfctl -q -a "$1" -F rules
/sbin/pfctl -q -X "$2"
`

var tokenPattern = regexp.MustCompile(`Token : (\d+)`)

// cleanUpTimeout is how long removing the rules may take.
const cleanUpTimeout = 10 * time.Second

// Protection is in force until Remove is called or the process ends.
type Protection struct {
	alive   io.Closer // The input of the process that cleans up.
	cleaned chan error
}

// Protect makes sure that packets for the address, or from the network around it, only arrive
// through one interface, which must exist already.
func Protect(interfaceName string, address netip.Prefix, _ *slog.Logger) (*Protection, error) {
	p, err := protect(interfaceName, address)
	if err != nil {
		return nil, fmt.Errorf("protecting %v from other networks: %w", address.Addr(), err)
	}
	return p, nil
}

func protect(interfaceName string, address netip.Prefix) (*Protection, error) {
	ctx := context.Background()
	mainRules, err := command.Run(ctx, "", pfctl, "-s", "rules")
	if err != nil {
		return nil, err
	}
	if !strings.Contains(mainRules, systemAnchor) {
		return nil, fmt.Errorf("the rules of pf lack the line %s from the original /etc/pf.conf", systemAnchor)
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
	anchor := "com.apple/meshvpn." + interfaceName
	p, err := startCleanUp(anchor, token[1])
	if err != nil {
		_, releaseErr := command.Run(ctx, "", pfctl, "-X", token[1])
		return nil, errors.Join(err, releaseErr)
	}
	script := fmt.Sprintf(rules, interfaceName, address.Addr(), address.Masked())
	if _, err := command.Run(ctx, script, pfctl, "-a", anchor, "-f", "-"); err != nil {
		return nil, errors.Join(err, p.Remove())
	}
	return p, nil
}

// startCleanUp starts the process that removes the rules after this one has ended.
func startCleanUp(anchor, token string) (*Protection, error) {
	shell := exec.Command("/bin/sh", "-c", cleanUp, "sh", anchor, token)
	shell.Stderr = os.Stderr
	// Ctrl-C in a terminal goes to all processes of a session, and must not stop this one.
	shell.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	input, err := shell.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := shell.Start(); err != nil {
		return nil, err
	}
	p := &Protection{alive: input, cleaned: make(chan error, 1)}
	go func() { p.cleaned <- shell.Wait() }()
	return p, nil
}

// Remove undoes Protect.
func (p *Protection) Remove() error {
	p.alive.Close()
	select {
	case err := <-p.cleaned:
		if err != nil {
			return fmt.Errorf("removing the rules of pf: %w", err)
		}
		return nil
	case <-time.After(cleanUpTimeout):
		return errors.New("removing the rules of pf takes too long")
	}
}
