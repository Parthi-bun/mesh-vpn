package names

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"

	"github.com/Parthi-bun/mesh-vpn/internal/command"
)

var errNamespace = errors.New("systemd-resolved doesn't belong to this network namespace")

// maxDomains is how many domains systemd-resolved accepts for one interface.
const maxDomains = 256

// resolved is a setting of systemd-resolved, which belongs to a network interface. The system
// forgets it together with the interface, so there is nothing to clean up.
type resolved struct{ interfaceName string }

func register(interfaceName string, server netip.AddrPort) (registration, error) {
	// In a namespace, the number of the interface would belong to another one of the whole system.
	// That one would get the settings, and could lose its own DNS server.
	if isMain, err := inMainNamespace(); err != nil || !isMain {
		return nil, errors.Join(errNamespace, err)
	}
	r := resolved{interfaceName}
	return r, errors.Join(
		r.set("default-route", "no"), // Other names have nothing to do with the mesh.
		r.set("dnsovertls", "no"),    // The questions don't leave this computer.
		r.set("domain", Domain),
		r.set("dns", server.String()),
	)
}

// setNames makes this server responsible for each member by its complete name, and not just for
// the domain. Any network can claim domains as well, through DHCP, and the longest one that fits
// decides who is asked. If two are equal, both are, and the answer from this computer comes first.
func (r resolved) setNames(names []string) error {
	domains := []string{Domain}
	for _, name := range names {
		domains = append(domains, "~"+name) // Not as an ending for short names.
	}
	if len(domains) > maxDomains {
		problem := fmt.Errorf("%w, and systemd-resolved can only look after %d", errTooMany, maxDomains-1)
		return errors.Join(problem, r.set("domain", domains[:maxDomains]...))
	}
	return r.set("domain", domains...)
}

func (r resolved) set(setting string, values ...string) error {
	_, err := command.Run(context.Background(), "", "resolvectl", append([]string{setting, r.interfaceName}, values...)...)
	return err
}

func (r resolved) Close() error { return nil }

// inMainNamespace reports whether this process has the same network as the first one, which
// started all services of the system.
func inMainNamespace() (bool, error) {
	own, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return false, err
	}
	main, err := os.Readlink("/proc/1/ns/net")
	if errors.Is(err, os.ErrPermission) {
		// Only root may look. If somebody else may create a tunnel, a service manager has started this
		// process, and has left it in its own namespace.
		return true, nil
	}
	return own == main, err
}
