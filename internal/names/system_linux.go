package names

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"

	"meshvpn/internal/command"
)

var errNamespace = errors.New("systemd-resolved doesn't belong to this network namespace")

// register uses systemd-resolved. It forgets these settings together with the interface, so there
// is nothing to clean up.
func register(interfaceName string, server netip.AddrPort) (io.Closer, error) {
	// In a namespace, the number of the interface would belong to another one of the whole system.
	// That one would get the settings, and could lose its own DNS server.
	if isMain, err := inMainNamespace(); err != nil || !isMain {
		return nil, errors.Join(errNamespace, err)
	}
	for _, setting := range [][]string{
		{"default-route", interfaceName, "no"}, // Other names have nothing to do with the mesh.
		{"domain", interfaceName, Domain},
		{"dns", interfaceName, server.String()},
	} {
		if _, err := command.Run(context.Background(), "", "resolvectl", setting...); err != nil {
			return nil, err
		}
	}
	return io.NopCloser(nil), nil
}

// inMainNamespace reports whether this process has the same network as the first one, which
// started all services of the system.
func inMainNamespace() (bool, error) {
	own, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return false, err
	}
	main, err := os.Readlink("/proc/1/ns/net")
	return own == main, err
}
