package names

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"
)

// settings are commands for scutil. The last one prints the name of the setting if it exists now.
//
// The setting is a temporary one: macOS forgets it when the scutil that made it ends. That one
// waits for more commands until this process closes the connection, or ends for any reason.
const settings = `d.init
d.add ServerAddresses * %[1]s
d.add ServerPort # %[2]d
d.add SupplementalMatchDomains * %[3]s
add %[4]s temporary
list %[4]s
`

// scutil is a running scutil command.
type scutil struct {
	command *exec.Cmd
	input   io.Closer
}

// register adds a setting that is meant for VPNs, and only applies to names in the domain.
func register(interfaceName string, server netip.AddrPort) (registration, error) {
	command := exec.Command("/usr/sbin/scutil")
	// Ctrl-C in a terminal goes to all processes of a session. This one ends by itself.
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	input, err := command.StdinPipe()
	if err != nil {
		return nil, err
	}
	output, err := command.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := command.Start(); err != nil {
		return nil, err
	}
	key := "State:/Network/Service/meshvpn-" + interfaceName + "/DNS"
	_, err = fmt.Fprintf(input, settings, server.Addr(), server.Port(), Domain, key)
	s := &scutil{command, input}
	if answer, _ := bufio.NewReader(output).ReadString('\n'); err != nil || !strings.Contains(answer, key) {
		return nil, errors.Join(fmt.Errorf("scutil: %q", strings.TrimSpace(answer)), err, s.Close())
	}
	return s, nil
}

// setNames does nothing. On macOS, a network can't claim any domains.
func (s *scutil) setNames([]string) error { return nil }

func (s *scutil) Close() error { return errors.Join(s.input.Close(), s.command.Wait()) }
