package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// machine is one of the two computers that a VPN connects.
type machine struct {
	role    string   // Either "client", which sends the data, or "server".
	enter   []string // The command that has a shell on the machine run whatever comes next.
	host    string   // The login for SSH, or empty for a namespace on this computer.
	address string   // Where the other machine reaches it without a VPN.
	files   string   // A directory on the machine that is deleted at the end.
	undo    []func() error
}

// newMachines returns a client and a server that can reach each other, even if there is an error.
// Without hosts, they are namespaces.
func newMachines(ctx context.Context, hosts []string) ([]*machine, error) {
	client, server := &machine{role: "client"}, &machine{role: "server"}
	machines := []*machine{client, server}
	if len(hosts) == 0 {
		if err := joinNamespaces(ctx, client, server); err != nil {
			return machines, err
		}
	}
	for i, host := range hosts {
		m := machines[i]
		_, m.address, _ = strings.Cut(host, "@")
		m.host, m.enter = host, []string{"ssh", "-o", "BatchMode=yes", host}
	}
	for _, m := range machines {
		files, err := m.run(ctx, `mktemp -d`)
		if err != nil {
			return machines, err
		}
		m.files = strings.TrimSpace(files)
		m.atEnd(`rm -r "$1"`, m.files)
		// It waits for clients from all VPNs, and ends together with the shell that starts it.
		m.stopAtEnd("iperf3.pid")
		if _, err := m.run(ctx, `iperf3 --server --daemon --pidfile "$1"`, m.files+"/iperf3.pid"); err != nil {
			return machines, err
		}
	}
	return machines, nil
}

// joinNamespaces connects two new namespaces with a virtual cable. Like a real one, it only carries
// packets of the usual size, so the kernel has to divide larger ones before.
func joinNamespaces(ctx context.Context, client, server *machine) error {
	outside := &machine{enter: []string{"sh", "-c"}}
	for i, m := range []*machine{client, server} {
		name := "bench-" + rand.Text()[:8]
		m.undo = append(m.undo, func() error {
			_, err := outside.run(context.Background(), `if [ -e "/run/netns/$1" ]; then ip netns delete "$1"; fi`, name)
			return err
		})
		if _, err := outside.run(ctx, `ip netns add "$1"`, name); err != nil {
			return err
		}
		m.enter = []string{"ip", "netns", "exec", name, "sh", "-c"}
		m.address = fmt.Sprintf("192.0.2.%d", i+1)
	}
	if _, err := outside.run(ctx, `ip link add wan netns "$1" type veth peer name wan netns "$2"`,
		client.enter[3], server.enter[3]); err != nil {
		return err
	}
	for _, m := range []*machine{client, server} {
		if _, err := m.run(ctx, `
			ethtool --offload wan tso off gso off gro on
			ip address add "$1/24" dev wan
			ip link set lo up
			ip link set wan up`, m.address); err != nil {
			return err
		}
	}
	return nil
}

// run has a shell on the machine execute a script, in which the arguments are $1, $2 and so on. It
// stops at the first error, and returns what the script has printed.
func (m *machine) run(ctx context.Context, script string, args ...string) (string, error) {
	return m.feed(ctx, "", script, args...)
}

// feed is like run, with an input for the script.
func (m *machine) feed(ctx context.Context, input, script string, args ...string) (string, error) {
	line := "sh -e -c " + quote(script) + " sh"
	for _, arg := range args {
		line += " " + quote(arg)
	}
	cmd := exec.CommandContext(ctx, m.enter[0], append(slices.Clone(m.enter[1:]), line)...)
	cmd.Stdin = strings.NewReader(input)
	var output, problems bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &problems
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s: %w\n%s%s", strings.TrimSpace(script), err, problems.String(), output.String())
	}
	return output.String(), nil
}

// quote makes a shell see a text as one word.
func quote(text string) string { return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'" }

// install makes programs from a directory on this computer available on the machine, and returns the
// directory where they are.
func (m *machine) install(ctx context.Context, directory string, names ...string) (string, error) {
	if m.host == "" {
		return directory, nil
	}
	installed := path.Join(m.files, "programs-"+rand.Text()[:8])
	if _, err := m.run(ctx, `mkdir "$1"`, installed); err != nil {
		return "", err
	}
	for _, name := range names {
		program, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil {
			return "", err
		}
		if _, err := m.feed(ctx, string(program), `cat >"$1"; chmod +x "$1"`, path.Join(installed, name)); err != nil {
			return "", err
		}
	}
	return installed, nil
}

// atEnd has the machine run a script when it isn't needed any more. The last one comes first. This has to
// be called before whatever the script undoes, because that may fail, or be interrupted, halfway.
func (m *machine) atEnd(script string, args ...string) {
	m.undo = append(m.undo, func() error {
		_, err := m.run(context.Background(), script, args...)
		return err
	})
}

// stopAtEnd does the same with a program that writes its process ID into a file.
func (m *machine) stopAtEnd(file string) {
	m.atEnd(`if [ -e "$1" ]; then kill "$(tr -d '\0' <"$1")"; fi`, m.files+"/"+file)
}

func (m *machine) cleanUp() error {
	var problems []error
	for _, undo := range slices.Backward(m.undo) {
		problems = append(problems, undo())
	}
	return errors.Join(problems...)
}
