package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/control"
	"github.com/Parthi-bun/mesh-vpn/internal/node"
	"github.com/Parthi-bun/mesh-vpn/internal/tun"
)

const (
	// startTimeout is how long the daemon may take to start or stop.
	startTimeout = 10 * time.Second
	// serverTimeout is how long "up" waits for news from the server. The VPN works without.
	serverTimeout = 5 * time.Second
	pollInterval  = 50 * time.Millisecond
)

func stateFlag(flags *flag.FlagSet) *string {
	dir := "/var/lib/meshvpn"
	if runtime.GOOS == "darwin" {
		dir = "/var/db/meshvpn"
	}
	return flags.String("state", dir, "`directory` with the state of this node")
}

func interfaceFlag(flags *flag.FlagSet) *string {
	return flags.String("interface", tun.DefaultName, "`name` of the network interface to create")
}

func up(ctx context.Context, args []string) error {
	flags := newFlags("up", "")
	state := stateFlag(flags)
	name := interfaceFlag(flags)
	metricsAddress := flags.String("metrics", "", "`address:port` where Prometheus can read metrics, without a password")
	if err := parse(flags, args, 0, 0); err != nil {
		return err
	}
	dir, err := filepath.Abs(*state)
	if err != nil {
		return err
	}
	if s, err := node.GetStatus(ctx, dir); err == nil {
		if s.Standalone {
			return errors.New("this directory is in use by a standalone tunnel")
		}
		if *name != tun.DefaultName || *metricsAddress != "" {
			return errors.New(`the VPN is already up, and options only count when it starts: use "meshctl down" first`)
		}
		printPlain("%s is already up at %v\n", s.Name, s.Address)
		return nil
	}
	joined, err := node.Joined(dir)
	if err != nil {
		return err
	}
	if !joined {
		if err := join(ctx, dir); err != nil {
			return fmt.Errorf("can't join: %w", err)
		}
	}
	if err := startDaemon(ctx, dir, "-interface", *name, "-metrics", *metricsAddress); err != nil {
		return err
	}
	s, err := waitForServer(ctx, dir)
	if err != nil {
		return err
	}
	printPlain("%s is up at %v\n", s.Name, s.Address)
	if !s.Connected {
		printPlain("There is no connection to the server yet, so changes to the mesh are unknown: %s\n", s.Problem)
	}
	return nil
}

// join asks for a join key and uses it. The key isn't an argument of the command, because
// everybody on the computer can see those.
func join(ctx context.Context, dir string) error {
	fmt.Fprint(os.Stderr, "Join key: ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	key, err := control.ParseJoinKey(strings.TrimSpace(line))
	if err != nil {
		return err
	}
	return node.Join(ctx, dir, key)
}

// startDaemon starts meshd in the background, and returns once it runs.
func startDaemon(ctx context.Context, dir string, options ...string) error {
	path, err := findDaemon()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// The directory may belong to a service with fewer rights than root. It must not be able to have root
	// empty some other file by putting a link here.
	logPath := filepath.Join(dir, "meshd.log")
	log, err := os.OpenFile(logPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer log.Close()
	daemon := exec.Command(path, append([]string{"-state", dir}, options...)...)
	daemon.Dir = "/"
	daemon.Stdout, daemon.Stderr = log, log
	daemon.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // It outlives this terminal.
	if err := daemon.Start(); err != nil {
		return err
	}
	exited := make(chan struct{})
	go func() {
		daemon.Wait()
		close(exited)
	}()

	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	for {
		if _, err := node.GetStatus(ctx, dir); err == nil {
			return nil
		}
		select {
		case <-exited:
			return fmt.Errorf("the VPN didn't start: %s", lastLine(log))
		case <-ctx.Done():
			return fmt.Errorf("the VPN takes too long to start: see %s", logPath)
		case <-time.After(pollInterval):
		}
	}
}

// findDaemon prefers the meshd that was installed together with this program.
func findDaemon() (string, error) {
	if self, err := os.Executable(); err == nil {
		sibling := filepath.Join(filepath.Dir(self), "meshd")
		if _, err := os.Stat(sibling); err == nil {
			return sibling, nil
		}
	}
	return exec.LookPath("meshd")
}

// lastLine returns the last line of a log, or the end of that if it is very long. A service that somebody has
// taken over could make the log endless, or put another file in its place. So this one stays open.
func lastLine(log *os.File) string {
	info, err := log.Stat()
	if err != nil {
		return err.Error()
	}
	text := make([]byte, min(info.Size(), 4096))
	if _, err := log.ReadAt(text, info.Size()-int64(len(text))); err != nil {
		return err.Error()
	}
	lines := strings.Split(strings.TrimSpace(string(text)), "\n")
	return lines[len(lines)-1]
}

// waitForServer returns the status once it is clear whether the server can be reached.
func waitForServer(ctx context.Context, dir string) (node.Status, error) {
	for start := time.Now(); ; time.Sleep(pollInterval) {
		s, err := node.GetStatus(ctx, dir)
		if err != nil || s.Connected || s.Problem != "" || time.Since(start) > serverTimeout {
			return s, err
		}
	}
}

func down(ctx context.Context, args []string) error {
	flags := newFlags("down", "")
	state := stateFlag(flags)
	if err := parse(flags, args, 0, 0); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	return node.Stop(ctx, *state)
}

func status(ctx context.Context, args []string) error {
	flags := newFlags("status", "")
	state := stateFlag(flags)
	asJSON := flags.Bool("json", false, "print everything as JSON, for scripts")
	if err := parse(flags, args, 0, 0); err != nil {
		return err
	}
	s, err := node.GetStatus(ctx, *state)
	if err != nil {
		return err
	}
	var text strings.Builder
	if *asJSON {
		err = json.NewEncoder(&text).Encode(s)
	} else {
		err = printStatus(&text, s)
	}
	if err != nil {
		return err
	}
	printPlain("%s", text.String()) // JSON needs this as well, because it only escapes some of what isn't text.
	return nil
}

func printStatus(w io.Writer, s node.Status) error {
	if s.Standalone {
		table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintf(table, "Interface:\t%s\n\n", s.Name)
		fmt.Fprintln(table, "PUBLIC KEY\tENDPOINT\tPOST-QUANTUM\tLAST HANDSHAKE\tSENT\tRECEIVED")
		for _, p := range s.Peers {
			endpoint := "unknown"
			if p.Direct.IsValid() {
				endpoint = p.Direct.String()
			}
			fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\n", p.Name, endpoint,
				protection(p), lastHandshake(p), size(p.Sent), size(p.Received))
		}
		return table.Flush()
	}
	server := "connected"
	if !s.Connected {
		server = "not connected: " + s.Problem
	}
	relay := "connected"
	if !s.Relay {
		relay = "not connected"
	}
	policy := "none, so nothing is allowed"
	if s.PolicyVersion > 0 {
		policy = fmt.Sprintf("version %d", s.PolicyVersion)
	}
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(table, "This node:\t%s (%v)\n", s.Name, s.Address)
	fmt.Fprintf(table, "Server:\t%s (%s)\n", s.Server.Host, server)
	fmt.Fprintf(table, "Relay:\t%s\n", relay)
	fmt.Fprintf(table, "Policy:\t%s\n", policy)
	for _, reason := range s.Ignored {
		fmt.Fprintf(table, "Warning:\tthe server sent something that can't be trusted: %s\n", reason)
	}
	for _, o := range s.Overlaps {
		fmt.Fprintf(table, "Warning:\t%v on %s uses addresses of the mesh, so nobody there can be reached at them\n", o.Network, o.Interface)
	}
	if len(s.Peers) > 0 {
		fmt.Fprintf(table, "\nNAME\tADDRESS\tONLINE\tPATH\tPOST-QUANTUM\tLAST HANDSHAKE\tSENT\tRECEIVED\n")
	}
	for _, p := range s.Peers {
		online := "no"
		if p.Online {
			online = "yes"
		}
		fmt.Fprintf(table, "%s\t%v\t%s\t%s\t%s\t%s\t%s\t%s\n",
			p.Name, p.Address, online, describePath(p), protection(p), lastHandshake(p), size(p.Sent), size(p.Received))
	}
	return table.Flush()
}

func protection(p node.Peer) string {
	if p.PostQuantum {
		return "active"
	}
	if p.PostQuantumRequired {
		return "pending"
	}
	return "no"
}

func lastHandshake(p node.Peer) string {
	if p.LastHandshake.IsZero() {
		return "never"
	}
	return time.Since(p.LastHandshake).Round(time.Second).String() + " ago"
}

func describePath(p node.Peer) string {
	switch {
	case !p.InUse:
		return "idle"
	case !p.Direct.IsValid():
		return "relay"
	default:
		return fmt.Sprintf("direct to %v (%.1f ms)", p.Direct, float64(p.Latency)/float64(time.Millisecond))
	}
}

// size formats a number of bytes.
func size(n uint64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	value, unit := float64(n)/1024, 0
	for ; value >= 1024 && unit < 3; unit++ {
		value /= 1024
	}
	return fmt.Sprintf("%.1f %s", value, [...]string{"KiB", "MiB", "GiB", "TiB"}[unit])
}

// findPeer returns another node by name.
func findPeer(s node.Status, name string) (node.Peer, error) {
	i := slices.IndexFunc(s.Peers, func(p node.Peer) bool { return p.Name == name })
	if i < 0 {
		return node.Peer{}, fmt.Errorf("there is no node with the name %q", name)
	}
	if address := s.Peers[i].Address; !address.Is4() {
		// A mesh has no others. An IPv6 address can end with any text as its zone, and ping would print that.
		return node.Peer{}, fmt.Errorf("%q can't have the address %q", name, address)
	}
	return s.Peers[i], nil
}

// ping leaves the actual work to the system's ping, which takes the way that all other
// programs take as well.
func ping(ctx context.Context, args []string) error {
	flags := newFlags("ping", "NAME")
	state := stateFlag(flags)
	count := flags.Int("count", 4, "`number` of packets to send")
	if err := parse(flags, args, 1, 1); err != nil {
		return err
	}
	s, err := node.GetStatus(ctx, *state)
	if err != nil {
		return err
	}
	if s.Standalone {
		return errors.New("meshctl ping needs a mesh peer")
	}
	peer, err := findPeer(s, flags.Arg(0))
	if err != nil {
		return err
	}
	command := exec.CommandContext(ctx, "ping", "-c", fmt.Sprint(*count), peer.Address.String())
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if err := command.Run(); err != nil {
		if _, failed := errors.AsType[*exec.ExitError](err); failed {
			return fmt.Errorf("%s doesn't answer: it may be offline, or no rule allows icmp from %s", flags.Arg(0), s.Name)
		}
		return err
	}
	return nil
}
