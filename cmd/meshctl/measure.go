package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"meshvpn/internal/measure"
	"meshvpn/internal/natprobe"
	"meshvpn/internal/node"
)

// peerTimeout is how long to wait after a start until the relay and the other node are there.
const peerTimeout = 30 * time.Second

// errUnreachable means that an attempt has failed, although the VPN runs.
var errUnreachable = errors.New("no connection")

// measureNode connects to another node again and again, each time from scratch, and prints a table
// that can be compared with those from the lab.
func measureNode(ctx context.Context, args []string) error {
	flags := newFlags("measure", "NAME")
	state := stateFlag(flags)
	name := interfaceFlag(flags)
	network := flags.String("network", "", "`description` of the network that this computer is in, for the table")
	rounds := flags.Int("rounds", 20, "`number` of attempts, which take eight seconds each")
	server := flags.String("stun", "stunserver2025.stunprotocol.org:3478",
		"`name:port` of a STUN server with RFC 5780, which finds out the kind of NAT")
	if err := parse(flags, args, 1, 1); err != nil {
		return err
	}
	dir, err := filepath.Abs(*state)
	if err != nil {
		return err
	}
	if joined, err := node.Joined(dir); err != nil || !joined {
		return cmp.Or(err, errors.New(`this computer isn't in a mesh yet: run "meshctl up" first`))
	}
	peer := flags.Arg(0)
	nat := kindOfNAT(ctx, *server)

	var attempts []measure.Attempt
	failures := 0
	for i := range *rounds {
		attempt, err := connect(ctx, dir, *name, peer)
		if errors.Is(err, errUnreachable) && len(attempts) > 0 {
			failures++ // It has worked before, so this is a result as well.
			fmt.Fprintf(os.Stderr, "%d of %d: %v\n", i+1, *rounds, err)
			continue
		}
		if err != nil {
			return err
		}
		attempts = append(attempts, attempt)
		fmt.Fprintf(os.Stderr, "%d of %d: %s\n", i+1, *rounds, describeAttempt(attempt))
	}

	var trips []time.Duration
	for _, attempt := range attempts {
		trips = append(trips, attempt.RoundTrip)
	}
	fmt.Printf("| Network | NAT | To | %s | Round trip |\n|---|---|---|---|---|---|---|---|---|\n", measure.Columns)
	fmt.Printf("| %s | %s | %s | %s | %s |\n", *network, nat, peer, measure.Row(attempts), measure.Percentile(trips, 50))
	if failures > 0 {
		fmt.Printf("\n%d more attempts failed.\n", failures)
	}
	return nil
}

func kindOfNAT(ctx context.Context, server string) string {
	address, err := net.ResolveUDPAddr("udp4", server)
	if err == nil {
		var report *natprobe.Report
		if report, err = natprobe.Discover(ctx, address.AddrPort()); err == nil {
			return report.Kind()
		}
	}
	fmt.Fprintf(os.Stderr, "can't find out the kind of NAT: %v\n", err)
	return "unknown"
}

// connect restarts the VPN as if it had never been in touch with anyone, and pings another node
// until there is a direct path or won't be one.
func connect(ctx context.Context, dir, interfaceName, peer string) (measure.Attempt, error) {
	var attempt measure.Attempt
	if err := restart(ctx, dir, interfaceName); err != nil {
		return attempt, err
	}
	p, err := waitForPeer(ctx, dir, peer)
	if err != nil {
		return attempt, err
	}
	ping := measure.PingCommand(p.Address)
	out, err := exec.CommandContext(ctx, ping[0], ping[1:]...).Output()
	if ctx.Err() != nil {
		return attempt, ctx.Err()
	}
	if _, failed := errors.AsType[*exec.ExitError](err); failed {
		return attempt, fmt.Errorf("%w to %s: it may be offline, or no rule allows icmp", errUnreachable, peer)
	}
	if err != nil {
		return attempt, err
	}
	if attempt.FirstAnswer, attempt.RoundTrip, err = measure.ReadPings(string(out)); err != nil {
		return attempt, fmt.Errorf("%w to %s: %w", errUnreachable, peer, err)
	}
	s, err := node.GetStatus(ctx, dir)
	if err != nil {
		return attempt, err
	}
	if p, err = findPeer(s, peer); err != nil {
		return attempt, err
	}
	attempt.Direct, attempt.Search = p.Direct.IsValid(), p.Search
	return attempt, nil
}

func restart(ctx context.Context, dir, interfaceName string) error {
	if _, err := node.GetStatus(ctx, dir); err == nil {
		ctx, cancel := context.WithTimeout(ctx, startTimeout)
		defer cancel()
		if err := node.Stop(ctx, dir); err != nil {
			return err
		}
	}
	if err := node.ForgetPaths(dir); err != nil {
		return err
	}
	return startDaemon(ctx, dir, interfaceName)
}

// waitForPeer returns once this node could reach another one through the relay.
func waitForPeer(ctx context.Context, dir, name string) (node.Peer, error) {
	for start := time.Now(); ; time.Sleep(pollInterval) {
		s, err := node.GetStatus(ctx, dir)
		if err != nil {
			return node.Peer{}, err
		}
		peer, err := findPeer(s, name)
		if err != nil && s.Connected {
			return peer, err // The server knows all names.
		}
		if err == nil && s.Relay && peer.Online {
			return peer, nil
		}
		if time.Since(start) > peerTimeout {
			return peer, cmp.Or(err, fmt.Errorf("%w to %s: it isn't online, or this computer can't reach the relay", errUnreachable, name))
		}
	}
}

func describeAttempt(a measure.Attempt) string {
	path := "through the relay"
	if a.Direct {
		path = fmt.Sprintf("direct after %d ms", a.Search.Milliseconds())
	}
	return fmt.Sprintf("first answer after %d ms, %s, %d ms for a round trip",
		a.FirstAnswer.Milliseconds(), path, a.RoundTrip.Milliseconds())
}
