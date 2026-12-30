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

	"github.com/Parthi-bun/mesh-vpn/internal/measure"
	"github.com/Parthi-bun/mesh-vpn/internal/natprobe"
	"github.com/Parthi-bun/mesh-vpn/internal/node"
)

// peerTimeout is how long to wait after a start until the relay and the other node are there.
const peerTimeout = 30 * time.Second

// errUnreachable means that an attempt has failed, although the VPN runs. That is a result as well.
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
	nat, err := kindOfNAT(ctx, *server)
	if err != nil {
		fmt.Fprintf(os.Stderr, "can't find out the kind of NAT: %v\n", err)
	}

	var attempts []measure.Attempt
	for i := range *rounds {
		attempt, err := connect(ctx, dir, *name, peer)
		if err != nil && !errors.Is(err, errUnreachable) {
			return err
		}
		attempts = append(attempts, attempt)
		outcome := describeAttempt(attempt)
		if err != nil {
			outcome = err.Error()
		}
		fmt.Fprintf(os.Stderr, "%d of %d: %s\n", i+1, *rounds, outcome)
	}

	fmt.Print(measure.Table(*network, nat, peer, attempts))
	if later, err := kindOfNAT(ctx, *server); err == nil && later != nat {
		fmt.Printf("\nAt the end, the kind of NAT was %q. If this computer has changed networks, measure again.\n", later)
	}
	return nil
}

// kindOfNAT returns "unknown" together with an error.
func kindOfNAT(ctx context.Context, server string) (string, error) {
	const unknown = "unknown"
	address, err := net.ResolveUDPAddr("udp4", server)
	if err != nil {
		return unknown, err
	}
	report, err := natprobe.Discover(ctx, address.AddrPort())
	if err != nil {
		return unknown, err
	}
	if !report.UDP && !report.TCP443 {
		return unknown, fmt.Errorf("%s doesn't answer: it may be down, or this network blocks UDP", server)
	}
	return report.Kind(), nil
}

// connect restarts the VPN as if it had never been in touch with anyone, and pings another node
// until there is a direct path or won't be one.
func connect(ctx context.Context, dir, interfaceName, peer string) (measure.Attempt, error) {
	none := measure.Attempt{Failed: true}
	if err := restart(ctx, dir, interfaceName); err != nil {
		return none, err
	}
	p, err := waitForPeer(ctx, dir, peer)
	if err != nil {
		return none, err
	}
	ping := measure.PingCommand(p.Address)
	out, err := exec.CommandContext(ctx, ping[0], ping[1:]...).Output()
	if ctx.Err() != nil {
		return none, ctx.Err()
	}
	if _, failed := errors.AsType[*exec.ExitError](err); failed {
		return none, fmt.Errorf("%w to %s: it may be offline, or no rule allows icmp", errUnreachable, peer)
	}
	if err != nil {
		return none, err
	}
	attempt, err := measure.ReadPings(string(out))
	if err != nil {
		return none, fmt.Errorf("%w to %s: %w", errUnreachable, peer, err)
	}
	s, err := node.GetStatus(ctx, dir)
	if err != nil {
		return none, err
	}
	if p, err = findPeer(s, peer); err != nil {
		return none, err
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
	return startDaemon(ctx, dir, "-interface", interfaceName)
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
	return fmt.Sprintf("first answer after %d ms, %s, %d ms for a round trip, %d of %d pings lost",
		a.FirstAnswer.Milliseconds(), path, a.RoundTrip.Milliseconds(), a.Lost, measure.Pings)
}
