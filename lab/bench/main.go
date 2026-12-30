// Command bench measures how fast VPNs are: this one, the one in the Linux kernel, and
// wireguard-go. It connects two computers with each of them. The VPNs take turns in every round, so
// a moment in which the computers are slow doesn't hit only one of them.
//
// The two computers are network namespaces on this one, or any two others that SSH can reach. The
// output has the format of Go's benchmarks, which benchstat can summarise. lab/bench.sh builds
// everything that this needs, and is the easiest way to run it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "bench:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, output io.Writer) (err error) {
	flags := flag.NewFlagSet("bench", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: bench [OPTIONS] [root@CLIENT root@SERVER]")
		flags.PrintDefaults()
	}
	rounds := flags.Int("rounds", 10, "`number` of times to repeat every measurement")
	length := flags.Duration("time", 3*time.Second, "`duration` of each transfer, in whole seconds")
	profile := flags.Bool("profile", false, "also measure what the CPUs spend their time on, with perf")
	var vpns []vpn
	flags.Func("vpn", "`name` of what to measure: none, kernel, wireguard-go=DIR, or any other name\n"+
		"with the directory of a build of this VPN. Can be repeated", func(text string) error {
		name, programs, _ := strings.Cut(text, "=")
		vpns = append(vpns, newVPN(name, programs))
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if n := flags.NArg(); n != 0 && n != 2 {
		return fmt.Errorf("there have to be two computers, not %d", n)
	}
	meshes := 0
	for _, v := range vpns {
		if v.isMesh {
			meshes++
		}
	}
	if flags.NArg() > 0 && meshes > 1 {
		return errors.New("a computer can only be in one mesh at a time, so versions of this VPN " +
			"can't be compared between two computers")
	}

	var machines []*machine
	defer func() {
		for _, m := range machines {
			err = errors.Join(err, m.cleanUp())
		}
	}()
	var connections []connection
	for i, v := range vpns {
		// Namespaces cost nothing, so every VPN gets its own.
		if i == 0 || flags.NArg() == 0 {
			added, err := newMachines(ctx, flags.Args())
			machines = append(machines, added...)
			if err != nil {
				return err
			}
		}
		client, server := machines[len(machines)-2], machines[len(machines)-1]
		address, err := v.connect(ctx, client, server)
		if err != nil {
			return fmt.Errorf("%s: %w", v.name, err)
		}
		connections = append(connections, connection{v.name, client, server, address})
	}
	if len(connections) == 0 {
		return errors.New("-vpn is missing")
	}

	if err := connections[0].describe(ctx, output); err != nil {
		return err
	}
	if *profile {
		benchmarks = append(benchmarks, benchmark{"Profile", connection.profile})
		// The first time, perf takes much longer to start.
		if err := connections[0].record(ctx, time.Second); err != nil {
			return err
		}
	}
	for range *rounds {
		for _, c := range connections {
			for _, b := range benchmarks {
				results, err := b.measure(c, ctx, *length)
				if err != nil {
					return fmt.Errorf("%s with %s: %w", b.name, c.vpn, err)
				}
				fmt.Fprintf(output, "Benchmark%s/vpn=%s 1", b.name, c.vpn)
				for _, r := range results {
					fmt.Fprintf(output, " %.4g %s", r.value, r.unit)
				}
				fmt.Fprintln(output)
			}
		}
	}
	return nil
}
