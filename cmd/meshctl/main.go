// Command meshctl controls the VPN on this computer, and lets the administrator decide who
// belongs to the mesh. Run it without arguments for a list of commands.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"unicode"

	"github.com/Parthi-bun/mesh-vpn/internal/version"
)

const usage = `Usage: meshctl COMMAND

On every node, as root:
  up                 start the VPN. The first time, it asks for a join key
  down               stop the VPN
  status             show the other nodes and the connections to them
  ping NAME          check the connection to another node
  measure NAME       restart the VPN many times, and see how fast it connects

On the administrator's computer:
  admin init         create the key that controls a new mesh
  admin connect URL  use the coordination server with this address
  admin invite NAME  let a node join, and print its join key
  admin policy FILE  replace the rules about who may connect to whom
  admin revoke NAME  remove a node, for example because it was stolen

Anywhere:
  version            print the version of meshctl

"meshctl COMMAND -h" lists the options of a command. They go before other arguments.
`

// command is something that meshctl can do.
type command func(ctx context.Context, args []string) error

var commands = map[string]command{
	"up":      up,
	"down":    down,
	"status":  status,
	"ping":    ping,
	"measure": measureNode,
	"admin":   choose(adminCommands),
	"version": printVersion,
}

var adminCommands = map[string]command{
	"init":    adminInit,
	"connect": adminConnect,
	"invite":  adminInvite,
	"policy":  adminPolicy,
	"revoke":  adminRevoke,
}

var (
	errUnknownCommand = errors.New("unknown command")
	// errExplained means that the user has been told about a mistake in the options.
	errExplained = errors.New("wrong options or arguments")
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch err := choose(commands)(ctx, os.Args[1:]); {
	case err == nil, errors.Is(err, flag.ErrHelp):
	case errors.Is(err, errUnknownCommand):
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	case errors.Is(err, errExplained):
		os.Exit(2)
	default:
		fmt.Fprintln(os.Stderr, "meshctl:", plain(err.Error()))
		os.Exit(1)
	}
}

// plain replaces everything in a text that a terminal could take for a command. Some of what meshctl prints
// comes from meshd. As a service, that has fewer rights than the user of meshctl, and somebody may have
// taken it over.
func plain(text string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || unicode.IsPrint(r) {
			return r
		}
		return unicode.ReplacementChar
	}, text)
}

func printPlain(format string, args ...any) { fmt.Print(plain(fmt.Sprintf(format, args...))) }

// choose returns a command that runs the one named by its first argument.
func choose(commands map[string]command) command {
	return func(ctx context.Context, args []string) error {
		if len(args) == 0 || commands[args[0]] == nil {
			return errUnknownCommand
		}
		return commands[args[0]](ctx, args[1:])
	}
}

func printVersion(_ context.Context, args []string) error {
	if err := parse(newFlags("version", ""), args, 0, 0); err != nil {
		return err
	}
	fmt.Println(version.String())
	return nil
}

// newFlags returns the options of a command. The synopsis shows its other arguments.
func newFlags(name, synopsis string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintf(flags.Output(), "Usage: meshctl %s [OPTIONS] %s\n", name, synopsis)
		flags.PrintDefaults()
	}
	return flags
}

// parse reads options, and requires a certain number of other arguments.
func parse(flags *flag.FlagSet, args []string, minimum, maximum int) error {
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errExplained
	}
	if n := flags.NArg(); n < minimum || n > maximum {
		flags.Usage()
		return errExplained
	}
	return nil
}
