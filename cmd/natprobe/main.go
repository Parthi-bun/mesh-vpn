// Command natprobe measures UDP connectivity and NAT behaviour with an
// RFC 5780 STUN server.
//
//	natprobe [-json] SERVER:PORT
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"

	"github.com/Parthi-bun/mesh-vpn/internal/natprobe"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "natprobe:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("natprobe", flag.ContinueOnError)
	asJSON := flags.Bool("json", false, "print the report as JSON")
	const usage = "usage: natprobe [-json] SERVER:PORT"
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), usage)
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		return errors.New(usage)
	}
	server, err := net.ResolveUDPAddr("udp", flags.Arg(0))
	if err != nil {
		return err
	}
	r, err := natprobe.Discover(ctx, server.AddrPort())
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(r)
	}
	return printReport(r)
}

func printReport(r *natprobe.Report) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "Kind\t%s\nUDP\t%t\n", r.Kind(), r.UDP)
	if !r.UDP {
		fmt.Fprintf(w, "TCP 443\t%t\n", r.TCP443)
	}
	if r.Local.IsValid() {
		fmt.Fprintf(w, "Local\t%s\n", r.Local)
	}
	if r.UDP {
		fmt.Fprintf(w, "External\t%s\nMapping\t%s\nFiltering\t%s\n", r.External, r.Mapping, r.Filtering)
	}
	for i, router := range r.Routers {
		fmt.Fprintf(w, "Router %d\t%s\n", i+1, router)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if !r.UDP {
		fmt.Println("\nThis server didn't answer over UDP. Try another one before blaming the network.")
	}
	return nil
}
