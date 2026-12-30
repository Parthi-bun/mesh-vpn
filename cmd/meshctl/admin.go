package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/admin"
	"github.com/Parthi-bun/mesh-vpn/internal/control"
	"github.com/Parthi-bun/mesh-vpn/internal/policy"
	"github.com/Parthi-bun/mesh-vpn/internal/signed"
)

func fileFlag(flags *flag.FlagSet) *string {
	path := "admin.json"
	if dir, err := os.UserConfigDir(); err == nil {
		path = filepath.Join(dir, "meshvpn", path)
	}
	return flags.String("file", path, "`file` with the administrator's key and decisions")
}

// openAdmin reads the options of a command that takes one more argument.
func openAdmin(flags *flag.FlagSet, args []string) (*admin.Admin, error) {
	path := fileFlag(flags)
	if err := parse(flags, args, 1, 1); err != nil {
		return nil, err
	}
	a, err := admin.Open(*path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf(`%w: use "meshctl admin init" to create a mesh`, err)
	}
	return a, err
}

func adminInit(_ context.Context, args []string) error {
	flags := newFlags("admin init", "")
	path := fileFlag(flags)
	network := netip.MustParsePrefix("10.90.0.0/16")
	flags.TextVar(&network, "network", network, "`addresses` for the members of the mesh")
	if err := parse(flags, args, 0, 0); err != nil {
		return err
	}
	a, err := admin.Create(*path, network)
	if err != nil {
		return err
	}
	defer a.Close()
	fmt.Printf("%v\n", a.PublicKey())
	fmt.Fprintf(os.Stderr, "\nThis is the administrator's public key. The coordination server needs it:\n"+
		"  mesh-control -admin %v -host NAME:PORT\n"+
		"The private key is in %s, together with a record of all decisions.\n"+
		"Keep a copy in a safe place, and renew it after every change.\n", a.PublicKey(), *path)
	return nil
}

func adminConnect(ctx context.Context, args []string) error {
	flags := newFlags("admin connect", "URL")
	a, err := openAdmin(flags, args)
	if err != nil {
		return err
	}
	defer a.Close()
	var server control.Server
	if err := server.UnmarshalText([]byte(flags.Arg(0))); err != nil {
		return fmt.Errorf("server address: %w", err)
	}
	return a.Connect(ctx, server)
}

func adminInvite(ctx context.Context, args []string) error {
	flags := newFlags("admin invite", "NAME")
	var tags []string
	flags.Func("tag", "`tag` for rules to refer to. Can be repeated", func(tag string) error {
		tags = append(tags, tag)
		return nil
	})
	valid := flags.Duration("valid", 24*time.Hour, "`time` in which the node has to join")
	a, err := openAdmin(flags, args)
	if err != nil {
		return err
	}
	defer a.Close()
	key, err := a.Invite(ctx, flags.Arg(0), tags, *valid)
	if err != nil {
		return err
	}
	fmt.Println(key.Text())
	fmt.Fprintf(os.Stderr, "\nThis key works once, within %v. Until then, keep it secret.\n"+
		"On %s, run \"meshctl up\", which asks for it.\n", *valid, flags.Arg(0))
	return nil
}

func adminPolicy(ctx context.Context, args []string) error {
	flags := newFlags("admin policy", "FILE")
	a, err := openAdmin(flags, args)
	if err != nil {
		return err
	}
	defer a.Close()
	file, err := os.Open(flags.Arg(0))
	if err != nil {
		return err
	}
	defer file.Close()
	var content struct {
		Rules []policy.Rule `json:"rules"`
	}
	// A misspelled key could mean something else than what is intended, so it is an error.
	if err := signed.Decode(file, &content); err != nil {
		return fmt.Errorf("%s: %w", flags.Arg(0), err)
	}
	return a.SetRules(ctx, content.Rules)
}

func adminRevoke(ctx context.Context, args []string) error {
	flags := newFlags("admin revoke", "NAME")
	a, err := openAdmin(flags, args)
	if err != nil {
		return err
	}
	defer a.Close()
	return a.Revoke(ctx, flags.Arg(0))
}
