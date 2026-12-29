package firewall

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"meshvpn/internal/command"
)

// refreshInterval is how often the rules are put in place again. The system's own firewall
// often begins by deleting all rules, whoever they belong to, when it is reloaded.
const refreshInterval = 10 * time.Second

// rules replace those with the same name, if there are any left from a crash. The first
// protects the node's address. The second drops packets that pretend to come from a member.
const rules = `
table ip %[1]s
delete table ip %[1]s
table ip %[1]s {
	chain prerouting {
		type filter hook prerouting priority raw; policy accept;
		iifname { %[2]q, "lo" } accept
		ip daddr %[3]v drop
		ip saddr %[4]v drop
	}
}
`

// Protection is in force until Remove is called.
type Protection struct {
	table       string
	owner       net.Listener
	stopRefresh func()
}

// Protect makes sure that packets for the address, or from the network around it, only arrive
// through one interface. Linux itself accepts them on any. It needs the nft command, and fails if
// the address is protected already.
func Protect(interfaceName string, address netip.Prefix, log *slog.Logger) (*Protection, error) {
	table := "meshvpn_" + strings.ReplaceAll(address.Addr().String(), ".", "_")
	owner, err := own(table)
	if err != nil {
		return nil, fmt.Errorf("protecting %v from other networks: %w (is it in use already?)", address.Addr(), err)
	}
	script := fmt.Sprintf(rules, table, interfaceName, address.Addr(), address.Masked())
	if err := nft(context.Background(), script); err != nil {
		return nil, errors.Join(fmt.Errorf("protecting %v from other networks: %w", address.Addr(), err), owner.Close())
	}
	ctx, cancel := context.WithCancel(context.Background())
	var refreshing sync.WaitGroup
	refreshing.Go(func() { refresh(ctx, script, log) })
	return &Protection{table: table, owner: owner, stopRefresh: func() {
		cancel()
		refreshing.Wait()
	}}, nil
}

// own makes sure that no other process uses the same table. Otherwise that one would lose its
// protection when this one ends. The kernel allows only one socket with a name in each network
// namespace, which is also where the table is. The "@" keeps the name out of the file system,
// so nothing is left after a crash.
func own(table string) (net.Listener, error) { return net.Listen("unix", "@"+table) }

func refresh(ctx context.Context, script string, log *slog.Logger) {
	ticker := time.NewTicker(refreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := nft(ctx, script); err != nil && ctx.Err() == nil {
				log.Error("can't protect the mesh from other networks", "error", err)
			}
		}
	}
}

// Remove undoes Protect.
func (p *Protection) Remove() error {
	p.stopRefresh()
	// The first line is for the case that somebody else has deleted the table.
	script := fmt.Sprintf("table ip %[1]s\ndelete table ip %[1]s", p.table)
	return errors.Join(nft(context.Background(), script), p.owner.Close())
}

// nft applies all changes in a script, or none.
func nft(ctx context.Context, script string) error {
	_, err := command.Run(ctx, script, "nft", "-f", "-")
	return err
}
