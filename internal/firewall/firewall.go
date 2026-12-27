// Package firewall keeps other networks away from a node's address in the mesh.
//
// Linux accepts packets for any of its addresses on any interface. Without these rules, a
// computer on the same Wi-Fi could send packets to the node's mesh address directly. They
// would never pass through the tunnel, where the mesh's own rules are enforced.
package firewall

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"time"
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
	stopRefresh func()
}

// Protect makes sure that the address, and the network around it, can only be used through
// one interface, which doesn't have to exist yet. It needs the nft command.
func Protect(interfaceName string, address netip.Prefix, log *slog.Logger) (*Protection, error) {
	table := "meshvpn_" + strings.ReplaceAll(address.Addr().String(), ".", "_")
	script := fmt.Sprintf(rules, table, interfaceName, address.Addr(), address.Masked())
	if err := nft(script); err != nil {
		return nil, fmt.Errorf("protecting %v from other networks: %w", address.Addr(), err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var refreshing sync.WaitGroup
	refreshing.Go(func() { refresh(ctx, script, log) })
	return &Protection{table: table, stopRefresh: func() {
		cancel()
		refreshing.Wait()
	}}, nil
}

func refresh(ctx context.Context, script string, log *slog.Logger) {
	ticker := time.NewTicker(refreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := nft(script); err != nil {
				log.Error("can't protect the mesh from other networks", "error", err)
			}
		}
	}
}

// Remove undoes Protect.
func (p *Protection) Remove() error {
	p.stopRefresh()
	return nft("delete table ip " + p.table)
}

// nft applies all changes in a script, or none.
func nft(script string) error {
	command := exec.Command("nft", "-f", "-")
	command.Stdin = strings.NewReader(script)
	if out, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
