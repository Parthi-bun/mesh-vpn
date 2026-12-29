package firewall

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"meshvpn/internal/command"
)

// refreshInterval is how often the rules are put in place again. The system's own firewall
// often begins by deleting all rules, whoever they belong to, when it is reloaded.
const refreshInterval = 10 * time.Second

// rules replace those with the same name, if there are any. The first chain protects the node's
// address, and drops packets that pretend to come from a member. The second one keeps packets for
// members in the tunnel, even if another network has a route for them that looks better.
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
	chain postrouting {
		type filter hook postrouting priority raw; policy accept;
		oifname { %[2]q, "lo" } accept
		ip daddr %[4]v drop
	}
}
`

// remove is a script that removes the rules. Its first line is for the case that somebody else has
// already done so.
const remove = `nft -f - <<END
table ip $1
delete table ip $1
END
`

// Protection is in force until Remove is called or the process ends.
type Protection struct {
	cleaner     *cleaner
	stopRefresh func()
}

// protect needs the nft command.
func protect(interfaceName string, address netip.Prefix, log *slog.Logger) (*Protection, error) {
	if _, err := exec.LookPath("nft"); err != nil {
		return nil, fmt.Errorf("%w (it is usually in a package called nftables)", err)
	}
	table := "meshvpn_" + strings.ReplaceAll(address.Addr().String(), ".", "_")
	lock, err := acquire(table)
	if err != nil {
		return nil, fmt.Errorf("%w (is it in use already?)", err)
	}
	defer lock.Close() // From then on, only the cleaner holds it.
	cleaner, err := startCleaner(lock, remove, table)
	if err != nil {
		return nil, err
	}
	script := fmt.Sprintf(rules, table, interfaceName, address.Addr(), address.Masked())
	if err := nft(context.Background(), script); err != nil {
		return nil, errors.Join(err, cleaner.clean())
	}
	ctx, cancel := context.WithCancel(context.Background())
	var refreshing sync.WaitGroup
	refreshing.Go(func() { refresh(ctx, script, log) })
	return &Protection{cleaner, func() {
		cancel()
		refreshing.Wait()
	}}, nil
}

// acquire returns a lock that nobody else can get until every process has closed it. The kernel
// allows only one socket with a name in each network namespace, which is also where the rules are.
// The "@" keeps the name out of the file system, so nothing is left after a crash.
func acquire(name string) (*os.File, error) {
	socket, err := net.ListenUnix("unix", &net.UnixAddr{Name: "@" + name, Net: "unix"})
	if err != nil {
		return nil, err
	}
	defer socket.Close()
	return socket.File()
}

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
	return p.cleaner.clean()
}

// nft applies all changes in a script, or none.
func nft(ctx context.Context, script string) error {
	_, err := command.Run(ctx, script, "nft", "-f", "-")
	return err
}
