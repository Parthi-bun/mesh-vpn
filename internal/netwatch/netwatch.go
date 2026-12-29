// Package netwatch notices when the computer moves to another network, and when it wakes up.
//
// The kernel reports every change to interfaces, addresses and routes. Most of them mean
// nothing to a VPN, so a report is only a reason to look at what matters: the address from which
// packets leave for the internet. Once that is another one, connections from before don't work
// any more, and nobody tells them.
package netwatch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// restTime is the least time between two looks. A look is a hundred times shorter, but moving
	// to another network causes a lot of reports in a row. If this were longer, the computer
	// could get the same address in the other network without anyone noticing.
	restTime = 10 * time.Millisecond
	// clockInterval is how often to find out whether the computer was asleep.
	clockInterval = time.Second
	// minSleep is the shortest sleep that counts. Connections survive less than that.
	minSleep = 5 * time.Second
)

// Watch calls changed after the computer has got into another network or was asleep, and says for
// how long it was. It goes on until ctx is cancelled.
func Watch(ctx context.Context, changed func(slept time.Duration)) error {
	socket, err := openReports()
	if err != nil {
		return fmt.Errorf("can't watch the network: %w", err)
	}
	watching, stop := context.WithCancelCause(ctx)
	reports := make(chan struct{}, 1)
	var reading sync.WaitGroup
	reading.Go(func() { stop(readReports(socket, reports)) })
	w := watcher{look: look, timeAsleep: TimeAsleep, changed: changed}
	w.run(watching, reports)
	socket.Close()
	reading.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return fmt.Errorf("can't watch the network any more: %w", context.Cause(watching))
}

// watcher compares what it sees with what it has seen before.
type watcher struct {
	look       func() view
	timeAsleep func() time.Duration // Since some moment in the past.
	changed    func(slept time.Duration)
}

func (w *watcher) run(ctx context.Context, reports <-chan struct{}) {
	clock := time.NewTicker(clockInterval)
	defer clock.Stop()
	network, asleep := w.look(), w.timeAsleep()
	for {
		now := network
		select {
		case <-ctx.Done():
			return
		case <-clock.C:
		case <-reports:
			now = w.look()
		}
		slept := w.timeAsleep() - asleep
		if slept < minSleep {
			slept = 0
		}
		if isMove(network, now) || slept > 0 {
			w.changed(slept)
		}
		network, asleep = now, asleep+slept
		select {
		case <-ctx.Done():
		case <-time.After(restTime):
		}
	}
}

// readReports notifies the channel of every report. What a report says doesn't matter.
func readReports(socket io.Reader, reports chan<- struct{}) error {
	buffer := make([]byte, 1<<16)
	for {
		// If there are more reports than fit into the socket's buffer, reading fails once.
		if _, err := socket.Read(buffer); err != nil && !errors.Is(err, unix.ENOBUFS) {
			return err
		}
		select {
		case reports <- struct{}{}:
		default: // The last one hasn't led to a look yet.
		}
	}
}

// view is where this computer is connected to the internet. Whatever isn't valid doesn't exist.
type view struct {
	ipv4 netip.Addr
	// ipv6 is the network around the address. Within one, computers often change their address
	// to protect their privacy, and keep the old one for connections that still use it.
	ipv6 netip.Prefix
}

func look() view {
	// These addresses are reserved for documentation. They take the same way as most others.
	v := view{ipv4: sourceFor("192.0.2.1")}
	v.ipv6, _ = sourceFor("2001:db8::1").Prefix(64)
	return v
}

// isMove reports whether connections from before are of no use now, or whether there is a chance
// to make some for the first time.
func isMove(before, now view) bool {
	if before.ipv4.IsValid() && !before.ipv6.IsValid() {
		// IPv6 often starts to work a second later than IPv4. That doesn't break anything.
		now.ipv6 = netip.Prefix{}
	}
	return now != before
}

// sourceFor returns the address from which packets to another one would leave. It doesn't send
// any.
func sourceFor(destination string) netip.Addr {
	conn, err := net.Dial("udp", net.JoinHostPort(destination, "9"))
	if err != nil {
		return netip.Addr{}
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
}

// TimeAsleep returns how long the computer has slept since it was started. Go's own clock stands
// still during that time.
func TimeAsleep() time.Duration { return readClock(clockWithSleep) - readClock(clockWithoutSleep) }

func readClock(id int32) time.Duration {
	var now unix.Timespec
	if err := unix.ClockGettime(id, &now); err != nil {
		return 0 // Not possible with a clock that exists.
	}
	return time.Duration(now.Nano())
}
