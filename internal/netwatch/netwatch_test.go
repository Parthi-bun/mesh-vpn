package netwatch

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

var (
	home    = view{ipv4: netip.MustParseAddr("192.168.1.2")}
	hotspot = view{ipv4: netip.MustParseAddr("172.20.10.2")}
	nowhere view
)

// computer is what a watcher sees.
type computer struct {
	reports chan struct{}

	mu      sync.Mutex
	network view
	asleep  time.Duration
	looks   int
	changes []time.Duration // How long each of them says that the computer was asleep.
}

// watch runs a test with a watcher on a clock that only moves when everybody waits for it.
func watch(t *testing.T, test func(t *testing.T, c *computer)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		c := &computer{reports: make(chan struct{}, 1), network: home}
		w := watcher{
			look: func() view {
				c.mu.Lock()
				defer c.mu.Unlock()
				c.looks++
				return c.network
			},
			timeAsleep: func() time.Duration {
				c.mu.Lock()
				defer c.mu.Unlock()
				return c.asleep
			},
			changed: func(slept time.Duration) {
				c.mu.Lock()
				defer c.mu.Unlock()
				c.changes = append(c.changes, slept)
			},
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { w.run(ctx, c.reports); close(done) }()
		synctest.Wait()
		test(t, c)
		cancel()
		<-done
	})
}

// moveTo changes the network, and has the kernel report it.
func (c *computer) moveTo(network view) {
	c.mu.Lock()
	c.network = network
	c.mu.Unlock()
	c.report()
}

func (c *computer) report() {
	select {
	case c.reports <- struct{}{}:
	default:
	}
}

func (c *computer) sleep(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.asleep += d
}

// mustHaveChanged requires certain changes since the last call.
func (c *computer) mustHaveChanged(t *testing.T, want ...time.Duration) {
	t.Helper()
	synctest.Wait()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !slices.Equal(c.changes, want) {
		t.Errorf("the changes are %v, want %v", c.changes, want)
	}
	c.changes = nil
}

func TestNetworkChange(t *testing.T) {
	watch(t, func(t *testing.T, c *computer) {
		c.moveTo(hotspot)
		c.mustHaveChanged(t, 0) // At once.
		time.Sleep(time.Minute)
		c.report() // About something that doesn't matter.
		time.Sleep(time.Minute)
		c.mustHaveChanged(t)
	})
}

// TestManyReports has the computer leave the network while reports keep coming in, and get the
// same address in another one.
func TestManyReports(t *testing.T) {
	watch(t, func(t *testing.T, c *computer) {
		c.moveTo(nowhere)
		for range 50 {
			time.Sleep(time.Millisecond)
			c.report()
		}
		c.moveTo(home)
		time.Sleep(restTime)
		c.mustHaveChanged(t, 0, 0)
		if c.looks > 8 {
			t.Errorf("the watcher has looked %d times in %v", c.looks, 6*restTime)
		}
	})
}

// errorsFrom is a socket that has nothing to say, except for these errors.
type errorsFrom []error

func (s *errorsFrom) Read([]byte) (int, error) {
	err := (*s)[0]
	*s = (*s)[1:]
	return 0, err
}

// TestLostReports has more reports than fit into the buffer of the socket. The kernel then throws
// some away, and any of them may have been about another network.
func TestLostReports(t *testing.T) {
	reports := make(chan struct{}, 1)
	socket := &errorsFrom{unix.ENOBUFS, io.ErrClosedPipe}
	if err := readReports(socket, reports); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("the watcher has given up because of %v", err)
	}
	if len(reports) == 0 {
		t.Error("nobody takes another look at the network")
	}
}

func TestIsMove(t *testing.T) {
	first, second := netip.MustParsePrefix("2001:db8:1::/64"), netip.MustParsePrefix("2001:db8:2::/64")
	with := func(v view, ipv6 netip.Prefix) view { return view{v.ipv4, ipv6} }
	for name, test := range map[string]struct {
		before, now view
		want        bool
	}{
		"nothing new":                 {with(home, first), with(home, first), false},
		"another network":             {home, hotspot, true},
		"the network is gone":         {home, nowhere, true},
		"a network":                   {nowhere, home, true},
		"a network with IPv6 only":    {nowhere, with(nowhere, first), true},
		"IPv6 comes later":            {home, with(home, first), false},
		"IPv4 comes later":            {with(nowhere, first), with(home, first), true},
		"IPv6 is gone":                {with(home, first), home, true},
		"another IPv6 network":        {with(home, first), with(home, second), true},
		"another network, with IPv6":  {home, with(hotspot, first), true},
		"no IPv6 in the other either": {with(home, first), hotspot, true},
	} {
		if got := isMove(test.before, test.now); got != test.want {
			t.Errorf("%s: isMove() = %t, want %t", name, got, test.want)
		}
	}
}

func TestSleep(t *testing.T) {
	watch(t, func(t *testing.T, c *computer) {
		c.sleep(time.Hour)
		time.Sleep(clockInterval)
		c.mustHaveChanged(t, time.Hour) // Even if the network is still the same.
		c.sleep(minSleep / 2)
		time.Sleep(time.Minute)
		c.mustHaveChanged(t)
		c.sleep(minSleep / 2)
		time.Sleep(time.Minute)
		c.mustHaveChanged(t, minSleep) // Many short naps are as bad as one long sleep.
	})
}

// TestSystem uses the real network, about which it can't assume much.
func TestSystem(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := Watch(ctx, func(time.Duration) {}); err != nil {
		t.Error(err)
	}
	if ip := sourceFor("127.0.0.1"); ip != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("packets to this computer come from %v", ip)
	}
	before := TimeAsleep()
	time.Sleep(10 * time.Millisecond)
	if slept := TimeAsleep() - before; slept.Abs() > 5*time.Millisecond {
		t.Errorf("the computer has slept for %v during the test", slept)
	}
}
