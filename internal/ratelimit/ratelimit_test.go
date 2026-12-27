package ratelimit

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

func countAllowed(l *Limiter, source string, attempts int) int {
	allowed := 0
	for range attempts {
		if l.Allow(netip.MustParseAddr(source)) {
			allowed++
		}
	}
	return allowed
}

func TestLimiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var l Limiter
		if got := countAllowed(&l, "192.0.2.1", 100); got != burst {
			t.Errorf("allowed %d at once, want %d", got, burst)
		}
		if got := countAllowed(&l, "192.0.2.2", 1); got != 1 {
			t.Error("one source used up the limit of another")
		}

		time.Sleep(interval)
		if got := countAllowed(&l, "192.0.2.1", 100); got != 1 {
			t.Errorf("allowed %d after one interval, want 1", got)
		}

		time.Sleep(time.Minute)
		if got := countAllowed(&l, "192.0.2.1", 100); got != burst {
			t.Errorf("allowed %d after a quiet minute, want %d", got, burst)
		}
	})
}

func TestLimiterGroupsIPv6Networks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var l Limiter
		countAllowed(&l, "2001:db8:0:1::1", burst)
		if got := countAllowed(&l, "2001:db8:0:1::2", 1); got != 0 {
			t.Error("addresses in the same /64 have separate limits")
		}
		if got := countAllowed(&l, "2001:db8:0:2::1", 1); got != 1 {
			t.Error("addresses in different /64s share a limit")
		}
	})
}

func TestLimiterForgetsQuietSources(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var l Limiter
		countAllowed(&l, "192.0.2.1", 1)
		time.Sleep(sweepInterval)
		countAllowed(&l, "192.0.2.2", 1)
		if len(l.due) != 1 {
			t.Errorf("%d sources in memory, want 1", len(l.due))
		}
	})
}
