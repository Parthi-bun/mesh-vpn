// Package ratelimit limits how many handshakes one network may ask for.
package ratelimit

import (
	"net/netip"
	"time"
)

const (
	// interval is the sustained gap between handshakes from one source.
	interval = time.Second / 20
	// burst is how many may arrive at once after a quiet period.
	burst = 5

	// sweepInterval bounds how long idle sources stay in memory.
	sweepInterval = time.Second

	// A provider usually gives each customer at least a /64 of IPv6 addresses, so a
	// limit on single addresses would be no limit at all.
	ipv6PrefixBits = 64
)

// Limiter decides whether to serve a request from a source. The zero value is
// ready to use. It is not safe for concurrent use.
type Limiter struct {
	// due holds, for each source, when its next request is due if it keeps to the
	// sustained rate. Requests may run ahead of that by up to a burst.
	due       map[netip.Prefix]time.Time
	lastSweep time.Time
}

// Allow reports whether a request from source is within its limit, and counts it
// if so.
func (l *Limiter) Allow(source netip.Addr) bool {
	now := time.Now()
	l.sweep(now)

	key := network(source)
	due := l.due[key]
	if due.Before(now) {
		due = now
	}
	if due.Sub(now) > (burst-1)*interval {
		return false
	}
	l.due[key] = due.Add(interval)
	return true
}

// sweep forgets sources that have been quiet long enough to have a full burst.
func (l *Limiter) sweep(now time.Time) {
	if l.due == nil {
		l.due = make(map[netip.Prefix]time.Time)
	}
	if now.Sub(l.lastSweep) < sweepInterval {
		return
	}
	l.lastSweep = now
	for key, due := range l.due {
		if !due.After(now) {
			delete(l.due, key)
		}
	}
}

func network(source netip.Addr) netip.Prefix {
	bits := source.BitLen()
	if source.Is6() {
		bits = ipv6PrefixBits
	}
	// Bits is always in range for the address, so there is no error.
	prefix, _ := source.Prefix(bits)
	return prefix
}
