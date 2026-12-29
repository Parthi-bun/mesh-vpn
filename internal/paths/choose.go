package paths

import (
	"cmp"
	"net/netip"
	"time"
)

// Another path only replaces one that works if it is clearly faster. The latency of every path
// goes up and down a little. Without these margins, two similar paths would take turns, and
// each change may put packets out of order.
const (
	minGain         = 2 * time.Millisecond
	minGainFraction = 4 // A quarter of the latency.
)

// choose decides which path to take from now on. It returns nil if none works, which means the
// relay.
//
// Any direct path is better than the relay, even a slower one: the relay is shared by
// everybody, and it uses TCP, where one lost packet holds up all that follow.
func choose(current *path, paths map[netip.AddrPort]*path, now time.Time) *path {
	var best *path
	for _, p := range paths {
		if p.proven && (best == nil || p.compare(best, now) < 0) {
			best = p
		}
	}
	if best == nil || current == nil || paths[current.address] != current {
		return best // There is nothing to choose, or the current path has died.
	}
	if current.inDoubt(now) && !best.inDoubt(now) {
		return best
	}
	if gain := current.latency - best.latency; gain < max(minGain, current.latency/minGainFraction) {
		return current
	}
	return best
}

// compare puts reliable paths before those in doubt, and faster paths before slower ones. The
// address only makes the order unambiguous.
func (p *path) compare(other *path, now time.Time) int {
	if doubt := p.inDoubt(now); doubt != other.inDoubt(now) {
		if doubt {
			return 1
		}
		return -1
	}
	return cmp.Or(cmp.Compare(p.latency, other.latency), p.address.Compare(other.address))
}
