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
func choose(current *path, paths map[netip.AddrPort]*path) *path {
	var fastest *path
	for _, p := range paths {
		if p.proven && (fastest == nil || p.compare(fastest) < 0) {
			fastest = p
		}
	}
	if fastest == nil || current == nil || paths[current.address] != current {
		return fastest // There is nothing to choose, or the current path has died.
	}
	if gain := current.latency - fastest.latency; gain < max(minGain, current.latency/minGainFraction) {
		return current
	}
	return fastest
}

// compare puts faster paths first. The address only makes the order unambiguous.
func (p *path) compare(other *path) int {
	return cmp.Or(cmp.Compare(p.latency, other.latency), p.address.Compare(other.address))
}
