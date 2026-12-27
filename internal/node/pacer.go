package node

import "time"

// The server can send this many updates at once, and then one per interval. That is a lot
// for a mesh. But every update is written to the disk, and a hostile server could send them
// without end.
const (
	updateBurst    = 50
	updateInterval = 100 * time.Millisecond
)

// pacer slows down a flood of updates. A few in a row aren't delayed, because a node needs
// them to reach a member that has only just joined.
type pacer struct {
	// due is when the next update is due if they keep to the interval. They may run ahead
	// of that by up to a burst.
	due time.Time
}

// wait returns once the next update may be handled.
func (p *pacer) wait() {
	if now := time.Now(); p.due.Before(now) {
		p.due = now
	}
	time.Sleep(time.Until(p.due) - (updateBurst-1)*updateInterval)
	p.due = p.due.Add(updateInterval)
}
