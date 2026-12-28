// Package pace slows down work that somebody else could cause without end.
package pace

import (
	"context"
	"time"
)

// Pacer allows Burst pieces of work at once, and then one per Interval. It is not safe for
// concurrent use.
type Pacer struct {
	Burst    int
	Interval time.Duration

	// due is when the next piece is due if they keep to the interval. They may run ahead of
	// that by up to a burst.
	due time.Time
}

// Wait returns once the next piece of work may begin, or with an error if ctx is cancelled.
func (p *Pacer) Wait(ctx context.Context) error {
	if now := time.Now(); p.due.Before(now) {
		p.due = now
	}
	timer := time.NewTimer(time.Until(p.due) - time.Duration(p.Burst-1)*p.Interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		p.due = p.due.Add(p.Interval)
		return nil
	}
}
