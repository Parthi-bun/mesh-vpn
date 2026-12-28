package pace

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestPacer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := Pacer{Burst: 50, Interval: 100 * time.Millisecond}
		take := func(count int) time.Duration {
			start := time.Now()
			for range count {
				if err := p.Wait(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			return time.Since(start)
		}
		if d := take(p.Burst); d != 0 {
			t.Errorf("a burst was delayed by %v", d)
		}
		if d := take(100); d != 100*p.Interval {
			t.Errorf("100 more took %v, want %v", d, 100*p.Interval)
		}
		time.Sleep(time.Hour)
		if d := take(p.Burst + 1); d != p.Interval {
			t.Errorf("after a quiet hour, one more than a burst took %v, want %v", d, p.Interval)
		}
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(p.Interval/2, cancel)
		if err := p.Wait(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("Wait() = %v, want %v", err, context.Canceled)
		}
	})
}
