package node

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestPacer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var p pacer
		take := func(updates int) time.Duration {
			start := time.Now()
			for range updates {
				p.wait()
			}
			return time.Since(start)
		}
		if d := take(updateBurst); d != 0 {
			t.Errorf("a burst was delayed by %v", d)
		}
		if d := take(100); d != 100*updateInterval {
			t.Errorf("100 more took %v, want %v", d, 100*updateInterval)
		}
		time.Sleep(time.Hour)
		if d := take(updateBurst + 1); d != updateInterval {
			t.Errorf("after a quiet hour, one more than a burst took %v, want %v", d, updateInterval)
		}
	})
}
