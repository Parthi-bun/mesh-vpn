package device

import (
	"errors"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// road is where the batches of a test come from, and where they go.
type road struct {
	*testing.T
	// durations says how long each batch takes. Those of a millisecond or more are large.
	durations []time.Duration

	// Nothing guards these, because only one goroutine at a time may read, and only one may write.
	read    int
	written []int
	reading atomic.Bool
	writing atomic.Bool
}

var errEnd = errors.New("the road ends here")

type load struct {
	road   *road
	number int
	count  int // How many batches this one has been.
}

func (l *load) read() (isLarge bool, err error) {
	if !l.road.reading.CompareAndSwap(false, true) {
		l.road.Error("two goroutines read at the same time")
	}
	defer l.road.reading.Store(false)
	time.Sleep(time.Nanosecond) // This gives the others a chance to do something wrong.
	if l.road.read == len(l.road.durations) {
		return false, errEnd
	}
	l.number = l.road.read
	l.road.read++
	l.count++
	return l.duration() >= time.Millisecond, nil
}

func (l *load) duration() time.Duration { return l.road.durations[l.number] }

func (l *load) process() { time.Sleep(l.duration()) }

func (l *load) write() {
	if !l.road.writing.CompareAndSwap(false, true) {
		l.road.Error("two goroutines write at the same time")
	}
	defer l.road.writing.Store(false)
	time.Sleep(time.Nanosecond)
	l.road.written = append(l.road.written, l.number)
}

// use has several goroutines carry everything. It returns how many batches each one had, and how long
// it took all of them together.
func (r *road) use(goroutines int) (counts []int, took time.Duration) {
	start := time.Now()
	lane := newLane()
	loads := make([]load, goroutines)
	var carriers sync.WaitGroup
	for i := range loads {
		loads[i].road = r
		carriers.Go(func() {
			if err := lane.carry(&loads[i]); !errors.Is(err, errEnd) {
				r.Errorf("carry() = %v", err)
			}
		})
	}
	carriers.Wait()
	for i, number := range r.written {
		if number != i {
			r.Errorf("batch %d was written as number %d", number, i)
		}
	}
	if len(r.written) != len(r.durations) {
		r.Errorf("%d batches were written, want %d", len(r.written), len(r.durations))
	}
	for _, l := range loads {
		counts = append(counts, l.count)
	}
	return counts, time.Since(start)
}

func TestLaneKeepsOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		random := rand.New(rand.NewPCG(1, 2))
		r := &road{T: t}
		var sum time.Duration
		for range 1000 {
			duration := time.Duration(random.IntN(10_000)) * time.Microsecond
			r.durations = append(r.durations, duration)
			sum += duration
		}
		if _, took := r.use(4); took > sum/2 {
			t.Errorf("four goroutines took %v for %v of work", took, sum)
		}
	})
}

func TestLaneIsShared(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &road{T: t, durations: slices.Repeat([]time.Duration{time.Second}, 40)}
		counts, took := r.use(4)
		if slices.Min(counts) < 9 || took > 11*time.Second {
			t.Errorf("the goroutines had %v batches, and took %v", counts, took)
		}
	})
}

// TestSmallBatchesStayTogether has so little work in each batch that a single goroutine should do it.
func TestSmallBatchesStayTogether(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &road{T: t, durations: slices.Repeat([]time.Duration{time.Microsecond}, 40)}
		if counts, _ := r.use(4); slices.Max(counts) != 40 {
			t.Errorf("the goroutines had %v batches, want one to have all", counts)
		}
	})
}

// TestSmallBatchBehindLargeOne has goroutines wait with a small batch until the large one before it has
// been written. Meanwhile, others have to be able to read.
func TestSmallBatchBehindLargeOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &road{T: t, durations: slices.Repeat([]time.Duration{time.Second, time.Microsecond}, 20)}
		if _, took := r.use(4); took > 11*time.Second {
			t.Errorf("the goroutines took %v, although they can carry two large batches at a time", took)
		}
	})
}
