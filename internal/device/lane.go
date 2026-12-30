package device

import "runtime"

// lane has several goroutines carry batches in the same direction. They encrypt or decrypt at the same
// time, but can't overtake each other: batches are written in the order in which they were read.
type lane struct {
	// turn belongs to whoever reads the next batch. The channel in it is closed as soon as the batch
	// before has been written.
	turn chan (<-chan struct{})
}

// batch is a load of packets that belongs to one goroutine. It is used again and again.
type batch interface {
	// read replaces the packets with new ones, as soon as there are any. It reports whether they will keep
	// this goroutine busy for longer than it takes to wake up another.
	read() (isLarge bool, err error)
	// process does what may happen at the same time as for other batches, and also before it happens for
	// earlier ones.
	process()
	// write does the rest. Batches are written in the order in which they were read.
	write()
}

func newLane() lane {
	l := lane{make(chan (<-chan struct{}), 1)}
	nothing := make(chan struct{})
	close(nothing)
	l.turn <- nothing
	return l
}

// carry reads, processes and writes batches until reading fails.
func (l lane) carry(b batch) error {
	for {
		previous := <-l.turn
		isLarge, err := b.read()
		for err == nil && !isLarge && isClosed(previous) {
			// This goroutine is faster without help.
			b.process()
			b.write()
			isLarge, err = b.read()
		}
		if err != nil {
			l.turn <- previous // The others have to notice, too.
			return err
		}

		written := make(chan struct{})
		l.turn <- written
		// Go hesitates to move a goroutine that has just been woken up to another processor. That takes
		// about as long as a batch. So the next goroutine gets this processor, and this one moves.
		runtime.Gosched()
		b.process()
		<-previous
		b.write()
		close(written)
	}
}

func isClosed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}
