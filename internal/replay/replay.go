// Package replay rejects transport messages that have been received before.
//
// UDP may reorder packets, so a receiver can't simply demand increasing
// counters. It remembers which of the most recent counters it has seen and
// rejects anything older than that. This is the algorithm of RFC 6479.
package replay

const (
	blockBits = 64
	// blockCount must be a power of two so that a block's position survives the
	// counter wrapping around the ring.
	blockCount = 128

	// WindowSize is how far behind the highest counter a message may be at most.
	// One block is always partly in the future, so it doesn't count.
	WindowSize = (blockCount - 1) * blockBits
)

// Window tracks the counters received in one session. The zero value is ready
// to use. It is not safe for concurrent use.
type Window struct {
	highest uint64
	// blocks is a ring of bitmaps. The bit for a counter is always in the same
	// place, so advancing the window only means clearing the blocks it enters.
	blocks [blockCount]uint64
}

// Accept records counter and reports whether it is new. Call it only for
// messages that have been authenticated; otherwise an attacker could advance the
// window with a forged counter and have genuine messages rejected.
func (w *Window) Accept(counter uint64) bool {
	if counter > w.highest {
		w.advance(counter)
	} else if w.highest-counter > WindowSize {
		return false
	}

	block := &w.blocks[counter/blockBits%blockCount]
	bit := uint64(1) << (counter % blockBits)
	if *block&bit != 0 {
		return false
	}
	*block |= bit
	return true
}

// advance moves the window up to counter, clearing the blocks that it enters.
func (w *Window) advance(counter uint64) {
	current, target := w.highest/blockBits, counter/blockBits
	entered := min(target-current, blockCount)
	for i := range entered {
		w.blocks[(target-i)%blockCount] = 0
	}
	w.highest = counter
}
