package replay

import (
	"encoding/binary"
	"math"
	"testing"
)

func TestAccept(t *testing.T) {
	type step struct {
		counter uint64
		want    bool
	}
	tests := map[string][]step{
		"in order":               {{0, true}, {1, true}, {2, true}},
		"first counter repeats":  {{0, true}, {0, false}},
		"reordered":              {{5, true}, {3, true}, {4, true}, {3, false}, {5, false}},
		"oldest in the window":   {{WindowSize, true}, {0, true}, {0, false}},
		"just behind the window": {{WindowSize + 1, true}, {0, false}},
		"jump past the whole ring": {
			{7, true}, {7 + blockBits*blockCount, true}, {7, false},
			{7 + blockBits*blockCount, false}, {8 + blockBits, true},
		},
		"jump of many rings": {{1, true}, {1 << 40, true}, {1<<40 - 1, true}, {1 << 40, false}},
		"near the largest counter": {
			{math.MaxUint64 - 1, true}, {math.MaxUint64, true}, {math.MaxUint64, false},
			{math.MaxUint64 - WindowSize - 1, false}, {math.MaxUint64 - WindowSize, true},
		},
	}
	for name, steps := range tests {
		t.Run(name, func(t *testing.T) {
			var w Window
			for i, s := range steps {
				if got := w.Accept(s.counter); got != s.want {
					t.Fatalf("step %d: Accept(%d) = %v, want %v", i, s.counter, got, s.want)
				}
			}
		})
	}
}

// reference is an obviously correct replay window that never forgets anything.
type reference struct {
	highest uint64
	seen    map[uint64]bool
}

func (r *reference) accept(counter uint64) bool {
	tooOld := counter < r.highest && r.highest-counter > WindowSize
	if tooOld || r.seen[counter] {
		return false
	}
	r.seen[counter] = true
	r.highest = max(r.highest, counter)
	return true
}

// FuzzAgainstReference feeds the same counters to Window and to the reference.
// Each pair of input bytes is a signed step from the highest counter so far,
// scaled so that steps cross blocks, the window and the whole ring.
func FuzzAgainstReference(f *testing.F) {
	f.Add([]byte{0, 1, 0, 1, 0xff, 0xff}, uint8(0))
	f.Add([]byte{0x7f, 0xff, 0x80, 0x00, 0x00, 0x00}, uint8(3))
	f.Fuzz(func(t *testing.T, steps []byte, scale uint8) {
		var w Window
		r := reference{seen: make(map[uint64]bool)}
		for ; len(steps) >= 2; steps = steps[2:] {
			step := int64(int16(binary.BigEndian.Uint16(steps))) << (scale % 16)
			counter := r.highest + uint64(step)
			if got, want := w.Accept(counter), r.accept(counter); got != want {
				t.Fatalf("Accept(%d) with highest %d = %v, want %v", counter, r.highest, got, want)
			}
		}
	})
}
