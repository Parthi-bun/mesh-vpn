package device

import "iter"

// runs divides a slice into parts that are as long as possible. Whether the next element belongs to
// the same part is up to a function, which sees all elements before it.
func runs[E any](s []E, belongs func(run []E, next E) bool) iter.Seq[[]E] {
	return func(yield func([]E) bool) {
		for len(s) > 0 {
			end := 1
			for end < len(s) && belongs(s[:end], s[end]) {
				end++
			}
			if !yield(s[:end:end]) {
				return
			}
			s = s[end:]
		}
	}
}
