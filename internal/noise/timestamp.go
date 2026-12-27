package noise

import (
	"bytes"
	"encoding/binary"
	"time"
)

// TimestampSize is the size of an encoded [Timestamp].
const TimestampSize = 12

const (
	// tai64Epoch is the TAI64 label of the Unix epoch: 2^62, plus the ten seconds
	// by which atomic time was already ahead of UTC in 1970.
	tai64Epoch = 1<<62 + 10

	// timestampGranularity hides the exact time, which could otherwise help
	// timing attacks. It must stay well below the interval between handshakes.
	timestampGranularity = 1 << 24 * time.Nanosecond
)

// Timestamp is a moment in TAI64N format. Its bytes sort in time order.
//
// Each initiation carries one, and a responder only accepts a peer's newest, so
// a recorded initiation is useless to an attacker.
type Timestamp [TimestampSize]byte

// TimestampAt converts t, rounding it down by up to 17 milliseconds.
func TimestampAt(t time.Time) Timestamp {
	nanoseconds := t.Nanosecond() - t.Nanosecond()%int(timestampGranularity)
	var ts Timestamp
	binary.BigEndian.PutUint64(ts[:8], uint64(tai64Epoch+t.Unix()))
	binary.BigEndian.PutUint32(ts[8:], uint32(nanoseconds))
	return ts
}

// After reports whether ts is later than other.
func (ts Timestamp) After(other Timestamp) bool { return bytes.Compare(ts[:], other[:]) > 0 }
