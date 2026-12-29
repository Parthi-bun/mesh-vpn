package measure

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// pings returns what ping prints on a system, if some packets were lost.
func pings(system string, trips ...time.Duration) string {
	var output strings.Builder
	fmt.Fprintln(&output, "PING 10.90.0.2 (10.90.0.2) 56(84) bytes of data.")
	for i, trip := range trips {
		if trip == 0 {
			continue // It was lost.
		}
		if system == "linux" {
			i++
		}
		fmt.Fprintf(&output, "64 bytes from 10.90.0.2: icmp_seq=%d ttl=64 time=%.3f ms\n", i, trip.Seconds()*1000)
	}
	return output.String()
}

func TestReadPings(t *testing.T) {
	const ms = time.Millisecond
	for _, test := range []struct {
		name                   string
		trips                  []time.Duration
		firstAnswer, roundTrip time.Duration
	}{
		{"all answered", []time.Duration{340 * ms, 140 * ms, 80 * ms, 40 * ms, 41 * ms, 300 * ms, 39 * ms}, 340 * ms, 41 * ms},
		{"the first one lost", []time.Duration{0, 141 * ms, 80 * ms, 40 * ms, 40 * ms, 40 * ms, 40 * ms}, 341 * ms, 40 * ms},
		{"overtaken by the second", []time.Duration{900 * ms, 100 * ms, 40 * ms, 40 * ms, 40 * ms, 40 * ms}, 300 * ms, 40 * ms},
	} {
		for _, system := range []string{"linux", "darwin"} {
			firstAnswer, roundTrip, err := readPings(pings(system, test.trips...), system)
			if err != nil || firstAnswer != test.firstAnswer || roundTrip != test.roundTrip {
				t.Errorf("%s, %s: the first answer after %v, a round trip of %v (error: %v), want %v and %v",
					system, test.name, firstAnswer, roundTrip, err, test.firstAnswer, test.roundTrip)
			}
		}
	}
	if _, _, err := readPings(pings("linux", 40*ms, 40*ms, 0, 0, 0, 0), "linux"); !errors.Is(err, errAnswers) {
		t.Errorf("only two answers: %v, want %v", err, errAnswers)
	}
}

func TestPingCommand(t *testing.T) {
	const want = "ping -n -c 35 -i 0.2 10.90.0.2"
	if got := strings.Join(PingCommand(netip.MustParseAddr("10.90.0.2")), " "); got != want {
		t.Errorf("%q, want %q", got, want)
	}
}

func TestRow(t *testing.T) {
	const ms = time.Millisecond
	var attempts []Attempt
	for i := range 20 {
		n := time.Duration(i + 1)
		attempts = append(attempts, Attempt{FirstAnswer: 100 * n * ms, Direct: i%2 == 0, Search: 10 * n * ms})
	}
	if got, want := Row(attempts), "10 of 20 | 1000 ms | 1900 ms | 90 ms | 190 ms"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if got, want := Row(attempts[1:2]), "0 of 1 | 200 ms | 200 ms | – | –"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if strings.Count(Row(attempts), "|") != strings.Count(Columns, "|") {
		t.Error("a row doesn't fit its header")
	}
}
