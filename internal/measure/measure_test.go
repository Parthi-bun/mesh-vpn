package measure

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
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
		name  string
		trips []time.Duration // The other pings are lost.
		want  Attempt
	}{
		{
			"all of the first", []time.Duration{340 * ms, 140 * ms, 80 * ms, 40 * ms, 41 * ms, 300 * ms, 39 * ms},
			Attempt{FirstAnswer: 340 * ms, RoundTrip: 41 * ms, Lost: 28},
		},
		{
			"the first one lost", []time.Duration{0, 141 * ms, 80 * ms, 40 * ms, 40 * ms, 40 * ms, 40 * ms},
			Attempt{FirstAnswer: 341 * ms, RoundTrip: 40 * ms, Lost: 29},
		},
		{
			"overtaken by the second", []time.Duration{900 * ms, 100 * ms, 40 * ms, 40 * ms, 40 * ms, 40 * ms},
			Attempt{FirstAnswer: 300 * ms, RoundTrip: 40 * ms, Lost: 29},
		},
	} {
		for _, system := range []string{"linux", "darwin"} {
			if got, err := readPings(pings(system, test.trips...), system); err != nil || got != test.want {
				t.Errorf("%s, %s: %+v (error: %v), want %+v", system, test.name, got, err, test.want)
			}
		}
	}
	twice := pings("linux", slices.Repeat([]time.Duration{40 * ms}, Pings)...)
	if got, err := readPings(twice+twice, "linux"); err != nil || got.Lost != 0 {
		t.Errorf("every answer twice: %+v, %v", got, err)
	}
	if _, err := readPings(pings("linux", 40*ms, 40*ms, 0, 0, 0, 0), "linux"); !errors.Is(err, errAnswers) {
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

// TestTable has attempts that failed. They must not disappear from the results.
func TestTable(t *testing.T) {
	const ms = time.Millisecond
	failed := Attempt{Failed: true}
	direct := Attempt{FirstAnswer: 300 * ms, RoundTrip: 40 * ms, Direct: true, Search: 120 * ms, Lost: 2}
	relayed := Attempt{FirstAnswer: 500 * ms, RoundTrip: 80 * ms, Lost: 1}
	for _, test := range []struct {
		attempts []Attempt
		want     string
	}{
		{[]Attempt{failed, direct, relayed, failed, direct}, "2 of 5 | 300 ms | 500 ms | 120 ms | 120 ms | 40 ms | 5 of 105 | 2"},
		{[]Attempt{failed, failed}, "0 of 2 | – | – | – | – | – | 0 of 0 | 2"},
	} {
		lines := strings.Split(Table("Home", "symmetric", "web", test.attempts), "\n")
		if want := "| Home | symmetric | web | " + test.want + " |"; lines[2] != want {
			t.Errorf("%q, want %q", lines[2], want)
		}
		if columns := strings.Count(lines[0], "|"); strings.Count(lines[1], "|") != columns || strings.Count(lines[2], "|") != columns {
			t.Errorf("the lines don't have the same number of columns:\n%s", strings.Join(lines, "\n"))
		}
	}
}
