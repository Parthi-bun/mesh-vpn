package main

import (
	"slices"
	"testing"
	"time"
)

func TestReadPings(t *testing.T) {
	trips, err := readPings(`PING 10.1.0.2 (10.1.0.2) 56(84) bytes of data.
64 bytes from 10.1.0.2: icmp_seq=1 ttl=64 time=0.081 ms
64 bytes from 10.1.0.2: icmp_seq=3 ttl=64 time=12.5 ms

--- 10.1.0.2 ping statistics ---
3 packets transmitted, 2 received, 33.3333% packet loss, time 10ms
`)
	if want := []float64{81, 12500}; err != nil || !slices.Equal(trips, want) {
		t.Errorf("readPings() = %v, %v; want %v", trips, err, want)
	}
	if _, err := readPings("3 packets transmitted, 0 received"); err == nil {
		t.Error("readPings() accepts an output without answers")
	}
}

func TestReadBusy(t *testing.T) {
	// 10 + 20 + 30 + 60 + 70 hundredths. The computer was idle for 40, and waited for a disk for 50.
	busy, err := readBusy("cpu  10 20 30 40 50 60 70 80 90 100\ncpu0 1 2 3 4 5 6 7 8 9 10\n")
	if want := 1900 * time.Millisecond; err != nil || busy != want {
		t.Errorf("readBusy() = %v, %v; want %v", busy, err, want)
	}
	for _, invalid := range []string{"", "cpu 1 2 3", "intr 1 2 3 4 5 6 7", "cpu 1 2 x 4 5 6 7"} {
		if _, err := readBusy(invalid); err == nil {
			t.Errorf("readBusy(%q) reports no error", invalid)
		}
	}
}

func TestPercentile(t *testing.T) {
	values := []float64{5, 1, 4, 2, 3}
	for percent, want := range map[int]float64{1: 1, 20: 1, 21: 2, 50: 3, 99: 5, 100: 5} {
		if got := percentile(values, percent); got != want {
			t.Errorf("percentile(%d) = %v, want %v", percent, got, want)
		}
	}
}

func TestQuote(t *testing.T) {
	m := &machine{enter: []string{"sh", "-c"}}
	for _, text := range []string{"plain", "two words", `it's "quoted"`, "$HOME `date` \\ *", ""} {
		if got, err := m.run(t.Context(), `printf %s "$1"`, text); err != nil || got != text {
			t.Errorf("a script received %q instead of %q (%v)", got, text, err)
		}
	}
}

func TestCleanUpInReverse(t *testing.T) {
	m := &machine{enter: []string{"sh", "-c"}, files: t.TempDir()}
	for _, name := range []string{"first", "second"} {
		m.atEnd(`echo "$1" >>"$2/order"`, name, m.files)
	}
	if err := m.cleanUp(); err != nil {
		t.Fatal(err)
	}
	if got, err := m.run(t.Context(), `cat "$1/order"`, m.files); err != nil || got != "second\nfirst\n" {
		t.Errorf("cleaned up in the order %q (%v)", got, err)
	}
}
