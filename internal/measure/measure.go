// Package measure describes how quickly the members of a mesh connect. The lab and real networks
// use the same measurements, so that their results can be compared.
package measure

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"time"
)

// Attempt is what happened when two members sent something to each other for the first time.
type Attempt struct {
	Failed      bool          // Nothing got through, or almost nothing. The rest is zero then.
	FirstAnswer time.Duration // Until the first ping was answered.
	RoundTrip   time.Duration // A typical one at the end, when the path has been chosen.
	Lost        int           // Pings without an answer.
	Direct      bool
	Search      time.Duration // Until there was a direct path, if there is one.
}

const (
	// Pings go on for longer than an unsuccessful search for a direct path.
	Pings        = 35
	pingInterval = 200 * time.Millisecond

	// finalPings are the last ones, which show what the final path is like.
	finalPings = 5
)

var (
	pingAnswer = regexp.MustCompile(`icmp_seq=([0-9]+) .*time=([0-9.]+) ms`)
	errAnswers = errors.New("too few answers")
)

// PingCommand returns the command for an attempt, which is the same on all systems.
func PingCommand(address netip.Addr) []string {
	interval := strconv.FormatFloat(pingInterval.Seconds(), 'f', -1, 64)
	return []string{"ping", "-n", "-c", strconv.Itoa(Pings), "-i", interval, address.String()}
}

// ReadPings reads the output of that command. It doesn't show which path the packets have taken, so
// that part of the attempt is missing.
func ReadPings(output string) (Attempt, error) { return readPings(output, runtime.GOOS) }

func readPings(output, system string) (Attempt, error) {
	var attempt Attempt
	first := 1
	if system == "darwin" {
		first = 0
	}
	var trips []time.Duration
	answers := make(map[int]bool)
	for _, match := range pingAnswer.FindAllStringSubmatch(output, -1) {
		number, err := strconv.Atoi(match[1])
		if err != nil {
			return attempt, err
		}
		trip, err := time.ParseDuration(match[2] + "ms")
		if err != nil {
			return attempt, err
		}
		// If the first ping got lost, a later one may bring the first answer.
		answered := time.Duration(number-first)*pingInterval + trip
		if len(trips) == 0 || answered < attempt.FirstAnswer {
			attempt.FirstAnswer = answered
		}
		trips = append(trips, trip)
		answers[number] = true
	}
	if len(trips) < finalPings {
		return Attempt{}, fmt.Errorf("%w to %d pings: %d", errAnswers, Pings, len(trips))
	}
	attempt.RoundTrip = percentile(trips[len(trips)-finalPings:], 50)
	attempt.Lost = Pings - len(answers)
	return attempt, nil
}

// Columns is the header for a Row in a Markdown table, without the bars at both ends.
const Columns = "Direct | First answer: median | 95% | Direct path: median | 95%"

// Row summarises several attempts.
func Row(attempts []Attempt) string {
	var answers, searches []time.Duration
	for _, attempt := range succeeded(attempts) {
		answers = append(answers, attempt.FirstAnswer)
		if attempt.Direct {
			searches = append(searches, attempt.Search)
		}
	}
	return fmt.Sprintf("%d of %d | %s | %s | %s | %s", len(searches), len(attempts),
		Percentile(answers, 50), Percentile(answers, 95), Percentile(searches, 50), Percentile(searches, 95))
}

// Table describes attempts in a real network, where more can go wrong than in the lab. The kind of
// NAT is the one of this computer.
func Table(network, nat, peer string, attempts []Attempt) string {
	good := succeeded(attempts)
	var trips []time.Duration
	lost := 0
	for _, attempt := range good {
		trips = append(trips, attempt.RoundTrip)
		lost += attempt.Lost
	}
	return fmt.Sprintf("| Network | NAT | To | %s | Round trip | Lost pings | Failed attempts |\n"+
		"|---|---|---|---|---|---|---|---|---|---|---|\n"+
		"| %s | %s | %s | %s | %s | %d of %d | %d |\n",
		Columns, network, nat, peer, Row(attempts), Percentile(trips, 50),
		lost, len(good)*Pings, len(attempts)-len(good))
}

func succeeded(attempts []Attempt) []Attempt {
	return slices.DeleteFunc(slices.Clone(attempts), func(attempt Attempt) bool { return attempt.Failed })
}

// Percentile returns the shortest duration that the given percentage of them doesn't exceed, in
// the format of the tables.
func Percentile(durations []time.Duration, percent int) string {
	if len(durations) == 0 {
		return "–"
	}
	return fmt.Sprintf("%d ms", percentile(durations, percent).Milliseconds())
}

func percentile(durations []time.Duration, percent int) time.Duration {
	sorted := slices.Sorted(slices.Values(durations))
	return sorted[(len(sorted)*percent+99)/100-1]
}
