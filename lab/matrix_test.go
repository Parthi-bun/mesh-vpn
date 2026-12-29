//go:build lab

package lab

import (
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"meshvpn/lab/netlab"
)

var (
	rounds = flag.Int("rounds", 1, "how often TestMatrix connects every pair, and TestMove moves there and back")
	report = flag.String("report", "", "where these two add their measurements, as Markdown")
)

// accessDelay is how long a packet takes between any computer and the internet, where a test
// cares about time. A round trip takes four times as long on a direct path, and eight times
// through the relay.
const accessDelay = 10 * time.Millisecond

// pair is two kinds of access, in the order of netlab.Accesses.
type pair struct{ a, b netlab.Access }

// attempt is what happened when two members sent something to each other for the first time.
type attempt struct {
	firstAnswer time.Duration
	direct      bool
	search      time.Duration // Until there was a direct path, if there is one.
}

// TestMatrix finds out which kinds of access can connect directly. The answer has to be the
// same in every round, and the same as in the documentation.
func TestMatrix(t *testing.T) {
	if testing.Short() {
		t.Skip("takes a while")
	}
	var mu sync.Mutex
	attempts := make(map[pair][]attempt)
	t.Run("round", func(t *testing.T) {
		for i := range *rounds {
			t.Run(strconv.Itoa(i+1), func(t *testing.T) {
				t.Parallel()
				results := make(map[pair][]attempt)
				for p, result := range connectEveryPair(t) {
					results[p] = []attempt{result}
				}
				// If this fails, the log will contain the state of every router.
				mustBeDocumented(t, outcomeTable(results))
				mu.Lock()
				defer mu.Unlock()
				for p, result := range results {
					attempts[p] = append(attempts[p], result...)
				}
			})
		}
	})
	outcomes, details := outcomeTable(attempts), detailTable(attempts)
	t.Logf("%s\n%s", outcomes, details)
	if *report != "" {
		appendTo(t, *report, fmt.Sprintf("## Which nodes can connect directly?\n\n%s\n%d attempts for each pair:\n\n%s", outcomes, *rounds, details))
	}
}

func mustBeDocumented(t *testing.T, table string) {
	t.Helper()
	for _, file := range []string{"../README.md", "../docs/nat-matrix.md"} {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(text), table) {
			t.Errorf("%s has a different table than this:\n%s", file, table)
		}
	}
}

// connectEveryPair builds a mesh with two members for every kind of access, so that each pair
// of kinds has two members that haven't been in touch before.
func connectEveryPair(t *testing.T) map[pair]attempt {
	t.Helper()
	const (
		directTrip, relayedTrip = 4 * accessDelay, 8 * accessDelay
		// If only one direction were direct, the difference would be twice as much as this.
		tolerance = accessDelay
		// Pings go on for longer than an unsuccessful search for a direct path.
		pings, interval = 35, "0.2"
	)
	h := newHeadquarters(t)
	h.setPolicy(t, allowPing)
	first, second := make(map[netlab.Access]*member), make(map[netlab.Access]*member)
	for i, access := range netlab.Accesses {
		first[access] = h.joinFrom(t, h.internet.Join(t, access), fmt.Sprintf("first-%d", i))
		second[access] = h.joinFrom(t, h.internet.Join(t, access), fmt.Sprintf("second-%d", i))
	}
	h.Impair(t, "delay", accessDelay.String())
	for _, access := range netlab.Accesses {
		for _, m := range []*member{first[access], second[access]} {
			m.Impair(t, "delay", accessDelay.String())
			m.mustKnow(t, 2*len(netlab.Accesses)-1)
		}
	}

	outputs := make(map[pair]string)
	var mu sync.Mutex
	var pinging sync.WaitGroup
	for i, a := range netlab.Accesses {
		for _, b := range netlab.Accesses[i:] {
			pinging.Go(func() {
				// An error is part of the output.
				out, _ := first[a].Try("ping", "-n", "-c", strconv.Itoa(pings), "-i", interval, "-W", "5", second[b].ip.String())
				mu.Lock()
				outputs[pair{a, b}] = out
				mu.Unlock()
			})
		}
	}
	pinging.Wait()

	results := make(map[pair]attempt)
	for p, out := range outputs {
		if !strings.Contains(out, fmt.Sprintf("%d received", pings)) {
			t.Errorf("%s and %s: not every ping was answered:\n%s", p.a, p.b, out)
			continue
		}
		there, back := first[p.a].peer(t, second[p.b]), second[p.b].peer(t, first[p.a])
		if !there.PostQuantum || !back.PostQuantum {
			t.Errorf("%s and %s: missing post-quantum data session", p.a, p.b)
		}
		if there.Direct.IsValid() != back.Direct.IsValid() {
			t.Errorf("%s and %s: only one of them uses a direct path", p.a, p.b)
		}
		// What the members say about their path has to agree with how long the packets take.
		wantTrip := relayedTrip
		if there.Direct.IsValid() {
			wantTrip = directTrip
		}
		if trip := finalTrip(t, out); trip < wantTrip || trip >= wantTrip+tolerance {
			t.Errorf("%s and %s: the last round trips took %v, want %v (direct: %t)", p.a, p.b, trip, wantTrip, there.Direct.IsValid())
		}
		results[p] = attempt{firstAnswer(t, out), there.Direct.IsValid(), max(there.Search, back.Search)}
	}
	return results
}

// mustKnow waits until a member is ready to talk to a number of others.
func (m *member) mustKnow(t *testing.T, count int) {
	t.Helper()
	netlab.Eventually(t, 10*time.Second, func() error {
		status := m.status(t)
		online := 0
		for _, peer := range status.Peers {
			if peer.Online {
				online++
			}
		}
		if !status.Relay || online != count {
			return fmt.Errorf("%s knows %d others, want %d (relay: %t)", m.name, online, count, status.Relay)
		}
		return nil
	})
}

var pingAnswer = regexp.MustCompile(`icmp_seq=([0-9]+) .*time=([0-9.]+) ms`)

// roundTrips returns how long it took to answer each ping.
func roundTrips(t *testing.T, pingOutput string) []time.Duration {
	t.Helper()
	trips := make(map[int]time.Duration)
	for _, match := range pingAnswer.FindAllStringSubmatch(pingOutput, -1) {
		number, err := strconv.Atoi(match[1])
		if err != nil {
			t.Fatal(err)
		}
		if trips[number], err = time.ParseDuration(match[2] + "ms"); err != nil {
			t.Fatal(err)
		}
	}
	var sorted []time.Duration
	for _, number := range slices.Sorted(maps.Keys(trips)) {
		sorted = append(sorted, trips[number])
	}
	if len(sorted) < 5 {
		t.Fatalf("unknown output of ping:\n%s", pingOutput)
	}
	return sorted
}

func firstAnswer(t *testing.T, pingOutput string) time.Duration {
	t.Helper()
	return roundTrips(t, pingOutput)[0]
}

// finalTrip returns a typical round trip at the end, when the path has been chosen.
func finalTrip(t *testing.T, pingOutput string) time.Duration {
	t.Helper()
	trips := roundTrips(t, pingOutput)
	last := trips[len(trips)-5:]
	slices.Sort(last)
	return last[len(last)/2]
}

// outcomeTable shows which pairs have connected directly. It has the same format as the table
// in the documentation.
func outcomeTable(attempts map[pair][]attempt) string {
	var table strings.Builder
	table.WriteString("| |")
	for _, access := range netlab.Accesses {
		fmt.Fprintf(&table, " %s |", title(access))
	}
	table.WriteString("\n|" + strings.Repeat("---|", len(netlab.Accesses)+1) + "\n")
	for i, a := range netlab.Accesses {
		fmt.Fprintf(&table, "| **%s** |%s", title(a), strings.Repeat(" |", i))
		for _, b := range netlab.Accesses[i:] {
			fmt.Fprintf(&table, " %s |", outcome(attempts[pair{a, b}]))
		}
		table.WriteString("\n")
	}
	return table.String()
}

func outcome(attempts []attempt) string {
	switch direct := len(searches(attempts)); direct {
	case 0:
		return "relay"
	case len(attempts):
		return "direct"
	default:
		return fmt.Sprintf("direct in %d of %d", direct, len(attempts))
	}
}

// detailTable shows how long it took to connect.
func detailTable(attempts map[pair][]attempt) string {
	var table strings.Builder
	table.WriteString("| Pair | Direct | First answer: median | 95% | Direct path: median | 95% |\n|---|---|---|---|---|---|\n")
	for i, a := range netlab.Accesses {
		for _, b := range netlab.Accesses[i:] {
			of := attempts[pair{a, b}]
			var answers []time.Duration
			for _, attempt := range of {
				answers = append(answers, attempt.firstAnswer)
			}
			direct := searches(of)
			fmt.Fprintf(&table, "| %s, %s | %d of %d | %s | %s | %s | %s |\n", title(a), title(b), len(direct), len(of),
				percentile(answers, 50), percentile(answers, 95), percentile(direct, 50), percentile(direct, 95))
		}
	}
	return table.String()
}

// searches returns how long it took to find each direct path.
func searches(attempts []attempt) []time.Duration {
	var found []time.Duration
	for _, attempt := range attempts {
		if attempt.direct {
			found = append(found, attempt.search)
		}
	}
	return found
}

// percentile returns the shortest duration that the given percentage of them doesn't exceed.
func percentile(durations []time.Duration, percent int) string {
	if len(durations) == 0 {
		return "–"
	}
	sorted := slices.Sorted(slices.Values(durations))
	index := (len(sorted)*percent+99)/100 - 1
	return fmt.Sprintf("%d ms", sorted[index].Milliseconds())
}

func title(access netlab.Access) string {
	if access == netlab.UDPBlocked {
		return "UDP blocked"
	}
	return strings.ToUpper(string(access[:1])) + string(access[1:])
}

func appendTo(t *testing.T, file, text string) {
	t.Helper()
	f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString(text)
	if err := errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}
}
