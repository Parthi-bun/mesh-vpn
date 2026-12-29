//go:build lab

package lab

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"meshvpn/internal/measure"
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

// TestMatrix finds out which kinds of access can connect directly. The answer has to be the
// same in every round, and the same as in the documentation.
func TestMatrix(t *testing.T) {
	if testing.Short() {
		t.Skip("takes a while")
	}
	var mu sync.Mutex
	attempts := make(map[pair][]measure.Attempt)
	t.Run("round", func(t *testing.T) {
		for i := range *rounds {
			t.Run(strconv.Itoa(i+1), func(t *testing.T) {
				t.Parallel()
				results := make(map[pair][]measure.Attempt)
				for p, result := range connectEveryPair(t) {
					results[p] = []measure.Attempt{result}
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
func connectEveryPair(t *testing.T) map[pair]measure.Attempt {
	t.Helper()
	const (
		directTrip, relayedTrip = 4 * accessDelay, 8 * accessDelay
		// If only one direction were direct, the difference would be twice as much as this.
		tolerance = accessDelay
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
				out, _ := first[a].Try(measure.PingCommand(second[b].ip)...)
				mu.Lock()
				outputs[pair{a, b}] = out
				mu.Unlock()
			})
		}
	}
	pinging.Wait()

	results := make(map[pair]measure.Attempt)
	for p, out := range outputs {
		if !strings.Contains(out, fmt.Sprintf("%d received", measure.Pings)) {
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
		firstAnswer, roundTrip, err := measure.ReadPings(out)
		if err != nil {
			t.Fatalf("%s and %s: %v\n%s", p.a, p.b, err, out)
		}
		if roundTrip < wantTrip || roundTrip >= wantTrip+tolerance {
			t.Errorf("%s and %s: the last round trips took %v, want %v (direct: %t)", p.a, p.b, roundTrip, wantTrip, there.Direct.IsValid())
		}
		results[p] = measure.Attempt{
			FirstAnswer: firstAnswer,
			RoundTrip:   roundTrip,
			Direct:      there.Direct.IsValid(),
			Search:      max(there.Search, back.Search),
		}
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

// outcomeTable shows which pairs have connected directly. It has the same format as the table
// in the documentation.
func outcomeTable(attempts map[pair][]measure.Attempt) string {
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

func outcome(attempts []measure.Attempt) string {
	direct := 0
	for _, attempt := range attempts {
		if attempt.Direct {
			direct++
		}
	}
	switch direct {
	case 0:
		return "relay"
	case len(attempts):
		return "direct"
	default:
		return fmt.Sprintf("direct in %d of %d", direct, len(attempts))
	}
}

// detailTable shows how long it took to connect.
func detailTable(attempts map[pair][]measure.Attempt) string {
	var table strings.Builder
	fmt.Fprintf(&table, "| Pair | %s |\n|---|---|---|---|---|---|\n", measure.Columns)
	for i, a := range netlab.Accesses {
		for _, b := range netlab.Accesses[i:] {
			fmt.Fprintf(&table, "| %s, %s | %s |\n", title(a), title(b), measure.Row(attempts[pair{a, b}]))
		}
	}
	return table.String()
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
