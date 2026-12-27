package netlab

import (
	"encoding/json"
	"testing"
)

// CountIncoming counts the packets that match each of the nftables expressions. It
// counts them before routing, so that a missing route or reverse path filtering
// can't be mistaken for a packet that never arrived.
func (ns *Namespace) CountIncoming(t *testing.T, matches ...string) {
	t.Helper()
	ns.Run(t, "nft", "add", "table", "inet", "lab")
	ns.Run(t, "nft", "add", "chain", "inet", "lab", "incoming", "{ type filter hook prerouting priority raw; }")
	for _, match := range matches {
		ns.Run(t, "nft", "add", "rule", "inet", "lab", "incoming", match, "counter")
	}
}

// Incoming returns the counts so far, in the order given to CountIncoming.
func (ns *Namespace) Incoming(t *testing.T) []int {
	t.Helper()
	output := ns.Run(t, "nft", "-j", "list", "chain", "inet", "lab", "incoming")
	var ruleset struct {
		Nftables []struct {
			Rule struct {
				Expr []struct {
					Counter *struct{ Packets int }
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(output), &ruleset); err != nil {
		t.Fatalf("decoding nftables counters: %v\n%s", err, output)
	}
	var counts []int
	for _, entry := range ruleset.Nftables {
		for _, expr := range entry.Rule.Expr {
			if expr.Counter != nil {
				counts = append(counts, expr.Counter.Packets)
			}
		}
	}
	return counts
}
