//go:build lab

package lab

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/natprobe"
	"github.com/Parthi-bun/mesh-vpn/lab/netlab"
)

// startSTUN runs a STUN server with two addresses and returns the first.
func startSTUN(t *testing.T, internet *netlab.Network) netip.AddrPort {
	t.Helper()
	host := internet.Host(t)
	primary := netip.AddrPortFrom(host.IP, 3478)
	alternate := netip.AddrPortFrom(host.AddIP(t), 3479)
	server := host.Start(t, stund, "-primary", primary.String(), "-alternate", alternate.String())
	netlab.Eventually(t, 5*time.Second, func() error {
		server.CheckRunning(t)
		if !strings.Contains(server.Log(t), "msg=ready") {
			return errors.New("the STUN server isn't ready")
		}
		return nil
	})
	return primary
}

// TestNATProbe requires natprobe to recognise every kind of access. Pion's checker, which
// shares no code with it, has to agree.
func TestNATProbe(t *testing.T) {
	t.Parallel()
	for _, access := range netlab.Accesses {
		t.Run(string(access), func(t *testing.T) {
			t.Parallel()
			internet := netlab.NewInternet(t)
			server := startSTUN(t, internet)
			host := internet.Join(t, access)

			t.Run("natprobe", func(t *testing.T) {
				t.Parallel()
				report := probe(t, host, server)
				if got := report.Kind(); got != string(access) {
					t.Errorf("recognised as %q: %+v", got, report)
				}
				if access == netlab.UDPBlocked {
					return
				}
				want := natBehaviours[access]
				mapping := want.mapping.String()
				if access == netlab.Public {
					mapping = "none"
				}
				if report.Mapping != mapping || report.Filtering != want.filtering.String() {
					t.Errorf("mapping %q and filtering %q, want %q and %q",
						report.Mapping, report.Filtering, mapping, want.filtering)
				}
			})

			t.Run("pion", func(t *testing.T) {
				t.Parallel()
				output := host.Run(t, pionProbe, "-server", server.String())
				mapping, filtering := "inconclusive", "inconclusive"
				if want, ok := natBehaviours[access]; ok {
					mapping = strings.ReplaceAll(want.mapping.String(), "-", " ")
					filtering = strings.ReplaceAll(want.filtering.String(), "-", " ")
				}
				for _, want := range []string{
					fmt.Sprintf("NAT mapping behavior: %s\n", mapping),
					fmt.Sprintf("NAT filtering behavior: %s\n", filtering),
				} {
					if !strings.Contains(output, want) {
						t.Errorf("no %q in the output:\n%s", want, output)
					}
				}
				// Other problems are inconclusive as well, so make sure that it was silence.
				if access == netlab.UDPBlocked && strings.Count(output, "Timed out waiting for response") != 2 {
					t.Errorf("both tests should time out:\n%s", output)
				}
			})
		})
	}
}

// TestNATProbeUnderLoss repeats the measurement on a bad connection. A lost answer is
// easily mistaken for a filter, and here every answer comes after the next attempt.
//
// The host gets to know its router first. The system asks for the router's address only
// once per second, so two lost requests would leave the probe without any answer in time.
func TestNATProbeUnderLoss(t *testing.T) {
	t.Parallel()
	internet := netlab.NewInternet(t)
	server := startSTUN(t, internet)
	host := internet.Join(t, netlab.FullCone)
	host.Run(t, "ping", "-n", "-c", "1", "-W", "1", server.Addr().String())
	host.Impair(t, "delay", "200ms", "10ms", "loss", "10%")
	if report := probe(t, host, server); report.Kind() != string(netlab.FullCone) {
		t.Errorf("recognised as %q: %+v", report.Kind(), report)
	}
}

// TestNATProbeFindsRouters checks the path that sets a carrier-grade NAT apart.
func TestNATProbeFindsRouters(t *testing.T) {
	t.Parallel()
	internet := netlab.NewInternet(t)
	server := startSTUN(t, internet)
	report := probe(t, internet.Join(t, netlab.CarrierGrade), server)
	want := []netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("100.64.0.1")}
	if !slices.Equal(report.Routers, want) {
		t.Errorf("found routers %v, want %v", report.Routers, want)
	}
}

func probe(t *testing.T, host *netlab.Host, server netip.AddrPort) natprobe.Report {
	t.Helper()
	output := host.Run(t, natProbe, "-json", server.String())
	var report natprobe.Report
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatalf("decoding the report: %v\n%s", err, output)
	}
	return report
}
