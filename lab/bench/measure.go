package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// connection is a VPN that connects two computers.
type connection struct {
	vpn            string
	client, server *machine
	address        string // The server's address inside the VPN.
}

type result struct {
	value float64
	unit  string
}

// benchmark is something to measure. It uses the connection for as long as it is told to, or for a
// fixed time if that is enough.
type benchmark struct {
	name    string
	measure func(connection, context.Context, time.Duration) ([]result, error)
}

var benchmarks = []benchmark{
	{"Idle", connection.idle},
	{"TCP", connection.tcp},
	{"SmallPackets", connection.smallPackets},
}

// idle measures how long a packet takes to the server and back if there is nothing else to do.
func (c connection) idle(ctx context.Context, _ time.Duration) ([]result, error) {
	trips, err := c.ping(ctx, 2*time.Second)
	if err != nil {
		return nil, err
	}
	return []result{{percentile(trips, 50), "µs/ping"}, {percentile(trips, 99), "p99-µs/ping"}}, nil
}

// tcp measures how much a single TCP connection can carry, how much time that takes on all CPUs of
// both computers, and how long other packets have to wait meanwhile.
func (c connection) tcp(ctx context.Context, length time.Duration) ([]result, error) {
	before, err := c.busy(ctx)
	if err != nil {
		return nil, err
	}
	var trips []float64
	var pingErr error
	pinged := make(chan struct{})
	go func() {
		defer close(pinged)
		trips, pingErr = c.ping(ctx, length)
	}()
	report, err := c.iperf(ctx, length)
	<-pinged
	if err := errors.Join(err, pingErr); err != nil {
		return nil, err
	}
	after, err := c.busy(ctx)
	if err != nil {
		return nil, err
	}
	received := report.End.Received
	gigabits := received.Bytes * 8 / 1e9
	return []result{
		{gigabits / received.Seconds, "Gbit/s"},
		{(after - before).Seconds() / gigabits, "cpu-s/Gbit"},
		{percentile(trips, 50), "busy-µs/ping"},
	}, nil
}

// smallPackets measures how many packets arrive if the client sends as many as it can. If hardly any are
// lost, the VPN could carry even more. Their size is typical for a phone call.
func (c connection) smallPackets(ctx context.Context, length time.Duration) ([]result, error) {
	report, err := c.iperf(ctx, length, "--udp", "--bitrate", "0", "--length", "160")
	if err != nil {
		return nil, err
	}
	sum := report.End.Sum
	return []result{
		{(sum.Packets - sum.Lost) / sum.Seconds, "packets/s"},
		{sum.Packets / sum.Seconds, "sent-packets/s"},
	}, nil
}

// report is what iperf3 prints, as far as it is needed here.
type report struct {
	Error string
	End   struct {
		Received struct{ Bytes, Seconds float64 } `json:"sum_received"` // For TCP.
		Sum      struct {
			Packets float64
			Lost    float64 `json:"lost_packets"`
			Seconds float64
		} // For UDP.
	}
}

// iperf sends data from the client to the server.
func (c connection) iperf(ctx context.Context, length time.Duration, options ...string) (report, error) {
	var r report
	args := append([]string{c.address, strconv.Itoa(int(length.Seconds()))}, options...)
	output, err := c.client.run(ctx, `address=$1; seconds=$2; shift 2
		iperf3 --client "$address" --time "$seconds" --json "$@"`, args...)
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal([]byte(output), &r); err != nil {
		return r, fmt.Errorf("output of iperf3: %w", err)
	}
	if r.Error != "" {
		return r, fmt.Errorf("iperf3: %s", r.Error)
	}
	return r, nil
}

// pingInterval leaves ping enough time to sleep until the next packet. For less than about 10 ms, it keeps a
// processor busy instead, and the VPNs would have to do without that.
const pingInterval = 20 * time.Millisecond

var pingAnswer = regexp.MustCompile(`time=([0-9.]+) ms`)

// ping returns how many microseconds each packet took to the server and back.
func (c connection) ping(ctx context.Context, length time.Duration) ([]float64, error) {
	output, err := c.client.run(ctx, `ping -n -i "$1" -c "$2" "$3"`,
		strconv.FormatFloat(pingInterval.Seconds(), 'f', -1, 64), strconv.Itoa(int(length/pingInterval)), c.address)
	if err != nil {
		return nil, err
	}
	return readPings(output)
}

func readPings(output string) ([]float64, error) {
	var trips []float64
	for _, match := range pingAnswer.FindAllStringSubmatch(output, -1) {
		milliseconds, err := strconv.ParseFloat(match[1], 64)
		if err != nil {
			return nil, err
		}
		trips = append(trips, milliseconds*1000)
	}
	if len(trips) == 0 {
		return nil, errors.New("no answers to pings")
	}
	return trips, nil
}

// percentile returns the lowest value that the given percentage of them doesn't exceed.
func percentile(values []float64, percent int) float64 {
	sorted := slices.Sorted(slices.Values(values))
	return sorted[(len(sorted)*percent+99)/100-1]
}

// busy returns for how long the CPUs of both computers have been busy since they were started.
func (c connection) busy(ctx context.Context) (time.Duration, error) {
	var total time.Duration
	for _, m := range c.computers() {
		output, err := m.run(ctx, `cat /proc/stat`)
		if err != nil {
			return 0, err
		}
		busy, err := readBusy(output)
		if err != nil {
			return 0, err
		}
		total += busy
	}
	return total, nil
}

// computers returns a machine for each computer, since two namespaces share one.
func (c connection) computers() []*machine {
	if c.client.host == "" {
		return []*machine{c.client}
	}
	return []*machine{c.client, c.server}
}

// readBusy adds up the time that all CPUs together have spent on anything, from the first line of
// /proc/stat. It contains hundredths of a second for: user, nice, system, idle, iowait, irq, softirq,
// and then some that are included in the others, or that belong to other virtual machines.
func readBusy(stat string) (time.Duration, error) {
	line, _, _ := strings.Cut(stat, "\n")
	fields := strings.Fields(line)
	if len(fields) < 8 || fields[0] != "cpu" {
		return 0, fmt.Errorf("unexpected line in /proc/stat: %q", line)
	}
	var total time.Duration
	for _, i := range []int{1, 2, 3, 6, 7} {
		n, err := strconv.ParseInt(fields[i], 10, 64)
		if err != nil {
			return 0, err
		}
		total += time.Duration(n) * 10 * time.Millisecond
	}
	return total, nil
}

// describe prints what kind of computers these are. Benchstat repeats it above its tables.
func (c connection) describe(ctx context.Context, output io.Writer) error {
	for _, m := range []*machine{c.client, c.server} {
		description, err := m.run(ctx, `
			echo "$(lscpu | sed -n 's/^Model name: *//p' | head -n 1), $(nproc) CPUs, Linux $(uname -r) $(uname -m)"`)
		if err != nil {
			return err
		}
		fmt.Fprintf(output, "%s: %s", m.role, description)
	}
	return nil
}
