package main

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"
)

// What the CPUs spend time on during a transfer, apart from the work of the VPN.
const (
	idle    = "idle"
	program = "iperf3" // This includes the TCP connection, up to the interface of the VPN.
)

// purposes divide the work of a VPN. A sample belongs to the first one that has a part of a function's
// name in the call stack. The names come from this VPN, wireguard-go and the kernel. The only file that
// either of the first two uses is the TUN device.
var purposes = []struct {
	name  string
	parts []string
}{
	{"encryption", []string{"chacha", "poly1305"}},
	// For the next three, the kernel does most of the work. A packet that is written to a TUN device,
	// or sent through the virtual cable, goes all the way to the socket of whoever receives it.
	{"read-TUN", []string{"os.(*File).Read", "tun.(*queue).read", "tun.(*NativeTun).Read"}},
	{"write-TUN", []string{"os.(*File).Write", "tun.(*queue).write", "tun.(*NativeTun).Write", "wg_packet_rx_poll"}},
	{"send", []string{"net.(*UDPConn).Write", "conn.(*StdNetBind).Send", "wg_socket_send"}},
	{"receive", []string{"net.(*UDPConn).Read", "conn.(*StdNetBind).receiveIP", "net_rx_action"}},
	{"filter-and-routes", []string{"internal/filter.", "allowedips.", "AllowedIPs"}},
	{"memory", []string{"runtime.mallocgc", "runtime.gc", "runtime.bgsweep", "sync.(*Pool)"}},
	{"switches", []string{"runtime.schedule", "runtime.findRunnable", "runtime.mcall", "runtime.goready", "runtime.wakep", "futex", "epoll", "schedule"}},
	{"rest", []string{""}},
}

const samplesPerSecond = 999 // Not in step with anything that happens every millisecond.

// profile measures what the CPUs of both computers do while a TCP connection carries as much as it can.
func (c connection) profile(ctx context.Context, length time.Duration) ([]result, error) {
	var transfer report
	var transferErr error
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		transfer, transferErr = c.iperf(ctx, length+4*time.Second)
	}()
	time.Sleep(time.Second) // The connection needs a moment to become fast.
	err := c.record(ctx, length)
	select {
	case <-finished:
		err = errors.Join(err, errors.New("perf has started so late that the transfer was over too soon"))
	default:
		<-finished
	}
	if err := errors.Join(err, transferErr); err != nil {
		return nil, err
	}
	samples, err := c.samples(ctx)
	if err != nil {
		return nil, err
	}

	received := transfer.End.Received
	gigabits := received.Bytes * 8 / 1e9 / received.Seconds * length.Seconds()
	perGigabit := func(name string) result {
		return result{float64(samples[name]) / samplesPerSecond * 1000 / gigabits, name + "-ms/Gbit"}
	}
	results := []result{perGigabit(program)}
	for _, p := range purposes {
		results = append(results, perGigabit(p.name))
	}
	return results, nil
}

// record has perf look at every CPU many times a second.
func (c connection) record(ctx context.Context, length time.Duration) error {
	_, err := c.onComputers(ctx, `
		perf record --all-cpus --event cpu-clock --freq "$2" --call-graph fp --output "$1/perf.data" \
			-- sleep "$3" >/dev/null`,
		strconv.Itoa(samplesPerSecond), strconv.Itoa(int(length.Seconds())))
	return err
}

// samples counts for how many samples of the last recording each purpose was the reason.
func (c connection) samples(ctx context.Context) (map[string]int, error) {
	outputs, err := c.onComputers(ctx, `perf script --input "$1/perf.data" --fields comm,ip,sym`)
	counts := make(map[string]int)
	for _, output := range outputs {
		// Every sample is the name of a thread, and a call stack with a line for each function.
		for text := range strings.SplitSeq(output, "\n\n") {
			thread, stack, _ := strings.Cut(strings.TrimSpace(text), "\n")
			counts[purposeOf(strings.TrimSpace(thread), stack)]++
		}
	}
	return counts, err
}

// onComputers runs a script on all computers at the same time, and returns what it has printed there. $1
// is the machine's directory for files, and the arguments come after that.
func (c connection) onComputers(ctx context.Context, script string, args ...string) ([]string, error) {
	machines := c.computers()
	outputs, problems := make([]string, len(machines)), make([]error, len(machines))
	var scripts sync.WaitGroup
	for i, m := range machines {
		scripts.Go(func() { outputs[i], problems[i] = m.run(ctx, script, append([]string{m.files}, args...)...) })
	}
	scripts.Wait()
	return outputs, errors.Join(problems...)
}

// purposeOf returns the reason why a thread was busy.
func purposeOf(thread, stack string) string {
	kind, _, _ := strings.Cut(thread, "/")
	switch kind {
	case "swapper": // The thread of a CPU that has nothing to do. Interrupts use it nevertheless.
		if !strings.Contains(stack, "softirq") {
			return idle
		}
	case "meshd", "wireguard-go", "kworker", "ksoftirqd", "napi":
	default:
		return program
	}
	for _, p := range purposes {
		for _, part := range p.parts {
			if strings.Contains(stack, part) {
				return p.name
			}
		}
	}
	panic("bench: the last purpose has to match everything")
}
