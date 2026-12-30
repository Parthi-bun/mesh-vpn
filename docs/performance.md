# Performance

## How it is measured

`lab/bench.sh` connects two computers with each VPN: this one, the one in the Linux kernel, and `wireguard-go`. The VPNs take turns, so a moment in which the computers are slow doesn't hit only one of them. Each round consists of:

| Benchmark | What it does | Results |
|---|---|---|
| `Idle` | Pings the other computer 200 times | How long an answer takes: the median, and what 99% of them don't exceed |
| `TCP` | Sends as much as possible over one TCP connection for three seconds, and pings meanwhile | Throughput, the time that this takes on all CPUs of both computers, and the median of the pings |
| `SmallPackets` | Sends more UDP packets of 160 bytes than the VPN can carry | How many arrive |
| `Profile` | Sends as much as possible once more, while `perf` looks at every CPU 999 times a second | What the CPUs spend their time on, in milliseconds for each gigabit |

The two computers are network namespaces on a single one, joined by a virtual cable. It only carries packets of up to 1500 bytes, like a real one. All VPNs use packets of up to 1420 bytes, and this one runs as a complete mesh, with its packet filter and post-quantum keys. The output has the format of Go's benchmarks, and [`benchstat`](https://pkg.go.dev/golang.org/x/perf/cmd/benchstat) summarises it.

A single computer has to do the work of both, and also that of `iperf3`. So these numbers are good for comparing VPNs and versions with each other, but two real computers would reach more.

## Where it started

[Measured](https://github.com/Parthi-bun/mesh-vpn/actions/runs/52693908784) on 30 December 2026 on GitHub's computers, with Linux 7.0 and 4 CPUs. These are medians of 8 rounds.

On an AMD EPYC 9V45:

| | Throughput | CPU time for a gigabit | Ping when idle | Ping during TCP | Small packets per second |
|---|---|---|---|---|---|
| No VPN | 16.0 Gbit/s | 0.15 s | 0.004 ms | 0.01 ms | 206,000 |
| Linux kernel | 2.17 Gbit/s | 1.55 s | 0.07 ms | 1.4 ms | 143,000 |
| `wireguard-go` | 6.54 Gbit/s | 0.52 s | 0.10 ms | 3.4 ms | 86,000 |
| This VPN | 0.97 Gbit/s | 2.97 s | 0.08 ms | 4.2 ms | 74,000 |

On an Arm Neoverse N2:

| | Throughput | CPU time for a gigabit | Ping when idle | Ping during TCP | Small packets per second |
|---|---|---|---|---|---|
| No VPN | 20.5 Gbit/s | 0.12 s | 0.004 ms | 0.02 ms | 389,000 |
| Linux kernel | 4.41 Gbit/s | 0.88 s | 0.07 ms | 1.9 ms | 193,000 |
| `wireguard-go` | 3.78 Gbit/s | 0.96 s | 0.23 ms | 4.6 ms | 94,000 |
| This VPN | 0.83 Gbit/s | 3.57 s | 0.21 ms | 4.8 ms | 80,000 |

This version makes at least one system call for every packet at each of its two ends. `wireguard-go` moves up to 64 KiB with a single one.
