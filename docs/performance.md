# Performance

One TCP connection through this VPN carries between 4.5 and 9.6 Gbit/s on a virtual computer with four CPUs, depending on the processor. When the measurements began, it was less than 1 Gbit/s. This page compares that with other VPNs, and explains what each step brought, what didn't help, and where the time goes now.

## Compared with other VPNs

One TCP connection, in Gbit/s:

| Processor | No VPN | Linux kernel | `wireguard-go` | This VPN |
|---|---|---|---|---|
| [AMD EPYC 9V45](performance/vpns-epyc-9v45.txt) | 16.4 | 2.1 | 7.0 | **9.6** |
| [AMD EPYC 9V74](performance/vpns-epyc-9v74.txt) | 13.9 | 2.0 | 5.4 | **7.7** |
| [AMD EPYC 7763](performance/vpns-epyc-7763.txt) | 11.9 | 1.4 | 4.7 | **6.1** |
| [Intel Xeon 6975P-C](performance/vpns-xeon-6975p-c.txt) | 25.1 | 4.0 | 6.4 | **8.5** |
| [Arm Neoverse V3](performance/vpns-neoverse-v3.txt) | 26.7 | 5.3 | 5.3 | **6.4** |
| [Arm Neoverse N2](performance/vpns-neoverse-n2.txt) | 21.1 | 4.4 | 3.8 | **4.5** |

These are medians of eight rounds, measured on 30 December 2026. The computers belong to GitHub, have 4 CPUs each, and run Linux 7.0. The names of the processors lead to the raw results. If several runs got the same kind of processor, this is the first one.

These are the other results from two of them. On the AMD EPYC 9V74:

| | Throughput | CPU time for a gigabit | Ping when idle | Ping during TCP | Small packets per second |
|---|---|---|---|---|---|
| No VPN | 13.9 Gbit/s | 0.10 s | 0.03 ms | 0.02 ms | 202,000 |
| Linux kernel | 2.0 Gbit/s | 1.48 s | 0.16 ms | 1.5 ms | 128,000 |
| `wireguard-go` | 5.4 Gbit/s | 0.61 s | 0.26 ms | 4.4 ms | 66,000 |
| This VPN | 7.7 Gbit/s | 0.44 s | 0.23 ms | 2.5 ms | 163,000 |

On the Arm Neoverse N2:

| | Throughput | CPU time for a gigabit | Ping when idle | Ping during TCP | Small packets per second |
|---|---|---|---|---|---|
| No VPN | 21.1 Gbit/s | 0.06 s | 0.02 ms | 0.03 ms | 393,000 |
| Linux kernel | 4.4 Gbit/s | 0.85 s | 0.11 ms | 1.9 ms | 200,000 |
| `wireguard-go` | 3.8 Gbit/s | 0.87 s | 0.25 ms | 6.0 ms | 101,000 |
| This VPN | 4.5 Gbit/s | 0.74 s | 0.18 ms | 4.5 ms | 281,000 |

The slowest 1% of the pings through an idle VPN are missing here. On the AMD EPYC 9V74, they take more than 0.34 ms through this one, 0.25 ms through the kernel's, and 0.38 ms through `wireguard-go`. On the Arm Neoverse N2, it's 0.34, 0.33 and 0.36 ms.

What to keep in mind:

- **One computer plays both sides.** It sends, receives, and runs the test program for both. Two real computers with real network cards may lead to another order. The same script can measure that, but nobody has done it yet.
- **The computers are virtual.** Waking up another CPU usually takes longer there than on real hardware. The kernel's WireGuard probably suffers most from that, because it hands [every single datagram that arrives](https://github.com/torvalds/linux/blob/master/drivers/net/wireguard/receive.c) over to another CPU.
- **It's one connection between two members.** Nothing here says how the VPNs do with many.
- **The members reach each other directly.** Nothing here is about the relay either. It still handles one datagram at a time, so it hasn't become faster.
- **For small packets, `iperf3` can be the limit.** On the AMD EPYC 7763, 141,000 per second arrive without a VPN, and 154,000 through this one.
- **During a transfer, the kernel answers pings faster.** Depending on the processor, it needs between 43% and 76% of the time. This VPN could do that as well, but [at the expense of throughput](#what-batches-cost-in-latency).

## How it is measured

`lab/bench.sh` connects two computers with each VPN. The VPNs take turns, so a moment in which the computers are slow doesn't hit only one of them. Each round consists of:

| Benchmark | What it does | Results |
|---|---|---|
| `Idle` | Pings the other computer 100 times | How long an answer takes: the median, and what 99% of them don't exceed |
| `TCP` | Sends as much as possible over one TCP connection for three seconds, and pings meanwhile | Throughput, the time that this takes on all CPUs of both computers, and the median of the pings |
| `SmallPackets` | Sends as many UDP packets of 160 bytes as `iperf3` can | How many arrive, and how many were sent |
| `Profile` | Sends as much as possible once more, while `perf` looks at every CPU 999 times a second | What the CPUs spend their time on, in milliseconds for each gigabit |

The two computers are network namespaces on a single one, joined by a virtual cable. It only carries packets of up to 1500 bytes, like a real one. All VPNs use packets of up to 1420 bytes, and this one runs as a complete mesh, with its packet filter and post-quantum keys. The output has the format of Go's benchmarks, and [`benchstat`](https://pkg.go.dev/golang.org/x/perf/cmd/benchstat) summarises it.

There are 20 ms between two pings. With less than about 10 ms, `ping` doesn't sleep in between, but keeps a CPU busy. An earlier version of this page had that mistake. So every VPN seemed to need more CPU time than it does, and this one was slower than it could be.

To repeat the comparison, run this as root on Linux. On a Mac, put `lab/vm.sh run env` in front of it:

```bash
lab/bench.sh -profile
```

With `COMMITS`, the script compares versions of this VPN with each other instead, for example those from the steps below:

```bash
COMMITS="3d06eba ac7198e 5519aa2 7c5279d 1362989 9d9b071 16186c1" lab/bench.sh -profile
```

On GitHub, the [Speed](../.github/workflows/speed.yml) workflow runs the same script. GitHub decides which computer a job gets, and they aren't equally fast. So only numbers from the same job can be compared with each other. The raw results of all runs on this page are in [`docs/performance`](performance), because GitHub deletes its own copies after a while. This shows how much the rounds differ, for example:

```bash
go tool -modfile=tools/go.mod benchstat -col /vpn docs/performance/vpns-epyc-9v74.txt
```

## Where the time goes

This is what the CPUs were busy with, in milliseconds for each gigabit. The first three columns are from the AMD EPYC 9V74, and the others from the Arm Neoverse N2:

| | Linux kernel | `wireguard-go` | This VPN | Linux kernel | `wireguard-go` | This VPN |
|---|---|---|---|---|---|---|
| Encryption | 320 | 174 | 176 | 403 | 405 | 400 |
| Reading from the TUN device | – | 49 | 33 | – | 43 | 38 |
| Writing to the TUN device | 169 | 93 | 69 | 52 | 97 | 73 |
| Sending datagrams | 536 | 94 | 43 | 213 | 84 | 60 |
| Receiving datagrams | 0 | 52 | 15 | 1 | 42 | 21 |
| Packet filter and routes | – | 2 | 27 | – | 9 | 32 |
| Managing memory | – | 21 | 3 | – | 24 | 3 |
| Switching between threads or goroutines | 176 | 29 | 25 | 25 | 36 | 38 |
| The rest of the VPN | 144 | 82 | 32 | 61 | 105 | 43 |
| `iperf3` | 162 | 49 | 37 | 59 | 51 | 44 |
| **Everything** | **1,506** | **645** | **460** | **815** | **896** | **754** |

A packet that is written to a TUN device, or sent through the virtual cable, goes all the way to the socket of whoever receives it. So these two rows include the network stack. The kernel's WireGuard has no TUN device, so “writing” means that it passes packets on to the network stack. The tool can't tell what it does for routes and memory, so that is somewhere in the other rows.

**`wireguard-go`** encrypts with the same library, and needs the same time for that. Like this VPN, it exchanges large TCP packets and series of datagrams with Linux. The difference is what happens in between. `wireguard-go` gives every packet a buffer of its own. So on each side, it copies packets apart that have arrived together, and copies them together again before they leave. On their way, they pass through three goroutines. Here, a batch stays in one piece, and with one goroutine ([decision record 16](decisions/0016-batches-in-lanes.md)). A packet is copied once when it is sent, straight to its place in the series, and not at all when it arrives. That saves time in almost every other row. The exception is the packet filter, which `wireguard-go` doesn't have.

**The kernel's WireGuard** divides large packets before it encrypts them, and then [sends every datagram on its own](https://github.com/torvalds/linux/blob/master/drivers/net/wireguard/send.c). On x86, that takes even longer than the encryption. Here, up to 45 datagrams travel through the network stack together. This saves more time than it costs to carry the packets out of the kernel and back again. On the Neoverse N2, sending a datagram takes the kernel less than half as long, so the difference is small.

**Encryption** is 38% of the work that is left on the AMD EPYC 9V74, and 53% on the Arm Neoverse N2. On x86, Go's library has assembly code that does both parts of it at once, ChaCha20 and Poly1305. On Arm, only ChaCha20 is in assembly. Poly1305 is ordinary Go code there, and takes about a sixth of all CPU time.

## What each step brought

Each step is a commit, so a single run can compare them all. This one had ten rounds, on an [AMD EPYC 9V74](performance/steps-epyc-9v74.txt) and an [Arm Neoverse N2](performance/steps-neoverse-n2.txt). The throughput is in Gbit/s, the CPU time in seconds for a gigabit, and small packets are counted per second:

| | x86: TCP | CPU time | Small packets | Arm: TCP | CPU time | Small packets |
|---|---|---|---|---|---|---|
| At the start | 0.59 | 5.32 | 47,000 | 0.90 | 3.03 | 82,000 |
| [1. Series of datagrams](https://github.com/Parthi-bun/mesh-vpn/pull/33) | 0.59 | 4.68 | 48,000 | 0.87 | 2.50 | 83,000 |
| [2. Large TCP packets](https://github.com/Parthi-bun/mesh-vpn/pull/34) | 3.79 | 0.72 | 48,000 | 3.14 | 0.79 | 83,000 |
| [3. Several batches at the same time](https://github.com/Parthi-bun/mesh-vpn/pull/35) | 4.83 | 0.72 | 47,000 | 4.11 | 0.80 | 83,000 |
| [4. Less work for each packet](https://github.com/Parthi-bun/mesh-vpn/pull/36) | 5.43 | 0.65 | 47,000 | 4.49 | 0.74 | 81,000 |
| [5. All packets that are waiting](https://github.com/Parthi-bun/mesh-vpn/pull/38) | 5.60 | 0.63 | 143,000 | 4.52 | 0.73 | 288,000 |
| [6. Large packets that fit](https://github.com/Parthi-bun/mesh-vpn/pull/39) | 6.11 | 0.58 | 141,000 | 4.82 | 0.69 | 286,000 |

This is where the time went on x86, in milliseconds for each gigabit:

| | Start | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---|---|---|---|---|---|---|
| Encryption | 243 | 245 | 202 | 230 | 231 | 227 | 233 |
| Reading from the TUN device | 286 | 282 | 44 | 44 | 42 | 46 | 42 |
| Writing to the TUN device | 804 | 1054 | 109 | 107 | 101 | 102 | 89 |
| Sending datagrams | 1269 | 1348 | 105 | 90 | 85 | 75 | 55 |
| Receiving datagrams | 369 | 377 | 32 | 28 | 27 | 23 | 18 |
| Packet filter and routes | 80 | 86 | 43 | 48 | 39 | 37 | 37 |
| Managing memory | 141 | 56 | 24 | 28 | 4 | 4 | 3 |
| Switching between threads or goroutines | 1034 | 319 | 45 | 51 | 44 | 42 | 34 |
| The rest of the VPN | 615 | 306 | 62 | 69 | 46 | 43 | 40 |
| `iperf3` | 453 | 624 | 69 | 59 | 55 | 57 | 49 |
| **Everything** | **5,295** | **4,697** | **736** | **755** | **672** | **657** | **601** |

**At the start**, every packet took four system calls: to read it from the TUN device, to send it, to receive it, and to write it to the TUN device on the other side. Encryption was only 5% of the work on x86, and 13% on Arm.

1. **Series of datagrams.** With one system call, Linux can send many datagrams of the same size, up to 64 KiB together. They travel through the network stack as one, and are only divided at its end. On arrival, Linux can join them again. For that, the tunnel had to work with batches instead of single packets. This gained little by itself, because Linux still handed over one packet at a time. But everything that follows depends on it.
2. **Large TCP packets.** Normally, Linux divides what programs send into packets of 1420 bytes before the VPN sees them. Now the TUN device offers to do that itself, like a network card. So the tunnel gets up to 64 KiB with a single system call. It divides them, encrypts the parts, and sends them as a series. On the other side, it joins the packets before it hands them over. Everything but the encryption now takes an eighth of the time on x86, and a fifth on Arm.
3. **Several batches at the same time.** One goroutine used to do all the work for a direction, and so about a third of the CPU time stayed unused. Now up to four of them take turns to read, encrypt at the same time, and write in the order in which they have read. This saves no work, but it spreads it better.
4. **Less work for each packet.** The profile showed that the tunnel asked for the time up to three times for each packet, and checked the age of the session. Once for each batch is enough. It also tried to understand every datagram as an answer from a STUN server. The error message about that, which nobody ever read, was the last thing that needed new memory for each packet.
5. **All packets that are waiting.** Small packets still came one by one, each with a system call to read it, and another one to send it. Now the tunnel takes up to 64 of them before it goes on, if they are already there.
6. **Large packets that fit.** One system call can send at most 65,507 bytes. The largest TCP packets became 47 datagrams, but only 45 of those fit. The other two needed a system call of their own. Now the TUN device asks for packets that fit.

Later, a mistake in step 3 had to be corrected. The goroutines also asked the packet filter at the same time, and large UDP packets got lost ([decision record 16](decisions/0016-batches-in-lanes.md)). Now they do that in order. That costs 1% of the throughput on an [Arm Neoverse N2](performance/order-neoverse-n2.txt), and nothing that ten rounds could show on an [Intel Xeon 6973P-C](performance/order-xeon-6973p-c.txt).

## What didn't help

These experiments each change one thing about the final version, as it was after the last step (commit `1445317`). They are kept in the branch [`experiments`](https://github.com/Parthi-bun/mesh-vpn/commits/experiments), and the links lead to the changes. With their hashes in `COMMITS`, the script repeats both runs. The throughput is in Gbit/s, and “none” means that a difference may be a coincidence.

The first run is about goroutines, on an [AMD EPYC 7763](performance/goroutines-epyc-7763.txt) and an [Arm Neoverse N2](performance/goroutines-neoverse-n2.txt). It had eight rounds:

| | x86 | Change | Arm | Change |
|---|---|---|---|---|
| Final version, with up to four goroutines in each direction | 6.10 | | 4.69 | |
| [One goroutine in each direction](https://github.com/Parthi-bun/mesh-vpn/commit/79261e2) | 4.07 | −33% | 3.18 | −32% |
| [Two](https://github.com/Parthi-bun/mesh-vpn/commit/0fd1918) | 5.61 | −8% | 4.49 | −4% |
| [Three](https://github.com/Parthi-bun/mesh-vpn/commit/4c6f8cb) | 5.98 | none | 4.60 | −2% |
| [Six, on four CPUs](https://github.com/Parthi-bun/mesh-vpn/commit/6c5abfa) | 6.18 | +1% | 4.79 | +2% |
| [Hand over the turn, but keep the processor](https://github.com/Parthi-bun/mesh-vpn/commit/ac53ed0) | 4.44 | −27% | 3.52 | −25% |
| [Always keep the turn with a small batch](https://github.com/Parthi-bun/mesh-vpn/commit/301775a) | 6.06 | none | 4.63 | none |

- **One or two goroutines** can't keep four CPUs busy. Three are almost as fast as four, and six gain 1 or 2%.
- **Keeping the processor** sounds harmless: a goroutine wakes up the next one, and carries on with its own batch. But Go lets the other one wait for about 50 µs before a free processor takes it over. By then, the batch is almost finished, so they work one after the other again.
- **Always keeping the turn** makes hardly any difference any more. It used to be a serious mistake, because a small batch then blocked the large ones behind it ([decision record 16](decisions/0016-batches-in-lanes.md)). Since step 6, there are no small batches behind the largest TCP packets.

The second run is about system calls, on an [AMD EPYC 7763](performance/system-calls-epyc-7763.txt) and an [Arm Neoverse N2](performance/system-calls-neoverse-n2.txt), also with eight rounds:

| | x86 | Change | Arm | Change |
|---|---|---|---|---|
| Final version | 6.10 | | 4.60 | |
| [A system call for every datagram](https://github.com/Parthi-bun/mesh-vpn/commit/c597817) | 0.68 | −89% | 1.07 | −77% |
| [`sendmmsg` instead of series](https://github.com/Parthi-bun/mesh-vpn/commit/9d10c6e) | 0.68 | −89% | 1.07 | −77% |
| [Read 128 KiB at once instead of 32](https://github.com/Parthi-bun/mesh-vpn/commit/f44ef02) | 6.26 | +3% | 4.74 | +3% |

- **`sendmmsg`** was the original plan. It sends all datagrams of a batch with one system call, but each of them still travels through the network stack alone. On x86, sending, receiving and the rest of the VPN take 2,092 ms for a gigabit with a system call for every datagram, 1,865 ms with `sendmmsg`, and 123 ms with series. So the system calls were only a small part of the cost.
- **Reading more at once** gains 3%. That isn't worth twice the memory for each batch.

## What batches cost in latency

Nothing, as long as there is little to do. The tunnel never waits until a batch is full. It takes whatever is already there. Since the start, a ping through the idle VPN has even become faster: from 0.24 to 0.22 ms on the AMD EPYC 9V74, and from 0.21 to 0.17 ms on the Arm Neoverse N2.

During a transfer, a ping has to wait behind everything that has arrived, but isn't decrypted yet. The socket keeps up to 2 MiB of that. A smaller buffer shortens the wait. But then, batches are smaller as well, and each packet costs more. This is from the second run above:

| Receive buffer | x86: TCP in Gbit/s | Ping in ms | Arm: TCP in Gbit/s | Ping in ms |
|---|---|---|---|---|
| 2 MiB | 6.1 | 3.6 | 4.6 | 4.2 |
| [1 MiB](https://github.com/Parthi-bun/mesh-vpn/commit/a34f405) | 5.9 | 1.9 | 4.3 | 2.6 |
| [512 KiB](https://github.com/Parthi-bun/mesh-vpn/commit/61355d3) | 5.2 | 1.2 | 3.9 | 1.6 |
| [256 KiB](https://github.com/Parthi-bun/mesh-vpn/commit/3ac3e4d) | 4.4 | 0.7 | 3.3 | 0.9 |

This VPN stays with 2 MiB. The queue only forms if the network is faster than the computers. Usually it's the other way round, and packets wait in front of the slowest link instead.

## What is left

- **Two real computers.** `lab/bench.sh root@CLIENT root@SERVER` does the same measurements between them.
- **Large UDP packets.** Since version 6.2, Linux can also hand over several UDP packets at once. `wireguard-go` already uses that. That could help programs that send many of the same size, for example with HTTP/3.
- **Poly1305 in assembly for Arm.** That belongs in Go's library. This project [doesn't contain cryptography of its own](decisions/0001-go-in-user-space.md).
- **macOS.** Nobody has measured the speed there. macOS has no documented way to exchange several packets at once, so most of these steps make no difference to it.
