# Performance

One TCP connection through this VPN carries between 4 and 9 Gbit/s on a virtual computer with four CPUs, depending on the processor. When the measurements began, it was between 0.5 and 1.3 Gbit/s. This page compares that with other VPNs, and explains what each step brought, what didn't help, and where the time goes now.

## Compared with other VPNs

One TCP connection, in Gbit/s:

| Processor | No VPN | Linux kernel | `wireguard-go` | This VPN |
|---|---|---|---|---|
| [AMD EPYC 9V45](performance/vpns-epyc-9v45.txt) | 16.5 | 2.2 | 6.7 | **8.8** |
| [AMD EPYC 9V74](performance/vpns-epyc-9v74.txt) | 13.6 | 2.0 | 5.8 | **7.4** |
| [Intel Xeon 6975P-C](performance/vpns-xeon-6975p-c.txt) | 27.9 | 4.0 | 6.3 | **7.9** |
| [Intel Xeon Platinum 8573C](performance/vpns-xeon-8573c.txt) | 17.9 | 2.4 | 4.8 | **6.2** |
| [Arm Neoverse V3](performance/vpns-neoverse-v3.txt) | 29.6 | 5.6 | 5.1 | **6.0** |
| [Arm Neoverse N2](performance/vpns-neoverse-n2.txt) | 21.2 | 4.4 | 3.8 | **4.4** |

These are medians of 6 to 10 rounds, measured on 30 December 2026. The computers belong to GitHub, have 4 CPUs each, and run Linux 7.0. The names of the processors lead to the raw results.

This is everything that was measured on two of them. On the Intel Xeon Platinum 8573C:

| | Throughput | CPU time for a gigabit | Ping when idle | Ping during TCP | Small packets per second |
|---|---|---|---|---|---|
| No VPN | 17.9 Gbit/s | 0.14 s | 0.004 ms | 0.01 ms | 323,000 |
| Linux kernel | 2.4 Gbit/s | 1.40 s | 0.10 ms | 1.5 ms | 164,000 |
| `wireguard-go` | 4.8 Gbit/s | 0.76 s | 0.19 ms | 4.3 ms | 86,000 |
| This VPN | 6.2 Gbit/s | 0.57 s | 0.11 ms | 3.0 ms | 253,000 |

On the Arm Neoverse N2:

| | Throughput | CPU time for a gigabit | Ping when idle | Ping during TCP | Small packets per second |
|---|---|---|---|---|---|
| No VPN | 21.2 Gbit/s | 0.11 s | 0.004 ms | 0.01 ms | 384,000 |
| Linux kernel | 4.4 Gbit/s | 0.87 s | 0.07 ms | 1.9 ms | 206,000 |
| `wireguard-go` | 3.8 Gbit/s | 0.96 s | 0.22 ms | 4.7 ms | 103,000 |
| This VPN | 4.4 Gbit/s | 0.79 s | 0.14 ms | 4.1 ms | 281,000 |

What to keep in mind:

- **One computer plays both sides.** It sends, receives, and runs the test program for both. Two real computers with real network cards may lead to another order. The same script can measure that, but nobody has done it yet.
- **The computers are virtual.** Waking up another CPU usually takes longer there than on real hardware. The kernel's WireGuard probably suffers most from that, because it hands [every single datagram that arrives](https://github.com/torvalds/linux/blob/master/drivers/net/wireguard/receive.c) over to another CPU.
- **It's one connection between two members.** Nothing here says how the VPNs do with many.
- **During a transfer, the kernel answers pings in about half the time.** This VPN could do that as well, but [at the expense of throughput](#what-batches-cost-in-latency).

## How it is measured

`lab/bench.sh` connects two computers with each VPN. The VPNs take turns, so a moment in which the computers are slow doesn't hit only one of them. Each round consists of:

| Benchmark | What it does | Results |
|---|---|---|
| `Idle` | Pings the other computer 200 times | How long an answer takes: the median, and what 99% of them don't exceed |
| `TCP` | Sends as much as possible over one TCP connection for three seconds, and pings meanwhile | Throughput, the time that this takes on all CPUs of both computers, and the median of the pings |
| `SmallPackets` | Sends more UDP packets of 160 bytes than the VPN can carry | How many arrive |
| `Profile` | Sends as much as possible once more, while `perf` looks at every CPU 999 times a second | What the CPUs spend their time on, in milliseconds for each gigabit |

The two computers are network namespaces on a single one, joined by a virtual cable. It only carries packets of up to 1500 bytes, like a real one. All VPNs use packets of up to 1420 bytes, and this one runs as a complete mesh, with its packet filter and post-quantum keys. The output has the format of Go's benchmarks, and [`benchstat`](https://pkg.go.dev/golang.org/x/perf/cmd/benchstat) summarises it.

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
go tool -modfile=tools/go.mod benchstat -col /vpn docs/performance/vpns-xeon-8573c.txt
```

## Where the time goes

This is what the CPUs were busy with, in milliseconds for each gigabit. The first three columns are from the Intel Xeon Platinum 8573C, and the others from the Arm Neoverse N2:

| | Linux kernel | `wireguard-go` | This VPN | Linux kernel | `wireguard-go` | This VPN |
|---|---|---|---|---|---|---|
| Encryption | 309 | 256 | 258 | 406 | 411 | 404 |
| Reading from the TUN device | 0 | 51 | 38 | 0 | 43 | 36 |
| Writing to the TUN device | 132 | 99 | 66 | 54 | 97 | 75 |
| Sending datagrams | 418 | 89 | 39 | 210 | 85 | 60 |
| Receiving datagrams | 2 | 55 | 14 | 1 | 44 | 20 |
| Packet filter and routes | 0 | 6 | 32 | 0 | 8 | 32 |
| Managing memory | 0 | 33 | 3 | 0 | 26 | 3 |
| Switching between threads or goroutines | 115 | 27 | 23 | 24 | 37 | 36 |
| The rest of the VPN | 139 | 82 | 38 | 63 | 101 | 44 |
| `iperf3` | 125 | 53 | 44 | 61 | 51 | 41 |
| **Everything** | **1,240** | **752** | **555** | **819** | **903** | **752** |

A packet that is written to a TUN device, or sent through the virtual cable, goes all the way to the socket of whoever receives it. So these two rows include the network stack.

**`wireguard-go`** encrypts with the same library, and needs the same time for that. Like this VPN, it exchanges large TCP packets and series of datagrams with Linux. The difference is what happens in between. `wireguard-go` gives every packet a buffer of its own. So on each side, it copies packets apart that have arrived together, and copies them together again before they leave. On their way, they pass through three goroutines. Here, a batch stays in one piece, and with one goroutine ([decision record 16](decisions/0016-batches-in-lanes.md)). A packet is copied once when it is sent, straight to its place in the series, and not at all when it arrives. That saves time in almost every other row. The exception is the packet filter, which `wireguard-go` doesn't have.

**The kernel's WireGuard** divides large packets before it encrypts them, and then [sends every datagram on its own](https://github.com/torvalds/linux/blob/master/drivers/net/wireguard/send.c). On x86, that takes even longer than the encryption. Here, up to 45 datagrams travel through the network stack together. This saves more time than it costs to carry the packets out of the kernel and back again. On the Neoverse N2, sending a datagram takes the kernel only half as long, so there is no winner.

**Encryption** is about half of the work that is left. On x86, Go's library has assembly code that does both parts of it at once, ChaCha20 and Poly1305. On Arm, only ChaCha20 is in assembly. Poly1305 is ordinary Go code there, and takes about a sixth of all CPU time.

## What each step brought

Each step is a commit, so a single run can compare them all. This one had ten rounds, on an [AMD EPYC 7763](performance/steps-epyc-7763.txt) and an [Arm Neoverse V3](performance/steps-neoverse-v3.txt). The throughput is in Gbit/s, the CPU time in seconds for a gigabit, and small packets are counted per second:

| | x86: TCP | CPU time | Small packets | Arm: TCP | CPU time | Small packets |
|---|---|---|---|---|---|---|
| At the start | 0.49 | 7.22 | 44,000 | 1.29 | 2.18 | 133,000 |
| [1. Series of datagrams](https://github.com/Parthi-bun/mesh-vpn/pull/33) | 0.54 | 5.81 | 44,000 | 1.30 | 2.13 | 131,000 |
| [2. Large TCP packets](https://github.com/Parthi-bun/mesh-vpn/pull/34) | 3.63 | 0.80 | 44,000 | 3.96 | 0.68 | 131,000 |
| [3. Several batches at the same time](https://github.com/Parthi-bun/mesh-vpn/pull/35) | 4.48 | 0.79 | 40,000 | 5.33 | 0.62 | 129,000 |
| [4. Less work for each packet](https://github.com/Parthi-bun/mesh-vpn/pull/36) | 5.11 | 0.72 | 43,000 | 5.67 | 0.58 | 134,000 |
| [5. All packets that are waiting](https://github.com/Parthi-bun/mesh-vpn/pull/38) | 5.34 | 0.68 | 146,000 | 5.76 | 0.57 | 378,000 |
| [6. Large packets that fit](https://github.com/Parthi-bun/mesh-vpn/pull/39) | 5.83 | 0.63 | 145,000 | 6.03 | 0.56 | 378,000 |

This is where the time went on x86, in milliseconds for each gigabit:

| | Start | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---|---|---|---|---|---|---|
| Encryption | 258 | 249 | 189 | 218 | 221 | 216 | 223 |
| Reading from the TUN device | 290 | 262 | 45 | 42 | 43 | 43 | 41 |
| Writing to the TUN device | 956 | 1131 | 121 | 117 | 112 | 110 | 97 |
| Sending datagrams | 1566 | 1554 | 123 | 103 | 100 | 88 | 63 |
| Receiving datagrams | 386 | 383 | 35 | 28 | 28 | 25 | 19 |
| Packet filter and routes | 129 | 111 | 47 | 48 | 40 | 37 | 38 |
| Managing memory | 158 | 76 | 27 | 31 | 4 | 4 | 4 |
| Switching between threads or goroutines | 1344 | 385 | 49 | 59 | 51 | 48 | 38 |
| The rest of the VPN | 737 | 434 | 76 | 81 | 51 | 46 | 43 |
| `iperf3` | 532 | 696 | 83 | 67 | 63 | 62 | 56 |
| **Everything** | **6,356** | **5,282** | **794** | **794** | **713** | **679** | **621** |

**At the start**, every packet took four system calls: to read it from the TUN device, to send it, to receive it, and to write it to the TUN device on the other side. Encryption was only 4% of the work on x86, and 18% on Arm.

1. **Series of datagrams.** With one system call, Linux can send many datagrams of the same size, up to 64 KiB together. They travel through the network stack as one, and are only divided at its end. On arrival, Linux can join them again. For that, the tunnel had to work with batches instead of single packets. This gained little by itself, because Linux still handed over one packet at a time. But everything that follows depends on it.
2. **Large TCP packets.** Normally, Linux divides what programs send into packets of 1420 bytes before the VPN sees them. Now the TUN device offers to do that itself, like a network card. So the tunnel gets up to 64 KiB with a single system call. It divides them, encrypts the parts, and sends them as a series. On the other side, it joins the packets before it hands them over. Everything but the encryption now takes an eighth of the time on x86, and a sixth on Arm.
3. **Several batches at the same time.** One goroutine used to do all the work for a direction, and so about 30% of the CPU time stayed unused. Now up to four of them take turns to read, encrypt at the same time, and write in the order in which they have read. This saves no work, but it spreads it better.
4. **Less work for each packet.** The profile showed that the tunnel asked for the time up to three times for each packet, and checked the age of the session. Once for each batch is enough. It also tried to understand every datagram as an answer from a STUN server. The error message about that, which nobody ever read, was the last thing that needed new memory for each packet.
5. **All packets that are waiting.** Small packets still came one by one, each with a system call to read it, and another one to send it. Now the tunnel takes up to 64 of them before it goes on, if they are already there.
6. **Large packets that fit.** One system call can send at most 65,507 bytes. The largest TCP packets became 47 datagrams, but only 45 of those fit. The other two needed a system call of their own. Now the TUN device asks for packets that fit.

The raw results also contain the slowest pings, but those can't be compared here. A round with seven versions takes almost two minutes. So in every second one, the sessions are more than three minutes old, and the first pings have to wait for a new handshake.

## What didn't help

These experiments each change one thing about the final version, which is commit `1445317`. They are kept in the branch [`experiments`](https://github.com/Parthi-bun/mesh-vpn/commits/experiments), and the links lead to the changes. With their hashes in `COMMITS`, the script repeats both runs. The throughput is in Gbit/s, and “none” means that a difference may be a coincidence.

The first run is about goroutines, on an [Intel Xeon Platinum 8573C](performance/goroutines-xeon-8573c.txt) and an [Arm Neoverse N2](performance/goroutines-neoverse-n2.txt). It had eight rounds:

| | x86 | Change | Arm | Change |
|---|---|---|---|---|
| Final version, with up to four goroutines in each direction | 6.26 | | 4.59 | |
| [One goroutine in each direction](https://github.com/Parthi-bun/mesh-vpn/commit/79261e2) | 4.47 | −29% | 3.19 | −30% |
| [Two](https://github.com/Parthi-bun/mesh-vpn/commit/0fd1918) | 5.89 | −6% | 4.38 | −5% |
| [Three](https://github.com/Parthi-bun/mesh-vpn/commit/4c6f8cb) | 6.23 | none | 4.57 | less than 1% |
| [Six, on four CPUs](https://github.com/Parthi-bun/mesh-vpn/commit/6c5abfa) | 6.28 | none | 4.75 | +4% |
| [Hand over the turn, but keep the processor](https://github.com/Parthi-bun/mesh-vpn/commit/ac53ed0) | 4.87 | −22% | 3.59 | −22% |
| [Always keep the turn with a small batch](https://github.com/Parthi-bun/mesh-vpn/commit/301775a) | 6.17 | −1% | 4.57 | none |

- **One or two goroutines** can't keep four CPUs busy. Three would be enough here, and six only make a difference on Arm.
- **Keeping the processor** sounds harmless: a goroutine wakes up the next one, and carries on with its own batch. But Go lets the other one wait for about 50 µs before a free processor takes it over. By then, the batch is almost finished, so they work one after the other again.
- **Always keeping the turn** makes hardly any difference any more. It used to be a serious mistake, because a small batch then blocked the large ones behind it ([decision record 16](decisions/0016-batches-in-lanes.md)). Since step 6, there are no small batches behind the largest TCP packets.

The second run is about system calls, on an [AMD EPYC 9V45](performance/system-calls-epyc-9v45.txt) and an [Arm Neoverse N2](performance/system-calls-neoverse-n2.txt), also with eight rounds:

| | x86 | Change | Arm | Change |
|---|---|---|---|---|
| Final version | 9.41 | | 4.35 | |
| [A system call for every datagram](https://github.com/Parthi-bun/mesh-vpn/commit/c597817) | 1.28 | −86% | 1.07 | −75% |
| [`sendmmsg` instead of series](https://github.com/Parthi-bun/mesh-vpn/commit/9d10c6e) | 1.33 | −86% | 1.07 | −75% |
| [Read 128 KiB at once instead of 32](https://github.com/Parthi-bun/mesh-vpn/commit/f44ef02) | 9.54 | none | 4.44 | +2% |

- **`sendmmsg`** was the original plan. It sends all datagrams of a batch with one system call, but each of them still travels through the network stack alone. On x86, sending, receiving and the rest of the VPN take 1,078 ms for a gigabit with a system call for every datagram, 1,031 ms with `sendmmsg`, and 57 ms with series. So the system calls were only a small part of the cost.
- **Reading more at once** gains 2% on Arm, and nothing on x86. That isn't worth twice the memory for each batch.

## What batches cost in latency

Nothing, as long as there is little to do. The tunnel never waits until a batch is full. It takes whatever is already there. Since the start, a ping through the idle VPN has even become faster: from 0.18 to 0.14 ms on the AMD EPYC 7763, and from 0.07 to 0.05 ms on the Arm Neoverse V3.

During a transfer, a ping has to wait behind everything that has arrived, but isn't decrypted yet. The socket keeps up to 2 MiB of that. A smaller buffer shortens the wait. But then, batches are smaller as well, and each packet costs more. This is from the second run above:

| Receive buffer | x86: TCP in Gbit/s | Ping in ms | Arm: TCP in Gbit/s | Ping in ms |
|---|---|---|---|---|
| 2 MiB | 9.4 | 1.9 | 4.4 | 4.2 |
| [1 MiB](https://github.com/Parthi-bun/mesh-vpn/commit/a34f405) | 8.5 | 1.2 | 4.0 | 2.8 |
| [512 KiB](https://github.com/Parthi-bun/mesh-vpn/commit/61355d3) | 7.5 | 0.7 | 3.3 | 1.8 |
| [256 KiB](https://github.com/Parthi-bun/mesh-vpn/commit/3ac3e4d) | 6.6 | 0.4 | 2.7 | 1.1 |

This VPN stays with 2 MiB. The queue only forms if the network is faster than the computers. Usually it's the other way round, and packets wait in front of the slowest link instead.

## What is left

- **Two real computers.** `lab/bench.sh root@CLIENT root@SERVER` does the same measurements between them.
- **Large UDP packets.** Since version 6.2, Linux can also hand over several UDP packets at once. `wireguard-go` already uses that. That could help programs that send many of the same size, for example with HTTP/3.
- **Poly1305 in assembly for Arm.** That belongs in Go's library. This project [doesn't contain cryptography of its own](decisions/0001-go-in-user-space.md).
- **macOS.** Nobody has measured the speed there. macOS has no documented way to exchange several packets at once, so most of these steps make no difference to it.
