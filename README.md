# mesh-vpn

A VPN written in Go that connects computers directly with each other, even if both are behind NATs. It speaks the [WireGuard protocol](https://www.wireguard.com/protocol/). A server introduces them, and relays their packets where no direct path exists. It doesn't have to be trusted: nodes check for themselves who belongs to the mesh, and the server can't read what it relays.

**Nobody outside this project has audited it. Don't use it where your safety depends on it.** The [threat model](docs/threat-model.md) says what it protects, from whom, and what it can't protect.

## Status

| Part | State |
|---|---|
| Linux lab and CI | Done |
| Nodes on Linux and macOS, both tested in CI | Done |
| Connections that survive a move to another network, and names for all members | Done |
| Several gigabits per second on Linux, [compared with other VPNs](docs/performance.md) | Done |
| Unencrypted tunnel, to show the data path | Done |
| WireGuard protocol, tested against the kernel's implementation and `wireguard-go` | Done |
| NAT lab with seven kinds of internet access, and a probe that recognises them | Done |
| Coordination server, signed membership and access rules | Done |
| NAT traversal and relay | Done |
| ML-KEM-768 for newly enrolled mesh peers | Experimental |
| [Tamarin proofs](formal/README.md) of the key exchange and the signed membership | Checked in CI |

## Which traffic gets post-quantum protection?

Someone could record encrypted traffic today and decrypt it once a quantum computer can break X25519. Two members that both joined with this version protect their traffic against that. They first make an ordinary WireGuard connection that can carry nothing but a key exchange. Through it they agree on a new key with Go's [ML-KEM-768](https://pkg.go.dev/crypto/mlkem), and only a second WireGuard handshake that uses this key lets traffic through. Every new session, about every two minutes while traffic flows, repeats both steps. The previous session keeps carrying traffic in the meantime.

The limits:

- It protects recordings, not connections while they are being set up. Members still prove who they are with X25519, so someone who can already break X25519 at that moment could pretend to be a member.
- The [Tamarin proofs](formal/README.md) are about models of the protocol, not about the Go code, which hasn't been audited.
- The idea isn't new. Mullvad and NordVPN already add post-quantum keys to WireGuard connections to their own servers, and Rosenpass runs a separate protocol for it. [Decision record 12](docs/decisions/0012-two-handshakes.md) explains what is different here.

## Which nodes can connect directly?

| | Public | Full cone | Address-restricted | Port-restricted | Carrier-grade | Symmetric | UDP blocked |
|---|---|---|---|---|---|---|---|
| **Public** | direct | direct | direct | direct | direct | direct | relay |
| **Full cone** | | direct | direct | direct | direct | direct | relay |
| **Address-restricted** | | | direct | direct | direct | direct | relay |
| **Port-restricted** | | | | direct | direct | relay | relay |
| **Carrier-grade** | | | | | direct | relay | relay |
| **Symmetric** | | | | | | relay | relay |
| **UDP blocked** | | | | | | | relay |

Everything else goes through the relay. CI builds these networks with real packets and `nftables`, connects every pair many times, and fails if this table is wrong. With 40 ms for a round trip between two nodes, a direct path is typically in use after 0.1 to 0.13 seconds, and no packet gets lost on the way there. The first answer to a ping takes 0.3 to 0.5 seconds, because the nodes first have to agree on a post-quantum key. [docs/nat-matrix.md](docs/nat-matrix.md) has the measurements, and the prediction from before the code existed.

## What happens when a laptop moves to another network?

Connections inside the mesh go on. The laptop's node notices the move at once, tells the others through the relay, and finds a new direct path if there is one. In the lab, a TCP connection to a computer behind a port-restricted NAT stands still for about a quarter of a second:

| The laptop moves from home to | Path there | Pause: median | Longest | On the way back: median | Longest |
|---|---|---|---|---|---|
| Public | direct | 286 ms | 333 ms | 270 ms | 309 ms |
| Port-restricted | direct | 265 ms | 329 ms | 273 ms | 312 ms |
| Symmetric | relay | 261 ms | 332 ms | 261 ms | 352 ms |
| UDP blocked | relay | 274 ms | 333 ms | 343 ms | 350 ms |

These are 25 moves of each kind, from the first of [six runs](https://github.com/Parthi-bun/mesh-vpn/actions/runs/52586403532) with 200 moves each. The longest pause in all six was 421 ms. For every change, CI repeats each of the moves 20 times, and fails if more than one of ten pauses is longer than 0.7 seconds. As above, a round trip between two nodes takes 40 ms. A real laptop also needs time to join the other network, and until then nobody can do anything. [Decision record 14](docs/decisions/0014-starting-over-after-a-move.md) explains what happens in which order, and what is different after a sleep. CI also sends a virtual laptop to sleep for 200 seconds while it writes to another member. After it has woken up, the next line arrives within about 0.25 seconds.

## How fast is it?

On Linux, a single TCP connection through this VPN is faster than one through `wireguard-go` or the WireGuard in the kernel, on all six processors that were tried. In that test, one computer plays both sides. Nobody has repeated it between two real ones yet. These are two of the processors, with four CPUs each:

| | AMD EPYC 9V74 | Arm Neoverse N2 |
|---|---|---|
| WireGuard in the Linux kernel | 2.0 Gbit/s | 4.4 Gbit/s |
| `wireguard-go` | 5.4 Gbit/s | 3.8 Gbit/s |
| This VPN | 7.7 Gbit/s | 4.5 Gbit/s |

It started with less than 1 Gbit/s. The biggest improvement was to have up to 45 packets share every system call and every trip through the network stack. Several goroutines encrypt at the same time, and still no packet can overtake another. [docs/performance.md](docs/performance.md) has the other processors, what each step brought, what didn't help, and where the time goes now.

## Development

Most tests of the whole VPN need Linux. On macOS, `lab/vm.sh` manages a small virtual machine using [Lima](https://lima-vm.io) (`brew install lima`):

```bash
lab/vm.sh up
```

Everything after `lab/vm.sh run` runs as root in the repository, inside that machine. For example, this joins two network namespaces with the kernel's own WireGuard and prints the decoded handshake:

```bash
lab/vm.sh run lab/stock.sh
```

[docs/handshake.md](docs/handshake.md) explains what each field in that output is for.

`cmd/plaintun` is the smallest possible tunnel, with no encryption. It shows how a packet travels from an application, through a TUN device and a UDP datagram, to an application on the other side.

Unit tests also run directly on macOS:

```bash
go test -race ./...
```

The following test makes your own computer a member of a small mesh, for half a minute. It checks that connections and names work, and that nothing is left after a crash. On a Mac, it also checks that a computer on the same network can't get in. It asks for your password, because this needs root. Ctrl+C ends it early, and it still cleans up. On a Mac, it has the firewall `pf` read its original configuration again. So don't run it while the Mac shares its internet connection, or while another program has replaced that configuration.

```bash
lab/local/run.sh
```

The lab tests run `meshd` against the Linux kernel's WireGuard and `wireguard-go`, in both roles, over IPv4 and IPv6, with and without a preshared key. They also cover floods, roaming, wrong keys and rekeying on a lossy network:

```bash
lab/vm.sh run go test -tags lab -count=1 -v ./lab
```

Keep `-count=1`: the tests build `meshd` themselves, so Go doesn't notice when it changes and would repeat an old result. Add `-short` to skip the slow ones: the rekey tests take two and a half minutes each. To run a transfer for much longer:

```bash
lab/vm.sh run env MESHVPN_SOAK=24h go test -tags lab -count=1 -v -run TestSoak -timeout 25h ./lab
```

The mesh has its own loss test. It keeps a TCP connection open and checks both nodes for fresh protected sessions. CI runs it for 150 seconds. For a full day of refreshes, run the following command.

```bash
lab/vm.sh run env MESHVPN_PQ_SOAK=24h go test -tags lab -count=1 -v -run '^TestMeshRefresh$' -timeout 25h ./lab
```

The unit tests also run a day of refreshes on a simulated clock. See [formal/README.md](formal/README.md) for the separate proof checks.

The lab tests also build a whole mesh with the commands described below. While connections are in use, they move a laptop to another network, change the policy, block the direct path, and restart the server or a home router. To run only these tests:

```bash
lab/vm.sh run go test -tags lab -count=1 -v -run 'Member|Neighbour|PolicyChange|SameCarrier|Move|LostDirectPath|Restart' ./lab
```

This connects every pair in the table above 20 times, which takes a minute and a half:

```bash
lab/vm.sh run go test -tags lab -count=1 -v -run Matrix ./lab -rounds 20
```

The simulated NATs have tests of their own, and [lab/README.md](lab/README.md) shows how they work:

```bash
lab/vm.sh run go test -tags lab -count=1 -v -run 'NAT|CarrierGrade|UDPBlocked|External|FirstPackets|Crossing|Mapping|SameNetwork|Impair' ./lab
```

To compare the speed with the kernel's WireGuard and `wireguard-go`, which takes six minutes ([results](docs/performance.md)):

```bash
lab/vm.sh run lab/bench.sh
```

Fuzz tests cover the parsers for untrusted input, the packet filter, and what nodes and server accept from each other. This runs all of them at once:

```bash
lab/fuzz.sh 1m
```

## Using it

Nodes run on Linux and macOS, as root. On Linux, they also need the `nft` command, which most distributions include. This builds all programs into `bin`:

```bash
go build -o bin/ ./cmd/...
```

### A mesh

**1. Create the mesh** on your own computer. This prints a public key. The private one stays in a file there, and controls the mesh.

```bash
bin/meshctl admin init
```

The file that it creates contains the key and a record of all your decisions. Keep a copy, since nothing else can replace the key. If the copy is out of date, `meshctl` gets the missing decisions from the server.

**2. Start the server** on a machine that all nodes can reach, both with TCP and UDP. Port 443 gets through the most firewalls. The server logs an address that starts with `mesh://`.

```bash
sudo bin/mesh-control -admin PUBLIC_KEY -host control.example.com:443 -data ./control
```

[deploy/README.md](deploy/README.md) shows how to install it on a rented server with a single command, so that it also runs after a reboot.

**3. Tell your computer** about the server:

```bash
bin/meshctl admin connect mesh://control.example.com:443/...
```

**4. Invite a node.** This prints a join key, which works once and for a day:

```bash
bin/meshctl admin invite -tag server web
```

**5. Join**, on that node. `meshctl` starts `meshd`, which should be in the same directory.

```bash
sudo bin/meshctl up
```

It asks for the join key. Later, the same command starts the VPN again.

**6. Say what is allowed.** At first, nothing is. Rules are only needed for the side that connects, since answers are always allowed:

```json
{
  "rules": [
    {"from": ["*"], "to": ["*"], "allow": ["icmp"]},
    {"from": ["laptop"], "to": ["tag:server"], "allow": ["tcp:22", "tcp:8000-8100"]}
  ]
}
```

```bash
bin/meshctl admin policy policy.json
```

Now you can reach the other nodes by name in all programs that ask the system for it, for example with `ssh web.mesh.internal`. On most systems, `ssh web` is enough. `sudo bin/meshctl status` lists the nodes and whether packets to them take a direct path or the relay. `sudo bin/meshctl ping web` checks the connection to one, and `sudo bin/meshctl down` stops the VPN. The next `up` needs no key. If a laptop is stolen, `bin/meshctl admin revoke laptop` cuts it off.

The `POST-QUANTUM` column in `meshctl status` shows the mode for each peer.

| Value | Meaning |
|---|---|
| `active` | The current session uses an exchanged ML-KEM key. |
| `pending` | Both signed claims require protection, but there is no usable session yet. Traffic waits, including after idle expiry. |
| `no` | At least one enrollment predates ML-KEM, or this is a standalone tunnel. |

**Upgrading an existing mesh.** Upgrade the server and clients before enrolling new nodes. Older binaries reject the new signed field. Existing claims stay valid with their original mode. To opt an old node in, stop it, revoke its old invite, issue a new one and join with a fresh state directory. Both ends must have new claims. Failed negotiations between upgraded nodes never fall back to classical user traffic. Nodes with different versions may only reach each other through the relay.

[Decision record 8](docs/decisions/0008-untrusted-server.md) explains what a compromised server can and can't do.

### A single tunnel

Without a mesh, `meshd` reads the same file format as `wg setconf`:

```ini
[Interface]
PrivateKey = <output of "wg genkey">
ListenPort = 51820

[Peer]
PublicKey = <the peer's public key>
AllowedIPs = 10.0.0.2/32
Endpoint = 192.0.2.2:51820
```

```bash
sudo bin/meshd -interface mesh0 -config mesh0.conf
```

Then give the device its address inside the tunnel, from another terminal:

```bash
sudo ip address add 10.0.0.1/24 dev mesh0
```

macOS only allows names like `utun7`, and needs two commands for this:

```bash
sudo ifconfig utun7 inet 10.0.0.1/24 10.0.0.1
sudo route -n add -inet 10.0.0.0/24 -interface utun7
```

The other side can run `meshd` or any other WireGuard implementation. To inspect a standalone tunnel, add `-status-dir /run/meshvpn/mesh0` when starting `meshd` and run `sudo bin/meshctl status -state /run/meshvpn/mesh0`. This optional, private socket is read-only. A configured static preshared key still shows `no` because this mode doesn't run the ML-KEM exchange.

### What kind of NAT am I behind?

`natprobe` finds out by asking a STUN server that supports [RFC 5780](https://www.rfc-editor.org/rfc/rfc5780):

```bash
go run ./cmd/natprobe stunserver2025.stunprotocol.org:3478
```

It reports how the NAT assigns ports, whose packets it accepts, and which private routers are on the way. The result is as good as the connection during those few seconds: an outage in the middle can look like a filter. A carrier-grade NAT is only recognised if the provider uses the addresses that are reserved for it. Otherwise it is reported as port-restricted.

### How well does the mesh connect from here?

This connects to another node 20 times, and prints a row for a table like [the one from the lab](docs/nat-matrix.md#results). It takes about three minutes, and longer if attempts fail. The row says how many did, and how many pings got lost.

```bash
sudo bin/meshctl measure -network "Home Wi-Fi" web
```

Each time, it restarts the VPN with a new port, and without any memory of earlier paths. For the NATs on the way, this is a computer that has never been there. The other node still remembers the last attempt, though, so the time until there is a direct path can differ from the one of a first contact. In the lab, that added 0.1 seconds for one of five pairs of NATs, and nothing for the others. The kind of NAT comes from `natprobe`, with the server from above.

Open connections through the mesh don't survive this. At the end, the VPN is on, as after `meshctl up`. If you press Ctrl+C before that, it may be off. If systemd looks after your node, hand it back with `sudo systemctl restart meshd`.

### Monitoring

Every node can describe in numbers what it does, in the format of [Prometheus](https://prometheus.io):

```bash
sudo bin/meshctl up -metrics 127.0.0.1:9586
```

They are at `http://127.0.0.1:9586/metrics`, and everybody who can reach that address can read them. With the node's address in the mesh instead of `127.0.0.1`, that is every member whom the rules allow to use this port. `mesh-control` has the same option, and `meshctl status -json` prints the same numbers.

| Metric | What it says |
|---|---|
| `meshvpn_path{peer, type}` | Whether packets to a peer take a `direct` path or the `relay`. Without traffic, the peer is `idle` |
| `meshvpn_path_latency_seconds{peer}` | How long a ping takes on the direct path |
| `meshvpn_handshakes_total{peer}`, `meshvpn_handshake_timeouts_total{peer}` | How many handshakes have worked, and how many of this node's own weren't answered |
| `meshvpn_last_handshake_timestamp_seconds{peer}`, `meshvpn_post_quantum{peer}` | When the last one was, and whether the session uses a post-quantum key |
| `meshvpn_sent_bytes_total{peer}`, `meshvpn_received_bytes_total{peer}` | Encrypted traffic |
| `meshvpn_relay_sent_bytes_total{peer}`, `meshvpn_relay_received_bytes_total{peer}` | How much of it has gone through the relay, handshakes included |
| `meshvpn_dropped_total{kind, reason}` | Packets and handshake messages that went no further, such as those that the rules forbid |
| `meshvpn_server_connected`, `meshvpn_relay_connected`, `meshvpn_policy_version` | The connection to the server, and which rules are in force |
| `mesh_control_nodes_online`, `mesh_control_relay_nodes` | On the server: who is connected to it, and to its relay |
| `mesh_control_relay_bytes_total`, `mesh_control_relay_datagrams_total`, `mesh_control_relay_dropped_total{reason}` | On the server: what the relay has passed on, and what it couldn't |

### Limits

- The mesh is IPv4 only. The tunnels between nodes can use IPv6.
- The mesh needs addresses that no network around you uses. In a Wi-Fi that does, you can't reach its router or its DNS server while the VPN is on, and `meshctl status` shows a warning. Meshes have `10.90.0.0/16` unless you choose something else with `meshctl admin init -network`.
- There is one relay, in the coordination server. Far away from it, relayed connections are slow.
- After a reboot, only nodes that are [installed as a service](deploy/README.md#other-computers-with-linux) start by themselves. That works on Linux with `systemd`. On all others, run `meshctl up` again.
- On Linux, names need `systemd-resolved`, and with the service also polkit 0.106 or later. Ubuntu 22.04 has an older one. Programs that don't ask the system for names, such as some browsers, may not find them. [Decision record 15](docs/decisions/0015-a-dns-server-for-the-mesh.md) has the details.
- Clocks have to be roughly right, and must not go back. Peers ignore handshakes that seem to be older than the last one, as WireGuard always does.
- On a computer with several addresses, packets leave from the one that the routing table prefers, even if the peer has called another.
- In the configuration of a single tunnel, endpoints must be IP addresses, not host names, and `FwMark` isn't supported. There is no equivalent of `wg-quick`: you assign addresses and routes yourself. Routing all traffic through the tunnel (`0.0.0.0/0`) needs a separate route to the peer's endpoint, or the encrypted packets would enter the tunnel again.
- The congestion bits (ECN) of packets inside the tunnel aren't copied to the outside.
- Go can't guarantee that keys are erased from memory once they are dropped.

## How it is organised

| Package | What it does |
|---|---|
| `cmd/meshd` | The program that carries the traffic, for a mesh or a single tunnel |
| `cmd/meshctl` | The commands for users and the administrator |
| `cmd/mesh-control`, `internal/coordinator` | The coordination server |
| `internal/node` | Keeps a node in line with the mesh, and remembers it |
| `internal/paths`, `internal/probe` | Find a direct path to each peer, and use the relay until then |
| `internal/relay` | Passes on packets between nodes |
| `internal/netwatch` | Notices when this computer gets into another network or wakes up |
| `internal/names` | Lets programs reach the nodes by name |
| `internal/membership`, `internal/policy`, `internal/signed` | What the administrator decides and signs |
| `internal/admin` | The administrator's key and record of decisions |
| `internal/control` | How nodes and the administrator talk to the server |
| `internal/filter`, `internal/firewall` | Enforce the access rules |
| `internal/device` | Sessions, timers and the path of a packet through the tunnel |
| `internal/noise` | The WireGuard handshake |
| `internal/pq` | ML-KEM exchange bound to a handshake and both peers |
| `formal` | Tamarin models and reproducible proof checks |
| `internal/cookie`, `internal/ratelimit`, `internal/pace` | Protection against floods |
| `internal/replay` | Rejection of repeated messages |
| `internal/allowedips` | Which peer owns which address |
| `internal/wire`, `internal/packet` | Message and packet formats |
| `internal/config` | The configuration file |
| `internal/tun` | Virtual network interfaces |
| `internal/segment` | Divides large TCP packets, and joins them again |
| `internal/udp` | Sockets that send and receive many datagrams with one system call |
| `internal/metrics`, `internal/httpd` | Numbers for Prometheus, and the small HTTP servers for them and for `meshctl` |
| `internal/command` | Runs commands of the operating system |
| `internal/version` | From which release or commit the programs were built |
| `cmd/natprobe`, `internal/natprobe` | Recognises the kind of NAT that a machine is behind |
| `internal/measure` | Describes how quickly nodes connect, for the lab and for real networks |
| `internal/stun` | The messages that tell a node its public address |
| `lab` | Integration tests in Linux network namespaces, and on a real computer |
| `deploy` | Installs the coordination server on a rented computer |

[docs/decisions](docs/decisions/README.md) explains the choices behind the design.

---

WireGuard is a registered trademark of Jason A. Donenfeld. This project is not affiliated with or endorsed by the WireGuard project.
