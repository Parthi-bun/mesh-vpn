# mesh-vpn

[![CI](https://github.com/Parthi-bun/mesh-vpn/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Parthi-bun/mesh-vpn/actions/workflows/ci.yml)

A VPN written in Go that connects computers directly with each other, even if both are behind NATs. It speaks the [WireGuard protocol](https://www.wireguard.com/protocol/). A server introduces them, and relays their packets where no direct path exists. It doesn't have to be trusted: nodes check for themselves who belongs to the mesh, and the server can't read what it relays.

![A terminal on a laptop. It joins the mesh with a key, and reaches another computer directly, although both are behind NATs. An SSH session between them goes on while the laptop moves to another network.](docs/demo.svg)

This is a [recording](lab/demo_test.go) of the real programs, on a small internet made of Linux network namespaces.

- **Direct connections** through most kinds of NAT, and an encrypted relay for the others
- **Up to 9.6 Gbit/s** on Linux, which is more than `wireguard-go` and the kernel's WireGuard reach in the same test
- **Post-quantum keys** (ML-KEM-768) against somebody who records traffic now, and waits for a quantum computer
- **Members and rules that the administrator signs,** so that the server can't add or change any
- **Connections that survive** a move to another network, a sleep, and a restart of the server
- **[Proofs](formal/README.md)** of the key exchange and of the signed membership, which CI checks with Tamarin

**Nobody outside this project has audited it. Don't use it where your safety depends on it.** The [threat model](docs/threat-model.md) says what it protects, from whom, and what it can't protect.

**[Set it up](#set-it-up)** · [Use it](docs/using.md) · [Build and test it](docs/development.md) · [Why it is made like this](docs/decisions/README.md)

## Which nodes can connect directly?

That depends on how both sides reach the internet. Routers and providers differ in which port they give to a connection, and in whose packets they let in, which makes [seven kinds of access](docs/nat-matrix.md#the-seven-kinds-of-access):

| | Public | Full cone | Address-restricted | Port-restricted | Carrier-grade | Symmetric | UDP blocked |
|---|---|---|---|---|---|---|---|
| **Public** | direct | direct | direct | direct | direct | direct | relay |
| **Full cone** | | direct | direct | direct | direct | direct | relay |
| **Address-restricted** | | | direct | direct | direct | direct | relay |
| **Port-restricted** | | | | direct | direct | relay | relay |
| **Carrier-grade** | | | | | direct | relay | relay |
| **Symmetric** | | | | | | relay | relay |
| **UDP blocked** | | | | | | | relay |

18 of the 28 pairs connect directly, and the others use the relay. CI builds these networks with real packets and `nftables`, connects every pair many times, and fails if this table is wrong. With 40 ms for a round trip between two nodes, a direct path is typically in use after 0.1 to 0.13 seconds, and no packet gets lost on the way there. The first answer to a ping takes 0.3 to 0.5 seconds, because the nodes first have to agree on a post-quantum key. [docs/nat-matrix.md](docs/nat-matrix.md) has the measurements, and the prediction, which was written before any of the code that gets through a NAT.

## How fast is it?

On Linux, a single TCP connection through this VPN is faster than one through `wireguard-go` or the WireGuard in the kernel, on all six processors that were tried. In that test, one computer plays both sides. Nobody has repeated it between two real ones yet. These are two of the processors, with four CPUs each:

| | AMD EPYC 9V74 | Arm Neoverse N2 |
|---|---|---|
| WireGuard in the Linux kernel | 2.0 Gbit/s | 4.4 Gbit/s |
| `wireguard-go` | 5.4 Gbit/s | 3.8 Gbit/s |
| This VPN | 7.7 Gbit/s | 4.5 Gbit/s |

It started with less than 1 Gbit/s. The biggest improvement was to have up to 45 packets share every system call and every trip through the network stack. Several goroutines encrypt at the same time, and still no packet can overtake another. [docs/performance.md](docs/performance.md) has the other processors, what each step brought, what didn't help, and where the time goes now.

## How does it work?

```mermaid
flowchart TB
    admin["<b>Administrator</b><br>signs who is a member, and who may reach what"]
    server["<b>Server</b><br>passes on what is signed, tells members their public address,<br>and relays packets that it can't read"]
    subgraph members["Members"]
        direction LR
        laptop["<b>laptop</b><br>behind a NAT"] <== "then directly" ==> web["<b>web</b><br>behind another NAT"]
    end
    admin --> server
    server <-. "at first through the relay" .-> members
```

1. **The administrator signs** who belongs to the mesh, and who may reach what. The key for that stays on their own computer. The server only passes the signatures on, and [every node checks them](docs/decisions/0008-untrusted-server.md).
2. **The first packets take the relay,** which only needs TCP port 443, and so works from nearly every network. Meanwhile, both nodes tell each other where they might be reached, and try all of these addresses. Once a [direct path](docs/decisions/0011-relay-first.md) works, packets take that.
3. **There are two handshakes.** The first one makes an ordinary WireGuard session, which carries nothing but a key exchange with ML-KEM-768. The new key goes into the second one, and only then does any traffic get through. [This repeats](docs/decisions/0012-two-handshakes.md) about every two minutes.
4. **The receiver checks every packet** against the rules, so it doesn't matter [which program the sender runs](docs/decisions/0010-packet-filter.md).
5. **When a laptop moves,** it notices that at once, tells the others through the relay, and looks for a new direct path. In the lab, a TCP connection [stands still for about a quarter of a second](docs/moving.md).

Inside a member, a packet takes this way. Where it arrives, the same parts follow in the opposite order:

```text
program → TUN device   → packet filter   → session         → path           → UDP or relay
          internal/tun   internal/filter   internal/device   internal/paths   internal/udp, relay
```

## Limits

- The mesh is IPv4 only. The tunnels between nodes can use IPv6.
- The mesh needs addresses that no network around you uses. In a Wi-Fi that does, you can't reach its router or its DNS server while the VPN is on, and `meshctl status` shows a warning. Meshes have `10.90.0.0/16` unless you choose something else with `meshctl admin init -network`.
- There is one relay, in the coordination server. Far away from it, relayed connections are slow.
- Members need a connection of their own to port 443 of the server. In a network that only lets out a proxy, or where a firewall opens HTTPS connections to look inside, they can't reach it.
- After a reboot, only nodes that run as a [service](#set-it-up) start by themselves. That works on Linux with `systemd`. On all others, run `meshctl up` again.
- On Linux, names need `systemd-resolved`, and with the service also polkit 0.106 or later. Ubuntu 22.04 has an older one. Programs that don't ask the system for names, such as some browsers, may not find them. [Decision record 15](docs/decisions/0015-a-dns-server-for-the-mesh.md) has the details.
- Clocks have to be roughly right, and must not go back. Peers ignore handshakes that seem to be older than the last one, as WireGuard always does.
- On a computer with several addresses, packets leave from the one that the routing table prefers, even if the peer has called another.
- In the configuration of a single tunnel, endpoints must be IP addresses, not host names, and `FwMark` isn't supported. There is no equivalent of `wg-quick`: you assign addresses and routes yourself. Routing all traffic through the tunnel (`0.0.0.0/0`) needs a separate route to the peer's endpoint, or the encrypted packets would enter the tunnel again.
- The congestion bits (ECN) of packets inside the tunnel aren't copied to the outside.
- Go can't guarantee that keys are erased from memory once they are dropped.
- Post-quantum keys protect today's recordings from tomorrow's computers. Members still prove who they are with elliptic curves, so somebody who already has such a computer could pretend to be one. [Which traffic gets this protection?](docs/using.md#which-traffic-gets-post-quantum-protection)
- The [proofs](formal/README.md) are about models of the protocol, and not about the Go code.

## Set it up

You need a computer that all others can reach. The smallest rented server is enough, if it has a public IPv4 address and a current Linux with `systemd`. Its port 443 must be open for TCP **and** UDP, also in the provider's firewall. The members can be anywhere, and run Linux or macOS.

**1. Install the programs** on your own computer, on the server, and on every computer that should become a member:

```bash
curl -fsSL https://github.com/Parthi-bun/mesh-vpn/releases/latest/download/mesh-vpn-linux-amd64.tar.gz | tar -xz
sudo mesh-vpn/install.sh
```

This is for Linux on an Intel or AMD processor. The other archives are `mesh-vpn-linux-arm64`, `mesh-vpn-macos-arm64` for Macs with an Apple processor, and `mesh-vpn-macos-amd64` for older ones. The notes of each [release](https://github.com/Parthi-bun/mesh-vpn/releases/latest) say how to check that GitHub has built an archive from this repository. Members with Linux also need the `nft` command. If it is missing, install the package `nftables`.

**2. Create the mesh** on your own computer. This prints a public key for the server:

```bash
meshctl admin init
```

The private key stays on your computer, in a file that also contains your decisions. Keep a copy of it. Whoever has this file controls the mesh, and nothing can replace it.

**3. Start the server.** Run this there, with your public key, and with the server's name or IPv4 address. It prints an address that starts with `mesh://`:

```bash
sudo mesh-vpn/install.sh PUBLIC_KEY control.example.com
```

Tell your own computer that address:

```bash
meshctl admin connect mesh://control.example.com:443/...
```

**4. Invite each member** on your own computer. This prints a join key, which works once and for a day. Whoever uses it first becomes this member, so send it in a way that nobody else can read:

```bash
meshctl admin invite laptop
```

Then start the VPN on the new member. It asks for the join key, but only the first time:

```bash
sudo meshctl up
```

On Linux, this has the VPN start by itself after every reboot, as a [service that doesn't run as root](docs/decisions/0017-a-service-without-root.md):

```bash
sudo systemctl enable --now meshd
```

**5. Say what is allowed.** At first, nothing is. This `policy.json` lets all members ping each other, and the laptop connect to all members with the tag `server`, which `meshctl admin invite -tag server web` gives to one. Answers are always allowed:

```json
{
  "rules": [
    {"from": ["*"], "to": ["*"], "allow": ["icmp"]},
    {"from": ["laptop"], "to": ["tag:server"], "allow": ["tcp:22", "tcp:8000-8100"]}
  ]
}
```

```bash
meshctl admin policy policy.json
```

**6. Use it.** All programs that ask the system for names can reach the other members, for example with `ssh web.mesh.internal`. On most systems, `ssh web` is enough. This lists the members, and whether packets to them take a direct path or the relay:

```bash
sudo meshctl status
```

[Using the VPN](docs/using.md) has the other commands, metrics for Prometheus, and tunnels without a mesh. [A server of your own](deploy/README.md) is about updates, copies, and what to do if the server gets lost.

---

WireGuard is a registered trademark of Jason A. Donenfeld. This project is not affiliated with or endorsed by the WireGuard project.
