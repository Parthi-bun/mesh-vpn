# mesh-vpn

A VPN written in Go that speaks the [WireGuard protocol](https://www.wireguard.com/protocol/). The goal is a peer-to-peer mesh that connects devices behind NAT.

**This is a learning and research project. It has not been audited, so don't rely on it for your safety.**

## Status

| Part | State |
|---|---|
| Linux lab and CI | Done |
| Unencrypted tunnel, to show the data path | Done |
| WireGuard protocol, tested against the kernel's implementation and `wireguard-go` | Done |
| NAT lab with seven kinds of internet access, and a probe that recognises them | Done |
| Coordination server | Planned |
| NAT traversal and relay | Planned |

## Development

The VPN and its tests need Linux. On macOS, `lab/vm.sh` manages a small virtual machine using [Lima](https://lima-vm.io) (`brew install lima`):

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

The lab tests run `meshd` against the Linux kernel's WireGuard and `wireguard-go`, in both roles, over IPv4 and IPv6, with and without a preshared key. They also cover floods, roaming, wrong keys and rekeying on a lossy network:

```bash
lab/vm.sh run go test -tags lab -count=1 -v ./lab
```

Keep `-count=1`: the tests build `meshd` themselves, so Go doesn't notice when it changes and would repeat an old result. Add `-short` to skip the test that waits for a rekey, which takes two and a half minutes. To run a transfer for much longer:

```bash
lab/vm.sh run env MESHVPN_SOAK=24h go test -tags lab -count=1 -v -run TestSoak -timeout 25h ./lab
```

The lab also simulates the ways in which a node can be connected to the internet: with a public address, behind five kinds of NAT, or on a network that blocks UDP. [lab/README.md](lab/README.md) shows how that works, and [docs/nat-matrix.md](docs/nat-matrix.md) predicts which pairs will be able to connect directly. To run only these tests:

```bash
lab/vm.sh run go test -tags lab -count=1 -v -run 'NAT|CarrierGrade|UDPBlocked|External|FirstPackets|Crossing|Mapping|SameNetwork|Impair' ./lab
```

Fuzz tests cover everything that parses untrusted input. This runs all of them at once:

```bash
lab/fuzz.sh 1m
```

## Using it

`meshd` runs a tunnel in user space. It needs Linux and root, and reads the same file format as `wg setconf`:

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
go build ./cmd/meshd
```

```bash
sudo ./meshd -interface mesh0 -config mesh0.conf
```

Then give the device its address inside the tunnel, from another terminal:

```bash
sudo ip address add 10.0.0.1/24 dev mesh0
```

The other side can run `meshd` or any other WireGuard implementation.

### What kind of NAT am I behind?

`natprobe` finds out by asking a STUN server that supports [RFC 5780](https://www.rfc-editor.org/rfc/rfc5780):

```bash
go run ./cmd/natprobe stunserver2025.stunprotocol.org:3478
```

It reports how the NAT assigns ports, whose packets it accepts, and which private routers are on the way. The result is as good as the connection during those few seconds: an outage in the middle can look like a filter. Finding the routers needs Linux, and without them a carrier-grade NAT is reported as port-restricted.

### Limits

- Endpoints must be IP addresses, not host names.
- There is no equivalent of `wg-quick`: you assign addresses and routes yourself. Routing all traffic through the tunnel (`0.0.0.0/0`) needs a separate route to the peer's endpoint, or the encrypted packets would enter the tunnel again.
- The congestion bits (ECN) of packets inside the tunnel aren't copied to the outside.
- Go can't guarantee that keys are erased from memory once they are dropped.

## How it is organised

| Package | What it does |
|---|---|
| `cmd/meshd` | The program: reads the configuration, opens the devices and runs the node |
| `internal/device` | Sessions, timers and the path of a packet through the tunnel |
| `internal/noise` | The handshake |
| `internal/cookie`, `internal/ratelimit` | Protection against floods |
| `internal/replay` | Rejection of repeated messages |
| `internal/allowedips` | Which peer owns which address |
| `internal/wire`, `internal/packet` | Message and packet formats |
| `internal/config` | The configuration file |
| `internal/tun` | Virtual network interfaces |
| `cmd/natprobe`, `internal/natprobe` | Recognises the kind of NAT that a machine is behind |
| `internal/stun` | The messages that tell a node its public address |
| `lab` | Integration tests in Linux network namespaces |

[docs/decisions](docs/decisions/README.md) explains the choices behind the design.

---

WireGuard is a registered trademark of Jason A. Donenfeld. This project is not affiliated with or endorsed by the WireGuard project.
