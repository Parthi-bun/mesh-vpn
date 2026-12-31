# Building and testing

This builds all programs into `bin`:

```bash
go build -o bin/ ./cmd/...
```

## Tests

Most tests of the whole VPN need Linux. On macOS, `lab/vm.sh` manages a small virtual machine using [Lima](https://lima-vm.io) (`brew install lima`):

```bash
lab/vm.sh up
```

Everything after `lab/vm.sh run` runs as root in the repository, inside that machine. For example, this joins two network namespaces with the kernel's own WireGuard and prints the decoded handshake:

```bash
lab/vm.sh run lab/stock.sh
```

[handshake.md](handshake.md) explains what each field in that output is for.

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

The unit tests also run a day of refreshes on a simulated clock. See [formal/README.md](../formal/README.md) for the separate proof checks.

The lab tests also build a whole mesh, with the commands from the README. While connections are in use, they move a laptop to another network, change the policy, block the direct path, and restart the server or a home router. To run only these tests:

```bash
lab/vm.sh run go test -tags lab -count=1 -v -run 'Member|Neighbour|PolicyChange|SameCarrier|Move|LostDirectPath|Restart' ./lab
```

This connects [every pair of NATs](nat-matrix.md) 20 times, which takes a minute and a half:

```bash
lab/vm.sh run go test -tags lab -count=1 -v -run Matrix ./lab -rounds 20
```

The simulated NATs have tests of their own, and [lab/README.md](../lab/README.md) shows how they work:

```bash
lab/vm.sh run go test -tags lab -count=1 -v -run 'NAT|CarrierGrade|UDPBlocked|External|FirstPackets|Crossing|Mapping|SameNetwork|Impair' ./lab
```

To compare the speed with the kernel's WireGuard and `wireguard-go`, which takes six minutes ([results](performance.md)):

```bash
lab/vm.sh run lab/bench.sh
```

Fuzz tests cover the parsers for untrusted input, the packet filter, and what nodes and server accept from each other. This runs all of them at once:

```bash
lab/fuzz.sh 1m
```

This records the animation in the README again:

```bash
lab/vm.sh run go test -tags lab -count=1 -run '^TestDemo$' ./lab -demo ../docs/demo.svg
```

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
| `internal/jsonfile` | Small pieces of state in files, some of which are secret |
| `internal/tun` | Virtual network interfaces |
| `internal/segment` | Divides large TCP packets, and joins them again |
| `internal/udp` | Sockets that send and receive many datagrams with one system call |
| `internal/metrics`, `internal/httpd` | Numbers for Prometheus, and the small HTTP servers for them and for `meshctl` |
| `internal/command` | Runs commands of the operating system |
| `internal/systemd` | Tells systemd that a service does its work now |
| `internal/version` | From which release or commit the programs were built |
| `cmd/natprobe`, `internal/natprobe` | Recognises the kind of NAT that a machine is behind |
| `internal/measure` | Describes how quickly nodes connect, for the lab and for real networks |
| `internal/stun` | The messages that tell a node its public address |
| `lab` | Integration tests in Linux network namespaces, and on a real computer |
| `deploy` | Installs the programs and their services, and builds the archives of a release |

[Decision records](decisions/README.md) explain the choices behind the design.

## Releases

A tag such as `v0.1.0` starts a [workflow](../.github/workflows/release.yml) that builds the programs for all systems, installs them on Linux and macOS, signs where they come from, and publishes them with what the [changelog](../CHANGELOG.md) says about this version. Before that, a [script](../deploy/check-version.sh) refuses a commit that isn't on `main` or hasn't passed CI, a version that the changelog doesn't describe, and one that is older than the latest release. A version with a hyphen, such as `v0.2.0-rc.1`, is a trial, and the links in the README don't lead to it.

This builds such an archive without GitHub:

```bash
deploy/package.sh linux amd64 mesh-vpn.tar.gz
```

The programs in it are the same as in the release, byte for byte, if you run this in a clone of the repository at the release's tag, with nothing changed. In a worktree or without Git, Go can't tell which version it builds, so the programs differ in that. The script builds them with the version of Go that [go.mod](../go.mod) names and with the same settings, whatever is installed and set on your computer. It also adds the licences of all libraries in the programs. [Another script](../deploy/check-archives.sh) checks both for every release.
