# The lab

Integration tests that need real network stacks. Every machine is a Linux network namespace, so a test can build a small internet, use it and throw it away within a second or two. The tests in [local](local) are the exception, and [described below](#how-it-is-tested-on-a-real-computer).

`netlab` builds the networks. For example, this connects a host behind a symmetric NAT with a public one, over a slow link:

```go
internet := netlab.NewInternet(t)
server := internet.Host(t)
laptop := internet.Join(t, netlab.Symmetric)
laptop.Impair(t, "delay", "40ms", "loss", "1%")
laptop.Run(t, "ping", "-c", "1", server.IP.String())
```

A host can also move to another network while it is running:

```go
hotspot := internet.Behind(t, netlab.CarrierGrade)
laptop.MoveTo(t, hotspot)
```

## What is behind `Join`

```text
public              host ─────────────────────────────── internet
one of four NATs    host ── home router ──────────────── internet
udp blocked         host ── firewall, only TCP 443 ───── internet
carrier-grade       host ── home router ── provider ──── internet
                       192.168.1.0/24  100.64.0.0/24   198.51.100.0/24
```

Each router is a namespace that loads the `nftables` rules in [netlab/nat.nft](netlab/nat.nft). `Router` gives full control over them: how ports are mapped, who may send to them, and how long a mapping lasts. [Decision record 7](../docs/decisions/0007-nats-from-nftables-maps.md) explains the approach.

## How the NATs are tested

A mistake here would invalidate every result that is measured with them later, so three methods have to agree:

| Test | Method |
|---|---|
| `TestNATBehaviour` | Sends plain packets and compares what arrives with the definitions in RFC 4787 |
| `TestNATProbe/*/natprobe` | Runs this project's own probe, which talks to a STUN server |
| `TestNATProbe/*/pion` | Runs the checker of the [Pion](https://github.com/pion/stun) project, which shares no code with the other two |

Other tests cover what a single measurement can't show: each router of a carrier-grade NAT on its own, mappings that expire, hosts that compete for the same ports, first packets that leave at the same moment, and packets that cross in the router, as they do in hole punching.

## How the mesh is tested in them

These tests use the same commands as people do, starting with `meshctl admin init`:

| Test | Situation |
|---|---|
| `TestMatrix` | Two members for each of the seven kinds of access. All 28 pairs of kinds start to talk at the same moment. Both sides must report protected sessions, no ping may get lost, and the paths that they find have to match the table in the README, and so does the time that the packets take. |
| `TestMeshRefresh` | Two members maintain a TCP connection across a protected rekey with 1% packet loss in each direction. Set `MESHVPN_PQ_SOAK=24h` and use `-timeout 25h` for the long run. |
| `TestMembersAtHome` | Two members behind one router. They have to use their private addresses. |
| `TestSameCarrier` | Two members with one provider, but each with a router of their own. They connect directly if the provider's NAT supports hairpinning, and use the relay if it doesn't. |
| `TestMove` | A laptop leaves its network at home during a TCP connection and gets into another one, then comes back. |
| `TestLostDirectPath` | A router silently drops the packets of the direct path during a TCP connection, and later lets them through again. |
| `TestRouterRestart` | A home router forgets all its mappings during a TCP connection. |
| `TestRelayRestart` | The server restarts during a TCP connection that depends on the relay. |
| `TestServerAsMember` | The server's computer joins the mesh as well, and a laptop moves to other networks during a TCP connection to it. |
| `TestMeasure` | `meshctl measure`, which is meant for real networks, is used where the right answer is known. |

`TestMatrix` and `TestMove` do everything once by default. After `./lab`, `-rounds 20` repeats it, and `-report FILE` writes down the measurements. Every round of the matrix has new networks.

## How it is tested on a real computer

Some things can't be tested in a namespace, such as names, which belong to the whole system. And a Mac can't be divided into several. So `local/run.sh` makes the computer that it runs on a member, and starts a server and a second member next to it. That member has no network interface. It sends every packet back with the two addresses swapped, so whatever the computer sends to it through the tunnel arrives at the computer itself.

| Test | On | Situation |
|---|---|---|
| `TestMember` | both | The computer joins, transfers some data, and leaves. |
| `TestCrash` | both | `meshd` is killed during a connection. |
| `TestOtherNames` | both | A program looks up a name that has nothing to do with the mesh. |
| `TestConflict` | macOS | The computer already has a route for the addresses of the mesh. |
| `TestMove` | macOS | The computer gets into another network. |
| `TestNeighbour` | macOS | A computer on the same network, which isn't a member, sends packets to the address in the mesh, and in the name of a member. |
| `TestRules` | Linux | Something changes the way to the internet, but none of the interfaces, addresses or routes. Some VPNs do that. |
| `TestForeignNames` | Linux | The computer gets into a network that claims to know the name of a member. |

The first two and `TestConflict` also compare the interfaces, routes, firewall rules and DNS settings with those from before. The neighbour is simulated with a pair of `feth` interfaces, the two ends of a virtual cable, which macOS has for its own tests.

## How sleep is tested

A namespace can't sleep. So `sleep.sh` starts a virtual laptop with QEMU, which joins a mesh and then writes 20 lines per second to its host, over a single TCP connection. The script sends it to sleep twice, for 20 seconds and for 200, which is longer than a session lives. Each time, the next line has to arrive within two seconds after waking up.

This needs Linux with KVM. The host becomes a member as well, and isn't cleaned up afterwards, so CI does this on a computer that is thrown away.
