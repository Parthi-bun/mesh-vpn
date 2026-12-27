# The lab

Integration tests that need real network stacks. Every machine is a Linux network namespace, so a test can build a small internet, use it and throw it away within a second or two.

`netlab` builds the networks. For example, this connects a host behind a symmetric NAT with a public one, over a slow link:

```go
internet := netlab.NewInternet(t)
server := internet.Host(t)
laptop := internet.Join(t, netlab.Symmetric)
laptop.Impair(t, "delay", "40ms", "loss", "1%")
laptop.Run(t, "ping", "-c", "1", server.IP.String())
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

Others cover what a single measurement can't show: each router of a carrier-grade NAT on its own, mappings that expire, hosts that compete for the same ports, first packets that leave at the same moment, and packets that cross in the router, as they do in hole punching.
