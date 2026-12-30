# Changelog

## v0.1.0

The first release.

- **A mesh of computers with Linux and macOS** that connect directly, even if both are behind NATs. Where that is impossible, a relay carries their packets, still encrypted. Whoever runs the relay can't read them.
- **The WireGuard protocol,** tested against the kernel's implementation and `wireguard-go`.
- **Members and rules that the administrator signs.** Every node checks this itself, so the server can neither add members nor change what they may do.
- **Post-quantum keys** (ML-KEM-768) for all connections between members, with [proofs](https://github.com/Parthi-bun/mesh-vpn/blob/v0.1.0/formal/README.md) of the exchange.
- **Connections that survive** a move to another network, a sleep, and a restart of the server.
- **Names** for all members, such as `web.mesh.internal`.
- **Several gigabits per second** on Linux, [compared with other VPNs](https://github.com/Parthi-bun/mesh-vpn/blob/v0.1.0/docs/performance.md).
- **A service on Linux** that runs without root, and metrics for Prometheus.

Nobody outside this project has audited it, so don't use it where your safety depends on it. The [threat model](https://github.com/Parthi-bun/mesh-vpn/blob/v0.1.0/docs/threat-model.md) says what it protects from.

To see that GitHub has built an archive from this repository, run:

```bash
gh attestation verify mesh-vpn-linux-amd64.tar.gz --repo Parthi-bun/mesh-vpn
```
