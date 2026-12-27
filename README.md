# mesh-vpn

A VPN written in Go that speaks the [WireGuard protocol](https://www.wireguard.com/protocol/). The goal is a peer-to-peer mesh that connects devices behind NAT.

**This is a learning and research project. It has not been audited, so don't rely on it for your safety.**

## Status

| Part | State |
|---|---|
| Linux lab and CI | Done |
| Unencrypted tunnel, to learn the data path | In progress |
| WireGuard protocol | In progress |
| NAT lab | Planned |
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

Unit tests also run directly on macOS:

```bash
go test -race ./...
```

---

WireGuard is a registered trademark of Jason A. Donenfeld. This project is not affiliated with or endorsed by the WireGuard project.
