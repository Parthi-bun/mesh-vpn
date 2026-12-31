# Using the VPN

The [README](../README.md#set-it-up) shows how to set up a mesh. This page has the rest.

- [Looking after a mesh](#looking-after-a-mesh)
- [Which traffic gets post-quantum protection?](#which-traffic-gets-post-quantum-protection)
- [Monitoring](#monitoring)
- [What kind of NAT am I behind?](#what-kind-of-nat-am-i-behind)
- [How well does the mesh connect from here?](#how-well-does-the-mesh-connect-from-here)
- [A single tunnel](#a-single-tunnel)

## Looking after a mesh

On a member, as root:

| Command | What it does |
|---|---|
| `meshctl up` | Starts the VPN. The first time, it asks for a join key |
| `meshctl down` | Stops it, also if it runs as a service. That one starts again after the next reboot |
| `meshctl status` | Lists the other members, and whether packets to them take a direct path or the relay |
| `meshctl ping web` | Checks the connection to a member |

On the administrator's computer:

| Command | What it does |
|---|---|
| `meshctl admin invite -tag server web` | Prints a join key for a new member. Rules can refer to all members with a tag at once |
| `meshctl admin policy policy.json` | Replaces the rules |
| `meshctl admin revoke laptop` | Removes a member, for example because it was stolen. All others cut it off, as soon as they hear of it |

A member that was revoked by mistake, or that should get other tags, has to join again. Revoke it if that hasn't happened yet, and invite it once more. On the member, stop the VPN, delete what it knows about the mesh, and start it with the new join key:

```bash
sudo meshctl down
sudo rm -r /var/lib/meshvpn # On macOS: /var/db/meshvpn
sudo meshctl up
```

If it was a service, `sudo systemctl start meshd` makes it one again.

The administrator's key and a record of all decisions are in a file, and `meshctl admin init` says where. Keep a copy, since nothing else can replace the key. If the copy is out of date, `meshctl` gets the missing decisions from the server.

[deploy/README.md](../deploy/README.md) explains how to update the server and the members, how to keep a copy of the server's data, and what to do if it gets lost.

## Which traffic gets post-quantum protection?

Someone could record encrypted traffic today and decrypt it once a quantum computer can break X25519. Two members that both joined with this version protect their traffic against that. They first make an ordinary WireGuard connection that can carry nothing but a key exchange. Through it they agree on a new key with Go's [ML-KEM-768](https://pkg.go.dev/crypto/mlkem), and only a second WireGuard handshake that uses this key lets traffic through. Every new session, about every two minutes while traffic flows, repeats both steps. The previous session keeps carrying traffic in the meantime.

The limits:

- It protects recordings, not connections while they are being set up. Members still prove who they are with X25519, so someone who can already break X25519 at that moment could pretend to be a member.
- The [Tamarin proofs](../formal/README.md) are about models of the protocol, not about the Go code, which hasn't been audited.
- The idea isn't new. Mullvad and NordVPN already add post-quantum keys to WireGuard connections to their own servers, and Rosenpass runs a separate protocol for it. [Decision record 12](decisions/0012-two-handshakes.md) explains what is different here.

The `POST-QUANTUM` column in `meshctl status` shows the mode for each member.

| Value | Meaning |
|---|---|
| `active` | The current session uses an exchanged ML-KEM key. |
| `pending` | Both members support it, but there is no usable session yet. Traffic waits, also after a pause without any. |
| `no` | At least one of the two has joined before there was ML-KEM, or this is a standalone tunnel. |

If two members support it, they never fall back to a connection without it. A member from before version 0.1.0 has to [join again](#looking-after-a-mesh).

## Monitoring

Every node can describe in numbers what it does, in the format of [Prometheus](https://prometheus.io):

```bash
sudo meshctl up -metrics 127.0.0.1:9586
```

They are at `http://127.0.0.1:9586/metrics`, and everybody who can reach that address can read them. With the node's address in the mesh instead of `127.0.0.1`, that is every member whom the rules allow to use this port. `meshctl status -json` prints the same numbers.

The option only counts when the VPN starts, so `meshctl up` refuses it if the VPN is on already. `mesh-control` has the same one. If systemd starts the programs, [put it into a file](../deploy/README.md#the-server-as-a-member) instead.

| Metric | What it says |
|---|---|
| `meshvpn_path{peer, type}` | Whether there is a `direct` path to a peer, or only the `relay`. Without traffic, the peer is `idle`. When a direct path stops answering, packets take both ways for up to 2.5 seconds, before this changes |
| `meshvpn_path_latency_seconds{peer}` | How long a ping takes on the direct path |
| `meshvpn_handshakes_total{peer}`, `meshvpn_handshake_timeouts_total{peer}` | How many handshakes have worked, and how many of this node's own weren't answered |
| `meshvpn_last_handshake_timestamp_seconds{peer}`, `meshvpn_post_quantum{peer}` | When the last one was, and whether the session uses a post-quantum key |
| `meshvpn_sent_bytes_total{peer}`, `meshvpn_received_bytes_total{peer}` | Encrypted traffic |
| `meshvpn_relay_sent_bytes_total{peer}`, `meshvpn_relay_received_bytes_total{peer}` | How much of it has gone through the relay, handshakes included |
| `meshvpn_dropped_total{kind, reason}` | Packets and handshake messages that went no further, such as those that the rules forbid |
| `meshvpn_server_connected`, `meshvpn_relay_connected`, `meshvpn_policy_version` | The connections to the server and its relay, and which rules are in force |
| `mesh_control_nodes_online`, `mesh_control_relay_nodes` | On the server: who is connected to it, and to its relay |
| `mesh_control_relay_bytes_total`, `mesh_control_relay_datagrams_total`, `mesh_control_relay_dropped_total{reason}` | On the server: what the relay has passed on, and what it couldn't |

## What kind of NAT am I behind?

`natprobe` finds out by asking a STUN server that supports [RFC 5780](https://www.rfc-editor.org/rfc/rfc5780):

```bash
natprobe stunserver2025.stunprotocol.org:3478
```

It reports how the NAT assigns ports, whose packets it accepts, and which private routers are on the way. The result is as good as the connection during those few seconds: an outage in the middle can look like a filter. A carrier-grade NAT is only recognised if the provider uses the addresses that are reserved for it. Otherwise it is reported as port-restricted.

## How well does the mesh connect from here?

This connects to another node 20 times, and prints a row for a table like [the one from the lab](nat-matrix.md#results). It takes about three minutes, and longer if attempts fail. The row says how many did, and how many pings got lost.

```bash
sudo meshctl measure -network "Home Wi-Fi" web
```

Each time, it restarts the VPN with a new port, and without any memory of earlier paths. For the NATs on the way, this is a computer that has never been there. The other node still remembers the last attempt, though, so the time until there is a direct path can differ from the one of a first contact. In the lab, that added 0.1 seconds for one of five pairs of NATs, and nothing for the others. The kind of NAT comes from `natprobe`, with the server from above.

Open connections through the mesh don't survive this. At the end, the VPN is on, as after `meshctl up` without `-metrics`. If you press Ctrl+C before that, it may be off. If systemd looks after your node, hand it back with `sudo systemctl restart meshd`.

## A single tunnel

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
sudo meshd -interface tunnel0 -config tunnel0.conf
```

The file contains a private key, so nobody else should be able to read it (`chmod 600 tunnel0.conf`). `meshd` warns if they can.

Then give the device its address inside the tunnel, from another terminal:

```bash
sudo ip address add 10.0.0.1/24 dev tunnel0
```

macOS only allows names like `utun7`, and needs two commands for this:

```bash
sudo ifconfig utun7 inet 10.0.0.1/24 10.0.0.1
sudo route -n add -inet 10.0.0.0/24 -interface utun7
```

The other side can run `meshd` or any other WireGuard implementation. To inspect a standalone tunnel, add `-status-dir /run/tunnel0` when starting `meshd` and run `sudo meshctl status -state /run/tunnel0`. This optional, private socket is read-only. A configured static preshared key still shows `no` because this mode doesn't run the ML-KEM exchange.
