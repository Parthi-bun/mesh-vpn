# 11. Relay first, then a direct path

**Decision:** The first packet to a peer always goes through a relay, which works from nearly every network, because it only needs TCP port 443. Meanwhile, both nodes look for a direct path. Once a ping over it has been answered, packets take it. If it goes silent, they return to the relay.

This happens in a layer of its own, `internal/paths`, below the WireGuard code. To the tunnel it looks like a UDP socket, and each peer has one fixed address there that never changes. The tunnel doesn't know that relays or NATs exist.

**How a direct path is found**

1. Each node learns its external address with a STUN request, sent from the same socket as the tunnel's packets. It adds the addresses of its network interfaces, except for those of other VPNs.
2. It sends this list to the peer through the relay, and gets the peer's list back.
3. Both ping all addresses of the other, five times per second for five seconds. The first pings open the NATs on their own side, and later ones get through.
4. If a ping arrives from an address that isn't on the list, that one is tried as well. This is how a symmetric NAT is reached, whose port nobody can know in advance.

**Considered**

- *Direct first, and the relay if that fails.* Without the relay, every connection would begin with a wait, and those that can't be direct would wait the longest.
- *ICE* ([RFC 8445](https://www.rfc-editor.org/rfc/rfc8445)), the standard for this. It solves a more general problem, with roles, priorities and a negotiation that ends. Here, the search never ends: laptops move, and the relay is always there in between.
- *Addresses from the coordination server.* It sees where nodes connect from, and phase 4 published that. But then a compromised server could send packets anywhere, and so stop tunnels. Now the lists are encrypted and authenticated with keys that only the two nodes can derive, and the server just carries them.
- *A relay for UDP,* as in TURN. It would be faster when packets get lost, but it doesn't help on networks that block UDP, which need the relay most.
- *A separate relay server.* The coordination server already has a pinned key, a token for every node and a connection to it. A mesh that outgrows one server would need relays in several places, and nodes that agree on one.

**When to switch**

| Rule | Reason |
|---|---|
| A path counts only after the peer has answered a ping that was sent there | A list may be out of date or wrong, and a peer must not be able to direct traffic at others |
| A new path has to be faster by a quarter, and by at least 2 ms | Otherwise two similar paths would take turns, and packets would arrive out of order |
| Paths are only compared by pings that were sent at the same moment | On a busy link, packets wait. A path that was pinged just before that seems to be faster, until it is used |
| After 2.5 seconds of silence, packets take both ways | Losing a few pings is normal, and WireGuard ignores the copy |
| After 5 seconds, the path is given up | The search starts over, because the cause may be a new address |
| Without a direct path, the search is repeated after 5 seconds, then less and less often, up to once per minute | Some pairs can never connect directly |
| If the tunnel keeps starting new handshakes although pings are answered, packets take both ways for 10 minutes | Some networks block WireGuard, but let through what they don't recognise |
| After 2 minutes without anything to send, the pings stop | With many peers, they would add up |

**Consequences**

- An SSH session survives when its direct path dies, when a home router restarts, and when the server restarts. In the lab, it pauses for about 3 seconds, and for up to 7 when the router restarts. Part of that is TCP, which waits longer after each attempt.
- The relay's operator sees who talks to whom and when that begins, also for pairs that find a direct path right after that. For the others, it sees how much they send as well, but never what. It could always refuse to serve. A direct path no longer depends on it, once found.
- Pairs that depend on the relay send WireGuard over TCP. If packets get lost between a node and the relay, everything behind them waits, and TCP inside the tunnel notices.
- When the relay can't keep up with a node, it drops packets instead of storing them, as any router would. Otherwise the delay would grow without limit. All senders share the queue for a node, so a busy one can crowd out the others.
- If the relay is gone as well, a node keeps trying the last addresses at which it has seen the peer. It also remembers one of them for the next start.
- When a computer moves to another network, nobody has to wait for any of these times. [Record 14](0014-starting-over-after-a-move.md) describes what happens instead.
- A node that has nothing to send still asks for its external address every 20 seconds, and exchanges a few bytes with the relay every 5 seconds. Otherwise nobody could reach it.
- Pings use different keys from the tunnel's packets, although both come from the same long-term key. They have no forward secrecy: someone who steals that key can read recorded pings and lists of addresses. Each has a number and is accepted only once, until the receiver restarts. A recorded one doesn't help to pretend that a peer is somewhere, because no path is used before the peer itself has answered a new ping there.
- A member that has turned hostile can suggest any addresses, and others then ping them: up to 32 at a time, with about ten small packets per second each. Addresses that make no sense, such as the node's own or those inside the mesh, are ignored.
- Many home networks use the same few addresses, so a laptop often looks for a peer at an address like `192.168.1.2` that belongs to nobody in its own network. Linux keeps such pings for up to three seconds, until it is sure, and counts them towards the buffer of the socket. A few peers with several addresses filled it, and then nothing could be sent to anyone. So on Linux, the buffer is twenty times as large as usual.
- Two computers that can only reach each other through another VPN use the relay. A path through that VPN would work, but encrypt everything twice. And if both VPNs look for paths in the same way, they can end up inside each other, as [Tailscale and ZeroTier did](https://github.com/tailscale/tailscale/issues/1208). Before this rule, a trial with several VPNs between the same two namespaces had this one send its packets through `wireguard-go`.
- Pings are small, so a path that is too narrow for full packets still looks fine. The tunnel's MTU of 1420 fits all common ones.
- There is no port guessing against symmetric NATs, and no request to the router to open a port (UPnP, NAT-PMP). [Which nodes can connect directly?](../nat-matrix.md) explains what that costs.
