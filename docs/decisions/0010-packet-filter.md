# 10. A packet filter that checks every packet

**Decision:** Each node checks every packet that comes out of a tunnel against the rules of the mesh. Whatever no rule allows is dropped. To let answers through, the filter remembers which flows this node has started. In all other flows, this node can only send while a rule allows them, so a peer doesn't get the rest of a stream after its permission is gone. A few rules in the system's own firewall make sure that packets of the mesh can't arrive or leave in any other way.

**Considered**

- *Generating firewall rules from the policy.* The kernel's filter is fast and well tested. But it would check only the first packet of a connection, unless its record of connections is searched and cleared at every change. It would also have to coexist with the user's own firewall, and macOS has a completely different one.
- *Checking only the first packet of a connection.* This is what firewalls usually do. A withdrawn permission would then have no effect on connections that are already open.

**Consequences**

- When the policy changes, connections that are still permitted don't notice. Those that aren't stop with the next packet. A test keeps two of them busy during a change.
- The filter has to know who has started a flow. Otherwise the last answer that this node sends on a withdrawn connection would look like the start of a new one, and let the other side back in. TCP and ping mark the first packet of a flow. If a peer opens a TCP connection between the same ports as an earlier one of this node, the new one counts as the peer's. For everything else, the filter also records the flows that others have started.
- Up to 16384 flows are remembered for each peer and kind. If this node starts more, the ones that have been idle for longest go first. If the peer does, the new ones are refused. Forgetting an old one instead would let the peer keep it after its permission is gone.
- A UDP flow is forgotten after three minutes of silence, or when the node restarts. Whoever sends first after that counts as the one who has started it, because UDP gives no better sign.
- TCP connections that this node has started don't survive its restart, unless the other side has permission as well. The filter could assume that whatever it finds is its own. But then a restart would revive connections whose permission had been withdrawn.
- Protocols without ports, such as GRE, count as a single flow. Once this node sends something with such a protocol to a peer, everything that the peer sends with it is an answer.
- Later fragments of a packet contain no ports. They are accepted for five seconds after a first one that was. Without this condition, a member with no permission at all could fill the memory in which Linux collects fragments. A fragment that overtakes the first is lost, and the packet with it.
- Linux accepts packets for any of its addresses on any interface. A computer on the same Wi-Fi could therefore reach the mesh address of a node directly. A test showed that it works, and so `meshd` adds the `nftables` rules, and doesn't start without them. Reloading the system's own firewall often deletes them, so it puts them back every ten seconds. Only one program at a time can protect an address. Otherwise a second one that fails to start would take the rules of the first with it. [Record 13](0013-macos-with-its-own-commands.md) describes the rules on macOS.
- The rules apply to outgoing packets as well. A computer always takes the most specific route, and any Wi-Fi can [hand out routes](https://www.rfc-editor.org/rfc/rfc3442). One for the address of a member would lead packets for this member to the Wi-Fi's router, without encryption. Many VPNs had this flaw when it became known as [TunnelVision](https://www.leviathansecurity.com/blog/tunnelvision), and so did `meshd` at first. Now such packets are dropped: the member is out of reach there, but nobody can read anything.
