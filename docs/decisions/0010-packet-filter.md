# 10. A packet filter that checks every packet

**Decision:** Each node checks every packet that comes out of a tunnel against the rules of the mesh. Whatever no rule allows is dropped. To let answers through, the filter remembers which flows this node has started. A small set of `nftables` rules makes sure that packets for the mesh address can't arrive in any other way.

**Considered**

- *Generating firewall rules from the policy.* The kernel's filter is fast and well tested. But it would check only the first packet of a connection, unless its record of connections is searched and cleared at every change. It would also have to coexist with the user's own firewall, and it wouldn't work on macOS.
- *Checking only the first packet of a connection.* This is what firewalls usually do. A withdrawn permission would then have no effect on connections that are already open.

**Consequences**

- When the policy changes, connections that are still permitted don't notice. Those that aren't stop with the next packet. A test keeps two of them busy during a change.
- The filter has to know who has started a flow. Otherwise the last answer that this node sends on a withdrawn connection would look like the start of a new one, and let the other side back in. So it also records flows that others have started.
- Up to 4096 flows are remembered for each peer, and the ones that have been idle for longest go first. A peer that opens more only harms itself.
- For five minutes after a start, the filter assumes that this node has started the TCP connections that it finds. That way they survive a restart.
- Later fragments of a packet are accepted without a check, because they contain no ports. They are useless without the first one, which is checked.
- Linux accepts packets for any of its addresses on any interface. A computer on the same Wi-Fi could therefore reach the mesh address of a node directly. A test showed that it works, and so `meshd` adds the `nftables` rules, and doesn't start without them.
